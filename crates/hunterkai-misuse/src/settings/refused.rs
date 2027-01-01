//! A default that the program refuses to start with.
//!
//! ```python
//! DEFAULT_KEY = "..."
//! SIGNING_KEY = os.environ.get("SIGNING_KEY", DEFAULT_KEY)
//! if os.environ.get("STAGE", "production") != "development":
//!     if not SIGNING_KEY or SIGNING_KEY == DEFAULT_KEY:
//!         raise RuntimeError("set SIGNING_KEY")
//! ```
//!
//! The key is published, and nobody can run the program with it unless a setting says that this
//! is development. That holds only for a comparison that runs when the module is loaded, so an
//! `if` statement of the module itself counts and one in a function does not, and only when the
//! program ends there with every setting left alone: a check that asks for `STAGE ==
//! "production"` lets whoever forgets the setting in.
//!
//! The comparison speaks of one setting. So the value must be the default of that setting and of
//! nothing else: a second setting with the same default, or a function that reads the constant,
//! runs with the published value although the first one was refused.

use std::borrow::Cow;

use hunterkai_parse::Node;

use crate::settings::Configuration;
use crate::settings::conditions::{Condition, arms, conditions_around, last_statement};
use crate::settings::eval::{Counting, Eval, World};
use crate::syntax::{named_children, string_literal, text, unwrap_expr};
use crate::value_uses::{Walk, module_constant, occurrences_of};

/// Most nested operators read of one condition.
const MAX_OPERATORS: usize = 16;
/// Most places a constant is used at.
const MAX_USES: usize = 64;
/// Most nodes between a value and the statement that gives it to a setting, and from there to
/// the class or the module it stands in.
const MAX_CLIMB: usize = 64;

/// What a condition, or a part of one, comes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Part {
    /// True whenever the program was given the value.
    Compared,
    /// True when nobody sets anything, and in production.
    ByDefault,
    /// Neither, as far as the code shows.
    Open,
}

/// A value that the program refuses to start with.
pub(crate) struct Refused {
    /// The constant that holds the value for the setting it is the default of.
    pub constant: Option<String>,
}

/// The setting that a value is given to.
struct Target<'t> {
    name: Cow<'t, str>,
    /// It is an attribute of a class, not a name of the module.
    in_class: bool,
    /// Where the statement that gives it the value ends.
    end: usize,
}

/// Does the module compare the text `value` when it is loaded, and end the program rather than
/// run with it? `exits` are the functions, as written, that end a program. No, and the question
/// bounded, when a work bound is hit.
pub(crate) fn refused_at_start<'t>(
    w: &mut Walk<'_, 't>,
    value: Node<'t>,
    exits: &[String],
    c: &Configuration,
) -> Option<Refused> {
    if !w.py() {
        return None;
    }
    let literal = string_literal(value, w.src(), w.lang())?;
    // Most modules check nothing: ask what the value is for only where one does.
    let mut statements = w.unit().module_checks().to_vec();
    if statements.is_empty() {
        return None;
    }
    let (target, constant) = setting_of(w, value)?;
    let mut check = Refusal {
        w,
        text: literal.value,
        target,
        exits,
        c,
    };
    while let Some(statement) = statements.pop() {
        if !check.w.spend(1) {
            return None;
        }
        if statement.kind() != "if_statement" {
            continue;
        }
        let (branches, otherwise, _) = arms(statement);
        for arm in &branches {
            if check.target.end <= arm.test.start_byte()
                && check.ends(arm.body)
                && check.part(arm.test, 0) == Part::Compared
                && check.runs_by_default(arm.body, arm.test)
            {
                return Some(Refused { constant });
            }
            statements.extend(named_children(arm.body));
        }
        let otherwise = otherwise.and_then(|o| o.child_by_field_name("body"));
        statements.extend(otherwise.into_iter().flat_map(named_children));
    }
    None
}

/// The one setting that `value` is for, and the constant that holds the value for it. None when
/// there is another one, or a use that is neither a default nor a comparison.
fn setting_of<'t>(w: &mut Walk<'_, 't>, value: Node<'t>) -> Option<(Target<'t>, Option<String>)> {
    if let Some(comparison) = compared(w, value) {
        // The check itself spells the value: it is about what it compares it with.
        let other = named_children(comparison)
            .into_iter()
            .find(|side| side.id() != value.id())?;
        let (name, in_class) = setting_named(w, other)?;
        let target = Target {
            name,
            in_class,
            end: 0,
        };
        return Some((target, None));
    }
    let holder = target_of(w, value)?;
    let is_held_alone = w.parent(value).is_some_and(|p| p.kind() == "assignment");
    if !is_held_alone || holder.in_class {
        return is_given_once(w, &holder, 1).then_some((holder, None));
    }
    // A constant may hold the value for a setting, or be the setting.
    let mut setting: Option<Target<'t>> = None;
    let uses = occurrences_of(w, holder.name.as_bytes(), MAX_USES)?;
    let mut given = 0;
    let mut others = 0;
    for used in uses.iter().map(|u| u.node) {
        let is_definition = used.end_byte() <= holder.end && used.start_byte() < value.start_byte();
        if is_definition || compared(w, used).is_some() {
            continue;
        }
        let Some(target) = target_of(w, used) else {
            others += 1;
            continue;
        };
        // The attribute of a second class is another setting, whatever it is called.
        if setting.is_some() && target.in_class {
            return None;
        }
        given += 1;
        let last = setting.get_or_insert(Target {
            name: target.name.clone(),
            ..target
        });
        if last.name != target.name || last.in_class != target.in_class {
            return None;
        }
        last.end = last.end.max(target.end);
    }
    match setting {
        // What the program runs with after the check is not the value.
        None => is_given_once(w, &holder, 1).then_some((holder, None)),
        Some(setting) if others == 0 && is_given_once(w, &setting, given) => {
            Some((setting, Some(holder.name.into_owned())))
        }
        Some(_) => None,
    }
}

/// Does the setting get a value only in the `given` statements that were read? Another one may
/// change it before it is compared.
fn is_given_once<'t>(w: &mut Walk<'_, 't>, setting: &Target<'t>, given: usize) -> bool {
    let Some(uses) = occurrences_of(w, setting.name.as_bytes(), MAX_USES) else {
        return false;
    };
    let is_given = |node: Node<'t>| {
        w.parent(node).is_some_and(|p| {
            matches!(p.kind(), "assignment" | "augmented_assignment")
                && p.child_by_field_name("left")
                    .is_some_and(|l| l.id() == node.id())
        })
    };
    uses.iter().filter(|u| is_given(u.node)).count() <= given
}

/// The comparison that the value or the name `node` is a side of.
fn compared<'t>(w: &Walk<'_, 't>, node: Node<'t>) -> Option<Node<'t>> {
    w.parent(node).filter(|p| p.kind() == "comparison_operator")
}

/// The setting of the module or of a class that `node` is the value of, or what is taken when
/// there is no other (`get("KEY", node)`, `Field(default=node)`, `value or node`).
fn target_of<'t>(w: &mut Walk<'_, 't>, node: Node<'t>) -> Option<Target<'t>> {
    let mut cur = node;
    let mut setting: Option<(Cow<'t, str>, usize)> = None;
    for _ in 0..MAX_CLIMB {
        let Some(parent) = w.parent(cur) else {
            let (name, end) = setting?;
            return Some(Target {
                name,
                in_class: false,
                end,
            });
        };
        match (parent.kind(), &setting) {
            ("function_definition" | "lambda", _) => return None,
            ("class_definition", Some(_)) => {
                let (name, end) = setting?;
                return Some(Target {
                    name,
                    in_class: true,
                    end,
                });
            }
            ("assignment", None) => {
                let is_value = parent
                    .child_by_field_name("right")
                    .is_some_and(|r| r.id() == cur.id());
                let left = parent
                    .child_by_field_name("left")
                    .filter(|l| is_value && l.kind() == "identifier")?;
                setting = Some((text(left, w.src()), parent.end_byte()));
            }
            // What a function makes of its first argument is another value.
            ("argument_list", None)
                if named_children(parent).first().map(|n| n.id()) == Some(cur.id())
                    && cur.kind() != "keyword_argument" =>
            {
                return None;
            }
            ("keyword_argument", None) => {
                let name = parent.child_by_field_name("name")?;
                if text(name, w.src()) != "default" {
                    return None;
                }
            }
            (
                "boolean_operator"
                | "conditional_expression"
                | "parenthesized_expression"
                | "argument_list"
                | "call",
                None,
            ) => {}
            // `A = B = value` gives it to two settings.
            ("assignment", Some(_)) | (_, None) => return None,
            (_, Some(_)) => {}
        }
        cur = parent;
    }
    w.hit_bound();
    None
}

/// The name of the setting that the expression reads, and whether it is an attribute.
fn setting_named<'t>(w: &Walk<'_, 't>, node: Node<'t>) -> Option<(Cow<'t, str>, bool)> {
    let node = unwrap_expr(node);
    match node.kind() {
        "identifier" => Some((text(node, w.src()), false)),
        "attribute" => {
            let name = node.child_by_field_name("attribute")?;
            Some((text(name, w.src()), true))
        }
        _ => None,
    }
}

struct Refusal<'e, 'q, 't> {
    w: &'e mut Walk<'q, 't>,
    /// The value, decoded.
    text: String,
    target: Target<'t>,
    exits: &'e [String],
    c: &'e Configuration,
}

impl<'t> Refusal<'_, '_, 't> {
    /// Does the program end with this block?
    fn ends(&self, body: Node<'t>) -> bool {
        let Some(last) = last_statement(body) else {
            return false;
        };
        let call = last.named_child(0).filter(|n| n.kind() == "call");
        match last.kind() {
            "raise_statement" => true,
            "expression_statement" => call
                .and_then(|call| call.child_by_field_name("function"))
                .is_some_and(|f| {
                    let name = text(f, self.w.src());
                    self.exits.iter().any(|exit| *exit == name)
                }),
            _ => false,
        }
    }

    /// What the condition `test` comes to.
    fn part(&mut self, test: Node<'t>, depth: usize) -> Part {
        let test = unwrap_expr(test);
        if depth > MAX_OPERATORS {
            self.w.hit_bound();
            return Part::Open;
        }
        if test.kind() == "boolean_operator" {
            let field = |name: &str| test.child_by_field_name(name);
            let (Some(left), Some(right), Some(operator)) =
                (field("left"), field("right"), field("operator"))
            else {
                return Part::Open;
            };
            let parts = [self.part(left, depth + 1), self.part(right, depth + 1)];
            let is_or = operator.kind() == "or";
            return match (parts.contains(&Part::Compared), parts.contains(&Part::Open)) {
                (true, open) if is_or || !open => Part::Compared,
                (false, open) if (is_or && parts.contains(&Part::ByDefault)) || !open => {
                    Part::ByDefault
                }
                _ => Part::Open,
            };
        }
        if self.compares(test) {
            return Part::Compared;
        }
        let condition = Condition {
            test,
            wanted: true,
            others: Vec::new(),
            holder: test,
            branch: 0..0,
        };
        if self.holds_by_default(&condition) {
            Part::ByDefault
        } else {
            Part::Open
        }
    }

    /// Is this `setting == VALUE` for the setting that has the value, with the value itself or a
    /// constant that holds it?
    fn compares(&mut self, test: Node<'t>) -> bool {
        let mut cursor = test.walk();
        let operators: Vec<&str> = test
            .children_by_field_name("operators", &mut cursor)
            .map(|o| o.kind())
            .collect();
        if test.kind() != "comparison_operator" || operators != ["=="] {
            return false;
        }
        let sides = named_children(test);
        let [left, right] = sides.as_slice() else {
            return false;
        };
        [(left, right), (right, left)]
            .into_iter()
            .any(|(setting, value)| {
                let is_setting = setting_named(self.w, *setting).is_some_and(|(name, in_class)| {
                    name == self.target.name && in_class == self.target.in_class
                });
                let literal = module_constant(self.w, *value).unwrap_or(*value);
                is_setting
                    && string_literal(literal, self.w.src(), self.w.lang())
                        .is_some_and(|l| l.value == self.text)
            })
    }

    /// Does the module come to `body` when nobody sets anything, once the test `own` holds?
    /// Earlier statements that end the program as well keep nobody in.
    fn runs_by_default(&mut self, body: Node<'t>, own: Node<'t>) -> bool {
        let Some(conditions) = conditions_around(self.w, body, None) else {
            return false;
        };
        let holds =
            |n: Node<'t>| n.start_byte() <= body.start_byte() && body.end_byte() <= n.end_byte();
        conditions
            .iter()
            .filter(|c| c.test.id() != own.id() && holds(c.holder))
            .all(|c| self.holds_by_default(c))
    }

    fn holds_by_default(&mut self, condition: &Condition<'t>) -> bool {
        let branch = condition.branch.clone();
        let mut e = Eval::new(self.w, None, self.c, Counting::Any, branch);
        e.leads_by_default(condition, World::Unset)
            && e.leads_by_default(condition, World::Production)
    }
}
