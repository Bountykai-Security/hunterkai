//! Two statements that are one decision.
//!
//! A library can demand that an object is changed in two steps: one attribute has to be switched
//! off before another one may be. A rule names such a pair (`same_decision`), and the two are
//! reported once, at the second one, which says where the first one stands.
//!
//! They are one decision only where nothing can come between them: both statements stand in the
//! same block and set attributes of the same object, a variable or a member of one, and no
//! statement between them binds that object again or leaves the block. Each of them alone keeps
//! its finding.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::ops::Range;

use hunterkai_parse::Node;
use rustc_hash::FxHashMap;

use crate::Hit;
use crate::catalog::{Body, Rule};
use crate::context::UnitContext;
use crate::reading::{self, Limit};
use crate::syntax::text;
use crate::value_uses::may_bind;

/// Most nodes read between the statements of one unit; past it both statements of a pair keep their
/// findings.
pub(crate) const MAX_NODES_BETWEEN: usize = 200_000;

/// Most members in the name of an object (`self.net.context`); with more, the two keep their
/// findings.
const MAX_MEMBERS_NAMED: usize = 16;

/// A compiled `same_decision`.
pub(crate) struct SameDecision {
    /// The attribute that has to be switched off first.
    pub attribute: String,
    /// The attribute whose finding stays.
    pub with: String,
    /// The sentence added to that finding; `{line}` in it stands for the line of the first one.
    pub note: String,
}

/// The sentence a hit's message ends with, about another place of the file.
pub(crate) struct Also {
    pub note: String,
    /// Where that place begins.
    pub at: usize,
}

/// A statement that gives an attribute of an object a value.
struct Setting<'a> {
    hit: usize,
    object: Node<'a>,
    is_first: bool,
    statement: Node<'a>,
    block: usize,
}

/// Join the hits of one unit that are one decision: `hits` from `first` on.
pub(crate) fn join<'a>(unit: &UnitContext<'a>, rules: &[Rule], hits: &mut Vec<Hit>, first: usize) {
    let mut gone: BTreeSet<usize> = BTreeSet::new();
    let mut work = MAX_NODES_BETWEEN;
    for (ri, rule) in rules.iter().enumerate() {
        let Body::Code(code) = &rule.body else {
            continue;
        };
        let Some(pair) = &code.same_decision else {
            continue;
        };
        let mut settings: Vec<Setting<'a>> = hits
            .iter()
            .enumerate()
            .skip(first)
            .filter(|(_, h)| h.rule == ri)
            .filter_map(|(i, h)| setting(unit, pair, i, &h.range))
            .collect();
        settings.sort_by_key(|s| (s.statement.start_byte(), s.hit));
        for (one, other) in pairs(unit, &settings) {
            let held = |hit: usize| hits.get(hit).is_some_and(|h| h.held.is_some());
            // The finding that stays says no less than the one that goes.
            if (held(other.hit) && !held(one.hit)) || is_parted(unit, one, other, &mut work) {
                continue;
            }
            let Some(at) = hits.get(one.hit).map(|h| h.range.start) else {
                continue;
            };
            if let Some(stays) = hits.get_mut(other.hit) {
                stays.also = Some(Also {
                    note: pair.note.clone(),
                    at,
                });
                gone.insert(one.hit);
            }
        }
    }
    if gone.is_empty() {
        return;
    }
    let mut index = 0;
    hits.retain(|_| {
        index += 1;
        !gone.contains(&(index - 1))
    });
}

/// The first statements with the second one each goes with: the next one of the same block and the
/// same object, or the one before it. A second statement belongs to one first statement.
fn pairs<'s, 'a>(
    unit: &UnitContext<'a>,
    settings: &'s [Setting<'a>],
) -> Vec<(&'s Setting<'a>, &'s Setting<'a>)> {
    let mut seconds: FxHashMap<(usize, Cow<'_, str>), BTreeSet<usize>> = FxHashMap::default();
    let key = |s: &Setting<'a>| (s.block, text(s.object, unit.src));
    for (i, s) in settings.iter().enumerate().filter(|(_, s)| !s.is_first) {
        seconds.entry(key(s)).or_default().insert(i);
    }
    let mut found = Vec::new();
    let mut alone = Vec::new();
    for (i, one) in settings.iter().enumerate().rev() {
        if !one.is_first {
            continue;
        }
        let free = seconds.get_mut(&key(one));
        let next = free.and_then(|free| {
            let next = *free.range(i..).next()?;
            free.take(&next)
        });
        match next.and_then(|n| settings.get(n)) {
            Some(other) => found.push((one, other)),
            None => alone.push((i, one)),
        }
    }
    for (i, one) in alone.into_iter().rev() {
        let free = seconds.get_mut(&key(one));
        let last = free.and_then(|free| {
            let last = *free.range(..i).next_back()?;
            free.take(&last)
        });
        if let Some(other) = last.and_then(|n| settings.get(n)) {
            found.push((one, other));
        }
    }
    found
}

/// The statement that a hit at `range` reports, if it sets one of the pair's attributes.
fn setting<'a>(
    unit: &UnitContext<'a>,
    pair: &SameDecision,
    hit: usize,
    range: &Range<usize>,
) -> Option<Setting<'a>> {
    let root = unit.parsed.root();
    let node = root.named_descendant_for_byte_range(range.start, range.end)?;
    // The hit is the assignment, or the value it gives.
    let assignment = if node.kind() == "assignment" {
        node
    } else {
        unit.parent(node)
            .filter(|p| p.kind() == "assignment" && p.child_by_field_name("right") == Some(node))?
    };
    let target = assignment.child_by_field_name("left")?;
    if target.kind() != "attribute" {
        return None;
    }
    let attribute = text(target.child_by_field_name("attribute")?, unit.src);
    let is_first = attribute == pair.attribute.as_str();
    if !is_first && attribute != pair.with.as_str() {
        return None;
    }
    let object = target.child_by_field_name("object")?;
    if !is_plain_path(object) {
        return None;
    }
    let statement = unit.parent(assignment)?;
    Some(Setting {
        hit,
        object,
        is_first,
        statement,
        block: unit.parent(statement)?.id(),
    })
}

/// Is `object` a variable, or a member of one (`self.net.context`)? The same text names the same
/// object then. A subscript or a call can give another one each time (`contexts[i]`, `next()`).
fn is_plain_path(object: Node<'_>) -> bool {
    let mut node = object;
    for _ in 0..MAX_MEMBERS_NAMED {
        match node.kind() {
            "identifier" => return true,
            "attribute" => match node.child_by_field_name("object") {
                Some(inner) => node = inner,
                None => return false,
            },
            _ => return false,
        }
    }
    false
}

/// Does a statement between the two bind their object, or a part of its name, again, or leave the
/// block, so that only one of them has happened there?
fn is_parted<'a>(
    unit: &UnitContext<'a>,
    one: &Setting<'a>,
    other: &Setting<'a>,
    work: &mut usize,
) -> bool {
    let (from, to) = if one.statement.start_byte() < other.statement.start_byte() {
        (one.statement, other.statement)
    } else {
        (other.statement, one.statement)
    };
    let object = text(one.object, unit.src);
    let is_part = |name: &str| {
        object
            .strip_prefix(name)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
    };
    let mut between = to.prev_named_sibling();
    while let Some(statement) = between {
        if statement.start_byte() <= from.start_byte() {
            return false;
        }
        let mut cursor = statement.walk();
        'statement: loop {
            if *work == 0 {
                reading::note(Limit::StatementsBetween);
                return true;
            }
            *work -= 1;
            let node = cursor.node();
            if matches!(
                node.kind(),
                "return_statement"
                    | "raise_statement"
                    | "break_statement"
                    | "continue_statement"
                    | "yield"
            ) {
                return true;
            }
            if matches!(node.kind(), "identifier" | "attribute") {
                let field = cursor.field_name();
                let parent = unit.parent(node).map_or("", |p| p.kind());
                if may_bind(parent, field) && is_part(&text(node, unit.src)) {
                    return true;
                }
            }
            if cursor.goto_first_child() {
                continue;
            }
            while !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    break 'statement;
                }
            }
        }
        between = statement.prev_named_sibling();
    }
    false
}

#[cfg(test)]
mod tests {
    use hunterkai_core::FileKind;

    use crate::{CheckOptions, FileInput, MisuseFinding, check_file, check_file_with};

    fn found(body: &str) -> Vec<MisuseFinding> {
        let src = format!("import ssl\n\n\ndef open_context(ca=None):\n{body}");
        let kind = FileKind::from_path("app/net.py");
        let units = hunterkai_parse::parse_file(kind, src.as_bytes(), 512).unwrap();
        check_file(&FileInput {
            path: "app/net.py",
            kind,
            bytes: src.as_bytes(),
            units: &units,
        })
    }

    /// The lines of the findings.
    fn lines(body: &str) -> Vec<u32> {
        found(body).iter().map(|f| f.span.start_line).collect()
    }

    const NEW: &str = "    context = ssl.create_default_context()\n";
    const HOST: &str = "    context.check_hostname = False\n";
    const CERT: &str = "    context.verify_mode = ssl.CERT_NONE\n";

    #[test]
    fn both_steps_of_one_decision_are_one_finding() {
        let both = found(&format!("{NEW}{HOST}{CERT}    return context\n"));
        assert_eq!(both.len(), 1, "{both:?}");
        assert_eq!(both[0].span.start_line, 7);
        assert!(
            both[0].message.ends_with("on line 6."),
            "{}",
            both[0].message
        );
        // The finding that stays is the one a context without the other line has.
        let alone = found(&format!(
            "{NEW}    context.options = 0\n{CERT}    return context\n"
        ));
        assert_eq!(alone[0].site_text, both[0].site_text);
        assert!(!alone[0].message.contains("line"));

        // Other work on the same object may stand between, and the order does not matter.
        let between = "    if ca:\n        context.load_verify_locations(ca)\n";
        assert_eq!(lines(&format!("{NEW}{HOST}{between}{CERT}")), [9]);
        assert_eq!(lines(&format!("{NEW}{CERT}{HOST}")), [6]);
        let member = format!("{NEW}{HOST}{CERT}").replace("context.", "self.net.context.");
        let member = member.replace("ssl.create_default_self.net.context.", "");
        assert_eq!(lines(&member), [7]);
    }

    #[test]
    fn each_step_alone_keeps_its_finding() {
        assert_eq!(lines(&format!("{NEW}{HOST}")), [6]);
        assert_eq!(lines(&format!("{NEW}{CERT}")), [6]);
        // Another object, also one of the same name.
        let other = CERT.replace("context", "second");
        assert_eq!(lines(&format!("{NEW}{HOST}{other}")), [6, 7]);
        assert_eq!(lines(&format!("{NEW}{HOST}{NEW}{CERT}")), [6, 8]);
        let owner = "    self = ca\n";
        let member = |line: &str| line.replace("context.", "self.context.");
        let apart = format!("{}{owner}{}", member(HOST), member(CERT));
        assert_eq!(lines(&apart), [5, 7]);
        let bound = "    with ca as context:\n        pass\n";
        assert_eq!(lines(&format!("{NEW}{HOST}{bound}{CERT}")), [6, 9]);
        // Two decisions: one of them hangs on a condition of its own.
        let nested = "    if ca is None:\n        context.verify_mode = ssl.CERT_NONE\n";
        assert_eq!(found(&format!("{NEW}{HOST}{nested}")).len(), 2);
    }

    #[test]
    fn an_object_that_may_be_another_one_keeps_both_findings() {
        let of = |object: &str| {
            let line = |l: &str| l.replace("context", object);
            (line(HOST), line(CERT))
        };
        let (host, cert) = of("contexts[i]");
        assert_eq!(lines(&format!("{host}    i += 1\n{cert}")), [5, 7]);
        let (host, cert) = of("factory.next()");
        assert_eq!(lines(&format!("{host}{cert}")), [5, 6]);
    }

    #[test]
    fn a_way_out_between_the_two_keeps_both_findings() {
        for way in ["return context", "raise ValueError(ca)", "yield context"] {
            let out = format!("    if ca:\n        {way}\n");
            assert_eq!(lines(&format!("{NEW}{HOST}{out}{CERT}")), [6, 9], "{way}");
        }
        for way in ["break", "continue"] {
            let indented = |l: &str| format!("    {l}");
            let body = format!(
                "{NEW}    for ca in ca:\n{}        if ca:\n            {way}\n{}",
                indented(HOST),
                indented(CERT)
            );
            assert_eq!(lines(&body), [7, 10], "{way}");
        }
    }

    #[test]
    fn several_contexts_of_one_function_are_joined_each_with_its_own_line() {
        let body = format!("{NEW}{HOST}{CERT}{NEW}{HOST}{CERT}");
        let both = found(&body);
        let lines: Vec<u32> = both.iter().map(|f| f.span.start_line).collect();
        assert_eq!(lines, [7, 10]);
        assert!(both[0].message.ends_with("on line 6."));
        assert!(both[1].message.ends_with("on line 9."));
    }

    #[test]
    fn a_line_that_is_named_nowhere_keeps_its_finding() {
        assert_eq!(lines(&format!("{NEW}{HOST}{HOST}{CERT}")), [6, 8]);
        assert_eq!(lines(&format!("{NEW}{HOST}{CERT}{HOST}")), [7, 8]);
    }

    #[test]
    fn many_statements_are_read_in_bounded_time() {
        let src = |body: &str| format!("import ssl\n\n\ndef open_contexts(a):\n{body}");
        let report = |body: String| {
            let src = src(&body);
            let kind = FileKind::from_path("app/net.py");
            let units = hunterkai_parse::parse_file(kind, src.as_bytes(), 512).unwrap();
            let file = FileInput {
                path: "app/net.py",
                kind,
                bytes: src.as_bytes(),
                units: &units,
            };
            check_file_with(&file, &CheckOptions::default())
        };
        let lines = |of: &str| -> String {
            let line = |n: usize| of.replace("context", &format!("a.net{n}"));
            (0..3_000).map(line).collect()
        };
        let all = report(format!("{}{}", lines(HOST), lines(CERT)));
        assert!(!all.findings.is_empty());
        let row = "statements that change one object";
        assert!(
            all.capped.iter().any(|c| c.bound.contains(row)),
            "{:?}",
            all.capped
        );
        let few = report(format!("{NEW}{HOST}{CERT}"));
        assert!(few.capped.is_empty(), "{:?}", few.capped);
    }
}
