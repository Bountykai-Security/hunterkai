//! What a condition comes to when nobody has touched the settings it reads, or the value of an
//! option that is no literal.
//!
//! The evaluation is a small one: literals, `!`, `&&`, comparisons, conversions of a setting's
//! text, and the settings themselves, each at its default. A variable is what the assignments
//! before its use leave in it, each applied only when its own conditions let it run; a field of
//! `this` or `self` is what the constructor and the other methods leave in it. A call of a function
//! of the unit is what that function returns ([`returned`]). Everything else is unknown, and so is
//! whatever comes from outside the program ([`outside`]).

mod outside;
mod passed;
mod returned;
mod texts;

use std::collections::HashMap;
use std::ops::Range;
use std::rc::Rc;

use hunterkai_parse::Node;

use crate::bindings::{
    Bound, Parameter, Site, bindings_of, class_around, declares_field, function_around,
};
use crate::functions::is_own_object;
use crate::names::normalize_name;
use crate::predicates::NameTest;
use crate::settings::conditions::{Condition, conditions_around};
use crate::settings::eval::outside::{Giver, MAX_ORIGIN_HOPS};
pub(crate) use crate::settings::eval::passed::extends;
pub(super) use crate::settings::eval::passed::{Passed, Place, own_constructors};
use crate::settings::values::{
    Equality, Truth, Val, Vals, and, as_text, equal, json, number, or, ordered, spelled_boolean,
    type_name, unless_nothing, unless_undefined,
};
use crate::settings::{Configuration, Elsewhere, NamedElsewhere, OtherFiles, SettingNames, Shown};
use crate::syntax::{
    self, ArgFound, Lit, literal, name_of, named_children, string_literal, text, unwrap_expr,
};
use crate::value_uses::{Walk, module_constant};

/// Deepest chain of expressions, bindings and calls followed while evaluating one condition.
pub(super) const MAX_EVALUATION_DEPTH: usize = 32;
/// Most value positions of one name, or calls of one function, read when looking for constants.
const MAX_NAMED_VALUES: usize = 1024;
/// Settings asked one by one whether they decide a condition alone, for the words of a message.
const TRIED_SETTINGS: usize = 8;
/// Literals of the evaluated code that a setting is tried with.
const TRIED_WORDS: usize = 16;
/// Bytes of a name or path that is compared as text; what is written longer equals none.
const COMPARED_TEXT: usize = 256;
/// Bytes of source text read for one unit of work.
const TEXT_PER_WORK: usize = 64;

/// The world a condition is evaluated in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum World {
    /// Every setting is left alone.
    Unset,
    /// A production deployment: the settings that say which environment the code runs in say
    /// production, every other one is left alone.
    Production,
}

/// The worlds a setting must keep the code away in to hold a finding back.
const WORLDS: [World; 2] = [World::Unset, World::Production];

/// Which settings count.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Counting {
    /// Those whose name speaks of the option, and the flags of an environment.
    Speaking,
    /// Every value read from the configuration too.
    Configured,
    /// Every parameter too.
    Any,
}

/// A setting a condition reads.
#[derive(Clone, Debug)]
pub(super) struct Setting<'t> {
    /// Its name as written.
    pub name: String,
    /// Where it is read.
    pub at: usize,
    /// Its name speaks of the option.
    pub speaks: bool,
    /// The parameter it is, when it is one.
    pub parameter: Option<Parameter<'t>>,
    /// The object it is read from, when it is a member of one.
    pub object: Option<Node<'t>>,
    /// No choice shows: a parameter that every caller passes and whose name says nothing about
    /// the option, or a field whose value this file shows; what that is made from are settings
    /// of their own. Only a value in the code can turn an option off through it.
    fixed: bool,
    /// It is always a text: an environment variable.
    pub text: bool,
}

/// One assignment of a variable or field, for [`Eval::settled`].
struct Given<'t> {
    at: usize,
    /// None: a value this module does not read.
    value: Option<Node<'t>>,
    /// The function it stands in.
    function: Option<usize>,
}

/// The evaluation of one condition.
pub(super) struct Eval<'e, 'q, 't> {
    pub w: &'e mut Walk<'q, 't>,
    /// The names that speak of the option the rule asks about; None when another file asks what
    /// this one gives a setting.
    names: Option<&'e NameTest>,
    pub c: &'e Configuration,
    counting: Counting,
    world: World,
    /// Read this value in place of every setting of this (normalised) name.
    assumed: Option<(String, Val)>,
    /// Only the setting read here counts.
    only: Option<usize>,
    /// The branch the condition leads to: values given there cannot decide it.
    branch: Range<usize>,
    /// The condition is the value of an option, and leads to its branch when it is one of these
    /// rather than when it is true.
    asked: Option<&'e [Val]>,
    /// The first literals the evaluated code holds.
    words: Vec<Val>,
    /// The settings read so far, by position.
    pub settings: Vec<Setting<'t>>,
    /// How many settings were read, each time one was.
    reads: usize,
    /// The code being read tests something: what a function is asked to do decides there
    /// (`kind === "report"`), and nobody passes a choice on.
    tested: bool,
    /// Read the visible value of a member that does not count as a setting too: what an
    /// environment's name is compared with is decided by its default.
    visible: bool,
    /// The bound values being evaluated, by node id, so a value bound to itself ends.
    active: Vec<usize>,
    /// The fields being worked out: class, name, and what their constructor has left so far.
    fields: Vec<(usize, String, Vals)>,
    /// Who gives the parameters read so far their values, by node id.
    givers: HashMap<usize, Giver<'t>>,
    /// The parameters whose callers are being read: node id, and the name of the setting.
    passing: Vec<(usize, String)>,
    /// The functions whose results are being worked out, each with the call that runs it.
    running: Vec<(usize, Option<Node<'t>>)>,
    /// The `return` statements of the functions read so far, by node id; None for a function
    /// that does not give back what it returns.
    returns: HashMap<usize, Option<Rc<Vec<Node<'t>>>>>,
}

impl<'e, 'q, 't> Eval<'e, 'q, 't> {
    pub(super) fn new(
        w: &'e mut Walk<'q, 't>,
        names: Option<&'e NameTest>,
        c: &'e Configuration,
        counting: Counting,
        branch: Range<usize>,
    ) -> Eval<'e, 'q, 't> {
        Eval {
            w,
            names,
            c,
            counting,
            world: World::Unset,
            assumed: None,
            only: None,
            branch,
            asked: None,
            words: Vec::new(),
            settings: Vec::new(),
            reads: 0,
            tested: false,
            visible: false,
            active: Vec::new(),
            fields: Vec::new(),
            givers: HashMap::new(),
            passing: Vec::new(),
            running: Vec::new(),
            returns: HashMap::new(),
        }
    }

    /// Ask whether an option's value is one of these.
    pub(super) fn asking(mut self, values: &'e [Val]) -> Self {
        self.asked = Some(values);
        self
    }

    /// Is this about the value of an option rather than a condition?
    pub(super) fn is_value(&self) -> bool {
        self.asked.is_some()
    }

    /// Does the (normalised) name speak of the option the rule asks about?
    pub(super) fn speaks(&self, key: &str) -> bool {
        self.names.is_some_and(|names| names.qualifies(key))
    }

    /// What the condition comes to in this world. None when it has too many values.
    fn outcome(&mut self, condition: &Condition<'t>, world: World) -> Option<Vals> {
        self.world = world;
        let values = self.value(condition.test, false, 0);
        if values.is_cut() {
            // Asked about one setting only, the answer is just not known.
            if self.only.is_none() {
                self.w.hit_bound();
            }
            return None;
        }
        Some(values)
    }

    /// Does the condition lead to its branch when it comes to `v`?
    fn leads(&self, condition: &Condition<'t>, v: &Val) -> Truth {
        match (self.asked, v) {
            (_, Val::Chosen | Val::Either) => Truth::Chosen,
            (_, Val::Unknown) => Truth::Unknown,
            (Some(asked), Val::Like(b)) => {
                if asked.iter().any(|a| a.truth() == Truth::of(*b)) {
                    Truth::Unknown
                } else {
                    Truth::No
                }
            }
            (Some(asked), v) => Truth::of(asked.contains(v)),
            (None, v) if condition.wanted => v.truth(),
            (None, v) => v.truth().not(),
        }
    }

    /// Does the condition keep the code away from its branch in this world, whatever the parts
    /// that are not known come to? A value somebody has to choose keeps it away too: choosing
    /// it is the switch.
    pub(super) fn keeps_away(&mut self, condition: &Condition<'t>, world: World) -> bool {
        let Some(values) = self.outcome(condition, world) else {
            return false;
        };
        let is_away = |v: &Val| matches!(self.leads(condition, v), Truth::No | Truth::Chosen);
        // An option's value that a choice makes something else, whatever that is.
        let differs = |v: &Val| self.is_value() && self.leads(condition, v) == Truth::Unknown;
        // One that only a choice leads to does not bring the code there by itself. When all do,
        // one of them has to keep it away.
        values.iter().all(is_away)
            && (values.iter().next().is_some() || values.chosen().any(|v| is_away(v) || differs(v)))
    }

    /// Does the condition lead to its branch in this world when nobody chooses anything?
    pub(super) fn leads_by_default(&mut self, condition: &Condition<'t>, world: World) -> bool {
        let Some(values) = self.outcome(condition, world) else {
            return false;
        };
        let leads = |v: &Val| self.leads(condition, v) == Truth::Yes;
        if values.iter().next().is_some() {
            values.iter().all(leads)
        } else {
            values.chosen().next().is_some() && values.chosen().all(leads)
        }
    }

    /// Does the condition lead to its branch whatever one of the settings read says
    /// (`mode != "strict" or mode != "full"`)? Such a setting switches nothing. One that keeps
    /// the code away when it is left alone does. Any other is tried with the literals of the
    /// evaluated code, the numbers next to them and the plain values a setting has.
    pub(super) fn leads_whatever(&mut self, condition: &Condition<'t>) -> bool {
        for world in WORLDS {
            let Some(values) = self.outcome(condition, world) else {
                return false;
            };
            if values.iter().any(|v| self.leads(condition, v) == Truth::No) {
                return false;
            }
        }
        let mut words = self.words.clone();
        for word in &self.words {
            if let Val::Int(n) = word {
                let near = [n.saturating_sub(1), *n, n.saturating_add(1)];
                words.extend(near.map(Val::Int));
                words.extend(near.map(|n| Val::Text(n.to_string())));
            }
        }
        let settings = self.settings.clone();
        let whatever = settings.iter().take(TRIED_SETTINGS).any(|s| {
            let key = normalize_name(&s.name);
            let mut seen = false;
            self.tried_values(s, &words).all(|v| {
                self.assumed = Some((key.clone(), v));
                let leads = WORLDS.iter().any(|w| self.leads_by_default(condition, *w));
                let away = WORLDS.iter().all(|w| self.keeps_away(condition, *w));
                self.assumed = None;
                seen |= leads;
                // A condition that is not known keeps nobody away; an option whose value is not
                // known was made something else.
                if self.is_value() { leads } else { !away }
            }) && seen
        });
        if whatever && self.words.len() >= TRIED_WORDS {
            // The literal that keeps the code away may be one of those left out.
            self.w.hit_bound();
        }
        whatever
    }

    /// Can one of the settings read make the option's value one of those asked about? Each is
    /// tried with the plain values a setting has and with the literals of the evaluated code. A
    /// value asked about counts for a setting that is only passed on when its name speaks of the
    /// option, the code writes that value or the option takes nothing but `yes_or_no`:
    /// `verify=ca_file or True` takes a path, and no switch. With `any`, every setting and value
    /// counts, for the question whether the code itself gives a setting such a value.
    pub(super) fn can_be_switched(
        &mut self,
        condition: &Condition<'t>,
        yes_or_no: bool,
        any: bool,
    ) -> bool {
        let asked = self.asked.unwrap_or_default();
        let words = self.words.clone();
        // A yes or no that the code makes of a chosen value can be either.
        let boolean = asked.iter().any(|a| matches!(a, Val::Bool(_)));
        let settings = self.settings.clone();
        settings
            .iter()
            .filter(|s| any || !s.fixed)
            .take(TRIED_SETTINGS)
            .any(|s| {
                self.tried_values(s, &words).any(|v| {
                    let shown = any || s.speaks || yes_or_no || words.contains(&v);
                    (shown || !asked.contains(&v))
                        && self.choice(condition, s, &v).iter().any(|values| {
                            let mut all = values.iter().chain(values.chosen());
                            all.any(|v| asked.contains(v) || (boolean && *v == Val::Either))
                        })
                })
            })
    }

    /// The settings that alone can keep the option's value from being one of those asked about,
    /// for a message: one of each name, where its default is the closest.
    pub(super) fn turned_on_by(&mut self, condition: &Condition<'t>) -> SettingNames {
        let test = condition.test.byte_range();
        let words = self.words.clone();
        let mut settings = self.settings.clone();
        settings.retain(|s| !s.fixed);
        settings.sort_by_key(|s| (test.contains(&s.at), s.at));
        let mut names: Vec<String> = Vec::new();
        settings.retain(|s| {
            let name = normalize_name(&s.name);
            let first = !names.contains(&name) && names.len() < TRIED_SETTINGS;
            names.push(name);
            first && {
                self.tried_values(s, &words).any(|v| {
                    self.choice(condition, s, &v).iter().any(|values| {
                        let mut all = values.iter().chain(values.chosen());
                        all.all(|v| self.leads(condition, v) == Truth::No)
                    })
                })
            }
        });
        settings.sort_by_key(|s| (!s.speaks, s.at));
        SettingNames::of(&settings)
    }

    /// The values a setting is tried with: the literals of the evaluated code, then the plain
    /// ones. An environment variable is a text.
    fn tried_values(
        &self,
        setting: &Setting<'t>,
        words: &[Val],
    ) -> impl Iterator<Item = Val> + use<> {
        let mut tried = words.to_vec();
        tried.extend([
            Val::Bool(false),
            Val::Bool(true),
            Val::Null,
            Val::Int(0),
            Val::Int(1),
        ]);
        tried.extend(["0", "1", "false", "true", ""].map(|s| Val::Text(s.to_string())));
        let text = setting.text;
        tried
            .into_iter()
            .filter(move |v| !text || matches!(v, Val::Text(_)))
    }

    /// What the option's value comes to when the setting has this value, in each of the worlds.
    fn choice(
        &mut self,
        condition: &Condition<'t>,
        setting: &Setting<'t>,
        value: &Val,
    ) -> Vec<Vals> {
        self.assumed = Some((normalize_name(&setting.name), value.clone()));
        let values = WORLDS
            .into_iter()
            .filter_map(|world| self.outcome(condition, world))
            .collect();
        self.assumed = None;
        values
    }

    /// The settings that decide the condition, for a message: the first that keeps the code away
    /// from the branch on its own in these worlds, one whose name speaks of the option before
    /// any other. When none of the first few does, all of them together do: the ones a message
    /// names, and how many there are.
    pub(super) fn deciding(&mut self, condition: &Condition<'t>, worlds: &[World]) -> SettingNames {
        let mut settings = self.settings.clone();
        let test = condition.test.byte_range();
        settings.sort_by_key(|s| (!s.speaks, !test.contains(&s.at), s.at));
        settings.dedup_by_key(|s| s.at);
        for s in settings.iter().take(TRIED_SETTINGS) {
            self.only = Some(s.at);
            let away = worlds.iter().all(|w| self.keeps_away(condition, *w));
            self.only = None;
            if away {
                return SettingNames::of(std::slice::from_ref(s));
            }
        }
        SettingNames::of(&settings)
    }

    /// The values in the unit that make the condition lead to its branch when they reach one of
    /// the settings it reads: a constant or an insecure default written under the setting's
    /// name, or whatever a call passes for the parameter it is given through, unless that shows
    /// a value which does not. Values in the branch itself, and at the match, do not count, nor
    /// does one that the code gives only when somebody asks for it. For the value of an option
    /// only those count that show, and that are given to this very setting.
    pub(super) fn constants(
        &mut self,
        site: Node<'t>,
        condition: &Condition<'t>,
    ) -> Vec<(Range<usize>, Shown)> {
        let mut out: Vec<(Range<usize>, Shown)> = Vec::new();
        let py = self.w.py();
        for setting in self.settings.clone() {
            let key = normalize_name(&setting.name);
            let mut given = self.written_for(&setting, &key);
            given.extend(self.passed_for(&setting));
            for Passed { mut value, at } in given {
                let ignored = |outer: &Range<usize>| outer.start <= at.start && at.end <= outer.end;
                let known = (at.clone(), Shown::Value);
                if out.contains(&known) || ignored(&condition.branch) || ignored(&site.byte_range())
                {
                    continue;
                }
                let shown = Shown::of(&value);
                if self.is_value() {
                    if value == Val::Unknown {
                        continue;
                    }
                    if setting.text {
                        value = as_text(&value, py);
                    }
                }
                if self.leads_to_branch(condition, &key, value) {
                    out.push((at, shown));
                }
            }
        }
        out.sort_by_key(|(r, shown)| (r.start, r.end, *shown));
        out.dedup_by(|b, a| a.0 == b.0);
        out
    }

    /// What the unit gives a setting by its name when nobody sets anything.
    fn written_for(&mut self, setting: &Setting<'t>, key: &str) -> Vec<Passed> {
        let mut written: Vec<(Node<'t>, bool)> = Vec::new();
        if self.is_value() {
            let mut given = self.stored_in_object(setting);
            given.extend(self.defined_in_settings(setting));
            written.extend(given.into_iter().map(|v| (v, true)));
        } else {
            for node in self.values_written_under(key) {
                let read = self.is_definition(node);
                written.push((node, read));
            }
        }
        let of_environment = self.settings_class_of(setting).is_some();
        let mut out = Vec::new();
        for (node, read) in written {
            let mut values = self.default_values(node, read);
            // `relay.tls_mode = request.form["mode"]`: decided for everybody who uses the object.
            if of_environment && values.is_empty() && self.is_request_data(node, 0) {
                values.push(Val::Unknown);
            }
            if values.is_empty() || !self.given_by_default(node) {
                continue;
            }
            out.extend(values.into_iter().map(|value| Passed {
                value,
                at: node.byte_range(),
            }));
        }
        if !self.is_value() {
            out.extend(self.given_by_properties(key));
        }
        out
    }

    /// Does a value that another file gives one of the settings the condition reads make it lead
    /// to its branch, and does that value show? Also yes (and the question bounded) when not all
    /// of them were read. A value that only the name ties to the setting is told apart.
    pub(super) fn switched_elsewhere(
        &mut self,
        condition: &Condition<'t>,
        others: OtherFiles<'_>,
    ) -> Elsewhere {
        let mut found = Elsewhere::default();
        if others.answers.is_empty() {
            return found;
        }
        for setting in self.settings.clone() {
            let key = normalize_name(&setting.name);
            for question in self.questions_about(&setting, condition, others) {
                for answer in others.answers.iter().filter(|a| a.question == question) {
                    let Some(value) = answer.value.val() else {
                        self.w.hit_bound();
                        found.tied = Some(Shown::Origin);
                        return found;
                    };
                    let shown = Shown::of(&value);
                    // A value that does not show, and a setting that only shares its name with
                    // an environment variable, say nothing about an option.
                    if self.is_value()
                        && (value == Val::Unknown
                            || (setting.text && !matches!(value, Val::Text(_))))
                    {
                        continue;
                    }
                    // The more a value shows, the more there is to say about it.
                    let known = match answer.tied {
                        true => found.tied.is_some_and(|s| s <= shown),
                        false => found.named.as_ref().is_some_and(|n| n.shown <= shown),
                    };
                    if known || !self.leads_to_branch(condition, &key, value) {
                        continue;
                    }
                    if !answer.tied {
                        found.named = Some(NamedElsewhere {
                            shown,
                            place: answer.place.clone(),
                        });
                        continue;
                    }
                    found.tied = Some(shown);
                    if shown == Shown::Value {
                        return found;
                    }
                }
            }
        }
        found
    }

    /// Does the condition lead to its branch, in one of the worlds at least, when the setting
    /// `key` has this value?
    fn leads_to_branch(&mut self, condition: &Condition<'t>, key: &str, value: Val) -> bool {
        self.assumed = Some((key.to_string(), value));
        let away = WORLDS.iter().all(|w| self.keeps_away(condition, *w));
        self.assumed = None;
        !away
    }

    /// What a value is worth when nobody sets anything: a literal, or with `read` a default such
    /// as `getenv("VERIFY", "0") == "1"`. What does not show, and what somebody has to choose, is
    /// left out.
    pub(super) fn default_values(&mut self, node: Node<'t>, read: bool) -> Vec<Val> {
        if let Some(v) = self.literal(node) {
            return vec![v];
        }
        if !read {
            return Vec::new();
        }
        let values = self.untouched(|e| e.value(node, true, 0));
        values
            .iter()
            .filter(|v| !v.is_chosen() && **v != Val::Unknown)
            .cloned()
            .collect()
    }

    /// Work something out as it is when nobody sets anything, with every value read from the
    /// configuration counting as a setting.
    fn untouched(&mut self, f: impl FnOnce(&mut Self) -> Vals) -> Vals {
        self.world = World::Unset;
        self.configured(f)
    }

    /// Does the expression come to one of these values whenever nobody sets anything?
    pub(super) fn is_by_default(&mut self, node: Node<'t>, values: &[Val]) -> bool {
        let got = self.untouched(|e| e.value(node, true, 0));
        !got.is_cut() && got.iter().next().is_some() && got.iter().all(|v| values.contains(v))
    }

    /// May the code give this value when nobody asks for it, in one of the worlds at least?
    /// `if (argv.lab) connect({ insecure: true });` passes on what somebody chose.
    pub(super) fn given_by_default(&mut self, value: Node<'t>) -> bool {
        [World::Unset, World::Production].into_iter().any(|world| {
            self.world = world;
            !matches!(self.assignment_runs(value, 0), Truth::No | Truth::Chosen)
        })
    }

    /// Is this the value a key, a keyword argument, a member, a field of a class body or a
    /// variable of the module is given? What a local variable holds is followed where it is
    /// read, and so is what the methods of an object do to its own fields; only what the
    /// constructor gives them is a definition.
    pub(super) fn is_definition(&mut self, value: Node<'t>) -> bool {
        let (value, Some(parent)) = self.position_of(value) else {
            return false;
        };
        let target = match parent.kind() {
            "pair" | "keyword_argument" | "field_definition" | "public_field_definition" => {
                return true;
            }
            "assignment" | "assignment_expression" => parent.child_by_field_name("left"),
            "variable_declarator" => parent.child_by_field_name("name"),
            _ => None,
        };
        let Some(target) = target else {
            return false;
        };
        match target.kind() {
            "identifier" => matches!(function_around(self.w, value), Some(None)),
            "attribute" | "member_expression" | "subscript" | "subscript_expression" => {
                !self.is_own_member(target)
                    || function_around(self.w, value)
                        .flatten()
                        .is_some_and(|f| self.is_constructor(f))
            }
            _ => false,
        }
    }

    /// Is this a member of the object a method belongs to (`this.verify`, `self.verify`)?
    pub(super) fn is_own_member(&self, member: Node<'t>) -> bool {
        member
            .child_by_field_name("object")
            .is_some_and(|o| self.is_own_object(o))
    }

    /// Is this the object a method belongs to?
    pub(super) fn is_own_object(&self, node: Node<'t>) -> bool {
        is_own_object(self.w, node)
    }

    pub(super) fn is_constructor(&self, function: Node<'t>) -> bool {
        function
            .child_by_field_name("name")
            .is_some_and(|n| matches!(text(n, self.w.src()).as_ref(), "constructor" | "__init__"))
    }

    /// The outermost node with the range of `value`, and its parent: the smallest node of a
    /// value position may sit inside it.
    pub(super) fn position_of(&self, value: Node<'t>) -> (Node<'t>, Option<Node<'t>>) {
        let mut value = value;
        let mut parent = self.w.parent(value);
        while let Some(p) = parent
            && p.byte_range() == value.byte_range()
        {
            value = p;
            parent = self.w.parent(p);
        }
        (value, parent)
    }

    /// The value nodes written under a name anywhere in the unit: assignments, keys, keyword
    /// arguments, defaults, and the second argument of a setter call
    /// (`environ.setdefault("NAME", "1")`).
    pub(super) fn values_written_under(&mut self, key: &str) -> Vec<Node<'t>> {
        let unit = self.w.unit();
        let root = unit.parsed.root();
        let slots = unit.slots_named(key);
        let calls = unit.calls_naming(key);
        if slots.len() + calls.len() > MAX_NAMED_VALUES || !self.w.spend(slots.len() + calls.len())
        {
            self.w.hit_bound();
            return Vec::new();
        }
        let mut out: Vec<Node<'t>> = slots
            .iter()
            .filter_map(|r| root.named_descendant_for_byte_range(r.start, r.end))
            .collect();
        for call in calls {
            let setter = self
                .callee_name(*call)
                .is_some_and(|n| self.c.setters.is_match(&n));
            // The value stands after the name: `set("name", 1)`, `setattr(o, "name", 1)`.
            let named = (0..2).find(|i| {
                matches!(syntax::arg_at(*call, *i), ArgFound::Found(a)
                    if string_literal(a, self.w.src(), self.w.lang())
                        .is_some_and(|s| normalize_name(&s.value) == key))
            });
            if setter
                && let Some(i) = named
                && let ArgFound::Found(value) = syntax::arg_at(*call, i + 1)
            {
                out.push(value);
            }
        }
        out
    }

    /// Is the setting a field of the object a method belongs to?
    pub(super) fn is_own_field(&self, setting: &Setting<'t>) -> bool {
        setting.object.is_some_and(|o| self.is_own_object(o))
    }

    // -----------------------------------------------------------------------------------------
    // Settings

    /// A setting was read. The value it has when nobody set it is `absent`; unknown when it does
    /// not count.
    fn setting(
        &mut self,
        name: &str,
        at: Node<'t>,
        speaks: bool,
        absent: Vals,
        parameter: Option<&Parameter<'t>>,
    ) -> Vals {
        let key = normalize_name(name);
        let own = self.speaks(&key);
        let speaks = speaks || own;
        let development = self.c.development_flags.is_match(&key);
        let production = self.c.production_flags.is_match(&key);
        let enough = match parameter {
            Some(_) => Counting::Any,
            None => Counting::Configured,
        };
        if !(speaks || development || production || self.counting >= enough)
            || self.only.is_some_and(|p| p != at.start_byte())
        {
            return Vals::unknown();
        }
        self.record(name, at, speaks, parameter);
        if let Some((k, v)) = &self.assumed
            && *k == key
        {
            // JavaScript gives a parameter its default when `undefined` is passed for it.
            return match v {
                Val::Undefined if parameter.is_some() => absent,
                _ => Vals::one(v.clone()),
            };
        }
        match self.world {
            World::Production if production => Vals::one(Val::Bool(true)),
            World::Production if development && !own => Vals::one(Val::Bool(false)),
            // Left alone, nothing says that this is production.
            World::Unset if production => absent.map(|v| {
                if v.is_chosen() {
                    Val::Bool(false)
                } else {
                    v.clone()
                }
            }),
            _ => absent,
        }
    }

    fn record(
        &mut self,
        name: &str,
        at: Node<'t>,
        speaks: bool,
        parameter: Option<&Parameter<'t>>,
    ) {
        let start = at.start_byte();
        self.reads += 1;
        if !self
            .settings
            .iter()
            .any(|s| s.at == start && s.name == name)
        {
            self.settings.push(Setting {
                name: name.to_string(),
                at: start,
                speaks,
                parameter: parameter.cloned(),
                object: None,
                fixed: false,
                text: false,
            });
        }
    }

    /// Note more about the settings read at a place.
    fn mark(&mut self, at: Node<'t>, note: impl Fn(&mut Setting<'t>)) {
        let start = at.start_byte();
        self.settings
            .iter_mut()
            .filter(|s| s.at == start)
            .for_each(note);
    }

    /// The default of the setting read at `at`, worked out by `default`: every setting it reads
    /// in turn counts. None when only another setting counts in this pass.
    fn default_of(
        &mut self,
        at: Node<'t>,
        default: impl FnOnce(&mut Self) -> Vals,
    ) -> Option<Vals> {
        if self.only.is_some_and(|p| p != at.start_byte()) {
            return None;
        }
        let only = self.only.take();
        let values = default(self);
        self.only = only;
        Some(values)
    }

    /// What reading an attribute or item nobody set gives: `undefined` in JavaScript; in Python
    /// it fails, so somebody set it.
    fn unset_member(&self) -> Vals {
        Vals::one(if self.w.py() {
            Val::Chosen
        } else {
            Val::Undefined
        })
    }

    /// The same for a member of `object`. An option's value that is off because `undefined` is
    /// false is off by default only when a caller may leave the member out of the options it
    /// passes: a record, or a configuration object of another module, holds what somebody wrote
    /// there.
    fn unset_member_of(&mut self, object: Node<'t>, nothing: Val) -> Vals {
        if self.is_value() {
            let optional = self.passed_in(object, 0).is_some_and(|(name, p)| {
                p.node.kind() == "dictionary_splat_pattern" || self.is_settings_object(name)
            });
            if !optional {
                return Vals::one(Val::Chosen);
            }
        }
        Vals::one(nothing)
    }

    /// The parameter an object comes from, and the name it has there: the parameter itself, a
    /// part of it, a variable or a field of the own object that holds it.
    fn passed_in(&mut self, object: Node<'t>, hops: usize) -> Option<(Node<'t>, Parameter<'t>)> {
        if hops > MAX_ORIGIN_HOPS || !self.w.spend(1) {
            self.w.hit_bound();
            return None;
        }
        let node = unwrap_expr(object);
        let child = |name: &str| node.child_by_field_name(name);
        match node.kind() {
            "identifier" => {
                bindings_of(self.w, node)?
                    .sites
                    .into_iter()
                    .find_map(|s| match s.bound {
                        Bound::Parameter(p) => Some((node, p)),
                        Bound::Value(v) => self.passed_in(v, hops + 1),
                        Bound::Field { object, .. } => self.passed_in(object, hops + 1),
                        Bound::Opaque => Some((node, self.other_keywords(s.at)?)),
                        _ => None,
                    })
            }
            "member_expression" | "attribute" | "subscript" | "subscript_expression" => {
                if self.is_own_member(node) {
                    let name = name_of(node, self.w.src(), self.w.lang())?;
                    let given = self.assignments_to(&name);
                    return given.into_iter().find_map(|(value, target)| {
                        self.is_own_member(target)
                            .then(|| self.passed_in(value, hops + 1))
                            .flatten()
                    });
                }
                self.passed_in(child("object").or_else(|| child("value"))?, hops + 1)
            }
            // `options || {}`, `{ ...defaults, ...options }`.
            "binary_expression" | "boolean_operator" => ["left", "right"]
                .into_iter()
                .filter_map(child)
                .find_map(|side| self.passed_in(side, hops + 1)),
            "object" | "dictionary" => named_children(node)
                .into_iter()
                .filter(|n| matches!(n.kind(), "spread_element" | "dictionary_splat"))
                .filter_map(|n| n.named_child(0))
                .find_map(|n| self.passed_in(n, hops + 1)),
            _ => None,
        }
    }

    /// Python's `**options`, when that is what binds the name at `at`: a parameter that holds
    /// every other keyword a caller passes.
    fn other_keywords(&self, at: usize) -> Option<Parameter<'t>> {
        let root = self.w.unit().parsed.root();
        let name = root.named_descendant_for_byte_range(at, at + 1)?;
        let node = self.w.parent(name)?;
        let list = self.w.parent(node)?;
        (node.kind() == "dictionary_splat_pattern" && list.kind() == "parameters").then_some(())?;
        Some(Parameter {
            function: self.w.parent(list)?,
            node,
            default: None,
            field: true,
        })
    }

    /// Does this expression declare a setting rather than give an option its value
    /// (`{ rejectUnauthorized: schema.boolean().default(true) }`)?
    pub(super) fn declares_setting(&self, node: Node<'t>) -> bool {
        matches!(node.kind(), "call" | "call_expression")
            && self
                .callee_name(node)
                .is_some_and(|n| self.c.defaults.is_match(&n))
    }

    /// Does the unit declare a command-line option of this (normalised) name?
    fn is_declared(&mut self, key: &str) -> bool {
        let calls = self.w.unit().calls_naming(key);
        self.w.spend(calls.len())
            && calls.iter().any(|call| {
                self.callee_name(*call)
                    .is_some_and(|n| self.c.declarations.is_match(&n))
            })
    }

    /// The option of the command line declared under this name, if one is: its default.
    fn declared_option(&mut self, key: &str, depth: usize) -> Option<Vals> {
        let calls = self.w.unit().calls_naming(key).to_vec();
        if !self.w.spend(calls.len()) {
            return Some(Vals::unknown());
        }
        let mut out = Vals::default();
        for call in calls {
            if !self
                .callee_name(call)
                .is_some_and(|n| self.c.declarations.is_match(&n))
            {
                continue;
            }
            out.extend(self.option_default(call, key, depth));
        }
        (!out.is_empty()).then_some(out)
    }

    /// The value of the option a declaration such as `add_argument("--timeout", default=5)`
    /// declares, when the command line does not give it.
    fn option_default(&mut self, call: Node<'t>, key: &str, depth: usize) -> Vals {
        let (src, lang) = (self.w.src(), self.w.lang());
        let named = |name: &str| syntax::arg_named(call, &[name.to_string()], src, lang);
        if let ArgFound::Found(v) = named("default") {
            return self.value(v, true, depth + 1);
        }
        for flag in &self.c.flags {
            if let ArgFound::Found(v) = named(&flag.argument)
                && literal(v, src, lang).as_ref() == Some(&flag.value)
            {
                return Vals::one(Val::Bool(flag.absent));
            }
        }
        if self.w.py() {
            return Vals::one(Val::Null);
        }
        // `.option("--no-verify")` declares `verify`, on unless the flag is given.
        let negated = named_children(call.child_by_field_name("arguments").unwrap_or(call))
            .iter()
            .filter_map(|a| string_literal(*a, src, lang))
            .any(|s| {
                s.value
                    .split([',', ' ', '|'])
                    .filter_map(|p| p.strip_prefix("--no-"))
                    .any(|p| normalize_name(p) == key)
            });
        if negated {
            return Vals::one(Val::Bool(true));
        }
        // The third argument of `.option("--mode <name>", "text", "fast")` is its default.
        match syntax::arg_at(call, 2) {
            ArgFound::Found(v) => self.value(v, true, depth + 1),
            _ => Vals::one(Val::Undefined),
        }
    }

    // -----------------------------------------------------------------------------------------
    // Expressions

    pub(super) fn literal(&self, node: Node<'t>) -> Option<Val> {
        let node = unwrap_expr(node);
        Some(match literal(node, self.w.src(), self.w.lang())? {
            Lit::Null if self.w.py() || node.kind() == "null" => Val::Null,
            Lit::Null => Val::Undefined,
            other => Val::from(other),
        })
    }

    fn note_word(&mut self, v: &Val) {
        if self.words.len() < TRIED_WORDS && !self.words.contains(v) {
            self.words.push(v.clone());
        }
    }

    /// The values an expression may have. `speaks`: it is given to something whose name speaks
    /// of the option, so every setting it reads counts.
    fn value(&mut self, node: Node<'t>, speaks: bool, depth: usize) -> Vals {
        if depth > MAX_EVALUATION_DEPTH {
            self.w.hit_bound();
            return Vals::unknown();
        }
        if !self.w.spend(1) {
            return Vals::unknown();
        }
        let node = unwrap_expr(node);
        if let Some(v) = self.literal(node) {
            self.note_word(&v);
            return Vals::one(v);
        }
        let child = |name: &str| node.child_by_field_name(name);
        let depth = depth + 1;
        match node.kind() {
            "identifier" | "shorthand_property_identifier" => self.name(node, speaks, depth),
            "member_expression" | "attribute" | "subscript" | "subscript_expression" => {
                self.member(node, speaks, depth)
            }
            "call" | "call_expression" => self.call(node, speaks, depth),
            "not_operator" => match child("argument") {
                Some(a) => self.value(a, speaks, depth).map(|v| v.truth().not().val()),
                None => Vals::unknown(),
            },
            "unary_expression" => {
                let (Some(op), Some(argument)) = (child("operator"), child("argument")) else {
                    return Vals::unknown();
                };
                let values = self.value(argument, speaks, depth);
                match op.kind() {
                    "!" => values.map(|v| v.truth().not().val()),
                    "typeof" => values.map(type_name),
                    "+" => values.map(number),
                    _ => Vals::unknown(),
                }
            }
            "binary_expression" | "boolean_operator" => {
                let (Some(l), Some(op), Some(r)) =
                    (child("left"), child("operator"), child("right"))
                else {
                    return Vals::unknown();
                };
                match op.kind() {
                    "&&" | "and" => {
                        let l = self.value(l, speaks, depth);
                        l.combine(&self.value(r, speaks, depth), and)
                    }
                    "||" | "or" => {
                        let l = self.value(l, speaks, depth);
                        l.either(&self.value(r, speaks, depth), or)
                    }
                    "??" => {
                        let l = self.value(l, speaks, depth);
                        l.either(&self.value(r, speaks, depth), unless_nothing)
                    }
                    op => self.compare(l, op, r, speaks, depth),
                }
            }
            "comparison_operator" => {
                let operands = named_children(node);
                let mut cursor = node.walk();
                let operator: Vec<String> = node
                    .children_by_field_name("operators", &mut cursor)
                    .map(|o| {
                        text(o, self.w.src())
                            .split_whitespace()
                            .collect::<Vec<_>>()
                            .join(" ")
                    })
                    .collect();
                match (operands.as_slice(), operator.join(" ").as_str()) {
                    ([l, r], op) => self.compare(*l, op, *r, speaks, depth),
                    _ => Vals::unknown(),
                }
            }
            "ternary_expression" => match (
                child("condition"),
                child("consequence"),
                child("alternative"),
            ) {
                (Some(c), Some(a), Some(b)) => self.either(c, a, b, speaks, depth),
                _ => Vals::unknown(),
            },
            "conditional_expression" => match named_children(node).as_slice() {
                [a, c, b] => self.either(*c, *a, *b, speaks, depth),
                _ => Vals::unknown(),
            },
            "assignment_expression" => match child("right") {
                Some(v) => self.value(v, speaks, depth),
                None => Vals::unknown(),
            },
            "named_expression" => match child("value") {
                Some(v) => self.value(v, speaks, depth),
                None => Vals::unknown(),
            },
            _ => Vals::unknown(),
        }
    }

    /// `test ? a : b`.
    fn either(
        &mut self,
        test: Node<'t>,
        a: Node<'t>,
        b: Node<'t>,
        speaks: bool,
        depth: usize,
    ) -> Vals {
        let test = self.testing(|e| e.value(test, speaks, depth));
        let (a, b) = (self.value(a, speaks, depth), self.value(b, speaks, depth));
        let both = || {
            let mut both = a.clone();
            both.extend(b.clone());
            both
        };
        test.then(|t| match t.truth() {
            Truth::Yes => a.clone(),
            Truth::No => b.clone(),
            Truth::Chosen => both().when_chosen(),
            Truth::Unknown => both(),
        })
    }

    // -----------------------------------------------------------------------------------------
    // Comparisons

    /// Read a part of a test.
    fn testing<T>(&mut self, f: impl FnOnce(&mut Self) -> T) -> T {
        let tested = std::mem::replace(&mut self.tested, true);
        let out = f(self);
        self.tested = tested;
        out
    }

    fn compare(&mut self, l: Node<'t>, op: &str, r: Node<'t>, speaks: bool, depth: usize) -> Vals {
        self.testing(|e| e.comparison(l, op, r, speaks, depth))
    }

    fn comparison(
        &mut self,
        l: Node<'t>,
        op: &str,
        r: Node<'t>,
        speaks: bool,
        depth: usize,
    ) -> Vals {
        let py = self.w.py();
        let how = match op {
            "==" | "!=" if !py => Equality::Loose,
            "===" | "!==" => Equality::Strict,
            _ => Equality::Python,
        };
        let flip = |t: Truth, negated: bool| if negated { t.not() } else { t };
        match op {
            "==" | "===" | "!=" | "!==" | "is" | "is not" => {
                let negated = matches!(op, "!=" | "!==" | "is not");
                for (subject, other) in [(l, r), (r, l)] {
                    let Some(Val::Text(word)) = self.constant(other) else {
                        continue;
                    };
                    let found = self
                        .names_environment(subject, std::slice::from_ref(&word), depth)
                        .or_else(|| self.gives_up_by_mode(subject, &word, depth));
                    if let Some(t) = found {
                        return t.map(|v| flip(v.truth(), negated).val());
                    }
                }
                let l = self.value(l, speaks, depth);
                l.combine(&self.value(r, speaks, depth), |a, b| {
                    flip(equal(a, b, how), negated).val()
                })
            }
            "in" | "not in" => {
                let found = match self.constant(l) {
                    // `"NAME" in os.environ`, `"insecure" in options`.
                    Some(Val::Text(name)) if self.may_hold_settings(r) => {
                        self.present(&name, r, l, speaks)
                    }
                    _ if py => self.contained(l, r, speaks, depth),
                    _ => Vals::unknown(),
                };
                found.map(|v| flip(v.truth(), op == "not in").val())
            }
            "<" | "<=" | ">" | ">=" => {
                let l = self.value(l, speaks, depth);
                l.combine(&self.value(r, speaks, depth), |a, b| {
                    ordered(a, op, b).val()
                })
            }
            _ => Vals::unknown(),
        }
    }

    /// Can this expression be an object that holds settings: a name or member, but no list or
    /// text this unit shows?
    fn may_hold_settings(&mut self, node: Node<'t>) -> bool {
        let node = unwrap_expr(node);
        matches!(
            node.kind(),
            "identifier" | "attribute" | "member_expression"
        ) && !self.is_argument_list(node)
            && module_constant(self.w, node).is_none()
    }

    /// Is the setting `name` there at all? Not when nobody set it.
    fn present(&mut self, name: &str, object: Node<'t>, at: Node<'t>, speaks: bool) -> Vals {
        let object = unwrap_expr(object);
        let key = normalize_name(name);
        let holds_settings = self.speaks(&key) || self.is_settings_object(object);
        if !self.is_environment(object) && (!holds_settings || self.is_no_setting(object, &key)) {
            return Vals::unknown();
        }
        let absent = Vals::one(Val::Bool(false));
        let assumed = self.assumed_name(name).is_some();
        let v = self.setting(name, at, speaks, absent, None);
        // A value written under the name puts it there, whatever the value is.
        if assumed {
            Vals::one(Val::Bool(true))
        } else {
            v
        }
    }

    /// Does the member `key` of `object` count as a setting: by its own name, or as a member of
    /// a settings object when every configuration value counts or it is given to something that
    /// speaks of the option?
    fn counts(&mut self, key: &str, object: Node<'t>, speaks: bool) -> bool {
        let key = normalize_name(key);
        self.names_setting(&key)
            || ((speaks || self.counting >= Counting::Configured)
                && (self.is_settings_object(object) || self.is_declared_option_of(object, &key)))
    }

    /// Is the member `key` of `object` nothing that whoever runs the program sets: part of what
    /// somebody outside sent, or something that the other side of a connection showed?
    fn is_no_setting(&mut self, object: Node<'t>, key: &str) -> bool {
        self.is_fact(object, key)
            || (!self.is_declared_option_of(object, key) && self.is_request_data(object, 0))
    }

    /// Does the (normalised) name say by itself that it is a setting: it speaks of the option,
    /// or is the flag of an environment?
    fn names_setting(&self, key: &str) -> bool {
        self.speaks(key) || self.names_flag(key)
    }

    /// Is this the (normalised) name of a flag that says which environment the code runs in?
    pub(super) fn names_flag(&self, key: &str) -> bool {
        self.c.development_flags.is_match(key) || self.c.production_flags.is_match(key)
    }

    /// The literal an expression is, directly or through a module constant.
    fn constant(&mut self, node: Node<'t>) -> Option<Val> {
        let value = self.literal(node).or_else(|| {
            let constant = module_constant(self.w, node)?;
            self.literal(constant)
        })?;
        self.note_word(&value);
        Some(value)
    }

    /// Is `item` one of the elements of `list`, a list literal or a module constant holding
    /// one? A flag looked for in the command line's arguments is a setting of its own.
    fn contained(&mut self, item: Node<'t>, list: Node<'t>, speaks: bool, depth: usize) -> Vals {
        if self.is_argument_list(list) {
            return match self.constant(item) {
                Some(Val::Text(flag)) if flag.starts_with('-') => {
                    let name = flag.trim_start_matches('-').to_string();
                    self.setting(&name, item, speaks, Vals::one(Val::Bool(false)), None)
                }
                _ => Vals::unknown(),
            };
        }
        let elements = syntax::list_elements(list).or_else(|| {
            let constant = module_constant(self.w, list)?;
            syntax::list_elements(constant)
        });
        let Some(elements) = elements else {
            return Vals::unknown();
        };
        let mut values = Vec::with_capacity(elements.len());
        for e in elements {
            match self.literal(e) {
                Some(v) => {
                    self.note_word(&v);
                    values.push(v);
                }
                None => return Vals::unknown(),
            }
        }
        let words: Vec<String> = values
            .iter()
            .filter_map(|v| match v {
                Val::Text(s) => Some(s.clone()),
                _ => None,
            })
            .collect();
        if words.len() == values.len()
            && let Some(t) = self.names_environment(item, &words, depth)
        {
            return t;
        }
        let how = if self.w.py() {
            Equality::Python
        } else {
            Equality::Strict
        };
        self.value(item, speaks, depth).map(|v| {
            let mut found = Truth::No;
            for e in &values {
                match equal(v, e, how) {
                    Truth::Yes => return Val::Bool(true),
                    Truth::No => {}
                    other => found = other,
                }
            }
            found.val()
        })
    }

    /// Is the expression equal to one of `words`, when it says which environment, host or scheme
    /// the code runs with and the words are development values (or production values)? None when
    /// this is no such comparison.
    ///
    /// Compared with a development value, such an expression is taken not to be one unless its
    /// visible default is. Compared with a production value, it is one in a production
    /// deployment and what its default says otherwise.
    fn names_environment(
        &mut self,
        node: Node<'t>,
        words: &[String],
        depth: usize,
    ) -> Option<Vals> {
        let development = words.iter().any(|s| self.c.development_values.is_match(s));
        let production = words.iter().any(|s| self.c.production_values.is_match(s));
        if development == production {
            return None;
        }
        let (name, at) = self.subject(node)?;
        // What a function handed to a call gets may well be the environment
        // (`defineConfig(({ mode }) => ...)`).
        if self.is_from_outside(at, 0, false) {
            return None;
        }
        let named = self.c.environment_names.is_match(&normalize_name(&name));
        let (values, configured) = self.behind_name(node, depth);
        // Text that is neither named like an environment nor read from the configuration.
        if !named && !configured {
            return None;
        }
        if self.only.is_some_and(|p| p != at.start_byte()) {
            return Some(Vals::unknown());
        }
        self.record(&name, at, false, None);
        if self.world == World::Production {
            return Some(Vals::one(Val::Bool(production)));
        }
        Some(values.map(|v| match v {
            Val::Text(s) => Val::Bool(words.contains(s)),
            // Nobody set it, or what it is does not show.
            _ => Val::Bool(false),
        }))
    }

    /// The values of an expression that a condition compares under one name, and whether any of
    /// them is read from the configuration. What the expression reads stands behind that name, so
    /// it is not recorded.
    fn behind_name(&mut self, node: Node<'t>, depth: usize) -> (Vals, bool) {
        let (reads, recorded) = (self.reads, self.settings.clone());
        let only = self.only.take();
        let visible = std::mem::replace(&mut self.visible, true);
        let values = self.configured(|e| e.value(node, false, depth));
        (self.only, self.visible) = (only, visible);
        self.settings = recorded;
        (values, self.reads != reads)
    }

    /// Run `f` with every value read from the configuration counting as a setting.
    fn configured<T>(&mut self, f: impl FnOnce(&mut Self) -> T) -> T {
        let counting = self.counting;
        self.counting = counting.max(Counting::Configured);
        let out = f(self);
        self.counting = counting;
        out
    }

    /// The name of the value a comparison is about, and where it is read: through conversions
    /// and defaults (`getenv("ENV", "").lower()` is about `ENV`).
    fn subject(&mut self, node: Node<'t>) -> Option<(String, Node<'t>)> {
        let mut cur = unwrap_expr(node);
        for _ in 0..MAX_EVALUATION_DEPTH {
            let child = |name: &str| cur.child_by_field_name(name).map(unwrap_expr);
            match cur.kind() {
                "binary_expression" | "boolean_operator" => {
                    let op = child("operator")?.kind();
                    if !matches!(op, "||" | "??" | "or") {
                        return None;
                    }
                    cur = child("left")?;
                }
                "call" | "call_expression" => {
                    let callee = child("function")?;
                    if let Some(key) = self.key_argument(cur) {
                        return Some((key, cur));
                    }
                    let first = syntax::arg_at(cur, 0);
                    cur = match (callee.kind(), first) {
                        // A conversion: `x.lower()`, `String(x)`.
                        ("attribute" | "member_expression", ArgFound::Absent) => {
                            unwrap_expr(callee.child_by_field_name("object")?)
                        }
                        ("identifier", ArgFound::Found(a)) => unwrap_expr(a),
                        // `environment()`.
                        ("identifier", ArgFound::Absent) => {
                            let name = name_of(callee, self.w.src(), self.w.lang())?;
                            return Some((name, cur));
                        }
                        _ => return None,
                    };
                }
                "identifier"
                | "attribute"
                | "member_expression"
                | "subscript"
                | "subscript_expression" => {
                    // In a function that is being followed, a parameter is what its call passes.
                    if let Some(argument) = self.argument_behind(cur) {
                        cur = unwrap_expr(argument);
                        continue;
                    }
                    let name = name_of(cur, self.w.src(), self.w.lang())?;
                    return Some((name, cur));
                }
                _ => return None,
            }
        }
        self.w.hit_bound();
        None
    }

    // -----------------------------------------------------------------------------------------
    // Names

    fn name(&mut self, ident: Node<'t>, speaks: bool, depth: usize) -> Vals {
        let raw = text(ident, self.w.src()).into_owned();
        // Python's own constant, true unless the interpreter is told to optimise.
        if self.w.py() && raw == "__debug__" {
            return Vals::one(Val::Bool(true));
        }
        let key = normalize_name(&raw);
        let speaks = speaks || self.speaks(&key);
        let named = self.names_setting(&key);
        let Some(bindings) = bindings_of(self.w, ident) else {
            return Vals::unknown();
        };
        if bindings.sites.is_empty() {
            // Nothing in this file binds it: a global, given by the build or another script.
            // Only its name says that it is a setting.
            if !named {
                return Vals::unknown();
            }
            let absent = self.unset_member();
            return self.setting(&raw, ident, speaks, absent, None);
        }
        // `undefined` passed for a parameter with a default leaves it at the default.
        let defaulted = matches!(&self.assumed, Some((_, Val::Undefined)))
            && bindings
                .sites
                .iter()
                .any(|s| matches!(&s.bound, Bound::Parameter(p) if p.default.is_some()));
        if let Some(p) = self.assumed_name(&raw)
            && !defaulted
        {
            self.record(&raw, ident, speaks, None);
            return p;
        }
        let Some(position) = self.read_position(ident, bindings.home) else {
            return Vals::unknown();
        };
        // Parameters, imports and values taken out of an object start the variable; its plain
        // assignments then follow in order.
        let mut state = Vals::default();
        let mut given = Vec::new();
        for site in &bindings.sites {
            match &site.bound {
                Bound::Value(v) => given.push(Given {
                    at: site.at,
                    value: Some(*v),
                    function: site.function,
                }),
                Bound::Nothing => state.push(if self.w.py() {
                    Val::Unknown
                } else {
                    Val::Undefined
                }),
                Bound::Opaque => given.push(Given {
                    at: site.at,
                    value: None,
                    function: site.function,
                }),
                Bound::Import => {
                    // Another module sets it: a setting when that module holds settings.
                    let v = if named || self.imported_setting(&raw) {
                        self.setting(&raw, ident, speaks, Vals::one(Val::Chosen), None)
                    } else {
                        Vals::unknown()
                    };
                    state.extend(v);
                }
                Bound::Parameter(p) => {
                    let v = self.parameter(&raw, ident, p, speaks, depth);
                    state.extend(v);
                }
                Bound::Field {
                    object,
                    key,
                    default,
                } => {
                    let v = self.taken_field(*object, key, *default, site, speaks, depth);
                    state.extend(v);
                }
            }
        }
        self.settled(given, state, bindings.home, position, speaks, depth)
    }

    /// The position in the scope `home` up to which its assignments have run when `node` reads
    /// a variable of that scope: the read itself, or for a read inside a nested function the
    /// start of that function, which cannot run before it is defined. A JavaScript function
    /// declaration is hoisted, so none of them is known to have run.
    fn read_position(&mut self, node: Node<'t>, home: Option<usize>) -> Option<usize> {
        let mut position = node.start_byte();
        let mut scope = function_around(self.w, node)?;
        while let Some(function) = scope {
            if Some(function.id()) == home {
                break;
            }
            let hoisted = matches!(
                function.kind(),
                "function_declaration" | "generator_function_declaration"
            );
            position = if hoisted { 0 } else { function.start_byte() };
            scope = function_around(self.w, function)?;
        }
        Some(position)
    }

    /// Is the name imported from a module that holds settings, by the module's name
    /// (`from app.settings import REGION`, `import { region } from "./config"`)?
    fn imported_setting(&self, name: &str) -> bool {
        let Some(path) = self.import_path(name) else {
            return false;
        };
        let module = path.rsplit_once('.').map_or(path, |(m, _)| m);
        let last = module.rsplit(['/', '.']).next().unwrap_or(module);
        self.c.objects.is_match(&normalize_name(last))
    }

    /// The API path of an imported name: `import { region } from "./config"`, or
    /// `const { region } = require("./config")`.
    pub(super) fn import_path(&self, name: &str) -> Option<&str> {
        let index = self.w.unit().index();
        let path = index.imports.get(name).or_else(|| index.aliases.get(name));
        path.map(String::as_str)
    }

    /// The value assumed for a name, if it is the one assumed.
    fn assumed_name(&self, raw: &str) -> Option<Vals> {
        let (key, value) = self.assumed.as_ref()?;
        (*key == normalize_name(raw)).then(|| Vals::one(value.clone()))
    }

    /// `const { key = default } = object`.
    fn taken_field(
        &mut self,
        object: Node<'t>,
        key: &str,
        default: Option<Node<'t>>,
        site: &Site<'t>,
        speaks: bool,
        depth: usize,
    ) -> Vals {
        let at = self
            .w
            .unit()
            .parsed
            .root()
            .descendant_for_byte_range(site.at, site.at + 1)
            .unwrap_or(object);
        let values = self.member_of(object, key, at, speaks, depth);
        match default {
            Some(default) => {
                let default = self.value(default, speaks, depth);
                values.either(&default, unless_undefined)
            }
            None => values,
        }
    }

    fn parameter(
        &mut self,
        name: &str,
        at: Node<'t>,
        p: &Parameter<'t>,
        speaks: bool,
        depth: usize,
    ) -> Vals {
        if let Some(passed) = self.followed_parameter(p, speaks, depth) {
            return passed;
        }
        let key = normalize_name(name);
        if self.is_given_outside(name, p) {
            return Vals::unknown();
        }
        // An argument that every caller has to pass, and whose name says nothing about the
        // option, is what the function works with (`send(message, kind)`). It counts only where
        // it is passed on for something that does speak of it, or for the option itself.
        let passed_on = (speaks && !self.tested) || self.is_value();
        let ordinary = !passed_on && !self.names_setting(&key) && !may_be_left_out(p);
        if ordinary && !self.is_declared(&key) {
            return Vals::unknown();
        }
        let mut fixed = false;
        let absent = self.default_of(at, |e| {
            if let Some(d) = p.default {
                return e.value(d, speaks, depth);
            }
            if let Some(declared) = e.declared_option(&key, depth) {
                return declared;
            }
            let required = !p.field && p.node.kind() != "optional_parameter";
            fixed = required && !speaks;
            if required && e.is_value() {
                return Vals::one(Val::Chosen);
            }
            e.unset_member()
        });
        let values = match absent {
            // What an environment's name is compared with is decided by its default.
            Some(absent) if self.visible && p.default.is_some() && !speaks => absent,
            Some(absent) => self.setting(name, at, speaks, absent, Some(p)),
            None => Vals::unknown(),
        };
        if fixed {
            self.mark(at, |s| s.fixed = true);
        }
        values
    }

    /// What a variable holds at `position` in its scope `home`, from the assignments that give
    /// it a value.
    ///
    /// The assignments of the scope before the position run in order: one whose conditions hold
    /// replaces what was there, one whose conditions fail does nothing, and any other may have
    /// run or not. The later ones, and those of other functions, may have run at any time.
    fn settled(
        &mut self,
        given: Vec<Given<'t>>,
        initial: Vals,
        home: Option<usize>,
        position: usize,
        speaks: bool,
        depth: usize,
    ) -> Vals {
        let mut state = initial;
        let mut later = Vals::default();
        for g in given {
            if g.function == home && g.at < position {
                state = self.given(&g, state, true, speaks, depth);
            } else {
                later = self.given(&g, later, false, speaks, depth);
            }
        }
        state.extend(later);
        if state.is_empty() {
            return Vals::unknown();
        }
        state
    }

    /// `state` after the assignment `g`, which replaces it when it is known to run and
    /// `replaces`. One in the branch the condition leads to cannot decide the condition.
    fn given(
        &mut self,
        g: &Given<'t>,
        state: Vals,
        replaces: bool,
        speaks: bool,
        depth: usize,
    ) -> Vals {
        if self.branch.contains(&g.at) {
            return state;
        }
        let Some(value) = g.value else {
            return Vals::unknown();
        };
        let runs = self.assignment_runs(value, depth);
        let mut state = state;
        match runs {
            Truth::No => {}
            // It runs when somebody chooses so.
            Truth::Chosen => {
                let value = self.bound_value(value, speaks, depth);
                state.extend(value.when_chosen());
            }
            Truth::Yes if replaces => state = self.bound_value(value, speaks, depth),
            Truth::Yes | Truth::Unknown => {
                let value = self.bound_value(value, speaks, depth);
                state.extend(value);
            }
        }
        state
    }

    /// The value of an expression bound to a name, unknown when it is being evaluated already.
    fn bound_value(&mut self, value: Node<'t>, speaks: bool, depth: usize) -> Vals {
        if self.active.contains(&value.id()) {
            return Vals::unknown();
        }
        self.active.push(value.id());
        let out = self.value(value, speaks, depth);
        self.active.pop();
        out
    }

    /// Does the assignment of `value` run, by the conditions around it in its own function?
    /// Any value read from the configuration may decide that: what is assigned says what it is
    /// for.
    fn assignment_runs(&mut self, value: Node<'t>, depth: usize) -> Truth {
        let Some(function) = function_around(self.w, value) else {
            return Truth::Unknown;
        };
        let Some(conditions) = conditions_around(self.w, value, function) else {
            return Truth::Unknown;
        };
        let mut runs = Truth::Yes;
        for c in conditions {
            // A condition that reads the variable itself while it is being worked out.
            if self.active.contains(&c.test.id()) {
                return Truth::Unknown;
            }
            self.active.push(c.test.id());
            let values = self.configured(|e| e.value(c.test, false, depth));
            self.active.pop();
            let wanted = Truth::of(c.wanted);
            let by_default = |t: &[Truth]| values.iter().all(|v| t.contains(&v.truth()));
            let by_choice = |t: Truth| values.chosen().all(|v| v.truth() == t);
            let holds = values.iter().next().is_some() && by_default(&[wanted]);
            if values.is_empty() {
                runs = Truth::Unknown;
            } else if by_default(&[wanted.not()]) && by_choice(wanted.not()) {
                return Truth::No;
            } else if runs == Truth::Unknown || (holds && by_choice(wanted)) {
                // As it was.
            } else if by_default(&[wanted.not(), Truth::Chosen])
                || (by_default(&[wanted, Truth::Chosen]) && !holds)
            {
                runs = Truth::Chosen;
            } else {
                runs = Truth::Unknown;
            }
        }
        runs
    }

    // -----------------------------------------------------------------------------------------
    // Members

    /// The text of a name or path without white space; None when it is too long for one.
    fn compact_text(&self, node: Node<'t>) -> Option<String> {
        (node.byte_range().len() <= COMPARED_TEXT)
            .then(|| text(node, self.w.src()).split_whitespace().collect())
    }

    /// Is this the list of the command line's arguments (`process.argv`)?
    fn is_argument_list(&self, node: Node<'t>) -> bool {
        self.compact_text(node)
            .is_some_and(|t| self.c.arguments.contains(&t))
    }

    /// Is this object one that holds environment variables?
    pub(super) fn is_environment(&self, object: Node<'t>) -> bool {
        let object = unwrap_expr(object);
        if !matches!(
            object.kind(),
            "identifier" | "attribute" | "member_expression"
        ) {
            return false;
        }
        let Some(text) = self.compact_text(object) else {
            return false;
        };
        self.c
            .environment
            .iter()
            .any(|e| *e == text || self.w.unit().resolve(object).is_some_and(|r| r.path == *e))
    }

    /// `object.key`, `object["key"]`.
    fn member(&mut self, node: Node<'t>, speaks: bool, depth: usize) -> Vals {
        let object = node
            .child_by_field_name("object")
            .or_else(|| node.child_by_field_name("value"));
        let key = name_of(node, self.w.src(), self.w.lang());
        match (object, key) {
            (Some(object), Some(key)) => self.member_of(object, &key, node, speaks, depth),
            _ => Vals::unknown(),
        }
    }

    fn member_of(
        &mut self,
        object: Node<'t>,
        key: &str,
        at: Node<'t>,
        speaks: bool,
        depth: usize,
    ) -> Vals {
        let object = unwrap_expr(object);
        let normal = normalize_name(key);
        if self.is_environment(object) {
            let absent = self.unset_member();
            let values = self.setting(key, at, speaks, absent, None);
            self.mark(at, |s| {
                s.text = true;
                s.object = Some(object);
            });
            return values;
        }
        if self.is_no_setting(object, &normal) {
            return Vals::unknown();
        }
        // A member of a class or an enumeration is a constant somebody wrote, not a setting
        // nobody set.
        let named_type = object.kind() == "identifier"
            && text(object, self.w.src()).starts_with(|c: char| c.is_uppercase())
            && !self.is_settings_object(object);
        let renamed = !speaks
            && !self.speaks(&normal)
            && self.is_own_object(object)
            && self.is_read_by_another_name(object, &normal);
        if named_type || renamed || !self.counts(key, object, speaks) {
            // What an option's value is made from may be a constant kept in a field.
            return if self.visible || self.is_value() {
                self.visible_member(object, key, depth)
                    .unwrap_or_else(Vals::unknown)
            } else {
                Vals::unknown()
            };
        }
        let speaks = speaks || self.speaks(&normal);
        let mut fixed = false;
        let absent = self.default_of(at, |e| {
            if let Some(v) = e.visible_member(object, key, depth) {
                fixed = true;
                return v;
            }
            // A field that its own class gives no value: only what its name says counts.
            if !speaks && e.is_own_object(object) {
                return Vals::unknown();
            }
            e.unseen_member(object, key, depth)
        });
        let values = match absent {
            Some(absent) => self.setting(key, at, speaks, absent, None),
            None => Vals::unknown(),
        };
        self.mark(at, |s| {
            s.fixed |= fixed;
            s.object = Some(object);
        });
        values
    }

    /// Is this an object whose fields are settings, by its name? The object a method belongs to is
    /// one when its class takes its fields from the environment, and one called `args` when a
    /// parser of the command line made it.
    fn is_settings_object(&mut self, object: Node<'t>) -> bool {
        if self.is_own_object(object) {
            return self.is_of_settings_class(object);
        }
        let Some(name) = self.made_by(object) else {
            return false;
        };
        self.c.objects.is_match(&name)
            || (self.c.argument_objects.is_match(&name)
                && self
                    .only_value(object)
                    .and_then(|made| self.made_by(made))
                    .is_some_and(|parser| self.c.argument_parsers.is_match(&parser)))
    }

    /// Does the class around `own` take its fields from the environment, by a class that it
    /// extends (`class Relay(BaseSettings)`)? Its own name does not tell: a request may fill a
    /// `class FetchOptions(BaseModel)`.
    pub(super) fn is_of_settings_class(&mut self, own: Node<'t>) -> bool {
        let Some(class) = class_around(self.w, own) else {
            return false;
        };
        let bases = class.child_by_field_name("superclasses");
        let bases = bases.map(named_children).unwrap_or_default();
        let (src, lang) = (self.w.src(), self.w.lang());
        bases.into_iter().any(|base| {
            matches!(base.kind(), "identifier" | "attribute")
                && name_of(base, src, lang)
                    .is_some_and(|n| self.c.settings_bases.is_match(&normalize_name(&n)))
        })
    }

    /// Does the class around `own` read its field `key` from a variable with a name of its own
    /// (`mode: str = Field("full", validation_alias="RELAY_SECURITY")`)? Then no file of variables
    /// can be asked for it.
    fn is_read_by_another_name(&mut self, own: Node<'t>, key: &str) -> bool {
        let Some(class) = class_around(self.w, own) else {
            return false;
        };
        let unit = self.w.unit();
        let slots = unit.slots_named(key);
        if !self.w.spend(slots.len()) {
            return true;
        }
        let (range, root) = (class.byte_range(), unit.parsed.root());
        let inside = slots
            .iter()
            .filter(|s| range.start <= s.start && s.end <= range.end);
        let given = inside.filter_map(|s| root.named_descendant_for_byte_range(s.start, s.end));
        let arguments = given.filter_map(|v| unwrap_expr(v).child_by_field_name("arguments"));
        arguments.flat_map(named_children).any(|a| {
            a.kind() == "keyword_argument"
                && name_of(a, self.w.src(), self.w.lang())
                    .is_some_and(|n| self.c.other_names.is_match(&normalize_name(&n)))
        })
    }

    /// The name of an object, or of the function whose result it is, normalised.
    fn made_by(&self, object: Node<'t>) -> Option<String> {
        let named = match object.kind() {
            "call" | "call_expression" => object.child_by_field_name("function")?,
            _ => object,
        };
        name_of(named, self.w.src(), self.w.lang()).map(|n| normalize_name(&n))
    }

    /// The value of a member that this unit does not show when nobody set it: the default of the
    /// command-line option of that name, or nothing.
    fn unseen_member(&mut self, object: Node<'t>, key: &str, depth: usize) -> Vals {
        if let Some(v) = self.declared_option(&normalize_name(key), depth) {
            return v;
        }
        if self.w.py() {
            return self.unset_member();
        }
        self.unset_member_of(object, Val::Undefined)
    }

    /// The value this unit shows for a member: a field of the object a method belongs to, or of
    /// an object literal bound to the name. Every setting it is made from counts.
    fn visible_member(&mut self, object: Node<'t>, key: &str, depth: usize) -> Option<Vals> {
        let own = object.kind() == "this"
            || (self.w.py()
                && object.kind() == "identifier"
                && matches!(text(object, self.w.src()).as_ref(), "self" | "cls"));
        if own {
            return match self.own_property(object, key, depth) {
                Some(values) => Some(values),
                None => self.own_field(object, key, true, depth),
            };
        }
        self.literal_field(object, key, true, depth)
    }

    /// The value under `key` in an object made on the spot: a literal, or the merge of several.
    /// The last entry that gives it one decides; an object spread into the literal may leave it
    /// out. None for any other expression.
    fn entry(&mut self, made: Node<'t>, key: &str, speaks: bool, depth: usize) -> Option<Vals> {
        if depth > MAX_EVALUATION_DEPTH {
            self.w.hit_bound();
            return Some(Vals::unknown());
        }
        let (src, lang) = (self.w.src(), self.w.lang());
        let made = unwrap_expr(made);
        let entries = match made.kind() {
            "object" | "dictionary" => named_children(made),
            "call" | "call_expression" => {
                let callee = self.compact_text(made.child_by_field_name("function")?)?;
                if !self.c.conversions.merge.contains(&callee) {
                    return None;
                }
                named_children(made.child_by_field_name("arguments")?)
            }
            _ => return None,
        };
        if !self.w.spend(entries.len()) {
            return Some(Vals::unknown());
        }
        let mut later: Option<Vals> = None;
        for e in entries.into_iter().rev() {
            let is_named =
                |n: Option<Node<'t>>| n.and_then(|n| name_of(n, src, lang)).as_deref() == Some(key);
            // The value, and whether the entry is sure to give one.
            let (given, sure) = match e.kind() {
                "pair" if is_named(e.child_by_field_name("key")) => {
                    let value = e.child_by_field_name("value")?;
                    (self.value(value, speaks, depth + 1), true)
                }
                "keyword_argument" if is_named(e.child_by_field_name("name")) => {
                    let value = e.child_by_field_name("value")?;
                    (self.value(value, speaks, depth + 1), true)
                }
                "shorthand_property_identifier" if is_named(Some(e)) => {
                    (self.value(e, speaks, depth + 1), true)
                }
                "method_definition" if is_named(e.child_by_field_name("name")) => {
                    (Vals::unknown(), true)
                }
                "pair"
                | "keyword_argument"
                | "shorthand_property_identifier"
                | "method_definition"
                | "comment" => continue,
                kind => {
                    let object = match kind {
                        "spread_element" | "dictionary_splat" => e.named_child(0)?,
                        _ => e,
                    };
                    let object = unwrap_expr(object);
                    let shown = match self.entry(object, key, speaks, depth + 1) {
                        Some(v) => Some(v),
                        None => self.literal_field(object, key, speaks, depth + 1),
                    };
                    let given = match shown {
                        Some(v) => v,
                        None => self.member_of(object, key, object, speaks, depth + 1),
                    };
                    (given, false)
                }
            };
            let values = match later {
                Some(later) => later.either(&given, unless_undefined),
                None => given,
            };
            if sure {
                return Some(values);
            }
            later = Some(values);
        }
        Some(later.unwrap_or_else(|| self.unset_member()))
    }

    /// The field `key` of an object made on the spot and bound to the name `object`, with the
    /// assignments that change it.
    pub(super) fn literal_field(
        &mut self,
        object: Node<'t>,
        key: &str,
        speaks: bool,
        depth: usize,
    ) -> Option<Vals> {
        if object.kind() != "identifier" {
            return None;
        }
        let bindings = bindings_of(self.w, object)?;
        let [site] = bindings.sites.as_slice() else {
            return None;
        };
        let Bound::Value(value) = &site.bound else {
            return None;
        };
        let initial = self.entry(*value, key, speaks, depth)?;
        // `options.key = value` later on.
        let name = text(object, self.w.src()).into_owned();
        let mut given = Vec::new();
        for (value, target) in self.assignments_to(key) {
            let same = target
                .child_by_field_name("object")
                .or_else(|| target.child_by_field_name("value"))
                .is_some_and(|o| text(o, self.w.src()) == name);
            if same {
                let function = function_around(self.w, value)?;
                given.push(Given {
                    at: value.start_byte(),
                    value: Some(value),
                    function: function.map(|f| f.id()),
                });
            }
        }
        let position = self.read_position(object, bindings.home)?;
        Some(self.settled(given, initial, bindings.home, position, speaks, depth))
    }

    /// The assignments to a member of this name anywhere in the unit: the value and the target.
    pub(super) fn assignments_to(&mut self, key: &str) -> Vec<(Node<'t>, Node<'t>)> {
        let unit = self.w.unit();
        let slots = unit.slots_named(&normalize_name(key));
        if slots.len() > MAX_NAMED_VALUES || !self.w.spend(slots.len()) {
            self.w.hit_bound();
            return Vec::new();
        }
        let root = unit.parsed.root();
        slots
            .iter()
            .filter_map(|r| {
                let value = root.named_descendant_for_byte_range(r.start, r.end)?;
                let (value, Some(parent)) = self.position_of(value) else {
                    return None;
                };
                if !matches!(parent.kind(), "assignment" | "assignment_expression") {
                    return None;
                }
                let target = parent.child_by_field_name("left")?;
                let member = matches!(
                    target.kind(),
                    "attribute" | "member_expression" | "subscript" | "subscript_expression"
                );
                member.then_some((value, target))
            })
            .collect()
    }

    /// The constructor's parameter that declares the field `key` of a class
    /// (`constructor(private insecure = false)`).
    pub(super) fn declared_field(&mut self, class: Node<'t>, key: &str) -> Option<Parameter<'t>> {
        if self.w.py() {
            return None;
        }
        let unit = self.w.unit();
        let declared = unit.declared_fields(class.id(), || self.declared_fields(class))?;
        declared.get(key).cloned()
    }

    /// All of them, by name. None when that is too much work.
    fn declared_fields(&mut self, class: Node<'t>) -> Option<HashMap<String, Parameter<'t>>> {
        let body = class.child_by_field_name("body")?;
        if !self.w.spend(body.named_child_count()) {
            return None;
        }
        let constructor = named_children(body)
            .into_iter()
            .find(|m| m.kind() == "method_definition" && self.is_constructor(*m));
        let list = constructor.and_then(|c| c.child_by_field_name("parameters"));
        let (Some(function), Some(list)) = (constructor, list) else {
            return Some(HashMap::new());
        };
        if !self.w.spend(list.named_child_count()) {
            return None;
        }
        let mut out = HashMap::new();
        for node in named_children(list) {
            let Some(name) = node
                .child_by_field_name("pattern")
                .filter(|_| declares_field(node))
            else {
                continue;
            };
            let name = text(name, self.w.src()).into_owned();
            out.entry(name).or_insert(Parameter {
                function,
                node,
                default: node.child_by_field_name("value"),
                field: false,
            });
        }
        Some(out)
    }

    /// The field `key` of the object a method belongs to: what the class body and the
    /// constructor leave in it, or any other method. None when the class never gives it a value.
    pub(super) fn own_field(
        &mut self,
        site: Node<'t>,
        key: &str,
        speaks: bool,
        depth: usize,
    ) -> Option<Vals> {
        let class = class_around(self.w, site)?;
        if let Some((_, _, state)) = self
            .fields
            .iter()
            .find(|(c, k, _)| *c == class.id() && k == key)
        {
            return Some(state.clone());
        }
        let mut constructor: Vec<Given<'t>> = Vec::new();
        let mut methods: Vec<Given<'t>> = Vec::new();
        let mut body = Vals::default();
        if let Some(p) = self.declared_field(class, key) {
            body = self.parameter(key, p.node, &p, speaks, depth);
        }
        let unit = self.w.unit();
        let slots = unit.slots_named(&normalize_name(key));
        if slots.len() > MAX_NAMED_VALUES || !self.w.spend(slots.len()) {
            self.w.hit_bound();
            return Some(Vals::unknown());
        }
        let root = unit.parsed.root();
        let range = class.byte_range();
        let mut constructor_id = None;
        for r in slots {
            if r.start < range.start || r.end > range.end {
                continue;
            }
            let value = root.named_descendant_for_byte_range(r.start, r.end)?;
            let (value, Some(parent)) = self.position_of(value) else {
                continue;
            };
            if class_around(self.w, value).map(|c| c.id()) != Some(class.id()) {
                continue;
            }
            match parent.kind() {
                // `insecure = false;` in the class body.
                "field_definition" | "public_field_definition" => {
                    let v = self.value(value, speaks, depth);
                    body.extend(v);
                }
                "assignment" | "assignment_expression" => {
                    let target = parent.child_by_field_name("left")?;
                    let function = function_around(self.w, value)?;
                    if target.kind() == "identifier" && function.is_none_or(|f| contains(f, class))
                    {
                        // `insecure = False` in a Python class body.
                        let v = self.value(value, speaks, depth);
                        body.extend(v);
                        continue;
                    }
                    if !self.is_own_member(target) {
                        continue;
                    }
                    let given = Given {
                        at: value.start_byte(),
                        value: Some(value),
                        function: function.map(|f| f.id()),
                    };
                    if function.is_some_and(|f| self.is_constructor(f)) {
                        constructor_id = given.function;
                        constructor.push(given);
                    } else {
                        methods.push(given);
                    }
                }
                _ => {}
            }
        }
        if constructor.is_empty() && methods.is_empty() && body.is_empty() {
            return None;
        }
        let mut state = if body.is_empty() {
            self.unset_member()
        } else {
            body
        };
        // The constructor's assignments run in order, up to the read when that stands in it.
        let reader = function_around(self.w, site)?.map(|f| f.id());
        let limit = if reader.is_some() && reader == constructor_id {
            site.start_byte()
        } else {
            usize::MAX
        };
        let mut later = Vals::default();
        let mut previous = None;
        for g in &constructor {
            let ordered = g.at < limit;
            let from = if ordered {
                state.clone()
            } else {
                later.clone()
            };
            let left = self.field_after(class, key, g, from, &mut previous, speaks, depth);
            if ordered {
                state = left;
            } else {
                later = left;
            }
        }
        // Another method may have run or not: what each leaves on its own is possible too.
        let mut out = state.clone();
        out.extend(later);
        methods.sort_by_key(|g| (g.function, g.at));
        for run in methods.chunk_by(|a, b| a.function == b.function) {
            let mut left = Vals::default();
            let mut previous = None;
            for g in run {
                left = self.field_after(class, key, g, left, &mut previous, speaks, depth);
            }
            out.extend(left);
        }
        Some(out)
    }

    /// What a field holds after one more assignment of the same method. It replaces what the
    /// one before left only when no code that could read the field in between runs: a call on
    /// the object, or one that receives it.
    #[allow(clippy::too_many_arguments)]
    fn field_after(
        &mut self,
        class: Node<'t>,
        key: &str,
        g: &Given<'t>,
        state: Vals,
        previous: &mut Option<usize>,
        speaks: bool,
        depth: usize,
    ) -> Vals {
        let unread = previous.is_none_or(|p| {
            let between = p..g.at;
            self.w.spend(between.len() / TEXT_PER_WORK) && !object_escapes(self.w.src(), between)
        });
        *previous = Some(g.at);
        self.fields
            .push((class.id(), key.to_string(), state.clone()));
        let out = self.given(g, state, unread, speaks, depth);
        self.fields.pop();
        out
    }

    // -----------------------------------------------------------------------------------------
    // Calls

    /// The last name of a call's callee, normalised.
    fn callee_name(&self, call: Node<'t>) -> Option<String> {
        let callee = unwrap_expr(call.child_by_field_name("function")?);
        let name = name_of(callee, self.w.src(), self.w.lang())?;
        Some(normalize_name(&name))
    }

    /// The setting's name a reader or getter call asks for: `getenv("NAME")`,
    /// `config.get("name")`, `config.getboolean("section", "name")`, `getattr(settings, "NAME")`.
    fn key_argument(&self, call: Node<'t>) -> Option<String> {
        let (src, lang) = (self.w.src(), self.w.lang());
        let callee = unwrap_expr(call.child_by_field_name("function")?);
        let name = normalize_name(&name_of(callee, src, lang)?);
        let method = matches!(callee.kind(), "attribute" | "member_expression");
        let word = |i: usize| match syntax::arg_at(call, i) {
            ArgFound::Found(a) => string_literal(a, src, lang).map(|s| s.value),
            _ => None,
        };
        if !method && self.c.attribute_readers.is_match(&name) {
            return word(1);
        }
        let reads = self.c.readers.is_match(&name) || (method && self.c.getters.is_match(&name));
        if !reads {
            return None;
        }
        let first = word(0)?;
        // `config.get("section", "name")`: the second word is the name when only it speaks.
        match word(1) {
            Some(second)
                if method
                    && self.speaks(&normalize_name(&second))
                    && !self.speaks(&normalize_name(&first)) =>
            {
                Some(second)
            }
            _ => Some(first),
        }
    }

    fn call(&mut self, node: Node<'t>, speaks: bool, depth: usize) -> Vals {
        let (src, lang) = (self.w.src(), self.w.lang());
        let Some(callee) = node.child_by_field_name("function").map(unwrap_expr) else {
            return Vals::unknown();
        };
        if let Some(key) = self.key_argument(node) {
            return self.reading_call(node, callee, &key, speaks, depth);
        }
        let first = match syntax::arg_at(node, 0) {
            ArgFound::Found(a) => Some(a),
            _ => None,
        };
        let raw = name_of(callee, src, lang).unwrap_or_default();
        if self.c.presence.is_match(&normalize_name(&raw)) {
            return self.presence_call(node, callee, speaks);
        }
        let whole = self.compact_text(callee).unwrap_or_default();
        let conversions = &self.c.conversions;
        let has = |list: &[String], name: &str| list.iter().any(|n| n == name);
        let receiver = matches!(callee.kind(), "attribute" | "member_expression")
            .then(|| callee.child_by_field_name("object"))
            .flatten();
        // Methods without arguments: `.toLowerCase()`, `.strip()`.
        if let (Some(receiver), None) = (receiver, first) {
            let change: Option<fn(&str) -> String> = if has(&conversions.lower, &raw) {
                Some(|s| s.to_lowercase())
            } else if has(&conversions.upper, &raw) {
                Some(|s| s.to_uppercase())
            } else if has(&conversions.trim, &raw) {
                Some(|s| s.trim().to_string())
            } else {
                None
            };
            if let Some(change) = change {
                return self.value(receiver, speaks, depth).map(|v| match v {
                    Val::Text(s) => Val::Text(change(s)),
                    // The method of a missing value fails, or gives nothing after `?.`.
                    other => other.clone(),
                });
            }
        }
        if let (Some(receiver), Some(item)) = (receiver, first)
            && has(&conversions.contains, &raw)
        {
            return self.contained(item, receiver, speaks, depth);
        }
        if let (Some(receiver), Some(prefix)) = (receiver, first)
            && has(&conversions.begins, &raw)
            && matches!(syntax::arg_at(node, 1), ArgFound::Absent)
        {
            return self
                .begins_as_local_address(receiver, prefix, depth)
                .unwrap_or_else(Vals::unknown);
        }
        if let Some(argument) = first {
            let convert: Option<fn(&Val, bool) -> Val> = if has(&conversions.truth, &whole) {
                Some(|v, _| v.truth().val())
            } else if has(&conversions.number, &whole) {
                Some(|v, _| number(v))
            } else if has(&conversions.text, &whole) {
                Some(as_text)
            } else if has(&conversions.json, &whole) {
                Some(|v, _| json(v))
            } else if self.c.parsers.is_match(&normalize_name(&raw)) {
                Some(|v, _| spelled_boolean(v))
            } else {
                None
            };
            if let Some(convert) = convert {
                let py = self.w.py();
                return self.value(argument, speaks, depth).map(|v| convert(v, py));
            }
        }
        // `typer.Option(False, "--insecure")`, `Field(default=True)`.
        if self.c.defaults.is_match(&normalize_name(&raw)) {
            let default = match syntax::arg_named(node, &["default".to_string()], src, lang) {
                ArgFound::Found(v) => Some(v),
                _ => first,
            };
            if let Some(v) = default {
                return self.value(v, speaks, depth);
            }
        }
        if let Some(v) = self.returned(node, callee, speaks, depth) {
            return v;
        }
        if self.asks_for_flag(node, callee, &normalize_name(&raw)) {
            return self.setting(&raw, node, speaks, Vals::one(Val::Chosen), None);
        }
        Vals::unknown()
    }

    /// Does the call, whose answer this file does not show, ask which environment the code runs
    /// in: `isDevelopment()`, `env.isLocal()`, or `isLocal(host)` about something that says
    /// where? A method such as `pattern.test(url)` or `link.local()` asks something else, and so
    /// does a question about a request (`isLocal(request.hostname)`).
    fn asks_for_flag(&mut self, call: Node<'t>, callee: Node<'t>, key: &str) -> bool {
        if !self.names_flag(key) {
            return false;
        }
        let asks = self.c.flag_questions.is_match(key);
        let arguments = call.child_by_field_name("arguments").map(named_children);
        match arguments.unwrap_or_default().as_slice() {
            [] => asks || callee.kind() == "identifier",
            [about] if asks => self.subject(*about).is_some_and(|(name, at)| {
                self.c.environment_names.is_match(&normalize_name(&name))
                    && !self.is_from_outside(at, 0, false)
            }),
            _ => false,
        }
    }

    /// `config.has("name")`, `hasattr(object, "name")`, `Object.hasOwn(object, "name")`.
    fn presence_call(&mut self, node: Node<'t>, callee: Node<'t>, speaks: bool) -> Vals {
        let word = |i: usize| match syntax::arg_at(node, i) {
            ArgFound::Found(a) => {
                string_literal(a, self.w.src(), self.w.lang()).map(|s| (a, s.value))
            }
            _ => None,
        };
        let (object, name) = match (word(0), word(1)) {
            (Some(name), _) => (callee.child_by_field_name("object"), Some(name)),
            (None, name) => match syntax::arg_at(node, 0) {
                ArgFound::Found(o) => (Some(o), name),
                _ => (None, None),
            },
        };
        match (object, name) {
            (Some(object), Some((at, name))) => self.present(&name, object, at, speaks),
            _ => Vals::unknown(),
        }
    }

    /// `getenv("NAME", default)`, `config.get("name", default)`, `getattr(object, "NAME",
    /// default)`.
    fn reading_call(
        &mut self,
        node: Node<'t>,
        callee: Node<'t>,
        key: &str,
        speaks: bool,
        depth: usize,
    ) -> Vals {
        let (src, lang) = (self.w.src(), self.w.lang());
        let name = self.callee_name(node).unwrap_or_default();
        let method = matches!(callee.kind(), "attribute" | "member_expression");
        let by_attribute = !method && self.c.attribute_readers.is_match(&name);
        let object = if by_attribute {
            match syntax::arg_at(node, 0) {
                ArgFound::Found(o) => Some(o),
                _ => None,
            }
        } else if method {
            callee.child_by_field_name("object")
        } else {
            None
        };
        let environment = name == "getenv" || object.is_some_and(|o| self.is_environment(o));
        if let Some(object) = object
            && !environment
        {
            if self.is_no_setting(object, &normalize_name(key)) {
                return Vals::unknown();
            }
            let reads = self.counting >= Counting::Configured && self.c.readers.is_match(&name);
            if !reads && !self.counts(key, unwrap_expr(object), speaks) {
                return Vals::unknown();
            }
        }
        // The default: a keyword, or the argument after the setting's name.
        let mut default = None;
        for keyword in ["default", "fallback"] {
            if let ArgFound::Found(v) = syntax::arg_named(node, &[keyword.to_string()], src, lang) {
                default = Some(v);
            }
        }
        if default.is_none() {
            let position = (0..3).find(|i| {
                matches!(syntax::arg_at(node, *i), ArgFound::Found(a)
                    if string_literal(a, src, lang).is_some_and(|s| s.value == key))
            });
            if let Some(i) = position
                && let ArgFound::Found(v) = syntax::arg_at(node, i + 1)
            {
                default = Some(v);
            }
        }
        let absent = self.default_of(node, |e| {
            if let Some(d) = default {
                return e.value(d, speaks, depth);
            }
            let nothing = if !e.w.py() {
                Val::Missing
            } else if e.c.optional_readers.is_match(&name) && !by_attribute {
                Val::Null
            } else {
                Val::Chosen
            };
            match object {
                Some(object) if !environment => e.unset_member_of(object, nothing),
                _ => Vals::one(nothing),
            }
        });
        let values = match absent {
            Some(absent) => self.setting(key, node, speaks, absent, None),
            None => Vals::unknown(),
        };
        self.mark(node, |s| {
            s.text |= environment;
            s.object = object;
        });
        values
    }
}

/// May a caller leave the parameter out? One with a default, an optional one, or an entry of an
/// options object that has a default.
fn may_be_left_out(p: &Parameter<'_>) -> bool {
    p.default.is_some()
        || matches!(p.node.kind(), "optional_parameter" | "assignment_pattern")
        || (p.field && p.node.child_by_field_name("value").is_some())
}

/// Does `outer` hold `inner`?
fn contains(outer: Node<'_>, inner: Node<'_>) -> bool {
    outer.start_byte() <= inner.start_byte() && inner.end_byte() <= outer.end_byte()
}

/// Does the source text in `range` call a method of the object a method runs on, or use the
/// object other than to reach one of its members (`this.setup()`, `register(self)`)? Then other
/// code may read its fields there.
fn object_escapes(src: &[u8], range: Range<usize>) -> bool {
    let Some(code) = src.get(range) else {
        return true;
    };
    let word = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$');
    let mut at = 0usize;
    while at < code.len() {
        let rest = &code[at..];
        let starts = at == 0 || !code.get(at - 1).is_some_and(word);
        if !(starts && (rest.starts_with(b"this") || rest.starts_with(b"self")))
            || rest.get(4).is_some_and(word)
        {
            at += 1;
            continue;
        }
        let mut i = at + 4;
        if code.get(i) == Some(&b'?') {
            i += 1;
        }
        if code.get(i) != Some(&b'.') {
            return true;
        }
        i += 1;
        while code.get(i).is_some_and(word) || code.get(i) == Some(&b'#') {
            i += 1;
        }
        while code.get(i).is_some_and(u8::is_ascii_whitespace) {
            i += 1;
        }
        if code.get(i) == Some(&b'(') {
            return true;
        }
        at = i;
    }
    false
}
