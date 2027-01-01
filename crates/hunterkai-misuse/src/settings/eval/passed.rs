//! What the calls in sight pass for a setting that is a parameter, or an entry of one.
//!
//! `function load(url, insecure = false)` is safe by default, and `load(url, true)` is not. What
//! a caller passes is worth what it comes to when nobody sets anything: a literal, the default of
//! a setting of its own, or something that it works out (`load(url, attempt + 1)`,
//! `load(url, request.body.insecure)`). Nobody chose the last kind, and it may well switch the
//! misuse on, so it counts as a value that does.
//!
//! A caller that passes on a parameter of its own (`(url, relaxed) => load(url, relaxed)`) is
//! asked through its own callers, a few functions back.

use std::ops::Range;

use hunterkai_parse::Node;

use crate::bindings::{
    Bound, Parameter, argument_index, bindings_of, class_around, function_around,
};
use crate::functions::own_class;
use crate::names::normalize_name;
use crate::settings::call_around;
use crate::settings::eval::{Eval, MAX_EVALUATION_DEPTH, MAX_NAMED_VALUES, Setting};
use crate::settings::values::{Val, Vals};
use crate::syntax::{self, ArgFound, name_of, named_children, text, unwrap_expr};
use crate::value_uses::is_function;

/// Most functions a value is followed back through to the call that gives it.
const MAX_PASSES: usize = 4;

/// A value that a call passes for a setting.
#[derive(Clone, Debug)]
pub(in crate::settings) struct Passed {
    /// Unknown for one that the caller works out in a way that does not show.
    pub value: Val,
    /// Where it stands.
    pub at: Range<usize>,
}

/// Does a call run a function of the name it calls?
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reach {
    /// It runs another one.
    No,
    /// The name is all that ties the two together.
    Maybe,
    Sure,
}

/// Where a call gives a setting its value.
#[derive(Clone, Debug)]
pub(in crate::settings) struct Place {
    /// The setting's name, normalised.
    pub key: String,
    /// The position of the argument.
    pub position: Option<usize>,
    /// The setting is an entry of that argument, which the function calls by this name.
    pub holder: Option<String>,
}

impl<'t> Eval<'_, '_, 't> {
    /// The parameter a setting is given through: the one it is, or the options object that holds
    /// it.
    pub(in crate::settings) fn giving_parameter(
        &mut self,
        setting: &Setting<'t>,
    ) -> Option<Parameter<'t>> {
        if let Some(p) = &setting.parameter {
            return Some(p.clone());
        }
        let object = setting.object.filter(|o| !self.is_own_object(*o))?;
        let (_, p) = self.passed_in(object, 0)?;
        // What a caller passes is the object, not the setting.
        Some(Parameter { field: true, ..p })
    }

    /// What the calls of the unit pass for a setting that is a parameter, or an entry of one:
    /// every call whose callee has the function's last name, or for a constructor the name of
    /// its class. A value that does not show counts only when the call is sure to be one of this
    /// function.
    pub(super) fn passed_for(&mut self, setting: &Setting<'t>) -> Vec<Passed> {
        let key = normalize_name(&setting.name);
        if let Some(class) = self.settings_class_of(setting) {
            return self.passed_to_class(&class, key);
        }
        let Some(p) = self.giving_parameter(setting) else {
            return Vec::new();
        };
        self.passed_to(&p, &key, 0)
    }

    /// The name of the class that takes the setting from the environment, when it is a field of
    /// the object a method belongs to.
    pub(in crate::settings) fn settings_class_of(
        &mut self,
        setting: &Setting<'t>,
    ) -> Option<String> {
        let own = setting.object.filter(|o| self.is_own_object(*o))?;
        self.is_of_settings_class(own)
            .then(|| self.class_name(own))
            .flatten()
    }

    /// What the calls that make an object of a class give its field `key`:
    /// `Relay(mode=request.args["mode"])` goes before the environment.
    fn passed_to_class(&mut self, class: &str, key: String) -> Vec<Passed> {
        let calls = self.w.unit().calls_to(class).to_vec();
        if calls.len() > MAX_NAMED_VALUES || !self.w.spend(calls.len()) {
            self.w.hit_bound();
            return Vec::new();
        }
        let place = Place {
            key,
            position: None,
            holder: None,
        };
        let passed = calls.into_iter();
        passed.flat_map(|c| self.passed_by(c, &place, 0)).collect()
    }

    fn passed_to(&mut self, p: &Parameter<'t>, key: &str, hops: usize) -> Vec<Passed> {
        let id = (p.node.id(), key.to_string());
        if self.passing.contains(&id) {
            // A function that calls itself passes on what it was given.
            return Vec::new();
        }
        if hops > MAX_PASSES {
            self.w.hit_bound();
            return Vec::new();
        }
        let mut calls: Vec<Node<'t>> = Vec::new();
        for name in self.function_names(p.function) {
            calls.extend_from_slice(self.w.unit().calls_to(&name));
        }
        if calls.len() > MAX_NAMED_VALUES || !self.w.spend(calls.len()) {
            self.w.hit_bound();
            return Vec::new();
        }
        let place = self.place_of(p, key);
        self.passing.push(id);
        let mut out = Vec::new();
        for call in calls {
            let mut passed = self.passed_by(call, &place, hops);
            if passed.is_empty() {
                continue;
            }
            match self.reaches(call, p.function) {
                Reach::No => continue,
                Reach::Maybe => passed.retain(|v| v.value != Val::Unknown),
                Reach::Sure => {}
            }
            out.extend(passed);
        }
        self.passing.pop();
        out
    }

    /// Where a call gives the setting `key` that is the parameter `p`, or an entry of it.
    pub(in crate::settings) fn place_of(&self, p: &Parameter<'t>, key: &str) -> Place {
        let whole = Parameter {
            field: false,
            ..p.clone()
        };
        let named = p.node.child_by_field_name("name").unwrap_or(p.node);
        let holder = p.field.then(|| {
            name_of(named, self.w.src(), self.w.lang())
                .map(|n| normalize_name(&n))
                .unwrap_or_default()
        });
        Place {
            key: key.to_string(),
            position: argument_index(self.w, &whole),
            holder,
        }
    }

    /// The values that one call gives the setting.
    pub(in crate::settings) fn passed_by(
        &mut self,
        call: Node<'t>,
        place: &Place,
        hops: usize,
    ) -> Vec<Passed> {
        let mut out = Vec::new();
        let direct = place.position.filter(|_| place.holder.is_none());
        for value in self.arguments(call, &place.key, direct) {
            out.extend(self.value_passed(value, hops));
        }
        // Objects that hold it, written elsewhere: `load(url, OPTIONS)`, `load(url, **options)`.
        let mut holders = Vec::new();
        if place.holder.is_some()
            && let Some(ArgFound::Found(a)) = place.position.map(|i| syntax::arg_at(call, i))
        {
            holders.push(a);
        }
        let arguments = call.child_by_field_name("arguments");
        for a in arguments.map(named_children).unwrap_or_default() {
            match a.kind() {
                "dictionary_splat" => holders.extend(a.named_child(0)),
                "keyword_argument" => {
                    let name = name_of(a, self.w.src(), self.w.lang());
                    let is_holder = place.holder.as_deref().is_some_and(|h| {
                        !h.is_empty() && name.is_some_and(|n| normalize_name(&n) == h)
                    });
                    holders.extend(a.child_by_field_name("value").filter(|_| is_holder));
                }
                _ => {}
            }
        }
        for holder in holders {
            out.extend(self.entry_passed(holder, &place.key, hops));
        }
        out
    }

    /// What an argument is worth when nobody sets anything, and what the callers of the function
    /// around it make of it through a parameter of theirs. Nothing for a call that runs only when
    /// somebody asks for it, and for what somebody has to choose.
    fn value_passed(&mut self, value: Node<'t>, hops: usize) -> Vec<Passed> {
        if !self.given_by_default(value) {
            return Vec::new();
        }
        let at = value.byte_range();
        let (values, read) = self.worked_out(value);
        let mut out = passed_on(&values, &at);
        let mut followed: Vec<String> = Vec::new();
        for setting in read {
            let key = normalize_name(&setting.name);
            if followed.contains(&key) {
                continue;
            }
            let Some(p) = self.giving_parameter(&setting) else {
                continue;
            };
            for given in self.passed_to(&p, &key, hops + 1) {
                let before = self.assumed.replace((key.clone(), given.value));
                let (values, _) = self.worked_out(value);
                self.assumed = before;
                out.extend(passed_on(&values, &given.at));
            }
            followed.push(key);
        }
        out
    }

    /// What an expression comes to when nobody sets anything, and the settings it reads.
    fn worked_out(&mut self, node: Node<'t>) -> (Vals, Vec<Setting<'t>>) {
        let before = std::mem::take(&mut self.settings);
        let visible = std::mem::replace(&mut self.visible, true);
        let values = self.untouched(|e| e.value(node, true, 0));
        self.visible = visible;
        (values, std::mem::replace(&mut self.settings, before))
    }

    /// The values that an object passed to a function gives its entry `key`. Nothing when the
    /// object does not show whether it has one.
    fn entry_passed(&mut self, object: Node<'t>, key: &str, hops: usize) -> Vec<Passed> {
        if hops > MAX_PASSES || !self.w.spend(1) {
            self.w.hit_bound();
            return Vec::new();
        }
        let object = unwrap_expr(object);
        let (src, lang) = (self.w.src(), self.w.lang());
        let merged = matches!(object.kind(), "call" | "call_expression")
            && object
                .child_by_field_name("function")
                .and_then(|f| self.compact_text(f))
                .is_some_and(|f| self.c.conversions.merge.contains(&f));
        let entries = match object.kind() {
            "object" | "dictionary" => named_children(object),
            _ if merged => object
                .child_by_field_name("arguments")
                .map(named_children)
                .unwrap_or_default(),
            _ => return self.unwritten_entry(object, key, hops),
        };
        if !self.w.spend(entries.len()) {
            return Vec::new();
        }
        // The last entry that gives it one decides.
        for e in entries.into_iter().rev() {
            let is_named = |field: &str| {
                let name = e.child_by_field_name(field).unwrap_or(e);
                name_of(name, src, lang).is_some_and(|n| normalize_name(&n) == key)
            };
            let given = match e.kind() {
                "pair" if is_named("key") => e.child_by_field_name("value"),
                "keyword_argument" if is_named("name") => e.child_by_field_name("value"),
                "shorthand_property_identifier" if is_named("name") => Some(e),
                "pair"
                | "keyword_argument"
                | "shorthand_property_identifier"
                | "method_definition" => None,
                kind => {
                    let inner = match kind {
                        "spread_element" | "dictionary_splat" => e.named_child(0),
                        _ => Some(e),
                    };
                    let held = inner.map(|i| self.entry_passed(i, key, hops + 1));
                    match held {
                        Some(held) if !held.is_empty() => return held,
                        _ => None,
                    }
                }
            };
            if let Some(value) = given {
                return self.value_passed(value, hops);
            }
        }
        Vec::new()
    }

    /// The same for an object that is not written where it is passed.
    fn unwritten_entry(&mut self, object: Node<'t>, key: &str, hops: usize) -> Vec<Passed> {
        if is_function(object.kind()) {
            return Vec::new();
        }
        if object.kind() == "identifier"
            && let Some(bindings) = bindings_of(self.w, object)
            && let [only] = bindings.sites.as_slice()
        {
            let parameter = match &only.bound {
                Bound::Value(v) if !self.active.contains(&v.id()) => {
                    self.active.push(v.id());
                    let mut out = self.entry_passed(*v, key, hops + 1);
                    self.active.pop();
                    // `options.insecure = true` later on.
                    for value in self.stored_under(object, key) {
                        out.extend(self.value_passed(value, hops));
                    }
                    return out;
                }
                Bound::Parameter(p) if !p.field => Some(p.clone()),
                Bound::Opaque => self.other_keywords(only.at),
                _ => None,
            };
            if let Some(p) = parameter {
                if self.is_request_data(object, 0) {
                    return self.unknown_entry(object);
                }
                let p = Parameter { field: true, ..p };
                return self.passed_to(&p, key, hops + 1);
            }
        }
        if self.is_request_data(object, 0) {
            return self.unknown_entry(object);
        }
        Vec::new()
    }

    /// Whoever sent the object chooses its entries.
    fn unknown_entry(&mut self, object: Node<'t>) -> Vec<Passed> {
        if !self.given_by_default(object) {
            return Vec::new();
        }
        vec![Passed {
            value: Val::Unknown,
            at: object.byte_range(),
        }]
    }

    /// Does this call, of the function's last name, run the function?
    fn reaches(&mut self, call: Node<'t>, function: Node<'t>) -> Reach {
        let callee = call
            .child_by_field_name("function")
            .or_else(|| call.child_by_field_name("constructor"))
            .map(unwrap_expr);
        let Some(callee) = callee else {
            return Reach::Maybe;
        };
        let object = callee.child_by_field_name("object").map(unwrap_expr);
        let sure = |b: bool| if b { Reach::Sure } else { Reach::Maybe };
        let only = |b: bool| if b { Reach::Sure } else { Reach::No };
        let class = own_class(self.w, function);
        let Some(class) = class else {
            return match object {
                None => only(self.is_bound_to(callee, function)),
                Some(o) => sure(
                    self.compact_text(o)
                        .is_some_and(|o| matches!(o.as_str(), "exports" | "module.exports")),
                ),
            };
        };
        let name = class
            .child_by_field_name("name")
            .and_then(|n| name_of(n, self.w.src(), self.w.lang()));
        // The class the call stands in is this one, or one that extends it.
        let around = class_around(self.w, call);
        let same = around.is_some_and(|c| c.id() == class.id());
        let extending = around
            .zip(name.as_deref())
            .is_some_and(|(c, n)| extends(self.w.src(), c, n));
        if self.is_constructor(function) {
            // `super` alone is no name in JavaScript's grammar.
            let last = match text(callee, self.w.src()).as_ref() {
                "super" => Some("super".to_string()),
                _ => name_of(callee, self.w.src(), self.w.lang()),
            };
            let from_super = object.is_some_and(|o| {
                let made = o.child_by_field_name("function");
                made.is_some_and(|f| text(f, self.w.src()) == "super")
            });
            return match last.as_deref() {
                // `super(url, true)`, `super().__init__(url, True)`: the constructor of the class
                // that the one around extends.
                Some("super") => only(extending),
                Some("__init__") if from_super => only(extending),
                // `cls(url, True)`, `self.__class__(url, True)`.
                Some("cls" | "__class__") => only(same || extending),
                // `Client.__init__(self, url)` passes the object too.
                Some("__init__" | "constructor") => Reach::Maybe,
                _ => sure(object.is_none()),
            };
        }
        // `this.open(...)`, or `client.open(...)` where `client = new Client()`.
        match object {
            None => Reach::No,
            Some(o) if self.is_own_object(o) => only(same || extending),
            Some(o) => sure(self.makes_one_of(o, name.as_deref())),
        }
    }

    /// Is the function what a plain name stands for where it is called?
    fn is_bound_to(&mut self, callee: Node<'t>, function: Node<'t>) -> bool {
        let Some(bindings) = bindings_of(self.w, callee) else {
            return true;
        };
        let root = self.w.unit().parsed.root();
        bindings.sites.iter().any(|s| match &s.bound {
            Bound::Value(v) => unwrap_expr(*v).id() == function.id(),
            // The name of its declaration.
            Bound::Opaque => root
                .named_descendant_for_byte_range(s.at, s.at + 1)
                .and_then(|n| self.w.parent(n))
                .is_some_and(|f| f.id() == function.id()),
            _ => false,
        })
    }

    /// Is the object made by a call of the class of this name, as the one value of its variable?
    pub(in crate::settings) fn makes_one_of(
        &mut self,
        object: Node<'t>,
        class: Option<&str>,
    ) -> bool {
        let Some(class) = class else {
            return false;
        };
        let mut made = object;
        if object.kind() == "identifier" {
            let Some(bindings) = bindings_of(self.w, object) else {
                return true;
            };
            made = match bindings.sites.as_slice() {
                [only] => match &only.bound {
                    Bound::Value(v) => unwrap_expr(*v),
                    _ => return false,
                },
                _ => return false,
            };
        }
        let callee = made
            .child_by_field_name("constructor")
            .or_else(|| made.child_by_field_name("function"));
        callee
            .and_then(|c| name_of(c, self.w.src(), self.w.lang()))
            .is_some_and(|n| n == class)
    }

    /// What a call passes for the parameter `name`: by position, as a keyword, or as an entry of
    /// an object literal.
    pub(in crate::settings) fn arguments(
        &self,
        call: Node<'t>,
        name: &str,
        position: Option<usize>,
    ) -> Vec<Node<'t>> {
        let mut out = Vec::new();
        if let Some(ArgFound::Found(v)) = position.map(|p| syntax::arg_at(call, p)) {
            out.push(v);
        }
        let (src, lang) = (self.w.src(), self.w.lang());
        let is_named = |n: Option<Node<'t>>| {
            n.and_then(|n| name_of(n, src, lang))
                .is_some_and(|n| normalize_name(&n) == name)
        };
        let arguments = call.child_by_field_name("arguments");
        for a in arguments.map(named_children).unwrap_or_default() {
            match a.kind() {
                "keyword_argument" if is_named(a.child_by_field_name("name")) => {
                    out.extend(a.child_by_field_name("value"));
                }
                "object" | "dictionary" => {
                    out.extend(
                        named_children(a)
                            .into_iter()
                            .filter_map(|p| match p.kind() {
                                "pair" if is_named(p.child_by_field_name("key")) => {
                                    p.child_by_field_name("value")
                                }
                                // `connect({ verify })`: the variable of that name.
                                "shorthand_property_identifier" if is_named(Some(p)) => Some(p),
                                _ => None,
                            }),
                    );
                }
                _ => {}
            }
        }
        out
    }

    /// The names a function is called by: its own, the one it is bound to, and for a
    /// constructor the name of its class.
    pub(in crate::settings) fn function_names(&mut self, function: Node<'t>) -> Vec<String> {
        let (src, lang) = (self.w.src(), self.w.lang());
        let mut out = Vec::new();
        let own = function
            .child_by_field_name("name")
            .and_then(|n| name_of(n, src, lang));
        if own
            .as_deref()
            .is_some_and(|n| matches!(n, "constructor" | "__init__"))
        {
            let class = class_around(self.w, function);
            out.extend(
                class
                    .and_then(|c| c.child_by_field_name("name"))
                    .and_then(|n| name_of(n, src, lang)),
            );
            out.extend(own_constructors(self.w.py()).iter().map(|n| n.to_string()));
        }
        out.extend(own);
        let bound = self.w.parent(function).and_then(|p| match p.kind() {
            "variable_declarator" | "public_field_definition" => p.child_by_field_name("name"),
            "pair" => p.child_by_field_name("key"),
            "assignment" | "assignment_expression" => p.child_by_field_name("left"),
            "field_definition" => p.child_by_field_name("property"),
            _ => None,
        });
        out.extend(bound.and_then(|n| name_of(n, src, lang)));
        out
    }

    /// What the unit stores under the setting's name in the object it is read from:
    /// `config.verify = false`, `os.environ.setdefault("VERIFY", "0")`, an entry of the call
    /// that makes the object or adds to it (`config = Config(verify=False)`,
    /// `Object.assign(config, { verify: false })`).
    pub(super) fn stored_in_object(&mut self, setting: &Setting<'t>) -> Vec<Node<'t>> {
        let object = setting.object.filter(|o| !self.is_own_object(*o));
        object.map_or_else(Vec::new, |o| {
            self.stored_under(o, &normalize_name(&setting.name))
        })
    }

    /// The same for the entry `key` of any object.
    pub(in crate::settings) fn stored_under(
        &mut self,
        object: Node<'t>,
        key: &str,
    ) -> Vec<Node<'t>> {
        let scope = self.scope_of(object);
        let Some(object) = self.compact_text(object) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for value in self.values_written_under(key) {
            let (value, Some(parent)) = self.position_of(value) else {
                continue;
            };
            // Another function's variable of the same name is another object.
            let outside =
                |s: &Range<usize>| value.start_byte() < s.start || s.end < value.end_byte();
            if scope.as_ref().is_some_and(outside) {
                continue;
            }
            let holder_of = |member: Node<'t>| {
                member
                    .child_by_field_name("object")
                    .or_else(|| member.child_by_field_name("value"))
            };
            let mut holders = Vec::new();
            match parent.kind() {
                "assignment" | "assignment_expression" => {
                    holders.extend(parent.child_by_field_name("left").and_then(holder_of));
                }
                "arguments" | "argument_list" | "pair" | "keyword_argument" => {
                    let Some(call) = call_around(self.w, parent) else {
                        continue;
                    };
                    let callee = call.child_by_field_name("function");
                    holders.extend(callee.map(unwrap_expr).and_then(holder_of));
                    if parent.kind() == "pair" || parent.kind() == "keyword_argument" {
                        if let ArgFound::Found(first) = syntax::arg_at(call, 0) {
                            holders.push(first);
                        }
                        let (_, made) = self.position_of(call);
                        holders.extend(made.and_then(|m| {
                            m.child_by_field_name("left")
                                .or_else(|| m.child_by_field_name("name"))
                        }));
                    }
                }
                _ => {}
            }
            if holders
                .into_iter()
                .any(|h| self.compact_text(unwrap_expr(h)).as_ref() == Some(&object))
            {
                out.push(value);
            }
        }
        out
    }

    /// The function whose variable an object is or is part of, or the class for a part of the
    /// object a method belongs to; None for what the whole unit shares.
    fn scope_of(&mut self, object: Node<'t>) -> Option<Range<usize>> {
        let mut root = unwrap_expr(object);
        for _ in 0..MAX_EVALUATION_DEPTH {
            let Some(inner) = root
                .child_by_field_name("object")
                .or_else(|| root.child_by_field_name("value"))
            else {
                break;
            };
            root = unwrap_expr(inner);
        }
        if self.is_own_object(root) {
            return class_around(self.w, root).map(|c| c.byte_range());
        }
        let home = bindings_of(self.w, root)?.home?;
        let mut function = function_around(self.w, root).flatten();
        while let Some(f) = function.filter(|f| f.id() != home) {
            function = function_around(self.w, f).flatten();
        }
        function.map(|f| f.byte_range())
    }
}

/// The names under which a class calls its own constructor or that of the class it extends:
/// `super(...)` in JavaScript, `cls(...)`, `self.__class__(...)` and `super().__init__(...)` in
/// Python.
pub(in crate::settings) fn own_constructors(py: bool) -> &'static [&'static str] {
    if py {
        &["cls", "__class__", "__init__"]
    } else {
        &["super"]
    }
}

/// The values that nobody has to choose, as a call passes them.
fn passed_on(values: &Vals, at: &Range<usize>) -> Vec<Passed> {
    values
        .iter()
        .filter(|v| !v.is_chosen())
        .map(|v| Passed {
            value: v.clone(),
            at: at.clone(),
        })
        .collect()
}

/// Does the class name `name` among the classes it extends?
pub(crate) fn extends(src: &[u8], class: Node<'_>, name: &str) -> bool {
    let plain = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    let mut cursor = class.walk();
    class
        .children(&mut cursor)
        .filter(|c| matches!(c.kind(), "argument_list" | "class_heritage"))
        .any(|h| {
            text(h, src)
                .split(|c: char| !plain(c))
                .any(|word| word == name)
        })
}
