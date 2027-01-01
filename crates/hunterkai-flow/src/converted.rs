//! Parameters whose value a web framework converts before it calls the function.
//!
//! A decorator of a parameter hands it a value of the request (`@Param("id") id`). What else the
//! decorator, the function or its class names may convert that value first, or refuse the request
//! (`@Param("id", ParseIntPipe) id`): the function then gets a number, a UUID or a member of an
//! enumeration, never a text the client chose. The spec packs say what converts
//! ([`hunterkai_specs::checked_types::Conversions`]); a parameter it converts is no source, like
//! one of a checked type.
//!
//! A validation pipe converts a value to the type the parameter is declared as (`@Param("id") id:
//! number`), and an application may name it once for all its functions
//! ([`crate::applications`]).
//!
//! The answer is given only where the code shows it. What converts is written in the decorator or
//! is the one value of a name, and it is the library's own class: a class of the scan that
//! inherits from it may do anything. The options it is built with count when an object literal
//! holds them and nothing is spread or stored into it, nor does a function get it that may change
//! it.

use std::cell::OnceCell;
use std::collections::BTreeSet;

use hunterkai_core::LangFamily;
use hunterkai_ir::{Call, Const, Decorator, EntryKey, Function, Param, StoreTarget, ValueKind};
use hunterkai_specs::ArgCondition;
use hunterkai_specs::checked_types::{
    Conversions, Converter, DeclaredConversion, FieldChecks, Provided,
};
use hunterkai_specs::pattern::PathPattern;
use rustc_hash::{FxHashMap, FxHashSet};

use crate::applications::Applications;
use crate::bind::{Static, TargetKind};
use crate::bounds::Bound;
use crate::calls::CallInfo;
use crate::checked_objects::Checked;
use crate::checked_types::at_cap;
use crate::facts::{Ent, Facts, NodeFacts, SlotKey};
use crate::paths::PathId;
use crate::resolve::{Env, Tables};
use crate::rules::{args_for_ref, matching_rules};
use crate::sinks::{MAX_CONSTANT_DEPTH, literal_eq, needed_const_of};
use crate::test_code::TestCode;

/// The parameters whose value is converted or checked before the function gets it.
#[derive(Default)]
pub(crate) struct Converted<'s> {
    /// Parameter nodes whose value holds nothing the client wrote as a text: every decorator that
    /// makes a source of the parameter says so.
    pub params: FxHashSet<u32>,
    /// Parameter nodes that hold an object of a class of the scan, whose fields were checked (see
    /// `checked_objects`).
    pub objects: FxHashMap<u32, Checked<'s>>,
}

/// The applications in which a rule's converters are in effect everywhere, by rule and by which
/// of its lists of converters: looked for once.
type InEffect<'s> = FxHashMap<(&'s str, u8), FxHashSet<u32>>;

impl<'s> Converted<'s> {
    /// The converted parameters of the program.
    pub fn of(look: &Look<'_, 's, '_>) -> Converted<'s> {
        let env = look.env;
        let prog = env.prog;
        let mut out = Converted::default();
        let mut everywhere: InEffect<'s> = FxHashMap::default();
        let mut applications: FxHashMap<&'s str, Applications> = FxHashMap::default();
        for f in 0..prog.fns.len() as u32 {
            let func = prog.func(f);
            if func.param_decorators.is_empty() {
                continue;
            }
            let m = prog.fn_module(f);
            let (Some(fam), Some(parent)) = (
                prog.family_of_fn(f),
                func.parent.and_then(|p| prog.gfn(m, p)),
            ) else {
                continue;
            };
            // What a decorator that makes a source says nothing about.
            let mut unconverted: FxHashSet<u32> = FxHashSet::default();
            let mut unchecked: FxHashSet<u32> = FxHashSet::default();
            let mut twice: Option<GivenTwice> = None;
            for pd in &func.param_decorators {
                let Some(param) = func.params.get(pd.param as usize) else {
                    continue;
                };
                let Some(pn) = prog.node(f, param.value) else {
                    continue;
                };
                let paths = look.decorator_paths(parent, &pd.decorator);
                let rules = matching_rules(
                    look.t,
                    &paths,
                    |p| env.specs.param_decorators(fam, p),
                    |r: &hunterkai_specs::ParamDecoratorRule| r.id.as_str(),
                );
                for (rule, _) in rules.iter().filter(|(rule, _)| rule.source.is_some()) {
                    let at = Decorated {
                        f,
                        func,
                        parent,
                        decorator: &pd.decorator,
                    };
                    let mut in_effect =
                        |c: &'s Conversions, list: u8, by: &[Converter], known: &[&[Converter]]| {
                            look.is_named(&at, c, by)
                                || c.everywhere.as_ref().is_some_and(|e| {
                                    everywhere
                                        .entry((rule.id.as_str(), list))
                                        .or_insert_with(|| {
                                            applications
                                                .entry(rule.id.as_str())
                                                .or_insert_with(|| Applications::of(look, fam, e))
                                                .with(look, by, known)
                                        })
                                        .contains(&look.application(m))
                                })
                        };
                    let conversions = rule.converted_by.as_ref();
                    let converted = conversions.is_some_and(|c| {
                        look.is_named(&at, c, &c.arguments)
                            || c.declared.as_ref().is_some_and(|d| {
                                look.is_declared(&at, param, d) && in_effect(c, 0, &d.by, &[])
                            })
                    });
                    if converted {
                        out.params.insert(pn);
                    } else {
                        unconverted.insert(pn);
                    }
                    let checked = conversions.and_then(|c| {
                        let fields = c.fields.as_ref()?;
                        let class = look.declared_class(pn, param)?;
                        // One that gives the function what the client sent may be the last of
                        // several, and then the function does not get the checked object.
                        let known = [&c.arguments[..], &fields.by, &fields.as_sent_by];
                        let building = &known[..2];
                        let as_sent = if look.has_known_converters(&at, c, building)
                            && in_effect(c, 1, &fields.by, building)
                        {
                            false
                        } else if look.has_known_converters(&at, c, &known)
                            && in_effect(c, 2, &fields.as_sent_by, &known)
                            && !twice
                                .get_or_insert_with(|| look.given_twice(func, parent, fields))
                                .has(&paths)
                        {
                            true
                        } else {
                            return None;
                        };
                        Some(Checked {
                            class,
                            fields,
                            as_sent,
                        })
                    });
                    match checked {
                        Some(checked) => {
                            out.objects.insert(pn, checked);
                        }
                        None => {
                            unchecked.insert(pn);
                        }
                    }
                }
            }
            out.params.retain(|n| !unconverted.contains(n));
            out.objects.retain(|n, _| !unchecked.contains(n));
        }
        out
    }
}

/// The patterns of a list of API paths.
pub(crate) fn patterns(paths: &[String]) -> Vec<PathPattern> {
    paths
        .iter()
        .filter_map(|p| PathPattern::parse(p).ok())
        .collect()
}

/// A decorated parameter: its function, the function its decorators are values of, and the
/// decorator.
struct Decorated<'f> {
    f: u32,
    func: &'f Function,
    parent: u32,
    decorator: &'f Decorator,
}

/// What a function gets of a request under more than one name, so that it may write into the one
/// and read the other.
#[derive(Default)]
struct GivenTwice {
    /// Some parameter is the request itself.
    whole: bool,
    /// The paths that the decorators of several parameters have.
    by: FxHashSet<PathId>,
}

impl GivenTwice {
    /// Whether the value of a decorator with these paths has another name.
    fn has(&self, paths: &[PathId]) -> bool {
        self.whole || paths.iter().any(|p| self.by.contains(p))
    }
}

/// What the values of a scan are, as far as the code shows it.
pub(crate) struct Look<'e, 's, 'a> {
    pub env: &'e Env<'s, 'a>,
    pub t: &'e Tables,
    pub st: &'e Static,
    pub facts: &'e NodeFacts,
    pub calls: &'e [CallInfo<'s>],
    /// The application each module belongs to ([`crate::request_forgery::applications`]).
    pub applications: &'e [u32],
    /// The literals that hold something else than they are written with, once they are asked for
    /// ([`Look::is_changed`]).
    pub changed: OnceCell<FxHashSet<u32>>,
}

impl<'a> Look<'_, '_, 'a> {
    fn facts_of(&self, n: u32) -> Option<&Facts> {
        self.facts.get(n as usize)
    }

    /// The call of a decorator, a value of function `parent`.
    pub fn decorator_call(&self, parent: u32, d: &Decorator) -> Option<&'a Call> {
        self.env.prog.func(parent).call(d.call?)
    }

    /// The API paths of a decorator, and of what it calls.
    fn decorator_paths(&self, parent: u32, d: &Decorator) -> Vec<PathId> {
        let callee = self.decorator_call(parent, d).map(|c| c.callee);
        [Some(d.value), callee]
            .into_iter()
            .flatten()
            .filter_map(|v| self.facts_of(self.env.prog.node(parent, v)?))
            .flat_map(|f| f.paths.iter().copied())
            .collect()
    }

    /// True when an argument of a decorator converts.
    fn is_argument(&self, parent: u32, d: &Decorator, converters: &[Converter]) -> bool {
        self.decorator_call(parent, d).is_some_and(|call| {
            call.args
                .iter()
                .filter(|a| a.spread.is_none())
                .filter_map(|a| self.env.prog.node(parent, a.value))
                .any(|n| self.converts(n, converters))
        })
    }

    /// The decorators of a parameter's function and of its class that `decorators` lists, each
    /// with the function it is a value of.
    fn shared<'f>(&self, at: &Decorated<'f>, decorators: &[String]) -> Vec<(u32, &'f Decorator)>
    where
        'a: 'f,
    {
        if decorators.is_empty() {
            return Vec::new();
        }
        let prog = self.env.prog;
        let m = prog.fn_module(at.f);
        let class = at
            .func
            .class
            .and_then(|c| prog.module(m).classes.get(c as usize));
        let of_class = class
            .and_then(|c| Some((prog.gfn(m, c.def_func)?, c.decorators.as_slice())))
            .into_iter()
            .flat_map(|(g, written)| written.iter().map(move |d| (g, d)));
        let of_function = at.func.decorators.iter().map(|d| (at.parent, d));
        of_function
            .chain(of_class)
            .filter(|&(g, d)| {
                let call = self.decorator_call(g, d);
                call.and_then(|c| prog.node(g, c.callee))
                    .is_some_and(|n| self.is_only(n, decorators))
            })
            .collect()
    }

    /// True when an argument of the decorator, or of one that its function or its class has for
    /// every parameter, is one of these converters.
    fn is_named(&self, at: &Decorated<'_>, c: &Conversions, by: &[Converter]) -> bool {
        self.is_argument(at.parent, at.decorator, by)
            || self
                .shared(at, &c.decorators)
                .iter()
                .any(|(g, d)| self.is_argument(*g, d, by))
    }

    /// True when all that converts the parameter's value by name is known: what a pipe of the
    /// program makes of a checked object nobody checked.
    fn has_known_converters(
        &self,
        at: &Decorated<'_>,
        c: &Conversions,
        known: &[&[Converter]],
    ) -> bool {
        let prog = self.env.prog;
        let is_known = |g: u32, d: &Decorator, name_first: bool| {
            let args = self.decorator_call(g, d).map_or(&[][..], |c| &c.args);
            args.iter().enumerate().all(|(i, a)| {
                let Some(n) = prog.node(g, a.value).filter(|_| a.spread.is_none()) else {
                    return false;
                };
                known.iter().any(|by| self.converts(n, by))
                    || (name_first
                        && i == 0
                        && matches!(
                            needed_const_of(self.env, self.t, self.st, n),
                            Some(Const::Str(_))
                        ))
            })
        };
        is_known(at.parent, at.decorator, true)
            && self
                .shared(at, &c.decorators)
                .iter()
                .all(|(g, d)| is_known(*g, d, false))
    }

    /// What a function gets of a request under more than one name.
    fn given_twice(&self, func: &Function, parent: u32, fields: &FieldChecks) -> GivenTwice {
        let request = patterns(&fields.request);
        let mut out = GivenTwice::default();
        let mut once: FxHashSet<PathId> = FxHashSet::default();
        for d in &func.param_decorators {
            let mut paths = self.decorator_paths(parent, &d.decorator);
            paths.sort_unstable();
            paths.dedup();
            for p in paths {
                let path = self.t.paths.get(p);
                out.whole |= request.iter().any(|x| x.matches(path));
                if !once.insert(p) {
                    out.by.insert(p);
                }
            }
        }
        out
    }

    /// True when a decorator names a value and its parameter is declared as a type it is
    /// converted to.
    fn is_declared(&self, at: &Decorated<'_>, param: &Param, to: &DeclaredConversion) -> bool {
        let prog = self.env.prog;
        let is_type = param
            .annotation
            .as_ref()
            .is_some_and(|a| to.types.iter().any(|x| *x == *a.text));
        is_type
            && self
                .decorator_call(at.parent, at.decorator)
                .is_some_and(|call| {
                    let node = |v| prog.node(at.parent, v);
                    let first = call.args.first().filter(|a| a.spread.is_none());
                    let name = first
                        .and_then(|a| needed_const_of(self.env, self.t, self.st, node(a.value)?));
                    node(call.callee).is_some_and(|n| self.is_only(n, &to.paths.to_vec()))
                        && matches!(name, Some(Const::Str(name)) if !name.is_empty())
                })
    }

    /// The class of the scan parameter node `pn` is declared as, when the framework knows it too:
    /// the compiler hands it the class itself, no union, no part of a class and no name that is
    /// imported or exported as a type.
    fn declared_class(&self, pn: u32, param: &Param) -> Option<u32> {
        let written = param.annotation.as_ref()?;
        let is_name = written
            .name
            .as_ref()
            .is_some_and(|name| *name == written.text);
        if !is_name || self.st.ann_as_type.contains(&pn) {
            return None;
        }
        match self.st.ann.get(&pn)?.ents.as_slice() {
            [Ent::Instance { class, .. }] => Some(*class),
            _ => None,
        }
    }

    /// True when a value is the result of calling one of these functions, whose conditions hold.
    pub fn is_call_of(&self, n: u32, functions: &[Converter]) -> bool {
        let call = self.env.prog.value(n).map(|v| &v.kind);
        matches!(call, Some(ValueKind::Call { .. })) && self.converts(n, functions)
    }

    /// True when a value is, or is the result of calling, nothing but what one of these patterns
    /// names.
    pub fn is_made_by(&self, n: u32, patterns: &[String]) -> bool {
        let prog = self.env.prog;
        let g = prog.value_fn.get(n as usize).copied();
        let callee = match (prog.value(n).map(|v| &v.kind), g) {
            (Some(ValueKind::Call { call }), Some(g)) => {
                let call = prog.func(g).call(*call);
                call.and_then(|c| prog.node(g, c.callee))
            }
            _ => Some(n),
        };
        callee.is_some_and(|n| self.is_only(n, patterns))
    }

    /// The application a module belongs to.
    pub fn application(&self, m: u32) -> u32 {
        self.applications
            .get(m as usize)
            .copied()
            .unwrap_or(u32::MAX)
    }

    /// What an object provides under a name of `p`: `None` when it provides nothing under one,
    /// `Some(None)` when the code does not show what.
    pub fn provided(&self, n: u32, p: &Provided) -> Option<Option<u32>> {
        let ValueKind::Container { entries, .. } = &self.env.prog.value(n)?.kind else {
            return None;
        };
        let g = *self.env.prog.value_fn.get(n as usize)?;
        let under = entries.iter().find_map(|x| match &x.key {
            Some(EntryKey::Name { name }) if *name == p.under => self.env.prog.node(g, x.value),
            _ => None,
        })?;
        if !self.is_only(self.written(under)?, &p.names) {
            return None;
        }
        let given = |name: &String| self.option(n, name).flatten();
        Some(p.given_as.iter().find_map(given))
    }

    /// The items of the list that an options object gives for a name, where the code shows it. A
    /// list spread into it is left out.
    pub fn listed(&self, options: u32, name: &str) -> Vec<u32> {
        let prog = self.env.prog;
        let list = self.option(options, name).flatten();
        let Some(list) = list.and_then(|n| self.written(n)) else {
            return Vec::new();
        };
        let (Some(ValueKind::Container { entries, .. }), Some(&g)) = (
            prog.value(list).map(|v| &v.kind),
            prog.value_fn.get(list as usize),
        ) else {
            return Vec::new();
        };
        let items = entries.iter().filter(|e| e.key.is_none());
        items.filter_map(|e| prog.node(g, e.value)).collect()
    }

    /// The one class of the scan that a value names.
    pub fn class_of(&self, n: u32) -> Option<u32> {
        let n = self.written(n)?;
        let is_name = matches!(
            self.env.prog.value(n)?.kind,
            ValueKind::Class { .. } | ValueKind::Import { .. } | ValueKind::Global { .. }
        );
        match self.facts_of(n)?.ents.as_slice() {
            [Ent::Class(class)] if is_name => Some(*class),
            _ => None,
        }
    }

    /// The one function of the scan that a call surely runs to its end before the code goes on.
    /// Its callee is the name of the function, no parameter that may hold another one.
    pub fn only_function(&self, gc: u32) -> Option<u32> {
        let prog = self.env.prog;
        let g = *prog.call_fn.get(gc as usize)?;
        let call = prog.call(gc);
        let info = self.calls.get(gc as usize).filter(|c| !c.name_based)?;
        let [target] = &*info.targets else {
            return None;
        };
        let callee = self.written(prog.node(g, call.callee)?)?;
        let is_name = matches!(
            prog.value(callee)?.kind,
            ValueKind::Func { .. } | ValueKind::Import { .. } | ValueKind::Global { .. }
        );
        let func = prog.func(target.func);
        let next = prog.func(g).value(call.result.checked_add(1)?);
        let is_awaited = next
            .is_some_and(|v| matches!(v.kind, ValueKind::Await { value } if value == call.result));
        let runs = is_name
            && target.kind == TargetKind::Direct
            && !func.is_generator
            && (!func.is_async || is_awaited);
        runs.then_some(target.func)
    }

    /// The value behind the names and the `await`s it goes through.
    pub fn awaited(&self, n: u32) -> Option<u32> {
        let mut n = n;
        for _ in 0..=MAX_CONSTANT_DEPTH {
            n = self.written(n)?;
            let Some(ValueKind::Await { value }) = self.env.prog.value(n).map(|v| &v.kind) else {
                return Some(n);
            };
            n = self
                .env
                .prog
                .node(*self.env.prog.value_fn.get(n as usize)?, *value)?;
        }
        self.env.hits.note(Bound::NeededConstantDepth, n);
        None
    }

    /// The value a name stands for, or the value itself: a name bound once, in this module or in
    /// the one it is imported from.
    pub fn written(&self, n: u32) -> Option<u32> {
        let mut n = n;
        for _ in 0..=MAX_CONSTANT_DEPTH {
            let next = if let Some(slot) = self.t.node_slot(n) {
                self.t.slots.static_sources.get(slot as usize)?.as_slice()
            } else {
                match self.env.prog.value(n)?.kind {
                    ValueKind::Global { .. }
                    | ValueKind::Import { .. }
                    | ValueKind::Capture { .. } => {
                        let Some(r) = self.st.res.get(&n).filter(|r| r.facts.is_empty()) else {
                            return Some(n);
                        };
                        r.nodes.as_slice()
                    }
                    _ => return Some(n),
                }
            };
            match next {
                [one] => n = *one,
                _ => return None,
            }
        }
        self.env.hits.note(Bound::NeededConstantDepth, n);
        None
    }

    /// Whether a value is nothing but what one of these patterns names; `None` when none names it.
    pub fn named(&self, n: u32, patterns: &[PathPattern]) -> Option<bool> {
        let f = self.facts_of(n)?;
        let is_named = |&p: &PathId| {
            let path = self.t.paths.get(p);
            patterns.iter().any(|x| x.matches(path))
        };
        f.paths
            .iter()
            .any(is_named)
            .then(|| f.ents.is_empty() && !at_cap(self.env, f) && f.paths.iter().all(is_named))
    }

    /// True when a value is known, and is nothing but what one of these patterns names.
    pub fn is_only(&self, n: u32, names: &[String]) -> bool {
        let is_known = self.facts_of(n).is_some_and(|f| !f.paths.is_empty());
        is_known && self.named(n, &patterns(names)) == Some(true)
    }

    /// True when a value is the class of a converter, or an object built of it, and the
    /// converter's conditions hold.
    pub fn converts(&self, n: u32, converters: &[Converter]) -> bool {
        let prog = self.env.prog;
        let Some(n) = self.written(n) else {
            return false;
        };
        let g = prog.value_fn.get(n as usize).copied();
        let built = match (prog.value(n).map(|v| &v.kind), g) {
            (Some(ValueKind::Call { call }), Some(g)) => {
                prog.func(g).call(*call).map(|call| (g, call))
            }
            _ => None,
        };
        let class = match built {
            Some((g, call)) => prog.node(g, call.callee),
            None => Some(n),
        };
        class.is_some_and(|class| {
            converters.iter().any(|x| {
                self.is_only(class, &x.paths.to_vec())
                    && x.when.iter().all(|c| self.holds(built, c))
            })
        })
    }

    /// True when a condition on the arguments an object is built with provably holds.
    fn holds(&self, built: Option<(u32, &Call)>, c: &ArgCondition) -> bool {
        let given = match (built, &c.arg, &c.field) {
            (None, ..) => Some(None),
            (Some((g, call)), Some(arg), Some(field)) => {
                let is_spread = call.args.iter().any(|a| a.spread.is_some());
                match args_for_ref(call, arg).as_slice() {
                    _ if is_spread => None,
                    [] => Some(None),
                    [options] => {
                        let options = self.env.prog.node(g, *options);
                        options.and_then(|n| self.option(n, field))
                    }
                    _ => None,
                }
            }
            _ => None,
        };
        match given {
            None => false,
            Some(None) => c.absent == Some(true),
            Some(Some(value)) => {
                let equals = |lit| {
                    needed_const_of(self.env, self.t, self.st, value)
                        .is_some_and(|k| literal_eq(k, lit, c.ignore_case))
                };
                let named = |path: &String| {
                    let value = self.written(value);
                    value.is_some_and(|n| self.is_only(n, std::slice::from_ref(path)))
                };
                c.absent.is_none()
                    && c.equals.as_ref().is_none_or(equals)
                    && c.path.as_ref().is_none_or(named)
            }
        }
    }

    /// Whether a literal may hold something else than it is written with and than what is stored
    /// into it by a name: the code stores into it under a computed name, or hands it, or a literal
    /// it stands in, to a function (`Object.assign(options, more)`). The functions of the libraries
    /// that the rows on conversions name take options and leave them as they are. What test code
    /// does to it is nothing to the application.
    fn is_changed(&self, literal: u32) -> bool {
        self.changed
            .get_or_init(|| self.changed_literals())
            .contains(&literal)
    }

    fn changed_literals(&self) -> FxHashSet<u32> {
        let prog = self.env.prog;
        let families = [LangFamily::Python, LangFamily::Js];
        let rows = families.iter().flat_map(|&f| self.env.specs.conversions(f));
        let libraries: BTreeSet<String> = rows.flat_map(Conversions::libraries).collect();
        let takes_options = |callee: u32| {
            let facts = self.facts_of(callee);
            facts.is_some_and(|f| {
                let is_of_library = |&p: &PathId| {
                    let library = self.t.paths.get(p).split_once('.').map(|(first, _)| first);
                    library.is_some_and(|name| libraries.contains(name))
                };
                f.ents.is_empty() && !f.paths.is_empty() && f.paths.iter().all(is_of_library)
            })
        };
        let tests = TestCode::new(prog, self.env.opts);
        let mut open: Vec<u32> = Vec::new();
        for g in 0..prog.fns.len() as u32 {
            if tests.in_scope(prog.fn_module(g)) {
                continue;
            }
            let func = prog.func(g);
            let node = |v| prog.node(g, v);
            for s in &func.stores {
                if let StoreTarget::Index { base, .. } = &s.target {
                    open.extend(node(*base));
                }
            }
            for call in &func.calls {
                if !node(call.callee).is_some_and(takes_options) {
                    let given = call.args.iter().map(|a| a.value).chain(call.receiver);
                    open.extend(given.filter_map(node));
                }
            }
        }
        let mut out: FxHashSet<u32> = FxHashSet::default();
        while let Some(n) = open.pop() {
            let ents = self.facts_of(n).into_iter().flat_map(|f| &f.ents);
            let objects = ents.filter_map(|e| match e {
                Ent::Obj(o) => Some(*o),
                _ => None,
            });
            for n in objects.chain(self.written(n)) {
                let Some(ValueKind::Container { entries, .. }) = prog.value(n).map(|v| &v.kind)
                else {
                    continue;
                };
                if let Some(&g) = prog.value_fn.get(n as usize).filter(|_| out.insert(n)) {
                    let held = entries.iter().filter(|e| e.key != Some(EntryKey::Spread));
                    open.extend(held.filter_map(|e| prog.node(g, e.value)));
                }
            }
        }
        out
    }

    /// The value an options object gives for a name, `Some(None)` when it gives none, or `None`
    /// when the code does not show it.
    fn option(&self, options: u32, name: &str) -> Option<Option<u32>> {
        let prog = self.env.prog;
        let n = self.written(options)?;
        let ValueKind::Container { entries, .. } = &prog.value(n)?.kind else {
            return None;
        };
        if self.is_changed(n) {
            return None;
        }
        let g = *prog.value_fn.get(n as usize)?;
        let mut given = None;
        for e in entries {
            let Some(EntryKey::Name { name: key }) = &e.key else {
                return None;
            };
            if key == name {
                given = Some(prog.node(g, e.value)?);
            }
        }
        let stored = self.t.names.lookup(name).is_some_and(|name| {
            let key = SlotKey::Obj { node: n, name };
            self.t.slots.get(&key).is_some()
        });
        (!stored).then_some(given)
    }
}
