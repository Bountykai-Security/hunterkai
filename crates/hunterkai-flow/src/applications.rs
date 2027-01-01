//! Where an application names what converts the values of all its functions, and which
//! applications do (`everywhere` of [`hunterkai_specs::checked_types::Conversions`]).
//!
//! A web framework lets the code that creates an application name converters for all of it
//! (`app.useGlobalPipes(pipe)`), or a class of the application provide one. Either does nothing
//! where it does not happen, or not to this application, so the answer is given only where the
//! code shows that it does:
//!
//! * **Named by a call.** It is made on the very object the function has created, in that function
//!   or in one that function hands the object to by its name. Nothing starts the application
//!   before the call, and the call runs whenever the object is created and whenever it is started
//!   ([`hunterkai_ir::Function::conditional`]).
//! * **Provided by a class.** The application is created of one class of the scan, and that class,
//!   or one its settings include, lists the converter in the settings its decorator gives it.
//!
//! An application is known by its place in the import graph
//! ([`crate::request_forgery::applications`]). A converter is in effect in a part of that graph
//! when the code of the part creates an application and every one it creates has the converter. An
//! application without it that is created of something the scan does not know (a parameter, a
//! module loaded by `import(...)`) may serve any code: then it is in effect nowhere. A function of
//! a library that is given the class of an application (`createHandler(AppModule)`) may create one
//! too, and names no converter for it. What test code creates, names or starts does not count.

use std::collections::BTreeMap;

use hunterkai_core::LangFamily;
use hunterkai_ir::{
    Arg, Call, CallKind, Entry, EntryKey, ParamKind, StoreTarget, ValueId, ValueKind,
};
use hunterkai_specs::checked_types::{Converter, Everywhere, Provided};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::calls::port_nodes;
use crate::converted::{Look, patterns};
use crate::facts::Ent;
use crate::test_code::TestCode;

/// One place that creates an application.
struct Created {
    /// The new application (a node).
    app: u32,
    /// The part of the import graph it is created in.
    part: u32,
    /// The class of the scan it is created of.
    class: Option<u32>,
    /// The call creates an application and nothing else.
    sure: bool,
}

/// The applications of a scan, and where they name or provide converters.
#[derive(Default)]
pub(crate) struct Applications {
    created: Vec<Created>,
    /// Every call that names converters for an application, or may, with the part it stands in and its
    /// arguments, `None` for one the code does not show.
    naming: Vec<(u32, Vec<Option<u32>>)>,
    /// Those that surely run on an application in time: the index in `naming`, and the application
    /// or the parameter that holds it.
    named_on: Vec<(usize, u32)>,
    /// A parameter a function surely gets an application in, and that application.
    handed: Vec<(u32, u32)>,
    /// Every object that provides a converter under one of the names, with its part, and what it
    /// gives when the code shows it.
    objects: Vec<(u32, Option<u32>)>,
    /// What the settings of a class list: the class, and what an object of the list gives.
    provided: Vec<(u32, u32)>,
    /// The classes whose settings include a class.
    included_by: FxHashMap<u32, Vec<u32>>,
}

impl Applications {
    /// The applications of one language family.
    pub fn of(look: &Look<'_, '_, '_>, fam: LangFamily, e: &Everywhere) -> Applications {
        let prog = look.env.prog;
        let tests = TestCode::new(prog, look.env.opts);
        let runs =
            |m: u32| prog.fam.get(m as usize).copied().flatten() == Some(fam) && !tests.in_scope(m);
        let mut out = Applications::default();
        let (created_by, names, started_by) = (
            patterns(&e.created_by),
            patterns(&e.calls),
            patterns(&e.started_by),
        );
        // A call of one of these methods may be one on an application whatever type the code
        // declares (`app: any`). It is another one where the receiver itself says so: what a
        // library gives.
        let (naming_methods, starting_methods) = (methods(&e.calls), methods(&e.started_by));
        let may_be = |call: &Call, of: &FxHashSet<&str>| {
            call.method.as_ref().is_some_and(|m| of.contains(&**m))
        };
        let is_other = |g: u32, call: &Call| {
            let receiver = call.receiver.and_then(|v| look.awaited(prog.node(g, v)?));
            let kind = receiver.and_then(|n| Some(&prog.value(n)?.kind));
            matches!(
                kind,
                Some(ValueKind::Import { .. } | ValueKind::Global { .. } | ValueKind::Call { .. })
            )
        };
        let mut naming: FxHashMap<u32, usize> = FxHashMap::default();
        let mut starting: Vec<u32> = Vec::new();
        for gc in 0..prog.n_calls() {
            let g = prog.call_fn[gc as usize];
            let m = prog.fn_module(g);
            let call = prog.call(gc);
            let Some(callee) = prog.node(g, call.callee).filter(|_| runs(m)) else {
                continue;
            };
            if let Some(sure) = look.named(callee, &created_by)
                && let Some(app) = prog.node(g, call.result)
            {
                let of = call.args.first().filter(|a| a.spread.is_none());
                out.created.push(Created {
                    app,
                    part: look.application(m),
                    class: of
                        .and_then(|a| prog.node(g, a.value))
                        .and_then(|n| look.class_of(n)),
                    sure,
                });
            }
            let named = look.named(callee, &names);
            if named.is_some() || may_be(call, &naming_methods) {
                let args = call.args.iter();
                let given = args.map(|a| prog.node(g, a.value).filter(|_| a.spread.is_none()));
                if named == Some(true) {
                    naming.insert(gc, out.naming.len());
                }
                out.naming.push((look.application(m), given.collect()));
            }
            if look.named(callee, &started_by).is_some()
                || (may_be(call, &starting_methods) && !is_other(g, call))
            {
                starting.push(gc);
            }
        }
        if out.created.is_empty() {
            return out;
        }
        if let Some(p) = &e.provided {
            out.created_elsewhere(look, &runs, e, p);
        }
        if !naming.is_empty() {
            let starts = Starts::of(look, &runs, starting);
            out.follow(look, &naming, &starts);
        }
        if let Some(p) = &e.provided {
            out.read_settings(look, &runs, p);
        }
        out
    }

    /// The calls of libraries that are given the class of an application: each may create one, of
    /// which the code shows no more. A call that is given an application, one within the
    /// decorator of a class and one that makes an item of the classes another includes create none.
    fn created_elsewhere(
        &mut self,
        look: &Look<'_, '_, '_>,
        runs: &impl Fn(u32) -> bool,
        e: &Everywhere,
        p: &Provided,
    ) {
        let prog = look.env.prog;
        let known = patterns(&e.not_created_by);
        let of_methods = e.calls.iter().filter_map(|c| Some(c.rsplit_once('.')?.0));
        let application = patterns(&of_methods.map(str::to_string).collect::<Vec<_>>());
        let (classes, decorated) = settled_classes(look, p);
        if classes.is_empty() {
            return;
        }
        let created_by = patterns(&e.created_by);
        let given = Given::of(look, &classes);
        let included = included(look, p);
        for gc in 0..prog.n_calls() {
            let g = prog.call_fn[gc as usize];
            let m = prog.fn_module(g);
            let call = prog.call(gc);
            let Some(info) = look.calls.get(gc as usize).filter(|_| runs(m)) else {
                continue;
            };
            if !(info.targets.is_empty() || info.name_based)
                || !info.propagators.is_empty()
                || !info.sanitizers.is_empty()
                || call.kind == CallKind::Decorator
            {
                continue;
            }
            let args: Vec<u32> = call
                .args
                .iter()
                .filter_map(|a| prog.node(g, a.value))
                .collect();
            let class = args.iter().find_map(|&n| given.class(look, n));
            let nodes = prog.node(g, call.callee).zip(prog.node(g, call.result));
            let Some((class, (callee, app))) = class.zip(nodes) else {
                continue;
            };
            let creates_none = included.contains(&app)
                || look.named(callee, &known) == Some(true)
                || look.named(callee, &created_by).is_some()
                || args.iter().any(|&n| look.named(n, &application).is_some())
                || decorated
                    .get(&g)
                    .is_some_and(|places| is_within(places, call));
            if !creates_none {
                self.created.push(Created {
                    app,
                    part: look.application(m),
                    class: Some(class),
                    sure: false,
                });
            }
        }
    }

    /// The parts of the import graph where one of the converters `by` is in effect. With `known`,
    /// a part whose code names or provides something else than these is left out.
    pub fn with(
        &self,
        look: &Look<'_, '_, '_>,
        by: &[Converter],
        known: &[&[Converter]],
    ) -> FxHashSet<u32> {
        let is_known = |n: Option<u32>| {
            known.is_empty() || n.is_some_and(|n| known.iter().any(|by| look.converts(n, by)))
        };
        let mut unknown: FxHashSet<u32> = FxHashSet::default();
        for (part, given) in &self.naming {
            if !given.iter().all(|&n| is_known(n)) {
                unknown.insert(*part);
            }
        }
        for &(part, given) in &self.objects {
            if !is_known(given) {
                unknown.insert(part);
            }
        }
        // From the calls back to the applications they are made on.
        let mut holders: FxHashMap<u32, Vec<u32>> = FxHashMap::default();
        for &(param, app) in &self.handed {
            holders.entry(param).or_default().push(app);
        }
        let named = self.named_on.iter().filter(|(i, _)| {
            let given = self.naming.get(*i).into_iter().flat_map(|(_, g)| g);
            given.flatten().any(|&n| look.converts(n, by))
        });
        let named = closure(named.map(|&(_, app)| app).collect(), &holders);
        let provided = self.provided.iter().filter(|(_, n)| look.converts(*n, by));
        let provided = closure(provided.map(|&(c, _)| c).collect(), &self.included_by);
        let mut parts: BTreeMap<u32, bool> = BTreeMap::new();
        for c in &self.created {
            let has = c.sure
                && (named.contains(&c.app) || c.class.is_some_and(|c| provided.contains(&c)))
                && !unknown.contains(&c.part);
            if !has && c.class.is_none() {
                return FxHashSet::default();
            }
            *parts.entry(c.part).or_insert(true) &= has;
        }
        let parts = parts.into_iter().filter(|&(_, all)| all);
        parts.map(|(part, _)| part).collect()
    }

    /// Follow the applications from the functions that create them into the functions they are
    /// handed to, and find the calls that name converters on them.
    fn follow(&mut self, look: &Look<'_, '_, '_>, naming: &FxHashMap<u32, usize>, starts: &Starts) {
        let prog = look.env.prog;
        let apps: FxHashSet<u32> = self.created.iter().map(|c| c.app).collect();
        let mut seen: FxHashSet<u32> = FxHashSet::default();
        let mut open: Vec<u32> = self
            .created
            .iter()
            .filter_map(|c| prog.value_fn.get(c.app as usize).copied())
            .collect();
        while let Some(g) = open.pop() {
            if !seen.insert(g) {
                continue;
            }
            let base = prog.fns[g as usize].vbase;
            // The application, or a parameter that may hold it, behind a value of this function.
            let app_of = |v: ValueId| {
                let n = look.awaited(prog.node(g, v)?)?;
                let is_param =
                    || matches!(prog.value(n)?.kind, ValueKind::Param { .. }).then_some(());
                let is_own = prog.value_fn.get(n as usize) == Some(&g);
                (is_own && (apps.contains(&n) || is_param().is_some())).then_some(n)
            };
            let body = Body::of(look, g, starts);
            for c in &body.calls {
                let call = prog.call(c.call);
                // It runs whenever the application is created, and whenever it is started, which
                // no call before `end` does.
                let runs = |app: u32, end: ValueId| {
                    let within = |v: ValueId| c.within.is_none_or(|(a, b)| (a..b).contains(&v));
                    let app = app - base;
                    let first = body.starts.partition_point(|&v| v < app);
                    within(app)
                        && body.starts.last().is_none_or(|&last| within(last))
                        && body.starts.get(first).is_none_or(|&first| end <= first)
                };
                if let Some(&i) = naming.get(&c.call) {
                    let app = call.receiver.and_then(app_of);
                    if let Some(app) = app.filter(|&app| runs(app, call.result.saturating_add(1))) {
                        self.named_on.push((i, app));
                    }
                    continue;
                }
                let Some(target) = look.only_function(c.call) else {
                    continue;
                };
                let by_place = |a: &&Arg| a.spread.is_none() && a.keyword.is_none();
                let given = call.args.iter().take_while(by_place);
                for (arg, param) in given.zip(&prog.func(target).params) {
                    // The function may start the application itself, after it has named
                    // converters.
                    let Some(app) = app_of(arg.value).filter(|&app| runs(app, call.result)) else {
                        continue;
                    };
                    let param = Some(param).filter(|p| p.kind == ParamKind::Positional);
                    if let Some(p) = param.and_then(|p| prog.node(target, p.value)) {
                        self.handed.push((p, app));
                        open.push(target);
                    }
                }
            }
        }
    }

    /// Read what the settings of the classes provide and include.
    fn read_settings(
        &mut self,
        look: &Look<'_, '_, '_>,
        runs: &impl Fn(u32) -> bool,
        p: &Provided,
    ) {
        let prog = look.env.prog;
        for (g, n, kind) in values_of(look) {
            let m = prog.fn_module(g);
            if matches!(kind, ValueKind::Container { .. })
                && runs(m)
                && let Some(given) = look.provided(n, p)
            {
                self.objects.push((look.application(m), given));
            }
        }
        if self.objects.is_empty() {
            return;
        }
        for (c, info) in prog.classes.iter().enumerate() {
            let c = c as u32;
            let Some(g) = prog
                .gfn(info.module, info.class.def_func)
                .filter(|_| runs(info.module))
            else {
                continue;
            };
            for d in &info.class.decorators {
                let settings = look.decorator_call(g, d).and_then(|call| {
                    let is_known = look.is_only(prog.node(g, call.callee)?, &p.decorators);
                    let first = call
                        .args
                        .first()
                        .filter(|a| is_known && a.spread.is_none())?;
                    prog.node(g, first.value)
                });
                let Some(settings) = settings else {
                    continue;
                };
                for n in look.listed(settings, &p.list) {
                    let given = look.written(n).and_then(|n| look.provided(n, p));
                    if let Some(given) = given.flatten() {
                        self.provided.push((c, given));
                    }
                }
                for n in look.listed(settings, &p.includes) {
                    if let Some(included) = look.class_of(n) {
                        self.included_by.entry(included).or_default().push(c);
                    }
                }
            }
        }
    }
}

/// Where each value goes, in the order of the values: a scan has as many ways as values, so they
/// stand in one list and not in one for each value.
struct Ways<T>(Vec<(u32, T)>);

impl<T: Copy> Ways<T> {
    fn of(mut ways: Vec<(u32, T)>) -> Ways<T> {
        ways.sort_by_key(|&(from, _)| from);
        Ways(ways)
    }

    /// The ways from value `n`, in the order they were found.
    fn from(&self, n: u32) -> impl Iterator<Item = T> {
        let first = self.0.partition_point(|&(from, _)| from < n);
        let rest = self.0.get(first..).into_iter().flatten();
        rest.take_while(move |&&(from, _)| from == n)
            .map(|&(_, to)| to)
    }
}

/// The values that may be the class of an application, or hold one: the class itself, an object it
/// is written in or put into, a function that gives it back, and what a function of the scan gets
/// of any of these.
#[derive(Default)]
struct Given<'a> {
    /// The class a value may be.
    is: FxHashMap<u32, u32>,
    /// The class an object holds, and the name it is under where it is one name alone.
    holds: FxHashMap<u32, (u32, Option<&'a str>)>,
}

impl<'a> Given<'a> {
    fn of(look: &Look<'_, '_, 'a>, classes: &FxHashSet<u32>) -> Given<'a> {
        let prog = look.env.prog;
        // Where a value goes: into an object under a name, into a parameter or the arguments a
        // list is spread into, and what is read of it under a name.
        let mut into: Vec<(u32, (u32, Option<&'a str>))> = Vec::new();
        let mut passed: Vec<(u32, u32)> = Vec::new();
        let mut reads: Vec<(u32, (u32, &'a str))> = Vec::new();
        let mut is: Vec<(u32, u32)> = Vec::new();
        let literal = |n: u32| look.written(n).filter(|&w| w != n);
        for (g, n, kind) in values_of(look) {
            let facts = look.facts.get(n as usize);
            let ents = facts.into_iter().flat_map(|f| &f.ents);
            is.extend(ents.filter_map(|e| match e {
                Ent::Class(c) if classes.contains(c) => Some((n, *c)),
                _ => None,
            }));
            match kind {
                ValueKind::Container { entries, .. } => {
                    for x in entries {
                        let name = match &x.key {
                            Some(EntryKey::Name { name }) => Some(name.as_str()),
                            _ => None,
                        };
                        if let Some(value) = prog.node(g, x.value) {
                            for value in [Some(value), literal(value)].into_iter().flatten() {
                                into.push((value, (n, name)));
                            }
                        }
                    }
                }
                ValueKind::Field { base, name } => {
                    if let Some(base) = prog.node(g, *base) {
                        let base = look.written(base).unwrap_or(base);
                        reads.push((base, (n, name.as_str())));
                    }
                }
                ValueKind::Spread { value } => {
                    if let Some(value) = prog.node(g, *value) {
                        for value in [Some(value), literal(value)].into_iter().flatten() {
                            passed.push((value, n));
                        }
                    }
                }
                ValueKind::Func { func } => {
                    let Some(given) = prog.gfn(prog.fn_module(g), *func) else {
                        continue;
                    };
                    let returns = prog.func(given).returns.iter();
                    for value in returns.filter_map(|&v| prog.node(given, v)) {
                        for value in [Some(value), literal(value)].into_iter().flatten() {
                            into.push((value, (n, None)));
                        }
                    }
                }
                _ => {}
            }
        }
        // What the code puts into an object after it is written.
        let mut put = |value: Option<u32>, object: Option<u32>, name: Option<&'a str>| {
            let Some((value, object)) = value.zip(object) else {
                return;
            };
            let object = look.written(object).unwrap_or(object);
            for value in [Some(value), literal(value)].into_iter().flatten() {
                into.push((value, (object, name)));
            }
        };
        for g in 0..prog.fns.len() as u32 {
            for s in &prog.func(g).stores {
                let (base, name) = match &s.target {
                    StoreTarget::Field { base, name } => (base, Some(name.as_str())),
                    StoreTarget::Index { base, .. } => (base, None),
                    StoreTarget::Global { .. } | StoreTarget::Capture { .. } => continue,
                };
                put(prog.node(g, s.value), prog.node(g, *base), name);
            }
        }
        // A call with a model (`modules.push(AppModule)`).
        for (gc, info) in (0u32..).zip(look.calls) {
            if info.propagators.is_empty() {
                continue;
            }
            let Some(&g) = prog.call_fn.get(gc as usize) else {
                continue;
            };
            let call = prog.call(gc);
            let object = call.receiver.and_then(|r| prog.node(g, r));
            for a in &call.args {
                put(prog.node(g, a.value), object, None);
            }
        }
        for info in look.calls {
            for target in &info.targets {
                for &(value, port) in &target.ports {
                    let params = port_nodes(look.env, look.st, target.func, port);
                    for value in [Some(value), literal(value)].into_iter().flatten() {
                        passed.extend(params.iter().map(|&p| (value, p)));
                    }
                }
            }
        }
        let (into, passed, reads) = (Ways::of(into), Ways::of(passed), Ways::of(reads));
        let mut out = Given::default();
        // A value with the class it is, or that it holds under a name.
        let mut open: Vec<(u32, u32, Option<Option<&'a str>>)> =
            is.into_iter().map(|(n, c)| (n, c, None)).collect();
        while let Some((n, class, under)) = open.pop() {
            let is_new = match under {
                None => out.is.insert(n, class).is_none(),
                Some(name) => match out.holds.get_mut(&n) {
                    None => out.holds.insert(n, (class, name)).is_none(),
                    Some((_, before)) if before.is_none() || *before == name => false,
                    Some((_, before)) => before.take().is_some(),
                },
            };
            if !is_new {
                continue;
            }
            open.extend(into.from(n).map(|(l, name)| (l, class, Some(name))));
            let under = under.map(|_| out.holds.get(&n).and_then(|(_, name)| *name));
            open.extend(passed.from(n).map(|p| (p, class, under)));
            if let Some(under) = under {
                let of_name = |name: &str| under.is_none_or(|under| under == name);
                let reads = reads.from(n).filter(|(_, name)| of_name(name));
                open.extend(reads.map(|(read, _)| (read, class, None)));
            }
        }
        out
    }

    /// The class that a value may be or hold.
    fn class(&self, look: &Look<'_, '_, '_>, n: u32) -> Option<u32> {
        let nodes = [Some(n), look.awaited(n)];
        nodes.into_iter().flatten().find_map(|n| {
            let held = self.holds.get(&n).map(|(class, _)| class);
            self.is.get(&n).or(held).copied()
        })
    }
}

/// What the settings of classes list among the classes they include.
fn included(look: &Look<'_, '_, '_>, p: &Provided) -> FxHashSet<u32> {
    let prog = look.env.prog;
    let mut out: FxHashSet<u32> = FxHashSet::default();
    for (g, _, kind) in values_of(look) {
        let ValueKind::Container { entries, .. } = kind else {
            continue;
        };
        for x in entries {
            if !matches!(&x.key, Some(EntryKey::Name { name }) if *name == p.includes) {
                continue;
            }
            let list = prog.node(g, x.value).and_then(|n| look.written(n));
            let Some((list, &g)) = list.and_then(|n| Some((n, prog.value_fn.get(n as usize)?)))
            else {
                continue;
            };
            let items = entries_of(look, list).iter();
            let items = items.filter_map(|i| look.written(prog.node(g, i.value)?));
            out.extend(items);
        }
    }
    out
}

/// Where the decorators of classes stand, in order, by the function that applies them.
type Spans = FxHashMap<u32, Vec<(u32, u32)>>;

/// The classes to which a decorator of the row gives settings, and where all decorators of
/// classes stand.
fn settled_classes(look: &Look<'_, '_, '_>, p: &Provided) -> (FxHashSet<u32>, Spans) {
    let prog = look.env.prog;
    let mut classes: FxHashSet<u32> = FxHashSet::default();
    let mut spans: Spans = FxHashMap::default();
    for (c, info) in (0u32..).zip(&prog.classes) {
        let Some(g) = prog.gfn(info.module, info.class.def_func) else {
            continue;
        };
        for d in &info.class.decorators {
            let span = (d.span.start_byte, d.span.end_byte);
            spans.entry(g).or_default().push(span);
            let call = look.decorator_call(g, d);
            let callee = call.and_then(|call| prog.node(g, call.callee));
            if callee.is_some_and(|n| look.is_only(n, &p.decorators)) {
                classes.insert(c);
            }
        }
    }
    for spans in spans.values_mut() {
        spans.sort_unstable();
    }
    (classes, spans)
}

/// Whether a call stands within one of these places, which are in order and lie apart.
fn is_within(places: &[(u32, u32)], call: &Call) -> bool {
    let before = places.partition_point(|&(start, _)| start <= call.span.start_byte);
    let last = before.checked_sub(1).and_then(|i| places.get(i));
    last.is_some_and(|&(_, end)| call.span.end_byte <= end)
}

/// Every value of the scan with its function and its kind, in the order of the values.
fn values_of<'a>(look: &Look<'_, '_, 'a>) -> impl Iterator<Item = (u32, u32, &'a ValueKind)> {
    let prog = look.env.prog;
    (0..prog.fns.len() as u32).flat_map(move |g| {
        let values = (0u32..).zip(&prog.func(g).values);
        values.filter_map(move |(v, value)| Some((g, prog.node(g, v)?, &value.kind)))
    })
}

/// What a literal is written with.
fn entries_of<'a>(look: &Look<'_, '_, 'a>, n: u32) -> &'a [Entry] {
    match look.env.prog.value(n).map(|v| &v.kind) {
        Some(ValueKind::Container { entries, .. }) => entries,
        _ => &[],
    }
}

/// The names of the methods that the paths of a spec row end in.
fn methods(paths: &[String]) -> FxHashSet<&str> {
    let last = paths.iter().filter_map(|p| p.rsplit('.').next());
    last.flat_map(|names| names.trim_matches(['{', '}']).split(','))
        .map(str::trim)
        .collect()
}

/// What `next` leads to from `open`, with it.
fn closure(mut open: Vec<u32>, next: &FxHashMap<u32, Vec<u32>>) -> FxHashSet<u32> {
    let mut seen: FxHashSet<u32> = FxHashSet::default();
    while let Some(n) = open.pop() {
        if seen.insert(n) {
            open.extend(next.get(&n).into_iter().flatten());
        }
    }
    seen
}

/// What starts an application.
struct Starts {
    calls: FxHashSet<u32>,
    /// The functions that start one when they run, as far as calls are followed. One that only
    /// holds a function that does counts too.
    functions: FxHashSet<u32>,
}

impl Starts {
    fn of(look: &Look<'_, '_, '_>, runs: &impl Fn(u32) -> bool, starting: Vec<u32>) -> Starts {
        let prog = look.env.prog;
        let mut callers: FxHashMap<u32, Vec<u32>> = FxHashMap::default();
        for (gc, info) in look.calls.iter().enumerate() {
            let g = prog.call_fn[gc];
            if runs(prog.fn_module(g)) {
                for target in &info.targets {
                    callers.entry(target.func).or_default().push(g);
                }
            }
        }
        for g in 0..prog.fns.len() as u32 {
            let parent = prog.func(g).parent;
            if let Some(parent) = parent.and_then(|p| prog.gfn(prog.fn_module(g), p)) {
                callers.entry(g).or_default().push(parent);
            }
        }
        let first = starting.iter().map(|&gc| prog.call_fn[gc as usize]);
        Starts {
            functions: closure(first.collect(), &callers),
            calls: starting.into_iter().collect(),
        }
    }

    /// True when call `gc` may start an application, itself or by a function it runs or is given.
    fn by(&self, look: &Look<'_, '_, '_>, gc: u32) -> bool {
        let prog = look.env.prog;
        let g = prog.call_fn[gc as usize];
        let targets = look.calls.get(gc as usize).map_or(&[][..], |c| &c.targets);
        let is_given = |v: ValueId| {
            let facts = prog.node(g, v).and_then(|n| look.facts.get(n as usize));
            let mut ents = facts.into_iter().flat_map(|f| &f.ents);
            ents.any(|e| matches!(e, Ent::Func(f) if self.functions.contains(f)))
        };
        self.calls.contains(&gc)
            || targets.iter().any(|t| self.functions.contains(&t.func))
            || prog.call(gc).args.iter().any(|a| is_given(a.value))
    }
}

/// A call of a function, and the innermost code around it that may not run.
struct Placed {
    call: u32,
    within: Option<(ValueId, ValueId)>,
}

/// The calls of a function in program order.
struct Body {
    calls: Vec<Placed>,
    /// The results of those that may start an application, in order.
    starts: Vec<ValueId>,
}

impl Body {
    fn of(look: &Look<'_, '_, '_>, g: u32, starts: &Starts) -> Body {
        let prog = look.env.prog;
        let func = prog.func(g);
        let mut out = Body {
            calls: Vec::with_capacity(func.calls.len()),
            starts: Vec::new(),
        };
        let mut ranges = func.conditional.iter().copied().peekable();
        let mut open: Vec<(ValueId, ValueId)> = Vec::new();
        let mut in_order: Vec<(u32, &Call)> = (0..).zip(&func.calls).collect();
        in_order.sort_by_key(|(_, c)| c.result);
        for (i, c) in in_order {
            let Some(call) = prog.gcall(g, i) else {
                continue;
            };
            while let Some(range) = ranges.next_if(|r| r.0 <= c.result) {
                open.push(range);
            }
            while open.last().is_some_and(|r| r.1 <= c.result) {
                open.pop();
            }
            out.calls.push(Placed {
                call,
                within: open.last().copied(),
            });
            if starts.by(look, call) {
                out.starts.push(c.result);
            }
        }
        out
    }
}
