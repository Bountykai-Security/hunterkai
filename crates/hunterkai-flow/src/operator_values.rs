//! Values that the code or whoever runs the program decides: what stands in the code, and what is
//! read from the settings of the program, which are the environment, the arguments of the process
//! and the settings object of a framework. The source rows of the spec packs name those that are
//! no text of the code ([`SourceLabel::Env`], [`SourceLabel::Cli`]).
//!
//! The parts of a URL ask this about an address that comes before a slash
//! ([`crate::url_parts::base_of`]). An address that somebody saved before, in a row of the
//! database, in a session or in a profile, chooses where a request goes as well as one that comes
//! with the request, and the program shows neither. So only a value that is known to be one of the
//! operator's counts as one.

use hunterkai_core::{EdgeTier, LangFamily};
use hunterkai_ir::{ContainerKind, Entry, EntryKey, ParamKind, StrPart, ValueId, ValueKind};
use hunterkai_specs::{PropagatorAtom, SourceLabel};
use rustc_hash::FxHashSet;
use smallvec::SmallVec;

use crate::bind::TargetKind;
use crate::call_results::only_returns;
use crate::calls::CallInfo;
use crate::facts::{Ent, SlotKey, entries_read_by};
use crate::graph::EdgeKind;
use crate::paths::PathId;
use crate::resolve::{Env, Tables};
use crate::sinks::{Bound, Frame, LandingWalk, Taint, bound, direct_targets};
use crate::texts::names_path;
use crate::url_parts::{Written, default_of, given, returned_values, written_values};

/// The fields that are read from an object, one out of the other, by their names. The one that is
/// read from the object itself comes last: for `quay.chart.api`, `chart` has `api`, and `quay` has
/// `api` and `chart`. `None` is any field or element, where the code does not write which.
type Fields<'a> = SmallVec<[Option<&'a str>; 2]>;

/// A value still to look into, with the calls that were followed to it.
struct Open<'f, 'c, 'a> {
    value: u32,
    frames: &'f [Frame<'c>],
    /// What is read from it: which object it is counts, and what that holds there. Nothing where
    /// the value itself is asked.
    fields: Fields<'a>,
}

impl<'a> Open<'_, '_, 'a> {
    fn is_object(&self) -> bool {
        !self.fields.is_empty()
    }

    /// What is read from an object that this value is read from as `name`.
    fn read_as(&self, name: Option<&'a str>) -> Fields<'a> {
        let mut fields = self.fields.clone();
        fields.push(name);
        fields
    }
}

/// What a value of the operator may be made of.
enum MadeOf<'a> {
    /// Of nothing else: a text of the code, a setting, an object that the program makes.
    Itself,
    /// Of these values, of the call that reads them where that is said.
    Values(SmallVec<[Written; 4]>),
    /// Of these values, which the object after them holds where it is read, or of the setting that
    /// the object holds when there are none. The object may be another one on another way
    /// (`holder = row or settings`).
    ReadFrom(SmallVec<[Written; 4]>, u32),
    /// Of what a literal holds where a field of it is read: these values, each with what is read
    /// from it in turn.
    Held(Vec<(Written, Fields<'a>)>),
    /// Of these values, at the calls outside of the one that gives them.
    Given(SmallVec<[u32; 2]>),
    /// Of a setting of this object, or a setting itself, and of these arguments of the call that
    /// reads it: what it gives when the setting is missing, or other fields for the object.
    Setting(Option<u32>, SmallVec<[u32; 4]>),
    /// The program does not show it.
    Unknown,
}

impl MadeOf<'_> {
    /// Of values of the same call, all of which there are.
    fn all(nodes: impl Iterator<Item = Option<u32>>) -> Self {
        let values: Option<SmallVec<[Written; 4]>> = nodes
            .map(|n| n.map(|value| Written { value, here: true }))
            .collect();
        values.map_or(MadeOf::Unknown, MadeOf::Values)
    }

    /// Of values that are not of the call that reads them.
    fn elsewhere(nodes: impl Iterator<Item = u32>) -> Self {
        MadeOf::Values(nodes.map(|value| Written { value, here: false }).collect())
    }
}

/// Whether the code or whoever runs the program decides all that value `n` may be, at the calls
/// `frames` follow. False for what the program does not show, and past the bounds of the walk.
pub(crate) fn is_of_operator<'c>(
    env: &Env<'_, '_>,
    tn: &Taint<'c>,
    n: u32,
    frames: &[Frame<'c>],
    walk: &mut LandingWalk<'_>,
) -> bool {
    let mut open = vec![Open {
        value: n,
        frames,
        fields: Fields::new(),
    }];
    let mut seen: FxHashSet<(u32, usize, Fields<'_>)> = FxHashSet::default();
    // A value that is made of nothing but itself (`base = base`) is not known.
    let mut known = false;
    while let Some(o) = open.pop() {
        if !seen.insert((o.value, o.frames.len(), o.fields.clone())) {
            continue;
        }
        // A loop over the parts of an object (`node = node.next`) reads one more field each turn.
        if !walk.step(env, o.fields.len() as u32, 0) {
            return false;
        }
        let (values, holder) = match made_of(env, tn, &o, walk) {
            MadeOf::Itself => {
                known |= !o.is_object();
                continue;
            }
            MadeOf::Held(held) => {
                open.extend(held.into_iter().map(|(w, fields)| Open {
                    value: w.value,
                    frames: if w.here { o.frames } else { &[] },
                    fields,
                }));
                continue;
            }
            MadeOf::Given(values) if !values.is_empty() => {
                let outer = o.frames.split_last().map_or(&[][..], |(_, outer)| outer);
                open.extend(values.iter().map(|&value| Open {
                    value,
                    frames: outer,
                    fields: o.fields.clone(),
                }));
                continue;
            }
            MadeOf::Setting(object, arguments) => {
                known |= object.is_none() && !o.is_object();
                let arguments = arguments.into_iter().map(|value| (value, Fields::new()));
                let of_object = if o.is_object() {
                    o.read_as(None)
                } else {
                    Fields::new()
                };
                let asked = arguments.chain(object.map(|value| (value, of_object)));
                open.extend(asked.map(|(value, fields)| Open {
                    value,
                    frames: o.frames,
                    fields,
                }));
                continue;
            }
            MadeOf::Values(values) if !values.is_empty() => (values, None),
            MadeOf::ReadFrom(values, holder) => (values, Some(holder)),
            _ => return false,
        };
        known |= values.is_empty() && !o.is_object();
        open.extend(values.iter().map(|w| Open {
            value: w.value,
            frames: if w.here { o.frames } else { &[] },
            fields: o.fields.clone(),
        }));
        open.extend(holder.map(|value| Open {
            value,
            frames: o.frames,
            fields: o.read_as(name_read(env, o.value)),
        }));
    }
    known
}

/// The name of the field that value `n` is read under, if the code writes it.
fn name_read<'a>(env: &Env<'_, 'a>, n: u32) -> Option<&'a str> {
    match env.prog.value(n).map(|v| &v.kind) {
        Some(ValueKind::Field { name, .. }) => Some(name.as_str()),
        _ => None,
    }
}

fn made_of<'a>(
    env: &Env<'_, 'a>,
    tn: &Taint<'_>,
    o: &Open<'_, '_, 'a>,
    walk: &mut LandingWalk<'_>,
) -> MadeOf<'a> {
    let (prog, n) = (env.prog, o.value);
    let t = walk.t;
    // When an inner function assigns a variable, and what, the code around it does not show.
    if tn.landings.assigned_inside(env).contains(&n) {
        return MadeOf::Unknown;
    }
    if let Some(slot) = t.node_slot(n) {
        let sources = t.slots.static_sources.get(slot as usize);
        let sources = sources.map_or(&[][..], |s| s.as_slice());
        walk.spend(sources.len());
        return MadeOf::elsewhere(sources.iter().copied());
    }
    let (Some(&g), Some(value)) = (prog.value_fn.get(n as usize), prog.value(n)) else {
        return MadeOf::Unknown;
    };
    let node = |v: &ValueId| prog.node(g, *v);
    if o.is_object()
        && let Some(made) = of_object(env, tn, g, o, &value.kind, walk)
    {
        return made;
    }
    match &value.kind {
        ValueKind::Const { .. } => MadeOf::Itself,
        ValueKind::Phi { inputs } | ValueKind::Select { inputs } => {
            walk.spend(inputs.len());
            MadeOf::all(inputs.iter().map(node))
        }
        ValueKind::Op { operands, .. } => MadeOf::all(operands.iter().map(node)),
        ValueKind::Concat { parts } => {
            walk.spend(parts.len());
            MadeOf::all(parts.iter().filter_map(|p| match p {
                StrPart::Val { value } => Some(node(value)),
                StrPart::Lit { .. } => None,
            }))
        }
        ValueKind::Await { value }
        | ValueKind::Spread { value }
        | ValueKind::Checked { value, .. } => MadeOf::all(std::iter::once(node(value))),
        ValueKind::Global { .. } | ValueKind::Import { .. } | ValueKind::Capture { .. } => {
            match tn.st.res.get(&n) {
                Some(r) if r.facts.ents.is_empty() && !r.nodes.is_empty() => {
                    walk.spend(r.nodes.len());
                    MadeOf::elsewhere(values_of_name(t, &r.nodes))
                }
                _ if is_setting(env, tn, n, walk) => MadeOf::Itself,
                _ => MadeOf::Unknown,
            }
        }
        ValueKind::Param { .. } => of_param(env, tn, o, walk),
        ValueKind::Field { base, .. }
        | ValueKind::Index { base, .. }
        | ValueKind::Iter { iterable: base }
        | ValueKind::Unpack { base, .. } => {
            let Some(base) = node(base) else {
                return MadeOf::Unknown;
            };
            let of_setting = is_setting(env, tn, base, walk);
            if of_setting || is_setting(env, tn, n, walk) {
                return with_stores(env, tn, n, base, of_setting, walk);
            }
            match as_written(env, tn, n, base, walk) {
                // A part of a setting (`process.env.API.split(",")[0]`).
                MadeOf::Unknown if !is_of_the_program(env, tn, base, walk) => {
                    if o.is_object() {
                        MadeOf::ReadFrom(SmallVec::new(), base)
                    } else {
                        MadeOf::all(std::iter::once(Some(base)))
                    }
                }
                made => made,
            }
        }
        ValueKind::Call { call } => match prog.gcall(g, *call) {
            Some(gc) => of_call(env, tn, g, n, gc, walk),
            None => MadeOf::Unknown,
        },
        _ => MadeOf::Unknown,
    }
}

/// The values `nodes` of a name of a module or of an enclosing function. The slot of a variable
/// that no inner function assigns holds nothing, and its value outside stands beside it.
fn values_of_name<'a>(t: &'a Tables, nodes: &'a [u32]) -> impl Iterator<Item = u32> + 'a {
    let holds_nothing = |n: u32| {
        t.node_slot(n).is_some_and(|slot| {
            let slot = slot as usize;
            let of_variable = matches!(t.slots.keys.get(slot), Some(SlotKey::Capture { .. }));
            let sources = t.slots.static_sources.get(slot);
            of_variable && sources.is_none_or(|s| s.is_empty())
        })
    };
    nodes.iter().copied().filter(move |&n| !holds_nothing(n))
}

/// What object `o`, whose field is read, is made of where the program makes it: what a literal
/// holds there ([`held`]), or nothing else. `None` for what is an object of another place (a
/// parameter, a branch, what a function returns).
fn of_object<'a>(
    env: &Env<'_, 'a>,
    tn: &Taint<'_>,
    g: u32,
    o: &Open<'_, '_, 'a>,
    kind: &'a ValueKind,
    walk: &mut LandingWalk<'_>,
) -> Option<MadeOf<'a>> {
    let (prog, n) = (env.prog, o.value);
    let made_here = match kind {
        ValueKind::Container { container, entries } => {
            return Some(held(env, tn, g, o, *container, entries, walk));
        }
        ValueKind::Global { .. } | ValueKind::Import { .. } | ValueKind::Capture { .. } => {
            let nodes = tn.st.res.get(&n).map_or(&[][..], |r| r.nodes.as_slice());
            if !nodes.is_empty() {
                walk.spend(nodes.len());
                return Some(MadeOf::elsewhere(values_of_name(walk.t, nodes)));
            }
            true
        }
        // An object of a class, or what a library call gives back that is known to be one.
        ValueKind::Call { call } => prog
            .gcall(g, *call)
            .and_then(|gc| tn.calls.get(gc as usize))
            .is_some_and(|info| info.targets.iter().all(|t| t.kind == TargetKind::Ctor)),
        ValueKind::Param { param } => prog
            .func(g)
            .params
            .get(*param as usize)
            .is_some_and(|p| p.kind == ParamKind::Receiver),
        ValueKind::This | ValueKind::Class { .. } => true,
        _ => false,
    };
    (made_here && is_of_the_program(env, tn, n, walk)).then_some(MadeOf::Itself)
}

/// What literal `o` of function `g` holds where a field of it is read: the entries that the read
/// may give, what is stored there later (`own.api = row.address`), and what an object that is
/// spread into it holds under the same name. Unknown when something else may fill it, and for a
/// spread object of a class, whose fields the read does not show.
fn held<'a>(
    env: &Env<'_, 'a>,
    tn: &Taint<'_>,
    g: u32,
    o: &Open<'_, '_, 'a>,
    kind: ContainerKind,
    entries: &'a [Entry],
    walk: &mut LandingWalk<'_>,
) -> MadeOf<'a> {
    let (graph, t) = (tn.graph, walk.t);
    let Some((&name, within)) = o.fields.split_last() else {
        return MadeOf::Unknown;
    };
    let id = name.and_then(|name| t.names.lookup(name));
    if graph.may_be_filled(env.prog, tn.st, tn.facts, o.value, id) {
        return MadeOf::Unknown;
    }
    let mut out: Vec<(Written, Fields<'a>)> = Vec::new();
    let field = id.map(|name| SlotKey::Obj {
        node: o.value,
        name,
    });
    if let Some(slot) = field.and_then(|key| t.slots.get(&key)) {
        let slot = t.slot_node(slot);
        walk.spend(graph.in_degree(slot));
        for (_, store) in graph.in_edges(slot) {
            if store.kind != EdgeKind::Store {
                return MadeOf::Unknown;
            }
            let (value, here) = (store.src, false);
            out.push((Written { value, here }, within.into()));
        }
    }
    walk.spend(entries.len());
    let read: SmallVec<[usize; 2]> = match name {
        Some(name) => entries_read_by(kind, entries, name),
        None => (0..entries.len()).collect(),
    };
    for entry in read.into_iter().filter_map(|i| entries.get(i)) {
        let Some(value) = env.prog.node(g, entry.value) else {
            return MadeOf::Unknown;
        };
        let mut fields: Fields<'a> = within.into();
        if entry.key == Some(EntryKey::Spread) {
            let facts = tn.facts.get(value as usize);
            let of_class = |e: &Ent| matches!(e, Ent::Instance { .. });
            if facts.is_some_and(|f| f.ents.iter().any(of_class)) {
                return MadeOf::Unknown;
            }
            // A place in this list is another one in the list that is spread into it.
            let named = matches!(kind, ContainerKind::Object | ContainerKind::Dict);
            fields.push(name.filter(|_| named));
        }
        out.push((Written { value, here: true }, fields));
    }
    MadeOf::Held(out)
}

/// What a read `n` of value `base` gives, where the one or the other is a setting: the setting,
/// or what the program stores there itself (`settings.api_url = row["address"]`). `of_setting` says
/// that `base` may be a settings object.
fn with_stores<'a>(
    env: &Env<'_, 'a>,
    tn: &Taint<'_>,
    n: u32,
    base: u32,
    of_setting: bool,
    walk: &mut LandingWalk<'_>,
) -> MadeOf<'a> {
    // `for name, value in rows: setattr(settings, name, value)`
    if tn
        .graph
        .may_be_filled(env.prog, tn.st, tn.facts, base, None)
    {
        return MadeOf::Unknown;
    }
    walk.spend(tn.graph.in_degree(n));
    let mut stored: SmallVec<[Written; 4]> = SmallVec::new();
    for (_, e) in tn.graph.in_edges(n) {
        match e.kind {
            EdgeKind::Local(_) if e.src == base => {}
            EdgeKind::Local(_) => stored.push(Written {
                value: e.src,
                here: true,
            }),
            // The field of a class of the scan, which every object of it shares.
            EdgeKind::Load | EdgeKind::KeyedRead => {
                walk.spend(tn.graph.in_degree(e.src));
                for (_, store) in tn.graph.in_edges(e.src) {
                    if store.kind != EdgeKind::Store {
                        return MadeOf::Unknown;
                    }
                    stored.push(Written {
                        value: store.src,
                        here: false,
                    });
                }
            }
            _ => return MadeOf::Unknown,
        }
    }
    if of_setting {
        MadeOf::ReadFrom(stored, base)
    } else if stored.is_empty() {
        MadeOf::Itself
    } else {
        MadeOf::Values(stored)
    }
}

/// What the program writes under the name or the key that `n` reads from `base`, an object of its
/// own. Unknown when something else than an entry and a store may fill it (`Object.assign(config,
/// row)`, `config[key] = value`).
fn as_written<'a>(
    env: &Env<'_, 'a>,
    tn: &Taint<'_>,
    n: u32,
    base: u32,
    walk: &mut LandingWalk<'_>,
) -> MadeOf<'a> {
    let mut written: Vec<Written> = Vec::new();
    if !written_values(env, tn, n, base, 0, walk, &mut written) || written.is_empty() {
        return MadeOf::Unknown;
    }
    let name = name_read(env, n).and_then(|name| walk.t.names.lookup(name));
    if tn
        .graph
        .may_be_filled(env.prog, tn.st, tn.facts, base, name)
    {
        return MadeOf::Unknown;
    }
    let plain = |kind| {
        matches!(
            kind,
            EdgeKind::Local(_) | EdgeKind::Load | EdgeKind::KeyedRead
        )
    };
    if !tn.graph.in_edges(n).all(|(_, e)| plain(e.kind)) {
        return MadeOf::Unknown;
    }
    MadeOf::ReadFrom(written.into(), base)
}

/// Whether value `base` is an object whose fields the program alone writes: a literal, a module
/// or a class of the scan, or an object of such a class. A class that extends one of a library,
/// or whose fields have decorators, may be filled by that library, from a row for example.
fn is_of_the_program(
    env: &Env<'_, '_>,
    tn: &Taint<'_>,
    base: u32,
    walk: &mut LandingWalk<'_>,
) -> bool {
    let Some(facts) = tn.facts.get(base as usize) else {
        return false;
    };
    let mut written_out = |class: u32, exact: bool| {
        let hierarchy = &tn.st.h;
        let Some(classes) = hierarchy.instance_classes(class, exact) else {
            return false;
        };
        walk.spend(classes.len());
        classes.iter().all(|&c| {
            let of_library = hierarchy.ext.get(c as usize);
            let Some(own) = env.prog.classes.get(c as usize) else {
                return false;
            };
            // A decorator of a Python class may write its constructor.
            let family = env.prog.fam.get(own.module as usize);
            let decorated = !own.class.decorators.is_empty()
                && family.copied().flatten() == Some(LangFamily::Python);
            of_library.is_some_and(|e| e.paths.is_empty())
                && !own.class.changes_attributes
                && !decorated
        })
    };
    !facts.ents.is_empty()
        && facts.ents.iter().all(|e| match *e {
            Ent::Instance { class, exact } => written_out(class, exact),
            Ent::Module(_) | Ent::Class(_) | Ent::Obj(_) => true,
            Ent::Func(_) => false,
        })
}

/// What a parameter is given: at the call that was followed to it, or else at every call, its
/// default at those that leave it out. Nothing shows what calls from outside of the scan give a
/// function that none in it runs, nor what a library function without a model gives the functions
/// it calls.
fn of_param<'a>(
    env: &Env<'_, 'a>,
    tn: &Taint<'_>,
    o: &Open<'_, '_, 'a>,
    walk: &mut LandingWalk<'_>,
) -> MadeOf<'a> {
    let n = o.value;
    if let Some((top, _)) = o.frames.split_last() {
        match bound(env, tn, top, n) {
            Bound::Free => {}
            Bound::Gathered => return MadeOf::Unknown,
            Bound::Args(args) if args.is_empty() => {
                let function = env.prog.value_fn.get(n as usize);
                let default = function.and_then(|&g| default_of(env, g, n));
                return MadeOf::elsewhere(default.into_iter());
            }
            Bound::Args(args) => return MadeOf::Given(args),
        }
    }
    walk.spend(tn.graph.in_degree(n));
    let mut called = false;
    for (_, e) in tn.graph.in_edges(n) {
        match e.kind {
            EdgeKind::Arg { .. } => called = true,
            EdgeKind::CallbackArg { .. } if e.tier == EdgeTier::Strict => called = true,
            EdgeKind::Local(_) => {}
            _ => return MadeOf::Unknown,
        }
    }
    let function = env.prog.value_fn.get(n as usize);
    if called || function.is_some_and(|f| tn.landings.run_here(tn.calls).contains(f)) {
        MadeOf::elsewhere(given(tn, n))
    } else if is_setting(env, tn, n, walk) || (o.is_object() && is_of_the_program(env, tn, n, walk))
    {
        // The type that is written there names the object, which a framework hands in.
        MadeOf::Itself
    } else {
        MadeOf::Unknown
    }
}

/// What the result of a call is made of: what a function of the scan returns, what a method of the
/// settings gives (`settings.get("api")`), or what a library function gets that gives back a text
/// or a part of it (`process.env.API.trim()`). What any other method gives, nobody knows: an object
/// in the settings may be the client of a store (`config["STORE"].get("address")`).
fn of_call<'a>(
    env: &Env<'_, 'a>,
    tn: &Taint<'_>,
    g: u32,
    n: u32,
    gc: u32,
    walk: &mut LandingWalk<'_>,
) -> MadeOf<'a> {
    let prog = env.prog;
    let call = prog.call(gc);
    let Some(info) = tn.calls.get(gc as usize) else {
        return MadeOf::Unknown;
    };
    if !info.targets.is_empty() {
        let Some(targets) = direct_targets(tn, gc).filter(|_| only_returns(env, tn, gc, walk))
        else {
            return MadeOf::Unknown;
        };
        let mut out: SmallVec<[Written; 4]> = SmallVec::new();
        for target in targets {
            let returned = returned_values(env, target.func, walk);
            out.extend(returned.iter().map(|&value| Written { value, here: false }));
        }
        return MadeOf::Values(out);
    }
    walk.spend(call.args.len());
    let args = call.args.iter().map(|a| prog.node(g, a.value));
    let receiver = call.receiver.map(|r| prog.node(g, r));
    let itself = is_setting(env, tn, n, walk);
    if itself || receiver.is_some_and(|r| r.is_some_and(|r| is_setting(env, tn, r, walk))) {
        let object = receiver.flatten().filter(|_| !itself);
        let arguments: Option<SmallVec<[u32; 4]>> = args.collect();
        return arguments.map_or(MadeOf::Unknown, |a| MadeOf::Setting(object, a));
    }
    if gives_text(info, receiver.is_some(), walk) {
        return MadeOf::all(receiver.into_iter().chain(args));
    }
    MadeOf::Unknown
}

/// Whether the rows of the packs say of every function a call may run that it makes a text of what
/// it gets (`String(port)`, `url.strip()`), or that it hands on a part of its receiver or joins
/// something to it (`url.slice(0, -1)`, `url.concat("/v1")`).
fn gives_text(info: &CallInfo<'_>, of_receiver: bool, walk: &LandingWalk<'_>) -> bool {
    let gives = |a: &PropagatorAtom, path: &str| {
        let hands_on = of_receiver && (a.from_index.is_some() || a.joins_texts);
        names_path(&a.texts, path) || hands_on && names_path(&a.paths.to_vec(), path)
    };
    let is_text = |path: &str| info.propagators.iter().any(|a| gives(a, path));
    let mut paths = info.callee_paths.iter().map(|&p| walk.t.paths.get(p));
    !info.callee_paths.is_empty() && paths.all(is_text)
}

/// Whether value `n` is one that a source row names as a setting: the environment, the arguments
/// of the process, the settings object of a framework, or an object of a class of the scan that
/// extends such a class (`settings: Settings = Depends(get_settings)`).
fn is_setting(env: &Env<'_, '_>, tn: &Taint<'_>, n: u32, walk: &LandingWalk<'_>) -> bool {
    let family = env.prog.value_fn.get(n as usize);
    let Some(family) = family.and_then(|&g| env.prog.family_of_fn(g)) else {
        return false;
    };
    let Some(facts) = tn.facts.get(n as usize) else {
        return false;
    };
    let is_row = |&p: &PathId| {
        let rows = env.specs.sources(family, walk.t.paths.get(p));
        let settings = |label| matches!(label, SourceLabel::Env | SourceLabel::Cli);
        rows.iter().any(|a| settings(a.label))
    };
    facts.paths.iter().any(is_row)
        || facts.ents.iter().any(|e| match *e {
            Ent::Instance { class, .. } => {
                let of_library = tn.st.h.ext.get(class as usize);
                of_library.is_some_and(|bases| bases.paths.iter().any(is_row))
            }
            _ => false,
        })
}
