//! Objects whose fields a web framework checks before it calls the function that takes them.
//!
//! A validation pipe builds an object of the class a parameter is declared as (`@Body() dto:
//! ReportDto`), and refuses the request when a field does not pass the checks its decorators name
//! (`@IsInt() pages`). Such a field holds nothing the client wrote as a text, or a text and no
//! object, wherever the program hands the object on. Without a pipe the decorators do nothing,
//! and which parameters have one says [`crate::converted`].
//!
//! The type of a parameter alone is no proof, since any code may call a function with an object no
//! pipe has seen. So the objects are followed over the graph ([`settle`]), from the parameters
//! with a pipe through names, branches, captures and arguments. A value counts as such an object
//! while nothing else that request data reaches can be it, and while nothing but the code's own
//! texts is written into it as a whole or under a name no read of the field sees
//! ([`crate::filled_objects`]). What the code stores under the name of a field reaches a read of it
//! through the field's slot, as everywhere.
//!
//! A pipe that does not transform hands on the object the client sent, which is the body of the
//! request: a function that gets the request too, or the body twice, may write into it unseen, and
//! gets no checked object. Nor is a value one that may be an object of very many classes
//! ([`MAX_CHECKED_CLASSES`]).
//!
//! A field counts only where all its decorators are known, in its class and in every class that
//! one inherits from, and those of these classes too: `@ValidateIf(...)` may leave the checks out,
//! and a decorator of the program may do the same. What a check compares with (`@IsIn(SIZES)`,
//! `@IsEnum(Shape)`) is worked out when the class is defined, before the first request, so it need
//! not be a literal. A list that handlers add texts of a request to while the program runs is not
//! told apart.

use hunterkai_core::record::StepKind;
use hunterkai_ir::{FunctionKind, ParamKind, ValueId, ValueKind};
use hunterkai_specs::checked_types::FieldChecks;
use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::SmallVec;

use crate::bounds::Bound;
use crate::classes::MAX_MRO;
use crate::converted::{Converted, Look};
use crate::facts::{Ent, SlotKey};
use crate::filled_objects::{Filled, may_be_list};
use crate::graph::{Edge, EdgeKind, Graph};
use crate::marks::Marks;
use crate::test_code::TestCode;

/// An object a framework has checked: its class, and how.
#[derive(Clone, Copy)]
pub(crate) struct Checked<'s> {
    pub class: u32,
    pub fields: &'s FieldChecks,
    /// The function gets what the client sent, not the object that was checked.
    pub as_sent: bool,
}

impl PartialEq for Checked<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.class == other.class
            && self.as_sent == other.as_sent
            && std::ptr::eq(self.fields, other.fields)
    }
}

/// What the decorators of a field say about it, the least that is known last.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Says {
    /// No text of the client.
    Checked,
    /// A text, or a list of texts.
    Text,
    /// Nothing about what it holds.
    Nothing,
    /// Its checks may be left out.
    Open,
}

/// Classes whose checked objects one value may be: a function that the handlers of a large
/// application share takes objects of a few, and one that takes more reads no field of them all.
const MAX_CHECKED_CLASSES: usize = 32;

/// The objects a value may be, of one entry per class and way of checking; no entry when they are
/// of more classes than [`MAX_CHECKED_CLASSES`].
type Held<'s> = FxHashMap<u32, SmallVec<[Checked<'s>; 1]>>;

/// Close the edges from checked objects into the reads of fields that hold no text of the client,
/// and mark the reads that give a text.
pub(crate) fn settle<'s>(
    look: &Look<'_, 's, '_>,
    graph: &mut Graph<'_>,
    sources: &FxHashSet<u32>,
    converted: &Converted<'s>,
) {
    if converted.objects.is_empty() {
        return;
    }
    let mut fields = Fields::new(look);
    let reached = crate::marks::reached(graph, sources);
    let held = objects(look, graph, &reached, sources, converted, &mut fields);
    let mut closed: Vec<(u32, u32)> = Vec::new();
    let mut texts: Vec<u32> = Vec::new();
    let mut nodes: Vec<(&u32, &SmallVec<[Checked<'s>; 1]>)> = held.iter().collect();
    nodes.sort_unstable_by_key(|(n, _)| **n);
    for (&n, whats) in nodes {
        for e in graph.out_edges(n) {
            let Some(name) = read_of(look, n, &e) else {
                continue;
            };
            // The read sees what the code stores into the field of an object it knows the class of.
            let is_hidden = |x: &Checked<'_>| {
                !shows(look, n, x.class) && is_stored(look, &reached, x.class, name)
            };
            if whats.iter().any(is_hidden) {
                continue;
            }
            match whats.iter().map(|x| fields.says(x, name)).max() {
                Some(Says::Checked) => closed.push((n, e.dst)),
                Some(Says::Text) => texts.push(e.dst),
                _ => {}
            }
        }
    }
    for (from, read) in closed {
        let into: Vec<u32> = graph
            .in_edges(read)
            .filter(|(_, e)| e.src == from && e.kind == EdgeKind::Local(StepKind::Field))
            .map(|(i, _)| i)
            .collect();
        for i in into {
            graph.edges.set_keep(i as usize, 0);
        }
        graph.checked_reads.insert(read);
    }
    graph.text_reads.extend(texts);
}

/// The name of the field, when an edge is the step from object `n` into a read of a field of it.
fn read_of<'a>(look: &Look<'_, '_, 'a>, n: u32, e: &Edge) -> Option<&'a str> {
    let prog = look.env.prog;
    let ValueKind::Field { base, name } = &prog.value(e.dst)?.kind else {
        return None;
    };
    let g = *prog.value_fn.get(e.dst as usize)?;
    let steps_in = e.kind == EdgeKind::Local(StepKind::Field) && prog.node(g, *base) == Some(n);
    steps_in.then_some(name.as_str())
}

/// True when an edge gives its end the same object as its start.
fn passes(look: &Look<'_, '_, '_>, e: &Edge) -> bool {
    let prog = look.env.prog;
    let Some(kind) = prog.value(e.dst).map(|v| &v.kind) else {
        return false;
    };
    match e.kind {
        EdgeKind::Local(StepKind::Assign) => matches!(
            kind,
            ValueKind::Phi { .. }
                | ValueKind::Select { .. }
                | ValueKind::Await { .. }
                | ValueKind::Checked { .. }
        ),
        EdgeKind::Capture => matches!(kind, ValueKind::Capture { .. }),
        EdgeKind::Arg { .. } => {
            let ValueKind::Param { param } = kind else {
                return false;
            };
            let f = prog.value_fn.get(e.dst as usize).map(|&g| prog.func(g));
            f.and_then(|f| f.params.get(*param as usize))
                .is_some_and(|p| p.kind == ParamKind::Positional)
        }
        _ => false,
    }
}

/// The values that are checked objects and nothing else request data reaches (see the module
/// docs).
fn objects<'s>(
    look: &Look<'_, 's, '_>,
    graph: &Graph<'_>,
    reached: &Marks,
    sources: &FxHashSet<u32>,
    converted: &Converted<'s>,
    fields: &mut Fields<'_, '_, 's, '_>,
) -> Held<'s> {
    let mut held: Held<'s> = FxHashMap::default();
    // Each value with what is found to reach it, `None` for objects of too many classes.
    let mut open: Vec<(u32, Option<Checked<'s>>)> = Vec::new();
    // The writes of test code are not looked for, so no handler of it gets a checked object.
    let prog = look.env.prog;
    let tests = TestCode::new(prog, look.env.opts);
    let of_tests = |n: u32| {
        let g = prog.value_fn.get(n as usize);
        g.is_none_or(|&g| tests.in_scope(prog.fn_module(g)))
    };
    for (&n, what) in converted.objects.iter().filter(|(n, _)| !of_tests(**n)) {
        held.entry(n).or_default().push(*what);
        open.push((n, Some(*what)));
    }
    let mut crowded: FxHashSet<u32> = FxHashSet::default();
    while let Some((n, what)) = open.pop() {
        for e in graph.out_edges(n).filter(|e| passes(look, e)) {
            if crowded.contains(&e.dst) {
                continue;
            }
            let at = held.entry(e.dst).or_default();
            match what {
                Some(x) if at.contains(&x) => {}
                Some(x) if at.len() < MAX_CHECKED_CLASSES => {
                    at.push(x);
                    open.push((e.dst, what));
                }
                _ => {
                    look.env.hits.note(Bound::CheckedClasses, e.dst);
                    at.clear();
                    crowded.insert(e.dst);
                    open.push((e.dst, None));
                }
            }
        }
    }
    // Take out what may be something else, with everything it is passed to, and what is written
    // into, with every other name of it.
    let names = fields.names(converted.objects.values());
    let is_held = |n: u32| held.contains_key(&n);
    let lists = fields.lists(converted.objects.values(), &names);
    let any_lists: FxHashSet<&str> = lists.values().flatten().copied().collect();
    let has_list = |n: u32, name: Option<&str>| match held.get(&n) {
        Some(_) if crowded.contains(&n) => {
            name.map_or(!any_lists.is_empty(), |name| any_lists.contains(name))
        }
        Some(whats) => whats.iter().any(|x| {
            let order = look.st.h.mro.get(x.class as usize);
            let mut own = order.into_iter().flatten().filter_map(|c| lists.get(c));
            own.any(|own| name.is_none_or(|name| own.contains(name)))
        }),
        None => name.is_some_and(|name| any_lists.contains(name)),
    };
    let filled = Filled::of(look, graph, reached, &tests, &is_held, &names, &has_list);
    let instances = &filled.classes;
    let mro = &look.st.h.mro;
    let ancestors: FxHashSet<u32> = instances
        .iter()
        .filter_map(|&c| mro.get(c as usize))
        .flatten()
        .copied()
        .collect();
    let may_be_filled = |class: &u32| {
        let order = mro.get(*class as usize).map_or(&[][..], Vec::as_slice);
        ancestors.contains(class) || order.iter().any(|c| instances.contains(c))
    };
    let mut classes: FxHashSet<u32> = converted.objects.values().map(|x| x.class).collect();
    classes.retain(may_be_filled);
    let mut out: Vec<(u32, bool)> = Vec::new();
    for (&n, whats) in &held {
        let is_crowded = crowded.contains(&n);
        let mut written = graph.closures.flows_into(n)
            || (is_crowded && filled.is_written(look, n, None))
            || whats
                .iter()
                .any(|x| filled.is_written(look, n, Some(x.class)) || classes.contains(&x.class));
        // A handler that other code calls as well gets objects of its own from the request.
        let mut other = is_crowded || (sources.contains(&n) && !converted.objects.contains_key(&n));
        for (_, e) in graph.in_edges(n).filter(|(_, e)| reached.contains(e.src)) {
            if !passes(look, &e) {
                written = true;
            } else if !held.contains_key(&e.src) {
                other = true;
            }
        }
        if written || other {
            out.push((n, written));
        }
    }
    let mut done: FxHashMap<u32, bool> = FxHashMap::default();
    while let Some((n, written)) = out.pop() {
        let known = done.get(&n).copied();
        if known == Some(true) || known == Some(written) {
            continue;
        }
        done.insert(n, written);
        let next = graph.out_edges(n).filter(|e| passes(look, e));
        out.extend(next.map(|e| (e.dst, written)));
        if written {
            let from = graph.in_edges(n).filter(|(_, e)| passes(look, e));
            out.extend(from.map(|(_, e)| (e.src, true)));
        }
    }
    held.retain(|n, _| !done.contains_key(n));
    held
}

/// The hierarchy a class belongs to.
fn comp(look: &Look<'_, '_, '_>, class: u32) -> Option<u32> {
    look.st.h.comp.get(class as usize).copied()
}

/// Whether value `n` is known to be an object of the hierarchy of `class`: a read of a field of it
/// then sees what the code stores into that field of any such object.
fn shows(look: &Look<'_, '_, '_>, n: u32, class: u32) -> bool {
    let facts = look.facts.get(n as usize);
    let mut ents = facts.into_iter().flat_map(|f| &f.ents);
    let of = comp(look, class);
    ents.any(|e| matches!(e, Ent::Instance { class, .. } if comp(look, *class) == of))
}

/// Whether the code stores request data into a field of some object of the hierarchy of `class`.
fn is_stored(look: &Look<'_, '_, '_>, reached: &Marks, class: u32, name: &str) -> bool {
    let key = comp(look, class).zip(look.t.names.lookup(name));
    let slot = key.and_then(|(comp, name)| look.t.slots.get(&SlotKey::Class { comp, name }));
    slot.is_some_and(|s| reached.contains(look.t.slot_node(s)))
}

/// What the decorators of one class say.
#[derive(Default)]
struct Declared<'p> {
    /// By the name of each field that has some.
    fields: FxHashMap<&'p str, Says>,
    /// The checks of any field may be left out, or a store under another name may write into one:
    /// the class has a decorator nobody knows, or a setter.
    open: bool,
}

/// What the decorators of the classes say, read once per class and way of checking.
struct Fields<'l, 'e, 's, 'a> {
    look: &'l Look<'e, 's, 'a>,
    declared: FxHashMap<(u32, Way), Declared<'a>>,
    /// The values a function computes and uses nowhere, by where they are written.
    unused: FxHashMap<u32, Vec<(u32, ValueId)>>,
    /// The fields whose checks a class of the scan may leave out.
    open: FxHashMap<Way, FxHashSet<&'a str>>,
    /// The answers of [`Fields::says`].
    said: FxHashMap<(u32, Way, &'a str), Says>,
}

/// How objects are checked: by which checks (their address), and whether the function gets what the
/// client sent.
type Way = (*const FieldChecks, bool);

impl<'l, 'e, 's, 'a> Fields<'l, 'e, 's, 'a> {
    fn new(look: &'l Look<'e, 's, 'a>) -> Self {
        Fields {
            look,
            declared: FxHashMap::default(),
            unused: FxHashMap::default(),
            open: FxHashMap::default(),
            said: FxHashMap::default(),
        }
    }

    /// The names of the fields that the checks of these objects count for.
    fn names<'w>(&mut self, whats: impl Iterator<Item = &'w Checked<'s>>) -> FxHashSet<&'a str>
    where
        's: 'w,
    {
        let mut out: FxHashSet<&'a str> = FxHashSet::default();
        let mut seen: FxHashSet<(u32, Way)> = FxHashSet::default();
        for what in whats {
            let order = self.look.st.h.mro.get(what.class as usize);
            for &c in order.into_iter().flatten() {
                if seen.insert((c, way(what))) {
                    let fields = self.declared(what, c).fields.iter();
                    out.extend(fields.filter(|(_, s)| **s <= Says::Text).map(|(n, _)| *n));
                }
            }
        }
        out
    }

    /// By the class that declares them, which of these fields may be lists in the objects.
    fn lists<'w>(
        &self,
        whats: impl Iterator<Item = &'w Checked<'s>>,
        names: &FxHashSet<&'a str>,
    ) -> FxHashMap<u32, FxHashSet<&'a str>>
    where
        's: 'w,
    {
        let look = self.look;
        let mut out: FxHashMap<u32, FxHashSet<&'a str>> = FxHashMap::default();
        for what in whats {
            let order = look.st.h.mro.get(what.class as usize);
            for &c in order.into_iter().flatten() {
                out.entry(c).or_insert_with(|| {
                    let info = look.env.prog.classes.get(c as usize);
                    let fields = info.into_iter().flat_map(|c| &c.class.fields);
                    let lists =
                        fields.filter(|f| !f.is_static && may_be_list(f.annotation.as_ref()));
                    let lists = lists.map(|f| f.name.as_str());
                    lists.filter(|name| names.contains(name)).collect()
                });
            }
        }
        out.retain(|_, own| !own.is_empty());
        out
    }

    /// What a checked object holds under a name: what its class declares, or the nearest class it
    /// inherits from that has decorators on the field. The checks of a class take the place of
    /// those it inherits for the same field, but a decorator that may leave checks out counts from
    /// every class.
    fn says(&mut self, what: &Checked<'_>, name: &'a str) -> Says {
        let key = (what.class, way(what), name);
        if let Some(says) = self.said.get(&key) {
            return *says;
        }
        let says = self.work_out(what, name);
        self.said.insert(key, says);
        says
    }

    fn work_out(&mut self, what: &Checked<'_>, name: &str) -> Says {
        let look = self.look;
        let prog = look.env.prog;
        let order = look.st.h.mro.get(what.class as usize);
        // Of a longer order not every class is listed.
        let Some(order) = order.filter(|o| o.len() < MAX_MRO) else {
            return Says::Nothing;
        };
        let mut nearest: Option<Says> = None;
        let mut whole = true;
        for &c in order {
            let declared = self.declared(what, c);
            let says = declared.fields.get(name).copied();
            if declared.open || says == Some(Says::Open) {
                return Says::Open;
            }
            nearest = nearest.or(says);
            let bases = look.st.h.bases.get(c as usize).map_or(0, Vec::len);
            whole &= bases == prog.classes[c as usize].class.bases.len();
        }
        // A base that is no class of the scan (`PartialType(ReportDto)`) may stand for any class
        // of it, whose decorators then count as well.
        if !whole && nearest.is_some() && self.open_somewhere(what).contains(name) {
            return Says::Open;
        }
        nearest.unwrap_or(Says::Nothing)
    }

    /// The names of the fields whose checks some class of the scan may leave out.
    fn open_somewhere(&mut self, what: &Checked<'_>) -> &FxHashSet<&'a str> {
        let way = way(what);
        if !self.open.contains_key(&way) {
            let prog = self.look.env.prog;
            let family = |c: u32| {
                let module = prog.classes.get(c as usize).map(|c| c.module as usize);
                module.and_then(|m| prog.fam.get(m).copied().flatten())
            };
            let mut names: FxHashSet<&'a str> = FxHashSet::default();
            let mut open: FxHashSet<u32> = FxHashSet::default();
            for c in 0..prog.classes.len() as u32 {
                if family(c) != family(what.class) {
                    continue;
                }
                let declared = self.declared(what, c);
                let fields = declared.fields.iter();
                names.extend(fields.filter(|(_, s)| **s == Says::Open).map(|(n, _)| *n));
                if declared.open {
                    open.extend(self.look.st.h.mro.get(c as usize).into_iter().flatten());
                }
            }
            for c in open {
                let class = prog.classes.get(c as usize).map(|c| c.class);
                let fields = class.into_iter().flat_map(|c| &c.fields);
                names.extend(fields.filter(|f| !f.is_static).map(|f| f.name.as_str()));
            }
            self.open.insert(way, names);
        }
        self.open.entry(way).or_default()
    }

    /// What the decorators of one class say.
    fn declared(&mut self, what: &Checked<'_>, class: u32) -> &Declared<'a> {
        let key = (class, way(what));
        if !self.declared.contains_key(&key) {
            let declared = self.read(what, class).unwrap_or_default();
            self.declared.insert(key, declared);
        }
        self.declared.entry(key).or_default()
    }

    /// Read the decorators of a class. Those of a field are the values its body computes within
    /// the field and uses nowhere else.
    fn read(&mut self, what: &Checked<'_>, class: u32) -> Option<Declared<'a>> {
        let look = self.look;
        let prog = look.env.prog;
        let info = prog.classes.get(class as usize)?;
        let g = prog.gfn(info.module, info.class.def_func)?;
        let f = prog.func(g);
        let checks = what.fields;
        let mut known: Vec<String> = checks.beside.clone();
        if !what.as_sent {
            known.extend(checks.converting.iter().cloned());
        }
        let is_known =
            |n: u32| look.is_made_by(n, &known) && !look.is_made_by(n, &checks.skipped_by);
        let accessors = |kind: FunctionKind| {
            let methods = info.class.methods.iter();
            let methods = methods.filter_map(|&m| Some(prog.func(prog.gfn(info.module, m)?)));
            methods.filter(move |f| f.kind == kind)
        };
        let mut of_class = info.class.decorators.iter();
        let mut out = Declared {
            fields: FxHashMap::default(),
            // Which field a decorator belongs to that is named and not called, the IR does not
            // say.
            open: !f.also_used.is_empty()
                || accessors(FunctionKind::Setter).next().is_some()
                || !of_class.all(|d| prog.node(g, d.value).is_some_and(is_known)),
        };
        for getter in accessors(FunctionKind::Getter) {
            out.fields.insert(getter.name.as_str(), Says::Open);
        }
        let unused = self.unused.entry(g).or_insert_with(|| unused_values(f));
        for field in info.class.fields.iter().filter(|f| !f.is_static) {
            let first = unused.partition_point(|&(at, _)| at < field.span.start_byte);
            let within = unused.iter().skip(first);
            let within = within.take_while(|&&(at, _)| at <= field.span.end_byte);
            let mut says: Option<Says> = None;
            for &(_, v) in within {
                let ends = f.value(v).map(|v| v.span().end_byte);
                if ends.is_none_or(|end| end > field.span.end_byte) {
                    continue;
                }
                let of = prog.node(g, v).map_or(Says::Open, |n| {
                    if look.is_call_of(n, &checks.checks) {
                        Says::Checked
                    } else if look.is_call_of(n, &checks.texts) {
                        Says::Text
                    } else if is_known(n) {
                        Says::Nothing
                    } else {
                        Says::Open
                    }
                });
                // Every check of a field holds; one that says nothing takes none away.
                says = Some(match says {
                    Some(Says::Open) => Says::Open,
                    _ if of == Says::Open => Says::Open,
                    Some(before) => before.min(of),
                    None => of,
                });
            }
            if let Some(says) = says {
                let at = out.fields.entry(field.name.as_str()).or_insert(says);
                *at = (*at).max(says);
            }
        }
        Some(out)
    }
}

fn way(what: &Checked<'_>) -> Way {
    (std::ptr::from_ref(what.fields), what.as_sent)
}

/// The values a function computes and uses nowhere, with where they begin, in that order.
fn unused_values(f: &hunterkai_ir::Function) -> Vec<(u32, ValueId)> {
    let mut used: FxHashSet<ValueId> = FxHashSet::default();
    f.each_use(|v, _| {
        used.insert(v);
    });
    let unused = (0..f.values.len() as ValueId).filter(|v| !used.contains(v));
    let mut out: Vec<(u32, ValueId)> = unused
        .filter_map(|v| Some((f.value(v)?.span().start_byte, v)))
        .collect();
    out.sort_unstable();
    out
}
