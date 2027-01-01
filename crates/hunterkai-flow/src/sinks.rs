//! Sinks: call, store and JSX-property sites matched by spec sink atoms, the conditions that
//! make them apply, and the checks that decide whether taint at a site fires.
//!
//! * **Conditions.** `when` conditions must all hold and no `unless` condition may hold. Each
//!   condition is three-valued (holds, fails, undecided). A condition about a shape (a field of
//!   an options object, a list, a literal value) fails when the value provably does not have
//!   that shape: a function, a list literal or a primitive (a literal, built text, an operator
//!   result) has no field named `shell`, and a function is never `true`. A condition is
//!   undecided only for a value HunterKai knows nothing about (a parameter, a call result). A
//!   site with an undecided condition is still a sink site, but every candidate through it
//!   carries the condition, which keeps it Plausible (`undecided-condition`): it is never
//!   reported as if the condition held.
//! * **Field paths.** A sink with `field` only counts taint at that field path inside the
//!   argument: an entry of an object or dict literal, a field stored into the argument, or the
//!   argument itself when it is tainted as a whole and may hold fields. A value that cannot
//!   hold named fields (built text, a primitive literal, a function) holds no field path.
//! * **Extra taint.** A sink with `also_tainted` fires only when those positions carry the
//!   sink's class too (`target[a][b] = value` needs both keys).
//! * **Own keys.** A property name listed from the very object it indexes (`Object.keys(obj)`,
//!   a propagator atom with `own_keys`) only reaches a property that object already has: it is
//!   neither the dangerous key of a store nor a key of the read a store's object comes from.
//! * **Names.** A sink that writes one property per name counts what chooses the names of a
//!   mapping, not the values under names the code wrote (`mapping_names`).
//! * **Positions.** String-building values record the literal text around each interpolated
//!   part. SSRF and redirect sinks need the taint to control the scheme or host. A constant
//!   `scheme://host/` (or `/path`) start of the URL before the tainted part means only the path
//!   is controlled, and so does literal text after any value that closes the authority: a `/`,
//!   `?` or `#` at or after the place where an authority may begin in it (after a colon that
//!   only scheme characters precede and the slashes after it, or else after the slashes it
//!   starts with), since an authority ends at the first of them (see [`run_fixes_host`]). A
//!   scheme with no slash after its colon (`javascript:`) has no authority, so nothing after
//!   it fixes the host. At the URL positions only, the result of a call that runs functions
//!   of the scan lands where the values they return land, with their parameters taking what
//!   that call passes them, and the result of a URL join a spec row names (`urljoin(base,
//!   url)`) lands where its reference lands, read as a URL of its own, and where its base
//!   lands; taint written into such a result after the call (`u.hostname = q`) may be
//!   anywhere in it. A value inside a URL's text is looked into there as well, read on from the
//!   text before it (`url_parts`). Shell and SQL text positions need the taint inside a string,
//!   not only inside an argument vector or a list of bind parameters. SQL text does not count a
//!   word a character check proves where the text before it shows a quote it cannot end
//!   (`checks`), and a file path does not count one name in a directory the program fixes
//!   (`path_names`). A call that works on a whole directory (`shutil.rmtree`) counts a name that
//!   may be `..`.

use std::cell::{Cell, OnceCell};
use std::cmp::Reverse;

use hunterkai_core::atoms::SinkPosition;
use hunterkai_core::record::StepKind;
use hunterkai_core::{ClassMask, EdgeTier, LangFamily, Span, VulnClass};
use hunterkai_ir::{
    Call, CallKind, ContainerKind, Entry, EntryKey, OpKind, ParamKind, StoreTarget, StrPart,
    ValueKind,
};
use hunterkai_specs::pattern::PathPattern;
use hunterkai_specs::urls::UrlValueRule;
use hunterkai_specs::{ArgCondition, ArgRef, Literal, SinkAtom, SinkKind};
use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::SmallVec;

use crate::bind::{Static, TargetKind};
use crate::call_results::only_returns;
use crate::calls::{CallInfo, Resolution};
use crate::facts::{ELEMENT, Ent, Facts, NodeFacts, SlotKey, entries_read_with};
use crate::filled_texts::filled_texts;
use crate::graph::{Edge, EdgeKind, Graph, SumTo};
use crate::mapping_names::{NameSink, WrittenNames, choosers};
use crate::module_names::ChangedNames;
use crate::option_values::OptionValues;
use crate::path_names::PathNames;
use crate::paths::{PathId, PathMemo};
use crate::resolve::{Env, Tables};
use crate::rules::args_for_ref;
use crate::url_parts::{
    Base, HostEnd, StartOf, UrlText, base_of, change_landing, ends_host, field_landing,
    join_landing, later_part_stores, left_whole, own_url_landing, text_items, url_join, url_value,
};
use crate::witness::{at_run_time, shared_slot};

/// The site of a sink.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum SiteRef {
    Call(u32),
    Store(u32),
    Jsx {
        call: u32,
        prop: u32,
    },
    /// One field a database write puts a value into (`stored`): an internal site the stored
    /// values stage makes at the write call, numbered by that stage. Each field is a construct
    /// of its own, so every written field keeps its own witness.
    Written(u32),
}

impl SiteRef {
    /// The construct a finding is reported at: the call, the store, or the JSX element (every
    /// property of one element is one construct).
    pub fn construct(self) -> (u8, u32) {
        match self {
            SiteRef::Call(c) => (0, c),
            SiteRef::Store(s) => (1, s),
            SiteRef::Jsx { call, .. } => (2, call),
            SiteRef::Written(i) => (3, i),
        }
    }
}

/// One sink atom applying at one site.
pub(crate) struct SinkSite<'s> {
    pub atom: &'s SinkAtom,
    pub site: SiteRef,
    pub func: u32,
    pub span: Span,
    pub text: String,
    /// Value nodes whose taint counts.
    pub dangerous: Vec<u32>,
    /// Dangerous values that are positional spreads (`run(*argv)`): only the element at the
    /// dangerous position counts.
    pub spreads: Vec<SpreadArg>,
    /// What must carry the sink's class too (`also_tainted`), one requirement per reference.
    pub also: Vec<AlsoRef>,
    /// The path the atom matched.
    pub path: PathId,
    /// The first `when` or `unless` condition that could not be decided here, described. The
    /// atom may not apply at this site; candidates through it stay Plausible.
    pub undecided: Option<String>,
    /// How many `when` and `unless` conditions were decided in favour of the sink: a narrower
    /// atom at the same construct is the more specific one.
    pub conditions_held: u32,
    /// For an upload sink (an atom with `served`): what it writes under a served root. Set by
    /// [`crate::served::attach_served_sites`], which drops the sites that write under none.
    pub served: Option<crate::served::ServedSite>,
}

/// How a field-path sink matched the node a witness starts from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum FieldMatch {
    /// The atom names a field path and the argument may hold it only as a whole (a parameter
    /// or a call result of unknown shape): the path itself is not seen.
    Whole,
    /// The atom names no field path.
    #[default]
    NoPath,
    /// The atom names a field path and the taint was seen there: an entry of a literal or a
    /// field stored into the argument.
    Entry,
}

/// A positional spread argument that fills a dangerous position of a call: element `offset`
/// of the spread value is the argument at that position.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SpreadArg {
    /// The spread argument's value node.
    pub node: u32,
    /// The element of the spread value that lands at the dangerous position.
    pub offset: u32,
    /// The positional arguments after the spread: one of them is at the dangerous position when
    /// the spread value turns out shorter.
    pub later: Vec<u32>,
}

/// Taint of one class reaching one sink site.
#[derive(Clone, Debug)]
pub(crate) struct Firing {
    pub site: usize,
    pub class: VulnClass,
    /// The node the witness search starts from.
    pub node: u32,
    pub position: Option<SinkPosition>,
    /// How a field path matched `node`.
    pub field: FieldMatch,
    /// How `node` reaches the dangerous argument (see [`Target::via`]).
    pub via: Vec<(u32, Option<u32>)>,
    /// The value the sink was checked at: `node` itself, or the URL whose host `node` may
    /// choose (see [`choosing_starts`]). A check of that value counts for the witness.
    pub value: u32,
    /// The condition under which the value does harm there, when it could not be decided
    /// ([`NO_BASE_ADDRESS`], `argument_vectors`, `doubled_quotes`): candidates through it stay
    /// Plausible.
    pub undecided: Option<&'static str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tri {
    True,
    False,
    Unknown,
}

fn and(a: Tri, b: Tri) -> Tri {
    match (a, b) {
        (Tri::False, _) | (_, Tri::False) => Tri::False,
        (Tri::True, Tri::True) => Tri::True,
        _ => Tri::Unknown,
    }
}

fn facts_of(facts: &NodeFacts, n: u32) -> Facts {
    facts.get(n as usize).cloned().unwrap_or_default()
}

/// What a value is known to be, as far as a field path or a sink condition asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Shape {
    /// An object or dict literal.
    Object,
    /// A list, tuple, set or array literal.
    List,
    /// A string, number, boolean, `null`, `undefined` or `None`: a literal, text built in place
    /// or the result of an operator that yields one.
    Primitive,
    /// A function of the scan.
    Function,
    /// Not known: a parameter, a call result, a field read, or a merge of different shapes.
    Unknown,
}

impl Shape {
    /// True when a value of this shape may hold a field named by this path segment: anything
    /// may, except primitives and functions, and lists only hold positions and elements.
    fn may_hold(self, seg: &str) -> bool {
        match self {
            Shape::Primitive | Shape::Function => false,
            Shape::List => seg == ELEMENT || seg.parse::<i64>().is_ok(),
            Shape::Object | Shape::Unknown => true,
        }
    }
}

/// Most values visited (through merges and module-level names) to decide one shape.
const MAX_SHAPE_VISITS: usize = 32;

/// The shape of a value: its own kind, the shape every input of a branch merge agrees on, the
/// values bound to a module-level name, or `Function` when its binding facts name only
/// functions of the scan.
///
/// An arithmetic operator yields a primitive in JavaScript, but may join lists or dicts in
/// Python, so there it is unknown.
pub(crate) fn shape_of(
    env: &Env<'_, '_>,
    t: &Tables,
    st: &Static,
    facts: &NodeFacts,
    n: u32,
) -> Shape {
    shape_with(env, t, st, facts, n, false)
}

/// [`shape_of`] for a condition on a field of the value: an input of a branch merge that is a
/// `null` or `undefined` literal (Python's `None`) is left out, unless every input is one. Such
/// a value holds no field, and reading or writing a field of it throws, so it never makes a
/// field possible that the other inputs rule out (`opts ?? callback`).
fn field_shape_of(env: &Env<'_, '_>, t: &Tables, st: &Static, facts: &NodeFacts, n: u32) -> Shape {
    shape_with(env, t, st, facts, n, true)
}

/// True for a `null`, `undefined` or `None` literal.
fn is_nullish(env: &Env<'_, '_>, n: u32) -> bool {
    matches!(
        env.prog.value(n).map(|v| &v.kind),
        Some(ValueKind::Const {
            value: hunterkai_ir::Const::Null | hunterkai_ir::Const::Undefined
        })
    )
}

/// [`shape_of`], leaving out the nullish inputs of branch merges when `skip_nullish` is set (see
/// [`field_shape_of`]).
fn shape_with(
    env: &Env<'_, '_>,
    t: &Tables,
    st: &Static,
    facts: &NodeFacts,
    n: u32,
    skip_nullish: bool,
) -> Shape {
    let prog = env.prog;
    let mut stack = vec![n];
    let mut seen: Vec<u32> = Vec::new();
    let mut out: Option<Shape> = None;
    while let Some(m) = stack.pop() {
        if seen.contains(&m) {
            continue;
        }
        if seen.len() >= MAX_SHAPE_VISITS {
            env.hits.note(crate::bounds::Bound::ShapeVisits, n);
            return Shape::Unknown;
        }
        seen.push(m);
        // A module-level name: every value ever bound or assigned to it.
        if let Some(slot) = t.node_slot(m) {
            match t.slots.static_sources.get(slot as usize) {
                Some(srcs) if !srcs.is_empty() => {
                    stack.extend(srcs.iter().copied());
                    continue;
                }
                _ => return Shape::Unknown,
            }
        }
        let Some(&g) = prog.value_fn.get(m as usize) else {
            return Shape::Unknown;
        };
        let own = match prog.value(m).map(|v| &v.kind) {
            Some(ValueKind::Const { .. }) | Some(ValueKind::Concat { .. }) => Shape::Primitive,
            Some(ValueKind::Op { op, .. }) => match op {
                OpKind::Compare | OpKind::Unary => Shape::Primitive,
                OpKind::Arith if prog.family_of_fn(g) == Some(LangFamily::Js) => Shape::Primitive,
                OpKind::Arith => Shape::Unknown,
            },
            Some(ValueKind::Func { .. }) => Shape::Function,
            Some(ValueKind::Container { container, .. }) => match container {
                ContainerKind::Object | ContainerKind::Dict => Shape::Object,
                ContainerKind::List
                | ContainerKind::Tuple
                | ContainerKind::Set
                | ContainerKind::Array => Shape::List,
            },
            Some(ValueKind::Phi { inputs }) | Some(ValueKind::Select { inputs }) => {
                let mut nullish: Option<u32> = None;
                let mut other = false;
                for &i in inputs {
                    match prog.node(g, i) {
                        Some(x) if skip_nullish && is_nullish(env, x) => {
                            nullish.get_or_insert(x);
                        }
                        Some(x) => {
                            stack.push(x);
                            other = true;
                        }
                        None => return Shape::Unknown,
                    }
                }
                if !other {
                    stack.extend(nullish);
                }
                continue;
            }
            // A checked value is its input.
            Some(ValueKind::Checked { value, .. }) => match prog.node(g, *value) {
                Some(x) => {
                    stack.push(x);
                    continue;
                }
                None => return Shape::Unknown,
            },
            Some(ValueKind::Global { .. })
            | Some(ValueKind::Import { .. })
            | Some(ValueKind::Capture { .. }) => match st.res.get(&m) {
                Some(r) if r.facts.is_empty() && !r.nodes.is_empty() => {
                    stack.extend(r.nodes.iter().copied());
                    continue;
                }
                _ => functions_only(facts, m),
            },
            _ => functions_only(facts, m),
        };
        if own == Shape::Unknown {
            return Shape::Unknown;
        }
        match out {
            None => out = Some(own),
            Some(o) if o == own => {}
            Some(_) => return Shape::Unknown,
        }
    }
    out.unwrap_or(Shape::Unknown)
}

/// `Function` when the binding facts of a value name only functions of the scan and no API
/// path; `Unknown` otherwise.
fn functions_only(facts: &NodeFacts, n: u32) -> Shape {
    let f = facts_of(facts, n);
    let only_functions = !f.ents.is_empty()
        && f.paths.is_empty()
        && f.ents.iter().all(|e| matches!(e, Ent::Func(_)));
    if only_functions {
        Shape::Function
    } else {
        Shape::Unknown
    }
}

/// True when a value is an object or dict literal written in place (a fresh object): the
/// literal itself, or a branch merge whose inputs all are. A `null` or `undefined` input of a
/// merge (Python's `None`) is left out: an operation that writes into it throws before it
/// writes (`Object.assign(target, ...)` with `target` still undefined), so only the literal
/// inputs reach the operation. At least one input must be a literal, and a module-level name is
/// never a fresh object. Unknown past [`MAX_SHAPE_VISITS`] values.
fn is_object_literal(env: &Env<'_, '_>, n: u32) -> Option<bool> {
    let prog = env.prog;
    let mut stack = vec![n];
    let mut seen: Vec<u32> = Vec::new();
    let mut literal = false;
    while let Some(m) = stack.pop() {
        if seen.contains(&m) {
            continue;
        }
        if seen.len() >= MAX_SHAPE_VISITS {
            env.hits.note(crate::bounds::Bound::ShapeVisits, n);
            return None;
        }
        seen.push(m);
        match prog.value(m).map(|v| &v.kind) {
            Some(ValueKind::Container {
                container: ContainerKind::Object | ContainerKind::Dict,
                ..
            }) => literal = true,
            Some(ValueKind::Phi { inputs }) | Some(ValueKind::Select { inputs }) => {
                let Some(&g) = prog.value_fn.get(m as usize) else {
                    return Some(false);
                };
                for &i in inputs {
                    match prog.node(g, i) {
                        Some(x) if is_nullish(env, x) => {}
                        Some(x) => stack.push(x),
                        None => return Some(false),
                    }
                }
            }
            _ => return Some(false),
        }
    }
    Some(literal)
}

/// Longest chain of values followed to find the one constant a value always is ([`const_of`],
/// [`const_str`]); past it the value is not known to be constant. Where a sink is judged, that
/// is the coarser answer. A rule, a path or the route inventory that needs the constant
/// ([`needed_const_of`], [`needed_const_str`]) goes without it, which its own bound says.
pub(crate) const MAX_CONSTANT_DEPTH: u32 = 6;

/// The constant behind each (value, depth) one look for a constant went through already. Values
/// merged from the same ones again are reached on more paths with every merge, and each way back
/// from one of them at one depth ends at the same constant.
type FoundConstants<'a> = FxHashMap<(u32, u32), &'a hunterkai_ir::Const>;

/// The constant behind a value: a literal, inputs of a merge that are all the same literal, or
/// the values bound to a module-level name when they all are.
pub(crate) fn const_of<'a>(
    env: &Env<'_, 'a>,
    t: &Tables,
    st: &Static,
    n: u32,
    depth: u32,
) -> Option<&'a hunterkai_ir::Const> {
    let cut = crate::bounds::Bound::ConstantDepth;
    const_of_at(env, t, st, n, depth, cut, &mut FoundConstants::default())
}

/// [`const_of`] for a rule that applies only when it knows the constant.
pub(crate) fn needed_const_of<'a>(
    env: &Env<'_, 'a>,
    t: &Tables,
    st: &Static,
    n: u32,
) -> Option<&'a hunterkai_ir::Const> {
    let cut = crate::bounds::Bound::NeededConstantDepth;
    const_of_at(env, t, st, n, 0, cut, &mut FoundConstants::default())
}

/// [`const_of`] at a depth, with the bound a cut is noted as. The first value on the way that is
/// not constant ends the whole look, so `found` holds constants only.
fn const_of_at<'a>(
    env: &Env<'_, 'a>,
    t: &Tables,
    st: &Static,
    n: u32,
    depth: u32,
    cut: crate::bounds::Bound,
    found: &mut FoundConstants<'a>,
) -> Option<&'a hunterkai_ir::Const> {
    let prog = env.prog;
    if depth > MAX_CONSTANT_DEPTH {
        env.hits.note(cut, n);
        return None;
    }
    let mut agree =
        |nodes: &mut dyn Iterator<Item = Option<u32>>| -> Option<&'a hunterkai_ir::Const> {
            if let Some(&c) = found.get(&(n, depth)) {
                return Some(c);
            }
            let mut out: Option<&'a hunterkai_ir::Const> = None;
            for x in nodes {
                let c = const_of_at(env, t, st, x?, depth + 1, cut, found)?;
                match out {
                    None => out = Some(c),
                    Some(o) if o == c => {}
                    Some(_) => return None,
                }
            }
            found.extend(out.map(|c| ((n, depth), c)));
            out
        };
    if let Some(slot) = t.node_slot(n) {
        let srcs = t.slots.static_sources.get(slot as usize)?;
        return agree(&mut srcs.iter().map(|&x| Some(x)));
    }
    let v = prog.value(n)?;
    let g = *prog.value_fn.get(n as usize)?;
    match &v.kind {
        ValueKind::Const { value } => Some(value),
        ValueKind::Phi { inputs } | ValueKind::Select { inputs } => {
            agree(&mut inputs.iter().map(|&i| prog.node(g, i)))
        }
        ValueKind::Checked { value, .. } => {
            const_of_at(env, t, st, prog.node(g, *value)?, depth + 1, cut, found)
        }
        ValueKind::Global { .. } | ValueKind::Import { .. } | ValueKind::Capture { .. } => {
            let r = st.res.get(&n)?;
            if !r.facts.is_empty() {
                return None;
            }
            agree(&mut r.nodes.iter().map(|&x| Some(x)))
        }
        _ => None,
    }
}

/// Whether a constant equals a spec literal (ASCII case ignored for strings when asked).
pub(crate) fn literal_eq(c: &hunterkai_ir::Const, lit: &Literal, ignore_case: bool) -> bool {
    match (c, lit) {
        (hunterkai_ir::Const::Bool(a), Literal::Bool(b)) => a == b,
        (hunterkai_ir::Const::Num(a), Literal::Int(b)) => a.trim().parse::<i64>().ok() == Some(*b),
        (hunterkai_ir::Const::Str(a), Literal::Str(b)) if ignore_case => a.eq_ignore_ascii_case(b),
        (hunterkai_ir::Const::Str(a), Literal::Str(b)) => a == b,
        // `None`/`null` compare equal to an empty literal only through `absent`.
        _ => false,
    }
}

/// Whether a constant stands for no value (see [`ArgCondition::is_empty`]).
fn is_empty_const(c: &hunterkai_ir::Const) -> bool {
    match c {
        hunterkai_ir::Const::Null
        | hunterkai_ir::Const::Undefined
        | hunterkai_ir::Const::Bool(false) => true,
        hunterkai_ir::Const::Str(text) => text.is_empty(),
        hunterkai_ir::Const::Num(number) => number.parse::<f64>().is_ok_and(|n| n == 0.0),
        _ => false,
    }
}

/// Whether a value is a list, tuple or array literal (a set is not an argument vector), from
/// its shape; `None` when its shape is not known.
fn is_list_value(
    env: &Env<'_, '_>,
    t: &Tables,
    st: &Static,
    facts: &NodeFacts,
    n: u32,
) -> Option<bool> {
    match shape_of(env, t, st, facts, n) {
        Shape::List => {
            // Every literal the value may be is a list; a set literal is not a vector.
            let set = matches!(
                env.prog.value(n).map(|v| &v.kind),
                Some(ValueKind::Container {
                    container: ContainerKind::Set,
                    ..
                })
            );
            Some(!set)
        }
        Shape::Object | Shape::Primitive | Shape::Function => Some(false),
        Shape::Unknown => None,
    }
}

/// Whether a value is text built in place (an IR `Concat`: concatenation, a template literal or
/// a format call). Merges are looked through: one built input is enough, since that path builds
/// the text. Unknown when an input could not be modelled or the look-through bound is hit.
fn is_concat_value(env: &Env<'_, '_>, n: u32) -> Option<bool> {
    const MAX_VISITS: usize = 64;
    let prog = env.prog;
    let mut stack = vec![n];
    let mut seen: Vec<u32> = Vec::new();
    let mut known = true;
    while let Some(m) = stack.pop() {
        if seen.contains(&m) {
            continue;
        }
        if seen.len() >= MAX_VISITS {
            env.hits.note(crate::bounds::Bound::ConcatVisits, n);
            return None;
        }
        seen.push(m);
        let Some(v) = prog.value(m) else {
            known = false;
            continue;
        };
        match &v.kind {
            ValueKind::Concat { .. } => return Some(true),
            ValueKind::Phi { inputs } | ValueKind::Select { inputs } => {
                let Some(&g) = prog.value_fn.get(m as usize) else {
                    known = false;
                    continue;
                };
                for &i in inputs {
                    match prog.node(g, i) {
                        Some(x) => stack.push(x),
                        None => known = false,
                    }
                }
            }
            ValueKind::Checked { value, .. } => {
                match prog
                    .value_fn
                    .get(m as usize)
                    .and_then(|&g| prog.node(g, *value))
                {
                    Some(x) => stack.push(x),
                    None => known = false,
                }
            }
            ValueKind::Unknown { .. } => known = false,
            _ => {}
        }
    }
    known.then_some(false)
}

/// Entries of an object or dict literal with this key.
/// The values of the entries named `key` of the object literal `n` is, or `None` when that is
/// unknown. A value that is not itself a literal counts when its facts say it can only be
/// literal objects (an options object defined as a module-level constant) and no field of that
/// name is stored into them later.
pub(crate) fn entries_named(
    env: &Env<'_, '_>,
    t: &Tables,
    facts: &NodeFacts,
    n: u32,
    key: &str,
) -> Option<Vec<u32>> {
    if let Some(v) = literal_entries(env, n, key) {
        return Some(v);
    }
    let ents = facts_of(facts, n).ents;
    if ents.is_empty() || !ents.iter().all(|e| matches!(e, Ent::Obj(_))) {
        return None;
    }
    let nid = t.names.lookup(key);
    let mut out = Vec::new();
    for e in &ents {
        let Ent::Obj(o) = *e else { return None };
        if nid.is_some_and(|name| t.slots.get(&SlotKey::Obj { node: o, name }).is_some()) {
            return None;
        }
        out.extend(literal_entries(env, o, key)?);
    }
    Some(out)
}

/// The values of the entries named `key` when `n` is an object literal itself.
fn literal_entries(env: &Env<'_, '_>, n: u32, key: &str) -> Option<Vec<u32>> {
    let prog = env.prog;
    let g = *prog.value_fn.get(n as usize)?;
    match &prog.value(n)?.kind {
        ValueKind::Container { entries, .. } => Some(
            entries
                .iter()
                .filter(|e| matches!(&e.key, Some(EntryKey::Name { name }) if name == key))
                .filter_map(|e| prog.node(g, e.value))
                .collect(),
        ),
        _ => None,
    }
}

/// Whether a condition holds at a call. With `options`, what the condition asks for counts as
/// unknown where the call does not show it: an object filled elsewhere, or a `**` argument
/// (`option_values`). So does an API path that only some of the values have which an argument may
/// be (`type=reader` after `reader = str if plain else json.loads`).
#[allow(clippy::too_many_arguments)]
fn eval_cond(
    env: &Env<'_, '_>,
    t: &Tables,
    st: &Static,
    facts: &NodeFacts,
    call: Option<(&Call, u32)>,
    fallback: &[u32],
    c: &ArgCondition,
    options: Option<&OptionValues<'_>>,
) -> Tri {
    let prog = env.prog;
    let mut nodes: Vec<u32> = match (&c.arg, call) {
        (Some(r), Some((call, g))) => args_for_ref(call, r)
            .into_iter()
            .filter_map(|v| prog.node(g, v))
            .collect(),
        (Some(_), None) => Vec::new(),
        (None, _) => fallback.to_vec(),
    };
    let mut res = Tri::True;
    let mut field_unknown = false;
    if let (Some(options), Some(arg), Some((call, g))) = (options, &c.arg, call)
        && nodes.is_empty()
    {
        match arg {
            ArgRef::Name(name) if !arg.is_receiver() && name != "*" => {
                let held = options.of_keywords(env, facts, call, g, name);
                nodes = held.values;
                field_unknown = !held.all;
            }
            // `*args` may reach the position.
            ArgRef::Pos(_) => {
                field_unknown = call
                    .args
                    .iter()
                    .any(|a| a.spread == Some(hunterkai_ir::SpreadKind::Positional));
            }
            ArgRef::Name(_) => {}
        }
    }
    if let Some(fld) = &c.field {
        let mut next = Vec::new();
        for n in &nodes {
            if let Some(options) = options {
                let held = options.of(env, facts, *n, fld);
                next.extend(held.values);
                field_unknown |= !held.all && field_shape_of(env, t, st, facts, *n).may_hold(fld);
                continue;
            }
            match entries_named(env, t, facts, *n, fld) {
                Some(v) => next.extend(v),
                // A function, a list or a primitive provably has no such field.
                None if !field_shape_of(env, t, st, facts, *n).may_hold(fld) => {}
                None => field_unknown = true,
            }
        }
        nodes = next;
    }
    let present = !nodes.is_empty();
    if let Some(absent) = c.absent {
        let r = if field_unknown && !present {
            Tri::Unknown
        } else if absent != present {
            Tri::True
        } else {
            Tri::False
        };
        res = and(res, r);
    }
    let value_check = c.equals.is_some()
        || c.path.is_some()
        || c.is_list.is_some()
        || c.is_object.is_some()
        || c.is_concat.is_some()
        || c.is_empty.is_some()
        || c.built_with.is_some();
    if value_check && !present {
        return and(
            res,
            if field_unknown {
                Tri::Unknown
            } else {
                Tri::False
            },
        );
    }
    if let Some(lit) = &c.equals {
        let mut r = Tri::False;
        for &n in &nodes {
            match const_of(env, t, st, n, 0) {
                Some(k) if literal_eq(k, lit, c.ignore_case) => r = Tri::True,
                Some(_) => {}
                // A function, a list or an object literal never equals a literal.
                None if matches!(
                    shape_of(env, t, st, facts, n),
                    Shape::Function | Shape::List | Shape::Object
                ) => {}
                None => {
                    if r == Tri::False {
                        r = Tri::Unknown;
                    }
                }
            }
        }
        res = and(res, r);
    }
    if let Some(p) = &c.path {
        let r = match PathPattern::parse(p) {
            Ok(pat) => {
                let has = |n: &u32| {
                    let facts = facts_of(facts, *n);
                    let mut paths = facts.paths.iter().map(|&x| t.paths.get(x));
                    paths.any(|path| pat.matches(path))
                };
                let has_no_other = |n: &u32| {
                    let facts = facts_of(facts, *n);
                    let mut paths = facts.paths.iter().map(|&x| t.paths.get(x));
                    facts.ents.is_empty() && paths.all(|path| matches_name(&pat, path))
                };
                if !nodes.iter().any(has) {
                    Tri::False
                } else if options.is_some() && !nodes.iter().all(has_no_other) {
                    Tri::Unknown
                } else {
                    Tri::True
                }
            }
            Err(_) => Tri::Unknown,
        };
        res = and(res, r);
    }
    if let Some(want) = c.is_list {
        let mut r = Tri::False;
        for &n in &nodes {
            match is_list_value(env, t, st, facts, n) {
                Some(b) if b == want => r = Tri::True,
                Some(_) => {}
                None => {
                    if r == Tri::False {
                        r = Tri::Unknown;
                    }
                }
            }
        }
        res = and(res, r);
    }
    if let Some(want) = c.is_object {
        let mut r = Tri::False;
        for &n in &nodes {
            match is_object_literal(env, n) {
                Some(b) if b == want => r = Tri::True,
                Some(_) => {}
                None => {
                    if r == Tri::False {
                        r = Tri::Unknown;
                    }
                }
            }
        }
        res = and(res, r);
    }
    if let Some(want) = c.is_concat {
        let mut r = Tri::False;
        for &n in &nodes {
            match is_concat_value(env, n) {
                Some(b) if b == want => r = Tri::True,
                Some(_) => {}
                None => {
                    if r == Tri::False {
                        r = Tri::Unknown;
                    }
                }
            }
        }
        res = and(res, r);
    }
    if let Some(want) = c.is_empty {
        let mut r = Tri::False;
        for &n in &nodes {
            // Only a constant stands for no value: what a call or a setting gives is one.
            if const_of(env, t, st, n, 0).is_some_and(is_empty_const) == want {
                r = Tri::True;
            }
        }
        res = and(res, r);
    }
    if let Some(inner) = &c.built_with {
        let mut r = Tri::False;
        for &n in &nodes {
            let mut calls: Vec<(u32, u32)> = Vec::new();
            building_calls(env, t, n, 0, &mut FxHashSet::default(), &mut calls);
            for (g, gc) in calls {
                let call = prog.call(gc);
                match eval_cond(env, t, st, facts, Some((call, g)), &[], inner, options) {
                    Tri::True => r = Tri::True,
                    Tri::Unknown if r == Tri::False => r = Tri::Unknown,
                    _ => {}
                }
            }
        }
        res = and(res, r);
    }
    if field_unknown && res == Tri::True && !present {
        return Tri::Unknown;
    }
    // Another value than the ones seen may be the one asked for.
    if options.is_some() && field_unknown && value_check && res == Tri::False {
        return Tri::Unknown;
    }
    res
}

/// Most steps followed back from a value to the calls that built it.
const MAX_BUILD_STEPS: u32 = 8;

/// Most calls listed as building one value; past it, the calls are no longer looked for.
const MAX_BUILDING_CALLS: usize = 16;

/// The calls that built a value, as (function, global call id): the value itself, the inputs
/// of a branch merge, or the values bound to a module-level name read here. `seen` holds each
/// (value, depth) gone through already: the calls behind it are in `out`.
fn building_calls(
    env: &Env<'_, '_>,
    t: &Tables,
    n: u32,
    depth: u32,
    seen: &mut FxHashSet<(u32, u32)>,
    out: &mut Vec<(u32, u32)>,
) {
    let prog = env.prog;
    if depth > MAX_BUILD_STEPS {
        env.hits.note(crate::bounds::Bound::BuildSteps, n);
        return;
    }
    if out.len() > MAX_BUILDING_CALLS {
        env.hits.note(crate::bounds::Bound::BuildingCalls, n);
        return;
    }
    if !seen.insert((n, depth)) {
        return;
    }
    let Some(&g) = prog.value_fn.get(n as usize) else {
        return;
    };
    match prog.value(n).map(|v| &v.kind) {
        Some(ValueKind::Call { call }) => {
            if let Some(gc) = prog.gcall(g, *call)
                && !out.contains(&(g, gc))
            {
                out.push((g, gc));
            }
        }
        Some(ValueKind::Phi { inputs }) | Some(ValueKind::Select { inputs }) => {
            for &i in inputs {
                if let Some(x) = prog.node(g, i) {
                    building_calls(env, t, x, depth + 1, seen, out);
                }
            }
        }
        Some(ValueKind::Global { name }) => {
            let module = prog.fn_module(g);
            let Some(nid) = t.names.lookup(name) else {
                return;
            };
            let Some(s) = t.slots.get(&SlotKey::Global { module, name: nid }) else {
                return;
            };
            let srcs = t
                .slots
                .static_sources
                .get(s as usize)
                .cloned()
                .unwrap_or_default();
            for src in srcs {
                building_calls(env, t, src, depth + 1, seen, out);
            }
        }
        _ => {}
    }
}

/// Whether an atom applies at a site, from its `when` and `unless` conditions.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Applies {
    /// Every condition was decided in favour of the sink; the count is how many there are.
    Yes(u32),
    /// No condition rules the sink out, but `first` could not be decided; `held` counts the
    /// conditions decided in favour of the sink.
    Undecided { first: String, held: u32 },
    /// A `when` condition fails or an `unless` condition holds.
    No,
}

/// Decide an atom's conditions at one site: every `when` must hold and no `unless` may hold.
/// A condition that cannot be decided does not rule the atom out, but makes it undecided.
fn applicability(
    env: &Env<'_, '_>,
    t: &Tables,
    st: &Static,
    facts: &NodeFacts,
    call: Option<(&Call, u32)>,
    dangerous: &[u32],
    atom: &SinkAtom,
) -> Applies {
    let mut held = 0u32;
    let mut undecided: Option<String> = None;
    for c in &atom.when {
        match eval_cond(env, t, st, facts, call, dangerous, c, None) {
            Tri::False => return Applies::No,
            Tri::True => held += 1,
            Tri::Unknown => {
                undecided.get_or_insert_with(|| format!("only if {}", describe_condition(c, 0)));
            }
        }
    }
    for c in &atom.unless {
        match eval_cond(env, t, st, facts, call, dangerous, c, None) {
            Tri::True => return Applies::No,
            Tri::False => held += 1,
            Tri::Unknown => {
                undecided.get_or_insert_with(|| format!("unless {}", describe_condition(c, 0)));
            }
        }
    }
    match undecided {
        None => Applies::Yes(held),
        Some(first) => Applies::Undecided { first, held },
    }
}

/// Whether a pattern matches a path, or the other path of a name that Python defines itself: `str`
/// and `builtins.str` are one.
fn matches_name(pattern: &PathPattern, path: &str) -> bool {
    pattern.matches(path)
        || match path.strip_prefix("builtins.") {
            Some(name) => pattern.matches(name),
            None => pattern.matches(&format!("builtins.{path}")),
        }
}

/// Whether a row with these conditions applies to a call of function `g`: every `when` holds and
/// no `unless` does. `None` when no condition rules the row out and one cannot be decided.
#[allow(clippy::too_many_arguments)]
pub(crate) fn conditions_hold(
    env: &Env<'_, '_>,
    t: &Tables,
    st: &Static,
    facts: &NodeFacts,
    (call, g): (&Call, u32),
    when: &[ArgCondition],
    unless: &[ArgCondition],
    options: &OptionValues<'_>,
) -> Option<bool> {
    let conditions = when
        .iter()
        .map(|c| (c, Tri::True))
        .chain(unless.iter().map(|c| (c, Tri::False)));
    let mut decided = true;
    for (c, wanted) in conditions {
        match eval_cond(env, t, st, facts, Some((call, g)), &[], c, Some(options)) {
            Tri::Unknown => decided = false,
            r if r == wanted => {}
            _ => return Some(false),
        }
    }
    decided.then_some(true)
}

/// Deepest `built_with` nesting a description spells out.
const MAX_DESCRIBED_DEPTH: u32 = 4;

/// A plain description of a sink condition, written from spec data only (never repository
/// text): `field `shell` of argument 2 is true`.
pub(crate) fn describe_condition(c: &ArgCondition, depth: u32) -> String {
    let subject = match &c.arg {
        Some(ArgRef::Pos(i)) => format!("argument {i}"),
        Some(ArgRef::Name(n)) if n == "receiver" => "the receiver".to_string(),
        Some(ArgRef::Name(n)) if n == "*" => "an argument".to_string(),
        Some(ArgRef::Name(n)) => format!("argument `{n}`"),
        None => "the dangerous value".to_string(),
    };
    let subject = match &c.field {
        Some(f) => format!("field `{f}` of {subject}"),
        None => subject,
    };
    let mut parts: Vec<String> = Vec::new();
    if let Some(lit) = &c.equals {
        let v = match lit {
            Literal::Bool(b) => b.to_string(),
            Literal::Int(i) => i.to_string(),
            Literal::Str(s) => format!("{s:?}"),
        };
        let case = if c.ignore_case {
            " in any letter case"
        } else {
            ""
        };
        parts.push(format!("is {v}{case}"));
    }
    if let Some(p) = &c.path {
        parts.push(format!("has an API path matching `{p}`"));
    }
    if let Some(a) = c.absent {
        parts.push(if a { "is absent" } else { "is given" }.to_string());
    }
    if let Some(l) = c.is_list {
        parts.push(if l { "is a list" } else { "is not a list" }.to_string());
    }
    if let Some(o) = c.is_object {
        let s = if o {
            "is an object literal"
        } else {
            "is not an object literal"
        };
        parts.push(s.to_string());
    }
    if let Some(k) = c.is_concat {
        let s = if k {
            "is text built in place"
        } else {
            "is not text built in place"
        };
        parts.push(s.to_string());
    }
    if let Some(e) = c.is_empty {
        parts.push(if e { "is empty" } else { "is not empty" }.to_string());
    }
    if let Some(inner) = &c.built_with {
        if depth < MAX_DESCRIBED_DEPTH {
            parts.push(format!(
                "was built by a call where {}",
                describe_condition(inner, depth + 1)
            ));
        } else {
            parts.push("was built by a call with further conditions".to_string());
        }
    }
    if parts.is_empty() {
        parts.push("is as the atom requires".to_string());
    }
    format!("{subject} {}", parts.join(" and "))
}

/// Which argument fills a positional index of a call.
enum PositionalArg {
    /// A plain argument (a value of the calling function).
    Exact(u32),
    /// An element of a positional spread: the spread's value, the element of it at the index,
    /// and the positional arguments after the spread.
    InSpread {
        value: u32,
        offset: u32,
        later: Vec<u32>,
    },
    /// No argument is at the index.
    Missing,
}

/// The argument at positional index `i` of a call. Arguments before the first positional
/// spread have fixed positions; a position at or past the spread is the element of the spread
/// value at the remaining offset (`create_subprocess_exec(*argv)`: position 0 is `argv[0]`),
/// or one of the arguments after it when the spread is shorter.
fn positional_target(call: &Call, i: u32) -> PositionalArg {
    let args: Vec<&hunterkai_ir::Arg> = call
        .args
        .iter()
        .filter(|a| a.keyword.is_none() && a.spread != Some(hunterkai_ir::SpreadKind::Keyword))
        .collect();
    for (ix, a) in args.iter().enumerate() {
        // Every argument before the first spread is a plain one: `ix` is its position.
        let k = u32::try_from(ix).unwrap_or(u32::MAX);
        if a.spread == Some(hunterkai_ir::SpreadKind::Positional) {
            if i < k {
                return PositionalArg::Missing;
            }
            let later = args
                .get(ix + 1..)
                .unwrap_or(&[])
                .iter()
                .map(|a| a.value)
                .collect();
            return PositionalArg::InSpread {
                value: a.value,
                offset: i - k,
                later,
            };
        }
        if k == i {
            return PositionalArg::Exact(a.value);
        }
    }
    PositionalArg::Missing
}

/// Dangerous value nodes of a call sink, and the positional spreads among them.
fn dangerous_args(
    env: &Env<'_, '_>,
    call: &Call,
    g: u32,
    atom: &SinkAtom,
) -> (Vec<u32>, Vec<SpreadArg>) {
    let prog = env.prog;
    let mut out: Vec<u32> = Vec::new();
    let mut spreads: Vec<SpreadArg> = Vec::new();
    let node = |v: u32| prog.node(g, v);
    for r in atom.dangerous_args() {
        match &r {
            ArgRef::Pos(i) => match positional_target(call, *i) {
                PositionalArg::Exact(v) => out.extend(node(v)),
                PositionalArg::InSpread {
                    value: v,
                    offset,
                    later,
                } => {
                    if let Some(n) = node(v) {
                        out.push(n);
                        if !spreads.iter().any(|s| s.node == n && s.offset == offset) {
                            spreads.push(SpreadArg {
                                node: n,
                                offset,
                                later: later.into_iter().filter_map(node).collect(),
                            });
                        }
                    }
                }
                PositionalArg::Missing => {}
            },
            ArgRef::Name(n) if n == "receiver" || n == "*" => {
                out.extend(args_for_ref(call, &r).into_iter().filter_map(node));
            }
            // The keyword spreads (`**changes`): a mapping whose keys become the names of
            // keyword arguments.
            ArgRef::Name(n) if n == "**" => {
                for a in &call.args {
                    if a.spread == Some(hunterkai_ir::SpreadKind::Keyword) {
                        out.extend(node(a.value));
                    }
                }
            }
            ArgRef::Name(n) => {
                let kw: Vec<u32> = args_for_ref(call, &r)
                    .into_iter()
                    .filter_map(node)
                    .collect();
                if kw.is_empty() {
                    // The language says where the key of a mapping names a parameter. JavaScript
                    // passes options in an object, and any argument may be one
                    // (`query({ sql: ... })`). Python names parameters in the call itself, so
                    // only a mapping spread into it does (`run(**{"args": ...})`). The keys of a
                    // mapping that is an argument there are data: the names of bind parameters
                    // (`execute(text, {"query": ...})`), the fields of a request body.
                    let options = prog.family_of_fn(g) == Some(LangFamily::Js);
                    for a in &call.args {
                        let spread = a.spread == Some(hunterkai_ir::SpreadKind::Keyword);
                        if (options || spread)
                            && let Some(an) = node(a.value)
                            && let Some(es) = literal_entries(env, an, n)
                        {
                            out.extend(es);
                        }
                    }
                    for a in &call.args {
                        if a.spread == Some(hunterkai_ir::SpreadKind::Keyword) {
                            out.extend(node(a.value));
                        }
                    }
                } else {
                    out.extend(kw);
                }
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    spreads.sort_by_key(|s| (s.node, s.offset));
    (out, spreads)
}

/// Keep builtin atoms over heuristic atoms of the same class at one site.
fn dedupe_heuristic(atoms: &mut Vec<(&SinkAtom, PathId)>) {
    let strong: Vec<VulnClass> = atoms
        .iter()
        .filter(|(a, _)| !a.heuristic)
        .map(|(a, _)| a.class)
        .collect();
    atoms.retain(|(a, _)| !a.heuristic || !strong.contains(&a.class));
}

fn collect_atoms<'s>(
    found: impl IntoIterator<Item = (&'s SinkAtom, PathId)>,
) -> Vec<(&'s SinkAtom, PathId)> {
    let mut atoms: Vec<(&'s SinkAtom, PathId)> = Vec::new();
    for (a, p) in found {
        if !atoms.iter().any(|(x, _)| x.id == a.id) {
            atoms.push((a, p));
        }
    }
    atoms.sort_by(|a, b| a.0.id.cmp(&b.0.id));
    dedupe_heuristic(&mut atoms);
    atoms
}

pub(crate) fn find_sinks<'s>(
    env: &Env<'s, '_>,
    t: &mut Tables,
    st: &Static,
    facts: &NodeFacts,
    calls: &[CallInfo<'s>],
) -> Vec<SinkSite<'s>> {
    let prog = env.prog;
    let mut out: Vec<SinkSite<'s>> = Vec::new();
    // The sink atoms of each path, looked up once per path and family.
    let mut call_atoms: PathMemo<&'s SinkAtom> = PathMemo::new();
    let mut store_atoms: PathMemo<&'s SinkAtom> = PathMemo::new();
    let mut jsx_atoms: PathMemo<&'s SinkAtom> = PathMemo::new();
    for gc in 0..prog.n_calls() {
        let call = prog.call(gc);
        let g = prog.call_fn[gc as usize];
        let Some(fam) = prog.family_of_fn(g) else {
            continue;
        };
        if call.kind == CallKind::Jsx {
            jsx_sinks(env, t, st, facts, gc, &mut jsx_atoms, &mut out);
            continue;
        }
        let mut found: Vec<(&'s SinkAtom, PathId)> = Vec::new();
        let info = &calls[gc as usize];
        // Building an instance of a class of the scan builds its library base classes too
        // (`Account(**data)` for a model class): their paths name the call as well. Call
        // resolution lists them, without the classes a call in production code cannot build.
        for &p in info.callee_paths.iter().chain(&info.class_paths) {
            let atoms = call_atoms.get(&t.paths, fam, p, |text| env.specs.call_sinks(fam, text));
            found.extend(atoms.iter().map(|&a| (a, p)));
        }
        for (atom, path) in collect_atoms(found) {
            let (dangerous, spreads) = dangerous_args(env, call, g, atom);
            if dangerous.is_empty() {
                continue;
            }
            let (undecided, conditions_held) =
                match applicability(env, t, st, facts, Some((call, g)), &dangerous, atom) {
                    Applies::No => continue,
                    Applies::Yes(held) => (None, held),
                    Applies::Undecided { first, held } => (Some(first), held),
                };
            let also = atom
                .also_tainted
                .iter()
                .map(|r| {
                    AlsoRef::Nodes(
                        args_for_ref(call, r)
                            .into_iter()
                            .filter_map(|v| prog.node(g, v))
                            .collect(),
                    )
                })
                .collect();
            out.push(SinkSite {
                atom,
                site: SiteRef::Call(gc),
                func: g,
                span: call.span,
                text: call.text.to_string(),
                dangerous,
                spreads,
                also,
                path,
                undecided,
                conditions_held,
                served: None,
            });
        }
    }
    for gs in 0..prog.n_stores() {
        let store = prog.store(gs);
        let g = prog.store_fn[gs as usize];
        let Some(fam) = prog.family_of_fn(g) else {
            continue;
        };
        let (base, name, key) = match &store.target {
            StoreTarget::Field { base, name } => (*base, name.as_str(), None),
            StoreTarget::Index { base, key } => (*base, ELEMENT, Some(*key)),
            _ => continue,
        };
        let Some(bn) = prog.node(g, base) else {
            continue;
        };
        let Some(vn) = prog.node(g, store.value) else {
            continue;
        };
        let kn = key.and_then(|k| prog.node(g, k));
        // A key listed from the very object written to names a property it already has; a
        // key iterated from it (`for (k in obj) obj[k] = v`) writes into that object only.
        let own_key = kn.is_some_and(|k| own_key_of(env, calls, k, bn) || iterates(env, k, bn));
        let mut found: Vec<(&'s SinkAtom, PathId)> = Vec::new();
        for &bp in &facts_of(facts, bn).paths {
            if let Some(p) = t.paths.append(bp, name) {
                let atoms =
                    store_atoms.get(&t.paths, fam, p, |text| env.specs.store_sinks(fam, text));
                found.extend(atoms.iter().map(|&a| (a, p)));
            }
        }
        for (atom, path) in collect_atoms(found) {
            let dangerous = match (atom.position, kn) {
                (Some(SinkPosition::PropertyName), Some(_)) if own_key => continue,
                (Some(SinkPosition::PropertyName), Some(kn)) => vec![kn],
                _ => vec![vn],
            };
            let (undecided, conditions_held) =
                match applicability(env, t, st, facts, None, &dangerous, atom) {
                    Applies::No => continue,
                    Applies::Yes(held) => (None, held),
                    Applies::Undecided { first, held } => (Some(first), held),
                };
            let also = atom
                .also_tainted
                .iter()
                .map(|r| store_also(r, bn, kn, vn))
                .collect();
            let text = match &store.target {
                StoreTarget::Field { name, .. } => format!(".{name}"),
                _ => "[]".to_string(),
            };
            out.push(SinkSite {
                atom,
                site: SiteRef::Store(gs),
                func: g,
                span: store.span,
                text,
                dangerous,
                spreads: Vec::new(),
                also,
                path,
                undecided,
                conditions_held,
                served: None,
            });
        }
    }
    out
}

/// One `also_tainted` requirement of a sink site.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AlsoRef {
    /// Satisfied when any of these value nodes carries the sink's class.
    Nodes(Vec<u32>),
    /// Satisfied when a key of a computed read the store base (this node) may come from
    /// carries the sink's class; resolved over the value-flow graph (see [`base_keys`]).
    BaseKeys(u32),
}

/// A store sink's `also_tainted` reference: `value`, `key`, `base` or `base-key`. Anything
/// else names nothing and can never be satisfied (the spec format check rejects it).
fn store_also(r: &ArgRef, base: u32, key: Option<u32>, value: u32) -> AlsoRef {
    match r {
        ArgRef::Name(n) if n == "value" => AlsoRef::Nodes(vec![value]),
        ArgRef::Name(n) if n == "key" => AlsoRef::Nodes(key.into_iter().collect()),
        ArgRef::Name(n) if n == "base" => AlsoRef::Nodes(vec![base]),
        ArgRef::Name(n) if n == "base-key" => AlsoRef::BaseKeys(base),
        _ => AlsoRef::Nodes(Vec::new()),
    }
}

/// Most values visited when looking for the computed reads a store base comes from.
const MAX_BASE_KEY_VISITS: usize = 256;

/// The keys of the computed reads (`x[k]`) a value may be: the value itself, the inputs of
/// branch merges and loops (`node = node[key]` in a set-by-path helper), awaited values, and
/// the arguments a parameter receives at every call site, recursive ones included (a merge
/// helper passes `target[key]` to itself). A key listed from the very object read (see
/// [`own_key_of`]) only reaches a property that object has and is left out. Sorted and unique.
pub(crate) fn base_keys(
    env: &Env<'_, '_>,
    calls: &[CallInfo<'_>],
    graph: &Graph<'_>,
    base: u32,
) -> Vec<u32> {
    let prog = env.prog;
    let mut out: Vec<u32> = Vec::new();
    let mut stack = vec![base];
    let mut seen: Vec<u32> = Vec::new();
    while let Some(n) = stack.pop() {
        if seen.contains(&n) {
            continue;
        }
        if seen.len() >= MAX_BASE_KEY_VISITS {
            env.hits.note(crate::bounds::Bound::BaseKeyVisits, base);
            break;
        }
        seen.push(n);
        let Some(&g) = prog.value_fn.get(n as usize) else {
            continue;
        };
        match prog.value(n).map(|v| &v.kind) {
            Some(ValueKind::Index { base: b, key }) => {
                if let (Some(k), Some(b)) = (prog.node(g, *key), prog.node(g, *b))
                    && !own_key_of(env, calls, k, b)
                {
                    out.push(k);
                }
            }
            Some(ValueKind::Phi { inputs }) | Some(ValueKind::Select { inputs }) => {
                stack.extend(inputs.iter().filter_map(|&i| prog.node(g, i)));
            }
            Some(ValueKind::Await { value }) => stack.extend(prog.node(g, *value)),
            Some(ValueKind::Param { .. }) => {
                for (_, e) in graph.in_edges(n) {
                    if matches!(e.kind, EdgeKind::Arg { .. } | EdgeKind::CallbackArg { .. }) {
                        stack.push(e.src);
                    }
                }
            }
            _ => {}
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Most values followed back from a key to the call that listed it.
const MAX_OWN_KEY_VISITS: usize = 32;

/// True when `key` is provably one of the own property names of the value `base` is: an
/// element of what a call listing own keys returned for that same value (a propagator atom
/// with `own_keys`, such as `Object.keys(obj)`), through loops over it, elements of it and
/// branch merges whose every input is such a key. A write `obj[key]` with such a key replaces
/// a property `obj` already has; it never names a new one such as `__proto__`.
pub(crate) fn own_key_of(env: &Env<'_, '_>, calls: &[CallInfo<'_>], key: u32, base: u32) -> bool {
    let prog = env.prog;
    let mut stack = vec![key];
    let mut seen: Vec<u32> = Vec::new();
    while let Some(n) = stack.pop() {
        if seen.contains(&n) {
            continue;
        }
        if seen.len() >= MAX_OWN_KEY_VISITS {
            env.hits.note(crate::bounds::Bound::OwnKeyVisits, key);
            return false;
        }
        seen.push(n);
        let Some(&g) = prog.value_fn.get(n as usize) else {
            return false;
        };
        let next: SmallVec<[Option<u32>; 2]> = match prog.value(n).map(|v| &v.kind) {
            // An element of the listed keys: a loop variable or a positional read.
            Some(ValueKind::Iter { iterable: x }) | Some(ValueKind::Index { base: x, .. }) => {
                smallvec::smallvec![prog.node(g, *x)]
            }
            Some(ValueKind::Field { base: x, name }) if name.parse::<u32>().is_ok() => {
                smallvec::smallvec![prog.node(g, *x)]
            }
            Some(ValueKind::Phi { inputs }) | Some(ValueKind::Select { inputs }) => {
                inputs.iter().map(|&i| prog.node(g, i)).collect()
            }
            Some(ValueKind::Call { call }) => {
                let Some(gc) = prog.gcall(g, *call) else {
                    return false;
                };
                let c = prog.call(gc);
                let lists_base = calls.get(gc as usize).is_some_and(|info| {
                    info.propagators.iter().filter(|a| a.own_keys).any(|a| {
                        a.from.iter().any(|r| {
                            args_for_ref(c, r)
                                .into_iter()
                                .filter_map(|v| prog.node(g, v))
                                .any(|x| x == base)
                        })
                    })
                });
                if !lists_base {
                    return false;
                }
                SmallVec::new()
            }
            _ => return false,
        };
        for x in next {
            match x {
                Some(x) => stack.push(x),
                None => return false,
            }
        }
    }
    !seen.is_empty()
}

/// True when `key` is a loop variable over `base` itself (through branch merges whose every
/// input is): `for (k in obj) obj[k] = v` or `for (k of obj)`. Writing back into the object
/// iterated changes that object only; a shared prototype is reached only through a key of a
/// read the object comes from, which [`base_keys`] checks.
fn iterates(env: &Env<'_, '_>, key: u32, base: u32) -> bool {
    let prog = env.prog;
    let mut stack = vec![key];
    let mut seen: Vec<u32> = Vec::new();
    while let Some(n) = stack.pop() {
        if seen.contains(&n) {
            continue;
        }
        if seen.len() >= MAX_OWN_KEY_VISITS {
            env.hits.note(crate::bounds::Bound::OwnKeyVisits, key);
            return false;
        }
        seen.push(n);
        let Some(&g) = prog.value_fn.get(n as usize) else {
            return false;
        };
        match prog.value(n).map(|v| &v.kind) {
            Some(ValueKind::Iter { iterable }) if prog.node(g, *iterable) == Some(base) => {}
            Some(ValueKind::Phi { inputs }) | Some(ValueKind::Select { inputs }) => {
                for &i in inputs {
                    match prog.node(g, i) {
                        Some(x) => stack.push(x),
                        None => return false,
                    }
                }
            }
            _ => return false,
        }
    }
    !seen.is_empty()
}

fn jsx_sinks<'s>(
    env: &Env<'s, '_>,
    t: &mut Tables,
    st: &Static,
    facts: &NodeFacts,
    gc: u32,
    atoms_of: &mut PathMemo<&'s SinkAtom>,
    out: &mut Vec<SinkSite<'s>>,
) {
    let prog = env.prog;
    let call = prog.call(gc);
    let g = prog.call_fn[gc as usize];
    let Some(fam) = prog.family_of_fn(g) else {
        return;
    };
    let Some(cn) = prog.node(g, call.callee) else {
        return;
    };
    let mut tags: SmallVec<[PathId; 2]> = SmallVec::new();
    match prog.value(cn).map(|v| &v.kind) {
        Some(ValueKind::Const {
            value: hunterkai_ir::Const::Str(s),
        }) => tags.push(t.paths.intern(s)),
        _ => tags.extend(facts_of(facts, cn).paths),
    }
    let Some(props) = call.args.first().and_then(|a| prog.node(g, a.value)) else {
        return;
    };
    let Some(ValueKind::Container { entries, .. }) = prog.value(props).map(|v| &v.kind) else {
        return;
    };
    for (ei, e) in entries.iter().enumerate() {
        let Some(EntryKey::Name { name }) = &e.key else {
            continue;
        };
        let Some(vn) = prog.node(g, e.value) else {
            continue;
        };
        let mut found: Vec<(&'s SinkAtom, PathId)> = Vec::new();
        for &tp in &tags {
            if let Some(p) = t.paths.append(tp, name) {
                let atoms = atoms_of.get(&t.paths, fam, p, |text| env.specs.jsx_sinks(fam, text));
                found.extend(atoms.iter().map(|&a| (a, p)));
            }
        }
        for (atom, path) in collect_atoms(found) {
            let dangerous = vec![vn];
            let (undecided, conditions_held) =
                match applicability(env, t, st, facts, None, &dangerous, atom) {
                    Applies::No => continue,
                    Applies::Yes(held) => (None, held),
                    Applies::Undecided { first, held } => (Some(first), held),
                };
            let also = atom
                .also_tainted
                .iter()
                .map(|r| match r {
                    ArgRef::Name(n) if n == "value" => AlsoRef::Nodes(vec![vn]),
                    _ => AlsoRef::Nodes(Vec::new()),
                })
                .collect();
            out.push(SinkSite {
                atom,
                site: SiteRef::Jsx {
                    call: gc,
                    prop: ei as u32,
                },
                func: g,
                span: call.span,
                text: call.text.to_string(),
                dangerous,
                spreads: Vec::new(),
                also,
                path,
                undecided,
                conditions_held,
                served: None,
            });
        }
    }
}

/// Where taint of one class lands inside a value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Landing {
    /// The value is tainted as a whole (not only through string building or a list).
    pub whole: bool,
    /// Inside built string text.
    pub string: bool,
    /// Inside built text where it may still be part of a URL's scheme or host.
    pub host: bool,
    /// Inside built text where it is part of a URL's host only if the value before a slash is
    /// empty or only a scheme ([`HostEnd::Slashed`]).
    pub slashed: bool,
    /// Inside built text after literal text that fixes a URL's host (see [`run_fixes_host`]):
    /// in its path, query or fragment.
    pub path: bool,
    /// An element of a list, tuple, set or array literal.
    pub list: bool,
    /// A field of an object or dict literal (not text of any kind).
    pub fields: bool,
    /// In something the value was made from that its URL does not hold: the base an absolute
    /// reference ignores, the path of a URL whose host was read (`url.host`).
    pub left_out: bool,
}

impl Landing {
    /// Anywhere in the value.
    pub const WHOLE: Landing = Landing {
        whole: true,
        string: false,
        host: false,
        slashed: false,
        path: false,
        list: false,
        fields: false,
        left_out: false,
    };

    /// In the path, query or fragment of a URL.
    pub const PATH: Landing = Landing {
        whole: false,
        string: false,
        host: false,
        slashed: false,
        path: true,
        list: false,
        fields: false,
        left_out: false,
    };

    /// True when taint landing like this in a part of a URL may reach the scheme or host of the
    /// URL: anywhere in the part, before its authority ends, or in a list or an object, whose
    /// text is not known.
    pub fn open(self) -> bool {
        self.slashed || self.surely_open()
    }

    /// The same whatever the values before the taint hold.
    pub fn surely_open(self) -> bool {
        self.whole || self.host || self.list || self.fields
    }

    pub fn union(self, o: Landing) -> Landing {
        Landing {
            whole: self.whole || o.whole,
            string: self.string || o.string,
            host: self.host || o.host,
            slashed: self.slashed || o.slashed,
            path: self.path || o.path,
            list: self.list || o.list,
            fields: self.fields || o.fields,
            left_out: self.left_out || o.left_out,
        }
    }
}

/// True when a constant prefix fixes the scheme and host of a URL (`https://h/`, `//h/` is
/// not fixed) or makes it a path on the same host (`/x`, but not `/` alone, `//` or `/\`).
pub(crate) fn prefix_fixes_host(prefix: &str) -> bool {
    let b = prefix.as_bytes();
    if b.first() == Some(&b'/') {
        return b.len() >= 2 && b[1] != b'/' && b[1] != b'\\';
    }
    let Some(rest) = after_scheme(prefix) else {
        return false;
    };
    match rest.find(['/', '?', '#', '\\']) {
        Some(j) => j > 0 && rest.as_bytes()[j] != b'\\',
        None => false,
    }
}

/// The text after `scheme://`, when `text` starts with a scheme and those two slashes.
pub(crate) fn after_scheme(text: &str) -> Option<&str> {
    let (scheme, rest) = text.split_once("://")?;
    let named =
        scheme.starts_with(|c: char| c.is_ascii_alphabetic()) && scheme.chars().all(in_scheme);
    named.then_some(rest)
}

/// Whether the scheme of a URL may hold `c`.
pub(crate) fn in_scheme(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')
}

/// True when `run`, the literal text of a built URL since the last value before a part (or
/// since the start of the URL when `after_value` is false), keeps that part and every later
/// one out of the URL's scheme and host:
///
/// * at the start of the URL, a constant `scheme://host/` or `/path` prefix
///   ([`prefix_fixes_host`]);
/// * anywhere, text that closes the authority ([`closes_authority`]), whatever came before it.
pub(crate) fn run_fixes_host(run: &str, after_value: bool) -> bool {
    (!after_value && prefix_fixes_host(run)) || closes_authority(run)
}

/// True when literal text that may follow anything holds a `/`, `?` or `#` at or after the
/// place where an authority may begin within it. An authority (the host, with its port and
/// user information) begins after the colon of a scheme and the slashes after it, or after the
/// slashes that start a reference (`//host`), and it ends at the first `/`, `?` or `#` after
/// that. Within the text, the authority may begin after a colon that only scheme characters
/// precede (the text may start the URL, or a value before it may hold the first letters of
/// the scheme) and the slashes after the colon, any number of them; otherwise after the slashes
/// the text starts with. What follows such a delimiter is in the path, query or fragment.
///
/// Such a colon with no slash after it closes nothing: the scheme it ends has no authority,
/// and what follows is the scheme's own text (`javascript:go('/x?id=` is script, `data:` and
/// `mailto:` carry their content), or a host that browsers still read after a special scheme
/// (`https:host/` is `https://host/`). So is a colon right after a value, which may hold the
/// whole scheme (`:8080/` after a value that may be `javascript`).
///
/// A backslash counts as a slash where the authority may begin (the URL parser of browsers and
/// Node.js reads `https:\\host` like `https://host`), but it never ends one: parsers that follow
/// RFC 3986, such as Python's, keep it inside the authority.
fn closes_authority(run: &str) -> bool {
    let b = run.as_bytes();
    let scheme_end = b
        .iter()
        .position(|&c| !(c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.')));
    let mut begin = match scheme_end {
        Some(i) if b.get(i) == Some(&b':') => {
            if !matches!(b.get(i + 1), Some(b'/' | b'\\')) {
                return false;
            }
            i + 1
        }
        _ => 0,
    };
    while matches!(b.get(begin), Some(b'/' | b'\\')) {
        begin += 1;
    }
    b.get(begin..)
        .is_some_and(|rest| rest.iter().any(|c| matches!(c, b'/' | b'?' | b'#')))
}

/// True when the constant text a URL starts with rules out an opaque scheme, whatever follows:
/// a scheme and a slash after its colon (`https://`, `http://localhost:`), which an authority or
/// a path follows, or a leading slash. A backslash counts as a slash, as in
/// [`closes_authority`].
pub(crate) fn starts_authority_or_path(text: &str) -> bool {
    let slash = |c: Option<&u8>| matches!(c, Some(b'/' | b'\\'));
    let b = text.as_bytes();
    let scheme_end = b
        .iter()
        .position(|&c| !(c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.')));
    match scheme_end {
        Some(0) => slash(b.first()),
        Some(i) => b.get(i) == Some(&b':') && slash(b.get(i + 1)),
        None => false,
    }
}

/// Literal text and interpolated values of a string-building value, nested values flattened.
pub(crate) enum Item {
    Lit(String),
    Val(u32),
}

/// Most parts (literal texts, interpolated values, and values followed to a constant) one string
/// is taken apart into.
const MAX_TEXT_PARTS: usize = 4096;

/// Most literal text copied out of one string, in bytes.
const MAX_TEXT_BYTES: usize = 64 * 1024;

/// The bounds one string's budget is noted as when it is cut. They depend on what the string is
/// read for: where a sink is judged, a cut leaves a coarser answer; a path or a constant
/// something needs is not known past it.
#[derive(Clone, Copy, Debug)]
struct TextBounds {
    parts: crate::bounds::Bound,
    bytes: crate::bounds::Bound,
    /// A constant further away than [`MAX_CONSTANT_DEPTH`].
    constant_depth: crate::bounds::Bound,
}

/// What is left of the work one string may take: its parts and its literal text, shared by
/// everything that takes the string apart ([`flatten`], the path pieces of
/// [`crate::symbolic::PathEval::text_items`]) and by the constants looked up on the way
/// ([`const_str`]).
///
/// Strings built from strings double with every line (`b = f"{a}{a}"`), so a file of a few hundred
/// bytes can describe a text no memory holds. Past the budget nothing more is taken apart: a
/// string-building value stays one interpolated value, at its place among the parts, and a
/// constant is not known to be one. No part is ever left out, so taint in it is still seen, only
/// less precisely placed; a path with such a value in it may not be recognised, though. The
/// string is noted once, at the bound that cut it ([`TextBudget::note`]).
#[derive(Debug)]
pub(crate) struct TextBudget {
    parts: usize,
    bytes: usize,
    bounds: TextBounds,
    cut: Option<crate::bounds::Bound>,
}

impl TextBudget {
    /// The budget of a string whose text a sink condition or position reads.
    pub fn of_sink() -> TextBudget {
        TextBudget::new(TextBounds {
            parts: crate::bounds::Bound::TextParts,
            bytes: crate::bounds::Bound::TextBytes,
            constant_depth: crate::bounds::Bound::ConstantDepth,
        })
    }

    /// The budget of a string read as a file-system path.
    pub fn of_path() -> TextBudget {
        TextBudget::new(TextBounds {
            parts: crate::bounds::Bound::PathTextParts,
            bytes: crate::bounds::Bound::PathTextBytes,
            constant_depth: crate::bounds::Bound::NeededConstantDepth,
        })
    }

    /// The budget of a constant something goes without when it is not known (the path of a
    /// route in the route inventory).
    fn of_needed_constant() -> TextBudget {
        TextBudget::new(TextBounds {
            parts: crate::bounds::Bound::NeededTextParts,
            bytes: crate::bounds::Bound::NeededTextBytes,
            constant_depth: crate::bounds::Bound::NeededConstantDepth,
        })
    }

    fn new(bounds: TextBounds) -> TextBudget {
        TextBudget {
            parts: MAX_TEXT_PARTS,
            bytes: MAX_TEXT_BYTES,
            bounds,
            cut: None,
        }
    }

    /// Take room for `parts` parts that hold `bytes` bytes of literal text. False when they do
    /// not fit, and from then on for every part of the string, so that no work is spent on the
    /// rest of a string already cut.
    fn take(&mut self, parts: usize, bytes: usize) -> bool {
        if self.cut.is_none() {
            if parts > self.parts {
                self.cut = Some(self.bounds.parts);
            } else if bytes > self.bytes {
                self.cut = Some(self.bounds.bytes);
            } else {
                self.parts -= parts;
                self.bytes -= bytes;
            }
        }
        self.cut.is_none()
    }

    /// Take room for the parts of a string-building value, with their literal text, all of them
    /// or none.
    pub fn open(&mut self, parts: &[StrPart]) -> bool {
        // The count first: past it, the texts are not even added up.
        self.take(parts.len(), 0)
            && self.take(
                0,
                parts
                    .iter()
                    .map(|p| match p {
                        StrPart::Lit { text } => text.len(),
                        StrPart::Val { .. } => 0,
                    })
                    .sum(),
            )
    }

    /// Note the string `n` when the budget cut it.
    pub fn note(&self, env: &Env<'_, '_>, n: u32) {
        if let Some(bound) = self.cut {
            env.hits.note(bound, n);
        }
    }

    /// The work taken so far, in steps: one for each part and for each 64 bytes of text.
    fn steps(&self) -> usize {
        (MAX_TEXT_PARTS - self.parts) + (MAX_TEXT_BYTES - self.bytes) / 64
    }
}

/// Resolves a value to the string constant it always holds, if any, within the budget of the
/// string it is part of.
pub(crate) type ConstFn<'f> = dyn Fn(u32, &mut TextBudget) -> Option<String> + 'f;

/// Deepest nesting of string-building values whose text is taken apart; a deeper one is one
/// interpolated value.
pub(crate) const MAX_TEXT_NESTING: u32 = 8;

/// Append the literal text and the interpolated values of `n` to `out`, in order, with nested
/// string-building values taken apart too: down to [`MAX_TEXT_NESTING`] levels, and within one
/// [`TextBudget`]. Gives the steps it took ([`TextBudget::steps`]).
pub(crate) fn flatten(
    env: &Env<'_, '_>,
    consts: &ConstFn<'_>,
    n: u32,
    depth: u32,
    out: &mut Vec<Item>,
) -> usize {
    let mut budget = TextBudget::of_sink();
    flatten_within(env, consts, n, depth, &mut budget, out);
    budget.note(env, n);
    budget.steps()
}

fn flatten_within(
    env: &Env<'_, '_>,
    consts: &ConstFn<'_>,
    n: u32,
    depth: u32,
    budget: &mut TextBudget,
    out: &mut Vec<Item>,
) {
    let prog = env.prog;
    let Some(&g) = prog.value_fn.get(n as usize) else {
        out.push(Item::Val(n));
        return;
    };
    match prog.value(n).map(|v| &v.kind) {
        Some(ValueKind::Concat { parts }) if depth < MAX_TEXT_NESTING && budget.open(parts) => {
            for p in parts {
                match p {
                    StrPart::Lit { text } => out.push(Item::Lit(text.to_string())),
                    StrPart::Val { value } => {
                        if let Some(x) = prog.node(g, *value) {
                            flatten_within(env, consts, x, depth + 1, budget, out);
                        }
                    }
                }
            }
        }
        kind => {
            if depth >= MAX_TEXT_NESTING && matches!(kind, Some(ValueKind::Concat { .. })) {
                env.hits.note(crate::bounds::Bound::TextNesting, n);
            }
            match consts(n, budget) {
                Some(c) => out.push(Item::Lit(c)),
                None => out.push(Item::Val(n)),
            }
        }
    }
}

/// The string constant a value always holds: a literal, a module-level name bound only to one
/// constant, a string built only from constants, or phi inputs that all agree. `None` too when
/// finding out takes more than one [`TextBudget`].
pub(crate) fn const_str(
    env: &Env<'_, '_>,
    t: &Tables,
    st: &crate::bind::Static,
    n: u32,
    depth: u32,
) -> Option<String> {
    let mut budget = TextBudget::of_sink();
    let out = const_str_within(env, t, st, n, depth, &mut budget);
    budget.note(env, n);
    out
}

/// [`const_str`] for a route that is known only when the constant is.
pub(crate) fn needed_const_str(
    env: &Env<'_, '_>,
    t: &Tables,
    st: &crate::bind::Static,
    n: u32,
) -> Option<String> {
    let mut budget = TextBudget::of_needed_constant();
    let out = const_str_within(env, t, st, n, 0, &mut budget);
    budget.note(env, n);
    out
}

/// [`const_str`] at a depth, within the budget of the string the value is part of, which also
/// says which bounds a cut is noted as. Every value followed takes one part, and every text
/// copied its bytes.
pub(crate) fn const_str_within(
    env: &Env<'_, '_>,
    t: &Tables,
    st: &crate::bind::Static,
    n: u32,
    depth: u32,
    budget: &mut TextBudget,
) -> Option<String> {
    let prog = env.prog;
    if depth > MAX_CONSTANT_DEPTH {
        env.hits.note(budget.bounds.constant_depth, n);
        return None;
    }
    if !budget.take(1, 0) {
        return None;
    }
    let agree =
        |nodes: &mut dyn Iterator<Item = Option<u32>>, budget: &mut TextBudget| -> Option<String> {
            let mut out: Option<String> = None;
            for x in nodes {
                let v = const_str_within(env, t, st, x?, depth + 1, budget)?;
                match &out {
                    None => out = Some(v),
                    Some(o) if *o == v => {}
                    Some(_) => return None,
                }
            }
            out
        };
    if let Some(slot) = t.node_slot(n) {
        let srcs = &t.slots.static_sources[slot as usize];
        return agree(&mut srcs.iter().map(|&x| Some(x)), budget);
    }
    let v = prog.value(n)?;
    let g = prog.value_fn[n as usize];
    match &v.kind {
        ValueKind::Const {
            value: hunterkai_ir::Const::Str(s),
        } => budget.take(0, s.len()).then(|| s.to_string()),
        ValueKind::Global { .. } | ValueKind::Import { .. } | ValueKind::Capture { .. } => {
            let r = st.res.get(&n)?;
            if !r.facts.ents.is_empty() || r.nodes.len() != 1 {
                return None;
            }
            const_str_within(env, t, st, r.nodes[0], depth + 1, budget)
        }
        ValueKind::Concat { parts } => {
            if !budget.open(parts) {
                return None;
            }
            let mut out = String::new();
            for p in parts {
                match p {
                    StrPart::Lit { text } => out.push_str(text),
                    StrPart::Val { value } => out.push_str(&const_str_within(
                        env,
                        t,
                        st,
                        prog.node(g, *value)?,
                        depth + 1,
                        budget,
                    )?),
                }
            }
            Some(out)
        }
        ValueKind::Phi { inputs } | ValueKind::Select { inputs } => {
            agree(&mut inputs.iter().map(|&i| prog.node(g, i)), budget)
        }
        ValueKind::Checked { value, .. } => {
            const_str_within(env, t, st, prog.node(g, *value)?, depth + 1, budget)
        }
        _ => None,
    }
}

/// Most landing steps taken inside the functions a call result comes from, for one landing:
/// past it, a call result is taken as a whole, as a call nothing is known about is.
const MAX_CALLEE_LANDING_STEPS: u32 = 256;

/// Longest chain of values one landing follows; past it the taint is taken as a whole value. Also
/// the most calls it follows a URL object into; past it what a function writes into the object
/// counts whoever calls it.
const MAX_LANDING_DEPTH: u32 = 8;

/// Most steps of one landing: the values it visits, the edges into them, and the parts and text
/// of the strings among them. A value merged from many, each merged from many again, is reached
/// on more paths with every merge, so the depth alone bounds nothing. Past it the taint is taken
/// as a whole value.
pub(crate) const MAX_LANDING_STEPS: usize = 1 << 16;

/// The work left to one landing, and the tables it reads.
pub(crate) struct LandingWalk<'t> {
    /// Path names, for the spec rows of a call's callee paths.
    pub t: &'t Tables,
    /// The value the landing is for, which the bounds it reaches are noted against.
    root: u32,
    /// Steps left (see [`MAX_LANDING_STEPS`]).
    steps: usize,
    /// Steps left inside called functions (see [`MAX_CALLEE_LANDING_STEPS`]).
    callee_steps: u32,
    /// Whether a call result may land anywhere but as a whole: only at the URL positions, the
    /// only ones whose answer the parts of a URL decide (see [`follows_calls`]).
    follow_calls: bool,
    /// Whether the sink needs taint in a URL's host, where taking the host as fixed by text
    /// after a value the analysis cannot read is an assumption it notes
    /// ([`crate::bounds::Bound::AssumedBaseUrlPrefix`]).
    host_position: bool,
    /// The class whose taint is placed: whose URL a value is decides some of them.
    pub class: VulnClass,
    /// The branch merges whose taint is being placed, innermost last.
    placing: Vec<OpenMerge>,
    /// The branch merges asked whether they end a URL's authority, innermost last.
    pub ending: Vec<OpenMerge>,
    /// The values asked how a URL starts, innermost last, each with what it is to the URL and
    /// the calls followed to it.
    pub starting: Vec<(u32, StartOf, Calls)>,
    /// The way to the value being looked into.
    trail: Trail,
    /// At a host position, the way to every value found so far whose taint may be in the scheme
    /// or the host: together they hold all such taint. None once no step was left, which takes
    /// the taint as a whole value.
    choosing: Vec<Trail>,
    /// The steps this landing was given are the last of all landings together.
    last_steps: bool,
    /// No step was left for a value.
    cut: bool,
    /// The names of URL objects seen so far, each with the calls followed to it, that are not
    /// written into where the taint may be in the host, nor is any name that follows from them
    /// ([`other_names`]).
    unwritten: FxHashSet<(u32, Calls)>,
    /// The path, query or fragment of a URL object looked into is given taint after it was made.
    /// That leaves the host alone only where every other write into the object is seen.
    parts_written: bool,
    /// A Python method under a decorator is followed to the function the decorator is written
    /// above. The caller asks about the decorator (`call_results::run_as_written`).
    pub decorated_methods: bool,
}

/// The way a landing took to a value: the values looked into, the sink's own value first, each
/// with how many calls were followed to it.
type Trail = Vec<(u32, usize)>;

/// The calls followed to a value, the outermost first.
pub(crate) type Calls = SmallVec<[u32; 4]>;

/// The calls `frames` follow.
pub(crate) fn calls_of(frames: &[Frame<'_>]) -> Calls {
    frames.iter().map(|f| f.call).collect()
}

/// A branch merge a walk is inside of: the merge, the URL text before it and the calls followed
/// to it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct OpenMerge {
    merge: u32,
    before: UrlText,
    calls: Calls,
}

impl OpenMerge {
    /// Enter merge `n` after the text `before`, at the calls `frames` follow; `None` when `open`
    /// holds it already: a loop came back to it.
    pub fn enter(
        open: &[OpenMerge],
        n: u32,
        before: &UrlText,
        frames: &[Frame<'_>],
    ) -> Option<Self> {
        let entered = OpenMerge {
            merge: n,
            before: before.clone(),
            calls: calls_of(frames),
        };
        (!open.contains(&entered)).then_some(entered)
    }
}

impl<'t> LandingWalk<'t> {
    /// Count `steps` more steps.
    pub fn spend(&mut self, steps: usize) {
        self.steps = self.steps.saturating_sub(steps);
    }

    /// The walk for value `n`, a sink's that needs taint of `class` at `position`, with the steps
    /// of one landing, or those left to all landings together when they are fewer. The caller
    /// takes what the walk used off those ([`SharedLandings::take`]).
    pub fn new(
        t: &'t Tables,
        tn: &Taint<'_>,
        n: u32,
        class: VulnClass,
        position: SinkPosition,
    ) -> Self {
        let left = tn.landings.steps.get();
        let steps = usize::try_from(left).map_or(MAX_LANDING_STEPS, |l| l.min(MAX_LANDING_STEPS));
        LandingWalk {
            t,
            root: n,
            steps,
            callee_steps: MAX_CALLEE_LANDING_STEPS,
            follow_calls: follows_calls(position),
            host_position: matches!(position, SinkPosition::UrlHost | SinkPosition::RedirectHost),
            class,
            placing: Vec::new(),
            ending: Vec::new(),
            starting: Vec::new(),
            trail: Vec::new(),
            choosing: Vec::new(),
            last_steps: steps < MAX_LANDING_STEPS,
            cut: false,
            unwritten: FxHashSet::default(),
            parts_written: false,
            decorated_methods: false,
        }
    }

    /// How many steps are left.
    pub fn steps_left(&self) -> usize {
        self.steps
    }

    /// Look at one more value, at a depth, with `more` steps for what comes with it (the edges
    /// into it, the text before it); false, with the bound noted, when no step was left or the
    /// chain of values is too long.
    pub fn step(&mut self, env: &Env<'_, '_>, depth: u32, more: usize) -> bool {
        if depth > MAX_LANDING_DEPTH {
            env.hits.note(crate::bounds::Bound::LandingDepth, self.root);
            return false;
        }
        if !self.goes_on(env) {
            return false;
        }
        self.spend(more.saturating_add(1));
        true
    }

    /// Whether a step is left, with the bound noted when none is.
    fn goes_on(&mut self, env: &Env<'_, '_>) -> bool {
        if self.steps > 0 {
            return true;
        }
        let bound = if self.last_steps {
            crate::bounds::Bound::LandingTotalSteps
        } else {
            crate::bounds::Bound::LandingSteps
        };
        env.hits.note(bound, self.root);
        self.cut = true;
        self.choosing.clear();
        false
    }

    /// Take value `n`, inside the calls `frames` follow, apart into its text and its values
    /// ([`flatten`]), added to `items`: a step for each of them, with what it takes to look one
    /// up at those calls, and one for each 64 bytes of text.
    pub fn take_apart(
        &mut self,
        env: &Env<'_, '_>,
        tn: &Taint<'_>,
        n: u32,
        frames: &[Frame<'_>],
        items: &mut Vec<Item>,
    ) {
        let from = items.len();
        let steps = flatten(env, tn.consts, n, 0, items);
        self.spend(steps);
        let added = items.len().saturating_sub(from);
        self.spend(added.saturating_mul(look_ups(env, frames)));
    }

    /// Note that the landing takes a value the analysis cannot read for a base URL, whose host
    /// the taint after it cannot change.
    pub fn assume(&self, env: &Env<'_, '_>) {
        if self.host_position {
            env.hits
                .note(crate::bounds::Bound::AssumedBaseUrlPrefix, self.root);
        }
    }

    /// The taint of the value being looked into may be in the scheme or the host.
    fn choose(&mut self) {
        if self.host_position && !self.cut {
            self.choosing.push(self.trail.clone());
        }
    }

    /// The taint of value `v`, a part of the value being looked into that is not looked into
    /// itself, may be in the scheme or the host. `held_by` is the literal that holds the part,
    /// if one does; `calls` were followed to it.
    pub fn choose_part(&mut self, v: u32, held_by: Option<u32>, calls: usize) {
        let depth = self.trail.len();
        self.trail.extend(held_by.map(|h| (h, calls)));
        self.trail.push((v, calls));
        self.choose();
        self.trail.truncate(depth);
    }

    /// How many ways to values that may choose the host were found so far, for
    /// [`LandingWalk::forget`].
    pub fn found(&self) -> usize {
        self.choosing.len()
    }

    /// Drop the ways found since the first `found`: what they lead to was asked about for
    /// something else, or stands for less than what holds it.
    pub fn forget(&mut self, found: usize) {
        self.choosing.truncate(found);
    }

    /// Leave a call that `calls` others were followed to, whose result is the value being looked
    /// into: of the ways found since the first `found`, those that end inside the function end
    /// at the result instead. Going back from a value inside it, a search may leave through any
    /// other call of the function; the call's own arguments are outside it.
    fn leave_call(&mut self, found: usize, calls: usize) {
        let ways = self.choosing.split_off(found.min(self.choosing.len()));
        let all = self.choosing.len() + ways.len();
        self.choosing.extend(
            ways.into_iter()
                .filter(|way| way.last().is_none_or(|&(_, c)| c <= calls)),
        );
        if self.choosing.len() < all {
            self.choose();
        }
    }
}

/// True for the sink positions where a call result lands where the values it is made of land
/// (the URL a call of the scan's own functions returns, the reference and base of a URL join),
/// rather than as a whole: the URL host and path positions. At every other position, a call
/// result is a whole value, so a container a function returns (`return [cmd]`,
/// `return { ...data }`) still counts as the whole string or object it may become.
fn follows_calls(position: SinkPosition) -> bool {
    matches!(
        position,
        SinkPosition::UrlHost | SinkPosition::RedirectHost | SinkPosition::UrlPath
    )
}

/// How taint of one class reaches a value, apart from what the value itself is.
#[derive(Default)]
struct Arrivals {
    /// The values a call writes into the object after it was made, where they may be anywhere in
    /// it.
    written: Vec<u32>,
    /// The values stored into fields of the object where they may be anywhere in it.
    stored: Vec<u32>,
    /// Written into fields of a URL object that hold its path, query or fragment.
    later_parts: bool,
    /// The slots of the variables holding the value that closures assign, when what they assign
    /// carries the class (`let url = BASE; retry(() => { url = next })`).
    assigned: SmallVec<[u32; 1]>,
    /// By what the value is: a source, or from its operands, arguments or loads.
    own: bool,
}

/// How taint of class `bit` reaches value `n` at the calls `frames` follow (see [`Arrivals`]);
/// from every caller when there are none.
///
/// A write into the value after it was made is a field stored into it (`target.hostname = q`),
/// or a call that writes into it as its receiver or argument (a propagator such as
/// `Object.assign(target, ...)`, a function of the scan whose summary writes into that
/// argument). `call` is the call whose result `n` is, if any: what that call puts into its
/// result is not such a write. Such a write may change any part of the object, its host
/// included, so where the object was built to put the taint no longer says where it lands;
/// only a field a URL-value row names says which part of a URL it changes
/// ([`later_part_stores`]), stored here or in a function the value is passed to. That row is
/// `row`, the one of the URL object the value is another name of, or the value's own. A value
/// written counts when it carries the class at those calls ([`carried_here`]).
#[allow(clippy::too_many_arguments)]
fn arrivals<'c>(
    env: &Env<'_, '_>,
    tn: &Taint<'c>,
    n: u32,
    row: Option<&UrlValueRule>,
    call: Option<u32>,
    bit: u64,
    depth: u32,
    frames: &[Frame<'c>],
    walk: &mut LandingWalk<'_>,
) -> Arrivals {
    // A value that reads a field, an element or a name is loaded from where that is stored; for
    // any other value, such a load is an assignment.
    let loads = matches!(
        env.prog.value(n).map(|v| &v.kind),
        Some(
            ValueKind::Field { .. }
                | ValueKind::Index { .. }
                | ValueKind::Unpack { .. }
                | ValueKind::Iter { .. }
                | ValueKind::Global { .. }
                | ValueKind::Import { .. }
                | ValueKind::Capture { .. }
        )
    );
    let mut out = Arrivals {
        own: (tn.seeds)(n) & bit != 0,
        ..Arrivals::default()
    };
    for (_, e) in tn.graph.in_edges(n) {
        if e.kind.summary_only() || (tn.mask)(e.src) & e.keep & bit == 0 {
            continue;
        }
        match e.kind {
            EdgeKind::StoreToBase => {
                if carried_here(env, tn, e.src, bit, depth, frames, walk) {
                    out.stored.push(e.src);
                }
            }
            EdgeKind::Summary {
                call: c,
                target,
                to: SumTo::Port(port),
                ..
            } if call != Some(c) => {
                if !carried_here(env, tn, e.src, bit, depth, frames, walk) {
                    continue;
                }
                let row = row.or_else(|| url_value(env, tn, n, walk));
                if writes_later_parts(env, tn, target, port, row, bit, depth + 1, walk) {
                    out.later_parts = true;
                } else {
                    out.written.push(e.src);
                }
            }
            // What the call `n` is the result of puts into it (its return values, a
            // constructor's writes into the object it makes) is not a later write; what any
            // other call puts into `n`, as its receiver or argument, is.
            EdgeKind::Ret { call: c }
            | EdgeKind::Unknown { call: c }
            | EdgeKind::Propagator { call: c, .. }
            | EdgeKind::Sanitized { call: c }
            | EdgeKind::CtorDefault { call: c }
            | EdgeKind::Summary { call: c, .. }
            | EdgeKind::CallbackRet { call: c }
                if call != Some(c) =>
            {
                if carried_here(env, tn, e.src, bit, depth, frames, walk) {
                    out.written.push(e.src);
                }
            }
            EdgeKind::Load if !loads => out.assigned.push(e.src),
            _ => out.own = true,
        }
    }
    if !out.stored.is_empty() {
        // Each store is one edge into the object and one into the slot of its field.
        let row = row.or_else(|| url_value(env, tn, n, walk));
        let mut later = row.map_or_else(Vec::new, |r| later_part_stores(r, tn, n, bit, walk));
        out.later_parts |= !later.is_empty();
        later.sort_unstable();
        out.stored.sort_unstable();
        let mut later = later.into_iter().peekable();
        out.stored.retain(|v| {
            while later.next_if(|l| l < v).is_some() {}
            later.next_if_eq(v).is_none()
        });
        out.stored.dedup();
    }
    out
}

/// Whether value `v`, which carries the class from some caller, does so at the calls `frames`
/// follow, as far as what it is made of says ([`landing_at`]): `tenant + ".example.com"` in a
/// helper does where the call passes such a tenant.
fn carried_here<'c>(
    env: &Env<'_, '_>,
    tn: &Taint<'c>,
    v: u32,
    bit: u64,
    depth: u32,
    frames: &[Frame<'c>],
    walk: &mut LandingWalk<'_>,
) -> bool {
    if frames.is_empty() {
        return true;
    }
    walk.spend(look_ups(env, frames));
    if !tainted_here(env, tn, frames, v, bit) {
        return false;
    }
    // A question of its own: what it finds is not about the URL the landing places.
    let host_position = std::mem::replace(&mut walk.host_position, false);
    let parts_written = std::mem::replace(&mut walk.parts_written, false);
    let placing = std::mem::take(&mut walk.placing);
    let before = UrlText::default();
    let l = landing_at(env, tn, v, bit, depth + 1, &before, frames, walk);
    walk.placing = placing;
    walk.parts_written = parts_written;
    walk.host_position = host_position;
    l != Landing::default()
}

/// The node of value `v` of the function value `n` is in.
fn of_same_function(env: &Env<'_, '_>, n: u32, v: u32) -> Option<u32> {
    env.prog.node(*env.prog.value_fn.get(n as usize)?, v)
}

/// The call whose result value `n` is, if it is one.
pub(crate) fn made_by(env: &Env<'_, '_>, n: u32) -> Option<u32> {
    let g = *env.prog.value_fn.get(n as usize)?;
    match env.prog.value(n).map(|v| &v.kind) {
        Some(ValueKind::Call { call }) => env.prog.gcall(g, *call),
        _ => None,
    }
}

/// The call that gives value `n`, if one does: the value is its result, or is read from it, which
/// the graph joins to what the call's functions return there (`build(id).url`).
fn given_by(env: &Env<'_, '_>, n: u32) -> Option<u32> {
    let g = *env.prog.value_fn.get(n as usize)?;
    let f = env.prog.func(g);
    let mut kind = &env.prog.value(n)?.kind;
    if let ValueKind::Field { base, .. } | ValueKind::Unpack { base, .. } = kind {
        kind = &f.value(*base)?.kind;
    }
    if let ValueKind::Await { value } = kind {
        kind = &f.value(*value)?.kind;
    }
    match kind {
        ValueKind::Call { call } => env.prog.gcall(g, *call),
        _ => None,
    }
}

/// What the other names of an object say about the writes into it.
enum OtherNames {
    /// None of them is written into where the taint may be in the host.
    Unwritten,
    /// This one is, with these values, inside `calls` calls.
    Written {
        name: u32,
        values: Vec<u32>,
        calls: usize,
    },
    /// One may be: the walk ended before all of them were seen, only an edge that need not hold
    /// leads to the one that is ([`holds_here`]), or the object goes where its names are not
    /// followed ([`out_of_sight`]).
    Unsure,
}

/// The other name of URL object `n`, which row `row` names if one does, at the calls `frames`
/// follow, under which taint of the class is written into it where it may be in the host
/// ([`arrivals`]), if there is one. A library's
/// object has no identity in the graph, so such a write leaves no taint in `n` itself. The names
/// are followed forward from `n`, over the edges that hand on the object and not a value made
/// from it: a branch merge (`const target = given ? url : other`), a closure that captures it
/// (`() => { url.host = host }`), a field or variable it is kept in, a function that it is passed
/// to, and one that gives it back, to the call that was followed into the function or, when none
/// was, to each of its calls. The function's summary would not do there: its result may be an
/// object made around the URL (`return { url, headers }`). What a function writes into a
/// parameter from its other parameters is in `n` already, by its summary, but not what it reads
/// by itself (`function point(url, req) { url.host = req.query.host }`). Where the names end, at
/// a library call ([`filled_by_library`]), in a list or in a field of another object
/// ([`out_of_sight`]), the object may be written unseen.
#[allow(clippy::too_many_arguments)]
fn other_names<'c>(
    env: &Env<'_, '_>,
    tn: &Taint<'c>,
    n: u32,
    row: Option<&UrlValueRule>,
    bit: u64,
    depth: u32,
    frames: &[Frame<'c>],
    walk: &mut LandingWalk<'_>,
) -> OtherNames {
    let mut seen: FxHashSet<(u32, Calls)> = FxHashSet::default();
    let mut open: Vec<(u32, Vec<Frame<'c>>)> = vec![(n, frames.to_vec())];
    // The names only edges that need not hold lead to, looked at when no other is left.
    let mut unsure: Vec<(u32, Vec<Frame<'c>>)> = Vec::new();
    // Where its names end, as `out_of_sight` says, and whether a library call may write into it.
    let mut ends: Vec<Edge> = Vec::new();
    let mut filled = false;
    let mut sure = true;
    loop {
        let Some((x, at)) = open.pop() else {
            if unsure.is_empty() {
                break;
            }
            sure = false;
            open.append(&mut unsure);
            continue;
        };
        let key = (x, calls_of(&at));
        if walk.unwritten.contains(&key) || !seen.insert(key) {
            continue;
        }
        let degree = tn.graph.in_degree(x) + tn.graph.out_degree(x);
        if !walk.step(env, depth, degree) {
            return OtherNames::Unsure;
        }
        if x != n && env.prog.value(x).is_some() {
            let mut into = arrivals(env, tn, x, row, given_by(env, x), bit, depth, &at, walk);
            into.stored.append(&mut into.written);
            if !into.stored.is_empty() {
                return if sure {
                    OtherNames::Written {
                        name: x,
                        values: into.stored,
                        calls: at.len(),
                    }
                } else {
                    OtherNames::Unsure
                };
            }
        }
        filled = filled || filled_by_library(env, tn, x, bit, depth, walk);
        for e in tn.graph.out_edges(x) {
            if !walk.goes_on(env) {
                return OtherNames::Unsure;
            }
            let frames = match e.kind {
                EdgeKind::Local(_) if same_object(env, x, e.dst) => at.clone(),
                EdgeKind::Propagator { call, .. } if gives_back(env, tn, call, x, e.dst) => {
                    at.clone()
                }
                // What a generator yields, and what a function gives a library that calls it, is in
                // the result of the call or is the result.
                EdgeKind::Ret { .. } if yields(env, x) => {
                    ends.push(e);
                    continue;
                }
                EdgeKind::CallbackRet { .. } => {
                    ends.push(e);
                    continue;
                }
                EdgeKind::Ret { call } => match at.split_last() {
                    Some((last, _)) if last.call != call => continue,
                    Some((_, outer)) => outer.to_vec(),
                    None => Vec::new(),
                },
                EdgeKind::Arg { .. } if collects(env, e.dst).is_some() => {
                    ends.push(e);
                    continue;
                }
                EdgeKind::Arg { call } => entered(env, tn, &at, call, e.dst, walk),
                // Storage and the variables of a closure are read from any call.
                EdgeKind::Store
                | EdgeKind::Load
                | EdgeKind::Capture
                | EdgeKind::CallbackArg { .. } => Vec::new(),
                EdgeKind::Local(_) if is_literal(env, e.dst) => {
                    ends.push(e);
                    continue;
                }
                EdgeKind::StoreToBase => {
                    ends.push(e);
                    continue;
                }
                EdgeKind::Propagator { call, .. }
                    if added_to_list(env, tn, call, x, depth, walk) =>
                {
                    ends.push(e);
                    continue;
                }
                EdgeKind::Unknown { call } | EdgeKind::CtorDefault { call }
                    if is_argument(env, call, x, walk)
                        && url_join(env, tn, call, walk).is_none() =>
                {
                    ends.push(e);
                    continue;
                }
                _ => continue,
            };
            if sure && !holds_here(env, tn, &e, walk) {
                unsure.push((e.dst, frames));
            } else {
                open.push((e.dst, frames));
            }
        }
    }
    if filled || out_of_sight(env, tn, &ends, row, bit, depth, walk) {
        return OtherNames::Unsure;
    }
    if ends.is_empty() {
        walk.unwritten.extend(seen);
    }
    OtherNames::Unwritten
}

/// Whether taint of the class may be written into the host of URL object `object`, which row
/// `rule` names: into the object itself, or by another name, as [`other_names`] follows them,
/// from there and from wherever else the object is read ([`read_again`]). True as well when the
/// walk ends before all of that was seen.
#[allow(clippy::too_many_arguments)]
pub(crate) fn host_written<'c>(
    env: &Env<'_, '_>,
    tn: &Taint<'c>,
    object: u32,
    rule: &UrlValueRule,
    bit: u64,
    depth: u32,
    frames: &[Frame<'c>],
    walk: &mut LandingWalk<'_>,
) -> bool {
    let Some(mut names) = read_again(env, tn, object, depth, walk) else {
        return true;
    };
    if !names.contains(&object) {
        names.push(object);
    }
    let row = Some(rule);
    let mut later_parts = false;
    for &x in &names {
        let into = arrivals(env, tn, x, row, given_by(env, x), bit, depth, &[], walk);
        if !into.stored.is_empty() || !into.written.is_empty() {
            return true;
        }
        later_parts |= into.later_parts;
    }
    let parts_written = walk.parts_written;
    walk.parts_written |= later_parts;
    let unwritten = names.iter().all(|&x| {
        let names = other_names(env, tn, x, row, bit, depth, frames, walk);
        matches!(names, OtherNames::Unwritten)
    });
    walk.parts_written = parts_written;
    !unwritten
}

/// The values read from the same field of the same object as value `object` is, itself included:
/// `request.nextUrl` is one object, wherever `request` is read under any of its names
/// ([`names_of`]). Empty for a value that is no such read; `None` when the walk ends before all of
/// them were seen.
fn read_again(
    env: &Env<'_, '_>,
    tn: &Taint<'_>,
    object: u32,
    depth: u32,
    walk: &mut LandingWalk<'_>,
) -> Option<Vec<u32>> {
    let mut reads = Vec::new();
    let Some(ValueKind::Field { base, name }) = env.prog.value(object).map(|v| &v.kind) else {
        return Some(reads);
    };
    let (Some(base), Some(name)) = (
        of_same_function(env, object, *base),
        walk.t.names.lookup(name),
    ) else {
        return Some(reads);
    };
    for x in names_of(env, tn, base, depth, walk)? {
        reads.extend(tn.st.local_reads.of(x, name));
    }
    walk.spend(reads.len());
    Some(reads)
}

/// The names of the object value `n` is, `n` included: back to where it was made, to the field it is
/// read from or to the library it belongs to, the other reads of that field ([`read_again`]) and of
/// that library, and on from all of them. `None` when the walk ends before all of them were seen.
fn names_of(
    env: &Env<'_, '_>,
    tn: &Taint<'_>,
    n: u32,
    depth: u32,
    walk: &mut LandingWalk<'_>,
) -> Option<Vec<u32>> {
    let same = same_object_edge(env);
    let mut names: Vec<u32> = Vec::new();
    let cut = comes_from(env, tn, n, depth, walk, &same, |x, _| {
        names.push(x);
        false
    });
    if cut {
        return None;
    }
    let mut open = names.clone();
    for x in names.drain(..) {
        open.extend(read_again(env, tn, x, depth + 1, walk)?);
        let before = open.len();
        open.extend(tn.landings.same_library(tn.st, x));
        if !walk.step(env, depth, open.len().saturating_sub(before)) {
            return None;
        }
    }
    let mut seen: FxHashSet<u32> = FxHashSet::default();
    while let Some(x) = open.pop() {
        if !seen.insert(x) {
            continue;
        }
        if !walk.step(env, depth, tn.graph.out_degree(x)) {
            return None;
        }
        names.push(x);
        let on = tn.graph.out_edges(x).filter(|e| same(e));
        open.extend(on.map(|e| e.dst));
    }
    Some(names)
}

/// Whether taint of the class may be written into the host of an object, which row `row` names if
/// one does, where its names end, at `ends`: the edges into the literals, objects and parameters
/// that hold it, into the results of the calls it is given to that nothing resolves, into the
/// lists a method makes of it, and into the results of the calls that hand on what a generator
/// yields or what a function a library calls returns. It may where such a call may do it
/// ([`may_fill`]), where the taint is stored into a value read from what holds the object or given
/// back by such a call (`for (const url of urls) { url.host = host }`,
/// `Promise.resolve(url).then(...)`), and where the walk ends before all of them were seen.
fn out_of_sight(
    env: &Env<'_, '_>,
    tn: &Taint<'_>,
    ends: &[Edge],
    row: Option<&UrlValueRule>,
    bit: u64,
    depth: u32,
    walk: &mut LandingWalk<'_>,
) -> bool {
    let prog = env.prog;
    let mut seen: FxHashSet<(u32, Held)> = FxHashSet::default();
    let mut open: Vec<(u32, Held)> = Vec::new();
    // Follow edge `e` out of a value that holds the object; true when the taint may get into the
    // object there.
    let follow = |e: &Edge,
                  mut held: Held,
                  open: &mut Vec<(u32, Held)>,
                  walk: &mut LandingWalk<'_>|
     -> bool {
        if !walk.goes_on(env) {
            return true;
        }
        let library = held.holder() == Some(Holder::Library);
        match e.kind {
            // The graph joins a read of a literal to the entry it may be, and to the parts of one
            // that is spread into it, also in a function that is given the literal and where a
            // call gives it back.
            EdgeKind::Local(_) | EdgeKind::Arg { .. } | EdgeKind::Ret { .. }
                if is_read(env, e.dst) =>
            {
                if !matches!(e.kind, EdgeKind::Local(_)) || same_object(env, e.src, e.dst) {
                    open.push((e.dst, held));
                }
                let Some(read) = held.read(env, walk.t, row, e.dst) else {
                    return false;
                };
                held = read;
            }
            EdgeKind::Local(_) => match prog.value(e.dst).map(|v| &v.kind) {
                Some(ValueKind::Container { container, entries }) => {
                    walk.spend(entries.len());
                    let of_src = |v: &&Entry| of_same_function(env, e.dst, v.value) == Some(e.src);
                    for entry in entries.iter().filter(of_src) {
                        let key = match &entry.key {
                            Some(EntryKey::Spread) if held != Held::Itself => {
                                open.push((e.dst, held));
                                continue;
                            }
                            Some(EntryKey::Name { name }) => Key::named(walk.t, name),
                            _ => Key::unnamed(*container),
                        };
                        if !library {
                            open.push((e.dst, held.under(Holder::Literal, key)));
                        }
                    }
                    return false;
                }
                // An argument that stands for each entry of a list.
                Some(ValueKind::Spread { .. }) => held = held.entry(),
                Some(
                    ValueKind::Phi { .. }
                    | ValueKind::Select { .. }
                    | ValueKind::Await { .. }
                    | ValueKind::Checked { .. },
                ) => {}
                _ => return false,
            },
            EdgeKind::Unknown { .. } | EdgeKind::CtorDefault { .. } if library => return false,
            EdgeKind::Unknown { call } | EdgeKind::CtorDefault { call } => {
                if url_join(env, tn, call, walk).is_some() {
                    return false;
                }
                if is_argument(env, call, e.src, walk)
                    && (may_fill(env, tn, call, e.src, bit, depth, walk)
                        || !kept_in(env, tn, call, held, depth, walk, open))
                {
                    return true;
                }
                held = Held::Itself;
            }
            // A copy of such an object, or a list of what it holds.
            EdgeKind::Propagator { .. } if library => open.push((e.dst, held.listed())),
            // A function that a library calls with the object that holds the URL, not with what a
            // list holds.
            EdgeKind::CallbackArg { .. } if library && held.listed() != held => {}
            EdgeKind::CallbackArg { .. } | EdgeKind::Propagator { .. } => held = Held::Itself,
            // The graph joins such a read to the entries of the literals a parameter is given.
            EdgeKind::KeyedRead if held.holder() != Some(Holder::Literal) => {
                let Some(read) = held.read(env, walk.t, row, e.dst) else {
                    return false;
                };
                held = read;
            }
            EdgeKind::StoreToBase => {
                return !stored_in(env, tn, e, held, depth, walk, open);
            }
            EdgeKind::Arg { .. } if let Some(key) = collects(env, e.dst) => {
                if library {
                    return false;
                }
                held = held.under(Holder::Made, key);
            }
            EdgeKind::Ret { .. } if yields(env, e.src) => {
                if library {
                    return false;
                }
                held = held.under(Holder::Made, Key::Position);
            }
            EdgeKind::Arg { .. }
            | EdgeKind::Store
            | EdgeKind::Load
            | EdgeKind::Capture
            | EdgeKind::Ret { .. }
            | EdgeKind::CallbackRet { .. } => {}
            _ => return false,
        }
        open.push((e.dst, held));
        false
    };
    for e in ends {
        if follow(e, Held::Itself, &mut open, walk) {
            return true;
        }
    }
    while let Some((x, held)) = open.pop() {
        if !seen.insert((x, held)) {
            continue;
        }
        let degree = tn.graph.in_degree(x) + tn.graph.out_degree(x);
        if !walk.step(env, depth, degree) {
            return true;
        }
        if held == Held::Itself && prog.value(x).is_some() {
            let call = given_by(env, x);
            let into = arrivals(env, tn, x, row, call, bit, depth, &[], walk);
            if !into.stored.is_empty() || !into.written.is_empty() {
                return true;
            }
        }
        for e in tn.graph.out_edges(x) {
            if follow(&e, held, &mut open, walk) {
                return true;
            }
        }
    }
    false
}

/// Whether a library call that is given value `x`, an object, may write taint of the class into it
/// ([`may_fill`]) although spec rows model the call: none says what the call does with that
/// argument ([`unsaid_calls`]).
fn filled_by_library(
    env: &Env<'_, '_>,
    tn: &Taint<'_>,
    x: u32,
    bit: u64,
    depth: u32,
    walk: &mut LandingWalk<'_>,
) -> bool {
    let mut calls = tn.landings.unsaid_of(env, walk.t, tn.calls, x);
    calls.any(|gc| {
        !walk.step(env, depth, env.prog.call(gc).args.len())
            || may_fill(env, tn, gc, x, bit, depth, walk)
    })
}

/// The calls that spec rows name as sinks and nothing else, each with every argument that is no
/// dangerous one in any of the rows: none says what the call does with it (the object in
/// `_.set(url, path, host)`, whose sink is the path). Pairs of argument and call, sorted.
fn unsaid_calls(env: &Env<'_, '_>, t: &Tables, calls: &[CallInfo<'_>]) -> Vec<(u32, u32)> {
    let prog = env.prog;
    let mut out: Vec<(u32, u32)> = Vec::new();
    for (gc, info) in (0u32..).zip(calls) {
        let only_sinks = info.resolution == Resolution::Modelled
            && info.propagators.is_empty()
            && info.sanitizers.is_empty()
            && !info.callback_rule;
        let (true, Some(&g)) = (only_sinks, prog.call_fn.get(gc as usize)) else {
            continue;
        };
        let Some(fam) = prog.family_of_fn(g) else {
            continue;
        };
        let call = prog.call(gc);
        let paths = info.callee_paths.iter().map(|&p| t.paths.get(p));
        let mut rows = paths.flat_map(|p| env.specs.call_sinks(fam, p)).peekable();
        if rows.peek().is_none() {
            continue;
        }
        let mut named: Vec<u32> = rows
            .flat_map(|row| dangerous_args(env, call, g, row).0)
            .collect();
        named.sort_unstable();
        let args = call.args.iter().filter_map(|a| prog.node(g, a.value));
        let unsaid = args.filter(|x| named.binary_search(x).is_err());
        out.extend(unsaid.map(|x| (x, gc)));
    }
    out.sort_unstable();
    out
}

/// How a value holds an object whose names end in it ([`out_of_sight`]).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Held {
    /// The value may be the object itself: it was read from one that holds it, or a call gave it
    /// back.
    Itself,
    /// `holder` holds it under `key`. What is held there may hold it in turn, under `then`
    /// (`{ target: { url } }`); further in, no name is told.
    In {
        holder: Holder,
        key: Key,
        then: Option<Key>,
    },
}

/// What holds an object.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Holder {
    /// A literal of which it is an entry: the graph joins it to what reads the entry.
    Literal,
    /// A list, map or other object of the program that a method or a store puts it into
    /// (`urls.push(url)`, `options.url = url`), or a parameter that collects arguments (`...urls`).
    Made,
    /// An object that a library makes (`req.target = url`, `session.urls.push(url)`). Many calls
    /// of a program are given such an object for another reason, so none of them is asked whether
    /// it writes into the URL, and what holds the object in turn is not followed as a whole.
    Library,
}

/// The name an object is held under.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Key {
    /// This field name, by its id.
    Name(u32),
    /// A position in a list. Which one is not told, since a copy of the list may move it.
    Position,
    /// Any name or position.
    Any,
}

impl Key {
    /// The key of field name `name`.
    fn named(t: &Tables, name: &str) -> Key {
        if name == ELEMENT || name.parse::<i64>().is_ok() {
            return Key::Position;
        }
        // A name that nothing reads has no id.
        Key::Name(t.names.lookup(name).unwrap_or(u32::MAX))
    }

    /// The key of an entry without a constant name in a literal of kind `container`.
    fn unnamed(container: ContainerKind) -> Key {
        match container {
            ContainerKind::Object | ContainerKind::Dict => Key::Any,
            _ => Key::Position,
        }
    }
}

impl Held {
    fn holder(self) -> Option<Holder> {
        match self {
            Held::Itself => None,
            Held::In { holder, .. } => Some(holder),
        }
    }

    /// How `holder` holds the object when it holds a value that holds it so under `key`.
    fn under(self, holder: Holder, key: Key) -> Held {
        let then = match self {
            Held::In {
                key, then: None, ..
            } => Some(key),
            _ => None,
        };
        Held::In { holder, key, then }
    }

    /// How a list of what the value holds, or a copy of such a list, holds the object.
    fn listed(self) -> Held {
        match self {
            Held::Itself => self,
            Held::In { holder, then, .. } => Held::In {
                holder,
                key: Key::Position,
                then,
            },
        }
    }

    /// How one of the entries of the value holds the object.
    fn entry(self) -> Held {
        match self {
            Held::Itself | Held::In { then: None, .. } => Held::Itself,
            Held::In {
                then: Some(key), ..
            } => Held::In {
                holder: Holder::Made,
                key,
                then: None,
            },
        }
    }

    /// How value `read`, which is read from the value, holds the object, if it may: what is read
    /// under another name does not, and a part of the object itself, which row `row` names if one
    /// does, is text or leaves the host alone.
    fn read(
        self,
        env: &Env<'_, '_>,
        t: &Tables,
        row: Option<&UrlValueRule>,
        read: u32,
    ) -> Option<Held> {
        let Some(ValueKind::Field { name, .. }) = env.prog.value(read).map(|v| &v.kind) else {
            return Some(self.entry());
        };
        let may_be = match self {
            Held::Itself => row.is_none_or(|r| !r.parts.contains_key(name.as_str())),
            Held::In { key, .. } => {
                let read = Key::named(t, name);
                key == Key::Any || read == Key::Position || read == key
            }
        };
        may_be.then(|| self.entry())
    }
}

/// The key under which parameter `param` holds the arguments it collects, if it does (`...urls`,
/// `**options`).
fn collects(env: &Env<'_, '_>, param: u32) -> Option<Key> {
    let prog = env.prog;
    let Some(ValueKind::Param { param: i }) = prog.value(param).map(|v| &v.kind) else {
        return None;
    };
    let g = *prog.value_fn.get(param as usize)?;
    match prog.func(g).params.get(*i as usize)?.kind {
        ParamKind::VarArgs => Some(Key::Position),
        ParamKind::KwArgs => Some(Key::Any),
        _ => None,
    }
}

/// Add the list, map or other object that method call `gc` is made on, which may keep what the call
/// is given (`urls.push(url)`, `new Map().set(name, url)`), to `open`: a value that holds the
/// object as `held` says. One that a library makes (`req.log.info(url)`) keeps it at a position at
/// most, and a parameter that a library fills, or a library itself, not at all. False when the walk
/// ends before all its names were seen.
fn kept_in(
    env: &Env<'_, '_>,
    tn: &Taint<'_>,
    gc: u32,
    held: Held,
    depth: u32,
    walk: &mut LandingWalk<'_>,
    open: &mut Vec<(u32, Held)>,
) -> bool {
    let prog = env.prog;
    let made_on = |&g: &u32| prog.node(g, prog.call(gc).receiver?);
    let Some(receiver) = prog.call_fn.get(gc as usize).and_then(made_on) else {
        return true;
    };
    let mut from: Vec<u32> = Vec::new();
    let same = same_object_edge(env);
    let cut = comes_from(env, tn, receiver, depth, walk, same, |x, _| {
        from.push(x);
        false
    });
    let kinds = || from.iter().filter_map(|&n| Some(&prog.value(n)?.kind));
    let held = if cut {
        return false;
    } else if let Some(key) = unnamed_in(env, &from) {
        held.under(Holder::Made, key)
    } else if kinds().any(|k| matches!(k, ValueKind::Call { .. })) {
        held.under(Holder::Made, Key::Any)
    } else if kinds().any(|k| matches!(k, ValueKind::Field { .. })) {
        held.under(Holder::Library, Key::Position)
    } else {
        return true;
    };
    let names = names_of(env, tn, receiver, depth, walk);
    names.is_some_and(|names| hold(env, tn, &names, held, depth, walk, open))
}

/// Add the object that edge `e` stores a value into, which holds the URL object as `held` says, to
/// `open`. False when the walk ends before all its names were seen.
fn stored_in(
    env: &Env<'_, '_>,
    tn: &Taint<'_>,
    e: &Edge,
    held: Held,
    depth: u32,
    walk: &mut LandingWalk<'_>,
    open: &mut Vec<(u32, Held)>,
) -> bool {
    let Some(names) = names_of(env, tn, e.dst, depth, walk) else {
        return false;
    };
    let unnamed = unnamed_in(env, &names);
    let keys = tn.landings.keys_of(env, walk.t, e.src, e.dst);
    keys.iter().all(|&key| {
        if held.holder() == Some(Holder::Library) {
            // What holds an object that a library makes is not followed as a whole.
            let Key::Name(key) = key else {
                return true;
            };
            return names.iter().all(|&n| {
                let reads = tn.st.local_reads.of(n, key);
                let count = reads.len();
                open.extend(reads.map(|r| (r, held)));
                walk.step(env, depth, count)
            });
        }
        let held = match (unnamed, key) {
            (Some(_), Key::Name(_)) => held.under(Holder::Made, key),
            (Some(unnamed), _) => held.under(Holder::Made, unnamed),
            (None, _) => held.under(Holder::Library, key),
        };
        hold(env, tn, &names, held, depth, walk, open)
    })
}

/// The key of an entry without a constant name in the object that has the names `names`, if the
/// program writes it out.
fn unnamed_in(env: &Env<'_, '_>, names: &[u32]) -> Option<Key> {
    let mut keys = names
        .iter()
        .filter_map(|&n| match &env.prog.value(n)?.kind {
            ValueKind::Container { container, .. } => Some(Key::unnamed(*container)),
            _ => None,
        });
    let first = keys.next()?;
    Some(if keys.all(|k| k == first) {
        first
    } else {
        Key::Any
    })
}

/// Add an object that has the names `names` and holds the URL object as `held` says to `open`, with
/// what is read from a literal among them: the graph joins such a read to the literal's own
/// entries only. False when no step is left.
fn hold(
    env: &Env<'_, '_>,
    tn: &Taint<'_>,
    names: &[u32],
    held: Held,
    depth: u32,
    walk: &mut LandingWalk<'_>,
    open: &mut Vec<(u32, Held)>,
) -> bool {
    names.iter().all(|&n| {
        open.push((n, held));
        let literal = is_literal(env, n).then(|| tn.landings.reads_of(tn.st, n));
        walk.step(env, depth, 0)
            && literal.into_iter().flatten().all(|r| {
                open.extend(held.read(env, walk.t, None, r).map(|held| (r, held)));
                walk.step(env, depth, 0)
            })
    })
}

/// Whether call `gc`, whose row says that its result is made of what it is given, makes a list that
/// holds value `x`: it is given `x` and is made on a list the program writes out
/// (`[].concat(url)`). The result of other such calls is a text (`"at ".concat(url)`).
fn added_to_list(
    env: &Env<'_, '_>,
    tn: &Taint<'_>,
    gc: u32,
    x: u32,
    depth: u32,
    walk: &mut LandingWalk<'_>,
) -> bool {
    let prog = env.prog;
    let made_on = |&g: &u32| prog.node(g, prog.call(gc).receiver?);
    let receiver = prog.call_fn.get(gc as usize).and_then(made_on);
    let same = same_object_edge(env);
    is_argument(env, gc, x, walk)
        && receiver
            .is_some_and(|r| comes_from(env, tn, r, depth, walk, same, |x, _| is_literal(env, x)))
}

/// Whether call `gc`, whose result value `result` is, gives back value `x`, an object it is given:
/// its rows say that it writes into that argument and that its result is made of what it is given
/// (`Object.assign(url, { search })`).
fn gives_back(env: &Env<'_, '_>, tn: &Taint<'_>, gc: u32, x: u32, result: u32) -> bool {
    let prog = env.prog;
    let (Some(info), Some(&g)) = (tn.calls.get(gc as usize), prog.call_fn.get(gc as usize)) else {
        return false;
    };
    let call = prog.call(gc);
    let into = info.propagators.iter().filter_map(|p| p.to.as_ref());
    prog.node(g, call.result) == Some(result)
        && into
            .filter(|to| !to.is_result())
            .flat_map(|to| args_for_ref(call, to))
            .any(|a| prog.node(g, a) == Some(x))
}

/// Whether the function that returns value `x` is a generator, whose call gives what it yields one
/// by one.
fn yields(env: &Env<'_, '_>, x: u32) -> bool {
    let g = env.prog.value_fn.get(x as usize);
    g.is_some_and(|&g| env.prog.func(g).is_generator)
}

/// Whether an edge hands on an object, not a value made from it.
fn same_object_edge(env: &Env<'_, '_>) -> impl Fn(&Edge) -> bool {
    |e| match e.kind {
        EdgeKind::Local(_) => same_object(env, e.src, e.dst),
        EdgeKind::Ret { .. } => !yields(env, e.src),
        EdgeKind::Arg { .. } | EdgeKind::Capture | EdgeKind::Load | EdgeKind::Store => true,
        _ => false,
    }
}

/// Whether call `gc`, which is given value `x` and of which nothing says what it does with it, may
/// write taint of the class into it. It may when
/// - the later parts of the object were given taint after it was made: only what is seen to leave
///   the host alone does ([`LandingWalk::parts_written`]);
/// - it is given such taint besides (`setHost(url, host)`), or what that taint is read from
///   (`setHost(url, req)`);
/// - it may run a function of the scan: what is called, or what the method is called on, holds one
///   ([`holds_function`]), or no library names what is called (`step(url)` for each step of a
///   list).
///
/// Calls whose row says that they only read what they are given, as those of `console`, are not
/// asked. Another logger that is given such taint next to the object cannot be told from a call
/// that writes.
fn may_fill(
    env: &Env<'_, '_>,
    tn: &Taint<'_>,
    gc: u32,
    x: u32,
    bit: u64,
    depth: u32,
    walk: &mut LandingWalk<'_>,
) -> bool {
    if walk.parts_written {
        return true;
    }
    let prog = env.prog;
    let Some(&g) = prog.call_fn.get(gc as usize) else {
        return false;
    };
    let call = prog.call(gc);
    let carries = |a: u32| (tn.mask)(a) & bit != 0;
    let read_from = |a: u32, _: &mut LandingWalk<'_>| {
        let mut reads = tn.graph.out_edges(a);
        reads.any(|e| matches!(e.kind, EdgeKind::Local(_)) && (tn.seeds)(e.dst) & bit != 0)
    };
    let receiver = call.receiver.and_then(|r| prog.node(g, r));
    if receiver.is_some_and(|r| r != x && carries(r)) {
        return true;
    }
    for a in call.args.iter().filter_map(|a| prog.node(g, a.value)) {
        let same = same_object_edge(env);
        if a != x && (carries(a) || comes_from(env, tn, a, depth, walk, same, read_from)) {
            return true;
        }
    }
    let called = match prog.func(g).value(call.callee).map(|v| &v.kind) {
        Some(ValueKind::Field { base, .. }) => prog.node(g, *base),
        Some(ValueKind::Global { .. } | ValueKind::Import { .. }) => return false,
        _ => {
            let n = prog.node(g, call.callee);
            let facts = n.and_then(|n| tn.facts.get(n as usize));
            if facts.is_none_or(|f| f.paths.iter().all(|&p| walk.t.paths.is_unknown_rooted(p))) {
                return true;
            }
            n
        }
    };
    called.is_some_and(|n| holds_function(env, tn, n, depth, walk))
}

/// Whether value `n` is a function of the scan or may hold one: one went into it, or into what it
/// was made or read from (`once(step)`, `steps.get(name)`, or `events` after `events.on("request",
/// step)`). A library itself holds none.
fn holds_function(
    env: &Env<'_, '_>,
    tn: &Taint<'_>,
    n: u32,
    depth: u32,
    walk: &mut LandingWalk<'_>,
) -> bool {
    let prog = env.prog;
    let is_function = |x: u32| {
        let facts = tn.facts.get(x as usize);
        facts.is_some_and(|f| f.ents.iter().any(|e| matches!(e, Ent::Func(_))))
    };
    // A call made on the value, or given it, that is given a function too.
    let given_one = |e: &Edge, walk: &mut LandingWalk<'_>| {
        let EdgeKind::Unknown { call } = e.kind else {
            return false;
        };
        let Some(&g) = prog.call_fn.get(call as usize) else {
            return false;
        };
        let mut args = prog.call(call).args.iter();
        walk.spend(args.len());
        !walk.goes_on(env) || args.any(|a| prog.node(g, a.value).is_some_and(is_function))
    };
    let library = |x: u32| {
        let kind = prog.value(x).map(|v| &v.kind);
        matches!(
            kind,
            Some(ValueKind::Global { .. } | ValueKind::Import { .. })
        )
    };
    let made_from = |e: &Edge| {
        matches!(
            e.kind,
            EdgeKind::Local(_)
                | EdgeKind::Arg { .. }
                | EdgeKind::Capture
                | EdgeKind::Load
                | EdgeKind::Store
                | EdgeKind::Propagator { .. }
                | EdgeKind::Unknown { .. }
                | EdgeKind::CtorDefault { .. }
        )
    };
    comes_from(env, tn, n, depth, walk, made_from, |x, walk| {
        is_function(x) || !library(x) && tn.graph.out_edges(x).any(|e| given_one(&e, walk))
    })
}

/// Whether `wanted` holds for value `n` or for one it comes from, back over the edges `follow`
/// accepts. True as well when the walk ends before all of them were seen.
fn comes_from(
    env: &Env<'_, '_>,
    tn: &Taint<'_>,
    n: u32,
    depth: u32,
    walk: &mut LandingWalk<'_>,
    follow: impl Fn(&Edge) -> bool,
    mut wanted: impl FnMut(u32, &mut LandingWalk<'_>) -> bool,
) -> bool {
    let mut seen: FxHashSet<u32> = FxHashSet::default();
    let mut open: Vec<u32> = vec![n];
    while let Some(x) = open.pop() {
        if !seen.insert(x) {
            continue;
        }
        let degree = tn.graph.in_degree(x) + tn.graph.out_degree(x);
        if !walk.step(env, depth, degree) || wanted(x, walk) {
            return true;
        }
        let from = tn.graph.in_edges(x).map(|(_, e)| e);
        open.extend(from.filter(|e| follow(e)).map(|e| e.src));
    }
    false
}

/// Whether value `x` is a list, map or object that the program writes out.
fn is_literal(env: &Env<'_, '_>, x: u32) -> bool {
    let kind = env.prog.value(x).map(|v| &v.kind);
    matches!(kind, Some(ValueKind::Container { .. }))
}

/// Whether call `gc` is given value `x` as an argument, and not only made on it.
fn is_argument(env: &Env<'_, '_>, gc: u32, x: u32, walk: &mut LandingWalk<'_>) -> bool {
    let prog = env.prog;
    let Some(&g) = prog.call_fn.get(gc as usize) else {
        return false;
    };
    let mut args = prog.call(gc).args.iter();
    walk.spend(args.len());
    args.any(|a| prog.node(g, a.value) == Some(x))
}

/// Whether edge `e` hands on the object each time the code at both its ends runs: the edge is
/// proved, and it neither stores the object into state kept across calls nor reads it from there
/// ([`shared_slot`]), where another call, maybe for another request, may have put another one.
fn holds_here(env: &Env<'_, '_>, tn: &Taint<'_>, e: &Edge, walk: &LandingWalk<'_>) -> bool {
    let (slot, value) = match e.kind {
        EdgeKind::Store => (e.dst, e.src),
        EdgeKind::Load => (e.src, e.dst),
        _ => return e.tier == EdgeTier::Strict,
    };
    let kept = shared_slot(env.prog, walk.t, slot) && at_run_time(env.prog, tn.graph, value);
    e.tier == EdgeTier::Strict && !kept
}

/// Whether value `n` is read from another one (`options.url`, `urls[0]`, `for (const url of
/// urls)`).
fn is_read(env: &Env<'_, '_>, n: u32) -> bool {
    matches!(
        env.prog.value(n).map(|v| &v.kind),
        Some(
            ValueKind::Field { .. }
                | ValueKind::Index { .. }
                | ValueKind::Unpack { .. }
                | ValueKind::Iter { .. }
        )
    )
}

/// Whether value `name`, which is made from value `x` of the same function, is the object `x` is:
/// a merge of it, or the entry of a literal that holds it (`options.url`), and not a part of it.
fn same_object(env: &Env<'_, '_>, x: u32, name: u32) -> bool {
    match env.prog.value(name).map(|v| &v.kind) {
        Some(
            ValueKind::Phi { .. }
            | ValueKind::Select { .. }
            | ValueKind::Await { .. }
            | ValueKind::Checked { .. },
        ) => true,
        Some(
            ValueKind::Field { base, .. }
            | ValueKind::Index { base, .. }
            | ValueKind::Unpack { base, .. },
        ) => of_same_function(env, name, *base) != Some(x),
        _ => false,
    }
}

/// The calls followed to `param`, a parameter of a function that call `gc` runs, when `frames`
/// were followed to the call. None, so that what every caller passes counts, for a function that
/// calls itself and past [`MAX_LANDING_DEPTH`] calls.
fn entered<'c>(
    env: &Env<'_, '_>,
    tn: &Taint<'c>,
    frames: &[Frame<'c>],
    gc: u32,
    param: u32,
    walk: &LandingWalk<'_>,
) -> Vec<Frame<'c>> {
    let calls: &'c [CallInfo<'c>] = tn.calls;
    let f = env.prog.value_fn.get(param as usize);
    let target = calls
        .get(gc as usize)
        .and_then(|info| info.targets.iter().find(|tg| Some(&tg.func) == f));
    let Some(target) = target else {
        return Vec::new();
    };
    if frames.iter().any(|frame| frame.call == gc) {
        return Vec::new();
    }
    if frames.len() >= MAX_LANDING_DEPTH as usize {
        env.hits.note(crate::bounds::Bound::LandingDepth, walk.root);
        return Vec::new();
    }
    let mut inner = frames.to_vec();
    inner.push(Frame::of(target, gc));
    inner
}

/// True when all that function `f` writes of the class into the object it gets at `port`, which
/// row `row` names if one does, goes into fields holding a URL's path, query or fragment
/// (`function setPage(url, page) { url.search = "?page=" + page; }`).
#[allow(clippy::too_many_arguments)]
fn writes_later_parts(
    env: &Env<'_, '_>,
    tn: &Taint<'_>,
    f: u32,
    port: u16,
    row: Option<&UrlValueRule>,
    bit: u64,
    depth: u32,
    walk: &mut LandingWalk<'_>,
) -> bool {
    let nodes = crate::calls::port_nodes(env, tn.st, f, port);
    let edges = nodes.iter().map(|&n| tn.graph.in_degree(n)).sum();
    walk.step(env, depth, edges)
        && nodes.iter().all(|&n| {
            let inside = arrivals(env, tn, n, row, None, bit, depth, &[], walk);
            inside.written.is_empty() && inside.stored.is_empty()
        })
}

/// One call of a function of the scan that a landing follows into: where the taint lands in
/// the call's result is where it lands in what the function returns, with the function's
/// parameters (and `this`) taking what this call passes them.
#[derive(Clone, Copy)]
pub(crate) struct Frame<'c> {
    /// The function.
    func: u32,
    /// The call (global id).
    call: u32,
    /// (caller value, callee port) pairs: what the call passes to each parameter and to `this`.
    ports: &'c [(u32, u16)],
}

impl<'c> Frame<'c> {
    /// Call `gc` of a function it runs.
    pub fn of(target: &'c crate::calls::CallTarget, gc: u32) -> Frame<'c> {
        Frame {
            func: target.func,
            call: gc,
            ports: &target.ports,
        }
    }
}

/// The steps of looking at one value inside the calls `frames` follow: one, and one for each
/// parameter and each argument it is looked up among ([`tainted_here`]).
fn look_ups(env: &Env<'_, '_>, frames: &[Frame<'_>]) -> usize {
    let among = |f: &Frame<'_>| f.ports.len() + env.prog.func(f.func).params.len();
    1 + frames.iter().map(among).sum::<usize>()
}

/// The functions of the scan call `gc` is resolved to, when it is resolved to nothing else:
/// `None` for a library, a constructor or a method matched by name only, which keeps the default
/// rule too. Whether its callee may be something else as well, [`only_returns`] says.
pub(crate) fn direct_targets<'c>(
    tn: &Taint<'c>,
    gc: u32,
) -> Option<&'c [crate::calls::CallTarget]> {
    let calls: &'c [CallInfo<'c>] = tn.calls;
    let info = calls.get(gc as usize)?;
    let direct = info.resolution == crate::calls::Resolution::Internal
        && !info.name_based
        && !info.ctor_default
        && !info.targets.is_empty()
        && info.targets.iter().all(|tg| tg.kind == TargetKind::Direct);
    direct.then_some(&info.targets[..])
}

/// What a value of the function the innermost [`Frame`] runs is at that frame's call.
pub(crate) enum Bound {
    /// Not one of the function's parameters or its `this`.
    Free,
    /// A parameter (or `this`) and the arguments the call passes it; none when it takes its
    /// default there.
    Args(SmallVec<[u32; 2]>),
    /// A parameter that is not one argument at the call: one that collects arguments (`*args`,
    /// `**kw`) or one a spread argument fills.
    Gathered,
}

/// What value `n` is at the call `frame` follows (see [`Bound`]).
pub(crate) fn bound(env: &Env<'_, '_>, tn: &Taint<'_>, frame: &Frame<'_>, n: u32) -> Bound {
    let prog = env.prog;
    let Some(port) = crate::calls::port_of(env, tn.st, frame.func, n) else {
        return Bound::Free;
    };
    let collects = prog
        .func(frame.func)
        .params
        .get(port as usize)
        .is_some_and(|p| matches!(p.kind, ParamKind::VarArgs | ParamKind::KwArgs));
    if collects {
        return Bound::Gathered;
    }
    let Some(&cg) = prog.call_fn.get(frame.call as usize) else {
        return Bound::Gathered;
    };
    let call = prog.call(frame.call);
    let mut args: SmallVec<[u32; 2]> = SmallVec::new();
    for &(a, p) in frame.ports {
        if p != port {
            continue;
        }
        let spread = call
            .args
            .iter()
            .any(|x| x.spread.is_some() && prog.node(cg, x.value) == Some(a));
        if spread {
            return Bound::Gathered;
        }
        if !args.contains(&a) {
            args.push(a);
        }
    }
    Bound::Args(args)
}

/// Whether value `v` carries the class at the calls `frames` follow: a parameter (or `this`) of
/// the function the innermost frame runs carries what that call passes it, and any other value
/// its own taint, from every caller.
pub(crate) fn tainted_here(
    env: &Env<'_, '_>,
    tn: &Taint<'_>,
    frames: &[Frame<'_>],
    v: u32,
    bit: u64,
) -> bool {
    if let Some((top, outer)) = frames.split_last()
        && (tn.seeds)(v) & bit == 0
        && let Bound::Args(args) = bound(env, tn, top, v)
        && !args.is_empty()
    {
        return args.iter().any(|&a| tainted_here(env, tn, outer, a, bit));
    }
    (tn.mask)(v) & bit != 0
}

/// Where the taint of `class` lands inside value `n`, for a sink that needs it at `position`,
/// and, at a URL host position, the ways to the values that hold all of it that may be in the
/// scheme or the host.
pub(crate) fn landing(
    env: &Env<'_, '_>,
    t: &Tables,
    tn: &Taint<'_>,
    n: u32,
    class: VulnClass,
    position: SinkPosition,
) -> (Landing, Vec<Trail>) {
    let mut walk = LandingWalk::new(t, tn, n, class, position);
    let given = walk.steps_left();
    let l = landing_at(
        env,
        tn,
        n,
        class.bit(),
        0,
        &UrlText::default(),
        &[],
        &mut walk,
    );
    tn.landings.take(given.saturating_sub(walk.steps_left()));
    (l, walk.choosing)
}

/// [`landing`] at a depth, inside the calls `frames` follow. Outside any frame, the answer is
/// never empty: taint that cannot be placed is taken as a whole. Inside a frame, an empty
/// answer means the value carries no taint of the class at those calls.
///
/// `before` is the text that comes before the value in its URL: nothing for the sink's own
/// value, and the text read so far for a value inside built text, so that a part a helper
/// returns (`base + item_path(id)`) or a branch chooses is placed by the text around it as well
/// as by its own.
#[allow(clippy::too_many_arguments)]
pub(crate) fn landing_at<'c>(
    env: &Env<'_, '_>,
    tn: &Taint<'c>,
    n: u32,
    bit: u64,
    depth: u32,
    before: &UrlText,
    frames: &[Frame<'c>],
    walk: &mut LandingWalk<'_>,
) -> Landing {
    walk.trail.push((n, frames.len()));
    let found = walk.found();
    let l = value_landing(env, tn, n, bit, depth, before, frames, walk);
    if !l.open() {
        walk.forget(found);
    } else if walk.found() == found {
        walk.choose();
    }
    walk.trail.pop();
    l
}

/// [`landing_at`] by how the taint reaches the value and by what the value is. Every value in it
/// whose taint may be in the scheme or the host is remembered by the walk, or none is when that
/// holds for the value as a whole.
#[allow(clippy::too_many_arguments)]
fn value_landing<'c>(
    env: &Env<'_, '_>,
    tn: &Taint<'c>,
    n: u32,
    bit: u64,
    depth: u32,
    before: &UrlText,
    frames: &[Frame<'c>],
    walk: &mut LandingWalk<'_>,
) -> Landing {
    let prog = env.prog;
    if !walk.step(env, depth, tn.graph.in_degree(n) + before.steps()) {
        return Landing::WHOLE;
    }
    let Some(&g) = prog.value_fn.get(n as usize) else {
        // A name of a module, or a variable closures assign: each value it is given.
        let name = walk
            .t
            .node_slot(n)
            .and_then(|s| walk.t.slots.keys.get(s as usize));
        return match name {
            Some(SlotKey::Global { .. } | SlotKey::Capture { .. }) if walk.follow_calls => {
                handed_on(env, tn, n, bit, depth, before, walk)
            }
            _ => Landing::WHOLE,
        };
    };
    if !walk.follow_calls {
        return own_landing(env, tn, n, g, bit, depth, before, frames, walk);
    }
    let arrivals = arrivals(env, tn, n, None, made_by(env, n), bit, depth, &[], walk);
    if !arrivals.written.is_empty() {
        return Landing::WHOLE;
    }
    let mut l = Landing::default();
    for &v in &arrivals.stored {
        walk.choose_part(v, None, frames.len());
        l = l.union(Landing::WHOLE);
    }
    if arrivals.later_parts {
        l = l.union(Landing::PATH);
        walk.parts_written = true;
    }
    for slot in &arrivals.assigned {
        l = l.union(landing_at(
            env,
            tn,
            *slot,
            bit,
            depth + 1,
            before,
            &[],
            walk,
        ));
    }
    if arrivals.own || l == Landing::default() {
        let found = walk.found();
        let own = own_landing(env, tn, n, g, bit, depth, before, frames, walk);
        if own.open() && walk.found() == found {
            walk.choose();
        }
        l = l.union(own);
    }
    // A URL object made, read or given a later part here that so far leads nowhere else. Its host
    // may be written by another name, unless nothing can write into it.
    let made_or_read = matches!(
        prog.value(n).map(|v| &v.kind),
        Some(ValueKind::Call { .. } | ValueKind::Field { .. })
    );
    let row = url_value(env, tn, n, walk);
    let may_be_written = match row {
        Some(rule) => !rule.immutable && (arrivals.later_parts || made_or_read),
        // Only the function that stores the part knows that it is a URL object.
        None => arrivals.later_parts,
    };
    if !l.surely_open() && may_be_written {
        match other_names(env, tn, n, row, bit, depth, frames, walk) {
            OtherNames::Unwritten => {}
            OtherNames::Written {
                name,
                values,
                calls,
            } => {
                for v in values {
                    walk.choose_part(v, Some(name), calls.max(frames.len()));
                }
                l = l.union(Landing::WHOLE);
            }
            OtherNames::Unsure => return Landing::WHOLE,
        }
    }
    l
}

/// [`landing_at`] by what the value itself is: value `n` of function `g`.
#[allow(clippy::too_many_arguments)]
fn own_landing<'c>(
    env: &Env<'_, '_>,
    tn: &Taint<'c>,
    n: u32,
    g: u32,
    bit: u64,
    depth: u32,
    before: &UrlText,
    frames: &[Frame<'c>],
    walk: &mut LandingWalk<'_>,
) -> Landing {
    let prog = env.prog;
    let mask = tn.mask;
    let whole = Landing::WHOLE;
    if let Some((top, outer)) = frames.split_last() {
        if walk.callee_steps == 0 {
            env.hits
                .note(crate::bounds::Bound::CalleeLandingSteps, walk.root);
            return whole;
        }
        walk.callee_steps -= 1;
        // A parameter (or `this`) of the function a frame runs is what its call passes it. A
        // parameter that is itself a source is attacker data as a whole.
        if (tn.seeds)(n) & bit == 0 {
            match bound(env, tn, top, n) {
                Bound::Free => {}
                Bound::Gathered => return whole,
                // The parameter takes its default at this call.
                Bound::Args(args) if args.is_empty() => {
                    return if mask(n) & bit != 0 {
                        whole
                    } else {
                        Landing::default()
                    };
                }
                Bound::Args(args) => {
                    let mut l = Landing::default();
                    for a in args {
                        if tainted_here(env, tn, outer, a, bit) {
                            l = l.union(landing_at(
                                env,
                                tn,
                                a,
                                bit,
                                depth + 1,
                                before,
                                outer,
                                walk,
                            ));
                        }
                    }
                    return l;
                }
            }
        }
    }
    // At a URL position, the address of the page or the request itself leads nowhere else.
    if walk.follow_calls
        && let Some(l) = own_url_landing(env, tn, n, bit, depth, before, frames, walk)
    {
        return l;
    }
    match prog.value(n).map(|v| &v.kind) {
        Some(ValueKind::Concat { .. }) => {
            let mut items = Vec::new();
            walk.take_apart(env, tn, n, frames, &mut items);
            text_landing(env, tn, &items, bit, depth, before, frames, walk)
        }
        // At a URL position, a text of the program that `%` fills in: where the taint lands in it.
        Some(ValueKind::Op {
            op: OpKind::Arith, ..
        }) if walk.follow_calls && !prog.is_sum(n) => {
            filled_landing(env, tn, n, bit, depth, before, frames, walk).unwrap_or(whole)
        }
        // Two values joined by an operator (`base + path`) are text at a URL position. Taint
        // that may reach the host is anywhere in it, as in any value of unknown structure.
        Some(ValueKind::Op {
            op: OpKind::Arith, ..
        }) if walk.follow_calls => match text_items(env, tn, n, frames, walk) {
            Some(items) => {
                let l = text_landing(env, tn, &items, bit, depth, before, frames, walk);
                if l.surely_open() { whole } else { l }
            }
            None => whole,
        },
        Some(ValueKind::Phi { inputs }) | Some(ValueKind::Select { inputs }) => {
            // A loop that adds to a URL comes back to the merge it starts from. What an earlier
            // pass added lands where that pass put it, which the other inputs show; whether the
            // authority has ended by then is asked apart (`url_parts::ends_host`).
            if walk.follow_calls {
                match OpenMerge::enter(&walk.placing, n, before, frames) {
                    Some(m) => walk.placing.push(m),
                    None => return Landing::default(),
                }
            }
            let mut nodes: SmallVec<[u32; 4]> =
                inputs.iter().filter_map(|&i| prog.node(g, i)).collect();
            nodes.sort_unstable();
            nodes.dedup();
            let mut l = Landing::default();
            let mut clean_here = false;
            for x in nodes {
                if tainted_here(env, tn, frames, x, bit) {
                    let lx = landing_at(env, tn, x, bit, depth + 1, before, frames, walk);
                    if lx == Landing::default() {
                        clean_here = true;
                    }
                    l = l.union(lx);
                } else if mask(x) & bit != 0 {
                    clean_here = true;
                }
            }
            if walk.follow_calls {
                walk.placing.pop();
            }
            if l != Landing::default() {
                l
            } else if clean_here {
                Landing::default()
            } else {
                whole
            }
        }
        Some(ValueKind::Await { value })
        | Some(ValueKind::Spread { value })
        | Some(ValueKind::Checked { value, .. }) => match prog.node(g, *value) {
            Some(x) => landing_at(env, tn, x, bit, depth + 1, before, frames, walk),
            None => whole,
        },
        // A parameter: where the taint lands in the arguments that bring it in
        // (`fetch(url)` in a helper called with `"https://api.example.com/" + id`), from every
        // caller, and in its default. A parameter that is itself a source is attacker data as a
        // whole. At a URL position, a name of a module or an enclosing function too: where it
        // lands in what the name holds.
        Some(ValueKind::Param { .. }) => handed_on(env, tn, n, bit, depth, before, walk),
        Some(ValueKind::Global { .. } | ValueKind::Import { .. } | ValueKind::Capture { .. })
            if walk.follow_calls =>
        {
            handed_on(env, tn, n, bit, depth, before, walk)
        }
        // At a URL position, a part of a URL read back from an object that holds one.
        Some(ValueKind::Field { base, name }) if walk.follow_calls => {
            let found = walk.found();
            let object = prog.node(g, *base);
            object
                .and_then(|o| field_landing(env, tn, n, o, name, bit, depth, before, frames, walk))
                .unwrap_or_else(|| {
                    walk.forget(found);
                    whole
                })
        }
        // At a URL position, a text of the program that the call fills in: where the taint lands
        // in it (`filled_texts`); a URL join a spec row names: where the taint lands in its
        // reference and its base; a method that returns a changed URL: where it lands in that
        // URL and in what the method is given (`url_parts`); a call of functions of the scan:
        // where it lands in what they return.
        Some(ValueKind::Call { call }) => {
            let Some(gc) = prog.gcall(g, *call) else {
                return whole;
            };
            if !walk.follow_calls {
                return whole;
            }
            if let Some(l) = filled_landing(env, tn, n, bit, depth, before, frames, walk) {
                return l;
            }
            walk.spend(prog.call(gc).args.len());
            let found = walk.found();
            join_landing(env, tn, gc, bit, depth, before, frames, walk)
                .or_else(|| {
                    walk.forget(found);
                    change_landing(env, tn, gc, bit, depth, before, frames, walk)
                })
                .or_else(|| {
                    walk.forget(found);
                    returned_landing(env, tn, gc, bit, depth, before, frames, walk)
                })
                .unwrap_or(whole)
        }
        Some(ValueKind::Container {
            container:
                ContainerKind::List | ContainerKind::Tuple | ContainerKind::Set | ContainerKind::Array,
            ..
        }) => Landing {
            list: true,
            ..Landing::default()
        },
        Some(ValueKind::Container {
            container: ContainerKind::Dict | ContainerKind::Object,
            ..
        }) => Landing {
            fields: true,
            ..Landing::default()
        },
        _ => whole,
    }
}

/// Where the taint lands in text made of `items`, which comes after `before` in its URL (outside
/// the URL positions, only that it is in text). Each tainted value is in the path, query or
/// fragment once the text before it has ended the URL's authority, and it stays ended for every
/// later value. Until then, a value is looked into: its own text may end the authority before
/// its taint (a helper's `"/items/" + id`, a branch that adds `"?q=" + q`), and the text after
/// it goes on from where it ends ([`ends_host`]).
#[allow(clippy::too_many_arguments)]
fn text_landing<'c>(
    env: &Env<'_, '_>,
    tn: &Taint<'c>,
    items: &[Item],
    bit: u64,
    depth: u32,
    before: &UrlText,
    frames: &[Frame<'c>],
    walk: &mut LandingWalk<'_>,
) -> Landing {
    let last_tainted = items
        .iter()
        .rposition(|it| matches!(it, Item::Val(v) if tainted_here(env, tn, frames, *v, bit)));
    let mut l = Landing::default();
    let mut text = before.within();
    // A part tainted by some caller but not at the calls the frames follow.
    let mut clean_here = false;
    for (i, it) in items.iter().enumerate() {
        let v = match it {
            Item::Lit(s) => {
                text.push(s);
                continue;
            }
            Item::Val(v) => *v,
        };
        let mut end = text.reach_value();
        let look_into = walk.follow_calls && !end.ended() && !left_whole(env, v);
        if tainted_here(env, tn, frames, v, bit) {
            let part = if end.ended() {
                if end == HostEnd::Assumed {
                    walk.assume(env);
                }
                Landing::PATH
            } else if look_into {
                landing_at(env, tn, v, bit, depth + 1, &text, frames, walk)
            } else {
                walk.choose_part(v, None, frames.len());
                // Text left whole may hold, before the taint, the text that ends the authority.
                Landing {
                    path: left_whole(env, v),
                    ..Landing::WHOLE
                }
            };
            if part.open() || part.path {
                let surely = part.surely_open() && end != HostEnd::Slashed;
                l.string = true;
                l.host |= surely;
                l.slashed |= part.open() && !surely;
                l.path |= part.path;
            } else {
                l.left_out |= part.left_out;
                clean_here = true;
            }
        } else if (tn.mask)(v) & bit != 0 {
            clean_here = true;
        }
        let mut base = Base::No;
        if look_into && last_tainted.is_some_and(|k| k > i) {
            end = ends_host(env, tn, v, &text, depth + 1, frames, walk);
            base = base_of(env, tn, v, &text, end, items.get(i + 1), frames, walk);
        }
        text.leave_value(end, base);
    }
    if l != Landing::default() {
        l
    } else if clean_here {
        Landing::default()
    } else {
        Landing::WHOLE
    }
}

/// Where the taint lands in value `n` when it is a text of the program that a call or an operator
/// fills in ([`filled_texts`]): where it lands in that text, for each text it may be.
#[allow(clippy::too_many_arguments)]
fn filled_landing<'c>(
    env: &Env<'_, '_>,
    tn: &Taint<'c>,
    n: u32,
    bit: u64,
    depth: u32,
    before: &UrlText,
    frames: &[Frame<'c>],
    walk: &mut LandingWalk<'_>,
) -> Option<Landing> {
    let mut l = Landing::default();
    for items in &filled_texts(env, tn, n, walk)?.each {
        let mut values = items.iter();
        let given =
            values.any(|it| matches!(it, Item::Val(v) if tainted_here(env, tn, frames, *v, bit)));
        l = l.union(if given {
            text_landing(env, tn, items, bit, depth, before, frames, walk)
        } else {
            // No field of this text takes the argument that carries the taint.
            Landing {
                left_out: true,
                ..Landing::default()
            }
        });
    }
    Some(l)
}

/// Where the taint lands in a value that only hands on what it is given: a parameter (the
/// arguments of every caller, and its default), or a name of a module or an enclosing function
/// (what is stored under it). A parameter that is itself a source is attacker data as a whole.
fn handed_on<'c>(
    env: &Env<'_, '_>,
    tn: &Taint<'c>,
    n: u32,
    bit: u64,
    depth: u32,
    before: &UrlText,
    walk: &mut LandingWalk<'_>,
) -> Landing {
    if (tn.seeds)(n) & bit != 0 {
        return Landing::WHOLE;
    }
    let is_name = !matches!(
        env.prog.value(n).map(|v| &v.kind),
        Some(ValueKind::Param { .. })
    );
    let held;
    let before = if is_name {
        held = before.within();
        &held
    } else {
        before
    };
    let mut l = Landing::default();
    for (_, e) in tn.graph.in_edges(n) {
        if (tn.mask)(e.src) & e.keep & bit == 0 {
            continue;
        }
        let gives = match e.kind {
            EdgeKind::Arg { .. } | EdgeKind::CallbackArg { .. } | EdgeKind::Local(_) => true,
            EdgeKind::Capture | EdgeKind::Load | EdgeKind::Store => is_name,
            _ => false,
        };
        if gives {
            l = l.union(landing_at(
                env,
                tn,
                e.src,
                bit,
                depth + 1,
                before,
                &[],
                walk,
            ));
        }
    }
    if l == Landing::default() {
        Landing::WHOLE
    } else {
        l
    }
}

/// Where the taint lands in the result of call `gc` when the call runs functions of the scan
/// and nothing else ([`direct_targets`]): the union of where it lands in each value they
/// return, evaluated in the function, with its parameters taking what this call passes them (so
/// a helper that returns `f"https://{host}/v1/{item}"` puts the call's `item` argument in the
/// path and its `host` argument in the host). `None` when the call may run anything else or
/// when nothing it returns carries the class here, and, where the URL is only made of the
/// result, when the call may give anything else ([`only_returns`]).
#[allow(clippy::too_many_arguments)]
fn returned_landing<'c>(
    env: &Env<'_, '_>,
    tn: &Taint<'c>,
    gc: u32,
    bit: u64,
    depth: u32,
    before: &UrlText,
    frames: &[Frame<'c>],
    walk: &mut LandingWalk<'_>,
) -> Option<Landing> {
    let prog = env.prog;
    let targets = direct_targets(tn, gc)?;
    if before.is_within() && !only_returns(env, tn, gc, walk) {
        return None;
    }
    let found = walk.found();
    let mut l = Landing::default();
    let mut inner: Vec<Frame<'c>> = Vec::with_capacity(frames.len() + 1);
    for tg in targets {
        inner.clear();
        inner.extend_from_slice(frames);
        inner.push(Frame::of(tg, gc));
        let returns = &prog.func(tg.func).returns;
        walk.spend(returns.len().saturating_mul(look_ups(env, &inner)));
        for &r in returns {
            let Some(rn) = prog.node(tg.func, r) else {
                continue;
            };
            if tainted_here(env, tn, &inner, rn, bit) {
                l = l.union(landing_at(
                    env,
                    tn,
                    rn,
                    bit,
                    depth + 1,
                    before,
                    &inner,
                    walk,
                ));
            }
        }
    }
    walk.leave_call(found, frames.len());
    (l != Landing::default()).then_some(l)
}

/// Does taint landing like this fit the sink's required position?
pub(crate) fn fits(position: SinkPosition, l: Landing) -> bool {
    match position {
        SinkPosition::Any => true,
        SinkPosition::BindParameter => l.list,
        SinkPosition::Argv => l.list || l.whole,
        SinkPosition::UrlHost | SinkPosition::RedirectHost => l.whole || l.host || l.slashed,
        SinkPosition::UrlPath => l.whole || l.path,
        SinkPosition::QueryText
        | SinkPosition::ShellString
        | SinkPosition::TemplateSource
        | SinkPosition::Code
        | SinkPosition::FilePath
        | SinkPosition::Html
        | SinkPosition::PropertyName
        | SinkPosition::RegexPattern => l.whole || l.string,
    }
}

/// What the sink checks read after propagation.
pub(crate) struct Taint<'c> {
    pub graph: &'c Graph<'c>,
    /// Classes reaching a node (either propagation state).
    pub mask: &'c dyn Fn(u32) -> u64,
    /// Classes seeded at a node by a source.
    pub seeds: &'c dyn Fn(u32) -> u64,
    pub consts: &'c ConstFn<'c>,
    /// Binding results, for the shapes of values.
    pub st: &'c Static,
    pub facts: &'c NodeFacts,
    /// Call resolutions, for the spec atoms matched at each call.
    pub calls: &'c [CallInfo<'c>],
    pub landings: SharedLandings,
}

/// What the landings of one propagation share: the steps left to them together, and what they
/// look up in the whole program, gathered when one first asks.
pub(crate) struct SharedLandings {
    /// The steps left ([`crate::WorkBounds::max_landing_total_steps`]).
    steps: Cell<u64>,
    /// Each value a field or an element is read from, with the read, sorted.
    reads: OnceCell<Vec<(u32, u32)>>,
    /// What [`unsaid_calls`] gives.
    unsaid: OnceCell<Vec<(u32, u32)>>,
    /// The names and imports of the program that lead to a library, each with its path, sorted.
    libraries: OnceCell<Vec<(u32, u32)>>,
    /// What each value is stored under in another, by the two.
    stores: OnceCell<FxHashMap<(u32, u32), Vec<Key>>>,
    /// The names of Python modules whose values the program does not show.
    changed_names: OnceCell<ChangedNames>,
    /// The functions whose variables the functions inside them give another value.
    rebound: OnceCell<FxHashSet<u32>>,
    /// What [`SharedLandings::assigned_inside`] gives.
    assigned_inside: OnceCell<FxHashSet<u32>>,
    /// What [`SharedLandings::run_here`] gives.
    run_here: OnceCell<FxHashSet<u32>>,
}

impl SharedLandings {
    pub fn new(env: &Env<'_, '_>) -> Self {
        SharedLandings {
            steps: Cell::new(env.opts.bounds.max_landing_total_steps),
            reads: OnceCell::new(),
            unsaid: OnceCell::new(),
            libraries: OnceCell::new(),
            stores: OnceCell::new(),
            changed_names: OnceCell::new(),
            rebound: OnceCell::new(),
            assigned_inside: OnceCell::new(),
            run_here: OnceCell::new(),
        }
    }

    /// Take `steps` off those left to all landings together.
    pub fn take(&self, steps: usize) {
        self.steps
            .set(self.steps.get().saturating_sub(steps as u64));
    }

    /// The names of Python modules whose values the program does not show.
    pub fn changed_names(&self, env: &Env<'_, '_>, t: &Tables, tn: &Taint<'_>) -> &ChangedNames {
        let gather = || ChangedNames::gather(env, t, tn.facts, tn.calls);
        self.changed_names.get_or_init(gather)
    }

    /// The functions whose variables the functions inside them give another value (`nonlocal
    /// where`).
    pub fn rebound(&self, env: &Env<'_, '_>) -> &FxHashSet<u32> {
        let prog = env.prog;
        self.rebound.get_or_init(|| {
            let functions = 0..u32::try_from(prog.fns.len()).unwrap_or(u32::MAX);
            let owners = functions.flat_map(|f| {
                let (func, m) = (prog.func(f), prog.fn_module(f));
                func.stores.iter().filter_map(move |s| match s.target {
                    hunterkai_ir::StoreTarget::Capture { capture } => {
                        let (owner, _) = func.captures.get(capture as usize)?.outer?;
                        prog.gfn(m, owner)
                    }
                    _ => None,
                })
            });
            owners.collect()
        })
    }

    /// The values that a function gives to its variables which the functions inside it assign too
    /// (`rows.forEach((row) => { base = row.address; })`): those that the inner functions find
    /// there, and those that these are joined of.
    pub fn assigned_inside(&self, env: &Env<'_, '_>) -> &FxHashSet<u32> {
        let prog = env.prog;
        self.assigned_inside.get_or_init(|| {
            // The captures of the inner functions: the function a variable is of, its name and
            // its value there.
            let functions = 0..u32::try_from(prog.fns.len()).unwrap_or(u32::MAX);
            let of = |f: u32, c: &'_ hunterkai_ir::Capture| {
                let (owner, value) = c.outer?;
                let owner = prog.gfn(prog.fn_module(f), owner)?;
                Some((owner, prog.node(owner, value)?))
            };
            let mut assigned: FxHashSet<(u32, &str)> = FxHashSet::default();
            for f in functions.clone() {
                let func = prog.func(f);
                for s in &func.stores {
                    let StoreTarget::Capture { capture } = s.target else {
                        continue;
                    };
                    let c = func.captures.get(capture as usize);
                    assigned.extend(c.and_then(|c| Some((of(f, c)?.0, c.name.as_str()))));
                }
            }
            let mut out: FxHashSet<u32> = FxHashSet::default();
            let mut open: Vec<u32> = Vec::new();
            for f in functions.filter(|_| !assigned.is_empty()) {
                for c in &prog.func(f).captures {
                    if let Some((owner, value)) = of(f, c)
                        && assigned.contains(&(owner, c.name.as_str()))
                    {
                        open.push(value);
                    }
                }
            }
            while let Some(n) = open.pop() {
                if out.insert(n)
                    && let Some(ValueKind::Phi { inputs }) = prog.value(n).map(|v| &v.kind)
                    && let Some(&g) = prog.value_fn.get(n as usize)
                {
                    open.extend(inputs.iter().filter_map(|&i| prog.node(g, i)));
                }
            }
            out
        })
    }

    /// The functions of the scan that its calls run. A call that is matched by the name of a
    /// method alone may run another function, so it does not count.
    pub fn run_here(&self, calls: &[CallInfo<'_>]) -> &FxHashSet<u32> {
        self.run_here.get_or_init(|| {
            let known = calls.iter().filter(|c| !c.name_based);
            let targets = known.flat_map(|c| c.targets.iter());
            targets.map(|target| target.func).collect()
        })
    }

    /// The fields and elements read from value `n`.
    fn reads_of(&self, st: &Static, n: u32) -> impl Iterator<Item = u32> {
        let gather = || {
            let mut out: Vec<(u32, u32)> = st.local_reads.iter().collect();
            out.sort_unstable();
            out
        };
        paired_with(self.reads.get_or_init(gather), n)
    }

    /// The calls that are given value `n` and say nothing of what they do with it
    /// ([`unsaid_calls`]).
    fn unsaid_of(
        &self,
        env: &Env<'_, '_>,
        t: &Tables,
        calls: &[CallInfo<'_>],
        n: u32,
    ) -> impl Iterator<Item = u32> {
        paired_with(self.unsaid.get_or_init(|| unsaid_calls(env, t, calls)), n)
    }

    /// The names and imports that lead to the same object of a library as value `n` does, if it is
    /// one: `session` in each function of a module that requires it.
    fn same_library(&self, st: &Static, n: u32) -> impl Iterator<Item = u32> {
        let paths = |n: u32| {
            let library = st.res.get(&n).filter(|r| r.nodes.is_empty());
            library
                .into_iter()
                .flat_map(|r| r.facts.paths.iter().copied())
        };
        let gather = || {
            let names = st.res.iter().map(|(n, _)| n);
            let mut out: Vec<(u32, u32)> =
                names.flat_map(|n| paths(n).map(move |p| (p, n))).collect();
            out.sort_unstable();
            out
        };
        let sorted = self.libraries.get_or_init(gather);
        paths(n).flat_map(|p| paired_with(sorted, p))
    }

    /// What value `n` is stored under in value `base`.
    fn keys_of(&self, env: &Env<'_, '_>, t: &Tables, n: u32, base: u32) -> &[Key] {
        let prog = env.prog;
        let gather = || {
            let mut out: FxHashMap<(u32, u32), Vec<Key>> = FxHashMap::default();
            for g in 0..prog.fns.len() as u32 {
                for store in &prog.func(g).stores {
                    let (base, key) = match &store.target {
                        StoreTarget::Field { base, name } => (*base, Key::named(t, name)),
                        StoreTarget::Index { base, .. } => (*base, Key::Any),
                        _ => continue,
                    };
                    if let (Some(v), Some(b)) = (prog.node(g, store.value), prog.node(g, base)) {
                        out.entry((v, b)).or_default().push(key);
                    }
                }
            }
            for keys in out.values_mut() {
                keys.sort_unstable();
                keys.dedup();
            }
            out
        };
        let stores = self.stores.get_or_init(gather);
        // Without a store of its own, it is in a list that is assigned to a part of `base`.
        stores
            .get(&(n, base))
            .map_or(&[Key::Position], Vec::as_slice)
    }
}

/// What `sorted` pairs `key` with.
fn paired_with(sorted: &[(u32, u32)], key: u32) -> impl Iterator<Item = u32> {
    let from = sorted.partition_point(|&(k, _)| k < key);
    let pairs = sorted.iter().skip(from);
    pairs.take_while(move |&&(k, _)| k == key).map(|&(_, v)| v)
}

impl Taint<'_> {
    /// Taint of a node that does not come only from fields stored into it.
    pub fn whole_mask(&self, n: u32) -> u64 {
        let mut m = (self.seeds)(n);
        for (_, e) in self.graph.in_edges(n) {
            if e.kind != EdgeKind::StoreToBase && !e.kind.summary_only() {
                m |= (self.mask)(e.src) & e.keep;
            }
        }
        m
    }
}

/// One place taint at a field path of a dangerous argument can be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Target {
    /// The value (or field slot) whose taint counts.
    pub node: u32,
    /// Only the node's own taint counts, not taint stored into its other fields: the value may
    /// hold the field path only as a whole.
    pub whole: bool,
    /// The resolution ended here at one of its bounds: the field path may be a field stored into
    /// the value too, so all of its taint counts, whatever `whole` says.
    pub cut: bool,
    /// How the target reaches the dangerous argument: the values after it, nearest first, each
    /// with the edge into it (the entry of a literal into the literal, a literal into a
    /// parameter, a merge input into the merge, ...). Empty when the target is the argument or
    /// an entry of the literal the argument is.
    pub via: Vec<(u32, Option<u32>)>,
}

impl Target {
    /// The classes that count at the target.
    fn mask(&self, tn: &Taint<'_>) -> u64 {
        if self.whole && !self.cut {
            tn.whole_mask(self.node)
        } else {
            (tn.mask)(self.node)
        }
    }
}

/// Most values one resolution of a field path visits; past it, the value reached is taken as a
/// whole, with every field stored into it (the coarser answer, never a smaller one).
pub(crate) const MAX_TARGET_VISITS: u32 = 256;
/// Deepest chain of values one resolution follows.
pub(crate) const MAX_TARGET_DEPTH: usize = 16;

/// The state of one resolution of a field path.
struct Walk<'w> {
    /// The class of the sink, for deciding a returned element clean.
    class: VulnClass,
    /// A sink that writes one property per name found in the value at a named field: only what
    /// chooses the names there counts (`mapping_names`).
    names: Option<NameSink<'w>>,
    /// The value the resolution starts from, which the bounds it reaches are noted against.
    root: u32,
    visits: u32,
    /// The pairs of a value and the segments left that are resolved already, each with whether
    /// the way to it hands the value to a function ([`hands_over`]): a merge in a loop is walked
    /// once, and a value reached again with another path (`cfg.args` and `cfg.argv` through one
    /// merge) is resolved for each path. One reached through a parameter first is resolved once
    /// more when a way without one leads to it. At most [`MAX_TARGET_VISITS`] of them.
    seen: Vec<(u32, Vec<String>, bool)>,
    /// The values between the dangerous argument and the current value, outermost first, each
    /// with the edge from the next value into it.
    path: Vec<(u32, Option<u32>)>,
    out: Vec<Target>,
}

impl Walk<'_> {
    fn emit(&mut self, node: u32, whole: bool) {
        self.push(node, whole, false);
    }

    /// The value a bound ended the resolution at.
    fn emit_cut(&mut self, node: u32) {
        self.push(node, true, true);
    }

    fn push(&mut self, node: u32, whole: bool, cut: bool) {
        let via = self.path.iter().rev().copied().collect();
        self.out.push(Target {
            node,
            whole,
            cut,
            via,
        });
    }

    /// Whether the current way to value `n` is the first to resolve `segs` there, which it then
    /// counts as resolved. A way that hands the value to no function is, too, after ways that do.
    fn first_at(&mut self, graph: &Graph<'_>, n: u32, segs: &[String]) -> bool {
        let handed = hands_over(graph, &self.path);
        let covers = |s: &(u32, Vec<String>, bool)| s.0 == n && (handed || !s.2) && s.1 == segs;
        if self.seen.iter().any(covers) {
            return false;
        }
        self.seen.push((n, segs.to_vec(), handed));
        true
    }
}

/// Whether a way to a dangerous argument (see [`Target::via`]) hands the value to a function of the
/// project, as an argument that becomes its parameter.
fn hands_over(graph: &Graph<'_>, via: &[(u32, Option<u32>)]) -> bool {
    via.iter()
        .filter_map(|&(_, edge)| graph.edges.get(edge? as usize))
        .any(|e| matches!(e.kind, EdgeKind::Arg { .. }))
}

/// The edge from `src` into `dst`, if any.
pub(crate) fn edge_between(graph: &Graph<'_>, src: u32, dst: u32) -> Option<u32> {
    graph
        .in_edges(dst)
        .find(|(_, e)| e.src == src && !e.kind.summary_only())
        .map(|(i, _)| i)
}

/// Where taint at a field path of an argument can be.
///
/// A segment names a field of an object or dict (`$where`, `__html`), an element of a list by
/// position (`0`, the program of an argument vector; `-1`, the last element), or, written
/// `[]`, every element and entry value (a list of SQL fragments, a list of property paths).
///
/// * A literal holds the entries the path names (`facts::entries_read_by`); a position that
///   falls into a spread is followed into the spread value at the position it has there when
///   that is known, and is the spread value as a whole otherwise.
/// * A value whose taint only passes through from other values keeps their structure: a branch
///   merge (its inputs), a parameter (the arguments of every call and its default), a field or
///   element read (the path, behind the field, in the value read), a module-level name or field
///   slot (the values stored there), a captured variable. The path is followed into each of
///   them, so `run(["git", "log", repo])` with `spawn(argv[0], ...)` or `Bun.spawn(argv)` in
///   `run` finds `"git"` at position 0.
/// * A call result of functions of the scan is position-clean when the element is clean in
///   every value they return; otherwise it is taken as a whole, so the call's own context
///   decides (a returned element's taint may come from another caller). With `names`, an
///   element is clean too when the class only fills values under names the code wrote, and the
///   path is followed into a spread that may hold the field, since the names of the field's
///   value are not those of the value around it.
/// * Any other value that may hold the path may be attacker data as a whole, and then the path
///   is part of it. A value that cannot hold the segment (built text, a primitive literal, a
///   function, a list for a named field) is no target: string building has no `text` or `sql`
///   field.
fn field_targets(
    env: &Env<'_, '_>,
    t: &Tables,
    tn: &Taint<'_>,
    n: u32,
    segs: &[String],
    class: VulnClass,
    names: Option<NameSink<'_>>,
) -> Vec<Target> {
    let mut w = Walk {
        class,
        names,
        root: n,
        visits: 0,
        seen: Vec::new(),
        path: Vec::new(),
        out: Vec::new(),
    };
    resolve(env, t, tn, &mut w, n, segs);
    // Of two targets at one value, one a bound ended comes first: it counts more taint. A way that
    // hands the value to a function and one that does not are both kept (`fire` picks).
    let mut out: Vec<(bool, Target)> = w
        .out
        .into_iter()
        .map(|tg| (hands_over(tn.graph, &tg.via), tg))
        .collect();
    out.sort_by_key(|(handed, a)| (a.node, a.whole, *handed, !a.cut));
    out.dedup_by_key(|(handed, a)| (a.node, a.whole, *handed));
    out.into_iter().map(|(_, tg)| tg).collect()
}

/// True for a segment of a field path that names a field, not a position or every element.
fn names_field(segment: &str) -> bool {
    segment != ELEMENT && segment.parse::<i64>().is_err()
}

/// True when the taint at target `tg` counts for the sink: any of the class, or, where the names
/// of the value there are what counts, some that may choose one.
fn counts(env: &Env<'_, '_>, t: &Tables, tn: &Taint<'_>, w: &Walk<'_>, tg: &Target) -> bool {
    if tg.mask(tn) & w.class.bit() == 0 {
        return false;
    }
    match w.names {
        Some(sink) if !tg.whole => {
            choosers(env, t, tn, sink, tg.node, w.class).is_none_or(|choosers| !choosers.is_empty())
        }
        _ => true,
    }
}

fn resolve(
    env: &Env<'_, '_>,
    t: &Tables,
    tn: &Taint<'_>,
    w: &mut Walk<'_>,
    n: u32,
    segs: &[String],
) {
    let prog = env.prog;
    let Some((first, rest)) = segs.split_first() else {
        w.emit(n, false);
        return;
    };
    if w.visits >= MAX_TARGET_VISITS || w.path.len() >= MAX_TARGET_DEPTH {
        let bound = if w.visits >= MAX_TARGET_VISITS {
            crate::bounds::Bound::TargetVisits
        } else {
            crate::bounds::Bound::TargetDepth
        };
        env.hits.note(bound, w.root);
        w.emit_cut(n);
        return;
    }
    w.visits += 1;
    if !w.first_at(tn.graph, n, segs) {
        return;
    }
    if let Some(ValueKind::Container { container, entries }) = prog.value(n).map(|v| &v.kind) {
        let g = prog.value_fn[n as usize];
        let picked: SmallVec<[usize; 4]> = if *first == ELEMENT {
            (0..entries.len()).collect()
        } else {
            let spread_min = |i: usize| {
                entries
                    .get(i)
                    .and_then(|e| prog.node(g, e.value))
                    .map_or(0, |x| min_len(env, tn.graph, x))
            };
            entries_read_with(*container, entries, first, spread_min)
                .into_iter()
                .collect()
        };
        for i in picked {
            let Some(e) = entries.get(i) else { continue };
            let Some(en) = prog.node(g, e.value) else {
                continue;
            };
            w.path.push((n, edge_between(tn.graph, en, n)));
            match &e.key {
                Some(EntryKey::Spread) => match spread_offset(entries, i, first) {
                    Some(at) => {
                        let mut inner = vec![at];
                        inner.extend(rest.iter().cloned());
                        resolve(env, t, tn, w, en, &inner);
                    }
                    // The spread may hold the field: its value as a whole.
                    None if w.names.is_some() && names_field(first) => {
                        resolve(env, t, tn, w, en, segs);
                    }
                    None => w.emit(en, false),
                },
                Some(EntryKey::Computed { .. }) => w.emit(en, false),
                _ => resolve(env, t, tn, w, en, rest),
            }
            w.path.pop();
        }
        added_in_place(env, t, tn, w, n, *container, entries, segs);
        stored_fields(env, t, tn, w, n, first, rest);
        return;
    }
    stored_fields(env, t, tn, w, n, first, rest);
    if (tn.seeds)(n) == 0 {
        if let Some(parts) = collected_arguments(env, tn, n, segs) {
            for (src, ei, inner) in parts {
                w.path.push((n, Some(ei)));
                match inner {
                    Some(inner) => resolve(env, t, tn, w, src, &inner),
                    None => w.emit(src, true),
                }
                w.path.pop();
            }
            return;
        }
        if let Some(ins) = pass_through(env, t, tn, n) {
            for (src, ei, key) in ins {
                let inner: Vec<String> = match key {
                    Some(k) => std::iter::once(k).chain(segs.iter().cloned()).collect(),
                    None => segs.to_vec(),
                };
                w.path.push((n, Some(ei)));
                resolve(env, t, tn, w, src, &inner);
                w.path.pop();
            }
            return;
        }
        if let Some(rets) = returned_values(env, tn, n) {
            // Decide the position from every return, then keep the answer only if it is clean.
            let (mark, seen) = (w.out.len(), w.seen.len());
            for rv in rets {
                resolve(env, t, tn, w, rv, segs);
            }
            let returned = w.out.split_off(mark);
            if returned.iter().any(|tg| counts(env, t, tn, w, tg)) {
                // The targets found on the way are dropped: another way to one of these values
                // (`ready(options)` in one branch, `options` in the other) finds them again.
                w.seen.truncate(seen);
                w.emit(n, true);
            }
            return;
        }
    }
    if shape_of(env, t, tn.st, tn.facts, n).may_hold(first) {
        w.emit(n, true);
    }
}

/// One argument a collecting parameter holds, for one field path: the argument's node, the
/// argument edge, and the path left inside the argument (`None`: the argument as a whole, its
/// place in the parameter not known).
type Collected = (u32, u32, Option<Vec<String>>);

/// The arguments a parameter that collects them (`*args`, `...rest`, `**kw`) holds at the first
/// segment of `segs`, when that is known from every call: `None` for any other value, or when
/// something other than an argument writes into the parameter.
///
/// `*args` is a tuple of the plain positional arguments past the named ones, in order: position
/// `p` is the argument at that place (counted from the end when negative), the elements of a
/// spread fill places that are not known, and an argument after a spread may be at any place.
/// `**kw` is a dict of the keyword arguments no named parameter takes: key `k` is the argument
/// named `k`, and a keyword spread (`**opts`) holds its own keys.
fn collected_arguments(
    env: &Env<'_, '_>,
    tn: &Taint<'_>,
    n: u32,
    segs: &[String],
) -> Option<Vec<Collected>> {
    let prog = env.prog;
    let (first, rest) = segs.split_first()?;
    let Some(ValueKind::Param { param }) = prog.value(n).map(|v| &v.kind) else {
        return None;
    };
    let g = *prog.value_fn.get(n as usize)?;
    let f = prog.func(g);
    let kind = f.params.get(*param as usize)?.kind;
    if !matches!(kind, ParamKind::VarArgs | ParamKind::KwArgs)
        || f.params.iter().any(|p| p.kind == ParamKind::Receiver)
    {
        return None;
    }
    let named = f
        .params
        .iter()
        .filter(|p| p.kind == ParamKind::Positional)
        .count();
    let rest_of = || Some(rest.to_vec());
    let element = *first == ELEMENT;
    let pos: Option<i64> = first.parse().ok();
    let mut out: Vec<Collected> = Vec::new();
    for (ei, e) in tn.graph.in_edges(n) {
        if e.kind.summary_only() || e.kind == EdgeKind::StoreToBase {
            continue;
        }
        let EdgeKind::Arg { call: gc } = e.kind else {
            return None;
        };
        let cg = *prog.call_fn.get(gc as usize)?;
        let call = prog.call(gc);
        let plain = call
            .args
            .iter()
            .filter(|a| a.keyword.is_none() && a.spread.is_none())
            .count();
        let spread = call
            .args
            .iter()
            .any(|a| a.spread == Some(hunterkai_ir::SpreadKind::Positional));
        let mut place = 0usize;
        let mut after_spread = false;
        for a in &call.args {
            let at = prog.node(cg, a.value) == Some(e.src);
            match (kind, &a.keyword, a.spread) {
                (ParamKind::VarArgs, None, None) => {
                    let p = place;
                    place += 1;
                    if !at || p < named {
                        continue;
                    }
                    let k = p - named;
                    let here = match pos {
                        _ if element => true,
                        _ if after_spread => pos.is_some(),
                        Some(q) if q >= 0 => usize::try_from(q).is_ok_and(|q| q == k),
                        Some(q) if spread => q < 0,
                        Some(q) => plain
                            .checked_sub(named)
                            .and_then(|len| {
                                usize::try_from(q.unsigned_abs())
                                    .ok()
                                    .and_then(|back| len.checked_sub(back))
                            })
                            .is_some_and(|i| i == k),
                        None => false,
                    };
                    if here {
                        out.push((e.src, ei, rest_of()));
                    }
                }
                (ParamKind::VarArgs, None, Some(hunterkai_ir::SpreadKind::Positional)) => {
                    after_spread = true;
                    if at && (element || pos.is_some()) {
                        out.push((e.src, ei, None));
                    }
                }
                (ParamKind::KwArgs, Some(k), _) => {
                    if at && (element || k == first) {
                        out.push((e.src, ei, rest_of()));
                    }
                }
                (ParamKind::KwArgs, None, Some(hunterkai_ir::SpreadKind::Keyword)) if at => {
                    out.push((e.src, ei, Some(segs.to_vec())));
                }
                _ => {}
            }
        }
    }
    out.sort_by_key(|a| (a.0, a.1));
    out.dedup();
    Some(out)
}

/// Values a library call added to literal `n` in place (a propagator that writes into it:
/// `append`, `update`, `Object.assign(target, ...)`).
///
/// A call that adds to a list is taken to add at its end: a non-negative position that the
/// literal's own elements fill before any spread keeps them, and any other position (past them,
/// counted from the end, every element) may hold an added value as a whole. An object or dict
/// may get any key that way, so each added value is followed with the same path
/// (`Object.assign(opts, extra)` copies `extra.shell` to `opts.shell`).
#[allow(clippy::too_many_arguments)]
fn added_in_place(
    env: &Env<'_, '_>,
    t: &Tables,
    tn: &Taint<'_>,
    w: &mut Walk<'_>,
    n: u32,
    container: ContainerKind,
    entries: &[hunterkai_ir::Entry],
    segs: &[String],
) {
    let Some(first) = segs.first() else {
        return;
    };
    let added: SmallVec<[(u32, u32); 2]> = tn
        .graph
        .in_edges(n)
        .filter(|(_, e)| matches!(e.kind, EdgeKind::Propagator { .. }))
        .map(|(ei, e)| (e.src, ei))
        .collect();
    if added.is_empty() {
        return;
    }
    if matches!(container, ContainerKind::Object | ContainerKind::Dict) {
        for (src, ei) in added {
            w.path.push((n, Some(ei)));
            resolve(env, t, tn, w, src, segs);
            w.path.pop();
        }
        return;
    }
    let reaches = if *first == ELEMENT {
        true
    } else {
        match first.parse::<i64>() {
            // Positions the literal's own leading elements fill keep them.
            Ok(p) if p >= 0 => {
                let own = entries.iter().take_while(|e| e.key.is_none()).count();
                usize::try_from(p).map_or(true, |p| p >= own)
            }
            Ok(_) => true,
            // A list holds no named field.
            Err(_) => false,
        }
    };
    if reaches {
        for (src, ei) in added {
            w.path.push((n, Some(ei)));
            w.emit(src, true);
            w.path.pop();
        }
    }
}

/// The field `first` stored into a value after it was created: through this value (local
/// slot) or through any reference to the same literal object (object slot); for a position,
/// the elements stored by index too.
fn stored_fields(
    env: &Env<'_, '_>,
    t: &Tables,
    tn: &Taint<'_>,
    w: &mut Walk<'_>,
    n: u32,
    first: &str,
    rest: &[String],
) {
    let mut names: SmallVec<[u32; 2]> = SmallVec::new();
    names.extend(t.names.lookup(first));
    if first.parse::<i64>().is_ok() {
        names.extend(t.names.lookup(ELEMENT));
    }
    for nid in names {
        let slots = [
            SlotKey::Local { base: n, name: nid },
            SlotKey::Obj { node: n, name: nid },
        ];
        for key in slots {
            let Some(s) = t.slots.get(&key) else { continue };
            let sn = t.slot_node(s);
            if rest.is_empty() {
                w.emit(sn, false);
            } else {
                let stored: SmallVec<[(u32, u32); 4]> =
                    tn.graph.in_edges(sn).map(|(ei, e)| (e.src, ei)).collect();
                for (src, ei) in stored {
                    w.path.push((sn, Some(ei)));
                    resolve(env, t, tn, w, src, rest);
                    w.path.pop();
                }
            }
        }
    }
}

/// Most values followed to find the fewest elements a list holds.
const MAX_LENGTH_VISITS: u32 = 64;

/// Deepest chain of values followed to find the fewest elements a list holds.
const MAX_LENGTH_DEPTH: u32 = 8;

/// The fewest elements a list-like value holds: a list literal's elements plus the fewest of
/// each spread in it, the fewest of any input of a branch merge, of any argument a parameter
/// receives (and its default), and of any value stored into a module-level name or field slot.
/// 0 when that is not known. A list changed in place later (emptied, popped) is not followed.
pub(crate) fn min_len(env: &Env<'_, '_>, graph: &Graph<'_>, n: u32) -> u64 {
    min_len_within(env, graph, n, &mut 0)
}

/// [`min_len`], adding the values it looks at to `visits`.
pub(crate) fn min_len_within(
    env: &Env<'_, '_>,
    graph: &Graph<'_>,
    n: u32,
    visits: &mut u32,
) -> u64 {
    min_len_at(env, graph, n, 0, visits)
}

fn min_len_at(env: &Env<'_, '_>, graph: &Graph<'_>, n: u32, depth: u32, visits: &mut u32) -> u64 {
    let prog = env.prog;
    if depth > MAX_LENGTH_DEPTH {
        env.hits.note(crate::bounds::Bound::LengthDepth, n);
        return 0;
    }
    if *visits >= MAX_LENGTH_VISITS {
        env.hits.note(crate::bounds::Bound::LengthVisits, n);
        return 0;
    }
    *visits += 1;
    let g = prog.value_fn.get(n as usize).copied();
    let node = |v: &u32| g.and_then(|g| prog.node(g, *v));
    match prog.value(n).map(|v| &v.kind) {
        Some(ValueKind::Container {
            container: ContainerKind::List | ContainerKind::Tuple | ContainerKind::Array,
            entries,
        }) => {
            let mut total = 0u64;
            for e in entries {
                total = total.saturating_add(match e.key {
                    None => 1,
                    Some(EntryKey::Spread) => {
                        node(&e.value).map_or(0, |x| min_len_at(env, graph, x, depth + 1, visits))
                    }
                    Some(_) => 0,
                });
            }
            total
        }
        Some(ValueKind::Container { .. }) => 0,
        Some(ValueKind::Phi { inputs }) | Some(ValueKind::Select { inputs }) => {
            let mut least: Option<u64> = None;
            for i in inputs {
                let m = node(i).map_or(0, |x| min_len_at(env, graph, x, depth + 1, visits));
                least = Some(least.map_or(m, |l| l.min(m)));
            }
            least.unwrap_or(0)
        }
        _ => {
            let mut least: Option<u64> = None;
            for (_, e) in graph.in_edges(n) {
                if e.kind == EdgeKind::StoreToBase || e.kind.summary_only() {
                    continue;
                }
                let passes = matches!(
                    e.kind,
                    EdgeKind::Load
                        | EdgeKind::Store
                        | EdgeKind::Capture
                        | EdgeKind::Arg { .. }
                        | EdgeKind::Local(StepKind::Assign)
                );
                if !passes || spread_argument(env, &e) {
                    return 0;
                }
                let m = min_len_at(env, graph, e.src, depth + 1, visits);
                least = Some(least.map_or(m, |l| l.min(m)));
            }
            least.unwrap_or(0)
        }
    }
}

/// The position inside a spread entry of a list-like literal that position `first` of the
/// literal reads, when the spread is the first one on its side (`["gh", ...args]`: position 1
/// is position 0 of `args`); `None` when it is not known.
fn spread_offset(entries: &[hunterkai_ir::Entry], i: usize, first: &str) -> Option<String> {
    let pos: i64 = first.parse().ok()?;
    let (before, after) = (entries.get(..i)?, entries.get(i + 1..)?);
    let plain = |es: &[hunterkai_ir::Entry]| {
        es.iter()
            .all(|e| e.key.is_none())
            .then_some(es.len() as i64)
    };
    if pos >= 0 {
        let n = plain(before)?;
        (pos >= n).then(|| (pos - n).to_string())
    } else {
        let n = plain(after)?;
        (pos + n < 0).then(|| (pos + n).to_string())
    }
}

/// The values whose taint a value only passes on, keeping their structure, with the edge from
/// each and the field key to prepend to the path in it (a field or element read): `None` when
/// any taint enters the value another way (a call HunterKai could not resolve, an operator,
/// string building, a propagator, a source).
pub(crate) fn pass_through(
    env: &Env<'_, '_>,
    t: &Tables,
    tn: &Taint<'_>,
    n: u32,
) -> Option<Vec<(u32, u32, Option<String>)>> {
    pass_through_besides(env, t, tn, n, |_| false)
}

/// [`pass_through`] for a caller that knows what the edges `aside` picks bring: they are left
/// out, and a value with no other way in passes nothing on.
pub(crate) fn pass_through_besides(
    env: &Env<'_, '_>,
    t: &Tables,
    tn: &Taint<'_>,
    n: u32,
    aside: impl Fn(&crate::graph::Edge) -> bool,
) -> Option<Vec<(u32, u32, Option<String>)>> {
    let prog = env.prog;
    let kind = prog.value(n).map(|v| &v.kind);
    let g = prog.value_fn.get(n as usize).copied();
    let base_of = |b: &u32| g.and_then(|g| prog.node(g, *b));
    match kind {
        // A parameter that collects the rest of the arguments (`*args`, `...rest`, `**kw`)
        // holds them, it is none of them: which one is at a position or key is not known.
        Some(ValueKind::Param { param }) => {
            let collects = g
                .and_then(|g| prog.func(g).params.get(*param as usize))
                .is_some_and(|p| matches!(p.kind, ParamKind::VarArgs | ParamKind::KwArgs));
            if collects {
                return None;
            }
        }
        // A slice (`xs[1:]`, a starred target) or a multi-part key is a part of the base, not
        // one element: where its positions lie in the base is not known.
        Some(ValueKind::Index { key, .. })
            if base_of(key).is_some_and(|k| {
                matches!(
                    prog.value(k).map(|v| &v.kind),
                    Some(ValueKind::Container { .. })
                )
            }) =>
        {
            return None;
        }
        _ => {}
    }
    let mut out: Vec<(u32, u32, Option<String>)> = Vec::new();
    let mut left_out = false;
    for (ei, e) in tn.graph.in_edges(n) {
        if aside(&e) {
            left_out = true;
            continue;
        }
        let key = match e.kind {
            EdgeKind::StoreToBase => continue,
            _ if e.kind.summary_only() => continue,
            // A check that clears classes (`checks`): for those the value is not its input,
            // so it is taken as a whole.
            EdgeKind::Local(_) if e.keep != crate::graph::ALL => return None,
            EdgeKind::Local(StepKind::Assign)
            | EdgeKind::Capture
            | EdgeKind::Load
            | EdgeKind::Store => None,
            // A spread fills parameters with its elements: position unknown.
            EdgeKind::Arg { .. } if spread_argument(env, &e) => return None,
            EdgeKind::Arg { .. } => None,
            EdgeKind::Local(StepKind::Field) => match kind {
                Some(ValueKind::Field { base, name }) if base_of(base) == Some(e.src) => {
                    Some(name.to_string())
                }
                Some(ValueKind::Unpack { base, index }) if base_of(base) == Some(e.src) => {
                    Some(index.to_string())
                }
                Some(ValueKind::Index { base, .. }) | Some(ValueKind::Iter { iterable: base })
                    if base_of(base) == Some(e.src) =>
                {
                    Some(ELEMENT.to_string())
                }
                _ => return None,
            },
            _ => return None,
        };
        out.push((e.src, ei, key));
    }
    // A value with no way in at all (an unbound parameter, a slot nothing is stored into) is
    // of unknown origin.
    let unknown = !left_out && t.node_slot(n).is_none() && kind.is_none_or(|k| !is_const(k));
    if out.is_empty() && unknown {
        return None;
    }
    Some(out)
}

/// True for an argument edge from a spread argument (`f(...xs)`, `f(*xs)`): the parameter gets
/// an element of the spread value, not the value.
pub(crate) fn spread_argument(env: &Env<'_, '_>, e: &crate::graph::Edge) -> bool {
    let prog = env.prog;
    let EdgeKind::Arg { call } = e.kind else {
        return false;
    };
    prog.call_fn.get(call as usize).is_some_and(|&cg| {
        prog.call(call)
            .args
            .iter()
            .any(|a| a.spread.is_some() && prog.node(cg, a.value) == Some(e.src))
    })
}

fn is_const(k: &ValueKind) -> bool {
    matches!(k, ValueKind::Const { .. })
}

/// The values returned to a call result by the functions of the scan the call runs, when
/// they are its only inputs (summary edges repeat them per calling context). A constant-key
/// read of a call result whose functions return literals (`returns`) gets the returned
/// entries the same way.
pub(crate) fn returned_values(env: &Env<'_, '_>, tn: &Taint<'_>, n: u32) -> Option<Vec<u32>> {
    returned_values_besides(env, tn, n, |_| false)
}

/// [`returned_values`] for a caller that knows what the edges `aside` picks bring: they are left
/// out.
pub(crate) fn returned_values_besides(
    env: &Env<'_, '_>,
    tn: &Taint<'_>,
    n: u32,
    aside: impl Fn(&crate::graph::Edge) -> bool,
) -> Option<Vec<u32>> {
    let prog = env.prog;
    let keyed = match prog.value(n).map(|v| &v.kind) {
        Some(ValueKind::Call { call }) => {
            let g = *prog.value_fn.get(n as usize)?;
            let gc = prog.gcall(g, *call)?;
            let info = tn.calls.get(gc as usize)?;
            if info.resolution != crate::calls::Resolution::Internal || info.name_based {
                return None;
            }
            false
        }
        Some(ValueKind::Field { .. } | ValueKind::Unpack { .. }) => true,
        _ => return None,
    };
    let mut out: Vec<u32> = Vec::new();
    for (_, e) in tn.graph.in_edges(n) {
        if aside(&e) {
            continue;
        }
        match e.kind {
            EdgeKind::Ret { .. } => out.push(e.src),
            // A field stored into the returned literal after it was built.
            EdgeKind::Load if keyed => out.push(e.src),
            EdgeKind::Summary { .. } | EdgeKind::StoreToBase => {}
            _ if e.kind.summary_only() => {}
            _ => return None,
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Whether the call of `s` writes into an object that stores what it gets under a name by the
/// names in it (`deep_when` of its row).
fn is_deep_at(env: &Env<'_, '_>, t: &Tables, tn: &Taint<'_>, s: &SinkSite<'_>) -> bool {
    let SiteRef::Call(gc) = s.site else {
        return false;
    };
    let call = Some((env.prog.call(gc), s.func));
    let holds = |c| eval_cond(env, t, tn.st, tn.facts, call, &s.dangerous, c, None) == Tri::True;
    s.atom.deep_when.iter().any(holds)
}

/// Check every sink site against the propagated masks.
pub(crate) fn fire(
    env: &Env<'_, '_>,
    t: &Tables,
    tn: &Taint<'_>,
    sites: &[SinkSite<'_>],
) -> Vec<Firing> {
    let mut out: Vec<Firing> = Vec::new();
    let written = &WrittenNames::of(tn);
    // By row: whether the scan uses a library with which it is not shallow.
    let mut deep: FxHashMap<&str, bool> = FxHashMap::default();
    let mut path_names: Option<PathNames<'_>> = None;
    for (si, s) in sites.iter().enumerate() {
        let name_sink = NameSink {
            call: match s.site {
                SiteRef::Call(call) => Some(call),
                _ => None,
            },
            written,
            shallow: s.atom.shallow
                && !*deep.entry(&s.atom.id).or_insert_with(|| {
                    let mut modules = s.atom.deep_with.iter();
                    modules.any(|m| env.prog.imports(m))
                })
                && !is_deep_at(env, t, tn, s),
        };
        let class = s.atom.class;
        let bit = ClassMask::EMPTY.with(class).0;
        // Every `also_tainted` position must carry the class too.
        let carries = |n: &u32| (tn.mask)(*n) & bit != 0;
        let also_ok = s.also.iter().all(|a| match a {
            AlsoRef::Nodes(ns) => ns.iter().any(carries),
            AlsoRef::BaseKeys(b) => base_keys(env, tn.calls, tn.graph, *b).iter().any(carries),
        });
        if !also_ok {
            continue;
        }
        let segs: Vec<String> = s
            .atom
            .field
            .as_deref()
            .map(|f| {
                f.split('.')
                    .filter(|x| !x.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        // The names that count are those of the value at a named field, not of the one around it.
        let named_field = s.atom.position == Some(SinkPosition::PropertyName)
            && segs.iter().any(|x| names_field(x));
        let mut starts: Vec<Start> = Vec::new();
        // A spread fills every position after it, each with another element.
        let places = s.dangerous.iter().flat_map(|&d| {
            let mut fills = s.spreads.iter().filter(move |sp| sp.node == d).peekable();
            let as_it_is = fills.peek().is_none().then_some((d, None));
            fills.map(move |sp| (d, Some(sp))).chain(as_it_is)
        });
        for (d, spread) in places {
            let path: Vec<String> = match spread {
                Some(sp) => std::iter::once(sp.offset.to_string())
                    .chain(segs.iter().cloned())
                    .collect(),
                None => segs.clone(),
            };
            if path.is_empty() {
                starts.extend(starts_at(
                    env,
                    t,
                    tn,
                    name_sink,
                    s,
                    Start::new(d, FieldMatch::NoPath),
                ));
                continue;
            }
            let names = named_field.then_some(name_sink);
            let targets = field_targets(env, t, tn, d, &path, class, names);
            // A spread whose element at the position is not known may be shorter than it, and a
            // list literal without one is: the arguments after it may be at the position then. A
            // call result without a target has a clean element there, and what a list with a name
            // got before the call is not known.
            let is_short = segs.is_empty() && targets.is_empty() && spreads_literal(env, s, d);
            if let Some(sp) = spread
                && (is_short || targets.iter().any(|tg| tg.whole))
            {
                let later = sp.later.iter();
                starts.extend(later.map(|&l| Start::new(l, FieldMatch::NoPath)));
            }
            for tg in targets {
                if tg.mask(tn) & bit == 0 {
                    continue;
                }
                let field = match (segs.is_empty(), tg.whole) {
                    (true, _) => FieldMatch::NoPath,
                    (false, true) => FieldMatch::Whole,
                    (false, false) => FieldMatch::Entry,
                };
                // The argument literal itself adds nothing to the sink step.
                let mut via = tg.via;
                if via
                    .last()
                    .is_some_and(|&(v, _)| v == d && is_container(env, d))
                {
                    via.pop();
                }
                let start = Start {
                    via,
                    cut: named_field && tg.whole,
                    ..Start::new(tg.node, field)
                };
                starts.extend(starts_at(env, t, tn, name_sink, s, start));
            }
        }
        // The starts at one node, the best match first (the strongest way to the argument among
        // equals, then one that hands the value to no function, then the shortest): the first that
        // counts stands for the node.
        starts.sort_by_cached_key(|s| {
            let edges = s.via.iter().filter_map(|&(_, e)| e);
            let tiers = edges.filter_map(|e| Some(tn.graph.edges.get(e as usize)?.tier));
            let weakest = tiers.max().unwrap_or(EdgeTier::Strict);
            let handed = hands_over(tn.graph, &s.via);
            (s.node, Reverse(s.field), weakest, handed, s.via.len())
        });
        starts.dedup_by_key(|s| (s.node, s.cut));
        let mut fired = None;
        // An upload sink fires only for a class the end of a written file name carries.
        let name_chosen = s
            .served
            .as_ref()
            .is_none_or(|w| w.name_ends.iter().any(|&v| (tn.mask)(v) & bit != 0));
        if !name_chosen {
            continue;
        }
        for Start {
            node: x,
            field,
            via,
            cut,
        } in starts
        {
            if (tn.mask)(x) & bit == 0 || fired == Some(x) {
                continue;
            }
            let mut position = None;
            let mut choosing = Vec::new();
            let mut undecided = None;
            if let Some(p) = s.atom.position {
                let (l, trails) = if cut || t.node_slot(x).is_some() {
                    (Landing::WHOLE, Vec::new())
                } else {
                    landing(env, t, tn, x, class, p)
                };
                // A word inside quotes of query text cannot leave them (`checks`).
                if !fits(p, l) || crate::checks::quoted_words(env, t, tn, class, p, x, bit) {
                    continue;
                }
                position = (!l.whole).then_some(p);
                // A redirect without a base address goes on in the browser, which reads two
                // slashes as the start of a host. A request without one is an error.
                if p == SinkPosition::UrlHost && !l.surely_open() {
                    undecided = Some(NO_BASE_ADDRESS);
                }
                if l.path || l.left_out {
                    choosing = choosing_starts(env, tn, x, &trails, &via, field, bit);
                }
            }
            // One name in a directory the program fixes leads to no other (`path_names`).
            if class == VulnClass::PathTraversal
                && path_names
                    .get_or_insert_with(|| PathNames::new(env, t, tn))
                    .only_names(x, takes_directory(env, t, tn, s), s.atom.in_folder)
            {
                continue;
            }
            fired = Some(x);
            let starts = if choosing.is_empty() {
                vec![Start {
                    node: x,
                    field,
                    via,
                    cut,
                }]
            } else {
                choosing
            };
            out.extend(starts.into_iter().map(|start| Firing {
                site: si,
                class,
                node: start.node,
                position,
                field: start.field,
                via: start.via,
                value: x,
                undecided,
            }));
        }
    }
    let out = crate::doubled_quotes::hold(env, t, tn, sites, out);
    crate::argument_vectors::place_programs(env, t, tn, sites, out)
}

/// The condition of a request whose URL holds the taint only behind a slash that follows a value
/// the analysis cannot read, such as a base address from the settings.
const NO_BASE_ADDRESS: &str = "only if the value before the slash is empty or only a scheme";

/// Most values the witnesses of one URL start from (see [`choosing_starts`]); past it, they
/// start from the URL itself.
const MAX_HOST_CHOOSERS: usize = 256;

/// Where the witness searches start for a URL that holds taint in its scheme or host and taint
/// after them (`${base}/items?q=${q}`): at the values that hold the first kind, found by the
/// ways `trails` the landing took to them, so that data that only fills the path or the query is
/// not taken for what chose the host, nor reported as a root cause of its own. `via` is how the
/// URL, value `url`, reaches the dangerous argument. Empty when the taint is in the URL as a
/// whole, and past [`MAX_HOST_CHOOSERS`] such values.
fn choosing_starts(
    env: &Env<'_, '_>,
    tn: &Taint<'_>,
    url: u32,
    trails: &[Trail],
    via: &[(u32, Option<u32>)],
    field: FieldMatch,
    bit: u64,
) -> Vec<Start> {
    // The shortest way to each value.
    let mut ways: Vec<&[(u32, usize)]> = trails.iter().map(Vec::as_slice).collect();
    if ways.iter().any(|way| way.len() < 2) {
        return Vec::new();
    }
    let node = |way: &[(u32, usize)]| way.last().map(|&(v, _)| v);
    ways.sort_by(|a, b| (node(a), a.len(), a).cmp(&(node(b), b.len(), b)));
    ways.dedup_by_key(|way| node(way));
    if ways.len() > MAX_HOST_CHOOSERS {
        env.hits.note(crate::bounds::Bound::HostChoosers, url);
        return Vec::new();
    }
    let mut carriers: FxHashMap<u32, Carriers> = FxHashMap::default();
    let mut out: Vec<Start> = Vec::with_capacity(ways.len());
    for way in ways {
        let Some((&(node, _), after)) = way.split_last() else {
            continue;
        };
        let mut steps: Vec<(u32, Option<u32>)> = Vec::with_capacity(after.len() + via.len());
        let mut from = node;
        for &(v, _) in after.iter().rev() {
            let into = carriers
                .entry(v)
                .or_insert_with(|| Carriers::of(tn, v, bit));
            steps.push((v, into.edge(from)));
            from = v;
        }
        steps.extend_from_slice(via);
        out.push(Start {
            via: steps,
            ..Start::new(node, field)
        });
    }
    out
}

/// The edges that bring one class into one value.
#[derive(Default)]
struct Carriers {
    /// The strongest edge from each value.
    from: FxHashMap<u32, (EdgeTier, u32)>,
    /// The strongest of the edges that build the value in its own function.
    built: Option<(EdgeTier, u32)>,
}

impl Carriers {
    fn of(tn: &Taint<'_>, v: u32, bit: u64) -> Carriers {
        let mut out = Carriers::default();
        for (i, e) in tn.graph.in_edges(v) {
            if e.kind.summary_only() || (tn.mask)(e.src) & e.keep & bit == 0 {
                continue;
            }
            let edge = (e.tier, i);
            let best = out.from.entry(e.src).or_insert(edge);
            *best = edge.min(*best);
            if matches!(e.kind, EdgeKind::Local(_)) {
                out.built = Some(out.built.map_or(edge, |b| b.min(edge)));
            }
        }
        out
    }

    /// The edge from value `from`; when that is nested deeper in the text the value builds, one
    /// that builds it.
    fn edge(&self, from: u32) -> Option<u32> {
        self.from
            .get(&from)
            .or(self.built.as_ref())
            .map(|&(_, i)| i)
    }
}

/// True when the call of a sink site may work on a whole directory (`whole_directory` of the
/// sink rows).
fn takes_directory(env: &Env<'_, '_>, t: &Tables, tn: &Taint<'_>, s: &SinkSite<'_>) -> bool {
    let Some(fam) = env.prog.family_of_fn(s.func) else {
        return true;
    };
    let callees = match s.site {
        SiteRef::Call(gc) => tn.calls.get(gc as usize).map(|i| i.callee_paths.as_slice()),
        _ => None,
    };
    let mut callees = callees.unwrap_or_default().iter().chain([&s.path]);
    callees.any(|&p| env.specs.takes_directory(fam, t.paths.get(p)))
}

/// A node a witness search may start from for one sink site.
struct Start {
    node: u32,
    field: FieldMatch,
    via: Vec<(u32, Option<u32>)>,
    /// Its taint counts wherever it lands in the node: a bound ended the way to it, or the
    /// names that count are those of a field that only the node as a whole is known to hold.
    cut: bool,
}

impl Start {
    fn new(node: u32, field: FieldMatch) -> Start {
        Start {
            node,
            field,
            via: Vec::new(),
            cut: false,
        }
    }
}

/// The nodes a witness search may start from for the taint of `start` at a sink: the start
/// itself or, at a sink that writes one property per name, the values that choose the names
/// (`mapping_names`).
fn starts_at(
    env: &Env<'_, '_>,
    t: &Tables,
    tn: &Taint<'_>,
    sink: NameSink<'_>,
    s: &SinkSite<'_>,
    start: Start,
) -> Vec<Start> {
    if s.atom.position != Some(SinkPosition::PropertyName) || start.cut {
        return vec![start];
    }
    let Some(choosers) = choosers(env, t, tn, sink, start.node, s.atom.class) else {
        return vec![start];
    };
    choosers
        .into_iter()
        .map(|c| {
            let mut via = c.via;
            // The argument literal itself adds nothing to the sink step.
            if start.via.is_empty()
                && via
                    .last()
                    .is_some_and(|&(v, _)| v == start.node && is_container(env, v))
            {
                via.pop();
            }
            via.extend(start.via.iter().copied());
            Start {
                node: c.node,
                field: start.field,
                via,
                cut: c.cut,
            }
        })
        .collect()
}

fn is_container(env: &Env<'_, '_>, n: u32) -> bool {
    matches!(
        env.prog.value(n).map(|v| &v.kind),
        Some(ValueKind::Container { .. })
    )
}

/// True when argument `n` of the call of `s` spreads a list literal that holds just the elements
/// in the code: it takes none from another list (`...[...base]`), and it stands in the call itself
/// (`run(...["git"], name)`), so it has no name by which anything could use it before the call
/// (`parts.push(text)`).
fn spreads_literal(env: &Env<'_, '_>, s: &SinkSite<'_>, n: u32) -> bool {
    let prog = env.prog;
    let SiteRef::Call(call) = s.site else {
        return false;
    };
    let list = match prog.value(n).map(|v| &v.kind) {
        Some(ValueKind::Spread { value }) => prog.node(s.func, *value),
        _ => Some(n),
    };
    let Some(literal) = list.and_then(|x| prog.value(x)) else {
        return false;
    };
    let ValueKind::Container { entries, .. } = &literal.kind else {
        return false;
    };
    let takes_others = entries.iter().any(|e| e.key == Some(EntryKey::Spread));
    !takes_others && prog.call(call).span.contains(&literal.span())
}

/// The kind of a site.
pub(crate) fn site_kind(s: &SinkSite<'_>) -> SinkKind {
    match s.site {
        SiteRef::Call(_) | SiteRef::Written(_) => SinkKind::Call,
        SiteRef::Store(_) => SinkKind::Store,
        SiteRef::Jsx { .. } => SinkKind::JsxProp,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bounds;

    #[test]
    fn a_text_budget_opens_whole_strings_and_stays_cut() {
        let lits = |n: usize, len: usize| {
            vec![
                StrPart::Lit {
                    text: "x".repeat(len).into()
                };
                n
            ]
        };
        let mut b = TextBudget::of_sink();
        assert!(b.open(&lits(MAX_TEXT_PARTS - 1, 2)));
        // Two parts do not fit in the one left, so neither is taken; then nothing fits, not even
        // the one part that would have.
        assert!(!b.open(&lits(2, 0)));
        assert!(!b.take(1, 0));
        assert_eq!(b.cut, Some(bounds::Bound::TextParts));
        // Exactly the budget fits.
        let mut b = TextBudget::of_path();
        assert!(b.open(&lits(MAX_TEXT_PARTS, MAX_TEXT_BYTES / MAX_TEXT_PARTS)));
        assert_eq!(b.cut, None);
        assert!(!b.take(0, 1));
        assert_eq!(b.cut, Some(bounds::Bound::PathTextBytes));
    }

    #[test]
    fn a_text_is_cut_with_a_coarser_answer_only_where_a_sink_is_judged() {
        let budgets = [
            (TextBudget::of_sink(), bounds::Effect::Coarser),
            (TextBudget::of_path(), bounds::Effect::Truncates),
            (TextBudget::of_needed_constant(), bounds::Effect::Truncates),
        ];
        for (budget, effect) in budgets {
            let TextBounds {
                parts,
                bytes,
                constant_depth,
            } = budget.bounds;
            for bound in [parts, bytes, constant_depth] {
                assert_eq!(bound.effect(), effect, "{bound:?}");
            }
        }
    }

    /// (literal text, whether a value comes before it, whether the host is fixed after it).
    const RUNS: &[(&str, bool, bool)] = &[
        // The start of a URL: a constant scheme and host, or a path on the same host.
        ("https://api.example.com/items/", false, true),
        ("https://api.example.com?id=", false, true),
        ("/local/", false, true),
        ("/x", false, true),
        ("items/", false, true),
        ("?page=", false, true),
        ("#section-", false, true),
        // The start of a URL that leaves the scheme or host open.
        ("", false, false),
        ("/", false, false),
        ("//", false, false),
        ("/\\", false, false),
        ("https://", false, false),
        ("https://api.example.com", false, false),
        ("https:", false, false),
        ("https://h\\", false, false),
        // After a value: a delimiter where an authority may begin.
        ("/items/", true, true),
        ("?id=", true, true),
        ("#t=", true, true),
        ("//cdn.example.com/", true, true),
        ("/\\cdn.example.com/", true, true),
        ("https://api.example.com/", true, true),
        ("evil.com/", true, true),
        ("://h/", true, true),
        ("a://h/", true, true),
        // After a value: the value before may end with a scheme or start an authority.
        ("", true, false),
        ("/", true, false),
        ("//", true, false),
        ("\\\\", true, false),
        ("/x", true, false),
        ("x", true, false),
        ("https://", true, false),
        ("https://api.example.com", true, false),
        ("://", true, false),
        ("a://", true, false),
        ("https:\\\\", true, false),
        ("h\\", true, false),
        (".example.com:8080", true, false),
        // A scheme with no slash after its colon has no authority: what follows is its own
        // text (script, data, an address), or a host browsers read after a special scheme.
        ("javascript:go('/x?id=", false, false),
        ("javascript:go('/x?id=", true, false),
        ("data:text/html,<a href='/", false, false),
        ("mailto:help@example.com?subject=", false, false),
        ("https:evil.example/", false, false),
        ("https:evil.example/", true, false),
        ("a:b/", true, false),
        // A colon right after a value: the value may hold the whole scheme.
        (":8080/", true, false),
        (":go('/x?id=", true, false),
    ];

    #[test]
    fn literal_text_fixes_the_host_by_url_grammar() {
        for &(run, after_value, fixed) in RUNS {
            assert_eq!(
                run_fixes_host(run, after_value),
                fixed,
                "{run:?} after a value: {after_value}"
            );
        }
    }

    #[test]
    fn a_constant_prefix_still_fixes_the_host_at_the_start() {
        for p in ["https://api.example.com/", "/home?next=", "/x"] {
            assert!(prefix_fixes_host(p), "{p:?}");
            assert!(run_fixes_host(p, false), "{p:?}");
        }
        for p in ["//h/", "/", "//", "/\\x"] {
            assert!(!prefix_fixes_host(p), "{p:?}");
        }
    }
}
