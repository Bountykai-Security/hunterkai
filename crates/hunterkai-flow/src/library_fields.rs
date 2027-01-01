//! Fields of a library's objects that the library fills in itself.
//!
//! An uploaded file is described by one object. The client chose some of it, the name and the
//! content of the file. The library chose the rest: the folder it wrote the file to and the name
//! it made up. So a read of such a field takes nothing from the object as a whole, although the
//! object is request data ([`LibraryFields::is_own`]). What is in the file is request data still:
//! a call without a model that gets its path may give it back ([`LibraryFields::contents`]).
//!
//! The program may have a say in the value: it hands the library a name for the file
//! (`filename: (req, file, cb) => cb(null, file.originalname)`), it writes a folder into the options
//! (`multer({ dest })`), or it stores into the field itself, in another function than the one that
//! reads it. What it gives goes into one slot for
//! each way of giving it, which every read of a field that holds it loads, in any calling
//! context: which upload a read is about, the program does not show. A field may hold the path
//! that several of them make ([`LibraryFields::joined`]).
//!
//! Other fields hold what the client sent without some characters ([`LibraryFields::without`]):
//! the parser of the upload keeps only the last part of a file name, whatever path the client
//! writes there. The paths of files read that (`path_names`).
//!
//! Which fields these are is spec data (`library_fields`). A row counts only where every API path
//! of the object is one it names and the object is nothing of the scan's own. It does not count at
//! all in a scan whose code replaces one of the objects, writes a name that the row lists as
//! changing the library's ways (`unless_named`), calls what changes them (`unless_called`), or
//! does not show how it sets the library up (`set_up`): what a storage of another package does
//! with the file, nobody here knows. Nor does it count where the callback that takes a value goes
//! to code outside the scan (`nameOf(req).then(cb.bind(null, null))`).

use std::cell::OnceCell;

use hunterkai_core::LangFamily;
use hunterkai_ir::{EntryKey, StoreTarget, ValueKind};
use hunterkai_specs::ArgRef;
use hunterkai_specs::library_fields::{LibraryFieldRule, SetUpRule};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::calls::CallInfo;
use crate::facts::{ELEMENT, Ent, NodeFacts, SlotKey};
use crate::option_values::OptionValues;
use crate::paths::{PathId, UNKNOWN};
use crate::resolve::{Env, Tables};
use crate::rules::args_for_ref;

/// The reads of such fields in a scan.
#[derive(Debug, Default)]
pub(crate) struct LibraryFields<'s> {
    /// The rows, Python's first.
    rules: Vec<&'s LibraryFieldRule>,
    /// Reads of values of the library's own, each with its row and the field's place in it.
    own: FxHashMap<u32, (u32, u32)>,
    /// Reads of what the client sent, each with the characters it never holds.
    without: FxHashMap<u32, &'s str>,
    /// The values the code of the scan gives for such fields, by their slots.
    given: Vec<(SlotKey, Vec<u32>)>,
}

/// One read or store of a field of an object a row names.
struct Access {
    node: u32,
    row: usize,
    field: usize,
}

impl<'s> LibraryFields<'s> {
    /// The reads the rows of the scan's languages speak of.
    pub fn find(
        env: &Env<'s, '_>,
        t: &mut Tables,
        facts: &NodeFacts,
        calls: &[CallInfo<'_>],
    ) -> LibraryFields<'s> {
        let mut out = LibraryFields::default();
        for fam in [LangFamily::Python, LangFamily::Js] {
            let rules = env.specs.library_fields(fam);
            out.find_in(env, t, facts, calls, fam, rules);
            out.rules.extend(rules);
        }
        out
    }

    fn find_in(
        &mut self,
        env: &Env<'s, '_>,
        t: &mut Tables,
        facts: &NodeFacts,
        calls: &[CallInfo<'_>],
        fam: LangFamily,
        rules: &'s [LibraryFieldRule],
    ) {
        if rules.is_empty() {
            return;
        }
        let prog = env.prog;
        let first = self.rules.len();
        let functions =
            || (0..prog.fns.len() as u32).filter(|&g| prog.family_of_fn(g) == Some(fam));
        let mut given = Given::by_calls(env, t, facts, calls, fam, rules);
        let named: FxHashSet<&str> = (0..rules.len())
            .filter(|&i| given.counts(i))
            .flat_map(|i| rules[i].row.fields.iter().map(String::as_str))
            .collect();
        let elements = OnceCell::new();
        let mut reads: Vec<Access> = Vec::new();
        for g in functions() {
            for (vi, v) in prog.func(g).values.iter().enumerate() {
                let ValueKind::Field { base, name } = &v.kind else {
                    continue;
                };
                if !named.contains(name.as_str()) {
                    continue;
                }
                let (Some(n), Some(bn)) = (prog.node(g, vi as u32), prog.node(g, *base)) else {
                    continue;
                };
                let objects = objects_of(env, t, facts, bn, || {
                    elements.get_or_init(|| ElementParams::find(env, facts, calls))
                });
                if objects.is_empty() {
                    continue;
                }
                reads.extend(rules.iter().enumerate().find_map(|(row, r)| {
                    let field = field_of(r, name)?;
                    let is_object = |&p: &PathId| r.is_object(t.paths.get(p));
                    (given.counts(row) && objects.iter().all(is_object)).then_some(Access {
                        node: n,
                        row,
                        field,
                    })
                }));
            }
        }
        if reads.is_empty() {
            return;
        }
        for g in functions() {
            for s in &prog.func(g).stores {
                let (base, name) = match &s.target {
                    StoreTarget::Field { base, name } => (*base, name.as_str()),
                    StoreTarget::Index { base, .. } => (*base, ELEMENT),
                    _ => continue,
                };
                if let Some(bn) = prog.node(g, base) {
                    given.by_store(t, facts, rules, bn, name, prog.node(g, s.value));
                }
            }
        }
        for (i, r) in rules.iter().enumerate() {
            let changed =
                r.row.never_holds.is_some() && given.values[i].iter().any(|v| !v.is_empty());
            given.silent[i] |= changed || is_named(env, &r.row.unless_named, functions());
        }
        for Access { node, row, field } in reads {
            if !given.counts(row) {
                continue;
            }
            match rules[row].row.never_holds.as_deref() {
                Some(characters) => {
                    self.without.insert(node, characters);
                }
                None => {
                    self.own.insert(node, ((first + row) as u32, field as u32));
                }
            }
        }
        for (i, r) in rules.iter().enumerate() {
            if !given.counts(i) || r.row.never_holds.is_some() {
                continue;
            }
            for (way, values) in given.values[i].iter_mut().enumerate() {
                values.sort_unstable();
                values.dedup();
                if !values.is_empty() {
                    let (row, way) = ((first + i) as u32, way as u32);
                    let slot = SlotKey::Library { row, way };
                    self.given.push((slot, std::mem::take(values)));
                }
            }
        }
    }

    /// True when a read gives a value of the library's own.
    pub fn is_own(&self, read: u32) -> bool {
        self.own.contains_key(&read)
    }

    /// The characters that what a read gives never holds, of what the client sent.
    pub fn without(&self, read: u32) -> Option<&'s str> {
        self.without.get(&read).copied()
    }

    /// The values the code of the scan gives for the fields, by their slots.
    pub fn given(&self) -> &[(SlotKey, Vec<u32>)] {
        &self.given
    }

    /// The paths of files that hold what an object was sent with, each with the object: the reads
    /// of fields that say where the library stored it, and the results of methods that do.
    pub fn contents(&self, env: &Env<'_, '_>, calls: &[CallInfo<'_>]) -> FxHashMap<u32, u32> {
        let prog = env.prog;
        let mut out = FxHashMap::default();
        for &read in self.own.keys() {
            let is_path = self
                .own_field(read)
                .is_some_and(|(.., name, rule)| rule.row.stored_at.iter().any(|f| f == name));
            if is_path
                && let Some(ValueKind::Field { base, .. }) = prog.value(read).map(|v| &v.kind)
                && let Some(bn) = prog.node(prog.value_fn[read as usize], *base)
            {
                out.insert(read, bn);
            }
        }
        for (gc, info) in calls.iter().enumerate() {
            if info.sanitizers.iter().all(|s| !s.stored_at) {
                continue;
            }
            let call = prog.call(gc as u32);
            let g = prog.call_fn[gc];
            if let (Some(path), Some(object)) = (
                prog.node(g, call.result),
                call.receiver.and_then(|r| prog.node(g, r)),
            ) {
                out.insert(path, object);
            }
        }
        out
    }

    /// The reads of values of the library's own, in order.
    pub fn own_reads(&self) -> Vec<u32> {
        let mut out: Vec<u32> = self.own.keys().copied().collect();
        out.sort_unstable();
        out
    }

    /// The row of a read of the library's own, and the place and the name of the field.
    fn own_field(&self, read: u32) -> Option<(u32, usize, &'s str, &'s LibraryFieldRule)> {
        let &(row, field) = self.own.get(&read)?;
        let rule = *self.rules.get(row as usize)?;
        let name = rule.row.fields.get(field as usize)?;
        Some((row, field as usize, name, rule))
    }

    /// The slots that hold what the code of the scan gives for the field of a read.
    pub fn slots_of(&self, read: u32) -> Vec<SlotKey> {
        let Some((row, field, name, rule)) = self.own_field(read) else {
            return Vec::new();
        };
        let calls = &rule.row.chosen_by;
        let joined = rule.row.joined.iter().any(|f| f == name);
        (0..calls.len())
            .filter(|&way| joined || calls[way].is_held_by(name))
            .chain([calls.len() + field])
            .map(|way| SlotKey::Library {
                row,
                way: way as u32,
            })
            .collect()
    }

    /// The slots of the parts of the path that a read gives, when the library makes it of what
    /// the code of the scan gives it; where that is nothing, the part is the library's own.
    pub fn joined(&self, read: u32) -> Option<Vec<SlotKey>> {
        let (row, _, name, rule) = self.own_field(read)?;
        rule.row.joined.iter().any(|f| f == name).then(|| {
            (0..rule.row.chosen_by.len() as u32)
                .map(|way| SlotKey::Library { row, way })
                .collect()
        })
    }
}

/// What the code of the scan gives the libraries of the rows, and what it shows of their setup.
struct Given {
    /// Per row, the values it gives: by each call of `chosen_by`, then by the stores into each
    /// field.
    values: Vec<Vec<Vec<u32>>>,
    /// The rows whose library the scan sets up.
    set_up: Vec<bool>,
    /// The rows that say nothing in this scan.
    silent: Vec<bool>,
}

impl Given {
    /// What the calls of the scan give and show.
    fn by_calls(
        env: &Env<'_, '_>,
        t: &Tables,
        facts: &NodeFacts,
        calls: &[CallInfo<'_>],
        fam: LangFamily,
        rules: &[LibraryFieldRule],
    ) -> Given {
        let prog = env.prog;
        let ways = |r: &LibraryFieldRule| r.row.chosen_by.len() + r.row.fields.len();
        let mut out = Given {
            values: rules.iter().map(|r| vec![Vec::new(); ways(r)]).collect(),
            set_up: rules.iter().map(|r| r.row.set_up.is_empty()).collect(),
            silent: vec![false; rules.len()],
        };
        // Whether a row speaks of a callee, asked once per path.
        let mut named: FxHashMap<PathId, bool> = FxHashMap::default();
        // The ways a call gives a value, and those for which the code hands over a function.
        let mut handed: FxHashSet<(usize, usize)> = FxHashSet::default();
        let mut asked: Vec<(usize, usize)> = Vec::new();
        let options = OnceCell::new();
        let options = || {
            options.get_or_init(|| {
                OptionValues::find(env, facts, |gc| calls[gc as usize].propagators.to_vec())
            })
        };
        for (gc, info) in calls.iter().enumerate() {
            let gc = gc as u32;
            for &p in &info.callee_paths {
                let path = t.paths.get(p);
                let is_named = *named.entry(p).or_insert_with(|| {
                    let speaks = |r: &LibraryFieldRule| {
                        r.chosen_by(path).next().is_some()
                            || r.options(path).next().is_some()
                            || r.set_up(path).next().is_some()
                            || r.is_ruled_out_by(path)
                    };
                    rules.iter().any(speaks)
                });
                let Some(&g) = prog.call_fn.get(gc as usize).filter(|_| is_named) else {
                    continue;
                };
                if prog.family_of_fn(g) != Some(fam) {
                    continue;
                }
                for (i, r) in rules.iter().enumerate() {
                    for (way, arg) in r.chosen_by(path) {
                        let values = argument_nodes(env, g, gc, arg);
                        if values.is_empty() {
                            // `callback(error)` gives none, and `callback(...result)` may.
                            out.silent[i] |= prog.call(gc).args.iter().any(|a| a.spread.is_some());
                            continue;
                        }
                        handed.insert((i, way));
                        out.values[i][way].extend(values);
                    }
                    for (way, option) in r.options(path) {
                        for n in argument_nodes(env, g, gc, &ArgRef::Pos(0)) {
                            let held = options().of(env, facts, n, option);
                            out.silent[i] |= !held.all;
                            let (functions, values): (Vec<u32>, Vec<u32>) = held
                                .values
                                .into_iter()
                                .partition(|&v| is_function(facts, v));
                            if !functions.is_empty() {
                                asked.push((i, way));
                            }
                            out.values[i][way].extend(values);
                        }
                    }
                    out.silent[i] |= r.is_ruled_out_by(path);
                    for s in r.set_up(path) {
                        out.set_up[i] = true;
                        out.silent[i] |= !is_option_known(env, t, facts, options(), g, gc, s);
                    }
                }
            }
        }
        for (i, way) in asked {
            out.silent[i] |= !handed.contains(&(i, way));
        }
        out.callbacks_passed_on(env, t, facts, calls, rules);
        out
    }

    /// Silence the rows whose callback goes to code outside the scan, as an argument or by a
    /// method of its own: what that gives the library nobody here sees.
    fn callbacks_passed_on(
        &mut self,
        env: &Env<'_, '_>,
        t: &Tables,
        facts: &NodeFacts,
        calls: &[CallInfo<'_>],
        rules: &[LibraryFieldRule],
    ) {
        let asks = |i: usize| self.counts(i) && !rules[i].row.chosen_by.is_empty();
        if !(0..rules.len()).any(asks) {
            return;
        }
        let prog = env.prog;
        // Whether a path is that of such a callback, asked once per path.
        let mut callbacks: FxHashMap<PathId, bool> = FxHashMap::default();
        for (gc, info) in calls.iter().enumerate() {
            if !info.targets.is_empty() {
                continue;
            }
            let call = prog.call(gc as u32);
            let g = prog.call_fn[gc];
            let passed = call.args.iter().map(|a| a.value).chain(call.receiver);
            for n in passed.filter_map(|v| prog.node(g, v)) {
                for &p in facts.get(n as usize).map_or(&[][..], |f| &f.paths) {
                    let is_callback = *callbacks.entry(p).or_insert_with(|| {
                        let path = t.paths.get(p);
                        rules.iter().any(|r| r.chosen_by(path).next().is_some())
                    });
                    if is_callback {
                        let path = t.paths.get(p);
                        for (i, r) in rules.iter().enumerate() {
                            self.silent[i] |= r.chosen_by(path).next().is_some();
                        }
                    }
                }
            }
        }
    }

    /// Row `i` says something in this scan, as far as is known.
    fn counts(&self, i: usize) -> bool {
        self.set_up[i] && !self.silent[i]
    }

    /// A store of `value` into field `name` of value `n`: into an object of a row, or in the
    /// place of one.
    fn by_store(
        &mut self,
        t: &Tables,
        facts: &NodeFacts,
        rules: &[LibraryFieldRule],
        n: u32,
        name: &str,
        value: Option<u32>,
    ) {
        let paths = facts.get(n as usize).map_or(&[][..], |f| &f.paths);
        for &p in paths {
            let path = t.paths.get(p);
            for (i, r) in rules.iter().enumerate() {
                let field = field_of(r, name).filter(|_| r.is_object(path));
                match (field, value) {
                    (Some(field), Some(v)) => {
                        self.values[i][r.row.chosen_by.len() + field].push(v);
                    }
                    (None, _) if !r.is_replaced(path, name) => {}
                    _ => self.silent[i] = true,
                }
            }
        }
    }
}

/// True when a value is a function of the scan and nothing else.
fn is_function(facts: &NodeFacts, n: u32) -> bool {
    facts
        .get(n as usize)
        .is_some_and(|f| !f.ents.is_empty() && f.ents.iter().all(|e| matches!(e, Ent::Func(_))))
}

/// The place of field `name` in a row.
fn field_of(r: &LibraryFieldRule, name: &str) -> Option<usize> {
    r.row.fields.iter().position(|f| f == name)
}

/// The parameters that get the elements of lists, of functions which only the library methods of
/// the lists call (`files.forEach((file) => ...)`).
#[derive(Default)]
struct ElementParams {
    /// Each parameter with the lists, or `None` when it gets something else too.
    lists: FxHashMap<u32, Option<Vec<u32>>>,
}

impl ElementParams {
    fn find(env: &Env<'_, '_>, facts: &NodeFacts, calls: &[CallInfo<'_>]) -> ElementParams {
        let prog = env.prog;
        let mut out = ElementParams::default();
        let mut functions: FxHashMap<u32, Vec<u32>> = FxHashMap::default();
        for (gc, info) in calls.iter().enumerate() {
            let receiver = prog.call_fn.get(gc).and_then(|&g| {
                let receiver = prog.call(gc as u32).receiver?;
                prog.node(g, receiver)
            });
            for cb in &info.rule_callbacks {
                for &(from, port) in &cb.ports {
                    let param = prog.func(cb.func).params.get(usize::from(port));
                    let Some(pn) = param.and_then(|p| prog.node(cb.func, p.value)) else {
                        continue;
                    };
                    let lists = out.lists.entry(pn).or_insert_with(|| Some(Vec::new()));
                    match lists {
                        Some(lists) if Some(from) == receiver => lists.push(from),
                        _ => *lists = None,
                    }
                    functions.entry(cb.func).or_default().push(pn);
                }
            }
        }
        if functions.is_empty() {
            return out;
        }
        // Whoever else calls such a function, or gets it, may hand it anything.
        for (gc, info) in calls.iter().enumerate() {
            let Some(&g) = prog.call_fn.get(gc) else {
                continue;
            };
            let args = prog.call(gc as u32).args.iter();
            let passed = args
                .filter_map(|a| facts.get(prog.node(g, a.value)? as usize))
                .flat_map(|f| &f.ents)
                .filter_map(|e| match e {
                    Ent::Func(f) => Some(*f),
                    _ => None,
                })
                .filter(|f| info.rule_callbacks.iter().all(|cb| cb.func != *f));
            for f in passed.chain(info.targets.iter().map(|tg| tg.func)) {
                for pn in functions.get(&f).into_iter().flatten() {
                    out.lists.insert(*pn, None);
                }
            }
        }
        out
    }

    /// The lists whose elements parameter `n` gets, and nothing else.
    fn lists_of(&self, n: u32) -> &[u32] {
        self.lists.get(&n).and_then(|l| l.as_deref()).unwrap_or(&[])
    }
}

/// The API paths of value `n`, when it is nothing else as far as the scan shows. A parameter that
/// gets the elements of lists has the paths of those.
fn objects_of<'e>(
    env: &Env<'_, '_>,
    t: &mut Tables,
    facts: &NodeFacts,
    n: u32,
    elements: impl FnOnce() -> &'e ElementParams,
) -> Vec<PathId> {
    let paths_of = |n: u32| {
        let f = facts.get(n as usize)?;
        (f.ents.is_empty() && f.paths.len() < env.cap()).then_some(&f.paths[..])
    };
    let is_known = |paths: &[PathId]| paths.iter().any(|&p| p != UNKNOWN);
    let Some(paths) = paths_of(n) else {
        return Vec::new();
    };
    if is_known(paths) {
        return paths.to_vec();
    }
    let is_param = matches!(
        env.prog.value(n).map(|v| &v.kind),
        Some(ValueKind::Param { .. })
    );
    if !is_param {
        return Vec::new();
    }
    let mut out = Vec::new();
    for &list in elements().lists_of(n) {
        let of_list = paths_of(list).filter(|paths| is_known(paths));
        for &p in of_list.unwrap_or(&[UNKNOWN]) {
            out.push(t.paths.element(p).unwrap_or(UNKNOWN));
        }
    }
    out
}

/// True when the code of these functions writes one of `names`: as a function, as a name in an
/// object or as a field it sets.
fn is_named(env: &Env<'_, '_>, names: &[String], functions: impl Iterator<Item = u32>) -> bool {
    if names.is_empty() {
        return false;
    }
    let is = |name: &str| names.iter().any(|n| n == name);
    functions.map(|g| env.prog.func(g)).any(|f| {
        is(&f.name)
            || f.stores
                .iter()
                .any(|s| matches!(&s.target, StoreTarget::Field { name, .. } if is(name)))
            || f.values.iter().any(|v| match &v.kind {
                ValueKind::Container { entries, .. } => entries
                    .iter()
                    .any(|e| matches!(&e.key, Some(EntryKey::Name { name }) if is(name))),
                _ => false,
            })
    })
}

/// True when call `gc`, which sets a library up, shows the option a row asks about: it is not
/// given, it is a value of the library's own, or a function of the scan.
fn is_option_known(
    env: &Env<'_, '_>,
    t: &Tables,
    facts: &NodeFacts,
    options: &OptionValues<'_>,
    g: u32,
    gc: u32,
    s: &SetUpRule,
) -> bool {
    let prog = env.prog;
    if prog.call(gc).args.is_empty() {
        return true;
    }
    let objects = argument_nodes(env, g, gc, &ArgRef::Pos(0));
    !objects.is_empty()
        && objects.into_iter().all(|n| {
            let held = options.of(env, facts, n, &s.option);
            held.all
                && held.values.into_iter().all(|v| {
                    facts.get(v as usize).is_some_and(|f| {
                        let known = f.ents.iter().all(|e| matches!(e, Ent::Func(_)))
                            && f.paths.iter().all(|&p| s.is_own(t.paths.get(p)));
                        known && !(f.ents.is_empty() && f.paths.is_empty())
                    })
                })
        })
}

fn argument_nodes(env: &Env<'_, '_>, g: u32, gc: u32, arg: &ArgRef) -> Vec<u32> {
    let prog = env.prog;
    args_for_ref(prog.call(gc), arg)
        .into_iter()
        .filter_map(|v| prog.node(g, v))
        .collect()
}
