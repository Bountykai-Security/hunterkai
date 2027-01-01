//! Whether something may hold another value when it is read again.
//!
//! `if not is_known(options["url"]): abort()` and then `get(options["url"])` read the same
//! address, unless `options.update(request.json)` stands between them, or a method that sets it.
//! What runs between the two reads is looked at by name: a function of the scan may write what
//! it, or a function it runs, stores under one of the names the read goes through; a library
//! function may write into an object it gets, unless the spec data says what it does with it.

use std::rc::Rc;

use hunterkai_ir::{StoreTarget, ValueId, ValueKind};
use rustc_hash::FxHashSet;

use super::Decider;
use super::origins::MAX_READING;
use super::places::place;
use crate::calls::Resolution;
use crate::rules::args_for_ref;

/// What one function may write, by name.
#[derive(Default)]
pub(super) struct Writes<'w> {
    /// The fields it stores something in.
    fields: FxHashSet<&'w str>,
    /// It stores something in an element, whose name nobody knows.
    elements: bool,
    /// The names it stores something under, and those of the objects it puts something into.
    names: FxHashSet<&'w str>,
    /// The names of the objects it hands to a library function nobody described.
    handed: FxHashSet<&'w str>,
    /// It stores something under a name it computes, or writes to its own object.
    any: bool,
    /// It writes into an object it was given, or hands one on.
    given: bool,
    /// The functions it runs.
    runs: Vec<u32>,
}

/// A variable of a function that a function written inside it uses.
pub(super) struct Captured<'w> {
    name: &'w str,
    /// What it holds where that function is written, when that is known.
    value: Option<u32>,
}

impl Writes<'_> {
    /// Does the function itself store something in a field of this name?
    pub fn stores_field(&self, name: &str) -> bool {
        self.elements || self.fields.contains(name)
    }
}

/// What an object is known by where a function uses it.
enum Known<'w> {
    /// A variable, or an attribute of another object.
    By(&'w str),
    /// The object whose method runs.
    Own,
    /// A parameter.
    Given,
    /// Made where it is used, or something else.
    Not,
}

impl<'w> Decider<'_, 'w, '_> {
    fn known_by(&self, g: u32, v: ValueId) -> Known<'w> {
        let func = self.w.env.prog.func(g);
        match func.value(v).map(|v| &v.kind) {
            Some(ValueKind::Field { name, .. } | ValueKind::Global { name }) => Known::By(name),
            Some(ValueKind::Capture { capture }) => func
                .captures
                .get(*capture as usize)
                .map_or(Known::Given, |c| Known::By(&c.name)),
            Some(ValueKind::This) => Known::Own,
            Some(ValueKind::Param { .. }) => Known::Given,
            _ => Known::Not,
        }
    }

    /// The functions call `gc` runs, or gives to somebody who may.
    fn runs(&self, g: u32, gc: u32) -> Vec<u32> {
        let prog = self.w.env.prog;
        let mut out: Vec<u32> = Vec::new();
        if let Some(info) = self.w.calls.get(gc as usize) {
            out.extend(info.targets.iter().map(|t| t.func));
            out.extend(info.rule_callbacks.iter().map(|c| c.func));
        }
        for a in &prog.call(gc).args {
            if let Some(ValueKind::Func { func }) = prog.func(g).value(a.value).map(|v| &v.kind) {
                out.extend(prog.gfn(prog.fn_module(g), *func));
            }
        }
        out
    }

    /// The objects call `gc` may write into as far as the engine knows, and whether it is the
    /// spec data that says so. None of a call of functions of the scan.
    pub(super) fn fills(&self, gc: u32) -> (Vec<ValueId>, bool) {
        let Some(info) = self.w.calls.get(gc as usize) else {
            return (Vec::new(), true);
        };
        let call = self.w.env.prog.call(gc);
        if !info.propagators.is_empty() {
            let into = info.propagators.iter().filter_map(|p| p.to.as_ref());
            return (into.flat_map(|to| args_for_ref(call, to)).collect(), true);
        }
        let described = info.resolution == Resolution::Modelled
            || !info.sanitizers.is_empty()
            || self.says(gc).is_some()
            || self.path_builder(gc).is_some();
        if described || !info.targets.is_empty() && !info.name_based {
            return (Vec::new(), true);
        }
        let given = call.args.iter().map(|a| a.value);
        (call.receiver.into_iter().chain(given).collect(), false)
    }

    pub(super) fn writes_of(&mut self, f: u32) -> Rc<Writes<'w>> {
        if let Some(known) = self.writes.get(&f) {
            return Rc::clone(known);
        }
        let prog = self.w.env.prog;
        let func = prog.func(f);
        let mut out = Writes::default();
        for s in &func.stores {
            match &s.target {
                StoreTarget::Field { name, .. } => {
                    out.names.insert(name);
                    out.fields.insert(name);
                }
                StoreTarget::Global { name } => {
                    out.names.insert(name);
                }
                StoreTarget::Capture { capture } => match func.captures.get(*capture as usize) {
                    Some(c) => {
                        out.names.insert(&c.name);
                    }
                    None => out.any = true,
                },
                StoreTarget::Index { .. } => {
                    out.any = true;
                    out.elements = true;
                }
            }
        }
        for i in 0..func.calls.len() as u32 {
            let Some(gc) = prog.gcall(f, i) else {
                continue;
            };
            out.runs.extend(self.runs(f, gc));
            let (objects, described) = self.fills(gc);
            for v in objects {
                match self.known_by(f, v) {
                    Known::By(name) if described => {
                        out.names.insert(name);
                    }
                    Known::By(name) => {
                        out.handed.insert(name);
                    }
                    Known::Own => out.any = true,
                    Known::Given => out.given = true,
                    Known::Not => {}
                }
            }
        }
        out.runs.sort_unstable();
        out.runs.dedup();
        let out = Rc::new(out);
        self.writes.insert(f, Rc::clone(&out));
        out
    }

    /// May one of these functions, or one they run, write what a read through `names` gives (the
    /// name read last comes first)? `given`: they get an object the read goes through.
    fn may_write(&mut self, functions: Vec<u32>, names: &[&str], given: bool) -> bool {
        let mut open = functions;
        let mut seen: FxHashSet<u32> = open.iter().copied().collect();
        while let Some(f) = open.pop() {
            if !self.spend(1) {
                return true;
            }
            let w = self.writes_of(f);
            let objects = names.iter().skip(1);
            if w.any
                || given && w.given
                || names.iter().any(|n| w.names.contains(n))
                || objects.into_iter().any(|n| w.handed.contains(n))
            {
                return true;
            }
            open.extend(w.runs.iter().filter(|f| seen.insert(**f)));
        }
        false
    }

    /// May what `a` and `b` both read hold another value for the later of them? Something that
    /// runs between the two may write it, or that runs in a later turn of a loop the first read
    /// stands before.
    pub(super) fn changed_between(&mut self, a: u32, b: u32) -> bool {
        if let Some(known) = self.changed.get(&(a, b)) {
            return *known;
        }
        let changed = self.may_change_between(a, b);
        // Another finding has steps of its own for it.
        if !self.cut {
            self.changed.insert((a, b), changed);
        }
        changed
    }

    /// The value itself, when a test only narrowed what is known of it.
    pub(super) fn unnarrowed(&self, g: u32, node: u32) -> u32 {
        let prog = self.w.env.prog;
        let mut node = node;
        for _ in 0..=MAX_READING {
            let Some(ValueKind::Checked { value, .. }) = prog.value(node).map(|v| &v.kind) else {
                break;
            };
            match prog.node(g, *value) {
                Some(n) => node = n,
                None => break,
            }
        }
        node
    }

    /// The variables of `g` that functions written inside it use.
    fn captured_in(&mut self, g: u32) -> Rc<[Captured<'w>]> {
        if let Some(known) = self.captured.get(&g) {
            return Rc::clone(known);
        }
        let prog = self.w.env.prog;
        let m = prog.fn_module(g);
        let functions = |g: u32| {
            let values = prog.func(g).values.iter();
            values.filter_map(move |v| match v.kind {
                ValueKind::Func { func } => prog.gfn(m, func),
                _ => None,
            })
        };
        let mut out: Vec<Captured<'w>> = Vec::new();
        let mut open: Vec<u32> = functions(g).collect();
        let mut seen: FxHashSet<u32> = open.iter().copied().collect();
        while let Some(f) = open.pop() {
            for c in &prog.func(f).captures {
                let value = match c.outer {
                    None => None,
                    Some((owner, v)) if prog.gfn(m, owner) == Some(g) => prog.node(g, v),
                    Some(_) => continue,
                };
                out.push(Captured {
                    name: &c.name,
                    value,
                });
            }
            open.extend(functions(f).filter(|f| seen.insert(*f)));
        }
        let out: Rc<[Captured<'w>]> = Rc::from(out);
        self.captured.insert(g, Rc::clone(&out));
        out
    }

    /// The variables that functions written inside `g` may know one of these objects by. None
    /// when the steps for the finding ran out.
    fn captured_as(
        &mut self,
        g: u32,
        objects: &[u32],
        writes: &Writes<'_>,
    ) -> Option<Vec<&'w str>> {
        let captured = self.captured_in(g);
        if !self.spend(captured.len() / 8) {
            return None;
        }
        let may_be = |c: &&Captured<'w>| {
            // Nobody may know what it is.
            c.value.is_none_or(|v| {
                let v = self.unnarrowed(g, v);
                objects.iter().any(|o| self.same_read(v, *o, 0, writes))
            })
        };
        Some(captured.iter().filter(may_be).map(|c| c.name).collect())
    }

    fn may_change_between(&mut self, a: u32, b: u32) -> bool {
        let prog = self.w.env.prog;
        let Some(&g) = prog.value_fn.get(a as usize) else {
            return true;
        };
        let func = prog.func(g);
        // The names the read goes through, the last one first, and the objects.
        let mut names: Vec<&str> = Vec::new();
        let mut objects: Vec<u32> = Vec::new();
        let mut node = b;
        for _ in 0..=MAX_READING {
            let base = match prog.value(node).map(|v| &v.kind) {
                Some(ValueKind::Field { base, name }) => {
                    names.push(name);
                    *base
                }
                Some(ValueKind::Await { value } | ValueKind::Checked { value, .. }) => *value,
                Some(ValueKind::Call { call }) => {
                    let Some(receiver) = func.calls.get(*call as usize).and_then(|c| c.receiver)
                    else {
                        break;
                    };
                    // The key a mapping is asked for.
                    names.push("");
                    receiver
                }
                Some(ValueKind::Global { name }) => {
                    names.push(name);
                    break;
                }
                Some(ValueKind::Capture { capture }) => {
                    names.extend(
                        func.captures
                            .get(*capture as usize)
                            .map(|c| c.name.as_str()),
                    );
                    break;
                }
                _ => break,
            };
            let Some(base) = prog.node(g, base) else {
                break;
            };
            objects.push(base);
            node = base;
        }
        if names.is_empty() {
            return false;
        }
        // The function itself may assign the variable.
        let assigned = func.stores.iter().any(|s| match &s.target {
            StoreTarget::Global { name } => names.last() == Some(&name.as_str()),
            StoreTarget::Capture { capture } => {
                let name = func
                    .captures
                    .get(*capture as usize)
                    .map(|c| c.name.as_str());
                name.is_none() || names.last().copied() == name
            }
            _ => false,
        });
        if assigned {
            return true;
        }
        let (a, b) = (place(&prog.span(a)), place(&prog.span(b)));
        let (first, later) = if a.0 <= b.0 { (a, b) } else { (b, a) };
        let mut until = later.0;
        let file = self.file_of(g);
        let loops = file.as_ref().map_or(&[][..], |f| f.table.loops.as_slice());
        for turns in loops {
            if turns.holds(later) && !turns.holds(first) {
                until = until.max(turns.1);
            }
        }
        if !self.spend((func.calls.len() + func.stores.len() + loops.len()) / 8) {
            return true;
        }
        let writes = self.writes_of(g);
        let Some(captured) = self.captured_as(g, &objects, &writes) else {
            return true;
        };
        names.extend(captured);
        for (i, call) in func.calls.iter().enumerate() {
            let at = place(&call.span);
            // One that gets what is read later, `get(options.url)`, runs after it.
            if at.1 <= first.1 || at.1 > until {
                continue;
            }
            let Some(gc) = prog.gcall(g, i as u32) else {
                continue;
            };
            let through = |v: ValueId| {
                let n = prog.node(g, v).map(|n| self.unnarrowed(g, n));
                n.is_some_and(|n| objects.iter().any(|&o| self.same_read(n, o, 0, &writes)))
            };
            let given =
                call.receiver.is_some_and(through) || call.args.iter().any(|a| through(a.value));
            // A library function that is asked about what was read, `self.allows(self.url)`.
            let asks = at.holds(first);
            let (filled, described) = self.fills(gc);
            if (described || !asks) && filled.into_iter().any(through) {
                return true;
            }
            let runs = self.runs(g, gc);
            if !runs.is_empty() && self.may_write(runs, &names, given) {
                return true;
            }
        }
        false
    }
}
