//! The texts a test compares a value with.
//!
//! `url.startswith(PREFIXES)` can be worked out when the code spells the prefixes out, wherever
//! they stand: in a name, an attribute of a class or a module, or an entry of a table. A text
//! from outside of the code, a setting or a variable of the environment, stays unknown, and
//! whoever sets it may have chosen the right one. A text the code writes that is not found here
//! is only not found: a test with it says nothing.

use std::rc::Rc;

use hunterkai_ir::{
    BindingTarget, ClassId, Const, EntryKey, OpKind, StoreTarget, StrPart, ValueId, ValueKind,
};
use hunterkai_specs::value_checks::Says;
use rustc_hash::FxHashSet;

use super::Decider;
use super::origins::MAX_READING;
use crate::facts::entries_read_by;
use crate::graph::{Edge, EdgeKind};
use crate::rules::args_for_ref;

/// Values read of one operand, all levels together.
const VALUES_READ: u32 = 8 * MAX_READING * MAX_READING;
/// Bytes of a text put together of others, for each level of [`MAX_READING`].
const LEVEL_BYTES: usize = 512;

/// The texts an operand of a test can be, or holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Texts {
    pub known: Vec<String>,
    /// The values of the other ones, which the engine does not know.
    pub others: Vec<u32>,
    /// The operand is one of them at a time, and nobody knows which.
    pub either: bool,
    /// Nothing at all (`None`, `null`) is among them.
    pub nothing: bool,
}

impl Texts {
    fn one(text: String) -> Texts {
        Texts {
            known: vec![text],
            ..Texts::default()
        }
    }

    fn unknown(node: u32) -> Texts {
        Texts {
            others: vec![node],
            ..Texts::default()
        }
    }

    fn add(&mut self, other: Texts) {
        self.known.extend(other.known);
        self.others.extend(other.others);
        self.either |= other.either;
        self.nothing |= other.nothing;
    }

    /// The known texts are all there are.
    pub(super) fn all_known(&self) -> bool {
        self.others.is_empty()
    }
}

/// The pattern with the flags that change what it matches written in front, as both languages'
/// matchers and the engine's own read them: `(?m)^a$`.
fn with_flags(pattern: &str, flags: &str) -> String {
    let kept: String = ['i', 'm', 's']
        .into_iter()
        .filter(|f| flags.contains(*f))
        .collect();
    if kept.is_empty() {
        pattern.to_owned()
    } else {
        format!("(?{kept}){pattern}")
    }
}

impl Decider<'_, '_, '_> {
    /// The texts a value can be, or holds: a constant, a collection of constants, a pattern
    /// built of one, or a name, attribute or entry that always is one of these. Reading them
    /// costs work in proportion to their number and length.
    pub(super) fn texts(&mut self, node: u32) -> Texts {
        let mut left = VALUES_READ;
        let texts = self.read_texts(node, 0, &mut left);
        let read = (VALUES_READ - left) as usize;
        let size: usize = texts.known.iter().map(|t| t.len() + 8).sum();
        if self.spend(read / 8 + size / 64) {
            texts
        } else {
            Texts::unknown(node)
        }
    }

    /// The texts of a list that the code spells out and never adds to. None for any other list,
    /// and for one with an empty text.
    pub(super) fn fixed_texts(&mut self, list: u32) -> Option<Vec<String>> {
        let texts = self.texts(list);
        let fixed = texts.all_known()
            && !texts.nothing
            && !texts.known.is_empty()
            && !texts.known.iter().any(String::is_empty)
            && !self.may_grow(list);
        fixed.then_some(texts.known)
    }

    /// May some code of the scan put more into this list, wherever it uses it?
    fn may_grow(&mut self, list: u32) -> bool {
        let grown = match &self.grown {
            Some(known) => Rc::clone(known),
            None => {
                let found = Rc::new(self.written_into());
                self.grown = Some(Rc::clone(&found));
                found
            }
        };
        grown.contains(&self.settled(list, 0).unwrap_or(list))
    }

    /// The objects that a store under a computed key or a call may write into. What a function of
    /// the scan does with an object it is given is not looked at.
    fn written_into(&self) -> FxHashSet<u32> {
        let prog = self.w.env.prog;
        let mut found: Vec<(u32, ValueId)> = Vec::new();
        for g in 0..prog.fns.len() as u32 {
            let stores = prog.func(g).stores.iter();
            found.extend(stores.filter_map(|s| match s.target {
                StoreTarget::Index { base, .. } => Some((g, base)),
                _ => None,
            }));
        }
        for (gc, &g) in prog.call_fn.iter().enumerate() {
            let gc = gc as u32;
            found.extend(self.fills(gc).0.into_iter().map(|v| (g, v)));
            let info = self.w.calls.get(gc as usize);
            if info.is_some_and(|i| !i.targets.is_empty()) {
                found.extend(prog.call(gc).args.iter().map(|a| (g, a.value)));
            }
        }
        let nodes = found.into_iter().filter_map(|(g, v)| prog.node(g, v));
        nodes.map(|n| self.settled(n, 0).unwrap_or(n)).collect()
    }

    /// The texts that `"." + known` can be when `known` is each element of a fixed list in turn:
    /// in a comprehension, a loop, or the function that `HOSTS.some(...)` gets.
    pub(super) fn dots_and_elements(&mut self, node: u32) -> Option<Vec<String>> {
        let prog = self.w.env.prog;
        let g = *prog.value_fn.get(node as usize)?;
        let element = match &prog.value(node)?.kind {
            ValueKind::Concat { parts } => match parts.as_slice() {
                [StrPart::Lit { text }, StrPart::Val { value }] if text.as_str() == "." => *value,
                _ => return None,
            },
            ValueKind::Op {
                op: OpKind::Arith,
                operands,
            } => {
                let [first, value] = operands.as_slice() else {
                    return None;
                };
                match &prog.value(prog.node(g, *first)?)?.kind {
                    ValueKind::Const {
                        value: Const::Str(s),
                    } if s.as_str() == "." => *value,
                    _ => return None,
                }
            }
            _ => return None,
        };
        let element = self.unnarrowed(g, prog.node(g, element)?);
        let list = match prog.value(element)?.kind {
            ValueKind::Iter { iterable } => prog.node(g, iterable)?,
            ValueKind::Param { .. } => {
                let mut given = self.w.graph.in_edges(element).map(|(_, e)| e);
                let (Some(only), None) = (given.next(), given.next()) else {
                    return None;
                };
                matches!(only.kind, EdgeKind::CallbackArg { .. }).then_some(only.src)?
            }
            _ => return None,
        };
        let texts = self.fixed_texts(list)?;
        Some(texts.iter().map(|t| format!(".{t}")).collect())
    }

    /// Takes one of the values that may be read of an operand. False when none is left.
    fn read_one(&self, node: u32, depth: u32, left: &mut u32) -> bool {
        let deeper = if *left == 0 { u32::MAX } else { depth };
        *left = left.saturating_sub(1);
        !self.read_enough(node, deeper)
    }

    fn read_texts(&self, node: u32, depth: u32, left: &mut u32) -> Texts {
        let unknown = || Texts::unknown(node);
        if !self.read_one(node, depth, left) {
            return unknown();
        }
        let prog = self.w.env.prog;
        let (Some(&g), Some(v)) = (prog.value_fn.get(node as usize), prog.value(node)) else {
            return unknown();
        };
        let mut read = |v: ValueId| match prog.node(g, v) {
            Some(n) => self.read_texts(n, depth + 1, left),
            None => Texts::unknown(node),
        };
        match &v.kind {
            ValueKind::Const { value } => match value {
                Const::Str(s) | Const::Bytes(s) => Texts::one(s.to_string()),
                Const::Regex(r) => Texts::one(with_flags(&r.pattern, &r.flags)),
                Const::Null | Const::Undefined => Texts {
                    nothing: true,
                    ..Texts::default()
                },
                Const::Bool(_) | Const::Num(_) => Texts::default(),
            },
            ValueKind::Container { entries, .. } => {
                // What is written in a longer list is unknown, like any other.
                if self.is_long(node, entries.len()) {
                    return unknown();
                }
                let mut out = Texts::default();
                if self.is_filled(node) {
                    out.others.push(node);
                }
                for e in entries {
                    match &e.key {
                        // The keys of a mapping are what a membership test asks for.
                        Some(EntryKey::Name { name }) => out.known.push(name.to_string()),
                        Some(EntryKey::Computed { value }) => out.add(read(*value)),
                        Some(EntryKey::Spread) | None => out.add(read(e.value)),
                    }
                }
                out
            }
            // One of them, in `any(word in text for word in WORDS)`.
            ValueKind::Iter { iterable: value }
            | ValueKind::Spread { value }
            | ValueKind::Checked { value, .. } => read(*value),
            // `os.environ.get("PREFIX") or "https://"`
            ValueKind::Select { inputs } => {
                let mut out = Texts::default();
                for i in inputs {
                    out.add(read(*i));
                }
                out.either = true;
                out
            }
            ValueKind::Concat { parts } => {
                let mut text = String::new();
                for p in parts {
                    match p {
                        StrPart::Lit { text: t } => text.push_str(t),
                        StrPart::Val { value } => match only(read(*value)) {
                            Some(t) => text.push_str(&t),
                            None => return unknown(),
                        },
                    }
                    if self.read_enough(node, (text.len() / LEVEL_BYTES) as u32) {
                        return unknown();
                    }
                }
                Texts::one(text)
            }
            // `BASE + "/"`. A text that is formatted (`"%s/" % BASE`) is not worked out.
            ValueKind::Op {
                op: OpKind::Arith,
                operands,
            } => {
                let mut text = String::new();
                for o in operands {
                    match only(read(*o)).filter(|t| !t.contains('%')) {
                        Some(t) => text.push_str(&t),
                        None => return unknown(),
                    }
                    if self.read_enough(node, (text.len() / LEVEL_BYTES) as u32) {
                        return unknown();
                    }
                }
                Texts::one(text)
            }
            ValueKind::Call { .. } => self.texts_of_call(node, &mut read),
            _ => match self.settled(node, depth) {
                Some(n) => self.read_texts(n, depth + 1, left),
                None => unknown(),
            },
        }
    }

    fn texts_of_call(&self, node: u32, read: &mut impl FnMut(ValueId) -> Texts) -> Texts {
        let mut unknown = Texts::unknown(node);
        let Some(gc) = self.call_of(node) else {
            return unknown;
        };
        let call = self.w.env.prog.call(gc);
        if self.is_long(node, call.args.len()) {
            return unknown;
        }
        let Some(row) = self.says(gc) else {
            // `os.getenv("PREFIX", "https://")`: a setting by its name, or what stands in for it.
            if self.asks_a_library(gc) {
                let mut named = false;
                for a in &call.args {
                    let given = read(a.value);
                    if given.known.is_empty() {
                        continue;
                    }
                    if named || a.keyword.is_some() {
                        unknown.add(given);
                        unknown.either = true;
                    }
                    named = true;
                }
            }
            return unknown;
        };
        let from = args_for_ref(call, row.value.as_ref().unwrap_or(&FIRST));
        let Some(texts) = from.first().map(|v| read(*v)) else {
            return unknown;
        };
        match row.says {
            Says::SameText => texts,
            Says::CompiledPattern => {
                // Flags that are not understood: read the pattern as the widest one.
                let flags = self.pattern_flags(gc, 1).unwrap_or_else(|| "ms".into());
                Texts {
                    known: texts.known.iter().map(|t| with_flags(t, &flags)).collect(),
                    ..texts
                }
            }
            _ => unknown,
        }
    }

    /// Does a list or a call hold more values than are read of one?
    fn is_long(&self, node: u32, values: usize) -> bool {
        self.read_enough(node, u32::try_from(values / 8).unwrap_or(u32::MAX))
    }

    /// Does this call ask a library for something by its name? What a library only makes of
    /// other texts (`"/".join(names)`) is not asked for.
    fn asks_a_library(&self, gc: u32) -> bool {
        self.w.calls.get(gc as usize).is_some_and(|i| {
            let makes = !i.propagators.is_empty() && i.propagators.iter().all(|p| p.key.is_none());
            i.targets.is_empty() && !i.ctor_default && !makes
        })
    }

    /// Does the code put more into this collection than what is written in it
    /// (`PREFIXES.append(prefix)`)?
    fn is_filled(&self, node: u32) -> bool {
        let graph = self.w.graph;
        let written = |(_, e): (_, Edge)| matches!(e.kind, EdgeKind::Local(_));
        graph.element_stores.contains(&node) || !graph.in_edges(node).all(written)
    }

    /// The one value a name, an attribute or an entry of a literal always is: what is stored
    /// there once, and nowhere else.
    pub(super) fn settled(&self, node: u32, depth: u32) -> Option<u32> {
        if self.read_enough(node, depth) {
            return None;
        }
        let prog = self.w.env.prog;
        let graph = self.w.graph;
        let kind = &prog.value(node)?.kind;
        let reads = matches!(
            kind,
            ValueKind::Global { .. }
                | ValueKind::Import { .. }
                | ValueKind::Capture { .. }
                | ValueKind::Field { .. }
        );
        if !reads {
            return None;
        }
        let mut only: Option<u32> = None;
        let mut again = |n: u32| *only.get_or_insert(n) == n;
        if let ValueKind::Field { base, name } = kind {
            let base = prog.node(*prog.value_fn.get(node as usize)?, *base)?;
            let literal = |n: &u32| {
                let kind = prog.value(*n).map(|v| &v.kind);
                matches!(kind, Some(ValueKind::Container { .. }))
            };
            let object = Some(base)
                .filter(literal)
                .or_else(|| self.settled(base, depth + 1).filter(literal));
            if let Some(o) = object
                && let ValueKind::Container { container, entries } = &prog.value(o)?.kind
            {
                if graph.element_stores.contains(&o) {
                    return None;
                }
                let g = *prog.value_fn.get(o as usize)?;
                for i in entries_read_by(*container, entries, name) {
                    let entry = entries.get(i)?;
                    let written = matches!(entry.key, None | Some(EntryKey::Name { .. }));
                    if !written || !again(prog.node(g, entry.value)?) {
                        return None;
                    }
                }
            }
        }
        for (_, e) in graph.in_edges(node) {
            if !matches!(e.kind, EdgeKind::Load | EdgeKind::Capture) {
                continue;
            }
            if self.w.t.node_slot(e.src).is_none() {
                if !again(e.src) {
                    return None;
                }
                continue;
            }
            for (_, s) in graph.in_edges(e.src) {
                if s.kind != EdgeKind::Store || !again(s.src) {
                    return None;
                }
            }
        }
        only
    }

    fn is_collection(&self, node: u32, depth: u32) -> bool {
        let value = self
            .w
            .env
            .prog
            .value(self.settled(node, depth).unwrap_or(node));
        matches!(value.map(|v| &v.kind), Some(ValueKind::Container { .. }))
    }

    /// Is anything of the scan stored under the name or the attribute this reads, or is it the
    /// name of a function or a class of the scan?
    fn is_stored(&self, node: u32) -> bool {
        let graph = self.w.graph;
        let stored = graph
            .in_edges(node)
            .filter(|(_, e)| matches!(e.kind, EdgeKind::Load | EdgeKind::Capture))
            .any(|(_, e)| {
                self.w.t.node_slot(e.src).is_none() || graph.in_edges(e.src).next().is_some()
            });
        stored
            || self
                .bound(node)
                .any(|b| !matches!(b, BindingTarget::Import { .. }))
    }

    /// What the module has under a name that no function binds.
    fn bound(&self, node: u32) -> impl Iterator<Item = BindingTarget> {
        let prog = self.w.env.prog;
        let name = match prog.value(node).map(|v| &v.kind) {
            Some(ValueKind::Global { name }) => Some(name.as_str()),
            _ => None,
        };
        let module = prog.value_fn.get(node as usize).map(|g| prog.fn_module(*g));
        let known = module.zip(name).and_then(|(m, name)| {
            let known = prog.bindings_by_name.get(m as usize)?.get(name)?;
            Some((&prog.module(m).bindings, known))
        });
        known
            .into_iter()
            .flat_map(|(all, known)| known.iter().filter_map(|b| all.get(*b as usize)))
            .map(|b| b.target)
    }

    /// The class of the scan this is, or is the name of in its module.
    pub(super) fn class_of(&self, node: u32) -> Option<ClassId> {
        if let ValueKind::Class { class } = self.w.env.prog.value(node)?.kind {
            return Some(class);
        }
        let mut bound = self.bound(node);
        match (bound.next(), bound.next()) {
            (Some(BindingTarget::Class { class }), None) => Some(class),
            _ => None,
        }
    }

    /// The path of a name of a library or of the language: `werkzeug.exceptions.NotFound`.
    pub(super) fn library_name(&self, node: u32, depth: u32) -> Option<String> {
        if self.read_enough(node, depth) || self.is_stored(node) {
            return None;
        }
        let prog = self.w.env.prog;
        let g = *prog.value_fn.get(node as usize)?;
        match &prog.value(node)?.kind {
            ValueKind::Global { name } => Some(name.to_string()),
            ValueKind::Import { import } => {
                let import = prog
                    .module(prog.fn_module(g))
                    .imports
                    .get(*import as usize)?;
                Some(match &import.member {
                    Some(member) => format!("{}.{member}", import.module),
                    None => import.module.to_string(),
                })
            }
            ValueKind::Field { base, name } => {
                let base = self.library_name(prog.node(g, *base)?, depth + 1)?;
                Some(format!("{base}.{name}"))
            }
            _ => None,
        }
    }

    /// Does each of these texts come from outside of the code, or something of it: a setting, a
    /// variable of the environment, what a library gives?
    pub(super) fn come_from_outside(&mut self, texts: &[u32]) -> bool {
        let mut left = VALUES_READ;
        let outside = texts
            .iter()
            .all(|t| self.outside(*t, 0, &mut left) == Some(true));
        self.spend((VALUES_READ - left) as usize / 8) && outside
    }

    /// Do these values hold something from outside, when a text is made of them? Of texts that
    /// stand on their own, in a collection or as one of several, each has to: the code may have
    /// written any other one.
    fn hold_outside(
        &self,
        g: u32,
        values: &[ValueId],
        on_their_own: bool,
        depth: u32,
        left: &mut u32,
    ) -> Option<bool> {
        let prog = self.w.env.prog;
        let mut each = on_their_own;
        let mut some = false;
        let mut all = true;
        for v in values {
            let node = prog.node(g, *v)?;
            let one = self.outside(node, depth + 1, left)?;
            each |= self.is_collection(node, depth);
            some |= one;
            all &= one;
        }
        Some(if each { all && some } else { some })
    }

    /// False for what the code writes, None for what it gets some other way: a parameter, a name
    /// with several values, what a function of the scan answers.
    fn outside(&self, node: u32, depth: u32, left: &mut u32) -> Option<bool> {
        if !self.read_one(node, depth, left) {
            return None;
        }
        let prog = self.w.env.prog;
        let g = *prog.value_fn.get(node as usize)?;
        if let Some(n) = self.settled(node, depth) {
            return self.outside(n, depth + 1, left);
        }
        let mut any = |values: &[ValueId]| self.hold_outside(g, values, false, depth, left);
        match &prog.value(node)?.kind {
            ValueKind::Const { .. } => Some(false),
            ValueKind::Concat { parts } => {
                let parts = parts.iter().filter_map(|p| match p {
                    StrPart::Val { value } => Some(*value),
                    StrPart::Lit { .. } => None,
                });
                any(&parts.collect::<Vec<_>>())
            }
            ValueKind::Op { operands, .. } => any(operands),
            ValueKind::Select { inputs } => self.hold_outside(g, inputs, true, depth, left),
            ValueKind::Container { entries, .. } => {
                if self.is_long(node, entries.len()) || self.is_filled(node) {
                    return None;
                }
                let held: Vec<_> = entries.iter().map(|e| e.value).collect();
                self.hold_outside(g, &held, true, depth, left)
            }
            ValueKind::Await { value }
            | ValueKind::Spread { value }
            | ValueKind::Checked { value, .. }
            | ValueKind::Iter { iterable: value }
            | ValueKind::Unpack { base: value, .. } => any(&[*value]),
            ValueKind::Index { base, key } => any(&[*base, *key]),
            ValueKind::Field { base, .. } if !self.is_stored(node) => any(&[*base]),
            // A name nothing in the scan is stored under: a library's, or the language's own.
            ValueKind::Global { .. } | ValueKind::Import { .. } | ValueKind::Capture { .. } => {
                (!self.is_stored(node)).then_some(true)
            }
            ValueKind::Call { call } => {
                let gc = prog.gcall(g, *call)?;
                let info = self.w.calls.get(gc as usize)?;
                let call = prog.call(gc);
                if self.is_long(node, call.args.len()) {
                    return None;
                }
                // An object of a class that a library fills in.
                if !info.library_ctor.is_empty() {
                    return Some(true);
                }
                if !info.targets.is_empty() || info.ctor_default {
                    return None;
                }
                // What a known function makes of other texts comes from where they do.
                if let Some(row) = self.says(gc) {
                    return any(&args_for_ref(call, row.value.as_ref().unwrap_or(&FIRST)));
                }
                if !info.propagators.is_empty() {
                    let from = info.propagators.iter().flat_map(|p| &p.from);
                    let from: Vec<ValueId> = from.flat_map(|r| args_for_ref(call, r)).collect();
                    return any(&from);
                }
                let mut from = vec![call.callee];
                from.extend(call.args.iter().map(|a| a.value));
                // What stands in for one of these texts itself is among the known ones.
                Some(any(&from)? && (depth == 0 || !self.has_stand_in(node)))
            }
            _ => None,
        }
    }

    /// May this call of a library give a text the code hands it, when it has nothing else?
    fn has_stand_in(&self, node: u32) -> bool {
        let prog = self.w.env.prog;
        let g = prog.value_fn.get(node as usize);
        let mut read = |v: ValueId| {
            let text = g
                .and_then(|g| prog.value(prog.node(*g, v)?))
                .map(|v| &v.kind);
            match text {
                Some(ValueKind::Const {
                    value: Const::Str(s),
                }) => Texts::one(s.to_string()),
                _ => Texts::default(),
            }
        };
        !self.texts_of_call(node, &mut read).known.is_empty()
    }

    /// The letters of the flags a pattern function gets after its `first` arguments, as
    /// [`with_flags`] writes them. None when an argument is not understood.
    pub(super) fn pattern_flags(&self, gc: u32, first: usize) -> Option<String> {
        let prog = self.w.env.prog;
        let g = *prog.call_fn.get(gc as usize)?;
        let call = prog.call(gc);
        let given = call
            .args
            .iter()
            .enumerate()
            .filter(|(i, a)| *i >= first || a.keyword.as_deref() == Some("flags"));
        let mut out = String::new();
        for (_, a) in given {
            let mut open = vec![prog.node(g, a.value)?];
            let mut read = 0u32;
            while let Some(node) = open.pop() {
                read += 1;
                if self.read_enough(node, read) {
                    return None;
                }
                match &prog.value(node)?.kind {
                    ValueKind::Const {
                        value: Const::Str(s),
                    } => out.push_str(s),
                    ValueKind::Const { .. } => {}
                    ValueKind::Op { operands, .. } => {
                        for o in operands {
                            open.push(prog.node(g, *o)?);
                        }
                    }
                    // Python: `re.MULTILINE`, `re.M`.
                    ValueKind::Field { name, .. } => match name.as_str() {
                        "A" | "ASCII" | "U" | "UNICODE" | "L" | "LOCALE" => {}
                        "I" | "IGNORECASE" => out.push('i'),
                        "M" | "MULTILINE" => out.push('m'),
                        "S" | "DOTALL" => out.push('s'),
                        _ => return None,
                    },
                    _ => return None,
                }
            }
        }
        Some(out)
    }
}

const FIRST: hunterkai_specs::ArgRef = hunterkai_specs::ArgRef::Pos(0);

/// The text when there is one and no other.
fn only(texts: Texts) -> Option<String> {
    let one = texts.all_known() && texts.known.len() == 1;
    texts.known.into_iter().next().filter(|_| one)
}
