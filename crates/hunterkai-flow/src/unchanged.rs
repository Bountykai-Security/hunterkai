//! Whether a dict the program builds stays as it was built.
//!
//! `TABLE = str.maketrans("/\\:", "___")` names a dict, and any code that can name it may change
//! it (`TABLE[47] = "/"`, `TABLE.clear()`, `change(TABLE)`). What `replacements` reads from such
//! a table holds only while nothing does. So the table counts as unchanged only when every use
//! of it that the program shows takes a part of a replacing call that reads it: the table of a
//! call (`name.translate(TABLE)`), or the dict a table is built from (`str.maketrans(CHARS)`).
//!
//! The uses of a value are those of its own function and, when it is bound to module-level
//! names, those of every value that reads one of the names, in any module. A name read as a
//! field (`tables.TABLE`) may be read from a module, so a field of the same name with another
//! use, wherever it is read from, counts as a use of the table. What a program does through the
//! names of its frames or of a module at run time (`globals()["TABLE"]`) is not looked at, as
//! for every module-level constant.

use hunterkai_core::LangFamily;
use hunterkai_ir::uses::Use;
use hunterkai_ir::{Call, CallId, Function, ValueId, ValueKind};
use hunterkai_specs::ArgRef;
use hunterkai_specs::replacements::ReplacementForm;
use rustc_hash::{FxHashMap, FxHashSet};

use crate::bind::Static;
use crate::calls::CallInfo;
use crate::facts::SlotKey;
use crate::resolve::{Env, Tables};

/// The uses of the names of one program, found when the first table asks for them.
pub(crate) struct Unchanged<'c, 's> {
    env: &'c Env<'s, 'c>,
    t: &'c Tables,
    st: &'c Static,
    calls: &'c [CallInfo<'s>],
    /// Per function: its values with a use that may change them.
    changing: FxHashMap<u32, FxHashSet<ValueId>>,
    names: Option<Names<'c>>,
    answers: FxHashMap<u32, bool>,
}

/// Who reads the module-level names of the program.
struct Names<'c> {
    /// Value node -> the slots it is bound to before any code of a function runs.
    slots_of: FxHashMap<u32, Vec<u32>>,
    /// Slot or value node -> the values that name it.
    readers: FxHashMap<u32, Vec<u32>>,
    /// The names of the Python fields with a use that may change what they hold.
    changing_fields: FxHashSet<&'c str>,
}

impl<'c, 's> Unchanged<'c, 's> {
    pub fn new(
        env: &'c Env<'s, 'c>,
        t: &'c Tables,
        st: &'c Static,
        calls: &'c [CallInfo<'s>],
    ) -> Self {
        Unchanged {
            env,
            t,
            st,
            calls,
            changing: FxHashMap::default(),
            names: None,
            answers: FxHashMap::default(),
        }
    }

    /// True when the dict value `n` builds is used for nothing but replacing calls.
    pub fn stays(&mut self, n: u32) -> bool {
        if let Some(&a) = self.answers.get(&n) {
            return a;
        }
        let a = self.find(n);
        self.answers.insert(n, a);
        a
    }

    fn find(&mut self, n: u32) -> bool {
        if self.may_change(n) {
            return false;
        }
        let names = match self.names.take() {
            Some(names) => names,
            None => self.find_names(),
        };
        let slots: &[u32] = names.slots_of.get(&n).map_or(&[], Vec::as_slice);
        let named = slots.iter().map(|&s| self.t.slot_node(s)).chain([n]);
        let stays = slots.iter().all(|&s| self.is_plain_name(s, &names))
            && named
                .filter_map(|x| names.readers.get(&x))
                .flatten()
                .all(|&r| !names.slots_of.contains_key(&r) && !self.may_change(r));
        self.names = Some(names);
        stays
    }

    /// True for a module-level name that no code may use as a field in another way.
    fn is_plain_name(&self, slot: u32, names: &Names<'c>) -> bool {
        let Some(SlotKey::Global { module, name }) = self.t.slots.keys.get(slot as usize) else {
            return false;
        };
        let prog = self.env.prog;
        prog.mods.get(*module as usize).is_some_and(|m| {
            !m.bindings.iter().any(|b| {
                self.t.names.lookup(&b.name) == Some(*name)
                    && names.changing_fields.contains(b.name.as_str())
            })
        })
    }

    /// True when the function of value `n` uses it in a way that may change it.
    fn may_change(&mut self, n: u32) -> bool {
        let prog = self.env.prog;
        let Some(&g) = prog.value_fn.get(n as usize) else {
            return true;
        };
        let Some(v) = prog
            .fns
            .get(g as usize)
            .and_then(|f| n.checked_sub(f.vbase))
        else {
            return true;
        };
        if !self.changing.contains_key(&g) {
            let found = self.changing_uses(g);
            self.changing.insert(g, found);
        }
        self.changing.get(&g).is_none_or(|c| c.contains(&v))
    }

    fn find_names(&mut self) -> Names<'c> {
        let prog = self.env.prog;
        let mut slots_of: FxHashMap<u32, Vec<u32>> = FxHashMap::default();
        for (s, sources) in self.t.slots.static_sources.iter().enumerate() {
            for &n in sources {
                slots_of.entry(n).or_default().push(s as u32);
            }
        }
        let mut readers: FxHashMap<u32, Vec<u32>> = FxHashMap::default();
        for (n, r) in self.st.res.iter() {
            for &x in &r.nodes {
                readers.entry(x).or_default().push(n);
            }
        }
        let mut changing_fields: FxHashSet<&'c str> = FxHashSet::default();
        for g in 0..prog.fns.len() as u32 {
            if prog.family_of_fn(g) != Some(LangFamily::Python) {
                continue;
            }
            let f: &'c Function = prog.func(g);
            if !f
                .values
                .iter()
                .any(|v| matches!(v.kind, ValueKind::Field { .. }))
            {
                continue;
            }
            let changing = self.changing_uses(g);
            for (i, v) in f.values.iter().enumerate() {
                if let ValueKind::Field { name, .. } = &v.kind
                    && changing.contains(&(i as u32))
                {
                    changing_fields.insert(name.as_str());
                }
            }
        }
        Names {
            slots_of,
            readers,
            changing_fields,
        }
    }

    /// The values of function `g` with a use that is no part of a replacing call that reads
    /// them.
    fn changing_uses(&self, g: u32) -> FxHashSet<ValueId> {
        let prog = self.env.prog;
        let f = prog.func(g);
        let mut out: FxHashSet<ValueId> = FxHashSet::default();
        let read: FxHashMap<CallId, usize> = (0..)
            .zip(&f.calls)
            .filter_map(|(i, c)| Some((i, self.reads(prog.gcall(g, i)?, g, c)?)))
            .collect();
        f.each_use(|v, how| {
            let is_read = match how {
                Use::Argument { call, index } if read.get(&call) == Some(&index) => f
                    .call(call)
                    .and_then(|c| c.args.get(index))
                    .is_some_and(|a| a.keyword.is_none() && a.spread.is_none()),
                _ => false,
            };
            if !is_read {
                out.insert(v);
            }
        });
        // The defaults of the parameters of the functions defined in it.
        let m = prog.fn_module(g);
        for k in &prog.module(m).functions {
            if k.parent.and_then(|p| prog.gfn(m, p)) == Some(g) {
                out.extend(k.params.iter().filter_map(|p| p.default));
            }
        }
        out
    }

    /// The position of the table a replacing call reads, or of the dict a call builds a table
    /// from.
    fn reads(&self, gc: u32, g: u32, call: &Call) -> Option<usize> {
        let info = self.calls.get(gc as usize)?;
        let fam = self.env.prog.family_of_fn(g)?;
        if !info.targets.is_empty() || info.callee_paths.is_empty() {
            return None;
        }
        let specs = self.env.specs;
        let of_path = |path: &str| -> Option<usize> {
            for (_, row) in specs.character_replacements(fam, path) {
                if row.form == ReplacementForm::Table
                    && let ArgRef::Pos(p) = row.replaced
                {
                    return Some(p as usize);
                }
            }
            (call.args.len() == 1 && specs.builds_table(fam, path)).then_some(0)
        };
        let mut out = None;
        for &p in &info.callee_paths {
            let at = of_path(self.t.paths.get(p))?;
            if out.is_some_and(|o| o != at) {
                return None;
            }
            out = Some(at);
        }
        out
    }
}
