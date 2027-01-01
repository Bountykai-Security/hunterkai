//! Field stores no other reader of the field ever sees.
//!
//! The lowerers list the field stores a later store of the same function replaces before
//! anything but the reads written in between could see them
//! (`hunterkai_ir::field_stores`): `self.name = raw; self.name = clean(self.name)`. They know
//! the syntax of one file. This module checks what depends on the classes of the whole scan,
//! once, before binding, and from then on a store that passes is no store of the field: it
//! gives its value to the listed reads alone (`bind`, `graph`). A store that does not pass
//! stays what it was, one of the values every read of the field may see.
//!
//! # What must hold
//!
//! **The fields are plain.** Reading or writing a property runs code that sees the whole
//! object, and reading a method hands out the object with it. So none of the fields the
//! function touched on the object up to the last replacing store may be a method or a property
//! of a class the object may belong to, or, in Python, a class attribute that holds something
//! else than a literal (a descriptor). A field touched by a key that is not constant may be any
//! of them, so no class may have a property at all then.
//!
//! Those classes must be known: every one of their bases is a class of the scan (or Python's
//! `object`), none is decorated, the names in their bodies show what their attributes do
//! (`Class::changes_attributes`), and none defines a method that takes over attribute access,
//! creation or deletion ([`HOOKS`]). No other code may change them either: an attribute given to
//! a class by its name (`Job.name = property(...)`) counts like one of its body, and a class
//! that is handed to code that is not followed is not known (`class_uses`).
//!
//! **Nothing else holds the object.** The lowerer has shown it for the statements of the
//! function. What ran on the object before them must have kept it as well:
//!
//! * for an object the function builds, the constructors its class runs. Each must use its
//!   receiver only for plain fields, base constructors and calls of methods that do the same
//!   (`FieldStores::keeps_receiver`);
//! * for the receiver of a constructor that calls a base class's constructor, the constructors
//!   of the classes that call may reach.
//!
//! A call of a method runs the ones the classes define by its name only when no class body and
//! no other code gives a class something else by that name (`reset = other`,
//! `Job.reset = other`).
//!
//! **A constructor runs on a new object, and its exceptions lose it.** That holds where a class
//! is called. Python code may also call a constructor by its name (`super().__init__(...)`,
//! `job.__init__(...)`): in a subclass's constructor that has handed the object out before, in
//! a `try` that goes on with the half-built object, or on an object that exists already. A call
//! that is none of these is counted by the lowerer (`FieldStores::base_calls`), and what the
//! calling constructor did before it must have kept the object: the fields it touched are plain
//! (`FieldStores::before_base`), and the constructors it called first keep their receiver. Any
//! other call keeps every store of the classes it may construct, with all classes related to
//! them by inheritance (`class_uses`). JavaScript runs a constructor by `new` and `super` alone,
//! and a `super()` that throws leaves no object.
//!
//! **The variables of the function stay its own.** Python code that reads the variables of
//! other functions has every object they hold (`frame_readers`).
//!
//! A dict literal has no properties, and an object literal has those it writes and those code
//! gives every object of the language.
//!
//! The stores of test code are left as they are: test code changes the classes of the
//! application in ways the application never does.

use hunterkai_core::LangFamily;
use hunterkai_ir::field_stores::{ReplacedFields, TouchedFields};
use hunterkai_ir::{
    ContainerKind, Entry, EntryKey, Function, FunctionKind, Module, StoreTarget, ValueKind,
};
use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::SmallVec;

use crate::bounds::{Bound, BoundHits};
use crate::class_uses::{CONSTRUCTOR, ClassUses, attribute_key, is_plain_value, receiver_of};
use crate::classes::{Hierarchy, static_facts, static_names};
use crate::facts::{Ent, Facts};
use crate::frame_readers::reads_frames;
use crate::program::Program;
use crate::resolve::{Env, Tables};
use crate::test_code::TestCode;

/// Python methods that run on every attribute access, when an object is created or deleted, or
/// when a class is extended.
const HOOKS: [&str; 6] = [
    "__setattr__",
    "__getattribute__",
    "__getattr__",
    "__new__",
    "__del__",
    "__init_subclass__",
];

/// Python attributes that make a class run another constructor, or give it other bases, when
/// its body assigns them or other code gives them to it.
const REPLACES_CLASS: [&str; 3] = [CONSTRUCTOR, "__bases__", "__class__"];

/// Most methods followed from one constructor; past it, the constructor counts as handing its
/// object out.
const MAX_METHODS: usize = 64;

/// Most steps, on average for each value of the program, that checking the stores takes, and as
/// many that finding what the program does with its classes takes. Past them no store counts as
/// replaced.
const MAX_STEPS_PER_VALUE: u64 = 64;

/// The steps that are left of [`MAX_STEPS_PER_VALUE`].
pub(crate) struct Steps(u64);

impl Steps {
    pub fn new(prog: &Program<'_>) -> Steps {
        // Enough for a small program that is all one table of classes.
        Steps(MAX_STEPS_PER_VALUE * (prog.value_fn.len() as u64 + 10_000))
    }

    /// Use `n` steps; false when none were left.
    pub fn take(&mut self, n: usize) -> bool {
        let is_left = self.is_left();
        self.0 = self.0.saturating_sub(n as u64);
        is_left
    }

    /// True while there are steps left.
    fn is_left(&self) -> bool {
        self.0 > 0
    }
}

/// The replaced stores of the program.
#[derive(Debug, Default)]
pub(crate) struct Overwrites {
    /// Global store ids.
    replaced: FxHashSet<u32>,
    /// Field read (value node) -> the values (nodes) of the replaced stores it may see.
    seen_by: FxHashMap<u32, SmallVec<[u32; 1]>>,
    /// The functions in which a bound left stores out.
    pub hits: BoundHits,
}

impl Overwrites {
    /// Check every store the lowerers list.
    pub fn find(env: &Env<'_, '_>, t: &mut Tables, h: &Hierarchy) -> Overwrites {
        let prog = env.prog;
        let mut out = Overwrites::default();
        let mut cx = Cx {
            env,
            h,
            tests: TestCode::new(prog, env.opts),
            known: FxHashMap::default(),
            attributes: FxHashMap::default(),
            uses: None,
            reads_frames: None,
            steps: Steps::new(prog),
            cut: false,
        };
        for (g, info) in prog.fns.iter().enumerate() {
            let g = g as u32;
            // The lowerers compare names as they are written.
            if cx.tests.module(info.module) || prog.module(info.module).respelled_names {
                continue;
            }
            let found = &info.func.field_stores;
            if found.cut {
                out.hits.note(Bound::FieldOverwrites, g);
            }
            for o in &found.objects {
                let holds = cx.holds(t, g, o);
                if std::mem::take(&mut cx.cut) {
                    out.hits.note(Bound::FieldOverwrites, g);
                }
                if !holds {
                    continue;
                }
                for s in &o.stores {
                    let Some(value) = info
                        .func
                        .stores
                        .get(s.store as usize)
                        .and_then(|st| prog.node(g, st.value))
                    else {
                        continue;
                    };
                    out.replaced.insert(info.sbase + s.store);
                    for n in s.reads.iter().filter_map(|&r| prog.node(g, r)) {
                        let seen = out.seen_by.entry(n).or_default();
                        if !seen.contains(&value) {
                            seen.push(value);
                        }
                    }
                }
            }
        }
        out
    }

    /// True when store `gs` (global id) reaches no reader but those of
    /// [`Overwrites::seen_by`].
    #[inline]
    pub fn is_replaced(&self, gs: u32) -> bool {
        !self.replaced.is_empty() && self.replaced.contains(&gs)
    }

    /// The values of the replaced stores field read `n` may see.
    #[inline]
    pub fn seen_by(&self, n: u32) -> &[u32] {
        if self.seen_by.is_empty() {
            return &[];
        }
        self.seen_by.get(&n).map_or(&[], SmallVec::as_slice)
    }
}

struct Cx<'c, 'p> {
    env: &'c Env<'p, 'c>,
    h: &'c Hierarchy,
    tests: TestCode<'p>,
    /// Per class: whether its own definition shows how its instances' attributes work.
    known: FxHashMap<u32, bool>,
    /// Per class: the attributes its body gives something else than a literal
    /// ([`attribute_key`]).
    attributes: FxHashMap<u32, FxHashSet<&'c str>>,
    /// Found when the first object asks for it.
    uses: Option<ClassUses<'c>>,
    /// Whether the Python code of the scan may read the variables of any function
    /// (`frame_readers`), found when the first object of it asks.
    reads_frames: Option<bool>,
    steps: Steps,
    /// A bound was reached while deciding about the current object.
    cut: bool,
}

impl<'c> Cx<'c, '_> {
    /// Use `n` steps; false when none were left, so that the object is given up.
    fn spend(&mut self, n: usize) -> bool {
        let is_left = self.steps.take(n);
        self.cut |= !is_left;
        is_left
    }

    fn holds(&mut self, t: &mut Tables, g: u32, o: &ReplacedFields) -> bool {
        let prog = self.env.prog;
        let f = prog.func(g);
        if prog.family_of_fn(g) == Some(LangFamily::Python) && self.reads_frames() {
            return false;
        }
        let touched = Fields::of(&o.touched);
        match f.value(o.object).map(|v| &v.kind) {
            Some(ValueKind::Param { .. } | ValueKind::This) => {
                let Some(class) = f
                    .class
                    .filter(|_| f.kind == FunctionKind::Constructor)
                    .and_then(|c| prog.gclass(prog.fn_module(g), c))
                else {
                    return false;
                };
                let Some(all) = self.h.instance_classes(class, false) else {
                    self.cut = true;
                    return false;
                };
                if !self.plain(t, &all, &touched) || self.may_reenter(t, g, class, &all) {
                    return false;
                }
                let calls_base = f.values.iter().any(|v| matches!(v.kind, ValueKind::Super));
                !calls_base || self.base_constructors_keep(t, class, &all)
            }
            Some(ValueKind::Call { call }) => {
                let Some(callee) = f.call(*call).and_then(|c| prog.node(g, c.callee)) else {
                    return false;
                };
                let Some(classes) = self.classes_of(t, callee) else {
                    return false;
                };
                classes.into_iter().all(|class| {
                    let Some(all) = self.h.instance_classes(class, true) else {
                        self.cut = true;
                        return false;
                    };
                    self.plain(t, &all, &touched)
                        && all.iter().all(|&c| self.constructor_keeps(t, c, &all))
                })
            }
            Some(ValueKind::Container { container, entries }) => match container {
                ContainerKind::Dict => true,
                ContainerKind::Object => {
                    let m = prog.module(prog.fn_module(g));
                    entries.iter().all(|e| plain_entry(f, m, e))
                        && self.sees_all_uses(t, LangFamily::Js)
                        && {
                            let uses = self.uses(t);
                            let mut names = touched.names.iter();
                            names.all(|n| !uses.gives_any(LangFamily::Js, n))
                                && !(touched.any && uses.gives_any_a_name(LangFamily::Js))
                        }
                }
                _ => false,
            },
            _ => false,
        }
    }

    /// True when the constructor `g` of class `class` may run on an object that is not new, or
    /// that other code holds. `all` are the classes the object may have members of.
    fn may_reenter(&mut self, t: &mut Tables, g: u32, class: u32, all: &[u32]) -> bool {
        let prog = self.env.prog;
        if prog.family_of_fn(g) != Some(LangFamily::Python) {
            return false;
        }
        let h = self.h;
        // The constructor an object of this class has is this one, or one that comes before it
        // in the lookup order and may call it: never one of a class this one extends.
        let own: Vec<(u32, u32)> = all
            .iter()
            .filter(|&&c| !h.extends(class, c))
            .flat_map(|&c| self.constructors(t, c).iter().map(move |&k| (c, k)))
            .collect();
        let uses = self.uses(t);
        if h.comp
            .get(class as usize)
            .is_none_or(|&c| uses.constructs_again(c))
            || own
                .iter()
                .any(|&(_, k)| uses.may_run_on_unknown(prog.func(k)))
        {
            return true;
        }
        // A property that a constructor sets before it calls this one gets the object first, and
        // so does another constructor that it calls before this one.
        own.into_iter().any(|(c, k)| {
            let found = &prog.func(k).field_stores;
            let before = &found.before_base;
            !(before.is_empty() || self.plain(t, all, &Fields::of(before)))
                || found.base_calls > 1 && !self.base_constructors_keep(t, c, all)
        })
    }

    /// True when the constructors that one of class `c` may run by calling a base class's keep
    /// the object to themselves. `all` are the classes the object may have members of; none
    /// that extends `c` is a base class of it.
    fn base_constructors_keep(&mut self, t: &mut Tables, c: u32, all: &[u32]) -> bool {
        let h = self.h;
        self.spend(all.len())
            && all
                .iter()
                .filter(|&&b| b != c && !h.extends(b, c))
                .all(|&b| self.constructor_keeps(t, b, all))
    }

    /// Every definition of class `c`'s own constructor: a class body may hold several, under a
    /// condition.
    fn constructors(&self, t: &Tables, c: u32) -> &'c [u32] {
        let h = self.h;
        h.ctor
            .get(c as usize)
            .copied()
            .flatten()
            .and_then(|g| t.names.lookup(&self.env.prog.func(g).name))
            .and_then(|name| h.methods.get(c as usize)?.get(&name))
            .map_or(&[], Vec::as_slice)
    }

    fn reads_frames(&mut self) -> bool {
        if self.reads_frames.is_none() {
            self.reads_frames = Some(reads_frames(self.env.prog, &self.tests));
        }
        self.reads_frames == Some(true)
    }

    fn uses(&mut self, t: &mut Tables) -> &ClassUses<'c> {
        if self.uses.is_none() {
            self.uses = Some(ClassUses::find(self.env, t, self.h, &self.tests));
        }
        self.uses.get_or_insert_default()
    }

    /// The classes of the scan a value names by name resolution alone, when it can name
    /// nothing else.
    fn classes_of(&self, t: &mut Tables, node: u32) -> Option<SmallVec<[u32; 2]>> {
        let names = static_names(self.env, t, node, false);
        let Facts { paths, ents } = names.facts;
        let is_shown = !(names.cut || names.objects_cut) && names.rest.is_empty();
        if !is_shown || !paths.is_empty() || ents.is_empty() {
            return None;
        }
        ents.iter()
            .map(|e| match e {
                Ent::Class(c) => Some(*c),
                _ => None,
            })
            .collect()
    }

    /// True when an instance that has the members of all of `classes` has none of `fields` as
    /// anything but a plain field.
    fn plain(&mut self, t: &mut Tables, classes: &[u32], fields: &Fields<'_>) -> bool {
        self.spend(classes.len() * (1 + fields.names.len()))
            && classes.iter().all(|&c| {
                self.family(c).is_some_and(|fam| self.sees_all_uses(t, fam))
                    && self.known(t, c)
                    && !(fields.any && self.may_run_code(t, c))
                    && fields
                        .names
                        .iter()
                        .all(|name| self.is_plain_field(t, c, name))
            })
    }

    /// True when class `c` may have some field whose read or store runs code.
    fn may_run_code(&mut self, t: &mut Tables, c: u32) -> bool {
        let prog = self.env.prog;
        let is_accessor = |&g: &u32| {
            matches!(
                prog.func(g).kind,
                FunctionKind::Getter | FunctionKind::Setter
            )
        };
        let (Some(&comp), Some(methods)) =
            (self.h.comp.get(c as usize), self.h.methods.get(c as usize))
        else {
            return true;
        };
        if self.family(c) != Some(LangFamily::Js)
            || !self.spend(methods.len())
            || methods.values().flatten().any(is_accessor)
        {
            return true;
        }
        let uses = self.uses(t);
        uses.gives_a_name(comp) || uses.gives_any_a_name(LangFamily::Js)
    }

    /// The language of class `c`.
    fn family(&self, c: u32) -> Option<LangFamily> {
        let prog = self.env.prog;
        let class = prog.classes.get(c as usize)?;
        prog.fam.get(class.module as usize).copied().flatten()
    }

    /// False when a bound may have hidden what code of language `fam` does to its classes.
    fn sees_all_uses(&mut self, t: &mut Tables, fam: LangFamily) -> bool {
        let cut = self.uses(t).is_cut(fam);
        self.cut |= cut;
        !cut
    }

    /// True when other code gives class `c` or a class related to it attribute `name`.
    fn is_given(&mut self, t: &mut Tables, c: u32, name: &str) -> bool {
        let Some(&comp) = self.h.comp.get(c as usize) else {
            return true;
        };
        let fam = self.family(c);
        let uses = self.uses(t);
        uses.gives(comp, name) || fam.is_none_or(|fam| uses.gives_any(fam, name))
    }

    /// True when class `c` does not make `name` a method, a property or a descriptor.
    fn is_plain_field(&mut self, t: &mut Tables, c: u32, name: &str) -> bool {
        let is_method = self.methods_named(t, c, name).is_none_or(|m| !m.is_empty());
        if is_method || self.is_given(t, c, name) {
            return false;
        }
        match self.family(c) {
            Some(LangFamily::Python) => !self.is_attribute(c, name),
            fam => fam.is_some(),
        }
    }

    /// True when the body of class `c` gives attribute `name` something else than a literal.
    fn is_attribute(&mut self, c: u32, name: &str) -> bool {
        if !self.attributes.contains_key(&c) {
            let found = self.find_attributes(c);
            self.attributes.insert(c, found);
        }
        let attributes = self.attributes.get(&c);
        attributes.is_none_or(|a| a.contains(attribute_key(name)))
    }

    fn find_attributes(&mut self, c: u32) -> FxHashSet<&'c str> {
        let prog = self.env.prog;
        let Some(info) = prog.classes.get(c as usize) else {
            return FxHashSet::default();
        };
        let steps = &mut self.steps;
        let of_no_literal = info.class.fields.iter().filter(|f| {
            f.value.is_some_and(|(func, v)| {
                prog.gfn(info.module, func)
                    .is_none_or(|g| !is_plain_value(prog.func(g), v, steps))
            })
        });
        let found = of_no_literal.map(|f| attribute_key(&f.name)).collect();
        self.cut |= !self.steps.is_left();
        found
    }

    /// The methods of class `c` that `name` may stand for; `None` when no steps were left.
    fn methods_named(&mut self, t: &Tables, c: u32, name: &str) -> Option<SmallVec<[u32; 2]>> {
        let methods = self.h.methods.get(c as usize)?;
        let own = t.names.lookup(name).and_then(|id| methods.get(&id));
        let mut out: SmallVec<[u32; 2]> = own.into_iter().flatten().copied().collect();
        // Another text may stand for the same private name.
        let key = attribute_key(name);
        if name.starts_with('_') && key.starts_with("__") && !key.ends_with("__") {
            if !self.spend(methods.len()) {
                return None;
            }
            let prog = self.env.prog;
            let all = methods.values().flatten().copied();
            out.extend(all.filter(|&g| attribute_key(&prog.func(g).name) == key));
            out.sort_unstable();
            out.dedup();
        }
        Some(out)
    }

    /// True when class `c`'s own definition shows how the attributes of its instances work.
    fn known(&mut self, t: &mut Tables, c: u32) -> bool {
        if let Some(&k) = self.known.get(&c) {
            return k;
        }
        let k = self.find_known(t, c);
        self.known.insert(c, k);
        k
    }

    fn find_known(&mut self, t: &mut Tables, c: u32) -> bool {
        let prog = self.env.prog;
        let Some(info) = prog.classes.get(c as usize) else {
            return false;
        };
        let class = info.class;
        // What the parser could not read may be a member.
        if !class.decorators.is_empty()
            || class.changes_attributes
            || prog.in_partial_range(info.module, &class.span)
            || self.uses(t).handed_on(c)
        {
            return false;
        }
        // The number in `get 0x10()` names the field that `job[16]` reads.
        let defines_hook = self.h.methods.get(c as usize).is_none_or(|m| {
            m.values().flatten().any(|&g| {
                let name = prog.func(g).name.as_str();
                HOOKS.contains(&name) || name.starts_with(|c: char| c == '.' || c.is_ascii_digit())
            })
        });
        // Bound in the class body to a function defined elsewhere, or given to the class.
        let hooked = HOOKS
            .iter()
            .chain(&REPLACES_CLASS)
            .any(|name| class.fields.iter().any(|f| f.name == *name) || self.is_given(t, c, name));
        if defines_hook || hooked {
            return false;
        }
        let Some(g) = prog.gfn(info.module, class.def_func) else {
            return false;
        };
        class.bases.iter().all(|&b| {
            let Some(n) = prog.node(g, b) else {
                return false;
            };
            self.classes_of(t, n).is_some() || self.is_root_class(t, n)
        })
    }

    /// Python's `object`, the base every class has.
    fn is_root_class(&self, t: &mut Tables, node: u32) -> bool {
        let is_object = matches!(
            self.env.prog.value(node).map(|v| &v.kind),
            Some(ValueKind::Global { name }) if name == "object"
        );
        is_object && {
            let facts = static_facts(self.env, t, node);
            facts.ents.is_empty()
                && !facts.paths.is_empty()
                && facts
                    .paths
                    .iter()
                    .all(|&p| matches!(t.paths.get(p), "object" | "builtins.object"))
        }
    }

    /// True when class `c` has no constructor of its own, or one that keeps the object it runs
    /// on to itself. `all` are the classes the object may have members of.
    fn constructor_keeps(&mut self, t: &mut Tables, c: u32, all: &[u32]) -> bool {
        self.constructors(t, c).iter().all(|&g| {
            let f = self.env.prog.func(g);
            let Some(methods) = &f.field_stores.keeps_receiver else {
                return false;
            };
            f.decorators.is_empty()
                && self.spend(f.values.len())
                && self.plain(t, all, &receiver_fields(f))
                && self.methods_keep(t, methods.iter().map(String::as_str), all)
        })
    }

    /// True when calling the methods `names` on the object hands it to nothing else, whichever
    /// of the classes `all` they come from.
    fn methods_keep<'n>(
        &mut self,
        t: &mut Tables,
        names: impl Iterator<Item = &'n str>,
        all: &[u32],
    ) -> bool {
        let mut seen: FxHashSet<u32> = FxHashSet::default();
        let mut open: Vec<u32> = Vec::new();
        for name in names {
            if !self.add_targets(t, name, all, &mut open) {
                return false;
            }
        }
        while let Some(h) = open.pop() {
            if !seen.insert(h) {
                continue;
            }
            if seen.len() > MAX_METHODS {
                self.cut = true;
                return false;
            }
            let f = self.env.prog.func(h);
            // A class method or a static method does not get the object.
            if matches!(
                f.kind,
                FunctionKind::ClassMethod | FunctionKind::StaticMethod
            ) && f.decorators.len() <= 1
            {
                continue;
            }
            let Some(called) = &f.field_stores.keeps_receiver else {
                return false;
            };
            if f.kind != FunctionKind::Method
                || !f.decorators.is_empty()
                || !self.spend(f.values.len())
                || !self.plain(t, all, &receiver_fields(f))
            {
                return false;
            }
            for name in called {
                if !self.add_targets(t, name, all, &mut open) {
                    return false;
                }
            }
        }
        true
    }

    /// Add the methods `name` of the classes `all`; false when a call of it may run something
    /// else: there is none, or a class body or other code gives a class an attribute of that
    /// name (`reset = other`, `Job.reset = other`).
    fn add_targets(
        &mut self,
        t: &mut Tables,
        name: &str,
        all: &[u32],
        open: &mut Vec<u32>,
    ) -> bool {
        let before = open.len();
        for &c in all {
            if !self.spend(1) || self.is_given(t, c, name) || self.is_attribute(c, name) {
                return false;
            }
            let Some(methods) = self.methods_named(t, c, name) else {
                return false;
            };
            open.extend(methods);
        }
        open.len() > before
    }
}

/// Fields of an object that some code reads or writes.
struct Fields<'n> {
    names: Vec<&'n str>,
    /// One of them is not known.
    any: bool,
}

impl Fields<'_> {
    fn of(touched: &TouchedFields) -> Fields<'_> {
        Fields {
            names: touched.names.iter().map(String::as_str).collect(),
            any: touched.any,
        }
    }
}

/// The fields a method reads or writes on its receiver, sorted and unique: not the methods it
/// calls on it.
fn receiver_fields(f: &Function) -> Fields<'_> {
    let receiver = receiver_of(f);
    let on_receiver = |v: u32| {
        Some(v) == receiver || matches!(f.value(v).map(|v| &v.kind), Some(ValueKind::This))
    };
    let called: FxHashSet<u32> = f
        .calls
        .iter()
        .filter(|c| c.receiver.is_some_and(on_receiver))
        .map(|c| c.callee)
        .collect();
    let reads = f
        .values
        .iter()
        .enumerate()
        .filter_map(|(i, v)| match &v.kind {
            ValueKind::Field { base, name }
                if on_receiver(*base) && !called.contains(&(i as u32)) =>
            {
                Some(name.as_str())
            }
            _ => None,
        });
    let stores = f.stores.iter().filter_map(|s| match &s.target {
        StoreTarget::Field { base, name } if on_receiver(*base) => Some(name.as_str()),
        _ => None,
    });
    let mut names: Vec<&str> = reads.chain(stores).collect();
    names.sort_unstable();
    names.dedup();
    let mut by_key = f.values.iter().filter_map(|v| match &v.kind {
        ValueKind::Index { base, .. } => Some(*base),
        _ => None,
    });
    let mut stores = f.stores.iter().filter_map(|s| match &s.target {
        StoreTarget::Index { base, .. } => Some(*base),
        _ => None,
    });
    let any = by_key.any(on_receiver) || stores.any(on_receiver);
    Fields { names, any }
}

/// True for an entry of an object literal that is neither a getter, a setter nor the
/// prototype.
fn plain_entry(f: &Function, m: &Module, e: &Entry) -> bool {
    let prototype = matches!(&e.key, Some(EntryKey::Name { name }) if name == "__proto__");
    let accessor = match f.value(e.value).map(|v| &v.kind) {
        Some(ValueKind::Func { func }) => m
            .function(*func)
            .is_none_or(|f| matches!(f.kind, FunctionKind::Getter | FunctionKind::Setter)),
        _ => false,
    };
    !prototype && !accessor
}
