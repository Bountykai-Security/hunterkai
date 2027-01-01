//! Fields whose values a library checks before the code reads them.
//!
//! A model of a validation library converts each declared field to its type when an object is
//! built ([`hunterkai_specs::checked_types`]). So a field declared as a number, a UUID, a date
//! or a member of an enumeration holds no text of whoever sent the object, and a read of it
//! takes nothing from the object as a whole ([`CheckedFields::read`]). What the code
//! itself stores into the field reaches the read through the field's slots, as for any other
//! field.
//!
//! The answer is given only where the code shows it:
//!
//! * the object is a parameter declared as a model, the `self` of a method of one, the result of
//!   calling the model's class, a field another model declares as one, an element of a declared
//!   collection of models, or a merge of such values;
//! * every class the object may be of, the declared one and its subclasses in the scan, declares
//!   the field with a checked type, and no call puts a value of the code's own in its place
//!   ([`hunterkai_specs::checked_types::Replacement`]).
//!
//! Every other read keeps the taint of the whole object. A field declared as a text does too, but
//! it holds no object ([`FieldRead::Text`], see `texts`).

use hunterkai_core::LangFamily;
use hunterkai_ir::{Call, Const, FunctionKind, ParamKind, StoreTarget, ValueKind};
use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::{SmallVec, smallvec};

use crate::bind::{Aliases, Static};
use crate::bounds::Bound;
use crate::classes::Hierarchy;
use crate::facts::{Ent, Facts, NodeFacts};
use crate::paths::PathId;
use crate::resolve::{Env, Tables};
use crate::texts::names_path;

/// Most values followed from the object of one field read to the declarations that say what it
/// is; past it the read keeps the taint of the whole object.
const MAX_MODEL_VISITS: usize = 32;

/// True when every type an annotation may name is a checked type, and no call among its
/// metadata replaces the value. A class of the scan counts when it inherits a checked type, or
/// is an enumeration that takes only the members it lists.
pub(crate) fn is_checked_type(
    env: &Env<'_, '_>,
    t: &Tables,
    h: &Hierarchy,
    fam: LangFamily,
    declared: &Facts,
    metadata: &[PathId],
) -> bool {
    let checked = env.specs.checked_types(fam);
    let is_type = |p: &PathId| checked.is_type(t.paths.get(*p));
    let is_checked_class = |class: u32| {
        let bases = &h.ext[class as usize].paths;
        let open = || {
            checked.open_enumeration_methods().iter().any(|m| {
                t.names
                    .lookup(m)
                    .is_some_and(|n| h.lookup(class, n).is_some())
            })
        };
        bases.iter().any(is_type)
            || (bases
                .iter()
                .any(|&p| checked.is_enumeration(t.paths.get(p)))
                && !open())
    };
    !declared.is_empty()
        && !at_cap(env, declared)
        && declared
            .ents
            .iter()
            .all(|e| matches!(*e, Ent::Instance { class, .. } if is_checked_class(class)))
        && declared
            .paths
            .iter()
            .all(|p| is_type(p) || inherited(h, declared, p))
        && !is_replaced(env, t, fam, metadata)
}

/// True when every type an annotation may name is one whose values are texts, or lists of them,
/// and no call among its metadata replaces the value or hands it to a function.
pub(crate) fn is_text_type(
    env: &Env<'_, '_>,
    t: &Tables,
    fam: LangFamily,
    declared: &Facts,
    metadata: &[PathId],
) -> bool {
    let checked = env.specs.checked_types(fam);
    !declared.is_empty()
        && !at_cap(env, declared)
        && declared.ents.is_empty()
        && declared
            .paths
            .iter()
            .all(|&p| checked.is_text(t.paths.get(p)))
        && !is_replaced(env, t, fam, metadata)
        && !metadata.iter().any(|&p| {
            let path = t.paths.get(p);
            let path = path.strip_suffix("()").unwrap_or(path);
            checked.conversions(path).next().is_some()
        })
}

/// Most values visited for what one function returns or stores.
const MAX_RETURNED_VISITS: usize = 64;

/// Which fields of the object that function `g` gets may hold something else than a text after
/// it, when they held one before: those it stores another value into. `None` when it returns
/// something else than what it gets or a text, or writes under a name it computes.
fn converted_fields<'a>(
    env: &Env<'_, 'a>,
    t: &Tables,
    facts: &NodeFacts,
    g: u32,
) -> Option<Vec<&'a str>> {
    let prog = env.prog;
    let f = prog.func(g);
    let is_param = |v: u32| matches!(f.value(v).map(|v| &v.kind), Some(ValueKind::Param { .. }));
    let mut out = Vec::new();
    for s in &f.stores {
        match &s.target {
            StoreTarget::Field { base, name } if is_param(*base) => {
                if !are_texts(env, t, facts, g, vec![s.value]) {
                    out.push(name.as_str());
                }
            }
            StoreTarget::Index { base, .. } if is_param(*base) => return None,
            _ => {}
        }
    }
    are_texts(env, t, facts, g, prog.returned(g).to_vec()).then_some(out)
}

/// True when each of these values of function `g` is a parameter as the function got it, a
/// constant, a text built there, or what a method gives that makes texts (`value.strip()`).
fn are_texts(env: &Env<'_, '_>, t: &Tables, facts: &NodeFacts, g: u32, mut work: Vec<u32>) -> bool {
    let prog = env.prog;
    let f = prog.func(g);
    let Some(fam) = prog.family_of_fn(g) else {
        return false;
    };
    let mut seen: Vec<u32> = Vec::new();
    while let Some(v) = work.pop() {
        if seen.contains(&v) {
            continue;
        }
        if seen.len() >= MAX_RETURNED_VISITS {
            if let Some(n) = prog.node(g, v) {
                env.hits.note(Bound::ReturnedVisits, n);
            }
            return false;
        }
        seen.push(v);
        match f.value(v).map(|v| &v.kind) {
            Some(ValueKind::Param { .. } | ValueKind::Const { .. } | ValueKind::Concat { .. }) => {}
            Some(ValueKind::Phi { inputs } | ValueKind::Select { inputs }) => work.extend(inputs),
            Some(ValueKind::Checked { value, .. }) => work.push(*value),
            Some(ValueKind::Call { call }) => {
                let callee = f.call(*call).and_then(|c| prog.node(g, c.callee));
                let callee = callee.and_then(|c| facts.get(c as usize));
                let makes_text = |&p: &PathId| {
                    let path = t.paths.get(p);
                    let rows = env.specs.propagators(fam, path);
                    rows.iter().any(|r| names_path(&r.texts, path))
                };
                let known = callee.is_some_and(|f| {
                    f.ents.is_empty() && !f.paths.is_empty() && f.paths.iter().all(makes_text)
                });
                if !known {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

/// True when an item of an annotation's metadata puts a value of the code's own in the place of
/// the declared one.
fn is_replaced(env: &Env<'_, '_>, t: &Tables, fam: LangFamily, metadata: &[PathId]) -> bool {
    let checked = env.specs.checked_types(fam);
    metadata.iter().any(|&p| {
        let path = t.paths.get(p);
        checked
            .replacements(path.strip_suffix("()").unwrap_or(path))
            .any(<[_]>::is_empty)
    })
}

/// True when the facts of a value may have been cut, so something they do not say may hold.
pub(crate) fn at_cap(env: &Env<'_, '_>, f: &Facts) -> bool {
    f.ents.len() >= env.cap() || f.paths.len() >= env.cap()
}

/// True when API path `p` is only what a class of the scan among `f` inherits from.
fn inherited(h: &Hierarchy, f: &Facts, p: &PathId) -> bool {
    f.ents.iter().any(|e| {
        matches!(*e, Ent::Instance { class, .. } | Ent::Class(class)
            if h.ext[class as usize].paths.contains(p))
    })
}

/// Classes of the scan, sorted and unique.
type Classes = SmallVec<[u32; 2]>;

/// What a model declares one of its fields as.
#[derive(Clone, Debug, Default)]
struct Declared {
    /// A checked type.
    checked: bool,
    /// A type whose values are texts.
    text: bool,
    /// The models whose objects, or collections of them, the field holds; empty when it may
    /// hold anything else.
    models: Classes,
}

/// What a read of a field gives, as far as the library that built the object checked it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FieldRead {
    /// A value of a checked type, which holds nothing of what the object was built from.
    Checked,
    /// A text, or a list of texts.
    Text,
    /// Whatever the object holds.
    Unchecked,
}

/// One walk from the object of a field read.
#[derive(Default)]
struct Walk {
    visits: usize,
    /// The values the walk is inside of: a value built from itself is not known.
    on_path: SmallVec<[u32; 8]>,
    cut: bool,
}

/// The models of a scan and what they declare their fields as.
#[derive(Default)]
pub(crate) struct CheckedFields<'a> {
    /// Per class of the scan: true for a model. Empty when the scan has none.
    models: Vec<bool>,
    aliases: Aliases,
    /// Field name -> the classes that declare it, each with the place of the declaration in the
    /// class, in class order.
    declaring: FxHashMap<&'a str, Vec<(u32, u32)>>,
    /// Field name -> the models a method of which replaces it.
    replacing: FxHashMap<String, Vec<u32>>,
    /// The models a method of which may replace any field.
    replacing_any: Vec<u32>,
    /// Field name -> the models a method of which may make something else of a text in it.
    converting: FxHashMap<String, Vec<u32>>,
    /// The models a method of which may do so with any field.
    converting_any: Vec<u32>,
    /// Values handed to a call that may write any field of them.
    rewritten: FxHashSet<u32>,
    /// What each field of a model was found to be declared as.
    answers: FxHashMap<(u32, &'a str), Declared>,
}

impl<'a> CheckedFields<'a> {
    /// The models of the program, once binding is over.
    pub fn new(env: &Env<'_, 'a>, t: &Tables, st: &Static, facts: &NodeFacts) -> CheckedFields<'a> {
        let prog = env.prog;
        let models: Vec<bool> = prog
            .classes
            .iter()
            .zip(&st.h.ext)
            .map(|(info, bases)| {
                let fam = prog.fam.get(info.module as usize).copied().flatten();
                fam.is_some_and(|fam| {
                    let checked = env.specs.checked_types(fam);
                    bases
                        .paths
                        .iter()
                        .any(|&p| checked.is_model(t.paths.get(p)))
                })
            })
            .collect();
        if !models.contains(&true) {
            return CheckedFields::default();
        }
        let mut out = CheckedFields {
            models,
            aliases: Static::aliases(env),
            ..Default::default()
        };
        for (c, info) in prog.classes.iter().enumerate() {
            for (i, f) in info.class.fields.iter().enumerate() {
                out.declaring
                    .entry(f.name.as_str())
                    .or_default()
                    .push((c as u32, i as u32));
            }
        }
        out.find_replacements(env, t, st, facts);
        out
    }

    /// Find the calls that put a value of the code's own in the place of a checked one: the
    /// decorators of the models' methods, and the calls that are handed an object.
    fn find_replacements(&mut self, env: &Env<'_, 'a>, t: &Tables, st: &Static, facts: &NodeFacts) {
        let prog = env.prog;
        let converts = |g: u32, call: &Call| -> bool {
            let (Some(fam), Some(callee)) = (prog.family_of_fn(g), prog.node(g, call.callee))
            else {
                return false;
            };
            let checked = env.specs.checked_types(fam);
            facts[callee as usize].paths.iter().any(|&p| {
                checked.conversions(t.paths.get(p)).any(|when| {
                    when.iter()
                        .all(|c| crate::rules::condition_holds(env, t, st, call, g, c))
                })
            })
        };
        // Whether a path names such a call at all, asked once per path.
        let mut named: FxHashMap<PathId, bool> = FxHashMap::default();
        let mut replaces = |g: u32, call: &Call| -> bool {
            let (Some(fam), Some(callee)) = (prog.family_of_fn(g), prog.node(g, call.callee))
            else {
                return false;
            };
            let checked = env.specs.checked_types(fam);
            facts[callee as usize].paths.iter().any(|&p| {
                *named
                    .entry(p)
                    .or_insert_with(|| checked.replacements(t.paths.get(p)).next().is_some())
                    && checked.replacements(t.paths.get(p)).any(|when| {
                        when.iter()
                            .all(|c| crate::rules::condition_holds(env, t, st, call, g, c))
                    })
            })
        };
        for gc in 0..prog.n_calls() {
            let g = prog.call_fn[gc as usize];
            let call = prog.call(gc);
            if replaces(g, call) {
                let args = call.args.iter().filter_map(|a| prog.node(g, a.value));
                self.rewritten.extend(args);
            }
        }
        for (c, info) in prog.classes.iter().enumerate() {
            if !self.models[c] {
                continue;
            }
            for &m in &info.class.methods {
                let Some(method) = prog.gfn(info.module, m) else {
                    continue;
                };
                let f = prog.func(method);
                let Some(g) = f.parent.and_then(|p| prog.gfn(info.module, p)) else {
                    continue;
                };
                for call in f
                    .decorators
                    .iter()
                    .filter_map(|d| prog.func(g).call(d.call?))
                {
                    let (by_name, any) = if replaces(g, call) {
                        (&mut self.replacing, &mut self.replacing_any)
                    } else if converts(g, call) {
                        if let Some(fields) = converted_fields(env, t, facts, method) {
                            for name in fields {
                                let by = self.converting.entry(name.to_owned()).or_default();
                                by.push(c as u32);
                            }
                            continue;
                        }
                        (&mut self.converting, &mut self.converting_any)
                    } else {
                        continue;
                    };
                    let names: Option<Vec<String>> = call
                        .args
                        .iter()
                        .filter(|a| a.keyword.is_none())
                        .map(|a| {
                            prog.node(g, a.value)
                                .and_then(|n| crate::rules::const_str_of(env, n))
                                .filter(|name| name != "*")
                        })
                        .collect();
                    match names {
                        Some(names) if !names.is_empty() => {
                            for name in names {
                                by_name.entry(name).or_default().push(c as u32);
                            }
                        }
                        _ => any.push(c as u32),
                    }
                }
            }
        }
    }

    /// What `read`, a read of field `name` of value `base`, gives, when a library checked the
    /// field against its declared type (see the module docs).
    #[allow(clippy::too_many_arguments)]
    pub fn read(
        &mut self,
        env: &Env<'_, 'a>,
        t: &mut Tables,
        st: &Static,
        facts: &NodeFacts,
        read: u32,
        base: u32,
        name: &'a str,
    ) -> FieldRead {
        if self.models.is_empty() {
            return FieldRead::Unchecked;
        }
        let mut walk = Walk::default();
        let held = self.held(env, t, st, facts, base, &mut walk);
        if walk.cut {
            env.hits.note(Bound::ModelVisits, read);
        }
        let Some(models) = held else {
            return FieldRead::Unchecked;
        };
        let (mut checked, mut text) = (true, true);
        for c in models {
            let declared = self.field(env, t, st, c, name);
            checked &= declared.checked;
            text &= declared.checked || declared.text;
        }
        match (checked, text) {
            (true, _) => FieldRead::Checked,
            (false, true) => FieldRead::Text,
            (false, false) => FieldRead::Unchecked,
        }
    }

    /// The models whose objects, or collections of them, a value holds: at least one, or `None`
    /// when it may hold anything else.
    fn held(
        &mut self,
        env: &Env<'_, 'a>,
        t: &mut Tables,
        st: &Static,
        facts: &NodeFacts,
        node: u32,
        walk: &mut Walk,
    ) -> Option<Classes> {
        if walk.on_path.contains(&node) || self.rewritten.contains(&node) {
            return None;
        }
        if walk.visits >= MAX_MODEL_VISITS {
            walk.cut = true;
            return None;
        }
        walk.visits += 1;
        walk.on_path.push(node);
        let held = self.held_by_kind(env, t, st, facts, node, walk);
        walk.on_path.pop();
        held
    }

    fn held_by_kind(
        &mut self,
        env: &Env<'_, 'a>,
        t: &mut Tables,
        st: &Static,
        facts: &NodeFacts,
        node: u32,
        walk: &mut Walk,
    ) -> Option<Classes> {
        let prog = env.prog;
        let g = *prog.value_fn.get(node as usize)?;
        let f = prog.func(g);
        match &f.value(node - prog.fns[g as usize].vbase)?.kind {
            ValueKind::Param { param } => match f.params.get(*param as usize)?.kind {
                ParamKind::Positional | ParamKind::KeywordOnly => {
                    self.named(env, st, st.ann.get(&node)?, |e| match e {
                        Ent::Instance { class, .. } => Some(class),
                        _ => None,
                    })
                }
                ParamKind::Receiver
                    if matches!(f.kind, FunctionKind::Method | FunctionKind::Getter) =>
                {
                    let class = st.this_class[g as usize]?;
                    self.models[class as usize].then(|| smallvec![class])
                }
                _ => None,
            },
            ValueKind::Call { call } => {
                let callee = prog.node(g, f.call(*call)?.callee)?;
                self.named(env, st, &facts[callee as usize], |e| match e {
                    Ent::Class(class) => Some(class),
                    _ => None,
                })
            }
            ValueKind::Field { base, name } => {
                let outer = self.held(env, t, st, facts, prog.node(g, *base)?, walk)?;
                let mut out = Classes::new();
                for c in outer {
                    let inner = self.field(env, t, st, c, name).models;
                    if inner.is_empty() {
                        return None;
                    }
                    add_all(&mut out, &inner);
                }
                Some(out)
            }
            ValueKind::Iter { iterable: value } | ValueKind::Checked { value, .. } => {
                self.held(env, t, st, facts, prog.node(g, *value)?, walk)
            }
            ValueKind::Phi { inputs } | ValueKind::Select { inputs } => {
                let mut out = Classes::new();
                for &i in inputs {
                    // `None` has no fields to read.
                    if matches!(f.value(i)?.kind, ValueKind::Const { value: Const::Null }) {
                        continue;
                    }
                    let one = self.held(env, t, st, facts, prog.node(g, i)?, walk)?;
                    add_all(&mut out, &one);
                }
                (!out.is_empty()).then_some(out)
            }
            _ => None,
        }
    }

    /// The classes `class_of` finds in some facts, when all of them are models and the facts say
    /// nothing else.
    fn named(
        &self,
        env: &Env<'_, '_>,
        st: &Static,
        f: &Facts,
        class_of: impl Fn(Ent) -> Option<u32>,
    ) -> Option<Classes> {
        let mut out = Classes::new();
        for &e in &f.ents {
            let class = class_of(e).filter(|&c| self.models[c as usize])?;
            add_all(&mut out, &[class]);
        }
        let known =
            !out.is_empty() && !at_cap(env, f) && f.paths.iter().all(|p| inherited(&st.h, f, p));
        known.then_some(out)
    }

    /// What field `name` of an object of model `class`, or of a subclass of it, is declared as.
    fn field(
        &mut self,
        env: &Env<'_, 'a>,
        t: &mut Tables,
        st: &Static,
        class: u32,
        name: &'a str,
    ) -> Declared {
        if let Some(d) = self.answers.get(&(class, name)) {
            return d.clone();
        }
        let mut d = self
            .declarations(st, class, name)
            .and_then(|at| {
                let mut found = at.into_iter().map(|d| self.declaration(env, t, st, d));
                let first = found.next()?;
                Some(found.fold(first, |mut all, d| {
                    all.text = (all.checked || all.text) && (d.checked || d.text);
                    all.checked &= d.checked;
                    if d.models.is_empty() {
                        all.models.clear();
                    } else if !all.models.is_empty() {
                        add_all(&mut all.models, &d.models);
                    }
                    all
                }))
            })
            .unwrap_or_default();
        d.text &= !self.is_converted(st, class, name);
        self.answers.insert((class, name), d.clone());
        d
    }

    /// True when a method of `class`, of a class it inherits from or of one below it may make
    /// something else of a text in field `name`.
    fn is_converted(&self, st: &Static, class: u32, name: &str) -> bool {
        let by_name = self.converting.get(name).into_iter().flatten();
        let mut by = self.converting_any.iter().chain(by_name).peekable();
        by.peek().is_some()
            && st.h.lookup_orders(class).is_none_or(|orders| {
                let related: Vec<u32> = orders.flatten().copied().collect();
                by.any(|c| related.contains(c))
            })
    }

    /// The declarations of field `name` that count for an object of `class` or of a subclass of
    /// it: the first one along the lookup order of `class`, and those of the subclasses and of
    /// what else they inherit. `None` when there is none, when a class that is not a model makes
    /// one, when a call replaces the field, or when a list of classes was cut.
    fn declarations(&self, st: &Static, class: u32, name: &str) -> Option<Vec<(u32, u32)>> {
        let sites = self.declaring.get(name)?;
        let sites_of = |c: u32| {
            let from = sites.partition_point(|&(k, _)| k < c);
            sites[from..].iter().take_while(move |&&(k, _)| k == c)
        };
        let mut orders = st.h.lookup_orders(class)?;
        let own = orders.next()?;
        let first = own
            .iter()
            .copied()
            .find(|&c| sites_of(c).next().is_some())?;
        let mut below: Vec<u32> = orders
            .flatten()
            .copied()
            .filter(|c| !own.contains(c))
            .collect();
        below.sort_unstable();
        below.dedup();
        let related = |c: &u32| own.contains(c) || below.binary_search(c).is_ok();
        let replaced = |by: &[u32]| by.iter().any(related);
        if replaced(&self.replacing_any) || self.replacing.get(name).is_some_and(|by| replaced(by))
        {
            return None;
        }
        // Whichever list is shorter is walked: a base class of many models has many subclasses,
        // and a common name has many declarations.
        let mut out: Vec<(u32, u32)> = sites_of(first).copied().collect();
        if below.len() < sites.len() {
            out.extend(below.iter().flat_map(|&c| sites_of(c)).copied());
        } else {
            out.extend(sites.iter().filter(|(c, _)| below.binary_search(c).is_ok()));
        }
        out.iter()
            .all(|&(c, _)| self.models[c as usize])
            .then_some(out)
    }

    /// What one declaration says, by its class and place in it.
    fn declaration(
        &self,
        env: &Env<'_, '_>,
        t: &mut Tables,
        st: &Static,
        (class, field): (u32, u32),
    ) -> Declared {
        let prog = env.prog;
        let info = &prog.classes[class as usize];
        let field = &info.class.fields[field as usize];
        let (Some(annotation), Some(g), Some(fam)) = (
            field.annotation.as_ref().filter(|_| !field.is_static),
            prog.gfn(info.module, info.class.def_func),
            prog.fam[info.module as usize],
        ) else {
            return Declared::default();
        };
        let (facts, metadata) = Static::annotation_resolved(env, t, &self.aliases, g, annotation);
        if is_replaced(env, t, fam, &metadata) {
            return Declared::default();
        }
        Declared {
            checked: is_checked_type(env, t, &st.h, fam, &facts, &metadata),
            text: is_text_type(env, t, fam, &facts, &metadata),
            models: self
                .named(env, st, &facts, |e| match e {
                    Ent::Instance { class, .. } => Some(class),
                    _ => None,
                })
                .unwrap_or_default(),
        }
    }
}

/// Add `more` to a sorted, unique list of classes.
fn add_all(classes: &mut Classes, more: &[u32]) {
    crate::facts::merge_sorted(classes, more, usize::MAX);
}
