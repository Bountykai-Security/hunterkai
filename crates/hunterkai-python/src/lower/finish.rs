//! Module bindings and class fields, from the binding sites of a module or class body.
//!
//! A site counts when its value can reach the end of the body: the final value of the name is
//! the site's value, or a phi merging that name's values that has it as an input. A name bound
//! at several sites that all reach the end (conditional definitions) gives one entry per site.

use hunterkai_ir::{Binding, BindingTarget, ClassField, TypeAnn, ValueId, ValueKind};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::annotation::is_class_var;
use crate::builder::{FnBuilder, SiteTarget};
use crate::env::{Interner, Slot, Sym};

/// The values of `name` that can reach the end of the body.
fn reaching(b: &FnBuilder, name: Sym) -> FxHashSet<ValueId> {
    let mut out = FxHashSet::default();
    let Some(Slot::Val(v)) = b.env.get(name) else {
        return out;
    };
    let mut stack = vec![v];
    while let Some(v) = stack.pop() {
        if !out.insert(v) {
            continue;
        }
        if b.phi_names.get(&v) == Some(&name)
            && let Some(ValueKind::Phi { inputs }) = b.kind_of(v)
        {
            stack.extend(inputs.iter().copied());
        }
    }
    out
}

struct Reach<'a> {
    b: &'a FnBuilder,
    cache: FxHashMap<Sym, FxHashSet<ValueId>>,
}

impl Reach<'_> {
    fn new(b: &FnBuilder) -> Reach<'_> {
        Reach {
            b,
            cache: FxHashMap::default(),
        }
    }

    fn reaches(&mut self, name: Sym, value: ValueId) -> bool {
        let b = self.b;
        self.cache
            .entry(name)
            .or_insert_with(|| reaching(b, name))
            .contains(&value)
    }
}

/// Which sites to report: a later site binding the same value to the same name replaces the
/// earlier one (`x = 1; y = x; x = y` reports `x` once, at `x = y`).
fn latest_sites(b: &FnBuilder) -> Vec<bool> {
    let mut seen: FxHashSet<(Sym, Option<ValueId>)> = FxHashSet::default();
    let mut keep = vec![false; b.sites.len()];
    for (i, site) in b.sites.iter().enumerate().rev() {
        let fresh = site.value.is_none() || seen.insert((site.name, site.value));
        if let Some(k) = keep.get_mut(i) {
            *k = fresh;
        }
    }
    keep
}

/// The module's bindings at the end of its body, in program order.
pub(crate) fn module_bindings(b: &FnBuilder, names: &Interner) -> Vec<Binding> {
    let mut reach = Reach::new(b);
    let mut out = Vec::new();
    let keep = latest_sites(b);
    for (site, keep) in b.sites.iter().zip(keep) {
        if !keep {
            continue;
        }
        let target = match (&site.target, site.value) {
            (SiteTarget::StarImport(import), _) => BindingTarget::Import { import: *import },
            (SiteTarget::AnnotationOnly, _) | (_, None) => continue,
            (target, Some(value)) => {
                if !reach.reaches(site.name, value) {
                    continue;
                }
                match target {
                    SiteTarget::Function(func) => BindingTarget::Function { func: *func },
                    SiteTarget::Class(class) => BindingTarget::Class { class: *class },
                    SiteTarget::Import(import) => BindingTarget::Import { import: *import },
                    _ => BindingTarget::Value { value },
                }
            }
        };
        out.push(Binding {
            name: names.name(site.name).into(),
            target,
            span: site.span,
        });
    }
    out
}

/// The fields of a class body, in program order: its attributes at the end of the body (not
/// its methods), and annotated declarations without a value. Annotated names without
/// `ClassVar` are instance fields; other attributes are class-level (`is_static`).
pub(crate) fn class_fields(b: &FnBuilder, names: &Interner) -> Vec<ClassField> {
    let mut reach = Reach::new(b);
    let keep = latest_sites(b);
    let reaches: Vec<bool> = b
        .sites
        .iter()
        .zip(keep)
        .map(|(site, keep)| match (&site.target, site.value) {
            (SiteTarget::Value | SiteTarget::Class(_) | SiteTarget::Import(_), Some(v)) => {
                keep && reach.reaches(site.name, v)
            }
            _ => false,
        })
        .collect();
    let with_value: FxHashSet<Sym> = b
        .sites
        .iter()
        .zip(&reaches)
        .filter(|(_, r)| **r)
        .map(|(s, _)| s.name)
        .collect();
    let mut declared: FxHashMap<Sym, &TypeAnn> = FxHashMap::default();
    for site in &b.sites {
        if site.target == SiteTarget::AnnotationOnly
            && let Some(a) = &site.annotation
        {
            declared.entry(site.name).or_insert(a);
        }
    }
    let mut out = Vec::new();
    let mut declared_emitted: FxHashSet<Sym> = FxHashSet::default();
    for (site, reaches) in b.sites.iter().zip(reaches) {
        let name = names.name(site.name).to_owned();
        match (&site.target, site.value) {
            (SiteTarget::AnnotationOnly, _) => {
                if with_value.contains(&site.name) || !declared_emitted.insert(site.name) {
                    continue;
                }
                out.push(ClassField {
                    name: name.into(),
                    value: None,
                    is_static: site
                        .annotation
                        .as_ref()
                        .is_some_and(|a| is_class_var(&a.text)),
                    annotation: site.annotation.clone(),
                    span: site.span,
                });
            }
            (_, Some(value)) if reaches => {
                let annotation = site
                    .annotation
                    .clone()
                    .or_else(|| declared.get(&site.name).map(|a| (*a).clone()));
                out.push(ClassField {
                    name: name.into(),
                    value: Some((b.fid, value)),
                    is_static: annotation.as_ref().is_none_or(|a| is_class_var(&a.text)),
                    annotation,
                    span: site.span,
                });
            }
            _ => {}
        }
    }
    out
}
