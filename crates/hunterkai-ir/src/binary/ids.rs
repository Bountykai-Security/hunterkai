//! Whether every id of a module names something the module holds.

use crate::*;

/// True when every id of the module is in range. A lowerer takes an id from the length of the
/// list it adds to, so this holds for every module one wrote.
pub(super) fn in_range(m: &Module) -> bool {
    let value_of = |f: FuncId, v: ValueId| m.function(f).is_some_and(|f| has(&f.values, v));
    let decorator = |f: FuncId, d: &Decorator| {
        value_of(f, d.value)
            && d.call
                .is_none_or(|c| m.function(f).is_some_and(|f| has(&f.calls, c)))
    };
    m.imports.iter().all(|i| has(&m.functions, i.func))
        && m.dynamic_imports
            .iter()
            .all(|d| value_of(d.func, d.specifier))
        && m.exports.iter().all(|e| match e.target {
            ExportTarget::Value { value } => value_of(0, value),
            ExportTarget::Local { .. } | ExportTarget::ReExport { .. } => true,
        })
        && m.bindings.iter().all(|b| match b.target {
            BindingTarget::Function { func } => has(&m.functions, func),
            BindingTarget::Class { class } => has(&m.classes, class),
            BindingTarget::Value { value } => value_of(0, value),
            BindingTarget::Import { import } => has(&m.imports, import),
        })
        && m.classes.iter().all(|c| {
            has(&m.functions, c.def_func)
                && c.bases.iter().all(|&v| value_of(c.def_func, v))
                && c.methods.iter().all(|&f| has(&m.functions, f))
                && c.decorators.iter().all(|d| decorator(c.def_func, d))
                && c.fields
                    .iter()
                    .all(|f| f.value.is_none_or(|(f, v)| value_of(f, v)))
        })
        && m.functions.iter().all(|f| {
            let own = |v: ValueId| has(&f.values, v);
            // What is evaluated where the function is defined; the module body has no such place.
            let outside = |v: ValueId| f.parent.is_some_and(|p| value_of(p, v));
            let decorator = |d: &Decorator| f.parent.is_some_and(|p| decorator(p, d));
            f.class.is_none_or(|c| has(&m.classes, c))
                && f.parent.is_none_or(|p| has(&m.functions, p))
                && f.def_value.is_none_or(outside)
                && f.params
                    .iter()
                    .all(|p| own(p.value) && p.default.is_none_or(|v| outside(v) || own(v)))
                && f.decorators.iter().all(decorator)
                && f.param_decorators
                    .iter()
                    .all(|d| has(&f.params, d.param) && decorator(&d.decorator))
                && [
                    &f.sums[..],
                    &f.answers,
                    &f.optional,
                    &f.returns,
                    &f.converting,
                    &f.deleted_from,
                    &f.also_used,
                ]
                .into_iter()
                .flatten()
                .all(|&v| own(v))
                && f.conditional
                    .iter()
                    .all(|&(first, end)| first <= end && end as usize <= f.values.len())
                && f.captures
                    .iter()
                    .all(|c| c.outer.is_none_or(|(f, v)| value_of(f, v)))
                && f.var_annotations.iter().all(|a| own(a.value))
                && f.type_aliases.iter().all(|a| own(a.value))
                && f.checks.iter().all(|c| formula(&c.formula, &own))
                && f.joined.iter().all(|j| own(j.value))
                && f.field_stores.objects.iter().all(|o| {
                    own(o.object)
                        && o.stores
                            .iter()
                            .all(|s| has(&f.stores, s.store) && s.reads.iter().all(|&v| own(v)))
                })
                && f.calls.iter().all(|c| {
                    own(c.callee)
                        && own(c.result)
                        && c.receiver.is_none_or(own)
                        && c.args.iter().all(|a| own(a.value))
                })
                && f.stores.iter().all(|s| {
                    own(s.value)
                        && match s.target {
                            StoreTarget::Field { base, .. } => own(base),
                            StoreTarget::Index { base, key } => own(base) && own(key),
                            StoreTarget::Global { .. } => true,
                            StoreTarget::Capture { capture } => has(&f.captures, capture),
                        }
                })
                && f.values.iter().all(|v| value(m, f, &v.kind))
        })
}

fn has<T>(list: &[T], id: u32) -> bool {
    (id as usize) < list.len()
}

fn formula(f: &Formula, own: &impl Fn(ValueId) -> bool) -> bool {
    match f {
        Formula::And { parts } | Formula::Or { parts } => parts.iter().all(|p| formula(p, own)),
        Formula::Not { part } => formula(part, own),
        Formula::Atom { value } | Formula::Compare { value, .. } => own(*value),
    }
}

fn value(m: &Module, f: &Function, kind: &ValueKind) -> bool {
    let own = |v: ValueId| has(&f.values, v);
    match kind {
        ValueKind::This
        | ValueKind::Super
        | ValueKind::Const { .. }
        | ValueKind::Global { .. }
        | ValueKind::Unknown { .. } => true,
        ValueKind::Param { param } => has(&f.params, *param),
        ValueKind::Capture { capture } => has(&f.captures, *capture),
        ValueKind::Import { import } => has(&m.imports, *import),
        ValueKind::Func { func } => has(&m.functions, *func),
        ValueKind::Class { class } => has(&m.classes, *class),
        ValueKind::Call { call } => has(&f.calls, *call),
        ValueKind::Phi { inputs }
        | ValueKind::Select { inputs }
        | ValueKind::Op {
            operands: inputs, ..
        } => inputs.iter().all(|&v| own(v)),
        ValueKind::Concat { parts } => parts.iter().all(|p| match p {
            StrPart::Lit { .. } => true,
            StrPart::Val { value } => own(*value),
        }),
        ValueKind::Container { entries, .. } => entries.iter().all(|e| {
            own(e.value)
                && match e.key {
                    Some(EntryKey::Computed { value }) => own(value),
                    Some(EntryKey::Name { .. } | EntryKey::Spread) | None => true,
                }
        }),
        ValueKind::Field { base, .. } | ValueKind::Unpack { base, .. } => own(*base),
        ValueKind::Index { base, key } => own(*base) && own(*key),
        ValueKind::Await { value }
        | ValueKind::Spread { value }
        | ValueKind::Iter { iterable: value } => own(*value),
        ValueKind::Checked { value, check } => own(*value) && has(&f.checks, *check),
    }
}
