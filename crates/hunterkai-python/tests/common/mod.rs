//! Shared helpers for the hunterkai-python integration tests: lowering a snippet and checking the
//! structural invariants every lowered module must satisfy.

#![allow(dead_code)]

use hunterkai_core::Lang;
use hunterkai_ir::{
    BindingTarget, EntryKey, Formula, FunctionKind, Module, OpKind, StoreTarget, StrPart, ValueId,
    ValueKind, binary,
};

/// The parser depth limit the engine uses by default.
pub const MAX_DEPTH: u32 = 512;

/// Parse and lower `src` as the file `path`.
pub fn lower(src: &[u8], path: &str) -> Module {
    lower_with_depth(src, path, MAX_DEPTH)
}

pub fn lower_with_depth(src: &[u8], path: &str, max_depth: u32) -> Module {
    let parsed = hunterkai_parse::parse(Lang::Python, src, max_depth).expect("tree-sitter parses");
    let module = hunterkai_python::lower(&parsed, src, path);
    check_invariants(&module, src);
    module
}

/// Assert the structural invariants of a lowered module: every id refers to an existing
/// value, call, function, class, import or capture of the right arena; calls and params point
/// back at their values; every `Unknown` is listed as unsupported; the lowerer never failed; the
/// module reads back from its binary form as it is.
pub fn check_invariants(m: &Module, src: &[u8]) {
    let len = src.len() as u32;
    assert!(
        !m.unsupported.iter().any(|u| u.kind == "internal-error"),
        "the lowerer failed internally"
    );
    assert!(
        binary::decode(&binary::encode(m)).as_ref() == Ok(m),
        "the binary form"
    );
    let body = m.functions.first().expect("module body");
    assert_eq!(body.kind, FunctionKind::Module);
    assert_eq!(body.parent, None);
    for r in &m.partial_ranges {
        assert!(r.start < r.end, "empty partial range {r:?}");
        assert!(r.start <= len, "partial range {r:?} outside the file");
    }
    for w in m.partial_ranges.windows(2) {
        assert!(w[0].end < w[1].start, "partial ranges not merged: {w:?}");
    }
    let unsupported_spans: Vec<_> = m.unsupported.iter().map(|u| u.span).collect();
    for imp in &m.imports {
        assert!((imp.func as usize) < m.functions.len());
    }
    for b in &m.bindings {
        match b.target {
            BindingTarget::Function { func } => assert!((func as usize) < m.functions.len()),
            BindingTarget::Class { class } => assert!((class as usize) < m.classes.len()),
            BindingTarget::Value { value } => assert!((value as usize) < body.values.len()),
            BindingTarget::Import { import } => assert!((import as usize) < m.imports.len()),
        }
    }
    for c in &m.classes {
        let def = &m.functions[c.def_func as usize];
        for &b in &c.bases {
            assert!((b as usize) < def.values.len());
        }
        for d in &c.decorators {
            assert!((d.value as usize) < def.values.len());
        }
        for &f in &c.methods {
            assert!((f as usize) < m.functions.len());
        }
        for f in &c.fields {
            if let Some((fid, v)) = f.value {
                assert!((v as usize) < m.functions[fid as usize].values.len());
            }
        }
    }
    for (fi, f) in m.functions.iter().enumerate() {
        let n = f.values.len();
        let ok = |v: ValueId| (v as usize) < n;
        assert!(f.span.end_byte <= len, "function span outside the file");
        if fi > 0 {
            let parent = f
                .parent
                .expect("every function but the module body has a parent");
            assert!(
                (parent as usize) < fi,
                "functions are allocated in pre-order"
            );
            let pf = &m.functions[parent as usize];
            if let Some(dv) = f.def_value {
                assert_eq!(
                    pf.values[dv as usize].kind,
                    ValueKind::Func { func: fi as u32 },
                    "def_value of f{fi}"
                );
            }
            for d in &f.decorators {
                assert!((d.value as usize) < pf.values.len());
            }
            for p in &f.params {
                if let Some(d) = p.default {
                    assert!(
                        (d as usize) < pf.values.len(),
                        "defaults live in the parent"
                    );
                }
            }
        }
        for (pi, p) in f.params.iter().enumerate() {
            assert_eq!(
                f.values[p.value as usize].kind,
                ValueKind::Param { param: pi as u32 }
            );
        }
        for c in &f.captures {
            if let Some((ofid, ov)) = c.outer {
                assert!((ofid as usize) < m.functions.len());
                assert!((ov as usize) < m.functions[ofid as usize].values.len());
            }
        }
        for (vi, v) in f.values.iter().enumerate() {
            assert!(v.span().end_byte <= len, "value span outside the file");
            match &v.kind {
                ValueKind::Param { param } => assert!((*param as usize) < f.params.len()),
                ValueKind::Capture { capture } => assert!((*capture as usize) < f.captures.len()),
                ValueKind::Import { import } => assert!((*import as usize) < m.imports.len()),
                ValueKind::Func { func } => assert!((*func as usize) < m.functions.len()),
                ValueKind::Class { class } => assert!((*class as usize) < m.classes.len()),
                ValueKind::Phi { inputs } | ValueKind::Select { inputs } => {
                    assert!(inputs.iter().all(|&i| ok(i)));
                }
                ValueKind::Op { operands, .. } => assert!(operands.iter().all(|&i| ok(i))),
                ValueKind::Concat { parts } => {
                    for p in parts {
                        if let StrPart::Val { value } = p {
                            assert!(ok(*value) && (*value as usize) < vi);
                        }
                    }
                }
                ValueKind::Call { call } => {
                    assert_eq!(f.calls[*call as usize].result as usize, vi);
                }
                ValueKind::Field { base, .. } => assert!(ok(*base)),
                ValueKind::Index { base, key } => assert!(ok(*base) && ok(*key)),
                ValueKind::Container { entries, .. } => {
                    for e in entries {
                        assert!(ok(e.value));
                        if let Some(EntryKey::Computed { value }) = &e.key {
                            assert!(ok(*value));
                        }
                    }
                }
                ValueKind::Await { value } | ValueKind::Spread { value } => assert!(ok(*value)),
                ValueKind::Iter { iterable } => assert!(ok(*iterable)),
                ValueKind::Unpack { base, .. } => assert!(ok(*base)),
                ValueKind::Checked { value, check } => {
                    assert!(ok(*value) && (*value as usize) < vi);
                    assert!(
                        (*check as usize) < f.checks.len(),
                        "f{fi}.v{vi}: no check {check}"
                    );
                }
                ValueKind::Unknown { .. } => assert!(
                    unsupported_spans.contains(&v.span()),
                    "Unknown value f{fi}.v{vi} is not listed as unsupported"
                ),
                ValueKind::This
                | ValueKind::Super
                | ValueKind::Const { .. }
                | ValueKind::Global { .. } => {}
            }
        }
        assert!(f.sums.is_sorted(), "the sums of f{fi} are not sorted");
        for &s in &f.sums {
            assert!(
                matches!(&f.values[s as usize].kind,
                    ValueKind::Op { op: OpKind::Arith, operands } if operands.len() > 1),
                "f{fi}.v{s} is no sum"
            );
        }
        for c in &f.calls {
            assert!(ok(c.callee) && ok(c.result));
            assert!(c.receiver.is_none_or(ok));
            assert!(c.args.iter().all(|a| ok(a.value)));
            assert!(c.text.len() <= 200);
        }
        for s in &f.stores {
            assert!(ok(s.value));
            match &s.target {
                StoreTarget::Field { base, .. } => assert!(ok(*base)),
                StoreTarget::Index { base, key } => assert!(ok(*base) && ok(*key)),
                StoreTarget::Capture { capture } => assert!((*capture as usize) < f.captures.len()),
                StoreTarget::Global { .. } => {}
            }
        }
        assert!(f.returns.iter().all(|&r| ok(r)));
        assert!(
            f.converting.is_sorted(),
            "the converting texts of f{fi} are not sorted"
        );
        for &v in &f.converting {
            assert!(
                matches!(&f.values[v as usize].kind, ValueKind::Concat { .. }),
                "f{fi}.v{v} is no built text"
            );
        }
        let mut around: Vec<(u32, u32)> = Vec::new();
        for &(first, end) in &f.conditional {
            assert!(first < end && end as usize <= f.values.len(), "f{fi}");
            while around.last().is_some_and(|&(_, e)| e <= first) {
                around.pop();
            }
            let nested = around.last().is_none_or(|&(f, e)| f <= first && end <= e);
            assert!(nested, "f{fi}: {first}..{end} is neither nested nor apart");
            around.push((first, end));
        }
        for c in &f.checks {
            assert!(c.span.end_byte <= len, "check span outside the file");
            check_formula(&c.formula, &f.values, 0);
        }
    }
}

/// A check formula refers to values of its function, stays within the lowerer's depth bound,
/// and names a comparison only for a two-operand comparison value.
fn check_formula(formula: &Formula, values: &[hunterkai_ir::Value], depth: u32) {
    assert!(depth <= 16, "check formula nested too deeply");
    match formula {
        Formula::And { parts } | Formula::Or { parts } => {
            assert!(parts.len() >= 2, "a conjunction or disjunction of one part");
            for p in parts {
                check_formula(p, values, depth + 1);
            }
        }
        Formula::Not { part } => check_formula(part, values, depth + 1),
        Formula::Atom { value } => assert!((*value as usize) < values.len()),
        Formula::Compare { value, .. } => match values.get(*value as usize).map(|v| &v.kind) {
            Some(ValueKind::Op {
                op: OpKind::Compare,
                operands,
            }) => assert_eq!(
                operands.len(),
                2,
                "a comparison leaf of a chained comparison"
            ),
            other => panic!("a comparison leaf names {other:?}"),
        },
    }
}
