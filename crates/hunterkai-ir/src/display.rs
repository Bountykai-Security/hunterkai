//! A stable, human-readable dump of a [`Module`] for golden tests and debugging.
//!
//! The format is deterministic: one line per value, call, store and check, in arena order. Spans
//! print as `line:col`. Golden files compare this text, so change it only together with the
//! goldens.

use std::fmt::Write;

use crate::*;

/// Render a module as text.
pub fn dump(module: &Module) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "module {} ({})", module.module_name, module.path);
    for (i, imp) in module.imports.iter().enumerate() {
        let _ = writeln!(
            out,
            "  import#{i} {:?} local={} module={} member={} in f{}",
            imp.kind,
            imp.local,
            imp.module,
            imp.member.as_deref().unwrap_or("-"),
            imp.func
        );
    }
    for e in &module.exports {
        let _ = writeln!(out, "  export {} = {:?}", e.name, e.target);
    }
    for b in &module.bindings {
        let _ = writeln!(out, "  binding {} = {:?}", b.name, b.target);
    }
    for (i, c) in module.classes.iter().enumerate() {
        let _ = writeln!(
            out,
            "  class#{i} {} bases={:?} methods={:?} in f{}",
            c.qualname, c.bases, c.methods, c.def_func
        );
        for f in &c.fields {
            let _ = writeln!(
                out,
                "    field {} = {:?} static={}",
                f.name, f.value, f.is_static
            );
        }
    }
    for (fi, f) in module.functions.iter().enumerate() {
        dump_function(&mut out, fi, f);
    }
    if !module.partial_ranges.is_empty() {
        let _ = writeln!(out, "  partial {:?}", module.partial_ranges);
    }
    for u in &module.unsupported {
        let _ = writeln!(out, "  unsupported {} @{}", u.kind, pos(&u.span));
    }
    for d in &module.dynamic_imports {
        let _ = writeln!(
            out,
            "  dynamic-import f{} v{} @{}",
            d.func,
            d.specifier,
            pos(&d.span)
        );
    }
    out
}

fn pos(s: &hunterkai_core::Span) -> String {
    format!("{}:{}", s.start_line, s.start_col)
}

fn dump_function(out: &mut String, fi: usize, f: &Function) {
    let _ = writeln!(
        out,
        "  f{fi} {:?} {} parent={:?} class={:?}{}{}",
        f.kind,
        f.qualname,
        f.parent,
        f.class,
        if f.is_async { " async" } else { "" },
        if f.is_generator { " generator" } else { "" }
    );
    for p in &f.params {
        let _ = writeln!(
            out,
            "    param {} #{} {:?} v{} ann={} default={:?}",
            p.name,
            p.index,
            p.kind,
            p.value,
            ann_text(p.annotation.as_deref()),
            p.default
        );
    }
    for d in &f.decorators {
        let _ = writeln!(
            out,
            "    decorator {} v{} call={:?}",
            d.text, d.value, d.call
        );
    }
    for pd in &f.param_decorators {
        let d = &pd.decorator;
        let _ = writeln!(
            out,
            "    param-decorator #{} {} v{} call={:?}",
            pd.param, d.text, d.value, d.call
        );
    }
    for (i, c) in f.captures.iter().enumerate() {
        let _ = writeln!(out, "    capture#{i} {} outer={:?}", c.name, c.outer);
    }
    for (vi, v) in f.values.iter().enumerate() {
        let _ = writeln!(
            out,
            "    v{vi} = {} @{}",
            value_text(&v.kind),
            pos(&v.span())
        );
    }
    for (ci, c) in f.calls.iter().enumerate() {
        let args: Vec<String> = c
            .args
            .iter()
            .map(|a| {
                let mut s = format!("v{}", a.value);
                if let Some(k) = &a.keyword {
                    s = format!("{k}=") + &s;
                }
                match a.spread {
                    Some(SpreadKind::Positional) => format!("*{s}"),
                    Some(SpreadKind::Keyword) => format!("**{s}"),
                    None => s,
                }
            })
            .collect();
        let _ = writeln!(
            out,
            "    call#{ci} {:?} `{}` callee=v{} recv={} args=[{}] -> v{} @{}",
            c.kind,
            c.text,
            c.callee,
            c.receiver
                .map(|r| format!("v{r}"))
                .unwrap_or_else(|| "-".into()),
            args.join(", "),
            c.result,
            pos(&c.span)
        );
    }
    for s in &f.stores {
        let _ = writeln!(
            out,
            "    store {:?} <- v{}{} @{}",
            s.target,
            s.value,
            if s.augmented { " (augmented)" } else { "" },
            pos(&s.span)
        );
    }
    for v in &f.deleted_from {
        let _ = writeln!(out, "    deletes from v{v}");
    }
    for v in &f.also_used {
        let _ = writeln!(out, "    also uses v{v}");
    }
    for j in &f.joined {
        let _ = writeln!(out, "    v{} joined by {:?}", j.value, j.separator);
    }
    let fs = &f.field_stores;
    if let Some(methods) = &fs.keeps_receiver {
        let _ = writeln!(
            out,
            "    keeps its receiver, calling [{}]",
            methods.join(", ")
        );
    }
    if fs.base_calls > 0 {
        let _ = writeln!(out, "    calls {} base constructor(s) first", fs.base_calls);
    }
    if !fs.before_base.is_empty() {
        let touched = touched_text(&fs.before_base);
        let _ = writeln!(out, "    touches {touched} before a base constructor");
    }
    if fs.super_of_another {
        let _ = writeln!(out, "    calls super for another object");
    }
    for o in &fs.objects {
        for s in &o.stores {
            let _ = writeln!(
                out,
                "    replaced store#{} of v{} read by {:?} touching {}",
                s.store,
                o.object,
                s.reads,
                touched_text(&o.touched)
            );
        }
    }
    if fs.cut {
        let _ = writeln!(out, "    replaced stores cut");
    }
    for (i, c) in f.checks.iter().enumerate() {
        let _ = writeln!(
            out,
            "    check#{i} {} @{}",
            formula_text(&c.formula, 0),
            pos(&c.span)
        );
    }
    for a in &f.var_annotations {
        let _ = writeln!(
            out,
            "    var-annotation {} v{} ann={}",
            a.name,
            a.value,
            ann_text(Some(&a.annotation))
        );
    }
    for a in &f.type_aliases {
        let _ = writeln!(
            out,
            "    type-alias {} v{} ann={}",
            a.name,
            a.value,
            ann_text(Some(&a.annotation))
        );
    }
    if !f.returns.is_empty() {
        let r: Vec<String> = f.returns.iter().map(|v| format!("v{v}")).collect();
        let _ = writeln!(out, "    return {}", r.join(", "));
    }
}

/// The names of touched fields, then `any field` when one of them is not known.
fn touched_text(t: &field_stores::TouchedFields) -> String {
    let any = t.any.then_some("any field");
    let names = t.names.iter().map(String::as_str);
    names.chain(any).collect::<Vec<_>>().join(", ")
}

/// An annotation's main name (`-` when it has none), then its metadata when there is any:
/// `Session meta=[Depends()]`.
fn ann_text(a: Option<&TypeAnn>) -> String {
    let Some(a) = a else {
        return "-".into();
    };
    let name = a.name.as_deref().unwrap_or("-");
    if a.metadata.is_empty() {
        name.to_string()
    } else {
        format!("{name} meta=[{}]", a.metadata.join(", "))
    }
}

fn value_text(k: &ValueKind) -> String {
    match k {
        ValueKind::Param { param } => format!("param#{param}"),
        ValueKind::This => "this".into(),
        ValueKind::Super => "super".into(),
        ValueKind::Const {
            value: Const::Regex(regex),
        } => format!("const {regex:?}"),
        ValueKind::Const { value } => format!("const {value:?}"),
        ValueKind::Global { name } => format!("global {name}"),
        ValueKind::Capture { capture } => format!("capture#{capture}"),
        ValueKind::Import { import } => format!("import#{import}"),
        ValueKind::Func { func } => format!("func f{func}"),
        ValueKind::Class { class } => format!("class#{class}"),
        ValueKind::Phi { inputs } => format!("phi {}", ids(inputs)),
        ValueKind::Concat { parts } => {
            let p: Vec<String> = parts
                .iter()
                .map(|p| match p {
                    StrPart::Lit { text } => format!("{text:?}"),
                    StrPart::Val { value } => format!("v{value}"),
                })
                .collect();
            format!("concat [{}]", p.join(", "))
        }
        ValueKind::Call { call } => format!("call#{call}"),
        ValueKind::Field { base, name } => format!("v{base}.{name}"),
        ValueKind::Index { base, key } => format!("v{base}[v{key}]"),
        ValueKind::Container { container, entries } => {
            let e: Vec<String> = entries
                .iter()
                .map(|e| match &e.key {
                    None => format!("v{}", e.value),
                    Some(EntryKey::Name { name }) => format!("{name}: v{}", e.value),
                    Some(EntryKey::Computed { value }) => format!("[v{value}]: v{}", e.value),
                    Some(EntryKey::Spread) => format!("...v{}", e.value),
                })
                .collect();
            format!("{container:?} {{{}}}", e.join(", "))
        }
        ValueKind::Op { op, operands } => format!("op {op:?} {}", ids(operands)),
        ValueKind::Select { inputs } => format!("select {}", ids(inputs)),
        ValueKind::Await { value } => format!("await v{value}"),
        ValueKind::Iter { iterable } => format!("iter v{iterable}"),
        ValueKind::Unpack { base, index } => format!("unpack v{base}[{index}]"),
        ValueKind::Spread { value } => format!("spread v{value}"),
        ValueKind::Checked { value, check } => format!("checked v{value} by check#{check}"),
        ValueKind::Unknown { what } => format!("unknown {what}"),
    }
}

/// Formulas nested deeper than this print as `...` (the lowerer writes far shallower ones).
const MAX_FORMULA_TEXT_DEPTH: u32 = 32;

/// A check's formula: `and(...)`, `or(...)`, `not(...)`, a value (`v4`) or a comparison
/// (`in v7`).
fn formula_text(f: &Formula, depth: u32) -> String {
    if depth >= MAX_FORMULA_TEXT_DEPTH {
        return "...".into();
    }
    let list = |name: &str, parts: &[Formula]| {
        let p: Vec<String> = parts.iter().map(|x| formula_text(x, depth + 1)).collect();
        format!("{name}({})", p.join(", "))
    };
    match f {
        Formula::And { parts } => list("and", parts),
        Formula::Or { parts } => list("or", parts),
        Formula::Not { part } => format!("not({})", formula_text(part, depth + 1)),
        Formula::Atom { value } => format!("v{value}"),
        Formula::Compare { op, value } => format!("{} v{value}", compare_text(*op)),
    }
}

fn compare_text(op: CompareOp) -> &'static str {
    match op {
        CompareOp::Eq => "==",
        CompareOp::NotEq => "!=",
        CompareOp::Less => "<",
        CompareOp::LessEq => "<=",
        CompareOp::Greater => ">",
        CompareOp::GreaterEq => ">=",
        CompareOp::In => "in",
        CompareOp::NotIn => "not in",
        CompareOp::Is => "is",
        CompareOp::IsNot => "is not",
    }
}

fn ids(v: &[ValueId]) -> String {
    let s: Vec<String> = v.iter().map(|i| format!("v{i}")).collect();
    format!("[{}]", s.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dumps_a_tiny_module() {
        let m = Module {
            path: "a.py".into(),
            lang: Some(hunterkai_core::Lang::Python),
            module_name: "a".into(),
            functions: vec![Function {
                name: "<module>".into(),
                qualname: "a".into(),
                values: vec![
                    Value {
                        kind: ValueKind::Global {
                            name: "input".into(),
                        },
                        span: Default::default(),
                    },
                    Value {
                        kind: ValueKind::Call { call: 0 },
                        span: Default::default(),
                    },
                ],
                calls: vec![Call {
                    callee: 0,
                    receiver: None,
                    method: None,
                    args: vec![],
                    result: 1,
                    kind: CallKind::Plain,
                    text: "input".into(),
                    span: Default::default(),
                }],
                ..Default::default()
            }],
            ..Default::default()
        };
        let text = dump(&m);
        assert!(text.contains("v0 = global input"));
        assert!(text.contains("call#0 Plain `input` callee=v0"));
        // Optional sections print nothing when empty.
        assert!(!text.contains("param-decorator"));
        assert!(!text.contains("var-annotation"));
    }

    #[test]
    fn dumps_param_decorators_and_var_annotations() {
        let ann = TypeAnn {
            text: "Db".into(),
            name: Some("Db".into()),
            metadata: Vec::new(),
        };
        let alias = TypeAnn {
            text: "Annotated[Db, Depends(get_db)]".into(),
            name: Some("Db".into()),
            metadata: vec!["Depends()".into()],
        };
        let f = Function {
            name: "f".into(),
            qualname: "m:f".into(),
            param_decorators: vec![ParamDecorator {
                param: 0,
                decorator: Decorator {
                    value: 3,
                    call: Some(1),
                    text: "Query".into(),
                    span: Default::default(),
                },
            }]
            .into(),
            var_annotations: vec![VarAnnotation {
                name: "db".into(),
                value: 2,
                annotation: ann,
                span: Default::default(),
            }]
            .into(),
            type_aliases: vec![TypeAlias {
                name: "DbDep".into(),
                value: 4,
                annotation: alias,
                span: Default::default(),
            }]
            .into(),
            ..Default::default()
        };
        let m = Module {
            functions: vec![Function::default(), f],
            ..Default::default()
        };
        let text = dump(&m);
        assert!(text.contains("    param-decorator #0 Query v3 call=Some(1)\n"));
        assert!(text.contains("    var-annotation db v2 ann=Db\n"));
        assert!(text.contains("    type-alias DbDep v4 ann=Db meta=[Depends()]\n"));
    }

    #[test]
    fn dumps_checked_values_and_their_checks() {
        let span = hunterkai_core::Span {
            start_line: 3,
            start_col: 9,
            ..Default::default()
        };
        let formula = Formula::And {
            parts: vec![
                Formula::Or {
                    parts: vec![
                        Formula::Atom { value: 2 },
                        Formula::Compare {
                            op: CompareOp::In,
                            value: 4,
                        },
                    ],
                },
                Formula::Not {
                    part: Box::new(Formula::Compare {
                        op: CompareOp::NotIn,
                        value: 5,
                    }),
                },
            ],
        };
        let f = Function {
            name: "f".into(),
            qualname: "m:f".into(),
            values: vec![Value {
                kind: ValueKind::Checked { value: 1, check: 0 },
                span: Default::default(),
            }],
            checks: vec![Check { formula, span }].into(),
            ..Default::default()
        };
        let m = Module {
            functions: vec![Function::default(), f],
            ..Default::default()
        };
        let text = dump(&m);
        assert!(text.contains("    v0 = checked v1 by check#0 @0:0\n"));
        assert!(text.contains("    check#0 and(or(v2, in v4), not(not in v5)) @3:9\n"));
        // A function without checks prints no check line.
        assert_eq!(text.matches("check#").count(), 2);
    }

    #[test]
    fn deep_formulas_print_with_a_bound() {
        let mut formula = Formula::Atom { value: 0 };
        for _ in 0..100 {
            formula = Formula::Not {
                part: Box::new(formula),
            };
        }
        let text = formula_text(&formula, 0);
        assert!(text.contains("..."));
        assert_eq!(
            text.matches("not(").count(),
            MAX_FORMULA_TEXT_DEPTH as usize
        );
    }
}
