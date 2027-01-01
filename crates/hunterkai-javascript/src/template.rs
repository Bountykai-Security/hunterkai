//! The raw-HTML bindings of a Vue or Svelte component's markup.
//!
//! [`hunterkai_parse::template_bindings`] finds Vue `v-html`, bound `innerHTML` and
//! `outerHTML` properties and Svelte `{@html}` tags. They are lowered into one function of the
//! module, `<template>`, the way the framework's render function sees the component: a child of
//! the module body, so the names its expressions read are the component's script bindings
//! (module-level names, with every value stored into them by event handlers and lifecycle
//! code). Each binding becomes a call of kind `Jsx`, as JSX elements are: the callee is the
//! element's tag as a string constant and the one argument is an object of props whose key is
//! the directive (`v-html`, `v-bind:innerHTML`, `@html`) and whose value is the expression. A
//! spec sink of kind `jsx-prop` (`*.v-html`) then matches the binding like a JSX property.
//!
//! Template-only names (a `v-for` alias, a slot prop, Options API data reached through the
//! component instance) are not script bindings: they read as unbound globals and carry no
//! taint. A binding whose expression does not parse as one expression, or that the splitter
//! skipped, is reported in the module's partial ranges and not lowered.

use hunterkai_core::{ByteRange, FileKind, Lang, Span};
use hunterkai_ir::{
    Arg, CallKind, Const, ContainerKind, Entry, EntryKey, Function, FunctionKind, Unsupported,
    ValueKind,
};
use hunterkai_parse::{ParseLimits, Parsed, TemplateBinding, TemplateParser};

use crate::lowerer::Lowerer;
use crate::syntax::{first_named, named_children};

/// Depth limit for parsing one binding expression (the scan's default depth limit).
const TEMPLATE_MAX_DEPTH: u32 = 512;

/// The name of the function holding a component's template bindings.
pub(crate) const TEMPLATE_FUNCTION: &str = "<template>";

impl Lowerer<'_> {
    /// Lower the raw-HTML bindings of a component's markup, after its script blocks. Does
    /// nothing for a file that is not a Vue or Svelte component.
    pub(crate) fn lower_markup(&mut self, kind: FileKind, units: &[&Parsed]) {
        if !matches!(kind, FileKind::Vue | FileKind::Svelte) || !self.outer.is_empty() {
            return;
        }
        let found = hunterkai_parse::template_bindings(kind, self.src);
        for span in &found.skipped {
            self.partial.push(ByteRange {
                start: span.start_byte,
                end: span.end_byte,
            });
            self.module.unsupported.push(Unsupported {
                kind: "template_binding".into(),
                span: *span,
            });
        }
        if found.bindings.is_empty() || self.exhausted {
            return;
        }
        let typescript = units
            .iter()
            .any(|u| matches!(u.lang, Lang::TypeScript | Lang::Tsx));
        let lang = if typescript {
            Lang::TypeScript
        } else {
            Lang::JavaScript
        };
        let Ok(mut parser) = TemplateParser::new(lang) else {
            for b in &found.bindings {
                self.skip_binding(b);
            }
            return;
        };
        let fid = crate::to_id(self.module.functions.len());
        let path = self.unique_path(TEMPLATE_FUNCTION);
        let qualname = self.qualname(&path);
        let span = covering(&found.bindings);
        self.module.functions.push(Function {
            name: TEMPLATE_FUNCTION.into(),
            qualname: qualname.into(),
            kind: FunctionKind::Function,
            parent: Some(self.cur.id),
            span,
            ..Default::default()
        });
        self.enter_function(fid);
        let limits = ParseLimits::depth(TEMPLATE_MAX_DEPTH);
        for b in &found.bindings {
            if self.exhausted {
                self.skip_binding(b);
                continue;
            }
            match parser.parse(self.src, b, &limits) {
                Ok(parsed) => self.lower_binding(b, &parsed),
                Err(_) => self.skip_binding(b),
            }
        }
        self.exit_function();
    }

    /// One binding: `<tag>({ directive: expression })` as a JSX call.
    fn lower_binding(&mut self, b: &TemplateBinding, parsed: &Parsed) {
        let root = parsed.root();
        let stmts = named_children(root);
        let expression = match stmts.as_slice() {
            [only] if only.kind() == "expression_statement" => first_named(*only),
            _ => None,
        };
        let (Some(expression), false) = (expression, parsed.is_partial()) else {
            self.skip_binding(b);
            return;
        };
        let value = self.expr(expression);
        let props = self.val_span(
            ValueKind::Container {
                container: ContainerKind::Object,
                entries: vec![Entry {
                    key: Some(EntryKey::Name {
                        name: b.directive.as_str().into(),
                    }),
                    value,
                }],
            },
            b.span,
        );
        let tag = self.val_span(
            ValueKind::Const {
                value: Const::Str(b.element.as_str().into()),
            },
            b.span,
        );
        let text = if b.directive.starts_with('@') {
            format!("{{{}}}", b.directive)
        } else {
            format!("<{} {}>", b.element, b.directive)
        };
        self.new_call(
            tag,
            None,
            None,
            vec![Arg {
                value: props,
                keyword: None,
                spread: None,
            }],
            CallKind::Jsx,
            text,
            b.span,
        );
    }

    /// A binding that is not lowered: its expression is a partial range.
    fn skip_binding(&mut self, b: &TemplateBinding) {
        self.partial.push(b.expression);
        self.module.unsupported.push(Unsupported {
            kind: "template_binding".into(),
            span: b.span,
        });
    }
}

/// The span from the first binding to the last.
fn covering(bindings: &[TemplateBinding]) -> Span {
    let (Some(first), Some(last)) = (bindings.first(), bindings.last()) else {
        return Span::default();
    };
    Span {
        start_byte: first.span.start_byte,
        start_line: first.span.start_line,
        start_col: first.span.start_col,
        end_byte: last.span.end_byte,
        end_line: last.span.end_line,
        end_col: last.span.end_col,
    }
}
