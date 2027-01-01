//! Membership narrowing: a value tested against a fixed array of constants.
//!
//! `["asc", "desc"].includes(order) ? order : "asc"` can only be one of the listed constants,
//! whatever `order` held before the test: `includes` on an array literal compares each element
//! with SameValueZero, so when the test passes the subject equals one of the listed literals.
//! The lowerer records that in two places:
//!
//! * a conditional expression whose taken operand is the tested expression itself
//!   (`C.includes(x) ? x : d`, `!C.includes(x) ? d : x`) becomes a select of the constants and
//!   the other operand;
//! * an `if` whose condition tests a local variable (`if (C.includes(x))`,
//!   `if (!C.includes(x))`) binds the variable to a select of the constants on the paths where
//!   the test holds: the consequence of a plain test, and every later branch and the
//!   fall-through of a negated one.
//!
//! The constants come from an array literal written in the test, from a variable of the same
//! function holding such a literal, or from a module-level `const` initialised with one. Every
//! element must be a string, number, boolean, `null` or `undefined` literal. Each test copies
//! the constants of a module-level array into the function it is in, within the module's
//! bounds on copies; past them the value keeps what it held ([`LoweringBound::MembershipTest`]).

use hunterkai_core::Span;
use hunterkai_ir::{Const, ContainerKind, LoweringBound, OpKind, ValueId, ValueKind};
use hunterkai_parse::Node;
use rustc_hash::FxHashSet;

use crate::env::{SlotId, SlotKind};
use crate::lowerer::Lowerer;
use crate::syntax::{named_children, transparent_inner};

/// Arrays with more elements than this are not used for narrowing; the module notes
/// [`LoweringBound::MembershipTest`].
const MAX_MEMBERS: usize = 64;

/// Parentheses, type assertions and `!` operators peeled off a condition.
const MAX_PEEL: usize = 8;

/// What a copy of a constant counts for beside its text: about the memory a value takes.
const VALUE_BYTES: usize = 128;

/// A membership test `array.includes(subject)`.
struct Membership<'t> {
    /// The tested expression.
    subject: Node<'t>,
    /// Under an odd number of `!`: the subject is a member when the test fails.
    negated: bool,
    /// The lowered array.
    array: ValueId,
    /// Where the array is written.
    span: Span,
}

/// A local variable narrowed by an `if` condition.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Narrowing {
    slot: SlotId,
    /// The select of the constants the variable holds where the test passes.
    value: ValueId,
    span: Span,
    /// The variable is a member where the condition is false.
    pub(crate) negated: bool,
}

/// True for `!x`.
fn is_negation(node: Node<'_>) -> bool {
    node.kind() == "unary_expression"
        && node.child_by_field_name("operator").map(|o| o.kind()) == Some("!")
}

/// True for literals a narrowed value may hold.
fn is_member_constant(c: &Const) -> bool {
    matches!(
        c,
        Const::Str(_) | Const::Num(_) | Const::Bool(_) | Const::Null | Const::Undefined
    )
}

/// What a copy of a constant takes, in bytes: its text and its value.
fn constant_bytes(c: &Const) -> usize {
    let text = match c {
        Const::Str(s) | Const::Num(s) => s.len(),
        _ => 0,
    };
    VALUE_BYTES + text
}

/// Names of module-level `const` declarations initialised with an array literal
/// (`const KINDS = ["png", "jpg"]`, also exported or with `as const`).
pub(crate) fn module_const_arrays(stmts: &[Node<'_>], src: &[u8]) -> FxHashSet<String> {
    let mut names = FxHashSet::default();
    for &stmt in stmts {
        let decl = if stmt.kind() == "export_statement" {
            match stmt.child_by_field_name("declaration") {
                Some(d) => d,
                None => continue,
            }
        } else {
            stmt
        };
        if decl.kind() != "lexical_declaration" || decl.child(0).map(|k| k.kind()) != Some("const")
        {
            continue;
        }
        for d in named_children(decl) {
            if d.kind() != "variable_declarator" {
                continue;
            }
            let (Some(name), Some(value)) = (
                d.child_by_field_name("name"),
                d.child_by_field_name("value"),
            ) else {
                continue;
            };
            if name.kind() == "identifier"
                && crate::syntax::unwrap_transparent(value).kind() == "array"
            {
                names.insert(crate::syntax::text(&name, src).into_owned());
            }
        }
    }
    names
}

impl Lowerer<'_> {
    /// The operands of `c ? a : b` after narrowing: `[va, vb]`, or the constants and the other
    /// operand when the condition is a membership test of the taken operand. Runs after the
    /// operands are lowered and does not recurse.
    #[inline(never)]
    pub(crate) fn ternary_inputs(
        &mut self,
        cond: Option<(Node<'_>, ValueId)>,
        (a, va): (Option<Node<'_>>, ValueId),
        (b, vb): (Option<Node<'_>>, ValueId),
    ) -> Vec<ValueId> {
        let Some(m) = cond.and_then(|(c, cv)| self.membership(c, cv)) else {
            return vec![va, vb];
        };
        let taken = if m.negated { b } else { a };
        if !taken.is_some_and(|t| self.same_source(m.subject, t)) {
            return vec![va, vb];
        }
        let Some(mut members) = self.constant_members(m.array, m.span) else {
            return vec![va, vb];
        };
        if m.negated {
            members.insert(0, va);
        } else {
            members.push(vb);
        }
        members
    }

    /// The narrowing an `if` condition gives a local variable of the current function, if
    /// any. Runs after the condition is lowered and does not recurse.
    #[inline(never)]
    pub(crate) fn branch_narrowing(&mut self, cond: Node<'_>, cv: ValueId) -> Option<Narrowing> {
        let m = self.membership(cond, cv)?;
        if m.subject.kind() != "identifier" {
            return None;
        }
        let name = crate::syntax::text(&m.subject, self.src).into_owned();
        let slot = self.cur.env.lookup(&name)?;
        let s = self.cur.env.slot(slot)?;
        if s.kind != SlotKind::Local || s.value.is_none() {
            return None;
        }
        let members = self.constant_members(m.array, m.span)?;
        let span = hunterkai_parse::span(&cond);
        let value = self.val_span(ValueKind::Select { inputs: members }, span);
        Some(Narrowing {
            slot,
            value,
            span,
            negated: m.negated,
        })
    }

    /// Bind a narrowed variable on the current path.
    pub(crate) fn apply_narrowing(&mut self, n: Narrowing) {
        self.set_slot(n.slot, n.value, n.span);
    }

    /// True when two nodes hold the same source text.
    fn same_source(&self, x: Node<'_>, y: Node<'_>) -> bool {
        let text = |n: Node<'_>| self.src.get(n.start_byte()..n.end_byte());
        matches!((text(x), text(y)), (Some(p), Some(q)) if p == q)
    }

    /// The membership test a lowered condition is, if it is one.
    fn membership<'t>(&mut self, cond: Node<'t>, value: ValueId) -> Option<Membership<'t>> {
        let mut node = cond;
        let mut value = value;
        let mut negated = false;
        for _ in 0..MAX_PEEL {
            if let Some(inner) = transparent_inner(node) {
                node = inner;
                continue;
            }
            if !is_negation(node) {
                break;
            }
            node = node.child_by_field_name("argument")?;
            let ValueKind::Op {
                op: OpKind::Unary,
                operands,
            } = self.kind_of(value)?
            else {
                return None;
            };
            let (Some(&inner), None) = (operands.first(), operands.get(1)) else {
                return None;
            };
            value = inner;
            negated = !negated;
        }
        if transparent_inner(node).is_some() || is_negation(node) {
            // More wrappers than are peeled off.
            self.module.note_bound(LoweringBound::MembershipTest);
            return None;
        }
        if node.kind() != "call_expression" {
            return None;
        }
        let callee = node.child_by_field_name("function")?;
        let args = node.child_by_field_name("arguments")?;
        if callee.kind() != "member_expression"
            || callee
                .child_by_field_name("property")
                .map(|p| crate::syntax::text(&p, self.src))
                .as_deref()
                != Some("includes")
        {
            return None;
        }
        let arg_nodes = named_children(args);
        let (Some(&subject), None) = (arg_nodes.first(), arg_nodes.get(1)) else {
            return None;
        };
        if subject.kind() == "spread_element" {
            return None;
        }
        let ValueKind::Call { call } = self.kind_of(value)? else {
            return None;
        };
        let call = self.cur.func.calls.get(*call as usize)?;
        if call.method.as_deref() != Some("includes")
            || call.args.len() != 1
            || call.args.iter().any(|a| a.spread.is_some())
        {
            return None;
        }
        let span = callee.child_by_field_name("object").map_or_else(
            || hunterkai_parse::span(&callee),
            |o| hunterkai_parse::span(&o),
        );
        Some(Membership {
            subject,
            negated,
            array: call.receiver?,
            span,
        })
    }

    /// The constants an array value lists: a literal in this function, or a module-level
    /// `const` array read from a function.
    fn constant_members(&mut self, array: ValueId, span: Span) -> Option<Vec<ValueId>> {
        match self.kind_of(array)? {
            ValueKind::Container {
                container: ContainerKind::Array,
                entries,
            } => {
                if entries.is_empty() {
                    return None;
                }
                if entries.len() > MAX_MEMBERS {
                    self.module.note_bound(LoweringBound::MembershipTest);
                    return None;
                }
                let mut members = Vec::with_capacity(entries.len());
                for e in entries {
                    if e.key.is_some() {
                        return None;
                    }
                    match self.kind_of(e.value)? {
                        ValueKind::Const { value } if is_member_constant(value) => {
                            members.push(e.value);
                        }
                        _ => return None,
                    }
                }
                Some(members)
            }
            ValueKind::Global { name } => {
                let name = name.clone();
                let consts = self.module_constants(&name, span)?;
                Some(
                    consts
                        .into_iter()
                        .map(|value| self.val_span(ValueKind::Const { value }, span))
                        .collect(),
                )
            }
            _ => None,
        }
    }

    /// The constants of a module-level `const` array, as the module body holds them where the
    /// current function is defined, for the test that names them at `span`. `None` too when the
    /// module may not copy them again.
    fn module_constants(&mut self, name: &str, span: Span) -> Option<Vec<Const>> {
        if !self.const_arrays.contains(name) {
            return None;
        }
        let module = self.outer.first()?;
        let (slot, scope) = module.env.lookup_scope(name)?;
        if scope != 0 {
            return None;
        }
        let v = module.env.slot(slot)?.value?;
        let ValueKind::Container {
            container: ContainerKind::Array,
            entries,
        } = &module.func.values.get(v as usize)?.kind
        else {
            return None;
        };
        if entries.is_empty() {
            return None;
        }
        if entries.len() > MAX_MEMBERS {
            self.module.note_bound(LoweringBound::MembershipTest);
            return None;
        }
        let mut consts: Vec<&Const> = Vec::with_capacity(entries.len());
        for e in entries {
            if e.key.is_some() {
                return None;
            }
            match &module.func.values.get(e.value as usize)?.kind {
                ValueKind::Const { value } if is_member_constant(value) => consts.push(value),
                _ => return None,
            }
        }
        let bytes = consts.iter().map(|c| constant_bytes(c)).sum();
        if !self.copies.take(bytes, span.end_byte as usize) {
            self.module.note_bound(LoweringBound::MembershipTest);
            return None;
        }
        Some(consts.into_iter().cloned().collect())
    }
}
