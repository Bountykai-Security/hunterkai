//! Membership narrowing: a value tested against a fixed set of constants.
//!
//! `order if order in ("asc", "desc") else "asc"` can only be one of the listed constants,
//! whatever `order` held before the test: `in` on a list, tuple or set display compares with
//! `==`, so when the test passes the subject equals one of the listed literals. The lowerer
//! records that in two places:
//!
//! * a conditional expression whose taken operand is the tested expression itself
//!   (`x if x in C else d`, `d if x not in C else x`) becomes a select of the constants and the
//!   other operand;
//! * an `if` or `elif` whose condition tests a local name (`if x in C:`, `if x not in C:`)
//!   binds the name to a select of the constants on the paths where the test holds: the
//!   consequence of `in`, and every later branch and the fall-through of `not in`.
//!
//! The constants come from a display written in the test (`("asc", "desc")`), from a name
//! bound to such a display in the same function, or from a module-level name that the module
//! binds exactly once, to such a display, and that no function declares `global`. Every member
//! must be a string, bytes, number, boolean or `None` literal. Each test copies the constants of
//! a module-level name into the function it is in, within the module's bounds on copies; past
//! them the value keeps what it held ([`LoweringBound::MembershipTest`]).

use hunterkai_core::Span;
use hunterkai_ir::{Const, ContainerKind, FunctionKind, LoweringBound, OpKind, ValueId, ValueKind};
use hunterkai_parse::Node;
use rustc_hash::FxHashSet;

use super::Lowerer;
use super::string_building::VALUE_BYTES;
use crate::env::{Slot, Sym};
use crate::scope::{children_by_field, field, named_children, node_text};

/// Displays with more members than this are not used for narrowing; the module notes
/// [`LoweringBound::MembershipTest`].
const MAX_MEMBERS: usize = 64;

/// Parentheses and `not` operators peeled off a condition before the membership test.
const MAX_PEEL: usize = 8;

/// A membership test `subject in container`.
struct Membership<'t> {
    /// The tested expression.
    subject: Node<'t>,
    /// `not in`, or `in` under an odd number of `not`: the subject is a member when the test
    /// fails.
    negated: bool,
    /// The lowered container.
    container: ValueId,
    /// Where the container is written.
    span: Span,
}

/// A local name narrowed by an `if` or `elif` condition.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Narrowing {
    pub(crate) name: Sym,
    /// The select of the constants the name holds where the test passes.
    pub(crate) value: ValueId,
    /// The name is a member where the condition is false (`not in`).
    pub(crate) negated: bool,
}

/// True for literals a narrowed value may hold.
fn is_member_constant(c: &Const) -> bool {
    matches!(
        c,
        Const::Str(_) | Const::Bytes(_) | Const::Num(_) | Const::Bool(_) | Const::Null
    )
}

/// What a copy of a constant takes, in bytes: its text and its value.
fn constant_bytes(c: &Const) -> usize {
    let text = match c {
        Const::Str(s) | Const::Bytes(s) | Const::Num(s) => s.len(),
        _ => 0,
    };
    VALUE_BYTES + text
}

/// Names that a `global` statement anywhere in the file declares. Module-level names a
/// function can rebind this way are never taken as constant.
pub(crate) fn global_declarations(root: Node<'_>, src: &[u8]) -> FxHashSet<String> {
    let mut names = FxHashSet::default();
    if !src.windows(6).any(|w| w == b"global") {
        return names;
    }
    let mut cursor = root.walk();
    loop {
        let node = cursor.node();
        if node.kind() == "global_statement" {
            for id in named_children(node) {
                if id.kind() == "identifier" {
                    names.insert(node_text(src, id));
                }
            }
        }
        if cursor.goto_first_child() {
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                return names;
            }
        }
    }
}

impl Lowerer<'_> {
    /// The operands of a conditional expression `a if c else b` after narrowing: the select
    /// inputs `[va, vb]`, or the constants and the other operand when the condition is a
    /// membership test of the taken operand. Runs after the operands are lowered and does not
    /// recurse.
    #[inline(never)]
    pub(super) fn conditional_inputs(
        &mut self,
        (c, cv): (Node<'_>, ValueId),
        (a, va): (Node<'_>, ValueId),
        (b, vb): (Node<'_>, ValueId),
    ) -> Vec<ValueId> {
        let Some(m) = self.membership(c, cv) else {
            return vec![va, vb];
        };
        let taken = if m.negated { b } else { a };
        if !self.same_source(m.subject, taken) {
            return vec![va, vb];
        }
        let Some(mut members) = self.constant_members(m.container, m.span) else {
            return vec![va, vb];
        };
        if m.negated {
            members.insert(0, va);
        } else {
            members.push(vb);
        }
        members
    }

    /// The narrowing an `if` or `elif` condition gives a local name, if any. Runs after the
    /// condition is lowered and does not recurse.
    #[inline(never)]
    pub(super) fn branch_narrowing(&mut self, cond: Node<'_>, cv: ValueId) -> Option<Narrowing> {
        let m = self.membership(cond, cv)?;
        if m.subject.kind() != "identifier" {
            return None;
        }
        let name = self.text(m.subject);
        let sym = self.names.get(&name)?;
        let scope = &self.cur.scope;
        let local = match self.cur.func.kind {
            FunctionKind::ClassBody => false,
            FunctionKind::Module => !scope.globals.contains(&sym),
            _ => {
                scope.locals.contains(&sym)
                    && !scope.globals.contains(&sym)
                    && !scope.nonlocals.contains(&sym)
            }
        };
        if !local || self.cur.comp_vars.contains(&sym) || self.cur.env.get(sym).is_none() {
            return None;
        }
        let members = self.constant_members(m.container, m.span)?;
        let value = self.cur.value(
            ValueKind::Select { inputs: members },
            hunterkai_parse::span(&cond),
        );
        Some(Narrowing {
            name: sym,
            value,
            negated: m.negated,
        })
    }

    /// Bind a narrowed name on the current path.
    pub(super) fn apply_narrowing(&mut self, n: Narrowing) {
        self.cur.write(n.name, Some(Slot::Val(n.value)));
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
            match node.kind() {
                "parenthesized_expression" => {
                    let inner = named_children(node);
                    let (Some(&only), None) = (inner.first(), inner.get(1)) else {
                        return None;
                    };
                    node = only;
                }
                "not_operator" => {
                    node = field(node, "argument")?;
                    let ValueKind::Op {
                        op: OpKind::Unary,
                        operands,
                    } = self.cur.kind_of(value)?
                    else {
                        return None;
                    };
                    let (Some(&inner), None) = (operands.first(), operands.get(1)) else {
                        return None;
                    };
                    value = inner;
                    negated = !negated;
                }
                _ => break,
            }
        }
        if matches!(node.kind(), "parenthesized_expression" | "not_operator") {
            // More wrappers than are peeled off.
            self.note_bound(LoweringBound::MembershipTest);
            return None;
        }
        if node.kind() != "comparison_operator" {
            return None;
        }
        let operands = named_children(node);
        let ops = children_by_field(node, "operators");
        let (Some(&subject), Some(&container), None) =
            (operands.first(), operands.get(1), operands.get(2))
        else {
            return None;
        };
        let (Some(op), None) = (ops.first(), ops.get(1)) else {
            return None;
        };
        match op.kind() {
            "in" => {}
            "not in" => negated = !negated,
            _ => return None,
        }
        let ValueKind::Op {
            op: OpKind::Compare,
            operands: values,
        } = self.cur.kind_of(value)?
        else {
            return None;
        };
        let (Some(_), Some(&set), None) = (values.first(), values.get(1), values.get(2)) else {
            return None;
        };
        Some(Membership {
            subject,
            negated,
            container: set,
            span: hunterkai_parse::span(&container),
        })
    }

    /// The constants a lowered container value lists: a display in this function, or a
    /// module-level constant display read from a function.
    fn constant_members(&mut self, set: ValueId, span: Span) -> Option<Vec<ValueId>> {
        match self.cur.kind_of(set)? {
            ValueKind::Container { container, entries } => {
                if !matches!(
                    container,
                    ContainerKind::List | ContainerKind::Tuple | ContainerKind::Set
                ) || entries.is_empty()
                {
                    return None;
                }
                if entries.len() > MAX_MEMBERS {
                    self.note_bound(LoweringBound::MembershipTest);
                    return None;
                }
                let mut members = Vec::with_capacity(entries.len());
                for e in entries {
                    if e.key.is_some() {
                        return None;
                    }
                    match self.cur.kind_of(e.value)? {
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
                        .map(|value| self.cur.value(ValueKind::Const { value }, span))
                        .collect(),
                )
            }
            _ => None,
        }
    }

    /// The constants of a module-level name bound once to a constant display, as the module
    /// body holds them where the current function is defined, for the test that names them at
    /// `span`. `None` too when the module may not copy them again.
    fn module_constants(&mut self, name: &str, span: Span) -> Option<Vec<Const>> {
        let sym = self.names.get(name)?;
        if !self.constant_names.contains(&sym) {
            return None;
        }
        let module = self.outer.first()?;
        let Some(Slot::Val(v)) = module.env.get(sym) else {
            return None;
        };
        let ValueKind::Container { container, entries } = module.kind_of(v)? else {
            return None;
        };
        if !matches!(
            container,
            ContainerKind::List | ContainerKind::Tuple | ContainerKind::Set
        ) || entries.is_empty()
        {
            return None;
        }
        if entries.len() > MAX_MEMBERS {
            self.note_bound(LoweringBound::MembershipTest);
            return None;
        }
        let mut consts: Vec<&Const> = Vec::with_capacity(entries.len());
        for e in entries {
            if e.key.is_some() {
                return None;
            }
            match module.kind_of(e.value)? {
                ValueKind::Const { value } if is_member_constant(value) => consts.push(value),
                _ => return None,
            }
        }
        let bytes = consts.iter().map(|c| constant_bytes(c)).sum();
        if !self.copies.take(bytes, span.end_byte as usize) {
            self.note_bound(LoweringBound::MembershipTest);
            return None;
        }
        Some(consts.into_iter().cloned().collect())
    }
}
