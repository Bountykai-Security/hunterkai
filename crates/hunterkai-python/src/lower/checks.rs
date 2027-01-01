//! The checks of filtered comprehensions.
//!
//! `"".join(c for c in name if c.isalnum() or c in "-_")` yields only the characters that
//! passed the comprehension's conditions. The IR ties them to the element: when a
//! comprehension has `if` clauses and its element (or the key or the value of a dict
//! comprehension) is a variable one of its `for` clauses binds, that element is a
//! [`ValueKind::Checked`] value naming a [`Check`] of the function. The check's formula keeps
//! the conditions' `and`, `or` and `not` structure, with parentheses removed, and the values of
//! their leaves: calls, comparisons with their operator, names. Several `if` clauses are one
//! conjunction.
//!
//! Lowering itself does not change: the conditions are lowered as before, and the formula is
//! read back from their syntax and the values they produced (`boolean` flattens a chain of
//! `and` and `or` into one select of its operands, left to right; `not` is a unary operator of
//! its operand; parentheses are the inner value). The lowerer decides nothing about libraries
//! or vulnerabilities: what a condition proves is the flow analysis's business.
//!
//! A formula is at most [`MAX_DEPTH`] deep and has at most [`MAX_LEAVES`] leaves, and the module
//! notes the bound it reaches ([`LoweringBound::CheckDepth`], [`LoweringBound::CheckLeaves`]). A
//! part past either bound is one leaf of the value it evaluates to; a chain of the other operator inside
//! a boolean chain has no value of its own, so a bound inside it makes the whole chain one
//! leaf.

use hunterkai_core::Span;
use hunterkai_ir::{
    Check, CheckId, CompareOp, ContainerKind, Entry, EntryKey, Formula, LoweringBound, OpKind,
    ValueId, ValueKind,
};
use hunterkai_parse::Node;

use super::Lowerer;
use crate::scope::{children_by_field, field, named_children};

/// Most nested formula parts (parentheses, `not` and alternating `and`/`or` chains) a check
/// keeps apart.
const MAX_DEPTH: u32 = 8;

/// Most leaves one check keeps apart.
const MAX_LEAVES: usize = 32;

/// An `if` clause of a comprehension: its condition and the value it was lowered to.
pub(super) type Filter<'t> = (Node<'t>, ValueId);

/// What building one check's formula has left to use, and the bounds it reached.
struct FormulaWork {
    /// Leaves left to use.
    leaves: usize,
    /// A part nested deeper than [`MAX_DEPTH`] was kept as one leaf.
    too_deep: bool,
    /// The leaves ran out: a part was kept as one leaf, or left out.
    too_many: bool,
}

/// `and` or `or`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Chain {
    And,
    Or,
}

impl Lowerer<'_> {
    /// Tie the element of a filtered comprehension to its conditions (see the module docs):
    /// `entry` is the element as lowered, `vars_from` the first of the comprehension's own
    /// variables in the builder's list. Runs after the element is lowered and does not recurse
    /// into lowering.
    #[inline(never)]
    pub(super) fn check_entry(
        &mut self,
        node: Node<'_>,
        kind: ContainerKind,
        entry: &mut Entry,
        filters: &[Filter<'_>],
        vars_from: usize,
    ) {
        if filters.is_empty() {
            return;
        }
        let Some(body) = field(node, "body") else {
            return;
        };
        let (key, value) = if kind == ContainerKind::Dict && body.kind() == "pair" {
            (field(body, "key"), field(body, "value"))
        } else {
            (None, Some(body))
        };
        let key = key.filter(|&k| {
            self.is_loop_variable(k, vars_from)
                && matches!(entry.key, Some(EntryKey::Computed { .. }))
        });
        let value = value.filter(|&v| self.is_loop_variable(v, vars_from));
        if key.is_none() && value.is_none() {
            return;
        }
        let check = self.add_check(filters);
        if let Some(k) = key
            && let Some(EntryKey::Computed { value: kv }) = &mut entry.key
        {
            *kv = self.cur.value(
                ValueKind::Checked { value: *kv, check },
                hunterkai_parse::span(&k),
            );
        }
        if let Some(v) = value {
            entry.value = self.cur.value(
                ValueKind::Checked {
                    value: entry.value,
                    check,
                },
                hunterkai_parse::span(&v),
            );
        }
    }

    /// True when `node` is a name one of the current comprehension's `for` clauses binds (its
    /// variables are the builder's comprehension variables from `vars_from` on).
    fn is_loop_variable(&self, node: Node<'_>, vars_from: usize) -> bool {
        if node.kind() != "identifier" || self.is_skipped(node) {
            return false;
        }
        let Some(sym) = self.names.get(&self.text(node)) else {
            return false;
        };
        self.cur
            .comp_vars
            .get(vars_from..)
            .is_some_and(|vars| vars.contains(&sym))
    }

    /// Record the check of a comprehension's conditions: their conjunction. Once the leaves are
    /// spent, the later conditions are left out: they only narrow what the element passed
    /// further, so the check never claims more than the conditions say.
    fn add_check(&mut self, filters: &[Filter<'_>]) -> CheckId {
        let mut work = FormulaWork {
            leaves: MAX_LEAVES,
            too_deep: false,
            too_many: false,
        };
        let mut parts: Vec<Formula> = Vec::with_capacity(filters.len().min(MAX_LEAVES));
        for &(cond, value) in filters {
            if work.leaves == 0 {
                work.too_many = true;
                break;
            }
            match self.formula(cond, value, 0, &mut work) {
                Formula::And { parts: inner } => parts.extend(inner),
                other => parts.push(other),
            }
        }
        if work.too_deep {
            self.note_bound(LoweringBound::CheckDepth);
        }
        if work.too_many {
            self.note_bound(LoweringBound::CheckLeaves);
        }
        let formula = match <[Formula; 1]>::try_from(parts) {
            Ok([one]) => one,
            Err(parts) => Formula::And { parts },
        };
        let span = match (filters.first(), filters.last()) {
            (Some(&(first, _)), Some(&(last, _))) => {
                let (a, b) = (hunterkai_parse::span(&first), hunterkai_parse::span(&last));
                Span {
                    end_byte: b.end_byte,
                    end_line: b.end_line,
                    end_col: b.end_col,
                    ..a
                }
            }
            _ => Span::default(),
        };
        let id = self.cur.func.checks.len() as CheckId;
        self.cur.func.checks.push(Check { formula, span });
        id
    }

    /// The formula of a condition `node` that was lowered to `value`, with the leaves `work` has
    /// left to use.
    fn formula(
        &self,
        node: Node<'_>,
        value: ValueId,
        depth: u32,
        work: &mut FormulaWork,
    ) -> Formula {
        let leaf = Formula::Atom { value };
        if work.leaves == 0 {
            work.too_many = true;
            return leaf;
        }
        if self.is_skipped(node) {
            work.leaves -= 1;
            return leaf;
        }
        if depth >= MAX_DEPTH {
            work.too_deep |= matches!(
                node.kind(),
                "parenthesized_expression"
                    | "not_operator"
                    | "boolean_operator"
                    | "comparison_operator"
            );
            work.leaves -= 1;
            return leaf;
        }
        match node.kind() {
            // `(x)` is the value of `x` (a parenthesised `yield` is not a condition).
            "parenthesized_expression" => match named_children(node).as_slice() {
                [inner] if inner.kind() != "yield" => self.formula(*inner, value, depth + 1, work),
                _ => {
                    work.leaves -= 1;
                    leaf
                }
            },
            "not_operator" => {
                let inner = match (field(node, "argument"), self.cur.kind_of(value)) {
                    (
                        Some(arg),
                        Some(ValueKind::Op {
                            op: OpKind::Unary,
                            operands,
                        }),
                    ) => match operands.as_slice() {
                        [operand] => Some((arg, *operand)),
                        _ => None,
                    },
                    _ => None,
                };
                match inner {
                    Some((arg, operand)) => Formula::Not {
                        part: Box::new(self.formula(arg, operand, depth + 1, work)),
                    },
                    None => {
                        work.leaves -= 1;
                        leaf
                    }
                }
            }
            "boolean_operator" => {
                let chain = match self.cur.kind_of(value) {
                    Some(ValueKind::Select { inputs }) if inputs.len() <= work.leaves => {
                        let mut next = 0usize;
                        self.chain_formula(node, inputs, &mut next, depth, work)
                            .filter(|_| next == inputs.len())
                    }
                    Some(ValueKind::Select { .. }) => {
                        work.too_many = true;
                        None
                    }
                    _ => None,
                };
                chain.unwrap_or_else(|| {
                    work.leaves = work.leaves.saturating_sub(1);
                    leaf
                })
            }
            "comparison_operator" => {
                work.leaves -= 1;
                self.comparison_leaf(node, value).unwrap_or(leaf)
            }
            _ => {
                work.leaves -= 1;
                leaf
            }
        }
    }

    /// The formula of the chain of `and` or `or` at `node` whose operands, and those of the
    /// chains of the other operator inside it, are `inputs` from `next` on (in source order, as
    /// `boolean` lowers them). `None` when the syntax and the inputs disagree or a bound is
    /// reached.
    fn chain_formula(
        &self,
        node: Node<'_>,
        inputs: &[ValueId],
        next: &mut usize,
        depth: u32,
        work: &mut FormulaWork,
    ) -> Option<Formula> {
        if depth >= MAX_DEPTH {
            work.too_deep = true;
            return None;
        }
        let op = chain_of(node)?;
        // The operands of this operator down the left side (`a or b or c` is
        // `(a or b) or c`), collected right to left. The chain is no longer than `inputs`.
        let mut operands: Vec<Node<'_>> = Vec::new();
        let mut cur = node;
        loop {
            if operands.len() > inputs.len() {
                return None;
            }
            operands.push(field(cur, "right")?);
            let left = field(cur, "left")?;
            if self.is_chain(left) && chain_of(left) == Some(op) {
                cur = left;
            } else {
                operands.push(left);
                break;
            }
        }
        operands.reverse();
        let mut parts: Vec<Formula> = Vec::with_capacity(operands.len());
        for operand in operands {
            if self.is_chain(operand) {
                // A chain of the other operator (`b and c` in `a or b and c`): its operands
                // are operands of the same select.
                parts.push(self.chain_formula(operand, inputs, next, depth + 1, work)?);
            } else {
                let v = *inputs.get(*next)?;
                *next += 1;
                parts.push(self.formula(operand, v, depth + 1, work));
            }
        }
        Some(match op {
            Chain::And => Formula::And { parts },
            Chain::Or => Formula::Or { parts },
        })
    }

    /// True for a boolean operator `boolean` flattens into its operands.
    fn is_chain(&self, node: Node<'_>) -> bool {
        node.kind() == "boolean_operator" && !self.is_skipped(node)
    }

    /// The comparison leaf of a two-operand comparison lowered to `value`, with its operator.
    fn comparison_leaf(&self, node: Node<'_>, value: ValueId) -> Option<Formula> {
        let ops = children_by_field(node, "operators");
        let [op] = ops.as_slice() else {
            return None;
        };
        let Some(ValueKind::Op {
            op: OpKind::Compare,
            operands,
        }) = self.cur.kind_of(value)
        else {
            return None;
        };
        if operands.len() != 2 || named_children(node).len() != 2 {
            return None;
        }
        let op = match op.kind() {
            "==" => CompareOp::Eq,
            "!=" | "<>" => CompareOp::NotEq,
            "<" => CompareOp::Less,
            "<=" => CompareOp::LessEq,
            ">" => CompareOp::Greater,
            ">=" => CompareOp::GreaterEq,
            "in" => CompareOp::In,
            "not in" => CompareOp::NotIn,
            "is" => CompareOp::Is,
            "is not" => CompareOp::IsNot,
            _ => return None,
        };
        Some(Formula::Compare { op, value })
    }
}

/// The operator of a boolean operator node.
fn chain_of(node: Node<'_>) -> Option<Chain> {
    match field(node, "operator")?.kind() {
        "and" => Some(Chain::And),
        "or" => Some(Chain::Or),
        _ => None,
    }
}
