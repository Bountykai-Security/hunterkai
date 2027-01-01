//! The conditions that decide whether the code reaches a place: the branches around it, the
//! operators that short-circuit before it, and the earlier `if` statements of its blocks that
//! leave.
//!
//! Only conditions that must hold whenever the place runs are listed. A function defined in a
//! branch exists only when the branch was taken, so the walk goes on through functions; a
//! JavaScript function declaration is hoisted and may run before an earlier `if` of its block,
//! so such an `if` says nothing about it. Loops, `switch`, `match` and exception handlers add no
//! condition.

use std::collections::HashSet;
use std::ops::Range;

use hunterkai_parse::Node;

use crate::bindings::is_class;
use crate::syntax::{named_children, unwrap_expr};
use crate::value_uses::{Walk, is_function};

/// Most ancestors climbed from a place to the top of its unit.
const MAX_CLIMB: usize = 1024;
/// Most conditions read around one place.
const MAX_CONDITIONS: usize = 256;

/// One condition around a place.
#[derive(Clone, Debug)]
pub(crate) struct Condition<'t> {
    pub test: Node<'t>,
    /// The truth value the place needs.
    pub wanted: bool,
    /// The code that runs instead when the test comes out the other way.
    pub others: Vec<Node<'t>>,
    /// The statement or expression the test belongs to.
    pub holder: Node<'t>,
    /// The code the test leads to when it comes out as wanted.
    pub branch: Range<usize>,
}

/// The conditions around `site`, innermost first, up to the node `within` (or to the top of the
/// unit). None, and the question bounded, when there are too many or the walk is too long.
pub(crate) fn conditions_around<'t>(
    w: &mut Walk<'_, 't>,
    site: Node<'t>,
    within: Option<Node<'t>>,
) -> Option<Vec<Condition<'t>>> {
    let mut out = Vec::new();
    let mut cur = site;
    for _ in 0..MAX_CLIMB {
        if !w.spend(1) {
            return None;
        }
        if within.is_some_and(|f| f.id() == cur.id()) {
            return Some(out);
        }
        let Some(parent) = w.parent(cur) else {
            return Some(out);
        };
        branch(w, parent, cur, &mut out)?;
        earlier_exits(w, parent, cur, &mut out)?;
        if out.len() > MAX_CONDITIONS {
            w.hit_bound();
            return None;
        }
        cur = parent;
    }
    w.hit_bound();
    None
}

/// The innermost condition around `site`. It costs less than [`conditions_around`] in long chains
/// of branches.
pub(crate) fn nearest_condition<'t>(w: &mut Walk<'_, 't>, site: Node<'t>) -> Option<Condition<'t>> {
    let mut found = Vec::new();
    let mut cur = site;
    for _ in 0..MAX_CLIMB {
        if !w.spend(1) {
            return None;
        }
        let parent = w.parent(cur)?;
        branch(w, parent, cur, &mut found)?;
        earlier_exits(w, parent, cur, &mut found)?;
        if !found.is_empty() {
            return found.into_iter().next();
        }
        cur = parent;
    }
    w.hit_bound();
    None
}

/// Is `child` in the field `field` of `parent`?
fn in_field(parent: Node<'_>, field: &str, child: Node<'_>) -> bool {
    parent
        .child_by_field_name(field)
        .is_some_and(|c| c.id() == child.id())
}

/// The alternatives of an `if` statement: its `elif` clauses and its `else` clause.
fn alternatives(statement: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = statement.walk();
    statement
        .children_by_field_name("alternative", &mut cursor)
        .collect()
}

/// The statement `node` ends with: the last one of a block, and of the blocks it ends with.
pub(crate) fn last_statement(node: Node<'_>) -> Option<Node<'_>> {
    let mut cur = node;
    while matches!(cur.kind(), "block" | "statement_block") {
        let last = cur.named_child_count().checked_sub(1);
        cur = match last.and_then(|i| cur.named_child(u32::try_from(i).ok()?)) {
            Some(comment) if comment.kind() == "comment" => named_children(cur).pop()?,
            Some(last) => last,
            None => return None,
        };
    }
    Some(cur)
}

/// Does control leave the block after `node`, whatever happens inside it? Only a last statement
/// that leaves counts.
pub(crate) fn leaves(node: Node<'_>) -> bool {
    last_statement(node).is_some_and(|n| {
        matches!(
            n.kind(),
            "return_statement"
                | "raise_statement"
                | "throw_statement"
                | "continue_statement"
                | "break_statement"
        )
    })
}

/// One branch of an `if` statement: its test and the code that runs when the test holds.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Arm<'t> {
    pub test: Node<'t>,
    /// The test as it is written, with the parentheses and the `await` around it.
    pub written: Node<'t>,
    pub body: Node<'t>,
}

/// The branches of an `if` statement in the order their tests are tried, those of its `elif`
/// and `else if` included, and the `else` clause after them. The list ends before a branch that
/// lacks its test or its body, which only code with a syntax error has; the third value is then
/// false.
pub(crate) fn arms(statement: Node<'_>) -> (Vec<Arm<'_>>, Option<Node<'_>>, bool) {
    let mut out = Vec::new();
    let mut statement = statement;
    loop {
        let mut chained = None;
        let mut clauses = vec![statement];
        clauses.extend(alternatives(statement));
        for clause in clauses {
            if clause.kind() == "else_clause" {
                // JavaScript writes `else if` as an `if` statement inside the `else`.
                match else_body(clause) {
                    Some(inner) if inner.kind() == "if_statement" => chained = Some(inner),
                    _ => return (out, Some(clause), true),
                }
                break;
            }
            let test = clause.child_by_field_name("condition");
            let body = clause.child_by_field_name("consequence");
            let (Some(test), Some(body)) = (test, body) else {
                return (out, None, false);
            };
            out.push(Arm {
                test: unwrap_expr(test),
                written: test,
                body,
            });
        }
        match chained {
            Some(inner) => statement = inner,
            None => return (out, None, true),
        }
    }
}

/// The condition `parent` puts on `cur`, one of its children.
fn branch<'t>(
    w: &mut Walk<'_, 't>,
    parent: Node<'t>,
    cur: Node<'t>,
    out: &mut Vec<Condition<'t>>,
) -> Option<()> {
    let mut push = |test: Option<Node<'t>>, wanted: bool, others: Vec<Node<'t>>| {
        if let Some(test) = test {
            out.push(Condition {
                test: unwrap_expr(test),
                wanted,
                others,
                holder: parent,
                branch: cur.byte_range(),
            });
        }
    };
    let field = |name: &str| parent.child_by_field_name(name);
    match parent.kind() {
        "if_statement" if in_field(parent, "consequence", cur) => {
            let mut others = alternatives(parent);
            if others.is_empty() && leaves(cur) {
                others = following(w, parent)?;
            }
            push(field("condition"), true, others);
        }
        "if_statement" => {
            let alternatives = alternatives(parent);
            let Some(at) = alternatives.iter().position(|a| a.id() == cur.id()) else {
                return Some(());
            };
            for clause in alternatives.iter().take(at) {
                if clause.kind() == "elif_clause" {
                    push(
                        clause.child_by_field_name("condition"),
                        false,
                        clause
                            .child_by_field_name("consequence")
                            .into_iter()
                            .collect(),
                    );
                }
            }
            push(
                field("condition"),
                false,
                field("consequence").into_iter().collect(),
            );
        }
        "elif_clause" if in_field(parent, "consequence", cur) => {
            let statement = w.parent(parent)?;
            let mut others: Vec<Node<'t>> = alternatives(statement)
                .into_iter()
                .skip_while(|a| a.id() != parent.id())
                .skip(1)
                .collect();
            if others.is_empty() && leaves(cur) {
                others = following(w, statement)?;
            }
            push(field("condition"), true, others);
        }
        "ternary_expression" if in_field(parent, "consequence", cur) => push(
            field("condition"),
            true,
            field("alternative").into_iter().collect(),
        ),
        "ternary_expression" if in_field(parent, "alternative", cur) => push(
            field("condition"),
            false,
            field("consequence").into_iter().collect(),
        ),
        // `then if test else other`: the grammar names no fields.
        "conditional_expression" => {
            if let [then, test, other] = named_children(parent).as_slice() {
                if then.id() == cur.id() {
                    push(Some(*test), true, vec![*other]);
                } else if other.id() == cur.id() {
                    push(Some(*test), false, vec![*then]);
                }
            }
        }
        "binary_expression" | "boolean_operator" if in_field(parent, "right", cur) => {
            match field("operator").map(|o| o.kind()) {
                Some("&&" | "and") => push(field("left"), true, Vec::new()),
                Some("||" | "or") => push(field("left"), false, Vec::new()),
                _ => {}
            }
        }
        _ => {}
    }
    Some(())
}

/// The statements after `statement` in its block.
fn following<'t>(w: &mut Walk<'_, 't>, statement: Node<'t>) -> Option<Vec<Node<'t>>> {
    let Some(block) = w.parent(statement) else {
        return Some(Vec::new());
    };
    if !is_block(block) {
        return Some(Vec::new());
    }
    let after: Vec<Node<'t>> = named_children(block)
        .into_iter()
        .filter(|n| n.start_byte() >= statement.end_byte())
        .collect();
    w.spend(after.len()).then_some(after)
}

/// Is this node a list of statements that run in order?
pub(crate) fn is_block(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "module" | "program" | "block" | "statement_block"
    )
}

/// The conditions that hold because an earlier `if` of the block `parent` left otherwise:
/// `if (!config.insecure) return secure();` before the statement `cur`.
fn earlier_exits<'t>(
    w: &mut Walk<'_, 't>,
    parent: Node<'t>,
    cur: Node<'t>,
    out: &mut Vec<Condition<'t>>,
) -> Option<()> {
    if !is_block(parent) {
        return Some(());
    }
    // Hoisted: it may be called before the statements above it run.
    if matches!(
        cur.kind(),
        "function_declaration" | "generator_function_declaration"
    ) {
        return Some(());
    }
    let exits = w.unit().block_exits(parent.id(), || {
        let mut found = Vec::new();
        let mut cursor = parent.walk();
        let statements = parent.named_children(&mut cursor);
        for statement in statements.filter(|s| s.kind() == "if_statement") {
            exits_of(statement, parent, &mut found);
        }
        found
    });
    let before = exits.partition_point(|c| c.holder.end_byte() <= cur.start_byte());
    if out.len() + before > MAX_CONDITIONS {
        w.hit_bound();
        return None;
    }
    if !w.spend(before) {
        return None;
    }
    // The nearest one first.
    out.extend(exits.iter().take(before).rev().cloned());
    Some(())
}

/// The conditions that hold after the `if` statement `statement` of `block`, because its
/// branches leave.
fn exits_of<'t>(statement: Node<'t>, block: Node<'t>, out: &mut Vec<Condition<'t>>) {
    let branch = statement.end_byte()..block.end_byte();
    let mut push = |test: Node<'t>, wanted: bool, other: Node<'t>| {
        out.push(Condition {
            test,
            wanted,
            others: vec![other],
            holder: statement,
            branch: branch.clone(),
        });
    };
    let (arms, otherwise, _) = arms(statement);
    match (arms.as_slice(), otherwise) {
        // `if (a) { ... } else { return; }`: `a` holds afterwards.
        ([only], Some(clause)) if !leaves(only.body) => {
            if else_body(clause).is_some_and(leaves) {
                push(only.test, true, clause);
            }
        }
        // The branches after the first are reached with its test false: each that leaves gives
        // its own test, up to the first that does not.
        _ => arms
            .iter()
            .take_while(|a| leaves(a.body))
            .for_each(|a| push(a.test, false, a.body)),
    }
}

/// Can the code leave `block` before its statement `cur` in a way that gives no condition: from
/// inside a loop, a `with` or a `try`, or from a branch that need not leave? None when a work bound
/// is hit.
pub(crate) fn may_leave_before<'t>(
    w: &mut Walk<'_, 't>,
    block: Node<'t>,
    cur: Node<'t>,
) -> Option<bool> {
    let mut exits = Vec::new();
    let mut left = Vec::new();
    for statement in named_children(block) {
        if statement.start_byte() >= cur.start_byte() {
            break;
        }
        if statement.kind() == "if_statement" {
            exits_of(statement, block, &mut exits);
        }
        left.push((statement, false));
    }
    let with_condition: HashSet<usize> = exits
        .iter()
        .flat_map(|c| c.others.iter().map(Node::id))
        .collect();
    while let Some((node, in_loop)) = left.pop() {
        if !w.spend(1) {
            return None;
        }
        let kind = node.kind();
        match kind {
            "return_statement" => return Some(true),
            "continue_statement" | "break_statement" if !in_loop => return Some(true),
            _ if is_function(kind) || is_class(kind) || with_condition.contains(&node.id()) => {}
            _ => {
                let in_loop = in_loop || matches!(kind, "for_statement" | "while_statement");
                left.extend(named_children(node).into_iter().map(|n| (n, in_loop)));
            }
        }
    }
    Some(false)
}

/// The body of an `else` clause: a block, or the statement a JavaScript `else` is followed by.
pub(crate) fn else_body(clause: Node<'_>) -> Option<Node<'_>> {
    clause
        .child_by_field_name("body")
        .or_else(|| named_children(clause).first().copied())
}
