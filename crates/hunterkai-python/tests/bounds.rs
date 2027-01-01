//! The work bounds of the Python lowering: code past one is still lowered, and the module notes
//! the bound; code within it notes nothing.

mod common;

use common::lower;
use hunterkai_ir::LoweringBound;

/// `past` notes `bound` once and `within` notes nothing.
#[track_caller]
fn check(bound: LoweringBound, past: &str, within: &str) {
    let m = lower(past.as_bytes(), "bounds.py");
    let noted: Vec<_> = m.bound_hits.iter().map(|(&b, &n)| (b, n)).collect();
    assert_eq!(noted, [(bound, 1)]);
    let m = lower(within.as_bytes(), "bounds.py");
    assert!(m.bound_hits.is_empty(), "{:?}", m.bound_hits);
}

#[test]
fn a_membership_test_of_many_constants() {
    let kinds = |n: usize| -> String {
        let items: Vec<String> = (0..n).map(|i| format!("\"k{i}\"")).collect();
        items.join(", ")
    };
    let local = |n: usize| {
        format!(
            "def pick(k):\n    if k in ({}):\n        return k\n    return None\n",
            kinds(n)
        )
    };
    check(LoweringBound::MembershipTest, &local(65), &local(64));
    let module = |n: usize| {
        format!(
            "KINDS = ({})\n\ndef pick(k):\n    if k in KINDS:\n        return k\n    return None\n",
            kinds(n)
        )
    };
    check(LoweringBound::MembershipTest, &module(65), &module(64));
}

#[test]
fn a_membership_test_inside_many_negations() {
    let pick = |n: usize| {
        format!(
            "def pick(k):\n    if {}k in (\"a\", \"b\"):\n        return 1\n    return None\n",
            "not ".repeat(n)
        )
    };
    let m = lower(pick(9).as_bytes(), "bounds.py");
    assert_eq!(
        m.bound_hits.get(&LoweringBound::MembershipTest),
        Some(&1),
        "{:?}",
        m.bound_hits
    );
    let m = lower(pick(4).as_bytes(), "bounds.py");
    assert!(m.bound_hits.is_empty(), "{:?}", m.bound_hits);
}

#[test]
fn an_annotation_past_its_nesting_its_length_or_its_metadata() {
    let nested = |n: usize| {
        format!(
            "def run(db: {}Session{}):\n    return db\n",
            "Optional[".repeat(n),
            "]".repeat(n)
        )
    };
    check(LoweringBound::TypeAnnotation, &nested(33), &nested(20));
    let long = |n: usize| {
        format!(
            "def run(kind: Literal[{}]):\n    return kind\n",
            vec!["\"a\""; n].join(", ")
        )
    };
    check(LoweringBound::TypeAnnotation, &long(1000), &long(100));
    let marked = |n: usize| {
        format!(
            "def run(q: Annotated[str{}]):\n    return q\n",
            ", Query(a)".repeat(n)
        )
    };
    check(LoweringBound::TypeAnnotation, &marked(9), &marked(8));
    let alias = |n: usize| format!("Name = Annotated[str{}]\n", ", Query(a)".repeat(n));
    let m = lower(alias(9).as_bytes(), "bounds.py");
    assert!(m.bound_hits.contains_key(&LoweringBound::TypeAnnotation));
}

#[test]
fn a_condition_with_more_parts_or_a_deeper_nest_than_its_check_keeps() {
    let kept =
        |condition: &str| format!("def keep(name):\n    return [c for c in name if {condition}]\n");
    let parts = |n: usize| kept(&vec!["c.isalnum()"; n].join(" or "));
    check(LoweringBound::CheckLeaves, &parts(33), &parts(32));
    let clauses = |n: usize| {
        let more = " if c.isalnum()".repeat(n - 1);
        kept(&format!("c.isdigit(){more}"))
    };
    check(LoweringBound::CheckLeaves, &clauses(33), &clauses(32));
    let nest = |n: usize| {
        kept(&format!(
            "{}c.isalnum(){}",
            "not (".repeat(n),
            ")".repeat(n)
        ))
    };
    check(LoweringBound::CheckDepth, &nest(5), &nest(4));
}
