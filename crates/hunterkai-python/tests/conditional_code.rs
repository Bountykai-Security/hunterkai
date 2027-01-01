//! The values of code that a condition may leave out are named by their function
//! ([`hunterkai_ir::Function::conditional`]).

mod common;

use common::lower;

/// The names called by `src` in code that a condition may leave out, in program order.
fn conditional_calls(src: &str) -> Vec<String> {
    let m = lower(src.as_bytes(), "steps.py");
    let mut out = Vec::new();
    for f in &m.functions {
        for c in &f.calls {
            let within = |&(first, end): &(u32, u32)| (first..end).contains(&c.result);
            if f.conditional.iter().any(within) {
                out.push(c.text.to_string());
            }
        }
    }
    out
}

#[test]
fn the_branches_of_a_condition_may_be_left_out() {
    let src = r#"def f(a, b):
    always()
    if test():
        first()
        if b:
            inner()
        second()
    elif other_test():
        third()
    else:
        fourth()
    match a:
        case 1:
            fifth()
        case _:
            sixth()
    try:
        body()
    except ValueError:
        seventh()
    finally:
        last()
    return result()
"#;
    assert_eq!(
        conditional_calls(src),
        [
            "first", "inner", "second", "third", "fourth", "fifth", "sixth", "seventh"
        ]
    );
}

#[test]
fn a_loop_is_no_condition_and_a_filtered_element_has_one() {
    let src = r#"def f(xs):
    for x in xs:
        each(x)
    while more():
        again()
    kept = [kept_part(x) for x in items(xs) if keep(x)]
    every = [every_part(x) for x in xs]
    if xs:
        pass
    return kept, every
"#;
    assert_eq!(conditional_calls(src), ["kept_part"]);
}

#[test]
fn what_follows_the_end_of_a_round_may_be_left_out() {
    let src = r#"def f(xs):
    for x in xs:
        before(x)
        if not x:
            continue
        behind(x)
        for y in x:
            if y:
                break
            inside(y)
        still_behind(x)
    after()
    for x in xs:
        for y in x:
            if y:
                continue
        every(x)
    if not xs:
        return None
    return result()
"#;
    assert_eq!(conditional_calls(src), ["behind", "inside", "still_behind"]);
}

#[test]
fn a_function_defined_under_a_condition_has_code_of_its_own() {
    let src = r#"if DEBUG:
    def f():
        inside()

    beside()
"#;
    assert_eq!(conditional_calls(src), ["beside"]);
}
