//! The tables of small sources, written out as text: `code <- test` for code that runs only when
//! the test holds.

use std::time::{Duration, Instant};

use hunterkai_core::Lang;
use hunterkai_core::decisions::{Comparison, Decisions, Place, Test, Way};

use super::{decisions_of, decisions_within};

/// Generous: debug builds on a busy machine. The point is "bounded", not "fast".
const SLOW: Duration = Duration::from_secs(60);

fn table(lang: Lang, source: &str) -> Decisions {
    table_within(SLOW, lang, source)
}

fn table_within(limit: Duration, lang: Lang, source: &str) -> Decisions {
    let unit = hunterkai_parse::parse(lang, source.as_bytes(), 512).expect("parses");
    decisions_within(limit, "app", &[unit], source.as_bytes(), &[]).unwrap_or_default()
}

fn at(source: &str, place: Place) -> String {
    let text = source.get(place.0 as usize..place.1 as usize).unwrap_or("");
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn test(table: &Decisions, source: &str, id: u32) -> String {
    let list = |parts: &[u32]| {
        parts
            .iter()
            .map(|p| test(table, source, *p))
            .collect::<Vec<_>>()
            .join(", ")
    };
    match table.tests.get(id as usize).expect("a test") {
        Test::Other => "?".into(),
        Test::Not(part) => format!("not {}", test(table, source, *part)),
        Test::All(parts) => format!("all({})", list(parts)),
        Test::Any(parts) => format!("any({})", list(parts)),
        Test::Data(at_, n) => format!("data({} #{n})", at(source, *at_)),
        Test::Answer(site) => format!("answer({})", site.text),
        Test::Number(op, n, site) => format!("number({}, {op:?}, {n})", site.text),
        Test::Compare(op, site) => format!("{op:?}({})", site.text),
    }
}

fn rows(lang: Lang, source: &str) -> Vec<String> {
    let table = table(lang, source);
    let mut out: Vec<String> = table
        .reached
        .iter()
        .map(|r| {
            let way = match r.way {
                Way::Branch => "",
                Way::Left => " [left]",
                Way::Raised => " [raised]",
                Way::Called(_) => " [called]",
            };
            format!(
                "{} <- {}{}{way}{}",
                at(source, r.code),
                if r.wanted { "" } else { "not " },
                test(&table, source, r.test),
                if r.body { " (body)" } else { "" },
            )
        })
        .collect();
    out.sort();
    out
}

fn py(source: &str) -> Vec<String> {
    rows(Lang::Python, source)
}

fn js(source: &str) -> Vec<String> {
    rows(Lang::JavaScript, source)
}

#[test]
fn branches_and_early_exits_are_rows() {
    assert_eq!(
        py("def f(u):\n    if not ok(u):\n        return None\n    go(u)\n"),
        [
            "go(u) <- not not answer(ok(u)) [left] (body)",
            "return None <- not answer(ok(u))",
        ]
    );
    assert_eq!(
        js("if (ok(u)) { go(u); } else { stop(); }"),
        [
            "else { stop(); } <- not answer(ok(u))",
            "{ go(u); } <- answer(ok(u))"
        ]
    );
    // Nothing follows it in the function: an empty range says what holds when the function
    // ends, for each branch whose last call may never come back.
    assert_eq!(
        js("function f(u) { if (ok(u)) { go(u); } else { stop(); } }"),
        [
            " <- answer(ok(u)) [called] (body)",
            " <- not answer(ok(u)) [called] (body)",
            "else { stop(); } <- not answer(ok(u))",
            "{ go(u); } <- answer(ok(u))",
        ]
    );
    assert_eq!(
        js("function f(u) { if (!ok(u)) throw new Error(u); go(u) }"),
        [
            "go(u) <- not not answer(ok(u)) [raised] (body)",
            "throw new Error(u); <- not answer(ok(u))",
        ]
    );
    assert_eq!(
        js("function f(u) { for (const x of u) { if (bad(x)) continue; go(x) } }"),
        [
            "continue; <- answer(bad(x))",
            "go(x) <- not answer(bad(x)) [left]"
        ]
    );
    // The else branch leaves.
    assert_eq!(
        py("def f(u):\n    if ok(u):\n        log()\n    else:\n        raise E\n    go(u)\n"),
        [
            "else: raise E <- not answer(ok(u))",
            "go(u) <- answer(ok(u)) [raised] (body)",
            "log() <- answer(ok(u))",
        ]
    );
}

#[test]
fn chained_branches_know_the_tests_before_them() {
    let python = "def f(u):\n    if a(u):\n        x = 1\n    elif b(u):\n        x = 2\n    else:\n        x = 3\n    go(x)\n";
    assert_eq!(
        py(python),
        [
            "elif b(u): x = 2 else: x = 3 <- not answer(a(u))",
            "else: x = 3 <- not answer(b(u))",
            "x = 1 <- answer(a(u))",
            "x = 2 <- answer(b(u))",
        ]
    );
    let merges = table(Lang::Python, python).merges;
    assert_eq!(merges.len(), 1);
    assert_eq!(merges[0].tests.len(), 2);
    assert_eq!(merges[0].leaves, [false, false, false]);
    let script = "let x; if (a(u)) { x = 1 } else if (b(u)) { return } else { x = 3 }";
    let merges = table(Lang::JavaScript, script).merges;
    assert_eq!(merges.len(), 1, "one statement: {merges:?}");
    assert_eq!(merges[0].leaves, [false, true, false]);
    // Nothing is bound in the branches and nothing is tested: nothing comes together.
    assert!(
        table(Lang::JavaScript, "if (u) { go(u) }")
            .merges
            .is_empty()
    );
    assert_eq!(
        table(Lang::JavaScript, "if (a(u)) { go(u) }").merges.len(),
        1
    );
    // Every branch leaves: all tests are false afterwards.
    assert_eq!(
        js("function f(u) { if (a(u)) return 1; else if (b(u)) return 2; go(u) }")
            .into_iter()
            .filter(|r| r.starts_with("go(u)"))
            .collect::<Vec<_>>(),
        [
            "go(u) <- not answer(a(u)) [left] (body)",
            "go(u) <- not answer(b(u)) [left] (body)",
        ]
    );
}

#[test]
fn a_branch_that_ends_with_a_call_is_marked_as_such() {
    let source = "def f(u):\n    if not ok(u):\n        abort(400)\n    if bad(u):\n        return\n    go(u)\n";
    let table = table(Lang::Python, source);
    let ways: Vec<Way> = table
        .reached
        .iter()
        .filter(|r| r.way != Way::Branch)
        .map(|r| r.way)
        .collect();
    assert_eq!(ways.len(), 2);
    assert!(matches!(ways[0], Way::Called(at_) if at(source, at_) == "abort(400)"));
    assert_eq!(ways[1], Way::Left);
}

#[test]
fn a_name_stands_for_the_check_it_holds() {
    for source in [
        "def f(u):\n    good = ok(u)\n    if good == False:\n        return\n    go(u)\n",
        "def f(u):\n    good = ok(u)\n    if good is None:\n        return\n    go(u)\n",
    ] {
        assert!(
            py(source).contains(&"go(u) <- not not answer(ok(u)) [left] (body)".to_string()),
            "{:?}",
            py(source)
        );
    }
    for source in [
        "function f(u) { const { error } = ok(u); if (error) return; go(u) }",
        "function f(u) { const r = ok(u); if (r.error) return; go(u) }",
        "function f(u) { const r = ok(u); if (r.errors.length > 0) return; go(u) }",
        "async function f(u) { const r = await ok(u); const e = r.error; if (e) return; go(u) }",
    ] {
        let rows = js(source);
        assert!(
            rows.iter()
                .any(|r| r.starts_with("go(u) <- not ") && r.contains("ok(u)")),
            "{source}: {rows:?}"
        );
    }
    // The last assignment before the test decides, and only when every way passes it.
    assert!(
        py("def f(u):\n    e = a(u)\n    e = b(u)\n    if e:\n        return\n    go(u)\n")
            .contains(&"go(u) <- not answer(b(u)) [left] (body)".to_string())
    );
    for source in [
        "def f(u):\n    e = a(u)\n    if u:\n        e = None\n    if e:\n        return\n    go(u)\n",
        "def f(u, e):\n    if e:\n        return\n    go(u)\n",
    ] {
        assert!(
            py(source).iter().all(|r| !r.starts_with("go(u)")),
            "{source}"
        );
    }
    // A nested function may change it before the test runs.
    assert!(
        js("function f(u) { let e = a(u); run(() => { e = false }); if (e) return; go(u) }")
            .iter()
            .all(|r| !r.starts_with("go(u)"))
    );
}

/// Does a check of `ok(u)` decide whether `go(u)` runs?
fn is_checked(lang: Lang, source: &str) -> bool {
    rows(lang, source)
        .iter()
        .any(|r| r.starts_with("go(u)") && r.contains("ok(u)"))
}

#[test]
fn a_name_set_on_some_ways_only_stands_for_nothing() {
    for source in [
        "def f(u):\n    good = True\n    lax or (good := ok(u))\n    if not good:\n        return\n    go(u)\n",
        "def f(u):\n    good = True\n    x = 1 if lax else (good := ok(u))\n    if not good:\n        return\n    go(u)\n",
        "def f(u):\n    good = True\n    x = [good := ok(v) for v in u]\n    if not good:\n        return\n    go(u)\n",
    ] {
        assert!(!is_checked(Lang::Python, source), "{source}");
    }
    for before in [
        "let good = true; if (strict) good = ok(u);",
        "let good; if (lax) good = true; else good = ok(u);",
        "let good = true; strict && (good = ok(u));",
        "let good = true; const x = lax ? 1 : (good = ok(u));",
        "let good = true; switch (mode) { case 1: good = ok(u); break; }",
        "let good = true; for (const m of modes) if (m) good = ok(u);",
        "let good = true; while (next()) good = ok(u);",
        "let good = true; for (let i = 0; i < n; good = ok(u)) i++;",
    ] {
        let source = format!("function f(u) {{ {before} if (!good) return; go(u) }}");
        assert!(!is_checked(Lang::JavaScript, &source), "{source}");
    }
    // Set by a statement of the same list, or where the test itself stands.
    for source in [
        "def f(u):\n    good = True\n    good = ok(u)\n    if not good:\n        return\n    go(u)\n",
        "def f(u):\n    if not (good := ok(u)):\n        return\n    if good:\n        go(u)\n",
        "def f(u):\n    if u:\n        stop()\n    elif (good := ok(u)):\n        if good:\n            go(u)\n",
        "def f(u):\n    with lock:\n        good = ok(u)\n        if good:\n            go(u)\n",
    ] {
        assert!(is_checked(Lang::Python, source), "{source}");
    }
    for source in [
        "function f(u) { let good = true; good = ok(u); if (!good) return; go(u) }",
        "function f(u) { switch (u) { case 1: const good = ok(u); if (good) go(u) } }",
        "function f(u) { const good = ok(u), other = 1; if (other && good) go(u) }",
        "function f(u) { for (const good = ok(u); good;) { if (good) go(u) } }",
    ] {
        assert!(is_checked(Lang::JavaScript, source), "{source}");
    }
}

#[test]
fn a_name_set_again_later_in_a_loop_stands_for_nothing() {
    for source in [
        "def f(u):\n    good = ok(u)\n    for i in range(3):\n        if good:\n            go(u)\n        good = True\n",
        "def f(u):\n    good = ok(u)\n    while u:\n        while good:\n            go(u)\n        good = True\n",
        "def f(u):\n    good = ok(u)\n    for i in u:\n        good = good or i\n        if good:\n            go(u)\n",
    ] {
        assert!(!is_checked(Lang::Python, source), "{source}");
    }
    for source in [
        "function f(u) { let good = ok(u); for (let i = 0; i < 3; i++) { if (good) go(u); good = true } }",
        "function f(u) { for (let good = ok(u); u;) { if (good) go(u); good = true } }",
        "function f(u) { let good = ok(u); do { if (good) go(u); good = true } while (u) }",
    ] {
        assert!(!is_checked(Lang::JavaScript, source), "{source}");
    }
    // Every turn sets it before the test, or the loop does not touch it.
    for source in [
        "def f(us):\n    for u in us:\n        good = ok(u)\n        if good:\n            go(u)\n        good = True\n",
        "def f(u):\n    good = ok(u)\n    for i in range(3):\n        if good:\n            go(u)\n    good = True\n",
    ] {
        assert!(is_checked(Lang::Python, source), "{source}");
    }
}

#[test]
fn tests_are_taken_apart() {
    let first = |source: &str| py(source).pop().unwrap_or_default();
    assert_eq!(
        first("if x and not ok(x):\n    stop()\n"),
        "stop() <- all(data(x and not ok(x) #0), not answer(ok(x)))"
    );
    assert_eq!(
        first("if x is not None and x not in LIST:\n    stop()\n"),
        "stop() <- all(data(x is not None #0), NotMember(x not in LIST))"
    );
    // Two equal texts may be two objects.
    let both = py("if x == 'home' or x is 'home':\n    stop()\n");
    assert!(
        both.contains(&"stop() <- any(Equal(x == 'home'), ?)".to_string()),
        "{both:?}"
    );
    assert_eq!(
        first("if x.find('..') != -1:\n    stop()\n"),
        "stop() <- number(x.find('..'), NotEqual, -1)"
    );
    assert_eq!(
        first("if 0 <= x.find('..'):\n    stop()\n"),
        "stop() <- number(x.find('..'), GreaterEqual, 0)"
    );
    assert_eq!(
        first("if any(x.startswith(p) for p in LIST):\n    stop()\n"),
        "stop() <- answer(x.startswith(p))"
    );
    assert_eq!(
        first("if TABLE[x]:\n    stop()\n"),
        "stop() <- answer(TABLE[x])"
    );
    // Nothing to check in these.
    for source in [
        "if x:\n    stop()\n",
        "if x is None:\n    stop()\n",
        "if x == '':\n    stop()\n",
        "if x == []:\n    stop()\n",
        "if ready():\n    stop()\n",
        "if DEBUG and VERBOSE:\n    stop()\n",
        "if a < x < b:\n    stop()\n",
        "if TABLE['x']:\n    stop()\n",
    ] {
        assert!(py(source).is_empty(), "{source}: {:?}", py(source));
    }
    for source in [
        "if (typeof x === 'string') stop()",
        "if (x instanceof Array) stop()",
        "if (x === undefined || x === null) stop()",
        "if (!x.length) stop()",
    ] {
        assert!(js(source).is_empty(), "{source}: {:?}", js(source));
    }
    assert_eq!(
        js("if (typeof x === 'number') stop()"),
        ["stop() <- Equal(typeof x === 'number')"]
    );
}

#[test]
fn an_operand_runs_only_on_one_outcome_of_the_one_before() {
    assert_eq!(
        js("ok(u) && go(u); bad(u) || go(u)"),
        ["go(u) <- answer(ok(u))", "go(u) <- not answer(bad(u))"]
    );
    let source = "t = (u if ok(u) else '/')\nv = ok(u) and u or '/'\n";
    let table = table(Lang::Python, source);
    let choices: Vec<Vec<String>> = table
        .choices
        .iter()
        .map(|c| c.operands.iter().map(|o| at(source, *o)).collect())
        .collect();
    assert_eq!(choices, [vec!["u", "'/'"], vec!["ok(u)", "u", "'/'"]]);
}

#[test]
fn a_call_nobody_uses_has_the_code_after_it() {
    let after = |lang, source: &str| -> Vec<(String, Vec<String>)> {
        table(lang, source)
            .statements
            .iter()
            .map(|s| {
                let after = s.after.iter().map(|p| at(source, *p)).collect();
                (s.call.text.clone(), after)
            })
            .collect()
    };
    // The last statement has nothing after it but the end of the function.
    assert_eq!(
        after(Lang::Python, "def f(u):\n    verify(u)\n    go(u)\n"),
        [
            ("verify(u)".to_string(), vec!["go(u)".to_string()]),
            ("go(u)".to_string(), vec![String::new()]),
        ]
    );
    assert_eq!(
        after(
            Lang::Python,
            "def f(u):\n    try:\n        verify(u)\n    except E:\n        return\n    return go(u)\n"
        ),
        [("verify(u)".to_string(), vec!["return go(u)".to_string()])]
    );
    // The handler goes on: the call says nothing about the code after it.
    assert!(
        after(
            Lang::JavaScript,
            "function f(u) { try { verify(u) } catch (e) { log(e) } return go(u) }"
        )
        .is_empty()
    );
    assert!(after(Lang::JavaScript, "function f() { init('x'); go() }").is_empty());
}

#[test]
fn a_function_says_what_it_gives_back_and_whether_it_can_run_out() {
    let source = "def f(u):\n    if not u:\n        return\n    return ok(u) and u\n";
    let read = table(Lang::Python, source);
    assert_eq!(read.bare_returns.len(), 1);
    assert_eq!(read.returns.len(), 1);
    assert_eq!(
        test(&read, source, read.returns[0].test),
        "all(answer(), data(ok(u) and u #1))"
    );
    assert_eq!(read.closed.len(), 1);
    let closed = |lang, source: &str| table(lang, source).closed.len();
    for open in [
        "def f(u):\n    return ok(u)\n    log()\n",
        "def f(u):\n    if ok(u):\n        return 1\n",
        "def f(u):\n    try:\n        return ok(u)\n    except E:\n        log()\n",
        "def f(u):\n    with ignored(E):\n        return ok(u)\n",
        "def f(u):\n    for x in u:\n        return x\n",
    ] {
        assert_eq!(closed(Lang::Python, open), 0, "{open}");
    }
    for done in [
        "def f(u):\n    if ok(u):\n        return 1\n    else:\n        raise E\n",
        "def f(u):\n    try:\n        x = ok(u)\n    except E:\n        return 1\n    else:\n        return x\n",
    ] {
        assert_eq!(closed(Lang::Python, done), 1, "{done}");
    }
    // An arrow function made of an expression gives back what it is.
    let source = "const f = u => !bad(u); const g = u => { return bad(u) };";
    let read = table(Lang::JavaScript, source);
    assert_eq!(read.closed.len(), 2);
    let gives: Vec<String> = read
        .returns
        .iter()
        .map(|r| test(&read, source, r.test))
        .collect();
    assert_eq!(gives, ["not answer()", "answer()"]);
}

/// The walk passes over expressions that hold nothing it looks for. These do.
#[test]
fn code_inside_expressions_is_read() {
    for source in [
        "go([1, x if ok(u) else y])",
        "go([1if ok(u)else y])",
        "go({'a': ok(u) and x})",
        "go(a=(ok(u)or x))",
        "go(f'{x if ok(u) else y}')",
        "go('a' f'{ok(u) and x}')",
        "go(a[lambda: x if ok(u) else y])",
        "go(\"\u{e9}\"if ok(u) else y)",
        // The grammar takes this character for a space.
        "go(x\u{200b}if ok(u) else y)",
    ] {
        assert!(!py(source).is_empty(), "{source}");
    }
    for source in [
        "go([ok(u) ? x : y])",
        "go([ok(u)?.5:1])",
        "go([ok(z ?? u) ? x : y])",
        "go({ a: ok(u) && x })",
        "go(`a ${ok(u) || x}`)",
        "go(() => { if (ok(u)) x(u) })",
        "go(function () { if (ok(u)) x(u) })",
        "go({ a() { if (ok(u)) x(u) } })",
        "go(class { a() { if (ok(u)) x(u) } })",
        // The comment before the body ends like the code before an object.
        "go(function () // (\n{ if (ok(u)) x(u) })",
        "go(function () /* ( */ { if (ok(u)) x(u) })",
        "go(function ()\n--> (\n{ if (ok(u)) x(u) })",
    ] {
        assert!(!js(source).is_empty(), "{source}");
    }
    // Names bound inside an expression no longer stand for what they held before.
    assert!(!is_checked(
        Lang::Python,
        "def f(u):\n    good = ok(u)\n    go([(good := u)])\n    if good:\n        go(u)\n"
    ));
    assert!(!is_checked(
        Lang::JavaScript,
        "function f(u) { let good = ok(u); go([(good = u)]); if (good) go(u) }"
    ));
    let element = "go(<a b={ok(u) ? x : y}>{ok(u) && <b/>}</a>)";
    assert_eq!(rows(Lang::Tsx, element).len(), 3);
}

/// What a function gives back is not read from a statement with a syntax error in it.
#[test]
fn a_damaged_return_says_nothing() {
    for (lang, source) in [
        (Lang::Python, "def f(u):\n    return ok(u) $ x\n"),
        (Lang::JavaScript, "function f(u) { return ok(u) # x; }"),
    ] {
        let table = table(lang, source);
        assert!(table.returns.iter().all(|r| r.test == 0), "{source}");
    }
}

#[test]
fn a_loop_is_listed_with_what_runs_again() {
    let loops = |lang, source: &str| -> Vec<String> {
        let table = table(lang, source);
        table.loops.iter().map(|p| at(source, *p)).collect()
    };
    assert_eq!(
        loops(
            Lang::Python,
            "def f(us):\n    if ok(us):\n        for u in us:\n            go(u)\n    while more(): go(us)\n"
        ),
        ["for u in us: go(u)", "while more(): go(us)"]
    );
    // What a loop does first, it does once.
    assert_eq!(
        loops(
            Lang::JavaScript,
            "function f(us) { if (ok(us)) { for (let i = first(); i < 3; i++) go(us[i]); } }"
        ),
        ["i < 3; i++) go(us[i]);"]
    );
}

#[test]
fn long_and_nested_tests_stay_bounded() {
    // Ten thousand statements one after the other, and as many in one chain.
    let mut repeated = String::from("def f(u):\n");
    let mut chain = String::from("def f(u):\n    if ok(u):\n        pass\n");
    for i in 0..10_000 {
        repeated.push_str(&format!("    if bad{i}(u):\n        return\n"));
        chain.push_str(&format!("    elif ok{i}(u):\n        x = {i}\n"));
    }
    for source in [&repeated, &chain] {
        let table = table(Lang::Python, source);
        assert!(!table.cut);
        assert!(table.reached.len() <= 3 * 10_001, "{}", table.reached.len());
    }
    let nested = format!("{}{}", "if (ok(u)) { ".repeat(3000), "}".repeat(3000));
    assert_eq!(table(Lang::JavaScript, &nested).reached.len(), 3000);
    let joined = format!("if ({}) stop()", vec!["ok(u)"; 5000].join(" && "));
    let table = table(Lang::JavaScript, &joined);
    assert!(table.tests.len() < 400_000, "{}", table.tests.len());
    // A long check is cut, and its text stays on one line.
    let long = format!("if ok(u,\n   {}):\n    stop()\n", "[x],".repeat(500));
    let rows = py(&long);
    assert!(
        rows[0].ends_with("...)") && rows[0].len() < 140,
        "{}",
        rows[0]
    );
}

fn read_quickly(lang: Lang, source: &str) -> Decisions {
    let start = Instant::now();
    let table = table(lang, source);
    assert!(start.elapsed() < SLOW, "took {:?}", start.elapsed());
    table
}

#[test]
fn the_handlers_of_one_try_are_read_once() {
    let calls = "        a(u)\n".repeat(13_000);
    let handlers: String = (0..13_000)
        .map(|i| format!("    except E{i}:\n        raise\n"))
        .collect();
    let source = format!("def f(u):\n    try:\n{calls}{handlers}    go(u)\n");
    let table = read_quickly(Lang::Python, &source);
    assert_eq!(table.statements.len(), 13_001);
    assert!(
        table
            .statements
            .iter()
            .take(12_999)
            .all(|s| s.after.len() == 2)
    );
    // One handler with a long body, in JavaScript.
    let source = format!(
        "function f(u) {{ try {{ {} }} catch (e) {{ {} throw e }} go(u) }}",
        "a(u);".repeat(20_000),
        "b;".repeat(20_000)
    );
    let table = read_quickly(Lang::JavaScript, &source);
    assert!(
        table
            .statements
            .iter()
            .take(19_999)
            .all(|s| s.after.len() == 2)
    );
}

#[test]
fn a_value_many_tests_use_is_read_once() {
    // Each name stands for 32 uses of the one before it: 32 to the power of 7 in all.
    let mut names = String::from("def f(u):\n    ok0 = ok(u)\n");
    for i in 1..8 {
        let uses = vec![format!("ok{}", i - 1); 32].join(" and ");
        names.push_str(&format!("    ok{i} = {uses}\n"));
    }
    names.push_str("    if ok7:\n        go(u)\n");
    let table = read_quickly(Lang::Python, &names);
    assert!(table.tests.len() < 400, "{}", table.tests.len());
    // Each name is asked where it is set, so none of them is far from the test it stands for,
    // and the last one holds hundreds of tests in one another.
    let mut nested = String::from("def f(u):\n    a0 = ok(u)\n    b0 = ok(u)\n");
    for i in 1..400 {
        let j = i - 1;
        nested.push_str(&format!(
            "    a{i} = a{j} or b{j}\n    if a{i}:\n        go(u)\n    b{i} = a{j} and b{j}\n"
        ));
    }
    let table = read_quickly(Lang::Python, &nested);
    assert!(table.cut);
    let mut heights: Vec<usize> = Vec::new();
    for test in &table.tests {
        let parts = match test {
            Test::Not(part) => vec![*part],
            Test::All(parts) | Test::Any(parts) => parts.clone(),
            _ => Vec::new(),
        };
        let inside = parts.iter().map(|p| heights[*p as usize]).max();
        heights.push(1 + inside.unwrap_or(0));
    }
    let highest = heights.into_iter().max().unwrap_or(0);
    assert_eq!(highest, usize::from(super::MAX_TEST_HEIGHT));
    // A call with many arguments, and a long chain that is no test.
    for value in [
        format!("ok({})", vec!["1"; 50_000].join(", ")),
        format!("a{}", " < b".repeat(2_000)),
    ] {
        let uses = "    if good:\n        go(u)\n".repeat(20_000);
        read_quickly(
            Lang::Python,
            &format!("def f(u):\n    good = {value}\n{uses}"),
        );
    }
}

#[test]
fn a_long_value_is_looked_at_once_however_many_tests_use_its_name() {
    let python = |value: String| {
        let uses = "    if k:\n        go(u)\n".repeat(20_000);
        let source = format!("def f(u):\n    k = {value}\n{uses}    if ok(u):\n        go(u)\n");
        (Lang::Python, source)
    };
    let javascript = |value: String| {
        let uses = "if (k) go(u); ".repeat(40_000);
        let source = format!("function f(u) {{ const k = {value}; {uses} if (ok(u)) go(u); }}");
        (Lang::JavaScript, source)
    };
    // A text in many pieces, long lists, and a name behind many comments.
    for (lang, source) in [
        python(format!("({})", "'a' ".repeat(20_000))),
        python(format!("[{}]", "1, ".repeat(40_000))),
        javascript(format!("[{}]", "1, ".repeat(40_000))),
        javascript(format!("({} u)", "/**/".repeat(40_000))),
    ] {
        let table = read_quickly(lang, &source);
        assert!(!table.cut, "{lang:?}");
        let tests: Vec<&Test> = table
            .reached
            .iter()
            .map(|r| &table.tests[r.test as usize])
            .collect();
        assert!(
            matches!(tests.as_slice(), [Test::Answer(site), ..] if site.text == "ok(u)"),
            "{lang:?}: {tests:?}"
        );
    }
}

#[test]
fn the_names_of_a_long_chain_climb_to_their_statement_once() {
    // Each name stands in the assignments of all names before it, and all have one statement.
    let chain = "x = ".repeat(60_000);
    let sources = [
        (Lang::Python, format!("{chain}ok(u)\nif x:\n    go(u)\n")),
        (Lang::JavaScript, format!("{chain}ok(u); if (x) go(u)")),
    ];
    for (lang, source) in sources {
        let start = Instant::now();
        assert_eq!(rows(lang, &source), ["go(u) <- answer(ok(u))"], "{lang:?}");
        assert!(start.elapsed() < SLOW, "took {:?}", start.elapsed());
    }
}

#[test]
fn a_file_that_makes_the_walk_look_again_and_again_does_not_hold_it() {
    let n = 100_000;
    let comments = "/**/".repeat(n);
    let reads = "if (k) go(); ".repeat(n / 2);
    for (what, source) in [
        (
            "a name that is bound again under many loops",
            format!(
                "function f(u) {{ let a = 1 + u; let b = a; let k = b; {reads} {} \
                 {{ a = b = k = 1; }} }}",
                "for (;;) ".repeat(n)
            ),
        ),
        (
            "the constants a call gets",
            format!(
                "function f(u) {{ const k = f({}).x; {reads} }}",
                format!("'{}', ", "x".repeat(n / 2)).repeat(10)
            ),
        ),
        (
            "what stands between the names of a pattern and their value",
            format!("let [{}] = {comments} u;", "a, ".repeat(n)),
        ),
        (
            "what stands between a `try` and its body",
            format!(
                "try {comments} {{ {} }} catch (e) {{ throw e; }}",
                "go(u); ".repeat(n)
            ),
        ),
    ] {
        let start = Instant::now();
        let table = table_within(Duration::from_millis(100), Lang::JavaScript, &source);
        assert!(start.elapsed() < SLOW, "{what}: {:?}", start.elapsed());
        assert!(table.cut, "{what}");
    }
}

#[test]
fn a_file_past_its_time_says_so() {
    let source = "def f(u):\n    if ok(u):\n        return\n    return u in known\n";
    let whole = table(Lang::Python, source);
    let cut = table_within(Duration::ZERO, Lang::Python, source);
    assert!(!whole.cut && whole.reached.len() == 2, "{whole:?}");
    assert!(cut.cut && cut.reached.is_empty(), "{cut:?}");
    // Every way out of a function is there all the same: without one that lets everything pass,
    // the function would look like a check.
    let returns = |table: &Decisions| table.returns.iter().map(|r| r.at).collect::<Vec<_>>();
    assert_eq!(returns(&cut), returns(&whole));
    assert_eq!(cut.bare_returns, whole.bare_returns);
    assert_eq!(cut.closed, whole.closed);
    assert!(cut.returns.iter().all(|r| r.test == 0), "{cut:?}");
    assert_eq!((whole.returns.len(), whole.bare_returns.len()), (1, 1));
    // The time is over before all names are known: the table holds nothing.
    let long = table_within(Duration::ZERO, Lang::Python, &source.repeat(50));
    let nothing = Decisions {
        path: "app".into(),
        cut: true,
        ..Decisions::default()
    };
    assert_eq!(long, nothing);
}

#[test]
fn a_file_with_too_many_tests_says_so() {
    let source = "if (ok(u)) go(u);\n".repeat(super::MAX_TESTS - 100);
    let table = table(Lang::JavaScript, &source);
    assert!(!table.cut, "one test each: {}", table.tests.len());
    let table = self::table(Lang::JavaScript, &source.repeat(2));
    assert!(table.cut && table.tests.len() <= super::MAX_TESTS);
}

#[test]
fn the_text_of_a_check_leaves_out_what_longer_strings_hold() {
    let text = |lang, source: &str| -> String {
        let table = table(lang, source);
        match table.tests.last() {
            Some(Test::Answer(site) | Test::Compare(_, site) | Test::Number(_, _, site)) => {
                site.text.clone()
            }
            other => panic!("{source}: {other:?}"),
        }
    };
    for (test, shown) in [
        ("x.startswith('https://')", "x.startswith('https://')"),
        ("'..' in x", "'..' in x"),
        (
            "allows(x, token='hunter22hunter22')",
            "allows(x, token='...')",
        ),
        (
            "same(new(b\"signing key of the shop\", x), y)",
            "same(new(b\"...\", x), y)",
        ),
        ("allows(x, r'''one 'two' three''')", "allows(x, r'''...''')"),
        ("allows(x, 'signing ' 'key 1')", "allows(x, '...' 'key 1')"),
        (
            "allows(f'signed by {x['long name']} for the shop', y)",
            "allows(f'...{x['...']}...', y)",
        ),
        ("allows(f'{x}/{y}', y)", "allows(f'{x}/{y}', y)"),
        ("allows(x, '\\x41\\x42\\x43')", "allows(x, '...')"),
    ] {
        assert_eq!(
            text(Lang::Python, &format!("if {test}:\n    stop()\n")),
            shown
        );
    }
    for (test, shown) in [
        ("x.startsWith(\"http://\")", "x.startsWith(\"http://\")"),
        ("allows(x, 'signing key of the shop')", "allows(x, '...')"),
        (
            "allows(`signed by ${x('long name')} for the shop`)",
            "allows(`...${x('...')}...`)",
        ),
        ("/^[a-z]+$/.test(x)", "/^[a-z]+$/.test(x)"),
    ] {
        assert_eq!(
            text(Lang::JavaScript, &format!("if ({test}) stop()")),
            shown
        );
    }
    // More strings than are looked at: the text ends before the first one that was not.
    let many = format!(
        "if ok(u, [{}]):\n    stop()\n",
        "'a key of the shop', ".repeat(5_000)
    );
    let cut = text(Lang::Python, &many);
    assert!(
        cut.starts_with("ok(u, ['...', '...'") && !cut.contains("shop"),
        "{cut}"
    );
}

#[test]
fn a_secret_in_a_check_is_masked() {
    let source = "if key == 'abcdefghijklmnopqrstuvwx':\n    stop()\n";
    let unit = hunterkai_parse::parse(Lang::Python, source.as_bytes(), 512).expect("parses");
    let secret = crate::SecretSpan {
        range: hunterkai_core::ByteRange { start: 11, end: 35 },
        masked: hunterkai_core::record::MaskedSecret::new("abcdefghijklmnopqrstuvwx"),
    };
    let table = decisions_of("app.py", &[unit], source.as_bytes(), &[secret]).unwrap_or_default();
    let Some(Test::Compare(Comparison::Equal, site)) = table.tests.last() else {
        panic!("{:?}", table.tests);
    };
    assert!(!site.text.contains("efghijkl"), "{}", site.text);
}

#[test]
fn a_test_knows_whether_the_code_waits_for_the_answer() {
    let waits = |lang: Lang, source: &str| -> Vec<bool> {
        let table = table(lang, source);
        let site = |r: &hunterkai_core::decisions::Reached| {
            let mut id = r.test;
            loop {
                match table.tests.get(id as usize)? {
                    Test::Not(part) => id = *part,
                    Test::Answer(s) | Test::Number(_, _, s) | Test::Compare(_, s) => {
                        return Some(s.awaited);
                    }
                    _ => return None,
                }
            }
        };
        table.reached.iter().filter_map(site).collect()
    };
    for (source, awaited) in [
        ("if (await ok(u)) go(u);", true),
        ("if (ok(u)) go(u);", false),
        ("const sure = await ok(u); if (sure) go(u);", true),
        ("const sure = ok(u); if (await sure) go(u);", true),
        ("const sure = ok(u); if (sure) go(u); await sure;", false),
        ("const sure = ok(u); if (!sure) stop(); await sure;", false),
        ("if ((await ok(u)).fine) go(u);", true),
        ("if (await ok(u).fine) go(u);", false),
        ("const { fine } = await ok(u); if (fine) go(u);", true),
        ("const { fine } = ok(u); if (await fine) go(u);", false),
        ("if ((await count(u)) > 3) go(u);", true),
        ("if (count(u) > 3) go(u);", false),
        ("if ((await find(u)) === null) go(u);", true),
        (
            "const both = ok(u) && good(u); if (await both) go(u);",
            false,
        ),
    ] {
        let found = waits(Lang::JavaScript, source);
        assert!(
            found.contains(&awaited) && !found.contains(&!awaited),
            "{source}: {found:?}"
        );
    }
    for (source, awaited) in [
        (
            "async def f(u):\n    if await ok(u):\n        go(u)\n",
            true,
        ),
        ("async def f(u):\n    if ok(u):\n        go(u)\n", false),
        (
            "async def f(u):\n    sure = ok(u)\n    if not sure:\n        go(u)\n    await sure\n",
            false,
        ),
        (
            "async def f(u):\n    sure = ok(u)\n    if not await sure:\n        go(u)\n",
            true,
        ),
    ] {
        let found = waits(Lang::Python, source);
        assert!(
            found.contains(&awaited) && !found.contains(&!awaited),
            "{source}: {found:?}"
        );
    }
}
