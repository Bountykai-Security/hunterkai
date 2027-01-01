//! What the code around a match does besides the match itself: the calls of the function it
//! stands in, the API paths that the definitions it configures use, and the conditions that
//! decide whether it runs. A response header that echoes the caller's origin matters together
//! with the one that allows credentials, and a view without request-forgery protection matters
//! when it trusts the browser's session.
//!
//! Every node read costs one unit of the question's work ([`Walk`]). A question whose work runs
//! out answers no, and the rule writes a capped ledger row.

use std::collections::HashSet;

use hunterkai_parse::Node;

use crate::syntax::{named_children, text, unwrap_expr};
use crate::value_uses::{Walk, is_function, unit_occurrences};

/// The parent of `node`, for one unit of work.
fn up<'t>(w: &mut Walk<'_, 't>, node: Node<'t>) -> Option<Node<'t>> {
    if w.spend(1) { w.parent(node) } else { None }
}

/// Is `child` the node in the field `field` of `parent`?
fn holds(parent: Node<'_>, field: &str, child: Node<'_>) -> bool {
    parent
        .child_by_field_name(field)
        .is_some_and(|c| c.id() == child.id())
}

/// Does `test` hold for `root` or a node under it? The test gets the field each node sits in.
fn any_node<'t>(
    w: &mut Walk<'_, 't>,
    root: Node<'t>,
    test: &mut dyn FnMut(&mut Walk<'_, 't>, Node<'t>, Option<&str>) -> bool,
) -> bool {
    let mut cursor = root.walk();
    loop {
        if !w.spend(1) {
            return false;
        }
        let field = cursor.field_name();
        if test(w, cursor.node(), field) {
            return true;
        }
        if cursor.goto_first_child() {
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                return false;
            }
        }
    }
}

/// Does `test` hold for some call in the smallest function around `node`, functions nested in
/// it included? Outside functions the whole unit counts.
pub(crate) fn function_calls<'t>(
    w: &mut Walk<'_, 't>,
    node: Node<'t>,
    test: &mut dyn FnMut(Node<'t>) -> bool,
) -> bool {
    let mut around = node;
    while let Some(parent) = up(w, around) {
        around = parent;
        if is_function(around.kind()) {
            break;
        }
    }
    any_node(w, around, &mut |_, n, _| {
        matches!(n.kind(), "call" | "call_expression") && test(n)
    })
}

/// Does `test` hold for some variable or attribute that a definition configured by `node` uses?
/// When `node` stands in a decorator, that definition is the decorated function or class, and
/// for a method its whole class. Otherwise the definitions are the functions and classes of the
/// unit that the arguments of the call `node` name, those decorated through such a name
/// (`@api.route(...)` for `exempt(api)`), and the calls `node` itself is an argument of.
/// Python only.
pub(crate) fn definition_uses<'t>(
    w: &mut Walk<'_, 't>,
    node: Node<'t>,
    test: &mut dyn FnMut(Node<'t>) -> bool,
) -> bool {
    if !w.py() {
        return false;
    }
    let roots = match decorated_by(w, node) {
        Some(definition) => vec![definition],
        None => {
            let mut roots = vec![outermost_call(w, node)];
            roots.extend(named_by(w, node));
            roots
        }
    };
    roots.into_iter().any(|root| {
        any_node(w, root, &mut |w, n, field| match n.kind() {
            "attribute" => test(n),
            // Not the member of an attribute, nor the name of a keyword argument.
            "identifier" => {
                field != Some("attribute")
                    && test(n)
                    && !(field == Some("name")
                        && w.parent(n).is_some_and(|p| p.kind() == "keyword_argument"))
            }
            _ => false,
        })
    })
}

/// Does the unit hold a definition that `node` configures (see [`definition_uses`]): a decorated
/// one, or one that the arguments of the call `node` name? Python only.
pub(crate) fn definition_in_file<'t>(w: &mut Walk<'_, 't>, node: Node<'t>) -> bool {
    w.py() && (decorated_by(w, node).is_some() || !named_by(w, node).is_empty())
}

/// The definition whose decorator holds `node`; for a method, the class around it.
fn decorated_by<'t>(w: &mut Walk<'_, 't>, node: Node<'t>) -> Option<Node<'t>> {
    let mut cur = node;
    let definition = loop {
        let parent = up(w, cur)?;
        match parent.kind() {
            "decorator" => break up(w, parent)?,
            "argument_list"
            | "call"
            | "attribute"
            | "keyword_argument"
            | "list"
            | "tuple"
            | "parenthesized_expression" => cur = parent,
            _ => return None,
        }
    };
    let class = up(w, definition)
        .filter(|block| block.kind() == "block")
        .and_then(|block| up(w, block))
        .filter(|class| class.kind() == "class_definition");
    Some(match class {
        Some(class) => with_decorators(w, class),
        None => definition,
    })
}

/// A function or class with its decorators, when it has some.
fn with_decorators<'t>(w: &mut Walk<'_, 't>, definition: Node<'t>) -> Node<'t> {
    up(w, definition)
        .filter(|p| p.kind() == "decorated_definition")
        .unwrap_or(definition)
}

/// The outermost of the calls that `node` is an argument of, or `node` itself:
/// `login_required(csrf_exempt(view))`.
fn outermost_call<'t>(w: &mut Walk<'_, 't>, node: Node<'t>) -> Node<'t> {
    let mut outermost = node;
    let mut cur = node;
    while let Some(parent) = up(w, cur) {
        match parent.kind() {
            "argument_list" | "keyword_argument" | "parenthesized_expression" => {}
            "call" => outermost = parent,
            _ => break,
        }
        cur = parent;
    }
    outermost
}

/// The definitions of the unit that a call outside decorators names in its arguments, and those
/// decorated through such a name: see [`definition_uses`].
fn named_by<'t>(w: &mut Walk<'_, 't>, node: Node<'t>) -> Vec<Node<'t>> {
    let mut names: Vec<Node<'t>> = Vec::new();
    if let Some(arguments) = node.child_by_field_name("arguments") {
        any_node(w, arguments, &mut |_, n, field| {
            if n.kind() == "identifier" && !matches!(field, Some("attribute" | "name")) {
                names.push(n);
            }
            false
        });
    }
    let mut definitions = Vec::new();
    let mut seen: HashSet<&[u8]> = HashSet::new();
    let mut found: HashSet<usize> = HashSet::new();
    for name in names {
        let Some(key) = w.src().get(name.byte_range()) else {
            continue;
        };
        if !seen.insert(key) {
            continue;
        }
        // The work the occurrences cost is their only bound.
        for o in unit_occurrences(w, name, usize::MAX - 1).unwrap_or_default() {
            if let Some(definition) = definition_of(w, o.node)
                && found.insert(definition.id())
            {
                definitions.push(definition);
            }
        }
    }
    definitions
}

/// The function or class that `name` names, or that is decorated through it.
fn definition_of<'t>(w: &mut Walk<'_, 't>, name: Node<'t>) -> Option<Node<'t>> {
    let mut cur = name;
    loop {
        let parent = up(w, cur)?;
        match parent.kind() {
            "function_definition" | "class_definition" if holds(parent, "name", cur) => {
                return Some(with_decorators(w, parent));
            }
            "attribute" if holds(parent, "object", cur) => cur = parent,
            "call" if holds(parent, "function", cur) => cur = parent,
            "decorator" => return up(w, parent),
            _ => return None,
        }
    }
}

/// Does `test` hold for something the code asks before it runs `node`, inside the function around
/// it, and that came out true there? What it asks stands in the condition of an `if` or a
/// conditional expression one of whose branches holds `node`, before it in `&&`, `||`, `??`,
/// `and` or `or`, or in an earlier `if` whose branch leaves (`if (!known(origin)) return;`). See
/// [`asked_and_true`] for how a condition is taken apart.
pub(crate) fn guarded_by<'t>(
    w: &mut Walk<'_, 't>,
    node: Node<'t>,
    test: &mut dyn FnMut(Node<'t>) -> bool,
) -> bool {
    let mut cur = node;
    while let Some(parent) = up(w, cur) {
        if is_function(parent.kind()) {
            return false;
        }
        // The condition before `cur`, and how it came out where `cur` runs.
        let condition = match parent.kind() {
            "if_statement" | "elif_clause" | "ternary_expression" => parent
                .child_by_field_name("condition")
                .map(|c| (c, holds(parent, "consequence", cur))),
            "binary_expression" | "boolean_operator" if holds(parent, "right", cur) => {
                let left = parent.child_by_field_name("left");
                match operator(parent, w.src()).as_str() {
                    "&&" | "and" => left.map(|c| (c, true)),
                    "||" | "or" | "??" => left.map(|c| (c, false)),
                    _ => None,
                }
            }
            // `a if condition else b`: three expressions without field names.
            "conditional_expression" => {
                let parts = named_children(parent);
                let first = parts.first().is_some_and(|a| a.id() == cur.id());
                parts.get(1).map(|c| (*c, first))
            }
            "statement_block" | "block" | "program" | "module" => {
                let statements = named_children(parent);
                if !w.spend(statements.len()) {
                    return false;
                }
                let earlier = statements.iter().take_while(|s| s.id() != cur.id());
                for statement in earlier.filter(|s| leaves_when(**s)) {
                    if let Some(c) = statement.child_by_field_name("condition")
                        && asked_and_true(w, c, false, test)
                    {
                        return true;
                    }
                }
                None
            }
            _ => None,
        };
        if let Some((c, outcome)) = condition
            && c.id() != cur.id()
            && asked_and_true(w, c, outcome, test)
        {
            return true;
        }
        cur = parent;
    }
    false
}

/// Does `test` hold for something that `condition` asks and that came out true, when the whole
/// condition came out as `outcome`?
///
/// `!` and `not` turn the outcome around, and so does a comparison with `false` or with what a
/// search gives that found nothing (`sites.indexOf(origin) === -1`, `sites.find(...) === null`).
/// The operands of `&&`, `||`, `??`, `and` and `or` are read with the outcome of the whole:
/// which of them decided it is not known, so each one counts. An inequality that came out true
/// says only what a value is not, so it is left out; one that came out false is the equality it
/// denies, and is handed over as it is written. A conditional expression is left out: which of
/// its values it gave is not known. Parentheses are taken off.
fn asked_and_true<'t>(
    w: &mut Walk<'_, 't>,
    condition: Node<'t>,
    outcome: bool,
    test: &mut dyn FnMut(Node<'t>) -> bool,
) -> bool {
    let src = w.src();
    let mut parts = vec![(condition, outcome)];
    while let Some((part, outcome)) = parts.pop() {
        if !w.spend(1) {
            return false;
        }
        let part = unwrap_expr(part);
        let negated = match part.kind() {
            "not_operator" => part.child_by_field_name("argument"),
            "unary_expression" if operator(part, src) == "!" => {
                part.child_by_field_name("argument")
            }
            "ternary_expression" | "conditional_expression" => continue,
            _ => None,
        };
        if let Some(inner) = negated {
            parts.push((inner, !outcome));
            continue;
        }
        let Some((operator, left, right)) = operation(part, src) else {
            if outcome && test(part) {
                return true;
            }
            continue;
        };
        if matches!(operator.as_str(), "&&" | "||" | "??" | "and" | "or") {
            parts.push((left, outcome));
            parts.push((right, outcome));
            continue;
        }
        let unequal = matches!(operator.as_str(), "!=" | "!==" | "<>" | "is not" | "not in");
        let equal = matches!(operator.as_str(), "==" | "===" | "is");
        let found = if equal || unequal {
            // What a comparison with a constant says about its other operand.
            [(left, right), (right, left)]
                .into_iter()
                .find_map(
                    |(asked, constant)| match short_text(constant, src).as_str() {
                        "true" | "True" => Some((asked, outcome != unequal)),
                        "false" | "False" | "-1" | "null" | "undefined" | "None" => {
                            Some((asked, outcome == unequal))
                        }
                        _ => None,
                    },
                )
        } else {
            match (operator.as_str(), short_text(right, src).as_str()) {
                (">", "-1") | (">=", "0") => Some((left, outcome)),
                ("<", "0") => Some((left, !outcome)),
                _ => None,
            }
        };
        match found {
            Some(asked) => parts.push(asked),
            None if outcome != unequal && test(part) => return true,
            None => {}
        }
    }
    false
}

/// The source of an expression that is as short as the constants [`asked_and_true`] knows, empty
/// for a longer one.
fn short_text(expression: Node<'_>, src: &[u8]) -> String {
    let expression = unwrap_expr(expression);
    if expression.end_byte() - expression.start_byte() > "undefined".len() {
        return String::new();
    }
    text(expression, src).into_owned()
}

/// The operator of an expression, empty when it has none.
fn operator(expression: Node<'_>, src: &[u8]) -> String {
    expression
        .child_by_field_name("operator")
        .map(|o| text(o, src).into_owned())
        .unwrap_or_default()
}

/// The operator and the operands of an expression with two of them.
fn operation<'t>(node: Node<'t>, src: &[u8]) -> Option<(String, Node<'t>, Node<'t>)> {
    match node.kind() {
        "binary_expression" | "boolean_operator" => Some((
            operator(node, src),
            node.child_by_field_name("left")?,
            node.child_by_field_name("right")?,
        )),
        // `a in b`, `a is not b`: the operator may be more than one word.
        "comparison_operator" => {
            let operands = named_children(node);
            let [left, right] = operands.as_slice() else {
                return None;
            };
            let mut cursor = node.walk();
            let words: Vec<String> = node
                .children(&mut cursor)
                .filter(|c| !c.is_named())
                .map(|c| text(c, src).into_owned())
                .collect();
            let words = words.join(" ");
            let operator = words.split_whitespace().collect::<Vec<_>>().join(" ");
            Some((operator, *left, *right))
        }
        _ => None,
    }
}

/// Is `statement` an `if` whose branch leaves the code around it?
fn leaves_when(statement: Node<'_>) -> bool {
    let leaves = |n: Node<'_>| {
        matches!(
            n.kind(),
            "return_statement"
                | "throw_statement"
                | "raise_statement"
                | "continue_statement"
                | "break_statement"
        )
    };
    statement.kind() == "if_statement"
        && statement
            .child_by_field_name("consequence")
            .is_some_and(|branch| {
                leaves(branch) || named_children(branch).last().is_some_and(|n| leaves(*n))
            })
}

#[cfg(test)]
mod tests {
    use hunterkai_core::Lang;

    use crate::Capped;
    use crate::catalog::Catalog;
    use crate::code::{QUERY_LIMIT, run};
    use crate::context::{FileContext, UnitContext};

    /// A rule that reports every `mark()` call for which `predicate` holds.
    fn catalog(family: &str, call: &str, predicate: &str) -> Catalog {
        let rules = format!(
            "version: 1\nfamily: {family}\nrules:\n  - id: {}.demo\n    class: csrf\n    \
             title: Demo\n    message: Demo message.\n    fix_note: demo-note\n    \
             query: '({call} function: (_) @callee) @report'\n    where:\n      \
             - path: {{ capture: callee, is: 'mark' }}\n      - {predicate}\n    \
             tests: {{ must_match: 'mark()', must_not_match: 'other()' }}\n",
            if family == "python" { "py" } else { "js" },
        );
        let cat = Catalog::load(&[("demo.yaml", &rules)]);
        assert!(cat.all_errors().is_empty(), "{:?}", cat.all_errors());
        cat
    }

    fn check(cat: &Catalog, lang: Lang, src: &str) -> (usize, Vec<Capped>) {
        let parsed = hunterkai_parse::parse(lang, src.as_bytes(), 512).unwrap();
        assert!(parsed.error_ranges.is_empty(), "{src}");
        let file = FileContext {
            bytes: src.as_bytes(),
            units: vec![UnitContext::new(&parsed, src.as_bytes())],
            answers: &[],
            path: "demo",
        };
        let (mut hits, mut caps) = (Vec::new(), Vec::new());
        run(
            cat,
            &file,
            &[true],
            QUERY_LIMIT,
            &mut hits,
            &mut Vec::new(),
            &mut caps,
        );
        (hits.len(), caps)
    }

    fn python(cat: &Catalog, src: &str) -> bool {
        check(cat, Lang::Python, src).0 > 0
    }

    fn javascript(cat: &Catalog, src: &str) -> bool {
        check(cat, Lang::JavaScript, src).0 > 0
    }

    #[test]
    fn calls_of_the_same_function_count() {
        let cat = catalog(
            "js",
            "call_expression",
            "function_calls: { is: '**.send', args: [{ pos: 0, value: { string: '^b$' } }] }",
        );
        for (src, want) in [
            ("function f(r) { mark(); r.send('b'); }", true),
            ("function f(r) { r.send('b'); if (r.ok) { mark(); } }", true),
            // Another argument, another call and another function.
            ("function f(r) { mark(); r.send('a'); }", false),
            ("function f(r) { mark(); r.read('b'); }", false),
            (
                "function f(r) { mark(); } function g(r) { r.send('b'); }",
                false,
            ),
            // A function nested in it counts, one around it does not.
            ("function f(r) { mark(); r.on(() => r.send('b')); }", true),
            ("function f(r) { r.send('b'); r.on(() => mark()); }", false),
            // Outside functions the whole file counts.
            ("mark(); app.use((r) => r.send('b'));", true),
        ] {
            assert_eq!(javascript(&cat, src), want, "{src}");
        }
    }

    #[test]
    fn the_definition_a_call_configures_is_read() {
        let cat = catalog("python", "call", "definition_uses: '**.request.user'");
        for (src, want) in [
            (
                "@mark()\ndef f(request):\n    return request.user.id\n",
                true,
            ),
            ("@mark()\ndef f(request):\n    return request.path\n", false),
            // Another decorator of it.
            (
                "@allow(lambda request: request.user)\n@mark()\ndef f(request):\n    pass\n",
                true,
            ),
            // The next function is not it.
            (
                "@mark()\ndef f(request):\n    pass\ndef g(request):\n    request.user\n",
                false,
            ),
            // A method stands for its class.
            (
                "class A:\n    @mark()\n    def b(self):\n        pass\n    def c(self):\n        \
                 return self.request.user\n",
                true,
            ),
            // The definitions a call names, and the calls around it.
            ("def f(request):\n    request.user\nmark(f)\n", true),
            ("def f(request):\n    request.user\nmark(g)\n", false),
            (
                "class A:\n    def c(self):\n        self.request.user\nmark(A.as_view())\n",
                true,
            ),
            ("allow(mark(f), key=lambda request: request.user)\n", true),
            (
                "allow(mark(f), g)\nallow(lambda request: request.user)\n",
                false,
            ),
            // Those decorated through a name it is given.
            (
                "mark(api)\n@api.route('/a')\ndef f(request):\n    request.user\n",
                true,
            ),
            (
                "mark(api)\n@web.route('/a')\ndef f(request):\n    request.user\n",
                false,
            ),
        ] {
            assert_eq!(python(&cat, src), want, "{src}");
        }
    }

    #[test]
    fn the_file_holds_a_definition_that_is_decorated_or_named() {
        let cat = catalog("python", "call", "definition_in_file: true");
        for (src, want) in [
            ("@mark()\ndef f():\n    pass\n", true),
            ("def f():\n    pass\nmark(f)\n", true),
            ("class A:\n    pass\nmark(A.as_view())\n", true),
            ("mark(api)\n@api.route('/a')\ndef f():\n    pass\n", true),
            // Imported, made by a call, or registered in some other way.
            ("from pages import api\nmark(api)\n", false),
            ("api = Pages('a')\nmark(api)\n", false),
            (
                "api = Pages('a')\nmark(api)\napi.add('/a', f)\ndef f():\n    pass\n",
                false,
            ),
            ("allow(mark(f), g)\ndef g():\n    pass\n", false),
        ] {
            assert_eq!(python(&cat, src), want, "{src}");
        }
    }

    #[test]
    fn a_name_that_is_no_variable_is_no_use() {
        let cat = catalog("python", "call", "definition_uses: '**.signed_in'");
        for (src, want) in [
            ("@signed_in\n@mark()\ndef f():\n    pass\n", true),
            (
                "@mark()\ndef f():\n    return page(signed_in=False)\n",
                false,
            ),
            (
                "@mark()\ndef f():\n    return page(state=signed_in)\n",
                true,
            ),
            ("@mark()\ndef f():\n    return 'signed_in'\n", false),
        ] {
            assert_eq!(python(&cat, src), want, "{src}");
        }
    }

    #[test]
    fn conditions_that_decide_whether_the_code_runs_count() {
        let text = "guarded_by: { text: '^known\\(' }";
        let cat = catalog("js", "call_expression", text);
        for (src, want) in [
            ("if (known(a)) { mark(); }", true),
            ("if (known(a)) mark(); else other();", true),
            ("known(a) && mark();", true),
            ("known(a) ? mark() : other();", true),
            (
                "function f(a) { if (!a) return; if (!known(a)) { throw a; } mark(); }",
                true,
            ),
            // One operand of several, and what a comparison with a constant only spells out.
            ("if (a && (known(a) || b)) { mark(); }", true),
            (
                "function f(a) { if (!a || !known(a)) return; mark(); }",
                true,
            ),
            ("if (known(a) !== false) { mark(); }", true),
            ("if (known(a) !== -1) { mark(); }", true),
            ("if (known(a) != null) { mark(); }", true),
            ("if (known(a) > -1) { mark(); }", true),
            ("if (known(a) === 'x') { mark(); }", true),
            ("if (known(a) !== 'x') { other(); } else { mark(); }", true),
            // The other side of the condition.
            ("if (!known(a)) { mark(); }", false),
            ("if (known(a)) { other(); } else { mark(); }", false),
            ("function f(a) { if (known(a)) return; mark(); }", false),
            ("known(a) || mark();", false),
            ("known(a) ? other() : mark();", false),
            ("if (known(a) === false) { mark(); }", false),
            ("if (known(a) === -1) { mark(); }", false),
            ("if (known(a) === undefined) { mark(); }", false),
            ("if (known(a) ? false : true) { mark(); }", false),
            ("if (known(a) < 0) { mark(); }", false),
            ("if (known(a) !== 'x') { mark(); }", false),
            // Not reached through the condition.
            ("if (known(a)) { other(); } mark();", false),
            ("function f(a) { mark(); if (known(a)) return; }", false),
            ("known(a) + mark();", false),
            ("if (known(mark())) { other(); }", false),
            // The condition stands outside the function.
            ("if (known(a)) { run(() => mark()); }", false),
            // Another condition.
            ("if (a) { mark(); }", false),
        ] {
            assert_eq!(javascript(&cat, src), want, "{src}");
        }
        let cat = catalog("python", "call", text);
        for (src, want) in [
            ("if known(a):\n    mark()\n", true),
            ("if a:\n    other()\nelif known(a):\n    mark()\n", true),
            ("x = mark() if known(a) else None\n", true),
            ("x = known(a) and mark()\n", true),
            (
                "def f(a):\n    if not known(a):\n        raise a\n    mark()\n",
                true,
            ),
            ("if known(a) is True and a:\n    mark()\n", true),
            ("if known(a) in b:\n    mark()\n", true),
            // The other side of the condition.
            (
                "if a:\n    other()\nelif not known(a):\n    mark()\n",
                false,
            ),
            ("x = other() if known(a) else mark()\n", false),
            ("x = known(a) or mark()\n", false),
            (
                "def f(a):\n    if known(a):\n        raise a\n    mark()\n",
                false,
            ),
            ("if known(a) not in b:\n    mark()\n", false),
            ("x = known(a) + mark()\n", false),
            ("if known(a):\n    other()\nmark()\n", false),
        ] {
            assert_eq!(python(&cat, src), want, "{src}");
        }
    }

    #[test]
    fn a_function_too_large_to_read_gives_no_answer_and_a_capped_row() {
        let long = |n: usize| {
            format!(
                "function f(r) {{ mark(); {} r.send('b'); }}",
                "r.read(1, 2, 3);".repeat(n)
            )
        };
        let calls = "function_calls: { is: '**.send', args: [{ pos: 0, value: { string: 'b' } }] }";
        let cat = catalog("js", "call_expression", calls);
        assert_eq!(check(&cat, Lang::JavaScript, &long(100)).0, 1);
        let (hits, caps) = check(&cat, Lang::JavaScript, &long(20_000));
        assert_eq!((hits, caps.len()), (0, 1), "{caps:?}");
        assert!(caps[0].bound.contains("work bound"), "{caps:?}");
    }
}
