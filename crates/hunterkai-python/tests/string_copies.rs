//! Constants held by names, and the strings, keys and membership tests that use them: what a
//! module copies stays in proportion to its source, no text is lost past the bounds, the module
//! counts where it reached them, the code after that place is lowered as before, and a string
//! built from a thousand lines reaches none.

mod common;

use std::collections::HashMap;
use std::fmt::Write as _;

use common::lower;
use hunterkai_ir::{Const, Function, LoweringBound, Module, StrPart, ValueId, ValueKind};

/// The text and the parts of every value of a module, in bytes, as the lowering counts them.
fn held(m: &Module) -> usize {
    let of = |kind: &ValueKind| match kind {
        ValueKind::Const {
            value: Const::Str(s) | Const::Bytes(s),
        } => s.len(),
        ValueKind::Concat { parts } => parts
            .iter()
            .map(|p| match p {
                StrPart::Lit { text } => 32 + text.len(),
                StrPart::Val { .. } => 32,
            })
            .sum(),
        ValueKind::Field { name, .. } => name.len(),
        _ => 0,
    };
    let values = m.functions.iter().flat_map(|f| &f.values);
    values.map(|v| of(&v.kind)).sum()
}

/// How long the text of a value is when every string in it is written out, for values built from
/// constants and strings only.
fn described(f: &Function, v: ValueId, seen: &mut HashMap<ValueId, u128>) -> u128 {
    if let Some(&n) = seen.get(&v) {
        return n;
    }
    let n = match &f.value(v).expect("a value of the function").kind {
        ValueKind::Const {
            value: Const::Str(s),
        } => s.len() as u128,
        ValueKind::Concat { parts } => parts
            .iter()
            .map(|p| match p {
                StrPart::Lit { text } => text.len() as u128,
                StrPart::Val { value } => described(f, *value, seen),
            })
            .sum(),
        other => panic!("not a string: {other:?}"),
    };
    seen.insert(v, n);
    n
}

/// `s0 = first`, then `s1`, `s2`, ..., each `line` with `@` for the string before it.
fn chain(first: &str, line: &str, n: usize) -> String {
    let mut s = format!("s0 = {first}\n");
    for i in 1..=n {
        let _ = writeln!(s, "s{i} = {}", line.replace('@', &format!("s{}", i - 1)));
    }
    s
}

/// `s0 = first`, then `s1` to `s16`, each twice the one before it, so that `s16` holds `first`,
/// one character, 65,536 times.
fn doubled(first: &str) -> String {
    let source = "# What a module copies is in proportion to its source.\n";
    format!("{source}{}", chain(first, "@ + @", 16))
}

/// [`doubled`], then `line` three thousand times (`@` is the longest string).
fn reused(first: &str, line: &str) -> String {
    let line = format!("{}\n", line.replace('@', "s16"));
    format!("{}{}", doubled(first), line.repeat(3000))
}

/// A template that holds `first` 4,096 times, then `line` three hundred times (`@` is it).
fn applied(first: &str, line: &str) -> String {
    let line = format!("{}\n", line.replace('@', "s12"));
    format!("{}{}", chain(first, "@ + @", 12), line.repeat(300))
}

/// A module-level tuple of 64 times one 64 KiB string, and a function with `line` three thousand
/// times (`@` is the tuple).
fn tested(line: &str) -> String {
    let names = ["s16"; 64].join(", ");
    let line = format!("    {}\n", line.replace('@', "names"));
    format!(
        "{}names = ({names})\ndef pick(x):\n{}",
        doubled("'a'"),
        line.repeat(3000)
    )
}

/// Most bytes a module of `source` bytes may hold: what it may copy (512 bytes for each of its
/// first 65,536 and 32 for each of the others), its own text, and one part for each place that
/// refers to a value instead of copying it.
fn most(source: usize) -> usize {
    let later = source.saturating_sub(1 << 16);
    (source - later) * 512 + later * 32 + source * 33
}

#[test]
fn what_a_module_copies_stays_in_proportion_to_its_source() {
    let strings = Some(LoweringBound::StringParts);
    let templates = Some(LoweringBound::TemplateParts);
    let members = Some(LoweringBound::MembershipTest);
    let shapes = [
        ("plus", chain("'a'", "@ + @", 40), strings),
        ("f-string", chain("'a'", "f'{@}{@}'", 40), strings),
        ("join", chain("'a'", "''.join([@, @])", 40), strings),
        ("bytes", chain("b'a'", "@ + @", 40), strings),
        // A string of values alone is kept apart at its parts, before the bounds on text.
        ("values in an f-string", chain("x", "f'{@}{@}'", 40), None),
        (
            "values in a wide f-string",
            chain("x", &format!("f'{}'", "{@}".repeat(128)), 12),
            None,
        ),
        ("one more character", reused("'a'", "x = @ + 'b'"), strings),
        ("one part each", reused("'a'", "x = f'{y}{@}{y}'"), strings),
        (
            "many in one string",
            reused("'a'", &format!("x = {}", vec!["@ + y"; 40].join(" + "))),
            strings,
        ),
        ("separator", reused("'a'", "x = @.join([y, y, y])"), strings),
        (
            "written separator",
            format!(
                "x = '{}'.join([{}])\n",
                "a".repeat(3000),
                "y, ".repeat(3000)
            ),
            strings,
        ),
        (
            "format template",
            applied("'{}'", "x = @.format(y)"),
            templates,
        ),
        (
            "format template of fields",
            applied("'{0.a}'", "x = @.format(y)"),
            templates,
        ),
        ("percent template", applied("'%s'", "x = @ % y"), templates),
        (
            "field name of a percent template",
            chain("'a'", "@ + @", 14) + "x = '%(' + s14 + ')s'\n" + &"y = x % z\n".repeat(300),
            templates,
        ),
        ("key", reused("'a'", "x = y[@]"), strings),
        ("append", reused("'a'", "s16 += 'b'"), strings),
        ("membership", tested("x if x in @ else 0"), members),
        ("no membership", tested("0 if x not in @ else x"), members),
        (
            "branch",
            tested("if x in @: print(x)\n    x = input()"),
            members,
        ),
    ];
    for (name, src, bound) in shapes {
        let m = lower(src.as_bytes(), "strings.py");
        let held = held(&m);
        assert!(held <= most(src.len()), "{name}: {held} from {}", src.len());
        let hit: Vec<LoweringBound> = m.bound_hits.keys().copied().collect();
        assert_eq!(hit, Vec::from_iter(bound), "{name}");
        // A bound on work is no code that was not lowered.
        assert!(m.partial_ranges.is_empty(), "{name}");
    }
}

#[test]
fn a_test_of_another_value_copies_no_constants() {
    // The taken operand is not the tested one, or the condition tests no local name: the
    // constants would not be used.
    for line in [
        "0 if x in @ else x",
        "y if x in @ else 0",
        "if x.name in @: print(x)",
        "if y in @: print(x)",
    ] {
        let m = lower(tested(line).as_bytes(), "tests.py");
        assert!(m.bound_hits.is_empty(), "{line}: {:?}", m.bound_hits);
        assert!(held(&m) < 1 << 20, "{line}");
    }
}

#[test]
fn no_text_is_lost_past_the_bounds() {
    for line in ["@ + @", "f'{@}{@}'", "''.join([@, @])"] {
        let src = chain("'ab'", line, 40);
        let m = lower(src.as_bytes(), "strings.py");
        let body = &m.functions[0];
        let last = body.values.len() as ValueId - 1;
        let length = described(body, last, &mut HashMap::new());
        assert_eq!(length, 2 << 40, "{line}");
    }
}

#[test]
fn a_string_built_from_a_thousand_lines_is_one_constant() {
    let mut src = String::from("def page():\n    s = ''\n");
    let line = "<li class=\"entry\"><a href=\"/help\">a line of a page</a></li>";
    for _ in 0..1000 {
        let _ = writeln!(src, "    s += '{line}'");
    }
    src.push_str("    return s\n");
    let m = lower(src.as_bytes(), "page.py");
    assert!(m.bound_hits.is_empty(), "{:?}", m.bound_hits);
    let page = &m.functions[1];
    let text = page.returns.first().and_then(|&v| page.value(v));
    assert!(
        matches!(
            text.map(|v| &v.kind),
            Some(ValueKind::Const { value: Const::Str(s) }) if s.len() == 1000 * line.len()
        ),
        "{text:?}"
    );
}

#[test]
fn code_after_long_copies_is_lowered_as_if_it_stood_alone() {
    // A page of more lines than a module may copy, tests of 64 long constants and long strings
    // built again and again: each uses up what the module may copy so far, not what the function
    // after it needs for its template, its key, its list of names and its string.
    let code = "kinds = ('asc', 'desc', 'none')\ndef last(a, b):\n    key = 'debug'\n    \
                query = 'SELECT id FROM items WHERE name = %s ORDER BY '\n    \
                a[key] = query % b\n    order = b if b in kinds else 'asc'\n    \
                return '{} {}'.format(query, order) + key\n";
    let page =
        "def page():\n    s = ''\n".to_string() + &"    s += '<li>a line</li>'\n".repeat(5000);
    let kinds = |m: &Module| -> Vec<ValueKind> {
        let last = m.functions.last().expect("the function");
        last.values.iter().map(|v| v.kind.clone()).collect()
    };
    let alone = lower(code.as_bytes(), "last.py");
    assert!(alone.bound_hits.is_empty());
    for before in [
        page,
        tested("x if x in @ else 0"),
        reused("'a'", "x = @ + 'b'"),
    ] {
        let m = lower(format!("{before}{code}").as_bytes(), "last.py");
        assert!(!m.bound_hits.is_empty());
        assert!(m.partial_ranges.is_empty());
        assert_eq!(kinds(&m), kinds(&alone));
    }
}

#[test]
fn a_string_past_the_bounds_is_still_text_built_from_its_values() {
    // Whatever builds it: the value returned is a string, the argument is in it, and the long
    // text is not copied. The strings hold their first part 4,096 times: twice that is more than
    // one string copies, and the parts of a template take more than so short a module may copy.
    let strings = LoweringBound::StringParts;
    let templates = LoweringBound::TemplateParts;
    for (first, built, bound) in [
        ("'SELECT id '", "s12 + s12 + a", strings),
        ("'SELECT id '", "f'{s12}{s12}{a}'", strings),
        ("'SELECT id '", "s12.join([a, a, a])", strings),
        ("'id = %s '", "s12 % a", templates),
        ("'id = %(name)s '", "s12 % {'name': a}", templates),
        ("'id = {} '", "s12.format(a)", templates),
        ("'id = {name} '", "s12.format(name=a)", templates),
    ] {
        let body = chain(first, "@ + @", 12) + &format!("return {built}\n");
        let body: String = body.lines().map(|l| format!("    {l}\n")).collect();
        let m = lower(format!("def last(a):\n{body}").as_bytes(), "last.py");
        let hit: Vec<LoweringBound> = m.bound_hits.keys().copied().collect();
        assert_eq!(hit, [bound], "{built}");
        let last = m.functions.last().expect("the function");
        let result = last.returns.first().and_then(|&v| last.value(v));
        let Some(ValueKind::Concat { parts }) = result.map(|v| &v.kind) else {
            panic!("{built}: {result:?}");
        };
        let literal = parts.iter().map(|p| match p {
            StrPart::Lit { text } => text.len(),
            StrPart::Val { .. } => 0,
        });
        assert!(literal.sum::<usize>() <= 1 << 16, "{built}");
        assert!(
            reaches(last, last.params[0].value, last.returns[0]),
            "{built}"
        );
    }
}

/// Whether `from` is `to` or one of the values `to` is made of.
fn reaches(f: &Function, from: ValueId, to: ValueId) -> bool {
    let of: Vec<ValueId> = match &f.value(to).expect("a value of the function").kind {
        _ if from == to => return true,
        ValueKind::Concat { parts } => parts
            .iter()
            .filter_map(|p| match p {
                StrPart::Val { value } => Some(*value),
                StrPart::Lit { .. } => None,
            })
            .collect(),
        ValueKind::Op { operands, .. } => operands.clone(),
        ValueKind::Container { entries, .. } => entries.iter().map(|e| e.value).collect(),
        _ => Vec::new(),
    };
    of.into_iter().any(|v| reaches(f, from, v))
}

#[test]
fn a_template_used_often_reaches_no_bound() {
    // A template of 2 KB with a few fields, used by name thirty times in the same scope.
    let words = "some words of a letter, ".repeat(80);
    for (template, line) in [
        (
            format!("Dear {{0.name}}, {words} {{1}}"),
            "a = letter.format(user, sender)\n",
        ),
        (
            format!("Dear %s, {words} %s"),
            "a = letter % (user, sender)\n",
        ),
    ] {
        let src = format!("letter = '{template}'\n{}", line.repeat(30));
        let m = lower(src.as_bytes(), "letters.py");
        assert!(m.bound_hits.is_empty(), "{line}: {:?}", m.bound_hits);
        let built = m.functions[0].values.iter();
        let built = built.filter(|v| matches!(v.kind, ValueKind::Concat { .. }));
        assert_eq!(built.count(), 30, "{line}");
    }
}

#[test]
fn text_written_in_a_string_is_kept_whatever_its_length() {
    let long = "x".repeat(200_000);
    let src = format!("a = '{long}'\nb = 'y{long}' + 'z' + f'{long}{{a}}' + c\n");
    let m = lower(src.as_bytes(), "long.py");
    let body = &m.functions[0];
    let longest = body.values.iter().filter_map(|v| match &v.kind {
        ValueKind::Concat { parts } => parts
            .iter()
            .map(|p| match p {
                StrPart::Lit { text } => text.len(),
                StrPart::Val { .. } => 0,
            })
            .max(),
        _ => None,
    });
    // `b`'s own text is one literal; `a`, too long to copy, is a value part.
    assert_eq!(longest.max(), Some(400_002));
}
