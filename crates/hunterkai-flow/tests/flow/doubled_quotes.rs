//! Values whose quotes are doubled, inside quotes of query text: a finding under the condition
//! that the database ends the text all the same. The end-to-end tests of the engine
//! (`crates/hunterkai-engine/tests/doubled_quotes.rs`) hold the texts programs write; these hold
//! how a spec row is read and what the walk back from the text does.

use hunterkai_core::VulnClass;
use hunterkai_core::tier::BlockingCause;
use hunterkai_flow::FlowResult;
use hunterkai_flow::testkit::{FnBuilder, ModuleBuilder, lit, run, specs, val};
use hunterkai_ir::ValueId;

use crate::common::only;

/// A Python pack: a source, two databases, one of which reads backslashes as escapes, and calls
/// that replace a text.
const PACK: &str = r#"
pack: t-doubled
family: python
version: 1
sources:
  - id: t.doubled.input
    path: inputs.read()
sinks:
  - id: t.doubled.execute
    path: standard.execute
    class: sql-injection
    position: query-text
    fix_note: sql-parameterize
  - id: t.doubled.execute-escapes
    path: escaping.execute
    class: sql-injection
    position: query-text
    backslash_escapes: true
    fix_note: sql-parameterize
propagators:
  - id: t.doubled.text
    path: "**.{replace,strip}"
    from: [receiver]
  - id: t.doubled.column
    path: frames.column
    from: [0]
  - id: t.doubled.substituted
    path: textx.substitute
    from: [2]
character_replacements:
  - id: t.doubled.replace
    paths: ["**.replace"]
    except: ["frames.**"]
    text: receiver
    form: text
    replaced: 0
    replacement: 1
  - id: t.doubled.substitute
    paths: ["**.substitute"]
    text: 2
    form: text
    replaced: 0
    replacement: 1
"#;

const UNPROTECTED: &str = "only if doubling the quotes does not protect the value in this database";

/// `<database>.execute("SELECT id FROM people WHERE name = <quote>" + value + "<quote>")` with
/// the value that `value` makes of `inputs.read()`.
fn query(
    database: &str,
    quote: &str,
    value: impl FnOnce(&mut FnBuilder<'_>, ValueId) -> ValueId,
) -> FlowResult {
    let mut m = ModuleBuilder::python("app/people.py");
    let f = m.func("find", &[]);
    let mut b = m.f(f);
    let inputs = b.global("inputs");
    let name = b.method(inputs, "read", &[]);
    let value = value(&mut b, name);
    let before = format!("SELECT id FROM people WHERE name = {quote}");
    let text = b.concat(&[lit(&before), val(value), lit(quote)]);
    let database = b.global(database);
    b.method(database, "execute", &[text]);
    run(vec![m.build()], &specs(&[PACK]))
}

/// `<text>.replace(<quote>, <by>)`.
fn replaced(b: &mut FnBuilder<'_>, text: ValueId, quote: &str, by: &str) -> ValueId {
    let args = [b.str(quote), b.str(by)];
    b.method(text, "replace", &args)
}

/// True when the finding waits for the database, false when nothing holds the value.
fn waits(r: &FlowResult) -> bool {
    let c = only(r, VulnClass::SqlInjection);
    let note = &c.witness.last().expect("a sink step").note;
    match (c.blocking_cause, c.undecided_condition.as_deref()) {
        (None, None) => {
            assert!(!note.contains("could not decide"), "{note}");
            false
        }
        (Some(BlockingCause::UndecidedCondition), Some(UNPROTECTED)) => {
            assert!(note.contains(UNPROTECTED), "{note}");
            true
        }
        _ => panic!("{c:#?}"),
    }
}

#[test]
fn a_value_waits_inside_quotes_of_the_character_it_doubles() {
    for quote in ["'", "\"", "`"] {
        let twice = format!("{quote}{quote}");
        assert!(waits(&query("standard", quote, |b, name| {
            replaced(b, name, quote, &twice)
        })));
        for other in ["'", "\"", "`"].into_iter().filter(|&o| o != quote) {
            assert!(!waits(&query("standard", other, |b, name| {
                replaced(b, name, quote, &twice)
            })));
        }
        assert!(!waits(&query("standard", "", |b, name| {
            replaced(b, name, quote, &twice)
        })));
        for by in [quote, "", "\\'", "'''", " ''"] {
            assert!(
                !waits(&query("standard", quote, |b, name| {
                    replaced(b, name, quote, by)
                })),
                "{quote} by {by}"
            );
        }
    }
}

#[test]
fn a_database_that_reads_backslashes_as_escapes_leaves_nothing_open() {
    for quote in ["'", "\""] {
        let twice = format!("{quote}{quote}");
        assert!(!waits(&query("escaping", quote, |b, name| {
            replaced(b, name, quote, &twice)
        })));
    }
    // A name in backticks has no escapes.
    assert!(waits(&query("escaping", "`", |b, name| {
        replaced(b, name, "`", "``")
    })));
}

#[test]
fn a_call_counts_only_as_its_row_describes_it() {
    // The text at a position.
    let substitute = |quote: &'static str| {
        move |b: &mut FnBuilder<'_>, name: ValueId| {
            let args = [b.str(quote), b.str("''"), name];
            let textx = b.global("textx");
            b.method(textx, "substitute", &args)
        }
    };
    assert!(waits(&query("standard", "'", substitute("'"))));
    assert!(!waits(&query("standard", "'", substitute("''"))));
    // A count, by position or by name, may leave a quote single.
    assert!(!waits(&query("standard", "'", |b, name| {
        let args = [b.str("'"), b.str("''"), b.num(1)];
        b.method(name, "replace", &args)
    })));
    assert!(!waits(&query("standard", "'", |b, name| {
        let (args, count) = ([b.str("'"), b.str("''")], b.num(1));
        b.method_kw(name, "replace", &args, &[("count", count)])
    })));
    // What is put in is not a constant.
    assert!(!waits(&query("standard", "'", |b, name| {
        let by = b.global("doubled");
        let args = [b.str("'"), by];
        b.method(name, "replace", &args)
    })));
    // A method of the same name on an object that is no text.
    assert!(!waits(&query("standard", "'", |b, name| {
        let frames = b.global("frames");
        let column = b.method(frames, "column", &[name]);
        replaced(b, column, "'", "''")
    })));
}

#[test]
fn a_value_waits_only_when_it_is_doubled_wherever_it_comes_from() {
    let doubled = |b: &mut FnBuilder<'_>, name: ValueId| replaced(b, name, "'", "''");
    // A merge of two such values and a word.
    assert!(waits(&query("standard", "'", |b, name| {
        let (one, other, word) = (doubled(b, name), doubled(b, name), b.str("anyone"));
        b.phi(&[one, other, word])
    })));
    // One branch leaves the value as it came.
    assert!(!waits(&query("standard", "'", |b, name| {
        let one = doubled(b, name);
        b.phi(&[one, name])
    })));
    // One branch doubles another quote.
    assert!(!waits(&query("standard", "'", |b, name| {
        let (one, other) = (doubled(b, name), replaced(b, name, "\"", "\"\""));
        b.phi(&[one, other])
    })));
    // Changed again: the cut may leave one quote of a pair.
    assert!(!waits(&query("standard", "'", |b, name| {
        let one = doubled(b, name);
        b.method(one, "strip", &[])
    })));
}

#[test]
fn a_loop_that_hands_a_value_on_is_followed_once() {
    let r = query("standard", "'", |b, name| {
        let one = replaced(b, name, "'", "''");
        // The merge at the head of a loop takes what the body, the next value, may keep of it.
        let kept: ValueId = one + 2;
        let head = b.phi(&[one, kept]);
        assert_eq!(b.select(&[head, one]), kept);
        head
    });
    assert!(waits(&r));
    assert!(
        !r.capped.iter().any(|c| c.bound.contains("max_text_depth")),
        "{:?}",
        r.capped
    );
}
