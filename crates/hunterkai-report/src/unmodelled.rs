//! What a report says about the web frameworks in use that HunterKai has no model for.
//!
//! The coverage ledger lists such a framework as a row with `modelled: false`. Request data
//! that enters through it is never seen as attacker-controlled, so its handlers can be full of
//! flaws while the report is empty. Every format therefore names it in one sentence
//! ([`statement`]): the terminal and Markdown on a line of its own, with or without findings,
//! JSON in the summary, and SARIF as a tool execution notification and a run property. The
//! message of a scan without findings in JSON and SARIF holds it too ([`in_message`]).
//!
//! The names come from the spec packs, never from the scanned repository. Each renderer still
//! escapes the sentence like any other text, because a stored ledger is read from a file.

use hunterkai_core::ledger::CoverageLedger;
use serde_json::{Value, json};

use crate::escape::{self, MACHINE};
use crate::numbers::Count;

/// Frameworks named in the sentence; the rest are counted.
const NAMED: usize = 8;

/// The words that end the message of a report without findings.
const REMINDER: &str = "This does not mean the code is secure.";

/// The frameworks without a model that the scan found, by name, without repeats.
pub(crate) fn names(ledger: &CoverageLedger) -> Vec<&str> {
    let mut names: Vec<&str> = ledger
        .frameworks
        .iter()
        .filter(|f| !f.modelled)
        .map(|f| f.name.as_str())
        .collect();
    names.sort_unstable();
    names.dedup();
    names
}

/// `Koa`, `Koa and Pyramid`, `Hono, Koa and Pyramid`, at most [`NAMED`] of them by name.
fn phrase(names: &[&str]) -> String {
    let more = names.len().saturating_sub(NAMED);
    let mut parts: Vec<String> = names.iter().take(NAMED).map(|n| (*n).to_string()).collect();
    if more > 0 {
        parts.push(format!("{} more", Count::of_len(more)));
    }
    match parts.split_last() {
        Some((last, [])) => last.clone(),
        Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
        None => String::new(),
    }
}

/// The sentence every format prints when the scan found a web framework without a model, or
/// `None` without one. Engine text only: it holds no repository text.
pub(crate) fn statement(ledger: &CoverageLedger) -> Option<String> {
    let names = names(ledger);
    (!names.is_empty()).then(|| {
        format!(
            "Request data entering through {} is not followed, so flows from those requests are \
             not checked.",
            phrase(&names)
        )
    })
}

/// `message`, what JSON and SARIF say when a report has no findings, with the sentence before the
/// reminder that ends it: a client may show nothing but this message.
pub(crate) fn in_message(message: String, ledger: &CoverageLedger) -> String {
    let Some(sentence) = statement(ledger) else {
        return message;
    };
    match message.strip_suffix(REMINDER) {
        Some(start) => format!("{start}{sentence} {REMINDER}"),
        None => format!("{message} {sentence}"),
    }
}

/// The frameworks and the sentence as JSON and SARIF carry them, or `None` without one.
pub(crate) fn value(ledger: &CoverageLedger) -> Option<Value> {
    let statement = statement(ledger)?;
    let names: Vec<String> = names(ledger)
        .into_iter()
        .map(|n| escape::machine_text(n, MACHINE.inline_chars))
        .collect();
    Some(json!({
        "names": names,
        "statement": escape::machine_text(&statement, MACHINE.message_chars),
    }))
}

/// Mark a route inventory that names frameworks without a model as not complete: the routes
/// registered through them are missing from it.
pub(crate) fn mark_inventory(inventory: &mut Value, frameworks: &[String]) {
    if frameworks.is_empty() {
        return;
    }
    let names: Vec<&str> = frameworks.iter().map(String::as_str).collect();
    inventory["complete"] = Value::Bool(false);
    inventory["unmodelled_frameworks"] = names
        .iter()
        .map(|n| escape::machine_text(n, MACHINE.inline_chars))
        .collect();
    inventory["unmodelled_frameworks_note"] = Value::String(escape::machine_text(
        &inventory_statement(&names),
        MACHINE.message_chars,
    ));
}

/// What a route inventory says about the frameworks without a model it names.
pub(crate) fn inventory_statement(names: &[&str]) -> String {
    format!(
        "Routes registered through {} are not read, so they are missing from this inventory.",
        phrase(names)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use hunterkai_core::LangFamily;
    use hunterkai_core::ledger::FrameworkRow;

    fn ledger(rows: &[(&str, LangFamily, bool)]) -> CoverageLedger {
        CoverageLedger {
            frameworks: rows
                .iter()
                .map(|(name, family, modelled)| FrameworkRow {
                    name: (*name).to_string(),
                    family: *family,
                    modelled: *modelled,
                })
                .collect(),
            ..CoverageLedger::default()
        }
    }

    #[test]
    fn only_frameworks_without_a_model_are_named() {
        assert_eq!(statement(&CoverageLedger::default()), None);
        let modelled = ledger(&[("flask", LangFamily::Python, true)]);
        assert_eq!(statement(&modelled), None);
        assert!(value(&modelled).is_none());

        let one = ledger(&[
            ("express", LangFamily::Js, true),
            ("Koa", LangFamily::Js, false),
        ]);
        assert_eq!(
            statement(&one).as_deref(),
            Some(
                "Request data entering through Koa is not followed, so flows from those requests \
                 are not checked."
            )
        );
        assert_eq!(
            value(&one).map(|v| v["names"].clone()),
            Some(json!(["Koa"]))
        );
    }

    #[test]
    fn a_message_without_findings_keeps_its_reminder_last() {
        let plain = "No findings. This does not mean the code is secure.";
        let koa = ledger(&[("Koa", LangFamily::Js, false)]);
        let sentence = statement(&koa).unwrap_or_default();
        for (ledger, message, want) in [
            (&CoverageLedger::default(), plain, plain.to_string()),
            (
                &koa,
                plain,
                format!("No findings. {sentence} This does not mean the code is secure."),
            ),
            (&koa, "No findings.", format!("No findings. {sentence}")),
        ] {
            assert_eq!(in_message(message.to_string(), ledger), want);
        }
    }

    #[test]
    fn names_are_sorted_joined_and_counted_past_the_limit() {
        let two = ledger(&[
            ("Pyramid", LangFamily::Python, false),
            ("Hono", LangFamily::Js, false),
            ("Hono", LangFamily::Python, false),
        ]);
        assert_eq!(names(&two), ["Hono", "Pyramid"]);
        assert_eq!(phrase(&names(&two)), "Hono and Pyramid");
        assert_eq!(phrase(&["A", "B", "C"]), "A, B and C");
        let many: Vec<String> = (0..NAMED + 3).map(|i| format!("F{i:02}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        let text = phrase(&many);
        assert!(text.ends_with("F07 and 3 more"), "{text}");
        assert!(!text.contains("F08"), "{text}");
    }

    #[test]
    fn an_inventory_that_names_one_is_not_complete() {
        let mut v = json!({ "complete": true });
        mark_inventory(&mut v, &[]);
        assert_eq!(v, json!({ "complete": true }));
        mark_inventory(&mut v, &["Koa".to_string()]);
        assert_eq!(v["complete"], false);
        assert_eq!(v["unmodelled_frameworks"], json!(["Koa"]));
        assert_eq!(
            v["unmodelled_frameworks_note"],
            "Routes registered through Koa are not read, so they are missing from this inventory."
        );
    }
}
