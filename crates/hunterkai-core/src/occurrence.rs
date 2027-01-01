//! Occurrence ids and cone signatures.
//!
//! Internal graph ids change on any edit, so they are never exported. A finding's exported
//! **occurrence id** hashes stable tokens only: no line numbers and no byte offsets. Blank lines,
//! comment edits, unrelated edits in the same file and moving a function within the file keep
//! the id, unless another function has the same name and statement and nothing tells the two apart
//! (below). A file rename keeps the id when the caller passes the pre-rename path (rename tracking
//! is the universe's job).
//!
//! A flow's id rests on its sink and the atom of its root cause, never on the source site its
//! witness starts at: the witness search may start the same flow at another site of the same
//! atom when unrelated code changes, and the finding is the same. A flow that is a finding about
//! test code only because its source lies there says so in its key ([`TEST_CODE_ROOT`]): it never
//! shares a key with a production flow into the same sink, so a unit test added to a project
//! changes no production id.
//!
//! Enclosing symbols enter ids and signatures without the counters that tell functions of one
//! name apart ([`stable_symbol`]): a program that registers its handlers as callbacks without a
//! name has one such counter per handler, and a handler added above the others shifts them all.
//! For a flow, the engine puts what names such a callback where it is written, such as the path
//! of its route, in the counter's place. Findings that still agree on every field are numbered in
//! the order of their sinks, and how many there are is part of their cone signatures
//! ([`cone_among_alike`]): only their order tells them apart, so their review records lapse when
//! one is added or removed, and an id passes to another of them when two change places.
//!
//! Ids follow a named scheme ([`OCCURRENCE_SCHEME`]); reports and stored runs name it, so ids of
//! two schemes are never compared as if they could match.
//!
//! The **cone signature** sits beside the id. A dismissal or baseline entry holds only while
//! the cone signature is unchanged; otherwise the finding reopens with reason `cone-changed`.
//! `docs/engine-design.md`, section 12, lists which change of the code changes which of the two.

use crate::hash::hash_fields;

/// The scheme of the occurrence ids [`occurrence_id`] gives: `v2`, ids that leave a flow's source
/// site out.
pub const OCCURRENCE_SCHEME: &str = "v2";

/// The scheme of the ids in reports and stored runs that name none: ids that hash a flow's source
/// site too.
pub const UNNAMED_OCCURRENCE_SCHEME: &str = "v1";

/// The root-cause symbol of a flow from a source in test code into a sink that is not in test
/// scope. No symbol of a program is written this way.
pub const TEST_CODE_ROOT: &str = "<test code>";

/// The stable inputs of an occurrence id.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OccurrenceKey<'a> {
    /// Rule id, for example `py.sql-injection`.
    pub rule_id: &'a str,
    /// Repository-relative path (forward slashes), rename-tracked.
    pub path: &'a str,
    /// Qualified name of the enclosing symbol of the sink (function or class) without counters
    /// ([`stable_symbol`]), or `<module>`; the engine adds a digest of what names a callback
    /// without a name of its own.
    pub symbol: &'a str,
    /// What stands for the whole sink call or store: a digest of its code without layout, or its
    /// text (normalised by [`normalize_code_text`]) where the code cannot be read.
    pub sink_text: &'a str,
    /// Root cause: the source atom id (flows) or the misuse pattern id.
    pub root_kind: &'a str,
    /// Enclosing symbol of the root cause, for a finding whose root cause lies at its own site (a
    /// misuse finding, a review pointer, a policy finding). Empty for a flow, whose id never
    /// depends on the source site the witness search picked, or [`TEST_CODE_ROOT`].
    pub root_symbol: &'a str,
    /// Text of such a root cause (normalised); empty for a flow.
    pub root_text: &'a str,
    /// Ordinal among findings that agree on every field above (0 for the first), in the order of
    /// their sink spans.
    pub ordinal: u32,
}

/// Format: `hk1-` followed by 24 hex characters, in the scheme [`OCCURRENCE_SCHEME`].
pub fn occurrence_id(key: &OccurrenceKey<'_>) -> String {
    let sink = normalize_code_text(key.sink_text);
    let root = normalize_code_text(key.root_text);
    let ordinal = key.ordinal.to_string();
    let h = hash_fields(&[
        "occurrence-v2",
        key.rule_id,
        key.path,
        key.symbol,
        &sink,
        key.root_kind,
        key.root_symbol,
        &root,
        &ordinal,
    ]);
    format!("hk1-{}", &h.to_hex()[..24])
}

/// Drop whitespace (including newlines) except one space between two word characters, so
/// re-formatting a call (`f(a, b)` versus `f(\n  a,\n  b\n)`) does not change ids.
pub fn normalize_code_text(s: &str) -> String {
    fn is_word(c: char) -> bool {
        c.is_alphanumeric() || c == '_' || c == '$'
    }
    let mut out = String::with_capacity(s.len());
    let mut pending_space = false;
    for ch in s.chars() {
        if ch.is_whitespace() {
            pending_space = !out.is_empty();
        } else {
            if pending_space && out.chars().last().is_some_and(is_word) && is_word(ch) {
                out.push(' ');
            }
            pending_space = false;
            out.push(ch);
        }
    }
    out
}

/// `symbol` without the counters that tell functions of one name in one scope apart: `#` and
/// digits at the end of a name, as in `server:app.get#3.<arrow>#1`. A counter depends on how many
/// such functions stand above, so an unrelated one added there changes it.
pub fn stable_symbol(symbol: &str) -> String {
    let mut out = String::with_capacity(symbol.len());
    let mut rest = symbol;
    while let Some((head, tail)) = rest.split_once('#') {
        out.push_str(head);
        let after = tail.trim_start_matches(|c: char| c.is_ascii_digit());
        if after.len() < tail.len() && (after.is_empty() || after.starts_with('.')) {
            rest = after;
        } else {
            out.push('#');
            rest = tail;
        }
    }
    out.push_str(rest);
    out
}

/// The cone signature of one of `alike` findings that agree on every field of their occurrence
/// keys but the ordinal, given its own signature. A finding with no other like it keeps its own.
///
/// Only their order tells such findings apart, so when one is added or removed, an id may name
/// another of them than before. The number of them in the signature makes every review record of
/// them lapse then, instead of covering another finding than the one its author looked at.
pub fn cone_among_alike(cone: &str, alike: usize) -> String {
    if alike <= 1 {
        return cone.to_string();
    }
    let h = hash_fields(&["cone-among-alike", cone, &alike.to_string()]);
    format!("cone1-{}", &h.to_hex()[..24])
}

/// One token of a witness for the cone signature: (node kind, enclosing symbol, spec atom id or "").
pub type ConeToken<'a> = (&'a str, &'a str, &'a str);

/// Hash of the ordered witness tokens plus the sorted sets of guards and sanitizers on the chop.
/// Built from tokens only, never from bytes or positions.
pub fn cone_signature(
    tokens: &[ConeToken<'_>],
    guards: &[String],
    sanitizers: &[String],
) -> String {
    let mut fields: Vec<String> = vec!["cone-v1".to_string()];
    for (kind, symbol, atom) in tokens {
        fields.push(format!("{kind}\u{1f}{symbol}\u{1f}{atom}"));
    }
    let mut g: Vec<&String> = guards.iter().collect();
    g.sort();
    g.dedup();
    let mut s: Vec<&String> = sanitizers.iter().collect();
    s.sort();
    s.dedup();
    fields.push(format!("guards:{}", g.len()));
    fields.extend(g.into_iter().cloned());
    fields.push(format!("sanitizers:{}", s.len()));
    fields.extend(s.into_iter().cloned());
    let refs: Vec<&str> = fields.iter().map(String::as_str).collect();
    format!("cone1-{}", &hash_fields(&refs).to_hex()[..24])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key<'a>(sink: &'a str, ordinal: u32) -> OccurrenceKey<'a> {
        OccurrenceKey {
            rule_id: "py.sql-injection",
            path: "app/db.py",
            symbol: "app.db.find_user",
            sink_text: sink,
            root_kind: "py.flask.request.args",
            root_symbol: "app.views.search",
            root_text: "request.args",
            ordinal,
        }
    }

    #[test]
    fn whitespace_does_not_change_id() {
        let a = occurrence_id(&key("cur.execute(q)", 0));
        let b = occurrence_id(&key("cur.execute(\n    q\n)", 0));
        assert_eq!(a, b);
        assert!(a.starts_with("hk1-") && a.len() == 28);
    }

    #[test]
    fn ordinal_and_text_matter() {
        assert_ne!(
            occurrence_id(&key("cur.execute(q)", 0)),
            occurrence_id(&key("cur.execute(q)", 1))
        );
        assert_ne!(
            occurrence_id(&key("cur.execute(q)", 0)),
            occurrence_id(&key("cur.execute(r)", 0))
        );
    }

    #[test]
    fn ids_hash_the_scheme_tag_and_every_key_field_in_order() {
        let k = key("cur.execute(q)", 2);
        let expected = hash_fields(&[
            "occurrence-v2",
            "py.sql-injection",
            "app/db.py",
            "app.db.find_user",
            "cur.execute(q)",
            "py.flask.request.args",
            "app.views.search",
            "request.args",
            "2",
        ]);
        assert_eq!(
            occurrence_id(&k),
            format!("hk1-{}", &expected.to_hex()[..24])
        );
        assert_eq!(OCCURRENCE_SCHEME, "v2");
        // A flow leaves its root cause's site out: only the sink and the root atom remain.
        let flow = OccurrenceKey {
            root_symbol: "",
            root_text: "",
            ..key("cur.execute(q)", 0)
        };
        assert_ne!(
            occurrence_id(&flow),
            occurrence_id(&key("cur.execute(q)", 0))
        );
        let other_atom = OccurrenceKey {
            root_kind: "py.flask.request.form",
            ..flow.clone()
        };
        assert_ne!(occurrence_id(&flow), occurrence_id(&other_atom));
    }

    #[test]
    fn counters_of_functions_of_one_name_leave_the_symbol() {
        for (symbol, stable) in [
            ("server:app.get#3", "server:app.get"),
            ("server:app.get#12.<arrow>#1", "server:app.get.<arrow>"),
            ("app.views.wrapper#2.inner", "app.views.wrapper.inner"),
            (
                "comparison in server:app.get#3",
                "comparison in server:app.get",
            ),
            // A private member, a name with a letter after the digits, and signs alone stay.
            ("store:Store.#db.get", "store:Store.#db.get"),
            ("store:#1a.get", "store:#1a.get"),
            ("a#", "a#"),
            ("##2", "#"),
            ("", ""),
            ("app.views.search", "app.views.search"),
        ] {
            assert_eq!(stable_symbol(symbol), stable, "{symbol}");
        }
    }

    #[test]
    fn a_signature_says_how_many_findings_are_alike() {
        let cone = cone_signature(&[("source", "f", "a"), ("sink", "f", "b")], &[], &[]);
        assert_eq!(cone_among_alike(&cone, 1), cone);
        let two = cone_among_alike(&cone, 2);
        assert_ne!(two, cone);
        assert_ne!(two, cone_among_alike(&cone, 3));
        assert!(two.starts_with("cone1-") && two.len() == cone.len());
    }

    #[test]
    fn cone_changes_when_a_guard_is_removed() {
        let t = [("source", "f", "a"), ("sink", "f", "b")];
        let with = cone_signature(&t, &["is_admin".into()], &[]);
        let without = cone_signature(&t, &[], &[]);
        assert_ne!(with, without);
        let reordered = cone_signature(&t, &["x".into(), "y".into()], &[]);
        let reordered2 = cone_signature(&t, &["y".into(), "x".into()], &[]);
        assert_eq!(reordered, reordered2);
    }
}
