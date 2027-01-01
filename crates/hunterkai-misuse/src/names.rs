//! Name normalisation: every identifier, attribute, key or config key is compared in one form,
//! lower-case words joined by `_`, so `apiKey`, `API_KEY`, `api-key` and `ApiKey` all read
//! `api_key`, and `ETag` reads `e_tag`.

use crate::reading::{self, Limit};

/// Longest name considered, in characters; longer names are cut.
pub(crate) const MAX_NAME: usize = 160;

/// Does `text` read as one name (`password`, `X-Api-Key`, `db.secret`), rather than as a message
/// or some other piece of text?
pub(crate) fn reads_as_name(text: &str) -> bool {
    !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '$'))
}

/// Note that a name longer than [`MAX_NAME`] is cut. A key can be any text (a sentence of a
/// translation catalogue, a list of style classes, an address): such a text names nothing, so
/// cutting it leaves nothing out.
fn note_cut(name: &str) {
    if reads_as_name(name) {
        reading::note(Limit::NameLength);
    }
}

/// `name`, cut at [`MAX_NAME`].
pub(crate) fn shortened(name: &str) -> String {
    match name.char_indices().nth(MAX_NAME) {
        Some((end, _)) => {
            note_cut(name);
            name[..end].to_string()
        }
        None => name.to_string(),
    }
}

/// Split `name` into lower-case words joined by `_`.
///
/// Word boundaries are any non-alphanumeric character, a lower-case letter or digit followed by
/// an upper-case letter (`apiKey`), and the last capital of a capital run followed by a
/// lower-case letter (`APIKey` gives `api_key`). Digits stay attached to their word (`sha256`).
pub fn normalize_name(name: &str) -> String {
    if name.chars().nth(MAX_NAME).is_some() {
        note_cut(name);
    }
    words(name)
}

/// The words of [`normalize_name`], of a name or of a value compared with one: a value longer
/// than any name read is no name, so cutting it leaves nothing out.
fn words(text: &str) -> String {
    let chars: Vec<char> = text.chars().take(MAX_NAME).collect();
    let mut out = String::with_capacity(chars.len() + 4);
    let mut pending_sep = false;
    for (i, &c) in chars.iter().enumerate() {
        if !c.is_alphanumeric() {
            pending_sep = !out.is_empty();
            continue;
        }
        if c.is_uppercase() && i > 0 && !out.is_empty() {
            let prev = chars[i - 1];
            let next_lower = chars.get(i + 1).is_some_and(|n| n.is_lowercase());
            if prev.is_lowercase() || prev.is_ascii_digit() || (prev.is_uppercase() && next_lower) {
                pending_sep = true;
            }
        }
        if pending_sep && !out.is_empty() && !out.ends_with('_') {
            out.push('_');
        }
        pending_sep = false;
        for l in c.to_lowercase() {
            out.push(l);
        }
    }
    out
}

/// True when `value` is the same name as `name` once both are normalised (`API_KEY` and
/// `"api-key"`).
pub fn same_name(name: &str, value: &str) -> bool {
    let n = normalize_name(name);
    !n.is_empty() && n == words(value)
}

/// True when `value` is a dotted key of lower-case words that ends in `name`: `repeatedPassphrase`
/// and `"form.sign-up.repeated-passphrase"`. A table of labels or messages names its keys after
/// its fields.
///
/// A word is letters, with at most one digit before them (`2fa`), or one digit, so a value with a
/// generated part (`a91f3c.passphrase`) is no such key.
pub fn key_ends_in_name(name: &str, value: &str) -> bool {
    let is_word = |w: &str| {
        let letters = w.strip_prefix(|c: char| c.is_ascii_digit()).unwrap_or(w);
        !w.is_empty() && letters.bytes().all(|b| b.is_ascii_lowercase())
    };
    value
        .rsplit_once('.')
        .is_some_and(|(_, last)| same_name(name, last))
        && value.split(['.', '-', '_']).all(is_word)
}

/// True when `value` only repeats a part of `name`, a word or several: `COMMENT_TOKEN` and
/// `"comment"`. A program that reads code labels the kinds of its tokens that way.
pub fn repeats_part_of_name(name: &str, value: &str) -> bool {
    let plain = value
        .bytes()
        .all(|b| b.is_ascii_alphabetic() || matches!(b, b'_' | b'-' | b'.' | b' '));
    plain && has_part(name, value)
}

/// Is `value` one of the words of `name`, or several in a row? Case and separators do not matter
/// (`Ed25519PrivateKey` and `"ed25519"`).
pub(crate) fn has_part(name: &str, value: &str) -> bool {
    let (name, part) = (normalize_name(name), words(value));
    !part.is_empty() && part != name && format!("_{name}_").contains(&format!("_{part}_"))
}

/// True when `value` spells `name` once case and separators are ignored: `GatePassword` and
/// `"gatepassword"`, `API_KEY` and `"api-key"`. Looser than [`same_name`], which also compares
/// where the words split.
pub fn spells_name(name: &str, value: &str) -> bool {
    let n = normalize_name(name).replace('_', "");
    !n.is_empty() && n == words(value).replace('_', "")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_common_styles() {
        assert_eq!(normalize_name("apiKey"), "api_key");
        assert_eq!(normalize_name("API_KEY"), "api_key");
        assert_eq!(normalize_name("api-key"), "api_key");
        assert_eq!(normalize_name("APIKey"), "api_key");
        assert_eq!(normalize_name("ETag"), "e_tag");
        assert_eq!(normalize_name("etag"), "etag");
        assert_eq!(normalize_name("clientSecret"), "client_secret");
        assert_eq!(normalize_name("SECRET_KEY"), "secret_key");
        assert_eq!(normalize_name("__secret__"), "secret");
        assert_eq!(normalize_name("#token"), "token");
        assert_eq!(normalize_name("sha256Digest"), "sha256_digest");
        assert_eq!(normalize_name("X-Api-Key"), "x_api_key");
        assert_eq!(normalize_name("sessionId"), "session_id");
        assert_eq!(normalize_name("session.id"), "session_id");
        assert_eq!(normalize_name(""), "");
        assert_eq!(normalize_name("$$$"), "");
    }

    #[test]
    fn long_and_odd_input_is_bounded() {
        let long = "a".repeat(10_000);
        assert_eq!(normalize_name(&long).len(), MAX_NAME);
        assert_eq!(normalize_name("ÄpfelKuchen"), "äpfel_kuchen");
    }

    #[test]
    fn same_name_ignores_style() {
        assert!(same_name("API_KEY", "api-key"));
        assert!(!same_name("API_KEY", "abc123"));
        assert!(!same_name("", ""));
    }

    #[test]
    fn a_key_ends_in_the_name_it_labels() {
        for (name, value) in [
            ("repeatedPassphrase", "form.sign-up.repeated-passphrase"),
            ("REPEATED_PASSPHRASE", "form.repeated_passphrase"),
            ("passphrase", "sign-up.2fa.passphrase"),
        ] {
            assert!(key_ends_in_name(name, value), "{name} {value}");
        }
        for (name, value) in [
            // Another name, or only the end of this one.
            ("JWT_SECRET", "my-app.jwt-signing-secret"),
            ("secret", "my-app.session-secret"),
            ("password", "quiet-river.lamp-stone"),
            // A part that is not made of words.
            ("password", "a91f3c.password"),
            ("password", "Form.password"),
            ("password", "form..password"),
            ("password", ".password"),
            // No key at all.
            ("password", "password"),
            ("password", "form."),
            ("", "form."),
            ("", ""),
        ] {
            assert!(!key_ends_in_name(name, value), "{name} {value}");
        }
    }

    #[test]
    fn a_label_repeats_a_part_of_its_name() {
        for (name, value) in [
            ("COMMENT_TOKEN", "comment"),
            ("closingBracketToken", "closing-bracket"),
        ] {
            assert!(repeats_part_of_name(name, value), "{name} {value}");
        }
        for (name, value) in [
            ("COMMENT_TOKEN", "commented"),
            ("COMMENT_TOKEN", "comm"),
            ("COMMENT_TOKEN", "comment-7f3k"),
            ("COMMENT_TOKEN", "comment_token"),
            ("LEVEL_2_TOKEN", "level_2"),
            ("COMMENT_TOKEN", ""),
        ] {
            assert!(!repeats_part_of_name(name, value), "{name} {value}");
        }
    }

    #[test]
    fn a_part_of_a_name_is_made_of_its_words() {
        assert!(has_part("Ed25519PrivateKey", "Ed25519"));
        assert!(has_part("X448PrivateKey", "x448"));
        assert!(has_part("RSAPrivateKey", "RSA"));
        assert!(!has_part("Ed25519PrivateKey", "Ed255"));
        assert!(!has_part("Ed25519PrivateKey", "Ed25519PrivateKey"));
        assert!(!has_part("AdminPassword", "Harbor2291"));
        assert!(!has_part("AdminPassword", ""));
    }

    #[test]
    fn spells_name_ignores_case_and_separators() {
        assert!(spells_name("GatePassword", "gatepassword"));
        assert!(spells_name("API_KEY", "api-key"));
        assert!(spells_name("basic", "Basic"));
        assert!(!same_name("GatePassword", "gatepassword"));
        assert!(!spells_name("NightPassword", "2nd-night-password"));
        assert!(!spells_name("", ""));
        assert!(!spells_name("$$", "__"));
    }
}
