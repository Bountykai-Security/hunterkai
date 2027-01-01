//! Addresses of the computer the code runs on.
//!
//! A connection to `localhost` never crosses a network, so nobody can stand between its two ends.
//! Which host names stand for the computer itself is rule data; this module takes an address
//! apart, and finds the one that a call is given in its options (`local_target`).

use hunterkai_parse::Node;

use crate::lazy_regex::Regex;
use crate::names::normalize_name;
use crate::own_mark::outside;
use crate::predicates::Paths;
use crate::syntax::{name_of, named_children, string_literal};
use crate::value_uses::{Walk, module_constant};

/// The calls that connect where their options say, and those options.
#[derive(Debug)]
pub(crate) struct LocalTarget {
    /// The calls, by API path.
    pub calls: Paths,
    /// Hosts that are the computer the code runs on.
    pub hosts: Regex,
    /// Normalised names of the options that hold the host.
    pub fields: Regex,
    /// Normalised names of options that can lead the connection elsewhere.
    pub elsewhere: Regex,
}

/// Is the match at `report` an entry of the options of one of these calls, and do they say, in
/// literals, that it connects to the computer the code runs on? They have to be the first
/// argument of the call itself and show every entry: options around them may speak of another
/// connection, and any other function may put another host in. False too when a work bound was
/// hit.
pub(crate) fn connects_to_this_computer<'t>(
    w: &mut Walk<'_, 't>,
    report: Node<'t>,
    names: &LocalTarget,
) -> bool {
    names_local_target(w, report, names).unwrap_or(false) && !w.bounded()
}

/// None when something does not show, or says something else.
fn names_local_target<'t>(
    w: &mut Walk<'_, 't>,
    report: Node<'t>,
    names: &LocalTarget,
) -> Option<bool> {
    let (_, object) = outside(w, report)?;
    let (options, arguments) = outside(w, object)?;
    if object.kind() != "object" || arguments.kind() != "arguments" {
        return None;
    }
    let first = named_children(arguments).into_iter().next()?;
    let callee = w.parent(arguments)?.child_by_field_name("function")?;
    if first.id() != options.id() || !names.calls.matches(&w.unit().resolve(callee)?.path) {
        return None;
    }
    let entries = named_children(object);
    if !w.spend(entries.len()) {
        return None;
    }
    let mut local = false;
    for entry in entries {
        if entry.kind() != "pair" && entry.kind() != "shorthand_property_identifier" {
            return None;
        }
        let key = entry.child_by_field_name("key").unwrap_or(entry);
        let name = normalize_name(&name_of(key, w.src(), w.lang())?);
        if names.elsewhere.is_match(&name) {
            return None;
        }
        if names.fields.is_match(&name) {
            let value = entry.child_by_field_name("value").unwrap_or(entry);
            let value = module_constant(w, value).unwrap_or(value);
            let host = string_literal(value, w.src(), w.lang())?;
            if !names_local_host(&host.value, true, &names.hosts) {
                return None;
            }
            local = true;
        }
    }
    Some(local)
}

/// Does the address that begins with `text` name one of these `hosts`? `whole`: nothing follows
/// the text, so a host name at its end is complete.
///
/// A port belongs to the host. What stands before an `@` does not: `localhost:80@example.org`
/// names another computer.
pub(crate) fn names_local_host(text: &str, whole: bool, hosts: &Regex) -> bool {
    let rest = text.split_once("://").map_or(text, |(_, rest)| rest);
    let (authority, ended) = match rest.find(['/', '?', '#', '\\']) {
        Some(end) => (&rest[..end], true),
        None => (rest, false),
    };
    let host = match authority.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => authority,
    };
    (whole || ended) && (hosts.is_match(authority) || hosts.is_match(host))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_names_its_whole_host() {
        let hosts = Regex::new(r"(?i)^(localhost|127(\.[0-9]{1,3}){3}|::1|\[::1\])$").unwrap();
        for text in [
            "localhost",
            "https://localhost",
            "https://LOCALHOST:",
            "https://localhost:8443",
            "https://localhost/status?of=all",
            "wss://127.0.0.1:9000/feed",
            "::1",
            "https://[::1]:8443/",
        ] {
            assert!(names_local_host(text, true, &hosts), "{text}");
        }
        for text in [
            "",
            "https://",
            "https://local",
            "https://localhost.example.org",
            "https://localhost@example.org/",
            "https://localhost:80@example.org/",
            "https://example.org/localhost",
            "https://127.0.0.1.example.org/",
        ] {
            assert!(!names_local_host(text, true, &hosts), "{text}");
        }
        // More may follow.
        assert!(names_local_host("https://localhost:8443/", false, &hosts));
        assert!(!names_local_host("https://localhost", false, &hosts));
        assert!(!names_local_host("https://localhost:84", false, &hosts));
    }
}
