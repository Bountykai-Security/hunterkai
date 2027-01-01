//! URL values: what the fields and methods of a URL object say about the parts of its URL, and
//! which URLs are a site's own.
//!
//! Only the scheme and the authority (the host, with its port and user information) choose where
//! a URL leads. Building a URL object and then setting its path, query or fragment therefore
//! keeps the host it was built with (`url.pathname = path`, `parsed._replace(query=query)`),
//! while setting its host, or all of it (`url.href = target`), does not. Which field or method
//! holds which part is library knowledge, so a `url_values` row says it. The flow analysis
//! (`hunterkai-flow`, `url_parts`) reads the rows at the URL positions of request-forgery and
//! redirect sinks; a field or method no row names may change any part.
//!
//! Some URLs come from the client and still lead nowhere else: the page's own address
//! (`location.href`) and the URL of the request a handler answers (`request.url`). A browser
//! sent to one stays on the site it is on, because it took the host from that very URL. A row
//! names the classes for which that decides (`own`). Request forgery is never one of them: a
//! client that sends the request itself can name any host in it.
//!
//! Like every spec row, a row is written from the library's own documentation and carries
//! `must_flow` and `must_not_flow` snippets: a write that chooses the host, which the row must
//! not hide, and one that stays in a later part.

use std::collections::BTreeMap;

use hunterkai_core::VulnClass;
use serde::{Deserialize, Serialize};

use crate::pattern::PatternError;
use crate::{AtomTests, OneOrMany, Table, UrlJoinArg};

/// A part of a URL, as far as it decides where the URL leads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UrlPart {
    /// All of it, as text (`href`).
    Url,
    /// Its scheme and authority, as text (`origin`).
    Origin,
    /// Its scheme (`protocol`).
    Scheme,
    /// Its host, port or user information, or all of these (`hostname`, `netloc`).
    Authority,
    /// Its path (`pathname`), path parameters included.
    Path,
    /// Its query, as text (`search`).
    Query,
    /// Its query, as an object that holds the parameters (`searchParams`).
    QueryParameters,
    /// Its fragment (`hash`).
    Fragment,
}

impl UrlPart {
    /// True for a part that comes after the authority, which cannot choose the host.
    pub fn after_authority(self) -> bool {
        matches!(
            self,
            UrlPart::Path | UrlPart::Query | UrlPart::QueryParameters | UrlPart::Fragment
        )
    }
}

/// What the arguments of a method that returns a changed URL hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UrlChange {
    /// Each keyword argument holds the part its name has in the row's `parts`
    /// (`parsed._replace(query=query)`); without arguments, the method changes nothing
    /// (`url.clone()`).
    Named,
    /// Every argument holds the path, or something of it (`url.with_path(path)`).
    Path,
    /// Every argument holds the query, or something of it (`url.include_query_params(page=2)`).
    Query,
    /// Every argument holds the fragment.
    Fragment,
}

impl UrlChange {
    /// The part every argument holds, unless each names its own.
    pub fn part(self) -> Option<UrlPart> {
        match self {
            UrlChange::Named => None,
            UrlChange::Path => Some(UrlPart::Path),
            UrlChange::Query => Some(UrlPart::Query),
            UrlChange::Fragment => Some(UrlPart::Fragment),
        }
    }
}

/// Values that are a URL (see the module docs).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UrlValueRule {
    pub id: String,
    /// The API paths of the values: a type (`URL`, for a parameter annotated with it), a call or
    /// a field that gives one (`URL()`, `request.url`). What a `changes` method of such a value
    /// returns is one too.
    #[serde(alias = "path")]
    pub paths: OneOrMany,
    /// The fields that hold a part of the URL. Writing one changes that part only, unless it
    /// holds the scheme, the authority or the whole URL.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub parts: BTreeMap<String, UrlPart>,
    /// The methods that return the URL with some of its parts changed.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub changes: BTreeMap<String, UrlChange>,
    /// Its text always holds a scheme and a host that a slash ends. Without it, the value may
    /// hold a URL without a host, whose path then starts the URL (`//evil.example`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub absolute: bool,
    /// For a call that gives the URL: the argument it resolves against that URL
    /// (`request.build_absolute_uri(location)`). An absolute one is the value itself, so given
    /// one, the value is absolute, but its host ends only where that argument's text ends it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<UrlJoinArg>,
    /// Its path, query and fragment fields hold their text with the character that starts them:
    /// a path starts with `/`, a query is empty or starts with `?`, a fragment is empty or
    /// starts with `#`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub delimited: bool,
    /// Nothing changes its host once it is made: it is text, an object whose fields cannot be
    /// assigned, or one that keeps its address when they are, as a browser's `location` does,
    /// which goes to the new one instead. Without it, code that has another name for the value
    /// may write its host.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub immutable: bool,
    /// The classes for which the URL is the site's own: whoever follows it as the browser that
    /// sent it stays on the site (see the module docs).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub own: Vec<VulnClass>,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub tests: AtomTests,
}

/// The URL values of one language family, by API path.
#[derive(Clone, Debug, Default)]
pub(crate) struct UrlIndex {
    rows: Vec<UrlValueRule>,
    table: Table,
}

impl UrlIndex {
    /// Index the rows of one pack.
    pub(crate) fn add(&mut self, rows: &[UrlValueRule]) -> Result<(), PatternError> {
        for r in rows {
            self.table.add(&r.paths.to_vec(), self.rows.len())?;
            self.rows.push(r.clone());
        }
        Ok(())
    }

    /// The first row (by pack order) whose paths match a value's API path, or the path of the
    /// value that methods the row lists in `changes` were called on (`urlsplit()._replace()`).
    pub(crate) fn lookup(&self, path: &str) -> Option<&UrlValueRule> {
        let mut value = path;
        let mut methods: Vec<&str> = Vec::new();
        loop {
            let row = self.table.lookup(value).first().copied();
            if let Some(rule) = row.and_then(|i| self.rows.get(i)) {
                return methods
                    .iter()
                    .all(|m| rule.changes.contains_key(*m))
                    .then_some(rule);
            }
            let (on, called) = value.rsplit_once('.')?;
            methods.push(called.strip_suffix("()")?);
            value = on;
        }
    }
}

/// A row says something about its values, its field and method names are identifiers, a URL is a
/// site's own only for classes about where a browser goes, and only a call takes a location.
pub(crate) fn validate_url_value(r: &UrlValueRule) -> Result<(), String> {
    if r.parts.is_empty() && r.changes.is_empty() && r.own.is_empty() {
        return Err(format!(
            "url value `{}` names no part and no change, and is no site's own",
            r.id
        ));
    }
    let followed = [VulnClass::OpenRedirect, VulnClass::XssDom];
    if let Some(class) = r.own.iter().find(|c| !followed.contains(c)) {
        return Err(format!(
            "url value `{}`: whose URL it is does not decide `{}`",
            r.id,
            class.id()
        ));
    }
    if r.location.is_some() && !r.paths.to_vec().iter().all(|p| p.ends_with("()")) {
        return Err(format!(
            "url value `{}`: only a call is given a location",
            r.id
        ));
    }
    let identifier = |name: &str| {
        name.starts_with(|c: char| c.is_alphabetic() || c == '_' || c == '$')
            && name
                .chars()
                .all(|c| c.is_alphanumeric() || c == '_' || c == '$')
    };
    if let Some(name) = r
        .parts
        .keys()
        .chain(r.changes.keys())
        .find(|name| !identifier(name))
    {
        return Err(format!(
            "url value `{}`: `{name}` is not a field or method name",
            r.id
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use hunterkai_core::LangFamily;

    use super::*;
    use crate::{SpecSet, parse_pack};

    fn load(row: &str) -> Result<SpecSet, String> {
        let text = format!("pack: js/demo\nfamily: js\nversion: 1\nurl_values:\n{row}");
        let pack = parse_pack("demo.yaml", &text).map_err(|e| e.to_string())?;
        SpecSet::new(vec![pack]).map_err(|e| e.to_string())
    }

    const ROW: &str = r#"  - id: demo.address
    paths: [links.Address, "links.Address()"]
    absolute: true
    delimited: true
    parts: {text: url, host: authority, route: path}
    changes: {with: named, withQuery: query}
    tests: {must_flow: x, must_not_flow: y}
"#;

    #[test]
    fn rows_are_found_by_the_path_of_their_value() {
        let set = load(ROW).expect("the row loads");
        let rule = set
            .url_value(LangFamily::Js, "links.Address()")
            .expect("the constructor's result");
        assert_eq!(rule.id, "demo.address");
        assert!(rule.absolute && rule.delimited && !rule.immutable);
        assert_eq!(rule.parts.get("route"), Some(&UrlPart::Path));
        assert_eq!(
            rule.changes.get("withQuery").and_then(|c| c.part()),
            Some(UrlPart::Query)
        );
        assert_eq!(rule.changes.get("with").and_then(|c| c.part()), None);
        assert!(
            set.url_value(LangFamily::Js, "links.Address.host")
                .is_none()
        );
        // What a method that changes a part returns is such a URL too, whatever is called next.
        let changed = set.url_value(LangFamily::Js, "links.Address().with().withQuery()");
        assert_eq!(changed.map(|r| r.id.as_str()), Some("demo.address"));
        for other in [
            "links.Address().with",
            "links.Address().toString()",
            "with()",
        ] {
            assert!(set.url_value(LangFamily::Js, other).is_none(), "{other}");
        }
        assert!(set.url_value(LangFamily::Python, "links.Address").is_none());
        assert!(UrlPart::Query.after_authority() && !UrlPart::Url.after_authority());
    }

    #[test]
    fn a_row_may_only_say_whose_url_a_value_is() {
        let row = r#"  - id: demo.here
    paths: [page.address]
    absolute: true
    immutable: true
    own: [open-redirect, xss-dom]
    tests: {must_flow: x, must_not_flow: y}
"#;
        let set = load(row).expect("the row loads");
        let rule = set
            .url_value(LangFamily::Js, "page.address")
            .expect("the page's address");
        assert_eq!(rule.own, [VulnClass::OpenRedirect, VulnClass::XssDom]);
        assert!(rule.immutable && rule.parts.is_empty() && rule.changes.is_empty());
    }

    #[test]
    fn a_call_may_be_given_a_location() {
        let row = r#"  - id: demo.visited
    paths: ["page.address()"]
    absolute: true
    location: {arg: 0, keyword: at}
    own: [open-redirect]
    tests: {must_flow: x, must_not_flow: y}
"#;
        let set = load(row).expect("the row loads");
        let rule = set
            .url_value(LangFamily::Js, "page.address()")
            .expect("the page's address");
        let location = rule.location.as_ref().expect("the location");
        assert_eq!(location.keyword.as_deref(), Some("at"));
        let err = load(&row.replace("address()", "address")).expect_err("the row is refused");
        assert!(err.contains("only a call is given a location"), "{err}");
    }

    #[test]
    fn rows_must_say_something_and_carry_snippets() {
        for (from, to, why) in [
            (
                "    parts: {text: url, host: authority, route: path}\n    changes: {with: named, withQuery: query}\n",
                "",
                "names no part and no change",
            ),
            (
                "    absolute: true\n",
                "    absolute: true\n    own: [open-redirect, ssrf]\n",
                "does not decide `ssrf`",
            ),
            (
                "route: path",
                "\"/route\": path",
                "not a field or method name",
            ),
            ("must_not_flow: y", "", "must_flow"),
            ("route: path", "route: directory", "unknown variant"),
        ] {
            assert!(ROW.contains(from), "{from}");
            let err = load(&ROW.replace(from, to)).expect_err("the row is refused");
            assert!(err.contains(why), "{err}");
        }
    }
}
