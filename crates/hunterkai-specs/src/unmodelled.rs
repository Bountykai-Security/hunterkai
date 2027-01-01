//! Web frameworks HunterKai has no model for, as data.
//!
//! A framework hands request data to an application's handlers. Without a model of it, the flow
//! analysis does not see that data as attacker-controlled, so an application built on it can
//! have a flaw in every handler and still get an empty report. An `unmodelled_frameworks` row
//! names such a framework and the modules whose import shows it is in use, so that the coverage
//! ledger, every report and the route inventory can say that its requests are not followed.
//!
//! A row models nothing: it adds no source, no route and no finding. When a framework gets a
//! model, its row goes away and the pack that models it lists its modules under `detect`.
//!
//! The row of a library through which an application registers no HTTP route says
//! `routes: false`: the server of `socket.io` hands over the messages of a connection. The
//! ledger and the reports name it like any other, and the route inventory, which misses nothing
//! of it, does not.
//!
//! # What an import names
//!
//! A listed module names an import when it is the imported module itself, a parent of it (the
//! part before a `.` in Python, before a `/` in JavaScript: `pyramid` names `pyramid.config`), or
//! the module and the member taken from it (`aiohttp.web` names `from aiohttp import web`), so a
//! row can name the server half of a library whose client half has a model.
//!
//! `except` lists what lies under those modules and serves no request: a client, or what
//! configures a build. It names an import the same way, and the nearest entry decides, so an
//! import of an excepted module, or of something under it, names no framework.
//!
//! # What the code of a package names
//!
//! The import of a package does not say which part of it the code uses: `import tornado.web`
//! binds the name `tornado`, and the code then writes `tornado.web.Application`. An
//! [`UnmodelledPackage`] holds the listed modules below such a package and tells from the API
//! paths of the code that imports it what that code uses.

use std::collections::HashMap;

use hunterkai_core::LangFamily;
use serde::{Deserialize, Serialize};

/// A web framework without a model (see the module docs).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnmodelledFramework {
    /// The framework's name, as its own documentation writes it. Reports print it.
    pub name: String,
    /// The modules whose import shows the framework is in use, or `module.member` for a member.
    pub modules: Vec<String>,
    /// What lies under `modules` and serves no request, written like them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub except: Vec<String>,
    /// Whether applications register HTTP routes through it, which the route inventory misses.
    #[serde(default = "registers_routes")]
    pub routes: bool,
}

/// A framework registers routes unless its row says otherwise.
fn registers_routes() -> bool {
    true
}

/// A package that holds a web framework without a model among other parts, which may have one:
/// `tornado`, which holds `tornado.web`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnmodelledPackage {
    /// The package's API path.
    pub path: String,
    /// The API paths of the listed modules and members below it, each with its framework's name.
    listed: Vec<(String, String)>,
}

/// What an API path uses of a package (see [`UnmodelledPackage::used_by`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsedPart<'a> {
    /// A part of the framework with this name, which has no model.
    Unmodelled(&'a str),
    /// Another part of the package.
    Other,
}

impl UnmodelledPackage {
    /// What code uses of this package that holds a value with the API path `path`:
    /// `tornado.web.Application()` is Tornado, `tornado.template.Template` another part. `None`
    /// for a path outside the package, and for the package itself and those on the way to a
    /// listed module (`twisted.web`, above `twisted.web.server`), which do not say.
    pub fn used_by(&self, path: &str) -> Option<UsedPart<'_>> {
        let below = |path: &str, package: &str| {
            path.strip_prefix(package)
                .is_some_and(|rest| rest.starts_with('.'))
        };
        if !below(path, &self.path) {
            return None;
        }
        // A listed module, or something reached through it: a member, or a call's result.
        let used = self.listed.iter().find(|(listed, _)| {
            path.strip_prefix(listed.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(['.', '(']))
        });
        match used {
            Some((_, framework)) => Some(UsedPart::Unmodelled(framework)),
            None if self.listed.iter().any(|(listed, _)| below(listed, path)) => None,
            None => Some(UsedPart::Other),
        }
    }
}

/// The unmodelled frameworks of one language family, by module.
#[derive(Clone, Debug, Default)]
pub(crate) struct UnmodelledIndex {
    /// Each listed module with the name of its framework, and each excepted one with none.
    by_module: HashMap<String, Option<String>>,
    /// The packages above the listed modules, by path.
    packages: HashMap<String, UnmodelledPackage>,
    /// Whether applications register routes through a framework, by its name.
    routes: HashMap<String, bool>,
    /// Length of the longest listed or excepted module: nothing longer is looked up, however
    /// long an import is.
    longest: usize,
}

impl UnmodelledIndex {
    /// Index the rows of one pack. A module may belong to one framework only.
    pub(crate) fn add(&mut self, rows: &[UnmodelledFramework]) -> Result<(), String> {
        for r in rows {
            *self.routes.entry(r.name.clone()).or_default() |= r.routes;
            let listed = r.modules.iter().map(|m| (m, Some(r.name.clone())));
            for (m, name) in listed.chain(r.except.iter().map(|m| (m, None))) {
                self.longest = self.longest.max(m.len());
                if let Some(earlier) = self.by_module.insert(m.clone(), name) {
                    return Err(match earlier {
                        Some(other) => format!(
                            "module `{m}` is listed for the unmodelled frameworks `{other}` and \
                             `{}`",
                            r.name
                        ),
                        None => format!("module `{m}` is listed after an exception for it"),
                    });
                }
            }
            for m in &r.modules {
                for (end, _) in m.match_indices('.') {
                    let path = &m[..end];
                    self.packages
                        .entry(path.to_string())
                        .or_insert_with(|| UnmodelledPackage {
                            path: path.to_string(),
                            listed: Vec::new(),
                        })
                        .listed
                        .push((m.clone(), r.name.clone()));
                }
            }
        }
        Ok(())
    }

    /// The framework an import of `module`, or of `member` from it, shows to be in use.
    pub(crate) fn lookup(
        &self,
        family: LangFamily,
        module: &str,
        member: Option<&str>,
    ) -> Option<&str> {
        let of_member = member
            .and_then(|m| self.joined(module, m))
            .and_then(|key| self.by_module.get(&key));
        match of_member {
            Some(named) => named.as_deref(),
            None => {
                let separators: &[char] = match family {
                    LangFamily::Python => &['.'],
                    LangFamily::Js => &['/'],
                };
                crate::parts_of_module(module, separators, self.longest)
                    .find_map(|part| self.by_module.get(part))?
                    .as_deref()
            }
        }
    }

    /// Whether applications register routes through `framework`; true for one without a row.
    pub(crate) fn registers_routes(&self, framework: &str) -> bool {
        self.routes.get(framework).copied().unwrap_or(true)
    }

    /// The package that an import of `module`, or of `member` from it, binds, when a framework is
    /// listed below it.
    pub(crate) fn package(&self, module: &str, member: Option<&str>) -> Option<&UnmodelledPackage> {
        match member {
            Some(m) => self.packages.get(&self.joined(module, m)?),
            None if module.len() <= self.longest => self.packages.get(module),
            None => None,
        }
    }

    /// `module.member`, unless it is longer than everything listed.
    fn joined(&self, module: &str, member: &str) -> Option<String> {
        (module.len() + 1 + member.len() <= self.longest).then(|| format!("{module}.{member}"))
    }
}

/// A row has a printable name and lists at least one module, each a module path without a
/// `node:` prefix, and excepts only what lies under a module it lists as a whole.
pub(crate) fn validate(r: &UnmodelledFramework) -> Result<(), String> {
    if r.name.trim().is_empty() || r.name.trim() != r.name || r.name.contains(char::is_control) {
        return Err(format!("bad unmodelled framework name {:?}", r.name));
    }
    if r.modules.is_empty() {
        return Err(format!("unmodelled framework `{}` has no modules", r.name));
    }
    for m in r.modules.iter().chain(&r.except) {
        if m.is_empty() || m.starts_with("node:") || m.contains(char::is_whitespace) {
            return Err(format!(
                "unmodelled framework `{}`: bad module {m:?}",
                r.name
            ));
        }
    }
    for e in &r.except {
        // Below a part of a package (`netlib.web`), an exception would not hold for the code's
        // own paths, which pass through the part.
        let holds = r.modules.iter().any(|m| {
            !m.contains('.')
                && e.strip_prefix(m.as_str())
                    .is_some_and(|rest| rest.starts_with(['.', '/']))
        });
        if !holds {
            return Err(format!(
                "unmodelled framework `{}`: `{e}` lies under no module it lists as a whole",
                r.name
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use LangFamily::{Js, Python};

    fn row(name: &str, modules: &[&str], except: &[&str]) -> UnmodelledFramework {
        let owned = |list: &[&str]| list.iter().map(|m| (*m).to_string()).collect();
        UnmodelledFramework {
            name: name.into(),
            modules: owned(modules),
            except: owned(except),
            routes: true,
        }
    }

    fn index(rows: &[UnmodelledFramework]) -> UnmodelledIndex {
        let mut ix = UnmodelledIndex::default();
        for r in rows {
            validate(r).unwrap();
        }
        ix.add(rows).unwrap();
        ix
    }

    #[test]
    fn a_module_its_parents_and_its_members_name_a_framework() {
        let ix = index(&[
            row("Quill", &["quillweb", "@quillweb/server"], &[]),
            row("Netlib server", &["netlib.web"], &[]),
        ]);
        let js = |module, member| ix.lookup(Js, module, member);
        assert_eq!(js("quillweb", None), Some("Quill"));
        assert_eq!(js("quillweb/middleware/cors", None), Some("Quill"));
        assert_eq!(js("@quillweb/server", Some("serve")), Some("Quill"));
        let py = |module, member| ix.lookup(Python, module, member);
        assert_eq!(py("quillweb.config", Some("Settings")), Some("Quill"));
        assert_eq!(py("netlib", Some("web")), Some("Netlib server"));
        assert_eq!(py("netlib.web", None), Some("Netlib server"));
        // Another package, another scope, and the library's other half.
        for (module, member) in [
            ("quillwebs", None),
            ("@quillweb/client", None),
            ("", None),
            ("./quillweb", None),
            // A dot is part of a JavaScript package's name.
            ("quillweb.io.js", None),
        ] {
            assert_eq!(js(module, member), None, "{module}");
        }
        assert_eq!(py("netlib", Some("ClientSession")), None);
        assert_eq!(py("netlib", None), None);
        assert_eq!(py("quillweb/config", None), None);
        let empty = UnmodelledIndex::default();
        assert_eq!(empty.lookup(Js, "quillweb", Some("serve")), None);
        assert_eq!(empty.lookup(Js, "/", None), None);
        assert_eq!(empty.package("netlib", None), None);
    }

    #[test]
    fn an_exception_names_nothing_and_the_nearest_entry_decides() {
        let ix = index(&[row(
            "Quill",
            &["quillweb", "quillweb/client/server"],
            &["quillweb/client", "quillweb/config", "quillweb.Shape"],
        )]);
        for (module, member) in [
            ("quillweb/client", Some("connect")),
            ("quillweb/client/hooks", None),
            ("quillweb/config", None),
            ("quillweb", Some("Shape")),
        ] {
            assert_eq!(ix.lookup(Js, module, member), None, "{module}");
        }
        for (module, member) in [
            ("quillweb", None),
            ("quillweb", Some("Shaped")),
            ("quillweb/clients", None),
            ("quillweb/client/server", None),
            ("quillweb/client/server/node", None),
        ] {
            assert_eq!(ix.lookup(Js, module, member), Some("Quill"), "{module}");
        }
    }

    #[test]
    fn the_paths_of_the_code_say_what_it_uses_of_a_package() {
        let ix = index(&[
            row(
                "Netlib server",
                &["netlib.web.server", "netlib.web.page"],
                &[],
            ),
            row("Netlib feed", &["netlib.feed"], &[]),
            row("Quill", &["quillweb"], &[]),
        ]);
        for (module, member, package) in [
            ("netlib", None, Some("netlib")),
            ("netlib", Some("web"), Some("netlib.web")),
            ("netlib.web", None, Some("netlib.web")),
            ("netlib", Some("client"), None),
            ("netlib.web", Some("server"), None),
            ("netlib.web.server", None, None),
            ("quillweb", None, None),
        ] {
            let got = ix.package(module, member).map(|p| p.path.as_str());
            assert_eq!(got, package, "{module} {member:?}");
        }

        let server = Some(UsedPart::Unmodelled("Netlib server"));
        let other = Some(UsedPart::Other);
        let netlib = ix.package("netlib", None).unwrap();
        for (path, used) in [
            ("netlib.web.server", server),
            ("netlib.web.server.Site", server),
            ("netlib.web.page.Page().render", server),
            ("netlib.feed()", Some(UsedPart::Unmodelled("Netlib feed"))),
            ("netlib.web.servers", other),
            ("netlib.web.client.get()", other),
            ("netlib.connect", other),
            // The package, and what lies between it and a listed module, do not say.
            ("netlib", None),
            ("netlib.web", None),
            ("netlib()", None),
            ("netlibs.web.server", None),
            ("quillweb.App", None),
            ("", None),
        ] {
            assert_eq!(netlib.used_by(path), used, "{path}");
        }
        let web = ix.package("netlib", Some("web")).unwrap();
        assert_eq!(web.used_by("netlib.web.page"), server);
        assert_eq!(web.used_by("netlib.web.client"), other);
        assert_eq!(web.used_by("netlib.feed"), None);
    }

    #[test]
    fn a_framework_registers_routes_unless_its_rows_say_otherwise() {
        let rows: Vec<UnmodelledFramework> = [
            r#"{"name": "Quill", "modules": ["quillweb"]}"#,
            r#"{"name": "Netlib feed", "modules": ["netlib.feed"], "routes": false}"#,
            r#"{"name": "Feather", "modules": ["feather"], "routes": false}"#,
            r#"{"name": "Feather", "modules": ["feather-http"], "routes": true}"#,
        ]
        .iter()
        .map(|row| serde_json::from_str(row).unwrap())
        .collect();
        let ix = index(&rows);
        assert!(!ix.registers_routes("Netlib feed"));
        // The row is used like any other.
        assert_eq!(
            ix.lookup(Python, "netlib", Some("feed")),
            Some("Netlib feed")
        );
        for name in ["Quill", "Feather", "Another", ""] {
            assert!(ix.registers_routes(name), "{name}");
        }
    }

    #[test]
    fn a_long_import_is_named_by_its_listed_parent() {
        let ix = index(&[row(
            "Quill",
            &["quillweb", "netlib.web"],
            &["quillweb/client"],
        )]);
        let deep = "a/".repeat(100_000);
        for (module, named) in [
            (format!("quillweb/{deep}"), Some("Quill")),
            (format!("quillweb/client/{deep}"), None),
            (format!("quillweb.{deep}"), None),
            (deep.clone(), None),
        ] {
            assert_eq!(ix.lookup(Js, &module, None), named);
            assert_eq!(ix.lookup(Js, &module, Some("b")), named);
        }
        assert_eq!(ix.lookup(Js, "quillweb", Some(&deep)), Some("Quill"));
        assert_eq!(ix.package(&deep, None), None);
        assert_eq!(ix.package("netlib", Some(&deep)), None);
    }

    #[test]
    fn a_module_belongs_to_one_framework() {
        let mut ix = UnmodelledIndex::default();
        ix.add(&[row("Quill", &["quillweb"], &["quillweb/client"])])
            .unwrap();
        let e = ix.add(&[row("Feather", &["quillweb"], &[])]).unwrap_err();
        assert!(e.contains("`Quill` and `Feather`"), "{e}");
        let e = ix
            .add(&[row("Feather", &["quillweb/client"], &[])])
            .unwrap_err();
        assert!(e.contains("after an exception"), "{e}");
    }

    #[test]
    fn rows_need_a_printable_name_modules_and_exceptions_that_hold() {
        validate(&row("Quill", &["quillweb"], &["quillweb/client"])).unwrap();
        for bad in [
            row("", &["quillweb"], &[]),
            row(" Quill", &["quillweb"], &[]),
            row("Qu\u{1b}ill", &["quillweb"], &[]),
            row("Quill", &[], &[]),
            row("Quill", &[""], &[]),
            row("Quill", &["node:quillweb"], &[]),
            row("Quill", &["quill web"], &[]),
            row("Quill", &["quillweb"], &[""]),
            row("Quill", &["quillweb"], &["quillweb"]),
            row("Quill", &["quillweb"], &["quillwebs/client"]),
            row("Netlib server", &["netlib.web"], &["netlib.web.client"]),
        ] {
            assert!(validate(&bad).is_err(), "{bad:?}");
        }
    }
}
