//! What ties a value of another file to a setting, beside its name.
//!
//! Two files that both say `verify_ssl` may speak of two settings. The value belongs to this one
//! when the file that asks imports the module it stands in, when both write the same environment
//! variable, or when a call or class of the other file is imported from the one that asks. Then
//! the value decides as a constant of the same file does. A name alone leaves the finding held,
//! and the message says where the value stands.
//!
//! Modules are compared by the paths of their files: a relative import names one file, any
//! other a file whose path ends with it. What a package hands on from a module of its folder
//! counts as the package's own; of a Python package that an object is imported from, only what
//! its settings modules define does ([`Within`]).

use serde::{Deserialize, Serialize};

/// Endings of the files that a JavaScript import may name in full.
const SCRIPT_ENDINGS: [&str; 8] = [".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"];

/// Where a setting, or the function or class that is given it, is defined, as far as the file
/// that asks about it shows.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Home {
    /// The modules that may define it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modules: Vec<Module>,
    /// It is an environment variable, which is the same one in every file.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub environment: bool,
    /// It is read from an object that a framework fills from the settings modules of the
    /// application.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub settings_module: bool,
}

/// A module, by the path of its file.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Module {
    /// The path without the file's ending. Repository text.
    pub path: String,
    /// It starts at the root of the scan; otherwise the path of the file ends with it.
    pub rooted: bool,
    /// Which modules in the folder of this name count too.
    #[serde(default)]
    pub within: Within,
}

/// Which modules in the folder of a module count as the module.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Within {
    /// None of them.
    #[default]
    Nothing,
    /// Those that hold settings by their names: `config` or `config/tls` in the folder, and all
    /// that stand directly in a folder `config`.
    Settings,
    /// All of them.
    Everything,
}

impl Module {
    /// The module that the file at `path` is.
    pub(crate) fn of_file(path: &str) -> Module {
        Module {
            path: module_path(path).to_string(),
            rooted: true,
            within: Within::Nothing,
        }
    }

    /// Any module of the scan whose path ends with this one.
    pub(super) fn ending_with(path: &str) -> Module {
        Module {
            path: path.to_string(),
            rooted: false,
            within: Within::Nothing,
        }
    }

    /// Is the file at `path` this module? `settings` tells whether a word in the name of a file
    /// or folder speaks of settings.
    pub(super) fn is(&self, path: &str, settings: impl Fn(&str) -> bool) -> bool {
        self.is_at(module_path(path), settings)
    }

    /// Is this module the other one, which a file is?
    pub(crate) fn is_file(&self, file: &Module) -> bool {
        self.is_at(&file.path, |_| false)
    }

    /// Does an import of one of the two modules reach the other?
    pub(super) fn meets(&self, other: &Module) -> bool {
        self.is_file(other) || other.is_file(self)
    }

    fn is_at(&self, file: &str, settings: impl Fn(&str) -> bool) -> bool {
        let at_end = |whole: &str| {
            whole
                .strip_suffix(self.path.as_str())
                .is_some_and(|before| before.is_empty() || (!self.rooted && before.ends_with('/')))
        };
        if at_end(file) {
            return true;
        }
        // A folder above the file: its path, and what follows it.
        let above = file
            .match_indices('/')
            .map(|(i, _)| (&file[..i], &file[i + 1..]));
        let mut folders = std::iter::once(("", file)).chain(above);
        match self.within {
            Within::Nothing => false,
            Within::Everything => folders.any(|(folder, _)| !folder.is_empty() && at_end(folder)),
            Within::Settings => folders.any(|(folder, below)| {
                let first = below.split('/').next().unwrap_or(below);
                let last = folder.rsplit('/').next().unwrap_or(folder);
                let direct = !below.contains('/') && settings(last);
                at_end(folder) && (direct || settings(first))
            }),
        }
    }
}

/// The path of a file without its ending, or of the folder that an `index` or `__init__` file
/// stands for.
fn module_path(path: &str) -> &str {
    let name = path.rfind('/').map_or(0, |i| i + 1);
    let stem = match path[name..].rfind('.') {
        Some(dot) if dot > 0 => &path[..name + dot],
        _ => path,
    };
    match stem {
        "index" | "__init__" => "",
        _ => stem
            .strip_suffix("/index")
            .or_else(|| stem.strip_suffix("/__init__"))
            .unwrap_or(stem),
    }
}

/// The modules that an imported name may come from: `path` is its API path (`app.settings`,
/// `./config.region`), `importer` the path of the file that imports it. `named`: the last word
/// of the path is what is asked for, so the module is the rest.
pub(crate) fn modules_of(path: &str, importer: &str, named: bool, py: bool) -> Vec<Module> {
    // `settings.load()`: what a call gives is as good as the function.
    let path = path.split('(').next().unwrap_or(path);
    let plain = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    let member = path
        .rsplit_once('.')
        .filter(|(module, member)| {
            !member.is_empty() && member.chars().all(plain) && module.contains(plain)
        })
        .map(|(module, _)| module);
    let mut out = Vec::new();
    if !named || member.is_none() {
        locate(path, importer, Within::Everything, py, &mut out);
    }
    if let Some(module) = member {
        // `from app import settings`: the package `app` may hold an object of that name, made by
        // one of its settings modules. Its other modules have nothing to do with it.
        let within = match named || !py {
            true => Within::Everything,
            false => Within::Settings,
        };
        locate(module, importer, within, py, &mut out);
    }
    out.sort();
    out.dedup();
    out
}

/// Does the API path of an import in `importer` stand for the module itself, rather than for
/// something in it: `./members` of `const memberOf = require("./members")`?
pub(crate) fn is_module(path: &str, importer: &str, module: &Module) -> bool {
    let found = module_itself(path, importer);
    found.iter().any(|m| m.is_file(module))
}

/// The modules that the API path of a JavaScript import may stand for itself.
pub(crate) fn module_itself(path: &str, importer: &str) -> Vec<Module> {
    let path = path.strip_suffix(".default").unwrap_or(path);
    let mut found = Vec::new();
    locate(path, importer, Within::Everything, false, &mut found);
    found
}

/// The one module of the scan that a relative import names. None for any other import, and when
/// the path may be read in two ways.
pub(crate) fn module_named(path: &str, importer: &str, py: bool) -> Option<Module> {
    if !path.starts_with('.') || path.contains('(') {
        return None;
    }
    let mut found = Vec::new();
    locate(path, importer, Within::Nothing, py, &mut found);
    match found.as_slice() {
        [only] => Some(only.clone()),
        _ => None,
    }
}

fn locate(module: &str, importer: &str, within: Within, py: bool, out: &mut Vec<Module>) {
    let here = importer.rsplit_once('/').map_or("", |(folder, _)| folder);
    let mut add = |path: String, rooted: bool| {
        // At the root of the scan every module is in the folder.
        let within = match (path.is_empty(), within) {
            (true, Within::Everything) => Within::Settings,
            _ => within,
        };
        if rooted || !path.is_empty() {
            out.push(Module {
                path,
                rooted,
                within,
            });
        }
    };
    if py {
        let dots = module.bytes().take_while(|b| *b == b'.').count();
        let rest = module[dots..].replace('.', "/");
        if dots == 0 {
            add(rest, false);
            return;
        }
        // `from . import settings` and `from ..settings import X` both begin with two dots.
        for up in [dots.checked_sub(1), dots.checked_sub(2)] {
            if let Some(path) = up.and_then(|up| joined(here, &"../".repeat(up), &rest)) {
                add(path, true);
            }
        }
        return;
    }
    let written = SCRIPT_ENDINGS
        .iter()
        .find_map(|e| module.strip_suffix(e))
        .unwrap_or(module);
    if written.starts_with('.') {
        if let Some(path) = joined(here, "", written) {
            add(module_path_of_folder(&path).to_string(), true);
        }
        return;
    }
    // `@/lib/config`, `$lib/config` and `@server/lib/config` are names that a project gives its
    // folders; a name without a folder is a package.
    let sigil = |c: char| matches!(c, '@' | '~' | '#' | '$');
    let bare = written.trim_start_matches(sigil);
    let project = bare.trim_start_matches('/');
    if project.contains('/') || (bare.len() < written.len() && bare.starts_with('/')) {
        add(module_path_of_folder(project).to_string(), false);
    }
    if bare.len() < written.len()
        && !bare.starts_with('/')
        && let Some((_, inner)) = project.split_once('/')
        && inner.contains('/')
    {
        add(module_path_of_folder(inner).to_string(), false);
    }
}

fn module_path_of_folder(path: &str) -> &str {
    match path {
        "index" => "",
        _ => path.strip_suffix("/index").unwrap_or(path),
    }
}

/// `up` and `rest` read from the folder `here`. None when they lead out of the scan.
fn joined(here: &str, up: &str, rest: &str) -> Option<String> {
    let mut parts: Vec<&str> = here.split('/').filter(|p| !p.is_empty()).collect();
    for part in up.split('/').chain(rest.split('/')) {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            _ => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[track_caller]
    fn ties(path: &str, importer: &str, named: bool, file: &str, tied: bool) {
        let py = importer.ends_with(".py");
        let modules = modules_of(path, importer, named, py);
        let settings = |word: &str| matches!(word, "config" | "settings");
        let found = modules.iter().any(|m| m.is(file, settings));
        assert_eq!(found, tied, "{path} in {importer}, {file}: {modules:?}");
    }

    #[test]
    fn a_relative_import_names_one_file() {
        ties("./config", "src/client.js", false, "src/config.js", true);
        ties(
            "./config",
            "src/client.js",
            false,
            "src/config/index.ts",
            true,
        );
        ties(
            "./config",
            "src/client.js",
            false,
            "src/config/tls.js",
            true,
        );
        ties("./config.js", "src/client.ts", false, "src/config.ts", true);
        ties(
            "./config.region",
            "src/client.js",
            true,
            "src/config.js",
            true,
        );
        ties(
            "../config",
            "src/net/client.js",
            false,
            "src/config.js",
            true,
        );
        ties(
            "./config",
            "src/client.js",
            false,
            "lib/src/config.js",
            false,
        );
        ties(
            "./config",
            "src/client.js",
            false,
            "src/net/config.js",
            false,
        );
        ties("./config", "src/client.js", false, "src/configs.js", false);
        ties("../../config", "src/client.js", false, "config.js", false);
        ties(
            ".settings.VERIFY",
            "app/client.py",
            true,
            "app/settings.py",
            true,
        );
        ties(
            "..settings",
            "app/client.py",
            false,
            "app/settings.py",
            true,
        );
        ties(
            "..settings.VERIFY",
            "app/net/client.py",
            true,
            "app/settings.py",
            true,
        );
        ties(
            ".settings.VERIFY",
            "app/client.py",
            true,
            "app/net/settings.py",
            false,
        );
    }

    #[test]
    fn any_other_import_names_the_end_of_a_path() {
        ties(
            "app.settings",
            "app/client.py",
            false,
            "app/settings.py",
            true,
        );
        ties(
            "app.settings",
            "app/client.py",
            false,
            "src/app/settings.py",
            true,
        );
        ties(
            "app.settings",
            "app/client.py",
            false,
            "app/settings/base.py",
            true,
        );
        ties(
            "app.settings",
            "app/client.py",
            false,
            "app/__init__.py",
            true,
        );
        ties(
            "app.settings",
            "app/client.py",
            false,
            "app/reports.py",
            false,
        );
        ties(
            "app.settings",
            "app/client.py",
            false,
            "webapp/settings.py",
            false,
        );
        ties("app.load", "jobs/sync.py", true, "app/client.py", true);
        ties(
            "@/lib/config",
            "src/a/b.ts",
            false,
            "src/lib/config.ts",
            true,
        );
        ties("@/config", "src/a/b.ts", false, "src/config.ts", true);
        ties(
            "@server/lib/config",
            "web/b.ts",
            false,
            "server/lib/config.ts",
            true,
        );
        ties(
            "@server/lib/config",
            "web/b.ts",
            false,
            "backend/lib/config.ts",
            true,
        );
        // Packages.
        ties("config", "src/client.js", false, "src/config.js", false);
        ties(
            "@acme/config",
            "src/client.js",
            false,
            "src/config.js",
            false,
        );
    }

    #[test]
    fn odd_paths_name_nothing_or_themselves() {
        for path in [
            "", ".", "..", "...", "/", "@", "@/", "()", "a..b", "./", "ä.ö",
        ] {
            for importer in ["", "a.py", "a.js", "ä/ö.js", "/"] {
                let py = importer.ends_with(".py");
                is_module(path, importer, &Module::of_file("ä/ö.js"));
                module_named(path, importer, py);
                for m in modules_of(path, importer, false, py) {
                    assert!(m.rooted || !m.path.is_empty());
                    m.is("ä/ö.js", |_| true);
                    m.is("", |_| true);
                }
            }
        }
        assert_eq!(module_path(".eslintrc"), ".eslintrc");
        let no = |_: &str| false;
        assert!(Module::of_file("src/client.js").is("src/client.ts", no));
        assert!(!Module::of_file("client.js").is("src/client.js", no));
    }

    #[test]
    fn a_package_hands_on_what_its_settings_modules_define() {
        let importer = "app/client.py";
        for (path, file, tied) in [
            ("app.config.settings", "app/config/tls.py", true),
            ("app.core.settings", "app/core/config.py", true),
            ("app.core.settings", "app/core/reports.py", false),
            ("app.settings", "app/config/tls.py", true),
            ("app.settings", "app/billing/config.py", false),
            ("app.settings", "app/reports.py", false),
        ] {
            ties(path, importer, false, file, tied);
        }
        let importer = "client.js";
        ties("./index", importer, false, "index.js", true);
        ties("./index", importer, false, "config/tls.js", true);
        ties(".", importer, false, "config.js", true);
        ties(".", importer, false, "reports.js", false);
        ties(".", "src/client.js", false, "src/reports.js", true);
        let importer = "src/hooks.ts";
        ties(
            "$lib/server/config",
            importer,
            false,
            "src/lib/server/config.ts",
            true,
        );
    }

    #[test]
    fn an_import_of_a_module_itself() {
        let members = Module::of_file("src/members.js");
        for (path, importer, itself) in [
            ("./members", "src/routes.js", true),
            ("./members.js", "src/routes.js", true),
            ("./members.default", "src/routes.js", true),
            ("../members", "src/web/routes.js", true),
            ("@/members", "web/routes.js", true),
            ("./members.read", "src/routes.js", false),
            ("./members", "lib/routes.js", false),
            ("members", "src/routes.js", false),
        ] {
            assert_eq!(is_module(path, importer, &members), itself, "{path}");
        }
        assert!(is_module("..", "test/a.js", &Module::of_file("index.js")));
        let named = |path: &str, importer: &str| {
            let found = module_named(path, importer, importer.ends_with(".py"));
            found.map(|m| m.path)
        };
        assert_eq!(named("./csv", "src/a.js").as_deref(), Some("src/csv"));
        assert_eq!(named(".csv", "app/a.py").as_deref(), Some("app/csv"));
        assert_eq!(named("..csv", "app/a.py"), None);
        assert_eq!(named("csv", "src/a.js"), None);
        assert_eq!(named("./csv()", "src/a.js"), None);
    }
}
