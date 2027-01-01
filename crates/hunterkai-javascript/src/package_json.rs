//! What an npm package manifest (`package.json`) names, as data: the files its entry points
//! name and the paths its scripts name.
//!
//! The entry points are `main`, `module`, `browser`, `types`, `typings`, `bin` and `exports`:
//! a path, or objects and arrays of paths (conditions and subpaths), followed to a bounded
//! depth. A `*` in an `exports` target stands for any text, slashes included, so a target with
//! one is read both as a wildcard within its segment and as one that spans segments; a target
//! that ends with a slash names every file below it. The scripts are command lines: each is
//! split into words at whitespace, quotes, parentheses and shell operators, a `name=value` word
//! gives its value, and every remaining word that is not an option, a variable or a URL is read
//! as a path relative to each directory the command may be in: the manifest's, and those that
//! any of the directory changes before the word ([`DIRECTORY_WORDS`]) lead to. Which of them
//! hold for a word depends on the shell (a subshell, a command that fails), so all are read. A
//! command name read this way names nothing in practice, so reading too many words only ever
//! names more files. A directory a variable names is not followed.
//!
//! [`NameMatcher::names`] says whether the manifest names a file: a name with the file's path
//! less its extension (a `.js` entry stands for the `.ts` source that compiles to it, and a
//! declaration file's `.d.ts` for its source too), a directory whose `index` file it is, or a
//! wildcard name that covers it the same way. Paths are relative to the scan root, and one that
//! is absolute or leaves the scan root is left out. A manifest that is not JSON names every file
//! below its directory, since what it names is unknown; one past a reader limit says which
//! ([`BuildLimit`]). Nothing here panics.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::tsconfig::{
    BuildLimit, BuildPattern, MAX_CONFIG_BYTES, MAX_FILES_ENTRIES, MAX_PATTERN_BYTES, MatchSteps,
    normalize_pattern, parse_jsonc,
};

/// Deepest nesting of `exports` conditions and subpaths followed.
const MAX_EXPORTS_DEPTH: usize = 32;

/// The entry points a manifest names that are read: each key's value is a path, or (`browser`,
/// `bin`, `exports`) a structure of paths.
const ENTRY_KEYS: [&str; 7] = [
    "main", "module", "browser", "types", "typings", "bin", "exports",
];

/// The words of a script after which a directory comes that the rest of the command runs in: the
/// shell's own commands, and the options package runners and build tools take for it.
const DIRECTORY_WORDS: [&str; 6] = ["cd", "pushd", "-C", "--cwd", "--dir", "--prefix"];

/// True for an npm package manifest: a file named `package.json`.
pub fn is_package_manifest(path: &str) -> bool {
    path.rsplit('/').next() == Some("package.json")
}

/// What one package manifest names. Paths are relative to the scan root, with forward
/// slashes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageNames {
    /// The manifest's directory (`""` for the scan root).
    pub dir: String,
    /// The manifest is not JSON, so what it names is unknown: it is taken to name every file
    /// below its directory.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unreadable: bool,
    /// The paths its entry points name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<String>,
    /// The paths its scripts name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub script_paths: Vec<String>,
}

/// What reading one package manifest gave.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ManifestRead {
    /// The names; `None` when a limit stopped the reader.
    pub names: Option<PackageNames>,
    /// The limit the manifest went past, if any.
    pub limit: Option<BuildLimit>,
}

/// What the manifest at `manifest_path` (relative to the scan root, forward slashes) names
/// (see the module docs).
pub fn read_package_names(manifest_path: &str, bytes: &[u8]) -> ManifestRead {
    let dir = manifest_path
        .rsplit_once('/')
        .map(|(dir, _)| dir.to_string())
        .unwrap_or_default();
    let limited = |limit| ManifestRead {
        names: None,
        limit: Some(limit),
    };
    if bytes.len() > MAX_CONFIG_BYTES {
        return limited(BuildLimit::TooLarge);
    }
    let Some(Value::Object(root)) = parse_jsonc(bytes) else {
        return ManifestRead {
            names: Some(PackageNames {
                dir,
                unreadable: true,
                ..PackageNames::default()
            }),
            limit: None,
        };
    };
    let mut raw_entries: Vec<(&str, bool)> = Vec::new();
    for key in ENTRY_KEYS {
        let Some(value) = root.get(key) else {
            continue;
        };
        if !collect_paths(value, key == "exports", 0, &mut raw_entries) {
            return limited(BuildLimit::TooDeep);
        }
        if raw_entries.len() > MAX_FILES_ENTRIES {
            return limited(BuildLimit::TooManyEntries);
        }
    }
    if raw_entries.iter().any(|(p, _)| p.len() > MAX_PATTERN_BYTES) {
        return limited(BuildLimit::EntryTooLong);
    }
    let mut entries: Vec<String> = raw_entries
        .into_iter()
        .flat_map(|(p, exports)| entry_patterns(p, exports))
        .filter_map(|p| normalize_pattern(&dir, &p))
        .collect();
    let mut scripts = ScriptPaths::new(&dir);
    if let Some(Value::Object(commands)) = root.get("scripts") {
        for command in commands.values().filter_map(Value::as_str) {
            if let Err(limit) = scripts.read(command) {
                return limited(limit);
            }
        }
    }
    let mut script_paths = scripts.paths;
    for list in [&mut entries, &mut script_paths] {
        list.sort();
        list.dedup();
    }
    ManifestRead {
        names: Some(PackageNames {
            unreadable: false,
            entries,
            script_paths,
            dir,
        }),
        limit: None,
    }
}

/// The paths and patterns entry point `path` stands for. In an `exports` target every `*` stands
/// for one text, which may hold slashes: either none does, or each spans segments. A target that
/// ends with a slash publishes the directory.
fn entry_patterns(path: &str, exports: bool) -> Vec<String> {
    if exports && path.contains('*') {
        vec![path.to_string(), path.replace('*', "*/**/*")]
    } else if exports && path.ends_with('/') {
        vec![path.to_string(), format!("{path}**/*")]
    } else {
        vec![path.to_string()]
    }
}

/// Add the paths of an entry point's value to `out`, each with whether it is an `exports`
/// target: a string, or the strings of objects and arrays. False when the value nests deeper
/// than [`MAX_EXPORTS_DEPTH`].
fn collect_paths<'a>(
    value: &'a Value,
    exports: bool,
    depth: usize,
    out: &mut Vec<(&'a str, bool)>,
) -> bool {
    if depth > MAX_EXPORTS_DEPTH {
        return false;
    }
    match value {
        Value::String(s) => out.push((s.as_str(), exports)),
        Value::Array(items) => {
            for item in items {
                if !collect_paths(item, exports, depth + 1, out) {
                    return false;
                }
                if out.len() > MAX_FILES_ENTRIES {
                    return true;
                }
            }
        }
        Value::Object(map) => {
            for item in map.values() {
                if !collect_paths(item, exports, depth + 1, out) {
                    return false;
                }
                if out.len() > MAX_FILES_ENTRIES {
                    return true;
                }
            }
        }
        _ => {}
    }
    true
}

/// The paths a manifest's scripts name, relative to the scan root.
struct ScriptPaths<'m> {
    /// The manifest's directory.
    dir: &'m str,
    paths: Vec<String>,
    /// Words and directories placed relative to a directory so far, over every script.
    placed: usize,
}

impl<'m> ScriptPaths<'m> {
    fn new(dir: &'m str) -> ScriptPaths<'m> {
        ScriptPaths {
            dir,
            paths: Vec::new(),
            placed: 0,
        }
    }

    /// Add the paths the words of `command` may name (see the module docs): split at whitespace,
    /// quotes, parentheses and shell operators; a `--name=value` word gives its value; options,
    /// variables and URLs are left out. The error is the limit the scripts went past.
    fn read(&mut self, command: &str) -> Result<(), BuildLimit> {
        let separators = |c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    '"' | '\'' | '`' | '(' | ')' | ';' | '&' | '|' | '<' | '>' | ','
                )
        };
        // Every directory the command may be in: the manifest's, and those reached from any of
        // them by a directory change.
        let mut dirs: Vec<String> = vec![self.dir.to_string()];
        let mut before_directory = false;
        for word in command.split(separators).filter(|w| !w.is_empty()) {
            if DIRECTORY_WORDS.contains(&word) {
                before_directory = true;
                continue;
            }
            let (name, value) = word.split_once('=').unwrap_or(("", word));
            if value.is_empty() || value.starts_with('-') {
                continue;
            }
            let is_directory =
                std::mem::take(&mut before_directory) || DIRECTORY_WORDS.contains(&name);
            if value.contains('$') || value.contains("://") {
                continue;
            }
            if value.len() > MAX_PATTERN_BYTES {
                return Err(BuildLimit::EntryTooLong);
            }
            if value.chars().any(char::is_alphanumeric) {
                let named = self.place(&dirs, value)?;
                self.paths.extend(named);
            }
            if is_directory {
                for dir in self.place(&dirs, value)? {
                    if !dirs.contains(&dir) {
                        dirs.push(dir);
                    }
                }
            }
        }
        Ok(())
    }

    /// `path` relative to each of `dirs`, without those that leave the scan root.
    fn place(&mut self, dirs: &[String], path: &str) -> Result<Vec<String>, BuildLimit> {
        self.placed = self.placed.saturating_add(dirs.len());
        if self.placed > MAX_FILES_ENTRIES {
            return Err(BuildLimit::TooManyEntries);
        }
        Ok(dirs
            .iter()
            .filter_map(|dir| normalize_pattern(dir, path))
            .collect())
    }
}

impl PackageNames {
    /// These names compiled for matching many paths.
    pub fn matcher(&self) -> NameMatcher {
        if self.unreadable {
            return NameMatcher {
                whole: Some(BuildPattern::new(&self.dir)),
                names: Vec::new(),
                stems: Vec::new(),
                patterns: Vec::new(),
            };
        }
        let mut names: Vec<String> = Vec::new();
        let mut patterns: Vec<BuildPattern> = Vec::new();
        for name in self.entries.iter().chain(&self.script_paths) {
            if name.contains(['*', '?']) {
                patterns.push(BuildPattern::file(entry_stem(name)));
            } else {
                names.push(name.to_ascii_lowercase());
            }
        }
        let mut stems: Vec<String> = names.iter().map(|n| entry_stem(n).to_string()).collect();
        for list in [&mut names, &mut stems] {
            list.sort();
            list.dedup();
        }
        NameMatcher {
            whole: None,
            names,
            stems,
            patterns,
        }
    }
}

/// A [`PackageNames`] compiled for matching.
#[derive(Clone, Debug)]
pub struct NameMatcher {
    /// Every file below this directory is named (the manifest is unreadable).
    whole: Option<BuildPattern>,
    /// The names without wildcards, ASCII-lowercased and sorted.
    names: Vec<String>,
    /// Their stems ([`entry_stem`]), sorted.
    stems: Vec<String>,
    /// The stems of the names with wildcards.
    patterns: Vec<BuildPattern>,
}

impl NameMatcher {
    /// True when the manifest names the file at `path` (see the module docs). Names are
    /// compared ASCII case-insensitively, so a name is never missed on a file system that
    /// ignores case. `None` when `steps` ran out first.
    pub fn names(&self, path: &str, steps: &mut MatchSteps) -> Option<bool> {
        if let Some(whole) = &self.whole {
            return whole.includes(path, steps);
        }
        let lower = path.to_ascii_lowercase();
        let stem = entry_stem(&lower);
        let listed =
            |list: &[String], key: &str| list.binary_search_by(|n| n.as_str().cmp(key)).is_ok();
        if listed(&self.stems, stem) {
            return Some(true);
        }
        let (dir, file) = lower.rsplit_once('/').unwrap_or(("", &lower));
        if entry_stem(file) == "index" && (listed(&self.names, dir) || listed(&self.stems, dir)) {
            return Some(true);
        }
        for pattern in &self.patterns {
            if pattern.includes(stem, steps)? {
                return Some(true);
            }
        }
        Some(false)
    }
}

/// `path` without the extension of its last segment, and without a declaration file's `.d`
/// before it (`src/a.ts` and `src/a.d.ts` -> `src/a`); a name that only starts with a dot
/// keeps it.
fn entry_stem(path: &str) -> &str {
    let stem = without_extension(path);
    let start = stem.rfind('/').map_or(0, |i| i + 1);
    let name = &stem[start..];
    if name.len() > 2 && name.ends_with(".d") && stem.len() < path.len() {
        &stem[..stem.len() - 2]
    } else {
        stem
    }
}

/// `path` without the extension of its last segment (`src/a.ts` -> `src/a`); a name that only
/// starts with a dot keeps it.
fn without_extension(path: &str) -> &str {
    let start = path.rfind('/').map_or(0, |i| i + 1);
    match path[start..].rfind('.') {
        Some(dot) if dot > 0 => &path[..start + dot],
        _ => path,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(path: &str, text: &str) -> PackageNames {
        let read = read_package_names(path, text.as_bytes());
        assert_eq!(read.limit, None, "{text}");
        read.names.unwrap_or_default()
    }

    fn named(names: &PackageNames, path: &str) -> bool {
        names
            .matcher()
            .names(path, &mut MatchSteps::new(1 << 20))
            .unwrap_or(true)
    }

    #[test]
    fn entry_points_and_scripts_name_files_relative_to_the_manifest() {
        let manifest = names(
            "web/package.json",
            r#"{
              "name": "web",
              "main": "./dist/server.js",
              "types": "dist/server.d.ts",
              "bin": {"web-admin": "./bin/admin.ts"},
              "exports": {
                ".": {"import": "./dist/server.mjs", "require": "./dist/server.cjs"},
                "./tools/*": "./src/tools/*.js",
                "./internal/*": null
              },
              "scripts": {
                "start": "node dist/server.js",
                "seed": "ts-node --project=tsconfig.json ./scripts/seed.ts && echo done",
                "report": "NODE_ENV=production tsx \"tasks/report.ts\" --out=$OUT",
                "lint": "eslint . --ext .ts https://example.invalid/x.ts"
              }
            }"#,
        );
        assert_eq!(manifest.dir, "web");
        assert!(manifest.entries.contains(&"web/bin/admin.ts".to_string()));
        for pattern in ["web/src/tools/*.js", "web/src/tools/*/**/*.js"] {
            assert!(
                manifest.entries.contains(&pattern.to_string()),
                "{manifest:?}"
            );
        }
        for path in [
            "web/bin/admin.ts",
            "web/dist/server.ts",
            "web/dist/server.d.ts",
            "web/src/tools/build.ts",
            "web/src/tools/build/cache.ts",
            "web/src/tools/build/cache.js",
            "web/scripts/seed.ts",
            "web/tasks/report.ts",
            "web/tsconfig.json",
            "WEB/Scripts/Seed.TS",
        ] {
            assert!(named(&manifest, path), "{path}");
        }
        for path in [
            "web/src/tools.ts",
            "web/scripts/other.ts",
            "bin/admin.ts",
            "web/lib/eslint.ts",
            "web/internal/a.ts",
            "example.invalid/x.ts",
        ] {
            assert!(!named(&manifest, path), "{path}");
        }
    }

    #[test]
    fn scripts_name_files_in_every_directory_the_command_may_be_in() {
        let script = |command: &str| {
            names(
                "web/package.json",
                &format!("{{\"scripts\": {{\"samples\": \"{command}\"}}}}"),
            )
        };
        for command in [
            "cd snippets && ts-node ping.ts",
            "(cd snippets; ts-node ./ping.ts)",
            "cd ./docs && npm ci && cd ../snippets && ts-node ping.ts",
            "(cd docs && npm ci) && cd snippets && ts-node ping.ts",
            "cd missing || cd snippets && ts-node ping.ts",
            "cd docs && cd .. && cd snippets && ts-node ping",
            "pushd snippets && ts-node ping.ts",
            "pnpm -C snippets exec ts-node ping.ts",
            "yarn --cwd=./snippets ts-node ping.ts",
            "npm --prefix snippets exec ts-node ping.ts",
            "cd snippets && ts-node *.ts",
        ] {
            let manifest = script(command);
            assert!(named(&manifest, "web/snippets/ping.ts"), "{command}");
            assert!(!named(&manifest, "web/other/ping.ts"), "{command}");
        }
        assert!(!named(
            &script("cd snippets && tsx ping.ts"),
            "snippets/ping.ts"
        ));
        // The word still counts from the manifest's directory too, and a directory change after
        // it does not move it.
        let after = script("ts-node ping.ts && cd snippets");
        assert!(named(&after, "web/ping.ts"));
        assert!(!named(&after, "web/snippets/ping.ts"));
        assert!(named(
            &script("cd snippets && ts-node ping.ts"),
            "web/ping.ts"
        ));
        // One script's directory says nothing about another's.
        let two = names(
            "package.json",
            r#"{"scripts": {"a": "cd snippets && ls", "b": "ts-node ping.ts"}}"#,
        );
        assert!(!named(&two, "snippets/ping.ts"));
        // A directory outside the scan root, or one a variable names, is not followed.
        for command in ["cd ../../elsewhere && tsx x.ts", "cd $DIR && tsx x.ts"] {
            assert!(!named(&script(command), "elsewhere/x.ts"), "{command}");
        }
    }

    #[test]
    fn a_wildcard_in_an_exports_target_stands_for_any_text() {
        let target = |target: &str| {
            names(
                "package.json",
                &format!("{{\"exports\": {{\"./samples/*\": \"{target}\"}}}}"),
            )
        };
        let after_text = target("./snippets/p*.ts");
        assert!(named(&after_text, "snippets/ping.ts"));
        assert!(named(&after_text, "snippets/p.ts"));
        assert!(named(&after_text, "snippets/pages/list.ts"));
        assert!(named(&after_text, "snippets/pages/admin/list.ts"));
        assert!(!named(&after_text, "snippets/list.ts"));
        assert!(!named(&after_text, "snippets/net/ping.ts"));
        let segment = target("./snippets/*.js");
        assert!(named(&segment, "snippets/ping.ts"));
        assert!(named(&segment, "snippets/net/ping.ts"));
        assert!(!named(&segment, "src/ping.ts"));
        // Every wildcard of a target stands for the same text.
        let twice = target("./src/*/v*.js");
        assert!(named(&twice, "src/a/va.ts"));
        assert!(named(&twice, "src/a/b/va/b.ts"));
        // A target that ends with a slash publishes the directory.
        let directory = target("./snippets/");
        assert!(named(&directory, "snippets/ping.ts"));
        assert!(named(&directory, "snippets/net/ping.ts"));
        assert!(!named(&directory, "src/ping.ts"));
    }

    #[test]
    fn a_directory_entry_names_its_index_file() {
        let manifest = names("package.json", r#"{"main": "src/server"}"#);
        assert!(named(&manifest, "src/server.ts"));
        assert!(named(&manifest, "src/server/index.ts"));
        assert!(named(&manifest, "src/server/INDEX.tsx"));
        assert!(!named(&manifest, "src/server/routes.ts"));
        // The manifest's own directory names its index file.
        let root = names("package.json", r#"{"main": "."}"#);
        assert!(named(&root, "index.ts"));
        assert!(!named(&root, "src/index.ts"));
        let nested = names("pkg/package.json", r#"{"main": "./"}"#);
        assert!(named(&nested, "pkg/index.mts"));
    }

    #[test]
    fn paths_that_leave_the_scan_root_or_are_absolute_are_left_out() {
        let manifest = names(
            "app/package.json",
            r#"{"main": "../../outside.js", "module": "/abs/x.js",
                "scripts": {"a": "node C:/x.js ../y.ts", "b": "tsx ..\\..\\z.ts"}}"#,
        );
        assert!(manifest.entries.is_empty(), "{manifest:?}");
        assert_eq!(manifest.script_paths, vec!["app/node", "app/tsx", "y.ts"]);
    }

    #[test]
    fn an_unreadable_manifest_names_every_file_below_it() {
        for text in ["{", "[1, 2]", "\u{0}", "\"main\""] {
            let read = read_package_names("pkg/package.json", text.as_bytes());
            assert_eq!(read.limit, None);
            let manifest = read.names.unwrap_or_default();
            assert!(manifest.unreadable, "{text}");
            assert!(named(&manifest, "pkg/src/a.ts"));
            assert!(!named(&manifest, "other/a.ts"));
        }
        let read = read_package_names("pkg/package.json", b"\xff\xfe{}");
        assert!(read.names.is_some_and(|n| n.unreadable));
    }

    #[test]
    fn manifests_past_a_limit_say_which() {
        let limit = |text: String| read_package_names("package.json", text.as_bytes()).limit;
        assert_eq!(
            limit(" ".repeat(MAX_CONFIG_BYTES + 1)),
            Some(BuildLimit::TooLarge)
        );
        let many: Vec<String> = (0..=MAX_FILES_ENTRIES)
            .map(|i| format!("\"./bin/{i}.js\""))
            .collect();
        assert_eq!(
            limit(format!("{{\"exports\": [{}]}}", many.join(","))),
            Some(BuildLimit::TooManyEntries)
        );
        let words: Vec<String> = (0..=MAX_FILES_ENTRIES)
            .map(|i| format!("f{i}.ts"))
            .collect();
        assert_eq!(
            limit(format!(
                "{{\"scripts\": {{\"all\": \"tsx {}\"}}}}",
                words.join(" ")
            )),
            Some(BuildLimit::TooManyEntries)
        );
        assert_eq!(
            limit(format!(
                "{{\"main\": \"{}\"}}",
                "a".repeat(MAX_PATTERN_BYTES + 1)
            )),
            Some(BuildLimit::EntryTooLong)
        );
        let deep = format!(
            "{{\"exports\": {}\"./x.js\"{}}}",
            "{\"a\": ".repeat(MAX_EXPORTS_DEPTH + 2),
            "}".repeat(MAX_EXPORTS_DEPTH + 2)
        );
        assert_eq!(limit(deep), Some(BuildLimit::TooDeep));
        let at_depth = format!(
            "{{\"exports\": {}\"./x.js\"{}}}",
            "{\"a\": ".repeat(MAX_EXPORTS_DEPTH),
            "}".repeat(MAX_EXPORTS_DEPTH)
        );
        assert_eq!(limit(at_depth), None);
        assert_eq!(limit("{\"main\": \"index.js\"}".into()), None);
        // Directory changes multiply the places a word is read in, up to the same limit.
        let nested = format!(
            "{{\"scripts\": {{\"all\": \"{}tsx x.ts\"}}}}",
            "cd a && ".repeat(200)
        );
        assert_eq!(limit(nested), Some(BuildLimit::TooManyEntries));
        let turning = format!(
            "{{\"scripts\": {{\"all\": \"{}tsx x.ts\"}}}}",
            "cd . && ".repeat(100_000)
        );
        assert_eq!(limit(turning), Some(BuildLimit::TooManyEntries));
    }

    #[test]
    fn hostile_wildcard_names_match_within_the_step_budget() {
        let star_runs = format!("./{}b/*.js", "*a".repeat(200));
        let manifest = names(
            "package.json",
            &format!("{{\"bin\": {{\"x\": \"{star_runs}\"}}}}"),
        );
        let matcher = manifest.matcher();
        let path = format!("{}/x.ts", "a".repeat(250));
        let mut steps = MatchSteps::new(100_000);
        assert_eq!(matcher.names(&path, &mut steps), Some(false));
        let mut few = MatchSteps::new(3);
        assert_eq!(matcher.names(&path, &mut few), None);
        assert_eq!(few.left(), 0);
    }

    #[test]
    fn stems_and_manifest_names() {
        assert!(is_package_manifest("package.json"));
        assert!(is_package_manifest("apps/web/package.json"));
        assert!(!is_package_manifest("apps/web/package.json5"));
        assert!(!is_package_manifest("apps/web/my-package.json"));
        assert_eq!(without_extension("src/a.test.ts"), "src/a.test");
        assert_eq!(without_extension("src/.env"), "src/.env");
        assert_eq!(without_extension("src.d/a"), "src.d/a");
        assert_eq!(entry_stem("src/a.d.ts"), "src/a");
        assert_eq!(entry_stem("src/a.d.mts"), "src/a");
        assert_eq!(entry_stem("src/a.d"), "src/a");
        assert_eq!(entry_stem("src/.d.ts"), "src/.d");
        assert_eq!(entry_stem("src.d/a"), "src.d/a");
    }
}
