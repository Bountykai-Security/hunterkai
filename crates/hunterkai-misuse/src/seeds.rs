//! Programs that fill a database with data to develop and test with.
//!
//! Such a program makes its own passwords and tokens, and nobody attacks those. But the same kind
//! of program can fill the database of a production system the first time it starts, so a file
//! called `seed.ts` says nothing by itself. This module reads what a project declares and writes
//! elsewhere about the program:
//!
//! * [`SeedProgram::declared_in`]: the program that a project's own settings name as the one that
//!   fills its database;
//! * [`seed_runs`]: whether a file of the scan runs it, or tells somebody to, other than to
//!   develop or to test.
//!
//! The scan adds the uses between the modules (`hunterkai-engine::seeds`). The words are data
//! (`seed_programs` in `rules/misuse/settings.yaml`).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use crate::catalog::catalog;
use crate::lazy_regex::Regex;
use crate::names::normalize_name;

/// Most scripts that are there for a program, over a whole scan.
const MAX_SCRIPTS: usize = 64;

/// Most bytes of the scripts that a scan reads. Each new script that runs a program has the others
/// read once more.
const MAX_SCRIPT_BYTES: usize = 4 << 20;

/// The words that speak of such programs (the `seed_programs` block of the rule files). Regexes
/// over names run over normalised ones.
#[derive(Debug)]
pub(crate) struct Seeds {
    /// The keys, from the outside in, under which a `package.json` holds the command.
    pub manifest_entry: Vec<String>,
    /// Paths, as written, of the other settings files that hold it, and the entry there.
    pub configurations: Regex,
    pub configuration_entry: Regex,
    /// Commands, as written, that run whatever program is declared.
    pub commands: Regex,
    /// Commands, as written, that only a database for development gets.
    pub development_commands: Regex,
    /// Programs, as written, that run a script of a `package.json` by its name.
    pub runners: String,
    /// Options, as written, that name a group of packages and no script.
    pub package_groups: Regex,
    /// Paths, as written, of files in which a build runner lists tasks, and the key of the tasks
    /// that run before another.
    pub task_files: Regex,
    pub task_needs: String,
    /// Programs, as written, that run a file.
    pub interpreters: String,
    /// Names of the files and folders of such programs, and of scripts that run one.
    pub names: Regex,
    /// Names of scripts for development or tests, and those of them for tests.
    pub development: Regex,
    pub tests: Regex,
    /// Names of folders and of files for development or tests.
    pub development_folders: Regex,
    pub development_files: Regex,
    /// Parts of paths, as written, that are places of an operating system, whatever their names.
    pub system_places: Regex,
    /// Paths, as written, of files in which whoever works on the code finds the commands for it.
    pub working_files: Regex,
    /// Names of scripts that install, build or start the application, and of those that change
    /// the schema of its database.
    pub production: Regex,
    pub migrations: Regex,
}

/// The name of the settings of a package.
const MANIFEST: &str = "package.json";

/// The file names with which JavaScript is run.
static SCRIPT_NAME: LazyLock<Regex> = LazyLock::new(|| Regex::later(r"\.[cm]?[jt]sx?$"));

/// A string that may be the name of a folder or a path to one.
static QUOTED_PATH: LazyLock<Regex> =
    LazyLock::new(|| Regex::later(r#"["'`]((?:\./)?[A-Za-z0-9_@-][A-Za-z0-9_@./-]*)["'`]"#));

/// Text between two words of one command: on one line, or on the next one where a backslash, a
/// list in brackets or a list with one entry a line goes on with it.
const SAME_COMMAND: &str = r"(?:[^\n;&|]|[\\,\[]\s*\n|\n\s*-)";

/// What stands between two words that follow each other in a command.
const BETWEEN_WORDS: &str = r#"(?:["'`,\[\]\\\s]|\n\s*-\s)"#;

/// What ends a word of a command.
const WORD_END: &str = r#"(?:[\s"'`;&|),\]]|$)"#;

/// A line that is a comment, in code or in the files that start a program.
static COMMENT_LINE: LazyLock<Regex> = LazyLock::new(|| Regex::later(r"(?m)^[ \t]*(?:#|//).*$"));

/// A comment behind the words of a line, in a shell script or in YAML. One in quotes is none.
static COMMENT_BEHIND: LazyLock<Regex> = LazyLock::new(|| Regex::later(r"(?m)[ \t]#.*$"));

/// A pattern that stands for the names of several scripts (`db:*`): the option of a runner before
/// it, and what stands before its first star and behind its last one.
static STARRED: LazyLock<Regex> =
    LazyLock::new(|| Regex::later(r"(\bnpm:)?([\w@.:/-]*)\*(?:[\w@.:/*-]*\*)?([\w@.:/-]*)"));

/// A program that a project declares as the one that fills its database.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedProgram {
    /// The folder of the file that declares it, as a repository path; empty for the root.
    folder: String,
    path: String,
}

/// True when the file at this path can declare such a program.
pub fn may_declare_seeds(path: &str) -> bool {
    is_manifest(path)
        || catalog()
            .seeds
            .as_ref()
            .is_some_and(|s| s.configurations.is_match(path))
}

/// True when the name of the file, or of a folder it lies in, speaks of such programs.
pub fn speaks_of_seeds(path: &str) -> bool {
    catalog().seeds.as_ref().is_some_and(|s| {
        path.split('/')
            .any(|part| s.names.is_match(&normalize_name(part)))
    })
}

/// True when the file at this path is there to develop or to test the application: the whole name
/// of a folder it lies in says so, or the last word of its own.
pub fn is_for_development(path: &str) -> bool {
    catalog()
        .seeds
        .as_ref()
        .is_some_and(|s| s.is_for_development(path))
}

/// True when whoever works on the code finds or keeps the commands for it in the file at this
/// path: a document, or the settings of an editor.
pub(crate) fn is_working_file(path: &str) -> bool {
    catalog()
        .seeds
        .as_ref()
        .is_some_and(|s| s.working_files.is_match(path))
}

/// True when the file at this path lists tasks of a build runner, each with those that run before
/// it (`turbo.json`).
pub fn lists_tasks(path: &str) -> bool {
    catalog()
        .seeds
        .as_ref()
        .is_some_and(|s| s.task_files.is_match(path))
}

impl Seeds {
    fn is_for_development(&self, path: &str) -> bool {
        let path = &*self.system_places.replace_all(path, "/");
        let (folders, file) = path.rsplit_once('/').unwrap_or(("", path));
        self.development_files.is_match(&normalize_name(file))
            || folders
                .split('/')
                .any(|folder| self.development_folders.is_match(&normalize_name(folder)))
    }
}

fn is_manifest(path: &str) -> bool {
    path.rsplit('/').next() == Some(MANIFEST)
}

impl SeedProgram {
    /// The programs that the file at `path` declares: the scripts that the command names, below
    /// the folder of the file and with a name that speaks of such programs. An entry point of the
    /// application that fills the database when it is asked to (`node server.js --seed`) is none.
    pub fn declared_in(path: &str, text: &[u8]) -> Vec<SeedProgram> {
        let Some(seeds) = &catalog().seeds else {
            return Vec::new();
        };
        let command = if is_manifest(path) {
            let Ok(root) = serde_json::from_slice::<serde_json::Value>(text) else {
                return Vec::new();
            };
            seeds
                .manifest_entry
                .iter()
                .try_fold(&root, |value, key| value.get(key))
                .and_then(|value| value.as_str())
                .map(str::to_string)
        } else {
            std::str::from_utf8(text).ok().and_then(|text| {
                let found = seeds.configuration_entry.captures(text)?;
                Some(found.get(1)?.as_str().to_string())
            })
        };
        let folder = path.rsplit_once('/').map_or("", |(folder, _)| folder);
        let mut programs: Vec<SeedProgram> = command
            .iter()
            .flat_map(|command| words_of(command))
            .filter(|word| SCRIPT_NAME.is_match(word))
            .filter_map(|word| {
                let program = SeedProgram {
                    folder: folder.to_string(),
                    path: joined(folder, word)?,
                };
                program.may_hold(&program.path).then_some(program)
            })
            .collect();
        programs.dedup();
        programs
    }

    /// The repository path of the program.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Can the file at `path` be a part of the program, by its name? It lies below the folder of
    /// the declaration, and its name or that of a folder on the way speaks of such programs.
    pub fn may_hold(&self, path: &str) -> bool {
        let below = match self.folder.as_str() {
            "" => Some(path),
            folder => path
                .strip_prefix(folder)
                .and_then(|rest| rest.strip_prefix('/')),
        };
        below.is_some_and(speaks_of_seeds)
    }

    /// The folders that the text of the program may name, relative to the program: one that runs
    /// every file of a folder names no module.
    pub fn folders(&self, text: &str) -> BTreeSet<String> {
        let beside = self.path.rsplit_once('/').map_or("", |(folder, _)| folder);
        QUOTED_PATH
            .captures_iter(text)
            .filter_map(|found| joined(beside, found.get(1)?.as_str()))
            .collect()
    }
}

/// The words of a command line.
fn words_of(command: &str) -> impl Iterator<Item = &str> {
    command
        .split(|c: char| c.is_whitespace() || "\"'`();&|<>,=".contains(c))
        .filter(|word| !word.is_empty())
}

/// The path `name` from `folder`, as a repository path. None for one that leaves the scan or is
/// no path in it.
fn joined(folder: &str, name: &str) -> Option<String> {
    if name.starts_with('/') || name.contains(['\\', '$', ':', '*']) {
        return None;
    }
    let mut parts: Vec<&str> = folder.split('/').filter(|part| !part.is_empty()).collect();
    for part in name.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            part => parts.push(part),
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

/// Who runs a program that a project declares, as far as the files of a scan say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeedRuns {
    /// Nobody but who develops or tests the application.
    ForDevelopment,
    /// Somebody else, or something that no name tells the purpose of.
    Elsewhere,
    /// There was too much to compare.
    TooMuch,
}

/// Does a file of the scan run one of `programs`, or tell somebody to, other than to develop or to
/// test? `manifests` are the `package.json` files and those with the tasks of a build runner
/// ([`lists_tasks`]), as JSON, `files` the others that can: start scripts, container and service
/// files, workflows, code and documentation, each with its path. A text that nobody could read
/// may.
///
/// The name decides what a file or a script is for, and what no name tells counts as a run: a
/// script `setup` that fills the database, a sentence in the installation guide. For a script it
/// is its own name, whatever the folder of the package is called. A script for development or
/// tests runs the program for nobody else by itself, but whatever starts the application with it
/// does.
pub fn seed_runs<'f>(
    programs: &[SeedProgram],
    manifests: impl IntoIterator<Item = (&'f str, Option<Vec<u8>>)>,
    files: impl IntoIterator<Item = (&'f str, Option<Vec<u8>>)>,
) -> SeedRuns {
    let Some(seeds) = &catalog().seeds else {
        return SeedRuns::Elsewhere;
    };
    // The commands of each name: any package may be meant.
    let mut scripts: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut bytes = 0usize;
    for (_, text) in manifests {
        let Some(root) = text.and_then(|t| serde_json::from_slice::<serde_json::Value>(&t).ok())
        else {
            return SeedRuns::Elsewhere;
        };
        let commands = root.get("scripts").and_then(|s| s.as_object());
        let commands = commands.into_iter().flatten();
        let commands = commands.filter_map(|(name, c)| Some((name.as_str(), c.as_str()?.into())));
        for (name, command) in commands.chain(seeds.tasks_in(&root)) {
            bytes = bytes
                .saturating_add(name.len())
                .saturating_add(command.len());
            if bytes > MAX_SCRIPT_BYTES {
                return SeedRuns::TooMuch;
            }
            let all = scripts.entry(name.to_string()).or_default();
            all.push(command);
        }
    }
    let runs = match seeds.runs_of(programs, &scripts) {
        Ok(runs) => runs,
        Err(answer) => return answer,
    };
    let is_run = files
        .into_iter()
        .filter(|(path, _)| !seeds.is_for_development(path))
        .any(|(path, text)| {
            text.is_none_or(|t| runs.are_in(seeds, path, &String::from_utf8_lossy(&t)))
        });
    if is_run {
        SeedRuns::Elsewhere
    } else {
        SeedRuns::ForDevelopment
    }
}

/// The scripts of a scan that run one of the programs.
#[derive(Default)]
struct Scripts<'s> {
    /// Those that are there for the program. Whoever runs one fills a database with it.
    seeding: BTreeSet<&'s str>,
    /// Those for development, and others that run one.
    developing: BTreeSet<&'s str>,
    /// Those for tests, and others that run one.
    testing: BTreeSet<&'s str>,
}

impl Scripts<'_> {
    fn count(&self) -> usize {
        self.seeding.len() + self.developing.len() + self.testing.len()
    }
}

/// What a text says that runs a script or a program.
struct Runs {
    any: regex::Regex,
    /// Only what runs one of the scripts by its name.
    scripts: Option<regex::Regex>,
    /// The names of the scripts, for the patterns that stand for several.
    names: Vec<String>,
}

impl Runs {
    fn are_in(&self, text: &str) -> bool {
        // A name may read like a command itself (`db:migrate:dev`), and `COPY db* ./` runs none. So
        // something has to run what stands in the place of a pattern.
        let scripts = self.scripts.as_ref().filter(|_| text.contains('*'));
        self.any.is_match(text)
            || scripts.is_some_and(|scripts| scripts.is_match(&self.with_names(text)))
    }

    /// `text` with each pattern (`db:*`) that one of the names fits replaced by that name.
    fn with_names<'t>(&self, text: &'t str) -> Cow<'t, str> {
        STARRED.replace_all(text, |found: &regex::Captures<'_>| {
            let part = |number| found.get(number).map_or("", |part| part.as_str());
            let (runner, before, after) = (part(1), part(2), part(3));
            let fits = |name: &&String| {
                let rest = name.strip_prefix(before);
                rest.is_some_and(|rest| rest.ends_with(after))
            };
            let is_any = before.is_empty() && after.is_empty();
            match self.names.iter().find(fits).filter(|_| !is_any) {
                Some(name) => format!("{runner}{name}"),
                None => part(0).to_string(),
            }
        })
    }
}

/// What the files of a scan can say that runs one of the programs.
struct AllRuns {
    /// For anybody.
    anywhere: Runs,
    /// For whoever starts the application: a script for development or tests, or a command that
    /// only a database for development gets.
    at_start: Runs,
}

impl AllRuns {
    /// Does the text of the file at `path`, one that is not for development, run a program for
    /// somebody else than who works on the code?
    fn are_in(&self, seeds: &Seeds, path: &str, text: &str) -> bool {
        let is_start = !seeds.working_files.is_match(path) && !crate::is_non_production_path(path);
        let at_start = |text: &str| {
            is_start
                && self
                    .at_start
                    .are_in(&seeds.package_groups.replace_all(text, ""))
        };
        // A comment may stand between the words of a command. One that names a command tells
        // people to run it, but not one for development.
        let lines = COMMENT_LINE.replace_all(text, "");
        let words = COMMENT_BEHIND.replace_all(&lines, "");
        self.anywhere.are_in(text)
            || at_start(&lines)
            || matches!(lines, Cow::Owned(_)) && self.anywhere.are_in(&lines)
            || matches!(words, Cow::Owned(_)) && (self.anywhere.are_in(&words) || at_start(&words))
    }
}

impl Seeds {
    /// The tasks that a file of a build runner lists, each with a command that runs one of those
    /// that it needs.
    fn tasks_in<'j>(&self, root: &'j serde_json::Value) -> Vec<(&'j str, String)> {
        let last = |name: &'j str| name.rsplit('#').next().unwrap_or(name);
        let mut found = Vec::new();
        let mut open = vec![root];
        while let Some(value) = open.pop() {
            for (task, value) in value.as_object().into_iter().flatten() {
                let needs = value.get(&self.task_needs).and_then(|n| n.as_array());
                for need in needs.into_iter().flatten() {
                    let name = need.as_str().or_else(|| need.get("target")?.as_str());
                    if let Some(name) = name {
                        let name = last(name).trim_start_matches('^');
                        found.push((last(task), format!("npm run {name}")));
                    }
                }
                open.push(value);
            }
        }
        found
    }

    /// What a text says that runs one of the programs: a command, the file name of a program, or
    /// a script that runs it. The error is the answer when a script runs one that is there for
    /// something else than development and tests, or when there are too many to tell.
    fn runs_of(
        &self,
        programs: &[SeedProgram],
        scripts: &BTreeMap<String, Vec<String>>,
    ) -> Result<AllRuns, SeedRuns> {
        let mut found = Scripts::default();
        loop {
            let pattern = |fixed, names: &BTreeSet<&str>| {
                self.runs(fixed, names.iter().copied())
                    .ok_or(SeedRuns::TooMuch)
            };
            let seeding = pattern(self.of_programs(programs), &found.seeding)?;
            let of_development = || vec![self.development_commands.as_str().to_string()];
            let developing = pattern(of_development(), &found.developing)?;
            let testing = (!found.testing.is_empty())
                .then(|| pattern(Vec::new(), &found.testing))
                .transpose()?;
            let before = found.count();
            for (name, commands) in scripts {
                if found.seeding.contains(name.as_str()) {
                    continue;
                }
                let words = normalize_name(name);
                for command in commands {
                    let is_run = seeding.are_in(command);
                    let command = &*self.package_groups.replace_all(command, "");
                    let is_developing = || developing.are_in(command);
                    if is_run || is_developing() {
                        self.add(&mut found, name, &words, command, is_run)?;
                    } else if testing.as_ref().is_some_and(|runs| runs.are_in(command)) {
                        found.testing.insert(name);
                    }
                }
            }
            if found.count() > MAX_SCRIPTS {
                return Err(SeedRuns::TooMuch);
            }
            if found.count() == before {
                let others = found.developing.union(&found.testing).copied();
                let at_start = self.runs(of_development(), others);
                return Ok(AllRuns {
                    anywhere: seeding,
                    at_start: at_start.ok_or(SeedRuns::TooMuch)?,
                });
            }
        }
    }

    /// Add the script `name`, whose `command` runs a program itself (`is_run`) or for development.
    /// The error is the answer when that is there for something else.
    fn add<'s>(
        &self,
        found: &mut Scripts<'s>,
        name: &'s str,
        words: &str,
        command: &str,
        is_run: bool,
    ) -> Result<(), SeedRuns> {
        let is_for_schema = self.development_commands.is_match(command);
        let is_production =
            self.production.is_match(words) || !is_for_schema && self.migrations.is_match(words);
        let is_development = self.development.is_match(words);
        // `start:dev` starts the application for development, but fills no database by itself.
        if is_production && (is_run || !is_development) {
            return Err(SeedRuns::Elsewhere);
        }
        let set = if self.tests.is_match(words) {
            &mut found.testing
        } else if is_development || is_for_schema {
            &mut found.developing
        } else if self.names.is_match(words) {
            &mut found.seeding
        } else if is_run {
            return Err(SeedRuns::Elsewhere);
        } else {
            &mut found.developing
        };
        set.insert(name);
        Ok(())
    }

    /// The patterns of a text that runs one of the programs without a script.
    fn of_programs(&self, programs: &[SeedProgram]) -> Vec<String> {
        let mut any = vec![self.commands.as_str().to_string()];
        for program in programs {
            let mut parts = program.path.rsplit('/');
            let file = parts.next().unwrap_or(&program.path);
            let stem = regex::escape(file.split('.').next().unwrap_or(file));
            // The program may run as it is, or as a compiler writes it.
            any.push(format!(r"\b{stem}\.[cm]?[jt]sx?\b"));
            // Without the extension a word says less, so something has to run it. The folder of
            // an `index` is a name of it too, and that word alone names the start of any program.
            let folder = parts.next().filter(|_| stem == "index");
            let name = folder.map_or(stem, |folder| {
                format!("{}(?:/index)?", regex::escape(folder))
            });
            any.push(format!(
                r#"\b(?:{})\b(?:{SAME_COMMAND}*/|{BETWEEN_WORDS}+(?:-[^\s"',]*{BETWEEN_WORDS}+)*){name}{WORD_END}"#,
                self.interpreters
            ));
        }
        any
    }

    /// What a text says that runs one of the scripts `names`, or that one of the patterns `any`
    /// fits. None when that is too much to look for.
    fn runs<'s>(
        &self,
        mut any: Vec<String>,
        names: impl IntoIterator<Item = &'s str>,
    ) -> Option<Runs> {
        let names: Vec<String> = names.into_iter().map(str::to_string).collect();
        let mut scripts = None;
        if !names.is_empty() {
            let words: Vec<String> = names.iter().map(|name| regex::escape(name)).collect();
            let script = format!(
                r#"(?:\b(?:{})\b{SAME_COMMAND}*[\s#"'=]|\bnpm:)(?:{}){WORD_END}"#,
                self.runners,
                words.join("|")
            );
            scripts = Some(regex::Regex::new(&format!("(?m){script}")).ok()?);
            any.push(script);
        }
        let any = any
            .iter()
            .map(|one| format!("(?:{one})"))
            .collect::<Vec<_>>()
            .join("|");
        let any = regex::Regex::new(&format!("(?m){any}")).ok()?;
        Some(Runs {
            any,
            scripts,
            names,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A package that keeps the readings of a weather station, and the program that it declares.
    const STATION: &str = "station/package.json";
    const PROGRAM: &str = "station/tools/seed-readings.mts";

    /// The settings of the package, with these scripts.
    fn station(scripts: &str) -> String {
        format!(
            r#"{{"scripts": {{{scripts}}}, "prisma": {{"seed": "tsx tools/seed-readings.mts"}}}}"#
        )
    }

    fn program() -> SeedProgram {
        SeedProgram::declared_in(STATION, station("").as_bytes()).remove(0)
    }

    fn read<'t>(texts: &[(&'t str, &str)]) -> Vec<(&'t str, Option<Vec<u8>>)> {
        let bytes = |text: &str| Some(text.as_bytes().to_vec());
        texts.iter().map(|(path, t)| (*path, bytes(t))).collect()
    }

    /// Who runs the program of the station, by these manifests and other files.
    fn who_runs(manifests: &[(&str, &str)], files: &[(&str, &str)]) -> SeedRuns {
        seed_runs(&[program()], read(manifests), read(files))
    }

    /// The answer for a package with any one of these lists of scripts.
    fn assert_scripts(want: SeedRuns, lists: &[&str]) {
        for scripts in lists {
            assert_eq!(
                who_runs(&[(STATION, &station(scripts))], &[]),
                want,
                "{scripts}"
            );
        }
    }

    /// The answer for a package with these scripts and any one of the files.
    fn assert_files(want: SeedRuns, scripts: &str, files: &[(&str, &str)]) {
        let package = station(scripts);
        for file in files {
            assert_eq!(who_runs(&[(STATION, &package)], &[*file]), want, "{file:?}");
        }
    }

    const SEED: &str = r#""seed": "prisma db seed""#;

    #[test]
    fn the_settings_of_a_package_name_the_program() {
        let declared = |path: &str, text: &str| -> Vec<String> {
            let programs = SeedProgram::declared_in(path, text.as_bytes());
            programs.iter().map(|p| p.path().to_string()).collect()
        };
        assert_eq!(declared(STATION, &station("")), [PROGRAM]);
        let imported = r#"{"prisma": {"seed": "node --import tsx data/seeders/main.ts"}}"#;
        assert_eq!(declared("package.json", imported), ["data/seeders/main.ts"]);
        let configured = "export default { migrations: { seed: `bun ./seeding.ts` } };\n";
        assert_eq!(
            declared("mast/prisma.config.mjs", configured),
            ["mast/seeding.ts"]
        );
        for text in [
            // A script of that name declares nothing, nor does what is no command.
            r#"{"scripts": {"seed": "bun seeding.ts"}}"#,
            r#"{"prisma": {"seed": {"run": "seeding.ts"}}}"#,
            r#"{"prisma": {"seed": "#,
            // The application, which fills its database when it is asked to.
            r#"{"prisma": {"seed": "node server.mjs --seed"}}"#,
            // Outside of the package, or of the scan.
            r#"{"prisma": {"seed": "bun ../seeding.ts"}}"#,
            r#"{"prisma": {"seed": "bun ../../seeding.ts"}}"#,
            r#"{"prisma": {"seed": "bun /srv/seeding.ts"}}"#,
        ] {
            assert!(declared(STATION, text).is_empty(), "{text}");
        }
    }

    #[test]
    fn a_part_of_the_program_is_named_like_one() {
        for (path, is_part) in [
            ("station/seeds/winter.ts", true),
            ("station/src/cloudSeeder.mts", true),
            ("station/src/readings.mts", false),
            ("station/src/seedling.mts", false),
            ("mast/seeds/winter.ts", false),
            ("stations/seeds/winter.ts", false),
        ] {
            assert_eq!(program().may_hold(path), is_part, "{path}");
        }
        let loads = "import { open } from \"../src/open\";\n\n\
             for (const name of await readdir(new URL(\"./seeds/\", import.meta.url))) {\n  \
             await import(`./seeds/${name}`);\n}\n";
        let folders = program().folders(loads);
        assert_eq!(folders, BTreeSet::from(["station/tools/seeds".to_string()]));
    }

    #[test]
    fn whoever_develops_or_tests_the_application_may_run_it() {
        assert_scripts(
            SeedRuns::ForDevelopment,
            &[
                "",
                SEED,
                r#""readings:seed": "prisma db seed", "seed:all": "pnpm run readings:seed""#,
                r#""develop": "prisma db seed && vite""#,
                r#""test:browser": "tsx tools/seed-readings.mts && playwright test""#,
                // The command is for a database of whoever develops, whatever the script is called.
                r#""fresh": "prisma migrate dev && prisma db seed""#,
            ],
        );
        assert_files(
            SeedRuns::ForDevelopment,
            SEED,
            &[
                (".github/workflows/browser-tests.yml", "run: npm run seed\n"),
                (".devcontainer/prepare.sh", "npx prisma db seed\n"),
                ("docs/develop/first-day.md", "npm run seed\n"),
                ("compose.test.yaml", "command: npx prisma db seed\n"),
                ("Containerfile.dev", "CMD npx prisma db seed\n"),
                ("tests/Containerfile", "CMD npx prisma db seed\n"),
                // Another script, another file, and words that are no command.
                ("Containerfile", "CMD npm start && npm run seeds\n"),
                ("station/plants.ts", "export const grows = [\"seed\"];\n"),
                ("README.md", "The db: seed readings of two winters.\n"),
                (
                    "bin/run",
                    "node build/seed-readings/server.mjs\nseed-readings\n",
                ),
                ("bin/run", "npm start \\\n  --silent\necho seed\n"),
            ],
        );
    }

    #[test]
    fn anybody_else_who_runs_it_counts() {
        assert_scripts(
            SeedRuns::Elsewhere,
            &[
                r#""start": "prisma db seed && node server.mjs""#,
                r#""prepare": "npm run seed", "seed": "prisma db seed""#,
                r#""build": "vite build && prisma db seed""#,
                r#""seed:live": "prisma db seed""#,
                // Nothing says what these are for.
                r#""first-day": "prisma db seed""#,
                r#""fill": "/usr/bin/env tsx tools/seed-readings.mts""#,
            ],
        );
        let run = "bin/run";
        let image = "Containerfile";
        let job = "jobs/fill.yaml";
        assert_files(
            SeedRuns::Elsewhere,
            SEED,
            &[
                (image, "CMD npx prisma db seed && node server.mjs\n"),
                (image, "CMD [\"npx\", \"prisma\", \"db\", \"seed\"]\n"),
                (run, "pnpm --filter station run seed\n"),
                (run, "node --run seed\n"),
                (run, "npx concurrently \"npm:seed\" \"node server.mjs\"\n"),
                (job, "command: [yarn, seed]\n"),
                (job, "command: [node, --run, seed]\n"),
                ("README.md", "Fill the database with `npm run seed`.\n"),
                (
                    "station/server.ts",
                    "execFileSync(\"npx\", [\"prisma\", \"db\", \"seed\"]);\n",
                ),
                // The words of the command on lines of their own.
                (job, "args:\n  - prisma\n  - db\n  - seed\n"),
                (job, "command:\n- pnpm\n- run\n- seed\n"),
                (job, "\"args\": [\n  \"db\",\n  \"seed\"\n]\n"),
                (job, "\"args\": [\n  \"yarn\",\n  \"seed\"\n]\n"),
                (run, "npx prisma db \\\n    seed\n"),
                (run, "npm run \\\n    seed\n"),
                // The program as a compiler writes it, also without the extension.
                (run, "node build/seed-readings.mjs\n"),
                (image, "CMD node build/tools/seed-readings && node .\n"),
                (image, "CMD [\"node\", \"build/seed-readings\"]\n"),
                (run, "tsx --env-file=.env seed-readings\n"),
                (job, "command:\n  - node\n  - build/seed-readings\n"),
                // One word of a name does not say what a folder or a file is for.
                (
                    "sites/developer-forum/Containerfile",
                    "CMD npx prisma db seed\n",
                ),
                (
                    "sites/test-results/Containerfile",
                    "CMD npx prisma db seed\n",
                ),
                (
                    ".github/workflows/publish-test-results.yml",
                    "run: npx prisma db seed\n",
                ),
            ],
        );
        // Nobody could read the file, or the scripts.
        let unread = [("station/server.ts", None)];
        let programs = [program()];
        assert_eq!(seed_runs(&programs, [], unread), SeedRuns::Elsewhere);
        assert_eq!(who_runs(&[(STATION, "{")], &[]), SeedRuns::Elsewhere);
    }

    #[test]
    fn a_script_for_development_counts_where_the_application_starts_with_it() {
        const FILL: &str = r#""local:fill": "prisma db push && prisma db seed""#;
        const DEVELOP: &str = r#""develop": "prisma db seed && vite""#;
        const TEST: &str = r#""test": "prisma migrate reset --force && vitest""#;
        let run = "bin/run";
        let image = "Containerfile";
        let verify = format!(r#"{TEST}, "verify": "eslint . && npm test""#);
        assert_scripts(
            SeedRuns::Elsewhere,
            &[
                &format!(r#"{FILL}, "start": "npm run local:fill && node server.mjs""#),
                &format!(
                    r#"{FILL}, "start": "npm run go", "go": "npm run local:fill && node server.mjs""#
                ),
            ],
        );
        for (scripts, path, text) in [
            (FILL, image, "RUN npm run local:fill\n"),
            (DEVELOP, image, "CMD [\"npm\", \"run\", \"develop\"]\n"),
            (
                r#""watch": "prisma migrate dev && vite""#,
                image,
                "CMD npm run watch\n",
            ),
            (TEST, run, "npm test\n"),
            (&verify, run, "npm run verify\n"),
        ] {
            assert_files(SeedRuns::Elsewhere, scripts, &[(path, text)]);
        }

        assert_scripts(
            SeedRuns::ForDevelopment,
            &[&format!(
                r#"{FILL}, "start:dev": "npm run local:fill && vite""#
            )],
        );
        let published = format!(r#"{TEST}, "prepack": "npm test", "build": "npm test && tsc""#);
        for (scripts, path, text) in [
            (
                published.as_str(),
                ".github/workflows/publish.yml",
                "run: npm run build\n",
            ),
            (
                &verify,
                ".github/workflows/check.yml",
                "run: npm run verify\n",
            ),
            (TEST, "justfile", "test:\n  npm test\n"),
        ] {
            assert_files(SeedRuns::ForDevelopment, scripts, &[(path, text)]);
        }
        assert_files(
            SeedRuns::ForDevelopment,
            DEVELOP,
            &[
                ("README.md", "`npm run develop` starts the station.\n"),
                ("CONTRIBUTING.md", "Begin with `npm run develop`.\n"),
                ("Containerfile.dev", "CMD npm run develop\n"),
                (
                    "playwright.config.mjs",
                    "export default { webServer: { command: \"npm run develop\" } };\n",
                ),
                (
                    ".vscode/launch.json",
                    "{\"configurations\": [{\"command\": \"npm run develop\"}]}\n",
                ),
            ],
        );
        // The name of a group of packages, and a line that is a comment.
        assert_files(
            SeedRuns::ForDevelopment,
            r#""dev": "prisma db seed && vite""#,
            &[
                (image, "RUN npm ci --omit=dev\nCMD node server.mjs\n"),
                (image, "RUN npm install --omit dev\nCMD node server.mjs\n"),
                (image, "# npm run dev\nCMD node server.mjs\n"),
            ],
        );
    }

    #[test]
    fn a_command_that_makes_the_database_anew_runs_it_too() {
        let schema = r#""schema": "prisma migrate dev", "empty": "prisma migrate reset""#;
        assert_scripts(
            SeedRuns::Elsewhere,
            &[
                r#""start": "prisma migrate reset --force && node server.mjs""#,
                &format!(r#"{schema}, "start": "npm run schema && node server.mjs""#),
            ],
        );
        assert_files(
            SeedRuns::Elsewhere,
            schema,
            &[
                ("bin/run", "npm run empty\n"),
                ("bin/run", "npx prisma migrate reset --force\n"),
                (
                    "Containerfile",
                    "CMD npx prisma migrate dev && node server.mjs\n",
                ),
                ("jobs/fill.yaml", "args:\n  - migrate\n  - reset\n"),
            ],
        );
        assert_scripts(
            SeedRuns::ForDevelopment,
            &[schema, r#""develop": "prisma migrate dev && vite""#],
        );
        assert_files(
            SeedRuns::ForDevelopment,
            schema,
            &[
                (
                    "README.md",
                    "After a change of the schema run `npx prisma migrate dev`.\n",
                ),
                (
                    ".github/workflows/check.yml",
                    "run: npx prisma migrate reset --force\n",
                ),
                (
                    "Containerfile",
                    "CMD npx prisma migrate deploy && node server.mjs\n",
                ),
            ],
        );
    }

    #[test]
    fn a_command_is_read_through_comments_and_stars() {
        let fill = r#""fill:seed": "prisma db seed""#;
        assert_files(
            SeedRuns::Elsewhere,
            fill,
            &[
                (
                    "jobs/fill.yaml",
                    "command:\n  - npm\n  - run\n  # two winters\n  - fill:seed\n",
                ),
                (
                    "jobs/fill.yaml",
                    "args:\n  - prisma\n  - db # of the station\n  - seed\n",
                ),
                ("bin/run", "npm run \\\n  # two winters\n  fill:seed\n"),
                ("bin/run", "echo \"mast # 2\"; npx prisma db seed\n"),
                ("Containerfile", "CMD npx run-p 'fill:*' serve\n"),
            ],
        );
        assert_scripts(
            SeedRuns::Elsewhere,
            &[
                &format!(r#"{fill}, "start": "run-p \"fill:*\" serve""#),
                &format!(r#"{fill}, "start": "concurrently npm:fill:* 'node server.mjs'""#),
            ],
        );
        assert_scripts(
            SeedRuns::ForDevelopment,
            &[&format!(
                r#"{fill}, "start": "run-p \"web:*\" serve", "format": "prettier *""#
            )],
        );
        // Nothing runs what the pattern of a copy stands for, though the name reads like a command.
        assert_files(
            SeedRuns::ForDevelopment,
            r#""db:migrate:dev": "prisma migrate dev""#,
            &[("Containerfile", "COPY db* ./\nCMD node server.mjs\n")],
        );
    }

    #[test]
    fn a_task_of_a_build_runner_runs_those_that_it_needs() {
        let package = station(SEED);
        for (path, tasks, want) in [
            (
                "turbo.json",
                r#"{"tasks": {"start": {"dependsOn": ["seed"]}}}"#,
                SeedRuns::Elsewhere,
            ),
            (
                "turbo.json",
                r#"{"pipeline": {"desk#start": {"dependsOn": ["^build", "station#seed"]}}}"#,
                SeedRuns::Elsewhere,
            ),
            (
                "nx.json",
                r#"{"targetDefaults": {"serve": {"dependsOn": [{"target": "seed"}]}}}"#,
                SeedRuns::Elsewhere,
            ),
            (
                "turbo.json",
                r#"{"tasks": {"dev": {"dependsOn": ["seed"]}, "test:browser": {"dependsOn": ["seed"]}}}"#,
                SeedRuns::ForDevelopment,
            ),
            (
                "turbo.json",
                r#"{"tasks": {"start": {"dependsOn": ["build"]}}}"#,
                SeedRuns::ForDevelopment,
            ),
        ] {
            let found = who_runs(&[(STATION, &package), (path, tasks)], &[]);
            assert_eq!(found, want, "{tasks}");
        }
    }

    #[test]
    fn a_folder_of_the_system_says_nothing_about_development() {
        for (path, want) in [
            ("image/usr/local/bin/run", false),
            ("usr/local/lib/station/start", false),
            ("image/opt/local/etc/run.sh", false),
            ("image/var/local/run.sh", false),
            ("image/etc/rc.local", false),
            ("station/local/run.sh", true),
            ("local/usr/bin/run.sh", true),
            ("image/usr/local/tests/run.sh", true),
            ("run.local.sh", true),
        ] {
            assert_eq!(is_for_development(path), want, "{path}");
        }
    }

    #[test]
    fn a_script_is_for_what_its_own_name_says() {
        let start = r#"{"scripts": {"start": "node build/seed-readings && node server.mjs"}}"#;
        for path in ["sites/developer-forum/package.json", "tests/package.json"] {
            assert_eq!(
                who_runs(&[(path, start)], &[]),
                SeedRuns::Elsewhere,
                "{path}"
            );
        }
        // The folder of an `index` is a name of it too.
        let index = r#"{"prisma": {"seed": "tsx data/seeders/index.ts"}}"#;
        let index = SeedProgram::declared_in("package.json", index.as_bytes());
        for (text, want) in [
            ("node build/data/seeders\n", SeedRuns::Elsewhere),
            ("node build/data/seeders/index\n", SeedRuns::Elsewhere),
            ("node build/data/readings\n", SeedRuns::ForDevelopment),
        ] {
            assert_eq!(
                seed_runs(&index, [], read(&[("bin/run", text)])),
                want,
                "{text}"
            );
        }
    }

    #[test]
    fn scripts_of_one_name_in_two_packages_are_read_each_for_itself() {
        let fresh = r#"{"scripts": {"fill": "prisma migrate dev && prisma db seed"}}"#;
        let first = r#"{"scripts": {"fill": "prisma migrate deploy && prisma db seed"}}"#;
        for (other, want) in [
            (fresh, SeedRuns::ForDevelopment),
            (first, SeedRuns::Elsewhere),
        ] {
            let manifests = [("mast/package.json", fresh), ("desk/package.json", other)];
            assert_eq!(who_runs(&manifests, &[]), want, "{other}");
        }
    }

    #[test]
    fn too_many_scripts_give_no_answer() {
        let scripts = |count: usize| -> String {
            let script = |n| format!(r#""seed:{n}": "prisma db seed""#);
            (0..count).map(script).collect::<Vec<_>>().join(", ")
        };
        assert_scripts(SeedRuns::ForDevelopment, &[&scripts(MAX_SCRIPTS)]);
        assert_scripts(SeedRuns::TooMuch, &[&scripts(MAX_SCRIPTS + 1)]);
        let long = format!(r#""format": "{}""#, "x".repeat(MAX_SCRIPT_BYTES));
        assert_eq!(
            who_runs(&[(STATION, &station(&long))], &[]),
            SeedRuns::TooMuch
        );
    }
}
