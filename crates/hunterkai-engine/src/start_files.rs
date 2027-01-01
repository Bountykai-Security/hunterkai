//! The files of a scan that start programs, or tell people to.
//!
//! No import leads to what a job, a service, a container or a script starts, nor to what code
//! starts by a command. So before a scan takes a module for test code because tests alone use
//! it, it asks these files, and the texts in the code.

use std::collections::{BTreeSet, HashMap};
use std::io;

use hunterkai_core::FileKind;
use hunterkai_core::ledger::{FileStatus, SkipRule};
use hunterkai_universe::{Universe, UniverseFile, sniff};

use crate::test_scope::is_test_path;

/// Extensions of files that hold data, pictures or styles, and start nothing.
const DATA_EXTENSIONS: [&str; 16] = [
    "css", "csv", "diff", "less", "log", "map", "patch", "po", "pot", "sass", "scss", "snap",
    "sql", "svg", "tsv", "xliff",
];

/// Extensions of the modules that a command can name.
const MODULE_EXTENSIONS: [&str; 9] = [
    ".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx",
];

/// What a module says that is a program by itself: Python's and Node's checks for the module that
/// was started, and the arguments of the command line.
const PROGRAM_SIGNS: [&str; 4] = [
    "__main__",
    "require.main",
    "import.meta.main",
    "process.argv",
];

/// A file that no stage reads, and that is no code of the application either. One that is too
/// large or cannot be read counts when it is code.
pub fn is_left_out(file: &UniverseFile) -> bool {
    match &file.status {
        Some(FileStatus::Skipped { rule }) => match rule {
            SkipRule::UnsupportedLanguage | SkipRule::Generated | SkipRule::Minified => false,
            SkipRule::TooLarge | SkipRule::Unreadable | SkipRule::LfsPointer => {
                !file.kind.is_code()
            }
            _ => true,
        },
        _ => false,
    }
}

/// Can the file start a program, or tell somebody to? Everything that is text can, whatever its
/// extension, but a list of locked packages, a declaration of types and data.
pub fn can_start_programs(file: &UniverseFile) -> bool {
    match file.kind {
        FileKind::Lockfile | FileKind::Declarations => false,
        FileKind::Other => {
            let name = file.path.rsplit('/').next().unwrap_or(&file.path);
            let extension = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
            extension.is_none_or(|e| !DATA_EXTENSIONS.contains(&e.as_str()))
        }
        _ => true,
    }
}

/// The text of a file that can start programs. A font or a picture has none, whatever its
/// extension: among so many bytes some look like a command. Code may hold any byte in a string.
///
/// # Errors
///
/// When the file cannot be read ([`UniverseFile::read`]).
pub fn text_of(file: &UniverseFile) -> io::Result<Vec<u8>> {
    let content = file.read()?;
    let is_text = file.kind.is_code() || !sniff::is_binary(&content);
    Ok(if is_text { content } else { Vec::new() })
}

/// The names by which files speak of the modules that a scan asks about.
struct Names<'p> {
    /// The paths of the modules by the last part of their names.
    by_name: HashMap<&'p [u8], Vec<&'p str>>,
    /// The length of the longest name.
    longest: usize,
    /// The modules that something named.
    started: BTreeSet<&'p str>,
}

impl<'p> Names<'p> {
    /// Find the names in `text`, which stands in the file at `path`. A module does not start
    /// itself by its own name.
    fn read(&mut self, text: &[u8], path: &str) {
        let mut end = 0;
        for word in text.split(|&byte| !is_of_word(byte)) {
            let start = end;
            end += word.len() + 1;
            if word.is_empty() || word.len() > self.longest {
                continue;
            }
            let Some(modules) = self.by_name.get_mut(word) else {
                continue;
            };
            let before = text.get(..start).unwrap_or_default();
            let after = text.get(start + word.len()..).unwrap_or_default();
            if is_named(before, word, after) {
                let others = modules.iter().copied().filter(|module| *module != path);
                self.started.extend(others);
                modules.retain(|module| *module == path);
                if modules.is_empty() {
                    self.by_name.remove(word);
                }
            }
        }
    }
}

/// Those of `modules`, paths of the scan, that something starts by itself: a module that is a
/// program, one that a framework runs by its place, and one that a file off test paths names
/// that is not for development. What code imports is known with the uses between the modules, so
/// its text counts only where it configures a build. Of other code `written` holds the texts
/// that a program works with, each with the path of its file: a command (`python -m shop.jobs`),
/// a path or a name in one of them can start a module.
pub fn started<'p, 't>(
    universe: &Universe,
    modules: &BTreeSet<&'p str>,
    written: impl IntoIterator<Item = (&'t str, &'t str)>,
) -> BTreeSet<&'p str> {
    let mut names = Names {
        by_name: HashMap::new(),
        longest: 0,
        started: BTreeSet::new(),
    };
    for &path in modules {
        let name = name_of(path);
        // Nobody finds a name of other letters among the words of a text.
        if !name.bytes().all(is_of_word) || is_program(universe, path) {
            names.started.insert(path);
        } else {
            names.longest = names.longest.max(name.len());
            names.by_name.entry(name.as_bytes()).or_default().push(path);
        }
    }
    let asked = |file: &&UniverseFile| {
        !is_left_out(file)
            && can_start_programs(file)
            && (!file.kind.is_code() || configures_build(&file.path))
            && !is_test_path(&file.path)
            && !hunterkai_misuse::is_for_development(&file.path)
    };
    for file in universe.files.iter().filter(asked) {
        if names.by_name.is_empty() {
            return names.started;
        }
        let Ok(text) = text_of(file) else {
            // Nobody knows what it starts.
            return modules.clone();
        };
        names.read(&text, &file.path);
    }
    for (path, text) in written {
        if names.by_name.is_empty() {
            break;
        }
        names.read(text.as_bytes(), path);
    }
    names.started
}

/// Is this a byte of a file name without its extension, or of a part of a dotted name? One of a
/// letter outside ASCII is none, so a word that such letters lie around is found too.
fn is_of_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

fn is_program(universe: &Universe, path: &str) -> bool {
    let text = universe.get(path).and_then(|file| file.read().ok());
    hunterkai_misuse::is_command_path(path)
        || text.is_none_or(|text| {
            let text = String::from_utf8_lossy(&text);
            text.starts_with("#!") || PROGRAM_SIGNS.iter().any(|sign| text.contains(sign))
        })
}

/// The script or the settings of a build tool, which name what it ships and can give a module
/// another name, or those of a Python package, which name its commands.
fn configures_build(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    name == "setup.py"
        || name.contains(".config.")
        || name.starts_with("webpack.")
        || hunterkai_misuse::is_build_tool_path(path)
}

/// The last part of the name by which a command speaks of the module at `path`.
fn name_of(path: &str) -> &str {
    let path = MODULE_EXTENSIONS
        .iter()
        .find_map(|extension| path.strip_suffix(extension))
        .unwrap_or(path);
    let path = path.strip_suffix("/__init__").unwrap_or(path);
    path.rsplit(['/', '.']).next().unwrap_or(path)
}

/// Does `name`, between these texts, speak of a module, and not of a folder or in a sentence? A
/// name of several words (`test-utils`) is no word of a sentence; one of a single word has to
/// be a part of a path or of a dotted name, or to follow the option that runs a module.
fn is_named(before: &[u8], name: &[u8], after: &[u8]) -> bool {
    if after.starts_with(b"/") {
        return false;
    }
    let is_one_word = name.iter().all(u8::is_ascii_lowercase);
    !is_one_word
        || matches!(before.last(), Some(b'/' | b'\\' | b'.'))
        || before.trim_ascii_end().ends_with(b"-m")
        || MODULE_EXTENSIONS
            .iter()
            .any(|e| after.starts_with(e.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_command_speaks_of_a_module_by_the_last_part_of_its_name() {
        for (path, name) in [
            ("lab/blood_test_utils.py", "blood_test_utils"),
            ("shop/factories/__init__.py", "factories"),
            ("src/render.test-helper.mjs", "test-helper"),
            ("test-utils.d", "d"),
        ] {
            assert_eq!(name_of(path), name, "{path}");
        }
        for (before, name, after, want) in [
            ("run ", "test-utils", " now", true),
            ("src/", "test-utils", "/index.ts", false),
            ("the ", "factories", " make tea", false),
            ("python -m ", "factories", "", true),
            ("lab.", "factories", ":main", true),
            ("node ", "factories", ".js", true),
        ] {
            let [b, n, a] = [before, name, after].map(str::as_bytes);
            assert_eq!(is_named(b, n, a), want, "{before}{name}{after}");
        }
    }
}
