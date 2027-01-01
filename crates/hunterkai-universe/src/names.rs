//! Name tables and path facts.
//!
//! This module holds the few file and directory names the walker gives a meaning to, and the
//! helpers that turn file names into repository-relative path strings. Every name here is a
//! file-layout convention shared by every project of an ecosystem (where a package manager
//! installs packages, where version control keeps its metadata). None of them names an
//! application.

use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};

/// Directory names that hold version-control metadata. A directory with one of these names is
/// one `vcs-metadata` directory row: its files are counted, never read.
pub const VCS_DIRS: &[&str] = &[".git", ".hg", ".svn"];

/// The name of Git's metadata entry. As a regular file starting with [`GITDIR_PREFIX`] it points
/// at a Git directory somewhere else, which below the scan root marks a submodule or a linked
/// worktree.
pub const GIT_ENTRY: &str = ".git";

/// How every `.git` file Git writes starts. Git refuses to commit a file named `.git`, but an
/// archive can hold one; one without this prefix does not make its directory a submodule.
pub const GITDIR_PREFIX: &[u8] = b"gitdir:";

/// Directory names where package managers install or vendor third-party packages. A directory
/// with one of these names is one `vendored` directory row unless
/// [`ScanConfig::include_vendored`](hunterkai_core::config::ScanConfig::include_vendored) is set.
pub const VENDORED_DIRS: &[&str] = &[
    // JavaScript package managers.
    "node_modules",
    "bower_components",
    "jspm_packages",
    // Python installation directories and test-environment managers.
    "site-packages",
    "dist-packages",
    "__pypackages__",
    ".tox",
    ".nox",
];

/// A regular file with this name, next to one of [`VENV_ACTIVATE_SCRIPTS`], marks its directory
/// as a Python virtual environment, which is treated like a vendored directory whatever the
/// directory is called.
pub const VENV_MARKER: &str = "pyvenv.cfg";

/// Activation scripts every virtual-environment tool writes (`bin/` on Unix, `Scripts/` on
/// Windows). A lone `pyvenv.cfg` can be committed anywhere, so it is not enough to hide a
/// directory; together with an activation script it is what a real environment looks like.
pub const VENV_ACTIVATE_SCRIPTS: &[(&str, &str)] = &[
    ("bin", "activate"),
    ("Scripts", "activate"),
    ("Scripts", "activate.bat"),
];

/// True when the files of a directory make it a virtual environment: [`VENV_MARKER`] and one of
/// [`VENV_ACTIVATE_SCRIPTS`]. `holds` says whether the directory holds the regular file at a path
/// relative to it.
pub(crate) fn makes_virtual_env(holds: impl Fn(&str) -> bool) -> bool {
    holds(VENV_MARKER) && activate_scripts().any(|script| holds(&script))
}

/// True for a path, relative to a directory, of a file that helps to make the directory a virtual
/// environment.
pub(crate) fn is_virtual_env_file(path: &str) -> bool {
    path == VENV_MARKER || activate_scripts().any(|script| path == script)
}

fn activate_scripts() -> impl Iterator<Item = String> {
    VENV_ACTIVATE_SCRIPTS
        .iter()
        .map(|(dir, script)| format!("{dir}/{script}"))
}

/// The per-directory ignore file.
pub const GITIGNORE: &str = ".gitignore";

/// Directory names that conventionally hold tests. Used only for the informational
/// [`FileFlags::test_path`](crate::FileFlags::test_path) flag, never to skip a file.
const TEST_DIRS: &[&str] = &["test", "tests", "__tests__", "spec", "specs"];

/// True when the name is one of [`VCS_DIRS`].
pub fn is_vcs_dir(name: &str) -> bool {
    VCS_DIRS.contains(&name)
}

/// True when the name is one of [`VENDORED_DIRS`].
pub fn is_vendored_dir(name: &str) -> bool {
    VENDORED_DIRS.contains(&name)
}

/// The last component of a repository-relative path.
pub(crate) fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// True when the file name has an extension. A leading dot does not start one, so `.bashrc`
/// and `Makefile` have none and `setup.py` has one.
pub(crate) fn has_extension(path: &str) -> bool {
    file_name(path).trim_start_matches('.').contains('.')
}

/// True when a part of the file name is a content hash, as JavaScript bundlers write it to give
/// every build of a file a name of its own (`main.1f0c94ab.js`, `vendor-3e5d07c1a2.chunk.js`,
/// `index-DkV0J1z_.js`). A part ends at a dot or at the extension, and the hash starts it or
/// follows a `-`, `_` or `~`:
///
/// * 8 to 64 lower-case hexadecimal digits, with a letter and a decimal digit among them (webpack
///   writes 20, or as many as `[contenthash:8]` asks for; Parcel 8);
/// * 8 characters of URL-safe Base64 (Rollup's and Vite's `[hash]`), with a capital among them, that
///   change at least four times between capitals, small letters, digits and signs, as random text
///   does.
///
/// A date (`20240315`) is none, and neither are words (`version2`, `HallPlan`). The name proves
/// nothing on its own, since a person can write such a name too.
pub(crate) fn has_content_hash(path: &str) -> bool {
    let Some((stem, _)) = file_name(path).rsplit_once('.') else {
        return false;
    };
    stem.split('.').any(|part| {
        let last_word = part.rsplit(['-', '_', '~']).next().unwrap_or(part);
        is_hex_hash(last_word.as_bytes()) || ends_with_base64_hash(part.as_bytes())
    })
}

fn is_hex_hash(word: &[u8]) -> bool {
    (8..=64).contains(&word.len())
        && word.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && word.iter().any(u8::is_ascii_digit)
        && word.iter().any(u8::is_ascii_lowercase)
}

fn ends_with_base64_hash(part: &[u8]) -> bool {
    let Some((before, hash)) = part.split_last_chunk::<8>() else {
        return false;
    };
    let kind = |b: u8| match b {
        b'A'..=b'Z' => Some(0),
        b'a'..=b'z' => Some(1),
        b'0'..=b'9' => Some(2),
        b'-' | b'_' => Some(3),
        _ => None,
    };
    let kinds = hash.map(kind);
    let changes = kinds.windows(2).filter(|pair| pair[0] != pair[1]).count();
    before
        .last()
        .is_none_or(|b| matches!(b, b'-' | b'_' | b'~'))
        && kinds.iter().all(Option::is_some)
        && kinds.contains(&Some(0))
        && changes >= 4
}

/// True when any component of the path starts with a dot.
pub fn is_hidden(path: &str) -> bool {
    path.split('/')
        .any(|c| c.starts_with('.') && c != "." && c != "..")
}

/// True when the path looks like test code: a component named like a test directory, or a file
/// name such as `test_x.py`, `x_test.py`, `x.test.js` or `x.spec.ts` (ASCII case-insensitive).
///
/// The result is informational: test code is analysed like every other file, because a path is
/// trivially chosen by whoever writes the code.
pub fn is_test_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let mut parts = lower.rsplit('/');
    let name = parts.next().unwrap_or("");
    if parts.any(|dir| TEST_DIRS.contains(&dir)) {
        return true;
    }
    let stem = name.split('.').next().unwrap_or("");
    stem.starts_with("test_")
        || stem.ends_with("_test")
        || name.contains(".test.")
        || name.contains(".spec.")
}

/// Join a directory's repository-relative path and an entry name.
pub(crate) fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_owned()
    } else {
        let mut s = String::with_capacity(dir.len() + 1 + name.len());
        s.push_str(dir);
        s.push('/');
        s.push_str(name);
        s
    }
}

/// A directory entry's name as a string: exact when it is valid Unicode, lossy (with U+FFFD for
/// each invalid sequence) otherwise. The flag is true for a lossy name.
pub(crate) fn display_name(os: &OsStr) -> (String, bool) {
    match os.to_str() {
        Some(s) => (s.to_owned(), false),
        None => (os.to_string_lossy().into_owned(), true),
    }
}

/// One name of a directory listing, before and after conversion to a string.
pub(crate) trait ListedName {
    /// The name as the operating system returned it.
    fn os_name(&self) -> &OsString;
    /// The string name (lossy when the OS name is not valid Unicode).
    fn name(&self) -> &str;
    /// Replace the string name.
    fn set_name(&mut self, name: String);
    /// True when the string name is a lossy rendering.
    fn is_lossy(&self) -> bool;
}

/// Make the string names of one directory's entries unique.
///
/// Two names that are not valid Unicode can render to the same lossy string, and a lossy string
/// can equal a real sibling name. Exact names keep their spelling; every lossy name that
/// collides gets the first free `~N` mark (N = 2, 3, ...) before its extension, so the kind
/// decided from the extension does not change (`a?.py` becomes `a?~2.py`). Lossy names are
/// visited in OS-name order, so the result is deterministic. Because every directory's names
/// are unique, every repository-relative path built from them is unique too.
pub(crate) fn make_unique<T: ListedName>(entries: &mut [T]) {
    if !entries.iter().any(ListedName::is_lossy) {
        return;
    }
    let mut used: HashSet<String> = entries
        .iter()
        .filter(|e| !e.is_lossy())
        .map(|e| e.name().to_owned())
        .collect();
    let mut order: Vec<usize> = (0..entries.len())
        .filter(|&i| entries[i].is_lossy())
        .collect();
    order.sort_by(|&a, &b| entries[a].os_name().cmp(entries[b].os_name()));
    let mut next_suffix: HashMap<String, u64> = HashMap::new();
    for i in order {
        let base = entries[i].name().to_owned();
        if used.insert(base.clone()) {
            continue;
        }
        let counter = next_suffix.entry(base.clone()).or_insert(1);
        loop {
            *counter += 1;
            let candidate = with_mark(&base, *counter);
            if used.insert(candidate.clone()) {
                entries[i].set_name(candidate);
                break;
            }
        }
    }
}

/// `name` with `~n` inserted before its extension (a leading dot does not start one).
fn with_mark(name: &str, n: u64) -> String {
    let lead = name.len() - name.trim_start_matches('.').len();
    match name[lead..].rfind('.') {
        Some(i) => {
            let (stem, ext) = name.split_at(lead + i);
            format!("{stem}~{n}{ext}")
        }
        None => format!("{name}~{n}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct E {
        os: OsString,
        name: String,
        lossy: bool,
    }

    impl ListedName for E {
        fn os_name(&self) -> &OsString {
            &self.os
        }
        fn name(&self) -> &str {
            &self.name
        }
        fn set_name(&mut self, name: String) {
            self.name = name;
        }
        fn is_lossy(&self) -> bool {
            self.lossy
        }
    }

    fn e(os: &str, name: &str, lossy: bool) -> E {
        E {
            os: OsString::from(os),
            name: name.to_owned(),
            lossy,
        }
    }

    #[test]
    fn extension_and_hidden() {
        assert!(has_extension("a/setup.py"));
        assert!(!has_extension("bin/tool"));
        assert!(!has_extension(".bashrc"));
        assert!(has_extension(".eslintrc.js"));
        assert!(is_hidden(".github/workflows/ci.yml"));
        assert!(is_hidden("src/.env"));
        assert!(!is_hidden("src/app.py"));
        assert_eq!(file_name("a/b/c.txt"), "c.txt");
        assert_eq!(file_name("c.txt"), "c.txt");
        assert_eq!(join("", "a"), "a");
        assert_eq!(join("a/b", "c"), "a/b/c");
    }

    #[test]
    fn content_hashes_in_file_names() {
        for hashed in [
            "static/js/2.4f1c09be77a2d3516c08.js",
            "main.1f0c94ab.js",
            "main.1f0c94ab.chunk.js",
            "runtime~main.1f0c94ab.js",
            "vendor-3e5d07c1a2.mjs",
            "_nuxt/9c4e1b7d.js",
            "assets/index-DkV0J1z_.js",
            "assets/index-BqXwLmRt.js",
            "assets/index-B-4k_xQz.js",
            "a.8b1a9953c4611296a827abf8c47804d7.js",
        ] {
            assert!(has_content_hash(hashed), "{hashed}");
        }
        for plain in [
            "main.js",
            "1f0c94ab",
            ".1f0c94ab",
            "report.20240315.js",
            "2024-03-15-import.js",
            "feedface.js",
            "user-settings.js",
            "user-Settings.js",
            "icons-version2.js",
            "icons-Version2.js",
            "page-section2.js",
            "orders-HallPlan.js",
            "badge-iPhone12.js",
            "plan-a-b-test.js",
            "page-2.js",
            "sha256.js",
            "x1f0c94ab.js",
            "main.1F0C94AB3.js",
            "1f0c94ab/main.js",
            "caf\u{e9}-1f.js",
            "",
        ] {
            assert!(!has_content_hash(plain), "{plain}");
        }
    }

    #[test]
    fn test_paths() {
        assert!(is_test_path("tests/test_app.py"));
        assert!(is_test_path("pkg/__tests__/a.js"));
        assert!(is_test_path("app_test.py"));
        assert!(is_test_path("src/App.Spec.ts"));
        assert!(is_test_path("src/util.test.js"));
        assert!(is_test_path("Spec/x.rb"));
        assert!(!is_test_path("src/testing_utils.py"));
        assert!(!is_test_path("src/contest.py"));
        assert!(!is_test_path("tests"));
    }

    #[test]
    fn lossy_names_become_unique() {
        let mut v = vec![
            e("b", "a\u{FFFD}", true),
            e("a", "a\u{FFFD}", true),
            e("x", "a\u{FFFD}~2", false),
            e("c", "a\u{FFFD}", true),
            e("plain", "plain", false),
        ];
        make_unique(&mut v);
        let names: Vec<&str> = v.iter().map(|x| x.name.as_str()).collect();
        // OS order a < b < c: "a" keeps the plain lossy name, "b" skips the taken "~2".
        assert_eq!(
            names,
            [
                "a\u{FFFD}~3",
                "a\u{FFFD}",
                "a\u{FFFD}~2",
                "a\u{FFFD}~4",
                "plain"
            ]
        );
        let unique: HashSet<&str> = names.iter().copied().collect();
        assert_eq!(unique.len(), names.len());
    }

    #[test]
    fn lossy_name_colliding_with_exact_name_yields() {
        let mut v = vec![e("q", "dup", false), e("r", "dup", true)];
        make_unique(&mut v);
        assert_eq!(v[0].name, "dup");
        assert_eq!(v[1].name, "dup~2");
    }

    #[test]
    fn marks_go_before_the_extension() {
        let mut v = vec![
            e("1", "a\u{FFFD}.py", true),
            e("2", "a\u{FFFD}.py", true),
            e("3", ".h\u{FFFD}", true),
            e("4", ".h\u{FFFD}", true),
            e("5", "x.tar.gz", true),
            e("6", "x.tar.gz", true),
        ];
        make_unique(&mut v);
        let names: Vec<&str> = v.iter().map(|x| x.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "a\u{FFFD}.py",
                "a\u{FFFD}~2.py",
                ".h\u{FFFD}",
                ".h\u{FFFD}~2",
                "x.tar.gz",
                "x.tar~2.gz"
            ]
        );
        assert_eq!(with_mark("..", 2), "..~2");
        assert_eq!(with_mark("", 3), "~3");
    }

    #[test]
    fn display_name_flags_lossy() {
        let (s, lossy) = display_name(OsStr::new("ok.py"));
        assert_eq!(s, "ok.py");
        assert!(!lossy);
    }
}
