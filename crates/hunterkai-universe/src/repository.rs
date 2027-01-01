//! Checking the repository of an untrusted tree before Git runs in it.
//!
//! A diff scan asks Git about commits, so Git runs with the scanned repository as its own
//! ([`crate::changes`]). The scrubbed runner ([`crate::git`]) keeps Git from starting a program the
//! repository names. But Git also reads the files a repository names, and they may lie anywhere: a
//! `.git` file names another directory, the configuration includes other files or moves the working
//! tree, the object store names further stores. Such a path makes Git read outside the tree and, when
//! it is one of Windows' network paths (`//host/share/file`), connect to another machine.
//!
//! So HunterKai first looks at the `.git` directory itself, and starts Git only when nothing in it
//! leads out of it ([`check`]):
//!
//! * the `.git` entry of the scanned directory, or of the nearest directory above it that has one, is
//!   a directory;
//! * it holds no symbolic link, or junction on Windows, but in `hooks`: HunterKai's Git reads no
//!   hook;
//! * it holds the `HEAD`, `objects` and `refs` by which Git knows a repository. Git would look for
//!   another one otherwise;
//! * it names no common directory (`commondir`), as a linked worktree does, and no further object
//!   store (`objects/info/alternates`);
//! * its `config`, and its `config.worktree`, can be read by Git's own grammar and hold no include
//!   (`include`, `includeIf`), no `core.worktree`, no other place for the refs and no extension of
//!   the repository format that HunterKai does not know;
//! * its list of ref tables names none outside its own directory.
//!
//! Anything else makes the base unavailable, with the reason. A trusted scan does not check, so a
//! linked worktree, a submodule or a clone that borrows objects can be scanned there.
//!
//! The check lists the directory and reads at most four small files in it, each only as a regular
//! file and within a size cap. It assumes, as the walk does, that the tree does not change while it
//! is scanned.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::{names, reader};

/// Largest configuration file, or list of ref tables, that is read.
const MAX_FILE_BYTES: u64 = 1024 * 1024;

/// Most entries of a `.git` directory that are looked at.
const MAX_ENTRIES: u64 = 1_000_000;

/// The bytes of `HEAD` Git looks at to know a repository.
const HEAD_BYTES: usize = 255;

/// Extensions of the repository format that name no place, in lowercase. The two others Git has are
/// `partialClone` and `refStorage`.
const EXTENSIONS: &[&str] = &[
    "compatobjectformat",
    "noop",
    "noop-v1",
    "objectformat",
    "preciousobjects",
    "relativeworktrees",
    "submodulepathconfig",
    "worktreeconfig",
];

/// A repository that Git may run in.
#[derive(Debug)]
pub(crate) struct Repository {
    /// The directory that holds its `.git`: the scanned one, or the nearest above it.
    pub(crate) top: PathBuf,
    /// True for a partial clone: Git fetches the objects it lacks unless it is told not to.
    pub(crate) partial: bool,
}

/// Find the repository of the tree at `root` (canonical) and check it. Fails with the reason when
/// there is none, or when Git must not run in it.
pub(crate) fn check(root: &Path) -> Result<Repository, String> {
    let top = root
        .ancestors()
        .find(|dir| exists(&dir.join(names::GIT_ENTRY)))
        .ok_or("the scanned directory is not inside a Git working tree")?;
    match inspect(&top.join(names::GIT_ENTRY)) {
        Ok(partial) => Ok(Repository {
            top: top.to_path_buf(),
            partial,
        }),
        Err(problem) => Err(format!(
            "Git was not started in this repository, because its .git{problem}; a trusted scan \
             does not check this"
        )),
    }
}

/// Whether the repository at `git_dir` is a partial clone, or why Git must not run in it.
fn inspect(git_dir: &Path) -> Result<bool, String> {
    let refuse = |problem: &str| Err(format!(" directory {problem}"));
    match fs::symlink_metadata(git_dir) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return Err(" is a file or a link, so its history lies elsewhere".into()),
        Err(_) => return Err(" cannot be read".into()),
    }
    // First, so that no path below goes through a link.
    match link_problem(git_dir) {
        Ok(None) => {}
        Ok(Some(problem)) => return refuse(problem),
        Err(_) => return refuse("cannot be read completely"),
    }
    if exists(&git_dir.join("commondir")) {
        return refuse("shares the history of another repository");
    }
    // Looking up `.` in a directory takes the permission Git's own test asks for.
    let is_directory =
        |name: &str| fs::symlink_metadata(git_dir.join(name).join(".")).is_ok_and(|m| m.is_dir());
    if !is_directory("objects") || !is_directory("refs") || !is_head(&git_dir.join("HEAD")) {
        return refuse("is not a complete repository");
    }
    if exists(&git_dir.join("objects").join("info").join("alternates")) {
        return refuse("borrows objects from another place");
    }
    let mut partial = false;
    for name in ["config", "config.worktree"] {
        let path = git_dir.join(name);
        if exists(&path) {
            partial |= reader::read_capped(&path, MAX_FILE_BYTES)
                .map_err(|_| "cannot be read")
                .and_then(|text| read_configuration(&text))
                .map_err(|problem| format!("/{name} {problem}"))?;
        }
    }
    let tables = git_dir.join("reftable").join("tables.list");
    if exists(&tables)
        && !reader::read_capped(&tables, MAX_FILE_BYTES)
            .is_ok_and(|names| !names.iter().any(|b| b"/\\".contains(b)))
    {
        return refuse("names refs outside it");
    }
    Ok(partial)
}

/// True unless the system says that nothing is at `path`.
fn exists(path: &Path) -> bool {
    !matches!(fs::symlink_metadata(path), Err(e) if e.kind() == io::ErrorKind::NotFound)
}

/// True when the file starts as Git expects of a repository's `HEAD`: with a ref's name or a
/// commit's id.
fn is_head(path: &Path) -> bool {
    let Ok(head) = reader::read_prefix(path, HEAD_BYTES) else {
        return false;
    };
    match head.strip_prefix(b"ref:") {
        Some(name) => name
            .iter()
            .position(|&b| !is_space(b))
            .is_some_and(|start| name[start..].starts_with(b"refs/")),
        None => head
            .get(..40)
            .is_some_and(|id| id.iter().all(u8::is_ascii_hexdigit)),
    }
}

/// Look at every entry of `git_dir` for a link. The directories on the way down stay open, so the
/// memory it takes does not grow with the directory.
fn link_problem(git_dir: &Path) -> io::Result<Option<&'static str>> {
    let mut open = vec![fs::read_dir(git_dir)?];
    let mut entries = 0u64;
    while let Some(directory) = open.last_mut() {
        let Some(entry) = directory.next().transpose()? else {
            open.pop();
            continue;
        };
        entries += 1;
        if entries > MAX_ENTRIES {
            return Ok(Some("holds more files than HunterKai checks"));
        }
        if open.len() == 1 && entry.file_name() == "hooks" {
            continue;
        }
        let kind = entry.file_type()?;
        if kind.is_symlink() {
            return Ok(Some("holds a symbolic link"));
        }
        if kind.is_dir() {
            open.push(fs::read_dir(entry.path())?);
        }
    }
    Ok(None)
}

/// Whether a configuration file is a partial clone's, or what in it leads out of the repository.
fn read_configuration(text: &[u8]) -> Result<bool, &'static str> {
    let mut partial = false;
    let mut problem = None;
    each_variable(text, |section, key, value| match (section, key) {
        _ if section.starts_with("include") => problem = Some("includes another file"),
        ("core", "worktree") => problem = Some("sets core.worktree"),
        ("extensions", "partialclone") | ("remote", "promisor" | "partialclonefilter") => {
            partial = true;
        }
        ("extensions", "refstorage") => {
            if !matches!(value, b"files" | b"reftable") {
                problem = Some("keeps refs in another place");
            }
        }
        ("extensions", _) if !EXTENSIONS.contains(&key) => {
            problem = Some("uses an extension that HunterKai does not know");
        }
        _ => {}
    })
    .ok_or("is not valid Git configuration")?;
    problem.map_or(Ok(partial), Err)
}

/// Call `each` with the section, the key and the value of every variable of a configuration file,
/// in order, by the grammar of Git's own reader; `None` where that stops with an error. The section
/// is its name up to the first dot, without the quoted part: `[remote.x]` and `[remote "x"]` are the
/// same to Git. It and the key are in lowercase. A key without a value has an empty one. An include
/// is one more variable: it is not followed.
fn each_variable(text: &[u8], mut each: impl FnMut(&str, &str, &[u8])) -> Option<()> {
    let mut text = ConfigText {
        rest: text.strip_prefix(b"\xef\xbb\xbf").unwrap_or(text),
        ended: false,
    };
    let mut section = String::new();
    loop {
        match text.next() {
            b'\n' if text.ended => return Some(()),
            c if is_space(c) => {}
            b'#' | b';' => while text.next() != b'\n' {},
            b'[' => section = text.section()?,
            first if first.is_ascii_alphabetic() => {
                let (key, value) = text.variable(first)?;
                each(section.split('.').next().unwrap_or(""), &key, &value);
            }
            _ => return None,
        }
    }
}

/// White space to Git: no vertical tab and no form feed.
fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r')
}

/// The text of a configuration file, read one character at a time as Git does.
struct ConfigText<'a> {
    rest: &'a [u8],
    /// The end was read.
    ended: bool,
}

impl ConfigText<'_> {
    /// The next character. CRLF is one line end, and so is the end of the file, again and again.
    fn next(&mut self) -> u8 {
        let (c, rest) = match self.rest {
            [] => {
                self.ended = true;
                return b'\n';
            }
            [b'\r', b'\n', rest @ ..] => (b'\n', rest),
            [c, rest @ ..] => (*c, rest),
        };
        self.rest = rest;
        c
    }

    /// The name in a section header whose `[` was read, up to and with its `]`.
    fn section(&mut self) -> Option<String> {
        let mut name = String::new();
        loop {
            match self.next() {
                b']' => return (!name.is_empty()).then_some(name),
                c if is_space(c) => return self.subsection(c).then_some(name),
                c if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.') => {
                    name.push(char::from(c.to_ascii_lowercase()));
                }
                _ => return None,
            }
        }
    }

    /// Read ` "subsection"]`, whose first white space is `c`. False when it is something else.
    fn subsection(&mut self, mut c: u8) -> bool {
        while is_space(c) {
            if c == b'\n' {
                return false;
            }
            c = self.next();
        }
        if c != b'"' {
            return false;
        }
        loop {
            match self.next() {
                b'\n' => return false,
                b'"' => return self.next() == b']',
                b'\\' if self.next() == b'\n' => return false,
                _ => {}
            }
        }
    }

    /// The key that starts with `first`, and its value.
    fn variable(&mut self, first: u8) -> Option<(String, Vec<u8>)> {
        let mut key = String::from(char::from(first.to_ascii_lowercase()));
        let mut c = self.next();
        while c.is_ascii_alphanumeric() || c == b'-' {
            key.push(char::from(c.to_ascii_lowercase()));
            c = self.next();
        }
        while matches!(c, b' ' | b'\t') {
            c = self.next();
        }
        match c {
            b'\n' => Some((key, Vec::new())),
            b'=' => Some((key, self.value()?)),
            _ => None,
        }
    }

    /// The value after a `=`, to the end of its last line.
    fn value(&mut self) -> Option<Vec<u8>> {
        let mut value = Vec::new();
        // The length without the white space at the end.
        let mut trimmed = 0;
        let mut quoted = false;
        loop {
            match self.next() {
                b'\n' if quoted => return None,
                b'\n' => break,
                c if is_space(c) && !quoted => {
                    if !value.is_empty() {
                        value.push(c);
                    }
                    continue;
                }
                b'#' | b';' if !quoted => {
                    while self.next() != b'\n' {}
                    break;
                }
                b'"' => quoted = !quoted,
                b'\\' => match self.next() {
                    // The value goes on on the next line.
                    b'\n' => {}
                    b't' => value.push(b'\t'),
                    b'b' => value.push(b'\x08'),
                    b'n' => value.push(b'\n'),
                    c @ (b'\\' | b'"') => value.push(c),
                    _ => return None,
                },
                c => value.push(c),
            }
            trimmed = value.len();
        }
        value.truncate(trimmed);
        Some(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    /// The variables of a configuration text: section, key and value.
    type Variables = Vec<(String, String, Vec<u8>)>;

    /// A value with a space for every tab and carriage return, as an older Git reads them.
    fn spaced(value: &[u8]) -> Vec<u8> {
        let plain = |&c: &u8| if matches!(c, b'\t' | b'\r') { b' ' } else { c };
        value.iter().map(plain).collect()
    }

    fn hunterkai_reads(text: &[u8]) -> Option<Variables> {
        let mut found = Vec::new();
        each_variable(text, |section, key, value| {
            found.push((section.to_string(), key.to_string(), spaced(value)));
        })?;
        Some(found)
    }

    /// What `git config` reads, or `None` when it refuses the text.
    fn git_reads(dir: &Path, text: &[u8]) -> Option<Variables> {
        let file = dir.join("config");
        fs::write(&file, text).unwrap();
        let out = Command::new("git")
            .args(["config", "--null", "--list", "--file"])
            .arg(&file)
            .output()
            .unwrap();
        out.status.success().then(|| {
            let records = out.stdout.split(|&b| b == 0).filter(|r| !r.is_empty());
            records
                .map(|record| {
                    let end = record.iter().position(|&b| b == b'\n');
                    let name = String::from_utf8_lossy(&record[..end.unwrap_or(record.len())]);
                    let value = end.map_or(&b""[..], |end| &record[end + 1..]);
                    let first = name.split('.').next().unwrap_or_default();
                    let last = name.rsplit('.').next().unwrap_or_default();
                    (first.to_string(), last.to_string(), spaced(value))
                })
                .collect()
        })
    }

    /// Every text gives what Git's own reader gives, so a repository cannot write a variable that
    /// Git sees and HunterKai does not.
    #[test]
    fn configuration_is_read_as_git_reads_it() {
        let dir = tempfile::tempdir().unwrap();
        for text in [
            &b""[..],
            b"[core]\n\tbare = false\n",
            b"[core]bare=false\n[core]worktree=/x",
            b"[a][core] worktree = /x\n",
            b"[a \"]\"][core] worktree = /x\n",
            b"[a \"q\\\"]\"][Core]\r\n\tWorkTree\t=\t\"/x\"\r\n",
            b"\xef\xbb\xbf[Include]\n  path = //host/share\n",
            b"[includeIf \"gitdir:**\"]\n path=/x\n",
            b"[include.x]\n path=/x\n",
            b"[remote.x]\n promisor\n[remote.x \"y\"]\n promisor = true\n",
            b"[ \"x\"]\n path = /x\n",
            b"[core]\n\tpager = less \\\n[include]\n path = /x\n",
            b"[core]\n\tpager = less \\\n\n[include]\n path = /x\n",
            b"[core]\n\tpager = less \\\\\n[include]\n path = /x\n",
            b"[core]\n\tpager = less # \\\n[include]\n path = /x\n",
            b"[core]\n\tpager = \"less # \\\n[include]\"\n path = /x\n",
            b"[core]\n\tpager = \"a;b\" c ; d\n\teditor = a  b  \n\tx = \"  \"  \n",
            b"[core]\n\tpager = a\\tb\\n\\\"c\\\"\n",
            b"; [include]\n# path = /x\n[alias]\n\twt = worktree\n\tw = \"!git worktree\"\n",
            b"[branch \"worktree\"]\n\tmerge = refs/heads/include\n",
            b"[core]\n\tbare\n\tfilemode ; no value sign\n",
            b"[core]\n\tbare \n",
            b"[core]\n\tbare\r\n\tx = 1\r\n",
            b"[core]\n\tx = a\rb\n",
            b"[core] # c\n x = 1 ; [include]\n",
            b"  \t[core]\tx=1\n\n\n",
            // Texts Git refuses.
            b"[]\nx = 1\n",
            b"[core\n",
            b"[core\n]\nx = 1\n",
            b"[ include]\npath = /x\n",
            b"[include ]\npath = /x\n",
            b"[include\n\"x\"]\npath = /x\n",
            b"[core]\n\tx = \"a\nb\"\n",
            b"[core]\n\tx = a\\q\n",
            b"[core]\n\tx y = 1\n",
            b"[core]\n\tx_y = 1\n",
            b"[core]\n\t1x = 1\n",
            b"[core]\n\tx\r= 1\n",
            b"[core]\x0cx = 1\n",
            b"[co\0re]\nx = 1\n",
            b"\xef\xbb[core]\nx = 1\n",
            b"\xfe\xff\0[\0c\0]\n",
        ] {
            let shown = String::from_utf8_lossy(text);
            assert_eq!(
                hunterkai_reads(text),
                git_reads(dir.path(), text),
                "{shown:?}"
            );
        }
    }

    #[test]
    fn only_a_configuration_that_stays_inside_passes() {
        for (text, expected) in [
            ("[remote \"o\"]\n\turl = https://x/y\n", Ok(false)),
            (
                "[extensions]\n\tworktreeConfig = true\n\trefStorage = reftable\n",
                Ok(false),
            ),
            // An empty section includes nothing.
            (
                "[includeIf \"gitdir:/x\"]\n[alias]\n\twt = worktree\n",
                Ok(false),
            ),
            ("[extensions]\npartialClone = o\n", Ok(true)),
            ("[remote \"o\"]\npromisor = true\n", Ok(true)),
            ("[remote.o]\npromisor = true\n", Ok(true)),
            ("[remote \"o\"]\npartialCloneFilter = blob:none\n", Ok(true)),
            (
                "[include]\n\tpath = x\n[a]\nb = c\n",
                Err("includes another file"),
            ),
            (
                "[INCLUDEIF \"onbranch:x\"] path = x",
                Err("includes another file"),
            ),
            ("[a][core]workTree=//host/share", Err("sets core.worktree")),
            (
                "[extensions]\nrefstorage = files:///x\n",
                Err("keeps refs in another place"),
            ),
            (
                "[extensions]\nobjectPlace = x\n",
                Err("uses an extension that HunterKai does not know"),
            ),
            (
                "[core]\nworktree = x\n[core\n",
                Err("is not valid Git configuration"),
            ),
        ] {
            assert_eq!(read_configuration(text.as_bytes()), expected, "{text:?}");
        }
    }

    #[test]
    fn heads_name_a_ref_or_a_commit() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("HEAD");
        assert!(!is_head(&file));
        let id = "0123456789abcdef0123456789abcdef01234567";
        for (text, ok) in [
            ("ref: refs/heads/main\n", true),
            ("ref:\t refs/heads/main", true),
            (id, true),
            ("", false),
            ("ref:", false),
            ("ref: \n", false),
            ("ref: \x0crefs/heads/main\n", false),
            ("ref: main\n", false),
            ("refs/heads/main\n", false),
            (&id[1..], false),
        ] {
            fs::write(&file, text).unwrap();
            assert_eq!(is_head(&file), ok, "{text:?}");
        }
    }
}
