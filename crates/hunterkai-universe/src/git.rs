//! Running Git on an untrusted repository without letting the repository run anything.
//!
//! Two parts of the universe run Git: a diff scan reads the history of a base revision
//! ([`crate::changes`]), and the universe asks Git which directories hold repository files
//! ([`crate::listing`]). The scanned repository is untrusted, and Git reads configuration from
//! the repository itself (`.git/config`, files it includes, `.gitattributes`), some of which
//! names programs Git runs: an fsmonitor hook, hooks, diff drivers and textconv filters, clean
//! and smudge filters, an external diff, credential helpers, a pager, and the transports of a
//! lazy fetch. HunterKai never lets one of them start:
//!
//! * **A checked repository.** Git also reads files the repository names, wherever they lie. In an
//!   untrusted scan it runs only in a repository that names none ([`crate::repository`]).
//! * **Only reads.** For a change set it runs `rev-parse`, `merge-base`, `ls-tree` and
//!   `cat-file --batch`, which read refs and objects; none of them reads the working tree or the
//!   index, and the working tree is compared with the base by HunterKai itself, never by Git.
//!   For the universe it runs `ls-files --cached`, which reads only a copy of the index, in a
//!   repository of HunterKai's own that is also its working directory (see [`crate::listing`]):
//!   Git then reads none of the scanned repository's configuration and no path of its working
//!   tree. Filters, textconv, diff drivers, external diffs and the fsmonitor are never involved,
//!   and no hook runs.
//! * **A scrubbed environment.** Git starts with an empty environment plus a fixed set of
//!   variables: `PATH` is Git's own directory; there is no `HOME`, `GIT_CONFIG_NOSYSTEM` is set
//!   and `GIT_CONFIG_GLOBAL` names the null device, so neither the system's nor the user's
//!   configuration is read; prompts, lazy fetches, replacement objects and optional lock files
//!   are off; messages are in the C locale. No `GIT_*` variable of the caller reaches Git.
//! * **Command-line configuration**, which takes precedence over the repository's own, turns off
//!   the fsmonitor, hooks, credential helpers, the askpass program, every transport protocol,
//!   automatic maintenance, submodule recursion, implicitly found bare repositories, and the
//!   multi-pack index, which can name packs outside the repository.
//! * **A fixed argument list.** The only text from the user is the base revision, which is
//!   checked first ([`crate::changes::check_revision`]: it cannot start with `-` and holds no
//!   whitespace or control characters); every other argument is an object id Git printed or a
//!   path HunterKai made from the canonical scan root.
//! * **Bounds.** Every command has a deadline and an output cap; a Git that is missing, refuses
//!   the repository (an unsafe owner, say), times out or prints too much makes the base
//!   unavailable, or the universe fall back to its own walk. Git is never asked to fetch: a base
//!   that is not in the local history is unavailable.
//!
//! Git is located by absolute path: the one the caller names, or the first `git` on the search
//! path of this process whose directory is absolute. Either must lie outside the repository around
//! the scanned tree, and outside every folder whose programs a dependency chooses: a `node_modules`
//! folder, which `npm run` and `npx` put first on the search path, and the program folder of a Python
//! virtual environment, which its activation puts there. Yarn 2 and later puts such programs in a
//! folder for temporary files, which only a variable of the caller's environment names. The command
//! line leaves that folder out and starts this process with the search path of the system; a process
//! that a Yarn script starts by itself does not recognise it.

use std::ffi::{OsStr, OsString};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use crate::names::GIT_ENTRY;

/// The file name of the Git program.
#[cfg(windows)]
const PROGRAM: &str = "git.exe";
#[cfg(not(windows))]
const PROGRAM: &str = "git";

/// The null device, for `GIT_CONFIG_GLOBAL`.
#[cfg(windows)]
pub(crate) const NULL_DEVICE: &str = "NUL";
#[cfg(not(windows))]
pub(crate) const NULL_DEVICE: &str = "/dev/null";

/// Environment variables Git gets besides `PATH` (and, on Windows, the system directories).
const ENVIRONMENT: &[(&str, &str)] = &[
    ("GIT_CONFIG_NOSYSTEM", "1"),
    ("GIT_CONFIG_GLOBAL", NULL_DEVICE),
    ("GIT_TERMINAL_PROMPT", "0"),
    ("GIT_NO_LAZY_FETCH", "1"),
    ("GIT_NO_REPLACE_OBJECTS", "1"),
    ("GIT_OPTIONAL_LOCKS", "0"),
    ("GIT_ATTR_NOSYSTEM", "1"),
    ("GIT_PROTOCOL_FROM_USER", "0"),
    ("GIT_ADVICE", "0"),
    ("LC_ALL", "C"),
    ("LANG", "C"),
];

/// Configuration given on Git's command line, ahead of the repository's own.
pub(crate) const OVERRIDES: &[&str] = &[
    "core.fsmonitor=false",
    "core.hooksPath=/dev/null",
    "core.askPass=",
    "credential.helper=",
    "protocol.allow=never",
    "protocol.file.allow=never",
    "protocol.git.allow=never",
    "protocol.ssh.allow=never",
    "protocol.http.allow=never",
    "protocol.https.allow=never",
    "protocol.ext.allow=never",
    "gc.auto=0",
    "maintenance.auto=false",
    "submodule.recurse=false",
    "safe.bareRepository=explicit",
    "core.multiPackIndex=false",
];

/// How often a running Git is checked for its exit and its deadline.
const POLL: Duration = Duration::from_millis(3);

/// Bytes of Git's error output kept for a message.
const MAX_STDERR: usize = 4096;

/// Longest header line of `cat-file --batch`.
const MAX_HEADER: usize = 512;

/// Why a Git command did not give an answer.
#[derive(Debug)]
pub(crate) enum GitFailure {
    /// Git could not be started.
    Start(io::Error),
    /// Git ended with a failure status; `message` is the first line of its error output.
    Exit { message: String },
    /// Git did not finish before the deadline and was stopped.
    TimedOut,
    /// Git printed more than the cap and was stopped.
    TooMuchOutput,
    /// Git's output could not be read, or did not have the expected shape.
    Output(String),
}

impl GitFailure {
    /// One line for a reason text (engine-written; Git's own message is cut and cleaned).
    pub(crate) fn describe(&self) -> String {
        match self {
            GitFailure::Start(e) => format!("git could not be started: {e}"),
            GitFailure::Exit { message } if message.is_empty() => "git failed".to_string(),
            GitFailure::Exit { message } => format!("git said: {message}"),
            GitFailure::TimedOut => "git did not finish in time and was stopped".to_string(),
            GitFailure::TooMuchOutput => {
                "git printed more than HunterKai reads and was stopped".to_string()
            }
            GitFailure::Output(what) => format!("git's output could not be read: {what}"),
        }
    }
}

/// The first line of Git's error output, without control characters, at most 200 characters.
fn first_line(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let line = text.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    line.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(200)
        .collect::<String>()
        .trim()
        .to_string()
}

/// The path without the `\\?\` prefix of Windows' canonical paths, which not every program
/// accepts as its working directory or its own location.
pub(crate) fn plain(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        let mut components = path.components();
        if let Some(Component::Prefix(prefix)) = components.next() {
            let mut out = match prefix.kind() {
                Prefix::VerbatimDisk(letter) => PathBuf::from(format!("{}:\\", char::from(letter))),
                Prefix::VerbatimUNC(server, share) => {
                    let mut p = std::ffi::OsString::from(r"\\");
                    p.push(server);
                    p.push(r"\");
                    p.push(share);
                    p.push(r"\");
                    PathBuf::from(p)
                }
                _ => return path.to_path_buf(),
            };
            for c in components {
                if !matches!(c, Component::RootDir) {
                    out.push(c);
                }
            }
            return out;
        }
    }
    path.to_path_buf()
}

/// True when the file name is Git's program name (case-insensitive on Windows).
fn is_git_name(name: &OsStr) -> bool {
    let name = name.to_string_lossy();
    if cfg!(windows) {
        name.eq_ignore_ascii_case(PROGRAM)
    } else {
        name == PROGRAM
    }
}

/// True when `path` is `folder` or lies in it; both are canonical. The file systems of Windows and
/// macOS ignore case by default, so the comparison does too there.
fn is_inside(path: &Path, folder: &Path) -> bool {
    if !cfg!(any(windows, target_os = "macos")) {
        return path.starts_with(folder);
    }
    let mut parts = path.components();
    folder.components().all(|wanted| {
        parts.next().is_some_and(|part| {
            part.as_os_str().to_string_lossy().to_lowercase()
                == wanted.as_os_str().to_string_lossy().to_lowercase()
        })
    })
}

/// The nearest folder at or above `root` that holds `.git` (a folder or a file), else `root`.
fn repository_around(root: &Path) -> &Path {
    root.ancestors()
        .find(|at| at.join(GIT_ENTRY).symlink_metadata().is_ok())
        .unwrap_or(root)
}

/// True when `folder` holds the programs of a Python virtual environment, whose `pyvenv.cfg` lies
/// beside it.
fn is_python_environment(folder: &Path) -> bool {
    folder
        .parent()
        .is_some_and(|at| at.join("pyvenv.cfg").exists())
}

/// Why the project scanned at `root` (canonical) controls what lies at `path`, if it does: the path,
/// or the real place of a folder it leads through, is in the repository around `root` or in a
/// `node_modules` folder, or its own folder is the program folder of a Python virtual environment.
fn controlled_by_project(path: &Path, root: &Path) -> Option<&'static str> {
    let repository = repository_around(root);
    for at in path.ancestors() {
        let real = std::fs::canonicalize(at);
        for place in std::iter::once(at).chain(real.as_deref().ok()) {
            if is_inside(place, root) {
                return Some("inside the scanned tree");
            }
            if is_inside(place, repository) {
                return Some("in the repository around the scanned tree");
            }
            if place
                .components()
                .any(|part| part.as_os_str().eq_ignore_ascii_case("node_modules"))
            {
                return Some("in a node_modules folder");
            }
        }
    }
    let folder = path.parent();
    let real_folder = folder.and_then(|at| std::fs::canonicalize(at).ok());
    let real = std::fs::canonicalize(path).ok();
    [
        folder,
        real_folder.as_deref(),
        real.as_deref().and_then(Path::parent),
    ]
    .into_iter()
    .flatten()
    .any(is_python_environment)
    .then_some("in a Python virtual environment")
}

/// Check a Git program: an absolute path to a file named `git` (`git.exe` on Windows) that the
/// project scanned at `root` does not control. Returns its canonical path.
fn check_program(path: &Path, root: &Path) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err("the Git program must be given as an absolute path".to_string());
    }
    if !path.file_name().is_some_and(is_git_name) {
        return Err(format!("the Git program must be a file named {PROGRAM}"));
    }
    let canonical =
        std::fs::canonicalize(path).map_err(|e| format!("the Git program cannot be found: {e}"))?;
    let meta = std::fs::metadata(&canonical)
        .map_err(|e| format!("the Git program cannot be found: {e}"))?;
    if !meta.is_file() {
        return Err("the Git program is not a file".to_string());
    }
    if let Some(place) = controlled_by_project(path, root) {
        return Err(format!("the Git program lies {place}, so it is not run"));
    }
    Ok(canonical)
}

/// Locate Git: `explicit` when given, otherwise the first Git on this process's search path
/// (absolute directories only). `root` is the canonical scan root; a Git its project controls is
/// refused.
pub(crate) fn locate(explicit: Option<&Path>, root: &Path) -> Result<PathBuf, String> {
    if let Some(path) = explicit {
        return check_program(path, root);
    }
    let Some(search) = std::env::var_os("PATH") else {
        return Err("git was not found: this process has no search path".to_string());
    };
    for dir in std::env::split_paths(&search) {
        if !dir.is_absolute() {
            continue;
        }
        if let Ok(found) = check_program(&dir.join(PROGRAM), root) {
            return Ok(found);
        }
    }
    Err("git was not found on the search path".to_string())
}

/// Read a pipe on a thread: up to `cap` bytes are kept; past that `overflow` is set and the
/// rest is read and dropped, so Git never blocks on a full pipe.
fn drain<R: Read + Send + 'static>(
    pipe: Option<R>,
    cap: usize,
    overflow: Option<Arc<AtomicBool>>,
) -> Receiver<io::Result<Vec<u8>>> {
    let (tx, rx) = mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name("git-output".into())
        .spawn(move || {
            let Some(mut pipe) = pipe else {
                let _ = tx.send(Ok(Vec::new()));
                return;
            };
            let mut kept = Vec::new();
            let mut chunk = vec![0u8; 64 * 1024];
            let result = loop {
                match pipe.read(&mut chunk) {
                    Ok(0) => break Ok(()),
                    Ok(n) => {
                        let room = cap.saturating_sub(kept.len());
                        let take = n.min(room);
                        kept.extend_from_slice(chunk.get(..take).unwrap_or(&[]));
                        if n > room
                            && let Some(flag) = &overflow
                        {
                            flag.store(true, Ordering::SeqCst);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => break Err(e),
                }
            };
            let _ = tx.send(result.map(|()| kept));
        });
    if spawned.is_err() {
        let (tx, rx) = mpsc::channel();
        let _ = tx.send(Err(io::Error::other("no thread to read git's output")));
        return rx;
    }
    rx
}

/// Git, run in one repository with a deadline shared by every command.
pub(crate) struct Git {
    program: PathBuf,
    dir: PathBuf,
    deadline: Instant,
    /// Variables set on top of [`ENVIRONMENT`], each a fixed name with a value HunterKai made.
    env: Vec<(&'static str, OsString)>,
    /// Settings given after [`OVERRIDES`].
    config: Vec<String>,
    /// Git's own options, given before the settings.
    options: Vec<&'static str>,
}

impl Git {
    /// Git at `program` (checked by [`locate`]), run in `dir`, until `deadline`.
    pub(crate) fn new(program: &Path, dir: &Path, deadline: Instant) -> Git {
        Git {
            program: plain(program),
            dir: plain(dir),
            deadline,
            env: Vec::new(),
            config: Vec::new(),
            options: Vec::new(),
        }
    }

    /// The same Git with one more environment variable (a path HunterKai made, say).
    pub(crate) fn with_env(mut self, key: &'static str, value: impl Into<OsString>) -> Git {
        self.env.push((key, value.into()));
        self
    }

    /// The same Git with one more command-line setting, given after [`OVERRIDES`].
    pub(crate) fn with_config(mut self, setting: impl Into<String>) -> Git {
        self.config.push(setting.into());
        self
    }

    /// The same Git with one more option of its own. A Git that does not know the option ends with
    /// an error and does nothing else.
    pub(crate) fn with_option(mut self, option: &'static str) -> Git {
        self.options.push(option);
        self
    }

    /// The command line of one Git command, with the scrubbed environment.
    pub(crate) fn command<S: AsRef<OsStr>>(&self, args: &[S]) -> Command {
        let mut cmd = Command::new(&self.program);
        cmd.env_clear();
        if let Some(dir) = self.program.parent() {
            cmd.env("PATH", dir);
        }
        #[cfg(windows)]
        for key in ["SystemRoot", "SystemDrive", "windir"] {
            if let Some(value) = std::env::var_os(key) {
                cmd.env(key, value);
            }
        }
        for (key, value) in ENVIRONMENT {
            cmd.env(key, value);
        }
        for (key, value) in &self.env {
            cmd.env(key, value);
        }
        cmd.arg("--no-pager").args(&self.options);
        for setting in OVERRIDES
            .iter()
            .copied()
            .chain(self.config.iter().map(String::as_str))
        {
            cmd.arg("-c").arg(setting);
        }
        cmd.args(args);
        cmd.current_dir(&self.dir);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            /// `CREATE_NO_WINDOW`: no console window for Git.
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        cmd
    }

    fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    /// Wait for `child` until the deadline, stopping it when it overruns or overflows.
    fn wait(&self, child: &mut Child, overflow: &AtomicBool) -> Result<ExitStatus, GitFailure> {
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return Ok(status),
                Ok(None) => {}
                Err(e) => {
                    stop(child);
                    return Err(GitFailure::Output(e.to_string()));
                }
            }
            if overflow.load(Ordering::SeqCst) {
                stop(child);
                return Err(GitFailure::TooMuchOutput);
            }
            if Instant::now() >= self.deadline {
                stop(child);
                return Err(GitFailure::TimedOut);
            }
            std::thread::sleep(POLL);
        }
    }

    /// A pipe's result, waiting no later than the deadline.
    fn receive(&self, rx: &Receiver<io::Result<Vec<u8>>>) -> Result<Vec<u8>, GitFailure> {
        match rx.recv_timeout(self.remaining()) {
            Ok(Ok(bytes)) => Ok(bytes),
            Ok(Err(e)) => Err(GitFailure::Output(e.to_string())),
            Err(RecvTimeoutError::Timeout) => Err(GitFailure::TimedOut),
            Err(RecvTimeoutError::Disconnected) => {
                Err(GitFailure::Output("the output reader stopped".to_string()))
            }
        }
    }

    /// Run one command and return its standard output, at most `cap` bytes.
    pub(crate) fn run<S: AsRef<OsStr>>(
        &self,
        args: &[S],
        cap: usize,
    ) -> Result<Vec<u8>, GitFailure> {
        let mut child = self.command(args).spawn().map_err(GitFailure::Start)?;
        let overflow = Arc::new(AtomicBool::new(false));
        let out = drain(child.stdout.take(), cap, Some(overflow.clone()));
        let err = drain(child.stderr.take(), MAX_STDERR, None);
        let status = self.wait(&mut child, &overflow)?;
        let stdout = self.receive(&out)?;
        let stderr = self.receive(&err).unwrap_or_default();
        if overflow.load(Ordering::SeqCst) {
            return Err(GitFailure::TooMuchOutput);
        }
        if !status.success() {
            return Err(GitFailure::Exit {
                message: first_line(&stderr),
            });
        }
        Ok(stdout)
    }

    /// Read blobs with `cat-file --batch`, in order. `objects` holds each blob's id and the size
    /// the tree listing gave; `each` gets the index of each blob and its bytes (`None` when the
    /// object store does not have it). Objects not delivered when Git fails are not passed.
    pub(crate) fn read_blobs(
        &self,
        objects: &[(String, u64)],
        mut each: impl FnMut(usize, Option<Vec<u8>>),
    ) -> Result<(), GitFailure> {
        if objects.is_empty() {
            return Ok(());
        }
        let mut cmd = self.command(&["cat-file", "--batch"]);
        cmd.stdin(Stdio::piped());
        let mut child = cmd.spawn().map_err(GitFailure::Start)?;
        let mut input = Vec::with_capacity(objects.len() * 65);
        for (oid, _) in objects {
            input.extend_from_slice(oid.as_bytes());
            input.push(b'\n');
        }
        if let Some(mut stdin) = child.stdin.take() {
            let writer = std::thread::Builder::new()
                .name("git-input".into())
                .spawn(move || {
                    let _ = stdin.write_all(&input);
                });
            if writer.is_err() {
                stop(&mut child);
                return Err(GitFailure::Output("no thread to write git's input".into()));
            }
        }
        let err = drain(child.stderr.take(), MAX_STDERR, None);
        let Some(stdout) = child.stdout.take() else {
            stop(&mut child);
            return Err(GitFailure::Output("no output pipe".into()));
        };
        let expected: Vec<(String, u64)> = objects.to_vec();
        let (tx, rx) = mpsc::sync_channel::<Result<Option<Vec<u8>>, GitFailure>>(2);
        let reader = std::thread::Builder::new()
            .name("git-objects".into())
            .spawn(move || read_objects(stdout, &expected, &tx));
        if reader.is_err() {
            stop(&mut child);
            return Err(GitFailure::Output("no thread to read git's output".into()));
        }
        for index in 0..objects.len() {
            match rx.recv_timeout(self.remaining()) {
                Ok(Ok(blob)) => each(index, blob),
                Ok(Err(e)) => {
                    stop(&mut child);
                    return Err(e);
                }
                Err(RecvTimeoutError::Timeout) => {
                    stop(&mut child);
                    return Err(GitFailure::TimedOut);
                }
                Err(RecvTimeoutError::Disconnected) => {
                    stop(&mut child);
                    let stderr = self.receive(&err).unwrap_or_default();
                    return Err(GitFailure::Exit {
                        message: first_line(&stderr),
                    });
                }
            }
        }
        let status = self.wait(&mut child, &AtomicBool::new(false))?;
        if !status.success() {
            let stderr = self.receive(&err).unwrap_or_default();
            return Err(GitFailure::Exit {
                message: first_line(&stderr),
            });
        }
        Ok(())
    }
}

/// Stop a Git that overran (its exit status no longer matters).
fn stop(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// Read one `cat-file --batch` header line (without its newline).
fn read_header(r: &mut impl BufRead) -> Result<String, GitFailure> {
    let mut line = Vec::new();
    let read = r
        .by_ref()
        .take(MAX_HEADER as u64 + 1)
        .read_until(b'\n', &mut line)
        .map_err(|e| GitFailure::Output(e.to_string()))?;
    if read == 0 {
        return Err(GitFailure::Output("the object listing ended early".into()));
    }
    if line.pop() != Some(b'\n') {
        return Err(GitFailure::Output("an object header is too long".into()));
    }
    String::from_utf8(line).map_err(|_| GitFailure::Output("an object header is not text".into()))
}

/// Read exactly `n` bytes.
fn read_exact_vec(r: &mut impl Read, n: u64) -> Result<Vec<u8>, GitFailure> {
    let mut buf = Vec::with_capacity(usize::try_from(n.min(8 << 20)).unwrap_or(0));
    let got = r
        .take(n)
        .read_to_end(&mut buf)
        .map_err(|e| GitFailure::Output(e.to_string()))?;
    if got as u64 != n {
        return Err(GitFailure::Output("an object ended early".into()));
    }
    Ok(buf)
}

/// Parse the answers of `cat-file --batch` for `expected` objects, in order, and send each one.
fn read_objects(
    stdout: ChildStdout,
    expected: &[(String, u64)],
    tx: &mpsc::SyncSender<Result<Option<Vec<u8>>, GitFailure>>,
) {
    let mut r = BufReader::with_capacity(64 * 1024, stdout);
    for (oid, size) in expected {
        let answer = read_one(&mut r, oid, *size);
        let failed = answer.is_err();
        if tx.send(answer).is_err() || failed {
            return;
        }
    }
}

/// One answer of `cat-file --batch`: the blob, or `None` when it is missing or not a blob.
fn read_one(r: &mut impl BufRead, oid: &str, size: u64) -> Result<Option<Vec<u8>>, GitFailure> {
    let header = read_header(r)?;
    let mut parts = header.split(' ');
    if parts.next() != Some(oid) {
        return Err(GitFailure::Output("an answer names another object".into()));
    }
    match (parts.next(), parts.next(), parts.next()) {
        (Some("missing"), None, None) => Ok(None),
        (Some(kind), Some(length), None) => {
            let length: u64 = length
                .parse()
                .map_err(|_| GitFailure::Output("an object size is not a number".into()))?;
            if length != size {
                return Err(GitFailure::Output(
                    "an object's size differs from the tree listing".into(),
                ));
            }
            let bytes = read_exact_vec(r, length)?;
            let mut newline = [0u8; 1];
            r.read_exact(&mut newline)
                .map_err(|e| GitFailure::Output(e.to_string()))?;
            if newline != *b"\n" {
                return Err(GitFailure::Output(
                    "an object is not followed by a newline".into(),
                ));
            }
            Ok((kind == "blob").then_some(bytes))
        }
        _ => Err(GitFailure::Output(
            "an object header has an unknown form".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_lines_are_cut_and_cleaned() {
        assert_eq!(
            first_line(b"\n  \nfatal: bad\x1b[31m thing\nmore"),
            "fatal: bad [31m thing"
        );
        assert_eq!(first_line(b""), "");
        assert_eq!(first_line(&[b'x'; 500]).len(), 200);
    }

    #[test]
    fn batch_answers_parse() {
        let oid = "a".repeat(40);
        let text = format!("{oid} blob 3\nabc\n{oid} missing\n");
        let mut r = io::Cursor::new(text.into_bytes());
        assert_eq!(read_one(&mut r, &oid, 3).unwrap(), Some(b"abc".to_vec()));
        assert_eq!(read_one(&mut r, &oid, 3).unwrap(), None);
        assert!(read_one(&mut r, &oid, 3).is_err(), "the listing ended");
        for bad in [
            format!("{oid} blob 4\nabc\n"),
            format!("{oid} blob x\nabc\n"),
            format!("{} blob 3\nabc\n", "b".repeat(40)),
            format!("{oid} blob 3\nabcX"),
            format!("{oid} blob 3\nab"),
            format!("{oid} ambiguous\n"),
            format!("{oid} {}\n", "x".repeat(600)),
        ] {
            let mut r = io::Cursor::new(bad.clone().into_bytes());
            assert!(read_one(&mut r, &oid, 3).is_err(), "{bad:?}");
        }
        let tree = format!("{oid} tree 3\nabc\n");
        let mut r = io::Cursor::new(tree.into_bytes());
        assert_eq!(read_one(&mut r, &oid, 3).unwrap(), None);
    }

    #[test]
    fn a_program_inside_the_tree_or_with_another_name_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let planted = root.join(PROGRAM);
        std::fs::write(&planted, b"not a program").unwrap();
        let err = check_program(&planted, &root).unwrap_err();
        assert!(err.contains("inside the scanned tree"), "{err}");
        let other = root.join("other");
        std::fs::write(&other, b"x").unwrap();
        assert!(check_program(&other, &root).is_err());
        assert!(
            check_program(Path::new(PROGRAM), &root).is_err(),
            "a relative path"
        );
        assert!(check_program(&root.join("missing").join(PROGRAM), &root).is_err());
    }

    #[test]
    fn a_program_the_project_or_a_dependency_controls_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let program = |folder: &str| {
            let folder = base.join(folder);
            std::fs::create_dir_all(&folder).unwrap();
            std::fs::write(folder.join(PROGRAM), b"not a program").unwrap();
            folder.join(PROGRAM)
        };
        let root = base.join("shop").join("packages").join("api");
        std::fs::create_dir_all(&root).unwrap();
        let beside = program("shop/tools");
        let own = program("bin");
        // Without a repository around it, only the scanned tree itself is the project.
        assert!(check_program(&beside, &root).is_ok());

        std::fs::write(base.join("shop").join(".git"), b"gitdir: elsewhere").unwrap();
        let refused = |path: &Path, place: &str| {
            let why = check_program(path, &root).unwrap_err();
            assert!(why.contains(place), "{}: {why}", path.display());
        };
        refused(&beside, "in the repository around the scanned tree");
        refused(
            &program("shop/node_modules/.bin"),
            "in the repository around the scanned tree",
        );
        refused(&program("shop/packages/api/bin"), "inside the scanned tree");
        refused(
            &program("cache/_npx/ab12/node_modules/.bin"),
            "in a node_modules folder",
        );
        let environment = program("environments/api/bin");
        assert!(check_program(&environment, &root).is_ok());
        std::fs::write(base.join("environments/api/pyvenv.cfg"), b"home = /usr/bin").unwrap();
        refused(&environment, "in a Python virtual environment");
        assert_eq!(check_program(&own, &root).unwrap(), own);

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            // A link into the repository, and a folder of the repository that leads out of it.
            symlink(base.join("shop/tools"), base.join("elsewhere")).unwrap();
            refused(
                &base.join("elsewhere").join(PROGRAM),
                "in the repository around the scanned tree",
            );
            symlink(base.join("bin"), base.join("shop/out")).unwrap();
            refused(
                &base.join("shop/out").join(PROGRAM),
                "in the repository around the scanned tree",
            );
            symlink(base.join("environments/api/bin"), base.join("active")).unwrap();
            std::fs::create_dir(base.join("chosen")).unwrap();
            symlink(&environment, base.join("chosen").join(PROGRAM)).unwrap();
            for folder in ["active", "chosen"] {
                refused(
                    &base.join(folder).join(PROGRAM),
                    "in a Python virtual environment",
                );
            }
            symlink(base.join("bin"), base.join("linked")).unwrap();
            assert_eq!(
                check_program(&base.join("linked").join(PROGRAM), &root).unwrap(),
                own
            );
        }
    }

    #[test]
    fn the_overrides_turn_off_every_command_running_setting() {
        for key in [
            "core.fsmonitor",
            "core.hooksPath",
            "credential.helper",
            "protocol.allow",
            "protocol.ext.allow",
            "safe.bareRepository",
            "core.multiPackIndex",
        ] {
            assert!(
                OVERRIDES.iter().any(|o| o.starts_with(&format!("{key}="))),
                "{key}"
            );
        }
    }

    #[test]
    fn options_come_before_the_settings_and_the_command() {
        let here = Path::new(".");
        let git = Git::new(here, here, Instant::now()).with_option("--no-lazy-fetch");
        let command = git.command(&["ls-tree", "HEAD"]);
        let args: Vec<&OsStr> = command.get_args().collect();
        assert_eq!(args[..3], ["--no-pager", "--no-lazy-fetch", "-c"]);
        assert_eq!(args[args.len() - 2..], ["ls-tree", "HEAD"]);
    }

    #[cfg(windows)]
    #[test]
    fn verbatim_paths_become_plain() {
        assert_eq!(
            plain(Path::new(r"\\?\C:\Users\me\repo")),
            PathBuf::from(r"C:\Users\me\repo")
        );
        assert_eq!(plain(Path::new(r"C:\x")), PathBuf::from(r"C:\x"));
        assert_eq!(
            plain(Path::new(r"\\?\UNC\server\share\dir")),
            PathBuf::from(r"\\server\share\dir")
        );
    }
}
