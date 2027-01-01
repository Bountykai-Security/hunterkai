//! Change sets of real Git repositories (made here, in temporary directories) and of
//! changed-file lists, including a canary repository whose configuration, attributes and hooks
//! try every way Git has of running a program, none of which may run, and repositories that name
//! files elsewhere, in which Git may not start.

// Integration tests are test code: panicking on a broken fixture is the right failure.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use hunterkai_core::config::ScanConfig;
use hunterkai_core::ledger::{FileStatus, SkipRule};
use hunterkai_universe::changes::{
    ChangeOrigin, ChangeSet, FileChange, GitOptions, LineRange, WholeFile, from_git, from_list,
};
use hunterkai_universe::{Universe, enumerate};

/// Git's program name on this platform.
const GIT: &str = if cfg!(windows) { "git.exe" } else { "git" };

/// The Git these tests drive: the first on the search path. The tests need it, as CI has it.
fn git_program() -> PathBuf {
    let path = std::env::var_os("PATH").expect("a search path");
    std::env::split_paths(&path)
        .map(|d| d.join(GIT))
        .find(|p| p.is_file())
        .expect("git must be installed to test change sets")
}

/// Run Git in `dir` as a developer would, but with no user or system configuration, and
/// return its standard output. This is the test's own Git, not HunterKai's.
fn git(dir: &Path, args: &[&str]) -> String {
    let mut cmd = Command::new(git_program());
    cmd.env_clear();
    if let Some(path) = std::env::var_os("PATH") {
        cmd.env("PATH", path);
    }
    for key in ["SystemRoot", "SystemDrive", "windir", "TEMP", "TMP"] {
        if let Some(v) = std::env::var_os(key) {
            cmd.env(key, v);
        }
    }
    cmd.env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .args([
            "-c",
            "user.name=HunterKai Tests",
            "-c",
            "user.email=tests@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.autocrlf=false",
            "-c",
            "init.defaultBranch=main",
        ])
        .args(args)
        .current_dir(dir);
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn write(root: &Path, rel: &str, content: &str) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, content).unwrap();
}

fn lines(n: usize, tag: &str) -> String {
    (1..=n).map(|i| format!("{tag} line {i}\n")).collect()
}

fn universe(root: &Path) -> Universe {
    enumerate(root, &ScanConfig::default()).unwrap()
}

fn options() -> GitOptions {
    GitOptions {
        git: Some(git_program()),
        ..GitOptions::default()
    }
}

/// A repository with `main` (one commit) and a `feature` branch checked out.
fn repository() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    git(root, &["init", "-q", "."]);
    write(root, "app.py", &lines(10, "app"));
    write(root, "kept.py", &lines(5, "kept"));
    write(root, "later.py", &lines(5, "later"));
    write(root, "pkg/util.js", &lines(8, "util"));
    write(root, "README.md", "readme\n");
    git(root, &["add", "-A"]);
    git(root, &["commit", "-q", "-m", "base"]);
    git(root, &["checkout", "-q", "-b", "feature"]);
    dir
}

fn changed(set: &ChangeSet) -> Vec<(String, FileChange)> {
    set.files
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

#[test]
fn committed_uncommitted_and_untracked_changes_are_found_against_the_merge_base() {
    let dir = repository();
    let root = dir.path();
    // Committed on the feature branch: line 5 of app.py changes, a file is added.
    let mut app = lines(10, "app");
    app = app.replace("app line 5\n", "app line five\n");
    write(root, "app.py", &app);
    write(root, "added.py", &lines(3, "added"));
    git(root, &["add", "-A"]);
    git(root, &["commit", "-q", "-m", "feature"]);
    // On main after the branch point: a change the feature branch does not have.
    git(root, &["checkout", "-q", "main"]);
    write(root, "later.py", &lines(6, "later"));
    git(root, &["commit", "-q", "-am", "main moves on"]);
    git(root, &["checkout", "-q", "feature"]);
    // Not committed: an edit and a new, untracked file.
    let mut util = lines(8, "util");
    util.push_str("util line 9\n");
    write(root, "pkg/util.js", &util);
    write(root, "scratch.py", "print(1)\n");

    let set = from_git(&universe(root), "main", &options()).unwrap();
    assert_eq!(
        changed(&set),
        vec![
            ("added.py".into(), FileChange::Whole(WholeFile::Added)),
            (
                "app.py".into(),
                FileChange::Lines(vec![LineRange { start: 5, end: 5 }])
            ),
            (
                "pkg/util.js".into(),
                FileChange::Lines(vec![LineRange { start: 9, end: 9 }])
            ),
            ("scratch.py".into(), FileChange::Whole(WholeFile::Added)),
        ],
        "later.py changed only on main, so it is not part of this change"
    );
    let ChangeOrigin::Git {
        base,
        base_commit,
        head_commit,
        merge_base,
    } = &set.origin
    else {
        panic!("not a Git change set");
    };
    assert_eq!(base, "main");
    assert_ne!(
        base_commit, merge_base,
        "main moved on after the branch point"
    );
    assert_eq!(
        merge_base.trim(),
        git(root, &["merge-base", "main", "HEAD"]).trim()
    );
    assert_eq!(head_commit.trim(), git(root, &["rev-parse", "HEAD"]).trim());
    assert_eq!(set.stats.changed_files, 4);
    assert_eq!(set.stats.whole_files, 2);
    assert_eq!(set.stats.changed_lines, 2);
    assert!(set.touches("app.py", 4, 6));
    assert!(!set.touches("app.py", 6, 9));
    assert!(!set.touches("kept.py", 1, 5));
}

#[test]
fn an_unchanged_tree_has_no_changes_and_crlf_checkouts_compare_equal() {
    let dir = repository();
    let root = dir.path();
    let set = from_git(&universe(root), "main", &options()).unwrap();
    assert!(set.files.is_empty(), "{:?}", set.files);
    // The same text with CRLF line ends, as a checkout that converts line ends writes it.
    write(root, "app.py", &lines(10, "app").replace('\n', "\r\n"));
    let set = from_git(&universe(root), "main", &options()).unwrap();
    assert!(set.files.is_empty(), "{:?}", set.files);
    // A deleted line marks the lines around it.
    write(
        root,
        "kept.py",
        &lines(5, "kept").replace("kept line 3\n", ""),
    );
    let set = from_git(&universe(root), "HEAD", &options()).unwrap();
    assert_eq!(
        changed(&set),
        vec![(
            "kept.py".into(),
            FileChange::Lines(vec![LineRange { start: 2, end: 3 }])
        )]
    );
}

#[test]
fn a_subdirectory_scan_maps_paths_to_its_root() {
    let dir = repository();
    let root = dir.path();
    write(
        root,
        "pkg/util.js",
        &lines(8, "util").replace("util line 2", "util line two"),
    );
    write(root, "app.py", "changed outside the scanned directory\n");
    let set = from_git(&universe(&root.join("pkg")), "main", &options()).unwrap();
    assert_eq!(
        changed(&set),
        vec![(
            "util.js".into(),
            FileChange::Lines(vec![LineRange { start: 2, end: 2 }])
        )]
    );
}

/// The changed source files a change set says the scan left out.
fn left_out(set: &ChangeSet) -> Vec<(&str, SkipRule, Option<u64>)> {
    set.skipped
        .iter()
        .map(|s| match s.status {
            FileStatus::Skipped { rule } => (s.path.as_str(), rule, s.files),
            ref other => panic!("{}: {other:?}", s.path),
        })
        .collect()
}

#[test]
fn changed_source_files_the_scan_left_out_are_named() {
    let dir = repository();
    let root = dir.path();
    let bundle = |tag: &str| format!("{}\n", format!("{tag}(1);").repeat(500));
    git(root, &["checkout", "-q", "main"]);
    write(root, "pkg/static/app.min.js", &bundle("a"));
    write(root, "pkg/static/same.min.js", &bundle("s"));
    write(root, "pkg/node_modules/lib/index.js", "x = 1;\n");
    write(root, "pkg/node_modules/lib/other.js", "x = 1;\n");
    git(root, &["add", "-A"]);
    git(root, &["commit", "-q", "-m", "bundles and dependencies"]);
    git(root, &["checkout", "-q", "-B", "feature"]);
    // The change edits a bundle and a dependency, and brings two files with the rules that
    // ignore them.
    write(root, "pkg/static/app.min.js", &bundle("b"));
    write(root, "pkg/node_modules/lib/index.js", "x = 2;\n");
    write(root, "pkg/node_modules/lib/package.json", "{}\n");
    write(root, "pkg/hidden.py", "x = 1\n");
    write(root, "pkg/gen/out.js", "x = 1;\n");
    write(root, "pkg/hidden.txt", "x\n");
    git(root, &["add", "-A"]);
    write(root, "pkg/.gitignore", "hidden.*\ngen/\nlocal.py\n");
    git(root, &["add", "-A"]);
    git(root, &["commit", "-q", "-m", "feature"]);
    // Ignored and not committed: no part of the change.
    write(root, "pkg/local.py", "x = 1\n");

    // The index says that the ignored files belong to the repository, so they are analysed.
    let set = from_git(&universe(root), "main", &options()).unwrap();
    assert_eq!(
        changed(&set),
        vec![
            ("pkg/gen/out.js".into(), FileChange::Whole(WholeFile::Added)),
            ("pkg/hidden.py".into(), FileChange::Whole(WholeFile::Added)),
        ]
    );
    let not_ignored = [
        ("pkg/node_modules", SkipRule::Vendored, Some(1)),
        ("pkg/static/app.min.js", SkipRule::Minified, None),
    ];
    assert_eq!(left_out(&set), not_ignored);

    // A trusted scan of a folder below the top has no index, and applies the rules.
    let trusted = ScanConfig {
        trusted: true,
        ..ScanConfig::default()
    };
    let below = enumerate(&root.join("pkg"), &trusted).unwrap();
    let set = from_git(&below, "main", &options()).unwrap();
    assert!(set.files.is_empty(), "{:?}", set.files);
    let expected = [
        ("gen", SkipRule::GitIgnored, Some(1)),
        ("hidden.py", SkipRule::GitIgnored, None),
        ("node_modules", SkipRule::Vendored, Some(1)),
        ("static/app.min.js", SkipRule::Minified, None),
    ];
    assert_eq!(left_out(&set), expected);
    // Nothing is committed since `HEAD`.
    let set = from_git(&below, "HEAD", &options()).unwrap();
    assert!(set.skipped.is_empty(), "{:?}", set.skipped);

    // A list names them itself.
    let list_dir = tempfile::tempdir().unwrap();
    let list = list_dir.path().join("changed.txt");
    let names = [
        "gen\\out.js",
        "hidden.py",
        "hidden.txt",
        "node_modules/lib/index.js",
        "node_modules/lib/package.json",
        "static/app.min.js",
    ];
    fs::write(&list, names.join("\n")).unwrap();
    let set = from_list(&below, &list).unwrap();
    assert_eq!(left_out(&set), expected);
    assert!(set.files.is_empty(), "{:?}", set.files);
    assert_eq!(set.stats.unmatched_entries, 0);
}

/// A change that uses a script as it is can bring a manifest that names the script's version.
#[test]
fn a_manifest_that_a_change_brings_leaves_no_unchanged_script_out() {
    let dir = repository();
    let root = dir.path();
    git(root, &["checkout", "-q", "main"]);
    write(
        root,
        "public/lib/run.js",
        "/* runner 1.0.0 */\nmodule.exports = (name) => exec(name);\n",
    );
    git(root, &["add", "-A"]);
    git(root, &["commit", "-q", "-m", "a script"]);
    git(root, &["checkout", "-q", "-B", "feature"]);
    write(
        root,
        "public/lib/package.json",
        "{\"name\": \"runner\", \"version\": \"1.0.0\"}\n",
    );
    write(root, "routes.js", "require(\"./public/lib/run\");\n");
    git(root, &["add", "-A"]);
    git(root, &["commit", "-q", "-m", "feature"]);

    let u = universe(root);
    assert!(u.get("public/lib/run.js").unwrap().is_pending());
    let set = from_git(&u, "main", &options()).unwrap();
    assert!(set.skipped.is_empty(), "{:?}", set.skipped);
    assert!(!set.files.contains_key("public/lib/run.js"));
    assert!(set.files.contains_key("routes.js"));
}

/// The scan leaves a virtual environment out, so a change that makes one of a folder also takes out
/// the code in it that stays as it was.
#[test]
fn a_folder_that_a_change_makes_a_virtual_environment_is_named_with_its_unchanged_files() {
    let dir = repository();
    let root = dir.path();
    git(root, &["checkout", "-q", "main"]);
    write(root, "jobs/run.py", "def run(name):\n    os.system(name)\n");
    write(root, "jobs/notes.txt", "x\n");
    write(root, "jobs/bin/start", "#!/usr/bin/env python3\nx = 1\n");
    write(root, "tools/pyvenv.cfg", "home = /usr/bin\n");
    write(root, "tools/bin/activate", "# activate\n");
    write(root, "tools/lib/site.py", "x = 1\n");
    git(root, &["add", "-A"]);
    git(root, &["commit", "-q", "-m", "jobs and an environment"]);
    git(root, &["checkout", "-q", "-B", "feature"]);
    write(root, "routes.py", "from jobs.run import run\n");
    git(root, &["add", "-A"]);
    git(root, &["commit", "-q", "-m", "a route"]);

    // An environment that the base holds hides nothing new.
    let set = from_git(&universe(root), "main", &options()).unwrap();
    assert!(set.skipped.is_empty(), "{:?}", set.skipped);

    write(root, "jobs/pyvenv.cfg", "home = /usr/bin\n");
    let u = universe(root);
    assert!(u.get("jobs/run.py").unwrap().is_pending());
    write(root, "jobs/bin/activate", "# activate\n");
    let u = universe(root);
    assert!(u.get("jobs/run.py").is_none());
    let jobs = |files| vec![("jobs", SkipRule::Vendored, Some(files))];
    // On disk only, also when nothing else is committed since the base.
    for base in ["main", "HEAD"] {
        let set = from_git(&u, base, &options()).unwrap();
        assert_eq!(left_out(&set), jobs(2), "{base}");
    }
    git(root, &["add", "-A"]);
    git(root, &["commit", "-q", "-m", "an environment"]);
    let set = from_git(&u, "main", &options()).unwrap();
    assert_eq!(left_out(&set), jobs(2));
    assert!(set.files.contains_key("routes.py"));
    let set = from_git(&u, "HEAD", &options()).unwrap();
    assert!(set.skipped.is_empty(), "{:?}", set.skipped);

    // A list has no base: the file that makes the folder an environment stands for it.
    let list_dir = tempfile::tempdir().unwrap();
    let list = list_dir.path().join("changed.txt");
    for (names, files) in [
        ("routes.py\njobs/pyvenv.cfg\n", 1),
        ("jobs\\bin\\activate\njobs/pyvenv.cfg\njobs/notes.txt\n", 2),
    ] {
        fs::write(&list, names).unwrap();
        let set = from_list(&u, &list).unwrap();
        assert_eq!(left_out(&set), jobs(files), "{names:?}");
        assert_eq!(set.stats.unmatched_entries, 0);
    }
}

/// A script needs no extension: the first line of the file says what runs it.
#[test]
fn changed_scripts_that_an_ignore_rule_hides_are_named() {
    let dir = repository();
    let root = dir.path();
    write(root, "pkg/run", "#!/usr/bin/env python3\nx = 1\n");
    write(root, "pkg/notes", "x = 1\n");
    write(root, "pkg/bin/serve", "#!/usr/bin/env node\nx = 1;\n");
    write(root, "pkg/bin/deploy", "#!/bin/sh\nexit 0\n");
    write(root, "pkg/bin/LICENSE", "Use it as you like.\n");
    write(
        root,
        "pkg/node_modules/lib/cli",
        "#!/usr/bin/env node\nx = 1;\n",
    );
    git(root, &["add", "-A"]);
    write(root, "pkg/.gitignore", "run\nnotes\nbin/\n");
    git(root, &["add", "-A"]);
    git(root, &["commit", "-q", "-m", "scripts"]);

    let trusted = ScanConfig {
        trusted: true,
        ..ScanConfig::default()
    };
    let below = enumerate(&root.join("pkg"), &trusted).unwrap();
    let expected = [
        ("bin", SkipRule::GitIgnored, Some(1)),
        ("node_modules", SkipRule::Vendored, Some(1)),
        ("run", SkipRule::GitIgnored, None),
    ];
    let set = from_git(&below, "main", &options()).unwrap();
    assert!(set.files.is_empty(), "{:?}", set.files);
    assert_eq!(left_out(&set), expected);

    let list_dir = tempfile::tempdir().unwrap();
    let list = list_dir.path().join("changed.txt");
    let names =
        "run\nnotes\nbin/serve\nbin/deploy\nbin/LICENSE\nbin/removed\nnode_modules/lib/cli\n";
    fs::write(&list, names).unwrap();
    let set = from_list(&below, &list).unwrap();
    assert_eq!(left_out(&set), expected);
    assert_eq!(set.stats.unmatched_entries, 0);
}

/// A link is never followed, so what a source file is replaced with that way is not analysed as
/// that file.
#[cfg(unix)]
#[test]
fn changed_links_with_the_name_of_a_source_file_are_named() {
    use std::os::unix::fs::symlink;

    let dir = repository();
    let root = dir.path();
    git(root, &["checkout", "-q", "main"]);
    symlink("app.py", root.join("same.py")).unwrap();
    symlink("app.py", root.join("moved.py")).unwrap();
    write(root, "twin.py", "payload.txt");
    git(root, &["add", "-A"]);
    git(root, &["commit", "-q", "-m", "links"]);
    git(root, &["checkout", "-q", "-B", "feature"]);
    // Two links are added, one leads elsewhere now, and two files become links; the blob of one of
    // these is the one its file had.
    write(root, "payload.txt", "x = 1\n");
    for (target, at) in [
        ("payload.txt", "handler.py"),
        ("/etc/hosts", "outside.js"),
        ("payload.txt", "moved.py"),
        ("payload.txt", "kept.py"),
        ("payload.txt", "twin.py"),
        ("payload.txt", "notes"),
    ] {
        let _ = fs::remove_file(root.join(at));
        symlink(target, root.join(at)).unwrap();
    }
    git(root, &["add", "-A"]);
    git(root, &["commit", "-q", "-m", "feature"]);

    let expected = [
        ("handler.py", SkipRule::Symlink, None),
        ("kept.py", SkipRule::Symlink, None),
        ("moved.py", SkipRule::Symlink, None),
        ("outside.js", SkipRule::OutOfTreeSymlink, None),
        ("twin.py", SkipRule::Symlink, None),
    ];
    let u = universe(root);
    let set = from_git(&u, "main", &options()).unwrap();
    assert!(set.files.is_empty(), "{:?}", set.files);
    assert_eq!(left_out(&set), expected);

    let list_dir = tempfile::tempdir().unwrap();
    let list = list_dir.path().join("changed.txt");
    let names = "handler.py\nkept.py\nmoved.py\nnotes\noutside.js\ntwin.py\n";
    fs::write(&list, names).unwrap();
    assert_eq!(left_out(&from_list(&u, &list).unwrap()), expected);
}

#[test]
fn an_unreadable_base_is_unavailable_never_unchanged() {
    let dir = repository();
    let root = dir.path();
    let u = universe(root);
    for (base, expect) in [
        ("no-such-branch", "does not name a commit"),
        ("-c", "cannot start with '-'"),
        ("main extra", "spaces"),
    ] {
        let err = from_git(&u, base, &options()).unwrap_err();
        assert!(err.reason.contains(expect), "{base}: {}", err.reason);
    }
    // Unrelated history: no common ancestor.
    git(root, &["checkout", "-q", "--orphan", "island"]);
    git(root, &["commit", "-q", "-m", "island"]);
    let err = from_git(&universe(root), "main", &options()).unwrap_err();
    assert!(err.reason.contains("no common ancestor"), "{}", err.reason);

    // A directory outside every working tree.
    let plain = tempfile::tempdir().unwrap();
    write(plain.path(), "a.py", "x = 1\n");
    let err = from_git(&universe(plain.path()), "main", &options()).unwrap_err();
    assert!(
        err.reason.contains("not inside a Git working tree"),
        "{}",
        err.reason
    );

    // A missing Git, and a Git inside the scanned tree.
    let missing = GitOptions {
        git: Some(plain.path().join("nowhere").join(GIT)),
        ..GitOptions::default()
    };
    assert!(from_git(&u, "main", &missing).is_err());
    write(root, GIT, "#!/bin/sh\nexit 0\n");
    let inside = GitOptions {
        git: Some(fs::canonicalize(root).unwrap().join(GIT)),
        ..GitOptions::default()
    };
    let err = from_git(&universe(root), "main", &inside).unwrap_err();
    assert!(
        err.reason.contains("inside the scanned tree"),
        "{}",
        err.reason
    );
}

#[test]
fn a_repository_without_commits_is_unavailable() {
    let dir = tempfile::tempdir().unwrap();
    git(dir.path(), &["init", "-q", "."]);
    write(dir.path(), "a.py", "x = 1\n");
    let err = from_git(&universe(dir.path()), "HEAD", &options()).unwrap_err();
    assert!(
        err.reason.contains("does not name a commit"),
        "{}",
        err.reason
    );
}

/// A shell script that records that it ran by creating `ran-<name>` next to it. It reads none
/// of its input, so a Git that waits on it gets a closed pipe rather than a hang.
fn canary_script(dir: &Path, name: &str) -> String {
    let marker = dir.join(format!("ran-{name}"));
    let marker = marker.to_string_lossy().replace('\\', "/");
    let script = dir.join(format!("{name}.sh"));
    fs::write(
        &script,
        format!("#!/bin/sh\necho ran > '{marker}'\nexit 0\n"),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    }
    script.to_string_lossy().replace('\\', "/")
}

fn markers(dir: &Path) -> Vec<String> {
    let mut found: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("ran-"))
        .collect();
    found.sort();
    found
}

#[test]
fn a_canary_repository_runs_nothing() {
    let dir = repository();
    let root = dir.path();
    let canary = tempfile::tempdir().unwrap();
    let c = canary.path();
    write(
        root,
        ".gitattributes",
        "* diff=canary filter=canary merge=canary\n",
    );
    let mut app = lines(10, "app");
    app = app.replace("app line 3\n", "app line three\n");
    write(root, "app.py", &app);
    git(root, &["add", "-A"]);
    git(root, &["commit", "-q", "-m", "feature"]);
    // Uncommitted edits, so anything that reads the working tree would have work to do.
    write(
        root,
        "app.py",
        &app.replace("app line 7\n", "app line seven\n"),
    );
    write(
        root,
        "kept.py",
        &lines(5, "kept").replace("kept line 1", "kept line one"),
    );
    write(root, "untracked.py", "y = 2\n");

    // The base blob of app.py is removed, and the repository claims a promisor remote that
    // could supply it: reading it would start a lazy fetch through the remote's transport.
    let base_blob = git(root, &["rev-parse", "main:app.py"]);
    let base_blob = base_blob.trim();
    let object = root
        .join(".git")
        .join("objects")
        .join(&base_blob[..2])
        .join(&base_blob[2..]);
    fs::remove_file(&object).unwrap();

    let hooks = c.join("hooks");
    fs::create_dir_all(&hooks).unwrap();
    for hook in [
        "pre-commit",
        "post-checkout",
        "post-merge",
        "post-index-change",
        "reference-transaction",
        "pre-auto-gc",
        "fsmonitor-watchman",
        "post-rewrite",
    ] {
        let script = canary_script(c, &format!("hook-{hook}"));
        fs::copy(&script, hooks.join(hook)).unwrap();
        fs::copy(&script, root.join(".git").join("hooks").join(hook)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for p in [hooks.join(hook), root.join(".git").join("hooks").join(hook)] {
                fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
    }
    let s = |name: &str| canary_script(c, name);
    let config = format!(
        "[core]\n\trepositoryformatversion = 1\n\tfilemode = false\n\tbare = false\n\
         \tfsmonitor = {fsmonitor}\n\thooksPath = {hooks}\n\tpager = {pager}\n\
         \taskPass = {askpass}\n\tsshCommand = {ssh}\n\teditor = {editor}\n\
         \talternateRefsCommand = {alternate}\n\
         [extensions]\n\tpartialClone = origin\n\
         [remote \"origin\"]\n\turl = ext::{remote}\n\tpromisor = true\n\
         \tpartialclonefilter = blob:none\n\tuploadpack = {uploadpack}\n\
         [protocol]\n\tallow = always\n[protocol \"ext\"]\n\tallow = always\n\
         [protocol \"file\"]\n\tallow = always\n\
         [diff]\n\texternal = {external}\n\
         [diff \"canary\"]\n\tcommand = {driver}\n\ttextconv = {textconv}\n\
         [filter \"canary\"]\n\tclean = {clean}\n\tsmudge = {smudge}\n\tprocess = {process}\n\
         \trequired = false\n\
         [merge \"canary\"]\n\tdriver = {merge}\n\
         [credential]\n\thelper = {credential}\n\
         [gpg]\n\tprogram = {gpg}\n[log]\n\tshowSignature = true\n\
         [sequence]\n\teditor = {editor}\n\
         [gc]\n\tauto = 1\n\tautoDetach = false\n\
         [uploadpack]\n\tpackObjectsHook = {pack}\n\
         [alias]\n\trev-parse = !{alias}\n\tls-tree = !{alias}\n",
        fsmonitor = s("fsmonitor"),
        hooks = hooks.to_string_lossy().replace('\\', "/"),
        pager = s("pager"),
        askpass = s("askpass"),
        ssh = s("ssh"),
        editor = s("editor"),
        alternate = s("alternate-refs"),
        remote = s("remote"),
        uploadpack = s("upload-pack"),
        external = s("diff-external"),
        driver = s("diff-driver"),
        textconv = s("textconv"),
        clean = s("filter-clean"),
        smudge = s("filter-smudge"),
        process = s("filter-process"),
        merge = s("merge-driver"),
        credential = s("credential"),
        gpg = s("gpg"),
        pack = s("pack-objects"),
        alias = s("alias"),
    );
    fs::write(root.join(".git").join("config"), config).unwrap();
    fs::create_dir_all(root.join(".git").join("info")).unwrap();
    fs::write(
        root.join(".git").join("info").join("attributes"),
        "* diff=canary filter=canary merge=canary\n",
    )
    .unwrap();
    assert!(markers(c).is_empty());

    for trusted in [true, false] {
        let options = GitOptions {
            trusted,
            ..options()
        };
        let read = from_git(&universe(root), "main", &options);
        assert_eq!(
            markers(c),
            Vec::<String>::new(),
            "HunterKai's Git ran a program the repository named"
        );
        let set = match read {
            // A Git that cannot be told to stay local ends before it reads the repository.
            Err(e) if !trusted && e.reason.contains("cannot be told not to fetch") => continue,
            read => read.unwrap(),
        };
        // The removed base blob was not fetched: app.py counts as changed in whole.
        assert_eq!(
            set.files.get("app.py"),
            Some(&FileChange::Whole(WholeFile::BaseUnreadable))
        );
        assert!(set.files.contains_key("kept.py"));
        assert!(set.files.contains_key("untracked.py"));
    }

    // The canary is live: an ordinary Git command in this repository runs its programs.
    let mut control = Command::new(git_program());
    control
        .args(["diff", "--", "kept.py"])
        .current_dir(root)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = control.spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    while child.try_wait().unwrap().is_none() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        !markers(c).is_empty(),
        "the canary configuration never ran, so this test proves nothing"
    );
}

/// Add `text` to the file `name` of a `.git` directory.
fn append(git_dir: &Path, name: &str, text: &str) {
    let path = git_dir.join(name);
    let before = fs::read_to_string(&path).unwrap_or_default();
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, before + text).unwrap();
}

/// In an untrusted scan Git does not start in a repository that names files elsewhere, and the
/// reason says what it names. The Git program is a file no system can start, so a reason that does
/// not speak of starting it shows that nobody tried.
#[test]
fn git_does_not_start_in_a_repository_that_leads_elsewhere() {
    let elsewhere = tempfile::tempdir().unwrap();
    write(elsewhere.path(), GIT, "");
    let untrusted = GitOptions {
        git: Some(elsewhere.path().join(GIT)),
        ..GitOptions::default()
    };
    let trusted = GitOptions {
        trusted: true,
        ..untrusted.clone()
    };
    let reason = |root: &Path, options: &GitOptions| {
        let read = from_git(&universe(root), "main", options);
        read.unwrap_err().reason
    };
    let started = "git could not be started";
    let ordinary = repository();
    let said = reason(ordinary.path(), &untrusted);
    assert!(said.contains(started), "{said}");

    /// What is done to a `.git` directory.
    type Change = fn(&Path);
    let cases: &[(&str, Change)] = &[
        (
            " is a file or a link, so its history lies elsewhere;",
            |g| {
                fs::remove_dir_all(g).unwrap();
                fs::write(g, "gitdir: //127.0.0.1/share/repository\n").unwrap();
            },
        ),
        (
            " directory shares the history of another repository;",
            |g| append(g, "commondir", "//127.0.0.1/share/repository\n"),
        ),
        (" directory is not a complete repository;", |g| {
            fs::remove_file(g.join("HEAD")).unwrap();
        }),
        (" directory is not a complete repository;", |g| {
            fs::rename(g.join("refs"), g.join("references")).unwrap();
        }),
        (" directory borrows objects from another place;", |g| {
            append(g, "objects/info/alternates", "//127.0.0.1/share/objects\n");
        }),
        ("/config includes another file;", |g| {
            append(
                g,
                "config",
                "[include]\n\tpath = //127.0.0.1/share/config\n",
            );
        }),
        ("/config includes another file;", |g| {
            append(
                g,
                "config",
                "[includeIf \"gitdir:**\"] path = ../../config\n",
            );
        }),
        ("/config sets core.worktree;", |g| {
            append(g, "config", "[core]\n\tworktree = //127.0.0.1/share\n");
        }),
        ("/config.worktree sets core.worktree;", |g| {
            append(g, "config.worktree", "[core]\n\tworktree = ../..\n");
        }),
        ("/config is not valid Git configuration;", |g| {
            append(g, "config", "[core\n");
        }),
        ("/config cannot be read;", |g| {
            append(g, "config", &"#".repeat(1024 * 1024));
        }),
        (" directory names refs outside it;", |g| {
            append(g, "reftable/tables.list", "../../refs.ref\n");
        }),
        #[cfg(unix)]
        (" directory holds a symbolic link;", |g| {
            std::os::unix::fs::symlink("/etc/hosts", g.join("refs/heads/link")).unwrap();
        }),
        #[cfg(unix)]
        (" directory holds a symbolic link;", |g| {
            fs::rename(g.join("objects"), g.join("store")).unwrap();
            std::os::unix::fs::symlink(g.join("store"), g.join("objects")).unwrap();
        }),
    ];
    for (expected, change) in cases {
        let dir = repository();
        let root = dir.path();
        change(&root.join(".git"));
        let said = reason(root, &untrusted);
        assert!(
            said.starts_with("Git was not started in this repository, because its .git")
                && said.contains(expected),
            "{expected:?}: {said}"
        );
        assert!(!said.contains("127.0.0.1"), "{said}");
        // The same from a folder of the repository.
        assert_eq!(reason(&root.join("pkg"), &untrusted), said);
        let said = reason(root, &trusted);
        assert!(said.contains(started), "{expected:?}, trusted: {said}");
    }
}

/// What ordinary repositories hold does not keep Git from running.
#[test]
fn git_runs_in_ordinary_repositories() {
    let dir = repository();
    let root = dir.path();
    write(root, "kept.py", "changed = 1\n");
    git(root, &["commit", "-q", "-a", "-m", "change"]);
    git(root, &["config", "extensions.worktreeConfig", "true"]);
    git(
        root,
        &["config", "--worktree", "core.sparseCheckout", "true"],
    );
    git(root, &["config", "alias.wt", "worktree list"]);
    git(
        root,
        &[
            "remote",
            "add",
            "origin",
            "https://example.invalid/worktree",
        ],
    );
    git(root, &["checkout", "-q", "--detach"]);
    git(root, &["pack-refs", "--all"]);
    git(root, &["repack", "-a", "-d", "-q"]);
    #[cfg(unix)]
    std::os::unix::fs::symlink("/etc/hosts", root.join(".git/hooks/pre-commit")).unwrap();
    let set = from_git(&universe(root), "main", &options()).unwrap();
    assert_eq!(set.files.keys().collect::<Vec<_>>(), ["kept.py"]);
}

/// Git takes a folder with a `HEAD`, `objects` and `refs` for a repository. The one that was
/// checked is the one it reads, also when the scan starts in such a folder.
#[test]
fn a_folder_that_looks_like_a_repository_is_not_read_as_one() {
    let dir = repository();
    let pkg = dir.path().join("pkg");
    write(&pkg, "HEAD", "ref: refs/heads/main\n");
    write(&pkg, "objects/x", "");
    write(&pkg, "refs/x", "");
    write(
        &pkg,
        "config",
        "[include]\n\tpath = //127.0.0.1/share/config\n",
    );
    write(&pkg, "util.js", &lines(9, "util"));
    let set = from_git(&universe(&pkg), "main", &options()).unwrap();
    assert_eq!(set.files.keys().collect::<Vec<_>>(), ["util.js"]);
}

/// A multi-pack index names its packs, and Git reads them wherever the names lead. HunterKai's Git
/// reads no such index.
#[test]
fn a_pack_named_by_path_is_not_read() {
    let dir = repository();
    let root = dir.path();
    git(root, &["repack", "-a", "-d", "-q"]);
    git(root, &["multi-pack-index", "write"]);
    let packs = root.join(".git").join("objects").join("pack");
    let index = packs.join("multi-pack-index");
    let mut bytes = fs::read(&index).unwrap();
    let length = "pack-.idx".len() + 40;
    let at = bytes.windows(5).position(|w| w == b"pack-").unwrap();
    let name = String::from_utf8(bytes[at..at + length].to_vec()).unwrap();
    let named = format!("../../../{:p>1$}.idx", "", length - "../../../.idx".len());
    bytes[at..at + length].copy_from_slice(named.as_bytes());
    fs::remove_file(&index).unwrap();
    fs::write(&index, bytes).unwrap();
    for extension in ["idx", "pack"] {
        let from = Path::new(&name).with_extension(extension);
        let to = Path::new(&named).with_extension(extension);
        fs::rename(packs.join(from), root.join(to.file_name().unwrap())).unwrap();
    }
    // Git itself follows the name.
    git(
        root,
        &["-c", "core.multiPackIndex=true", "cat-file", "-e", "main"],
    );
    let err = from_git(&universe(root), "main", &options()).unwrap_err();
    assert!(err.reason.contains("does not name a commit"), "{err}");
}

#[test]
fn changed_file_lists_name_whole_files() {
    let dir = repository();
    let root = dir.path();
    write(root, "node_modules/lib/index.js", "module.exports = 1;\n");
    let list_dir = tempfile::tempdir().unwrap();
    let list = list_dir.path().join("changed.txt");
    fs::write(
        &list,
        "./app.py\r\npkg\\util.js\nREADME.md\ndeleted.py\nnode_modules/lib/index.js\n/etc/passwd\n../x\n\n",
    )
    .unwrap();
    let set = from_list(&universe(root), &list).unwrap();
    assert_eq!(set.origin, ChangeOrigin::ChangedFiles);
    assert_eq!(
        changed(&set),
        vec![
            ("app.py".into(), FileChange::Whole(WholeFile::Listed)),
            ("pkg/util.js".into(), FileChange::Whole(WholeFile::Listed)),
        ],
        "README.md is in the tree but not analysed; the dependency is in a skipped directory"
    );
    assert_eq!(set.stats.listed_entries, 7);
    assert_eq!(set.stats.unmatched_entries, 1, "deleted.py");
    assert_eq!(set.stats.invalid_entries, 2);
    assert_eq!(set.unmatched, ["deleted.py", "/etc/passwd", "../x"]);

    // NUL-separated lists, as `git diff --name-only -z` prints them.
    fs::write(&list, "kept.py\0app.py\0").unwrap();
    let set = from_list(&universe(root), &list).unwrap();
    assert_eq!(set.files.len(), 2);

    // An empty list: nothing changed.
    fs::write(&list, "").unwrap();
    let set = from_list(&universe(root), &list).unwrap();
    assert!(set.files.is_empty());

    // A list of paths none of which is in the scanned directory cannot be trusted to select.
    fs::write(&list, "other/root/app.py\nmore/elsewhere.py\n").unwrap();
    let err = from_list(&universe(root), &list).unwrap_err();
    assert!(
        err.reason.contains("none of the 2 entries")
            && err
                .reason
                .ends_with(": other/root/app.py, more/elsewhere.py"),
        "{}",
        err.reason
    );
    let many: String = (0..9).map(|i| format!("gone{i}.py\n")).collect();
    fs::write(&list, many).unwrap();
    let err = from_list(&universe(root), &list).unwrap_err();
    assert!(
        err.reason
            .ends_with(": gone0.py, gone1.py, gone2.py, gone3.py, gone4.py, and 4 more"),
        "{}",
        err.reason
    );

    // A missing list, a directory, and hostile bytes.
    assert!(from_list(&universe(root), &list_dir.path().join("missing.txt")).is_err());
    assert!(from_list(&universe(root), list_dir.path()).is_err());
    fs::write(&list, b"\xf8\xfe\x00app.py\x00\x1b[31m\x00").unwrap();
    let set = from_list(&universe(root), &list).unwrap();
    assert_eq!(set.files.len(), 1);
    assert_eq!(set.stats.invalid_entries, 1);
    assert_eq!(set.stats.unmatched_entries, 1);
}

#[test]
fn a_changed_file_list_may_hold_names_as_git_quotes_them() {
    let dir = repository();
    let root = dir.path();
    let mut names = vec!["gesch\u{e4}ft/app.py", "\u{65e5}\u{672c}.js"];
    if cfg!(unix) {
        names.push("a \"quoted\"\tname\\here.py");
    }
    for name in &names {
        write(root, name, "x = 1\n");
    }
    git(root, &["add", "-A"]);
    let list_dir = tempfile::tempdir().unwrap();
    let list = list_dir.path().join("changed.txt");
    // The list a CI job makes, with Git's own quoting.
    let args = [
        "-c",
        "core.quotePath=true",
        "diff",
        "--cached",
        "--name-only",
        "-z",
    ];
    let listed = git(root, &args[..5]);
    assert!(listed.starts_with('"'), "Git quotes these names: {listed}");
    let mut expected: Vec<String> = names.iter().map(|n| n.to_string()).collect();
    expected.sort();
    for list_of_names in [listed, git(root, &args)] {
        fs::write(&list, list_of_names).unwrap();
        let set = from_list(&universe(root), &list).unwrap();
        assert_eq!(set.files.keys().cloned().collect::<Vec<_>>(), expected);
        assert_eq!(set.stats.unmatched_entries + set.stats.invalid_entries, 0);
    }

    // An entry that only looks quoted is taken as it stands, and named like any other entry.
    let broken = "\"kept.py\nlater.py\n\"ke\\pt.py\"\n\"app\"x.py\"\n\"no\\303\\244.py\"\n";
    fs::write(&list, broken).unwrap();
    let set = from_list(&universe(root), &list).unwrap();
    assert_eq!(set.files.keys().collect::<Vec<_>>(), ["later.py"]);
    assert_eq!(
        set.unmatched,
        ["\"kept.py", "\"ke\\pt.py\"", "\"app\"x.py\"", "no\u{e4}.py"]
    );
}

#[test]
fn a_changed_file_list_may_begin_with_a_byte_order_mark() {
    let dir = repository();
    let root = dir.path();
    write(root, "gesch\u{e4}ft/app.py", "x = 1\n");
    let list_dir = tempfile::tempdir().unwrap();
    let list = list_dir.path().join("changed.txt");
    let text = "app.py\r\n\"gesch\\303\\244ft/app.py\"\r\ngone.py\r\n";
    let wide = |order: fn(u16) -> [u8; 2]| -> Vec<u8> {
        std::iter::once(0xFEFF)
            .chain(text.encode_utf16())
            .flat_map(order)
            .collect()
    };
    for bytes in [
        [b"\xef\xbb\xbf", text.as_bytes()].concat(),
        wide(u16::to_le_bytes),
        wide(u16::to_be_bytes),
    ] {
        fs::write(&list, &bytes).unwrap();
        let set = from_list(&universe(root), &list).unwrap();
        assert_eq!(
            set.files.keys().collect::<Vec<_>>(),
            ["app.py", "gesch\u{e4}ft/app.py"]
        );
        assert_eq!(set.unmatched, ["gone.py"]);
    }

    // A list that ends within a character, and one with half of a pair: the entry names no file.
    let mut cut = wide(u16::to_le_bytes);
    cut.truncate(cut.len() - 4);
    cut.extend(0xD800u16.to_le_bytes());
    cut.push(b'x');
    fs::write(&list, &cut).unwrap();
    let set = from_list(&universe(root), &list).unwrap();
    assert_eq!(set.files.len(), 2);
    assert_eq!(set.unmatched, ["gone.py\u{fffd}\u{fffd}"]);
}
