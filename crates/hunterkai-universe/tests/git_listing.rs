//! Git's listing of a repository's index guiding the walk (`hunterkai_universe::listing`): on
//! real repositories made here, in temporary directories, no ignore rule may hide a tracked file,
//! and otherwise the universe must equal that of a trusted walk alone except for the documented
//! differences (a skipped directory that holds no tracked path and is the repository's `.git` or
//! ignored as a whole is not counted, and nothing below it has a row), on ordinary trees, on the
//! repository's fixtures and on hostile repositories (whose index, shared index or nested
//! pointers must never make anything outside the root be read, nor make anything wait). It must
//! fall back to the walk, saying why, whenever Git cannot be used.

// Integration tests are test code: panicking on a broken fixture is the right failure.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use hunterkai_core::config::ScanConfig;
use hunterkai_core::ledger::{FileStatus, SkipRule, UniverseKind};
use hunterkai_universe::{
    GitListing, GitListingOptions, Limits, Universe, UniverseOptions, WalkReason,
    enumerate_with_options,
};
use sha1::{Digest, Sha1};

/// Git's program name on this platform.
const GIT: &str = if cfg!(windows) { "git.exe" } else { "git" };

/// The Git these tests drive: the first on the search path. The tests need it, as CI has it.
fn git_program() -> PathBuf {
    let path = std::env::var_os("PATH").expect("a search path");
    std::env::split_paths(&path)
        .map(|d| d.join(GIT))
        .find(|p| p.is_file())
        .expect("git must be installed to test Git's listing")
}

/// Run Git in `dir` as a developer would, with no user or system configuration, feeding it
/// `input`; returns its standard output. This is the test's own Git, not HunterKai's.
///
/// Automatic maintenance is off: after a commit, Git may start it in the background, and its lock
/// file can appear in the repository metadata while a test counts that directory's files.
fn git_with_input(dir: &Path, args: &[&str], input: &[u8]) -> String {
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
            "-c",
            "protocol.file.allow=always",
            "-c",
            "gc.auto=0",
            "-c",
            "maintenance.auto=false",
        ])
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    {
        use std::io::Write;
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(input).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn git(dir: &Path, args: &[&str]) -> String {
    git_with_input(dir, args, b"")
}

fn write(root: &Path, rel: &str, content: &str) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, content).unwrap();
}

/// A new repository at `root` holding everything written so far, committed.
fn commit_all(root: &Path) {
    git(root, &["init", "-q", "."]);
    git(root, &["add", "-A"]);
    git(root, &["commit", "-q", "-m", "tree"]);
}

/// Installed dependencies the way a package manager leaves them: many directories, ignored.
fn install_dependencies(root: &Path, dir: &str, packages: usize) {
    for p in 0..packages {
        for sub in ["lib", "dist/esm", "types"] {
            write(
                root,
                &format!("{dir}/pkg{p}/{sub}/index.js"),
                "module.exports = 1;\n",
            );
        }
        write(root, &format!("{dir}/pkg{p}/package.json"), "{}\n");
    }
}

/// A Python virtual environment the way `venv` leaves one.
fn make_virtual_env(root: &Path, dir: &str) {
    write(root, &format!("{dir}/pyvenv.cfg"), "home = /usr/bin\n");
    write(root, &format!("{dir}/bin/activate"), "# activate\n");
    write(
        root,
        &format!("{dir}/lib/python3.12/site-packages/pkg/__init__.py"),
        "x = 1\n",
    );
}

fn options(git: bool) -> UniverseOptions {
    UniverseOptions {
        git: GitListingOptions {
            enabled: git,
            git: Some(git_program()),
            ..GitListingOptions::default()
        },
        ..UniverseOptions::default()
    }
}

/// The universe of a trusted scan: without an index, it applies the ignore rules as they are.
fn universe_with(root: &Path, options: &UniverseOptions) -> Universe {
    universe_of(root, true, options)
}

fn universe_of(root: &Path, trusted: bool, options: &UniverseOptions) -> Universe {
    let config = ScanConfig {
        trusted,
        ..ScanConfig::default()
    };
    enumerate_with_options(root, &config, options).unwrap()
}

/// True when the file waits for analysis, false when an ignore rule left it out.
fn analysed(u: &Universe, path: &str) -> bool {
    match &u
        .get(path)
        .unwrap_or_else(|| panic!("no row for {path}"))
        .status
    {
        None => true,
        Some(FileStatus::Skipped {
            rule: SkipRule::GitIgnored,
        }) => false,
        other => panic!("{path}: {other:?}"),
    }
}

/// The walk alone, and the walk with Git's listing.
fn both(root: &Path) -> (Universe, Universe) {
    let walk = universe_with(root, &options(false));
    assert_eq!(walk.kind, UniverseKind::Filesystem);
    assert!(matches!(
        walk.git,
        GitListing::Walked {
            reason: WalkReason::TurnedOff,
            ..
        }
    ));
    (walk, universe_with(root, &options(true)))
}

/// Assert that `git` is `walk` but for the documented differences, and return the directories
/// it did not count, sorted.
fn assert_equivalent(walk: &Universe, git: &Universe) -> Vec<String> {
    assert_eq!(git.kind, UniverseKind::Git, "{:?}", git.git);
    let uncounted: Vec<String> = git
        .skipped_dirs
        .iter()
        .filter(|d| d.uncounted)
        .map(|d| d.path.clone())
        .collect();
    let below_uncounted = |p: &str| uncounted.iter().any(|d| p.starts_with(&format!("{d}/")));
    // File rows: the same, but for the rows of directories below an uncounted one, which only
    // counting them produced.
    let walk_rows: Vec<_> = walk
        .files
        .iter()
        .filter(|f| !(f.flags.directory && below_uncounted(&f.path)))
        .collect();
    let git_rows: Vec<_> = git.files.iter().collect();
    assert_eq!(walk_rows, git_rows);
    assert_eq!(walk.ignore_files, git.ignore_files);
    // Directory rows: the same paths and rules; counts differ only where Git did not count.
    let shape = |u: &Universe| -> Vec<(String, SkipRule)> {
        u.skipped_dirs
            .iter()
            .map(|d| (d.path.clone(), d.rule))
            .collect()
    };
    assert_eq!(shape(walk), shape(git));
    for (w, g) in walk.skipped_dirs.iter().zip(&git.skipped_dirs) {
        assert!(!w.uncounted, "{}", w.path);
        if g.uncounted {
            assert_eq!(g.files, 0, "{}", g.path);
        } else {
            assert_eq!(g.files, w.files, "{}", g.path);
        }
    }
    match &git.git {
        GitListing::Listed { uncounted_dirs, .. } => {
            assert_eq!(*uncounted_dirs, uncounted.len() as u64);
        }
        other => panic!("Git did not list the tree: {other:?}"),
    }
    assert_eq!(
        git.is_complete(),
        walk.is_complete() && uncounted.is_empty()
    );
    uncounted
}

fn walked_because(u: &Universe) -> WalkReason {
    assert_eq!(u.kind, UniverseKind::Filesystem);
    assert!(u.skipped_dirs.iter().all(|d| !d.uncounted));
    match &u.git {
        GitListing::Walked { reason, .. } => *reason,
        other => panic!("expected the walk alone: {other:?}"),
    }
}

/// A JavaScript and Python project with tracked code, committed and installed dependencies,
/// ignored build output, untracked work and ignored files.
fn project(root: &Path) {
    write(
        root,
        ".gitignore",
        "node_modules/\ndist/\n.venv/\n*.log\n__pycache__/\n",
    );
    write(root, "src/app.js", "const x = 1;\n");
    write(root, "src/lib/util.ts", "export const y = 2;\n");
    write(root, "api/main.py", "import os\n");
    write(root, "README.md", "readme\n");
    // A dependency committed into the repository: Git lists it, so it is counted.
    write(
        root,
        "jspm_packages/left-pad/index.js",
        "module.exports = 1;\n",
    );
    write(root, "jspm_packages/left-pad/package.json", "{}\n");
    commit_all(root);
    // Installed and built afterwards: ignored, never listed by Git.
    install_dependencies(root, "node_modules", 12);
    install_dependencies(root, "dist", 2);
    make_virtual_env(root, ".venv");
    write(root, "api/__pycache__/main.cpython-312.pyc", "\0\0");
    // Ignored files in a directory Git otherwise lists, and a directory of ignored files only.
    write(root, "src/debug.log", "log\n");
    write(root, "logs/run.log", "log\n");
    // Untracked work Git does not ignore, including a dependency directory that is not ignored.
    write(root, "src/new_feature.js", "let z = 3;\n");
    install_dependencies(root, "bower_components", 1);
}

#[test]
fn git_listing_leaves_only_unlisted_skipped_directories_uncounted() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    project(root);
    let (walk, git) = both(root);
    let uncounted = assert_equivalent(&walk, &git);
    assert_eq!(
        uncounted,
        vec![".git", ".venv", "api/__pycache__", "dist", "node_modules"]
    );
    let dir_row =
        |u: &Universe, p: &str| u.skipped_dirs.iter().find(|d| d.path == p).unwrap().clone();
    // Rules are the walk's: installed dependencies are vendored, build output ignored.
    assert_eq!(dir_row(&git, "node_modules").rule, SkipRule::Vendored);
    assert_eq!(dir_row(&git, ".venv").rule, SkipRule::Vendored);
    assert_eq!(dir_row(&git, "dist").rule, SkipRule::GitIgnored);
    assert_eq!(dir_row(&git, ".git").rule, SkipRule::VcsMetadata);
    assert_eq!(dir_row(&walk, "node_modules").files, 12 * 4);
    // Directories Git lists files in are counted as the walk counts them.
    assert_eq!(dir_row(&git, "jspm_packages").files, 2);
    assert_eq!(dir_row(&git, "bower_components").files, 4);
    // Ignored files keep their rows.
    for p in ["src/debug.log", "logs/run.log"] {
        assert_eq!(
            git.get(p).unwrap().status,
            Some(FileStatus::Skipped {
                rule: SkipRule::GitIgnored
            }),
            "{p}"
        );
    }
    // The universe counts the repository's files only, and says so in the ledger rows.
    assert!(git.file_count() < walk.file_count());
    let rows: Vec<(String, String, u64)> = git
        .git
        .layer_rows()
        .into_iter()
        .map(|r| (r.name, r.state, r.work))
        .collect();
    assert_eq!(
        rows[1],
        ("universe:uncounted-directories".into(), "ran".into(), 5)
    );
    assert_eq!(rows[0].0, "universe:git");
    // The tracked paths only: untracked work is never asked about.
    assert_eq!(rows[0].2, 7, "{rows:?}");
    // The same tree gives the same universe.
    assert_eq!(universe_with(root, &options(true)), git);
}

#[test]
fn no_ignore_rule_hides_a_file_the_index_lists() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let tracked = [
        ("app/admin.local.py", "x = 1\n"),
        ("build/handler.js", "x\n"),
        ("build/deep/more/route.ts", "x\n"),
        ("tools/deploy", "#!/usr/bin/env python3\nx = 1\n"),
        ("settings.json", "{}\n"),
    ];
    for (path, content) in tracked {
        write(root, path, content);
    }
    write(root, "app/views.py", "x = 1\n");
    commit_all(root);
    // The rules arrive with, or after, the files they match.
    write(
        root,
        ".gitignore",
        "*.local.py\nbuild/\n/tools/deploy\n/settings.json\ndata/\n",
    );
    // An ignore file inside an ignored folder brings nothing back, as in Git.
    write(root, "build/.gitignore", "!*\n");
    let untracked = [
        "app/mine.local.py",
        "build/out.js",
        "build/deep/chunk.js",
        "build/deep/more/chunk.js",
    ];
    for path in untracked {
        write(root, path, "x\n");
    }
    write(root, "build/chunks/a/one.js", "x\n");
    write(root, "data/table.csv", "1,2\n");
    write(root, "data/load.py", "x = 1\n");

    // With the index, trust does not matter: what the repository holds is analysed, and what it
    // does not hold stays ignored.
    for trusted in [true, false] {
        let u = universe_of(root, trusted, &options(true));
        assert_eq!(u.kind, UniverseKind::Git, "{:?}", u.git);
        for (path, _) in tracked {
            assert!(analysed(&u, path), "{path} is tracked");
        }
        for path in untracked {
            assert!(!analysed(&u, path), "{path} is not tracked");
        }
        let dirs: Vec<(&str, SkipRule, bool)> = u
            .skipped_dirs
            .iter()
            .map(|d| (d.path.as_str(), d.rule, d.uncounted))
            .collect();
        assert_eq!(
            dirs,
            [
                (".git", SkipRule::VcsMetadata, true),
                ("build/chunks", SkipRule::GitIgnored, true),
                ("data", SkipRule::GitIgnored, true),
            ]
        );
        assert!(
            u.ignore_files.iter().all(|f| f.path != "build/.gitignore"),
            "{:?}",
            u.ignore_files
        );
    }

    // Without it, a trusted scan applies the rules, and an untrusted one analyses all code.
    let u = universe_of(root, true, &options(false));
    for path in ["app/admin.local.py", "tools/deploy", "settings.json"] {
        assert!(!analysed(&u, path), "{path}");
    }
    for dir in ["build", "data"] {
        let row = u.skipped_dirs.iter().find(|d| d.path == dir).unwrap();
        assert_eq!(row.rule, SkipRule::GitIgnored, "{dir}");
    }
    let u = universe_of(root, false, &options(false));
    let code = tracked.iter().map(|(path, _)| *path).chain(untracked);
    for path in code.chain(["build/chunks/a/one.js", "data/load.py"]) {
        assert_eq!(analysed(&u, path), path != "settings.json", "{path}");
    }
    assert!(!analysed(&u, "data/table.csv"));
}

/// A repository found in the tree is not described by the root's index: an untrusted scan
/// analyses the code its own ignore rules match.
#[test]
fn the_index_says_nothing_about_another_repository_in_the_tree() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(root, "app.py", "x = 1\n");
    write(root, ".gitignore", "*.local.py\n");
    write(root, "mine.local.py", "x = 1\n");
    commit_all(root);
    let inner = root.join("inner");
    write(&inner, "main.py", "x = 1\n");
    write(&inner, "hidden.js", "x\n");
    write(&inner, "out/chunk.js", "x\n");
    commit_all(&inner);
    write(&inner, ".gitignore", "hidden.js\nout/\n");
    for trusted in [true, false] {
        let u = universe_of(root, trusted, &options(true));
        assert!(!analysed(&u, "mine.local.py"));
        assert_eq!(analysed(&u, "inner/hidden.js"), !trusted);
        assert_eq!(u.get("inner/out/chunk.js").is_some(), !trusted);
        assert!(analysed(&u, "inner/main.py"));
    }
}

/// An ignore rule that matches the folder of a submodule leaves the submodule's own row.
#[test]
fn an_ignored_submodule_is_a_submodule() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(root, ".gitignore", "mods/\n");
    write(root, "app.py", "x = 1\n");
    commit_all(root);
    let empty_tree_commit = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
    for name in ["mods/sub", "mods/plain"] {
        let entry = format!("160000,{empty_tree_commit},{name}");
        git(root, &["update-index", "--add", "--cacheinfo", &entry]);
    }
    write(root, "mods/sub/.git", "gitdir: ../../.git/modules/sub\n");
    write(root, "mods/sub/lib.py", "x = 1\n");
    // A folder in the place of a submodule, without a repository.
    write(root, "mods/plain/lib.py", "x = 1\n");
    write(root, "mods/other/lib.py", "x = 1\n");
    let u = universe_with(root, &options(true));
    let rule = |p: &str| u.skipped_dirs.iter().find(|d| d.path == p).unwrap().rule;
    assert_eq!(rule("mods/sub"), SkipRule::Submodule);
    assert_eq!(rule("mods/other"), SkipRule::GitIgnored);
    assert!(analysed(&u, "mods/plain/lib.py"));
}

#[test]
fn the_repository_fixtures_list_the_same_with_git() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("fixtures");
    copy_tree(&fixtures, &root);
    commit_all(&root);
    // Ignored from now on: the committed fixtures stay tracked.
    write(&root, ".gitignore", "node_modules/\n.venv/\n");
    install_dependencies(&root, "js/sql-injection/node_modules", 3);
    make_virtual_env(&root, "python/sql-injection/.venv");
    let (walk, git) = both(&root);
    let uncounted = assert_equivalent(&walk, &git);
    assert!(uncounted.contains(&".git".to_string()), "{uncounted:?}");
    assert!(
        uncounted.contains(&"js/sql-injection/node_modules".to_string()),
        "{uncounted:?}"
    );
    // Committed vendored fixtures stay counted.
    assert!(
        git.skipped_dirs
            .iter()
            .any(|d| d.rule == SkipRule::Vendored && !d.uncounted && d.files > 0),
        "{:?}",
        git.skipped_dirs
    );
}

/// Copy a directory tree (regular files and directories; links are copied as links on Unix).
fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    let mut stack = vec![(from.to_path_buf(), to.to_path_buf())];
    while let Some((src, dst)) = stack.pop() {
        for entry in fs::read_dir(&src).unwrap() {
            let entry = entry.unwrap();
            let ty = entry.file_type().unwrap();
            let target = dst.join(entry.file_name());
            if ty.is_dir() {
                fs::create_dir_all(&target).unwrap();
                stack.push((entry.path(), target));
            } else if ty.is_file() {
                fs::copy(entry.path(), &target).unwrap();
            } else {
                #[cfg(unix)]
                if ty.is_symlink() {
                    let link = fs::read_link(entry.path()).unwrap();
                    std::os::unix::fs::symlink(link, &target).unwrap();
                }
            }
        }
    }
}

#[test]
fn submodules_and_nested_repositories_are_counted_as_the_walk_counts_them() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(root, ".gitignore", "node_modules/\n");
    write(root, "app.py", "x = 1\n");
    commit_all(root);
    // A submodule's entry (a gitlink) and its checkout, a `.git` file pointing into the
    // superproject, with installed dependencies of its own.
    let empty_tree_commit = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
    git(
        root,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{empty_tree_commit},mods/sub"),
        ],
    );
    write(root, "mods/sub/.git", "gitdir: ../../.git/modules/sub\n");
    write(root, "mods/sub/lib.py", "y = 2\n");
    install_dependencies(root, "mods/sub/node_modules", 2);
    // A repository cloned inside the tree: Git lists it as one entry and never looks inside.
    let inner = root.join("inner");
    write(&inner, "main.py", "z = 3\n");
    write(&inner, ".gitignore", "node_modules/\n");
    commit_all(&inner);
    install_dependencies(&inner, "node_modules", 2);
    // An ignored dependency tree of the outer repository.
    install_dependencies(root, "node_modules", 2);

    let (walk, git) = both(root);
    let uncounted = assert_equivalent(&walk, &git);
    assert_eq!(uncounted, vec![".git", "node_modules"]);
    let row = |p: &str| git.skipped_dirs.iter().find(|d| d.path == p).unwrap();
    assert_eq!(row("mods/sub").rule, SkipRule::Submodule);
    assert_eq!(row("mods/sub").files, 1 + 1 + 2 * 4);
    assert!(!row("inner/.git").uncounted);
    assert!(!row("inner/node_modules").uncounted);
    assert_eq!(row("inner/node_modules").files, 2 * 4);
}

#[test]
fn sparse_checkouts_and_files_missing_from_disk_change_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(root, ".gitignore", "node_modules/\n");
    write(root, "src/app.py", "x = 1\n");
    write(root, "docs/guide.md", "guide\n");
    write(root, "node_modules/kept/index.js", "1\n");
    git(root, &["init", "-q", "."]);
    // A dependency file committed by force, then a file outside the checkout.
    git(root, &["add", "-A"]);
    git(root, &["add", "-f", "node_modules/kept/index.js"]);
    git(root, &["commit", "-q", "-m", "tree"]);
    git(root, &["update-index", "--skip-worktree", "docs/guide.md"]);
    fs::remove_dir_all(root.join("docs")).unwrap();
    install_dependencies(root, "node_modules", 2);
    let (walk, git_u) = both(root);
    // `node_modules` holds a tracked file: it is counted, with the installed files too.
    let uncounted = assert_equivalent(&walk, &git_u);
    assert_eq!(uncounted, vec![".git"]);
    assert!(git_u.get("docs/guide.md").is_none());

    // A sparse index needs objects Git is not given: the walk runs alone, and says why.
    write(root, "lib/extra.py", "y = 2\n");
    git(root, &["add", "lib/extra.py"]);
    git(root, &["commit", "-q", "-m", "lib"]);
    git(root, &["sparse-checkout", "init", "--cone"]);
    git(root, &["sparse-checkout", "set", "src"]);
    git(root, &["config", "index.sparse", "true"]);
    git(root, &["sparse-checkout", "reapply"]);
    let sparse = universe_with(root, &options(true));
    let walk = universe_with(root, &options(false));
    match &sparse.git {
        GitListing::Walked { reason, .. } => {
            assert_eq!(*reason, WalkReason::GitFailed);
            assert_eq!(sparse.files, walk.files);
            assert_eq!(sparse.skipped_dirs, walk.skipped_dirs);
        }
        GitListing::Listed { .. } => {
            assert_equivalent(&walk, &sparse);
        }
    }
}

/// Write a Git index (version 2) holding `entries` (name, mode), each with the empty blob.
fn write_index(path: &Path, entries: &[(Vec<u8>, u32)]) {
    let mut sorted: Vec<&(Vec<u8>, u32)> = entries.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let empty_blob: [u8; 20] = [
        0xe6, 0x9d, 0xe2, 0x9b, 0xb2, 0xd1, 0xd6, 0x43, 0x4b, 0x8b, 0x29, 0xae, 0x77, 0x5a, 0xd8,
        0xc2, 0xe4, 0x8c, 0x53, 0x91,
    ];
    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(b"DIRC");
    out.extend_from_slice(&2u32.to_be_bytes());
    out.extend_from_slice(&(sorted.len() as u32).to_be_bytes());
    for (name, mode) in sorted {
        let start = out.len();
        for _ in 0..6 {
            out.extend_from_slice(&0u32.to_be_bytes()); // ctime, mtime, dev, ino
        }
        out.extend_from_slice(&mode.to_be_bytes());
        for _ in 0..3 {
            out.extend_from_slice(&0u32.to_be_bytes()); // uid, gid, size
        }
        out.extend_from_slice(&empty_blob);
        let flags = name.len().min(0xFFF) as u16;
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(name);
        // At least one NUL, padding the entry to a multiple of eight bytes.
        let len = out.len() - start;
        let padded = (len + 8) & !7;
        out.resize(start + padded, 0);
    }
    let digest = Sha1::digest(&out);
    out.extend_from_slice(&digest);
    fs::write(path, out).unwrap();
}

#[test]
fn a_hostile_index_reads_nothing_outside_the_root_and_only_makes_directories_counted() {
    let base = tempfile::tempdir().unwrap();
    let outside = base.path().join("outside");
    write(&outside, "secret.py", "never listed\n");
    let root = base.path().join("repo");
    write(&root, ".gitignore", "node_modules/\nbuild/\n");
    write(&root, "src/app.py", "x = 1\n");
    install_dependencies(&root, "node_modules", 2);
    install_dependencies(&root, "build", 1);
    git(&root, &["init", "-q", "."]);
    let long = format!("deep/{}/x.py", "d".repeat(5000));
    let mut entries: Vec<(Vec<u8>, u32)> = vec![
        (b"../outside/secret.py".to_vec(), 0o100644),
        (b"/etc/passwd".to_vec(), 0o100644),
        (b"a/../b.py".to_vec(), 0o100644),
        (b"node_modules/../../escape.py".to_vec(), 0o100644),
        (b"./build/x.js".to_vec(), 0o100644),
        (b"src//twice.py".to_vec(), 0o100644),
        (b"C:/windows/x.py".to_vec(), 0o100644),
        (b"bad\xff/x.py".to_vec(), 0o100644),
        (long.into_bytes(), 0o100644),
        // Git's own directory, named by a crafted index: it only makes `.git` counted.
        (b".git/hooks/pre-commit".to_vec(), 0o100755),
        // A link leaving the tree, and a path through it.
        (b"escape".to_vec(), 0o120000),
        (b"escape/inside.py".to_vec(), 0o100644),
        (b".gitignore".to_vec(), 0o100644),
        (b"src/app.py".to_vec(), 0o100644),
    ];
    entries.dedup();
    write_index(&root.join(".git/index"), &entries);
    let made_link = {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, root.join("escape")).is_ok()
        }
        #[cfg(not(unix))]
        {
            false
        }
    };
    let (walk, git_u) = both(&root);
    let uncounted = assert_equivalent(&walk, &git_u);
    // `.git` is counted because the index names a path in it; nothing else hostile matched.
    assert_eq!(uncounted, vec!["build", "node_modules"]);
    // Every row is a path inside the root.
    for f in &git_u.files {
        assert!(
            !f.path.starts_with('/') && !f.path.split('/').any(|c| c == ".."),
            "{}",
            f.path
        );
        assert!(f.abs.starts_with(&git_u.root), "{}", f.abs.display());
    }
    assert!(git_u.files.iter().all(|f| !f.path.contains("secret")));
    if made_link {
        assert_eq!(
            git_u.get("escape").unwrap().status,
            Some(FileStatus::Skipped {
                rule: SkipRule::OutOfTreeSymlink
            })
        );
    }
}

#[test]
fn names_that_differ_only_in_case_match_and_count() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(root, ".gitignore", "node_modules/\nbuild/\n");
    write(root, "src/app.py", "x = 1\n");
    install_dependencies(root, "node_modules", 2);
    install_dependencies(root, "build", 1);
    commit_all(root);
    // The index spells the installed directory with other letters: as on a case-insensitive
    // file system, it matches, and the directory is counted.
    let empty_blob = "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391";
    git(
        root,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("100644,{empty_blob},Node_Modules/pkg0/lib/index.js"),
        ],
    );
    let (walk, git_u) = both(root);
    let uncounted = assert_equivalent(&walk, &git_u);
    assert_eq!(uncounted, vec![".git", "build"]);
}

#[cfg(target_os = "linux")]
#[test]
fn names_that_are_not_unicode_are_counted() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(root, ".gitignore", "node_modules/\n");
    write(root, "app.py", "x = 1\n");
    let odd = root.join(OsStr::from_bytes(b"odd\xffdir"));
    fs::create_dir_all(odd.join("node_modules/pkg")).unwrap();
    fs::write(odd.join("node_modules/pkg/index.js"), "1\n").unwrap();
    fs::write(odd.join("main.py"), "y = 2\n").unwrap();
    commit_all(root);
    let (walk, git_u) = both(root);
    let uncounted = assert_equivalent(&walk, &git_u);
    // Ignored, and under a name Git's listing cannot be matched with: counted like the walk.
    assert_eq!(uncounted, vec![".git"]);
    assert!(
        git_u
            .skipped_dirs
            .iter()
            .any(|d| d.path.ends_with("/node_modules") && d.files == 1)
    );
}

/// The index cannot be asked about a name that is not Unicode, so an ignore rule hides no code
/// with one.
#[cfg(target_os = "linux")]
#[test]
fn ignored_code_with_a_name_that_is_not_unicode_is_analysed() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(root, "app.py", "x = 1\n");
    fs::write(root.join(OsStr::from_bytes(b"odd\xff.py")), "x = 1\n").unwrap();
    fs::write(root.join(OsStr::from_bytes(b"odd\xff.txt")), "x\n").unwrap();
    commit_all(root);
    write(root, ".gitignore", "odd*\n");
    let (walk, git_u) = both(root);
    assert!(!analysed(&walk, "odd\u{fffd}.py"));
    assert!(analysed(&git_u, "odd\u{fffd}.py"));
    assert!(!analysed(&git_u, "odd\u{fffd}.txt"));
}

#[test]
fn a_large_index_lists_within_its_bounds() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(root, ".gitignore", "node_modules/\n");
    write(root, "src/app.py", "x = 1\n");
    install_dependencies(root, "node_modules", 2);
    commit_all(root);
    // 20,000 tracked paths, absent from disk (a sparse checkout's, say).
    let empty_blob = "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391";
    let mut info = String::new();
    for i in 0..20_000 {
        info.push_str(&format!("100644 {empty_blob}\tbig/d{}/f{i}.py\n", i % 100));
    }
    git_with_input(root, &["update-index", "--index-info"], info.as_bytes());
    let (walk, git_u) = both(root);
    assert_eq!(
        assert_equivalent(&walk, &git_u),
        vec![".git", "node_modules"]
    );
    match git_u.git {
        GitListing::Listed { paths, .. } => assert!(paths > 20_000),
        ref other => panic!("{other:?}"),
    }

    // Past the entry bound, the output cap or the index cap, the walk runs alone, capped.
    let bounded = |opts: UniverseOptions| walked_because(&universe_with(root, &opts));
    let mut few_entries = options(true);
    few_entries.limits = Limits {
        max_entries: 1_000,
        ..Limits::default()
    };
    assert_eq!(bounded(few_entries), WalkReason::OutputTooLarge);
    let mut small_output = options(true);
    small_output.git.max_output_bytes = 4096;
    assert_eq!(bounded(small_output), WalkReason::OutputTooLarge);
    let mut small_index = options(true);
    small_index.git.max_index_bytes = 64;
    assert_eq!(bounded(small_index), WalkReason::IndexTooLarge);
    let mut no_time = options(true);
    no_time.git.time_limit = Duration::ZERO;
    assert_eq!(bounded(no_time), WalkReason::TimedOut);
    for reason in [
        WalkReason::OutputTooLarge,
        WalkReason::IndexTooLarge,
        WalkReason::TimedOut,
    ] {
        assert_eq!(reason.state(), "capped");
    }
}

#[test]
fn the_walk_runs_alone_and_says_why_when_git_cannot_be_used() {
    let base = tempfile::tempdir().unwrap();
    let tree = |name: &str| {
        let root = base.path().join(name);
        write(&root, "app.py", "x = 1\n");
        install_dependencies(&root, "node_modules", 1);
        root
    };
    let walk_alone = |root: &Path, opts: &UniverseOptions| {
        let u = universe_with(root, opts);
        let walk = universe_with(root, &options(false));
        assert_eq!(u.files, walk.files);
        assert_eq!(u.skipped_dirs, walk.skipped_dirs);
        walked_because(&u)
    };

    let plain = tree("plain");
    assert_eq!(walk_alone(&plain, &options(true)), WalkReason::NoRepository);

    let never_staged = tree("never-staged");
    git(&never_staged, &["init", "-q", "."]);
    assert_eq!(
        walk_alone(&never_staged, &options(true)),
        WalkReason::NoRepository
    );

    let pointer = tree("pointer");
    write(&pointer, ".git", "gitdir: /elsewhere/.git/worktrees/x\n");
    assert_eq!(
        walk_alone(&pointer, &options(true)),
        WalkReason::RepositoryElsewhere
    );

    let garbage = tree("garbage");
    commit_all(&garbage);
    fs::write(garbage.join(".git/index"), b"DIRC garbage").unwrap();
    let u = universe_with(&garbage, &options(true));
    assert_eq!(walked_because(&u), WalkReason::GitFailed);
    let message = u.git.fallback_message().unwrap();
    assert!(message.contains("walking every directory"), "{message}");
    assert!(!message.chars().any(char::is_control), "{message}");

    let format = tree("format");
    commit_all(&format);
    let config = fs::read_to_string(format.join(".git/config")).unwrap();
    fs::write(
        format.join(".git/config"),
        format!("{config}[extensions]\n\tobjectformat = md5\n"),
    )
    .unwrap();
    assert_eq!(
        walk_alone(&format, &options(true)),
        WalkReason::UnsupportedRepository
    );

    let repo = tree("repo");
    commit_all(&repo);
    let mut missing = options(true);
    missing.git.git = Some(base.path().join("missing").join(GIT));
    assert_eq!(walk_alone(&repo, &missing), WalkReason::GitNotFound);
    // A Git program inside the scanned tree is never run.
    write(&repo, &format!("tools/{GIT}"), "not a program\n");
    let mut planted = options(true);
    planted.git.git = Some(repo.join("tools").join(GIT));
    assert_eq!(walk_alone(&repo, &planted), WalkReason::GitNotFound);
    assert_eq!(walk_alone(&repo, &options(false)), WalkReason::TurnedOff);
    // The same repository, Git allowed: listed.
    let listed = universe_with(&repo, &options(true));
    assert_eq!(listed.kind, UniverseKind::Git);
    for (reason, state) in [
        (WalkReason::NoRepository, "skipped"),
        (WalkReason::RepositoryElsewhere, "skipped"),
        (WalkReason::GitFailed, "unavailable"),
        (WalkReason::GitNotFound, "unavailable"),
        (WalkReason::UnsupportedRepository, "unavailable"),
    ] {
        assert_eq!(reason.state(), state, "{reason:?}");
    }

    #[cfg(unix)]
    {
        let linked = tree("linked-index");
        commit_all(&linked);
        let index = linked.join(".git/index");
        fs::rename(&index, linked.join(".git/index.real")).unwrap();
        std::os::unix::fs::symlink(linked.join(".git/index.real"), &index).unwrap();
        assert_eq!(
            walk_alone(&linked, &options(true)),
            WalkReason::UnsupportedRepository
        );
    }
}

#[test]
fn skipped_directories_are_uncounted_only_when_ignored_or_the_repository_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        ".gitignore",
        "/node_modules/\n/excluded-ignored/\n/.hg/\n/old-svn/.svn/\n",
    );
    write(root, "src/app.py", "x = 1\n");
    commit_all(root);
    // Ignored: never listed by Git, so not counted.
    install_dependencies(root, "node_modules", 2);
    install_dependencies(root, "excluded-ignored", 1);
    write(root, ".hg/store/data", "x\n");
    write(root, "old-svn/.svn/entries", "x\n");
    // Not ignored: Git would list their untracked files, so they are counted.
    install_dependencies(root, "web/node_modules", 1);
    install_dependencies(root, "excluded-kept", 1);
    write(root, "other/.svn/entries", "x\n");
    let config = ScanConfig {
        excludes: vec!["excluded-*".to_string()],
        ..ScanConfig::default()
    };
    let walk =
        enumerate_with_options(root, &config, &options(false)).expect("the walk lists the tree");
    let git_u = enumerate_with_options(root, &config, &options(true)).expect("Git lists the tree");
    let uncounted = assert_equivalent(&walk, &git_u);
    assert_eq!(
        uncounted,
        vec![
            ".git",
            ".hg",
            "excluded-ignored",
            "node_modules",
            "old-svn/.svn"
        ]
    );
    let rule = |p: &str| {
        git_u
            .skipped_dirs
            .iter()
            .find(|d| d.path == p)
            .unwrap()
            .rule
    };
    assert_eq!(rule("excluded-ignored"), SkipRule::UserExclude);
    assert_eq!(rule("excluded-kept"), SkipRule::UserExclude);
    assert_eq!(rule(".hg"), SkipRule::VcsMetadata);
    assert_eq!(rule("web/node_modules"), SkipRule::Vendored);

    // Ignore files the walk does not apply (over its budget here) ignore nothing: every skipped
    // directory but `.git` is counted.
    let mut tight = options(true);
    tight.limits.max_ignore_bytes = 1;
    let tight_walk = {
        let mut o = tight.clone();
        o.git.enabled = false;
        enumerate_with_options(root, &config, &o).unwrap()
    };
    let tight_git = enumerate_with_options(root, &config, &tight).unwrap();
    assert_eq!(assert_equivalent(&tight_walk, &tight_git), vec![".git"]);
}

/// Make a FIFO at `path` (Unix only).
#[cfg(unix)]
fn fifo(path: &Path) {
    let status = Command::new("mkfifo").arg(path).status().unwrap();
    assert!(status.success(), "mkfifo {}", path.display());
}

#[cfg(unix)]
#[test]
fn git_never_looks_at_the_working_tree_or_follows_a_nested_pointer_outside_it() {
    let base = tempfile::tempdir().unwrap();
    // A Git directory outside the tree whose `HEAD` blocks whoever opens it.
    let outside = base.path().join("outside");
    fs::create_dir_all(outside.join("objects")).unwrap();
    fs::create_dir_all(outside.join("refs")).unwrap();
    fifo(&outside.join("HEAD"));
    let root = base.path().join("repo");
    write(&root, ".gitignore", "node_modules/\n");
    write(&root, "src/app.py", "x = 1\n");
    commit_all(&root);
    install_dependencies(&root, "node_modules", 2);
    // Untracked and not ignored: a checkout whose `.git` points outside, and a directory whose
    // ignore file is a FIFO. Probing either would read outside the root or block.
    write(
        &root,
        "inner/.git",
        &format!("gitdir: {}\n", outside.display()),
    );
    write(&root, "inner/lib.py", "y = 2\n");
    fs::create_dir_all(root.join("blocked")).unwrap();
    fifo(&root.join("blocked/.gitignore"));
    write(&root, "blocked/mod.py", "z = 3\n");

    // Git that waits is stopped at the limit, and its listing is not used.
    let mut limited = options(true);
    limited.git.time_limit = Duration::from_secs(60);
    let git_u = universe_with(&root, &limited);
    assert!(
        matches!(git_u.git, GitListing::Listed { .. }),
        "the listing must not wait on anything in or outside the tree: {:?}",
        git_u.git
    );
    let walk = universe_with(&root, &options(false));
    assert_eq!(
        assert_equivalent(&walk, &git_u),
        vec![".git", "node_modules"]
    );
    let inner = git_u
        .skipped_dirs
        .iter()
        .find(|d| d.path == "inner")
        .unwrap();
    assert_eq!(inner.rule, SkipRule::Submodule);
    assert_eq!(inner.files, 2);
    assert_eq!(
        git_u.get("blocked/.gitignore").unwrap().status,
        Some(FileStatus::Skipped {
            rule: SkipRule::Unreadable
        })
    );
}

/// The shared part of the root's split index (the only one: see [`split_repository`]).
fn shared_index_file(root: &Path) -> PathBuf {
    let shared: Vec<PathBuf> = fs::read_dir(root.join(".git"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("sharedindex."))
        })
        .collect();
    assert_eq!(shared.len(), 1, "{shared:?}");
    shared.into_iter().next().unwrap()
}

/// A committed repository with installed dependencies whose index is split, written in index
/// format `version`.
fn split_repository(root: &Path, version: &str) {
    write(root, ".gitignore", "node_modules/\n");
    write(root, "src/app.py", "x = 1\n");
    write(root, "src/lib/util.py", "y = 2\n");
    write(root, "vendor/node_modules/kept/index.js", "1\n");
    git(root, &["init", "-q", "."]);
    git(root, &["add", "-A"]);
    git(root, &["add", "-f", "vendor/node_modules/kept/index.js"]);
    git(root, &["commit", "-q", "-m", "tree"]);
    git(root, &["update-index", "--index-version", version]);
    git(root, &["update-index", "--split-index"]);
    // A change after the split, so the split index holds an entry of its own (kept there: the
    // shared part is not rewritten).
    write(root, "src/new.py", "z = 3\n");
    git(
        root,
        &["-c", "splitIndex.maxPercentChange=100", "add", "src/new.py"],
    );
    install_dependencies(root, "node_modules", 2);
    install_dependencies(root, "vendor/node_modules", 1);
}

#[test]
fn a_split_index_is_listed_from_copies_of_both_parts() {
    for version in ["2", "4"] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        split_repository(root, version);
        let shared = shared_index_file(root);
        let (walk, git_u) = both(root);
        assert_eq!(
            assert_equivalent(&walk, &git_u),
            vec![".git", "node_modules"],
            "index version {version}"
        );
        match git_u.git {
            GitListing::Listed { paths, .. } => assert_eq!(paths, 5, "index version {version}"),
            ref other => panic!("{other:?}"),
        }
        // Both parts count against the index cap.
        let index_len = fs::metadata(root.join(".git/index")).unwrap().len();
        let mut small = options(true);
        small.git.max_index_bytes = index_len;
        assert!(fs::metadata(&shared).unwrap().len() > 0);
        assert_eq!(
            walked_because(&universe_with(root, &small)),
            WalkReason::IndexTooLarge
        );
    }
}

#[test]
fn a_shared_index_that_is_missing_or_not_a_regular_file_is_never_read() {
    let base = tempfile::tempdir().unwrap();
    let root = base.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    split_repository(&root, "2");
    let shared = shared_index_file(&root);
    let outside = base.path().join("elsewhere");
    fs::create_dir_all(&outside).unwrap();
    let moved = outside.join(shared.file_name().unwrap());
    fs::rename(&shared, &moved).unwrap();
    let walk_alone = |what: &str| {
        let u = universe_with(&root, &options(true));
        let walk = universe_with(&root, &options(false));
        assert_eq!(u.files, walk.files, "{what}");
        assert_eq!(u.skipped_dirs, walk.skipped_dirs, "{what}");
        walked_because(&u)
    };
    assert_eq!(walk_alone("missing"), WalkReason::UnsupportedRepository);
    fs::create_dir(&shared).unwrap();
    assert_eq!(walk_alone("a directory"), WalkReason::UnsupportedRepository);
    fs::remove_dir(&shared).unwrap();
    #[cfg(unix)]
    {
        // The real shared index, outside the tree, behind a link: never followed.
        std::os::unix::fs::symlink(&moved, &shared).unwrap();
        assert_eq!(walk_alone("a link"), WalkReason::UnsupportedRepository);
        fs::remove_file(&shared).unwrap();
        // A FIFO is never opened: whoever opens this one waits until the test is stopped.
        fifo(&shared);
        assert_eq!(walk_alone("a FIFO"), WalkReason::UnsupportedRepository);
        fs::remove_file(&shared).unwrap();
    }
    // Back in place, a regular file: listed.
    fs::rename(&moved, &shared).unwrap();
    let listed = universe_with(&root, &options(true));
    assert_eq!(listed.kind, UniverseKind::Git, "{:?}", listed.git);
}

#[test]
fn a_sha256_repository_is_listed() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(root, ".gitignore", "node_modules/\n");
    write(root, "src/app.py", "x = 1\n");
    install_dependencies(root, "node_modules", 1);
    git(root, &["init", "-q", "--object-format=sha256", "."]);
    git(root, &["add", "-A"]);
    git(root, &["commit", "-q", "-m", "tree"]);
    let (walk, git_u) = both(root);
    assert_eq!(
        assert_equivalent(&walk, &git_u),
        vec![".git", "node_modules"]
    );
}
