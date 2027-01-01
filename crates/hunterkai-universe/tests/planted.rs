//! The planted-file suite: a synthetic tree with one file of every kind the universe knows,
//! each of which must land in its row, plus the ledger, determinism and bound properties.

// Integration tests are test code: panicking on a broken fixture is the right failure.
#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use hunterkai_core::config::ScanConfig;
use hunterkai_core::hash::content_hash;
use hunterkai_core::ledger::{DirRow, FileStatus, SkipRule};
use hunterkai_core::{FileKind, Lang};
use hunterkai_universe::{
    IgnoreFileState, Limits, NOT_ANALYSED_IAC, NOT_ANALYSED_TEMPLATE, Universe, UniverseError,
    enumerate, enumerate_with,
};

/// A tree being planted, remembering every file it holds.
struct Tree {
    root: std::path::PathBuf,
    files: BTreeSet<String>,
}

impl Tree {
    fn new(root: &Path) -> Tree {
        fs::create_dir_all(root).unwrap();
        Tree {
            root: root.to_path_buf(),
            files: BTreeSet::new(),
        }
    }

    fn file(&mut self, rel: &str, content: impl AsRef<[u8]>) {
        let p = self.root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, content).unwrap();
        self.files.insert(rel.to_owned());
    }

    /// Plant a symbolic link; false when this platform or account cannot create one.
    fn link(&mut self, target: &Path, rel: &str, dir: bool) -> bool {
        let at = self.root.join(rel);
        let made = make_link(target, &at, dir);
        if made {
            self.files.insert(rel.to_owned());
        }
        made
    }
}

fn make_link(target: &Path, at: &Path, dir: bool) -> bool {
    #[cfg(unix)]
    {
        let _ = dir;
        std::os::unix::fs::symlink(target, at).is_ok()
    }
    #[cfg(windows)]
    {
        if dir {
            std::os::windows::fs::symlink_dir(target, at).is_ok()
        } else {
            std::os::windows::fs::symlink_file(target, at).is_ok()
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (target, at, dir);
        false
    }
}

/// Links must work on Unix; a Windows account without the privilege skips link assertions.
fn links_available(made: bool) -> bool {
    if !made {
        if cfg!(unix) {
            panic!("symbolic links must be testable on Unix");
        }
        eprintln!("note: this Windows account cannot create symbolic links; link checks skipped");
    }
    made
}

fn status(u: &Universe, path: &str) -> Option<FileStatus> {
    u.get(path)
        .unwrap_or_else(|| panic!("no row for {path}"))
        .status
        .clone()
}

fn skipped(rule: SkipRule) -> Option<FileStatus> {
    Some(FileStatus::Skipped { rule })
}

fn dir_row<'a>(u: &'a Universe, path: &str) -> &'a DirRow {
    u.skipped_dirs
        .iter()
        .find(|d| d.path == path)
        .unwrap_or_else(|| panic!("no directory row for {path}"))
}

/// Every planted file is a file row or lies under exactly one skipped directory, and there is
/// nothing else.
fn assert_accounted(u: &Universe, planted: &BTreeSet<String>) {
    for p in planted {
        let row = u.get(p).is_some();
        let dirs = u
            .skipped_dirs
            .iter()
            .filter(|d| p.starts_with(&format!("{}/", d.path)))
            .count();
        assert_eq!(
            usize::from(row) + dirs,
            1,
            "{p} must be accounted exactly once"
        );
    }
    for f in &u.files {
        assert!(planted.contains(&f.path), "unexpected row {}", f.path);
    }
    assert_eq!(u.file_count(), planted.len() as u64);
}

const OID: &str = "4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24d17e2393";

/// A trusted scan: without an index, as in most trees here, it applies the ignore rules as they
/// are.
fn trusted() -> ScanConfig {
    ScanConfig {
        trusted: true,
        ..ScanConfig::default()
    }
}

fn config() -> ScanConfig {
    ScanConfig {
        max_file_bytes: 64 * 1024,
        excludes: vec!["generated/".to_owned(), "*.snap.js".to_owned()],
        ..trusted()
    }
}

/// Plant one file of every kind. Returns the tree and whether links could be made.
fn plant(base: &Path) -> (Tree, bool) {
    let outside = base.join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.txt"), b"never read\n").unwrap();

    let mut t = Tree::new(&base.join("repo"));
    // Code, configuration and the other kinds a later stage analyses.
    t.file("app.py", "import os\nprint(os.getcwd())\n");
    t.file(".hidden.js", "module.exports = 1;\n");
    t.file(".config/settings.json", "{\"a\": 1}\n");
    t.file(".github/workflows/ci.yml", "on: push\njobs: {}\n");
    t.file("package.json", "{\"name\": \"x\"}\n");
    t.file("package-lock.json", "{}\n");
    t.file("pkg/mod.py", "X = 1\n");
    t.file("empty.py", "");
    t.file("crlf.py", "x = 1\r\ny = 2\r\n");
    t.file("lf.py", "x = 1\ny = 2\n");
    // Facts that never skip a file.
    t.file("bin/tool", "#!/usr/bin/env python3\nprint('hi')\n");
    t.file(
        "gen_banner.py",
        "# Code generated by a tool. DO NOT EDIT.\nVALUE = 1\n",
    );
    t.file("tests/test_app.py", "def test_x():\n    assert True\n");
    t.file(
        "packed.py",
        format!("{}\n", "x=1;".repeat(1000)), // one long Python line: analysed, flagged
    );
    // Ignore files: root, nested, info/exclude.
    t.file(".gitignore", "*.log\nbuild/\n.venv/\nnode_modules/\n");
    t.file("debug.log", "log\n");
    t.file("big.log", "x\n".repeat(40_000)); // ignored, and 80,000 bytes > 64 KiB
    t.file("build/out.js", "x\n");
    t.file("build/sub/x.js", "x\n");
    t.file("build/.gitignore", "!*.js\n");
    t.file("pkg/.gitignore", "secret.py\n!keep.log\n");
    t.file("pkg/secret.py", "KEY = 1\n");
    t.file("pkg/deep/secret.py", "KEY = 2\n");
    t.file("pkg/keep.log", "kept\n");
    t.file(".git/HEAD", "ref: refs/heads/main\n");
    t.file(".git/config", "[core]\n");
    t.file(".git/info/exclude", "from_info_exclude.py\n");
    t.file("from_info_exclude.py", "x = 1\n");
    // Vendored and installed code.
    t.file("node_modules/lib/index.js", "module.exports = {};\n");
    t.file("node_modules/lib/package.json", "{}\n");
    t.file("node_modules/.bin/tool", "#!/usr/bin/env node\n");
    t.file(".venv/pyvenv.cfg", "home = /usr/bin\n");
    t.file(".venv/bin/activate", "# activate\n");
    t.file(".venv/lib/site.py", "x = 1\n");
    t.file("tools/env2/pyvenv.cfg", "home = C:\\Python312\n");
    t.file("tools/env2/Scripts/activate.bat", "@echo off\n");
    t.file("tools/env2/lib/x.py", "x = 1\n");
    t.file("src/site-packages/pkg.py", "x = 1\n");
    t.file("src/real.py", "x = 1\n");
    // Planted markers alone hide nothing: no activation script, no gitdir pointer.
    t.file("fake_env/pyvenv.cfg", "home = /usr/bin\n");
    t.file("fake_env/code.py", "x = 1\n");
    t.file("fake_sub/.git", "not a pointer\n");
    t.file("fake_sub/code.py", "x = 1\n");
    // Content sniffs.
    t.file(
        "model.json",
        format!("version https://git-lfs.github.com/spec/v1\noid sha256:{OID}\nsize 9001\n"),
    );
    t.file("blob.js", b"var a = 1;\0\x01\x02binary".as_slice());
    t.file("stream.ts", b"G@\0\x10\0\0\xb0\r".repeat(400));
    t.file("text.py", b"\xff\xfex\0 \0=\0 \0\"\0a\0\"\0".as_slice());
    // A script may hold a NUL byte in a comment or a string, and a component anywhere.
    t.file("marked.js", b"// \0\nmodule.exports = 1;\n".as_slice());
    t.file("quoted.tsx", b"export const s = '\0';\n".as_slice());
    t.file("noted.py", b"import os  # \0\n".as_slice());
    t.file("page.vue", b"\0<script>let a = 1</script>\n".as_slice());
    t.file("data.json", b"{\"a\": \"\0\"}".as_slice());
    t.file(
        "dist/bundle.js",
        format!(
            "/*! lib | MIT */\n{}\n",
            "function a(b){return b+1}".repeat(400)
        ),
    );
    t.file("huge.js", "// x\n".repeat(20_000)); // 100,000 bytes > 64 KiB
    // Kinds not analysed in this version.
    t.file("templates/index.html", "<p>{{ x }}</p>\n");
    t.file("infra/main.tf", "resource \"x\" \"y\" {}\n");
    t.file("README.md", "# readme\n");
    t.file("types/index.d.ts", "export declare const x: number;\n");
    // User excludes.
    t.file("generated/gen.py", "x = 1\n");
    t.file("snap/a.snap.js", "x\n");
    // A submodule checkout.
    t.file("sub_module/.git", "gitdir: ../.git/modules/sub_module\n");
    t.file("sub_module/lib.py", "x = 1\n");

    // Links, when the platform allows them.
    let mut links = t.link(Path::new("app.py"), "link_in.py", false);
    if links {
        links &= t.link(&outside.join("secret.txt"), "link_out.txt", false);
        links &= t.link(Path::new("src"), "link_dir", true);
        links &= t.link(Path::new("../outside"), "link_dir_out", true);
        assert!(links, "some links could be created and others not");
    }
    (t, links)
}

#[test]
fn every_planted_file_lands_in_its_row() {
    let base = tempfile::tempdir().unwrap();
    let (tree, links) = plant(base.path());
    let u = enumerate(&tree.root, &config()).unwrap();

    // Pending files: kind decided, hash taken, no status yet.
    for (path, kind) in [
        ("app.py", FileKind::Source(Lang::Python)),
        (".hidden.js", FileKind::Source(Lang::JavaScript)),
        (".config/settings.json", FileKind::Config),
        (".github/workflows/ci.yml", FileKind::Workflow),
        ("package.json", FileKind::Manifest),
        ("package-lock.json", FileKind::Lockfile),
        ("pkg/mod.py", FileKind::Source(Lang::Python)),
        ("src/real.py", FileKind::Source(Lang::Python)),
        ("bin/tool", FileKind::Source(Lang::Python)),
        ("gen_banner.py", FileKind::Source(Lang::Python)),
        ("tests/test_app.py", FileKind::Source(Lang::Python)),
        ("packed.py", FileKind::Source(Lang::Python)),
        ("empty.py", FileKind::Source(Lang::Python)),
    ] {
        let f = u.get(path).unwrap();
        assert!(f.is_pending(), "{path} should wait for analysis");
        assert_eq!(f.kind, kind, "{path}");
        assert!(f.hash.is_some(), "{path} was read, so it has a hash");
    }
    assert_eq!(u.get("empty.py").unwrap().size, 0);
    assert_eq!(u.get("empty.py").unwrap().hash, Some(content_hash(b"")));
    assert!(u.get(".hidden.js").unwrap().flags.hidden);
    assert!(u.get("bin/tool").unwrap().flags.kind_from_shebang);
    assert!(u.get("gen_banner.py").unwrap().flags.generated_banner);
    assert!(u.get("tests/test_app.py").unwrap().flags.test_path);
    assert!(u.get("packed.py").unwrap().flags.minified_shape);
    assert!(!u.get("app.py").unwrap().flags.hidden);

    // CRLF and LF copies hash alike.
    assert_eq!(u.get("crlf.py").unwrap().hash, u.get("lf.py").unwrap().hash);

    // Ignore files.
    assert_eq!(status(&u, "debug.log"), skipped(SkipRule::GitIgnored));
    assert_eq!(status(&u, "pkg/secret.py"), skipped(SkipRule::GitIgnored));
    assert_eq!(
        status(&u, "pkg/deep/secret.py"),
        skipped(SkipRule::GitIgnored)
    );
    assert_eq!(
        status(&u, "from_info_exclude.py"),
        skipped(SkipRule::GitIgnored)
    );
    // Re-included by the nested file, then skipped for its kind only.
    assert_eq!(
        status(&u, "pkg/keep.log"),
        skipped(SkipRule::UnsupportedLanguage)
    );
    let ignore_paths: Vec<(&str, IgnoreFileState)> = u
        .ignore_files
        .iter()
        .map(|i| (i.path.as_str(), i.state))
        .collect();
    assert_eq!(
        ignore_paths,
        [
            (".git/info/exclude", IgnoreFileState::Honoured),
            (".gitignore", IgnoreFileState::Honoured),
            ("pkg/.gitignore", IgnoreFileState::Honoured),
        ],
        "an ignore file inside an ignored directory is never read"
    );

    // Directories skipped as a whole, with their file counts.
    let dirs: Vec<(&str, SkipRule, u64)> = u
        .skipped_dirs
        .iter()
        .map(|d| (d.path.as_str(), d.rule, d.files))
        .collect();
    assert_eq!(
        dirs,
        [
            (".git", SkipRule::VcsMetadata, 3),
            (".venv", SkipRule::Vendored, 3),
            ("build", SkipRule::GitIgnored, 3),
            ("generated", SkipRule::UserExclude, 1),
            ("node_modules", SkipRule::Vendored, 3),
            ("src/site-packages", SkipRule::Vendored, 1),
            ("sub_module", SkipRule::Submodule, 2),
            ("tools/env2", SkipRule::Vendored, 3),
        ]
    );

    // Content sniffs.
    assert_eq!(status(&u, "model.json"), skipped(SkipRule::LfsPointer));
    for binary in ["blob.js", "stream.ts", "text.py", "data.json"] {
        assert_eq!(status(&u, binary), skipped(SkipRule::Binary), "{binary}");
    }
    for code in ["marked.js", "quoted.tsx", "noted.py", "page.vue"] {
        assert!(u.get(code).unwrap().is_pending(), "{code} is code");
    }
    assert_eq!(status(&u, "dist/bundle.js"), skipped(SkipRule::Minified));
    for read in ["model.json", "blob.js", "dist/bundle.js"] {
        assert!(u.get(read).unwrap().hash.is_some(), "{read} was read");
    }
    let huge = u.get("huge.js").unwrap();
    assert_eq!(huge.status, skipped(SkipRule::TooLarge));
    assert_eq!(huge.size, 100_000);
    assert!(huge.hash.is_none(), "a too-large file is never read");
    assert!(huge.flags.too_large);
    // Ignored first, so its row says so; the size is still recorded as a flag.
    let big = u.get("big.log").unwrap();
    assert_eq!(big.status, skipped(SkipRule::GitIgnored));
    assert_eq!(big.size, 80_000);
    assert!(big.flags.too_large);
    assert!(!u.get("app.py").unwrap().flags.too_large);
    assert!(!u.get("debug.log").unwrap().flags.too_large);

    // Kinds HunterKai does not analyse.
    assert_eq!(
        status(&u, "templates/index.html"),
        Some(FileStatus::NotAnalysed {
            what: NOT_ANALYSED_TEMPLATE.to_owned()
        })
    );
    assert_eq!(
        status(&u, "infra/main.tf"),
        Some(FileStatus::NotAnalysed {
            what: NOT_ANALYSED_IAC.to_owned()
        })
    );
    assert_eq!(
        status(&u, "README.md"),
        skipped(SkipRule::UnsupportedLanguage)
    );
    assert_eq!(
        status(&u, "types/index.d.ts"),
        skipped(SkipRule::UnsupportedLanguage)
    );
    assert!(u.get("README.md").unwrap().hash.is_none());

    // User excludes.
    assert_eq!(status(&u, "snap/a.snap.js"), skipped(SkipRule::UserExclude));

    // A lone marker file does not hide its directory.
    assert!(u.get("fake_env/code.py").unwrap().is_pending());
    assert_eq!(u.get("fake_env/pyvenv.cfg").unwrap().kind, FileKind::Config);
    assert!(u.get("fake_sub/code.py").unwrap().is_pending());
    assert_eq!(status(&u, "fake_sub/.git"), skipped(SkipRule::VcsMetadata));

    if links_available(links) {
        assert_eq!(status(&u, "link_in.py"), skipped(SkipRule::Symlink));
        assert_eq!(status(&u, "link_dir"), skipped(SkipRule::Symlink));
        assert_eq!(
            status(&u, "link_out.txt"),
            skipped(SkipRule::OutOfTreeSymlink)
        );
        assert_eq!(
            status(&u, "link_dir_out"),
            skipped(SkipRule::OutOfTreeSymlink)
        );
        assert!(u.get("link_out.txt").unwrap().hash.is_none());
        assert!(
            !u.files.iter().any(|f| f.path.starts_with("link_dir/")),
            "a directory link is never entered"
        );
    }

    assert_accounted(&u, &tree.files);
    assert!(u.is_complete());
    let paths: Vec<&str> = u.files.iter().map(|f| f.path.as_str()).collect();
    let mut sorted = paths.clone();
    sorted.sort_unstable();
    assert_eq!(paths, sorted, "rows are sorted by path");
}

/// Without an index, nothing but the tree itself says which ignored files belong to the
/// repository. An untrusted scan does not take its word for source code.
#[test]
fn an_untrusted_scan_without_an_index_analyses_ignored_code() {
    let base = tempfile::tempdir().unwrap();
    let (mut tree, _) = plant(base.path());
    tree.file("build/run", "#!/usr/bin/env node\nmain();\n");
    tree.file("build/notes", "notes\n");
    tree.file("build/node_modules/lib/index.js", "x\n");
    tree.file("build/big.py", "# x\n".repeat(20_000));
    let untrusted = ScanConfig {
        trusted: false,
        ..config()
    };
    let u = enumerate(&tree.root, &untrusted).unwrap();
    for code in [
        "pkg/secret.py",
        "pkg/deep/secret.py",
        "from_info_exclude.py",
        "build/out.js",
        "build/sub/x.js",
        "build/run",
    ] {
        assert!(u.get(code).unwrap().is_pending(), "{code}");
    }
    // Any other ignored file stays ignored, with a row of its own.
    for other in ["debug.log", "big.log", "build/notes", "build/.gitignore"] {
        assert_eq!(status(&u, other), skipped(SkipRule::GitIgnored), "{other}");
    }
    assert!(u.get("big.log").unwrap().flags.too_large);
    assert_eq!(status(&u, "build/big.py"), skipped(SkipRule::TooLarge));
    // The other reasons to leave a folder out hold inside an ignored one too.
    let dirs: Vec<(&str, SkipRule)> = u
        .skipped_dirs
        .iter()
        .map(|d| (d.path.as_str(), d.rule))
        .collect();
    assert_eq!(
        dirs,
        [
            (".git", SkipRule::VcsMetadata),
            (".venv", SkipRule::Vendored),
            ("build/node_modules", SkipRule::Vendored),
            ("generated", SkipRule::UserExclude),
            ("node_modules", SkipRule::Vendored),
            ("src/site-packages", SkipRule::Vendored),
            ("sub_module", SkipRule::Submodule),
            ("tools/env2", SkipRule::Vendored),
        ]
    );
    assert_accounted(&u, &tree.files);

    // The same tree, trusted: the ignored folder is one row.
    let u = enumerate(&tree.root, &config()).unwrap();
    assert_eq!(dir_row(&u, "build").rule, SkipRule::GitIgnored);
    assert_eq!(dir_row(&u, "build").files, 7);
    assert_accounted(&u, &tree.files);
}

/// The name of a script does not say that it is source code, so its row has to.
#[test]
fn an_ignored_script_is_a_source_file_that_was_left_out() {
    let dir = tempfile::tempdir().unwrap();
    let mut tree = Tree::new(dir.path());
    tree.file(".gitignore", "run\ntool\nnotes\n");
    tree.file("run", "#!/usr/bin/env python3\nx = 1\n");
    tree.file("tool", "#!/bin/sh\nexit 0\n");
    tree.file("notes", "python3\n");
    let u = enumerate(dir.path(), &trusted()).unwrap();
    for (path, kind) in [
        ("run", FileKind::Source(Lang::Python)),
        ("tool", FileKind::Other),
        ("notes", FileKind::Other),
    ] {
        let file = u.get(path).unwrap();
        assert_eq!(file.status, skipped(SkipRule::GitIgnored), "{path}");
        assert_eq!(file.kind, kind, "{path}");
        assert_eq!(file.flags.kind_from_shebang, kind.is_code(), "{path}");
        assert!(file.hash.is_none(), "{path}");
    }
    assert_accounted(&u, &tree.files);
}

#[test]
fn ledger_conservation_holds() {
    let base = tempfile::tempdir().unwrap();
    let (tree, _) = plant(base.path());
    let u = enumerate(&tree.root, &config()).unwrap();
    let ledger = u.to_ledger(|_| FileStatus::Analysed);
    ledger.check_conservation().unwrap();
    assert_eq!(ledger.totals.universe, tree.files.len() as u64);
    assert_eq!(ledger.totals.analysed, u.pending().count() as u64);
    assert_eq!(ledger.files.len(), u.files.len());
    assert_eq!(ledger.skipped_dirs, u.skipped_dirs);
    assert_eq!(ledger.schema, hunterkai_core::SCHEMA_VERSION);
    let finals: Vec<_> = u.files.iter().filter_map(|f| f.final_row()).collect();
    assert_eq!(finals.len() + u.pending().count(), u.files.len());
}

#[test]
fn output_is_deterministic_and_keeps_local_paths_private() {
    let base = tempfile::tempdir().unwrap();
    let (tree, _) = plant(base.path());
    let first = enumerate(&tree.root, &config()).unwrap();
    let second = enumerate(&tree.root, &config()).unwrap();
    assert_eq!(first, second);
    let a = serde_json::to_string(&first).unwrap();
    let b = serde_json::to_string(&second).unwrap();
    assert_eq!(a, b);
    let base_str = base.path().to_string_lossy().replace('\\', "\\\\");
    assert!(
        !a.contains(base_str.as_str()),
        "absolute paths must not be serialised"
    );
    assert!(!a.contains("\"abs\""));
}

#[test]
fn thread_count_does_not_change_the_result() {
    let base = tempfile::tempdir().unwrap();
    let mut t = Tree::new(base.path());
    for i in 0..400 {
        t.file(&format!("d{}/f{i}.py", i % 7), format!("x = {i}\n"));
        t.file(&format!("d{}/g{i}.txt", i % 5), "text\n");
    }
    let one = ScanConfig {
        threads: Some(1),
        ..ScanConfig::default()
    };
    let four = ScanConfig {
        threads: Some(4),
        ..ScanConfig::default()
    };
    let a = enumerate(base.path(), &one).unwrap();
    let b = enumerate(base.path(), &four).unwrap();
    let c = enumerate(base.path(), &ScanConfig::default()).unwrap();
    assert_eq!(a, b);
    assert_eq!(a, c);
    assert_eq!(a.files.len(), 800);
    assert_accounted(&a, &t.files);
}

#[test]
fn include_vendored_analyses_vendored_directories() {
    let base = tempfile::tempdir().unwrap();
    let (tree, _) = plant(base.path());
    let cfg = ScanConfig {
        include_vendored: true,
        ..config()
    };
    let u = enumerate(&tree.root, &cfg).unwrap();
    for path in [
        "node_modules/lib/index.js",
        ".venv/lib/site.py",
        "src/site-packages/pkg.py",
        "tools/env2/lib/x.py",
    ] {
        let f = u.get(path).unwrap();
        assert!(f.is_pending(), "{path} is analysed on request");
        assert!(f.flags.vendored, "{path} is flagged vendored");
    }
    assert!(!u.get("src/real.py").unwrap().flags.vendored);
    assert!(!u.skipped_dirs.iter().any(|d| d.rule == SkipRule::Vendored));
    // Everything else keeps its rule.
    assert_eq!(dir_row(&u, "build").rule, SkipRule::GitIgnored);
    assert_eq!(dir_row(&u, "sub_module").rule, SkipRule::Submodule);
    assert_accounted(&u, &tree.files);
    u.to_ledger(|_| FileStatus::Analysed)
        .check_conservation()
        .unwrap();
}

#[test]
fn a_bundle_with_a_content_hash_in_its_name_gets_a_row() {
    let base = tempfile::tempdir().unwrap();
    let mut t = Tree::new(base.path());
    let packed = format!(
        "(window.webpackJsonp=window.webpackJsonp||[]).push([[2],{{{}\n/* b */\na:`\n  .b {{}}\n`}}]);\n",
        "c:function(t){return t},".repeat(200)
    );
    let bundle = "web/static/js/2.4f1c09be77a2d3516c08.js";
    t.file(bundle, &packed);
    // The same content without the name, and the name without the content.
    let own = [
        ("web/static/js/chunk.js", packed.as_str()),
        (
            "web/static/js/report.4f1c09be.js",
            "run(window.webpackJsonp);\n",
        ),
    ];
    for (path, content) in own {
        t.file(path, content);
    }

    let u = enumerate(&t.root, &ScanConfig::default()).unwrap();
    assert_eq!(status(&u, bundle), skipped(SkipRule::Minified));
    for (path, _) in own {
        assert!(u.get(path).unwrap().is_pending(), "{path} is analysed");
    }
    assert_accounted(&u, &t.files);
}

#[test]
fn packed_code_with_line_breaks_in_its_texts_gets_a_row_under_any_name() {
    let base = tempfile::tempdir().unwrap();
    let mut t = Tree::new(base.path());
    let code = "function a(e,t){return e>t?e:t}".repeat(200);
    let packed = format!("{code}throw Error(`${{n}} errors:\n${{e.join(`\n`)}}`);{code}\n");
    let picture = format!(
        "const LOGO = \"data:image/png;base64,{}\";\n",
        "iVBOR".repeat(9_000)
    );
    let by_hand = format!("{picture}\nshow(`\n<img src=\"${{LOGO}}\">\n${{location.hash}}`);\n");
    t.file("web/main.js", &packed);
    t.file("web/show.js", &by_hand);
    // A language with other strings, where the shape alone says less.
    t.file("tools/main.py", &packed);

    let u = enumerate(&t.root, &ScanConfig::default()).unwrap();
    assert_eq!(status(&u, "web/main.js"), skipped(SkipRule::Minified));
    for path in ["web/show.js", "tools/main.py"] {
        assert!(u.get(path).unwrap().is_pending(), "{path} is analysed");
    }
    assert_accounted(&u, &t.files);
}

#[test]
fn a_package_of_the_projects_own_among_the_static_files_is_analysed() {
    let base = tempfile::tempdir().unwrap();
    let mut t = Tree::new(base.path());
    // What `npm init` writes says nothing of who wrote the folder, and neither does a version in
    // its name or in the first comment of a script.
    t.file(
        "public/orders/package.json",
        r#"{"name": "orders", "version": "1.0.0"}"#,
    );
    t.file(
        "public/api/package.json",
        r#"{"name": "api", "version": "1.0.0", "main": "server.js", "license": "ISC"}"#,
    );
    let own = [
        (
            "public/orders/main.js",
            "/** Orders page @version 1.0.0 */\nshow(location.hash);\n",
        ),
        (
            "public/api/server.js",
            "/* api 1.0.0 */\nrequire(\"express\")().get(\"/\", handler);\n",
        ),
        (
            "static/orders-1.2.0/js/main.js",
            "/*! Orders v1.2.0 - our own scripts */\nshow(location.hash);\n",
        ),
        // The project's own plugin, put into the copy of an editor.
        (
            "static/notepad-4.2.1/plugins/orders/plugin.js",
            "/* Order lookup for the shop. Needs Notepad 4.2.1. */\nshow(location.hash);\n",
        ),
    ];
    for (path, content) in own {
        t.file(path, content);
    }

    let u = enumerate(&t.root, &ScanConfig::default()).unwrap();
    for (path, _) in own {
        assert!(u.get(path).unwrap().is_pending(), "{path} is analysed");
    }
    assert_accounted(&u, &t.files);
}

#[test]
fn a_long_table_in_a_file_with_a_word_like_a_hash_in_its_name_is_analysed() {
    let base = tempfile::tempdir().unwrap();
    let mut t = Tree::new(base.path());
    // A comment before every statement, and nearly all bytes in one table.
    let icons = format!(
        "// The icons.\nconst ICONS = {{{}}};\n// The editor comes with its first use.\nconst editor = () => import(/* webpackChunkName: \"editor\" */ \"./editor.js\");\n// The heading.\ndocument.body.innerHTML = location.hash;\n",
        "a: \"M1 2h3v4z\", ".repeat(400)
    );
    // One handler that sends a page whose style stands in it.
    let page = format!(
        "module.exports = (req, res) => res.send(`<link rel=\"modulepreload\" href=\"/a.js\"><style>{}</style>\n<h1>${{req.query.title}}</h1>\n`);\n",
        ".a{color:red}".repeat(400)
    );
    let own = [
        ("static/js/icons-version2.js", icons.as_str()),
        ("static/js/icons-3ad9c05e.js", icons.as_str()),
        ("server/page-section2.js", page.as_str()),
        ("server/page-3ad9c05e.js", page.as_str()),
    ];
    for (path, content) in own {
        t.file(path, content);
    }

    let u = enumerate(&t.root, &ScanConfig::default()).unwrap();
    for (path, _) in own {
        assert!(u.get(path).unwrap().is_pending(), "{path} is analysed");
    }
}

#[test]
fn entry_bound_caps_without_losing_conservation() {
    let base = tempfile::tempdir().unwrap();
    let mut t = Tree::new(base.path());
    for d in 0..30 {
        for f in 0..10 {
            t.file(&format!("dir{d:02}/file{f}.py"), "x = 1\n");
        }
    }
    let limits = Limits {
        max_entries: 100,
        ..Limits::default()
    };
    let u = enumerate_with(base.path(), &ScanConfig::default(), &limits).unwrap();
    assert!(!u.is_complete());
    let capped: Vec<&str> = u
        .files
        .iter()
        .filter(|f| matches!(f.status, Some(FileStatus::Capped { .. })))
        .map(|f| f.path.as_str())
        .collect();
    assert!(!capped.is_empty());
    for f in u.files.iter().filter(|f| f.flags.directory) {
        assert!(capped.contains(&f.path.as_str()));
    }
    // The root lists 30 entries, then directories in name order until the bound.
    let listed = u.files.iter().filter(|f| f.is_pending()).count();
    assert_eq!(listed, 70);
    assert_eq!(capped.len(), 23);
    assert_eq!(capped.first(), Some(&"dir07"));
    u.to_ledger(|_| FileStatus::Analysed)
        .check_conservation()
        .unwrap();
    let again = enumerate_with(base.path(), &ScanConfig::default(), &limits).unwrap();
    assert_eq!(u, again);
}

#[test]
fn a_root_beyond_the_bound_is_one_capped_row() {
    let base = tempfile::tempdir().unwrap();
    let mut t = Tree::new(base.path());
    for f in 0..20 {
        t.file(&format!("f{f}.py"), "x\n");
    }
    let limits = Limits {
        max_entries: 10,
        ..Limits::default()
    };
    let u = enumerate_with(base.path(), &ScanConfig::default(), &limits).unwrap();
    assert_eq!(u.files.len(), 1);
    let only = &u.files[0];
    assert_eq!(only.path, ".");
    assert!(only.flags.directory);
    assert!(matches!(only.status, Some(FileStatus::Capped { .. })));
    assert!(hunterkai_universe::read(only).is_err());
}

#[test]
fn depth_bound_caps_deep_directories() {
    let base = tempfile::tempdir().unwrap();
    let mut t = Tree::new(base.path());
    t.file("a/b/c/d/e/f/deep.py", "x\n");
    t.file("a/top.py", "x\n");
    let limits = Limits {
        max_dir_depth: 3,
        ..Limits::default()
    };
    let u = enumerate_with(base.path(), &ScanConfig::default(), &limits).unwrap();
    assert!(u.get("a/top.py").unwrap().is_pending());
    let d = u.get("a/b/c/d").unwrap();
    assert!(d.flags.directory);
    assert_eq!(
        d.status,
        Some(FileStatus::Capped {
            stage: "universe".to_owned(),
            bound: "max_dir_depth=3".to_owned()
        })
    );
    assert!(u.get("a/b/c/d/e/f/deep.py").is_none());
    assert!(!u.is_complete());
}

#[test]
fn a_root_level_git_file_is_metadata_and_not_followed() {
    let base = tempfile::tempdir().unwrap();
    let mut t = Tree::new(base.path());
    t.file(".git", "gitdir: /somewhere/else/.git/worktrees/x\n");
    t.file("app.py", "x = 1\n");
    let u = enumerate(base.path(), &ScanConfig::default()).unwrap();
    assert_eq!(status(&u, ".git"), skipped(SkipRule::VcsMetadata));
    assert!(u.get(".git").unwrap().hash.is_none());
    assert!(u.get("app.py").unwrap().is_pending());
    assert!(u.ignore_files.is_empty());
    assert_accounted(&u, &t.files);
}

#[test]
fn a_repository_inside_the_tree_has_its_own_ignore_rules() {
    let base = tempfile::tempdir().unwrap();
    let mut t = Tree::new(base.path());
    t.file(".gitignore", "*.py\n");
    t.file("top.py", "x = 1\n");
    t.file("top.js", "x\n");
    // A repository cloned inside the tree (a `.git` directory, not a submodule's `.git` file).
    t.file("inner/.git/HEAD", "ref: refs/heads/main\n");
    t.file("inner/.git/info/exclude", "*.js\n");
    t.file("inner/a.py", "x = 1\n");
    t.file("inner/b.js", "x\n");
    t.file("inner/.gitignore", "*.tmp\n");
    t.file("inner/c.tmp", "x\n");
    let u = enumerate(base.path(), &trusted()).unwrap();
    assert_eq!(status(&u, "top.py"), skipped(SkipRule::GitIgnored));
    assert!(u.get("top.js").unwrap().is_pending());
    // The outer `*.py` does not reach into the inner repository; its own rules do.
    assert!(u.get("inner/a.py").unwrap().is_pending());
    assert_eq!(status(&u, "inner/b.js"), skipped(SkipRule::GitIgnored));
    assert_eq!(status(&u, "inner/c.tmp"), skipped(SkipRule::GitIgnored));
    assert_eq!(dir_row(&u, "inner/.git").rule, SkipRule::VcsMetadata);
    let ignore_paths: Vec<&str> = u.ignore_files.iter().map(|i| i.path.as_str()).collect();
    assert_eq!(
        ignore_paths,
        [".gitignore", "inner/.git/info/exclude", "inner/.gitignore"]
    );
    assert_accounted(&u, &t.files);
}

#[test]
fn the_ignore_budget_leaves_files_analysed() {
    let base = tempfile::tempdir().unwrap();
    let mut t = Tree::new(base.path());
    let text = "a\nb\nignored.py\n";
    for d in 0..4 {
        t.file(&format!("d{d}/.gitignore"), text);
        t.file(&format!("d{d}/ignored.py"), "x = 1\n");
    }
    // Each file costs its size plus the base: two fit, the others do not.
    let each = text.len() as u64 + hunterkai_universe::ignores::IGNORE_FILE_BASE_COST;
    let limits = Limits {
        max_ignore_bytes: 2 * each + each / 2,
        ..Limits::default()
    };
    let u = enumerate_with(base.path(), &trusted(), &limits).unwrap();
    assert_eq!(status(&u, "d0/ignored.py"), skipped(SkipRule::GitIgnored));
    assert_eq!(status(&u, "d1/ignored.py"), skipped(SkipRule::GitIgnored));
    assert!(u.get("d2/ignored.py").unwrap().is_pending());
    assert!(u.get("d3/ignored.py").unwrap().is_pending());
    let states: Vec<IgnoreFileState> = u.ignore_files.iter().map(|i| i.state).collect();
    assert_eq!(
        states,
        [
            IgnoreFileState::Honoured,
            IgnoreFileState::Honoured,
            IgnoreFileState::OverBudget,
            IgnoreFileState::OverBudget,
        ]
    );
    assert_accounted(&u, &t.files);
}

#[test]
fn the_link_budget_caps_further_links() {
    let base = tempfile::tempdir().unwrap();
    let mut t = Tree::new(base.path());
    t.file("target.py", "x = 1\n");
    let mut made = true;
    for i in 0..5 {
        made &= t.link(Path::new("target.py"), &format!("l{i}.py"), false);
    }
    if !links_available(made) {
        return;
    }
    // Each link costs two probes (read the link, look at its target).
    let limits = Limits {
        max_link_probes: 5,
        ..Limits::default()
    };
    let u = enumerate_with(base.path(), &ScanConfig::default(), &limits).unwrap();
    assert_eq!(status(&u, "l0.py"), skipped(SkipRule::Symlink));
    assert_eq!(status(&u, "l1.py"), skipped(SkipRule::Symlink));
    for capped in ["l2.py", "l3.py", "l4.py"] {
        assert_eq!(
            status(&u, capped),
            Some(FileStatus::Capped {
                stage: "universe".to_owned(),
                bound: "max_link_probes=5".to_owned()
            })
        );
    }
    assert!(u.get("target.py").unwrap().is_pending());
    // Every link still has its own (capped) row: nothing under the root went unlisted.
    assert!(u.is_complete());
    assert_accounted(&u, &t.files);
    u.to_ledger(|_| FileStatus::Analysed)
        .check_conservation()
        .unwrap();
}

#[test]
fn ignore_files_that_cannot_be_honoured_hide_nothing() {
    let base = tempfile::tempdir().unwrap();
    let mut t = Tree::new(base.path());
    let mut big = String::from("*.py\n");
    while big.len() as u64 <= hunterkai_universe::ignores::IGNORE_FILE_MAX_BYTES {
        big.push_str("# padding padding padding padding padding padding padding\n");
    }
    t.file(".gitignore", &big);
    t.file("app.py", "x = 1\n");
    t.file("sub/.gitignore", "[unclosed\n*.js\n");
    t.file("sub/a.js", "x\n");
    t.file("sub/a.py", "x\n");
    let u = enumerate(base.path(), &trusted()).unwrap();
    assert!(
        u.get("app.py").unwrap().is_pending(),
        "a too-large ignore file is not applied"
    );
    assert_eq!(status(&u, "sub/a.js"), skipped(SkipRule::GitIgnored));
    assert!(u.get("sub/a.py").unwrap().is_pending());
    let states: Vec<(&str, IgnoreFileState, u32)> = u
        .ignore_files
        .iter()
        .map(|i| (i.path.as_str(), i.state, i.bad_lines))
        .collect();
    assert_eq!(
        states,
        [
            (".gitignore", IgnoreFileState::TooLarge, 0),
            ("sub/.gitignore", IgnoreFileState::Honoured, 0),
        ]
    );
}

#[test]
fn read_is_capped_and_refuses_what_it_must_not_read() {
    let base = tempfile::tempdir().unwrap();
    let (tree, links) = plant(base.path());
    let u = enumerate(&tree.root, &config()).unwrap();
    let app = u.get("app.py").unwrap();
    assert_eq!(app.read().unwrap(), b"import os\nprint(os.getcwd())\n");
    assert_eq!(
        content_hash(&app.read().unwrap()),
        *app.hash.as_ref().unwrap()
    );
    assert!(hunterkai_universe::read(u.get("huge.js").unwrap()).is_err());
    // A file skipped for another reason is never loaded whole when it is over the cap.
    assert!(hunterkai_universe::read(u.get("big.log").unwrap()).is_err());
    assert_eq!(
        hunterkai_universe::read(u.get("debug.log").unwrap()).unwrap(),
        b"log\n"
    );
    if links {
        assert!(hunterkai_universe::read(u.get("link_out.txt").unwrap()).is_err());
        assert!(hunterkai_universe::read(u.get("link_in.py").unwrap()).is_err());
    }
    // A file that grew after enumeration is refused, not read past its recorded size.
    fs::write(tree.root.join("pkg/mod.py"), "X = 1\nY = 2\n").unwrap();
    let err = u.get("pkg/mod.py").unwrap().read().unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    // So is one that changed in place or shrank: its recorded hash no longer matches.
    fs::write(tree.root.join("src/real.py"), "y = 2\n").unwrap();
    let err = u.get("src/real.py").unwrap().read().unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    fs::write(tree.root.join("lf.py"), "x = 1\n").unwrap();
    let err = u.get("lf.py").unwrap().read().unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    // A change that only converts line ends keeps the LF-normalised hash.
    fs::write(tree.root.join("crlf.py"), "x = 1\ny = 2\r\n").unwrap();
    assert_eq!(
        u.get("crlf.py").unwrap().read().unwrap(),
        b"x = 1\ny = 2\r\n"
    );
}

#[test]
fn errors_are_reserved_for_the_root_and_the_configuration() {
    let base = tempfile::tempdir().unwrap();
    let missing = base.path().join("missing");
    assert!(matches!(
        enumerate(&missing, &ScanConfig::default()),
        Err(UniverseError::Root { .. })
    ));
    let file = base.path().join("file.py");
    fs::write(&file, "x").unwrap();
    assert!(matches!(
        enumerate(&file, &ScanConfig::default()),
        Err(UniverseError::NotADirectory(_))
    ));
    let bad = ScanConfig {
        excludes: vec!["src/[".to_owned()],
        ..ScanConfig::default()
    };
    let err = enumerate(base.path(), &bad).unwrap_err();
    assert!(matches!(err, UniverseError::BadExclude { .. }));
    assert!(err.to_string().contains("src/["));
}

#[test]
fn hostile_names_get_rows() {
    let base = tempfile::tempdir().unwrap();
    let mut t = Tree::new(base.path());
    // Control characters, bidi overrides and spaces are valid names on Unix; Windows refuses
    // some of them, so plant what the platform allows.
    let names = [
        "spaces in name.py",
        "bidi\u{202E}txt.py",
        "emoji\u{1F600}.js",
        "new\nline.py",
        "tab\tname.py",
        "esc\u{1b}[31mred.py",
        "back\\slash.py",
    ];
    for name in names {
        if fs::write(base.path().join(name), "x = 1\n").is_ok() {
            t.files.insert(name.to_owned());
        }
    }
    assert!(t.files.len() >= 3);
    let u = enumerate(base.path(), &ScanConfig::default()).unwrap();
    assert_accounted(&u, &t.files);
    for f in &u.files {
        assert!(f.is_pending(), "{:?}", f.path);
        assert!(!f.flags.non_utf8_name);
    }
    // Names are data: serialised, no raw control character (a newline, a terminal escape)
    // reaches the output.
    let json = serde_json::to_string(&u).unwrap();
    assert!(!json.chars().any(char::is_control), "{json:?}");
}

/// Plant a file whose name is not valid Unicode; `None` when the platform refuses.
fn plant_non_unicode(dir: &Path, stem: &[u8], marker: u16) -> Option<()> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let _ = marker;
        let mut name = stem.to_vec();
        name.extend_from_slice(b".py");
        let name = std::ffi::OsStr::from_bytes(&name).to_os_string();
        fs::write(dir.join(name), "x = 1\n").ok()
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        let mut wide: Vec<u16> = stem
            .iter()
            .filter(|b| b.is_ascii())
            .map(|&b| u16::from(b))
            .collect();
        wide.push(marker);
        wide.extend(".py".encode_utf16());
        let name = std::ffi::OsString::from_wide(&wide);
        fs::write(dir.join(name), "x = 1\n").ok()
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (dir, stem, marker);
        None
    }
}

#[test]
fn non_unicode_names_are_lossy_unique_and_flagged() {
    let base = tempfile::tempdir().unwrap();
    // Two names that differ only in their invalid part render to the same lossy string.
    let a = plant_non_unicode(base.path(), b"bad\xff", 0xD800);
    let b = plant_non_unicode(base.path(), b"bad\xfe", 0xDC00);
    if a.is_none() || b.is_none() {
        // Linux file systems store any bytes; macOS and some Windows volumes refuse.
        if cfg!(target_os = "linux") {
            panic!("non-Unicode names must be testable on Linux");
        }
        eprintln!("note: this file system refuses non-Unicode names; check skipped");
        return;
    }
    fs::write(base.path().join("good.py"), "x = 1\n").unwrap();
    let u = enumerate(base.path(), &ScanConfig::default()).unwrap();
    let lossy: Vec<&str> = u
        .files
        .iter()
        .filter(|f| f.flags.non_utf8_name)
        .map(|f| f.path.as_str())
        .collect();
    assert_eq!(lossy, ["bad\u{FFFD}.py", "bad\u{FFFD}~2.py"]);
    for f in &u.files {
        assert_eq!(f.kind, FileKind::Source(Lang::Python), "{}", f.path);
        assert!(f.is_pending());
        assert!(f.read().is_ok(), "{} is read through its real name", f.path);
    }
    u.to_ledger(|_| FileStatus::Analysed)
        .check_conservation()
        .unwrap();
}

#[cfg(unix)]
mod unix_only {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn special_files_are_never_opened() {
        let base = tempfile::tempdir().unwrap();
        let fifo = base.path().join("pipe.py");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .is_ok_and(|s| s.success());
        if !made {
            eprintln!("note: mkfifo is unavailable; check skipped");
            return;
        }
        fs::write(base.path().join("app.py"), "x = 1\n").unwrap();
        // Opening the FIFO would block forever; the walk must return.
        let u = enumerate(base.path(), &ScanConfig::default()).unwrap();
        assert_eq!(status(&u, "pipe.py"), skipped(SkipRule::Unreadable));
        assert!(u.get("app.py").unwrap().is_pending());
        assert!(hunterkai_universe::read(u.get("pipe.py").unwrap()).is_err());
    }

    #[test]
    fn unreadable_files_and_directories_get_rows() {
        let base = tempfile::tempdir().unwrap();
        let mut t = Tree::new(base.path());
        t.file("locked/inside.py", "x = 1\n");
        t.file("closed.py", "x = 1\n");
        t.file("open.py", "x = 1\n");
        let locked = base.path().join("locked");
        let closed = base.path().join("closed.py");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).unwrap();
        let privileged = fs::read_dir(&locked).is_ok();
        let u = enumerate(base.path(), &ScanConfig::default());
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o644)).unwrap();
        let u = u.unwrap();
        if privileged {
            eprintln!("note: running with privileges that bypass permissions; check skipped");
            return;
        }
        let dir = u.get("locked").unwrap();
        assert!(dir.flags.directory);
        assert_eq!(dir.status, skipped(SkipRule::Unreadable));
        assert_eq!(status(&u, "closed.py"), skipped(SkipRule::Unreadable));
        assert!(u.get("open.py").unwrap().is_pending());
        u.to_ledger(|_| FileStatus::Analysed)
            .check_conservation()
            .unwrap();
    }

    #[test]
    fn a_linked_ignore_file_is_not_followed() {
        let base = tempfile::tempdir().unwrap();
        fs::write(base.path().join("rules.txt"), "*.py\n").unwrap();
        std::os::unix::fs::symlink("rules.txt", base.path().join(".gitignore")).unwrap();
        fs::write(base.path().join("app.py"), "x = 1\n").unwrap();
        let u = enumerate(base.path(), &ScanConfig::default()).unwrap();
        assert!(u.get("app.py").unwrap().is_pending());
        assert_eq!(status(&u, ".gitignore"), skipped(SkipRule::Symlink));
        assert_eq!(u.ignore_files.len(), 1);
        assert_eq!(u.ignore_files[0].state, IgnoreFileState::Symlink);
    }
}

#[cfg(windows)]
mod windows_only {
    use super::*;

    #[test]
    fn junctions_are_never_entered() {
        let base = tempfile::tempdir().unwrap();
        let outside = base.path().join("outside");
        let root = base.path().join("repo");
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(outside.join("secret.py"), "x = 1\n").unwrap();
        fs::write(root.join("src/app.py"), "x = 1\n").unwrap();
        // The loop must point at the root's long name (temporary directories can be given
        // by an 8.3 short name), written without the verbatim prefix `mklink` refuses.
        let canonical = fs::canonicalize(&root).unwrap();
        let long_root = std::path::PathBuf::from(
            canonical
                .to_string_lossy()
                .trim_start_matches(r"\\?\")
                .to_owned(),
        );
        let junction = |target: &Path, at: &Path| {
            std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(at)
                .arg(target)
                .output()
                .is_ok_and(|o| o.status.success())
        };
        if !junction(&outside, &root.join("j_out")) || !junction(&long_root, &root.join("j_loop")) {
            eprintln!("note: junctions could not be created; check skipped");
            return;
        }
        let u = enumerate(&root, &ScanConfig::default()).unwrap();
        assert_eq!(status(&u, "j_out"), skipped(SkipRule::OutOfTreeSymlink));
        assert_eq!(status(&u, "j_loop"), skipped(SkipRule::Symlink));
        assert!(!u.files.iter().any(|f| f.path.starts_with("j_out/")));
        assert!(!u.files.iter().any(|f| f.path.starts_with("j_loop/")));
        assert!(u.get("src/app.py").unwrap().is_pending());
    }
}

/// A tree whose skipped directories hold most of its files: two dependency trees with nested
/// packages, an ignored build directory and a little code of its own.
fn dependency_heavy(root: &Path) -> Tree {
    let mut t = Tree::new(root);
    t.file(".gitignore", "build/\n");
    t.file("src/app.js", "module.exports = 1;\n");
    t.file("web/src/view.js", "export const v = 1;\n");
    for (base, packages) in [("node_modules", 24), ("web/node_modules", 9)] {
        for p in 0..packages {
            for f in 0..4 {
                t.file(&format!("{base}/pkg{p:02}/lib/file{f}.js"), "x\n");
            }
            t.file(&format!("{base}/pkg{p:02}/package.json"), "{}\n");
            t.file(
                &format!("{base}/pkg{p:02}/node_modules/inner/index.js"),
                "x\n",
            );
        }
    }
    for f in 0..15 {
        t.file(&format!("build/out/chunk{f}.js"), "x\n");
    }
    t
}

#[test]
fn skipped_directories_are_counted_the_same_on_any_number_of_threads() {
    let base = tempfile::tempdir().unwrap();
    let t = dependency_heavy(base.path());
    let with = |threads: Option<usize>| {
        enumerate(
            base.path(),
            &ScanConfig {
                threads,
                ..trusted()
            },
        )
        .unwrap()
    };
    let one = with(Some(1));
    assert_eq!(one, with(Some(4)));
    assert_eq!(one, with(None));
    assert_eq!(dir_row(&one, "node_modules").files, 24 * 6);
    assert_eq!(dir_row(&one, "web/node_modules").files, 9 * 6);
    assert_eq!(dir_row(&one, "build").files, 15);
    assert_accounted(&one, &t.files);
}

#[test]
fn an_entry_bound_inside_skipped_directories_caps_the_same_on_any_number_of_threads() {
    let base = tempfile::tempdir().unwrap();
    dependency_heavy(base.path());
    for max_entries in [40, 90, 150, 260] {
        let limits = Limits {
            max_entries,
            ..Limits::default()
        };
        let with = |threads: Option<usize>| {
            let cfg = ScanConfig {
                threads,
                ..trusted()
            };
            enumerate_with(base.path(), &cfg, &limits).unwrap()
        };
        let one = with(Some(1));
        assert!(!one.is_complete(), "{max_entries}");
        assert_eq!(one, with(Some(4)), "{max_entries}");
        assert_eq!(one, with(None), "{max_entries}");
        // Every directory that was not counted is a capped row, and the ledger conserves.
        assert!(one.files.iter().any(|f| f.flags.directory
            && f.status
                == Some(FileStatus::Capped {
                    stage: "universe".to_owned(),
                    bound: format!("max_entries={max_entries}"),
                })));
        one.to_ledger(|_| FileStatus::Analysed)
            .check_conservation()
            .unwrap();
    }
}
