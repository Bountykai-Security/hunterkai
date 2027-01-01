//! State-directory tests: run files with MAC sidecars, tampering, retention, locks (including a
//! holder killed without cleanup) and concurrent disposition writers.

// Test helpers outside `#[test]` functions unwrap freely: a failure is a test failure.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use hunterkai_core::Disposition;
use hunterkai_core::config::Mode;
use hunterkai_core::ledger::{FileRow, FileStatus, UniverseKind};
use hunterkai_core::record::{Finding, Location};
use hunterkai_core::{FileKind, Span, Tier, VulnClass};
use hunterkai_ledger::lock::read_owner;
use hunterkai_ledger::{
    DispositionInput, DispositionSource, LedgerBuilder, LedgerError, LockGuard, RUNS_KEPT,
    ReportKind, ScanId, ScanRecord, StateStore,
};

struct TestDir(PathBuf);

impl TestDir {
    fn new(tag: &str) -> TestDir {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::SeqCst);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        let p = std::env::temp_dir().join(format!(
            "hunterkai-ledger-it-{tag}-{}-{n}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&p).unwrap();
        TestDir(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A state directory and a scanned tree side by side.
fn setup(tag: &str) -> (TestDir, PathBuf, PathBuf) {
    let t = TestDir::new(tag);
    let state = t.path().join("state");
    let repo = t.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    (t, state, repo)
}

fn finding(n: u32) -> Finding {
    Finding {
        id: format!("HK-{n:04}"),
        occurrence_id: format!("hk1-{n:024x}"),
        rule_id: "py.sql-injection".into(),
        class: VulnClass::SqlInjection,
        cwe: vec![89],
        severity: VulnClass::SqlInjection.default_severity(),
        claim_type: hunterkai_core::ClaimType::Flow,
        tier: Tier::Candidate,
        blocking_cause: None,
        edge_tier: Some(hunterkai_core::EdgeTier::Strict),
        title: "SQL injection: request data reaches a query".into(),
        message: "m".into(),
        location: Location {
            path: "app/db.py".into(),
            span: Span {
                start_byte: 1,
                end_byte: 9,
                start_line: 3,
                start_col: 5,
                end_line: 3,
                end_col: 13,
            },
            symbol: Some("app.db.find".into()),
            snippet: Some("cur.execute(q)".into()),
        },
        source: None,
        witness: Vec::new(),
        atoms: Vec::new(),
        guards_on_chop: Vec::new(),
        sanitizers_on_chop: Vec::new(),
        cone_signature: format!("cone1-{n:024x}"),
        region_complete: true,
        path_condition: hunterkai_core::PathCondition::Unchecked,
        attempt: hunterkai_core::AttemptOutcome::NotAttempted,
        disposition: Disposition::Open,
        alt_witnesses: 0,
        other_sources: vec![],
        fix_note: "sql-injection".into(),
        precision: "unmeasured".into(),
        secret: None,
        scope: Default::default(),
    }
}

fn ledger() -> hunterkai_core::ledger::CoverageLedger {
    let mut b = LedgerBuilder::new(UniverseKind::Filesystem);
    for p in ["app/db.py", "app/views.py"] {
        b.add_file(FileRow {
            path: p.into(),
            kind: FileKind::from_path(p),
            size: 10,
            hash: None,
            status: FileStatus::Analysed,
        })
        .unwrap();
    }
    b.add_candidates(Tier::Candidate, 1).unwrap();
    b.build().unwrap()
}

#[test]
fn a_run_round_trips_through_verified_files() {
    let (_t, state, repo) = setup("roundtrip");
    let store = StateStore::open(&state).unwrap();
    let r = store.repository(&repo).unwrap();
    let id = ScanId::new("20261111T100000Z-0a1b2c3d").unwrap();
    let run = r.create_run(&id).unwrap();
    let findings = vec![finding(1), finding(2)];
    let mut scan = ScanRecord::new(&id);
    scan.mode = Mode::Offline;
    scan.trusted = true;
    scan.wall_ms = 1234;
    run.write_findings(&findings).unwrap();
    run.write_coverage(&ledger()).unwrap();
    run.write_scan(&scan).unwrap();
    run.write_report(ReportKind::Sarif, b"{\"version\":\"2.1.0\"}\n")
        .unwrap();
    run.write_report(ReportKind::Markdown, b"## report\n")
        .unwrap();

    let again = store.repository(&repo).unwrap().run(&id).unwrap();
    assert_eq!(again.read_findings().unwrap().unwrap(), findings);
    assert_eq!(again.read_coverage().unwrap().unwrap(), ledger());
    let read = again.read_scan().unwrap().unwrap();
    assert_eq!(read, scan);
    assert_eq!(read.ledger_scope, "this clone");
    assert_eq!(
        again.read_report(ReportKind::Markdown).unwrap().unwrap(),
        b"## report\n"
    );
    assert!(again.read_report(ReportKind::Text).unwrap().is_none());
    // scan.json never holds an absolute path.
    let raw = std::fs::read_to_string(run.dir().join("scan.json")).unwrap();
    assert!(!raw.contains(repo.to_string_lossy().as_ref()));
    // Every written file has its sidecar.
    for name in [
        "findings.jsonl",
        "coverage.json",
        "scan.json",
        "report.sarif",
        "report.md",
    ] {
        assert!(run.dir().join(format!("{name}.mac")).exists(), "{name}");
    }
}

#[test]
fn a_scan_record_and_its_ledger_carry_the_reserved_format_fields() {
    let (_t, state, repo) = setup("reserved-fields");
    let store = StateStore::open(&state).unwrap();
    let r = store.repository(&repo).unwrap();
    let id = ScanId::new("20261111T100000Z-0a1b2c3d").unwrap();
    let run = r.create_run(&id).unwrap();
    let scan = ScanRecord::new(&id);
    assert_eq!(scan.derivation, hunterkai_core::Derivation::Cold);
    run.write_scan(&scan).unwrap();
    run.write_coverage(&ledger()).unwrap();

    let raw: serde_json::Value =
        serde_json::from_slice(&std::fs::read(run.dir().join("scan.json")).unwrap()).unwrap();
    assert_eq!(raw["derivation"], "cold");
    let ledger_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(run.dir().join("coverage.json")).unwrap()).unwrap();
    assert_eq!(
        ledger_json["languages"],
        serde_json::json!([{"language": "python", "band": "deep", "files": 2}])
    );

    // A record without the field reads as a cold derivation.
    let mut earlier = raw.clone();
    earlier.as_object_mut().unwrap().remove("derivation");
    let parsed: ScanRecord = serde_json::from_value(earlier).unwrap();
    assert_eq!(parsed.derivation, hunterkai_core::Derivation::Cold);
    // The reserved value reads too.
    let mut warm = raw;
    warm["derivation"] = serde_json::json!("warm");
    let parsed: ScanRecord = serde_json::from_value(warm).unwrap();
    assert_eq!(parsed.derivation, hunterkai_core::Derivation::Warm);
}

#[test]
fn a_new_state_directory_gets_its_version_file() {
    let (_t, state, _repo) = setup("version-new");
    let store = StateStore::open(&state).unwrap();
    assert_eq!(store.root(), state.as_path());
    assert_eq!(
        std::fs::read_to_string(state.join("state-version")).unwrap(),
        "1\n"
    );
    assert_eq!(hunterkai_ledger::STATE_VERSION, 1);
}

#[test]
fn a_state_directory_without_a_version_file_is_version_one() {
    let (_t, state, repo) = setup("version-missing");
    let id = ScanId::new("20261111T100000Z-0a1b2c3d").unwrap();
    {
        let store = StateStore::open(&state).unwrap();
        let run = store.repository(&repo).unwrap().create_run(&id).unwrap();
        run.write_findings(&[finding(1)]).unwrap();
    }
    // A directory without a version file.
    std::fs::remove_file(state.join("state-version")).unwrap();
    let store = StateStore::open(&state).unwrap();
    let run = store.repository(&repo).unwrap().run(&id).unwrap();
    assert_eq!(run.read_findings().unwrap().unwrap().len(), 1);
    assert_eq!(
        std::fs::read_to_string(state.join("state-version")).unwrap(),
        "1\n"
    );
}

#[test]
fn a_newer_state_directory_is_refused_and_left_untouched() {
    let (_t, state, repo) = setup("version-newer");
    let id = ScanId::new("20261111T100000Z-0a1b2c3d").unwrap();
    {
        let store = StateStore::open(&state).unwrap();
        let run = store.repository(&repo).unwrap().create_run(&id).unwrap();
        run.write_findings(&[finding(1)]).unwrap();
    }
    std::fs::write(state.join("state-version"), "2\n").unwrap();
    let before = snapshot(&state);
    match StateStore::open(&state) {
        Err(LedgerError::StateVersionNewer {
            found, supported, ..
        }) => assert_eq!((found, supported), (2, 1)),
        Err(other) => panic!("{other:?}"),
        Ok(_) => panic!("a state directory of a newer version was opened"),
    }
    assert_eq!(
        snapshot(&state),
        before,
        "a refused directory is not written"
    );
    // The current version opens again.
    std::fs::write(state.join("state-version"), "1\n").unwrap();
    assert!(StateStore::open(&state).is_ok());
}

#[test]
fn an_unreadable_version_file_is_refused() {
    let (_t, state, _repo) = setup("version-unusable");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(state.join("state-version"), "not a number").unwrap();
    assert!(matches!(
        StateStore::open(&state),
        Err(LedgerError::StateVersionUnusable { .. })
    ));
}

/// Every file under `dir` with its content, in path order.
fn snapshot(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.push((p.clone(), std::fs::read(&p).unwrap()));
            }
        }
    }
    out.sort();
    out
}

#[test]
fn extra_run_files_are_verified_like_the_others() {
    let (_t, state, repo) = setup("extra");
    let store = StateStore::open(&state).unwrap();
    let r = store.repository(&repo).unwrap();
    let id = ScanId::new("20261111T100000Z-0a1b2c3e").unwrap();
    let run = r.create_run(&id).unwrap();
    run.write_file(
        "evidence.jsonl",
        b"{\"a\":1}
",
    )
    .unwrap();
    assert_eq!(
        run.read_file("evidence.jsonl", 1024).unwrap().unwrap(),
        b"{\"a\":1}
"
    );
    assert!(run.read_file("claims.jsonl", 1024).unwrap().is_none());
    assert!(run.write_file("../escape", b"x").is_err());
    assert!(run.read_file("a/b", 1024).is_err());
    // Over the limit is refused; a tampered file is dropped.
    assert!(run.read_file("evidence.jsonl", 2).is_err());
    std::fs::write(
        run.dir().join("evidence.jsonl"),
        b"{\"a\":2}
",
    )
    .unwrap();
    assert!(run.read_file("evidence.jsonl", 1024).is_err());
    assert!(run.read_file("evidence.jsonl", 1024).unwrap().is_none());
}

#[test]
fn tampered_or_moved_files_are_dropped_not_trusted() {
    let (_t, state, repo) = setup("tamper");
    let store = StateStore::open(&state).unwrap();
    let r = store.repository(&repo).unwrap();
    let a = r.create_run(&ScanId::new("run-a").unwrap()).unwrap();
    let b = r.create_run(&ScanId::new("run-b").unwrap()).unwrap();
    a.write_findings(&[finding(1)]).unwrap();
    b.write_findings(&[finding(2)]).unwrap();

    // An edit in place.
    let path = a.dir().join("findings.jsonl");
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, text.replace("candidate", "validated")).unwrap();
    assert!(matches!(
        a.read_findings(),
        Err(LedgerError::MacMismatch { .. })
    ));
    assert!(!path.exists(), "a failed file is dropped");
    assert!(a.read_findings().unwrap().is_none());

    // A file and its sidecar copied from another run: the MAC is bound to its place.
    for name in ["findings.jsonl", "findings.jsonl.mac"] {
        std::fs::copy(b.dir().join(name), a.dir().join(name)).unwrap();
    }
    assert!(matches!(
        a.read_findings(),
        Err(LedgerError::MacMismatch { .. })
    ));

    // A file written by someone without the key.
    std::fs::write(a.dir().join("coverage.json"), b"{}").unwrap();
    assert!(matches!(
        a.read_coverage(),
        Err(LedgerError::MacMissing { .. })
    ));

    // Another user's key (a different state directory) cannot vouch for this one's files.
    let other = TestDir::new("other-state");
    let foreign = StateStore::open(other.path()).unwrap();
    let fr = foreign.repository(&repo).unwrap();
    let frun = fr.create_run(&ScanId::new("run-b").unwrap()).unwrap();
    frun.write_findings(&[finding(3)]).unwrap();
    for name in ["findings.jsonl", "findings.jsonl.mac"] {
        std::fs::copy(frun.dir().join(name), b.dir().join(name)).unwrap();
    }
    assert!(matches!(
        b.read_findings(),
        Err(LedgerError::MacMismatch { .. })
    ));
}

#[test]
fn the_state_directory_must_be_outside_the_scanned_tree() {
    let t = TestDir::new("inside");
    let repo = t.path().join("repo");
    let state = repo.join(".state");
    std::fs::create_dir_all(&state).unwrap();
    let store = StateStore::open(&state).unwrap();
    assert!(matches!(
        store.repository(&repo),
        Err(LedgerError::StateInsideTree { .. })
    ));
}

#[test]
fn repository_ids_follow_the_canonical_root() {
    let (_t, state, repo) = setup("repoid");
    let store = StateStore::open(&state).unwrap();
    std::fs::create_dir_all(repo.join("sub")).unwrap();
    let a = store.repository(&repo).unwrap();
    let b = store.repository(&repo.join("sub").join("..")).unwrap();
    assert_eq!(a.id(), b.id());
    let c = store.repository(&repo.join("sub")).unwrap();
    assert_ne!(a.id(), c.id());
}

#[test]
fn only_the_last_runs_are_kept() {
    let (_t, state, repo) = setup("retention");
    let store = StateStore::open(&state).unwrap();
    let r = store.repository(&repo).unwrap();
    let total = RUNS_KEPT + 5;
    for i in 0..total {
        let id = ScanId::new(format!("run-{i:03}")).unwrap();
        r.create_run(&id).unwrap().write_findings(&[]).unwrap();
        // Distinct creation times even on file systems with coarse timestamps.
        std::thread::sleep(Duration::from_millis(15));
    }
    let runs = r.runs().unwrap();
    assert_eq!(runs.len(), RUNS_KEPT);
    let expected: Vec<String> = (total - RUNS_KEPT..total)
        .map(|i| format!("run-{i:03}"))
        .collect();
    let got: Vec<&str> = runs.iter().map(ScanId::as_str).collect();
    assert_eq!(got, expected);
    // The current run is never pruned, even when asked to keep nothing else.
    let last = runs.last().unwrap().clone();
    let removed = r.prune_runs(0, Some(&last)).unwrap();
    assert_eq!(removed.len(), RUNS_KEPT - 1);
    assert_eq!(r.runs().unwrap(), vec![last]);
    // A stray file or a badly named directory is never touched.
    std::fs::write(r.dir().join("runs").join("notes.txt"), b"x").unwrap();
    std::fs::create_dir(r.dir().join("runs").join("..odd")).unwrap();
    r.prune_runs(0, None).unwrap();
    assert!(r.dir().join("runs").join("notes.txt").exists());
    assert!(r.dir().join("runs").join("..odd").exists());
    assert!(r.runs().unwrap().is_empty());
}

#[test]
fn one_scan_at_a_time_per_repository() {
    let (_t, state, repo) = setup("scanlock");
    let store = StateStore::open(&state).unwrap();
    let r = store.repository(&repo).unwrap();
    let held = r.lock_scan().unwrap();
    match r.lock_scan() {
        Err(LedgerError::Busy { lock, owner }) => {
            assert_eq!(lock, "scan");
            assert_eq!(owner.unwrap().pid, std::process::id());
        }
        other => panic!("expected Busy, got {other:?}"),
    }
    // Another repository is independent.
    let other = _t.path().join("repo2");
    std::fs::create_dir_all(&other).unwrap();
    let _o = store.repository(&other).unwrap().lock_scan().unwrap();
    drop(held);
    r.lock_scan().unwrap();
}

#[test]
fn two_writers_append_dispositions_concurrently() {
    let (_t, state, repo) = setup("writers");
    std::thread::scope(|s| {
        for w in 0..2u32 {
            let (state, repo) = (state.clone(), repo.clone());
            s.spawn(move || {
                // Each writer opens its own store handle, as two processes would.
                let store = StateStore::open(&state).unwrap();
                let log = store.repository(&repo).unwrap().dispositions();
                for i in 0..20u32 {
                    log.append(
                        DispositionInput {
                            occurrence_id: format!("hk1-{:024x}", w * 100 + i),
                            disposition: Disposition::HumanDismissed,
                            source: DispositionSource::Dismissal,
                            trusted: true,
                            who: format!("writer-{w}"),
                            when: hunterkai_ledger::time::now_rfc3339(),
                            reason: "test".into(),
                            cone_signature: None,
                        },
                        Duration::from_secs(60),
                    )
                    .unwrap();
                }
            });
        }
    });
    let store = StateStore::open(&state).unwrap();
    let log = store.repository(&repo).unwrap().dispositions();
    let status = log.verify().unwrap();
    assert_eq!(status.entries, 40);
    let entries = log.entries().unwrap();
    for w in 0..2 {
        let mine: Vec<&String> = entries
            .iter()
            .filter(|e| e.who == format!("writer-{w}"))
            .map(|e| &e.occurrence_id)
            .collect();
        assert_eq!(mine.len(), 20);
        let mut sorted = mine.clone();
        sorted.sort();
        assert_eq!(mine, sorted, "each writer's entries keep their order");
    }
}

const CHILD_STATE: &str = "HUNTERKAI_LEDGER_TEST_CHILD_STATE";
const CHILD_REPO: &str = "HUNTERKAI_LEDGER_TEST_CHILD_REPO";

/// Not a test on its own: when the parent test below starts this binary with the environment
/// set, this takes the scan lock and waits to be killed.
#[test]
fn child_holds_scan_lock() {
    let (Some(state), Some(repo)) = (std::env::var_os(CHILD_STATE), std::env::var_os(CHILD_REPO))
    else {
        return;
    };
    let store = StateStore::open(PathBuf::from(state)).unwrap();
    let guard = store
        .repository(Path::new(&repo))
        .unwrap()
        .lock_scan()
        .unwrap();
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(120) {
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(guard);
}

#[test]
fn a_killed_holder_leaves_a_stale_lock_that_is_broken_safely() {
    let (_t, state, repo) = setup("killed");
    let store = StateStore::open(&state).unwrap();
    let r = store.repository(&repo).unwrap();
    let lock = r.dir().join("scan.lock");

    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "child_holds_scan_lock",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_STATE, &state)
        .env(CHILD_REPO, &repo)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let child_pid = child.id();

    // Wait until the child holds the lock.
    let start = Instant::now();
    loop {
        if read_owner(&lock).is_some_and(|o| o.pid == child_pid) {
            break;
        }
        if start.elapsed() > Duration::from_secs(60) {
            let _ = child.kill();
            panic!("the child never took the lock");
        }
        if let Ok(Some(status)) = child.try_wait() {
            panic!("the child exited early: {status}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    match r.lock_scan() {
        Err(LedgerError::Busy { owner, .. }) => assert_eq!(owner.unwrap().pid, child_pid),
        other => panic!("expected Busy while the child lives, got {other:?}"),
    }

    // Kill it without any chance to clean up (SIGKILL on Unix, TerminateProcess on Windows).
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(
        read_owner(&lock).map(|o| o.pid),
        Some(child_pid),
        "the dead holder's record is still there"
    );

    // The OS released its lock (Windows may take a moment), so the lock is stale: taking it
    // reports the dead holder and replaces its record.
    let guard = LockGuard::acquire(&lock, "scan", Duration::from_secs(30)).unwrap();
    assert_eq!(guard.broke_stale().map(|o| o.pid), Some(child_pid));
    assert_eq!(read_owner(&lock).unwrap().pid, std::process::id());
    drop(guard);
    assert!(read_owner(&lock).is_none());
}
