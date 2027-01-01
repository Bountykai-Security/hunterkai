//! Helpers of the end-to-end tests: temporary trees and state directories, the engine binary
//! (the one Cargo built for these tests), the run state it writes, and a JSON-RPC client that
//! talks to `hunterkai-engine serve` over its standard input and output.
//!
//! Every tree is synthetic and written here; nothing is ever executed but the engine.

#![allow(dead_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitStatus, Output, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use hunterkai_core::ledger::CoverageLedger;
use hunterkai_core::record::Finding;
use serde_json::{Value, json};

/// The engine binary under test.
pub fn engine() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_hunterkai-engine"))
}

/// A temporary directory with files written into it.
pub struct Tree {
    dir: tempfile::TempDir,
}

impl Tree {
    pub fn new() -> Tree {
        Tree {
            dir: tempfile::tempdir().unwrap(),
        }
    }

    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    /// Write `content` to `rel` (forward slashes), creating directories.
    pub fn write(&self, rel: &str, content: &str) -> &Tree {
        self.write_bytes(rel, content.as_bytes())
    }

    pub fn write_bytes(&self, rel: &str, content: &[u8]) -> &Tree {
        let p = self.dir.path().join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, content).unwrap();
        self
    }

    pub fn read(&self, rel: &str) -> String {
        std::fs::read_to_string(self.dir.path().join(rel)).unwrap()
    }
}

/// A Flask view with a SQL query built from request data.
pub const PY_VULNERABLE: &str = r#"import sqlite3

from flask import Flask, request

app = Flask(__name__)


@app.route("/users")
def users():
    name = request.args.get("name", "")
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute(f"SELECT id FROM users WHERE name = '{name}'")
    return {"rows": cur.fetchall()}
"#;

/// The same view with a bind parameter.
pub const PY_FIXED: &str = r#"import sqlite3

from flask import Flask, request

app = Flask(__name__)


@app.route("/users")
def users():
    name = request.args.get("name", "")
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute("SELECT id FROM users WHERE name = ?", (name,))
    return {"rows": cur.fetchall()}
"#;

/// An Express route that runs a shell command built from the query string.
pub const JS_VULNERABLE: &str = r#"const { exec } = require("child_process");
const express = require("express");

const app = express();

app.get("/ping", (req, res) => {
  exec("ping -c 1 " + req.query.host, (error) => {
    res.json({ ok: !error });
  });
});

module.exports = app;
"#;

/// The same route with an argument vector and no shell.
pub const JS_FIXED: &str = r#"const { execFile } = require("child_process");
const express = require("express");

const app = express();

app.get("/ping", (req, res) => {
  execFile("ping", ["-c", "1", "--", String(req.query.host)], { timeout: 10000 }, (error) => {
    res.json({ ok: !error });
  });
});

module.exports = app;
"#;

/// A tree with the walking skeleton: both vulnerable files and their fixed twins.
pub fn skeleton() -> Tree {
    let t = Tree::new();
    t.write("app/views.py", PY_VULNERABLE)
        .write("app/views_fixed.py", PY_FIXED)
        .write("web/server.js", JS_VULNERABLE)
        .write("web/server_fixed.js", JS_FIXED);
    t
}

/// A state directory outside every scanned tree.
pub struct State {
    dir: tempfile::TempDir,
}

impl State {
    pub fn new() -> State {
        State {
            dir: tempfile::tempdir().unwrap(),
        }
    }

    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    /// Every run directory, sorted by path.
    pub fn runs(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let repos = self.dir.path().join("repos");
        let Ok(entries) = std::fs::read_dir(repos) else {
            return out;
        };
        for repo in entries.flatten() {
            if let Ok(runs) = std::fs::read_dir(repo.path().join("runs")) {
                out.extend(runs.flatten().map(|r| r.path()));
            }
        }
        out.sort();
        out
    }

    /// The run directory of a scan id.
    pub fn run(&self, scan_id: &str) -> PathBuf {
        self.runs()
            .into_iter()
            .find(|p| p.file_name().is_some_and(|n| n == scan_id))
            .unwrap_or_else(|| panic!("no run {scan_id}"))
    }
}

/// Run `hunterkai-engine scan <root> <args...>` with this state directory.
pub fn scan(root: &Path, state: &State, args: &[&str]) -> Output {
    scan_with_env(root, state, args, &[])
}

/// Like [`scan`], with extra environment variables for the engine (and its workers).
pub fn scan_with_env(root: &Path, state: &State, args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(engine());
    cmd.arg("scan").arg(root).args(args);
    cmd.env("HUNTERKAI_STATE_DIR", state.path());
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().unwrap()
}

/// The scan id an engine printed on standard error for a one-shot scan.
pub fn scan_id_of(output: &Output) -> String {
    let err = String::from_utf8_lossy(&output.stderr);
    let start = err.find("scan ").expect("no scan id on stderr") + 5;
    err[start..].split(':').next().unwrap().trim().to_string()
}

/// Run a one-shot JSON scan and return the report and the scan id.
pub fn json_scan(root: &Path, state: &State, extra: &[&str]) -> (Value, String) {
    let mut args = vec!["--format", "json"];
    args.extend_from_slice(extra);
    let out = scan(root, state, &args);
    assert!(
        out.status.success(),
        "scan failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    (report, scan_id_of(&out))
}

/// The findings and coverage ledger a run stored.
pub fn stored(run: &Path) -> (Vec<Finding>, CoverageLedger) {
    let findings = std::fs::read_to_string(run.join("findings.jsonl"))
        .unwrap()
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let ledger =
        serde_json::from_slice(&std::fs::read(run.join("coverage.json")).unwrap()).unwrap();
    (findings, ledger)
}

/// The tier of a finding of a JSON report apart from the mark of its rule: a finding that only a
/// rule held for review keeps at Plausible counts as listed. Which shipped rules are held changes
/// from release to release, so a test about something else asks for this tier.
pub fn own_tier(finding: &Value) -> &str {
    let tier = finding["tier"].as_str().unwrap();
    if finding["blocking_cause"] != "held-rule" {
        return tier;
    }
    assert_eq!(tier, "plausible", "{finding}");
    match finding["claim_type"].as_str() {
        Some("misuse") => "misuse-present",
        _ => "candidate",
    }
}

/// Findings of a JSON report as (class, path, line, [`own_tier`]).
pub fn finding_rows(report: &Value) -> Vec<(String, String, u64, String)> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["class"].as_str().unwrap().to_string(),
                f["location"]["path"].as_str().unwrap().to_string(),
                f["location"]["span"]["start_line"].as_u64().unwrap(),
                own_tier(f).to_string(),
            )
        })
        .collect()
}

/// The status of a file's ledger row in a JSON report's ledger.
pub fn file_status(report_or_ledger: &Value, path: &str) -> Value {
    let ledger = if report_or_ledger.get("ledger").is_some() {
        &report_or_ledger["ledger"]
    } else {
        report_or_ledger
    };
    ledger["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"] == path)
        .cloned()
        .unwrap_or_else(|| panic!("no row for {path}"))
}

/// A JSON-RPC client of `hunterkai-engine serve`.
pub struct Client {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    next_id: u64,
}

/// How long a test waits for one message.
pub const WAIT: Duration = Duration::from_secs(300);

impl Client {
    pub fn start() -> Client {
        Client::start_with_env(&[])
    }

    pub fn start_with_env(env: &[(&str, &str)]) -> Client {
        let mut cmd = Command::new(engine());
        cmd.arg("serve")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        for (k, v) in env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().unwrap();
        let stdout = child.stdout.take().unwrap();
        let stdin = child.stdin.take();
        let (tx, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Client {
            child,
            stdin,
            lines,
            next_id: 1,
        }
    }

    /// Write one raw line.
    pub fn send_line(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().unwrap();
        stdin.write_all(line.as_bytes()).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
    }

    /// Read the next message.
    pub fn read(&mut self) -> Value {
        let line = self
            .lines
            .recv_timeout(WAIT)
            .expect("no message from the engine");
        assert!(
            !line.contains('\r'),
            "a message holds a raw carriage return"
        );
        serde_json::from_str(&line).unwrap()
    }

    /// Send a request; return its response and the notifications that came before it.
    pub fn call(&mut self, method: &str, params: Value) -> (Value, Vec<Value>) {
        let id = self.next_id;
        self.next_id += 1;
        self.send_line(
            &json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}).to_string(),
        );
        let mut notes = Vec::new();
        loop {
            let m = self.read();
            if m.get("id") == Some(&json!(id)) {
                return (m, notes);
            }
            assert!(m.get("id").is_none(), "a response for another request: {m}");
            notes.push(m);
        }
    }

    /// Send a request and return its result, failing on an error.
    pub fn ok(&mut self, method: &str, params: Value) -> Value {
        let (m, _) = self.call(method, params);
        assert!(m.get("error").is_none(), "{method} failed: {m}");
        m["result"].clone()
    }

    /// Send a request and return its error kind.
    pub fn err(&mut self, method: &str, params: Value) -> (i64, String) {
        let (m, _) = self.call(method, params);
        let e = &m["error"];
        assert!(e.is_object(), "{method} did not fail: {m}");
        (
            e["code"].as_i64().unwrap(),
            e["data"]["kind"].as_str().unwrap().to_string(),
        )
    }

    /// `initialize` with a state directory.
    pub fn initialize(&mut self, state: &Path) -> Value {
        self.ok(
            "initialize",
            json!({"schema": "0.1", "client": {"name": "tests", "version": "0"}, "state_dir": state}),
        )
    }

    /// Close standard input and wait for the engine to exit.
    pub fn close_and_wait(&mut self) -> ExitStatus {
        drop(self.stdin.take());
        self.wait()
    }

    /// Wait for the engine to exit (within [`WAIT`]).
    pub fn wait(&mut self) -> ExitStatus {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "the engine did not exit");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
