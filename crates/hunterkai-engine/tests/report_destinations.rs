//! Where `--output` sends a report: a file, a pipe that somebody reads, standard output by its
//! name. What cannot be written is refused before the scan.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{State, scan, skeleton};

/// The scan says what it did on standard error, so an empty list of runs and no such line mean
/// that it never started.
#[test]
fn an_output_that_cannot_be_written_is_refused_before_the_scan() {
    let tree = skeleton();
    let state = State::new();
    let elsewhere = tempfile::tempdir().unwrap();
    let folder = elsewhere.path().to_str().unwrap().to_string();
    let missing = elsewhere.path().join("missing").join("report.json");
    for (flag, path) in [
        ("--output", folder.as_str()),
        ("--output", missing.to_str().unwrap()),
        ("--bundle", folder.as_str()),
    ] {
        let out = scan(tree.path(), &state, &["--format", "json", flag, path]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(3), "{err}");
        assert!(out.stdout.is_empty());
        assert!(err.contains(&format!("{flag} ")), "{err}");
        assert!(err.contains(" cannot be written: "), "{err}");
        assert_eq!(
            flag == "--output",
            err.contains("without --output the report goes to standard output"),
            "{err}"
        );
        assert!(!err.contains(" files analysed"), "{err}");
    }
    assert!(state.runs().is_empty());
    assert_eq!(std::fs::read_dir(elsewhere.path()).unwrap().count(), 0);
}

#[cfg(unix)]
mod streams {
    use super::*;
    use common::Client;
    use serde_json::{Value, json};
    use std::os::unix::fs::FileTypeExt;

    #[test]
    fn a_named_pipe_stays_one_and_its_reader_gets_the_report() {
        let tree = skeleton();
        let state = State::new();
        let folder = tempfile::tempdir().unwrap();
        let pipe = folder.path().join("report.pipe");
        let made = std::process::Command::new("mkfifo").arg(&pipe).status();
        assert!(made.unwrap().success());
        let source = pipe.clone();
        let reader = std::thread::spawn(move || std::fs::read_to_string(source).unwrap());
        let args = ["--format", "json", "--output", pipe.to_str().unwrap()];
        let out = scan(tree.path(), &state, &args);
        let is_pipe = std::fs::symlink_metadata(&pipe)
            .unwrap()
            .file_type()
            .is_fifo();
        // Not before this: a reader without a writer never ends.
        assert!(
            is_pipe && out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let report: Value = serde_json::from_str(&reader.join().unwrap()).unwrap();
        assert!(!report["findings"].as_array().unwrap().is_empty());
        assert_eq!(std::fs::read_dir(folder.path()).unwrap().count(), 1);
    }

    #[test]
    fn standard_output_by_its_name_is_like_no_output_at_all() {
        let tree = skeleton();
        let state = State::new();
        for name in ["/dev/stdout", "/dev/fd/1"] {
            let args = ["--format", "json", "--output", name];
            let out = scan(tree.path(), &state, &args);
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{err}");
            assert!(!err.contains("report written to"), "{err}");
            let report: Value = serde_json::from_slice(&out.stdout).unwrap();
            assert!(!report["findings"].as_array().unwrap().is_empty());
        }
    }

    #[test]
    fn a_session_never_writes_a_report_into_its_own_answers() {
        let tree = skeleton();
        let state = State::new();
        let mut client = Client::start();
        client.initialize(state.path());
        let scanned = client.ok("scan", json!({"root": tree.path()}));
        for output in ["/dev/stdout", "/dev/fd/1", "/dev/fd/2"] {
            let params = json!({"scan_id": scanned["scan_id"], "format": "json", "output": output});
            let (answer, _) = client.call("report", params);
            assert_eq!(answer["error"]["code"], -32005, "{answer}");
            let message = answer["error"]["message"].as_str().unwrap();
            assert!(
                message.contains("an open file of the engine process"),
                "{message}"
            );
        }
        client.close_and_wait();
    }
}
