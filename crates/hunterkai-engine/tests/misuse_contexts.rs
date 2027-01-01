//! Misuse findings that a context holds at Plausible, end to end: the record says why and names
//! what decides, the default list leaves the finding out and counts it, and the context does not
//! hold the same misuse with an insecure default, in its own file or in another one.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{State, Tree, json_scan, own_tier, scan};
use serde_json::Value;

const SETTING: &str = r#"const https = require("https");

function agentFor(relay) {
  if (relay.allowSelfSigned) {
    return new https.Agent({ rejectUnauthorized: false });
  }
  return new https.Agent();
}

module.exports = { agentFor };
"#;

/// The setting comes from a module of its own.
const IMPORTED: &str = r#"const https = require("https");
const { relay } = require("./config");

function agent() {
  if (relay.allowSelfSigned) {
    return new https.Agent({ rejectUnauthorized: false });
  }
  return new https.Agent();
}

module.exports = { agent };
"#;

const DEFAULT: &str = r#"const https = require("https");

function agentFor(relay) {
  if (!relay.checkPeer) {
    return new https.Agent({ rejectUnauthorized: false });
  }
  return new https.Agent();
}

module.exports = { agentFor };
"#;

fn finding_in<'v>(report: &'v Value, path: &str) -> &'v Value {
    let found: Vec<&Value> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["location"]["path"] == path)
        .collect();
    assert_eq!(found.len(), 1, "{path}: {found:?}");
    found[0]
}

#[test]
fn a_setting_holds_a_misuse_finding_at_plausible() {
    let t = Tree::new();
    t.write("relay/setting.js", SETTING)
        .write("relay/unchecked.js", DEFAULT);
    let state = State::new();
    let (report, _) = json_scan(t.path(), &state, &[]);
    let held = finding_in(&report, "relay/setting.js");
    assert_eq!(held["tier"], "plausible");
    assert_eq!(held["blocking_cause"], "configured-setting");
    assert_eq!(held["claim_type"], "misuse");
    let message = held["message"].as_str().unwrap();
    assert!(
        message.starts_with("The certificate check is off here only when the setting `allowSelfSigned` (line 4) says so;"),
        "{message}"
    );
    // The rule's own explanation follows.
    assert!(message.contains("does not verify the server's TLS certificate"));
    let present = finding_in(&report, "relay/unchecked.js");
    assert_eq!(own_tier(present), "misuse-present");
    assert_eq!(present["blocking_cause"], "held-rule");

    // By default the text report counts both: a setting decides about one, and the rule of the
    // other is held for review.
    let text = String::from_utf8(scan(t.path(), &state, &[]).stdout).unwrap();
    assert!(!text.contains("relay/unchecked.js:5"), "{text}");
    assert!(!text.contains("relay/setting.js:5"), "{text}");
    assert!(text.contains("2 Plausible"), "{text}");
    let shown = scan(t.path(), &state, &["--show", "plausible"]).stdout;
    let shown = String::from_utf8(shown).unwrap();
    assert!(shown.contains("relay/setting.js:5"), "{shown}");
    assert!(shown.contains("relay/unchecked.js:5"), "{shown}");
    assert!(
        shown.contains("applies only when a setting of the application switches it on"),
        "{shown}"
    );
}

/// The tier of the certificate finding of `relay/setting.js` with one more file in the scan.
fn tier_beside(files: &[(&str, &str)], args: &[&str]) -> String {
    let t = Tree::new();
    t.write("relay/setting.js", IMPORTED);
    for (path, content) in files {
        t.write(path, content);
    }
    let (report, _) = json_scan(t.path(), &State::new(), args);
    let found = finding_in(&report, "relay/setting.js");
    let held = found["blocking_cause"] == "configured-setting";
    assert_eq!(held, own_tier(found) == "plausible", "{found}");
    own_tier(found).to_string()
}

#[test]
fn a_default_in_another_file_decides_the_tier() {
    let on = "module.exports = { relay: { allowSelfSigned: true } };\n";
    let off = "module.exports = { relay: { allowSelfSigned: false } };\n";
    for threads in ["1", "4"] {
        let args = ["--threads", threads];
        let tier = |files: &[(&str, &str)]| tier_beside(files, &args);
        assert_eq!(tier(&[("relay/config.js", on)]), "misuse-present");
        assert_eq!(tier(&[("relay/config.js", off)]), "plausible");
        let chosen = "module.exports = { allowSelfSigned: process.env.LAB === \"1\" };\n";
        assert_eq!(tier(&[("relay/config.js", chosen)]), "plausible");
        // Development settings and test code are not what the application runs with.
        assert_eq!(tier(&[("relay/config.dev.js", on)]), "plausible");
        assert_eq!(tier(&[("test/relay.test.js", on)]), "plausible");
        // Unless production code imports the test file.
        let reads = IMPORTED.replace("./config", "../test/presets");
        let files = [("test/presets.js", on), ("relay/setting.js", &reads)];
        assert_eq!(tier(&files), "misuse-present");
        // Nothing but the name ties a module to a setting that is read from another one, or to a
        // parameter.
        assert_eq!(tier(&[("relay/presets.js", on)]), "plausible");
        let files = [("relay/setting.js", SETTING), ("relay/config.js", on)];
        assert_eq!(tier(&files), "plausible");
    }
}

/// The stove of a sauna stops for the password that is printed on its sticker.
const REFUSES: &str = r#"import getpass
import sys

STICKER_DEFAULT_PASSWORD = "birch-0123456789"
REFUSED = (STICKER_DEFAULT_PASSWORD, "sauna")

if getpass.getpass("Stove: ") in REFUSED:
    sys.exit("Think of another one.")
"#;

/// Each file is read by a worker, which says what it does with the names it imports.
#[test]
fn what_other_files_do_with_a_refused_password_decides_the_tier() {
    let refuses = "from sauna.stove import REFUSED\n\n\nclass Timer:\n    def turn(self, typed):\n        if typed in REFUSED:\n            raise SystemExit(\"every guest has read this one\")\n";
    // After a warning the program goes on with the password.
    let warns = refuses.replace("raise SystemExit(", "log.warning(");
    let opens = "from sauna.stove import REFUSED\n\n\nclass Door:\n    def turn(self, typed):\n        self.is_open = typed in REFUSED\n";
    for threads in ["1", "4"] {
        let tier = |files: &[(&str, &str)]| {
            let t = Tree::new();
            t.write("sauna/stove.py", REFUSES);
            for (path, content) in files {
                t.write(path, content);
            }
            let (report, _) = json_scan(t.path(), &State::new(), &["--threads", threads]);
            let found = finding_in(&report, "sauna/stove.py");
            own_tier(found).to_string()
        };
        assert_eq!(tier(&[]), "plausible");
        assert_eq!(tier(&[("sauna/timer.py", refuses)]), "plausible");
        assert_eq!(tier(&[("sauna/timer.py", &warns)]), "misuse-present");
        assert_eq!(tier(&[("sauna/door.py", opens)]), "misuse-present");
        let files = [("sauna/timer.py", refuses), ("sauna/door.py", opens)];
        assert_eq!(tier(&files), "misuse-present");
    }
}

#[test]
fn a_name_in_a_message_is_escaped_like_any_repository_text() {
    let t = Tree::new();
    // A key that would close a code span and open a link, and one with a control character.
    t.write(
        "relay/odd.js",
        "if (config[\"insecure`](https://example.org)\"]) {\n  options.rejectUnauthorized = false;\n}\n\
         if (config[\"insecure\\u001b[31m\"]) {\n  options.strictSSL = false;\n}\n",
    );
    let state = State::new();
    for format in ["text", "md", "json", "sarif"] {
        let args = [
            "--format",
            format,
            "--show",
            "plausible",
            "--sarif-include",
            "plausible",
        ];
        let out = String::from_utf8(scan(t.path(), &state, &args).stdout).unwrap();
        assert!(!out.contains('\u{1b}'), "{format}: {out}");
    }
    let (report, _) = json_scan(t.path(), &state, &[]);
    for f in report["findings"].as_array().unwrap() {
        let message = f["message"].as_str().unwrap();
        assert_eq!(f["tier"], "plausible");
        assert!(message.contains("the setting read on line"), "{message}");
        assert!(!message.contains("example.org"), "{message}");
    }
}
