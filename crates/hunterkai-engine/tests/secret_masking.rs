//! No secret that HunterKai recognises in a scanned file reaches an output or a stored file raw: not
//! where a rule reports it, not where the file writes the same value again, and not where only its
//! form (a command line, a URL, a header) says that it is one.
//!
//! The values below are synthetic. Known formats are assembled at run time from two parts, so
//! this file never holds a token a secret scanner would report.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::{Path, PathBuf};

use common::{Client, State, Tree, json_scan, scan};
use serde_json::{Value, json};

const ALL_TIERS: &str = "validated,validated-policy,misuse-present,candidate,agent-observed,\
                         plausible,assist,unresolved,suppressed";

/// The pieces of a secret that must not appear: every run of eight characters.
fn pieces(secret: &str) -> Vec<String> {
    let chars: Vec<char> = secret.chars().collect();
    chars.windows(8).map(|w| w.iter().collect()).collect()
}

/// What the scan of a tree printed, answered and stored, by name.
struct Outputs {
    texts: Vec<(String, String)>,
    report: Value,
}

impl Outputs {
    fn add(&mut self, name: impl Into<String>, text: impl Into<String>) {
        self.texts.push((name.into(), text.into()));
    }

    /// Fails with every place where a piece of a secret appears.
    fn assert_free_of(&self, secrets: &[&str]) {
        let mut leaks = Vec::new();
        for secret in secrets {
            assert!(
                secret.chars().count() >= 8,
                "{secret} is too short to check"
            );
            for piece in pieces(secret) {
                for (name, text) in &self.texts {
                    if let Some(at) = text.find(&piece) {
                        let line: String = text[..at]
                            .chars()
                            .rev()
                            .take(90)
                            .collect::<Vec<_>>()
                            .into_iter()
                            .rev()
                            .chain(text[at..].chars().take(60))
                            .collect();
                        leaks.push(format!("{name}: {secret}: {}", line.escape_debug()));
                    }
                }
            }
        }
        leaks.sort();
        leaks.dedup_by_key(|l| l.split(": ").take(2).collect::<String>());
        assert!(leaks.is_empty(), "raw secrets:\n{}", leaks.join("\n"));
    }
}

/// Every file below `dir`.
fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files(&path, out);
        } else {
            out.push(path);
        }
    }
}

/// Scan `tree` and collect everything a user, a tool or a model can read about it: the four
/// report formats, the answers of the RPC methods and every file of the state directory.
fn outputs_of(tree: &Tree) -> Outputs {
    let state = State::new();
    let (report, scan_id) = json_scan(tree.path(), &state, &["--include-tests"]);
    let mut all = Outputs {
        texts: Vec::new(),
        report,
    };
    all.add("report json", all.report.to_string());
    let bundle = tempfile::tempdir().unwrap();
    let bundle_file = bundle.path().join("bundle.json");
    for format in ["text", "md", "sarif"] {
        let args = [
            "--format",
            format,
            "--include-tests",
            "--show",
            ALL_TIERS,
            "--sarif-include",
            ALL_TIERS,
            "--bundle",
            bundle_file.to_str().unwrap(),
        ];
        let out = scan(tree.path(), &state, &args);
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "{err}");
        all.add(
            format!("report {format}"),
            String::from_utf8(out.stdout).unwrap(),
        );
        all.add(format!("messages of {format}"), err);
    }
    all.add(
        "bundle file",
        std::fs::read_to_string(&bundle_file).unwrap(),
    );

    let mut c = Client::start();
    c.initialize(state.path());
    let listed = c.ok("findings", json!({"scan_id": scan_id, "limit": 1000}));
    all.add("findings", listed.to_string());
    for f in listed["findings"].as_array().unwrap() {
        let id = json!({"scan_id": scan_id, "id": f["id"]});
        all.add("explain", c.ok("explain", id.clone()).to_string());
        let (answer, _) = c.call("slice", id);
        let Some(slice) = answer.get("result") else {
            continue;
        };
        all.add("slice", slice.to_string());
        let mut numbers = Vec::new();
        node_numbers(slice, &mut numbers);
        numbers.sort_unstable();
        numbers.dedup();
        for node in numbers {
            for method in ["expand", "guards"] {
                let (answer, _) = c.call(method, json!({"scan_id": scan_id, "node": node}));
                all.add(method, answer.to_string());
                if let Some(function) = answer["result"]["node"].get("function") {
                    let params = json!({"scan_id": scan_id, "function": function});
                    let (answer, _) = c.call("callers", params);
                    all.add("callers", answer.to_string());
                }
            }
        }
    }
    all.add(
        "coverage",
        c.ok("coverage", json!({"scan_id": scan_id, "files": true}))
            .to_string(),
    );
    for method in ["list_validated", "bundle", "inventory"] {
        all.add(
            method,
            c.ok(method, json!({"scan_id": scan_id})).to_string(),
        );
    }
    let (draft, _) = c.call("policy_draft", json!({"scan_id": scan_id}));
    all.add("policy_draft", draft.to_string());
    for format in ["text", "md", "json", "sarif"] {
        let params = json!({"scan_id": scan_id, "format": format, "include_tests": true});
        all.add(
            format!("report call {format}"),
            c.ok("report", params).to_string(),
        );
    }
    drop(c);

    let mut stored = Vec::new();
    files(state.path(), &mut stored);
    assert!(stored.len() > 5, "{stored:?}");
    for path in stored {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let text = String::from_utf8_lossy(&std::fs::read(&path).unwrap()).into_owned();
        all.add(format!("state file {name}"), text);
    }
    all
}

/// The numbers of the graph nodes and slice steps an answer names.
fn node_numbers(v: &Value, out: &mut Vec<u64>) {
    match v {
        Value::Object(m) => {
            for (key, value) in m {
                if key == "n" || key == "node" || key == "id" {
                    out.extend(value.as_u64());
                }
                node_numbers(value, out);
            }
        }
        Value::Array(items) => items.iter().for_each(|i| node_numbers(i, out)),
        _ => {}
    }
}

fn rules(report: &Value) -> Vec<&str> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap())
        .collect()
}

#[test]
fn a_value_written_again_or_as_a_credential_never_appears_raw() {
    let setting = "Rk4vTz81QmWx0pLd";
    let (command, url, header, option) = (
        "Hs72bNcY5tGa9eUj",
        "Vd83mQpZ71xxKe",
        "Fw6yLr2Pj8Zk4Tn0",
        "Mx9cEo3Ub7Is5Ah1",
    );
    let (test_password, connection) = ("Bt5nGi8Wq2Cy6Rf3", "Oy1kSd7Vh4Ex9Mz2");
    let t = Tree::new();
    t.write(
        "app/jobs.py",
        &format!(
            r#"import os

import requests
from flask import Flask, request

app = Flask(__name__)
DB_PASSWORD = "{setting}"


@app.route("/jobs")
def jobs():
    query = request.args["q"]
    # The nightly job logs in with {setting} as well.
    os.system("mysql -p{setting} -e " + query)
    os.system("mysql -u root -p{command} -e " + query)
    os.system("pg_dump --password={option} " + query)
    os.system("dump 'Server=db;Password={connection};' " + query)
    os.system("curl https://svc:{url}@api.internal/ " + query)
    requests.get(request.args["u"], headers={{"Authorization": "Bearer {header}"}})
    return "ok"
"#
        ),
    )
    .write(
        "tests/test_jobs.py",
        &format!(
            r#"import os

from flask import request

PASSWORD = "{test_password}"


def handler():
    os.system("mysql -h db {test_password} " + request.args["q"])
"#
        ),
    );
    let all = outputs_of(&t);
    let commands = rules(&all.report)
        .iter()
        .filter(|r| **r == "py.command-injection")
        .count();
    assert_eq!(commands, 6, "{:?}", rules(&all.report));
    all.assert_free_of(&[
        setting,
        command,
        url,
        header,
        option,
        test_password,
        connection,
    ]);
    // The lines stay readable around what is masked.
    let sites: Vec<&str> = all.report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["location"]["snippet"].as_str())
        .collect();
    for part in ["mysql -pRk4v…(16 chars, #", "https://svc:Vd…(14 chars, #"] {
        assert!(sites.iter().any(|s| s.contains(part)), "{part}: {sites:#?}");
    }
}

#[test]
fn names_made_of_repository_text_hold_no_secret() {
    let (session, sent, checked, shown) = (
        "Pn4gXu7Dj3Vm9Ho0",
        "Lq8wZe2Rb6Yt1Ks5",
        "Ca6fTi1Nw8Sx3Jk7",
        "Gy2rBl9Mv5Qe4Uz6",
    );
    let t = Tree::new();
    t.write(
        "web/server.js",
        &format!(
            r#"const {{ exec }} = require("child_process");
const express = require("express");
const session = require("some-session");
const client = require("some-client");
const {{ signer }} = require("./signer");

const app = express();
const senderSecret = "{sent}";
const signingSecret = "{checked}";

app.use(session({{ secret: "{session}" }}));

app.post("/ping", session({{ secret: "{session}" }}), (req, res) => {{
  const host = req.query.host;
  client("{sent}").send(host);
  if (!signer("{checked}").verify(host)) {{
    return res.sendStatus(400);
  }}
  exec("ping -c 1 " + host, (error) => {{
    res.json({{ ok: !error }});
  }});
}});

module.exports = app;
"#
        ),
    )
    .write(
        "web/page.jsx",
        &format!(
            r#"const adminPassword = "{shown}";

export function Page({{ location }}) {{
  const markup = new URLSearchParams(window.location.search).get("m");
  return (
    <main>
      <p>Log in with {shown}</p>
      <div dangerouslySetInnerHTML={{{{ __html: markup }}}} />
    </main>
  );
}}
"#
        ),
    );
    let all = outputs_of(&t);
    let command = all.report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule_id"] == "js.command-injection")
        .unwrap_or_else(|| panic!("{:?}", rules(&all.report)));
    // The names are there, without what the literals in them hold.
    let checks = command["guards_on_chop"].to_string();
    assert!(checks.contains("signer("), "{command}");
    let calls = all.report["ledger"]["unmodelled_calls"].to_string();
    assert!(calls.contains("some-client"), "{calls}");
    all.assert_free_of(&[session, sent, checked, shown]);
}

/// The path of a webhook is often put together from a token, which the settings of the program
/// hold, and a table can have a token for a key.
#[test]
fn routes_calls_and_checks_named_after_a_token_do_not_show_it() {
    let (own, shared, script) = ("Jd5sKw8Rf2Lx7Tq1", "Ue3vPm9Bz6Yn4Gc0", "Wa8hSj2Xt5Dk9Fo7");
    let t = Tree::new();
    t.write("bot/settings.py", &format!("SHARED_TOKEN = \"{shared}\"\n"))
        .write(
            "bot/app.py",
            &format!(
                r#"import os

from flask import Flask, request

from bot.settings import SHARED_TOKEN

app = Flask(__name__)
API_TOKEN = "{own}"


@app.post("/own/" + API_TOKEN)
def own():
    host = request.args["host"]
    if not checkers["{own}"].allows(host):
        return "no"
    os.system("ping " + host)
    return "ok"


@app.post(f"/shared/{{SHARED_TOKEN}}/update")
def shared():
    return "ok"
"#
            ),
        )
        .write(
            "web/server.js",
            &format!(
                r#"const {{ exec }} = require("child_process");
const express = require("express");
const handlers = require("some-handlers");

const app = express();
const apiToken = "{script}";

app.post(`/script/${{apiToken}}`, (req, res) => {{
  handlers["{script}"](req.query.host);
  exec("ping " + req.query.host);
  res.sendStatus(200);
}});
"#
            ),
        );
    let all = outputs_of(&t);
    let routes = all.report["route_inventory"].to_string();
    for shown in [
        "/own/Jd5s…(16 chars, #",
        "/shared/Ue3v…(16 chars, #",
        "/script/Wa8h…(16 chars, #",
    ] {
        assert!(routes.contains(shown), "{shown}: {routes}");
    }
    let calls = all.report["ledger"]["unmodelled_calls"].to_string();
    assert!(calls.contains("Wa8h…(16 chars, #"), "{calls}");
    let checks: Vec<String> = all.report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["guards_on_chop"].to_string())
        .collect();
    assert!(
        checks
            .iter()
            .any(|c| c.contains("check `checkers.Jd5s…(16 chars, #")),
        "{checks:?}"
    );
    all.assert_free_of(&[own, shared, script]);
}

/// The ways a command line in a string gives a password: with an option in quotes, after a sign of
/// equality or without a capital letter, and in a variable whose name only ends in `PASS`.
#[test]
fn passwords_of_command_lines_never_appear_raw() {
    let secrets = [
        "Tb6nQw3Xz9Lk1Vd7",
        "Er2hYc8Js5Mp0Ga4",
        "Uf7vBi1Do6Kt3Wq9",
        "Zn4xRl0Hv8Ce2Sj5",
        "gk5tm2wq9xb3",
        "harborlantern82",
        "8c1f60ab5d9e37427fb0a6c43e91d258",
        "Pv3zMd9Yt4Fa7Ku1",
        "Lh8sNe5Xo2Gb6Ti0",
    ];
    let [
        single,
        double,
        escaped,
        equals,
        small,
        plain,
        hex,
        name,
        short_name,
    ] = secrets;
    let commands = [
        format!(r#"os.system("mysql -p'{single}' -e " + query)"#),
        format!(r#"os.system('mysql -p"{double}" -e ' + query)"#),
        format!(r#"os.system("mysql -p\"{escaped}\" -e " + query)"#),
        format!(r#"os.system("docker login -p={equals} " + query)"#),
        format!(r#"os.system("tool -u svc -p {small} " + query)"#),
        format!(r#"os.system("sshpass -p '{plain}' ssh " + query)"#),
        format!(r#"os.system("docker login -u ci -p {hex} " + query)"#),
        format!(r#"os.system("SSHPASS={name} sshpass -e ssh " + query)"#),
        format!(r#"os.system("DBPASS='{short_name}' dump " + query)"#),
    ];
    let t = Tree::new();
    t.write(
        "app/jobs.py",
        &format!(
            "import os\n\nfrom flask import request\n\n\ndef jobs():\n    \
             query = request.args[\"q\"]\n    {}\n",
            commands.join("\n    ")
        ),
    )
    .write(
        "web/server.js",
        &format!(
            r#"const {{ exec }} = require("child_process");
const express = require("express");

const app = express();

app.post("/jobs", (req, res) => {{
  exec(`mysql -p'{single}' -e ${{req.query.q}}`);
  exec("mysql -p\"{escaped}\" -e " + req.query.q);
  res.sendStatus(200);
}});
"#
        ),
    );
    let all = outputs_of(&t);
    let count = |rule: &str| rules(&all.report).iter().filter(|r| **r == rule).count();
    assert_eq!(count("py.command-injection"), commands.len());
    assert_eq!(count("js.command-injection"), 2);
    all.assert_free_of(&secrets);
}

/// A credential can begin in one literal and end in the next, or stand in the one after its name.
#[test]
fn credentials_split_over_literals_never_appear_raw() {
    let secrets = [
        "Vm6sXe1Rk9Gd4Hw7Qb",
        "Jt3yPn8Wc5Lz2Fa6Ks",
        "Yd9bTq4Mv7Xh1Re5Nu",
        "Cg2wZk6Js8Pb3Vt9Lx",
        "Fr5mHd1Qy7Ew4Sn8Tc",
        "Ua8kBx3Gz6Kv9Jp2Wm",
        "Oe4nDf7Rt1Ys5Cq8Hb",
    ];
    let [variable, option, header, url, setting, bearer, template] = secrets;
    // The value in two parts, with what ends a literal and begins the next one between them.
    let cut = |value: &str, between: &str| {
        let (first, second) = value.split_at(9);
        format!("{first}{between}{second}")
    };
    let commands = [
        format!(
            r#"os.system("PGPASSWORD={} psql -c " + query)"#,
            cut(variable, r#"" ""#)
        ),
        format!(r#"os.system("mysql -p" + "{option}" + " -e " + query)"#),
        format!(
            r#"os.system("curl -H 'X-Api-Key: {}' " + query)"#,
            cut(header, r#"" + ""#)
        ),
        format!(
            r#"os.system("psql postgres://svc:{}@db " + query)"#,
            cut(url, r#"" ""#)
        ),
        // The value of a setting, in one piece.
        format!(r#"os.system("login {setting} " + query)"#),
    ];
    let t = Tree::new();
    t.write(
        "app/jobs.py",
        &format!(
            "import os\n\nfrom flask import request\n\nDB_PASSWORD = \"{}\"\n\n\ndef jobs():\n    \
             query = request.args[\"q\"]\n    {}\n",
            cut(setting, r#"" + ""#),
            commands.join("\n    ")
        ),
    )
    .write(
        "web/server.js",
        &format!(
            r#"const {{ exec }} = require("child_process");
const express = require("express");

const app = express();

app.post("/jobs", (req, res) => {{
  exec(`PGPASSWORD={} psql -c ${{req.query.q}}`);
  fetch(req.query.u, {{ headers: {{ Authorization: "Bearer " + "{bearer}" }} }});
  res.sendStatus(200);
}});
"#,
            cut(template, "` + `")
        ),
    );
    let all = outputs_of(&t);
    let count = |rule: &str| rules(&all.report).iter().filter(|r| **r == rule).count();
    assert_eq!(count("py.command-injection"), commands.len());
    assert_eq!(count("js.command-injection"), 1);
    assert_eq!(count("js.ssrf"), 1);
    let parts: Vec<&str> = secrets
        .iter()
        .flat_map(|value| [&value[..9], &value[9..]])
        .collect();
    all.assert_free_of(&parts);
}

/// Python 3.11 and earlier leave out what follows a NUL byte on its line, and so does the analysis:
/// no secret is looked for there. No quoted line shows that text, whatever it holds.
#[test]
fn text_after_a_nul_byte_is_not_quoted() {
    let (setting, note) = ("Zt5mKq8Wd2Hs7Lx4", "Np3cFv9Jb6Ry1Ug8");
    let t = Tree::new();
    t.write(
        "app/jobs.py",
        &format!(
            r#"import os

from flask import request

DB_PASSWORD = "{setting}"


def jobs():
    os.system("tool " + request.args["q"],  # {nul} {setting} password={note}
    )
"#,
            nul = '\0'
        ),
    );
    let all = outputs_of(&t);
    assert!(
        rules(&all.report).contains(&"py.command-injection"),
        "{:?}",
        rules(&all.report)
    );
    all.assert_free_of(&[setting, note]);
}

#[test]
fn secrets_past_the_most_findings_of_a_rule_are_masked_too() {
    let token = |i: usize| format!("{}{}{i:03}", "gh", "p_R4nd0mS3cr3tV4lu3F0rM4sk1ngZx9Qw2Lp");
    let list: String = (0..130)
        .map(|i| format!("    \"{}\",\n", token(i)))
        .collect();
    let last = token(900);
    let t = Tree::new();
    t.write(
        "app/tokens.py",
        &format!(
            "import os\n\nfrom flask import request\n\nTOKENS = [\n{list}]\n\n\n\
             def refresh():\n    os.system(\"curl -H '{last}' \" + request.args[\"q\"])\n"
        ),
    );
    let all = outputs_of(&t);
    let reported = rules(&all.report)
        .iter()
        .filter(|r| **r == "secret.github-token")
        .count();
    assert_eq!(reported, 100);
    let tokens: Vec<String> = (0..130).map(token).chain([last]).collect();
    all.assert_free_of(&tokens.iter().map(String::as_str).collect::<Vec<_>>());
}
