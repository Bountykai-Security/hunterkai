//! Graph queries over a finished scan through the JSON-RPC sidecar (`docs/rpc.md`, sections
//! 3.11 to 3.13): `expand`, `callers` and `guards`, the graph a run keeps for them, their strict
//! inputs, their bounds, and the escaping and masking of what they render.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{Client, State, Tree};
use serde_json::{Value, json};

/// A view that checks a request argument, then passes it to a helper of another module that
/// builds a query and a shell command from it; a second helper calls the same function.
const VIEWS: &str = r#"from flask import Flask, request

from app.db import find_user

app = Flask(__name__)


@app.route("/users")
def users():
    name = request.args.get("name", "")
    if name == "admin":
        return {"rows": []}
    return {"rows": find_user(name)}
"#;

const DB: &str = r#"import os
import sqlite3


def find_user(name):
    os.system("logger " + name)
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute(f"SELECT id FROM users WHERE name = '{name}'")
    return cur.fetchall()


def audit(name):
    return find_user(name)
"#;

fn tree() -> Tree {
    let t = Tree::new();
    t.write("app/views.py", VIEWS).write("app/db.py", DB);
    t
}

/// A scanned tree: the scan id, the findings, and the SQL and command findings with their
/// slices.
struct Scanned {
    scan_id: String,
    sql: Value,
    sql_slice: Value,
    cmd: Value,
    cmd_slice: Value,
}

fn scanned(c: &mut Client, state: &State, root: &std::path::Path) -> Scanned {
    let init = c.initialize(state.path());
    for method in ["expand", "callers", "guards", "list_validated"] {
        assert!(
            init["methods"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m == method),
            "{init}"
        );
    }
    let scan = c.ok("scan", json!({"root": root, "config": {"mode": "agent"}}));
    let scan_id = scan["scan_id"].as_str().unwrap().to_string();
    let all = c.ok("findings", json!({"scan_id": scan_id, "limit": 1000}));
    let find = |rule: &str| {
        all["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["rule_id"] == rule)
            .unwrap_or_else(|| panic!("no {rule} finding: {all}"))
            .clone()
    };
    let (sql, cmd) = (find("py.sql-injection"), find("py.command-injection"));
    let sql_slice = c.ok("slice", json!({"scan_id": scan_id, "id": sql["id"]}));
    let cmd_slice = c.ok("slice", json!({"scan_id": scan_id, "id": cmd["id"]}));
    Scanned {
        scan_id,
        sql,
        sql_slice,
        cmd,
        cmd_slice,
    }
}

/// The node ids of a slice with a role, in order.
fn nodes(slice: &Value, role: &str) -> Vec<u64> {
    slice["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|n| n["role"] == role)
        .map(|n| n["node"].as_u64().unwrap())
        .collect()
}

fn one(slice: &Value, role: &str) -> u64 {
    nodes(slice, role)[0]
}

fn text(v: &Value) -> &str {
    v["text"].as_str().unwrap()
}

#[test]
fn expand_walks_the_recorded_witnesses() {
    let t = tree();
    let state = State::new();
    let mut c = Client::start();
    let s = scanned(&mut c, &state, t.path());
    let (source, sink) = (one(&s.sql_slice, "source"), one(&s.sql_slice, "sink"));

    // The source: no previous step, the next one on its own witness.
    let e = c.ok("expand", json!({"scan_id": s.scan_id, "node": source}));
    assert_eq!(e["node"]["node"], source);
    assert_eq!(e["node"]["finding"], s.sql["id"]);
    assert_eq!(e["node"]["role"], "source");
    assert_eq!(e["node"]["step"], 1);
    assert_eq!(e["node"]["location"]["path"], "app/views.py");
    assert_eq!(e["node"]["location"]["line"], 10);
    assert_eq!(e["node"]["symbol"], "app.views.users");
    assert!(e["node"]["function"].as_u64().unwrap() >= 1);
    assert!(e.get("previous").is_none());
    assert_eq!(e["next"]["node"], source + 1);
    assert_eq!(e["class"], "sql-injection");
    // The rule is held for findings that pass through a function, and this one does.
    assert_eq!(e["tier"], "plausible");
    assert_eq!(s.sql["blocking_cause"], "held-rule");
    assert!(text(&e).contains("previous on the witness: none (this is the source)"));
    assert!(text(&e).contains("Plausible"));
    assert_eq!(e["truncated"], false);
    // The command finding starts at the same code site.
    assert_eq!(e["same_site_total"], 1);
    assert_eq!(e["same_site"][0]["node"], one(&s.cmd_slice, "source"));
    assert_eq!(e["same_site"][0]["finding"], s.cmd["id"]);

    // The sink: no next step.
    let e = c.ok("expand", json!({"scan_id": s.scan_id, "node": sink}));
    assert!(e.get("next").is_none());
    assert_eq!(e["previous"]["node"], sink - 1);
    assert_eq!(e["node"]["location"]["path"], "app/db.py");
    assert_eq!(e["node"]["symbol"], "app.db.find_user");
    assert!(text(&e).contains("next on the witness: none (this is the sink)"));
    assert_eq!(e["same_site_total"], 0);

    // The parameter step is shared with the command finding's witness, with its own
    // neighbours.
    let param = (source..=sink)
        .find(|&n| {
            let e = c.ok("expand", json!({"scan_id": s.scan_id, "node": n}));
            e["node"]["label"]
                .as_str()
                .unwrap()
                .starts_with("parameter")
        })
        .unwrap();
    let e = c.ok("expand", json!({"scan_id": s.scan_id, "node": param}));
    let peer = &e["same_site"][0];
    let cmd_param = peer["node"].as_u64().unwrap();
    assert!(nodes(&s.cmd_slice, "step").contains(&cmd_param), "{e}");
    assert_eq!(peer["previous"], cmd_param - 1);
    assert_eq!(peer["next"], cmd_param + 1);
    assert!(text(&e).contains("the same code site on other witnesses (1):"));

    // A guard node lies on the chop, with its located check.
    let guard = one(&s.sql_slice, "guard");
    let e = c.ok("expand", json!({"scan_id": s.scan_id, "node": guard}));
    assert_eq!(e["node"]["role"], "guard");
    assert!(e.get("previous").is_none() && e.get("next").is_none());
    assert_eq!(e["sites"][0]["location"]["path"], "app/views.py");
    assert_eq!(e["sites"][0]["location"]["line"], 11);
    assert!(text(&e).contains("not on the witness itself"));

    // The text is capped on request.
    let short = c.ok(
        "expand",
        json!({"scan_id": s.scan_id, "node": source, "max_chars": 10}),
    );
    assert_eq!(text(&short).chars().count(), 10);
    assert_eq!(short["truncated"], true);
    // A huge cap is accepted and bounded.
    let big = c.ok(
        "expand",
        json!({"scan_id": s.scan_id, "node": source, "max_chars": 1_000_000_000_000_u64}),
    );
    assert_eq!(big["truncated"], false);
}

#[test]
fn callers_name_the_calls_and_the_registrations() {
    let t = tree();
    let state = State::new();
    let mut c = Client::start();
    let s = scanned(&mut c, &state, t.path());
    let (source, sink) = (one(&s.sql_slice, "source"), one(&s.sql_slice, "sink"));

    // Callers of the sink's function: the view and the second helper, both strict.
    let r = c.ok("callers", json!({"scan_id": s.scan_id, "node": sink}));
    assert_eq!(r["function"]["name"], "app.db.find_user");
    assert_eq!(r["function"]["location"]["path"], "app/db.py");
    assert_eq!(r["total"], 2);
    let callers = r["callers"].as_array().unwrap();
    let names: Vec<&str> = callers
        .iter()
        .map(|c| c["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["app.db.audit", "app.views.users"]);
    assert!(
        callers
            .iter()
            .all(|c| c["edge"] == "strict" && c["via"] == "direct")
    );
    // The witness enters the helper from the view.
    let from_view = &callers[1];
    assert_eq!(from_view["location"]["path"], "app/views.py");
    assert_eq!(from_view["location"]["line"], 13);
    let entries = from_view["witness_entries"].as_array().unwrap();
    assert!(
        entries
            .iter()
            .any(|e| e["finding"] == s.sql["id"] && e["to"].as_u64().unwrap() < sink),
        "{r}"
    );
    assert!(callers[0]["witness_entries"].as_array().unwrap().is_empty());
    assert!(text(&r).contains("callers of app.db.find_user (function "));
    assert!(text(&r).contains("witnesses entering the callee from this function"));
    assert_eq!(r["calls_omitted"], 0);

    // By function id, with paging.
    let function = r["function"]["function"].as_u64().unwrap();
    let page = c.ok(
        "callers",
        json!({"scan_id": s.scan_id, "function": function, "limit": 1}),
    );
    assert_eq!(page["total"], 2);
    assert_eq!(page["callers"].as_array().unwrap().len(), 1);
    assert!(text(&page).contains("and 1 more (ask with offset 1)"));
    let next = c.ok(
        "callers",
        json!({"scan_id": s.scan_id, "function": function, "offset": 1, "limit": 1}),
    );
    assert_eq!(next["callers"][0]["name"], "app.views.users");
    let counts = c.ok(
        "callers",
        json!({"scan_id": s.scan_id, "function": function, "limit": 0}),
    );
    assert_eq!(counts["total"], 2);
    assert!(counts["callers"].as_array().unwrap().is_empty());

    // The view has no caller in the scan, but a route rule registers it.
    let view =
        c.ok("expand", json!({"scan_id": s.scan_id, "node": source}))["node"]["function"].clone();
    let r = c.ok("callers", json!({"scan_id": s.scan_id, "function": view}));
    assert_eq!(r["function"]["name"], "app.views.users");
    assert_eq!(r["total"], 0);
    assert_eq!(r["routes"][0]["route"], "/users");
    assert_eq!(r["routes"][0]["location"]["line"], 8);
    assert!(text(&r).contains("registered as a handler at app/views.py:8"));

    // A guard node has no enclosing function to ask about.
    let guard = one(&s.sql_slice, "guard");
    assert_eq!(
        c.err("callers", json!({"scan_id": s.scan_id, "node": guard})),
        (-32007, "not_applicable".into())
    );
}

#[test]
fn guards_list_the_checks_on_the_chop_without_claiming_dominance() {
    let t = tree();
    let state = State::new();
    let mut c = Client::start();
    let s = scanned(&mut c, &state, t.path());
    let (source, sink) = (one(&s.sql_slice, "source"), one(&s.sql_slice, "sink"));
    let guard = one(&s.sql_slice, "guard");

    let g = c.ok("guards", json!({"scan_id": s.scan_id, "node": sink}));
    assert_eq!(g["dominance"], "unproven");
    assert_eq!(g["finding"], s.sql["id"]);
    assert_eq!(g["witness"], s.sql_slice["witness"]);
    assert_eq!(g["total"], 1);
    let first = &g["guards"][0];
    assert_eq!(first["node"], guard);
    assert_eq!(first["description"], "comparison in app.views.users");
    let site = &first["sites"][0];
    assert_eq!(site["location"]["line"], 11);
    // The check comes, in source order, before the call that carries the data on.
    assert_eq!(site["position"], "before-call");
    assert_eq!(site["call"]["line"], 13);
    assert_eq!(g["checks_before_node"], 1);
    assert_eq!(g["region_complete"], true);
    assert!(g["sanitizers"].as_array().unwrap().is_empty());
    let body = text(&g);
    assert!(
        body.contains("never proves that a check dominates"),
        "{body}"
    );
    assert!(body.contains("does not verify"), "{body}");
    assert!(!body.contains("dominates the node:"));

    // Up to the source, the check lies after every point of the witness in its function.
    let g = c.ok("guards", json!({"scan_id": s.scan_id, "node": source}));
    assert_eq!(g["guards"][0]["sites"][0]["position"], "in-step-function");
    assert_eq!(g["checks_before_node"], 0);

    // The same answer for the guard node itself (the whole witness).
    let g = c.ok("guards", json!({"scan_id": s.scan_id, "node": guard}));
    assert_eq!(g["guards"][0]["sites"][0]["position"], "before-call");
}

#[test]
fn the_graph_is_kept_with_the_run_and_is_deterministic() {
    let t = tree();
    let state = State::new();
    let (_, first) = common::json_scan(t.path(), &state, &[]);
    let (_, second) = common::json_scan(t.path(), &state, &["--threads", "1"]);
    let read = |id: &str| std::fs::read(state.run(id).join("graph.json")).unwrap();
    assert_eq!(read(&first), read(&second));
    let graph: Value = serde_json::from_slice(&read(&first)).unwrap();
    assert_eq!(graph["version"], 1);
    assert!(graph["files"].as_array().unwrap().len() >= 2);
}

#[test]
fn graph_query_inputs_are_strict() {
    let t = tree();
    let state = State::new();
    let mut c = Client::start();
    assert_eq!(
        c.err("expand", json!({"scan_id": "s-1", "node": 1})),
        (-32001, "not_initialized".into())
    );
    let s = scanned(&mut c, &state, t.path());
    let id = s.scan_id.as_str();
    let invalid = (-32602, "invalid_params".to_string());

    for method in ["expand", "callers", "guards", "list_validated"] {
        let params = |scan: &str| match method {
            "callers" => json!({"scan_id": scan, "function": 1}),
            "list_validated" => json!({"scan_id": scan}),
            _ => json!({"scan_id": scan, "node": 1}),
        };
        // An unknown scan, and ids that only look like paths.
        assert_eq!(
            c.err(method, params("20991231T000000Z-00000000")),
            (-32002, "unknown_scan".into()),
            "{method}"
        );
        for hostile in [
            "../../etc/passwd",
            "s-1/../../x",
            "..",
            "a\\b",
            "",
            &"s".repeat(200),
        ] {
            assert_eq!(
                c.err(method, params(hostile)),
                invalid,
                "{method} {hostile:?}"
            );
        }
        // Unknown parameters are refused, not ignored.
        let mut extra = params(id);
        extra["depth"] = json!(3);
        assert_eq!(c.err(method, extra), invalid, "{method}");
    }

    // Node ids: integers from 1 to 2^32 - 1, and they must exist.
    for bad in [
        json!(0),
        json!(-1),
        json!(1.5),
        json!("1"),
        json!(4_294_967_296_u64),
        json!(1e300),
        json!([1]),
        json!({"node": 1}),
    ] {
        for method in ["expand", "guards"] {
            assert_eq!(
                c.err(method, json!({"scan_id": id, "node": bad})),
                invalid,
                "{method} {bad}"
            );
        }
        assert_eq!(
            c.err("callers", json!({"scan_id": id, "function": bad})),
            invalid,
            "{bad}"
        );
    }
    assert_eq!(c.err("expand", json!({"scan_id": id})), invalid);
    let unknown = (-32008, "unknown_node".to_string());
    for absent in [4_294_967_295_u64, 100_000] {
        assert_eq!(
            c.err("expand", json!({"scan_id": id, "node": absent})),
            unknown
        );
        assert_eq!(
            c.err("guards", json!({"scan_id": id, "node": absent})),
            unknown
        );
        assert_eq!(
            c.err("callers", json!({"scan_id": id, "node": absent})),
            unknown
        );
        assert_eq!(
            c.err("callers", json!({"scan_id": id, "function": absent})),
            unknown
        );
    }
    // Exactly one of node and function; bounded pages.
    assert_eq!(
        c.err("callers", json!({"scan_id": id, "node": 1, "function": 1})),
        invalid
    );
    assert_eq!(c.err("callers", json!({"scan_id": id})), invalid);
    assert_eq!(
        c.err(
            "callers",
            json!({"scan_id": id, "function": 1, "limit": 201})
        ),
        invalid
    );
    assert_eq!(
        c.err("list_validated", json!({"scan_id": id, "limit": 1001})),
        invalid
    );
    // The engine keeps serving.
    c.ok("expand", json!({"scan_id": id, "node": 1}));
}

#[test]
fn a_run_without_its_graph_or_with_a_damaged_one_is_refused() {
    let t = tree();
    let state = State::new();
    let (_, missing) = common::json_scan(t.path(), &state, &[]);
    let (_, damaged) = common::json_scan(t.path(), &state, &[]);
    std::fs::remove_file(state.run(&missing).join("graph.json")).unwrap();
    let file = state.run(&damaged).join("graph.json");
    let mut bytes = std::fs::read(&file).unwrap();
    let at = bytes.len() / 2;
    bytes[at] ^= 0x20;
    std::fs::write(&file, bytes).unwrap();

    let mut c = Client::start();
    c.initialize(state.path());
    assert_eq!(
        c.err("expand", json!({"scan_id": missing, "node": 1})),
        (-32007, "not_applicable".into())
    );
    assert_eq!(
        c.err("callers", json!({"scan_id": missing, "function": 1})),
        (-32007, "not_applicable".into())
    );
    assert_eq!(
        c.err("guards", json!({"scan_id": damaged, "node": 1})),
        (-32603, "internal_error".into())
    );
    // Nothing else of these runs depends on the graph.
    let v = c.ok("list_validated", json!({"scan_id": missing}));
    assert_eq!(v["total"], 0);
    c.ok("findings", json!({"scan_id": damaged}));
}

#[test]
fn repository_text_is_escaped_and_secrets_are_masked() {
    // An access key id built at run time, so the repository never holds one.
    let key = format!("AK{}A{}", "I", "UJU7VVF4W2XKZGSH");
    let t = Tree::new();
    t.write(
        "app/rtl\u{202e}dir/views.py",
        &format!(
            "import sqlite3\n\nfrom flask import Flask, request\n\napp = Flask(__name__)\n\n\n\
             @app.route(\"/{key}\")\ndef users():\n    name = request.args.get(\"name\", \"\")\n    \
             cur = sqlite3.connect(\"x.db\").cursor()\n    cur.execute(f\"SELECT {{name}}\")\n"
        ),
    );
    let state = State::new();
    let mut c = Client::start();
    c.initialize(state.path());
    let scan = c.ok("scan", json!({"root": t.path()}));
    let scan_id = scan["scan_id"].as_str().unwrap().to_string();
    let all = c.ok("findings", json!({"scan_id": scan_id}));
    let sql = all["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule_id"] == "py.sql-injection")
        .unwrap()
        .clone();
    let slice = c.ok("slice", json!({"scan_id": scan_id, "id": sql["id"]}));
    let source = one(&slice, "source");
    let e = c.ok("expand", json!({"scan_id": scan_id, "node": source}));
    assert!(!text(&e).contains('\u{202e}'), "{}", text(&e));
    assert!(text(&e).contains("\\u{202e}"), "{}", text(&e));
    let function = e["node"]["function"].clone();
    let r = c.ok("callers", json!({"scan_id": scan_id, "function": function}));
    let whole = r.to_string();
    assert!(!whole.contains(&key), "the key reached the output: {whole}");
    assert!(
        r["routes"][0]["route"]
            .as_str()
            .unwrap()
            .starts_with("/AKIA")
    );
    assert!(!text(&r).contains('\u{202e}'));
}
