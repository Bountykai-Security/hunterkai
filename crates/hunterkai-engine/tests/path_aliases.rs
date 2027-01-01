//! Module-path aliases through the binary: a route that imports its data module through a
//! `tsconfig.json` path alias is followed into that module, so request data reaching SQL text
//! there is reported, and the twin that binds the value as a parameter is not.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{State, Tree, finding_rows, json_scan};

const TSCONFIG: &str = r#"{
  // Comments and trailing commas, as TypeScript allows them.
  "compilerOptions": {
    "strict": true,
    "baseUrl": ".",
    "paths": { "@store/*": ["src/store/*"], },
  },
}
"#;

const ROUTE: &str = r#"import express from "express";

import { listInvoices } from "@store/invoices";

const app = express();

app.get("/invoices", async (req, res) => {
  res.json(await listInvoices(String(req.query.customer)));
});

export default app;
"#;

const STORE_VULNERABLE: &str = r#"import { Pool } from "pg";

const pool = new Pool();

export async function listInvoices(customer: string) {
  const result = await pool.query("SELECT id FROM invoices WHERE customer = '" + customer + "'");
  return result.rows;
}
"#;

const STORE_FIXED: &str = r#"import { Pool } from "pg";

const pool = new Pool();

export async function listInvoices(customer: string) {
  const result = await pool.query("SELECT id FROM invoices WHERE customer = $1", [customer]);
  return result.rows;
}
"#;

fn service(store: &str) -> Tree {
    let tree = Tree::new();
    tree.write("tsconfig.json", TSCONFIG)
        .write("src/routes.ts", ROUTE)
        .write("src/store/invoices.ts", store);
    tree
}

fn sql_rows(store: &str) -> Vec<(String, String, u64, String)> {
    let tree = service(store);
    let state = State::new();
    let (report, _) = json_scan(tree.path(), &state, &[]);
    finding_rows(&report)
        .into_iter()
        .filter(|(class, ..)| class == "sql-injection")
        .collect()
}

#[test]
fn an_aliased_import_is_followed_into_the_module_it_names() {
    let rows = sql_rows(STORE_VULNERABLE);
    let expected = (
        "sql-injection".to_string(),
        "src/store/invoices.ts".to_string(),
        6,
        "candidate".to_string(),
    );
    assert_eq!(rows, vec![expected], "the aliased module was not followed");
}

#[test]
fn the_bound_parameter_twin_is_not_reported() {
    let rows = sql_rows(STORE_FIXED);
    assert!(rows.is_empty(), "{rows:?}");
}

#[test]
fn a_configuration_file_that_cannot_be_read_for_aliases_is_a_ledger_row() {
    let tree = service(STORE_VULNERABLE);
    // A second configuration file that does not parse: its aliases are missing, and the ledger
    // says so instead of dropping the file silently.
    tree.write(
        "admin/jsconfig.json",
        "{ \"compilerOptions\": { \"paths\": ",
    );
    let state = State::new();
    let (report, _) = json_scan(tree.path(), &state, &[]);
    let rows = report["ledger"]["config"].as_array().unwrap();
    let row = rows
        .iter()
        .find(|r| r["path"] == "admin/jsconfig.json")
        .unwrap_or_else(|| panic!("no config row: {rows:?}"));
    assert_eq!(row["state"], "ignored-invalid");
    // A configuration file that was read in full has no row of its own, and its aliases work.
    assert!(
        rows.iter().all(|r| r["path"] != "tsconfig.json"),
        "{rows:?}"
    );
    assert!(
        finding_rows(&report)
            .iter()
            .any(|(class, path, ..)| class == "sql-injection" && path == "src/store/invoices.ts")
    );
}
