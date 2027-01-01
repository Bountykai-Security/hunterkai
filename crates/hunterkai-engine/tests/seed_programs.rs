//! A program that fills the database with data to develop and test with: what it makes up for its
//! own records is held at Plausible where the project declares the program, the tests use it and
//! nothing else runs it. Every other program of the kind stays in the list, since one that sets
//! up a new system looks the same.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{State, Tree, json_scan};

/// The program: it calls its two parts in turn.
const SEED: &str = r#"import { plant } from "./seeds/autumn.ts";
import { addSinger } from "./seeds/singers.ts";

await addSinger("bass");
await plant();
"#;

/// A singer with a key to the hall that anybody can guess.
const SINGERS: &str = r#"import { records } from "../open.ts";

export async function addSinger(voice: string, invitationToken = "") {
  const doorToken = Math.random().toString(16).slice(2);
  return records.singer.create({ data: { voice, doorToken, invitationToken } });
}
"#;

const AUTUMN: &str = r#"import { addSinger } from "./singers.ts";

export async function plant() {
  const invitationToken = Math.random().toString(16).slice(2);
  await addSinger("alto", invitationToken);
}
"#;

const USED: &str = "import { addSinger } from \"../../records/seeds/singers.ts\";\n\n\
    test(\"an alto finds her row\", async ({ page }) => {\n  \
    await addSinger(\"alto\");\n  await page.goto(\"/rows\");\n});\n";

const MANIFEST: &str = "records/package.json";
const DOORS: &str = "hall/doors.ts";
const TEST: &str = "hall/tests/rows.spec.ts";

const FIRST: &str = "records/seeds/autumn.ts";
const SINGER: &str = "records/seeds/singers.ts";

/// The settings of the package with the records of a choir, and more entries.
fn manifest(more: &str) -> String {
    format!(
        r#"{{"name": "@choir/records", "prisma": {{"seed": "node seed.mts"}}, "scripts": {{"fill": "prisma migrate dev && prisma db seed"}}{more}}}"#
    )
}

/// A project with a declared program and a test that uses a part of it.
fn choir() -> Tree {
    let tree = Tree::new();
    tree.write(MANIFEST, &manifest(""))
        .write("records/open.ts", "export const records = open();\n")
        .write("records/seed.mts", SEED)
        .write(SINGER, SINGERS)
        .write(FIRST, AUTUMN)
        .write(TEST, USED)
        .write(
            ".github/workflows/browser-tests.yml",
            "on: pull_request\njobs:\n  browser:\n    steps:\n      - run: npx prisma db seed\n",
        )
        .write(
            DOORS,
            "import { records } from \"../records/open.ts\";\n\nexport const rows = () => records.row.findMany();\n",
        );
    tree
}

/// The files of the findings of `rule`, and whether each is held, with the sentence that says why.
fn found(tree: &Tree, rule: &str) -> Vec<(String, bool)> {
    let (report, _) = json_scan(tree.path(), &State::new(), &[]);
    let findings = report["findings"].as_array().unwrap();
    let mut out: Vec<(String, bool)> = Vec::new();
    for finding in findings.iter().filter(|f| f["rule_id"] == rule) {
        let message = finding["message"].as_str().unwrap();
        let is_held = message.starts_with("Data for development: ");
        let cause = &finding["blocking_cause"];
        assert_eq!(cause == "assumed-safe-use", is_held, "{finding}");
        assert!(!is_held || finding["tier"] == "plausible", "{finding}");
        let path = finding["location"]["path"].as_str().unwrap();
        out.push((path.to_string(), is_held));
    }
    out.sort();
    out
}

const RANDOM: &str = "js.insecure-random";

/// Both parts make up a token. Is each one held?
fn assert_held(tree: &Tree, first: bool, singer: bool, what: &str) {
    let want = [(FIRST.to_string(), first), (SINGER.to_string(), singer)];
    assert_eq!(found(tree, RANDOM), want, "{what}");
}

#[test]
fn what_a_declared_program_makes_up_is_held_where_tests_use_it_and_nothing_else_runs_it() {
    let tree = choir();
    assert_held(&tree, true, true, "declared in package.json");
    // The bytes of a binary file can look like a command, most easily like one with a short name.
    tree.write(
        "package.json",
        r#"{"scripts": {"w": "prisma migrate dev"}}"#,
    )
    .write("hall/signs.woff2", "\0\u{2}\0 npx \u{1}\0 w \0\0");
    assert_held(&tree, true, true, "a font");
    // The settings file of the tool declares the program too.
    tree.write(MANIFEST, r#"{"name": "@choir/records"}"#).write(
        "records/prisma.config.ts",
        "import { defineConfig } from \"prisma/config\";\n\nexport default defineConfig({\n  migrations: { seed: \"node seed.mts\" },\n});\n",
    );
    assert_held(&tree, true, true, "declared in prisma.config.ts");
    // One that imports no part and names their folder.
    tree.write(
        "records/seed.mts",
        "import { runAll } from \"./runner.ts\";\n\nawait runAll(\"./seeds\");\n",
    );
    assert_held(&tree, true, true, "names the folder");
}

#[test]
fn a_program_that_may_set_up_a_new_system_stays_in_the_list() {
    for (what, path, text) in [
        // Somebody else runs it, or is told to.
        (
            "an image",
            "Containerfile",
            "FROM node:22\nCMD npx prisma db seed && node hall/doors.js\n",
        ),
        (
            "a script without an extension",
            "bin/open-hall",
            "npm run fill -w @choir/records\nexec node hall/doors.js\n",
        ),
        (
            "a script in a folder of the system",
            "image/usr/local/bin/open-hall",
            "npx prisma migrate deploy\nnpx prisma db seed\n",
        ),
        (
            "the script that starts the application",
            "package.json",
            r#"{"scripts": {"start": "npm run fill -w @choir/records && node hall/doors.js"}}"#,
        ),
        (
            "a task that starts the application",
            "turbo.json",
            "{\n  // The first singers.\n  \"tasks\": { \"start\": { \"dependsOn\": [\"fill\"] } }\n}\n",
        ),
        (
            "the guide",
            "INSTALL.md",
            "`npx prisma db seed` writes down the first singers.\n",
        ),
        (
            "a template of a script",
            "bin/open-hall.sh.j2",
            "npx prisma db seed\n",
        ),
        (
            "a template of a job",
            "charts/hall/templates/first-day.tpl",
            "args: [prisma, db, seed]\n",
        ),
        (
            "a list of tasks",
            "Makefile.hall",
            "open:\n\tnpx prisma db seed\n",
        ),
        (
            "tasks in another language",
            "tasks/hall.rake",
            "system \"npx prisma db seed\"\n",
        ),
        // Production code uses it.
        ("an import", DOORS, "import \"../records/seed.mts\";\n"),
        (
            "an import by a name that only a bundler knows",
            DOORS,
            "import \"#records/seed.mts\";\n",
        ),
        (
            "an import of a part by such a name, beside a file with the same one",
            DOORS,
            "import { voices } from \"./singers.ts\";\nimport { addSinger } from \"~seeds/singers.ts\";\n\nexport const join = () => addSinger(voices[0]);\n",
        ),
        (
            "a part loaded later, beside a file with the same name",
            DOORS,
            "import { voices } from \"./singers.ts\";\n\nexport async function join() {\n  const { addSinger } = await import(\"~seeds/singers.ts\");\n  return addSinger(voices[0]);\n}\n",
        ),
        // Nobody declares it, or no test uses it.
        (
            "a script alone",
            MANIFEST,
            r#"{"name": "@choir/records", "scripts": {"fill": "node seed.mts"}}"#,
        ),
        (
            "a test of something else",
            TEST,
            "test(\"the hall has rows\", async () => {});\n",
        ),
    ] {
        let tree = choir();
        tree.write(
            "hall/singers.ts",
            "export const voices = [\"alto\", \"bass\"];\n",
        )
        .write(path, text);
        assert_held(&tree, false, false, what);
    }
    // The only test is the one of the program itself.
    let tree = choir();
    tree.write(TEST, "").write(
        "records/seeds/singers.test.ts",
        "import { addSinger } from \"./singers.ts\";\n\ntest(\"a bass\", async () => {\n  await addSinger(\"bass\");\n});\n",
    );
    assert_held(&tree, false, false, "its own test");
}

#[test]
fn a_build_tool_that_uses_a_program_is_no_test_of_it() {
    let tree = choir();
    tree.write(TEST, "test(\"the hall has rows\", async () => {});\n")
        .write(
            "gulpfile.mjs",
            "import { addSinger } from \"./records/seeds/singers.ts\";\n\nexport const rehearse = () => addSinger(\"tenor\");\n",
        );
    assert_held(&tree, false, false, "a build tool");
}

#[test]
fn a_part_that_production_code_uses_stays_in_the_list() {
    let tree = choir();
    tree.write(
        DOORS,
        "import { addSinger } from \"../records/seeds/singers.ts\";\n\nexport const join = (voice: string) => addSinger(voice);\n",
    );
    // That part is all of the program that a test uses, which says nothing about the rest.
    assert_held(&tree, false, false, "one test");
    tree.write(
        "hall/tests/concert.spec.ts",
        "import { plant } from \"../../records/seeds/autumn.ts\";\n\ntest(\"the first concert\", async () => {\n  await plant();\n});\n",
    );
    assert_held(&tree, true, false, "a test of each part");
}

#[test]
fn packages_of_the_project_use_the_parts_by_the_name_of_theirs() {
    let uses = |name: &str| {
        format!(
            "import {{ addSinger }} from \"{name}\";\n\nexport const join = (voice: string) => addSinger(voice);\n"
        )
    };
    let from_test = |name: &str, exports: &str| {
        let tree = choir();
        tree.write(TEST, &uses(name)).write(
            MANIFEST,
            &manifest(&format!(r#", "main": "./open.ts"{exports}"#)),
        );
        tree
    };
    let mapped = r#", "exports": {".": "./open.ts", "./rehearsal/*": {"types": "./types/*.d.ts", "default": "./seeds/*.ts"}}"#;
    for (name, exports) in [
        ("@choir/records/seeds/singers", ""),
        ("@choir/records/seeds/singers.ts", ""),
        ("@choir/records/rehearsal/singers", mapped),
    ] {
        let tree = from_test(name, exports);
        assert_held(&tree, true, true, name);
        // What production code imports of the package beside it changes nothing.
        for used in ["@choir/records", "@choir/records/open"] {
            tree.write(DOORS, &uses(used));
            assert_held(&tree, true, true, &format!("{name}, {used}"));
        }
        // Production code uses the same part, then one that no file of the scan is.
        for used in [name, "@choir/records/lib/singers"] {
            tree.write(DOORS, &uses(used));
            assert_held(&tree, false, false, &format!("{name}, {used}"));
        }
    }
    // Names that lead to no part of the program.
    for name in [
        "@choir/records",
        "@choir/records/lib/singers",
        "@choir/rows/seeds/singers",
        "@choir",
    ] {
        assert_held(&from_test(name, ""), false, false, name);
    }
}

#[test]
fn a_password_in_such_a_program_stays_in_the_list() {
    let tree = choir();
    let password = "\nexport const hallPassword = \"Alto-example-0123456789\";\n";
    tree.write(SINGER, &format!("{SINGERS}{password}"));
    let secrets = found(&tree, "js.hardcoded-secret");
    assert_eq!(secrets, [(SINGER.to_string(), false)]);
    assert_held(&tree, true, true, "the tokens beside it");
}
