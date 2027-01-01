//! Test, fixture and example paths are scoped out of the misuse rules meant for production code,
//! but a path never hides code the application runs: a file under such a path that production
//! code imports, directly or through other such files, is checked with those rules too. A
//! test-only file that production never imports stays scoped out. The file name of a module of
//! fixtures (`memberFixtures.ts`) proves nothing, and neither does an import of a package that
//! makes data for tests: such a module is scoped out only where tests, and nothing else, use it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{State, Tree, json_scan};
use serde_json::Value;

/// Synthetic AWS-shaped keys, passed to a client constructor (a production-only code rule).
const PY_KEYED_CLIENT: &str = r#"import boto3


def make_client():
    return boto3.client("s3", aws_access_key_id="AKIA4Z2Z3OXNSEXAMPLE", aws_secret_access_key="UTdpmvDW1MuHfOUD2oiG58tE5ccm3gEXAMPLEKEY")
"#;

/// A test that uses the same keys and imports nothing of production.
const PY_TEST_ONLY: &str = r#"import boto3


def test_client_keys():
    client = boto3.client("s3", aws_access_key_id="AKIA4Z2Z3OXNSEXAMPLE", aws_secret_access_key="UTdpmvDW1MuHfOUD2oiG58tE5ccm3gEXAMPLEKEY")
    assert client is not None
"#;

/// A password digest with MD5 (a production-only code rule).
const JS_MD5_HELPER: &str = r#"const crypto = require("crypto");

function hashPassword(password) {
  return crypto.createHash("md5").update(password).digest("hex");
}

module.exports = { hashPassword };
"#;

/// (rule id, path) of every finding of a JSON report.
fn rules_by_path(report: &Value) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["rule_id"].as_str().unwrap().to_string(),
                f["location"]["path"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    out.sort();
    out
}

fn scan(tree: &Tree) -> Vec<(String, String)> {
    let state = State::new();
    let (report, _) = json_scan(tree.path(), &state, &[]);
    let ledger: hunterkai_core::ledger::CoverageLedger =
        serde_json::from_value(report["ledger"].clone()).unwrap();
    ledger.check_conservation().unwrap();
    assert_eq!(
        ledger.totals.analysed, ledger.totals.universe,
        "{:?}",
        ledger.files
    );
    rules_by_path(&report)
}

fn has(found: &[(String, String)], rule: &str, path: &str) -> bool {
    found.iter().any(|(r, p)| r == rule && p == path)
}

#[test]
fn a_test_helper_that_production_imports_is_checked_like_production_code() {
    let tree = Tree::new();
    tree.write("app/__init__.py", "")
        .write(
            "app/storage.py",
            "from tests.support import make_client\n\nclient = make_client()\n",
        )
        .write("tests/__init__.py", "")
        .write("tests/support.py", PY_KEYED_CLIENT)
        .write("tests/test_keys.py", PY_TEST_ONLY);
    let found = scan(&tree);
    assert!(
        has(&found, "py.hardcoded-secret", "tests/support.py"),
        "{found:?}"
    );
    // The test-only file is still scoped out.
    assert!(
        !found.iter().any(|(_, p)| p == "tests/test_keys.py"),
        "{found:?}"
    );
}

#[test]
fn the_same_helper_imported_only_by_tests_stays_scoped_out() {
    // The fixed twin: production code does not import the helper, only a test does.
    let tree = Tree::new();
    tree.write("app/__init__.py", "")
        .write("app/storage.py", "def store(path):\n    return path\n")
        .write("tests/__init__.py", "")
        .write("tests/support.py", PY_KEYED_CLIENT)
        .write(
            "tests/test_storage.py",
            "from tests.support import make_client\n\n\ndef test_client():\n    assert make_client()\n",
        );
    let found = scan(&tree);
    assert!(
        !found.iter().any(|(_, p)| p.starts_with("tests/")),
        "{found:?}"
    );
}

#[test]
fn production_reaches_test_paths_through_other_test_paths() {
    // Production imports a fixture module, which imports the helper holding the keys.
    let tree = Tree::new();
    tree.write(
        "service/main.py",
        "from fixtures.seed import seeded_client\n\nclient = seeded_client()\n",
    )
    .write(
        "fixtures/seed.py",
        "from fixtures.clients import make_client\n\n\ndef seeded_client():\n    return make_client()\n",
    )
    .write("fixtures/clients.py", PY_KEYED_CLIENT);
    let found = scan(&tree);
    assert!(
        has(&found, "py.hardcoded-secret", "fixtures/clients.py"),
        "{found:?}"
    );
}

#[test]
fn a_javascript_test_helper_that_production_requires_is_checked() {
    let tree = Tree::new();
    tree.write(
        "src/accounts.js",
        "const { hashPassword } = require(\"../test/helpers/passwords\");\n\nmodule.exports = (password) => hashPassword(password);\n",
    )
    .write("test/helpers/passwords.js", JS_MD5_HELPER)
    .write("test/helpers/digest.test.js", JS_MD5_HELPER);
    let found = scan(&tree);
    assert!(
        has(&found, "js.weak-hash", "test/helpers/passwords.js"),
        "{found:?}"
    );
    assert!(
        !found
            .iter()
            .any(|(_, p)| p == "test/helpers/digest.test.js"),
        "{found:?}"
    );
}

/// A password in an object, a finding of a rule for production code.
const TS_MEMBER: &str =
    "export const member = { username: \"jane\", password: \"S3cure!Passw0rd\" };\n";

#[test]
fn a_module_named_for_fixtures_is_scoped_out_only_where_tests_alone_use_it() {
    let uses = |module: &str| {
        format!("import {{ member }} from \"{module}\";\n\nexport const all = [member];\n")
    };
    let key = "export const client = { accessKeyId: \"AK\x49AUJU7VVF4W2XKZGSH\" };\n";
    let tree = Tree::new();
    tree
        // Tests use these, one of them through a helper of theirs.
        .write("src/memberFixtures.ts", &format!("{TS_MEMBER}{key}"))
        .write("src/members.test.ts", &uses("./memberFixtures"))
        .write("src/orders.fixture.ts", TS_MEMBER)
        .write("test/support.ts", &uses("../src/orders.fixture"))
        // Production code uses this one too.
        .write("src/seedFixtures.ts", TS_MEMBER)
        .write("src/server.ts", &uses("./seedFixtures"))
        .write("src/server.test.ts", &uses("./seedFixtures"))
        // Nothing uses these: a scheduler or a command line may run them.
        .write("jobs/syncFixtures.ts", TS_MEMBER)
        .write(
            "league/import_fixtures.py",
            "password = \"S3cure!Passw0rd\"\n",
        )
        // A test of its own, and what the job uses.
        .write(
            "jobs/loadFixtures.ts",
            &format!("import {{ member as first }} from \"./leagueFixtures\";\n{TS_MEMBER}export const all = [first];\n"),
        )
        .write("jobs/loadFixtures.test.ts", &uses("./loadFixtures"))
        .write("jobs/leagueFixtures.ts", TS_MEMBER)
        .write("jobs/league.test.ts", &uses("./leagueFixtures"));
    let found = scan(&tree);
    let secrets: Vec<&str> = found
        .iter()
        .filter(|(rule, _)| rule.ends_with(".hardcoded-secret"))
        .map(|(_, path)| path.as_str())
        .collect();
    assert_eq!(
        secrets,
        [
            "jobs/leagueFixtures.ts",
            "jobs/loadFixtures.ts",
            "jobs/syncFixtures.ts",
            "src/seedFixtures.ts",
            "league/import_fixtures.py",
        ],
        "{found:?}"
    );
    // A known key format is reported in every file.
    assert!(
        found
            .iter()
            .any(|(rule, p)| rule == "secret.aws-access-key-id" && p == "src/memberFixtures.ts"),
        "{found:?}"
    );
}

#[test]
fn a_module_of_factories_is_scoped_out_only_where_tests_alone_use_it() {
    let factory = |package: &str, model: &str| {
        format!(
            "import {package}\n\nfrom shop.models import {model}\n\n\nclass {model}Factory({package}.django.DjangoModelFactory):\n    class Meta:\n        model = {model}\n\n    password = \"S3cure!Passw0rd\"\n"
        )
    };
    let tree = Tree::new();
    tree.write("shop/__init__.py", "")
        .write("shop/models.py", "class Member:\n    pass\n\n\nclass Order:\n    pass\n")
        // Tests use it, directly and through another module of factories.
        .write("shop/member_factories.py", &factory("factory", "Member"))
        .write(
            "shop/order_factories.py",
            &format!("from shop.member_factories import MemberFactory\n{}", factory("factory", "Order")),
        )
        .write("shop/tests/__init__.py", "")
        .write(
            "shop/tests/test_orders.py",
            "from shop.order_factories import OrderFactory\n\norder = OrderFactory()\n",
        )
        // The page to try the shop makes a guest with this one, for every visitor.
        .write("shop/guests.py", &factory("factory", "Member"))
        .write(
            "shop/trial.py",
            "from flask import Blueprint, render_template\n\nfrom shop.guests import MemberFactory\n\npages = Blueprint(\"trial\", __name__)\n\n\n@pages.get(\"/trial\")\ndef trial():\n    return render_template(\"trial.html\", guest=MemberFactory())\n",
        )
        .write(
            "shop/tests/test_trial.py",
            "from shop.guests import MemberFactory\n\nguest = MemberFactory()\n",
        )
        // Nothing uses this one.
        .write("shop/nightly.py", &factory("factory", "Member"))
        // A module of the project that is called like the package.
        .write("shop/factory.py", "def build(kind):\n    return kind()\n")
        .write(
            "shop/gateways.py",
            "from shop.factory import build\n\n\nclass Gateway:\n    password = \"S3cure!Passw0rd\"\n\n\ngateway = build(Gateway)\n",
        )
        .write(
            "shop/tests/test_payments.py",
            "from shop.gateways import gateway\n\nkind = type(gateway)\n",
        );
    let found = scan(&tree);
    let secrets: Vec<&str> = found
        .iter()
        .filter(|(rule, _)| rule == "py.hardcoded-secret")
        .map(|(_, path)| path.as_str())
        .collect();
    assert_eq!(
        secrets,
        ["shop/gateways.py", "shop/guests.py", "shop/nightly.py"],
        "{found:?}"
    );
}

/// A module of jobs with a password and a guessable token.
fn jobs(import: &str) -> String {
    format!(
        "import random\n\n{import}\n\nSMTP_PASSWORD = \"S3cure!Passw0rd\"\n\n\ndef reset_token():\n    return str(random.randint(0, 10**6))\n"
    )
}

/// The rules with a finding in the file at `path`, in a tree with files that no stage reads.
fn rules_in(tree: &Tree, path: &str) -> Vec<String> {
    let (report, _) = json_scan(tree.path(), &State::new(), &[]);
    let found = rules_by_path(&report).into_iter();
    found
        .filter(|(_, p)| p == path)
        .map(|(rule, _)| rule)
        .collect()
}

/// The layers of the ledger whose names start so: name, state and work.
fn layers(report: &Value, start: &str) -> Vec<(String, String, u64)> {
    let ledger: hunterkai_core::ledger::CoverageLedger =
        serde_json::from_value(report["ledger"].clone()).unwrap();
    let rows = ledger
        .layers
        .into_iter()
        .filter(|l| l.name.starts_with(start));
    rows.map(|l| (l.name, l.state, l.work)).collect()
}

const JOB_RULES: [&str; 2] = ["py.hardcoded-secret", "py.insecure-random"];

#[test]
fn a_module_of_the_project_that_is_called_like_the_package_makes_no_test_data() {
    let build = "def create_celery():\n    return object()\n\n\nclass JobFactory:\n    pass\n";
    let job = jobs(
        "from factory import JobFactory, create_celery\n\n\nclass MailFactory(JobFactory):\n    pass\n\n\ncelery = create_celery()\n",
    );
    for (own, folder) in [
        ("factory.py", ""),
        ("factory/__init__.py", ""),
        ("src/factory.py", "src/"),
    ] {
        let tree = Tree::new();
        let tasks = format!("{folder}tasks.py");
        tree.write(own, build)
            .write(&tasks, &job)
            .write("Procfile", "worker: celery -A tasks worker\n")
            .write("tests/__init__.py", "")
            .write(
                "tests/test_mail.py",
                "import tasks\n\ntoken = tasks.reset_token()\n",
            );
        assert_eq!(rules_in(&tree, &tasks), JOB_RULES, "{own}");
    }
    // The package itself, but no factory is made with it.
    let tree = Tree::new();
    tree.write("shop/__init__.py", "")
        .write(
            "shop/names.py",
            &jobs("import factory\n\nfaker = factory.Faker(\"name\")\n"),
        )
        .write("shop/tests/__init__.py", "")
        .write(
            "shop/tests/test_mail.py",
            "from shop.names import reset_token\n\ntoken = reset_token()\n",
        );
    assert_eq!(rules_in(&tree, "shop/names.py"), JOB_RULES);
}

#[test]
fn a_factory_or_helper_that_something_starts_is_production_code() {
    let factory = "import factory\n\n\nclass MemberFactory(factory.Factory):\n    password = \"S3cure!Passw0rd\"\n";
    let tree = |path: &str, text: &str| {
        let tree = Tree::new();
        let folder = path.rsplit_once('/').map_or("", |(folder, _)| folder);
        let module = path.trim_end_matches(".py").replace('/', ".");
        let (package, name) = module.rsplit_once('.').unwrap();
        tree.write(&format!("{folder}/__init__.py"), "")
            .write("shop/own/blood_test_utils.py", "groups = [\"A\", \"B\"]\n")
            .write(path, text)
            .write("tests/__init__.py", "")
            .write(
                "tests/test_all.py",
                &format!("from {package} import {name}\n\nused = [{name}]\n"),
            );
        tree
    };
    // Django runs a command by its name, and a program can be started as it is.
    let command = "shop/management/commands/create_first_admin.py";
    let program = format!(
        "{}\n\nif __name__ == \"__main__\":\n    print(reset_token())\n",
        jobs("")
    );
    let helper = "lab/blood_test_utils.py";
    // Nobody looks for a name with other letters, so what starts it is not known.
    let named = "lab/größe_test_utils.py";
    assert_eq!(rules_in(&tree(command, factory), command), [JOB_RULES[0]]);
    assert_eq!(rules_in(&tree(named, &jobs("")), named), JOB_RULES);
    assert_eq!(rules_in(&tree(helper, &program), helper), JOB_RULES);
    // Otherwise the other files say what starts it.
    let factories = "lab/factories.py";
    let started = [
        (
            helper,
            "deploy/crontab",
            "0 4 * * * app python -m lab.blood_test_utils\n",
        ),
        (
            helper,
            "deploy/lab.service",
            "[Service]\nExecStart=/usr/bin/python3 /srv/lab/blood_test_utils.py\n",
        ),
        (
            helper,
            "package.json",
            "{\"scripts\": {\"start\": \"python lab/blood_test_utils.py\"}}",
        ),
        (
            helper,
            "deploy/job.yaml.tmpl",
            "args: [\"-m\", \"lab.blood_test_utils\"]\n",
        ),
        (
            helper,
            "setup.py",
            "setup(entry_points={\"console_scripts\": [\"lab = lab.blood_test_utils:main\"]})\n",
        ),
        (
            factories,
            "Dockerfile",
            "CMD [\"python\", \"lab/factories.py\"]\n",
        ),
        (factories, "Procfile", "release: python -m lab.factories\n"),
        (
            helper,
            "docs/install.txt",
            "Führen Sie „blood_test_utils“ nachts aus.\n",
        ),
        // A folder of the system, whatever it is called.
        (
            helper,
            "rootfs/usr/local/bin/entrypoint.sh",
            "python -m lab.blood_test_utils\n",
        ),
        (
            helper,
            "docker/root/usr/local/bin/run",
            "python -m lab.blood_test_utils\n",
        ),
        // Code starts it by a command, a path or a text with its name.
        (
            helper,
            "lab/schedule.py",
            "scheduler.add_job(\"lab.blood_test_utils:reset_token\", \"cron\", hour=4)\n",
        ),
        (
            helper,
            "lab/nightly.py",
            "import subprocess\n\nsubprocess.run(\"python -m lab.blood_test_utils\", shell=True)\n",
        ),
        (
            helper,
            "lab/nightly.py",
            "import subprocess\n\n\ndef run(day):\n    subprocess.run(f\"python -m lab.blood_test_utils {day}\", shell=True)\n",
        ),
        (
            helper,
            "lab/nightly.py",
            "import subprocess\n\nsubprocess.run([\"python\", \"/srv/app/lab/blood_test_utils.py\"])\n",
        ),
        // Code imports it by a path that the program adds, beside one of the same name.
        (
            helper,
            "shop/nightly.py",
            "from shop.own.blood_test_utils import groups\nfrom shared.blood_test_utils import reset_token\n\ntoken = reset_token(groups)\n",
        ),
        (
            helper,
            "fabfile.py",
            "from fabric import task\n\n\n@task\ndef nightly(c):\n    c.run(\"python -m lab.blood_test_utils\")\n",
        ),
        (
            helper,
            "server.js",
            "const { exec } = require(\"child_process\");\n\nexec(\"python lab/blood_test_utils.py\");\n",
        ),
        (
            factories,
            "lab/nightly.py",
            "import os\n\nos.system(\"python -m lab.factories\")\n",
        ),
    ];
    let left_out = [
        (
            helper,
            "deploy/crontab",
            "0 4 * * * app python -m lab.blood_samples\n",
        ),
        (helper, "tests/run.sh", "python -m lab.blood_test_utils\n"),
        (
            helper,
            "docker-compose.dev.yml",
            "command: python -m lab.blood_test_utils\n",
        ),
        (
            factories,
            "README.md",
            "The factories of the shop make tea.\n",
        ),
        (factories, "deploy/start.sh", "ls lab/factories/all\n"),
        // Bytes of a font that look like a name.
        (
            helper,
            "web/fonts/title.ttf",
            "\0\u{1}\0\0\u{c}\0 lab/blood_test_utils.py \0",
        ),
        // Another name, a word of a sentence, and a test that starts it.
        (
            helper,
            "lab/schedule.py",
            "scheduler.add_job(\"lab.blood_samples:reset_token\", \"cron\", hour=4)\n",
        ),
        (
            factories,
            "lab/nightly.py",
            "print(\"the factories of the shop make tea\")\n",
        ),
        (
            helper,
            "tests/test_command.py",
            "import subprocess\n\nsubprocess.run(\"python -m lab.blood_test_utils\", shell=True)\n",
        ),
    ];
    let mut wrong = Vec::new();
    for (cases, is_started) in [(&started[..], true), (&left_out[..], false)] {
        for (path, file, text) in cases {
            let module = if *path == helper {
                jobs("")
            } else {
                factory.to_string()
            };
            let tree = tree(path, &module);
            tree.write(file, text);
            if rules_in(&tree, path).is_empty() == is_started {
                wrong.push(format!("{path}, {file}: {text}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A script of a page that makes a guessable token, called like a helper for tests.
const PAGE_SCRIPT: &str = "export const newToken = () => Math.random().toString(36).slice(2);\n";

#[test]
fn what_a_build_tool_ships_is_production_code() {
    let script = "web/js/ab-test-utils.js";
    let test = (
        "web/js/token.test.js",
        "import { newToken } from \"./ab-test-utils\";\n\nexport const token = newToken();\n",
    );
    let is_listed = |files: &[(&str, &str)]| {
        let tree = Tree::new();
        tree.write(script, PAGE_SCRIPT);
        for (path, text) in files {
            tree.write(path, text);
        }
        !rules_in(&tree, script).is_empty()
    };
    let gulp = "const gulp = require(\"gulp\");\nconst concat = require(\"gulp-concat\");\n\nexports.default = () =>\n  gulp.src([\"web/js/ab-test-utils.js\", \"web/js/app.js\"]).pipe(concat(\"all.js\")).pipe(gulp.dest(\"dist\"));\n";
    let grunt = "module.exports = (grunt) => {\n  grunt.initConfig({ uglify: { all: { files: { \"dist/all.js\": [\"web/js/ab-test-utils.js\"] } } } });\n};\n";
    let mut wrong = Vec::new();
    for (path, text) in [
        ("gulpfile.js", gulp),
        ("Gulpfile.js", gulp),
        ("Gruntfile.js", grunt),
        (
            "rollup.config.js",
            "export default { input: \"web/js/ab-test-utils.js\" };\n",
        ),
    ] {
        // Without a test nothing but the build uses it, and beside one the build ships it.
        for files in [&[(path, text)][..], &[(path, text), test][..]] {
            if !is_listed(files) {
                wrong.push(format!("{path}, {} files", files.len()));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    // A build tool that names other files changes nothing.
    let other = (
        "gulpfile.js",
        "require(\"gulp\").src([\"web/js/app.js\"]);\n",
    );
    assert!(!is_listed(&[test, other]));
}

#[test]
fn javascript_starts_a_helper_by_a_path_or_a_command() {
    let mut wrong = Vec::new();
    for (code, is_started) in [
        (
            "export const w = new Worker(\"./dist/test-utils.js\");\n",
            true,
        ),
        (
            "import { fork } from \"node:child_process\";\nimport path from \"node:path\";\n\nfork(path.join(__dirname, \"test-utils.js\"));\n",
            true,
        ),
        (
            "import { exec } from \"node:child_process\";\n\nexec(\"node dist/test-utils.js\");\n",
            true,
        ),
        (
            "import { exec } from \"node:child_process\";\n\nexport const run = (day: string) => exec(`node dist/test-utils.js ${day}`);\n",
            true,
        ),
        (
            "define([\"tokens/test-utils\"], (tokens) => tokens.newToken());\n",
            true,
        ),
        (
            "export const w = new Worker(\"./dist/tokens.js\");\n",
            false,
        ),
        (
            "export const folder = \"./dist/test-utils/all.js\";\n",
            false,
        ),
    ] {
        let tree = tree_with_alias("./tokens");
        tree.write("db/src/start.ts", code);
        if rules_in(&tree, "db/src/test-utils.ts").is_empty() == is_started {
            wrong.push(code);
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_function_that_a_host_runs_by_its_place_is_production_code() {
    let token = "const token = () => Math.random().toString(36).slice(2);\n";
    let handler = format!(
        "{token}\nexport default function handler(req, res) {{\n  res.json({{ resetToken: token() }});\n}}\n"
    );
    let named =
        format!("{token}\nexports.handler = async () => ({{ statusCode: 200, body: token() }});\n");
    let whole =
        format!("{token}\nmodule.exports = (req, res) => res.json({{ resetToken: token() }});\n");
    let helpers = format!("{token}\nmodule.exports = {{ token }};\n");
    let python = format!(
        "{}\n\nclass handler(BaseHTTPRequestHandler):\n    def do_GET(self):\n        self.wfile.write(reset_token().encode())\n",
        jobs("from http.server import BaseHTTPRequestHandler")
    );
    let mut wrong = Vec::new();
    for (path, text, is_run) in [
        ("api/ab-test-helper.js", handler.as_str(), true),
        ("netlify/functions/ab-test-helper.js", named.as_str(), true),
        ("functions/ab-test-helper.js", whole.as_str(), true),
        // The same holds for the name of a module of fixtures: a league has some.
        ("api/leagueFixtures.js", handler.as_str(), true),
        ("api/blood_test_utils.py", python.as_str(), true),
        // Helpers beside the functions, and a function that lies elsewhere.
        ("api/ab-test-helper.js", helpers.as_str(), false),
        ("lib/ab-test-helper.js", handler.as_str(), false),
    ] {
        let tree = Tree::new();
        tree.write(path, text);
        if path.ends_with(".py") {
            tree.write("api/__init__.py", "").write(
                "tests/test_all.py",
                "from api.blood_test_utils import reset_token\n\ntoken = reset_token()\n",
            );
        } else {
            tree.write(
                "tests/a.test.js",
                &format!("const used = require(\"../{path}\");\n\nmodule.exports = [used];\n"),
            );
        }
        if rules_in(&tree, path).is_empty() == is_run {
            wrong.push(format!("{path}: {text}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A module of helpers for tests that makes a guessable token, a test that uses it by its path,
/// and a server that imports it as `name`.
fn tree_with_alias(name: &str) -> Tree {
    let tree = Tree::new();
    tree.write(
        "db/src/test-utils.ts",
        "export const newToken = () => Math.random().toString(36).slice(2);\n",
    )
    .write(
        "db/src/token.test.ts",
        "import { newToken } from \"./test-utils\";\n\nexport const token = newToken();\n",
    )
    .write(
        "db/src/server.ts",
        &format!(
            "import {{ newToken }} from \"{name}\";\n\nexport const resetToken = newToken();\n"
        ),
    );
    tree
}

#[test]
fn production_code_uses_a_helper_by_whatever_name_leads_to_it() {
    let is_listed = |name: &str, files: &[(&str, &str)]| {
        let tree = tree_with_alias(name);
        for (path, text) in files {
            tree.write(path, text);
        }
        !rules_in(&tree, "db/src/test-utils.ts").is_empty()
    };
    let own = |rest: &str| format!(r#"{{"name": "@shop/db"{rest}}}"#);
    let plain = own("");
    let all = own(r##", "imports": {"#lib/*": "./src/*.ts"}"##);
    let one = own(r##", "imports": {"#tokens": {"default": "./src/test-utils.ts"}}"##);
    let ends = own(r##", "imports": {"#for/*": "./src/*-utils.ts"}"##);
    for (name, manifest) in [
        ("./test-utils", &plain),
        ("#lib/test-utils", &all),
        ("#tokens", &one),
        ("#for/test", &ends),
        // The settings of a bundler, or nothing that the scan reads, say what this is.
        ("@/test-utils", &plain),
        ("lib/test-utils.js", &plain),
        ("../dist/test-utils.js", &plain),
    ] {
        assert!(is_listed(name, &[("db/package.json", manifest)]), "{name}");
    }
    let bundler = "module.exports = { resolve: { alias: { tokens: path.resolve(__dirname, \"src/test-utils\") } } };\n";
    for file in ["db/webpack.config.js", "db/webpack.common.js"] {
        assert!(is_listed("tokens", &[(file, bundler)]), "{file}");
    }
    // Another name for a package of the project.
    let entry = own(r#", "exports": {"./tokens": "./dist/tokens.js", "./*": "./src/*.ts"}"#);
    for (value, name) in [
        ("workspace:@shop/db@*", "store/test-utils"),
        ("workspace:../db", "store/test-utils"),
        ("file:../db", "store/tokens"),
        ("link:../db", "store/tokens"),
        ("npm:@shop/db@1.0.0", "store/tokens"),
    ] {
        let user = format!(r#"{{"name": "web", "dependencies": {{"store": "{value}"}}}}"#);
        let files = [
            ("db/package.json", entry.as_str()),
            ("web/package.json", user.as_str()),
        ];
        assert!(is_listed(name, &files), "{value}, {name}");
    }
    // The module imports a file of its own with the same name too.
    let both = "import { newToken } from \"@shared/test-utils\";\nimport { list } from \"./own/test-utils\";\n\nexport const resetToken = newToken(list);\n";
    let own_file = (
        "web/own/test-utils.ts",
        "export const list: string[] = [];\n",
    );
    assert!(is_listed("./tokens", &[("web/server.ts", both), own_file]));
    // The settings of the compiler lead the alias to that file, or it is the same one.
    let compiler = (
        "tsconfig.json",
        r#"{"compilerOptions": {"paths": {"@shared/*": ["./web/own/*"]}}}"#,
    );
    let own_only = both.replace("@shared/", "./own/");
    for files in [
        &[("web/server.ts", both), own_file, compiler][..],
        &[("web/server.ts", own_only.as_str()), own_file][..],
    ] {
        assert!(!is_listed("./tokens", files), "{files:?}");
    }
    // A library that the project declares, another name, and another file.
    let library = own(r#", "dependencies": {"@forms/kit": "^2.0.0"}"#);
    for name in ["@forms/kit/test-utils", "@/utils", "#lib/utils", "react"] {
        assert!(!is_listed(name, &[("db/package.json", &library)]), "{name}");
    }
}

#[test]
fn what_is_left_out_of_modules_that_tests_alone_use_is_counted() {
    let rows = |tree: &Tree| {
        let (report, _) = json_scan(tree.path(), &State::new(), &[]);
        layers(&report, "test-scope:modules-of-tests")
    };
    let row = |name: &str, work: u64| (name.to_string(), "ran".to_string(), work);
    assert_eq!(
        rows(&tree_with_alias("@forms/kit")),
        [
            row("test-scope:modules-of-tests", 1),
            row("test-scope:modules-of-tests:findings", 1),
        ]
    );
    // Nothing is left out where production code uses the module.
    assert_eq!(rows(&tree_with_alias("./test-utils")), []);
}

#[test]
fn names_with_no_end_of_stars_or_letters_are_not_compared() {
    // Each star of an entry stands for the same text, so the two lengths multiply.
    let tree = tree_with_alias("./tokens");
    let stars = "*".repeat(200_000);
    let letters = "a".repeat(200_000);
    tree.write(
        "db/package.json",
        &format!(r#"{{"name": "p", "exports": {{"./*": "{stars}"}}}}"#),
    )
    .write(
        "db/src/tokens.ts",
        &format!("import a from \"p/{letters}\";\n\nexport const b = a;\n"),
    );
    let (report, _) = json_scan(tree.path(), &State::new(), &[]);
    assert!(has(
        &rules_by_path(&report),
        "js.insecure-random",
        "db/src/test-utils.ts"
    ));
    let rows = layers(&report, "test-scope:package-names:comparisons");
    assert_eq!(
        rows.first().map(|(_, state, _)| state.as_str()),
        Some("capped")
    );
}

#[test]
fn a_module_of_fixtures_that_another_package_names_is_used_by_that_package() {
    let uses = |module: &str| {
        format!("import {{ member }} from \"{module}\";\n\nexport const all = [member];\n")
    };
    let manifest = |entry: &str| format!(r#"{{"name": "@club/members"{entry}}}"#);
    let bundle = "function a(b){return b?a(b-1):0}".repeat(2_000);
    let is_listed_with = |entry: &str, file: &str, module: &str| {
        let tree = Tree::new();
        tree.write("members/package.json", &manifest(entry))
            .write("members/src/memberFixtures.ts", TS_MEMBER)
            .write("members/src/teams.test.ts", &uses("./memberFixtures"))
            .write("members/all.min.js", &bundle)
            .write("members/all.d.ts", "export const all: string[];\n")
            .write("members/all.css", "li { color: red }\n")
            .write(
                "site/package.json",
                r#"{"dependencies": {"@club/games": "^1.0.0"}}"#,
            )
            .write(file, &uses(module));
        // The scan reads neither the bundle nor the declarations.
        let (report, _) = json_scan(tree.path(), &State::new(), &[]);
        has(
            &rules_by_path(&report),
            "js.hardcoded-secret",
            "members/src/memberFixtures.ts",
        )
    };
    let is_listed = |file: &str, module: &str| is_listed_with("", file, module);
    let named = "@club/members/src/memberFixtures";
    assert!(!is_listed("site/tests/teams.test.ts", named));
    assert!(is_listed("site/server.ts", named));
    // What a compiler writes has the name of its source, and any module may be in what the
    // manifest says that a build writes.
    assert!(is_listed(
        "site/server.ts",
        "@club/members/lib/memberFixtures.js"
    ));
    let built = r#", "main": "dist/all.js", "exports": {"./teams": "./dist/teams.js"}"#;
    assert!(is_listed_with(built, "site/server.ts", "@club/members"));
    assert!(is_listed_with(
        built,
        "site/server.ts",
        "@club/members/teams"
    ));
    // So it may be in a bundle, whose text is no source.
    let bundled = r#", "main": "all.min.js""#;
    assert!(is_listed_with(bundled, "site/server.ts", "@club/members"));
    let typed = r#", "main": "dist/all.js", "types": "all.d.ts""#;
    assert!(is_listed_with(typed, "site/server.ts", "@club/members"));
    // A file that is not there, one that is no module, and a library.
    for module in [
        "@club/members/generated/teams",
        "@club/members/package.json",
        "@club/members/all.css",
        "@club/games/lib/memberFixtures.js",
    ] {
        assert!(!is_listed("site/server.ts", module), "{module}");
    }
}

#[test]
fn a_password_in_a_module_called_test_is_listed() {
    // The gateway of a payment package for test payments: the settings name the one that runs,
    // and the tests import it. Its name says nothing of test code.
    let tree = Tree::new();
    tree.write("gateways/__init__.py", "")
        .write(
            "gateways/test.py",
            "class Gateway:\n    password = \"S3cure!Passw0rd\"\n",
        )
        .write(
            "pay.py",
            "import importlib\nimport os\n\ngateway = importlib.import_module(os.environ[\"GATEWAY\"]).Gateway()\n",
        )
        .write("tests/__init__.py", "")
        .write(
            "tests/test_gateways.py",
            "from gateways.test import Gateway\n\ngateway = Gateway()\n",
        );
    let found = scan(&tree);
    assert!(
        has(&found, "py.hardcoded-secret", "gateways/test.py"),
        "{found:?}"
    );
}

#[test]
fn a_module_named_for_fixtures_that_registers_a_route_is_production_code() {
    // Nothing in the code loads these files: the framework finds one by its place, the server
    // reads the folder of the other. A test uses both.
    let express = |routes: &str| {
        let tree = Tree::new();
        tree.write(
            "src/routes/matchFixtures.js",
            &format!(
                "const express = require(\"express\");\n\
                 const https = require(\"https\");\n\
                 const router = express.Router();\n\
                 const agent = new https.Agent({{ rejectUnauthorized: false }});\n\
                 {routes}\
                 module.exports = {{ router, agent }};\n"
            ),
        )
        .write(
            "pages/api/teamFixtures.ts",
            "import crypto from \"crypto\";\n\
             import type { NextApiRequest, NextApiResponse } from \"next\";\n\n\
             export default function handler(req: NextApiRequest, res: NextApiResponse) {\n  \
               const passwordHash = crypto.createHash(\"md5\").update(req.body.password).digest(\"hex\");\n  \
               res.json({ passwordHash });\n\
             }\n",
        )
        .write(
            "test/league.test.js",
            "const { router } = require(\"../src/routes/matchFixtures\");\n\
             const handler = require(\"../pages/api/teamFixtures\").default;\n\n\
             module.exports = [router, handler];\n",
        );
        scan(&tree)
    };
    let found = express("router.get(\"/fixtures\", (req, res) => res.json([]));\n");
    let page = "pages/api/teamFixtures.ts";
    let routes = "src/routes/matchFixtures.js";
    assert!(has(&found, "js.weak-hash", page), "{found:?}");
    assert!(has(&found, "js.tls-verify-disabled", routes), "{found:?}");
    // Without a route the second one is a helper of the test.
    let found = express("");
    assert!(has(&found, "js.weak-hash", page), "{found:?}");
    assert!(!found.iter().any(|(_, p)| p == routes), "{found:?}");
}

#[test]
fn routes_that_are_not_read_keep_the_modules_named_for_fixtures_of_their_language() {
    let secrets_beside = |path: &str, server: &str| -> Vec<String> {
        let tree = Tree::new();
        tree.write(
            "src/members.js",
            "const express = require(\"express\");\n\nconst app = express();\n\n\
             app.get(\"/members\", (req, res) => res.json([]));\n\nmodule.exports = app;\n",
        )
        .write("src/memberFixtures.ts", TS_MEMBER)
        .write(
            "src/members.test.ts",
            "import { member } from \"./memberFixtures\";\n\nexport const all = [member];\n",
        )
        .write("league/__init__.py", "")
        .write(
            "league/memberFixtures.py",
            "password = \"S3cure!Passw0rd\"\n",
        )
        .write(
            "league/tests/test_members.py",
            "from league.memberFixtures import password\n\n\n\
             def test_password():\n    assert password\n",
        )
        .write(path, server);
        scan(&tree)
            .into_iter()
            .filter(|(rule, _)| rule.ends_with(".hardcoded-secret"))
            .map(|(_, path)| path)
            .collect()
    };
    // A framework without a model may find such a module by its place, as the test above shows.
    let koa = "const Koa = require(\"koa\");\n\nmodule.exports = new Koa();\n";
    let channels = "from channels.routing import URLRouter\n\nrouter = URLRouter([])\n";
    for (path, server, kept) in [
        ("src/live.js", koa, "src/memberFixtures.ts"),
        ("league/live.py", channels, "league/memberFixtures.py"),
    ] {
        assert_eq!(secrets_beside(path, server), [kept], "{server}");
    }
    // The server of a socket library registers no routes, so all of them are known.
    let socket_io = "const { Server } = require(\"socket.io\");\nconst app = require(\"./members\");\n\n\
                     new Server(app).on(\"connection\", (socket) => socket.emit(\"ready\"));\n";
    let ws = "const { WebSocketServer } = require(\"ws\");\n\n\
              module.exports = new WebSocketServer({ port: 8080 });\n";
    let flask_socketio = "from flask import Flask\nfrom flask_socketio import SocketIO\n\n\
                          server = SocketIO(Flask(__name__))\n";
    for (path, server) in [
        ("src/live.js", ""),
        ("src/live.js", socket_io),
        ("src/live.js", ws),
        ("league/live.py", flask_socketio),
    ] {
        let kept = secrets_beside(path, server);
        assert!(kept.is_empty(), "{server}: {kept:?}");
    }
}

#[test]
fn a_javascript_test_helper_nothing_in_production_requires_stays_scoped_out() {
    let tree = Tree::new();
    tree.write(
        "src/accounts.js",
        "module.exports = (password) => password.length;\n",
    )
    .write("test/helpers/passwords.js", JS_MD5_HELPER);
    let found = scan(&tree);
    assert!(
        !found.iter().any(|(_, p)| p.starts_with("test/")),
        "{found:?}"
    );
}
