//! Secrets in the body of a test case, and those of the records that a factory makes, are test
//! data by the definition of the library, wherever their file lies. The base class decides, found
//! through imports and the classes in between, and so does the code that uses the module. The code
//! that uses it decides as well about settings that are for tests by the name of their file.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{State, Tree, json_scan};

const PASSWORD: &str = "harbour-0123456789";

/// Where the secrets of a scan are and what the report makes of each: `listed`, `plausible` or
/// `test`. One that only the hold on its rule keeps from the list counts as listed: nothing about
/// tests was said of it.
fn secrets(files: &[(&str, &str)]) -> Vec<(String, u64, &'static str)> {
    let tree = Tree::new();
    for (path, content) in files {
        tree.write(path, &content.replace("<value>", PASSWORD));
    }
    let state = State::new();
    let (report, _) = json_scan(tree.path(), &state, &["--include-tests"]);
    let findings = report["findings"].as_array().unwrap().iter();
    let mut out: Vec<_> = findings
        .filter(|f| f["class"] == "hardcoded-secret")
        .map(|f| {
            let location = &f["location"];
            let kind = if f["scope"] == "test" {
                "test"
            } else if f["blocking_cause"].is_null() || f["blocking_cause"] == "held-rule" {
                "listed"
            } else {
                assert!(f["message"].as_str().unwrap().contains("HunterKai "));
                "plausible"
            };
            (
                location["path"].as_str().unwrap().to_string(),
                location["span"]["start_line"].as_u64().unwrap(),
                kind,
            )
        })
        .collect();
    out.sort();
    out
}

fn assert_secrets(files: &[(&str, &str)], expected: &[(&str, u64, &str)]) {
    let found = secrets(files);
    let found: Vec<(&str, u64, &str)> =
        found.iter().map(|(p, l, k)| (p.as_str(), *l, *k)).collect();
    assert_eq!(found, expected, "{files:#?}");
}

#[test]
fn a_secret_in_the_body_of_a_test_case_is_in_test_scope() {
    for (import, base) in [
        ("from django.test import TestCase", "TestCase"),
        ("import unittest", "unittest.TestCase"),
        ("import unittest as ut", "ut.TestCase"),
        (
            "from unittest import IsolatedAsyncioTestCase as Case",
            "Case",
        ),
        ("from rest_framework.test import APITestCase", "APITestCase"),
        ("from twisted.trial import unittest", "unittest.TestCase"),
        (
            "import tornado.testing",
            "tornado.testing.AsyncHTTPTestCase",
        ),
        (
            "from django.contrib.staticfiles.testing import StaticLiveServerTestCase",
            "StaticLiveServerTestCase",
        ),
    ] {
        let source = format!(
            "{import}\n\n\nclass SignInChecks({base}):\n    password = \"<value>\"\n\n    \
             def setUp(self):\n        self.api_token = \"<value>\"\n\n    \
             def test_sign_in(self):\n        self.client.login(username=\"ada\", password=\"<value>\")\n"
        );
        assert_secrets(
            &[("accounts/checks.py", &source)],
            &[
                ("accounts/checks.py", 5, "test"),
                ("accounts/checks.py", 8, "test"),
                ("accounts/checks.py", 11, "test"),
            ],
        );
    }
}

#[test]
fn a_test_case_is_found_through_the_classes_of_the_project() {
    let base = "from django.test import TestCase\n\n\nclass HarbourCase(TestCase):\n    pass\n";
    let package = "from .cases import HarbourCase\n";
    let checks = "from checking import HarbourCase as Base\n\n\nclass Moored(Base):\n    pass\n\n\n\
                  class SignInChecks(Moored):\n    password = \"<value>\"\n";
    assert_secrets(
        &[
            ("checking/__init__.py", package),
            ("checking/cases.py", base),
            ("accounts/__init__.py", ""),
            ("accounts/checks.py", checks),
        ],
        &[("accounts/checks.py", 9, "test")],
    );
}

#[test]
fn a_class_that_only_sounds_like_a_test_case_changes_nothing() {
    let named = "class TestCase:\n    pass\n\n\nclass SignInTestCase(TestCase):\n    \
                 password = \"<value>\"\n";
    assert_secrets(
        &[("accounts/checks.py", named)],
        &[("accounts/checks.py", 6, "listed")],
    );
    // Nobody knows what this base class is.
    let unknown = "import unittest\n\nfrom harbour_tools.testing import TestCase\n\n\n\
                   class SignInTestCase(TestCase):\n    password = \"<value>\"\n\n\n\
                   class Other(unittest.TestCase):\n    pass\n";
    assert_secrets(
        &[("accounts/checks.py", unknown)],
        &[("accounts/checks.py", 7, "listed")],
    );
    // Beside the test case, the module holds a password of its own.
    let beside = "import unittest\n\nDB_PASSWORD = \"<value>\"\n\n\nclass Checks(unittest.TestCase):\n    \
                  password = \"<value>\"\n\n\ndef connect(driver):\n    \
                  return driver(password=\"<value>\")\n";
    assert_secrets(
        &[("accounts/checks.py", beside)],
        &[
            ("accounts/checks.py", 3, "listed"),
            ("accounts/checks.py", 7, "test"),
            ("accounts/checks.py", 11, "listed"),
        ],
    );
}

const CASE: &str = "from django.test import TestCase\n\n\nclass Staff(TestCase):\n    \
                    password = \"<value>\"\n";

#[test]
fn a_test_case_that_other_code_uses_keeps_its_findings() {
    let views = "from accounts.staff import Staff\n\n\ndef first(connect):\n    \
                 return connect(Staff.password)\n";
    assert_secrets(
        &[
            ("accounts/__init__.py", ""),
            ("accounts/staff.py", CASE),
            ("accounts/views.py", views),
        ],
        &[("accounts/staff.py", 5, "listed")],
    );
    // Through a module in between, and by its name in a string.
    assert_secrets(
        &[
            ("accounts/__init__.py", ""),
            ("accounts/staff.py", CASE),
            ("accounts/people.py", "from accounts.staff import Staff\n"),
            (
                "accounts/views.py",
                &views.replace("accounts.staff", "accounts.people"),
            ),
        ],
        &[("accounts/staff.py", 5, "listed")],
    );
    let loader = "import importlib\n\nstaff = importlib.import_module(\"accounts.staff\")\n";
    assert_secrets(
        &[
            ("accounts/__init__.py", ""),
            ("accounts/staff.py", CASE),
            ("accounts/loader.py", loader),
        ],
        &[("accounts/staff.py", 5, "listed")],
    );
}

#[test]
fn a_test_case_that_only_tests_use_is_in_test_scope() {
    let run_by_name = "from accounts.staff import Staff\n\n\nclass Signs(Staff):\n    \
                       def test_first(self):\n        assert self.password\n";
    for user in [
        "tests/test_staff.py",
        "accounts/test.py",
        "accounts/tests.py",
    ] {
        assert_secrets(
            &[
                ("accounts/__init__.py", ""),
                ("accounts/staff.py", CASE),
                ("tests/__init__.py", ""),
                (user, run_by_name),
            ],
            &[("accounts/staff.py", 5, "test")],
        );
    }
    // A name like that alone makes no test: nothing in this module is a test case.
    let script = "from accounts.staff import Staff\n\nprint(Staff.password)\n";
    assert_secrets(
        &[
            ("accounts/__init__.py", ""),
            ("accounts/staff.py", CASE),
            ("accounts/testing_ground.py", script),
        ],
        &[("accounts/staff.py", 5, "listed")],
    );
}

const FACTORIES: &str = "import factory\n\n\nclass PersonFactory(factory.django.DjangoModelFactory):\n    \
                         class Meta:\n        model = \"accounts.Person\"\n\n    \
                         username = factory.Sequence(lambda n: f\"person{n}\")\n    \
                         password = \"<value>\"\n\n\ndef crew():\n    \
                         PersonFactory(username=\"ada\", password=\"<value>\")\n    \
                         PersonFactory.create(username=\"ben\", password=\"<value>\")\n    \
                         return PersonFactory.create_batch(3, password=\"<value>\")\n";

#[test]
fn the_values_of_a_factory_are_test_data_when_tests_alone_use_it() {
    let test = "from accounts.factories import crew\n\n\ndef test_crew():\n    assert crew()\n";
    let files = [
        ("accounts/__init__.py", ""),
        ("accounts/factories.py", FACTORIES),
        ("tests/__init__.py", ""),
        ("tests/test_crew.py", test),
    ];
    let expect =
        |kind: &'static str| [9, 13, 14, 15].map(|line| ("accounts/factories.py", line, kind));
    // What the rules for production code find in a module that only makes data for tests is left
    // out with it.
    assert_secrets(&files, &[]);
    // A module that builds on it shows no library of its own.
    let mates = "from accounts.factories import PersonFactory\n\n\nclass MateFactory(PersonFactory):\n    \
                 password = \"<value>\"\n";
    let regatta = "from accounts.mates import MateFactory\n\n\ndef test_start():\n    \
                   assert MateFactory.build_batch(2)\n";
    let mut with_mates = files.to_vec();
    with_mates.push(("accounts/mates.py", mates));
    with_mates.push(("tests/test_regatta.py", regatta));
    let mut in_tests = expect("test").to_vec();
    in_tests.push(("accounts/mates.py", 5, "test"));
    assert_secrets(&with_mates, &in_tests);
    // A page of the application shows the same records, or nothing shows who makes them.
    let page = "from flask import Blueprint, render_template\n\nfrom accounts.factories import crew\n\n\
                pages = Blueprint(\"pages\", __name__)\n\n\n@pages.get(\"/example\")\n\
                def example():\n    return render_template(\"crew.html\", crew=crew())\n";
    let mut with_page = files.to_vec();
    with_page.push(("accounts/pages.py", page));
    assert_secrets(&with_page, &expect("plausible"));
    assert_secrets(&files[..2], &expect("plausible"));
}

/// Code that has no factory of its own makes a record for itself, an account perhaps.
#[test]
fn a_value_that_other_code_hands_to_a_factory_is_listed() {
    let start = "from accounts.factories import PersonFactory\n\n\ndef start():\n    \
                 PersonFactory.create(username=\"keeper\", password=\"<value>\")\n    \
                 PersonFactory(username=\"guard\", password=\"<value>\")\n";
    let mut expected = [9, 13, 14, 15]
        .map(|line| ("accounts/factories.py", line, "plausible"))
        .to_vec();
    expected.extend([5, 6].map(|line| ("accounts/start.py", line, "listed")));
    assert_secrets(
        &[
            ("accounts/__init__.py", ""),
            ("accounts/factories.py", FACTORIES),
            ("accounts/start.py", start),
        ],
        &expected,
    );
}

/// The records of a factory are what its class declares. A method can do anything else.
#[test]
fn a_password_in_a_method_of_a_factory_is_listed() {
    let source = "import factory\nimport psycopg2\n\n\nclass PersonFactory(factory.Factory):\n    \
                  password = \"<value>\"\n    \
                  locker = factory.LazyFunction(lambda: dict(password=\"<value>\"))\n\n    \
                  class Params:\n        api_token = \"<value>\"\n\n    @classmethod\n    \
                  def _create(cls, model, **values):\n        \
                  desk = psycopg2.connect(host=\"db.internal\", user=\"desk\", password=\"<value>\")\n        \
                  return desk.add(values)\n";
    assert_secrets(
        &[("accounts/people.py", source)],
        &[
            ("accounts/people.py", 6, "plausible"),
            ("accounts/people.py", 7, "plausible"),
            ("accounts/people.py", 10, "plausible"),
            ("accounts/people.py", 14, "listed"),
        ],
    );
}

#[test]
fn only_the_values_of_records_belong_to_a_factory() {
    let source = "import factory\n\nfrom accounts import connect\n\nDEFAULT_PASSWORD = \"<value>\"\n\n\n\
                  class PersonFactory(factory.Factory):\n    \
                  password = DEFAULT_PASSWORD\n\n    @classmethod\n    \
                  def sign_in(cls, password):\n        return connect(password)\n\n\n\
                  def crew(person):\n    \
                  PersonFactory.sign_in(password=\"<value>\")\n    \
                  PersonFactory(link=connect(password=\"<value>\"))\n    \
                  person.create(password=\"<value>\")\n    \
                  return PersonFactory(password=\"<value>\")\n";
    assert_secrets(
        &[
            (
                "accounts/__init__.py",
                "def connect(password):\n    return password\n",
            ),
            ("accounts/people.py", source),
        ],
        &[
            ("accounts/people.py", 5, "listed"),
            ("accounts/people.py", 17, "listed"),
            ("accounts/people.py", 18, "listed"),
            ("accounts/people.py", 19, "listed"),
            ("accounts/people.py", 20, "plausible"),
        ],
    );
    // A class of the project with the name of the library's.
    let own = "from accounts.factory import Factory\n\n\nclass PersonFactory(Factory):\n    \
               password = \"<value>\"\n";
    assert_secrets(
        &[
            ("accounts/__init__.py", ""),
            ("accounts/factory.py", "class Factory:\n    pass\n"),
            ("accounts/people.py", own),
        ],
        &[("accounts/people.py", 5, "listed")],
    );
    // Nobody makes a key in the format of a provider up for a record.
    let key = "import factory\n\n\nclass ShipFactory(factory.Factory):\n    \
               label = \"AKIA4Z2Z3OXNSEXAMPLE\"\n";
    let found = secrets(&[("accounts/ships.py", key)]);
    assert!(
        found.iter().all(|(_, _, kind)| *kind == "listed"),
        "{found:?}"
    );
}

/// Settings of a berth office in `path`, with a password on line 3.
fn settings(path: &str) -> (&str, &str) {
    let script = "module.exports = {\n  debug: true,\n  sessionSecret: \"<value>\",\n};\n";
    let module = "DEBUG = True\nLANGUAGE = \"da\"\nSESSION_SECRET = \"<value>\"\n";
    (
        path,
        if path.ends_with(".py") {
            module
        } else {
            script
        },
    )
}

#[test]
fn settings_named_for_tests_belong_to_a_test_run_until_other_code_uses_them() {
    // The name of the settings stands on a command line, or in the settings of the test runner.
    for path in [
        "berths/testing_config.py",
        "berths/config/testing.py",
        "berths/config/test.py",
        "berths/pier_settings_tests.py",
        "berths/settings_testing.py",
        "berths/settings_tests_replica.py",
        "berths/settings/testing.py",
        "berths/settings/ci.py",
        "config/test.js",
        "src/settings-testing.js",
        "src/testingConfig.js",
    ] {
        let runner = "[pytest]\naddopts = --ds=berths.config.testing\n";
        let files = [settings(path), ("pytest.ini", runner)];
        assert_secrets(&files, &[(path, 3, "test")]);
    }
    // Tests use them.
    let test = "from berths.config.testing import DEBUG\n\n\ndef test_debug():\n    assert DEBUG\n";
    assert_secrets(
        &[
            settings("berths/config/testing.py"),
            ("berths/__init__.py", ""),
            ("tests/test_config.py", test),
        ],
        &[("berths/config/testing.py", 3, "test")],
    );
    // An experiment with visitors is no test of the program, and a word of its own is needed.
    for path in [
        "berths/ab_testing_config.py",
        "berths/latest_config.py",
        "berths/settings_city.py",
        "berths/settings/testimonials.py",
    ] {
        assert_secrets(&[settings(path)], &[(path, 3, "listed")]);
    }
}

#[test]
fn settings_named_for_tests_that_the_application_loads_stay_listed() {
    let (beside, in_folder) = ("berths/testing_config.py", "berths/config/testing.py");
    for (path, user, code) in [
        (
            beside,
            "berths/app.py",
            "from berths import testing_config\n",
        ),
        (
            in_folder,
            "berths/app.py",
            "from berths.config.testing import SESSION_SECRET\n",
        ),
        (
            in_folder,
            "berths/app.py",
            "from flask import Flask\n\napp = Flask(__name__)\napp.config.from_object(\"berths.config.testing\")\n",
        ),
        (
            beside,
            "berths/app.py",
            "from flask import Flask\n\napp = Flask(__name__)\napp.config.from_pyfile(\"testing_config.py\")\n",
        ),
        (
            beside,
            "berths/app.py",
            "import os\nimport runpy\n\nhere = os.path.dirname(__file__)\nsettings = runpy.run_path(os.path.join(here, \"testing_config.py\"))\n",
        ),
        (
            in_folder,
            "manage.py",
            "import os\n\nos.environ.setdefault(\"BERTHS_SETTINGS\", \"berths.config.testing\")\n",
        ),
    ] {
        let files = [settings(path), ("berths/__init__.py", ""), (user, code)];
        assert_secrets(&files, &[(path, 3, "listed")]);
    }
}

#[test]
fn settings_of_a_project_named_for_tests_that_the_application_imports_stay_listed() {
    for (path, code) in [
        (
            "berths/settings_testing.py",
            "from berths import settings_testing\n",
        ),
        (
            "berths/settings_testing.py",
            "from berths.settings_testing import SESSION_SECRET\n",
        ),
        (
            "berths/settings/testing.py",
            "from berths.settings.testing import SESSION_SECRET\n",
        ),
        (
            "berths/settings/ci.py",
            "from .settings.ci import SESSION_SECRET\n",
        ),
    ] {
        let files = [
            settings(path),
            ("berths/__init__.py", ""),
            ("berths/app.py", code),
        ];
        assert_secrets(&files, &[(path, 3, "listed")]);
    }
}

#[test]
fn settings_named_for_tests_that_other_code_only_lists_are_held() {
    let path = "berths/config/testing.py";
    for (user, code) in [
        // A script that packs files.
        (
            "tools/pack.py",
            "FILES = (\n    \"berths/config/live.py\",\n    \"berths/config/testing.py\",\n)\n",
        ),
        // One entry for each environment, and a name that is made from it.
        (
            "berths/app.py",
            "import os\n\nfrom flask import Flask\n\nSETTINGS = {\n    \"testing\": \"berths.config.testing\",\n    \"live\": \"berths.config.live\",\n}\napp = Flask(__name__)\napp.config.from_object(SETTINGS[os.environ[\"BERTHS\"]])\n",
        ),
        (
            "berths/app.py",
            "import importlib\nimport os\n\nsettings = importlib.import_module(\"berths.config.\" + os.environ[\"BERTHS\"])\n",
        ),
    ] {
        let files = [settings(path), ("berths/__init__.py", ""), (user, code)];
        assert_secrets(&files, &[(path, 3, "plausible")]);
    }
}

#[test]
fn settings_named_for_tests_that_a_program_may_be_started_with_are_held() {
    let (beside, in_folder) = ("berths/testing_config.py", "berths/config/testing.py");
    for (path, file, text, kind) in [
        (
            in_folder,
            "Dockerfile",
            "FROM python:3.14\nENV BERTHS_SETTINGS=berths.config.testing\n",
            "plausible",
        ),
        (
            beside,
            "Procfile",
            "web: BERTHS_SETTINGS=testing_config gunicorn berths.app\n",
            "plausible",
        ),
        (
            in_folder,
            "deploy/berths.service",
            "[Service]\nExecStart=/srv/berths/start --settings /srv/berths/config/testing.py\n",
            "plausible",
        ),
        // Other settings, and a line that is switched off.
        (
            in_folder,
            "Dockerfile",
            "FROM python:3.14\nENV FERRIES_SETTINGS=ferries.config.testing\n",
            "test",
        ),
        (
            in_folder,
            "Dockerfile",
            "FROM python:3.14\n# ENV BERTHS_SETTINGS=berths.config.testing\n",
            "test",
        ),
        // These start the tests.
        (
            in_folder,
            ".github/workflows/check.yml",
            "jobs:\n  check:\n    steps:\n      - run: pytest --ds=berths.config.testing\n",
            "test",
        ),
        (
            beside,
            "tox.ini",
            "[testenv]\ncommands = pytest --ds=berths.testing_config\n",
            "test",
        ),
    ] {
        assert_secrets(&[settings(path), (file, text)], &[(path, 3, kind)]);
    }
    // One word alone names no settings.
    let start = "#!/bin/sh\necho testing the berths\n";
    let path = "berths/config/testing.py";
    assert_secrets(&[settings(path), ("start.sh", start)], &[(path, 3, "test")]);
}

#[test]
fn a_password_for_another_machine_stays_listed_in_settings_named_for_tests() {
    let python = "DATABASES = {\n    \"default\": {\"HOST\": \"db.internal\", \"PASSWORD\": \"<value>\"},\n}\n";
    assert_secrets(
        &[("berths/config/testing.py", python)],
        &[("berths/config/testing.py", 2, "listed")],
    );
    let words =
        "MAIL_HOST = \"mail.internal\"\nMAIL_USER = \"berths\"\nMAIL_PASSWORD = \"<value>\"\n";
    assert_secrets(
        &[("berths/config/testing.py", words)],
        &[("berths/config/testing.py", 3, "listed")],
    );
    let own = "DB_HOST = \"localhost\"\nDB_USER = \"berths\"\nDB_PASSWORD = \"<value>\"\n";
    assert_secrets(
        &[("berths/config/testing.py", own)],
        &[("berths/config/testing.py", 3, "test")],
    );
    for (script, kind) in [
        (
            "module.exports = {\n  database: { host: \"db.internal\", password: \"<value>\" },\n};\n",
            "listed",
        ),
        (
            "const dbHost = \"db.internal\", dbUser = \"berths\";\nexport const dbPassword = \"<value>\";\n",
            "listed",
        ),
        (
            "module.exports = {\n  database: { host: \"127.0.0.1\", password: \"<value>\" },\n};\n",
            "test",
        ),
    ] {
        assert_secrets(
            &[("config/testing.js", script)],
            &[("config/testing.js", 2, kind)],
        );
    }
}
