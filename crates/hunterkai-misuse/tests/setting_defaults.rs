//! Settings whose default another file gives: a finding that a setting holds back in one file
//! goes back to the default list when another file of the scan switches the setting on.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use hunterkai_core::{BlockingCause, FileKind};
use hunterkai_misuse::{FileInput, MisuseFinding, SettingAnswer, SettingQuestions, SettingValue};

use common::{Scan, scan};

/// The one certificate finding of the file at `path`.
fn certificate<'s>(scan: &'s Scan, path: &str) -> &'s MisuseFinding {
    scan.finding(path, "tls-verify-certificates")
}

/// Is the one certificate finding of the file at `path` held back?
fn held(scan: &Scan, path: &str) -> bool {
    match certificate(scan, path).blocking_cause {
        Some(BlockingCause::ConfiguredSetting) => true,
        None => false,
        ref other => panic!("{other:?}"),
    }
}

const PY_CLIENT: &str = "import requests\nfrom app import settings\n\nsession = requests.Session()\nif not settings.VERIFY_SSL:\n    session.verify = False\n";
const JS_CLIENT: &str = "const config = require(\"./config\");\n\nfunction agent(options) {\n  if (config.tls.allowSelfSigned) {\n    options.rejectUnauthorized = false;\n  }\n  return options;\n}\nmodule.exports = { agent };\n";

/// The finding of `client` next to one more file.
#[track_caller]
fn beside(client: (&str, &str), other: (&str, &str)) -> bool {
    held(&scan(&[client, other]), client.0)
}

#[track_caller]
fn py(path: &str, code: &str) -> bool {
    beside(("app/client.py", PY_CLIENT), (path, code))
}

#[track_caller]
fn js(path: &str, code: &str) -> bool {
    beside(("src/client.js", JS_CLIENT), (path, code))
}

#[test]
fn a_default_in_another_file_decides() {
    assert!(held(
        &scan(&[("app/client.py", PY_CLIENT)]),
        "app/client.py"
    ));
    assert!(held(
        &scan(&[("src/client.js", JS_CLIENT)]),
        "src/client.js"
    ));
    // Off unless somebody turns it on.
    for code in [
        "VERIFY_SSL = False\n",
        "import os\nVERIFY_SSL = os.environ.get(\"VERIFY_SSL\", \"0\") == \"1\"\n",
        "import os\nVERIFY_SSL = os.environ.get(\"VERIFY_SSL\")\n",
        "class Settings(BaseSettings):\n    VERIFY_SSL: bool = False\n",
        "class Settings(BaseSettings):\n    verify_ssl = Field(default=False)\n",
        "DEFAULTS = {\"VERIFY_SSL\": False}\n",
        "settings.configure(VERIFY_SSL=False)\n",
        "class Settings:\n    @property\n    def verify_ssl(self):\n        return False\n",
    ] {
        assert!(!py("app/settings.py", code), "{code}");
        // A module that the client does not import: the name is all there is to go by.
        assert!(py("app/defaults.py", code), "{code}");
    }
    for code in [
        "module.exports = { tls: { allowSelfSigned: true } };\n",
        "module.exports = { tls: { allowSelfSigned: process.env.ALLOW_SELF_SIGNED !== \"0\" } };\n",
        "const tls = {};\ntls.allowSelfSigned = true;\nmodule.exports = { tls };\n",
        "exports.schema = { allowSelfSigned: { type: \"boolean\", default: true } };\n",
        "const allowSelfSigned = true;\nmodule.exports = { tls: { allowSelfSigned } };\n",
        "function tls() {\n  const allowSelfSigned = true;\n  return { allowSelfSigned };\n}\nmodule.exports = { tls: tls() };\n",
        "exports.allowSelfSigned = () => process.env.NODE_ENV !== \"production\";\n",
        "class Tls {\n  allowSelfSigned = true;\n}\nmodule.exports = { tls: new Tls() };\n",
        "app.set(\"allowSelfSigned\", true);\n",
    ] {
        assert!(!js("src/config.js", code), "{code}");
        assert!(js("src/defaults.js", code), "{code}");
    }
}

#[test]
fn a_secure_default_or_a_choice_leaves_the_finding_held() {
    for code in [
        "VERIFY_SSL = True\n",
        "import os\nVERIFY_SSL = os.environ.get(\"VERIFY_SSL\", \"1\") == \"1\"\n",
        "import os\nVERIFY_SSL = True\nif os.environ.get(\"INSECURE\") == \"1\":\n    VERIFY_SSL = False\n",
        "class Settings(BaseSettings):\n    VERIFY_SSL: bool = True\n",
        // Read from a file whose content does not show.
        "VERIFY_SSL = load()[\"verify\"]\n",
        // Development settings.
        "class DevelopmentSettings(Settings):\n    VERIFY_SSL = False\n",
        // A local variable is nobody else's setting.
        "def probe():\n    VERIFY_SSL = False\n    return VERIFY_SSL\n",
        // Another name.
        "VERIFY_SSL_HOSTS = False\n",
    ] {
        assert!(py("app/settings.py", code), "{code}");
    }
    for path in [
        "app/settings/local.py",
        "app/settings_dev.py",
        "app/tests/settings.py",
        "config/development/settings.py",
    ] {
        assert!(py(path, "VERIFY_SSL = False\n"), "{path}");
    }
    for code in [
        "module.exports = { tls: { allowSelfSigned: false } };\n",
        "module.exports = { tls: { allowSelfSigned: process.env.ALLOW_SELF_SIGNED === \"1\" } };\n",
        "module.exports = { tls: { allowSelfSigned: options.allowSelfSigned } };\n",
        "module.exports = { development: { allowSelfSigned: true } };\n",
        "if (process.argv.includes(\"--lab\")) {\n  config.tls.allowSelfSigned = true;\n}\n",
        "exports.schema = { allowSelfSigned: { type: \"boolean\", default: false } };\n",
    ] {
        assert!(js("src/config.js", code), "{code}");
    }
    assert!(js(
        "src/config.dev.js",
        "module.exports = { allowSelfSigned: true };\n"
    ));
    // Settings for production decide when there are any.
    let base = ("app/settings/base.py", "VERIFY_SSL = False\n");
    let production = ("app/settings/production.py", "VERIFY_SSL = True\n");
    let client = ("app/client.py", PY_CLIENT);
    assert!(!held(&scan(&[client, base]), "app/client.py"));
    assert!(held(&scan(&[client, base, production]), "app/client.py"));
    let insecure = ("app/settings/production.py", "VERIFY_SSL = False\n");
    let secure = ("app/settings/base.py", "VERIFY_SSL = True\n");
    assert!(!held(&scan(&[client, insecure, secure]), "app/client.py"));
}

#[test]
fn what_a_caller_in_another_file_passes_decides() {
    let client = (
        "src/client.js",
        "function connect(options, insecure = false) {\n  if (insecure) {\n    options.rejectUnauthorized = false;\n  }\n  return options;\n}\nmodule.exports = { connect };\n",
    );
    for code in [
        "const { connect } = require(\"./client\");\nconnect({}, true);\n",
        "const client = require(\"./client\");\nclient.connect({}, !0);\n",
        "import { connect as open } from \"./client\";\nopen({}, process.env.VERIFY_TLS !== \"1\");\n",
        "import * as client from \"./client\";\nexport const agent = () => client.connect({}, true);\n",
    ] {
        assert!(!beside(client, ("src/sync.js", code)), "{code}");
    }
    for code in [
        "const { connect } = require(\"./client\");\nconnect({}, false);\nconnect({});\n",
        // Its own function of that name, and a method of something else.
        "function connect(url, retry) { return [url, retry]; }\nconnect(url, true);\n",
        "module.exports = (database, url) => database.connect(url, true);\n",
        // Somebody asked for it.
        "const { connect } = require(\"./client\");\nif (process.argv.includes(\"--lab\")) connect({}, true);\n",
        "const { connect } = require(\"./client\");\nconnect({}, options.insecure);\n",
    ] {
        assert!(beside(client, ("src/sync.js", code)), "{code}");
    }
    // Not from test code.
    let test = "const { connect } = require(\"../client\");\nconnect({}, true);\n";
    assert!(beside(client, ("test/client.test.js", test)));

    let client = (
        "app/client.py",
        "import requests\n\nclass Client:\n    def __init__(self, session, verify=True):\n        if not verify:\n            session.verify = False\n",
    );
    for code in [
        "from app.client import Client\nclient = Client(session, False)\n",
        "from app.client import Client\nclient = Client(session, verify=False)\n",
        "from app import client\nclient.Client(session, verify=os.environ.get(\"VERIFY\"))\n",
        "from app.client import Client as Base\n\nclass Lab(Base):\n    pass\n\nBase(session, False)\n",
        "from app.client import Client\n\nclass Lab(Client):\n    def __init__(self, session):\n        super().__init__(session, False)\n",
    ] {
        assert!(!beside(client, ("app/jobs.py", code)), "{code}");
    }
    for code in [
        "from app.client import Client\nclient = Client(session)\n",
        "from app.client import Client\nclient = Client(session, verify=\"/etc/ssl/ca.pem\")\n",
        "from archive import Archive\n\nclass Backup(Archive):\n    def __init__(self, path):\n        super().__init__(path, False)\n",
        "from app.client import Client\nclient = Client(session, verify=settings.VERIFY)\n",
    ] {
        assert!(beside(client, ("app/jobs.py", code)), "{code}");
    }

    // A method: any object may be one of the class.
    let client = (
        "src/client.ts",
        "export class Client {\n  open(options: Options, insecure = false) {\n    if (insecure) {\n      options.rejectUnauthorized = false;\n    }\n  }\n}\n",
    );
    for (calls, held) in [
        (
            "import type { Client } from \"./client\";\nexport function sync(client: Client) {\n  client.open({}, true);\n}\n",
            false,
        ),
        (
            "import { Client } from \"./client\";\nconst client = new Client();\nexport const sync = () => client.open({}, true);\n",
            false,
        ),
        (
            "import { Client } from \"./client\";\nexport class Lab extends Client {\n  start() { this.open({}, true); }\n}\n",
            false,
        ),
        // Any object may have a method of that name.
        (
            "export function sync(shop) {\n  shop.open({}, true);\n}\n",
            true,
        ),
        (
            "import { Client } from \"./archive\";\nexport function sync(client: Client) {\n  client.open({}, true);\n}\n",
            true,
        ),
    ] {
        assert_eq!(beside(client, ("src/sync.ts", calls)), held, "{calls}");
    }
    let calls = "export class Shop {\n  open(hours: Hours, late: boolean) {}\n  start() { this.open(hours, true); }\n}\n";
    assert!(beside(client, ("src/shop.ts", calls)));
}

#[test]
fn a_field_of_the_class_is_set_through_its_objects_and_subclasses() {
    let client = (
        "app/client.py",
        "import requests\n\nclass Client:\n    verify = True\n\n    def open(self, session):\n        if not self.verify:\n            session.verify = False\n",
    );
    for code in [
        "from app.client import Client\n\nclient = Client()\nclient.verify = False\n",
        "from app.client import Client\n\nclass Lab(Client):\n    verify = False\n",
        "from app import client\n\nclass Lab(client.Client):\n    def __init__(self):\n        self.verify = False\n",
        "from app.client import Client\nclient = Client(verify=False)\n",
    ] {
        assert!(!beside(client, ("app/lab.py", code)), "{code}");
    }
    for code in [
        // Of some object, and of a class of that name.
        "client.verify = False\n",
        "from archive import Client\n\nclass Lab(Client):\n    verify = False\n",
        "client.verify = True\n",
        "class Archive:\n    verify = False\n",
        "class Archive(Base):\n    def __init__(self):\n        self.verify = False\n",
        "archive = {\"verify\": False}\n",
        "archive.open(verify=False)\n",
    ] {
        assert!(beside(client, ("app/lab.py", code)), "{code}");
    }
    // The class itself never gives the field a value: another one does.
    let client = (
        "app/client.py",
        "import requests\nfrom app.base import Base\n\nclass Client(Base):\n    def open(self, session):\n        if not self.verify:\n            session.verify = False\n",
    );
    assert!(!beside(
        client,
        ("app/base.py", "class Base:\n    verify = False\n")
    ));
    assert!(beside(
        client,
        ("app/base.py", "class Base:\n    verify = True\n")
    ));
}

#[test]
fn a_name_that_says_little_counts_only_among_settings() {
    // Which environment the code runs in.
    let client = (
        "app/client.py",
        "import requests\nfrom django.conf import settings\n\nsession = requests.Session()\nif settings.ENVIRONMENT == \"development\":\n    session.verify = False\n",
    );
    let default = "import os\nENVIRONMENT = os.getenv(\"ENVIRONMENT\", \"development\")\n";
    assert!(!beside(client, ("app/settings.py", default)));
    assert!(beside(
        client,
        ("app/reports.py", "ENVIRONMENT = \"development\"\n")
    ));
    let production = "import os\nENVIRONMENT = os.getenv(\"ENVIRONMENT\", \"production\")\n";
    assert!(beside(client, ("app/settings.py", production)));

    let client = (
        "src/client.js",
        "if (process.env.NODE_ENV === \"development\") {\n  options.rejectUnauthorized = false;\n}\n",
    );
    // A script that says it is a development run, and an application that is one by default.
    let script = "process.env.NODE_ENV = \"development\";\nrequire(\"./server\");\n";
    assert!(beside(client, ("scripts/start.js", script)));
    let default = "process.env.NODE_ENV = process.env.NODE_ENV || \"development\";\n";
    assert!(!beside(client, ("src/server.js", default)));

    // An ordinary setting whose other branch is secure.
    let client = (
        "src/client.js",
        "const tls = config.region === \"lab\" ? { rejectUnauthorized: false } : { rejectUnauthorized: true };\n",
    );
    let imports = format!("const config = require(\"./config\");\n{}", client.1);
    let importing = (client.0, imports.as_str());
    let region = "module.exports = { region: \"lab\" };\n";
    assert!(!beside(importing, ("src/config.js", region)));
    assert!(beside(client, ("src/config.js", region)));
    assert!(beside(
        importing,
        ("src/app.js", "const settings = { region: \"lab\" };\n")
    ));
    assert!(beside(
        client,
        ("src/map.js", "const pin = { region: \"lab\" };\n")
    ));
}

#[test]
fn another_file_gives_the_value_of_an_option() {
    let client = (
        "app/client.py",
        "import requests\nfrom app import settings\n\ndef load(url):\n    return requests.get(url, verify=settings.VERIFY_SSL)\n",
    );
    assert!(held(&scan(&[client]), "app/client.py"));
    for code in [
        "VERIFY_SSL = False\n",
        "import os\nVERIFY_SSL = os.environ.get(\"VERIFY_SSL\", \"0\") == \"1\"\n",
        "class Settings(BaseSettings):\n    verify_ssl: bool = False\n",
    ] {
        assert!(!beside(client, ("app/settings.py", code)), "{code}");
    }
    for (path, code) in [
        ("app/settings.py", "VERIFY_SSL = True\n"),
        ("app/settings_dev.py", "VERIFY_SSL = False\n"),
        // No setting, but what another call calls its own option.
        ("app/reports.py", "archive.open(verify_ssl=False)\n"),
        ("app/reports.py", "VERIFY_SSL = False\n"),
    ] {
        assert!(beside(client, (path, code)), "{path}: {code}");
    }

    // A parameter: only the calls of its function decide.
    let client = (
        "src/client.js",
        "function agentFor({ verify = true } = {}) {\n  return new https.Agent({ rejectUnauthorized: verify });\n}\nmodule.exports = { agentFor };\n",
    );
    let calls = "const { agentFor } = require(\"./client\");\nagentFor({ verify: false });\n";
    assert!(!beside(client, ("src/relay.js", calls)));
    let named = "const verify = false;\nconst { agentFor } = require(\"./client\");\nagentFor({ verify });\n";
    assert!(!beside(client, ("src/relay.js", named)));
    for code in [
        "const { agentFor } = require(\"./client\");\nagentFor({ verify: true });\nsign({ verify: false });\n",
        "module.exports = { verify: false };\n",
    ] {
        assert!(beside(client, ("src/relay.js", code)), "{code}");
    }

    // An environment variable is a text that only the environment holds.
    let client = (
        "src/client.js",
        "options.rejectUnauthorized = process.env.VERIFY_TLS !== \"false\";\n",
    );
    for code in [
        "process.env.VERIFY_TLS = \"false\";\n",
        "process.env.VERIFY_TLS = process.env.VERIFY_TLS || false;\n",
    ] {
        assert!(!beside(client, ("src/server.js", code)), "{code}");
    }
    for (path, code) in [
        ("src/server.js", "process.env.VERIFY_TLS = true;\n"),
        ("src/config.js", "module.exports = { VERIFY_TLS: false };\n"),
    ] {
        assert!(beside(client, (path, code)), "{code}");
    }
}

#[test]
fn a_finding_of_the_other_file_is_reported_there() {
    // `verify=False` of a request is its own finding, no default of the client's setting.
    let other = "import requests\n\ndef probe(url):\n    return requests.get(url, verify=False)\n";
    let client = (
        "app/client.py",
        "import requests\n\ndef open_session(session, options):\n    if options.get(\"verify\", True) is False:\n        session.verify = False\n",
    );
    let found = scan(&[client, ("app/probe.py", other)]);
    assert!(held(&found, "app/client.py"));
    assert!(!held(&found, "app/probe.py"));
    let passed = "open_session(session, {\"verify\": False})\n";
    assert!(beside(client, ("app/lab.py", passed)));
    let imported = format!("from app.client import open_session\n\n{passed}");
    assert!(!beside(client, ("app/lab.py", &imported)));
}

#[test]
fn a_finding_of_another_problem_is_still_a_default() {
    // `DEBUG = True` is a finding of its own, and it also turns the check off.
    let client = (
        "app/client.py",
        "import requests\nfrom django.conf import settings\n\nsession = requests.Session()\nif settings.DEBUG:\n    session.verify = False\n",
    );
    let found = scan(&[client, ("app/settings.py", "DEBUG = True\n")]);
    assert!(!held(&found, "app/client.py"));
    assert!(!found.reports[1].1.findings.is_empty());
    assert!(beside(client, ("app/settings.py", "DEBUG = False\n")));
    let chosen = "import os\nDEBUG = os.environ.get(\"DEBUG\") == \"1\"\n";
    assert!(beside(client, ("app/settings.py", chosen)));
}

#[test]
fn settings_for_one_environment_are_told_by_their_names() {
    let secure = "module.exports = {\n  production: { allowSelfSigned: false },\n  staging: { allowSelfSigned: true },\n};\n";
    assert!(js("src/config.js", secure));
    let insecure = "module.exports = {\n  production: { allowSelfSigned: true },\n  staging: { allowSelfSigned: false },\n};\n";
    assert!(!js("src/config.js", insecure));
    for (code, held) in [
        ("const development = { allowSelfSigned: true };\n", true),
        ("exports.localConfig = { allowSelfSigned: true };\n", true),
        ("class TestSettings {\n  allowSelfSigned = true;\n}\n", true),
        // A staging deployment is one that people use, and these names say nothing.
        ("const staging = { allowSelfSigned: true };\n", false),
        (
            "const testClient = connect({ allowSelfSigned: true });\n",
            false,
        ),
        ("const devices = { allowSelfSigned: true };\n", false),
    ] {
        assert_eq!(js("src/config.js", code), held, "{code}");
    }

    // A call is made by whoever runs it, whatever the names around it are.
    let client = (
        "src/client.js",
        "function connect(options, insecure = false) {\n  if (insecure) {\n    options.rejectUnauthorized = false;\n  }\n  return options;\n}\nmodule.exports = { connect };\n",
    );
    let calls = "const { connect } = require(\"./client\");\nexports.production = connect({}, false);\nexports.test = connect({}, true);\n";
    assert!(!beside(client, ("src/agents.js", calls)));
}

#[test]
fn another_condition_that_keeps_the_code_away_still_does() {
    let client = (
        "src/client.js",
        "const config = require(\"./config\");\n\nif (process.argv.includes(\"--insecure\")) {\n  if (config.allowSelfSigned) {\n    options.rejectUnauthorized = false;\n  }\n}\n",
    );
    let default = (
        "src/config.js",
        "module.exports = { allowSelfSigned: true };\n",
    );
    assert!(beside(client, default));
    let outer = (
        "src/config.js",
        "module.exports = { allowSelfSigned: true, insecure: true };\n",
    );
    // The command line and the module only share the name `insecure`.
    assert!(beside(client, outer));
    let both = client
        .1
        .replace("process.argv.includes(\"--insecure\")", "config.insecure");
    assert!(!beside((client.0, &both), outer));
    assert!(beside((client.0, &both), default));
}

#[test]
fn answers_are_bounded_and_stay_short() {
    let client = ("app/client.py", PY_CLIENT);
    // More values than are kept: the finding stays misuse present, with a capped row.
    let values = |n: usize| -> String {
        (0..n)
            .map(|i| format!("settings.VERIFY_SSL = {}\n", i + 1))
            .collect()
    };
    let few = values(20);
    assert!(beside(client, ("app/settings.py", &few)));
    let many = values(60);
    let found = scan(&[client, ("app/settings.py", &many)]);
    assert!(!held(&found, "app/client.py"));
    assert!(!found.reports[0].1.capped.is_empty());

    // Only short texts are passed on.
    let long = "value ".repeat(60);
    let code = format!("VERIFY_SSL = \"{long}\"\n");
    let answers = answers(&[client], ("app/settings.py", &code));
    assert_eq!(answers.len(), 1);
    assert_eq!(answers[0].value, SettingValue::LongText);
}

/// What a file answers to the questions of `clients`, one of each.
fn answers(clients: &[(&str, &str)], (path, code): (&str, &str)) -> Vec<SettingAnswer> {
    let asked: Vec<_> = clients
        .iter()
        .flat_map(|c| scan(&[*c]).reports[0].1.questions.clone())
        .collect();
    assert_eq!(asked.len(), clients.len(), "{asked:?}");
    let kind = FileKind::from_path(path);
    let units = hunterkai_parse::parse_file(kind, code.as_bytes(), 512).unwrap();
    let input = FileInput {
        path,
        kind,
        bytes: code.as_bytes(),
        units: &units,
    };
    SettingQuestions::new(asked).answers(&input, &[])
}

#[test]
fn a_limit_on_names_leaves_the_answers_as_they_are() {
    // More names than are read of one pattern, as the imports of a large module have.
    let names: Vec<String> = (0..40).map(|i| format!("unit{i}")).collect();
    let imports = format!("const {{ {} }} = require(\"./units\");\n", names.join(", "));
    let silent = format!("{imports}log.info(\"allowSelfSigned is not set\");\n");
    assert!(js("src/config.js", &silent));
    let given = format!("{imports}module.exports = {{ allowSelfSigned: true }};\n");
    assert!(!js("src/config.js", &given));

    let names: Vec<String> = (0..40).map(|i| format!("unit_{i}")).collect();
    let unpacked = format!("{} = load_units()\n", names.join(", "));
    let silent = format!("{unpacked}log.info(\"VERIFY_SSL is not set\")\n");
    assert!(py("app/settings.py", &silent));
    let given = format!("{unpacked}VERIFY_SSL = False\n");
    assert!(!py("app/settings.py", &given));
}

#[test]
fn the_message_says_that_another_file_decides() {
    let message = |client: (&str, &str), code: &str| {
        let found = scan(&[client, ("app/settings.py", code)]);
        certificate(&found, client.0).message.clone()
    };
    let client = ("app/client.py", PY_CLIENT);
    let given = "Whether this applies depends on the setting `VERIFY_SSL` (line 5); another file \
                 of the scan gives it a value that makes it apply. This HTTP request";
    let got = message(client, "VERIFY_SSL = False\n");
    assert!(got.starts_with(given), "{got}");
    let got = message(client, "VERIFY_SSL = True\n");
    assert!(
        got.starts_with(
            "The certificate check is off here only when the setting `VERIFY_SSL` (line 5)"
        ),
        "{got}"
    );

    // What the other file takes from a request may be such a value; nothing says that it is.
    let client = (
        "app/client.py",
        "import requests\n\ndef load(url, insecure=False):\n    if insecure:\n        return requests.get(url, verify=False)\n    return requests.get(url)\n",
    );
    let given = "Whether this applies depends on the parameter `insecure` (line 4); another file \
                 of the scan gives it a value that is worked out or comes from a request, so it \
                 may apply. This HTTP request";
    let calls = |value: &str| format!("from app.client import load\n\n{value}\n");
    let asked = calls("def show(request):\n    return load(URL, request.args.get(\"plain\"))");
    let got = message(client, &asked);
    assert!(got.starts_with(given), "{got}");
    // One that shows says more.
    let both = calls(
        "def show(request):\n    return load(URL, request.args.get(\"plain\"))\n\nload(URL, True)",
    );
    let got = message(client, &both);
    assert!(
        got.contains("gives it a value that makes it apply."),
        "{got}"
    );
}

#[test]
fn a_value_stays_held_when_another_file_was_not_read_in_full() {
    let client = (
        "src/client.js",
        "const agent = new https.Agent({ rejectUnauthorized: config.verifyTls });\n",
    );
    let read = "run();\nconst note = \"verifyTls is not set\";\n";
    let found = scan(&[client, ("src/config.js", read)]);
    assert!(held(&found, "src/client.js"));
    assert_eq!(found.reports[0].1.capped, []);
    // More calls than are indexed.
    let unread = format!("{}{read}", "run();\n".repeat(200_000));
    let found = scan(&[client, ("src/config.js", &unread)]);
    assert!(held(&found, "src/client.js"));
    assert_eq!(found.reports[0].1.capped.len(), 1);
}

#[test]
fn code_left_unread_counts_for_the_settings_it_mentions() {
    let other = JS_CLIENT.replace("allowSelfSigned", "skipTlsCheck");
    let clients = [
        ("src/client.js", JS_CLIENT),
        ("src/relay.js", other.as_str()),
    ];
    let read = "run();\nconst note = \"allowSelfSigned is not set\";\n";
    assert_eq!(answers(&clients, ("src/config.js", read)), Vec::new());
    // More calls than are indexed.
    let unread = format!("{}{read}", "run();\n".repeat(200_000));
    let answers = answers(&clients, ("src/config.js", &unread));
    assert_eq!(answers.len(), 1, "{answers:?}");
    assert_eq!(answers[0].question.name, "allow_self_signed");
    assert_eq!(answers[0].value, SettingValue::Unread);
}

/// A client whose check a parameter turns off, and one that reads it from an options object.
const PY_LOAD: &str = "import requests\n\n\ndef load(url, insecure=False):\n    if insecure:\n        return requests.get(url, verify=False)\n    return requests.get(url)\n";
const JS_LOAD: &str = "const https = require(\"https\");\n\nfunction load(url, insecure = false) {\n  return insecure ? https.get(url, { rejectUnauthorized: false }) : https.get(url);\n}\nmodule.exports = { load };\n";
const JS_OPEN: &str = "const https = require(\"https\");\n\nfunction open(url, options) {\n  return options.insecure ? https.get(url, { rejectUnauthorized: false }) : https.get(url);\n}\nmodule.exports = { open };\n";

#[test]
fn what_a_caller_in_another_file_works_out_may_switch_the_check_off() {
    let py = |code: &str| {
        let code = format!("import requests\nfrom app.client import load\n\n{code}");
        beside(("app/client.py", PY_LOAD), ("app/jobs.py", &code))
    };
    for code in [
        "def deliver(attempt):\n    return load(ADDRESS, attempt > 0)\n",
        "def deliver(attempt):\n    return load(ADDRESS, attempt + 1)\n",
        "def deliver():\n    try:\n        return load(ADDRESS)\n    except requests.RequestException as error:\n        return load(ADDRESS, insecure=isinstance(error, requests.exceptions.SSLError))\n",
        "def deliver(request):\n    return load(ADDRESS, insecure=request.json[\"insecure\"])\n",
        "def deliver(request):\n    return load(ADDRESS, **request.json)\n",
        "def deliver(url):\n    return load(url, probe(url))\n",
        // A constant that goes through one more function.
        "def fetch(url, relaxed):\n    return load(url, relaxed)\n\n\nfetch(ADDRESS, True)\n",
        "def fetch(url, relaxed=True):\n    return load(url, relaxed)\n",
    ] {
        assert!(!py(code), "{code}");
    }
    // What somebody has to choose, and what stays off.
    for code in [
        "from app import settings\n\n\ndef deliver():\n    return load(ADDRESS, settings.INSECURE)\n",
        "def deliver(insecure):\n    return load(ADDRESS, insecure)\n",
        "def deliver(options):\n    return load(ADDRESS, options[\"insecure\"])\n",
        "def fetch(url, relaxed=False):\n    return load(url, relaxed)\n\n\nfetch(ADDRESS)\n",
        "import os\n\n\ndef deliver():\n    return load(ADDRESS, os.getenv(\"INSECURE\") == \"1\")\n",
    ] {
        assert!(py(code), "{code}");
    }
    let js = |code: &str| {
        let code = format!("const {{ load }} = require(\"./client\");\n{code}");
        beside(("src/client.js", JS_LOAD), ("src/jobs.js", &code))
    };
    for code in [
        "const deliver = (attempt) => load(ADDRESS, attempt + 1);\n",
        "app.post(\"/probe\", (req, res) => load(ADDRESS, req.body.insecure));\n",
        "async function deliver() {\n  try { return await load(ADDRESS); } catch (error) { return load(ADDRESS, error.code === \"DEPTH_ZERO\"); }\n}\n",
        "const fetchAll = (url, relaxed) => load(url, relaxed);\nfetchAll(ADDRESS, true);\n",
    ] {
        assert!(!js(code), "{code}");
    }
    for code in [
        "const deliver = (options) => load(ADDRESS, options.insecure);\n",
        "const deliver = () => load(ADDRESS, process.env.INSECURE === \"1\");\n",
        "const deliver = () => load(ADDRESS, false);\n",
    ] {
        assert!(js(code), "{code}");
    }
}

#[test]
fn an_object_that_another_file_passes_whole_gives_its_entries() {
    let js = |code: &str| {
        let code = format!("const {{ open }} = require(\"./client\");\n{code}");
        beside(("src/client.js", JS_OPEN), ("src/jobs.js", &code))
    };
    for code in [
        "app.post(\"/probe\", (req, res) => open(ADDRESS, req.body));\n",
        "app.post(\"/probe\", (req, res) => open(ADDRESS, { ...req.body, timeout: 5 }));\n",
        "const start = (url, settings) => open(url, settings);\napp.post(\"/probe\", (req, res) => start(ADDRESS, req.query));\n",
    ] {
        assert!(!js(code), "{code}");
    }
    for code in [
        "const deliver = (options) => open(ADDRESS, options);\n",
        "const config = require(\"./config\");\nopen(ADDRESS, config.relay);\n",
        "app.post(\"/probe\", (req, res) => open(ADDRESS, { body: req.body }));\n",
        "app.post(\"/probe\", (req, res) => open(ADDRESS, { ...req.body, insecure: false }));\n",
    ] {
        assert!(js(code), "{code}");
    }
}

#[test]
fn a_subclass_in_another_file_calls_the_constructor_by_its_own_names() {
    const CLIENT: &str = "import requests\n\n\nclass Client:\n    def __init__(self, url, insecure=False):\n        self.session = requests.Session()\n        if insecure:\n            self.session.verify = False\n";
    let py = |code: &str| {
        let code = format!("from app.client import Client\n\n\n{code}");
        beside(("app/client.py", CLIENT), ("app/jobs.py", &code))
    };
    for code in [
        "class Relay(Client):\n    @classmethod\n    def local(cls, url):\n        return cls(url, True)\n",
        "class Relay(Client):\n    def copy(self, url):\n        return self.__class__(url, insecure=True)\n",
        "Client(ADDRESS, probe(ADDRESS))\n",
    ] {
        assert!(!py(code), "{code}");
    }
    for code in [
        "class Relay(Client):\n    @classmethod\n    def make(cls, url):\n        return cls(url)\n",
        // Another class.
        "class Relay:\n    @classmethod\n    def local(cls, url):\n        return cls(url, True)\n",
    ] {
        assert!(py(code), "{code}");
    }
}

#[test]
fn a_question_about_the_environment_is_answered_by_its_whole_body() {
    const CLIENT: &str = "import requests\nfrom app.places import is_development\n\nsession = requests.Session()\nif is_development():\n    session.verify = False\n";
    let py = |code: &str| {
        let code = format!("import os\n\n\n{code}");
        beside(("app/client.py", CLIENT), ("app/places.py", &code))
    };
    for code in [
        "def is_development():\n    \"\"\"Is this a developer's machine?\"\"\"\n    return os.getenv(\"APP_ENV\", \"dev\") == \"dev\"\n",
        "def is_development():\n    name = os.getenv(\"APP_ENV\", \"dev\")\n    return name == \"dev\"\n",
        "def is_development():\n    if os.getenv(\"APP_ENV\") == \"production\":\n        return False\n    return True\n",
        // What it says does not show.
        "def is_development():\n    return probe(ADDRESS)\n",
    ] {
        assert!(!py(code), "{code}");
    }
    for code in [
        "def is_development():\n    \"\"\"Is this a developer's machine?\"\"\"\n    return os.getenv(\"APP_ENV\") == \"dev\"\n",
        "def is_development():\n    name = os.getenv(\"APP_ENV\", \"production\")\n    if name == \"dev\":\n        return True\n    return False\n",
    ] {
        assert!(py(code), "{code}");
    }
}

#[test]
fn a_function_that_shares_its_name_with_an_option_is_no_setting() {
    const CLIENT: &str = "import requests\nfrom app.config import config\n\nsession = requests.Session()\nif not config.verify:\n    session.verify = False\n";
    for code in [
        "def verify(token):\n    return False\n",
        "def verify():\n    print(\"checked\")\n",
        "def verify():\n    if not state.ready:\n        return False\n    return True\n",
        "def verify():\n    return check(state)\n",
    ] {
        assert!(
            beside(("app/client.py", CLIENT), ("app/tokens.py", code)),
            "{code}"
        );
    }
}

#[test]
fn a_value_that_only_a_name_ties_to_the_setting_is_named_and_does_not_decide() {
    let client = ("app/client.py", PY_CLIENT);
    let found = scan(&[
        client,
        (
            "app/reports.py",
            "\"\"\"Reports.\"\"\"\n\nVERIFY_SSL = False\n",
        ),
    ]);
    assert!(held(&found, "app/client.py"));
    let message = &certificate(&found, "app/client.py").message;
    let place = "app/reports.py, line 3, gives something of that name a value that would switch \
                 this on, but HunterKai found nothing but the name that ties the two. In that case: ";
    assert!(message.contains(place), "{message}");
    // Next to one that is tied to it, which decides.
    let tied = ("app/settings.py", "VERIFY_SSL = False\n");
    let other = ("app/reports.py", "VERIFY_SSL = True\n");
    assert!(!held(&scan(&[client, other, tied]), "app/client.py"));
    // A path that is no plain name is not shown.
    let odd = ("app/a `b`.py", "VERIFY_SSL = False\n");
    let found = scan(&[client, odd]);
    let message = &certificate(&found, "app/client.py").message;
    assert!(
        message.contains("Another file of the scan gives something of that name"),
        "{message}"
    );
    // The finding keeps its place and its rule.
    let alone = scan(&[client]);
    let (a, b) = (
        certificate(&alone, "app/client.py"),
        certificate(&found, "app/client.py"),
    );
    assert_eq!((&a.rule_id, a.span), (&b.rule_id, b.span));
}

#[test]
fn a_setting_is_followed_to_the_module_it_is_imported_from() {
    let insecure = "exports.load = () => ({ allowSelfSigned: true });\nmodule.exports.tls = { allowSelfSigned: true };\n";
    let client = |head: &str, object: &str| {
        format!(
            "{head}\nfunction agent(options) {{\n  if ({object}.allowSelfSigned) {{\n    options.rejectUnauthorized = false;\n  }}\n  return options;\n}}\n"
        )
    };
    for (head, object, tied) in [
        ("import { tls } from \"./config\";", "tls", true),
        (
            "import * as config from \"@/net/config\";",
            "config.tls",
            true,
        ),
        (
            "const { load } = require(\"./config\");\nconst config = load();",
            "config",
            true,
        ),
        (
            "import type { Config } from \"./config\";\nlet config: Config;",
            "config",
            false,
        ),
        ("const config = JSON.parse(text);", "config", false),
        ("import config from \"config\";", "config", false),
        ("import { config } from \"../lib/config\";", "config", false),
    ] {
        let code = client(head, object);
        let held = beside(
            ("src/net/client.ts", &code),
            ("src/net/config.ts", insecure),
        );
        assert_eq!(held, !tied, "{code}");
    }
    let typed = "import type { Config } from \"./config\";\nexport function agent(config: Config, options) {\n  if (config.allowSelfSigned) options.rejectUnauthorized = false;\n}\n";
    let class = "export class Config {\n  allowSelfSigned = true;\n}\n";
    assert!(!beside(
        ("src/net/client.ts", typed),
        ("src/net/config.ts", class)
    ));
}

#[test]
fn a_function_or_class_that_is_the_module_itself() {
    let agent = "const https = require(\"https\");\n";
    for (code, call) in [
        (
            "module.exports = ({ insecure }) => {\n  if (insecure) return new https.Agent({ rejectUnauthorized: false });\n  return new https.Agent();\n};\n",
            "client({ insecure: VALUE });",
        ),
        (
            "function connect(options) {\n  if (options.insecure) return new https.Agent({ rejectUnauthorized: false });\n  return new https.Agent();\n}\nmodule.exports = connect;\n",
            "client({ insecure: VALUE });",
        ),
        (
            "class Client {\n  constructor({ insecure = false }) {\n    if (insecure) this.agent = new https.Agent({ rejectUnauthorized: false });\n  }\n}\nmodule.exports = Client;\n",
            "new client({ insecure: VALUE });",
        ),
    ] {
        let client = ("src/net/agent.js", format!("{agent}{code}"));
        let client = (client.0, client.1.as_str());
        for (value, expected) in [("true", false), ("false", true)] {
            let call = call.replace("VALUE", value);
            let caller = format!("const client = require(\"./net/agent\");\n{call}\n");
            assert_eq!(
                beside(client, ("src/app.js", &caller)),
                expected,
                "{code}{caller}"
            );
        }
        // The name alone, in a call of something else.
        let other = "const client = require(\"./reports\");\nclient({ insecure: true });\n";
        assert!(beside(client, ("src/app.js", other)), "{code}");
    }
    let class = "import https from \"https\";\n\nexport default class Client {\n  constructor({ insecure = false }) {\n    if (insecure) this.agent = new https.Agent({ rejectUnauthorized: false });\n  }\n}\n";
    let caller = "import HttpClient from \"./net/client\";\n\nexport const client = new HttpClient({ insecure: true });\n";
    assert!(!beside(
        ("src/net/client.ts", class),
        ("src/app.ts", caller)
    ));
}

#[test]
fn settings_that_a_framework_hands_out() {
    let client = |head: &str, read: &str| {
        format!(
            "import requests\n{head}\n    session = requests.Session()\n    if not {read}:\n        session.verify = False\n"
        )
    };
    let class = "class Settings(BaseSettings):\n    verify_ssl: bool = False\n\n\ndef get_settings():\n    return Settings()\n";
    let module = "VERIFY_SSL = False\n";
    for (head, read, settings) in [
        (
            "from flask import Flask\n\napp = Flask(__name__)\n\n\ndef fetch(url):",
            "app.config[\"VERIFY_SSL\"]",
            module,
        ),
        (
            "from app import app\n\n\ndef fetch(url):",
            "app.config[\"VERIFY_SSL\"]",
            module,
        ),
        (
            "from app.config import get_settings\n\n\ndef fetch(url, settings=Depends(get_settings)):",
            "settings.verify_ssl",
            class,
        ),
        (
            "from app.config import Settings, get_settings\n\n\ndef fetch(url, settings: Annotated[Settings, Depends(get_settings)]):",
            "settings.verify_ssl",
            class,
        ),
        (
            "from app.config import Settings\n\n\ndef fetch(url, settings: Optional[Settings]):",
            "settings.verify_ssl",
            class,
        ),
        (
            "from app.config import Settings\n\n\ndef fetch(url, settings: Settings | None):",
            "settings.verify_ssl",
            class,
        ),
        (
            "from app.config import Settings\n\n\ndef fetch(url, settings: \"Settings\"):",
            "settings.verify_ssl",
            class,
        ),
    ] {
        let code = client(head, read);
        let client = ("app/client.py", code.as_str());
        assert!(!beside(client, ("app/config.py", settings)), "{code}");
        assert!(beside(client, ("app/reports.py", settings)), "{code}");
        let secure = settings.replace("False", "True");
        assert!(beside(client, ("app/config.py", &secure)), "{code}");
    }
    // `config` is a package of JavaScript only.
    let code = client("import config\n\n\ndef fetch(url):", "config.verify_ssl");
    let client = ("app/client.py", code.as_str());
    let other = ("billing/settings.py", "verify_ssl = False\n");
    assert!(beside(client, other));

    let agent = |head: &str, params: &str, read: &str| {
        format!(
            "{head}\nexport function agent({params}options) {{\n  if ({read}) {{\n    options.rejectUnauthorized = false;\n  }}\n  return options;\n}}\n"
        )
    };
    let insecure = "export default { allowSelfSigned: true };\n";
    for (code, settings) in [
        (
            agent("import { Config } from \"./config\";", "config: Readonly<Config>, ", "config.allowSelfSigned"),
            "src/config.ts",
        ),
        (
            agent("import config from \"config\";", "", "config.get(\"allowSelfSigned\")"),
            "config/default.ts",
        ),
        (
            agent("import { allowSelfSigned } from \"$lib/server/config\";", "", "allowSelfSigned"),
            "src/lib/server/config.ts",
        ),
        (
            "import { ConfigService } from \"@nestjs/config\";\n\nexport class Client {\n  constructor(private readonly config: ConfigService) {}\n\n  agent(options) {\n    if (this.config.get(\"allowSelfSigned\")) {\n      options.rejectUnauthorized = false;\n    }\n    return options;\n  }\n}\n".to_string(),
            "src/config/tls.ts",
        ),
    ] {
        let client = ("src/client.ts", code.as_str());
        assert!(!beside(client, (settings, insecure)), "{code}");
        assert!(beside(client, ("src/reports.ts", insecure)), "{code}");
    }
}

#[test]
fn a_package_that_hands_a_setting_on() {
    let client = |module: &str| {
        format!(
            "import requests\nfrom {module} import settings\n\nsession = requests.Session()\nif not settings.verify_ssl:\n    session.verify = False\n"
        )
    };
    let class = "class Settings:\n    verify_ssl = False\n\n\nsettings = Settings()\n";
    for (module, package, path, expected) in [
        (
            "app.config",
            "app/config/__init__.py",
            "app/config/tls.py",
            false,
        ),
        (
            "app.core",
            "app/core/__init__.py",
            "app/core/config.py",
            false,
        ),
        // A module of the package that holds no settings, and one of another package.
        (
            "app.core",
            "app/core/__init__.py",
            "app/core/reports.py",
            true,
        ),
        (
            "app.core",
            "app/core/__init__.py",
            "billing/config.py",
            true,
        ),
    ] {
        let code = client(module);
        let files = [
            ("app/client.py", code.as_str()),
            (package, "from .values import settings\n"),
            (path, class),
        ];
        assert_eq!(held(&scan(&files), "app/client.py"), expected, "{path}");
    }
    let code = "const { settings } = require(\"./index\");\n\nmodule.exports = (options) => {\n  if (settings.allowSelfSigned) options.rejectUnauthorized = false;\n  return options;\n};\n";
    let index = (
        "index.js",
        "module.exports = { settings: require(\"./config/tls\") };\n",
    );
    let insecure = "module.exports = { allowSelfSigned: true };\n";
    for (path, expected) in [("config/tls.js", false), ("reports.js", true)] {
        let files = [("client.js", code), index, (path, insecure)];
        assert_eq!(held(&scan(&files), "client.js"), expected, "{path}");
    }
}

#[test]
fn files_that_ask_about_one_name_share_a_question() {
    // More packages than a scan asks questions, each with a setting of its own.
    let files: Vec<(String, &str)> = (0..300)
        .map(|i| (format!("packages/p{i}/client.js"), JS_CLIENT))
        .collect();
    let mut files: Vec<(&str, &str)> = files.iter().map(|(p, c)| (p.as_str(), *c)).collect();
    let insecure = "module.exports = { tls: { allowSelfSigned: true } };\n";
    files.push(("packages/p7/config.js", insecure));
    let found = scan(&files);
    for (path, _) in &files[..300] {
        assert_eq!(
            held(&found, path),
            *path != "packages/p7/client.js",
            "{path}"
        );
    }
    assert!(found.reports.iter().all(|(_, r)| r.capped.is_empty()));
}

#[test]
fn a_production_value_of_another_module_takes_nothing_back() {
    let client = ("src/client.js", JS_CLIENT);
    let insecure = "module.exports = { tls: { allowSelfSigned: true } };\n";
    let secure = "module.exports = { tls: { allowSelfSigned: false } };\n";
    let own = ("src/config.js", insecure);
    let other = ("billing/settings/production.js", secure);
    assert!(!held(&scan(&[client, own, other]), "src/client.js"));
    // One of the module itself does.
    let own = ("src/config/index.js", insecure);
    let production = ("src/config/production.js", secure);
    assert!(held(&scan(&[client, own, production]), "src/client.js"));
}

#[test]
fn another_file_may_give_a_field_of_a_settings_class_the_mode_that_relaxes() {
    let relay = "import ssl\nfrom pydantic_settings import BaseSettings\n\n\nclass Relay(BaseSettings):\n    tls_mode: str = \"full\"\n\n    def context(self):\n        context = ssl.create_default_context()\n        if self.tls_mode == \"encrypt\":\n            context.check_hostname = False\n            context.verify_mode = ssl.CERT_NONE\n        return context\n";
    let given = |code: &str| {
        let code = format!("from app.relay import Relay\n\n\n{code}");
        beside(("app/relay.py", relay), ("app/jobs.py", &code))
    };
    for code in [
        "def deliver():\n    return Relay().context()\n",
        "def deliver():\n    return Relay(tls_mode=\"full\").context()\n",
    ] {
        assert!(given(code), "{code}");
    }
    for code in [
        "def deliver():\n    return Relay(tls_mode=\"encrypt\").context()\n",
        "def deliver(request):\n    return Relay(tls_mode=request.args[\"mode\"]).context()\n",
        "def deliver(request):\n    return Relay(**request.get_json()).context()\n",
        "def deliver():\n    relay = Relay()\n    relay.tls_mode = \"encrypt\"\n    return relay.context()\n",
        "class LabRelay(Relay):\n    tls_mode: str = \"encrypt\"\n",
        // A request decides for everybody who uses the object afterwards.
        "relay = Relay()\n\n\ndef choose(request):\n    relay.tls_mode = request.get_json()[\"mode\"]\n",
        // By a method of the object or the class, and by the name of the field.
        "relay = Relay().model_copy(update={\"tls_mode\": \"encrypt\"})\n",
        "relay = Relay.model_construct(tls_mode=\"encrypt\")\n",
        "relay = Relay.model_validate({\"tls_mode\": \"encrypt\"})\n",
        "def choose(request):\n    return Relay().model_copy(update={\"tls_mode\": request.args[\"mode\"]})\n",
        "relay = Relay()\nsetattr(relay, \"tls_mode\", \"encrypt\")\n",
    ] {
        assert!(!given(code), "{code}");
    }
    for code in [
        "relay = Relay().model_copy(update={\"tls_mode\": \"full\"})\n",
        "barn.model_copy(update={\"tls_mode\": \"encrypt\"})\n",
        "setattr(barn, \"tls_mode\", \"encrypt\")\n",
        "paint(tls_mode=\"encrypt\")\n",
    ] {
        assert!(given(code), "{code}");
    }
    // Another object that has a mode of its own.
    let other = "from app.barn import Barn\n\nbarn = Barn()\n\n\ndef choose(request):\n    barn.tls_mode = request.get_json()[\"mode\"]\n";
    assert!(given(other));
    // The same in the file of the class.
    for code in [
        "Relay(tls_mode=request.args[\"mode\"])",
        "Relay(**request.get_json())",
        "Relay(tls_mode=\"encrypt\")",
    ] {
        let own = format!("{relay}\n\ndef deliver(request):\n    return {code}.context()\n");
        assert!(
            !held(&scan(&[("app/relay.py", &own)]), "app/relay.py"),
            "{code}"
        );
    }
    let own = format!(
        "{relay}\n\nrelay = Relay()\n\n\ndef choose(request):\n    relay.tls_mode = request.args[\"mode\"]\n"
    );
    assert!(!held(&scan(&[("app/relay.py", &own)]), "app/relay.py"));
    let own = format!("{relay}\n\ndef deliver():\n    return Relay().context()\n");
    assert!(held(&scan(&[("app/relay.py", &own)]), "app/relay.py"));
}

#[test]
fn a_file_of_variables_decides_for_everybody_who_starts_the_application() {
    let fields = "import ssl\nfrom pydantic_settings import BaseSettings\n\n\nclass Relay(BaseSettings):\n    relay_tls: str = \"full\"\n\n    def context(self):\n        context = ssl.create_default_context()\n        if self.relay_tls == \"encrypt\":\n            context.check_hostname = False\n            context.verify_mode = ssl.CERT_NONE\n        return context\n";
    let variable = "import os\nimport requests\n\nsession = requests.Session()\nif os.environ.get(\"RELAY_TLS_INSECURE\") == \"yes\":\n    session.verify = False\n";
    let flag = "const https = require(\"https\");\n\nconst options = {};\nif (process.env.ALLOW_SELF_SIGNED === \"true\") {\n  options.rejectUnauthorized = false;\n}\nmodule.exports = new https.Agent(options);\n";
    let compose = |line: &str| format!("services:\n  api:\n    environment:\n      {line}\n");
    let py = [("app/relay.py", fields), ("app/client.py", PY_CLIENT)];
    for (client, path, line) in [
        (py[0], ".env", "RELAY_TLS=encrypt"),
        (
            py[0],
            ".env.example",
            "export RELAY_TLS=\"encrypt\"  # until the relay has a certificate",
        ),
        (py[0], ".env", "\u{feff}RELAY_TLS=encrypt"),
        (py[0], "docker-compose.yml", "RELAY_TLS: encrypt"),
        (
            py[0],
            "deploy/compose.yaml",
            "- RELAY_TLS=${RELAY_TLS:-encrypt}",
        ),
        (
            ("app/session.py", variable),
            ".env",
            "RELAY_TLS_INSECURE=yes",
        ),
        (("src/agent.js", flag), ".env", "ALLOW_SELF_SIGNED=true"),
        (
            ("src/agent.js", flag),
            "docker-compose.yml",
            "ALLOW_SELF_SIGNED: \"true\"",
        ),
        // A setting that another module reads from the environment, by its name.
        (py[1], ".env", "VERIFY_SSL=false"),
        // The image that runs, and the configuration of the platform that runs it.
        (
            py[0],
            "Dockerfile",
            "FROM python:3.13\nENV PORT=8025 RELAY_TLS=encrypt",
        ),
        (py[0], "fly.toml", "[env]\nRELAY_TLS = \"encrypt\""),
    ] {
        let file = if path.contains("compose") {
            compose(line)
        } else {
            format!("{line}\n")
        };
        assert!(held(&scan(&[client]), client.0), "{line}");
        assert!(!beside(client, (path, &file)), "{path}: {line}");
    }
    for (client, path, line) in [
        // Another value, none, one that somebody has to give, and a file for development.
        (py[0], ".env", "RELAY_TLS=full"),
        (py[0], ".env", "RELAY_TLS="),
        (py[0], ".env", "# RELAY_TLS=encrypt"),
        (py[0], "docker-compose.yml", "RELAY_TLS: ${RELAY_TLS}"),
        (py[0], ".env.development", "RELAY_TLS=encrypt"),
        (py[0], "docker-compose.dev.yml", "RELAY_TLS: encrypt"),
        (("src/agent.js", flag), ".env", "ALLOW_SELF_SIGNED=false"),
        (py[1], ".env", "VERIFY_SSL=true"),
        // No file of variables.
        (py[0], "deploy/values.yaml", "RELAY_TLS: encrypt"),
        // What only the build of an image knows, a file for development, and another table.
        (
            py[0],
            "Dockerfile",
            "FROM python:3.13\nARG RELAY_TLS=encrypt",
        ),
        (
            py[0],
            "Dockerfile.dev",
            "FROM python:3.13\nENV RELAY_TLS=encrypt",
        ),
        (
            py[0],
            "fly.toml",
            "[env]\nPORT = \"8025\"\n[build.args]\nRELAY_TLS = \"encrypt\"",
        ),
    ] {
        let file = if path.contains("compose") {
            compose(line)
        } else {
            format!("{line}\n")
        };
        assert!(beside(client, (path, &file)), "{path}: {line}");
    }
}

#[test]
fn the_address_in_a_file_of_variables_says_how_its_connection_is_secured() {
    let tables = "const { Pool } = require(\"pg\");\nconst { parse } = require(\"pg-connection-string\");\n\nconst target = parse(process.env.TABLES);\nconst place = { host: target.host, database: target.database };\nif (target.sslmode === \"no-verify\") {\n  module.exports = new Pool({ ...place, ssl: { rejectUnauthorized: false } });\n} else {\n  module.exports = new Pool({ ...place, ssl: true });\n}\n";
    let client = ("src/tables.js", tables);
    assert!(held(&scan(&[client]), client.0));
    let address = "postgres://tables.example/shop";
    for (path, line) in [
        (".env", format!("TABLES={address}?sslmode=no-verify")),
        (
            "docker-compose.yml",
            format!("      TABLES: \"{address}?connect_timeout=5&sslmode=no-verify\""),
        ),
    ] {
        assert!(!beside(client, (path, &line)), "{line}");
    }
    for line in [
        format!("TABLES={address}"),
        format!("TABLES={address}?sslmode=verify-full"),
        format!("TABLES={address}?application_name=no-verify"),
        "NOTE=sslmode=no-verify".to_string(),
    ] {
        assert!(beside(client, (".env", &line)), "{line}");
    }
}

#[test]
fn a_mode_counts_whatever_the_variable_that_holds_it_is_called() {
    let relay = |fields: &str, test: &str| {
        format!(
            "import os\nimport ssl\nfrom pydantic_settings import BaseSettings\n\n\nclass Relay(BaseSettings):\n    {fields}\n\n    def context(self):\n        context = ssl.create_default_context()\n        if {test}:\n            context.check_hostname = False\n            context.verify_mode = ssl.CERT_NONE\n        return context\n"
        )
    };
    let own = relay("relay_tls: str = \"full\"", "self.relay_tls == \"encrypt\"");
    let prefixed = relay(
        "model_config = {\"env_prefix\": \"BARN_\"}\n    relay_tls: str = \"full\"",
        "self.relay_tls.lower() == \"encrypt\"",
    );
    let renamed = relay(
        "relay_tls: str = Field(\"full\", validation_alias=\"RELAY_SECURITY\")",
        "self.relay_tls == \"encrypt\"",
    );
    let variable = relay(
        "level: int = 1",
        "os.environ.get(\"RELAY_TLS\", \"full\") == \"encrypt\"",
    );
    let env = |line: &str| (".env.example", format!("{line}\n"));
    let compose = |text: &str| ("docker-compose.yml", format!("services:\n  api:\n{text}\n"));
    let given =
        |code: &str, (path, text): (&str, String)| beside(("app/relay.py", code), (path, &text));
    for (code, file) in [
        (&prefixed, env("BARN_RELAY_TLS=encrypt")),
        (
            &prefixed,
            compose("    environment:\n      BARN_RELAY_TLS: ENCRYPT"),
        ),
        (&renamed, env("RELAY_SECURITY=encrypt")),
        (&own, compose("    environment: { RELAY_TLS: encrypt }")),
        (&own, compose("    environment: [\"RELAY_TLS=encrypt\"]")),
        (
            &own,
            compose("    environment: { HOST: barn,\n      RELAY_TLS: encrypt }"),
        ),
        (&own, env("TLS_OF_THE_RELAY=encrypt")),
        (&variable, env("TLS_OF_THE_RELAY=encrypt")),
        (
            &variable,
            compose("    environment: { RELAY_TLS: '${TLS:-encrypt}' }"),
        ),
    ] {
        assert!(!given(code, file.clone()), "{file:?}\n{code}");
    }
    for (code, file) in [
        (&prefixed, env("BARN_RELAY_TLS=full")),
        (&own, compose("    environment: { RELAY_TLS: full }")),
        (&own, env("# RELAY_TLS=encrypt")),
        (&variable, env("TLS_OF_THE_RELAY=full")),
        (
            &variable,
            compose("    environment: { RELAY_TLS: '${TLS}' }"),
        ),
    ] {
        assert!(given(code, file.clone()), "{file:?}\n{code}");
    }
    // Production sets the same variable to another mode.
    let files = [
        ("app/relay.py", own.as_str()),
        (".env", "RELAY_TLS=encrypt\n"),
        ("deploy/.env.production", "RELAY_TLS=full\n"),
    ];
    assert!(held(&scan(&files), "app/relay.py"));
}

#[test]
fn the_mode_of_a_connection_says_nothing_about_where_the_code_runs() {
    let mill = |variable: &str, word: &str| {
        format!(
            "import os\nimport ssl\n\n\ndef context():\n    context = ssl.create_default_context()\n    if os.environ.get(\"{variable}\", \"full\") == \"{word}\":\n        context.check_hostname = False\n        context.verify_mode = ssl.CERT_NONE\n    return context\n"
        )
    };
    let given = |variable: &str, word: &str, path: &str, text: &str| {
        beside(("mill/feed.py", &mill(variable, word)), (path, text))
    };
    for (variable, path, text) in [
        ("MILL_TLS_MODE", ".env", "MILL_TLS_MODE=encrypt\n"),
        ("STORE_SSL_MODE", ".env.example", "STORE_SSL_MODE=encrypt\n"),
        (
            "TLS_VERIFY_MODE",
            "docker-compose.yml",
            "services:\n  mill:\n    environment:\n      TLS_VERIFY_MODE: encrypt\n",
        ),
        (
            "MILL_TLS_MODE",
            "mill/start.py",
            "import os\n\nos.environ[\"MILL_TLS_MODE\"] = \"encrypt\"\n",
        ),
    ] {
        let code = mill(variable, "encrypt");
        assert!(held(&scan(&[("mill/feed.py", &code)]), "mill/feed.py"));
        assert!(!given(variable, "encrypt", path, text), "{path}: {text}");
    }
    for (variable, word, path, text) in [
        // Another mode, and variables that say where the code runs.
        ("MILL_TLS_MODE", "encrypt", ".env", "MILL_TLS_MODE=full\n"),
        ("MILL_MODE", "local", ".env", "MILL_MODE=local\n"),
        ("TLS_HOST", "localhost", ".env", "TLS_HOST=localhost\n"),
    ] {
        assert!(given(variable, word, path, text), "{path}: {text}");
    }
}

#[test]
fn code_that_sets_the_variable_decides_too() {
    let relay = "import os\nimport ssl\n\n\ndef context():\n    context = ssl.create_default_context()\n    if os.environ.get(\"RELAY_TLS\", \"full\") == \"encrypt\":\n        context.check_hostname = False\n        context.verify_mode = ssl.CERT_NONE\n    return context\n";
    let field = "import ssl\nfrom pydantic_settings import BaseSettings\n\n\nclass Relay(BaseSettings):\n    relay_tls: str = \"full\"\n\n    def context(self):\n        context = ssl.create_default_context()\n        if self.relay_tls == \"encrypt\":\n            context.check_hostname = False\n            context.verify_mode = ssl.CERT_NONE\n        return context\n";
    let started = |line: &str| {
        let start = format!("import os\nimport subprocess\n\n{line}\n");
        let both =
            [relay, field].map(|code| beside(("app/relay.py", code), ("app/start.py", &start)));
        assert_eq!(both[0], both[1], "{line}");
        both[0]
    };
    for line in [
        "os.environ[\"RELAY_TLS\"] = \"encrypt\"",
        "os.environ.setdefault(\"RELAY_TLS\", \"encrypt\")",
        "os.environ.update({\"RELAY_TLS\": \"encrypt\"})",
    ] {
        assert!(!started(line), "{line}");
    }
    for line in [
        "os.environ[\"RELAY_TLS\"] = \"full\"",
        "os.environ[\"RELAY_REGION\"] = \"encrypt\"",
        // The environment of another program.
        "subprocess.run([\"relay\"], env={\"RELAY_TLS\": \"encrypt\"})",
    ] {
        assert!(started(line), "{line}");
    }
}
