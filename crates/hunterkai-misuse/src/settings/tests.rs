//! Which matches a setting switches on, over the shipped rules for certificate checks and their
//! configuration words. `OFF` in a snippet stands for the code that turns the check off.

use hunterkai_core::BlockingCause;

use crate::selftest::run_snippet;

const JS_OFF: &str = "options.rejectUnauthorized = false;";
const PY_OFF: &str = "session.verify = False";

/// How each finding of the certificate rules is held: `Some(setting)` at Plausible, with the
/// words that name the setting (`while ... is not set` for a check that is on in production),
/// or None for misuse present.
fn held(path: &str, code: &str) -> Vec<Option<String>> {
    let found = run_snippet(path, code).unwrap_or_else(|e| panic!("{e}\n{code}"));
    let words = |message: &str| {
        let between = |start: &str, end: &str| {
            let (_, rest) = message.split_once(start)?;
            Some(rest.split_once(end)?.0.to_string())
        };
        between("is off here only when ", " says so")
            .or_else(|| between("can be off here: that is up to ", ", whose value"))
            .or_else(|| between("is on here in production, and off ", ". In that case: "))
    };
    found
        .iter()
        .filter(|f| f.fix_note == "tls-verify-certificates")
        .map(|f| match f.blocking_cause {
            Some(BlockingCause::ConfiguredSetting) => {
                Some(words(&f.message).unwrap_or_else(|| panic!("{}\n{code}", f.message)))
            }
            Some(other) => panic!("{other:?}"),
            None => None,
        })
        .collect()
}

#[track_caller]
fn js(code: &str) -> Vec<Option<String>> {
    let code = code.replace("OFF", JS_OFF);
    let plain = held("src/client.js", &code);
    // The same code under the TypeScript grammars gives the same answer.
    assert_eq!(plain, held("src/client.ts", &code), "{code}");
    assert_eq!(plain, held("src/client.tsx", &code), "{code}");
    plain
}

/// Code that only TypeScript has.
#[track_caller]
fn ts(code: &str) -> Vec<Option<String>> {
    let code = code.replace("OFF", JS_OFF);
    held(
        "src/client.ts",
        &code.replace(
            "VALUE",
            "const agent = new https.Agent({ rejectUnauthorized: ",
        ),
    )
}

#[track_caller]
fn py(code: &str) -> Vec<Option<String>> {
    held(
        "app/client.py",
        &format!(
            "import requests\nimport os\n{}",
            code.replace("OFF", PY_OFF)
        ),
    )
}

/// Every snippet for which `check` does not hold, with what came out for it.
#[track_caller]
fn all<S: AsRef<str>>(
    run: fn(&str) -> Vec<Option<String>>,
    snippets: impl IntoIterator<Item = S>,
    check: impl Fn(usize, &[Option<String>]) -> bool,
) {
    let mut wrong = String::new();
    for (i, code) in snippets.into_iter().enumerate() {
        let code = code.as_ref();
        let got = run(code);
        if !check(i, &got) {
            wrong.push_str(&format!("{got:?}\n{code}\n"));
        }
    }
    assert!(wrong.is_empty(), "{wrong}");
}

/// Every snippet has one finding, and a setting switches it on.
#[track_caller]
fn switched(run: fn(&str) -> Vec<Option<String>>, snippets: &[(&str, &str)]) {
    let code = snippets.iter().map(|(code, _)| code);
    all(
        run,
        code,
        |i, got| matches!(got, [Some(words)] if words.contains(snippets[i].1)),
    );
}

/// Every snippet has one finding, and it stays misuse present.
#[track_caller]
fn present(run: fn(&str) -> Vec<Option<String>>, snippets: &[&str]) {
    all(run, snippets, |_, got| matches!(got, [None]));
}

/// No snippet has a finding.
#[track_caller]
fn silent(run: fn(&str) -> Vec<Option<String>>, snippets: &[&str]) {
    all(run, snippets, |_, got| got.is_empty());
}

#[test]
fn an_explicit_choice_switches_the_match() {
    switched(
        js,
        &[
            (
                "if (process.env.ALLOW_SELF_SIGNED) { OFF }\n",
                "the setting `ALLOW_SELF_SIGNED` (line 1)",
            ),
            (
                "if (config.tls.insecureSkipVerify === true) { OFF }\n",
                "`insecureSkipVerify`",
            ),
            (
                "if (config[\"buoy.trust-any-certificate\"]) { OFF }\n",
                "`buoy.trust-any-certificate`",
            ),
            (
                "if (channel.ignoreTlsErrors) { OFF }\n",
                "`ignoreTlsErrors`",
            ),
            ("if (channel.insecureTls) OFF\n", "`insecureTls`"),
            (
                "if (params.get(\"rejectUnauthorized\") === \"false\") { OFF }\n",
                "`rejectUnauthorized`",
            ),
            (
                "if (settings.rejectUnauthorized === false) { OFF }\n",
                "`rejectUnauthorized`",
            ),
            (
                "if (process.env.VERIFY_TLS === \"0\") { OFF }\n",
                "`VERIFY_TLS`",
            ),
            (
                "function connect(options, { insecure = false } = {}) {\n  if (insecure) { OFF }\n}\n",
                "the parameter `insecure` (line 2)",
            ),
            (
                "function connect(options, insecure) {\n  if (!insecure) return;\n  OFF\n}\n",
                "the parameter `insecure` (line 2)",
            ),
            (
                "const insecure = process.env.INSECURE_TLS === \"true\";\nif (insecure) { OFF }\n",
                "`INSECURE_TLS` (line 1)",
            ),
            (
                "const agent = config.insecure ? new https.Agent({ rejectUnauthorized: false }) : undefined;\n",
                "`insecure`",
            ),
            (
                "const options = { ...(config.insecure && { rejectUnauthorized: false }) };\n",
                "`insecure`",
            ),
            (
                "const tls = broker.secure ? (broker.insecure ? { rejectUnauthorized: false } : {}) : null;\n",
                "`insecure`",
            ),
            (
                "if (process.argv.includes(\"--insecure\")) { OFF }\n",
                "the setting `insecure`",
            ),
            (
                "if (retries > 3 && config.insecure) { OFF }\n",
                "`insecure`",
            ),
            (
                "if (\"INSECURE_TLS\" in process.env) { OFF }\n",
                "`INSECURE_TLS`",
            ),
            (
                "if (\"rejectUnauthorized\" in options && !options.rejectUnauthorized) { OFF }\n",
                "`rejectUnauthorized`",
            ),
            (
                "if (config.has(\"tls.insecure\") && config.get(\"tls.insecure\")) { OFF }\n",
                "`tls.insecure`",
            ),
        ],
    );
    switched(
        py,
        &[
            (
                "if os.environ.get(\"INSECURE_TLS\") == \"1\":\n    OFF\n",
                "the setting `INSECURE_TLS` (line 3)",
            ),
            (
                "if os.getenv(\"VERIFY_TLS\", \"true\").lower() == \"false\":\n    OFF\n",
                "`VERIFY_TLS`",
            ),
            (
                "if os.getenv(\"VERIFY_TLS\", \"true\").lower() not in (\"true\", \"1\", \"yes\"):\n    OFF\n",
                "`VERIFY_TLS`",
            ),
            (
                "if not bool(int(os.getenv(\"VERIFY_TLS\", \"1\"))):\n    OFF\n",
                "`VERIFY_TLS`",
            ),
            (
                "if settings.SKIP_TLS_VERIFICATION:\n    OFF\n",
                "`SKIP_TLS_VERIFICATION`",
            ),
            ("if not settings.VERIFY_SSL:\n    OFF\n", "`VERIFY_SSL`"),
            (
                "if not self.settings.get(\"check_certificate\", True):\n    OFF\n",
                "`check_certificate`",
            ),
            (
                "if not getattr(settings, \"VERIFY_SSL\", True):\n    OFF\n",
                "`VERIFY_SSL`",
            ),
            ("if peer.tls_verify < 1:\n    OFF\n", "`tls_verify`"),
            (
                "if \"INSECURE_TLS\" in os.environ:\n    OFF\n",
                "`INSECURE_TLS`",
            ),
            (
                "if hasattr(settings, \"INSECURE_TLS\") and settings.INSECURE_TLS:\n    OFF\n",
                "`INSECURE_TLS`",
            ),
            (
                "def connect(session, verify=True):\n    if not verify:\n        OFF\n",
                "the parameter `verify` (line 4)",
            ),
            (
                "def connect(session, verify=None):\n    if verify is False:\n        OFF\n",
                "the parameter `verify`",
            ),
            (
                "def connect(session, insecure=False):\n    if not insecure:\n        return session\n    OFF\n    return session\n",
                "the parameter `insecure`",
            ),
            (
                "if settings.VERIFY_SSL:\n    pass\nelif region:\n    pass\nelse:\n    OFF\n",
                "`VERIFY_SSL`",
            ),
            (
                "context = None if verify_certificates else setattr(session, \"x\", requests.get(url, verify=False))\n",
                "`verify_certificates`",
            ),
            // The setting has to be set somewhere; what it chooses between decides.
            (
                "verify = False if settings.INSECURE_TLS else True\nif not verify:\n    OFF\n",
                "`INSECURE_TLS`",
            ),
            (
                "if settings.INSECURE_TLS:\n    level = 0\nelse:\n    level = 1\nif level < 1:\n    OFF\n",
                "`INSECURE_TLS`",
            ),
        ],
    );
}

#[test]
fn an_insecure_default_is_misuse_present() {
    present(
        js,
        &[
            // Off unless somebody turns it on.
            "if (!process.env.VERIFY_TLS) { OFF }\n",
            "if (process.env.VERIFY_TLS !== \"1\") { OFF }\n",
            "if (!options.rejectUnauthorized) { OFF }\n",
            "if (options.rejectUnauthorized !== true) { OFF }\n",
            "if (options.insecure !== false) { OFF }\n",
            "if (options.insecure ?? true) { OFF }\n",
            "if (process.env.INSECURE_TLS || \"yes\") { OFF }\n",
            "function connect(options, insecure = true) {\n  if (insecure) { OFF }\n}\n",
            "const tls = config.verifyTls ? undefined : { rejectUnauthorized: false };\n",
            "const agent = config.verifyTls || new https.Agent({ rejectUnauthorized: false });\n",
            "function connect(options, config) {\n  if (config.verifyTls) return options;\n  OFF\n  return options;\n}\n",
            // A text that spells false is true.
            "if (Boolean(process.env.INSECURE_TLS ?? \"false\")) { OFF }\n",
            "if (typeof config.insecure === \"undefined\") { OFF }\n",
        ],
    );
    present(
        py,
        &[
            "if not os.environ.get(\"VERIFY_TLS\"):\n    OFF\n",
            "if os.getenv(\"VERIFY_TLS\", \"0\") != \"1\":\n    OFF\n",
            "if os.getenv(\"INSECURE_TLS\", \"false\"):\n    OFF\n",
            "def connect(session, verify=False):\n    if not verify:\n        OFF\n",
            "def connect(session, verify=None):\n    if not verify:\n        OFF\n",
            "if not options.get(\"verify_ssl\"):\n    OFF\n",
            "if settings.VERIFY_SSL or True:\n    OFF\n",
            // Whichever is chosen, the branch is taken.
            "mode = \"lab\" if settings.INSECURE_TLS else \"live\"\nif mode:\n    OFF\n",
            "verify = False if settings.INSECURE_TLS else None\nif not verify:\n    OFF\n",
        ],
    );
}

#[test]
fn a_constant_that_switches_it_on_is_misuse_present() {
    present(
        js,
        &[
            "const INSECURE = true;\nif (INSECURE) { OFF }\n",
            "if (config.insecure || true) { OFF }\n",
            "const config = { insecure: true };\nif (config.insecure) { OFF }\n",
            "const config = { ...defaults, insecure: true };\nif (config.insecure) { OFF }\n",
            "config.insecure = true;\nif (config.insecure) { OFF }\n",
            "process.env.INSECURE_TLS = \"1\";\nif (process.env.INSECURE_TLS) { OFF }\n",
            "app.set(\"insecure\", true);\nif (app.get(\"insecure\")) { OFF }\n",
            "function connect(options, { insecure = false } = {}) {\n  if (insecure) { OFF }\n}\nconnect(options, { insecure: true });\n",
            "function connect(options, insecure = false) {\n  if (insecure) { OFF }\n}\nconnect(options, true);\n",
            "const connect = (options, insecure) => {\n  if (insecure) { OFF }\n};\nconnect(options, !0);\n",
            // Tried again without the check.
            "async function load(url, skipTlsCheck = false) {\n  if (skipTlsCheck) { OFF }\n  try {\n    return await get(url, options);\n  } catch {\n    return load(url, true);\n  }\n}\n",
            "let insecure = false;\ntry { probe(); } catch { insecure = true; }\nif (insecure) { OFF }\n",
            // Passed to a method, a constructor, a parent class.
            "class Client {\n  connect(options, insecure = false) {\n    if (insecure) { OFF }\n  }\n}\nnew Client().connect(options, true);\n",
            "class Client {\n  constructor(options, insecure = false) {\n    if (insecure) { OFF }\n  }\n}\nclass Lab extends Client {\n  constructor(options) { super(options, true); }\n}\n",
            "const options = { insecure: 0 };\nif (\"insecure\" in options) { OFF }\n",
            // A default worked out from a reader is written as plainly as a literal.
            "const tls = { insecure: process.env.INSECURE_TLS !== \"0\" };\nif (settings.insecure) { OFF }\n",
            "const Flags = { insecure: true };\nif (Flags.insecure) { OFF }\n",
        ],
    );
    present(
        py,
        &[
            "INSECURE = True\nif INSECURE:\n    OFF\n",
            "os.environ.setdefault(\"INSECURE_TLS\", \"1\")\nif os.environ.get(\"INSECURE_TLS\"):\n    OFF\n",
            "os.environ[\"INSECURE_TLS\"] = \"1\"\nif os.environ.get(\"INSECURE_TLS\"):\n    OFF\n",
            "class Settings:\n    verify_ssl = False\n\nif not settings.verify_ssl:\n    OFF\n",
            "def connect(session, verify=True):\n    if not verify:\n        OFF\n\nconnect(session, verify=False)\n",
            "def connect(session, verify=True):\n    if not verify:\n        OFF\n\nconnect(session, False)\n",
            "class Client:\n    def __init__(self, session, verify=True):\n        if not verify:\n            OFF\n\nclient = Client(session, False)\n",
            "setattr(settings, \"VERIFY_SSL\", False)\nif not settings.VERIFY_SSL:\n    OFF\n",
            "class Settings:\n    verify_ssl = os.getenv(\"VERIFY_SSL\", \"0\") == \"1\"\n\nif not settings.verify_ssl:\n    OFF\n",
            "class Client:\n    def open(self, session, verify=True):\n        if not verify:\n            OFF\n\nClient().open(session, False)\n",
            "class Client:\n    def __init__(self):\n        self._insecure = True\n\n    @property\n    def insecure(self):\n        return self._insecure\n\n    def open(self, session):\n        if self.insecure:\n            OFF\n",
        ],
    );
}

#[test]
fn what_a_caller_passes_counts_when_the_call_runs_by_default() {
    switched(
        js,
        &[
            (
                "function connect(options, insecure = false) {\n  if (insecure) { OFF }\n}\nif (process.env.LAB === \"1\") {\n  connect(options, true);\n}\n",
                "the parameter `insecure` (line 2)",
            ),
            (
                "function connect({ insecure = false }) {\n  if (insecure) { OFF }\n}\nif (argv.lab) {\n  connect({ insecure: true });\n}\n",
                "`insecure`",
            ),
            (
                "const tls = argv.lab ? { insecure: true } : {};\nif (tls.insecure) { OFF }\n",
                "`insecure`",
            ),
            // A setting passed on is still a setting, and `undefined` leaves the default.
            (
                "function connect(options, insecure = false) {\n  if (insecure) { OFF }\n}\nconnect(options, config.insecure);\n",
                "`insecure`",
            ),
            (
                "function connect(options, verify = true) {\n  if (verify !== true) { OFF }\n}\nconnect(options, config.verify);\n",
                "`verify`",
            ),
        ],
    );
    present(
        js,
        &[
            // Passed on with a default that is insecure.
            "function connect(options, insecure = false) {\n  if (insecure) { OFF }\n}\nconnect(options, process.env.VERIFY_TLS !== \"1\");\n",
            "settings.insecure = process.env.VERIFY_TLS !== \"1\";\nif (settings.insecure) { OFF }\n",
            // Passed in production.
            "function connect(options, insecure = false) {\n  if (insecure) { OFF }\n}\nif (process.env.NODE_ENV === \"production\") {\n  connect(options, true);\n}\n",
            // Passed on a condition that no setting decides.
            "function connect(options, insecure = false) {\n  if (insecure) { OFF }\n}\nif (hostname.endsWith(\".lab\")) {\n  connect(options, true);\n}\n",
        ],
    );
    switched(
        py,
        &[(
            "def connect(session, verify=True):\n    if not verify:\n        OFF\n\nif os.environ.get(\"LAB\") == \"1\":\n    connect(session, verify=False)\n",
            "the parameter `verify`",
        )],
    );
    present(
        py,
        &[
            "def connect(session, verify=True):\n    if not verify:\n        OFF\n\nconnect(session, os.environ.get(\"VERIFY_TLS\") == \"1\")\n",
            // A variable nobody set is None, and None turns the check off.
            "def connect(session, verify=True):\n    if not verify:\n        OFF\n\nconnect(session, verify=os.environ.get(\"VERIFY_TLS\"))\n",
            "class Settings:\n    verify_ssl = os.getenv(\"VERIFY_SSL\")\n\nif not settings.verify_ssl:\n    OFF\n",
        ],
    );
}

#[test]
fn an_else_branch_that_is_insecure_too_leaves_both_present() {
    for code in [
        "if (config.insecure) { OFF } else { OFF }\n",
        "const tls = config.insecure ? { rejectUnauthorized: false } : { rejectUnauthorized: false, ca };\n",
        "function tls(config) {\n  if (config.insecure) { return { rejectUnauthorized: false }; }\n  return { rejectUnauthorized: false, servername: config.host };\n}\n",
    ] {
        assert_eq!(js(code), [None, None], "{code}");
    }
    // The other branch is off through another rule of the same problem.
    let code = "import ssl\nif settings.INSECURE:\n    OFF\nelse:\n    context = ssl._create_unverified_context()\n";
    assert_eq!(py(code), [None, None]);
    // Each insecure branch behind its own explicit setting.
    let code = "if (config.insecure) { OFF } else if (config.skipTlsCheck) { OFF }\n";
    let got = js(code);
    assert!(got.iter().all(Option::is_some) && got.len() == 2, "{got:?}");
}

#[test]
fn a_setting_that_does_not_speak_of_the_check_needs_a_secure_branch() {
    present(
        js,
        &[
            // Decides whether there is a connection to protect.
            "const ssl = process.env.DATABASE_SSL ? { rejectUnauthorized: false } : false;\n",
            "if (config.useTls) { OFF }\n",
            "const tls = process.env.QUEUE_URL.startsWith(\"amqps:\") ? { rejectUnauthorized: false } : undefined;\n",
            "if (config.selfHosted) { OFF }\n",
            "if (process.env.DATABASE_URL) { OFF }\n",
            // Named like a choice, but made from something that is no setting.
            "const skipTlsCheck = host.isPrivate;\nif (skipTlsCheck) { OFF }\n",
            "const insecure = url.startsWith(\"http://\");\nif (insecure) { OFF }\n",
            // What a check came to is no choice.
            "if (state.tlsError) { OFF }\n",
            "if (certificateExpired) { OFF }\n",
        ],
    );
    switched(
        js,
        &[
            (
                "const tls = config.selfHosted ? { rejectUnauthorized: false } : { rejectUnauthorized: true };\n",
                "`selfHosted`",
            ),
            (
                "if (config.selfHosted) { OFF } else { options.rejectUnauthorized = true; }\n",
                "`selfHosted`",
            ),
            (
                "const agent = options.internal ? new https.Agent({ rejectUnauthorized: false }) : new https.Agent();\n",
                "`internal`",
            ),
        ],
    );
    switched(
        py,
        &[
            (
                "def fetch(url, internal=False):\n    if internal:\n        return requests.get(url, verify=False)\n    return requests.get(url)\n",
                "the parameter `internal` (line 4)",
            ),
            (
                "import ssl\ndef open_contexts(checked=True):\n    return ssl.create_default_context() if checked else ssl._create_unverified_context()\n",
                "the parameter `checked` (line 5)",
            ),
        ],
    );
    present(
        py,
        &[
            "def fetch(url, internal=False):\n    if internal:\n        return requests.get(url, verify=False)\n    return None\n",
            "def fetch(url, internal=True):\n    if internal:\n        return requests.get(url, verify=False)\n    return requests.get(url)\n",
        ],
    );
}

#[test]
fn development_values_switch_and_production_values_do_not() {
    switched(
        js,
        &[
            (
                "if (process.env.NODE_ENV === \"development\") { OFF }\n",
                "`NODE_ENV`",
            ),
            (
                "if (process.env.NODE_ENV === \"test\" || config.insecure) { OFF }\n",
                "`insecure`",
            ),
            (
                "if (host === \"localhost\" || host === \"127.0.0.1\") { OFF }\n",
                "`host`",
            ),
            (
                "if ([\"localhost\", \"127.0.0.1\"].includes(url.hostname)) { OFF }\n",
                "`hostname`",
            ),
            ("if (config.isDevelopment) { OFF }\n", "`isDevelopment`"),
            (
                "const isDev = () => process.env.APP_ENV === \"dev\";\nif (isDev()) { OFF }\n",
                "`APP_ENV`",
            ),
            (
                "if (app.get(\"env\") === \"development\") { OFF }\n",
                "`env`",
            ),
        ],
    );
    switched(
        py,
        &[
            (
                "FERRY_DOMAIN = env(\"FERRY_DOMAIN\")\nif FERRY_DOMAIN == \"localhost\":\n    OFF\n",
                "`FERRY_DOMAIN` (line 4)",
            ),
            ("if settings.DEBUG:\n    OFF\n", "`DEBUG`"),
            (
                "if os.getenv(\"APP_ENV\", \"production\").lower() in (\"dev\", \"local\"):\n    OFF\n",
                "`APP_ENV`",
            ),
            (
                "LOCAL_HOSTS = (\"localhost\", \"127.0.0.1\")\nif host in LOCAL_HOSTS:\n    OFF\n",
                "`host`",
            ),
        ],
    );
    present(
        js,
        &[
            // Off in production, or when nobody set the variable.
            "if (process.env.NODE_ENV === \"production\") { OFF }\n",
            "if (process.env.NODE_ENV !== \"production\") { OFF }\n",
            "if (process.env.NODE_ENV !== \"development\") { OFF }\n",
            "const tls = config.production && !config.plainText ? { rejectUnauthorized: false } : null;\n",
            "if (!config.isProduction) { OFF }\n",
            "if (process.env.NODE_ENV === \"production\") { start(); } else { OFF }\n",
            "if (action === \"test\") { OFF }\n",
            "if (host.startsWith(\"localhost\")) { OFF }\n",
            // Development unless somebody says otherwise.
            "if ((process.env.NODE_ENV || \"development\") === \"development\") { OFF }\n",
            "const env = process.env.NODE_ENV ?? \"development\";\nif (env === \"development\") { OFF }\n",
            "const app = { env: process.env.NODE_ENV || \"development\" };\nif (app.env === \"development\") { OFF }\n",
            "class App {\n  constructor() { this.env = process.env.NODE_ENV || \"development\"; }\n  start(options) {\n    if (this.env === \"development\") { OFF }\n  }\n}\n",
            "if (!process.env.NODE_ENV || process.env.NODE_ENV === \"development\") { OFF }\n",
            "const isDev = process.env.NODE_ENV !== \"production\";\nif (isDev) { OFF }\n",
            "if (options.mode === TlsMode.Insecure) { OFF }\n",
        ],
    );
    present(
        py,
        &[
            "ENV = os.getenv(\"APP_ENV\", \"development\")\nif ENV == \"development\":\n    OFF\n",
            "DEBUG = True\nif DEBUG:\n    OFF\n",
            "verify = settings.DEBUG\nif not verify:\n    OFF\n",
            "def connect(session, env=\"development\"):\n    if env == \"development\":\n        OFF\n",
            "if not settings.DEBUG:\n    OFF\n",
            "if __debug__:\n    OFF\n",
            "if \"localhost\" in url:\n    OFF\n",
        ],
    );
}

#[test]
fn an_address_that_begins_as_a_local_one_switches() {
    switched(
        py,
        &[
            (
                "if settings.PRINTER_URL.startswith(\"https://localhost\"):\n    OFF\n",
                "the setting `PRINTER_URL` (line 3)",
            ),
            (
                "if settings.PRINTER_URL.lower().startswith((\"wss://host.containers.internal/\", \"https://[::1]:\")):\n    OFF\n",
                "`PRINTER_URL`",
            ),
            (
                "LOCAL = (\"https://localhost\", \"https://127.0.0.1\")\nif os.environ[\"PRINTER_URL\"].startswith(LOCAL):\n    OFF\n",
                "`PRINTER_URL`",
            ),
            (
                "if not settings.PRINTER_HOST.startswith(\"localhost\"):\n    pass\nelse:\n    OFF\n",
                "`PRINTER_HOST`",
            ),
        ],
    );
    switched(
        js,
        &[
            (
                "if (process.env.API_URL?.startsWith(\"https://localhost:\")) { OFF }\n",
                "`API_URL`",
            ),
            (
                "const api = config.ledgerUrl;\nif (api.startsWith(\"https://127.0.0.1\")) { OFF }\n",
                "`api`",
            ),
        ],
    );
    present(
        py,
        &[
            // Other computers: another host in the list, one whose name only begins so, a part
            // of a name.
            "if settings.PRINTER_URL.startswith((\"https://localhost\", \"https://printer.example.org\")):\n    OFF\n",
            "if settings.PRINTER_URL.startswith(\"https://localhost.example.org\"):\n    OFF\n",
            "if settings.PRINTER_URL.startswith(\"https://localhost@example.org\"):\n    OFF\n",
            "if settings.PRINTER_URL.startswith(\"https://\"):\n    OFF\n",
            "if settings.PRINTER_URL.startswith(\"https://localhost\") or settings.PRINTER_URL.startswith(\"https://printer\"):\n    OFF\n",
            "if not settings.PRINTER_URL.startswith(\"https://localhost\"):\n    OFF\n",
            // A list and a start that do not show, and another part of the address.
            "if settings.PRINTER_URL.startswith((\"https://localhost\", settings.OTHER)):\n    OFF\n",
            "if settings.PRINTER_URL.startswith(\"localhost\", 8):\n    OFF\n",
            // An address that the caller or a request gives.
            "def connect(session, url):\n    if url.startswith(\"https://localhost\"):\n        OFF\n",
            "if request.args[\"url\"].startswith(\"https://localhost\"):\n    OFF\n",
            // Local unless somebody says otherwise.
            "if os.getenv(\"PRINTER_URL\", \"https://localhost:631\").startswith(\"https://localhost\"):\n    OFF\n",
            "settings = Settings(PRINTER_URL=\"https://localhost:631\")\nif settings.PRINTER_URL.startswith(\"https://localhost\"):\n    OFF\n",
        ],
    );
    present(
        js,
        &[
            "if (request.query.url.startsWith(\"https://localhost\")) { OFF }\n",
            "const api = process.env.API_URL ?? \"https://localhost:8443\";\nif (api.startsWith(\"https://localhost\")) { OFF }\n",
            "if (process.env.API_URL.startsWith(\"https://localhost\") || process.env.API_URL.startsWith(\"https://api.\")) { OFF }\n",
        ],
    );
    // Both branches turn it off.
    all(
        py,
        ["if settings.PRINTER_URL.startswith(\"https://localhost\"):\n    OFF\nelse:\n    OFF\n"],
        |_, got| matches!(got, [None, None]),
    );
}

#[test]
fn a_connection_mode_that_gives_the_check_up_switches() {
    switched(
        js,
        &[
            (
                "const target = parse(address);\nif (target.sslmode === \"no-verify\" && target.host) { OFF }\n",
                "the setting `sslmode` (line 2)",
            ),
            (
                "const target = new URL(address).searchParams;\nif (target.get(\"sslmode\") === \"no-verify\") { OFF }\n",
                "`sslmode`",
            ),
            (
                "const { sslmode } = parse(address);\nif (sslmode === \"no-verify\") { OFF }\n",
                "`sslmode`",
            ),
            (
                "function connect(options) {\n  if (options.sslMode === \"insecure\") { OFF }\n}\n",
                "`sslMode`",
            ),
            (
                "const target = { ...parse(address), sslmode: \"require\" };\nif (target.sslmode === \"no-verify\") { OFF }\n",
                "`sslmode`",
            ),
            // One of two environment variables, and imported options of the parser.
            (
                "import process from \"node:process\";\nimport { parse, strict } from \"./address\";\nconst target = parse(process.env.DATABASE_URL || process.env.PG_URL, strict);\nif (target.sslmode === \"no-verify\") { OFF }\n",
                "`sslmode`",
            ),
        ],
    );
    switched(
        py,
        &[
            (
                "target = parse_dsn(address)\nif target[\"sslmode\"] == \"no-verify\":\n    OFF\n",
                "`sslmode`",
            ),
            (
                "target = parse_dsn(os.environ.get(\"DATABASE_URL\") or os.getenv(\"PG_URL\"))\nif target[\"sslmode\"] == \"no-verify\":\n    OFF\n",
                "`sslmode`",
            ),
        ],
    );
    present(
        py,
        &[
            "from app.defaults import ADDRESS\ntarget = parse_dsn(os.environ.get(\"DATABASE_URL\", ADDRESS))\nif target[\"sslmode\"] == \"no-verify\":\n    OFF\n",
            "from app import defaults\naddress = os.getenv(\"DATABASE_URL\") or defaults.ADDRESS\nif parse_dsn(address)[\"sslmode\"] == \"no-verify\":\n    OFF\n",
        ],
    );
    present(
        js,
        &[
            // Off for every other mode.
            "const target = parse(address);\nif (target.sslmode !== \"no-verify\") { OFF }\n",
            // A word that asks for a protected connection, or for none, and a mode of something
            // else.
            "const target = parse(address);\nif (target.sslmode === \"require\") { OFF }\n",
            "const target = parse(address);\nif (target.sslmode === \"disable\") { OFF }\n",
            "const target = parse(address);\nif (target.mode === \"no-verify\") { OFF }\n",
            // The file asks for it itself.
            "const target = parse(process.env.DATABASE ?? \"postgres://db.example/shop?sslmode=no-verify\");\nif (target.sslmode === \"no-verify\") { OFF }\n",
            "const target = { sslmode: \"no-verify\" };\nif (target.sslmode === \"no-verify\") { OFF }\n",
            "const mode = parse(address).sslmode ?? \"no-verify\";\nif (mode === \"no-verify\" || parse(address).sslmode === \"no-verify\") { OFF }\n",
            "function connect(options) {\n  if (options.sslmode === \"no-verify\") { OFF }\n}\nconnect({ sslmode: \"no-verify\" });\n",
            "const TARGET = \"postgres://db.example/shop?sslmode=no-verify\";\nif (parse(TARGET).sslMode === \"no-verify\") { OFF }\n",
            "openAll([[\"db.example\", \"no-verify\"]]);\nconst target = parse(address);\nif (target.sslmode === \"no-verify\") { OFF }\n",
            // Another file may ask for it: its address, or its options, stand in when nobody
            // sets anything.
            "import { ADDRESS } from \"./defaults\";\nconst target = parse(process.env.DATABASE_URL ?? ADDRESS);\nif (target.sslmode === \"no-verify\") { OFF }\n",
            "const defaults = require(\"./defaults\");\nconst address = process.env.DATABASE_URL ? process.env.DATABASE_URL : defaults.address;\nif (parse(address).sslmode === \"no-verify\") { OFF }\n",
            "const { ADDRESS } = require(\"./defaults\");\nlet address = process.env.DATABASE_URL;\nif (!address) address = ADDRESS;\nconst { sslmode } = parse(address);\nif (sslmode === \"no-verify\") { OFF }\n",
            "import { ADDRESS } from \"./defaults\";\nfunction connect(address = ADDRESS) {\n  const target = new URL(address).searchParams;\n  if (target.get(\"sslmode\") === \"no-verify\") { OFF }\n}\n",
            "import { TARGET } from \"./defaults\";\nconst target = { ...TARGET, ...parse(address) };\nif (target.sslmode === \"no-verify\") { OFF }\n",
            // It is one of the modes that the code tries.
            "for (const sslmode of modes) {\n  if (sslmode === \"no-verify\") { OFF }\n}\n",
            "const tries = [{ sslmode: \"require\" }, { sslmode: \"no-verify\" }];\nfor (const target of tries) {\n  if (target.sslmode === \"no-verify\") { OFF }\n}\n",
            "let sslmode = parse(address).sslmode;\ntry { open(sslmode); } catch { sslmode = \"no-verify\"; }\nif (sslmode === \"no-verify\") { OFF }\n",
            // A caller or a request does.
            "function connect(address, sslmode) {\n  if (sslmode === \"no-verify\") { OFF }\n}\n",
            "if (request.query.sslmode === \"no-verify\") { OFF }\n",
            "app.post(\"/sources\", (req, res) => {\n  if (req.body.sslmode === \"no-verify\") { OFF }\n});\n",
        ],
    );
}

#[test]
fn a_condition_that_holds_whatever_the_setting_says_is_misuse_present() {
    present(
        py,
        &[
            "if settings.TLS_VERIFY != \"strict\" or settings.TLS_VERIFY != \"full\":\n    OFF\n",
            "if os.environ[\"TLS_VERIFY\"] != \"strict\" or os.environ[\"TLS_VERIFY\"] != \"full\":\n    OFF\n",
            "if not (settings.TLS_VERIFY == \"strict\" and settings.TLS_VERIFY == \"full\"):\n    OFF\n",
            "if settings.INSECURE_TLS or not settings.INSECURE_TLS:\n    OFF\n",
            "insecure = settings.INSECURE_TLS\nif insecure or not insecure:\n    OFF\n",
            "if settings.TLS_VERIFY < 5 or settings.TLS_VERIFY > 2:\n    OFF\n",
            "if settings.TLS_VERIFY.lower() != \"STRICT\":\n    OFF\n",
            // Another setting next to it changes nothing.
            "if settings.DEBUG or settings.TLS_VERIFY != \"strict\" or settings.TLS_VERIFY != \"full\":\n    OFF\n",
            "def connect(session, verify):\n    if verify != \"strict\" or verify != \"full\":\n        OFF\n",
            "requests.get(url, verify=settings.TLS_VERIFY == \"strict\" and settings.TLS_VERIFY == \"full\")\n",
        ],
    );
    present(
        js,
        &[
            "if (config.verifyTls !== \"strict\" || config.verifyTls !== \"full\") { OFF }\n",
            "function connect(options, insecure) {\n  if (insecure || !insecure) { OFF }\n}\n",
        ],
    );
    // One value keeps the check on: a literal of the condition, a number next to one, a plain
    // value, or the setting left alone.
    switched(
        py,
        &[
            (
                "if settings.TLS_VERIFY != \"strict\" and settings.TLS_VERIFY != \"full\":\n    OFF\n",
                "`TLS_VERIFY`",
            ),
            (
                "if settings.TLS_VERIFY.lower() not in (\"strict\", \"full\"):\n    OFF\n",
                "`TLS_VERIFY`",
            ),
            ("if settings.TLS_VERIFY <= 5:\n    OFF\n", "`TLS_VERIFY`"),
            ("if settings.TLS_VERIFY >= 5:\n    OFF\n", "`TLS_VERIFY`"),
            (
                "if int(os.environ[\"TLS_VERIFY\"]) != 3:\n    OFF\n",
                "`TLS_VERIFY`",
            ),
            (
                "if settings.INSECURE_TLS or not settings.VERIFY_TLS:\n    OFF\n",
                "`INSECURE_TLS`",
            ),
            (
                "if settings.VERIFY_TLS is False or settings.VERIFY_TLS is None:\n    OFF\n",
                "`VERIFY_TLS`",
            ),
            (
                "if \"insecure_tls\" in settings:\n    OFF\n",
                "`insecure_tls`",
            ),
            (
                "if (settings.INSECURE_TLS or not settings.INSECURE_TLS) and settings.SKIP_TLS_VERIFY:\n    OFF\n",
                "`SKIP_TLS_VERIFY`",
            ),
        ],
    );
}

#[test]
fn request_data_is_no_setting() {
    present(
        js,
        &[
            "app.post(\"/fetch\", (req, res) => {\n  if (req.body.insecure) { OFF }\n});\n",
            "app.post(\"/fetch\", (req, res) => {\n  const { insecure } = req.query;\n  if (insecure === \"1\") { OFF }\n});\n",
            "export function GET(request) {\n  const { searchParams } = new URL(request.url);\n  if (searchParams.get(\"insecure\")) { OFF }\n}\n",
            "export default function Page({ searchParams }) {\n  if (searchParams.get(\"insecure\")) { OFF }\n}\n",
        ],
    );
    present(
        py,
        &[
            "@app.get(\"/fetch\")\ndef fetch(url, insecure=False):\n    if insecure:\n        OFF\n",
            "def fetch(request):\n    data = request.get_json()\n    if data[\"insecure\"]:\n        OFF\n",
        ],
    );
    // A connection URL from the configuration is no request.
    switched(
        js,
        &[(
            "function brokerOptions(brokerUrl) {\n  const flags = new URL(brokerUrl).searchParams;\n  if (flags.get(\"tls_insecure\") !== \"yes\") return {};\n  return { rejectUnauthorized: false };\n}\n",
            "`tls_insecure`",
        )],
    );
}

#[test]
fn a_variable_holds_what_its_assignments_leave() {
    switched(
        js,
        &[
            (
                "let insecure = false;\nif (process.env.INSECURE_TLS) insecure = true;\nif (insecure) { OFF }\n",
                "`INSECURE_TLS`",
            ),
            (
                "let insecure = false;\nif (argv.k) { insecure = true; }\nif (insecure) { OFF }\n",
                "`k`",
            ),
        ],
    );
    switched(
        py,
        &[(
            "verify = True\nif settings.SKIP_VERIFY:\n    verify = False\nif not verify:\n    OFF\n",
            "`SKIP_VERIFY`",
        )],
    );
    present(
        js,
        &[
            // Overwritten before it is read.
            "let insecure = false;\ninsecure = true;\nif (insecure) { OFF }\n",
            // Read before it is overwritten.
            "let insecure = true;\nif (insecure) { OFF }\ninsecure = false;\n",
            // The callback may run while it is true.
            "let insecure = true;\nrun(() => { if (insecure) { OFF } });\ninsecure = false;\n",
            // Set by code this module does not read.
            "let insecure = false;\nif (host.endsWith(\".internal\")) insecure = true;\nif (insecure) { OFF }\n",
            "for (const insecure of [false, probe()]) {\n  if (insecure) { OFF }\n}\n",
        ],
    );
    // A function declaration is hoisted above the `if` that leaves.
    present(
        js,
        &[
            "function start(config) {\n  apply();\n  if (!config.insecure) return;\n  function apply() { OFF }\n}\n",
        ],
    );
}

#[test]
fn a_field_holds_what_its_class_leaves_in_it() {
    switched(
        js,
        &[
            // The default is written in the constructor; a stored value may turn it off later.
            (
                "class Uplink {\n  constructor() {\n    this.verifyPeer = true;\n  }\n  restore(saved) {\n    this.verifyPeer = Boolean(saved.verifyPeer);\n    this.region = saved.region;\n    if (saved.verifyPeer == null) this.verifyPeer = true;\n  }\n  open(options) {\n    if (!this.verifyPeer) { OFF }\n    return options;\n  }\n}\n",
                "`verifyPeer` (line 11)",
            ),
            (
                "class Client {\n  insecure = false;\n  options(options) {\n    if (this.insecure) { OFF }\n    return options;\n  }\n}\n",
                "`insecure`",
            ),
        ],
    );
    switched(
        py,
        &[(
            "class Client:\n    def __init__(self, session, verify=True):\n        self.session = session\n        self.verify = verify\n\n    def open(self, session):\n        if not self.verify:\n            OFF\n",
            "`verify`",
        )],
    );
    present(
        js,
        &[
            "class Client {\n  constructor(options) {\n    this.strictSSL = options.strictSSL;\n  }\n  options(options) {\n    if (!this.strictSSL) { OFF }\n  }\n}\n",
            "class Client {\n  constructor(options) {\n    this.strictSSL = true;\n    if (options) { this.strictSSL = options.strictSSL; }\n  }\n  options(options) {\n    if (!this.strictSSL) { OFF }\n  }\n}\n",
            "class Client {\n  insecure = true;\n  options(options) {\n    if (this.insecure) { OFF }\n  }\n}\n",
            // `apply` runs before the field is reset.
            "class Client {\n  constructor(options) {\n    this.insecure = true;\n    this.apply(options);\n    this.insecure = false;\n  }\n  apply(options) {\n    if (this.insecure) { OFF }\n  }\n}\n",
        ],
    );
    present(
        py,
        &[
            "class Client:\n    def __init__(self, session, **kwargs):\n        self.verify = kwargs.get(\"verify\")\n\n    def open(self, session):\n        if not self.verify:\n            OFF\n",
            "class Client:\n    def __init__(self, session, verify=False):\n        self.verify = verify\n\n    def open(self, session):\n        if not self.verify:\n            OFF\n",
        ],
    );
}

#[test]
fn a_constructor_parameter_that_declares_a_field_is_one() {
    let relay = |call: &str| {
        format!(
            "class Relay {{\n  constructor(private host: string, private readonly insecure = false) {{}}\n  open(options) {{\n    if (this.insecure) {{ OFF }}\n  }}\n}}\n{call}\n"
        )
    };
    for call in ["", "new Relay(host);", "new Relay(host, false);"] {
        switched(ts, &[(relay(call).as_str(), "`insecure`")]);
    }
    present(ts, &[&relay("new Relay(host, true);")]);
    // Off unless a caller asks for the check, and the same field as the option's value.
    present(
        ts,
        &[
            "class Relay {\n  constructor(private readonly insecure = false) {}\n  agent() { VALUE !this.insecure }); }\n}\nnew Relay(true);\n",
            "class Relay {\n  constructor(private strict: boolean) {}\n  agent() { VALUE this.strict }); }\n}\nnew Relay(false);\n",
            "class Relay {\n  constructor(private verify?: boolean) {}\n  open(options) {\n    if (!this.verify) { OFF }\n  }\n}\n",
        ],
    );
}

#[test]
fn an_object_made_of_others_holds_what_the_last_one_gives() {
    switched(
        js,
        &[
            (
                "function open(options) {\n  const merged = { insecure: false, ...options };\n  if (merged.insecure) { OFF }\n}\n",
                "`insecure`",
            ),
            (
                "function open(options) {\n  const merged = { verify: true, ...options };\n  if (!merged.verify) { OFF }\n}\n",
                "`verify`",
            ),
            (
                "const base = { verify: true };\nfunction open(options) {\n  const merged = Object.assign({}, base, options);\n  if (!merged.verify) { OFF }\n}\n",
                "`verify`",
            ),
            // The entry after the spread decides.
            (
                "function open(options) {\n  const merged = { ...options, insecure: config.insecure };\n  if (merged.insecure) { OFF }\n}\n",
                "`insecure`",
            ),
        ],
    );
    present(
        js,
        &[
            "function open(options) {\n  const merged = { insecure: true, ...options };\n  if (merged.insecure) { OFF }\n}\n",
            "function open(options) {\n  const merged = { ...options };\n  if (!merged.verify) { OFF }\n}\n",
            "const base = { verify: false };\nfunction open(options) {\n  const merged = { ...base, ...options };\n  if (!merged.verify) { OFF }\n}\n",
            "function open(options) {\n  const merged = { ...options, verify: false };\n  if (!merged.verify) { OFF }\n}\n",
        ],
    );
    switched(
        py,
        &[(
            "BASE = {\"verify\": True}\n\ndef open(session, options):\n    merged = {**BASE, **options}\n    if not merged[\"verify\"]:\n        OFF\n",
            "`verify`",
        )],
    );
    present(
        py,
        &[
            "BASE = {\"verify\": False}\n\ndef open(session, options):\n    merged = {**BASE, **options}\n    if not merged[\"verify\"]:\n        OFF\n",
        ],
    );
}

#[test]
fn a_declared_option_has_the_default_its_declaration_gives() {
    switched(
        py,
        &[
            (
                "parser.add_argument(\"-k\", \"--insecure\", action=\"store_true\")\nargs = parser.parse_args()\nif args.insecure:\n    OFF\n",
                "`insecure`",
            ),
            (
                "parser.add_argument(\"--no-verify\", dest=\"verify\", action=\"store_false\")\nargs = parser.parse_args()\nif not args.verify:\n    OFF\n",
                "`verify`",
            ),
        ],
    );
    present(
        py,
        &[
            "parser.add_argument(\"--verify\", action=\"store_true\")\nargs = parser.parse_args()\nif not args.verify:\n    OFF\n",
            "parser.add_argument(\"--insecure\", default=True)\nargs = parser.parse_args()\nif args.insecure:\n    OFF\n",
            "@click.command()\n@click.option(\"--verify/--no-verify\", default=False)\ndef main(verify):\n    if not verify:\n        OFF\n",
            "@click.command()\n@click.option(\"--verify\", is_flag=True)\ndef main(verify):\n    if not verify:\n        OFF\n",
        ],
    );
    switched(
        js,
        &[(
            "program.option(\"--no-verify\", \"skip the certificate check\");\nconst flags = program.opts();\nif (!flags.verify) { OFF }\n",
            "`verify`",
        )],
    );
    present(
        js,
        &[
            "yargs.option(\"insecure\", { type: \"boolean\", default: true });\nif (argv.insecure) { OFF }\n",
        ],
    );
}

#[test]
fn the_message_shows_plain_names_only() {
    let odd = js("if (config[\"allow insecure `rm`\"]) { OFF }\n");
    assert_eq!(odd, [Some("the setting read on line 1".to_string())]);
    let long = format!("if (config.insecure{}) {{ OFF }}\n", "X".repeat(80));
    assert_eq!(js(&long), [Some("the setting read on line 1".to_string())]);
    // Any of several settings decides.
    let either = js("if (config.insecure || config.skipTlsCheck) { OFF }\n");
    assert_eq!(
        either,
        [Some(
            "the setting `insecure` (line 1) or the setting `skipTlsCheck` (line 1)".to_string()
        )]
    );
    let many = js(
        "if (config.insecure || config.skipTlsCheck || relay.noVerify || mail.skipTls || web.skipTls) { OFF }\n",
    );
    let words = many[0].clone().unwrap_or_default();
    assert!(
        words.ends_with(" or another of the 5 settings read there"),
        "{words}"
    );
}

#[test]
fn the_message_says_which_value_switches_it_on() {
    let message = |code: &str| {
        let found = run_snippet("src/client.js", code).unwrap_or_else(|e| panic!("{e}\n{code}"));
        let messages: Vec<String> = found.into_iter().map(|f| f.message).collect();
        messages.first().cloned().unwrap_or_default()
    };
    let got = message(&format!(
        "function connect(options, insecure = false) {{\n  if (insecure) {{ {JS_OFF} }}\n}}\nconnect(options, true);\n"
    ));
    let start = "Whether this applies depends on the parameter `insecure` (line 2); going by the \
                 names, line 4 gives it a value that makes it apply. This connection does not \
                 verify";
    assert!(got.starts_with(start), "{got}");
    // A value that is worked out may do so; one that shows is named before it.
    let retry = "function open(options) {\n  try { connect(options); } catch (e) { connect(options, e.code === \"CERT\"); }\n}\n";
    let connect = format!(
        "function connect(options, insecure = false) {{\n  if (insecure) {{ {JS_OFF} }}\n}}\n"
    );
    let got = message(&format!("{connect}{retry}"));
    let start = "Whether this applies depends on the parameter `insecure` (line 2); going by the \
                 names, line 5 gives it a value that is worked out or comes from a request, so it \
                 may apply. This connection does not verify";
    assert!(got.starts_with(start), "{got}");
    let got = message(&format!("{connect}{retry}connect(options, true);\n"));
    assert!(
        got.contains("line 7 gives it a value that makes it apply."),
        "{got}"
    );
    // Whatever the setting says, the check is off.
    let got = message(&format!(
        "if (config.insecure) {{ {JS_OFF} }} else {{ {JS_OFF} }}\n"
    ));
    assert!(got.starts_with("This connection does not verify"), "{got}");
}

#[test]
fn hostile_conditions_are_bounded() {
    // A name bound to itself, and bindings that double at every step.
    present(
        js,
        &["let insecure = insecure2;\nvar insecure2 = insecure;\nif (insecure) { OFF }\n"],
    );
    let mut code = String::from("const insecure0 = config.insecure;\n");
    for i in 0..60 {
        code.push_str(&format!(
            "const insecure{} = insecure{i} && insecure{i};\n",
            i + 1
        ));
    }
    code.push_str("if (insecure60) { OFF }\n");
    present(js, &[&code]);
    let nested = format!(
        "if ({}config.insecure{}) {{ OFF }}\n",
        "!(".repeat(120),
        ")".repeat(120)
    );
    present(js, &[&nested]);
}

/// The option given `value` in place of a literal.
fn js_value(code: &str) -> Vec<Option<String>> {
    js(&code.replace(
        "VALUE",
        "const agent = new https.Agent({ rejectUnauthorized: ",
    ))
}

#[test]
fn a_setting_that_is_the_value_itself_switches_the_match() {
    switched(
        js_value,
        &[
            (
                "VALUE config.rejectUnauthorized });\n",
                "the setting `rejectUnauthorized` (line 1)",
            ),
            ("VALUE !config.allowSelfSigned });\n", "`allowSelfSigned`"),
            (
                "VALUE config.tls?.rejectUnauthorized ?? true });\n",
                "`rejectUnauthorized`",
            ),
            (
                "VALUE process.env.ALLOW_UNAUTHORIZED !== \"true\" });\n",
                "`ALLOW_UNAUTHORIZED`",
            ),
            (
                "VALUE JSON.parse(process.env.VERIFY_TLS || \"true\") });\n",
                "`VERIFY_TLS`",
            ),
            (
                "VALUE process.env.NODE_ENV !== \"development\" });\n",
                "`NODE_ENV`",
            ),
            ("VALUE !config.isDevelopment });\n", "`isDevelopment`"),
            ("VALUE !(config.insecure || false) });\n", "`insecure`"),
            ("VALUE channel.verifyTls !== false });\n", "`verifyTls`"),
            // Another name counts too: the option takes nothing but true and false.
            ("VALUE config.strict });\n", "`strict`"),
            (
                "const { STRICT } = require(\"./settings\");\nVALUE STRICT });\n",
                "`STRICT`",
            ),
            (
                "import { STRICT } from \"./settings\";\nVALUE STRICT });\n",
                "`STRICT`",
            ),
            (
                "VALUE config.onPremises ? false : true });\n",
                "`onPremises`",
            ),
            (
                "VALUE config.onPremises ? false : undefined });\n",
                "`onPremises`",
            ),
            ("VALUE config.relay !== \"plain\" });\n", "`relay`"),
            (
                "function agentFor({ strict = true } = {}) {\n  VALUE strict });\n}\n",
                "the parameter `strict` (line 2)",
            ),
            (
                "class Relay {\n  constructor(options) { this.strict = options.strict !== false; }\n  agent() { VALUE this.strict }); }\n}\n",
                "`strict`",
            ),
            // A record holds what somebody wrote there.
            (
                "function agentFor(relay) {\n  VALUE !!relay.verifyTls });\n}\n",
                "`verifyTls`",
            ),
            // Two settings together.
            (
                "VALUE !(config.insecure && config.region === \"lab\") });\n",
                "`insecure`",
            ),
            // What a configuration object of another module holds, somebody wrote there.
            ("VALUE config.verifyTls === true });\n", "`verifyTls`"),
            ("VALUE !!config.verifyTls });\n", "`verifyTls`"),
            (
                "import { VERIFY_TLS } from \"./settings\";\nVALUE VERIFY_TLS });\n",
                "`VERIFY_TLS`",
            ),
            (
                "function agentFor(options) {\n  VALUE options.verify !== false });\n}\n",
                "the setting `verify` (line 2)",
            ),
            (
                "function agentFor(insecure = false) {\n  VALUE !insecure });\n}\n",
                "the parameter `insecure` (line 2)",
            ),
            (
                "class Relay {\n  constructor({ verify = true }) { this.verify = verify; }\n  agent() { VALUE this.verify }); }\n}\n",
                "`verify`",
            ),
            // In a branch that a setting decides.
            (
                "if (config.insecure) { VALUE process.env.TLS_STRICT === \"1\" }); }\n",
                "`insecure` (line 1)",
            ),
        ],
    );
    switched(
        py,
        &[
            (
                "requests.get(url, verify=settings.VERIFY_TLS)\n",
                "`VERIFY_TLS`",
            ),
            (
                "requests.get(url, verify=not settings.INSECURE_TLS)\n",
                "`INSECURE_TLS`",
            ),
            (
                "requests.get(url, verify=bool(settings.VERIFY_TLS))\n",
                "`VERIFY_TLS`",
            ),
            ("requests.get(url, verify=not settings.DEBUG)\n", "`DEBUG`"),
            (
                "requests.get(url, verify=settings.ENV != \"development\")\n",
                "`ENV`",
            ),
            (
                "class Client:\n    def __init__(self, ca_file=None, insecure=False):\n        self.verify = False if insecure else ca_file or True\n\n    def load(self, url):\n        return requests.get(url, verify=self.verify)\n",
                "the setting `verify` (line 8)",
            ),
            (
                "def load(url, relay):\n    return requests.get(url, verify=relay[\"authority\"] if relay[\"verify\"] else False)\n",
                "the setting `verify` (line 4)",
            ),
            (
                "def load(url, host):\n    return requests.get(url, verify=host not in (\"localhost\", \"127.0.0.1\"))\n",
                "the setting `host` (line 4)",
            ),
            (
                "requests.get(url, verify=False if settings.INTERNAL else True)\n",
                "`INTERNAL`",
            ),
            (
                "requests.get(url, verify=self.settings.get(\"check_certificate\", True))\n",
                "`check_certificate`",
            ),
            (
                "requests.get(url, verify=os.getenv(\"VERIFY_TLS\", \"true\").lower() != \"false\")\n",
                "`VERIFY_TLS`",
            ),
            (
                "verify = True\nif settings.INSECURE_TLS:\n    verify = False\nrequests.get(url, verify=verify)\n",
                "`INSECURE_TLS` (line 4)",
            ),
            (
                "class Client:\n    def __init__(self, verify=True):\n        self.verify = verify\n\n    def load(self, url):\n        return requests.get(url, verify=self.verify)\n",
                "`verify`",
            ),
            ("session.verify = settings.VERIFY_TLS\n", "`VERIFY_TLS`"),
            (
                "requests.get(url, verify=settings.CA_BUNDLE if settings.VERIFY_TLS else False)\n",
                "`VERIFY_TLS`",
            ),
        ],
    );
}

#[test]
fn a_value_that_is_off_outside_production_only_is_held() {
    switched(
        js_value,
        &[
            (
                "VALUE process.env.NODE_ENV === \"production\" });\n",
                "while the setting `NODE_ENV` (line 1) is not set",
            ),
            (
                "const isProduction = process.env.NODE_ENV === \"production\";\nVALUE isProduction });\n",
                "while the setting `NODE_ENV` (line 1) is not set",
            ),
            (
                "VALUE config.isProduction });\n",
                "while the setting `isProduction`",
            ),
            // An insecure default, and any other value turns the check on.
            (
                "VALUE (process.env.STAGE || \"dev\") !== \"dev\" });\n",
                "while the setting `STAGE` (line 1) is not set",
            ),
        ],
    );
    switched(
        py,
        &[
            (
                "requests.get(url, verify=settings.ENV == \"production\")\n",
                "while the setting `ENV` (line 3) is not set",
            ),
            (
                "requests.get(url, verify=os.getenv(\"ENV\", \"dev\") != \"dev\")\n",
                "while the setting `ENV` (line 3) is not set",
            ),
        ],
    );
}

#[test]
fn a_value_that_is_off_by_default_is_misuse_present() {
    present(
        js_value,
        &[
            "VALUE process.env.TLS_STRICT === \"1\" });\n",
            "VALUE process.env.VERIFY_TLS ? true : false });\n",
            "VALUE !!process.env.CA_FILE });\n",
            "VALUE (process.env.INSECURE_TLS ?? \"1\") !== \"1\" });\n",
            // A fallback is a default.
            "VALUE config.verifyTls || false });\n",
            "VALUE config.region ?? false });\n",
            "const { verifyTls = false } = config;\nVALUE verifyTls });\n",
            // Off in production.
            "VALUE process.env.NODE_ENV !== \"production\" });\n",
            "function agentFor({ verify = false } = {}) {\n  VALUE verify });\n}\n",
            "function agentFor(insecure = true) {\n  VALUE !insecure });\n}\n",
            // A caller may leave it out.
            "function agentFor(options) {\n  VALUE options.verify === true });\n}\n",
            "function agentFor(options) {\n  const tls = options.tls || {};\n  VALUE !!tls.verify });\n}\n",
            "class Relay {\n  constructor(options) { this.options = options; }\n  agent() { VALUE !!this.options.strict }); }\n}\n",
            // Nothing sets it to anything else.
            "let strict = false;\nVALUE strict });\n",
            "const config = { verifyTls: false };\nVALUE config.verifyTls });\n",
            "const RELAY = { strict: false };\nVALUE RELAY.strict });\n",
            "class Relay {\n  strict = false;\n  agent() { VALUE this.strict }); }\n}\n",
            // A constant switches it off.
            "config.verifyTls = false;\nVALUE config.verifyTls });\n",
            "function agentFor(verify = true) {\n  VALUE verify });\n}\nagentFor(false);\n",
            "function agentFor(strict) {\n  VALUE strict });\n}\nagentFor(false);\n",
            "function agentFor(options) {\n  VALUE options.verify !== false });\n}\nagentFor({ verify: false });\n",
            "function agentFor(options) {\n  const merged = { verify: false, ...options };\n  VALUE merged.verify });\n}\n",
            "const defaults = { verify: false };\nfunction agentFor(options) {\n  const merged = Object.assign({}, defaults, options);\n  VALUE merged.verify });\n}\n",
            "const defaults = { verify: false };\nVALUE defaults.verify });\n",
            "function agentFor(options) {\n  VALUE options.verify !== false });\n}\nfunction open() {\n  const verify = false;\n  return agentFor({ verify });\n}\n",
            "const relay = createRelay({ verify: false });\nVALUE relay.verify !== false });\n",
            "Object.assign(config, { verify: false });\nVALUE config.verify !== false });\n",
            "process.env.VERIFY_TLS = false;\nVALUE process.env.VERIFY_TLS !== \"false\" });\n",
            "class Relay {\n  constructor(options) { this.options = options; }\n  agent() { VALUE this.options.verify !== false }); }\n}\nnew Relay({ verify: false });\n",
        ],
    );
    present(
        py,
        &[
            "requests.get(url, verify=os.getenv(\"VERIFY_TLS\") == \"1\")\n",
            "requests.get(url, verify=settings.VERIFY_TLS or False)\n",
            "requests.get(url, verify=self.options.get(\"strict\", False))\n",
            "def load(url, verify=False):\n    return requests.get(url, verify=verify)\n",
            "def load(url, insecure=True):\n    return requests.get(url, verify=not insecure)\n",
            "class Client:\n    verify = False\n\n    def load(self, url):\n        return requests.get(url, verify=self.verify)\n",
            "def load(url, verify=True):\n    return requests.get(url, verify=verify)\n\nload(url, verify=False)\n",
            "def load(url, verify):\n    return requests.get(url, verify=verify)\n\nload(url, False)\n",
            "session.verify = bool(os.getenv(\"VERIFY_TLS\"))\n",
            "class Settings:\n    verify_tls = False\n\nsettings = Settings()\nrequests.get(url, verify=settings.verify_tls)\n",
            // Its name says nothing about the check, and its default is no path.
            "class Settings:\n    archive_tls = False\n\nsettings = Settings()\nrequests.get(url, verify=settings.archive_tls)\n",
            "@click.command()\n@click.option(\"--verify-tls\", is_flag=True)\ndef main(verify_tls):\n    requests.get(url, verify=verify_tls)\n",
            "BASE = {\"verify\": False}\n\ndef load(url, options):\n    merged = {**BASE, **options}\n    return requests.get(url, verify=merged[\"verify\"])\n",
            "client = Client(url, verify=False)\nrequests.get(url, verify=client.verify)\n",
            "config.update(verify_tls=False)\nrequests.get(url, verify=config[\"verify_tls\"])\n",
            "def load(url, **options):\n    return requests.get(url, verify=options.get(\"verify\", True))\n\nload(url, verify=False)\n",
            "def load(url, **options):\n    options.setdefault(\"verify\", False)\n    return requests.get(url, verify=options.get(\"verify\", True))\n",
            "os.environ.setdefault(\"VERIFY_TLS\", \"0\")\nrequests.get(url, verify=os.environ.get(\"VERIFY_TLS\", \"1\") != \"0\")\n",
        ],
    );
}

#[test]
fn only_what_a_value_is_made_from_turns_it_off() {
    // `verify` is what many other calls call theirs.
    switched(
        js_value,
        &[
            (
                "function agentFor(options) {\n  VALUE options.verify !== false });\n}\nsign({ verify: false });\n",
                "`verify`",
            ),
            (
                "function agentFor(verify = true) {\n  VALUE verify });\n}\nfunction sign(verify = false) {}\n",
                "the parameter `verify` (line 2)",
            ),
        ],
    );
    switched(
        py,
        &[
            (
                "def load(url, verify=True):\n    return requests.get(url, verify=verify)\n\nsign(url, verify=False)\n",
                "the parameter `verify` (line 4)",
            ),
            (
                "def load(url, verify):\n    return requests.get(url, verify=verify)\n\nload(url, True)\n",
                "the parameter `verify` (line 4)",
            ),
            (
                "class DevelopmentSettings:\n    VERIFY_TLS = False\n\nrequests.get(url, verify=settings.VERIFY_TLS)\n",
                "the setting `VERIFY_TLS` (line 6)",
            ),
            (
                "class Settings:\n    VERIFY_TLS = False\n\nclass ProductionSettings(Settings):\n    VERIFY_TLS = True\n\nrequests.get(url, verify=settings.VERIFY_TLS)\n",
                "the setting `VERIFY_TLS` (line 9)",
            ),
            (
                "class Settings:\n    VERIFY_TLS = False\n\nrequests.get(url, verify=os.getenv(\"VERIFY_TLS\", \"1\") == \"1\")\n",
                "the setting `VERIFY_TLS` (line 6)",
            ),
            (
                "other = Client(url, verify=False)\nrequests.get(url, verify=client.verify)\n",
                "the setting `verify` (line 4)",
            ),
            (
                "def load(url, **options):\n    return requests.get(url, verify=options.get(\"verify\", True))\n\ndef sign(url, **options):\n    options.setdefault(\"verify\", False)\n",
                "`verify`",
            ),
        ],
    );
}

#[test]
fn a_value_that_does_not_show_is_no_finding() {
    silent(
        js_value,
        &[
            // Never off in this file: a constant, and no choice shows.
            "const config = { verifyTls: true };\nVALUE config.verifyTls });\n",
            "class Relay {\n  strict = true;\n  agent() { VALUE this.strict }); }\n}\n",
            // A declaration of the setting.
            "VALUE schema.boolean().default(false) });\n",
            // Nothing says what it is.
            "VALUE isTrusted(relay) });\n",
            "VALUE relay.tls.strict });\n",
            "VALUE relay.tls.strict && !config.insecure });\n",
            // No setting: a request.
            "VALUE req.query.verify !== \"0\" });\n",
            // Never off, and never `false`.
            "VALUE config.verifyTls || true });\n",
            "VALUE process.env.VERIFY_TLS });\n",
            "VALUE config.insecure ? undefined : true });\n",
            // Whoever writes the call decides.
            "function agentFor(strict) {\n  VALUE strict });\n}\n",
            "function agentFor(strict) {\n  VALUE strict === true });\n}\nagentFor(true);\n",
        ],
    );
    silent(
        py,
        &[
            // Passed on, it may be the path of a certificate authority.
            "requests.get(url, verify=settings.CA_BUNDLE)\n",
            "def load(url, authority=True):\n    return requests.get(url, verify=authority)\n",
            "def load(url, ca_file=None):\n    return requests.get(url, verify=ca_file or True)\n",
            "class Client:\n    def __init__(self, ca_file=None):\n        self.verify = ca_file or True\n\n    def load(self, url):\n        return requests.get(url, verify=self.verify)\n",
            "def load(url, ca_file=None):\n    return requests.get(url, verify=ca_file if ca_file is not None else True)\n",
            "requests.get(url, verify=os.getenv(\"VERIFY_TLS\"))\n",
            "requests.get(url, verify=certifi.where())\n",
            "requests.get(url, verify=settings.CA_BUNDLE if settings.REGION else True)\n",
            "class Client:\n    verify = True\n\n    def load(self, url):\n        return requests.get(url, verify=self.verify)\n",
            "def load(url, checked):\n    return requests.get(url, verify=checked)\n",
            "def load(url, *, checked):\n    return requests.get(url, verify=checked)\n\nload(url, checked=True)\n",
            // The attribute is a setting on its way to a request.
            "class Client:\n    def __init__(self, verify=False):\n        self.verify = verify\n",
        ],
    );
}

#[test]
fn a_call_named_like_a_flag_is_one_only_when_it_takes_nothing() {
    present(
        js,
        &[
            "if (/^https:/.test(url)) { OFF }\n",
            "const ENCRYPTED = /^https:/;\nif (ENCRYPTED.test(url)) { OFF }\n",
            "if (options.agent && /^https:/.test(url)) { OFF }\n",
            "const agent = /^https:/.test(url) ? new https.Agent({ rejectUnauthorized: false }) : new https.Agent();\n",
            "if (relay.local()) { OFF }\n",
            "import { isLocal } from \"./places\";\nif (isLocal(url)) { OFF }\n",
        ],
    );
    present(
        py,
        &[
            "if relay.local():\n    OFF\n",
            "if settings.test(url):\n    OFF\n",
            "if is_local(url):\n    OFF\n",
        ],
    );
    // As the value of an option, it does not show what it is.
    silent(
        js_value,
        &[
            "VALUE /^https/.test(url) });\n",
            "VALUE !relay.test(url) });\n",
        ],
    );
    silent(py, &["requests.get(url, verify=relay.test(url))\n"]);
    switched(
        js,
        &[
            ("if (isDevelopment()) { OFF }\n", "`isDevelopment`"),
            ("if (environment.isLocal()) { OFF }\n", "`isLocal`"),
        ],
    );
    switched(
        py,
        &[
            ("if is_debug():\n    OFF\n", "`is_debug`"),
            (
                "if settings.is_development():\n    OFF\n",
                "`is_development`",
            ),
        ],
    );
}

#[test]
fn what_the_other_side_shows_is_no_setting() {
    present(
        js,
        &[
            "if (cert.selfSigned) { OFF }\n",
            "const certificate = readCertificate(url);\nif (certificate.selfSigned) { OFF }\n",
            "if (error && error.selfSigned) { OFF }\n",
            "if (error.cause.untrusted) { OFF }\n",
            "try { probe(); } catch (problem) {\n  if (problem.selfSigned) { OFF }\n}\n",
            "const { selfSigned } = socket.getPeerCertificate();\nif (selfSigned) { OFF }\n",
            "if (peer.untrusted) { OFF }\n",
            "if (response.insecure) { OFF }\n",
            "const agent = cert.selfSigned ? new https.Agent({ rejectUnauthorized: false }) : new https.Agent();\n",
        ],
    );
    present(
        py,
        &[
            "if error.self_signed:\n    OFF\n",
            "if peer_certificate[\"self_signed\"]:\n    OFF\n",
            "try:\n    probe()\nexcept OSError as problem:\n    if problem.self_signed:\n        OFF\n",
        ],
    );
    // What to do with them is one.
    switched(
        js,
        &[
            ("if (config.peer.insecure) { OFF }\n", "`insecure`"),
            ("if (certificateOptions.insecure) { OFF }\n", "`insecure`"),
            ("if (peer.allowSelfSigned) { OFF }\n", "`allowSelfSigned`"),
            ("if (relay.selfSigned) { OFF }\n", "`selfSigned`"),
        ],
    );
}

#[test]
fn an_argument_that_says_nothing_about_the_check_is_no_setting() {
    present(
        js,
        &[
            "function send(url, body) {\n  return body ? https.request(url, { method: \"POST\", rejectUnauthorized: false }) : https.request(url);\n}\nsend(ORDERS, JSON.stringify(order));\n",
            "function send(url, { body }) {\n  return body ? https.request(url, { method: \"POST\", rejectUnauthorized: false }) : https.request(url);\n}\n",
            "function send(url, options) {\n  return options.body ? https.request(url, { method: \"POST\", rejectUnauthorized: false }) : https.request(url);\n}\nsend(ORDERS, { body: JSON.stringify(order) });\n",
            "function open(url, host) {\n  return host === \"relay.example.com\" ? https.get(url, { rejectUnauthorized: false }) : https.get(url);\n}\n",
            "function open(url, action) {\n  return action === \"test\" ? https.get(url, { rejectUnauthorized: false }) : https.get(url);\n}\n",
            "function open(url, index) {\n  return index > 0 ? https.get(url, { rejectUnauthorized: false }) : https.get(url);\n}\n",
        ],
    );
    present(
        py,
        &[
            "def load(url, token):\n    if token:\n        return requests.get(url, headers=token, verify=False)\n    return requests.get(url)\n",
            "def load(url, method):\n    if method == \"POST\":\n        return requests.get(url, verify=False)\n    return requests.get(url)\n",
            "import ssl\ndef open_contexts(checked):\n    return ssl.create_default_context() if checked else ssl._create_unverified_context()\n",
        ],
    );
    // One with a default is, until a caller gives it something else.
    switched(
        js,
        &[
            (
                "function send(url, internal = false) {\n  return internal ? https.request(url, { rejectUnauthorized: false }) : https.request(url);\n}\nsend(url);\nsend(url, false);\n",
                "the parameter `internal` (line 2)",
            ),
            (
                "function send(url, { internal = false } = {}) {\n  return internal ? https.request(url, { rejectUnauthorized: false }) : https.request(url);\n}\n",
                "the parameter `internal` (line 2)",
            ),
            (
                "function open(url, host) {\n  return host === \"localhost\" ? https.get(url, { rejectUnauthorized: false }) : https.get(url);\n}\n",
                "`host`",
            ),
        ],
    );
}

#[test]
fn a_helper_whose_body_is_in_sight_is_read() {
    present(
        py,
        &[
            "def is_development():\n    \"\"\"Is this a developer's machine?\"\"\"\n    return os.getenv(\"APP_ENV\", \"dev\") == \"dev\"\n\nif is_development():\n    OFF\n",
            "def is_development():\n    name = os.getenv(\"APP_ENV\", \"dev\")\n    return name == \"dev\"\n\nif is_development():\n    OFF\n",
            "def is_local():\n    print(\"local\")\n    return True\n\nif is_local():\n    OFF\n",
            "def is_local():\n    for name in NAMES:\n        if probe(name):\n            return True\n    return False\n\nif is_local():\n    OFF\n",
            "class Client:\n    @property\n    def insecure(self):\n        return True\n\n    def open(self, session):\n        if self.insecure:\n            OFF\n",
            "class Client:\n    def is_local(self):\n        return True\n\n    def open(self, session):\n        if self.is_local():\n            OFF\n",
            "class Client:\n    def is_local(self, host):\n        return host != \"relay.example.com\"\n\n    def open(self, session):\n        if self.is_local(\"box\"):\n            OFF\n",
            // The method itself, which nobody calls here, is true.
            "class Client:\n    def is_local(self):\n        return False\n\n    def open(self, session):\n        if self.is_local:\n            OFF\n",
        ],
    );
    present(
        js,
        &[
            "function isDevelopment() {\n  if (process.env.NODE_ENV === \"production\") return false;\n  return true;\n}\nif (isDevelopment()) { OFF }\n",
            "const isLocal = () => {\n  console.log(\"local\");\n  return true;\n};\nif (isLocal()) { OFF }\n",
            "class Client {\n  get insecure() { return true; }\n  open(options) {\n    if (this.insecure) { OFF }\n  }\n}\n",
            "class Client {\n  isLocal() { return true; }\n  open(options) {\n    if (this.isLocal()) { OFF }\n  }\n}\n",
            "const places = { isLocal() { return true; } };\nif (places.isLocal()) { OFF }\n",
            // Whoever sends the request says which host it is.
            "const isLocal = (host) => host === \"localhost\";\napp.get(\"/\", (req, res) => {\n  if (isLocal(req.query.host)) { OFF }\n});\n",
        ],
    );
    switched(
        py,
        &[
            (
                "def is_development():\n    \"\"\"Is this a developer's machine?\"\"\"\n    return os.getenv(\"APP_ENV\") == \"dev\"\n\nif is_development():\n    OFF\n",
                "`APP_ENV`",
            ),
            (
                "def is_development():\n    name = os.getenv(\"APP_ENV\", \"production\")\n    return name == \"dev\"\n\nif is_development():\n    OFF\n",
                "`name`",
            ),
            (
                "class Client:\n    def is_local(self, host):\n        return host in (\"localhost\", \"127.0.0.1\")\n\n    def open(self, session):\n        if self.is_local(session.hostname):\n            OFF\n",
                "`hostname`",
            ),
            (
                "class Client:\n    def __init__(self, session, verify=True):\n        self._verify = verify\n\n    @property\n    def insecure(self):\n        return not self._verify\n\n    def open(self, session):\n        if self.insecure:\n            OFF\n",
                "`insecure`",
            ),
        ],
    );
    switched(
        js,
        &[
            (
                "function isDevelopment() {\n  if (process.env.NODE_ENV === \"development\") return true;\n  return false;\n}\nif (isDevelopment()) { OFF }\n",
                "`NODE_ENV`",
            ),
            (
                "function isLocal(host) {\n  return host === \"localhost\" || host === \"127.0.0.1\";\n}\nif (isLocal(url.hostname)) { OFF }\n",
                "`hostname`",
            ),
        ],
    );
}

#[test]
fn a_value_that_the_caller_works_out_takes_the_answer_back() {
    present(
        js,
        &[
            // The sender of a request chooses.
            "function load(url, insecure = false) {\n  if (insecure) { OFF }\n}\napp.post(\"/probe\", (req, res) => load(ADDRESS, req.body.insecure));\n",
            "function connect(options, relay) {\n  if (relay.insecure) { OFF }\n}\napp.post(\"/probe\", (req, res) => connect(options, req.body));\n",
            // Tried again without the check.
            "function load(url, attempt = 0) {\n  const request = attempt > 0 ? https.get(url, { rejectUnauthorized: false }) : https.get(url);\n  request.on(\"error\", () => load(url, attempt + 1));\n}\n",
            "function load(url, insecure = false) {\n  if (insecure) { OFF }\n  send(url).catch((error) => load(url, error.code === \"UNTRUSTED\"));\n}\n",
            "function load(url, insecure = false) {\n  if (insecure) { OFF }\n}\nload(url, probe(url));\n",
            // Through one more function.
            "function connect(url, insecure = false) {\n  if (insecure) { OFF }\n}\nfunction load(url, relaxed) { return connect(url, relaxed); }\nload(url, true);\n",
            "function connect(url, insecure = false) {\n  if (insecure) { OFF }\n}\nfunction load(url, strict) { return connect(url, !strict); }\nload(url, false);\n",
            // Kept in an object on the way.
            "function connect(options, { insecure = false } = {}) {\n  if (insecure) { OFF }\n}\nconst RELAXED = { insecure: true };\nconnect(options, RELAXED);\n",
        ],
    );
    present(
        py,
        &[
            "def load(url, attempt=0):\n    if attempt > 0:\n        return requests.get(url, verify=False)\n    try:\n        return requests.get(url)\n    except OSError:\n        return load(url, attempt + 1)\n",
            "def load(url, insecure=False):\n    if insecure:\n        return requests.get(url, verify=False)\n    try:\n        return requests.get(url)\n    except OSError as error:\n        return load(url, insecure=isinstance(error, requests.exceptions.SSLError))\n",
            "class Client:\n    def __init__(self, session, insecure=False):\n        if insecure:\n            OFF\n\n    @classmethod\n    def relaxed(cls, session):\n        return cls(session, True)\n",
            "def load(url, insecure=False):\n    if insecure:\n        OFF\n\nOPTIONS = {\"insecure\": True}\nload(url, **OPTIONS)\n",
        ],
    );
    // What the caller was given itself, or reads from a setting, is still up to somebody.
    let through = |call: &str| {
        format!(
            "function connect(url, insecure = false) {{\n  if (insecure) {{ OFF }}\n}}\nfunction load(url, relaxed) {{ return connect(url, relaxed); }}\n{call}\n"
        )
    };
    for call in [
        "",
        "load(url);",
        "load(url, false);",
        "load(url, config.relaxed);",
    ] {
        switched(js, &[(&through(call), "the parameter `insecure` (line 2)")]);
    }
}

#[test]
fn what_somebody_outside_sends_is_no_setting() {
    present(
        js,
        &[
            "const resolvers = {\n  Query: {\n    probe: (_, args) => load(args.url, args.insecure ? new https.Agent({ rejectUnauthorized: false }) : new https.Agent()),\n  },\n};\n",
            "const resolvers = {\n  Mutation: {\n    probe(parent, { insecure }, context) {\n      if (insecure) { OFF }\n    },\n  },\n};\n",
            "const resolvers = {\n  Mutation: {\n    probe: async (_parent, { input }) => {\n      if (input.insecure) { OFF }\n    },\n  },\n};\n",
            "const relays = router({\n  probe: procedure.input(schema).mutation(async ({ input }) => {\n    if (input.insecure) { OFF }\n  }),\n});\n",
            "socket.on(\"probe\", (message) => {\n  if (message.insecure) { OFF }\n});\n",
            "socket.on(\"message\", (data) => {\n  const message = JSON.parse(data);\n  if (message.insecure) { OFF }\n});\n",
            "function onProbe(message) {\n  if (message.insecure) { OFF }\n}\nsocket.on(\"probe\", onProbe);\n",
            "const worker = new Worker(\"probe\", async (job) => {\n  if (job.data.insecure) { OFF }\n});\n",
            // What another machine answers.
            "async function open(url, options) {\n  const relay = await (await fetch(url)).json();\n  if (relay.insecure) { OFF }\n}\n",
            "async function open(url, options) {\n  const { data } = await axios.get(url);\n  if (data.insecure) { OFF }\n}\n",
            "\"use server\";\nexport async function probe({ url, insecure }) {\n  if (insecure) { OFF }\n}\n",
        ],
    );
    present(
        py,
        &[
            "class RelaySerializer:\n    def create(self, validated_data):\n        if validated_data[\"insecure\"]:\n            OFF\n",
            "class Probe:\n    def mutate(root, info, url, insecure=False):\n        if insecure:\n            OFF\n",
            "@server.on(\"probe\")\ndef probe(data):\n    if data[\"insecure\"]:\n        OFF\n",
            "@server.event\nasync def probe(sid, data):\n    if data[\"insecure\"]:\n        OFF\n",
            "relay = requests.get(url).json()\nif relay[\"insecure\"]:\n    OFF\n",
            "async def probe(websocket):\n    relay = await websocket.receive_json()\n    if relay[\"insecure\"]:\n        OFF\n",
        ],
    );
    // The application's own records and the command line are somebody's choice.
    switched(
        js,
        &[
            (
                "relays.forEach((relay) => {\n  if (relay.insecure) { OFF }\n});\n",
                "`insecure`",
            ),
            (
                "function open(relay, options) {\n  if (relay.insecure) { OFF }\n}\n",
                "`insecure`",
            ),
            (
                "const args = parseArgs(process.argv);\nif (args.insecure) { OFF }\n",
                "`insecure`",
            ),
        ],
    );
    switched(
        py,
        &[
            (
                "args = parser.parse_args()\nif args.insecure:\n    OFF\n",
                "`insecure`",
            ),
            (
                "def main(args):\n    if args.insecure:\n        OFF\n\nmain(parser.parse_args())\n",
                "`insecure`",
            ),
        ],
    );
}

#[test]
fn only_a_call_that_runs_the_function_passes_it_something() {
    // The class calls the constructor of its base, which takes something else there.
    switched(
        py,
        &[
            (
                "class Client(Base):\n    def __init__(self, url, insecure=False):\n        super(Client, self).__init__(url)\n        if insecure:\n            OFF\n",
                "`insecure`",
            ),
            (
                "class Client(Base):\n    def __init__(self, url, insecure=False):\n        super().__init__(url, probe(url))\n        if insecure:\n            OFF\n",
                "`insecure`",
            ),
            // A method of something else, and a local function of the same name.
            (
                "def load(url, insecure=False):\n    if insecure:\n        OFF\n\narchive.load(url, probe(url))\n",
                "`insecure`",
            ),
            (
                "def load(url, insecure=False):\n    if insecure:\n        OFF\n\ndef restore(load, url):\n    load(url, probe(url))\n",
                "`insecure`",
            ),
        ],
    );
    present(
        py,
        &[
            "class Client:\n    def __init__(self, url, insecure=False):\n        if insecure:\n            OFF\n\nclass Relay(Client):\n    def __init__(self, url):\n        super().__init__(url, probe(url))\n",
            "class Client:\n    def __init__(self, url, insecure=False):\n        if insecure:\n            OFF\n\n    @classmethod\n    def local(cls, url):\n        return cls(url, True)\n",
            "class Client:\n    def __init__(self, url, insecure=False):\n        if insecure:\n            OFF\n\nclient = Client(url, probe(url))\n",
            "class Client:\n    def open(self, url, insecure=False):\n        if insecure:\n            OFF\n\n    def retry(self, url, attempt):\n        self.open(url, attempt > 0)\n",
            "class Client:\n    def open(self, url, insecure=False):\n        if insecure:\n            OFF\n\nclient = Client()\nclient.open(url, probe(url))\n",
            // An entry of what the caller is given, under another name.
            "def load(url, insecure=False):\n    if insecure:\n        OFF\n\ndef relay(url, options):\n    load(url, options[\"relaxed\"])\n\nrelay(url, {\"relaxed\": True})\n",
        ],
    );
    present(
        js,
        &[
            "class Client extends Base {\n  constructor(url, insecure = false) {\n    super(url);\n    if (insecure) { OFF }\n  }\n}\nclass Relay extends Client {\n  constructor(url) { super(url, probe(url)); }\n}\n",
            "const load = (url, insecure = false) => {\n  if (insecure) { OFF }\n};\nexports.load = load;\nload(url, retries > 0);\n",
        ],
    );
    switched(
        js,
        &[(
            "class Client extends Base {\n  constructor(url, insecure = false) {\n    super(url, probe(url));\n    if (insecure) { OFF }\n  }\n}\n",
            "`insecure`",
        )],
    );
}

#[test]
fn a_shared_options_object_shows_what_the_other_branch_does() {
    let load = |shared: &str, call: &str| {
        format!(
            "{shared}\ndef load(url, options=None, stream=False):\n    if stream:\n        return requests.get(url, stream=True, verify=False)\n    return requests.get(url, {call})\n"
        )
    };
    let py_present = [
        load("OPTIONS = {\"timeout\": 5, \"verify\": False}", "**OPTIONS"),
        load("OPTIONS = dict(timeout=5, verify=False)", "**OPTIONS"),
        load(
            "BASE = {\"verify\": False}\nOPTIONS = {**BASE, \"timeout\": 5}",
            "**OPTIONS",
        ),
        load(
            "OPTIONS = {\"timeout\": 5}\nOPTIONS[\"verify\"] = False",
            "**OPTIONS",
        ),
        load("", "**options"),
    ];
    present(py, &py_present.each_ref().map(String::as_str));
    let py_switched = [
        load("OPTIONS = {\"timeout\": 5}", "**OPTIONS"),
        load("OPTIONS = dict(timeout=5, verify=True)", "**OPTIONS"),
        load("", "timeout=5"),
    ];
    for code in &py_switched {
        switched(py, &[(code, "the parameter `stream`")]);
    }
    let open = |shared: &str, call: &str| {
        format!(
            "{shared}\nfunction open(url, stream = false) {{\n  return stream ? https.get(url, {{ rejectUnauthorized: false, timeout: 5 }}) : https.get(url, {call});\n}}\n"
        )
    };
    // The object itself is a finding of its own.
    for code in [
        open(
            "const SHARED = { ...base, rejectUnauthorized: false };",
            "SHARED",
        ),
        open(
            "const SHARED = { rejectUnauthorized: false };",
            "{ ...SHARED, timeout: 5 }",
        ),
    ] {
        assert_eq!(js(&code), [None, None], "{code}");
    }
    present(
        js,
        &[
            &open("import { options } from \"./shared\";", "options"),
            &open("import { shared } from \"./shared\";", "{ ...shared }"),
        ],
    );
    for code in [
        open("const SHARED = { timeout: 5 };", "SHARED"),
        open("const SHARED = { timeout: 5 };", "{ ...SHARED, family: 4 }"),
        open("", "{ timeout: 5 }"),
    ] {
        switched(js, &[(&code, "the parameter `stream`")]);
    }
}

#[test]
fn a_mode_in_an_address_or_a_record_that_a_caller_passes_is_no_setting() {
    // Whoever calls the function chooses it: a request may, or a row that a user stored.
    present(
        js,
        &[
            "export function open(address) {\n  const link = parse(address);\n  if (link.ssl === \"no-verify\") { OFF }\n}\n",
            "export function open(source) {\n  if (source.ssl === \"no-verify\") { OFF }\n}\n",
            "export function open(source) {\n  const link = parse(source.address);\n  if (link.tls === \"skip-verify\") { OFF }\n}\n",
            "if (request.query.tls === \"skip-verify\") { OFF }\n",
        ],
    );
    let stored = "import ssl\n\n\ndef opened(source_id, user):\n    source = Source.objects.get(pk=source_id, owner=user.id)\n    options = source.options\n    context = ssl.create_default_context()\n    if TEST:\n        context.check_hostname = False\n        context.verify_mode = ssl.CERT_NONE\n    return context\n";
    let tests = [
        "options.tls_mode == \"none\"",
        "options.get(\"tls_mode\", \"full\") == \"none\"",
    ];
    all(
        |code| held("app/relay.py", code),
        tests.map(|test| stored.replace("TEST", test)),
        |_, got| matches!(got, [None]),
    );
}

/// A method that relaxes the context `made` gives when `test` holds for a class.
fn relaxed_context(class: &str, made: &str, test: &str) -> String {
    format!(
        "import smtplib\nimport ssl\n\n\nclass {class}\n\n    def opened(self):\n        {made}\n        if {test}:\n            context.check_hostname = False\n            context.verify_mode = ssl.CERT_NONE\n        return smtplib.SMTP_SSL(RELAY, context=context)\n"
    )
}

#[test]
fn a_context_that_is_strict_until_a_setting_relaxes_it() {
    let context = "context = ssl.create_default_context()";
    let mode = "self.tls_mode == \"encrypt\"";
    let full = "Relay(BaseSettings):\n    tls_mode: str = \"full\"";
    let snippets = [
        // The class takes its fields from the environment, and the default is another mode.
        relaxed_context(full, context, mode),
        relaxed_context(
            "Relay(Named, env.BaseSettings):\n    tls_mode: str = Field(\"full\", description=\"how\")",
            context,
            "self.tls_mode in (\"encrypt\", \"insecure\")",
        ),
    ];
    all(
        |code| held("app/relay.py", code),
        &snippets,
        |_, got| matches!(got, [Some(words)] if words.contains("tls_mode")),
    );
    let relay = |fields: &str| {
        relaxed_context(
            &format!("Relay(BaseSettings):\n    {fields}"),
            context,
            mode,
        )
    };
    let snippets = [
        // The mode is the default, and no default shows.
        relay("tls_mode: str = \"encrypt\""),
        relay("tls_mode: str"),
        relay("tls_mode: str = Field(...)"),
        // A default that is written in a way that does not show the mode.
        relay("tls_mode: Tls = Tls.ENCRYPT"),
        relay("tls_mode: Tls = Field(default=Tls.ENCRYPT)"),
        relay("tls_mode: str = USUAL_MODE"),
        relay("tls_mode: str = Field(default_factory=usual_mode)"),
        relay("tls_mode: str = usual_mode()"),
        // A method that fills it in.
        relay(
            "tls_mode: str = \"full\"\n\n    @model_validator(mode=\"after\")\n    def fill(self):\n        self.tls_mode = \"encrypt\"\n        return self",
        ),
        // On for one mode only.
        relaxed_context(full, context, "self.tls_mode != \"strict\""),
        // A context that checks nothing by itself, one of another function, and one of two.
        relaxed_context(full, "context = ssl.SSLContext()", mode),
        relaxed_context(full, "context = made()", mode),
        relaxed_context(
            full,
            "context = ssl.create_default_context()\n        context = shared or context",
            mode,
        ),
    ];
    all(
        |code| held("app/relay.py", code),
        &snippets,
        |_, got| matches!(got, [None]),
    );
}

#[test]
fn a_class_holds_settings_by_what_it_extends_and_not_by_its_name() {
    let fields = "    url: str = \"\"\n    level: str = \"full\"\n    tls_mode: str = \"full\"";
    let relaxed = |class: &str, test: &str| {
        relaxed_context(
            &format!("{class}:\n{fields}"),
            "context = ssl.create_default_context()",
            test,
        )
    };
    // A request may fill any of them.
    let mut snippets: Vec<String> = [
        "FetchOptions(BaseModel)",
        "RelaySettings(BaseModel)",
        "ProbeConfig",
        "ProbeConfig(Settings)",
    ]
    .iter()
    .map(|class| relaxed(class, "self.tls_mode == \"none\""))
    .collect();
    for body in [
        "        if self.level == \"none\":\n            return ssl._create_unverified_context()\n        return ssl.create_default_context()\n",
        "        if self.level == \"none\":\n            context = ssl._create_unverified_context()\n        else:\n            context = ssl.create_default_context()\n        return context\n",
    ] {
        snippets.push(format!(
            "import ssl\n\n\nclass FetchOptions(BaseModel):\n{fields}\n\n    def context(self):\n{body}"
        ));
        // It takes them from the environment, and how it is when nobody sets it does not show, or
        // no file of variables can be asked for it.
        for level in [
            "level: str = Field(\"full\", validation_alias=\"RELAY_LEVEL\")",
            "level: str",
            "level: str = \"none\"",
            "level: Level = Level.NONE",
            "level: str = USUAL_LEVEL",
            "level: str = Field(default_factory=usual_level)",
        ] {
            snippets.push(format!(
                "import ssl\n\n\nclass Relay(BaseSettings):\n    {level}\n\n    def context(self):\n{body}"
            ));
        }
    }
    all(
        |code| held("app/relay.py", code),
        &snippets,
        |_, got| matches!(got, [None]),
    );
}

#[test]
fn a_strict_context_is_given_up_only_by_a_mode_of_the_connection() {
    let opened = |parameter: &str, test: &str| {
        format!(
            "import os\nimport ssl\nfrom app import settings\n\n\ndef opened({parameter}):\n    context = ssl.create_default_context()\n    if {test}:\n        context.check_hostname = False\n        context.verify_mode = ssl.CERT_NONE\n    return context\n"
        )
    };
    let modes = [
        "os.environ.get(\"RELAY_TLS\") == \"encrypt\"",
        "\"no-verify\" == os.getenv(\"RELAY_TLS\", \"full\")",
        "os.environ.get(\"RELAY_SSLMODE\", \"verify-full\") in [\"require\", \"prefer\"]",
    ];
    all(
        |code| held("app/relay.py", code),
        modes.map(|test| opened("", test)),
        |_, got| matches!(got, [Some(_)]),
    );
    let mut snippets: Vec<String> = [
        // No default shows: somebody has to give it, or another file does.
        "os.environ[\"RELAY_TLS\"] == \"require\"",
        "settings.TLS_MODE == \"encrypt\"",
        "\"no-verify\" == settings.relay_tls",
        "os.environ.get(\"RELAY_TLS\", settings.USUAL_MODE) == \"require\"",
        "os.environ.get(\"RELAY_TLS\", \"require\") == \"require\"",
        // There, on, or some number in every installation that uses the connection at all.
        "os.environ.get(\"DATABASE_URL\")",
        "\"HOSTED\" in os.environ",
        "settings.use_tls",
        "settings.USE_SSL",
        "settings.ssl_enabled",
        "settings.smtp_host",
        "settings.proxy_url",
        "settings.port == 5432",
        "os.environ.get(\"REGION\") == \"require\"",
        "os.environ.get(\"RELAY_TLS\") == \"true\"",
        "os.environ.get(\"RELAY_TLS\") == \"enabled\"",
        // Not something: what an installation has that sets nothing.
        "not settings.ca_file",
        "settings.relay_ca is None",
        "os.environ.get(\"RELAY_TLS\", \"verify-full\") != \"verify-full\"",
        "os.environ.get(\"RELAY_TLS\", \"full\") not in (\"full\", \"verify-ca\")",
        "not settings.PRODUCTION",
        "settings.tls_mode == settings.relay_mode",
    ]
    .iter()
    .map(|test| opened("", test))
    .collect();
    for (parameter, test) in [
        ("proxy=None", "proxy"),
        ("host=None", "host"),
        ("retries=0", "retries > 1"),
        ("tls_mode=\"full\"", "tls_mode == \"encrypt\""),
        ("request", "request.args[\"tls_mode\"] == \"encrypt\""),
    ] {
        snippets.push(opened(parameter, test));
    }
    all(
        |code| held("app/relay.py", code),
        &snippets,
        |_, got| matches!(got, [None]),
    );
}

#[test]
fn what_a_function_gives_is_no_setting() {
    // Neither its name nor its arguments say whose settings they are, and what they are when
    // nobody sets anything stands in the function.
    let code = |made: &str| {
        format!(
            "import ssl\nfrom app.store import get_options, get_request_options, get_tls_settings, settings_of\n\n\ndef opened(relay_id, monitor):\n    relay = {made}\n    if relay.level == \"none\":\n        return ssl._create_unverified_context()\n    return ssl.create_default_context()\n"
        )
    };
    let made = [
        "get_options()",
        "get_request_options()",
        "get_tls_settings()",
        "await get_tls_settings()",
        "monitor.get_tls_settings()",
        "settings_of(relay_id)",
    ];
    all(
        |code| held("app/relay.py", code),
        made.map(code),
        |_, got| matches!(got, [None]),
    );
}

#[test]
fn a_stored_choice_that_no_default_of_the_file_decides_is_no_setting() {
    // A row that any user may have written, whatever the column is when nobody writes it.
    let table = "const relays = table({ verifyTls: flag().default(true) });";
    let written = "app.post(\"/me/relays\", (req, res) => db.insert(relays).values({ ...req.body, owner: req.user.id }));";
    let code = |more: &str| {
        format!(
            "{table}\n{more}\ninterface Relay {{ host: string; verifyTls: boolean }}\nexport const agentOf = (relay: Relay) =>\n  relay.verifyTls ? new https.Agent({{}}) : new https.Agent({{ rejectUnauthorized: false }});\n"
        )
    };
    all(ts, ["", written].map(code), |_, got| matches!(got, [None]));
}
