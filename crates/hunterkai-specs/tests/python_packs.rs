//! Checks for the shipped Python spec packs (`specs/python/*.yaml`) and their fix notes.
//!
//! Running the `must_flow` and `must_not_flow` snippets through the engine is the pipeline's job.
//! These tests check everything that can be checked without it:
//!
//! * the built-in sets load, with and without the test pack;
//! * every pack is described, ids are prefixed, well formed and unique;
//! * every path pattern parses and every canonical type is one concrete path;
//! * sink classes are flow classes and each sink names a position that fits its class;
//! * every sink names a fix note that exists, and every fix note has the required sections;
//! * every snippet is valid Python and uses the test pack the way the format requires;
//! * type rules are fixed points and no rule shadows another rule's own paths;
//! * heuristic rows never shadow typed rows;
//! * representative API paths resolve to the expected rows, and safe APIs resolve to no sink.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use hunterkai_core::atoms::SinkPosition;
use hunterkai_core::{Lang, LangFamily, VulnClass};
use hunterkai_specs::pattern::PathPattern;
use hunterkai_specs::{ArgCondition, ArgRef, AtomTests, OneOrMany, SourceLabel, SpecPack, SpecSet};

/// Fix notes shared by the Python and JavaScript packs. The Python packs own these files.
const SHARED_FIX_NOTES: &[&str] = &[
    "sql-parameterize",
    "nosql-no-operator-injection",
    "command-no-shell",
    "code-no-dynamic-eval",
    "template-static-source",
    "path-confine",
    "ssrf-allowlist",
    "xxe-disable-entities",
    "deserialize-untrusted",
    "redirect-allowlist",
    "xss-escape-output",
    "xss-dom-safe-sink",
    "prototype-pollution-safe-keys",
    "upload-validate",
    "mass-assignment-allowlist",
    "data-exposure-filter",
    "regex-safe-input",
];

/// Snippets longer than this are no longer "small files".
const MAX_SNIPPET_LINES: usize = 40;

/// Depth limit used when parsing snippets (they are tiny).
const SNIPPET_MAX_DEPTH: u32 = 256;

const PY: LangFamily = LangFamily::Python;

fn builtin() -> SpecSet {
    SpecSet::builtin().expect("the shipped spec packs load")
}

/// The shipped Python packs (the test-only pack is not shipped).
fn python_packs() -> Vec<SpecPack> {
    builtin()
        .packs()
        .iter()
        .filter(|p| p.family == PY)
        .cloned()
        .collect()
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn fix_note_path(id: &str) -> PathBuf {
    repo_root().join("rules/fix-notes").join(format!("{id}.md"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Type,
    Source,
    ParamSource,
    Sink,
    Sanitizer,
    Propagator,
    Callback,
    Decorator,
    ClassMethod,
    /// A stored-values write or read (stored cross-site scripting).
    Stored,
    /// A URL join: which argument is the base URL and which the reference.
    UrlJoin,
    /// A URL value: which fields and methods hold which part of a URL.
    UrlValue,
    /// A call that replaces or drops characters of a text.
    CharacterReplacement,
    /// A call that gives a part of a text.
    TextPart,
}

/// One row of a pack, whatever its kind.
struct Row<'a> {
    kind: Kind,
    id: &'a str,
    paths: Vec<String>,
    tests: Option<&'a AtomTests>,
    heuristic: bool,
}

fn rows(p: &SpecPack) -> Vec<Row<'_>> {
    let mut out = Vec::new();
    let row = |kind, id, paths: &OneOrMany, tests, heuristic| Row {
        kind,
        id,
        paths: paths.to_vec(),
        tests,
        heuristic,
    };
    for r in &p.types {
        out.push(row(Kind::Type, &r.id, &r.paths, None, false));
    }
    for r in &p.sources {
        out.push(row(
            Kind::Source,
            &r.id,
            &r.paths,
            Some(&r.tests),
            r.heuristic,
        ));
    }
    for r in &p.param_sources {
        out.push(Row {
            kind: Kind::ParamSource,
            id: &r.id,
            paths: Vec::new(),
            tests: Some(&r.tests),
            heuristic: true,
        });
    }
    for r in &p.sinks {
        out.push(row(
            Kind::Sink,
            &r.id,
            &r.paths,
            Some(&r.tests),
            r.heuristic,
        ));
    }
    for r in &p.sanitizers {
        out.push(row(
            Kind::Sanitizer,
            &r.id,
            &r.paths,
            Some(&r.tests),
            r.heuristic,
        ));
    }
    for r in &p.propagators {
        out.push(row(
            Kind::Propagator,
            &r.id,
            &r.paths,
            Some(&r.tests),
            false,
        ));
    }
    for r in &p.callbacks {
        let tests = (!r.tests.is_empty()).then_some(&r.tests);
        out.push(row(Kind::Callback, &r.id, &r.paths, tests, false));
    }
    for r in &p.decorators {
        out.push(row(Kind::Decorator, &r.id, &r.paths, None, false));
    }
    for r in &p.class_methods {
        out.push(row(Kind::ClassMethod, &r.id, &r.bases, None, false));
    }
    for r in &p.stored_writes {
        out.push(row(Kind::Stored, &r.id, &r.paths, Some(&r.tests), false));
    }
    for r in &p.stored_reads {
        out.push(row(Kind::Stored, &r.id, &r.paths, Some(&r.tests), false));
    }
    for r in &p.url_joins {
        out.push(row(Kind::UrlJoin, &r.id, &r.paths, Some(&r.tests), false));
    }
    for r in &p.url_values {
        out.push(row(Kind::UrlValue, &r.id, &r.paths, Some(&r.tests), false));
    }
    for r in &p.character_replacements {
        out.push(row(
            Kind::CharacterReplacement,
            &r.id,
            &r.paths,
            Some(&r.tests),
            false,
        ));
    }
    for r in &p.text_parts {
        out.push(row(Kind::TextPart, &r.id, &r.paths, Some(&r.tests), false));
    }
    out
}

fn parse(pattern: &str, context: &str) -> PathPattern {
    PathPattern::parse(pattern).unwrap_or_else(|e| panic!("{context}: {e}"))
}

/// A canonical type or parameter type must be exactly one concrete path.
fn assert_concrete(path: &str, context: &str) {
    let p = parse(path, context);
    assert!(
        p.is_exact() && p.expand_exact() == vec![path.to_string()],
        "{context}: `{path}` must be one concrete path (no wildcard or alternation)"
    );
}

/// Every concrete path an exact pattern stands for; empty for wildcard patterns.
fn concrete_paths(patterns: &[String]) -> Vec<String> {
    patterns
        .iter()
        .flat_map(|p| parse(p, "concrete_paths").expand_exact())
        .collect()
}

fn snippets(t: &AtomTests) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    for s in t.must_flow.to_vec() {
        out.push(("must_flow", s));
    }
    for s in t.must_not_flow.to_vec() {
        out.push(("must_not_flow", s));
    }
    out
}

/// Does the snippet take a tainted value from the test pack's source?
fn uses_test_source(snippet: &str) -> bool {
    let imports = snippet.lines().any(|l| {
        let l = l.trim();
        (l.starts_with("from hunterkai_test import") && l.contains("source"))
            || l == "import hunterkai_test"
    });
    imports && snippet.contains("source()")
}

/// The names a row's patterns end with (`execute` for `sqlite3.Cursor.execute`), used to check
/// that a snippet exercises the row it belongs to.
fn row_tokens(paths: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for p in paths {
        let last = p.rsplit('.').next().unwrap_or(p);
        let alts: Vec<&str> = match last.strip_prefix('{').and_then(|x| x.strip_suffix('}')) {
            Some(inner) => inner.split(',').collect(),
            None => vec![last],
        };
        for a in alts {
            let a = a.trim().trim_end_matches("()");
            if !a.is_empty() && a != "*" && a != "**" {
                out.push(a.to_string());
            }
        }
    }
    out
}

fn mentions(snippet: &str, token: &str) -> bool {
    match token {
        "__enter__" => snippet.contains("with "),
        "__aenter__" => snippet.contains("async with "),
        _ => snippet.contains(token),
    }
}

fn has_check(c: &ArgCondition) -> bool {
    c.equals.is_some()
        || c.path.is_some()
        || c.absent.is_some()
        || c.is_list.is_some()
        || c.is_concat.is_some()
        || c.is_object.is_some()
        || c.is_empty.is_some()
        || c.built_with.is_some()
}

/// The positions a sink of this class may name.
fn allowed_positions(class: VulnClass) -> &'static [SinkPosition] {
    use SinkPosition::*;
    match class {
        VulnClass::SqlInjection => &[QueryText],
        // Any: a query filter, where a value can be an operator object and a key an operator.
        VulnClass::NosqlInjection => &[PropertyName, Code, Any],
        VulnClass::CommandInjection => &[ShellString, Argv],
        VulnClass::CodeInjection => &[Code, Any],
        VulnClass::TemplateInjection => &[TemplateSource],
        VulnClass::PathTraversal => &[FilePath],
        VulnClass::Ssrf => &[UrlHost],
        VulnClass::Xxe | VulnClass::Deserialization => &[Any],
        VulnClass::OpenRedirect => &[RedirectHost],
        VulnClass::XssReflected | VulnClass::XssDom | VulnClass::XssStored => &[Html],
        VulnClass::Redos => &[RegexPattern],
        // An upload's file name inside the written path.
        VulnClass::FileUpload => &[FilePath],
        VulnClass::MassAssignment => &[PropertyName],
        _ => &[],
    }
}

#[test]
fn builtin_sets_load() {
    let set = builtin();
    assert!(set.packs().iter().any(|p| p.family == PY));
    let with_tests = SpecSet::builtin_with_test_pack().expect("shipped packs plus the test pack");
    assert!(with_tests.packs().len() > set.packs().len());
    assert!(!with_tests.sources(PY, "hunterkai_test.source()").is_empty());
}

#[test]
fn every_python_pack_is_described() {
    let packs = python_packs();
    assert!(packs.len() >= 10, "expected the full set of Python packs");
    for p in &packs {
        assert!(
            p.pack.starts_with("python/"),
            "pack `{}` must start with python/",
            p.pack
        );
        assert!(p.version >= 1, "{}: version", p.pack);
        assert!(!p.description.trim().is_empty(), "{}: description", p.pack);
        // A pack that models nothing lists the web frameworks without a model.
        if p.unmodelled_frameworks.is_empty() {
            assert!(!p.models.is_empty(), "{}: models", p.pack);
            assert!(!p.detect.is_empty(), "{}: detect", p.pack);
        }
    }
}

#[test]
fn frameworks_without_a_model_are_named_by_their_imports() {
    let set = SpecSet::builtin().expect("built-in packs load");
    let named = |module: &str, member: Option<&str>| set.unmodelled_framework(PY, module, member);
    assert_eq!(
        named("pyramid.config", Some("Configurator")),
        Some("Pyramid")
    );
    assert_eq!(named("pyramid", None), Some("Pyramid"));
    assert_eq!(named("sanic", Some("Sanic")), Some("Sanic"));
    // The server half of a library whose client half has a model.
    assert_eq!(named("aiohttp", Some("web")), Some("aiohttp.web"));
    assert_eq!(named("aiohttp.web", None), Some("aiohttp.web"));
    assert_eq!(named("aiohttp", Some("ClientSession")), None);
    assert_eq!(
        named("tornado.web", Some("RequestHandler")),
        Some("Tornado")
    );
    assert_eq!(named("tornado.template", Some("Template")), None);
    // Django Ninja by what an API is made of: a build tool's module has the same name.
    assert_eq!(named("ninja", Some("NinjaAPI")), Some("Django Ninja"));
    assert_eq!(named("ninja", Some("Router")), Some("Django Ninja"));
    assert_eq!(
        named("ninja_extra", Some("NinjaExtraAPI")),
        Some("Django Ninja")
    );
    assert_eq!(named("ninja", None), None);
    assert_eq!(named("ninja", Some("Writer")), None);
    assert_eq!(named("ninja.ninja_syntax", Some("Writer")), None);
    // A framework's own client serves no request.
    assert_eq!(named("blacksheep", Some("Application")), Some("BlackSheep"));
    assert_eq!(named("blacksheep.client", Some("ClientSession")), None);
    assert_eq!(named("blacksheep.client.pool", None), None);
    assert_eq!(named("blacksheep", Some("client")), None);
    // The servers of socket libraries. Two of the packages hold a client as well.
    assert_eq!(
        named("flask_socketio", Some("SocketIO")),
        Some("Flask-SocketIO")
    );
    assert_eq!(
        named("channels.generic.websocket", Some("WebsocketConsumer")),
        Some("Django Channels")
    );
    assert_eq!(
        named("socketio", Some("AsyncServer")),
        Some("python-socketio")
    );
    assert_eq!(named("websockets", Some("serve")), Some("websockets"));
    assert_eq!(
        named("websockets.asyncio.server", Some("serve")),
        Some("websockets")
    );
    for (module, member) in [
        ("socketio", None),
        ("socketio", Some("AsyncClient")),
        ("socketio.exceptions", Some("ConnectionError")),
        ("websockets", None),
        ("websockets", Some("connect")),
        ("websockets.asyncio.client", Some("connect")),
        ("websockets.exceptions", Some("ConnectionClosed")),
        ("starlette.websockets", Some("WebSocket")),
    ] {
        assert_eq!(named(module, member), None, "{module} {member:?}");
    }
    // Consumers of Django Channels have addresses. The others register no HTTP route.
    for (framework, routes) in [
        ("Flask-SocketIO", false),
        ("python-socketio", false),
        ("websockets", false),
        ("Django Channels", true),
        ("Pyramid", true),
    ] {
        assert_eq!(set.registers_routes(PY, framework), routes, "{framework}");
    }
    // Frameworks with a model, and modules of the same beginning.
    for module in [
        "flask",
        "django.http",
        "fastapi",
        "starlette.requests",
        "pyramids",
    ] {
        assert_eq!(named(module, None), None, "{module}");
    }
    // A framework is modelled or not: no pack detects a listed module by its own name.
    for p in python_packs() {
        for f in &p.unmodelled_frameworks {
            for m in &f.modules {
                for q in python_packs() {
                    assert!(
                        !q.detect.contains(m),
                        "{}: {m} is detected by {}",
                        f.name,
                        q.pack
                    );
                }
            }
        }
    }
}

#[test]
fn ids_are_prefixed_well_formed_and_unique() {
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    for p in python_packs() {
        for r in rows(&p) {
            assert!(
                r.id.starts_with("py."),
                "{}: id `{}` needs the py. prefix",
                p.pack,
                r.id
            );
            assert!(
                r.id.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-'),
                "{}: id `{}` uses lowercase letters, digits, dots and dashes only",
                p.pack,
                r.id
            );
            if let Some(other) = seen.insert(r.id.to_string(), p.pack.clone()) {
                panic!("id `{}` is used in {} and {}", r.id, other, p.pack);
            }
        }
    }
}

#[test]
fn every_pattern_parses() {
    for p in python_packs() {
        for r in rows(&p) {
            let context = format!("{}: {}", p.pack, r.id);
            if r.kind != Kind::ParamSource {
                assert!(!r.paths.is_empty(), "{context}: no paths");
            }
            for path in &r.paths {
                parse(path, &context);
            }
        }
        for t in &p.types {
            assert_concrete(&t.type_path, &t.id);
        }
        for s in &p.sinks {
            for c in s.when.iter().chain(&s.unless) {
                if let Some(pat) = &c.path {
                    parse(pat, &s.id);
                }
            }
        }
        for d in &p.decorators {
            for pat in &d.except_default {
                parse(pat, &d.id);
            }
            for t in &d.except_type {
                assert_concrete(t, &d.id);
            }
            for (from, to) in &d.annotation_types {
                assert_concrete(from, &d.id);
                assert_concrete(to, &d.id);
            }
            for ps in &d.params {
                if let Some(t) = &ps.type_path {
                    assert_concrete(t, &d.id);
                }
            }
            assert!(
                d.all_params.is_some() || !d.params.is_empty(),
                "{}: types or marks no parameter",
                d.id
            );
        }
        for c in &p.callbacks {
            assert!(
                !c.callbacks.is_empty() || c.callbacks_from.is_some(),
                "{}: names no callback argument",
                c.id
            );
            assert!(
                !c.params.is_empty() || !c.param_flows.is_empty(),
                "{}: says nothing of the parameters",
                c.id
            );
            for ps in &c.params {
                if let Some(t) = &ps.type_path {
                    assert_concrete(t, &c.id);
                }
                assert!(
                    ps.type_path.is_some() || ps.source.is_some(),
                    "{}: empty param",
                    c.id
                );
            }
        }
        for m in &p.class_methods {
            assert!(!m.methods.is_empty(), "{}: no methods", m.id);
            assert!(!m.params.is_empty(), "{}: no params", m.id);
            for ps in &m.params {
                if let Some(t) = &ps.type_path {
                    assert_concrete(t, &m.id);
                }
                assert!(
                    ps.type_path.is_some() || ps.source.is_some(),
                    "{}: empty param",
                    m.id
                );
            }
        }
        for ps in &p.param_sources {
            assert!(
                !ps.names.is_empty() && !ps.fields.is_empty(),
                "{}: empty",
                ps.id
            );
        }
    }
}

#[test]
fn classes_are_flow_classes() {
    for p in python_packs() {
        for s in &p.sinks {
            assert!(
                s.class.is_flow_class(),
                "{}: {} is not a flow class",
                s.id,
                s.class
            );
        }
        for s in &p.sources {
            for c in s.classes.iter().flatten() {
                assert!(c.is_flow_class(), "{}: {c} is not a flow class", s.id);
            }
        }
        for s in &p.sanitizers {
            assert!(!s.classes.is_empty(), "{}: cleans no class", s.id);
            for c in &s.classes {
                assert!(c.is_flow_class(), "{}: {c} is not a flow class", s.id);
            }
        }
    }
}

#[test]
fn sinks_name_a_position_that_fits_their_class() {
    for p in python_packs() {
        for s in &p.sinks {
            let pos = s
                .position
                .unwrap_or_else(|| panic!("{}: every Python sink names its position", s.id));
            assert!(
                allowed_positions(s.class).contains(&pos),
                "{}: position {pos:?} does not fit class {}",
                s.id,
                s.class
            );
            assert!(
                !s.dangerous_args().iter().any(ArgRef::is_result),
                "{}: `result` is not an argument",
                s.id
            );
            for c in s.when.iter().chain(&s.unless) {
                assert!(c.arg.is_some(), "{}: a condition names no argument", s.id);
                assert!(has_check(c), "{}: a condition checks nothing", s.id);
            }
        }
    }
}

/// A name that may be `..` is harmless in a path only where a call uses one file. So each callee
/// of a file path sink either uses one, as those named here do, or its row lists it with the
/// callees that work on a whole directory.
#[test]
fn file_path_sinks_say_which_callees_work_on_a_directory() {
    const ONE_FILE: &[&str] = &[
        "FileResponse",
        "copyfile",
        "hardlink_to",
        "link",
        "link_to",
        "makedirs",
        "mkdir",
        "mkfifo",
        "mknod",
        "open",
        "read_bytes",
        "read_text",
        "remove",
        "removedirs",
        "rmdir",
        "save",
        "send_file",
        "touch",
        "truncate",
        "unlink",
        "utime",
        "write_bytes",
        "write_text",
    ];
    let packs = python_packs();
    let sinks = packs.iter().flat_map(|p| &p.sinks);
    for s in sinks.filter(|s| s.class == VulnClass::PathTraversal) {
        let directories = s.whole_directory.as_ref().map(OneOrMany::to_vec);
        let directories = concrete_paths(&directories.unwrap_or_default());
        for path in concrete_paths(&s.paths.to_vec()) {
            let name = path.rsplit('.').next().unwrap_or_default();
            assert_ne!(
                ONE_FILE.contains(&name),
                directories.contains(&path),
                "{}: does `{path}` use one file or a whole directory?",
                s.id
            );
        }
    }
    let set = builtin();
    for (path, directory) in [
        ("shutil.rmtree", true),
        ("os.walk", true),
        ("pathlib.Path.iterdir", true),
        ("flask.send_from_directory", true),
        ("open", false),
        ("os.remove", false),
        ("json.loads", false),
    ] {
        let found = set.takes_directory(LangFamily::Python, path);
        assert_eq!(found, directory, "{path}");
    }
}

#[test]
fn every_python_sink_names_an_existing_fix_note() {
    for p in python_packs() {
        for s in &p.sinks {
            let path = fix_note_path(&s.fix_note);
            assert!(
                path.is_file(),
                "{}: fix note `{}` is missing ({})",
                s.id,
                s.fix_note,
                path.display()
            );
        }
    }
}

#[test]
fn fix_notes_are_complete() {
    let mut ids: BTreeSet<String> = SHARED_FIX_NOTES.iter().map(|s| s.to_string()).collect();
    for p in python_packs() {
        for s in &p.sinks {
            ids.insert(s.fix_note.clone());
        }
    }
    for id in ids {
        let path = fix_note_path(&id);
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("fix note `{id}` ({}): {e}", path.display()));
        assert!(text.starts_with("# "), "{id}: starts with a title");
        for needle in [
            "## What is wrong",
            "## How to fix",
            "## Python",
            "## JavaScript",
            "```python",
            "```js",
        ] {
            assert!(text.contains(needle), "fix note `{id}` lacks `{needle}`");
        }
        assert!(text.ends_with('\n'), "{id}: ends with a newline");
    }
}

#[test]
fn snippets_are_valid_small_python_files() {
    for p in python_packs() {
        for r in rows(&p) {
            let Some(t) = r.tests else { continue };
            for (which, snippet) in snippets(t) {
                let context = format!("{} {which}", r.id);
                let parsed =
                    hunterkai_parse::parse(Lang::Python, snippet.as_bytes(), SNIPPET_MAX_DEPTH)
                        .unwrap_or_else(|e| panic!("{context}: {e}"));
                assert!(
                    !parsed.is_partial(),
                    "{context}: the snippet is not valid Python:\n{snippet}"
                );
                assert!(snippet.ends_with('\n'), "{context}: ends with a newline");
                assert!(!snippet.contains('\t'), "{context}: uses tabs");
                assert!(
                    snippet.lines().count() <= MAX_SNIPPET_LINES,
                    "{context}: longer than {MAX_SNIPPET_LINES} lines"
                );
            }
        }
    }
}

#[test]
fn snippets_use_the_test_pack_as_the_format_requires() {
    for p in python_packs() {
        for r in rows(&p) {
            let Some(t) = r.tests else { continue };
            let flows = t.must_flow.to_vec();
            let nots = t.must_not_flow.to_vec();
            for f in &flows {
                for n in &nots {
                    assert_ne!(f.trim(), n.trim(), "{}: twin equals the flow snippet", r.id);
                }
            }
            match r.kind {
                Kind::Source | Kind::ParamSource => {
                    for s in flows.iter().chain(&nots) {
                        assert!(
                            !uses_test_source(s),
                            "{}: a source snippet must use the row's own source:\n{s}",
                            r.id
                        );
                    }
                }
                Kind::Sink => {
                    for s in flows.iter().chain(&nots) {
                        assert!(
                            uses_test_source(s),
                            "{}: take the tainted value from hunterkai_test.source():\n{s}",
                            r.id
                        );
                    }
                }
                // Sanitizers and propagators of a framework type need that framework's source
                // (no test source produces a `flask.request.args` path), so either is fine.
                _ => {}
            }
            let tokens = row_tokens(&r.paths);
            if tokens.is_empty() {
                continue;
            }
            for s in &flows {
                assert!(
                    tokens.iter().any(|tok| mentions(s, tok)),
                    "{}: the must_flow snippet uses none of {tokens:?}:\n{s}",
                    r.id
                );
            }
        }
    }
}

#[test]
fn type_rules_are_fixed_points_and_never_shadowed() {
    let set = builtin();
    for p in python_packs() {
        for t in &p.types {
            if let Some(other) = set.type_of(PY, &t.type_path) {
                assert_eq!(
                    other, t.type_path,
                    "{}: canonical type `{}` is rewritten again",
                    t.id, t.type_path
                );
            }
            for path in concrete_paths(&t.paths.to_vec()) {
                assert_eq!(
                    set.type_of(PY, &path),
                    Some(t.type_path.as_str()),
                    "{}: `{path}` is claimed by an earlier type rule",
                    t.id
                );
            }
        }
    }
}

#[test]
fn heuristic_sinks_step_aside_for_typed_sinks() {
    let packs = python_packs();
    let mut typed: Vec<(String, VulnClass)> = Vec::new();
    for p in &packs {
        for s in p.sinks.iter().filter(|s| !s.heuristic) {
            for path in concrete_paths(&s.paths.to_vec()) {
                typed.push((path, s.class));
            }
        }
    }
    for p in &packs {
        for h in p.sinks.iter().filter(|s| s.heuristic) {
            let pats: Vec<PathPattern> = h.paths.to_vec().iter().map(|x| parse(x, &h.id)).collect();
            for (path, class) in &typed {
                if *class != h.class || !pats.iter().any(|x| x.matches(path)) {
                    continue;
                }
                let receiver = path.rsplit_once('.').map(|(r, _)| r).unwrap_or("");
                let excused = h.unless.iter().any(|c| {
                    c.arg.as_ref().is_some_and(ArgRef::is_receiver)
                        && c.path
                            .as_deref()
                            .is_some_and(|x| parse(x, &h.id).matches(receiver))
                });
                assert!(
                    excused,
                    "heuristic sink {} also matches the typed sink path `{path}`; \
                     add an `unless` on the receiver type `{receiver}`",
                    h.id
                );
            }
        }
    }
}

#[test]
fn heuristic_sources_do_not_match_typed_sources() {
    let packs = python_packs();
    let mut typed = Vec::new();
    for p in &packs {
        for s in p.sources.iter().filter(|s| !s.heuristic) {
            typed.extend(concrete_paths(&s.paths.to_vec()));
        }
    }
    for p in &packs {
        for r in rows(p)
            .into_iter()
            .filter(|r| r.kind == Kind::Source && r.heuristic)
        {
            for x in &r.paths {
                let pat = parse(x, r.id);
                for path in &typed {
                    assert!(!pat.matches(path), "{}: `{x}` also matches `{path}`", r.id);
                }
            }
        }
    }
}

fn ids<'a>(atoms: impl IntoIterator<Item = &'a str>) -> Vec<&'a str> {
    let mut v: Vec<&str> = atoms.into_iter().collect();
    v.sort_unstable();
    v
}

/// Follow representative API paths through type rules into sinks, sources, sanitizers and
/// propagators, the way the binder does for real code.
#[test]
fn representative_paths_resolve() {
    let set = builtin();

    let types: &[(&str, &str)] = &[
        ("sqlite3.connect()", "sqlite3.Connection"),
        ("sqlite3.Connection.__enter__()", "sqlite3.Connection"),
        ("sqlite3.Connection.cursor()", "sqlite3.Cursor"),
        ("pathlib.Path()", "pathlib.Path"),
        ("pathlib.Path.joinpath()", "pathlib.Path"),
        ("pathlib.PurePath", "pathlib.Path"),
        ("tarfile.open()", "tarfile.TarFile"),
        ("tarfile.TarFile.__enter__()", "tarfile.TarFile"),
        ("hashlib.sha256()", "hashlib.Hash"),
        ("re.compile()", "re.Pattern"),
        ("re.Pattern.match()", "re.Match"),
        ("flask.Flask()", "flask.Flask"),
        ("flask.Blueprint()", "flask.Blueprint"),
        ("werkzeug.wrappers.Request", "flask.Request"),
        ("flask.Flask.jinja_env", "jinja2.Environment"),
        ("markupsafe.Markup()", "markupsafe.Markup"),
        (
            "django.views.generic.ListView.request",
            "django.http.HttpRequest",
        ),
        (
            "rest_framework.viewsets.ModelViewSet.request",
            "rest_framework.request.Request",
        ),
        (
            "django.db.connection.cursor()",
            "django.db.backends.utils.CursorWrapper",
        ),
        (
            "django.db.connections.default.cursor()",
            "django.db.backends.utils.CursorWrapper",
        ),
        ("django.db.models.Manager()", "django.db.models.Manager"),
        (
            "django.db.models.Manager.filter()",
            "django.db.models.QuerySet",
        ),
        (
            "django.core.handlers.wsgi.WSGIRequest",
            "django.http.HttpRequest",
        ),
        ("fastapi.FastAPI()", "fastapi.FastAPI"),
        ("fastapi.APIRouter()", "fastapi.APIRouter"),
        ("fastapi.Request", "starlette.requests.Request"),
        ("fastapi.UploadFile", "starlette.datastructures.UploadFile"),
        ("sqlalchemy.create_engine()", "sqlalchemy.engine.Engine"),
        (
            "sqlalchemy.engine.Engine.connect()",
            "sqlalchemy.engine.Connection",
        ),
        (
            "sqlalchemy.engine.Connection.__enter__()",
            "sqlalchemy.engine.Connection",
        ),
        (
            "sqlalchemy.orm.ScopedSession.connection()",
            "sqlalchemy.engine.Connection",
        ),
        (
            "sqlalchemy.ext.asyncio.AsyncSession.connection()",
            "sqlalchemy.ext.asyncio.AsyncConnection",
        ),
        (
            "sqlalchemy.orm.sessionmaker()",
            "sqlalchemy.orm.SessionFactory",
        ),
        ("sqlalchemy.orm.SessionFactory()", "sqlalchemy.orm.Session"),
        ("sqlalchemy.orm.Session()", "sqlalchemy.orm.Session"),
        (
            "sqlalchemy.ext.asyncio.async_sessionmaker()",
            "sqlalchemy.ext.asyncio.AsyncSessionFactory",
        ),
        (
            "sqlalchemy.ext.asyncio.AsyncSessionFactory()",
            "sqlalchemy.ext.asyncio.AsyncSession",
        ),
        (
            "flask_sqlalchemy.SQLAlchemy()",
            "flask_sqlalchemy.SQLAlchemy",
        ),
        (
            "flask_sqlalchemy.SQLAlchemy.session",
            "sqlalchemy.orm.ScopedSession",
        ),
        ("sqlmodel.Session", "sqlalchemy.orm.Session"),
        ("psycopg2.connect()", "psycopg2.extensions.connection"),
        (
            "psycopg2.extensions.connection.cursor()",
            "psycopg2.extensions.cursor",
        ),
        (
            "psycopg2.extensions.cursor.__enter__()",
            "psycopg2.extensions.cursor",
        ),
        ("psycopg.connect()", "psycopg.Connection"),
        ("pymysql.connect()", "pymysql.connections.Connection"),
        (
            "pymysql.connections.Connection.cursor()",
            "pymysql.cursors.Cursor",
        ),
        (
            "mysql.connector.connect()",
            "mysql.connector.connection.MySQLConnection",
        ),
        ("asyncpg.connect()", "asyncpg.Connection"),
        ("aiosqlite.connect()", "aiosqlite.Connection"),
        ("pymongo.MongoClient()", "pymongo.MongoClient"),
        ("pymongo.MongoClient.__enter__()", "pymongo.MongoClient"),
        ("pymongo.MongoClient.inventory", "pymongo.database.Database"),
        (
            "pymongo.database.Database.products",
            "pymongo.collection.Collection",
        ),
        (
            "motor.motor_asyncio.AsyncIOMotorDatabase.products",
            "motor.motor_asyncio.AsyncIOMotorCollection",
        ),
        ("requests.Session()", "requests.Session"),
        ("httpx.AsyncClient()", "httpx.AsyncClient"),
        (
            "aiohttp.ClientSession.__aenter__()",
            "aiohttp.ClientSession",
        ),
        ("urllib3.PoolManager()", "urllib3.PoolManager"),
        ("jinja2.Environment()", "jinja2.Environment"),
        (
            "jinja2.sandbox.SandboxedEnvironment()",
            "jinja2.sandbox.SandboxedEnvironment",
        ),
        ("typer.Typer()", "typer.Typer"),
        ("click.group()()", "click.Group"),
        ("bleach.Cleaner()", "bleach.sanitizer.Cleaner"),
    ];
    for (path, ty) in types {
        assert_eq!(set.type_of(PY, path), Some(*ty), "type of `{path}`");
    }

    let sinks: &[(&str, &str)] = &[
        ("eval", "py.builtins.eval-exec"),
        ("builtins.exec", "py.builtins.eval-exec"),
        ("open", "py.builtins.open"),
        ("os.system", "py.stdlib.shell-command"),
        ("subprocess.run", "py.stdlib.subprocess-shell"),
        ("subprocess.run", "py.stdlib.subprocess-argv"),
        ("os.execvp", "py.stdlib.process-spawn"),
        ("shutil.move", "py.stdlib.file-copy-move"),
        ("sqlite3.Cursor.execute", "py.stdlib.sqlite3-execute"),
        ("pathlib.Path.read_text", "py.stdlib.pathlib-file"),
        ("?.read_text", "py.stdlib.pathlib-heuristic"),
        ("tarfile.TarFile.extractall", "py.stdlib.tarfile-extract"),
        ("pickle.loads", "py.stdlib.pickle-load"),
        ("urllib.request.urlopen", "py.stdlib.urllib-request"),
        ("http.client.HTTPSConnection", "py.stdlib.http-client"),
        ("importlib.import_module", "py.stdlib.dynamic-import"),
        ("re.compile", "py.stdlib.regex-pattern"),
        (
            "flask.render_template_string",
            "py.flask.render-template-string",
        ),
        ("flask.redirect", "py.flask.redirect"),
        ("flask.Flask.redirect", "py.flask.redirect"),
        ("flask.send_file", "py.flask.send-file"),
        ("flask.request.files.document.save", "py.flask.file-save"),
        ("flask.request.files.get().save", "py.flask.file-save"),
        ("markupsafe.Markup", "py.flask.markup"),
        ("flask.make_response", "py.flask.response-body"),
        ("django.db.models.Manager.raw", "py.django.raw"),
        ("?.objects.raw", "py.django.raw-heuristic"),
        ("django.db.models.QuerySet.extra", "py.django.extra"),
        ("?.objects.filter().extra", "py.django.extra-heuristic"),
        (
            "django.db.backends.utils.CursorWrapper.execute",
            "py.django.cursor-execute",
        ),
        ("django.utils.safestring.mark_safe", "py.django.mark-safe"),
        ("django.shortcuts.redirect", "py.django.redirect"),
        (
            "django.template.Engine.from_string",
            "py.django.template-from-string",
        ),
        ("fastapi.responses.RedirectResponse", "py.fastapi.redirect"),
        (
            "starlette.responses.HTMLResponse",
            "py.fastapi.html-response",
        ),
        ("fastapi.responses.FileResponse", "py.fastapi.file-response"),
        ("fastapi.Response", "py.fastapi.html-media-type"),
        ("starlette.responses.Response", "py.fastapi.html-media-type"),
        ("sqlalchemy.text", "py.db.sqlalchemy-text"),
        ("sqlalchemy.orm.Session.execute", "py.db.sqlalchemy-execute"),
        (
            "sqlalchemy.orm.ScopedSession.execute",
            "py.db.sqlalchemy-execute",
        ),
        ("?.execute", "py.db.execute-heuristic"),
        (
            "psycopg2.extensions.cursor.execute",
            "py.db.psycopg2-execute",
        ),
        ("psycopg.AsyncCursor.execute", "py.db.psycopg-execute"),
        ("pymysql.cursors.Cursor.execute", "py.db.mysql-execute"),
        ("asyncpg.Connection.fetchrow", "py.db.asyncpg-execute"),
        (
            "pymongo.collection.Collection.find_one",
            "py.db.mongo-operator-injection",
        ),
        ("pymongo.collection.Collection.find", "py.db.mongo-where"),
        ("requests.get", "py.http.requests"),
        ("requests.Session.request", "py.http.requests-request"),
        ("requests.Request", "py.http.requests-request"),
        ("httpx.AsyncClient.get", "py.http.httpx"),
        ("httpx.Request", "py.http.httpx-request"),
        ("urllib3.PoolManager.request", "py.http.urllib3"),
        ("aiohttp.ClientSession.get", "py.http.aiohttp"),
        ("yaml.load", "py.serialization.yaml-load"),
        ("yaml.full_load", "py.serialization.yaml-full-load"),
        ("torch.load", "py.serialization.torch-load"),
        ("numpy.load", "py.serialization.numpy-load"),
        (
            "jinja2.Environment.from_string",
            "py.templates.jinja2-from-string",
        ),
        ("mako.template.Template", "py.templates.mako-template"),
        ("lxml.etree.fromstring", "py.xml.lxml-default-parser"),
    ];
    for (path, id) in sinks {
        let found = ids(set.call_sinks(PY, path).iter().map(|s| s.id.as_str()));
        assert!(
            found.contains(id),
            "call sinks of `{path}`: {found:?}, expected {id}"
        );
    }
    assert!(set.call_sinks(PY, "?.execute").iter().all(|s| s.heuristic));
    assert!(
        set.call_sinks(PY, "?.objects.raw")
            .iter()
            .all(|s| s.heuristic)
    );

    let sources: &[(&str, &str)] = &[
        ("input()", "py.builtins.input"),
        ("sys.argv", "py.stdlib.argv"),
        ("os.environ", "py.stdlib.environment"),
        ("os.getenv()", "py.stdlib.environment"),
        ("flask.request.args", "py.flask.request-params"),
        ("flask.Request.form", "py.flask.request-params"),
        ("flask.request.get_json()", "py.flask.request-body"),
        (
            "flask.request.files.document.filename",
            "py.flask.upload-filename",
        ),
        ("flask.request.cookies", "py.flask.request-cookies"),
        ("flask.request.referrer", "py.flask.request-headers"),
        ("flask.request.environ.QUERY_STRING", "py.flask.request-url"),
        ("django.http.HttpRequest.GET", "py.django.request-data"),
        ("django.http.HttpRequest.META", "py.django.request-headers"),
        (
            "rest_framework.request.Request.headers",
            "py.django.request-headers",
        ),
        ("django.http.HttpRequest.body", "py.django.request-body"),
        (
            "rest_framework.request.Request.data",
            "py.django.drf-request",
        ),
        ("?.request.query_params", "py.django.view-request-heuristic"),
        (
            "starlette.requests.Request.query_params",
            "py.fastapi.request-params",
        ),
        (
            "starlette.requests.Request.json()",
            "py.fastapi.request-body",
        ),
        (
            "starlette.datastructures.UploadFile.filename",
            "py.fastapi.upload-filename",
        ),
        (
            "starlette.websockets.WebSocket.receive_text()",
            "py.fastapi.websocket",
        ),
        (
            "starlette.websockets.WebSocket.iter_json()",
            "py.fastapi.websocket",
        ),
        ("click.prompt()", "py.cli.prompt"),
    ];
    for (path, id) in sources {
        let found = ids(set.sources(PY, path).iter().map(|s| s.id.as_str()));
        assert!(
            found.contains(id),
            "sources of `{path}`: {found:?}, expected {id}"
        );
    }
    for path in [
        "flask.request.method",
        "flask.request.remote_addr",
        "django.http.HttpRequest.method",
        "starlette.requests.Request.app",
        "hunterkai_test.source()",
    ] {
        assert!(set.sources(PY, path).is_empty(), "`{path}` is not a source");
    }

    let sanitizers: &[(&str, &str)] = &[
        ("int", "py.builtins.numeric-conversion"),
        ("builtins.len", "py.builtins.numeric-conversion"),
        ("os.path.basename", "py.stdlib.basename"),
        ("shlex.quote", "py.stdlib.shell-quote"),
        ("html.escape", "py.stdlib.html-escape"),
        ("re.escape", "py.stdlib.regex-escape"),
        ("fnmatch.translate", "py.stdlib.fnmatch-translate"),
        ("hashlib.Hash.hexdigest", "py.stdlib.hex-digest"),
        ("werkzeug.utils.secure_filename", "py.flask.secure-filename"),
        ("markupsafe.escape", "py.flask.markup-escape"),
        ("markupsafe.Markup.format", "py.flask.markup-format"),
        ("flask.url_for", "py.flask.url-for"),
        ("flask.jsonify", "py.flask.safe-response"),
        ("django.utils.html.escape", "py.django.html-escape"),
        ("django.urls.reverse", "py.django.reverse"),
        ("psycopg2.sql.Identifier", "py.db.psycopg-sql-compose"),
        ("decimal.Decimal", "py.stdlib.parsed-value"),
        ("datetime.date.fromisoformat", "py.stdlib.parsed-value"),
        ("datetime.datetime.strptime", "py.stdlib.parsed-value"),
        ("bleach.clean", "py.html.allowlist-sanitizer"),
        (
            "bleach.sanitizer.Cleaner.clean",
            "py.html.allowlist-sanitizer",
        ),
        ("nh3.clean", "py.html.allowlist-sanitizer"),
    ];
    for (path, id) in sanitizers {
        let found = ids(set.sanitizers(PY, path).iter().map(|s| s.id.as_str()));
        assert!(
            found.contains(id),
            "sanitizers of `{path}`: {found:?}, expected {id}"
        );
    }
    let basename = &set.sanitizers(PY, "os.path.basename")[0];
    assert_eq!(basename.classes, vec![VulnClass::PathTraversal]);
    // A number or a parsed value can still pick an internal host.
    for path in ["int", "decimal.Decimal"] {
        let numeric = &set.sanitizers(PY, path)[0];
        assert!(!numeric.classes.contains(&VulnClass::Ssrf), "{path}");
    }
    // Helpers that only look like sanitizers are not modelled as sanitizers.
    for path in ["bleach.linkify", "urllib.parse.quote", "os.path.normpath"] {
        assert!(
            set.sanitizers(PY, path).is_empty(),
            "`{path}` is not a sanitizer"
        );
    }

    let propagators: &[(&str, &str)] = &[
        ("?.strip", "py.builtins.str-transform"),
        ("?.translate", "py.builtins.str-translate"),
        ("flask.request.args.get", "py.builtins.mapping-get"),
        ("os.environ.get", "py.builtins.mapping-get"),
        ("?.append", "py.builtins.container-add"),
        ("?.__enter__", "py.builtins.context-enter"),
        ("str", "py.builtins.conversion"),
        ("os.path.join", "py.builtins.str-join"),
        ("os.path.join", "py.stdlib.os-path"),
        ("json.loads", "py.stdlib.data-transform"),
        ("re.Match.group", "py.stdlib.regex-functions"),
        ("pathlib.Path", "py.stdlib.pathlib-new"),
        ("tarfile.open", "py.stdlib.archive-open"),
        ("flask.request.args.getlist", "py.flask.multidict-read"),
        (
            "django.http.HttpRequest.GET.getlist",
            "py.django.querydict-read",
        ),
        (
            "starlette.requests.Request.query_params.getlist",
            "py.fastapi.multidict-read",
        ),
    ];
    for (path, id) in propagators {
        let found = ids(set.propagators(PY, path).iter().map(|s| s.id.as_str()));
        assert!(
            found.contains(id),
            "propagators of `{path}`: {found:?}, expected {id}"
        );
    }

    let decorators: &[(&str, &str)] = &[
        ("flask.Flask.route", "py.flask.route"),
        ("flask.Blueprint.post", "py.flask.route"),
        ("fastapi.FastAPI.get", "py.fastapi.route"),
        ("fastapi.APIRouter.websocket", "py.fastapi.route"),
        (
            "rest_framework.decorators.api_view",
            "py.django.drf-api-view",
        ),
        ("rest_framework.decorators.action", "py.django.drf-action"),
        (
            "django.contrib.auth.decorators.login_required",
            "py.django.view-decorators",
        ),
        (
            "django.views.decorators.http.require_POST",
            "py.django.view-decorators",
        ),
        ("fastapi.FastAPI.middleware", "py.fastapi.request-hooks"),
        ("typer.Typer.command", "py.cli.typer-command"),
        ("click.command", "py.cli.click-command"),
        ("click.Group.command", "py.cli.click-command"),
    ];
    for (path, id) in decorators {
        let found = ids(set.decorators(PY, path).iter().map(|s| s.id.as_str()));
        assert!(
            found.contains(id),
            "decorators of `{path}`: {found:?}, expected {id}"
        );
    }
    // Dependencies are not request data; neither are values FastAPI checks (`checked_types`).
    let fastapi = &set.decorators(PY, "fastapi.FastAPI.post")[0];
    for default in ["fastapi.Depends()", "fastapi.Security()"] {
        assert!(
            fastapi
                .except_default
                .iter()
                .any(|p| parse(p, "golden").matches(default)),
            "{default} is excluded"
        );
    }
    assert!(fastapi.except_checked_types);
    let checked = set.checked_types(PY);
    for ty in [
        "int",
        "uuid.UUID",
        "datetime.datetime",
        "typing.Literal",
        "pydantic.UUID4",
        "pydantic.types.PositiveInt",
        "pydantic.conint()",
    ] {
        assert!(checked.is_type(ty), "{ty} is checked");
    }
    // Types that keep the text of their input, or let the client choose an address.
    for ty in [
        "str",
        "pathlib.Path",
        "pydantic.constr()",
        "pydantic.HttpUrl",
        "pydantic.EmailStr",
        "pydantic.IPvAnyAddress",
        "pydantic.SecretStr",
    ] {
        assert!(!checked.is_type(ty), "{ty} may hold any text");
    }
    assert!(checked.is_enumeration("enum.StrEnum") && checked.is_model("pydantic.BaseModel"));
    // Database and client handles can only come from a dependency, also through Annotated.
    for handle in [
        "sqlalchemy.ext.asyncio.AsyncSession",
        "sqlalchemy.ext.asyncio.AsyncEngine",
        "httpx.AsyncClient",
        "redis.asyncio.Redis",
    ] {
        assert!(
            fastapi.except_type.iter().any(|t| t == handle),
            "{handle} is excluded"
        );
    }
    assert_eq!(
        fastapi
            .annotation_types
            .get("fastapi.Request")
            .map(String::as_str),
        Some("starlette.requests.Request")
    );

    let callbacks: &[(&str, &str)] = &[
        ("django.urls.path", "py.django.url-route"),
        ("django.urls.re_path", "py.django.url-route"),
        ("flask.Flask.add_url_rule", "py.flask.add-url-rule"),
        ("starlette.routing.Route", "py.fastapi.starlette-route"),
        (
            "starlette.routing.WebSocketRoute",
            "py.fastapi.starlette-websocket-route",
        ),
        ("typer.run", "py.cli.typer-run"),
    ];
    for (path, id) in callbacks {
        let found = ids(set.callbacks(PY, path).iter().map(|s| s.id.as_str()));
        assert!(
            found.contains(id),
            "callbacks of `{path}`: {found:?}, expected {id}"
        );
    }

    let class_methods: &[(&str, &str)] = &[
        ("django.views.View", "py.django.view-methods"),
        ("django.views.generic.ListView", "py.django.view-methods"),
        ("rest_framework.views.APIView", "py.django.drf-view-methods"),
        (
            "rest_framework.viewsets.ModelViewSet",
            "py.django.drf-view-methods",
        ),
        ("flask.views.MethodView", "py.flask.method-view"),
        (
            "django.utils.deprecation.MiddlewareMixin",
            "py.django.middleware",
        ),
        (
            "starlette.endpoints.HTTPEndpoint",
            "py.fastapi.starlette-http-endpoint",
        ),
        (
            "starlette.endpoints.WebSocketEndpoint",
            "py.fastapi.starlette-websocket-endpoint",
        ),
        (
            "starlette.endpoints.WebSocketEndpoint",
            "py.fastapi.starlette-websocket-message",
        ),
    ];
    for (path, id) in class_methods {
        let found = ids(set.class_methods(PY, path).iter().map(|s| s.id.as_str()));
        assert!(
            found.contains(id),
            "class methods of `{path}`: {found:?}, expected {id}"
        );
    }
    // A view that overrides dispatch() receives the request there too.
    let views = &set.class_methods(PY, "django.views.View")[0];
    assert!(views.methods.iter().any(|m| m == "dispatch"));

    // Command-line parameters are cli data, not remote user input.
    for path in ["typer.Typer.command", "click.command"] {
        let rule = &set.decorators(PY, path)[0];
        assert_eq!(rule.all_params, Some(SourceLabel::Cli), "{path}");
    }

    for (module, pack) in [
        ("flask", "python/flask"),
        ("rest_framework.views", "python/django"),
        ("mysql.connector.cursor", "python/db"),
        ("sqlalchemy.orm", "python/db"),
        ("yaml", "python/serialization"),
        ("lxml.etree", "python/xml"),
        ("zipfile", "python/stdlib"),
        ("google.cloud.storage", "python/object-storage"),
        ("azure.storage.blob.aio", "python/object-storage"),
        ("boto3", "python/object-storage"),
        ("typer", "python/cli"),
        ("authlib.jose", "python/signed-tokens"),
    ] {
        assert!(
            set.packs_detected_by(PY, module).contains(&pack),
            "importing `{module}` should detect {pack}"
        );
    }
    // The clients of a library whose tokens a pack models have no model.
    let clients = set.packs_detected_by(PY, "authlib.integrations.flask_client");
    assert!(clients.is_empty(), "{clients:?}");
}

/// URL joins name their base and reference as the library documents them.
#[test]
fn url_joins_name_the_base_and_the_reference() {
    let set = builtin();
    let rule = set
        .url_join(PY, "urllib.parse.urljoin")
        .expect("urljoin is a URL join");
    let base = rule.base.as_ref().expect("urljoin has a base");
    assert_eq!(
        (&base.arg, &rule.reference.arg),
        (&ArgRef::Pos(0), &ArgRef::Pos(1))
    );
    assert_eq!(base.keyword.as_deref(), Some("base"));
    assert_eq!(rule.reference.keyword.as_deref(), Some("url"));
    // Without a base: the URL its argument, or the value the method is called on, holds.
    for path in [
        "str",
        "builtins.str",
        "urllib.parse.urlsplit",
        "urllib.parse.urlparse",
        "urllib.parse.urlunsplit",
    ] {
        let rule = set.url_join(PY, path).unwrap_or_else(|| panic!("{path}"));
        assert!(rule.base.is_none(), "{path}");
        assert_eq!(rule.reference.arg, ArgRef::Pos(0), "{path}");
    }
    let text = set
        .url_join(PY, "urllib.parse.urlparse()._replace().geturl")
        .expect("geturl");
    assert!(text.base.is_none() && text.reference.arg.is_receiver());
    for path in ["urllib.parse.quote", "posixpath.join", "repr", "?.geturl"] {
        assert!(set.url_join(PY, path).is_none(), "{path}");
    }
}

/// What the library rows say a call hands back, as each library documents it: awaitable
/// wrappers return what they wrap, an archive member comes from the archive, a DML statement
/// carries what it writes, a stored object's content comes from its store and not its key, and a
/// finder's rows are stored data.
#[test]
fn library_results_follow_the_documentation() {
    let set = builtin();
    let propagator = |path: &str, id: &str| {
        set.propagators(PY, path)
            .into_iter()
            .find(|p| p.id == id)
            .unwrap_or_else(|| panic!("`{path}` is modelled by {id}"))
            .clone()
    };
    for path in [
        "asyncio.wait_for",
        "asyncio.shield",
        "asyncio.ensure_future",
        "asyncio.tasks.create_task",
        "asyncio.wait",
        "asyncio.as_completed",
        "asyncio.run",
        "asyncio.runners.run",
    ] {
        let p = propagator(path, "py.stdlib.asyncio-awaitables");
        assert!(p.from.contains(&ArgRef::Pos(0)), "{path}: by position");
        for keyword in [
            "aw",
            "fut",
            "arg",
            "obj",
            "coro",
            "coro_or_future",
            "aws",
            "fs",
            "main",
        ] {
            assert!(
                p.from.contains(&ArgRef::Name(keyword.into())),
                "{path}: the awaitable by its keyword `{keyword}`"
            );
        }
        for keyword in ["timeout", "name", "context", "loop", "return_when", "debug"] {
            assert!(
                !p.from.contains(&ArgRef::Name(keyword.into())),
                "{path}: `{keyword}` stays out"
            );
        }
        assert!(!p.from.iter().any(ArgRef::is_all), "{path}");
    }
    let gather = propagator("asyncio.gather", "py.stdlib.asyncio-gather");
    assert!(gather.from.iter().all(ArgRef::is_all));
    for path in [
        "asyncio.to_thread",
        "asyncio.AbstractEventLoop.run_in_executor",
    ] {
        assert!(
            set.propagators(PY, path).is_empty(),
            "`{path}` keeps the default rule"
        );
    }
    for path in [
        "zipfile.ZipFile.read",
        "zipfile.ZipFile.open",
        "tarfile.TarFile.extractfile",
    ] {
        let p = propagator(path, "py.stdlib.archive-member");
        assert!(
            p.from.iter().all(ArgRef::is_receiver),
            "{path}: the member name stays out"
        );
    }
    for (path, ty) in [
        ("zipfile.ZipFile()", "zipfile.ZipFile"),
        ("zipfile.ZipFile.__enter__()", "zipfile.ZipFile"),
        ("sqlalchemy.update()", "sqlalchemy.sql.expression.Update"),
        ("sqlmodel.delete()", "sqlalchemy.sql.expression.Delete"),
        (
            "sqlalchemy.sql.expression.insert()",
            "sqlalchemy.sql.expression.Insert",
        ),
        (
            "sqlalchemy.sql.expression.Update.where()",
            "sqlalchemy.sql.expression.Update",
        ),
        (
            "sqlalchemy.sql.expression.Insert.values()",
            "sqlalchemy.sql.expression.Insert",
        ),
        (
            "google.cloud.storage.Client()",
            "google.cloud.storage.Client",
        ),
        (
            "google.cloud.storage.Client.bucket()",
            "google.cloud.storage.Bucket",
        ),
        (
            "google.cloud.storage.Bucket.blob()",
            "google.cloud.storage.Blob",
        ),
        (
            "azure.storage.blob.BlobServiceClient.get_container_client()",
            "azure.storage.blob.ContainerClient",
        ),
        (
            "azure.storage.blob.ContainerClient.get_blob_client()",
            "azure.storage.blob.BlobClient",
        ),
        (
            "azure.storage.blob.aio.ContainerClient.from_container_url()",
            "azure.storage.blob.aio.ContainerClient",
        ),
        ("boto3.client()", "botocore.client.BaseClient"),
        (
            "boto3.session.Session.client()",
            "botocore.client.BaseClient",
        ),
        (
            "aiobotocore.client.AioBaseClient.__aenter__()",
            "aiobotocore.client.AioBaseClient",
        ),
    ] {
        assert_eq!(set.type_of(PY, path), Some(ty), "type of `{path}`");
    }
    for path in [
        "sqlalchemy.sql.expression.Update.where",
        "sqlalchemy.sql.expression.Delete.filter_by",
        "sqlalchemy.sql.expression.Update.returning",
    ] {
        let p = propagator(path, "py.db.sqlalchemy-dml-criteria");
        assert!(
            p.from.iter().all(ArgRef::is_receiver),
            "{path}: compared values are bound parameters"
        );
    }
    for path in [
        "sqlalchemy.sql.expression.Update.values",
        "sqlalchemy.sql.expression.Insert.values",
    ] {
        let p = propagator(path, "py.db.sqlalchemy-dml-values");
        assert!(
            p.from.iter().any(ArgRef::is_all),
            "{path}: written values flow"
        );
    }
    // A content read that names its key passes on the store (client, bucket, container) and
    // not the key; nothing clears any class, since a requested store can hold anything.
    for (path, id, from) in [
        (
            "botocore.client.BaseClient.get_object",
            "py.object-storage.s3-object-content",
            vec![
                ArgRef::Name("receiver".into()),
                ArgRef::Name("Bucket".into()),
            ],
        ),
        (
            "aiobotocore.client.AioBaseClient.get_object",
            "py.object-storage.s3-object-content",
            vec![
                ArgRef::Name("receiver".into()),
                ArgRef::Name("Bucket".into()),
            ],
        ),
        (
            "azure.storage.blob.ContainerClient.download_blob",
            "py.object-storage.container-blob-content",
            vec![ArgRef::Name("receiver".into())],
        ),
        (
            "azure.storage.blob.aio.ContainerClient.download_blob",
            "py.object-storage.container-blob-content",
            vec![ArgRef::Name("receiver".into())],
        ),
    ] {
        assert_eq!(propagator(path, id).from, from, "{path}");
        assert!(
            set.sanitizers(PY, path).is_empty(),
            "`{path}` clears nothing"
        );
    }
    // The handle of a stored object holds its key and its store together, so it and the content
    // read through it keep the default rule.
    for path in [
        "google.cloud.storage.Bucket.blob",
        "google.cloud.storage.Blob.download_as_bytes",
        "google.cloud.storage.Blob.download_as_text",
        "azure.storage.blob.ContainerClient.get_blob_client",
        "azure.storage.blob.BlobClient.download_blob",
        "azure.storage.blob.aio.BlobClient.download_blob",
        "botocore.client.BaseClient.generate_presigned_url",
    ] {
        assert!(
            set.sanitizers(PY, path).is_empty() && set.propagators(PY, path).is_empty(),
            "`{path}` is not modelled"
        );
    }
    for path in [
        "sqlalchemy.orm.Session.get",
        "sqlalchemy.sql.expression.Select.where",
        "django.db.models.QuerySet.get",
    ] {
        assert!(
            set.sanitizers(PY, path)
                .iter()
                .any(|s| s.classes.contains(&VulnClass::FileUpload)),
            "`{path}` loads database data for file uploads too"
        );
    }
}

/// Safe forms of the modelled APIs resolve to no sink at all.
#[test]
fn safe_apis_are_not_sinks() {
    let set = builtin();
    for path in [
        "ast.literal_eval",
        "json.loads",
        "yaml.safe_load",
        "html.escape",
        "shlex.quote",
        "os.path.join",
        "subprocess.list2cmdline",
        "zipfile.ZipFile.extractall",
        "xml.etree.ElementTree.fromstring",
        "defusedxml.ElementTree.fromstring",
        "jinja2.sandbox.SandboxedEnvironment.from_string",
        "flask.render_template",
        "flask.url_for",
        "flask.jsonify",
        "django.shortcuts.render",
        "django.utils.html.escape",
        "starlette.responses.JSONResponse",
        "starlette.responses.PlainTextResponse",
        "markupsafe.Markup.format",
        "sqlalchemy.select",
        "pymongo.collection.Collection.insert_one",
        "pickle.dumps",
        "torch.save",
        "secrets.token_hex",
    ] {
        let found = ids(set.call_sinks(PY, path).iter().map(|s| s.id.as_str()));
        assert!(
            found.is_empty(),
            "`{path}` is safe but matches sinks {found:?}"
        );
    }
}

/// A small pack that loads; the hostile-input test below breaks it one way at a time.
const REFERENCE_PACK: &str = r#"
pack: python/demo
family: python
version: 1
models: [demo]
detect: [demo]
sinks:
  - id: py.demo.run
    paths: ["demo.Conn.run", "**.run_raw"]
    class: sql-injection
    args: [0, sql]
    position: query-text
    fix_note: sql-parameterize
    tests:
      must_flow: "x"
      must_not_flow: "y"
"#;

/// Packs are data that must fail loudly: a misspelt field, an unknown class or position, a
/// missing fix note, a duplicate id or name, a bad pattern, deep nesting or an alias bomb is an
/// error from the loader, never a panic, a hang or a silently ignored row.
#[test]
fn malformed_and_hostile_packs_are_rejected() {
    let reference = hunterkai_specs::parse_pack("reference.yaml", REFERENCE_PACK)
        .expect("the reference pack parses");
    SpecSet::new(vec![reference.clone()]).expect("the reference pack validates");

    let nested = format!(
        "{REFERENCE_PACK}description: {}{}\n",
        "[".repeat(2_000),
        "]".repeat(2_000)
    );
    let mut bomb = String::from("pack: python/bomb\nfamily: python\nversion: 1\nmodels:\n");
    bomb.push_str("  - &l0 [x, x, x, x, x, x, x, x, x, x]\n");
    for level in 1..10 {
        let prev = level - 1;
        bomb.push_str(&format!(
            "  - &l{level} [*l{prev}, *l{prev}, *l{prev}, *l{prev}, *l{prev}, *l{prev}, \
             *l{prev}, *l{prev}, *l{prev}, *l{prev}]\n"
        ));
    }
    let unparsable = [
        (
            "a misspelt field",
            REFERENCE_PACK.replace("must_not_flow:", "must_not_flows:"),
        ),
        (
            "an unknown class",
            REFERENCE_PACK.replace("sql-injection", "sql-injecton"),
        ),
        (
            "an unknown position",
            REFERENCE_PACK.replace("query-text", "query-txt"),
        ),
        (
            "a missing fix note",
            REFERENCE_PACK.replace("    fix_note: sql-parameterize\n", ""),
        ),
        (
            "an unknown family",
            REFERENCE_PACK.replace("family: python", "family: cobol"),
        ),
        ("deep nesting", nested),
        ("an alias bomb", bomb),
        ("an empty document", String::new()),
        ("binary noise", "\u{0}\u{1}\u{fffd}:\n  - [".to_string()),
    ];
    for (what, yaml) in &unparsable {
        assert!(
            hunterkai_specs::parse_pack("hostile.yaml", yaml).is_err(),
            "{what} must not parse"
        );
    }

    let invalid = [
        (
            "an empty id",
            REFERENCE_PACK.replace("id: py.demo.run", "id: \"\""),
        ),
        (
            "an id with a space",
            REFERENCE_PACK.replace("id: py.demo.run", "id: py.demo run"),
        ),
        (
            "an empty segment",
            REFERENCE_PACK.replace("demo.Conn.run", "demo..run"),
        ),
        (
            "a wildcard inside a segment",
            REFERENCE_PACK.replace("**.run_raw", "**.run_*"),
        ),
        (
            "an unclosed alternative",
            REFERENCE_PACK.replace("**.run_raw", "demo.{run,exec"),
        ),
        (
            "a missing must_not_flow",
            REFERENCE_PACK.replace("      must_not_flow: \"y\"\n", ""),
        ),
    ];
    for (what, yaml) in &invalid {
        let pack = hunterkai_specs::parse_pack("invalid.yaml", yaml)
            .unwrap_or_else(|e| panic!("{what} still parses as YAML: {e}"));
        assert!(
            SpecSet::new(vec![pack]).is_err(),
            "{what} must not validate"
        );
    }

    // Two packs may not share a row id or a pack name.
    let renamed = REFERENCE_PACK.replace("pack: python/demo", "pack: python/demo-twin");
    let twin = hunterkai_specs::parse_pack("twin.yaml", &renamed).expect("parses");
    assert!(
        SpecSet::new(vec![reference.clone(), twin]).is_err(),
        "duplicate id"
    );
    assert!(
        SpecSet::new(vec![reference.clone(), reference]).is_err(),
        "duplicate pack name"
    );
}

/// The ids and path patterns of a pack's route inventory rows (routes, mounts, owners, checks,
/// principals and object reads).
fn route_rows(p: &SpecPack) -> Vec<(&str, Vec<String>)> {
    let mut v: Vec<(&str, Vec<String>)> = Vec::new();
    v.extend(p.routes.iter().map(|r| (r.id.as_str(), r.paths.to_vec())));
    v.extend(
        p.route_mounts
            .iter()
            .map(|r| (r.id.as_str(), r.paths.to_vec())),
    );
    v.extend(
        p.route_owners
            .iter()
            .map(|r| (r.id.as_str(), r.paths.to_vec())),
    );
    v.extend(p.checks.iter().map(|r| (r.id.as_str(), r.paths.to_vec())));
    v.extend(
        p.principals
            .iter()
            .map(|r| (r.id.as_str(), r.paths.to_vec())),
    );
    v.extend(
        p.object_reads
            .iter()
            .map(|r| (r.id.as_str(), r.paths.to_vec())),
    );
    v
}

#[test]
fn route_inventory_rows_are_prefixed_unique_and_parse() {
    let packs = python_packs();
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    for p in &packs {
        for r in rows(p) {
            seen.insert(r.id.to_string(), p.pack.clone());
        }
    }
    let mut count = 0;
    for p in &packs {
        for (id, paths) in route_rows(p) {
            count += 1;
            assert!(
                id.starts_with("py."),
                "{}: id `{id}` needs the py. prefix",
                p.pack
            );
            assert!(
                id.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-'),
                "{}: id `{id}` uses lowercase letters, digits, dots and dashes only",
                p.pack
            );
            if let Some(other) = seen.insert(id.to_string(), p.pack.clone()) {
                panic!("id `{id}` is used in {other} and {}", p.pack);
            }
            for path in &paths {
                parse(path, &format!("{}: {id}", p.pack));
            }
        }
    }
    assert!(count > 0, "the Python packs hold route inventory rows");
    assert!(builtin().has_route_rules(PY));
}
