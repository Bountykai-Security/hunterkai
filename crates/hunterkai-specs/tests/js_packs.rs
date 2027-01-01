//! Checks for the JavaScript and TypeScript spec packs under `specs/js/`.
//!
//! Running the `must_flow` and `must_not_flow` snippets through the whole pipeline is the job of
//! the engine's snippet tests. These tests check everything that needs no engine: every pack
//! loads, ids are unique, classes are flow classes, every pattern parses, conditions are well
//! formed, every snippet is valid JavaScript or TypeScript, fix notes exist, and the API paths
//! the binder writes for common library calls (docs/engine-design.md, section 3) reach the
//! intended rows.

use std::collections::{BTreeSet, HashSet};
use std::path::PathBuf;

use hunterkai_core::atoms::SinkPosition;
use hunterkai_core::{FileKind, Lang, LangFamily, VulnClass};
use hunterkai_specs::pattern::PathPattern;
use hunterkai_specs::{
    ArgCondition, ArgRef, AtomTests, OneOrMany, SinkKind, SpecPack, SpecSet, UrlJoinRule,
};

/// Fix notes shared by every language family.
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

/// The JavaScript packs this build ships.
const JS_PACKS: &[&str] = &[
    "js/angular",
    "js/bun",
    "js/core",
    "js/db",
    "js/express",
    "js/http-server",
    "js/http",
    "js/nestjs",
    "js/nextjs",
    "js/passport",
    "js/prototype-pollution",
    "js/regular-expressions",
    "js/request-forgery",
    "js/sanitizers",
    "js/serialization",
    "js/settings",
    "js/signed-tokens",
    "js/svelte",
    "js/templates",
    "js/unmodelled-frameworks",
    "js/uploads",
    "js/value-checks",
    "js/vue",
    "js/xml",
];

fn builtin() -> SpecSet {
    SpecSet::builtin().expect("built-in packs load")
}

fn js_packs(set: &SpecSet) -> Vec<&SpecPack> {
    set.packs()
        .iter()
        .filter(|p| p.family == LangFamily::Js)
        .collect()
}

/// One row that carries snippets.
struct SnippetRow<'a> {
    id: &'a str,
    kind: &'static str,
    tests: &'a AtomTests,
    /// For sources: the classes the source is limited to (`None` means every flow class).
    source_classes: Option<&'a [VulnClass]>,
    /// For sources: the classes the source starts no finding of.
    excepted_classes: &'a [VulnClass],
}

fn snippet_rows(p: &SpecPack) -> Vec<SnippetRow<'_>> {
    let mut out = Vec::new();
    for r in &p.sources {
        out.push(SnippetRow {
            id: &r.id,
            kind: "source",
            tests: &r.tests,
            source_classes: r.classes.as_deref(),
            excepted_classes: &r.except_classes,
        });
    }
    for r in &p.param_sources {
        out.push(SnippetRow {
            id: &r.id,
            kind: "param_source",
            tests: &r.tests,
            source_classes: None,
            excepted_classes: &r.except_classes,
        });
    }
    for r in &p.sinks {
        out.push(SnippetRow {
            id: &r.id,
            kind: "sink",
            tests: &r.tests,
            source_classes: None,
            excepted_classes: &[],
        });
    }
    for r in &p.sanitizers {
        out.push(SnippetRow {
            id: &r.id,
            kind: "sanitizer",
            tests: &r.tests,
            source_classes: None,
            excepted_classes: &[],
        });
    }
    for r in &p.propagators {
        out.push(SnippetRow {
            id: &r.id,
            kind: "propagator",
            tests: &r.tests,
            source_classes: None,
            excepted_classes: &[],
        });
    }
    for (id, tests) in p
        .stored_writes
        .iter()
        .map(|r| (&r.id, &r.tests))
        .chain(p.stored_reads.iter().map(|r| (&r.id, &r.tests)))
    {
        out.push(SnippetRow {
            id,
            kind: "stored",
            tests,
            source_classes: None,
            excepted_classes: &[],
        });
    }
    for r in &p.url_joins {
        out.push(SnippetRow {
            id: &r.id,
            kind: "url_join",
            tests: &r.tests,
            source_classes: None,
            excepted_classes: &[],
        });
    }
    for r in &p.url_values {
        out.push(SnippetRow {
            id: &r.id,
            kind: "url_value",
            tests: &r.tests,
            source_classes: None,
            excepted_classes: &[],
        });
    }
    for r in p.callbacks.iter().filter(|r| !r.tests.is_empty()) {
        out.push(SnippetRow {
            id: &r.id,
            kind: "callback",
            tests: &r.tests,
            source_classes: None,
            excepted_classes: &[],
        });
    }
    for r in &p.character_replacements {
        out.push(SnippetRow {
            id: &r.id,
            kind: "character_replacement",
            tests: &r.tests,
            source_classes: None,
            excepted_classes: &[],
        });
    }
    for r in &p.text_parts {
        out.push(SnippetRow {
            id: &r.id,
            kind: "text_part",
            tests: &r.tests,
            source_classes: None,
            excepted_classes: &[],
        });
    }
    for r in &p.library_fields {
        out.push(SnippetRow {
            id: &r.id,
            kind: "library_field",
            tests: &r.tests,
            source_classes: None,
            excepted_classes: &[],
        });
    }
    out
}

/// Every id of a pack, rows without snippets included.
fn all_ids(p: &SpecPack) -> Vec<&str> {
    let mut v: Vec<&str> = Vec::new();
    v.extend(p.types.iter().map(|r| r.id.as_str()));
    v.extend(p.sources.iter().map(|r| r.id.as_str()));
    v.extend(p.param_sources.iter().map(|r| r.id.as_str()));
    v.extend(p.sinks.iter().map(|r| r.id.as_str()));
    v.extend(p.sanitizers.iter().map(|r| r.id.as_str()));
    v.extend(p.propagators.iter().map(|r| r.id.as_str()));
    v.extend(p.callbacks.iter().map(|r| r.id.as_str()));
    v.extend(p.decorators.iter().map(|r| r.id.as_str()));
    v.extend(p.class_methods.iter().map(|r| r.id.as_str()));
    v.extend(p.file_exports.iter().map(|r| r.id.as_str()));
    v.extend(p.stored_writes.iter().map(|r| r.id.as_str()));
    v.extend(p.stored_reads.iter().map(|r| r.id.as_str()));
    v.extend(p.url_joins.iter().map(|r| r.id.as_str()));
    v.extend(p.url_values.iter().map(|r| r.id.as_str()));
    v.extend(p.character_replacements.iter().map(|r| r.id.as_str()));
    v.extend(p.text_parts.iter().map(|r| r.id.as_str()));
    v.extend(p.library_fields.iter().map(|r| r.id.as_str()));
    v
}

/// Every path pattern of a pack with the id of its row.
fn all_patterns(p: &SpecPack) -> Vec<(&str, String)> {
    let mut v = Vec::new();
    for r in &p.types {
        v.extend(r.paths.to_vec().into_iter().map(|s| (r.id.as_str(), s)));
    }
    for r in &p.sources {
        v.extend(r.paths.to_vec().into_iter().map(|s| (r.id.as_str(), s)));
    }
    for r in &p.sinks {
        v.extend(r.paths.to_vec().into_iter().map(|s| (r.id.as_str(), s)));
        for c in r.when.iter().chain(&r.unless) {
            v.extend(c.path.iter().map(|s| (r.id.as_str(), s.clone())));
        }
    }
    for r in &p.sanitizers {
        v.extend(r.paths.to_vec().into_iter().map(|s| (r.id.as_str(), s)));
    }
    for r in &p.propagators {
        v.extend(r.paths.to_vec().into_iter().map(|s| (r.id.as_str(), s)));
    }
    for r in &p.callbacks {
        v.extend(r.paths.to_vec().into_iter().map(|s| (r.id.as_str(), s)));
    }
    for r in &p.url_joins {
        v.extend(r.paths.to_vec().into_iter().map(|s| (r.id.as_str(), s)));
    }
    for r in &p.url_values {
        v.extend(r.paths.to_vec().into_iter().map(|s| (r.id.as_str(), s)));
    }
    for r in &p.character_replacements {
        for paths in [Some(&r.paths), r.except.as_ref(), r.built_by.as_ref()] {
            let paths = paths.into_iter().flat_map(|p| p.to_vec());
            v.extend(paths.map(|s| (r.id.as_str(), s)));
        }
    }
    for r in &p.text_parts {
        v.extend(r.paths.to_vec().into_iter().map(|s| (r.id.as_str(), s)));
    }
    for r in &p.library_fields {
        for paths in std::iter::once(&r.objects).chain(r.chosen_by.iter().map(|c| &c.paths)) {
            v.extend(paths.to_vec().into_iter().map(|s| (r.id.as_str(), s)));
        }
    }
    v
}

/// Canonical type paths (type rules and typed callback parameters): exact, no wildcard.
fn all_type_paths(p: &SpecPack) -> Vec<(&str, &str)> {
    let mut v: Vec<(&str, &str)> = p
        .types
        .iter()
        .map(|r| (r.id.as_str(), r.type_path.as_str()))
        .collect();
    let callbacks = p.callbacks.iter().map(|r| (&r.id, &r.params));
    let exports = p.file_exports.iter().map(|r| (&r.id, &r.params));
    for (id, params) in callbacks.chain(exports) {
        let types = params.iter().filter_map(|param| param.type_path.as_deref());
        v.extend(types.map(|t| (id.as_str(), t)));
    }
    v
}

/// A snippet is valid when it parses without an ERROR or MISSING node as JavaScript (JSX
/// included) or as TSX (TypeScript annotations included).
/// A snippet that starts with markup is a component (Vue with a `<template>` block, Svelte
/// otherwise), as the spec-row runner reads it: its script blocks and the expressions of its
/// raw-HTML bindings must all parse cleanly.
fn component_parses_cleanly(src: &str) -> bool {
    let kind = if src.contains("<template") {
        FileKind::Vue
    } else {
        FileKind::Svelte
    };
    let Ok(units) = hunterkai_parse::parse_file(kind, src.as_bytes(), 256) else {
        return false;
    };
    if units.is_empty() || units.iter().any(|u| u.is_partial()) {
        return false;
    }
    let found = hunterkai_parse::template_bindings(kind, src.as_bytes());
    let lang = units.first().map_or(Lang::JavaScript, |u| u.lang);
    let Ok(mut parser) = hunterkai_parse::TemplateParser::new(lang) else {
        return false;
    };
    let limits = hunterkai_parse::ParseLimits::depth(256);
    found.skipped.is_empty()
        && found.bindings.iter().all(|b| {
            parser
                .parse(src.as_bytes(), b, &limits)
                .is_ok_and(|t| !t.is_partial())
        })
}

fn parses_cleanly(src: &str) -> bool {
    if src.trim_start().starts_with('<') {
        return component_parses_cleanly(src);
    }
    [Lang::JavaScript, Lang::Tsx].into_iter().any(|lang| {
        hunterkai_parse::parse(lang, src.as_bytes(), 256).is_ok_and(|parsed| !parsed.is_partial())
    })
}

fn condition_has_predicate(c: &ArgCondition) -> bool {
    c.equals.is_some()
        || c.path.is_some()
        || c.absent.is_some()
        || c.is_list.is_some()
        || c.is_concat.is_some()
        || c.is_object.is_some()
        || c.is_empty.is_some()
        || c.built_with.is_some()
}

#[test]
fn every_js_pack_loads() {
    let set = builtin();
    SpecSet::builtin_with_test_pack().expect("built-in packs and the test pack load");
    let names: BTreeSet<&str> = js_packs(&set).iter().map(|p| p.pack.as_str()).collect();
    let want: BTreeSet<&str> = JS_PACKS.iter().copied().collect();
    assert_eq!(names, want);
}

/// A pack that models nothing: it lists the web frameworks without a model.
fn lists_only_unmodelled_frameworks(p: &SpecPack) -> bool {
    !p.unmodelled_frameworks.is_empty() && p.models.is_empty() && p.detect.is_empty()
}

#[test]
fn frameworks_without_a_model_are_named_by_their_imports() {
    let set = builtin();
    let js = LangFamily::Js;
    let named = |module: &str| set.unmodelled_framework(js, module, None);
    let member = |module: &str, name: &str| set.unmodelled_framework(js, module, Some(name));
    assert_eq!(named("koa"), Some("Koa"));
    assert_eq!(named("@koa/router"), Some("Koa"));
    assert_eq!(named("fastify"), Some("Fastify"));
    assert_eq!(named("hono"), Some("Hono"));
    assert_eq!(named("hono/cors"), Some("Hono"));
    assert_eq!(named("@hapi/hapi"), Some("hapi"));
    assert_eq!(named("@trpc/server/adapters/standalone"), Some("tRPC"));
    // What an application that serves requests imports: the adapter that renders its pages on
    // demand, the transport of its server, a session's cookie.
    assert_eq!(named("@astrojs/node"), Some("Astro"));
    assert_eq!(named("astro:actions"), Some("Astro"));
    assert_eq!(named("@feathersjs/koa"), Some("Feathers"));
    assert_eq!(named("@react-router/express"), Some("React Router server"));
    for name in ["createRequestHandler", "createCookieSessionStorage"] {
        assert_eq!(
            member("react-router", name),
            Some("React Router server"),
            "{name}"
        );
    }
    assert_eq!(member("@sveltejs/kit", "json"), Some("SvelteKit"));
    assert_eq!(named("@solidjs/start/server"), Some("SolidStart"));
    assert_eq!(
        member("@tanstack/react-start", "createServerFn"),
        Some("TanStack Start")
    );
    assert_eq!(member("@trpc/server", "initTRPC"), Some("tRPC"));
    assert_eq!(named("nuxt/app"), Some("Nuxt"));
    assert_eq!(named("nitropack/runtime"), Some("Nitro"));
    // The servers of socket libraries. One package holds a client as well.
    assert_eq!(member("socket.io", "Server"), Some("Socket.IO"));
    assert_eq!(named("sockjs"), Some("SockJS"));
    assert_eq!(
        member("@nestjs/websockets", "SubscribeMessage"),
        Some("NestJS WebSockets")
    );
    assert_eq!(member("@hocuspocus/server", "Server"), Some("Hocuspocus"));
    assert_eq!(member("ws", "WebSocketServer"), Some("ws"));
    assert_eq!(member("ws", "Server"), Some("ws"));
    assert_eq!(member("ws", "WebSocket"), None);
    // They register no HTTP route, unlike the frameworks.
    for (framework, routes) in [
        ("Socket.IO", false),
        ("ws", false),
        ("SockJS", false),
        ("NestJS WebSockets", false),
        ("Hocuspocus", false),
        ("Koa", true),
        ("Feathers", true),
    ] {
        assert_eq!(set.registers_routes(js, framework), routes, "{framework}");
    }
    // Other packages of the same names, and frameworks with a model.
    for module in [
        "koala",
        "honor",
        "@trpc/client",
        "express",
        "@nestjs/common",
        "next",
        "http",
    ] {
        assert_eq!(named(module), None, "{module}");
    }
    // Clients, and what configures a build: neither serves a request.
    let wrongly: Vec<&str> = [
        "hono/client",
        "hono/jsx",
        "hono/jsx/dom",
        "hono/css",
        "sails.io.js",
        "@feathersjs/feathers",
        "@feathersjs/socketio-client",
        "socket.io-client",
        "sockjs-client",
        "@hocuspocus/provider",
        "ws",
        "@trpc/server/observable",
        "astro",
        "astro/config",
        "astro/loaders",
        "@astrojs/vercel/static",
        "@react-router/dev/config",
        "@react-router/dev/routes",
        "@react-router/dev/vite",
        "@sveltejs/kit/vite",
        "@sveltejs/adapter-static",
        "nuxt/config",
        "nuxt/schema",
        "@solidjs/start/config",
        "@solidjs/start/client",
        "@tanstack/react-start/plugin/vite",
        "@tanstack/react-start/client",
        "@tanstack/solid-start/plugin/vite",
    ]
    .into_iter()
    .filter(|module| named(module).is_some())
    .collect();
    assert!(wrongly.is_empty(), "{wrongly:?}");
    assert_eq!(member("hono/client", "hc"), None);
    assert_eq!(member("react-router", "createBrowserRouter"), None);
    assert_eq!(member("react-router", "Link"), None);
    assert_eq!(member("@trpc/server", "inferRouterInputs"), None);
    assert_eq!(member("@trpc/server", "inferRouterOutputs"), None);
    // A framework is modelled or not: no listed module is one a pack detects, and no row that
    // models an API names one.
    for p in js_packs(&set) {
        for f in &p.unmodelled_frameworks {
            for m in &f.modules {
                assert!(set.packs_detected_by(js, m).is_empty(), "{}: {m}", f.name);
                for (id, pattern) in js_packs(&set).into_iter().flat_map(all_patterns) {
                    assert!(
                        !pattern.starts_with(&format!("{m}.")) && pattern != *m,
                        "{id} models {m} of the unmodelled framework {}",
                        f.name
                    );
                }
            }
        }
    }
}

#[test]
fn pack_headers_are_complete() {
    let set = builtin();
    for p in js_packs(&set) {
        assert!(
            p.pack.starts_with("js/"),
            "{}: pack names start with js/",
            p.pack
        );
        assert!(p.version >= 1, "{}: version", p.pack);
        assert!(!p.description.trim().is_empty(), "{}: description", p.pack);
        if !lists_only_unmodelled_frameworks(p) {
            assert!(!p.models.is_empty(), "{}: models", p.pack);
            assert!(!p.detect.is_empty(), "{}: detect", p.pack);
        }
        for d in &p.detect {
            assert!(
                !d.is_empty() && !d.starts_with("node:") && !d.contains(char::is_whitespace),
                "{}: detect entries are module paths without a node: prefix (`{d}`)",
                p.pack
            );
        }
    }
}

#[test]
fn ids_are_unique_and_namespaced() {
    let set = builtin();
    let mut seen = HashSet::new();
    for p in js_packs(&set) {
        for id in all_ids(p) {
            assert!(
                id.starts_with("js."),
                "{}: id `{id}` starts with js.",
                p.pack
            );
            assert!(
                id.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-'),
                "{}: id `{id}` uses lowercase letters, digits, dots and dashes",
                p.pack
            );
            assert!(seen.insert(id.to_string()), "duplicate id `{id}`");
        }
    }
}

#[test]
fn classes_are_flow_classes() {
    let set = builtin();
    for p in js_packs(&set) {
        for s in &p.sinks {
            assert!(
                s.class.is_flow_class(),
                "{}: {} is not a flow class",
                s.id,
                s.class
            );
        }
        for s in &p.sources {
            if let Some(classes) = &s.classes {
                assert!(!classes.is_empty(), "{}: empty class list", s.id);
                for c in classes {
                    assert!(c.is_flow_class(), "{}: {c} is not a flow class", s.id);
                }
            }
        }
        for s in &p.sanitizers {
            assert!(
                !s.classes.is_empty(),
                "{}: a sanitizer clears some class",
                s.id
            );
            for c in &s.classes {
                assert!(c.is_flow_class(), "{}: {c} is not a flow class", s.id);
            }
        }
    }
}

#[test]
fn every_pattern_parses() {
    let set = builtin();
    for p in js_packs(&set) {
        for (id, pat) in all_patterns(p) {
            if let Err(e) = PathPattern::parse(&pat) {
                panic!("{id}: {e}");
            }
            assert!(
                !pat.starts_with("node:"),
                "{id}: module paths drop the node: prefix (`{pat}`)"
            );
        }
        for (id, ty) in all_type_paths(p) {
            let parsed = PathPattern::parse(ty).unwrap_or_else(|e| panic!("{id}: {e}"));
            assert!(
                parsed.is_exact() && parsed.expand_exact().len() == 1,
                "{id}: a type is one exact path (`{ty}`)"
            );
        }
    }
}

#[test]
fn sinks_are_well_formed() {
    let set = builtin();
    let notes_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules/fix-notes");
    for p in js_packs(&set) {
        for s in &p.sinks {
            match s.kind {
                SinkKind::Call => {
                    if let Some(args) = &s.args {
                        assert!(!args.is_empty(), "{}: empty args list", s.id);
                    }
                }
                SinkKind::Store | SinkKind::JsxProp => {
                    assert!(
                        s.args.is_none(),
                        "{}: store and JSX sinks take no args",
                        s.id
                    );
                    assert!(
                        s.when.is_empty() && s.unless.is_empty(),
                        "{}: store and JSX sinks take no argument conditions",
                        s.id
                    );
                }
            }
            for c in s.when.iter().chain(&s.unless) {
                assert!(c.arg.is_some(), "{}: a condition names its argument", s.id);
                assert!(
                    condition_has_predicate(c),
                    "{}: a condition tests something",
                    s.id
                );
            }
            if s.heuristic {
                let name_based = s
                    .paths
                    .to_vec()
                    .iter()
                    .any(|pat| PathPattern::parse(pat).is_ok_and(|pp| !pp.is_exact()));
                assert!(
                    name_based,
                    "{}: a heuristic sink is matched by name, so it has a wildcard path",
                    s.id
                );
            }
            assert!(!s.fix_note.is_empty(), "{}: fix_note", s.id);
            if !SHARED_FIX_NOTES.contains(&s.fix_note.as_str()) {
                let file = notes_dir.join(format!("{}.md", s.fix_note));
                let text = std::fs::read_to_string(&file).unwrap_or_default();
                assert!(
                    !text.trim().is_empty(),
                    "{}: fix note `{}` is not shared and {} is missing or empty",
                    s.id,
                    s.fix_note,
                    file.display()
                );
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
        "FilenameCallback",
        "appendFile",
        "compileFile",
        "compileFileClient",
        "copyFile",
        "createReadStream",
        "createWriteStream",
        "download",
        "file",
        "lstat",
        "mkdir",
        "mv",
        "open",
        "readFile",
        "render",
        "renderFile",
        "sendFile",
        "stat",
        "unlink",
        "write",
        "writeFile",
    ];
    let expanded = |patterns: Vec<String>| -> Vec<String> {
        let parsed = patterns.iter().map(|p| PathPattern::parse(p));
        parsed
            .flat_map(|p| p.expect("a pattern of a pack").expand_exact())
            .collect()
    };
    let set = builtin();
    let packs = js_packs(&set);
    let sinks = packs.iter().flat_map(|p| &p.sinks);
    for s in sinks.filter(|s| s.class == VulnClass::PathTraversal) {
        let directories = s.whole_directory.as_ref().map(OneOrMany::to_vec);
        let directories = expanded(directories.unwrap_or_default());
        for path in expanded(s.paths.to_vec()) {
            let name = path.rsplit('.').next().unwrap_or_default();
            let name = name.strip_suffix("Sync").unwrap_or(name);
            assert_ne!(
                ONE_FILE.contains(&name),
                directories.contains(&path),
                "{}: does `{path}` use one file or a whole directory?",
                s.id
            );
        }
    }
    for (path, directory) in [
        ("fs.rmSync", true),
        ("fs/promises.rm", true),
        ("fs.promises.readdir", true),
        ("fs.readFileSync", false),
        ("fs.unlink", false),
        ("JSON.parse", false),
    ] {
        let found = set.takes_directory(LangFamily::Js, path);
        assert_eq!(found, directory, "{path}");
    }
}

#[test]
fn every_row_has_meaningful_snippets() {
    let set = builtin();
    let mut checked = 0usize;
    for p in js_packs(&set) {
        for row in snippet_rows(p) {
            let id = row.id;
            let flow = row.tests.must_flow.to_vec();
            let no_flow = row.tests.must_not_flow.to_vec();
            assert!(!flow.is_empty(), "{id}: must_flow");
            assert!(!no_flow.is_empty(), "{id}: must_not_flow");
            for s in flow.iter().chain(&no_flow) {
                assert!(!s.trim().is_empty(), "{id}: blank snippet");
                assert!(parses_cleanly(s), "{id}: snippet does not parse:\n{s}");
                checked += 1;
            }
            for s in &flow {
                assert!(
                    !no_flow.contains(s),
                    "{id}: the same snippet must and must not flow"
                );
            }
            // Sinks, sanitizers and propagators take their taint from the test source;
            // sources whose classes include the test sink's class report through it.
            let uses_test_pack = match row.kind {
                "sink"
                | "sanitizer"
                | "propagator"
                | "param_source"
                | "stored"
                | "url_join"
                | "url_value"
                | "callback"
                | "character_replacement"
                | "text_part" => true,
                // What a field never holds shows only where a file is opened.
                "library_field" => false,
                _ => row
                    .source_classes
                    .is_none_or(|c| c.contains(&VulnClass::CodeInjection)),
            };
            if uses_test_pack {
                let uses = |s: &str| s.contains("\"hunterkai_test\"");
                assert!(flow.iter().any(|s| uses(s)), "{id}: no test sink");
                // A class a source starts no finding of is shown at a sink of that class, and
                // that a source holds texts at a query, which may take one for a pattern.
                let holds_texts = p
                    .sources
                    .iter()
                    .any(|r| r.id == id && !(r.texts.is_empty() && r.named_texts.is_empty()));
                let shown = no_flow.iter().filter(|_| row.excepted_classes.is_empty());
                for s in flow.iter().chain(shown).filter(|_| !holds_texts) {
                    assert!(
                        uses(s),
                        "{id} ({}): snippets use the hunterkai_test pack:\n{s}",
                        row.kind
                    );
                }
            }
        }
    }
    assert!(checked > 0);
}

/// API paths as the binder writes them, and the row each must reach.
#[test]
fn api_paths_reach_their_rows() {
    let set = builtin();
    let js = LangFamily::Js;

    let call_sinks: &[(&str, &str)] = &[
        ("eval", "js.core.eval"),
        ("window.eval", "js.core.eval"),
        ("Function", "js.core.function-constructor"),
        ("setTimeout", "js.core.timer-string"),
        ("vm.Script", "js.core.vm"),
        ("child_process.exec", "js.core.child-process.exec"),
        (
            "child_process.spawn",
            "js.core.child-process.shell-option-third",
        ),
        ("fs.readFileSync", "js.core.fs.read-path"),
        ("fs/promises.readFile", "js.core.fs.read-path"),
        ("fs.promises.writeFile", "js.core.fs.write-path"),
        ("fs.copyFile", "js.core.fs.two-paths"),
        ("https.get", "js.core.http.request-url"),
        ("fetch", "js.core.fetch"),
        ("document.write", "js.dom.document-write"),
        ("?.insertAdjacentHTML", "js.dom.insert-adjacent-html"),
        ("jquery", "js.dom.jquery-constructor"),
        ("$().find().html", "js.dom.jquery-html-methods"),
        ("window.location.assign", "js.dom.location-call"),
        ("express.Response.redirect", "js.express.redirect"),
        (
            "express.Response.redirect",
            "js.express.redirect-with-status",
        ),
        ("express.Response.sendFile", "js.express.send-file"),
        ("express.Response.send", "js.express.send-html"),
        ("express.Response.render", "js.express.render-view"),
        ("mysql.Connection.query", "js.db.mysql.query"),
        ("mysql2/promise.Pool.execute", "js.db.mysql.query"),
        ("pg.Pool.query", "js.db.pg.query"),
        ("postgres.Sql.unsafe", "js.db.postgres.unsafe"),
        ("sqlite3.Database.all", "js.db.sqlite3.query"),
        (
            "better-sqlite3.Database.prepare",
            "js.db.better-sqlite3.query",
        ),
        ("sequelize.Sequelize.query", "js.db.sequelize.query"),
        ("sequelize.literal", "js.db.sequelize.literal"),
        ("knex.QueryBuilder.whereRaw", "js.db.knex.raw"),
        ("typeorm.Repository.query", "js.db.typeorm.query"),
        (
            "typeorm.SelectQueryBuilder.andWhere",
            "js.db.typeorm.query-builder",
        ),
        (
            "@prisma/client.PrismaClient.$queryRawUnsafe",
            "js.db.prisma.raw-unsafe",
        ),
        ("mongodb.Collection.find", "js.db.mongodb.filter"),
        ("mongodb.Collection.find", "js.db.mongodb.where"),
        ("mongoose.Model.findOne", "js.db.mongoose.filter"),
        ("mongoose.Query.$where", "js.db.mongoose.where-method"),
        ("?.query", "js.db.query-untyped"),
        ("axios", "js.http.axios.url"),
        ("axios.AxiosInstance.get", "js.http.axios.url"),
        ("node-fetch", "js.http.node-fetch"),
        ("got.post", "js.http.got.url"),
        ("request.get", "js.http.request.url"),
        ("superagent.get", "js.http.superagent.method-url"),
        ("undici.request", "js.http.undici.url"),
        ("needle.request", "js.http.needle.request-url"),
        ("ejs.render", "js.templates.ejs.source"),
        ("pug.compile", "js.templates.pug.source"),
        ("handlebars.compile", "js.templates.handlebars.source"),
        ("nunjucks.renderString", "js.templates.nunjucks.source"),
        ("lodash.template", "js.templates.lodash.source"),
        ("mustache.render", "js.templates.mustache.source"),
        (
            "node-serialize.unserialize",
            "js.serialization.node-serialize",
        ),
        ("js-yaml.load", "js.serialization.js-yaml-full-schema"),
        ("libxmljs2.parseXmlString", "js.xml.libxmljs.noent"),
        ("next/navigation.redirect", "js.next.navigation-redirect"),
        (
            "next/server.NextResponse.redirect",
            "js.next.response-redirect",
        ),
        ("lodash.merge", "js.pollution.lodash.merge-sources"),
        ("lodash/merge", "js.pollution.lodash.merge-sources"),
        ("lodash.set", "js.pollution.lodash.set-path"),
    ];
    for (path, want) in call_sinks {
        let got: Vec<String> = set
            .call_sinks(js, path)
            .iter()
            .map(|s| s.id.clone())
            .collect();
        assert!(
            got.iter().any(|g| g == want),
            "call {path}: want {want}, got {got:?}"
        );
    }

    let store_sinks: &[(&str, &str)] = &[
        ("?.innerHTML", "js.dom.inner-html"),
        ("document.getElementById().outerHTML", "js.dom.inner-html"),
        ("window.location", "js.dom.location-store"),
        ("location.href", "js.dom.location-store"),
    ];
    for (path, want) in store_sinks {
        let got: Vec<String> = set
            .store_sinks(js, path)
            .iter()
            .map(|s| s.id.clone())
            .collect();
        assert!(
            got.iter().any(|g| g == want),
            "store {path}: want {want}, got {got:?}"
        );
    }

    let jsx = set.jsx_sinks(js, "div.dangerouslySetInnerHTML");
    assert!(
        jsx.iter()
            .any(|s| s.id == "js.next.dangerously-set-inner-html"
                && s.field.as_deref() == Some("__html")),
        "jsx sink for dangerouslySetInnerHTML with field __html"
    );

    let sources: &[(&str, &str)] = &[
        ("process.argv", "js.core.process.argv"),
        ("location.hash", "js.dom.location"),
        ("window.location.search", "js.dom.location"),
        ("document.referrer", "js.dom.document-url"),
        ("document.cookie", "js.dom.cookie"),
        ("window.name", "js.dom.window-name"),
        ("express.Request.query", "js.express.request-data"),
        ("express.Request.params", "js.express.route-params"),
        ("express.Request.get()", "js.express.request-headers"),
        ("express.Request.originalUrl", "js.express.request-url"),
        ("next.NextApiRequest.body", "js.next.api-request"),
        ("next.NextApiRequest.headers", "js.next.request-headers"),
        ("next/server.NextRequest.headers", "js.next.request-headers"),
        (
            "http.IncomingMessage.headers",
            "js.http-server.request-headers",
        ),
        (
            "next/server.NextRequest.nextUrl.searchParams",
            "js.next.request",
        ),
        ("next/server.NextRequest.json()", "js.next.request-body"),
        ("next.PageProps.searchParams", "js.next.page-search-params"),
        ("next.PageProps.params", "js.next.page-params"),
        ("next.PageProps.params", "js.next.encoded-page-params"),
    ];
    for (path, want) in sources {
        let got: Vec<String> = set.sources(js, path).iter().map(|s| s.id.clone()).collect();
        assert!(
            got.iter().any(|g| g == want),
            "source {path}: want {want}, got {got:?}"
        );
    }
    for not_a_source in ["location.origin", "location.host", "express.Request.method"] {
        assert!(
            set.sources(js, not_a_source).is_empty(),
            "{not_a_source} is not a source"
        );
    }

    let sanitizers: &[(&str, &str)] = &[
        ("path.basename", "js.core.path-basename"),
        ("parseInt", "js.core.number"),
        ("Number", "js.core.number"),
        ("validator.escape", "js.sanitizers.validator-escape"),
        ("escape-html", "js.sanitizers.escape-html"),
        ("he.encode", "js.sanitizers.he"),
        ("dompurify.sanitize", "js.sanitizers.dompurify"),
        ("xss", "js.sanitizers.xss"),
        ("sanitize-html", "js.sanitizers.sanitize-html"),
        ("sqlstring.escape", "js.sanitizers.sql-escape"),
        ("mysql.escape", "js.sanitizers.sql-escape"),
        ("shell-quote.quote", "js.sanitizers.shell-quote"),
        ("sanitize-filename", "js.sanitizers.sanitize-filename"),
    ];
    for (path, want) in sanitizers {
        let got: Vec<String> = set
            .sanitizers(js, path)
            .iter()
            .map(|s| s.id.clone())
            .collect();
        assert!(
            got.iter().any(|g| g == want),
            "sanitizer {path}: want {want}, got {got:?}"
        );
    }

    let propagators: &[(&str, &str)] = &[
        ("path.join", "js.core.path-join"),
        ("String", "js.core.string-builtin"),
        ("JSON.parse", "js.core.json-parse"),
        ("?.trim", "js.core.receiver-methods"),
        (
            "express.Request.query.name.toLowerCase",
            "js.core.receiver-methods",
        ),
        ("?.slice", "js.core.slice"),
        ("?.filter", "js.core.reordered-list"),
        ("?.concat", "js.core.concat"),
        ("?.join", "js.core.join"),
        ("?.replace", "js.core.replace"),
        ("Object.assign", "js.core.object-assign-target"),
        ("URLSearchParams", "js.core.search-params-constructor"),
        ("URLSearchParams.get", "js.core.search-params-read"),
        (
            "next/server.NextRequest.nextUrl.searchParams.getAll",
            "js.core.search-params-read",
        ),
        (
            "URL().searchParams.entries",
            "js.core.search-params-entries",
        ),
        ("URLSearchParams.toString", "js.core.receiver-methods"),
        ("react.use", "js.react.use"),
    ];
    for (path, want) in propagators {
        let got: Vec<String> = set
            .propagators(js, path)
            .iter()
            .map(|s| s.id.clone())
            .collect();
        assert!(
            got.iter().any(|g| g == want),
            "propagator {path}: want {want}, got {got:?}"
        );
    }

    let types: &[(&str, &str)] = &[
        ("express()", "express.Application"),
        ("express.Router()", "express.Router"),
        ("express.Application.route()", "express.Route"),
        ("express.Response.status()", "express.Response"),
        ("express.Router.post()", "express.Router"),
        ("express.Route.get()", "express.Route"),
        ("mysql2.createPool()", "mysql2.Pool"),
        ("mysql2.Pool.promise()", "mysql2/promise.Pool"),
        ("pg.Pool()", "pg.Pool"),
        ("pg.Pool.connect()", "pg.Client"),
        ("sqlite3.verbose()", "sqlite3"),
        ("better-sqlite3()", "better-sqlite3.Database"),
        ("sequelize()", "sequelize.Sequelize"),
        ("knex()", "knex.Knex"),
        ("knex.Knex()", "knex.QueryBuilder"),
        ("typeorm.DataSource.manager", "typeorm.EntityManager"),
        (
            "typeorm.Repository.createQueryBuilder()",
            "typeorm.SelectQueryBuilder",
        ),
        (
            "@prisma/client.PrismaClient()",
            "@prisma/client.PrismaClient",
        ),
        ("mongodb.Db.collection()", "mongodb.Collection"),
        ("mongoose.model()", "mongoose.Model"),
        ("axios.create()", "axios.AxiosInstance"),
        ("URLSearchParams()", "URLSearchParams"),
        ("url.URLSearchParams", "URLSearchParams"),
        ("window.URLSearchParams", "URLSearchParams"),
    ];
    for (path, want) in types {
        assert_eq!(set.type_of(js, path), Some(*want), "type of {path}");
    }
    assert_eq!(set.type_of(js, "express.Request"), None);

    let get = set.callbacks(js, "express.Application.get");
    let rule = get
        .iter()
        .find(|r| r.id == "js.express.route-handlers")
        .expect("route handler rule");
    assert_eq!(rule.callbacks_from, Some(1));
    let types_of: Vec<Option<&str>> = rule.params.iter().map(|p| p.type_path.as_deref()).collect();
    assert_eq!(
        types_of,
        vec![Some("express.Request"), Some("express.Response")]
    );
    assert!(
        set.callbacks(js, "express.Router.use")
            .iter()
            .any(|r| r.id == "js.express.middleware" && r.callbacks_from == Some(0))
    );
    assert!(
        set.callbacks(js, "express.Route.post")
            .iter()
            .any(|r| r.id == "js.express.route-chain-handlers")
    );

    // A page of the App Router is the default export of a `page` file, wherever `app` lies.
    for page in ["app/page.tsx", "apps/web/src/app/(shop)/items/[id]/page.js"] {
        let rules = set.file_exports(js, page);
        let [rule] = rules.as_slice() else {
            panic!("{page}: {rules:?}");
        };
        assert_eq!(
            (rule.id.as_str(), &rule.exports[..]),
            ("js.next.page", &["default".to_string()][..])
        );
    }
    for other in [
        "app/layout.tsx",
        "app/api/route.ts",
        "src/page.tsx",
        "app/items/home.page.tsx",
    ] {
        assert!(set.file_exports(js, other).is_empty(), "{other}");
    }

    let detected: &[(&str, &str)] = &[
        ("child_process", "js/core"),
        ("fs/promises", "js/core"),
        ("express", "js/express"),
        ("mysql2/promise", "js/db"),
        ("@prisma/client", "js/db"),
        ("axios", "js/http"),
        ("ejs", "js/templates"),
        ("js-yaml", "js/serialization"),
        ("libxmljs2", "js/xml"),
        ("dompurify", "js/sanitizers"),
        ("next/server", "js/nextjs"),
        ("lodash.merge", "js/prototype-pollution"),
        ("lodash/set", "js/prototype-pollution"),
    ];
    for (module, pack) in detected {
        assert!(
            set.packs_detected_by(js, module).contains(pack),
            "importing {module} detects {pack}"
        );
    }
}

/// Rows that need a condition never match without it. The program argument of an
/// argument-vector call is the exception: it chooses what runs, shell or not.
/// URL joins name their base and reference as Node.js documents them.
#[test]
fn url_joins_name_the_base_and_the_reference() {
    let set = builtin();
    let js = LangFamily::Js;
    for path in ["URL", "globalThis.URL", "window.URL", "url.URL"] {
        let rule = set
            .url_join(js, path)
            .unwrap_or_else(|| panic!("{path} is a URL join"));
        assert_eq!(rule.id, "js.core.url-constructor", "{path}");
        assert_eq!(join_arguments(rule), (Some(1), Some(0)), "{path}");
    }
    let resolve = set.url_join(js, "url.resolve").expect("url.resolve");
    assert_eq!(join_arguments(resolve), (Some(0), Some(1)));
    // Without a base: the URL its argument, or the value the method is called on, holds.
    for path in ["String", "encodeURI", "window.encodeURI"] {
        let rule = set.url_join(js, path).unwrap_or_else(|| panic!("{path}"));
        assert_eq!(join_arguments(rule), (None, Some(0)), "{path}");
    }
    for path in ["?.toString", "URL().toJSON"] {
        let rule = set.url_join(js, path).unwrap_or_else(|| panic!("{path}"));
        assert!(rule.base.is_none() && rule.reference.arg.is_receiver());
    }
    for path in [
        "url.parse",
        "URLSearchParams",
        "path.join",
        "url.format",
        "encodeURIComponent",
        "decodeURI",
        "?.trim",
    ] {
        assert!(set.url_join(js, path).is_none(), "{path}");
    }
}

/// The positions of a URL join's base and reference (`None`: no base, or the receiver).
fn join_arguments(rule: &UrlJoinRule) -> (Option<u32>, Option<u32>) {
    let position = |arg: &ArgRef| match arg {
        ArgRef::Pos(i) => Some(*i),
        ArgRef::Name(_) => None,
    };
    (
        rule.base.as_ref().and_then(|b| position(&b.arg)),
        position(&rule.reference.arg),
    )
}

/// No conversion to a string clears operator injection by itself: its text can be parsed back into
/// an operator object (`JSON.parse(input.trim())`) or be a pattern of the query, and a cleared class
/// never comes back. The rows say that the result is a text. A render callback takes no locals, and
/// a finder's records are database data for file uploads too.
#[test]
fn string_conversions_render_callbacks_and_finders_follow_the_documentation() {
    let set = builtin();
    let js = LangFamily::Js;
    let conversions = ["String", "globalThis.String", "?.toString"];
    for path in conversions {
        let rows = set.propagators(js, path);
        assert!(!rows.is_empty(), "`{path}` hands the text on");
        assert!(rows.iter().all(|p| !p.texts.is_empty()), "`{path}`: a text");
    }
    let methods = [
        "?.trim",
        "?.toLowerCase",
        "?.replaceAll",
        "?.padStart",
        "?.normalize",
        "?.charAt",
        "?.repeat",
        "?.slice",
        "?.concat",
    ];
    for path in conversions.into_iter().chain(methods) {
        assert!(
            set.sanitizers(js, path)
                .iter()
                .all(|s| !s.classes.contains(&VulnClass::NosqlInjection)),
            "`{path}`: its text may be parsed back into an object"
        );
    }
    for path in ["express.Response.render", "express.Application.render"] {
        let rules = set.callbacks(js, path);
        let rule = rules
            .iter()
            .find(|r| r.id == "js.express.render-callback")
            .unwrap_or_else(|| panic!("`{path}` calls back"));
        assert!(
            rule.params.is_empty() && rule.param_flows.is_empty() && !rule.returns_result,
            "{path}: nothing of the call reaches the callback"
        );
        assert!(rule.tests.is_complete(), "{path}: snippets");
    }
    for path in [
        "sequelize.Model.findByPk",
        "mongoose.Model.findById",
        "@prisma/client.PrismaClient.upload.findUnique",
    ] {
        assert!(
            set.sanitizers(js, path)
                .iter()
                .any(|s| s.classes.contains(&VulnClass::FileUpload)),
            "`{path}` loads database data for file uploads too"
        );
    }
}

#[test]
fn conditional_sinks_keep_their_conditions() {
    let set = builtin();
    let js = LangFamily::Js;
    for path in [
        "child_process.spawn",
        "child_process.spawnSync",
        "child_process.execFile",
        "child_process.execFileSync",
        "libxmljs.parseXml",
        "js-yaml.load",
    ] {
        let rows = set.call_sinks(js, path);
        assert!(!rows.is_empty(), "{path} has sink rows");
        for r in rows {
            assert!(
                !r.when.is_empty() || r.position == Some(SinkPosition::Argv),
                "{}: {path} is a sink only under a condition or at its program",
                r.id
            );
        }
    }
    for r in set.call_sinks(js, "?.query") {
        assert!(r.heuristic, "{}: a name-only match is heuristic", r.id);
        assert!(
            r.when.iter().any(|c| c.is_concat == Some(true)),
            "{}: a name-only query sink needs string-built text",
            r.id
        );
    }
}

#[test]
fn pipeline_hash_is_stable() {
    assert_eq!(builtin().pipeline_hash(), builtin().pipeline_hash());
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
fn route_inventory_rows_are_namespaced_unique_and_parse() {
    let set = builtin();
    let mut seen: HashSet<String> = js_packs(&set)
        .iter()
        .flat_map(|p| all_ids(p))
        .map(str::to_string)
        .collect();
    let mut rows = 0;
    for p in js_packs(&set) {
        for (id, paths) in route_rows(p) {
            rows += 1;
            assert!(
                id.starts_with("js."),
                "{}: id `{id}` starts with js.",
                p.pack
            );
            assert!(
                id.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-'),
                "{}: id `{id}` uses lowercase letters, digits, dots and dashes",
                p.pack
            );
            assert!(seen.insert(id.to_string()), "duplicate id `{id}`");
            for path in paths {
                PathPattern::parse(&path).unwrap_or_else(|e| panic!("{}: {id}: {e}", p.pack));
            }
        }
    }
    assert!(rows > 0, "the JavaScript packs hold route inventory rows");
    assert!(set.has_route_rules(LangFamily::Js));
}
