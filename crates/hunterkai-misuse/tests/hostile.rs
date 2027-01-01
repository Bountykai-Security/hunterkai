//! Hostile and unusual input: huge files, minified code, invalid UTF-8, binary data, deep
//! nesting, control characters. Nothing may panic, every result stays bounded, and output is
//! deterministic.

use std::time::Duration;

use hunterkai_core::FileKind;
use hunterkai_misuse::{CheckOptions, FileInput, MisuseReport, check_file_with};

#[path = "../../hunterkai-core/tests/support/work.rs"]
mod work;

fn check(path: &str, src: &[u8]) -> MisuseReport {
    check_with(path, src, &CheckOptions::default())
}

fn check_with(path: &str, src: &[u8], options: &CheckOptions) -> MisuseReport {
    let kind = FileKind::from_path(path);
    let units = if kind.is_code() {
        hunterkai_parse::parse_file(kind, src, 512).unwrap_or_default()
    } else {
        Vec::new()
    };
    check_file_with(
        &FileInput {
            path,
            kind,
            bytes: src,
            units: &units,
        },
        options,
    )
}

/// Generous, for debug builds: the point is "bounded", not "fast".
const MOST_WORK: Duration = Duration::from_secs(60);

fn assert_bounded(r: &MisuseReport) {
    for f in &r.findings {
        if let Some(s) = &f.snippet {
            // 200 bytes of source plus room for masked secrets and replacement characters.
            assert!(s.len() <= 1200, "snippet of {} bytes", s.len());
        }
        if let Some(sym) = &f.symbol {
            assert!(sym.len() <= 1200, "symbol of {} bytes", sym.len());
        }
        assert!(f.span.start_byte <= f.span.end_byte);
        assert!(f.span.start_line >= 1 && f.span.start_col >= 1);
    }
}

#[test]
fn huge_python_file_is_capped_not_lost() {
    let mut src = String::from("import hashlib\nimport random\nimport requests\n");
    for i in 0..8_000 {
        src.push_str(&format!(
            "def f{i}(x):\n    token = random.random()\n    requests.get(x, verify=False)\n    return hashlib.md5(x).hexdigest()\n"
        ));
    }
    let r = work::within(MOST_WORK, || check("app/big.py", src.as_bytes()));
    assert_bounded(&r);
    for rule in [
        "py.weak-hash",
        "py.insecure-random",
        "py.tls-verify-disabled",
    ] {
        let n = r.findings.iter().filter(|f| f.rule_id == rule).count();
        assert_eq!(n, 100, "{rule}");
        assert!(
            r.capped.iter().any(|c| c.stage == rule),
            "{rule} cap not reported: {:?}",
            r.capped
        );
    }
}

#[test]
fn minified_javascript_line() {
    let mut src = String::from("var c=require(\"crypto\");");
    for i in 0..4_000 {
        src.push_str(&format!(
            "function a{i}(p){{return c.createHash(\"md5\").update(p).digest(\"hex\")}};var t{i}={{rejectUnauthorized:!1}};"
        ));
    }
    let r = work::within(MOST_WORK, || check("dist/app.min.js", src.as_bytes()));
    assert_bounded(&r);
    assert!(r.findings.iter().any(|f| f.rule_id == "js.weak-hash"));
    assert!(
        r.findings
            .iter()
            .any(|f| f.rule_id == "js.tls-verify-disabled")
    );
    // Everything is on line 1; snippets start at the finding, not at the line start.
    let last = r.findings.last().unwrap();
    assert_eq!(last.span.start_line, 1);
    assert!(last.snippet.as_deref().unwrap_or("").len() <= 400);
}

#[test]
fn long_runs_of_credential_names() {
    // What follows each name of a run could be its value: all the names after it.
    for link in ["??", "==", " or ", ":", "?:\\n"] {
        let src = format!("x = '{}'\n", format!("password{link}").repeat(100_000));
        let r = work::within(MOST_WORK, || check("app/settings.py", src.as_bytes()));
        assert_bounded(&r);
    }
}

#[test]
fn a_very_long_method_name() {
    // The text is read for the name once for every digest the method returns, and nearly every
    // place of the text looks like the start of the name.
    let name = format!("{}b", "a".repeat(600_000));
    let mut src = String::from("import hashlib\n\n\nclass Store:\n");
    src.push_str(&format!("    def {name}(self, text, kind):\n"));
    for kind in 0..40 {
        src.push_str(&format!(
            "        if kind == {kind}:\n            return hashlib.md5(text).hexdigest()\n"
        ));
    }
    src.push_str(&format!("# {}\n", "a".repeat(1_200_000)));
    let r = work::within(MOST_WORK, || check("app/store.py", src.as_bytes()));
    let weak = r.findings.iter().filter(|f| f.rule_id == "py.weak-hash");
    assert_eq!(weak.count(), 40);
}

#[test]
fn many_long_call_chains() {
    // Every call of a chain is asked for its API path, and each chain is longer than what is
    // followed of one.
    let chain = format!("start(){}.end();\n", ".step()".repeat(120));
    let src = format!("const cors = require(\"cors\");\n{}", chain.repeat(100));
    let r = work::within(MOST_WORK, || check("src/builders.js", src.as_bytes()));
    assert_bounded(&r);
    assert!(
        r.capped.iter().any(|c| c.stage == "syntax-reading"),
        "{:?}",
        r.capped
    );
}

#[test]
fn a_workflow_after_a_byte_order_mark_is_checked_with_positions_that_count_it() {
    let plain = "on: issues\njobs:\n  greet:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"${{ github.event.issue.title }}\"\n";
    let path = ".github/workflows/greet.yml";
    let without = check(path, plain.as_bytes());
    let marked = format!("\u{feff}{plain}");
    let with = check(path, marked.as_bytes());
    assert_eq!(with.not_checked, []);
    assert_eq!((without.findings.len(), with.findings.len()), (1, 1));
    let (a, b) = (&without.findings[0], &with.findings[0]);
    assert_eq!((b.span.start_line, b.span.start_col), (6, a.span.start_col));
    assert_eq!(b.span.start_byte, a.span.start_byte + 3);
    assert_eq!(b.span.end_byte, a.span.end_byte + 3);
    let at = |src: &str, f: &hunterkai_misuse::MisuseFinding| {
        src[f.span.start_byte as usize..f.span.end_byte as usize].to_string()
    };
    assert_eq!(at(&marked, b), at(plain, a));
    assert_eq!((&b.symbol, &b.snippet), (&a.symbol, &a.snippet));
}

#[test]
fn queries_that_do_not_end_in_time_are_stopped_with_a_row() {
    // Every nested call leaves matches open that wait for one more argument.
    let nested = format!(
        "const c = require('crypto');\nc.createHash('md5');\n{}1{};\n",
        "f(".repeat(40_000),
        ")".repeat(40_000)
    );
    let r = work::within(MOST_WORK, || {
        check_with(
            "app/nested.js",
            nested.as_bytes(),
            &CheckOptions {
                query_limit: Some(Duration::from_millis(1_500)),
                ..CheckOptions::default()
            },
        )
    });
    assert_bounded(&r);
    let first = r.capped.first().map(|c| (c.stage.as_str(), &*c.bound));
    let row = "after 2 s the queries of the code rules were stopped";
    assert_eq!(first, Some(("code-rules", row)), "{:?}", r.capped);
}

#[test]
fn a_file_past_the_query_limit_keeps_what_the_text_rules_find() {
    let src = format!("KEY = \"{}\"\n", ["AK", "IAQ7Z3RW5TXN2KJ4MB"].concat());
    let options = CheckOptions {
        query_limit: Some(Duration::ZERO),
        ..CheckOptions::default()
    };
    let padded = format!("{src}{}", "f(1)\n".repeat(2_000));
    let r = check_with("app/keys.py", padded.as_bytes(), &options);
    assert!(
        r.capped.iter().any(|c| c.stage == "code-rules"),
        "{:?}",
        r.capped
    );
    assert_eq!(r.findings.len(), 1, "{:?}", r.findings);
}

#[test]
fn a_long_chain_of_comparisons_is_read_to_its_end() {
    let names: Vec<String> = (0..20_000).map(|i| format!("a{i}")).collect();
    let src = format!(
        "ORDERED = {}\n\ndef enter(password):\n    return password == \"letmein2024\"\n",
        names.join(" < ")
    );
    let r = check("app/chain.py", src.as_bytes());
    assert_eq!(r.capped, []);
    let rules: Vec<&str> = r.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert_eq!(rules, ["py.hardcoded-secret"]);
}

#[test]
fn invalid_utf8_everywhere() {
    let cases: &[(&str, &[u8])] = &[
        ("app/x.py", b"import hashlib\nh = hashlib.md5(b'\xff\xfe')\n\xc3\x28 = 1\n"),
        ("src/x.js", b"const c = require('crypto');\nconst h = c.createHash('md5'); // \xff\xfe\xfd\n"),
        ("src/x.ts", b"\xef\xbb\xbfconst k: string = '\xff';\n"),
        ("config/.env", b"API_KEY=\xff\xfe\xfd\xfc\xfb\xfa\xf9\xf8\nPASSWORD=Vq7#mZp2!xR9wL\n"),
        ("conf/app.yaml", b"password: \xff\xfe\xfd\xfc\xfb\xfa\n"),
        ("conf/app.json", b"{\"password\": \"\xff\xfe\xfd\xfc\xfb\xfa\"}"),
        (".github/workflows/ci.yml", b"on: push\njobs:\n  a:\n    steps:\n      - run: echo \xff\n"),
        ("web/App.vue", b"<template>\xff</template><script>\nconst h = require('crypto').createHash('md5');\n</script>"),
        ("assets/blob.bin", b"\x00\x01\x02\xff\xfe AKIA\xff\x00"),
    ];
    for (path, bytes) in cases {
        let r = check(path, bytes);
        assert_bounded(&r);
        let again = check(path, bytes);
        assert_eq!(r, again, "{path}: not deterministic");
    }
    // The weak hash before the invalid byte is still found.
    let r = check("app/x.py", cases[0].1);
    assert!(r.findings.iter().any(|f| f.rule_id == "py.weak-hash"));
    // The invalid workflow is reported as not checked, not silently dropped.
    let r = check(".github/workflows/ci.yml", cases[6].1);
    assert_eq!(r.not_checked.len(), 1);
}

#[test]
fn binary_noise_as_every_kind() {
    // A deterministic pseudo-random byte stream.
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let noise: Vec<u8> = (0..200_000)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect();
    for path in [
        "a.py",
        "a.js",
        "a.ts",
        "a.tsx",
        "a.vue",
        "a.svelte",
        ".env",
        "a.json",
        "a.yaml",
        ".github/workflows/a.yml",
        "a.bin",
    ] {
        let r = check(path, &noise);
        assert_bounded(&r);
    }
}

#[test]
fn deep_nesting_and_long_literals() {
    let deep_py = format!(
        "import hashlib\nx = {}hashlib.md5(b'a'){}\n",
        "(".repeat(5000),
        ")".repeat(5000)
    );
    let r = check("app/deep.py", deep_py.as_bytes());
    assert_bounded(&r);

    let deep_js = format!("const x = {}1{};\n", "[".repeat(20_000), "]".repeat(20_000));
    assert_bounded(&check("src/deep.js", deep_js.as_bytes()));

    let long = format!("password = \"{}\"\n", "Ab3$".repeat(300_000));
    let r = check("app/long.py", long.as_bytes());
    assert_bounded(&r);
    assert!(r.findings.is_empty(), "{:?}", r.findings);

    let regex = format!("const re = /{}/;\n", "(a+)+".repeat(50_000));
    assert_bounded(&check("src/re.js", regex.as_bytes()));
}

#[test]
fn control_characters_never_reach_snippets() {
    let src = "import hashlib\nh = hashlib.md5(b'\x1b[31m\x07\x08')  # \u{202e}\n";
    let r = check("app/esc.py", src.as_bytes());
    let f = r
        .findings
        .iter()
        .find(|f| f.rule_id == "py.weak-hash")
        .expect("finding");
    let s = f.snippet.as_deref().unwrap_or("");
    assert!(!s.chars().any(|c| c.is_control() && c != '\t'), "{s:?}");
}

#[test]
fn crlf_line_endings_give_the_same_lines() {
    let lf = "import hashlib\n\n\nh = hashlib.md5(b'x')\n";
    let crlf = lf.replace('\n', "\r\n");
    let a = check("app/a.py", lf.as_bytes());
    let b = check("app/a.py", crlf.as_bytes());
    assert_eq!(a.findings.len(), 1);
    assert_eq!(b.findings.len(), 1);
    assert_eq!(a.findings[0].span.start_line, 4);
    assert_eq!(b.findings[0].span.start_line, 4);
    assert_eq!(a.findings[0].snippet, b.findings[0].snippet);
}

#[test]
fn code_kind_without_units_runs_text_rules_only() {
    let src = b"import hashlib\nh = hashlib.md5(b'x')\n";
    let r = check_file_with(
        &FileInput {
            path: "app/a.py",
            kind: FileKind::from_path("app/a.py"),
            bytes: src,
            units: &[],
        },
        &CheckOptions::default(),
    );
    assert!(r.findings.is_empty());
}

#[test]
fn output_is_deterministic_and_sorted() {
    let src = "import hashlib, random, requests\n\
               token = random.random()\n\
               h = hashlib.md5(b'x'); requests.get(u, verify=False)\n\
               SECRET_KEY = 'Vq7#mZp2!xR9wL-q8'\n";
    let a = check("app/m.py", src.as_bytes());
    for _ in 0..5 {
        assert_eq!(a, check("app/m.py", src.as_bytes()));
    }
    let keys: Vec<(u32, u32, String)> = a
        .findings
        .iter()
        .map(|f| (f.span.start_byte, f.span.end_byte, f.rule_id.clone()))
        .collect();
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(keys, sorted);
    assert!(a.findings.len() >= 4, "{:?}", a.findings);
}

#[test]
fn non_production_paths_skip_production_rules_only() {
    let src = "import hashlib\nh = hashlib.md5(b'x')\n";
    let r = check("tests/test_a.py", src.as_bytes());
    assert!(r.non_production);
    assert!(r.findings.is_empty());
    let kind = FileKind::from_path("tests/test_a.py");
    let units = hunterkai_parse::parse_file(kind, src.as_bytes(), 512).unwrap();
    let r = check_file_with(
        &FileInput {
            path: "tests/test_a.py",
            kind,
            bytes: src.as_bytes(),
            units: &units,
        },
        &CheckOptions {
            include_non_production: true,
            ..CheckOptions::default()
        },
    );
    assert_eq!(r.findings.len(), 1);
}

#[test]
fn a_long_command_with_many_options() {
    // What stands before an option tells whether its command logs in: more for each of them.
    for (start, option, end) in [
        ("x = 'tool ", "-p ab12 ", "'\n"),
        ("x = ['tool', ", "'-p', 'ab12', ", "]\n"),
        ("x = '", "([login( -p ab12 ", "'\n"),
        ("x = [", "'(-p', 'ab12', ", "]\n"),
    ] {
        let src = format!("{start}{}{end}", option.repeat(100_000));
        let r = work::within(MOST_WORK, || check("app/tasks.py", src.as_bytes()));
        assert_bounded(&r);
    }
}

#[test]
fn one_site_is_one_finding_per_rule() {
    // The options entry sits inside the call that takes it: one finding, not two.
    let src = "import jwt\nclaims = jwt.decode(token, options={\"verify_signature\": False})\n";
    let r = check("app/auth.py", src.as_bytes());
    let n = r
        .findings
        .iter()
        .filter(|f| f.rule_id == "py.jwt-verify-disabled")
        .count();
    assert_eq!(n, 1, "{:?}", r.findings);
}

/// Whether a token is compared is asked once for each name, and all the questions about one file
/// share one bound.
#[test]
fn tokens_that_only_repeat_their_name_are_read_in_bounded_time() {
    let row = |r: &MisuseReport| r.capped.iter().any(|c| c.stage == "py.hardcoded-secret");
    let same = "webhook_token = \"webhook\"\n".repeat(4_000);
    let r = check("app/hooks.py", same.as_bytes());
    assert_bounded(&r);
    let held = r.findings.iter().filter(|f| f.blocking_cause.is_some());
    assert!(held.count() > 0, "{:?}", r.capped);

    // The constants beside each of them are read once as well.
    for value in ["webhook", "harborlight"] {
        let line = format!("webhook_token = \"{value}\"\nsend(member, webhook_token)\n");
        let src = line.repeat(20_000);
        let r = work::within(MOST_WORK, || check("app/hooks.py", src.as_bytes()));
        assert_bounded(&r);
        assert!(!r.findings.is_empty());
    }

    // Many names with many uses each: past the bound a token counts as compared.
    let word = |n: usize| -> String {
        let letter = |d: usize| char::from(b'a' + u8::try_from(n / d % 26).unwrap_or(0));
        [
            "harbor".to_string(),
            [letter(26), letter(1)].iter().collect(),
        ]
        .concat()
    };
    let many: String = (0..90)
        .map(|n| {
            let name = word(n);
            let uses = format!("send(member, {name}_token)\n").repeat(200);
            format!("{name}_token = \"{name}\"\n{uses}")
        })
        .collect();
    let r = check("app/hooks.py", many.as_bytes());
    assert!(row(&r), "{:?}", r.capped);
    assert!(r.findings.iter().any(|f| f.blocking_cause.is_some()));
    assert!(r.findings.iter().any(|f| f.blocking_cause.is_none()));
}

/// Whether an argument is given different words is worked out once for all the calls of a file, so
/// that a password beside thousands of equal calls is still found, and the thousandth call counts.
#[test]
fn many_calls_with_the_same_argument_are_read_once() {
    let password = "DB_PASSWORD = \"Harbor-Lamp-2291\"\n";
    let equal = "colour(syntax_token=\"comment\")\n".repeat(40_000);
    let wide = {
        let arguments: Vec<String> = (0..120)
            .map(|n| format!("syntax_{n}_token=\"comment\""))
            .collect();
        format!("colour({})\n", arguments.join(", ")).repeat(300)
    };
    for calls in [equal, wide] {
        let src = format!("{password}{calls}");
        let r = work::within(MOST_WORK, || check("editor/theme.py", src.as_bytes()));
        assert_bounded(&r);
        assert!(r.findings.iter().any(|f| f.span.start_line == 1));
    }

    let calls = "colour(syntax_token=\"comment\")\n".repeat(3_000);
    let src = format!("{password}{calls}colour(syntax_token=\"string\")\n");
    let r = check("editor/theme.py", src.as_bytes());
    let (first, others) = r.findings.split_first().unwrap();
    assert_eq!(first.blocking_cause, None);
    assert!(!others.is_empty());
    assert!(others.iter().all(|f| f.blocking_cause.is_some()));
}

/// Whether all values of a dictionary are names of the code is asked once for the dictionary, and
/// what a module does with its errors once for the module.
#[test]
fn many_names_and_many_refused_values_are_read_in_bounded_time() {
    let password = "DB_PASSWORD = \"Harbor-Lamp-2291\"\n";
    let entries = "    \"password\": \"wtforms.fields.PasswordField\",\n".repeat(40_000);
    let table = format!("FIELDS = {{\n{entries}}}\n");
    let refused: String = (0..4_000)
        .map(|n| {
            format!(
                "SAMPLE_{n}_PASSWORD = \"Rye-example-0123456789\"\n\
                 def check_{n}(s):\n    if s.password == SAMPLE_{n}_PASSWORD:\n        \
                 raise ValueError(\"in the manual\")\n\
                 def port_{n}(s):\n    try:\n        return int(s.port)\n    \
                 except TypeError:\n        return check_{}(s)\n",
                n + 1
            )
        })
        .collect();
    let long = format!(
        "SAMPLE_PASSWORD = \"Rye-example-0123456789\"\ndef check(s):\n    if s{} == SAMPLE_PASSWORD:\n        \
         raise ValueError\n",
        ".next".repeat(3_000)
    );
    for code in [table, refused, long] {
        let src = format!("{password}{code}");
        let r = work::within(MOST_WORK, || check("editor/theme.py", src.as_bytes()));
        assert_bounded(&r);
        assert!(r.findings.iter().any(|f| f.span.start_line == 1));
    }
}

/// What refuses a text in place of a setting is looked for once in a file, and the findings of
/// one setting are joined without comparing each with each.
#[test]
fn many_texts_in_place_of_settings_and_many_calls_are_read_in_bounded_time() {
    let one_name = "process.env.JWT_SECRET || \"orchard\";\n".repeat(6_000);
    let own_names: String = (0..6_000)
        .map(|n| format!("exports.k{n} = process.env.K{n}_JWT_SECRET || \"orchard\";\n"))
        .collect();
    let calls = "a();\n".repeat(44_000);
    let refusals: String = (0..3_000)
        .map(|n| format!("if (process.env.MODE === \"{n}\") throw new Error(\"{n}\");\n"))
        .collect();
    let nested = format!(
        "const jwtSecret = process.env.JWT_SECRET || \"orchard\";\nif ({}jwtSecret) throw 1;\n",
        "!".repeat(2_000)
    );
    let chain: String = (0..2_000)
        .map(|n| format!("function f{n}() {{ f{}(); }}\n", n + 1))
        .collect();
    let chained = format!(
        "const jwtSecret = process.env.JWT_SECRET || \"orchard\";\n{chain}\
         function f2000() {{ if (jwtSecret === \"orchard\") throw 1; }}\nf0();\n"
    );
    for src in [
        format!("{one_name}{calls}"),
        format!("{own_names}{calls}"),
        format!("{own_names}{refusals}"),
        nested,
        chained,
    ] {
        let r = work::within(MOST_WORK, || check("src/settings.js", src.as_bytes()));
        assert_bounded(&r);
        assert!(
            r.findings
                .iter()
                .any(|f| f.rule_id == "js.published-fallback-secret")
        );
    }
}

/// A variable that is given a value in a thousand places, deep in other statements, and read with
/// a text in its place as often.
#[test]
fn a_variable_with_many_values_and_many_texts_in_its_place_is_read_in_bounded_time() {
    let (open, close) = ("if (row.a) {\n".repeat(300), "}\n".repeat(300));
    let given = "secret = row.b;\n".repeat(1_000);
    let read = "show(secret || \"none\");\n".repeat(5_000);
    let js = format!("function f(row) {{\nlet secret;\n{open}{given}{read}{close}}}\n");
    let r = work::within(MOST_WORK, || check("src/a.js", js.as_bytes()));
    assert_bounded(&r);

    let lines = |line: &str, n: usize| format!("{}{line}\n", " ".repeat(61)).repeat(n);
    let open: String = (0..60)
        .map(|n| format!("{}if row.a:\n", " ".repeat(n + 1)))
        .collect();
    let py = format!(
        "def f(row):\n{open}{}{}",
        lines("secret = secret or row.b", 1_000),
        lines("show(secret or \"none\")", 5_000)
    );
    let r = work::within(MOST_WORK, || check("app/a.py", py.as_bytes()));
    assert_bounded(&r);
}

/// One object, dictionary, call or list with tens of thousands of texts in place of settings: what
/// stands beside each of them is paid for before it is read.
#[test]
fn a_wide_object_of_texts_in_place_of_settings_is_read_in_bounded_time() {
    let many = |one: &dyn Fn(usize) -> String| (0..30_000).map(one).collect::<String>();
    let js = |n: usize| format!("process.env.A{n}_PASSWORD || \"a\"");
    let py = |n: usize| format!("os.getenv(\"A{n}_PASSWORD\", \"a\")");
    let admin = "process.env.ADMIN_PASSWORD || \"a\"";
    let refused = many(&|n| format!("\"b{n}\","));
    for (path, src) in [
        (
            "src/settings.js",
            format!(
                "module.exports = {{ {} }};\n",
                many(&|n| format!("k{n}: {},\n", js(n)))
            ),
        ),
        (
            "src/settings.js",
            format!(
                "module.exports = {{ {} }};\n",
                many(&|n| format!("k{n}: {admin},\n"))
            ),
        ),
        (
            "src/settings.js",
            format!("show({});\n", many(&|n| format!("{},\n", js(n)))),
        ),
        (
            "src/settings.js",
            format!("settings.get({});\n", "\"a\",".repeat(200_000)),
        ),
        (
            "src/settings.js",
            format!(
                "const WEAK = [{refused}];\n{}",
                many(&|n| format!("if (WEAK.includes(k{n})) throw {n};\n"))
                    + &(0..2_000)
                        .map(|n| format!("const k{n} = process.env.K{n}_JWT_SECRET || \"a\";\n"))
                        .collect::<String>()
            ),
        ),
        (
            "app/settings.py",
            format!(
                "import os\nSETTINGS = {{\n{}}}\n",
                many(&|n| format!("    \"k{n}\": {},\n", py(n)))
            ),
        ),
        (
            "app/settings.py",
            format!(
                "import os\nSETTINGS = dict(\n{})\n",
                many(&|n| format!("    k{n}={},\n", py(n)))
            ),
        ),
    ] {
        let r = work::within(MOST_WORK, || check(path, src.as_bytes()));
        assert_bounded(&r);
    }
}
