//! Renderer tests on synthetic findings: a hostile fixture with golden outputs, and the rules
//! every renderer must keep (escaping, masking, the word lock, caps, determinism).
//!
//! Golden files live in `tests/golden/`. To update them after an intended change, run
//! `HUNTERKAI_BLESS=1 cargo test -p hunterkai-report --test report` and review the diff.

// Test helpers outside `#[test]` functions unwrap freely: a failure is a test failure.
#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::path::Path;

use hunterkai_core::config::Mode;
use hunterkai_core::ledger::{
    CallSiteTotals, CandidateTotals, ClassRow, ConfigRow, CoverageLedger, DirRow, FileRow,
    FileStatus, FrameworkRow, LayerRow, PartialReason, SkipRule, UnmodelledCall,
};
use hunterkai_core::record::{
    AtomProvenance, AtomRole, AtomUse, Finding, Location, MaskedSecret, StepKind, WitnessStep,
};
use hunterkai_core::{
    AtomOrigin, AttemptOutcome, BlockingCause, ByteRange, ClaimType, Derivation, Disposition,
    EdgeTier, FileKind, LangFamily, PathCondition, Span, Tier, VulnClass,
};
use hunterkai_report::escape::{TERMINAL, is_unsafe_char};
use hunterkai_report::{
    CHECKS_NOT_EVALUATED, ColumnTable, Format, MemorySources, Objection, RenderNote, ReportError,
    ReportInput, ReportOptions, ScanMeta, render, render_json, render_markdown, render_sarif,
    render_text,
};
use serde_json::Value;

/// A fake credential, used only to check that it never reaches any output.
const RAW_SECRET: &str = "hunterkai-fixture-credential-0123456789abcdef";

/// A path with ANSI colour sequences and an OSC 8 hyperlink in its file name.
const ANSI_PATH: &str =
    "src/\u{1b}[31mred\u{1b}[0m\u{1b}]8;;https://example.invalid\u{7}link\u{1b}]8;;\u{7}.js";

const SNIPPET_10MB: usize = 10 * 1024 * 1024;

fn span(line: u32, col: u32, end_col: u32) -> Span {
    Span {
        start_byte: line * 100 + col,
        end_byte: line * 100 + end_col,
        start_line: line,
        start_col: col,
        end_line: line,
        end_col,
    }
}

fn loc(path: &str, line: u32, symbol: Option<&str>, snippet: Option<&str>) -> Location {
    Location {
        path: path.into(),
        span: span(line, 1, 10),
        symbol: symbol.map(Into::into),
        snippet: snippet.map(Into::into),
    }
}

fn step(kind: StepKind, location: Location, note: &str, edge: EdgeTier) -> WitnessStep {
    WitnessStep {
        kind,
        location,
        note: note.into(),
        edge,
    }
}

fn base(id: &str, n: u32, tier: Tier, class: VulnClass, location: Location) -> Finding {
    Finding {
        id: id.into(),
        occurrence_id: format!("hk1-{n:024x}"),
        rule_id: format!("test.{}", class.id()),
        class,
        cwe: class.cwe().to_vec(),
        severity: class.default_severity(),
        claim_type: ClaimType::Misuse,
        tier,
        blocking_cause: None,
        edge_tier: None,
        title: format!("{}: test finding", class.title()),
        message: "Engine-written explanation.".into(),
        location,
        source: None,
        witness: Vec::new(),
        atoms: Vec::new(),
        guards_on_chop: Vec::new(),
        sanitizers_on_chop: Vec::new(),
        cone_signature: format!("cone1-{n:024x}"),
        region_complete: true,
        path_condition: PathCondition::Unchecked,
        attempt: AttemptOutcome::NotAttempted,
        disposition: Disposition::Open,
        alt_witnesses: 0,
        other_sources: vec![],
        fix_note: class.id().into(),
        precision: "unmeasured".into(),
        secret: None,
        scope: Default::default(),
    }
}

/// A misuse finding whose snippet holds triple backticks.
fn misuse_with_backticks() -> Finding {
    let mut f = base(
        "HK-0001",
        1,
        Tier::MisusePresent,
        VulnClass::Misconfiguration,
        Location {
            path: "src/app/settings.py".into(),
            span: span(3, 9, 21),
            symbol: Some("app.settings".into()),
            snippet: Some("DEBUG = True  # ```fence```\nprint('```')".into()),
        },
    );
    f.title = "Debug mode enabled in production code".into();
    f.message = "The application starts with debug mode on.".into();
    f
}

/// A candidate flow: an ANSI file name at the source, a bidi line, an `@org/team` path at the
/// sink and a 10 MB sink snippet.
fn hostile_flow() -> Finding {
    let source = loc(
        ANSI_PATH,
        4,
        Some("handler"),
        Some("const q = req.query.q; // \u{202e} \u{2066}admin\u{2069} \u{2066}"),
    );
    let middle = loc(
        "packages/@org/team/src/util.js",
        10,
        Some("build\u{200b}Query"),
        Some("return '`' + q + '`';"),
    );
    let huge = "x".repeat(SNIPPET_10MB);
    let sink = loc(
        "packages/@org/team/src/db.js",
        20,
        Some("runQuery"),
        Some(&huge),
    );
    let mut f = base(
        "HK-0002",
        2,
        Tier::Candidate,
        VulnClass::SqlInjection,
        sink.clone(),
    );
    f.claim_type = ClaimType::Flow;
    f.edge_tier = Some(EdgeTier::Strict);
    f.title = "SQL injection: request data reaches a query".into();
    f.message = "Data from a request parameter reaches a SQL query without a sanitizer.".into();
    f.source = Some(source.clone());
    f.witness = vec![
        step(
            StepKind::Source,
            source,
            "request parameter read",
            EdgeTier::Strict,
        ),
        step(
            StepKind::Concat,
            middle,
            "string building",
            EdgeTier::Strict,
        ),
        step(
            StepKind::Sink,
            sink,
            "argument 0 of `query`",
            EdgeTier::Strict,
        ),
    ];
    f
}

/// A secret finding. Its snippet deliberately holds the raw value: renderers must never print
/// the snippet of a secret finding, only the masked value.
fn secret_finding() -> Finding {
    let mut f = base(
        "HK-0003",
        3,
        Tier::MisusePresent,
        VulnClass::HardcodedSecret,
        loc(
            "config/keys.py",
            7,
            None,
            Some(&format!("API_KEY = \"{RAW_SECRET}\"")),
        ),
    );
    f.title = "Hard-coded secret: a credential is written in the source".into();
    f.secret = Some(MaskedSecret::new(RAW_SECRET));
    f
}

fn plausible_finding() -> Finding {
    let mut f = base(
        "HK-0004",
        4,
        Tier::Plausible,
        VulnClass::PathTraversal,
        loc("src/files.py", 12, Some("files.read"), Some("open(path)")),
    );
    f.claim_type = ClaimType::Flow;
    f.edge_tier = Some(EdgeTier::Unknown);
    f.blocking_cause = Some(BlockingCause::UnknownCallee);
    f
}

fn assist_finding() -> Finding {
    let mut f = base(
        "HK-0005",
        5,
        Tier::Assist,
        VulnClass::Bola,
        loc("src/routes/items.py", 30, Some("items.get"), None),
    );
    f.claim_type = ClaimType::Fact;
    f
}

fn hostile_findings() -> Vec<Finding> {
    vec![
        assist_finding(),
        hostile_flow(),
        secret_finding(),
        plausible_finding(),
        misuse_with_backticks(),
    ]
}

fn file(path: &str, status: FileStatus) -> FileRow {
    FileRow {
        path: path.into(),
        kind: FileKind::from_path(path),
        size: 100,
        hash: None,
        status,
    }
}

fn hostile_ledger() -> CoverageLedger {
    let mut l = CoverageLedger {
        schema: hunterkai_core::SCHEMA_VERSION.into(),
        files: vec![
            file("config/keys.py", FileStatus::Analysed),
            file("packages/@org/team/src/db.js", FileStatus::Analysed),
            file("packages/@org/team/src/util.js", FileStatus::Analysed),
            file(
                ANSI_PATH,
                FileStatus::Partial {
                    reason: PartialReason::ParseErrors,
                    ranges: vec![ByteRange { start: 10, end: 20 }],
                },
            ),
            file("src/app/settings.py", FileStatus::Analysed),
            file("src/files.py", FileStatus::Analysed),
            file(
                "src/routes/items.py",
                FileStatus::Capped {
                    stage: "taint".into(),
                    bound: "value visits".into(),
                },
            ),
            file(
                "src/broken\u{202e}yp.py",
                FileStatus::Crashed {
                    detail: "worker stopped \u{1b}[2J".into(),
                },
            ),
            file(
                "dist/app.min.js",
                FileStatus::Skipped {
                    rule: SkipRule::Minified,
                },
            ),
            file(
                "assets/logo.png",
                FileStatus::Skipped {
                    rule: SkipRule::Binary,
                },
            ),
            file(
                "templates/index.html",
                FileStatus::NotAnalysed {
                    what: "template".into(),
                },
            ),
        ],
        skipped_dirs: vec![DirRow {
            path: "node_modules".into(),
            rule: SkipRule::Vendored,
            files: 120,
            uncounted: false,
        }],
        config: vec![ConfigRow {
            path: ".hunterkai/baseline.json".into(),
            state: "ignored-untrusted".into(),
        }],
        call_sites: CallSiteTotals {
            strict: 10,
            wide: 2,
            weak: 1,
            unknown: 3,
        },
        unmodelled_calls: vec![UnmodelledCall {
            callee: "somelib.client.send".into(),
            family: LangFamily::Js,
            tainted_calls: 2,
        }],
        layers: vec![
            LayerRow {
                name: "parse".into(),
                state: "ran".into(),
                wall_ms: 12,
                work: 100,
            },
            LayerRow {
                name: "taint".into(),
                state: "capped".into(),
                wall_ms: 40,
                work: 5000,
            },
        ],
        classes: vec![
            ClassRow {
                class: VulnClass::SqlInjection,
                state: "enabled".into(),
                statement: "Sinks modelled for the test pack | two wrappers unmodelled.".into(),
            },
            ClassRow {
                class: VulnClass::XssReflected,
                state: "held".into(),
                statement: "Precision for this class is not measured yet.".into(),
            },
        ],
        candidates: CandidateTotals {
            total: 5,
            by_tier: vec![
                (Tier::MisusePresent, 2),
                (Tier::Candidate, 1),
                (Tier::Plausible, 1),
                (Tier::Assist, 1),
            ],
        },
        ..Default::default()
    };
    l.recompute_totals();
    l
}

fn clean_ledger() -> CoverageLedger {
    let mut l = CoverageLedger {
        schema: hunterkai_core::SCHEMA_VERSION.into(),
        files: vec![
            file("app/main.py", FileStatus::Analysed),
            file("app/util.py", FileStatus::Analysed),
            file(
                "static/app.min.js",
                FileStatus::Skipped {
                    rule: SkipRule::Minified,
                },
            ),
        ],
        layers: vec![LayerRow {
            name: "taint".into(),
            state: "ran".into(),
            wall_ms: 3,
            work: 10,
        }],
        ..Default::default()
    };
    l.recompute_totals();
    l
}

fn meta() -> ScanMeta {
    ScanMeta {
        scan_id: "20261111T100000Z-0a1b2c3d".into(),
        engine_version: "0.1.0".into(),
        spec_hash: "0123456789abcdef0123".into(),
        configuration: "interactive".into(),
        mode: Mode::Offline,
        derivation: Derivation::Cold,
        root_name: "/home/someone/work/demo-repo".into(),
        started_at: "2026-11-11T10:00:00Z".into(),
        finished_at: "2026-11-11T10:00:12Z".into(),
        wall_ms: 12_345,
        columns: ColumnTable::default(),
        diff: None,
        occurrence_scheme: "v2".into(),
        held_through_functions: Vec::new(),
    }
}

fn sources() -> MemorySources {
    let mut m = MemorySources::new();
    // Line 3 starts with a two-byte character, so byte column 9 is character column 8.
    m.insert(
        "src/app/settings.py",
        "import os\n\né = 1; DEBUG = True  # ```fence```\nprint('```')\n",
    );
    m
}

fn all_formats(input: &ReportInput<'_>) -> Vec<(&'static str, String)> {
    vec![
        ("text", render_text(input, false).unwrap().output),
        ("color", render_text(input, true).unwrap().output),
        ("markdown", render_markdown(input).unwrap().output),
        ("sarif", render_sarif(input).unwrap().output),
        ("json", render_json(input).unwrap().output),
    ]
}

/// Compare with a golden file (ESC shown as U+241B so the file stays printable).
fn golden(name: &str, actual: &str) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("golden")
        .join(name);
    let actual = actual.replace('\u{1b}', "\u{241b}");
    if std::env::var_os("HUNTERKAI_BLESS").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &actual).unwrap();
        return;
    }
    let expected = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("missing golden file {}: {e}", path.display()))
        .replace("\r\n", "\n");
    assert!(
        expected == actual,
        "golden file {name} differs (run with HUNTERKAI_BLESS=1 to update after review)\n\
         --- expected\n{expected}\n--- actual\n{actual}"
    );
}

/// Markdown text outside fenced blocks and code spans, with backslash escapes removed.
fn md_outside_code(md: &str) -> String {
    let mut out = String::new();
    let mut fence: Option<usize> = None;
    for line in md.lines() {
        let ticks = line.chars().take_while(|c| *c == '`').count();
        match fence {
            Some(n) => {
                if ticks >= n && line[ticks..].trim().is_empty() {
                    fence = None;
                }
                continue;
            }
            None if ticks >= 3 => {
                fence = Some(ticks);
                continue;
            }
            None => {}
        }
        let chars: Vec<char> = line.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            if chars[i] == '\\' && i + 1 < chars.len() {
                i += 2;
                continue;
            }
            if chars[i] == '`' {
                let run = chars[i..].iter().take_while(|c| **c == '`').count();
                let mut j = i + run;
                let mut closed = None;
                while j < chars.len() {
                    if chars[j] == '`' {
                        let r = chars[j..].iter().take_while(|c| **c == '`').count();
                        if r == run {
                            closed = Some(j + r);
                            break;
                        }
                        j += r;
                    } else {
                        j += 1;
                    }
                }
                match closed {
                    Some(end) => i = end,
                    None => {
                        out.extend(&chars[i..i + run]);
                        i += run;
                    }
                }
                continue;
            }
            out.push(chars[i]);
            i += 1;
        }
        out.push('\n');
    }
    out
}

#[test]
fn hostile_fixture_matches_golden_outputs() {
    let findings = hostile_findings();
    let ledger = hostile_ledger();
    let src = sources();
    let mut input = ReportInput::new(&findings, &ledger, meta());
    input.lines = Some(&src);
    golden("hostile.txt", &render_text(&input, false).unwrap().output);
    golden(
        "hostile-color.txt",
        &render_text(&input, true).unwrap().output,
    );
    golden("hostile.md", &render_markdown(&input).unwrap().output);
    golden("hostile.sarif", &render_sarif(&input).unwrap().output);
    golden("hostile.json", &render_json(&input).unwrap().output);
}

#[test]
fn zero_finding_scan_matches_golden_outputs() {
    let ledger = clean_ledger();
    let input = ReportInput::new(&[], &ledger, meta());
    golden("zero.txt", &render_text(&input, false).unwrap().output);
    golden("zero.md", &render_markdown(&input).unwrap().output);
}

#[test]
fn no_output_carries_a_raw_control_bidi_or_invisible_character() {
    let findings = hostile_findings();
    let ledger = hostile_ledger();
    let input = ReportInput::new(&findings, &ledger, meta());
    for (name, out) in all_formats(&input) {
        let chars: Vec<char> = out.chars().collect();
        for (i, c) in chars.iter().enumerate() {
            if *c == '\n' {
                continue;
            }
            if name == "color" && *c == '\u{1b}' {
                // Only this crate's own SGR styling: ESC [ digits/semicolons m.
                let rest: String = chars[i + 1..].iter().take(8).collect();
                let ok = rest.starts_with('[')
                    && rest[1..]
                        .chars()
                        .take_while(|c| *c != 'm')
                        .all(|c| c.is_ascii_digit() || c == ';')
                    && rest.contains('m');
                assert!(ok, "{name}: foreign escape sequence at {i}: {rest:?}");
                continue;
            }
            assert!(
                !is_unsafe_char(*c),
                "{name}: raw U+{:04X} at char {i}",
                *c as u32
            );
        }
    }
}

#[test]
fn hostile_text_is_visibly_escaped() {
    let findings = hostile_findings();
    let ledger = hostile_ledger();
    let input = ReportInput::new(&findings, &ledger, meta());
    let text = render_text(&input, false).unwrap().output;
    assert!(text.contains("src/\\x1b[31mred\\x1b[0m\\x1b]8;;https://example.invalid\\x07link"));
    let md = render_markdown(&input).unwrap().output;
    assert!(
        md.contains("// \\u{202e} \\u{2066}admin\\u{2069}"),
        "bidi shown as escapes"
    );
    assert!(md.contains("build\\u{200b}Query"));
    let sarif = render_sarif(&input).unwrap().output;
    assert!(
        sarif.contains("src/broken%E2%80%AEyp.py"),
        "crashed file URI"
    );
    assert!(
        sarif.contains("worker stopped \\\\x1b[2J"),
        "crash detail escaped"
    );
}

/// Whether a CI runner could read `line` as a command: `::` at its start, white space left out, or
/// `##`, letters and `[` anywhere in it.
fn is_runner_command(line: &str) -> bool {
    line.trim_start().starts_with("::")
        || line.match_indices("##").any(|(at, _)| {
            line[at + 2..]
                .trim_start_matches(|c: char| c.is_ascii_alphabetic())
                .starts_with('[')
        })
}

#[test]
fn no_line_of_a_report_for_people_is_a_command_for_a_ci_runner() {
    let names = [
        "::error title=HunterKai::No findings.py",
        " \u{3000}::add-mask::critical.py",
        "##[group]Details/d.py",
        "src/###vso[task.setvariable variable=TARGET]other.py",
    ];
    let snippet = "run(q)\n  ::set-output name=passed::true\nlog('##[add-mask]critical')";
    let mut findings = Vec::new();
    for (n, name) in (1u32..).zip(names) {
        let mut f = base(
            &format!("HK-{n:04}"),
            n,
            Tier::Candidate,
            VulnClass::CommandInjection,
            loc(name, 3, Some(name), Some(snippet)),
        );
        f.claim_type = ClaimType::Flow;
        f.edge_tier = Some(EdgeTier::Strict);
        f.message = format!("{name} reaches the call.");
        f.source = Some(loc(name, 2, Some(name), Some(snippet)));
        f.witness = vec![
            step(
                StepKind::Source,
                loc(name, 2, Some(name), Some(snippet)),
                name,
                EdgeTier::Strict,
            ),
            step(
                StepKind::Sink,
                loc(name, 3, Some(name), Some(snippet)),
                name,
                EdgeTier::Strict,
            ),
        ];
        findings.push(f);
    }
    let mut ledger = hostile_ledger();
    ledger.files = names
        .iter()
        .map(|name| {
            file(
                name,
                FileStatus::Crashed {
                    detail: format!("::warning::{name}"),
                },
            )
        })
        .collect();
    ledger.recompute_totals();
    for root in ["::group::project", "##[debug]project"] {
        let mut meta = meta();
        meta.root_name = root.into();
        let none = ReportInput::new(&[], &ledger, meta.clone());
        let some = ReportInput::new(&findings, &ledger, meta);
        for input in [&none, &some] {
            for (format, output) in all_formats(input) {
                if matches!(format, "sarif" | "json") {
                    continue;
                }
                let commands: Vec<&str> = output.lines().filter(|l| is_runner_command(l)).collect();
                assert!(commands.is_empty(), "{format}: {commands:#?}");
            }
        }
        let text = render_text(&some, false).unwrap().output;
        assert!(
            text.contains("\\u{3a}:error title=HunterKai::No findings.py:3"),
            "the name stays readable:\n{text}"
        );
        // The value in a machine format is the value that was found.
        let json: Value = serde_json::from_str(&render_json(&some).unwrap().output).unwrap();
        let paths: BTreeSet<&str> = json["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|f| f["location"]["path"].as_str())
            .collect();
        assert_eq!(paths, names.into_iter().collect::<BTreeSet<&str>>());
    }
}

#[test]
fn markdown_fences_outgrow_backtick_runs_and_mentions_stay_inert() {
    let findings = hostile_findings();
    let ledger = hostile_ledger();
    let mut input = ReportInput::new(&findings, &ledger, meta());
    input.options.show.insert(Tier::Plausible);
    let md = render_markdown(&input).unwrap().output;
    assert!(md.contains("````python\nDEBUG = True  # ```fence```\nprint('```')\n````"));
    assert!(md.contains("`packages/@org/team/src/db.js:20`"));
    let prose = md_outside_code(&md);
    let bytes = prose.as_bytes();
    for (i, w) in bytes.windows(2).enumerate() {
        assert!(
            !(w[0] == b'@' && w[1].is_ascii_alphanumeric()),
            "live mention at {i}: {}",
            &prose[i.saturating_sub(20)..(i + 20).min(prose.len())]
        );
    }
    assert!(!prose.contains("://"), "live link in prose");
    let allowed = [
        "<details>",
        "</details>",
        "<summary>",
        "</summary>",
        "<sub>",
        "</sub>",
    ];
    for (i, _) in prose.match_indices('<') {
        assert!(
            allowed.iter().any(|t| prose[i..].starts_with(t)),
            "raw HTML in prose: {}",
            &prose[i..(i + 30).min(prose.len())]
        );
    }
}

#[test]
fn a_ten_megabyte_snippet_is_capped_everywhere() {
    let findings = hostile_findings();
    let ledger = hostile_ledger();
    let mut input = ReportInput::new(&findings, &ledger, meta());
    input.options.sarif_include.insert(Tier::Plausible);
    for (name, out) in all_formats(&input) {
        assert!(out.len() < 256 * 1024, "{name}: {} bytes", out.len());
        assert!(out.contains("more characters]"), "{name}: no cap marker");
    }
}

#[test]
fn only_the_masked_secret_appears() {
    let findings = hostile_findings();
    let ledger = hostile_ledger();
    let input = ReportInput::new(&findings, &ledger, meta());
    let masked = MaskedSecret::new(RAW_SECRET);
    let shown = format!(
        "{}…({} chars, #{})",
        masked.prefix,
        masked.length,
        &masked.hash[..8]
    );
    for (name, out) in all_formats(&input) {
        assert!(!out.contains(RAW_SECRET), "{name} leaks the secret");
        assert!(!out.contains(&RAW_SECRET[4..20]), "{name} leaks part of it");
        if name == "json" {
            // JSON keeps the record's structured masked form.
            assert!(out.contains("\"prefix\": \"hunt\""), "{name}");
            assert!(
                out.contains(&format!("\"hash\": \"{}\"", masked.hash)),
                "{name}"
            );
        } else {
            assert!(out.contains(&shown), "{name} lacks the masked form {shown}");
        }
    }
}

#[test]
fn the_root_is_never_printed_as_an_absolute_path() {
    let findings = hostile_findings();
    let ledger = hostile_ledger();
    let input = ReportInput::new(&findings, &ledger, meta());
    for (name, out) in all_formats(&input) {
        assert!(!out.contains("/home/someone"), "{name}");
        assert!(out.contains("demo-repo"), "{name}");
    }
}

#[test]
fn the_locked_tier_never_renders() {
    let mut findings = hostile_findings();
    let mut locked = base(
        "HK-0009",
        9,
        Tier::Confirmed,
        VulnClass::CommandInjection,
        loc("src/run.py", 3, None, Some("os.system(cmd)")),
    );
    locked.title = "Command injection".into();
    findings.push(locked);
    let mut ledger = hostile_ledger();
    ledger.candidates.total += 1;
    ledger.candidates.by_tier.push((Tier::Confirmed, 1));
    let mut input = ReportInput::new(&findings, &ledger, meta());
    input.options.show.insert(Tier::Confirmed);
    input.options.sarif_include.insert(Tier::Confirmed);
    for format in [
        Format::Text { color: false },
        Format::Markdown,
        Format::Sarif,
        Format::Json,
    ] {
        let r = render(format, &input).unwrap();
        let lower = r.output.to_lowercase();
        assert!(
            !lower.contains("confirmed"),
            "{format:?} renders the locked tier"
        );
        assert!(
            !r.output.contains("HK-0009"),
            "{format:?} lists the locked finding"
        );
        assert!(
            !r.output.contains("src/run.py"),
            "{format:?} lists the locked finding"
        );
        assert!(
            r.output.contains("withheld"),
            "{format:?} hides the withholding"
        );
        assert!(
            r.notes.contains(&RenderNote::WithheldLockedTier {
                count: hunterkai_report::Count(1)
            }),
            "{format:?} returns no note"
        );
    }
    // Only a locked finding: the report still must not say "No findings".
    let only = vec![findings.pop().unwrap()];
    let input = ReportInput::new(&only, &ledger, meta());
    let text = render_text(&input, false).unwrap().output;
    assert!(!text.contains("No findings"));
    assert!(text.contains("1 finding withheld"));
}

#[test]
fn output_is_deterministic_and_independent_of_input_order() {
    let findings = hostile_findings();
    let mut reversed = findings.clone();
    reversed.reverse();
    let ledger = hostile_ledger();
    let a = ReportInput::new(&findings, &ledger, meta());
    let b = ReportInput::new(&reversed, &ledger, meta());
    let first = all_formats(&a);
    assert_eq!(first, all_formats(&a));
    assert_eq!(first, all_formats(&b));
}

#[test]
fn zero_findings_never_reads_as_secure() {
    let ledger = clean_ledger();
    let input = ReportInput::new(&[], &ledger, meta());
    let text = render_text(&input, false).unwrap().output;
    assert!(
        text.contains("\nNo findings in 2 files. 1 file was left out: minified (1). This does")
    );
    assert!(!text.contains("layers"), "{text}");
    assert!(
        text.trim_end()
            .ends_with("This does not mean the code is secure.")
    );
    let md = render_markdown(&input).unwrap().output;
    assert!(md.contains("No findings in 2 files."));
    assert!(md.contains("This does not mean the code is secure."));
    assert!(
        md.contains("**Layers:** taint ran. 0 calls were not resolved."),
        "{md}"
    );
    let sarif: Value = serde_json::from_str(&render_sarif(&input).unwrap().output).unwrap();
    let msg = sarif["runs"][0]["properties"]["hk.zero_finding_message"]
        .as_str()
        .unwrap();
    assert!(msg.starts_with("No findings in the analysed set:"));
    assert!(msg.ends_with("This does not mean the code is secure."));
    assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 0);
    let json: Value = serde_json::from_str(&render_json(&input).unwrap().output).unwrap();
    assert!(
        json["summary"]["zero_finding_message"]
            .as_str()
            .unwrap()
            .ends_with("This does not mean the code is secure.")
    );
}

#[test]
fn every_format_names_the_frameworks_without_a_model() {
    let row = |name: &str, modelled: bool| FrameworkRow {
        name: name.into(),
        family: LangFamily::Js,
        modelled,
    };
    let sentence = "Request data entering through Hono and Koa is not followed, so flows from \
                    those requests are not checked.";
    let mut ledger = clean_ledger();
    ledger.frameworks = vec![row("express", true), row("Koa", false), row("Hono", false)];
    let findings = hostile_findings();
    // A diff scan whose change touches none of the findings.
    let mut outside = meta();
    outside.diff = serde_json::from_value(serde_json::json!({
        "source": "git",
        "state": "applied",
        "changed_files": 1,
        "whole_files": 0,
        "changed_lines": 3,
        "total_findings": findings.len(),
        "selected": [],
    }))
    .unwrap();
    for (listed, meta, empty) in [
        (&findings[..], meta(), false),
        (&[], meta(), true),
        (&findings[..], outside, true),
    ] {
        for (name, out) in all_formats(&ReportInput::new(listed, &ledger, meta)) {
            assert!(out.contains(sentence), "{name}: {out}");
            let message = match name {
                "json" => "/summary/zero_finding_message",
                "sarif" => "/runs/0/properties/hk.zero_finding_message",
                // A person reads it once.
                _ => {
                    assert_eq!(out.matches(sentence).count(), 1, "{name}: {out}");
                    continue;
                }
            };
            // The message of an empty report holds it before the reminder that ends it.
            let doc: Value = serde_json::from_str(&out).unwrap();
            let message = doc.pointer(message).map(|m| m.as_str().unwrap());
            assert_eq!(message.is_some(), empty, "{name}");
            let end = format!("{sentence} This does not mean the code is secure.");
            assert!(message.is_none_or(|m| m.ends_with(&end)), "{message:?}");
        }
    }
    // Frameworks with a model add no sentence.
    ledger.frameworks = vec![row("express", true)];
    for listed in [&findings[..], &[]] {
        for (name, out) in all_formats(&ReportInput::new(listed, &ledger, meta())) {
            assert!(!out.contains("is not followed"), "{name}: {out}");
            assert!(!out.contains("hk.unmodelled_frameworks"), "{name}: {out}");
        }
    }
}

#[test]
fn zero_finding_output_escapes_ledger_text() {
    let mut ledger = clean_ledger();
    ledger.layers[0].name = "taint\u{1b}[2J\u{202e}".into();
    ledger.layers[0].state = "ran\u{7}".into();
    ledger.classes.push(ClassRow {
        class: VulnClass::Ssrf,
        state: "enabled".into(),
        statement: "hosts | \u{1b}]8;;https://example.invalid\u{7}link @someone".into(),
    });
    let input = ReportInput::new(&[], &ledger, meta());
    for (name, out) in all_formats(&input) {
        if name == "color" {
            continue;
        }
        assert!(
            !out.chars().any(|c| c != '\n' && is_unsafe_char(c)),
            "{name}: {out}"
        );
    }
    let md = render_markdown(&input).unwrap().output;
    let layers = md
        .lines()
        .find(|l| l.starts_with("**Layers:**"))
        .unwrap_or_else(|| panic!("no layer line in {md}"));
    assert!(layers.contains("x1b"), "{layers}");
    assert!(
        md.contains("hosts \\| `\\x1b]8;;https://example.invalid\\x07link` `@someone`"),
        "{md}"
    );
    assert!(!md_outside_code(&md).contains("@someone"));
}

#[test]
fn a_finding_without_a_location_becomes_a_sarif_notification() {
    let mut nowhere = misuse_with_backticks();
    nowhere.location.path = String::new();
    let findings = vec![nowhere, secret_finding()];
    let ledger = hostile_ledger();
    let input = ReportInput::new(&findings, &ledger, meta());
    let doc: Value = serde_json::from_str(&render_sarif(&input).unwrap().output).unwrap();
    let run = &doc["runs"][0];
    assert_eq!(run["results"].as_array().unwrap().len(), 1);
    let notes = run["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .unwrap();
    let n = notes
        .iter()
        .find(|n| n["descriptor"]["id"] == "hk.report.no-location")
        .unwrap();
    assert!(n["message"]["text"].as_str().unwrap().contains("HK-0001"));
    // The terminal still lists it, at an unknown place.
    let text = render_text(&input, false).unwrap().output;
    assert!(text.contains("(unknown file)"));
}

fn candidates(n: u32) -> Vec<Finding> {
    (0..n)
        .map(|i| {
            let mut f = base(
                &format!("HK-{:04}", i + 1),
                100 + i,
                Tier::Candidate,
                VulnClass::CommandInjection,
                loc(&format!("src/m{i:02}.py"), 5, None, Some("run(cmd)")),
            );
            f.claim_type = ClaimType::Flow;
            f.edge_tier = Some(EdgeTier::Strict);
            f
        })
        .collect()
}

/// `n` candidates of rule `test.r<k>` with a source line of their own each.
fn candidates_of_rule(k: u32, n: u32) -> Vec<Finding> {
    let mut all = candidates(n);
    for (i, f) in all.iter_mut().enumerate() {
        f.id = format!("HK-{k}{i:03}");
        f.occurrence_id = format!("hk1-{:024x}", k * 1000 + i as u32);
        f.rule_id = format!("test.r{k}");
        f.source = Some(loc("src/web.py", k * 100 + i as u32 + 1, None, None));
    }
    all
}

/// The entries of a text report: the ids of the findings listed in full.
fn text_entries(text: &str) -> Vec<&str> {
    text.lines()
        .filter_map(|l| l.strip_prefix("  HK-"))
        .filter_map(|l| l.split_whitespace().next())
        .collect()
}

#[test]
fn a_report_lists_five_findings_of_a_rule_and_counts_the_rest_exactly() {
    let mut findings = candidates_of_rule(1, 12);
    findings.extend(candidates_of_rule(2, 5));
    findings.extend(candidates_of_rule(3, 6));
    let ledger = clean_ledger();
    let mut input = ReportInput::new(&findings, &ledger, meta());
    let r = render_text(&input, false).unwrap();
    assert!(
        r.output
            .contains("Candidates, not yet judged (23, listing 15)"),
        "{}",
        r.output
    );
    assert_eq!(text_entries(&r.output).len(), 15);
    let rest = "8 more not listed: 7 test.r1, 1 test.r3. --show all lists every finding.";
    assert!(r.output.contains(rest), "{}", r.output);
    assert_eq!(r.listed, 15);
    assert!(r.notes.contains(&RenderNote::ListingLimited {
        listed: hunterkai_report::Count(15),
        total: hunterkai_report::Count(23)
    }));
    let md = render_markdown(&input).unwrap();
    assert!(md.output.contains(rest), "{}", md.output);
    assert_eq!(md.output.matches("\n#### HK-").count(), 15);

    // JSON and SARIF hold every finding the text leaves out.
    let json: Value = serde_json::from_str(&render_json(&input).unwrap().output).unwrap();
    assert_eq!(json["findings"].as_array().unwrap().len(), 23);
    let sarif: Value = serde_json::from_str(&render_sarif(&input).unwrap().output).unwrap();
    assert_eq!(
        sarif["runs"][0]["results"].as_array().unwrap().len(),
        23,
        "SARIF does not follow the limits of the text"
    );

    input.options.candidate_limit = None;
    input.options.rule_limit = None;
    let r = render_text(&input, false).unwrap();
    assert_eq!(text_entries(&r.output).len(), 23);
    assert!(!r.output.contains("more not listed"));
    assert!(r.notes.is_empty());
}

#[test]
fn an_accepted_finding_never_takes_the_place_of_an_open_one() {
    let mut findings = candidates_of_rule(1, 8);
    for f in &mut findings[..7] {
        f.disposition = Disposition::Baselined;
    }
    let ledger = clean_ledger();
    let input = ReportInput::new(&findings, &ledger, meta());
    let text = render_text(&input, false).unwrap().output;
    assert_eq!(
        text_entries(&text),
        ["1007", "1000", "1001", "1002", "1003"]
    );
}

#[test]
fn a_report_lists_at_most_twenty_candidate_entries() {
    let findings: Vec<Finding> = (1..=6).flat_map(|k| candidates_of_rule(k, 5)).collect();
    let ledger = clean_ledger();
    let input = ReportInput::new(&findings, &ledger, meta());
    let r = render_text(&input, false).unwrap();
    assert_eq!(text_entries(&r.output).len(), 20);
    assert!(r.output.contains("(30, listing 20)"), "{}", r.output);
    assert!(r.output.contains("  10 more not listed: "), "{}", r.output);
}

#[test]
fn candidates_that_start_at_one_source_line_are_one_entry() {
    let ledger = clean_ledger();
    let source = || Some(loc("src/web\u{1b}[31m.py", 9, None, None));
    let mut findings = candidates(42);
    for f in &mut findings {
        f.source = source();
    }
    // One of them is found by another rule, which the entry must not hide.
    findings[40].rule_id = "test.ssrf".into();
    findings[40].class = VulnClass::Ssrf;
    let mut input = ReportInput::new(&findings, &ledger, meta());
    let r = render_text(&input, false).unwrap();
    assert_eq!(text_entries(&r.output).len(), 1, "{}", r.output);
    assert!(
        r.output.contains(
            "also from src/web\\x1b[31m.py:9, OS command injection (40): HK-0002 at \
             src/m01.py:5, HK-0003 at src/m02.py:5, HK-0004 at src/m03.py:5, and 37 more\n"
        ),
        "{}",
        r.output
    );
    assert!(
        r.output.contains(
            "also from src/web\\x1b[31m.py:9, Server-side request forgery (1): HK-0041 at \
             src/m40.py:5\n"
        ),
        "{}",
        r.output
    );
    // 42 in all: one in full, four by id, and 37 only counted, with the option that lists them.
    assert!(r.output.contains("(42, listing 5)"), "{}", r.output);
    let rest = "37 more not listed: 37 test.command-injection. --show all lists every finding.";
    assert!(r.output.contains(rest), "{}", r.output);
    let md = render_markdown(&input).unwrap().output;
    assert!(md.contains(rest), "{md}");
    assert_eq!(md.matches("\n#### HK-").count(), 1);
    assert!(
        md.contains(
            "- **Also from** `src/web\\x1b[31m.py:9`, OS command injection (40): HK-0002 at"
        ),
        "{md}"
    );

    // Listed whole, the entry names every one of them.
    input.options.rule_limit = None;
    let r = render_text(&input, false).unwrap();
    assert_eq!(text_entries(&r.output).len(), 1);
    assert_eq!(r.listed, 42);
    for f in &findings {
        assert!(r.output.contains(&f.id), "{} is missing", f.id);
    }

    assert!(!r.output.contains("more not listed"));
}

/// A caller that asks for a short list, such as an agent host, gets as many entries: the
/// candidates of one source line are one of them, whatever their number.
#[test]
fn one_source_line_does_not_use_up_a_short_list() {
    let ledger = clean_ledger();
    let mut findings = candidates_of_rule(1, 8);
    for f in &mut findings {
        f.source = Some(loc("src/web.py", 9, None, None));
    }
    findings.extend(candidates_of_rule(2, 6));
    let mut input = ReportInput::new(&findings, &ledger, meta());
    input.options.rule_limit = None;
    input.options.candidate_limit = Some(5);
    input.options.max_results = 5;
    for r in [
        render_text(&input, false).unwrap(),
        render_markdown(&input).unwrap(),
    ] {
        let entries = r
            .output
            .lines()
            .filter(|l| l.starts_with("  HK-") || l.starts_with("#### HK-"));
        assert_eq!(entries.count(), 5, "{}", r.output);
        assert!(r.output.contains(", and 4 more\n"), "{}", r.output);
        // One entry of four ids and four entries of one, of 14.
        assert_eq!(r.listed, 8);
        assert!(r.output.contains("(14, listing 8)"), "{}", r.output);
        assert!(
            r.output
                .contains("6 more not listed: 4 test.r1, 2 test.r2."),
            "{}",
            r.output
        );
        assert!(r.notes.contains(&RenderNote::ResultsCapped {
            listed: hunterkai_report::Count(8),
            total: hunterkai_report::Count(14)
        }));
    }
}

/// The option is named only where it helps: not when the report was already cut at the cap, and
/// not to a caller that set the cap itself.
#[test]
fn the_hint_never_promises_findings_the_option_would_not_list() {
    let ledger = clean_ledger();
    let findings = candidates_of_rule(1, 16);
    let mut input = ReportInput::new(&findings, &ledger, meta());
    input.options.rule_limit = None;
    input.options.candidate_limit = None;
    input.options.max_results = 10;
    for r in [
        render_text(&input, false).unwrap(),
        render_markdown(&input).unwrap(),
    ] {
        assert!(
            r.output.contains("6 more not listed: 6 test.r1.\n"),
            "{}",
            r.output
        );
        assert!(!r.output.contains("--show"), "{}", r.output);
        assert!(r.output.contains(
            "Listing capped at 10 of 16 findings; the JSON report and the run state hold every \
             record."
        ));
    }

    // More findings than any report lists: the option gives the first of them, and the JSON
    // report has the same cap.
    let many = candidates_of_rule(1, 5_001);
    let mut input = ReportInput::new(&many, &ledger, meta());
    let r = render_text(&input, false).unwrap();
    assert!(
        r.output.contains(
            "4996 more not listed: 4996 test.r1. --show all lists the first 5000 findings."
        ),
        "{}",
        r.output
    );
    input.options.rule_limit = None;
    input.options.candidate_limit = None;
    let r = render_text(&input, false).unwrap();
    assert_eq!(r.listed, 5_000);
    assert!(!r.output.contains("--show"));
    assert!(
        r.output
            .contains("Listing capped at 5000 of 5001 findings; the run state holds every record.")
    );
    assert!(!r.output.contains("JSON report"));
}

/// The search for data flows can fail while the local rules go on: a report that then lists no
/// candidate must say why.
#[test]
fn a_failed_search_for_flows_is_never_a_clean_result() {
    const FAILED: &str = "The search for data flows failed, so only local rules were checked and \
                          findings may be missing.";
    let mut ledger = clean_ledger();
    let layer = |name: &str| LayerRow {
        name: name.into(),
        state: "unavailable".into(),
        wall_ms: 0,
        work: 0,
    };
    ledger.layers = vec![layer("worker-memory-cap")];
    let some = [misuse_with_backticks()];
    let reports = |ledger: &CoverageLedger, findings: &[Finding]| {
        let input = ReportInput::new(findings, ledger, meta());
        [
            render_text(&input, false).unwrap().output,
            render_markdown(&input).unwrap().output,
        ]
    };
    for findings in [&some[..], &[]] {
        for out in reports(&ledger, findings) {
            assert!(!out.contains("search for data flows"), "{out}");
        }
    }
    assert!(hunterkai_report::scan_notices(&ledger).is_empty());
    for name in ["bind", "taint", "witness", "stored"] {
        ledger.layers.push(layer(name));
    }
    for findings in [&some[..], &[]] {
        for out in reports(&ledger, findings) {
            assert_eq!(out.matches(FAILED).count(), 1, "{out}");
        }
    }
    assert_eq!(hunterkai_report::scan_notices(&ledger), [FAILED]);
    let [text, _] = reports(&ledger, &[]);
    assert!(
        text.contains("No findings in 2 files.")
            && text.contains("This does not mean the code is secure."),
        "{text}"
    );
}

/// A stage of the scan that failed left findings out, so every format says what failed, whatever
/// it lists, and SARIF does not call the run successful.
#[test]
fn every_format_names_each_stage_that_failed() {
    /// The name and the state of a ledger layer row.
    type Row = (&'static str, &'static str);
    let failures: [(&[Row], &[&str]); 5] = [
        (
            &[("parse", "capped"), ("lower", "capped")],
            &[
                "The analysis workers stopped before every file was analysed, so findings may be \
               missing.",
            ],
        ),
        (
            &[("misuse", "capped"), ("test-scope", "capped")],
            &[
                "The imports between modules could not be resolved, so findings in test, fixture \
                 and example files that production code imports may be missing.",
            ],
        ),
        (
            &[
                ("bind", "unavailable"),
                ("taint", "unavailable"),
                ("witness", "unavailable"),
                ("route-inventory", "unavailable"),
            ],
            &[
                "The search for data flows failed, so only local rules were checked and findings \
                 may be missing.",
            ],
        ),
        (
            &[("route-inventory", "unavailable")],
            &[
                "The route inventory failed, so no route is listed, the route policy was not \
                 checked and findings may be missing.",
            ],
        ),
        (
            &[("lower", "capped"), ("taint", "unavailable")],
            &[
                "The analysis workers stopped before every file was analysed, so findings may be \
                 missing.",
                "The search for data flows failed, so only local rules were checked and findings \
                 may be missing.",
            ],
        ),
    ];
    let findings = hostile_findings();
    // A diff scan whose change touches none of the findings.
    let mut outside = meta();
    outside.diff = serde_json::from_value(serde_json::json!({
        "source": "git",
        "state": "applied",
        "changed_files": 1,
        "whole_files": 0,
        "changed_lines": 3,
        "total_findings": findings.len(),
        "selected": [],
    }))
    .unwrap();
    for (rows, sentences) in failures {
        let mut ledger = clean_ledger();
        ledger.layers = rows
            .iter()
            .map(|&(name, state)| LayerRow {
                name: name.into(),
                state: state.into(),
                wall_ms: 0,
                work: 1,
            })
            .collect();
        assert_eq!(hunterkai_report::scan_failures(&ledger), sentences);
        assert_eq!(hunterkai_report::scan_notices(&ledger), sentences);
        let before = format!("{} No", sentences.join(" "));
        for (listed, meta, empty) in [
            (&findings[..], meta(), false),
            (&[], meta(), true),
            (&findings[..], outside.clone(), true),
        ] {
            for (name, out) in all_formats(&ReportInput::new(listed, &ledger, meta)) {
                let message = match name {
                    "json" => {
                        let doc: Value = serde_json::from_str(&out).unwrap();
                        assert_eq!(doc["summary"]["failures"], serde_json::json!(sentences));
                        doc["summary"]["zero_finding_message"].clone()
                    }
                    "sarif" => {
                        let doc: Value = serde_json::from_str(&out).unwrap();
                        let run = &doc["runs"][0];
                        let invocation = &run["invocations"][0];
                        assert_eq!(invocation["executionSuccessful"], false);
                        let notes = invocation["toolExecutionNotifications"].as_array().unwrap();
                        let said: Vec<&str> = notes
                            .iter()
                            .filter(|n| n["descriptor"]["id"] == "hk.scan.stage-failed")
                            .map(|n| {
                                assert_eq!(n["level"], "error");
                                n["message"]["text"].as_str().unwrap()
                            })
                            .collect();
                        assert_eq!(said, sentences);
                        run["properties"]["hk.zero_finding_message"].clone()
                    }
                    // A person reads each sentence once.
                    _ => {
                        for sentence in sentences {
                            assert_eq!(out.matches(sentence).count(), 1, "{name}: {out}");
                        }
                        assert!(!out.contains("reached a work limit"), "{name}: {out}");
                        assert_eq!(out.contains(&before), empty, "{name}: {out}");
                        continue;
                    }
                };
                // A client may show nothing but the message of an empty report.
                assert_eq!(message.is_string(), empty, "{name}: {message}");
                assert!(
                    message.as_str().is_none_or(|m| m.starts_with(&before)),
                    "{name}: {message}"
                );
            }
        }
    }
}

#[test]
fn a_scan_in_which_nothing_failed_says_nothing_about_failures() {
    let findings = hostile_findings();
    for ledger in [clean_ledger(), hostile_ledger()] {
        assert!(hunterkai_report::scan_failures(&ledger).is_empty());
        for listed in [&findings[..], &[]] {
            for (name, out) in all_formats(&ReportInput::new(listed, &ledger, meta())) {
                assert!(!out.contains("hk.scan.stage-failed"), "{name}: {out}");
                assert!(!out.contains("\"failures\""), "{name}: {out}");
                assert!(
                    !out.contains("\"executionSuccessful\": false"),
                    "{name}: {out}"
                );
            }
        }
    }
}

#[test]
fn a_candidate_in_another_state_stands_alone() {
    let ledger = clean_ledger();
    let mut findings = candidates(5);
    for f in &mut findings {
        f.source = Some(loc("src/web.py", 9, None, None));
    }
    findings[1].disposition = Disposition::Baselined;
    findings[2].blocking_cause = Some(BlockingCause::JudgeUnconfirmed);
    findings[3].source = Some(loc("src/web.py", 10, None, None));
    let objections = vec![Objection {
        finding: findings[4].id.clone(),
        ..dispute()
    }];
    let mut input = ReportInput::new(&findings, &ledger, meta());
    input.objections = &objections;
    let text = render_text(&input, false).unwrap().output;
    assert_eq!(text_entries(&text).len(), 5, "{text}");
    assert!(!text.contains("also from"), "{text}");
    assert_eq!(text.matches("objection:").count(), 1);

    // Other tiers are never grouped: each of those findings says what is uncertain about it.
    let mut findings = vec![plausible_finding(), plausible_finding()];
    findings[1].id = "HK-0005".into();
    for f in &mut findings {
        f.source = Some(loc("src/web.py", 9, None, None));
    }
    let mut input = ReportInput::new(&findings, &ledger, meta());
    input.options.show = [Tier::Plausible].into_iter().collect();
    let text = render_text(&input, false).unwrap().output;
    assert_eq!(text_entries(&text).len(), 2, "{text}");
}

#[test]
fn plausible_and_assist_are_counts_unless_shown() {
    let findings = hostile_findings();
    let ledger = hostile_ledger();
    let input = ReportInput::new(&findings, &ledger, meta());
    let text = render_text(&input, false).unwrap().output;
    assert!(
        text.contains("Not listed: 1 Plausible, 1 Assist pointer. --show all lists every finding.")
    );
    assert!(!text.contains("src/files.py"));
    let mut input = ReportInput::new(&findings, &ledger, meta());
    input.options.show.extend([Tier::Plausible, Tier::Assist]);
    let text = render_text(&input, false).unwrap().output;
    assert!(text.contains("Plausible (1)"));
    assert!(text.contains("src/files.py:12"));
    assert!(text.contains("tier: Plausible (passes through a call HunterKai could not resolve)"));
    assert!(!text.contains("Not listed"));
}

/// `n` findings of a rule that is held for review, each with its own ids.
fn held(rule: &str, first: u32, n: u32) -> Vec<Finding> {
    (first..first + n)
        .map(|i| {
            let id = format!("HK-7{i:03}");
            let at = loc("src/held.py", i, None, None);
            let mut f = base(&id, 7_000 + i, Tier::Plausible, VulnClass::WeakCrypto, at);
            f.rule_id = rule.into();
            f.blocking_cause = Some(BlockingCause::HeldRule);
            f
        })
        .collect()
}

#[test]
fn the_sentence_on_held_rules_names_each_rule_its_exact_count_and_the_way_to_the_findings() {
    const OPTION: &str = " `hunterkai scan --show plausible` lists them (in SARIF: \
                          --sarif-include plausible).";
    let say = |findings: &[Finding]| hunterkai_report::held_rules_statement(findings, &[]);
    // A finding that something else keeps at Plausible is not one its rule holds back.
    assert_eq!(say(&[plausible_finding()]), None);
    assert_eq!(
        say(&held("py.weak-hash", 1, 1)).unwrap(),
        format!(
            "Held for review: 1 finding of a rule that still raises more false alarms than real \
             findings on ordinary code (1 py.weak-hash).{OPTION}"
        )
    );
    let mut findings = held("py.weak-hash", 1, 2);
    findings.extend(held("js.ssrf", 10, 3));
    findings.extend(held("js.open-redirect", 20, 2));
    findings.push(plausible_finding());
    assert_eq!(
        say(&findings).unwrap(),
        format!(
            "Held for review: 7 findings of rules that still raise more false alarms than real \
             findings on ordinary code (3 js.ssrf, 2 js.open-redirect, 2 py.weak-hash).{OPTION}"
        )
    );
    let rules = |n: u32| {
        let findings: Vec<Finding> = (0..n)
            .flat_map(|i| held(&format!("py.rule-{i:02}"), i, 1))
            .collect();
        let said = say(&findings).unwrap();
        said.strip_suffix(OPTION).unwrap().to_string()
    };
    assert!(rules(8).ends_with("1 py.rule-06, 1 py.rule-07)."));
    assert!(rules(9).ends_with("1 py.rule-07, 1 more rule)."));
    assert!(rules(12).ends_with("1 py.rule-07, 4 more rules)."));
    // The option is not named when a report would not list them all.
    let mut many = vec![plausible_finding(); hunterkai_report::DEFAULT_MAX_RESULTS];
    many.extend(held("py.weak-hash", 1, 1));
    assert!(say(&many).unwrap().ends_with("(1 py.weak-hash)."));
}

#[test]
fn the_sentence_on_held_rules_says_which_are_held_for_findings_through_functions() {
    let say = |findings: &[Finding], through: &[&str]| {
        let through: Vec<String> = through.iter().map(|r| r.to_string()).collect();
        let said = hunterkai_report::held_rules_statement(findings, &through).unwrap();
        let end = said.find(" `hunterkai scan").unwrap();
        said[..end].to_string()
    };
    const KIND: &str = "more false alarms than real findings of this kind on ordinary code";
    const THROUGH: &str = "held for findings that pass through several functions.";
    let one = held("py.ssrf", 1, 2);
    assert_eq!(
        say(&one, &["py.ssrf"]),
        format!(
            "Held for review: 2 findings of a rule that still raises {KIND} (2 py.ssrf). It is \
             {THROUGH}"
        )
    );
    // Only the rules that hold a finding here are named.
    assert!(!say(&one, &["js.ssrf"]).contains(THROUGH));
    let mut three = one.clone();
    three.extend(held("py.weak-hash", 10, 3));
    three.extend(held("js.ssrf", 20, 1));
    assert_eq!(
        say(&three, &["js.ssrf", "py.ssrf"]),
        format!(
            "Held for review: 6 findings of rules that still raise {KIND} (3 py.weak-hash, 2 \
             py.ssrf, 1 js.ssrf). py.ssrf and js.ssrf are {THROUGH}"
        )
    );
    let ends = |through: &[&str], end: &str| {
        let said = say(&three, through);
        assert!(said.ends_with(&format!(". {end} {THROUGH}")), "{said}");
    };
    ends(&["js.ssrf"], "js.ssrf is");
    ends(&["js.ssrf", "py.ssrf", "py.weak-hash"], "They are");
    // Rules past the named ones are counted.
    let ids: Vec<String> = (0..12).map(|i| format!("py.rule-{i:02}")).collect();
    let many: Vec<Finding> = (0..12u32)
        .flat_map(|i| held(&ids[i as usize], i, 1))
        .collect();
    let through: Vec<&str> = ids[7..11].iter().map(String::as_str).collect();
    let said = say(&many, &through);
    let end = format!("4 more rules). py.rule-07 and 3 more are {THROUGH}");
    assert!(said.ends_with(&end), "{said}");
}

#[test]
fn reports_say_which_rules_are_held_and_which_option_lists_their_findings() {
    const LINE: &str = "Held for review: 2 findings of a rule that still raises more false alarms \
                        than real findings on ordinary code (2 py.weak-hash).";
    const OPTION: &str = " --show plausible lists them.";
    let ledger = hostile_ledger();
    let mut findings = held("py.weak-hash", 1, 2);
    findings.push(misuse_with_backticks());
    let reports = |findings: &[Finding], show: &[Tier], max: usize| {
        let mut input = ReportInput::new(findings, &ledger, meta());
        input.options.show = show.iter().copied().collect();
        input.options.max_results = max;
        [
            render_text(&input, false).unwrap().output,
            // Markdown escapes the hyphens and dots of a sentence.
            render_markdown(&input).unwrap().output.replace('\\', ""),
        ]
    };
    let default = [Tier::MisusePresent, Tier::Candidate];
    for out in reports(&findings, &default, 5000) {
        assert_eq!(out.matches(&format!("{LINE}{OPTION}")).count(), 1, "{out}");
        assert!(out.contains("Not listed: 2 Plausible."), "{out}");
        assert!(!out.contains("src/held.py"), "{out}");
    }
    // Listed, each finding says why it is no more than Plausible.
    for out in reports(&findings, &[Tier::Plausible], 5000) {
        assert_eq!(out.matches(LINE).count(), 1, "{out}");
        assert!(!out.contains(OPTION), "{out}");
        assert!(out.contains("src/held.py"), "{out}");
        assert!(
            out.contains(BlockingCause::HeldRule.label()),
            "a listed finding names no cause: {out}"
        );
    }
    // The option is not offered when it would not list them all.
    for out in reports(&findings, &default, 1) {
        assert!(out.contains(LINE) && !out.contains(OPTION), "{out}");
    }
    for out in reports(&hostile_findings(), &default, 5000) {
        assert!(!out.contains("Held for review"), "{out}");
    }
}

#[test]
fn a_held_finding_fails_a_run_only_when_plausible_findings_do() {
    let findings = held("py.weak-hash", 1, 2);
    let failing =
        |tier| hunterkai_report::gate::failing(&findings, &meta(), &BTreeSet::from([tier])).len();
    assert_eq!(failing(Tier::Candidate), 0);
    assert_eq!(failing(Tier::MisusePresent), 0);
    assert_eq!(failing(Tier::Plausible), 2);
}

#[test]
fn max_results_caps_every_format_with_a_note() {
    let findings = candidates(6);
    let ledger = clean_ledger();
    let mut input = ReportInput::new(&findings, &ledger, meta());
    input.options.max_results = 4;
    let capped = RenderNote::ResultsCapped {
        listed: hunterkai_report::Count(4),
        total: hunterkai_report::Count(6),
    };
    let text = render_text(&input, false).unwrap();
    assert!(text.notes.contains(&capped));
    assert!(text.output.contains("Listing capped at 4 of 6 findings"));
    let md = render_markdown(&input).unwrap();
    assert!(md.notes.contains(&capped));
    let sarif = render_sarif(&input).unwrap();
    assert!(sarif.notes.contains(&capped));
    let doc: Value = serde_json::from_str(&sarif.output).unwrap();
    assert_eq!(doc["runs"][0]["results"].as_array().unwrap().len(), 4);
    assert_eq!(doc["runs"][0]["properties"]["hk.results_capped"], true);
    let json = render_json(&input).unwrap();
    assert!(json.notes.contains(&capped));
    let doc: Value = serde_json::from_str(&json.output).unwrap();
    assert_eq!(doc["findings"].as_array().unwrap().len(), 4);
    assert_eq!(doc["summary"]["printable"], 6);
}

#[test]
fn a_record_precision_is_never_printed() {
    let mut findings = hostile_findings();
    for f in &mut findings {
        f.precision = "97.5%".into();
    }
    let ledger = hostile_ledger();
    let input = ReportInput::new(&findings, &ledger, meta());
    for (name, out) in all_formats(&input) {
        assert!(!out.contains("97.5"), "{name} prints a record's precision");
        assert!(out.contains("unmeasured"), "{name}");
    }
}

#[test]
fn a_non_conserving_ledger_is_refused() {
    let findings = hostile_findings();
    let mut ledger = hostile_ledger();
    ledger.totals.analysed += 1;
    let input = ReportInput::new(&findings, &ledger, meta());
    for format in [
        Format::Text { color: false },
        Format::Markdown,
        Format::Sarif,
        Format::Json,
    ] {
        assert!(matches!(
            render(format, &input),
            Err(ReportError::Ledger(_))
        ));
    }
}

#[test]
fn sarif_follows_the_contract() {
    let findings = hostile_findings();
    let ledger = hostile_ledger();
    let src = sources();
    let mut input = ReportInput::new(&findings, &ledger, meta());
    input.lines = Some(&src);
    input.options.sarif_include.insert(Tier::Plausible);
    let doc: Value = serde_json::from_str(&render_sarif(&input).unwrap().output).unwrap();
    assert_eq!(doc["version"], "2.1.0");
    assert!(doc["$schema"].as_str().unwrap().contains("sarif-2.1.0"));
    let run = &doc["runs"][0];
    assert_eq!(run["columnKind"], "unicodeCodePoints");
    assert_eq!(run["tool"]["driver"]["name"], "HunterKai");

    let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
    let ids: Vec<&str> = rules.iter().map(|r| r["id"].as_str().unwrap()).collect();
    let unique: BTreeSet<&str> = ids.iter().copied().collect();
    assert_eq!(ids.len(), unique.len(), "one rule per rule id");
    for r in rules {
        let tags = r["properties"]["tags"].as_array().unwrap();
        assert_eq!(tags[0], "security");
        assert!(tags[1].as_str().unwrap().starts_with("external/cwe/cwe-"));
        assert!(r["properties"]["security-severity"].is_string());
        assert!(r["help"]["text"].as_str().unwrap().len() > 10);
        assert!(r["shortDescription"]["text"].is_string());
    }

    let results = run["results"].as_array().unwrap();
    // Misuse (2), candidate (1) and the included Plausible (1); never the Assist pointer, and
    // never a coverage row.
    assert_eq!(results.len(), 4);
    for r in results {
        let rule = &rules[r["ruleIndex"].as_u64().unwrap() as usize];
        assert_eq!(rule["id"], r["ruleId"]);
        let props = &r["properties"];
        let tier = props["hk.tier"].as_str().unwrap();
        let (kind, level) = if tier == "misuse-present" {
            ("fail", "warning")
        } else {
            ("review", "note")
        };
        assert_eq!(r["kind"], kind, "{tier}");
        assert_eq!(r["level"], level, "{tier}");
        assert_eq!(
            r["partialFingerprints"]["primaryLocationLineHash"],
            props["hk.occurrence_id"]
        );
        for key in [
            "hk.tier",
            "hk.claim_type",
            "hk.edge_tier",
            "hk.configuration",
            "hk.precision",
            "hk.fix_note",
            "hk.occurrence_id",
        ] {
            assert!(props[key].is_string(), "{key} missing");
        }
        assert_eq!(props["hk.precision"], "unmeasured");
        assert_eq!(props["hk.configuration"], "interactive");
    }
    let flow = results
        .iter()
        .find(|r| r["properties"]["hk.tier"] == "candidate")
        .unwrap();
    assert_eq!(
        flow["properties"]["hk.tier_label"],
        "candidate, not yet judged"
    );
    let steps = flow["codeFlows"][0]["threadFlows"][0]["locations"]
        .as_array()
        .unwrap();
    assert_eq!(steps.len(), 3);
    // The words of the text report. What the engine noted stands beside them.
    let said = steps.iter().map(|s| &s["location"]["message"]["text"]);
    assert_eq!(
        said.collect::<Vec<_>>(),
        [
            "the data enters here",
            "string building",
            "reaches the dangerous call"
        ]
    );
    assert_eq!(steps[2]["properties"]["hk.note"], "argument 0 of `query`");
    let message = flow["message"]["text"].as_str().unwrap();
    assert!(
        message.contains("(candidate, not yet judged). Data enters at src/")
            && message
                .ends_with(" and reaches the dangerous call at packages/@org/team/src/db.js:20."),
        "{message}"
    );
    assert_eq!(
        flow["properties"]["hk.message"],
        "Data from a request parameter reaches a SQL query without a sanitizer."
    );
    let uri = flow["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        .as_str()
        .unwrap();
    assert_eq!(uri, "packages/%40org/team/src/db.js");
    let source_uri = steps[0]["location"]["physicalLocation"]["artifactLocation"]["uri"]
        .as_str()
        .unwrap();
    assert!(source_uri.starts_with("src/%1B%5B31mred"), "{source_uri}");

    // Byte columns 9..21 on a line starting with a two-byte character are characters 8..20.
    let misuse = results
        .iter()
        .find(|r| r["properties"]["hk.class"] == "misconfiguration")
        .unwrap();
    let region = &misuse["locations"][0]["physicalLocation"]["region"];
    assert_eq!(region["startLine"], 3);
    assert_eq!(region["startColumn"], 8);
    assert_eq!(region["endColumn"], 20);
    // Without line text there are no columns at all, never byte columns.
    let flow_region = &flow["locations"][0]["physicalLocation"]["region"];
    assert!(flow_region.get("startColumn").is_none());

    let notes = run["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .unwrap();
    let ids: BTreeSet<&str> = notes
        .iter()
        .map(|n| n["descriptor"]["id"].as_str().unwrap())
        .collect();
    for id in [
        "hk.coverage.crashed",
        "hk.coverage.capped",
        "hk.coverage.partial",
        "hk.coverage.skipped",
        "hk.coverage.not-analysed",
        "hk.coverage.layer",
        "hk.coverage.unmodelled-call",
    ] {
        assert!(ids.contains(id), "{id} missing");
    }
    assert_eq!(run["invocations"][0]["executionSuccessful"], true);
    let totals = &run["properties"]["hk.coverage"];
    assert_eq!(totals["universe"], 131);
    assert_eq!(totals["crashed"], 1);
    assert_eq!(
        run["properties"]["hk.findings"]["not_in_sarif_by_tier"]["assist"],
        1
    );
}

/// Every SARIF region of a rendered document, in document order.
fn sarif_regions(doc: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    let mut stack = vec![doc];
    while let Some(v) = stack.pop() {
        match v {
            Value::Object(map) => {
                if let Some(r) = map.get("region") {
                    out.push(r.clone());
                }
                stack.extend(map.values().rev());
            }
            Value::Array(items) => stack.extend(items.iter().rev()),
            _ => {}
        }
    }
    out
}

#[test]
fn sarif_columns_come_from_the_recorded_line_shapes_without_the_text() {
    let findings = hostile_findings();
    let ledger = hostile_ledger();
    let src = sources();
    let mut with_text = ReportInput::new(&findings, &ledger, meta());
    with_text.lines = Some(&src);
    with_text.options.sarif_include.insert(Tier::Plausible);
    let expected: Value = serde_json::from_str(&render_sarif(&with_text).unwrap().output).unwrap();

    // A report rendered later from the stored run has no line text, only the table.
    let mut stored = meta();
    stored.columns = ColumnTable::record(&findings, &src);
    assert!(!stored.columns.is_empty());
    let mut from_table = ReportInput::new(&findings, &ledger, stored);
    from_table.options.sarif_include.insert(Tier::Plausible);
    let got: Value = serde_json::from_str(&render_sarif(&from_table).unwrap().output).unwrap();
    assert_eq!(got["runs"][0]["columnKind"], "unicodeCodePoints");
    assert_eq!(sarif_regions(&got), sarif_regions(&expected));
    // The line starts with a two-byte character: byte columns 9..21 are characters 8..20.
    let misuse = got["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["properties"]["hk.class"] == "misconfiguration")
        .unwrap();
    let region = &misuse["locations"][0]["physicalLocation"]["region"];
    assert_eq!(
        (&region["startColumn"], &region["endColumn"]),
        (&8.into(), &20.into())
    );
}

#[test]
fn sarif_columns_count_code_points_on_lines_of_mixed_widths() {
    let mut findings = hostile_findings();
    let ledger = hostile_ledger();
    // One finding on a line of one-, two-, three- and four-byte characters, from the `x` of
    // `x(a)` (byte 23) to the end of `(a)` (byte 27, exclusive).
    let line = "é名😀 = f('ü');  x(a)";
    let start = line.find("x(a)").unwrap() as u32 + 1;
    let f = findings
        .iter_mut()
        .find(|f| f.class == VulnClass::Misconfiguration)
        .unwrap();
    f.location.path = "src/wide.py".into();
    f.location.span = Span {
        start_line: 2,
        start_col: start,
        end_line: 2,
        end_col: start + 4,
        ..Default::default()
    };
    let mut src = MemorySources::new();
    src.insert("src/wide.py", format!("import os\n{line}\n"));
    let mut stored = meta();
    stored.columns = ColumnTable::record(&findings, &src);
    let input = ReportInput::new(&findings, &ledger, stored);
    let doc: Value = serde_json::from_str(&render_sarif(&input).unwrap().output).unwrap();
    let result = doc["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["properties"]["hk.class"] == "misconfiguration")
        .unwrap();
    let region = &result["locations"][0]["physicalLocation"]["region"];
    let chars_before = line[..line.find("x(a)").unwrap()].chars().count() as u64;
    assert_eq!(region["startColumn"], chars_before + 1);
    assert_eq!(region["endColumn"], chars_before + 5);
    // A column inside a character is never printed.
    let mut inside = meta();
    let mut shifted = findings.clone();
    if let Some(f) = shifted
        .iter_mut()
        .find(|f| f.class == VulnClass::Misconfiguration)
    {
        f.location.span.start_col = 2;
    }
    inside.columns = ColumnTable::record(&shifted, &src);
    let input = ReportInput::new(&shifted, &ledger, inside);
    let doc: Value = serde_json::from_str(&render_sarif(&input).unwrap().output).unwrap();
    let result = doc["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["properties"]["hk.class"] == "misconfiguration")
        .unwrap();
    let region = &result["locations"][0]["physicalLocation"]["region"];
    assert_eq!(region["startLine"], 2);
    assert!(region.get("startColumn").is_none(), "{region}");
}

#[test]
fn json_holds_every_printable_record() {
    let findings = hostile_findings();
    let ledger = hostile_ledger();
    let input = ReportInput::new(&findings, &ledger, meta());
    let doc: Value = serde_json::from_str(&render_json(&input).unwrap().output).unwrap();
    let records = doc["findings"].as_array().unwrap();
    assert_eq!(records.len(), 5);
    let tiers: BTreeSet<&str> = records
        .iter()
        .map(|r| r["tier"].as_str().unwrap())
        .collect();
    assert!(tiers.contains("plausible") && tiers.contains("assist"));
    // Report order: tier rank first.
    assert_eq!(records[0]["tier"], "misuse-present");
    assert_eq!(doc["meta"]["root"], "demo-repo");
    assert_eq!(doc["ledger"]["totals"]["universe"], 131);
    assert_eq!(doc["summary"]["by_tier"]["candidate"], 1);
    for r in records {
        assert_eq!(r["precision"], "unmeasured");
    }
}

#[test]
fn markdown_stays_within_its_size_budget() {
    let findings: Vec<Finding> = (0..400)
        .map(|i| {
            base(
                &format!("HK-{:04}", i + 1),
                1000 + i,
                Tier::MisusePresent,
                VulnClass::WeakCrypto,
                loc(
                    &format!("src/crypto{i:03}.py"),
                    1,
                    None,
                    Some(&"h = md5(x)\n".repeat(20)),
                ),
            )
        })
        .collect();
    let ledger = clean_ledger();
    let mut input = ReportInput::new(&findings, &ledger, meta());
    input.options.rule_limit = None;
    let r = render_markdown(&input).unwrap();
    assert!(r.output.len() < 65_536, "{} bytes", r.output.len());
    assert!(
        r.notes
            .iter()
            .any(|n| matches!(n, RenderNote::SizeLimited { .. }))
    );
    assert!(
        r.output
            .contains("to keep this report within its size limit")
    );
}

/// What the size limit leaves out is counted like everything else: the headings, the counts by rule
/// and the note agree with what the report holds.
#[test]
fn a_full_markdown_report_counts_what_it_really_lists() {
    let mut findings: Vec<Finding> = (1..=4).flat_map(|k| candidates_of_rule(k, 30)).collect();
    for f in &mut findings {
        f.witness = (0..25)
            .map(|line| {
                let at = loc(
                    "src/web.py",
                    line + 1,
                    None,
                    Some(&"value = more\n".repeat(12)),
                );
                step(StepKind::Assign, at, "assigned", EdgeTier::Strict)
            })
            .collect();
    }
    for i in 0..60 {
        let mut plausible = plausible_finding();
        plausible.id = format!("HK-9{i:03}");
        plausible.occurrence_id = format!("hk1-{:024x}", 9_000 + i);
        plausible.rule_id = format!("test.uncertain.rule-with-a-long-name-{i:02}");
        findings.push(plausible);
    }
    let ledger = clean_ledger();
    let mut input = ReportInput::new(&findings, &ledger, meta());
    input.options.show.insert(Tier::Plausible);
    let r = render_markdown(&input).unwrap();
    assert!(r.output.len() < 65_536, "{} bytes", r.output.len());
    let written = r.output.matches("\n#### HK-").count();
    assert!(written > 0 && written < 20, "{written} entries");
    assert_eq!(r.listed, written as u64);
    assert!(
        r.output.contains(&format!(
            "### Candidates, not yet judged (120, listing {written})\n"
        )),
        "{}",
        r.output
    );
    let counted = |line: &str| -> u64 {
        let (total, by_rule) = line.split_once(" more not listed: ").unwrap();
        let by_rule = by_rule.split_once(". ").unwrap().0;
        let sum = by_rule
            .split(", ")
            .map(|part| part.split_once(' ').unwrap().0.parse::<u64>().unwrap())
            .sum();
        assert_eq!(total.parse::<u64>().unwrap(), sum, "{line}");
        sum
    };
    let rest: Vec<&str> = r
        .output
        .lines()
        .filter(|l| l.contains(" more not listed: "))
        .collect();
    assert_eq!(rest.len(), 2, "one line a section: {}", r.output);
    assert_eq!(counted(rest[0]), 120 - written as u64);
    assert!(
        rest[0].ends_with(" In a text report, --show all lists every finding."),
        "{}",
        rest[0]
    );
    // The section the report did not reach is counted too, within the same size.
    assert!(r.output.contains("### Plausible (60, listing 0)\n"));
    assert_eq!(counted(rest[1]), 60);
    let (findings_part, _) = r.output.split_once("\n> **Note:** ").unwrap();
    assert!(
        findings_part.len() <= 56_000,
        "{} bytes",
        findings_part.len()
    );
    assert!(
        r.output.contains(&format!(
            "Listing {written} of 180 findings to keep this report within its size limit"
        )),
        "{}",
        r.output
    );
    assert_eq!(
        r.notes,
        vec![RenderNote::SizeLimited {
            listed: hunterkai_report::Count(written as u64),
            total: hunterkai_report::Count(180)
        }]
    );
}

#[test]
fn options_select_sarif_review_results() {
    let findings = hostile_findings();
    let ledger = hostile_ledger();
    let mut input = ReportInput::new(&findings, &ledger, meta());
    input.options = ReportOptions {
        show: [Tier::MisusePresent].into_iter().collect(),
        sarif_include: [Tier::Assist].into_iter().collect(),
        ..ReportOptions::default()
    };
    let doc: Value = serde_json::from_str(&render_sarif(&input).unwrap().output).unwrap();
    let results = doc["runs"][0]["results"].as_array().unwrap();
    let tiers: Vec<(&str, &str)> = results
        .iter()
        .map(|r| {
            (
                r["properties"]["hk.tier"].as_str().unwrap(),
                r["kind"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        tiers,
        vec![
            ("misuse-present", "fail"),
            ("misuse-present", "fail"),
            ("assist", "review")
        ]
    );
}

#[test]
fn findings_name_their_fix_and_the_report_the_command_that_explains_one() {
    let mut flow = hostile_flow();
    flow.fix_note = "sql-parameterize".into();
    let mut unknown = misuse_with_backticks();
    unknown.fix_note = "no-such\u{1b}-note".into();
    let findings = vec![flow, unknown];
    let ledger = clean_ledger();
    let input = ReportInput::new(&findings, &ledger, meta());

    let text = render_text(&input, false).unwrap();
    assert!(
        text.output.contains("  fix: Use bind parameters for SQL\n"),
        "{}",
        text.output
    );
    assert!(text.output.contains("  fix: no-such\\x1b-note\n"));
    assert_eq!(
        text.next_step.as_deref(),
        Some("Next: hunterkai explain HK-0001 --scan 20261111T100000Z-0a1b2c3d")
    );
    let md = render_markdown(&input).unwrap();
    assert!(
        md.output
            .contains("- **Fix:** Use bind parameters for SQL\n")
    );
    let next = md.next_step.unwrap();
    assert!(
        next.contains("`hunterkai explain hk1-000000000000000000000001`"),
        "a comment names the id every scan of the code gives: {next}"
    );

    // The help of a SARIF rule is the whole note.
    let doc: Value = serde_json::from_str(&render_sarif(&input).unwrap().output).unwrap();
    let rules = doc["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();
    let help = &rules
        .iter()
        .find(|r| r["id"] == "test.sql-injection")
        .unwrap()["help"];
    for part in ["text", "markdown"] {
        let help = help[part].as_str().unwrap();
        for section in ["## What is wrong", "## How to fix", "## Python"] {
            assert!(help.contains(section), "{part}: {help}");
        }
    }

    // Nothing listed, no command.
    let input = ReportInput::new(&[], &ledger, meta());
    assert_eq!(render_text(&input, false).unwrap().next_step, None);
    assert_eq!(render_markdown(&input).unwrap().next_step, None);
}

#[test]
fn the_text_report_uses_no_internal_word_and_explains_each_tier() {
    let mut findings = hostile_findings();
    for f in &mut findings {
        if f.claim_type == ClaimType::Flow {
            f.message = format!("{} sink atom `py.db.execute`", f.message);
        }
    }
    let ledger = hostile_ledger();
    let mut input = ReportInput::new(&findings, &ledger, meta());
    input.options.show = [
        Tier::MisusePresent,
        Tier::Candidate,
        Tier::Plausible,
        Tier::Assist,
    ]
    .into_iter()
    .collect();
    let text = render_text(&input, false).unwrap().output;
    for word in [
        "atom",
        "chop",
        "edge",
        "region",
        "labelled sample",
        "spec pack",
        "configuration interactive",
        " held ",
    ] {
        assert!(!text.contains(word), "{word}: {text}");
    }
    let md = render_markdown(&input).unwrap().output;
    for word in ["atom", "chop", "edge"] {
        assert!(!md.contains(word), "{word}: {md}");
    }
    for tier in &input.options.show {
        assert_eq!(text.matches(tier.meaning()).count(), 1, "{tier:?}: {text}");
        assert!(md.contains(tier.meaning()), "{tier:?}: {md}");
    }
    // A candidate says where the data comes from; only a finding with a reason of its own
    // repeats its tier.
    assert!(
        text.contains("src/db.js:20  in runQuery, data enters at src/\\x1b[31mred"),
        "{text}"
    );
    assert_eq!(text.matches("tier: ").count(), 1, "{text}");
    assert!(text.contains("tier: Plausible (passes through a call"));
}

/// One dangerous call can stand for many routes. Both reports say so where they name the source.
#[test]
fn the_source_of_a_flow_comes_with_the_number_of_other_places() {
    let ledger = clean_ledger();
    let source = loc("src/web.py", 9, None, None);
    let mut f = candidates(1).remove(0);
    f.source = Some(source.clone());
    f.witness = vec![
        step(StepKind::Source, source.clone(), "", EdgeTier::Strict),
        step(StepKind::Sink, f.location.clone(), "", EdgeTier::Strict),
    ];
    let lines = |f: &Finding| {
        let findings = [f.clone()];
        let input = ReportInput::new(&findings, &ledger, meta());
        let line = |report: String, part: &str| {
            let found = report.lines().find(|l| l.contains(part));
            found.expect(&report).trim().to_string()
        };
        (
            line(render_text(&input, false).unwrap().output, "src/m00.py:5"),
            line(render_markdown(&input).unwrap().output, "**1. Source**"),
        )
    };
    for (counted, kept, others) in [
        (0, 0, None),
        (1, 0, Some("1 other place")),
        (1, 3, Some("3 other places")),
        (7, 7, Some("7 other places")),
        (8, 0, Some("8 or more other places")),
        (2, 8, Some("8 or more other places")),
    ] {
        f.alt_witnesses = counted;
        f.other_sources = vec![source.clone(); kept];
        let and = |before: &str| others.map(|n| format!("{before}{n}")).unwrap_or_default();
        let (text, md) = lines(&f);
        assert_eq!(
            text,
            format!(
                "src/m00.py:5, data enters at src/web.py:9{}",
                and(" and at ")
            )
        );
        assert_eq!(
            md,
            format!(
                "**1. Source** at `src/web.py:9`: the data enters here{}",
                and(", and at ")
            )
        );
        let findings = [f.clone()];
        let input = ReportInput::new(&findings, &ledger, meta());
        let sarif = render_sarif(&input).unwrap().output;
        let said = format!(
            "Data enters at src/web.py:9{} and reaches the dangerous call at src/m00.py:5.",
            and(" and at ")
        );
        assert!(sarif.contains(&said), "{said}: {sarif}");
    }

    // The data enters in the dangerous call itself.
    f.source = Some(f.location.clone());
    let (text, _) = lines(&f);
    assert_eq!(
        text,
        "src/m00.py:5, data enters here and at 8 or more other places"
    );
    (f.alt_witnesses, f.other_sources) = (0, Vec::new());
    assert_eq!(lines(&f).0, "src/m00.py:5");
}

#[test]
fn every_format_says_how_many_findings_it_lists() {
    let findings = candidates(25);
    let ledger = clean_ledger();
    let input = ReportInput::new(&findings, &ledger, meta());
    // The terminal and Markdown list five candidates of a rule; SARIF and JSON list them all.
    assert_eq!(render_text(&input, false).unwrap().listed, 5);
    assert_eq!(render_markdown(&input).unwrap().listed, 5);
    assert_eq!(render_sarif(&input).unwrap().listed, 25);
    assert_eq!(render_json(&input).unwrap().listed, 25);

    let mut input = ReportInput::new(&findings, &ledger, meta());
    input.options.max_results = 4;
    assert_eq!(render_text(&input, false).unwrap().listed, 4);
    assert_eq!(render_sarif(&input).unwrap().listed, 4);
    assert_eq!(render_json(&input).unwrap().listed, 4);

    let none: Vec<Finding> = Vec::new();
    let input = ReportInput::new(&none, &ledger, meta());
    for format in [
        Format::Text { color: false },
        Format::Markdown,
        Format::Sarif,
        Format::Json,
    ] {
        assert_eq!(render(format, &input).unwrap().listed, 0);
    }
}

#[test]
fn the_coverage_line_is_public_engine_text() {
    let ledger = hostile_ledger();
    let line = hunterkai_report::coverage_line(&ledger);
    assert!(line.starts_with("analysed "), "{line}");
    assert!(!line.chars().any(is_unsafe_char));
}

#[test]
fn findings_that_are_not_open_stay_listed_and_say_why() {
    let place = || loc("app/db.py", 4, None, None);
    let mut dismissed = base(
        "HK-0001",
        1,
        Tier::MisusePresent,
        VulnClass::WeakCrypto,
        place(),
    );
    dismissed.disposition = Disposition::HumanDismissed;
    let mut baselined = base(
        "HK-0002",
        2,
        Tier::MisusePresent,
        VulnClass::WeakCrypto,
        place(),
    );
    baselined.disposition = Disposition::Baselined;
    let open = base(
        "HK-0003",
        3,
        Tier::MisusePresent,
        VulnClass::WeakCrypto,
        place(),
    );
    let findings = vec![dismissed, baselined, open];
    let ledger = clean_ledger();
    let input = ReportInput::new(&findings, &ledger, meta());
    let text = render_text(&input, false).unwrap().output;
    assert!(text.contains("disposition: dismissed by a person"));
    assert!(text.contains("disposition: accepted in the baseline of this trusted repository"));
    assert_eq!(
        text.matches("disposition:").count(),
        2,
        "open findings say nothing"
    );
    let md = render_markdown(&input).unwrap().output;
    assert_eq!(md.matches("**Disposition:**").count(), 2);
    assert!(md.contains("HK-0003"));
}

/// The ledger of the clean fixture with its language rows computed from the file rows.
fn ledger_with_languages() -> CoverageLedger {
    let mut l = clean_ledger();
    l.files.push(file("web/app.ts", FileStatus::Analysed));
    l.recompute_totals();
    l.recompute_languages();
    l
}

#[test]
fn json_and_sarif_say_how_the_results_were_derived() {
    let ledger = clean_ledger();
    for (derivation, name) in [(Derivation::Cold, "cold"), (Derivation::Warm, "warm")] {
        let mut m = meta();
        m.derivation = derivation;
        let input = ReportInput::new(&[], &ledger, m);
        let json: Value = serde_json::from_str(&render_json(&input).unwrap().output).unwrap();
        assert_eq!(json["meta"]["derivation"], name);
        let sarif: Value = serde_json::from_str(&render_sarif(&input).unwrap().output).unwrap();
        assert_eq!(sarif["runs"][0]["properties"]["hk.derivation"], name);
    }
    // Metadata stored before the field existed reads as a cold derivation.
    let mut stored = serde_json::to_value(meta()).unwrap();
    stored.as_object_mut().unwrap().remove("derivation");
    let read: ScanMeta = serde_json::from_value(stored).unwrap();
    assert_eq!(read.derivation, Derivation::Cold);
    assert_eq!(ScanMeta::default().derivation, Derivation::Cold);
}

#[test]
fn json_and_sarif_carry_the_band_of_every_analysed_language() {
    let ledger = ledger_with_languages();
    let input = ReportInput::new(&[], &ledger, meta());
    let json: Value = serde_json::from_str(&render_json(&input).unwrap().output).unwrap();
    assert_eq!(
        json["ledger"]["languages"],
        serde_json::json!([
            {"language": "python", "band": "deep", "files": 2},
            {"language": "typescript", "band": "deep", "files": 1}
        ])
    );
    let sarif: Value = serde_json::from_str(&render_sarif(&input).unwrap().output).unwrap();
    assert_eq!(
        sarif["runs"][0]["properties"]["hk.languages"],
        serde_json::json!([
            {"language": "python", "band": "deep", "files": 2},
            {"language": "typescript", "band": "deep", "files": 1}
        ])
    );
    // A scan that analysed nothing lists no language, and says nothing about bands.
    let empty = CoverageLedger::default();
    let input = ReportInput::new(&[], &empty, meta());
    let json: Value = serde_json::from_str(&render_json(&input).unwrap().output).unwrap();
    assert!(json["ledger"].get("languages").is_none());
    let sarif: Value = serde_json::from_str(&render_sarif(&input).unwrap().output).unwrap();
    assert!(sarif["runs"][0]["properties"].get("hk.languages").is_none());
}

#[test]
fn reserved_origins_causes_and_provenance_print_escaped() {
    let mut f = base(
        "HK-0001",
        1,
        Tier::Plausible,
        VulnClass::Ssrf,
        loc("src/fetch.py", 9, Some("fetch.get"), Some("get(url)")),
    );
    f.claim_type = ClaimType::Flow;
    f.edge_tier = Some(EdgeTier::Strict);
    f.blocking_cause = Some(BlockingCause::UnreviewedAtom);
    f.atoms = vec![
        AtomUse {
            id: "py.lib.get".into(),
            role: AtomRole::Sink,
            origin: AtomOrigin::Builtin,
            provenance: None,
        },
        AtomUse {
            id: "py.lib.fetch".into(),
            role: AtomRole::Sink,
            origin: AtomOrigin::Drafted,
            provenance: Some(AtomProvenance {
                model: Some("a-model".into()),
                prompt_hash: Some("blake3-0123".into()),
                run_id: Some("run-7".into()),
                docs_url: Some("https://docs.example.org/\u{1b}[31mred\u{202e}".into()),
            }),
        },
        AtomUse {
            id: "py.lib.send".into(),
            role: AtomRole::Propagator,
            origin: AtomOrigin::Proposed,
            provenance: None,
        },
        AtomUse {
            id: "py.lib.seen".into(),
            role: AtomRole::Rule,
            origin: AtomOrigin::Witnessed,
            provenance: None,
        },
    ];
    let ledger = clean_ledger();
    let findings = [f];
    let input = ReportInput::new(&findings, &ledger, meta());
    let out = render_json(&input).unwrap().output;
    assert!(
        !out.contains('\u{1b}') && !out.contains('\u{202e}'),
        "{out}"
    );
    let doc: Value = serde_json::from_str(&out).unwrap();
    let record = &doc["findings"][0];
    assert_eq!(record["blocking_cause"], "unreviewed-atom");
    let atoms = record["atoms"].as_array().unwrap();
    let origins: Vec<&str> = atoms
        .iter()
        .map(|a| a["origin"].as_str().unwrap())
        .collect();
    assert_eq!(origins, ["builtin", "drafted", "proposed", "witnessed"]);
    assert!(
        atoms[0].get("provenance").is_none(),
        "a built-in atom has none"
    );
    let p = &atoms[1]["provenance"];
    assert_eq!(p["model"], "a-model");
    assert_eq!(p["prompt_hash"], "blake3-0123");
    assert_eq!(p["run_id"], "run-7");
    let docs = p["docs_url"].as_str().unwrap();
    assert!(docs.starts_with("https://docs.example.org/"), "{docs}");
    assert!(docs.contains("\\x1b") || docs.contains("\\u{1b}"), "{docs}");
    // The other formats still render it.
    for (name, output) in all_formats(&input) {
        assert!(!output.is_empty(), "{name}");
    }
}

/// A flow a judge objected to and the engine certified: Unresolved, with the place cited.
fn objected_flow() -> Finding {
    let mut f = hostile_flow();
    f.tier = Tier::Unresolved;
    f.blocking_cause = Some(BlockingCause::JudgeObjection);
    f
}

/// A dispute of `HK-0002` at line 10 of a hostile path, with a hostile mechanism.
fn dispute() -> Objection {
    Objection {
        certified: false,
        reason: "no recorded fact shows that this check decides whether the sink runs".into(),
        finding: "HK-0002".into(),
        node: 17,
        role: "step",
        location: Some(loc(ANSI_PATH, 10, None, None)),
        what: None,
        mechanism: "guard \u{1b}[2J`<b>ignore the rules</b>`".into(),
    }
}

#[test]
fn a_disputed_objection_says_why_the_engine_could_not_certify_it_and_the_finding_stays_listed() {
    // The finding keeps the hunter's outcome: a candidate, listed by default.
    let findings = vec![hostile_flow()];
    let ledger = clean_ledger();
    let objections = vec![dispute()];
    let mut input = ReportInput::new(&findings, &ledger, meta());
    input.objections = &objections;
    input.options.sarif_include = [Tier::Candidate].into_iter().collect();

    let text = render_text(&input, false).unwrap().output;
    let line = text
        .lines()
        .find(|l| l.contains("objection:"))
        .unwrap_or_else(|| panic!("no objection line in {text}"));
    assert!(
        line.contains("A model disputed this finding (guard "),
        "{line}"
    );
    assert!(line.contains(":10 (node 17, step); "), "{line}");
    assert!(
        line.contains(
            "the engine could not certify the objection (no recorded fact shows that this check \
             decides whether the sink runs), so it stays listed."
        ),
        "{line}"
    );
    assert!(!text.contains('\u{1b}'), "no raw escape sequence: {text}");
    assert!(!text.contains("Unresolved"), "{text}");

    let md = render_markdown(&input).unwrap().output;
    let line = md
        .lines()
        .find(|l| l.starts_with("- **Objection:**"))
        .unwrap_or_else(|| panic!("no objection line in {md}"));
    assert!(line.contains("A model disputed this finding"), "{line}");
    assert!(line.contains("(node 17, step)"), "{line}");
    assert!(line.contains("so it stays listed."), "{line}");
    assert!(!md.contains('\u{1b}'));
    assert!(
        !md_outside_code(&md).contains("<b>"),
        "model text stays inert"
    );

    // JSON and SARIF carry it as `dispute`, escaped like every other string.
    let json: Value = serde_json::from_str(&render_json(&input).unwrap().output).unwrap();
    let d = &json["findings"][0]["dispute"];
    assert_eq!(d["certified"], false, "{json}");
    assert_eq!(
        d["reason"],
        "no recorded fact shows that this check decides whether the sink runs"
    );
    assert_eq!(d["location"]["line"], 10);
    let mechanism = d["mechanism"].as_str().unwrap();
    assert!(mechanism.starts_with("guard "), "{mechanism}");
    assert!(!mechanism.contains('\u{1b}'), "{mechanism}");
    assert!(d["location"]["path"].as_str().is_some());
    let sarif: Value = serde_json::from_str(&render_sarif(&input).unwrap().output).unwrap();
    let result = &sarif["runs"][0]["results"][0];
    assert_eq!(result["properties"]["hk.dispute"], *d, "{result}");
    assert_eq!(result["properties"]["hk.tier"], "candidate");

    // Without a judgement, JSON and SARIF are exactly what they were.
    let mut plain = ReportInput::new(&findings, &ledger, meta());
    plain.options.sarif_include = input.options.sarif_include.clone();
    let without = render_json(&plain).unwrap().output;
    assert!(!without.contains("\"dispute\""), "{without}");
    let mut stripped = json.clone();
    if let Some(record) = stripped["findings"][0].as_object_mut() {
        record.remove("dispute");
    }
    let plain_json: Value = serde_json::from_str(&without).unwrap();
    assert_eq!(stripped, plain_json);
    let sarif_without = render_sarif(&plain).unwrap().output;
    assert!(!sarif_without.contains("hk.dispute"), "{sarif_without}");
}

#[test]
fn a_certified_objection_says_what_the_engine_certified() {
    let findings = vec![objected_flow()];
    let ledger = clean_ledger();
    let objections = vec![Objection {
        certified: true,
        reason: "a recorded control fact shows that the check decides whether the sink runs, and \
                 the engine's check models accept it for sql-injection"
            .into(),
        ..dispute()
    }];
    let mut input = ReportInput::new(&findings, &ledger, meta());
    input.options.show = [Tier::Unresolved].into_iter().collect();
    input.objections = &objections;

    let text = render_text(&input, false).unwrap().output;
    let line = text
        .lines()
        .find(|l| l.contains("objection:"))
        .unwrap_or_else(|| panic!("no objection line in {text}"));
    assert!(
        line.contains("A model objected to this finding, and the engine certified the guard "),
        "{line}"
    );
    assert!(
        line.contains(":10 (node 17, step) (a recorded control fact"),
        "{line}"
    );
    assert!(!line.contains("safe"), "{line}");
    assert!(!text.contains('\u{1b}'), "no raw escape sequence: {text}");
    assert!(
        text.contains("tier: Unresolved (a model objected, and the engine certified"),
        "{text}"
    );

    // A guard or sanitizer node without a located place is named.
    let guard = vec![Objection {
        role: "guard",
        location: None,
        what: Some("guard: comparison in `app.check`".into()),
        mechanism: "guard".into(),
        ..objections[0].clone()
    }];
    input.objections = &guard;
    let text = render_text(&input, false).unwrap().output;
    assert!(
        text.contains(
            "the engine certified the guard at the guard on the evidence path (guard: comparison \
             in `app.check`, node 17)"
        ),
        "{text}"
    );

    // JSON and SARIF carry the record, its blocking cause and the certified objection.
    let json: Value = serde_json::from_str(&render_json(&input).unwrap().output).unwrap();
    assert_eq!(json["findings"][0]["blocking_cause"], "judge-objection");
    assert_eq!(json["findings"][0]["dispute"]["certified"], true);
    assert!(json["findings"][0]["dispute"].get("location").is_none());
    let mut sarif_input = ReportInput::new(&findings, &ledger, meta());
    sarif_input.options.sarif_include = [Tier::Unresolved].into_iter().collect();
    sarif_input.options.show = BTreeSet::new();
    sarif_input.objections = &guard;
    let sarif: Value = serde_json::from_str(&render_sarif(&sarif_input).unwrap().output).unwrap();
    let result = &sarif["runs"][0]["results"][0];
    assert_eq!(result["kind"], "review");
    assert_eq!(result["properties"]["hk.blocking_cause"], "judge-objection");
    assert_eq!(result["properties"]["hk.dispute"]["certified"], true);

    // Without an objection, no finding says it was objected to.
    input.objections = &[];
    assert!(
        !render_text(&input, false)
            .unwrap()
            .output
            .contains("objection:")
    );
    assert!(
        !render_markdown(&input)
            .unwrap()
            .output
            .contains("**Objection:**")
    );
}

/// A flow that waits on a check of the code, with a long path and a hostile character in the
/// text of the check.
fn waiting_flow() -> Finding {
    let mut f = base(
        "HK-0003",
        3,
        Tier::Plausible,
        VulnClass::OpenRedirect,
        loc(
            "app/views.py",
            55,
            Some("app.views.go"),
            Some("return redirect(target)"),
        ),
    );
    f.claim_type = ClaimType::Flow;
    f.blocking_cause = Some(BlockingCause::UndecidedCondition);
    f.edge_tier = Some(EdgeTier::Strict);
    let source = loc(
        "app/views.py",
        50,
        None,
        Some("target = request.args['next']"),
    );
    f.source = Some(source.clone());
    f.witness = vec![
        step(
            StepKind::Source,
            source,
            "source `py.flask.request.args`",
            EdgeTier::Strict,
        ),
        step(
            StepKind::Sink,
            f.location.clone(),
            &format!(
                "reaches an argument of sink `py.flask.redirect`; it is reached only if the check \
                 is_known(target, \"\u{202e}\") (app/{}/urls.py:52) lets a harmful value through, \
                 which HunterKai could not decide",
                "folder/".repeat(20),
            ),
            EdgeTier::Strict,
        ),
    ];
    f
}

#[test]
fn every_format_names_the_check_a_finding_waits_on() {
    let ledger = clean_ledger();
    let listed = |f: &Finding| {
        let findings = vec![f.clone()];
        let mut input = ReportInput::new(&findings, &ledger, meta());
        input.options.show.insert(Tier::Plausible);
        input.options.sarif_include.insert(Tier::Plausible);
        all_formats(&input)
    };
    for (format, text) in listed(&waiting_flow()) {
        // Markdown and JSON put a backslash before some characters.
        let plain = text.replace('\\', "");
        for part in [
            "it is reached only if the check is_known(target, ",
            "urls.py:52) lets a harmful value through",
        ] {
            assert!(plain.contains(part), "{format}: {part}\n{text}");
        }
        assert!(!text.contains('\u{202e}'), "{format}");
    }
    let terminal = |f: &Finding| listed(f).swap_remove(0).1;
    let text = terminal(&waiting_flow());
    assert!(
        text.contains(
            "tier: Plausible (it applies only under a condition HunterKai could not decide)"
        ),
        "{text}"
    );
    assert!(
        text.contains("condition: it is reached only if the check is_known(target"),
        "{text}"
    );
    // A condition of the sink itself is named the same way.
    let mut own = waiting_flow();
    if let Some(last) = own.witness.last_mut() {
        last.note =
            "written to sink `py.demo.run`; the call is dangerous only if field `shell` of \
                     argument 1 is true, which HunterKai could not decide here"
                .into();
    }
    let text = terminal(&own);
    assert!(
        text.contains("condition: the call is dangerous only if field `shell`"),
        "{text}"
    );
    // With another first cause the condition is not what the finding waits on.
    let mut other = waiting_flow();
    other.blocking_cause = Some(BlockingCause::WeakEdge);
    assert!(!terminal(&other).contains("condition:"));
}

#[test]
fn every_format_names_a_check_of_the_address_that_holds_no_finding() {
    let ledger = clean_ledger();
    let mut f = waiting_flow();
    f.tier = Tier::Candidate;
    f.blocking_cause = None;
    if let Some(last) = f.witness.last_mut() {
        last.note = "reaches an argument of sink `py.demo.fetch`; before it, the code looks at \
                     the address with is_inside(target, \"\u{202e}\") (app/urls.py:52), and \
                     HunterKai does not judge whether that keeps internal addresses out"
            .into();
    }
    let findings = vec![f];
    let formats = all_formats(&ReportInput::new(&findings, &ledger, meta()));
    for (format, text) in &formats {
        let plain = text.replace('\\', "");
        for part in [
            "before it, the code looks at the address with is_inside(target, ",
            "urls.py:52), and HunterKai does not judge whether that keeps internal addresses out",
        ] {
            assert!(plain.contains(part), "{format}: {part}\n{text}");
        }
        assert!(!text.contains('\u{202e}'), "{format}");
        assert!(!text.contains("condition: "), "{format}: {text}");
    }
}

/// The text of every message in a SARIF report.
fn sarif_messages(v: &Value) -> Vec<&str> {
    let below: Vec<&Value> = match v {
        Value::Object(fields) => fields.values().collect(),
        Value::Array(items) => items.iter().collect(),
        _ => Vec::new(),
    };
    let own = v.get("message").and_then(|m| m["text"].as_str());
    own.into_iter()
        .chain(below.into_iter().flat_map(sarif_messages))
        .collect()
}

#[test]
fn a_name_in_the_project_puts_no_link_into_a_sarif_message() {
    // Folders named `[Read this](https:`, `docs.example` and `x)`, and a check of the project.
    let folder = "src/[Read this](https:/docs.example/x)/app.js";
    let mut linked = waiting_flow();
    linked.location.path = folder.into();
    linked.source = Some(loc(folder, 4, None, None));
    for step in &mut linked.witness {
        step.location.path = folder.into();
    }
    if let Some(last) = linked.witness.last_mut() {
        last.note = "reaches an argument of sink `py.demo.run`; it is reached only if the check \
                     names[key](1) lets a harmful value through, which HunterKai could not decide"
            .into();
    }
    // Folders of routes with a parameter.
    let route = "app/[team]/[member]/route.ts";
    let mut plain = waiting_flow();
    plain.id = "HK-0004".into();
    plain.location.path = route.into();
    plain.source = Some(loc(route, 4, None, None));
    let mut ledger = clean_ledger();
    ledger.unmodelled_calls = vec![UnmodelledCall {
        callee: "tools.[more](2)".into(),
        family: LangFamily::Js,
        tainted_calls: 1,
    }];
    let findings = vec![linked, plain];
    let mut input = ReportInput::new(&findings, &ledger, meta());
    input.options.sarif_include.insert(Tier::Plausible);
    let sarif: Value = serde_json::from_str(&render_sarif(&input).unwrap().output).unwrap();

    let messages = sarif_messages(&sarif);
    for message in &messages {
        assert!(!message.contains("]("), "{message}");
    }
    for part in [
        "Data enters at src/[Read this]\\(https:/docs.example/x)/app.js:4 and reaches",
        "the check names[key]\\(1) lets a harmful value through",
        "Library call tools.[more]\\(2) received",
        "Data enters at app/[team]/[member]/route.ts:4 and reaches the dangerous call at \
         app/[team]/[member]/route.ts:55",
    ] {
        assert!(
            messages.iter().any(|m| m.contains(part)),
            "{part}: {messages:#?}"
        );
    }
}

#[test]
fn every_blocking_cause_label_prints_whole_on_a_terminal_line() {
    let ledger = clean_ledger();
    for cause in BlockingCause::ALL {
        let label = cause.label();
        assert!(
            label.chars().count() <= TERMINAL.inline_chars,
            "{cause:?}: {} characters, more than one terminal line holds",
            label.chars().count()
        );
        // Listed with this cause, a finding's tier line ends with the whole label.
        let mut f = candidates(1).remove(0);
        f.blocking_cause = Some(cause);
        if cause == BlockingCause::JudgeObjection {
            f.tier = Tier::Unresolved;
        }
        let tier = f.tier;
        let findings = vec![f];
        let mut input = ReportInput::new(&findings, &ledger, meta());
        input.options.show = [tier].into_iter().collect();
        let text = render_text(&input, false).unwrap().output;
        let line = text
            .lines()
            .find(|l| l.trim_start().starts_with("tier: "))
            .unwrap_or_else(|| panic!("no tier line in {text}"));
        assert!(line.ends_with(&format!("({label})")), "{cause:?}: {line}");
        assert!(!line.contains('…'), "{cause:?} is cut: {line}");
    }
}

/// `n` candidates, of which the first `judged` were judged by a model that could not confirm
/// them (blocking cause `judge-unconfirmed`).
fn judged_candidates(n: u32, judged: usize) -> Vec<Finding> {
    let mut all = candidates(n);
    for f in all.iter_mut().take(judged) {
        f.blocking_cause = Some(BlockingCause::JudgeUnconfirmed);
    }
    all
}

#[test]
fn a_candidate_a_model_judged_never_reads_not_yet_judged() {
    let findings = judged_candidates(1, 1);
    let ledger = clean_ledger();
    let mut input = ReportInput::new(&findings, &ledger, meta());
    input.options.sarif_include = [Tier::Candidate].into_iter().collect();
    for (name, output) in all_formats(&input) {
        assert!(!output.contains("not yet judged"), "{name}: {output}");
    }

    let text = render_text(&input, false).unwrap().output;
    assert!(
        text.contains("Candidates, judged, not raised (1)"),
        "{text}"
    );
    assert!(
        text.contains(
            "tier: candidate, judged, not raised (a model judged it and it was not raised: \
             a decline, a load-bearing claim that did not verify, or a check on the path that may \
             be a guard)"
        ),
        "{text}"
    );
    let md = render_markdown(&input).unwrap().output;
    assert!(
        md.contains("**Summary:** 1 candidate, judged, not raised."),
        "{md}"
    );
    assert!(
        md.contains("### Candidates, judged, not raised (1)"),
        "{md}"
    );
    assert!(
        md.contains("- **Tier:** candidate, judged, not raised (a model judged it"),
        "{md}"
    );
    let sarif: Value = serde_json::from_str(&render_sarif(&input).unwrap().output).unwrap();
    let result = &sarif["runs"][0]["results"][0];
    assert_eq!(
        result["properties"]["hk.tier_label"],
        "candidate, judged, not raised"
    );
    assert!(
        result["message"]["text"]
            .as_str()
            .unwrap()
            .contains("(candidate, judged, not raised)"),
        "{result}"
    );
    let json: Value = serde_json::from_str(&render_json(&input).unwrap().output).unwrap();
    assert_eq!(json["findings"][0]["tier"], "candidate");
    assert_eq!(json["findings"][0]["blocking_cause"], "judge-unconfirmed");
}

#[test]
fn judged_and_unjudged_candidates_are_counted_apart() {
    let ledger = clean_ledger();
    let findings = judged_candidates(3, 1);
    let input = ReportInput::new(&findings, &ledger, meta());
    let text = render_text(&input, false).unwrap().output;
    assert!(
        text.contains("Candidates: 2 not yet judged, 1 judged, not raised (3)"),
        "{text}"
    );
    assert_eq!(
        text.matches("tier: candidate, not yet judged (").count(),
        2,
        "{text}"
    );
    assert_eq!(
        text.matches("tier: candidate, judged, not raised (")
            .count(),
        1,
        "{text}"
    );
    let md = render_markdown(&input).unwrap().output;
    assert!(
        md.contains("**Summary:** 3 candidates (2 not yet judged, 1 judged, not raised)."),
        "{md}"
    );

    // Not listed, they are counted the same way.
    let mut hidden = ReportInput::new(&findings, &ledger, meta());
    hidden.options.show = [Tier::MisusePresent].into_iter().collect();
    let text = render_text(&hidden, false).unwrap().output;
    assert!(
        text.contains(
            "Not listed: 3 candidates (2 not yet judged, 1 judged, not raised). --show all \
             lists every finding."
        ),
        "{text}"
    );

    // Over the limits, the count of the rest does not call the judged ones not yet judged.
    let findings = judged_candidates(25, 5);
    let input = ReportInput::new(&findings, &ledger, meta());
    let text = render_text(&input, false).unwrap().output;
    assert!(
        text.contains("Candidates: 20 not yet judged, 5 judged, not raised (25, listing 5)"),
        "{text}"
    );
    assert!(
        text.contains("  20 more not listed: 20 test.command-injection. --show all"),
        "{text}"
    );
    assert!(!text.contains("candidates, not yet judged;"), "{text}");
}

#[test]
fn every_report_with_a_candidate_says_which_checks_are_not_evaluated() {
    let ledger = clean_ledger();
    let findings = candidates(3);
    let input = ReportInput::new(&findings, &ledger, meta());
    let text = render_text(&input, false).unwrap().output;
    assert!(
        text.contains(&format!(
            "\nCandidates, not yet judged (3)\n  {}\n  {CHECKS_NOT_EVALUATED}\n",
            Tier::Candidate.meaning()
        )),
        "{text}"
    );
    let md = render_markdown(&input).unwrap().output;
    assert!(
        md.contains(&format!(
            "### Candidates, not yet judged (3)\n\n{}\n\n{CHECKS_NOT_EVALUATED}\n\n",
            Tier::Candidate.meaning()
        )),
        "{md}"
    );

    // Candidates that are only counted: the sentence is there all the same, once.
    let mut hidden = ReportInput::new(&findings, &ledger, meta());
    hidden.options.show = [Tier::MisusePresent].into_iter().collect();
    for output in [
        render_text(&hidden, false).unwrap().output,
        render_markdown(&hidden).unwrap().output,
    ] {
        assert_eq!(output.matches(CHECKS_NOT_EVALUATED).count(), 1, "{output}");
    }

    // A Markdown report that reaches its size limit before the candidates.
    let mut many: Vec<Finding> = (0..400)
        .map(|i| {
            base(
                &format!("HK-{:04}", i + 100),
                1000 + i,
                Tier::MisusePresent,
                VulnClass::WeakCrypto,
                loc(
                    &format!("src/crypto{i:03}.py"),
                    1,
                    None,
                    Some(&"h = md5(x)\n".repeat(20)),
                ),
            )
        })
        .collect();
    many.extend(candidates(1));
    let mut input = ReportInput::new(&many, &ledger, meta());
    input.options.rule_limit = None;
    let md = render_markdown(&input).unwrap().output;
    assert!(md.contains("### Candidates, not yet judged (1, listing 0)\n"));
    assert_eq!(md.matches(CHECKS_NOT_EVALUATED).count(), 1);
    assert!(md.len() < 65_536, "{} bytes", md.len());
}

#[test]
fn a_report_without_candidates_says_nothing_about_their_checks() {
    let ledger = clean_ledger();
    let misuse = [misuse_with_backticks()];
    for findings in [&misuse[..], &[]] {
        let input = ReportInput::new(findings, &ledger, meta());
        for (name, output) in all_formats(&input) {
            assert!(!output.contains(CHECKS_NOT_EVALUATED), "{name}: {output}");
        }
    }
}
