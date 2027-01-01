//! Large functions full of weak hashes. The value-use filters and the security-use requirement
//! of the weak-hash rules read each hashed value's own occurrences and each local's own
//! bindings, not the whole function, so a file with thousands of matches in one function is
//! checked in time, every match is decided, and no value-use work bound is hit: matches with a
//! security use keep their findings (up to the per-rule cap), the others are dropped. When a
//! bound is hit, the match is kept and the rule writes a capped row.

use std::time::Instant;

use hunterkai_core::FileKind;
use hunterkai_misuse::{CheckOptions, FileInput, MisuseReport, check_file_with};

fn check(path: &str, src: &str) -> MisuseReport {
    let kind = FileKind::from_path(path);
    let units = hunterkai_parse::parse_file(kind, src.as_bytes(), 512).unwrap_or_default();
    check_file_with(
        &FileInput {
            path,
            kind,
            bytes: src.as_bytes(),
            units: &units,
        },
        &CheckOptions::default(),
    )
}

fn weak_hashes(r: &MisuseReport) -> usize {
    r.findings
        .iter()
        .filter(|f| f.rule_id == "js.weak-hash")
        .count()
}

/// Only the per-rule finding cap may be hit: no value-use check ran out of work.
fn only_the_finding_cap(r: &MisuseReport) {
    for c in &r.capped {
        assert!(
            c.stage == "js.weak-hash" && c.bound.starts_with("more than"),
            "unexpected capped row {c:?}"
        );
    }
}

/// One exported function binding `n` digests of `input[i]` to locals it never reads.
fn bound_digests(n: usize, input: &str) -> String {
    let mut src = format!("const crypto = require(\"crypto\");\nfunction digests({input}) {{\n");
    for i in 0..n {
        src.push_str(&format!(
            "  const d{i} = crypto.createHash(\"md5\").update({input}[{i}]).digest(\"hex\");\n"
        ));
    }
    src.push_str(&format!(
        "  return {input};\n}}\nmodule.exports = {{ digests }};\n"
    ));
    src
}

#[test]
fn digests_bound_to_locals_in_one_large_function() {
    let n = 6000;
    // Each digest hashes a password, a security use the requirement sees at once.
    let start = Instant::now();
    let report = check("src/digests.js", &bound_digests(n, "passwords"));
    eprintln!(
        "{n} bound digests of passwords in one function: {} ms",
        start.elapsed().as_millis()
    );
    assert_eq!(weak_hashes(&report), 100);
    only_the_finding_cap(&report);
    // Each digest hashes plain data and is never read: no security use, and the parameter read
    // thousands of times has no binding to follow, so every match is decided without a bound.
    let start = Instant::now();
    let report = check("src/digests.js", &bound_digests(n, "inputs"));
    eprintln!(
        "{n} bound digests of plain data in one function: {} ms",
        start.elapsed().as_millis()
    );
    assert_eq!(weak_hashes(&report), 0, "{:?}", report.findings);
    assert!(report.capped.is_empty(), "{:?}", report.capped);
}

/// One exported function binding `n` hash objects to locals it never reads, each fed `update`
/// when given.
fn bound_hash_objects(n: usize, update: Option<&str>) -> String {
    let param = update.unwrap_or("");
    let feed = update.map(|u| format!(".update({u})")).unwrap_or_default();
    let mut src = format!("const crypto = require(\"crypto\");\nfunction hashes({param}) {{\n");
    for i in 0..n {
        src.push_str(&format!(
            "  const h{i} = crypto.createHash(\"md5\"){feed};\n"
        ));
    }
    src.push_str("}\nmodule.exports = { hashes };\n");
    src
}

#[test]
fn hash_objects_bound_to_locals_in_one_large_function() {
    let n = 40_000;
    // Each hash object takes a secret, a security use the requirement sees at once.
    let start = Instant::now();
    let report = check("src/hashes.js", &bound_hash_objects(n, Some("secret")));
    eprintln!(
        "{n} bound hash objects fed a secret in one function: {} ms",
        start.elapsed().as_millis()
    );
    assert_eq!(weak_hashes(&report), 100);
    only_the_finding_cap(&report);
    // Hash objects that take no input and are never read: no security use, decided for each.
    let start = Instant::now();
    let report = check("src/hashes.js", &bound_hash_objects(n, None));
    eprintln!(
        "{n} unused hash objects in one function: {} ms",
        start.elapsed().as_millis()
    );
    assert_eq!(weak_hashes(&report), 0, "{:?}", report.findings);
    assert!(report.capped.is_empty(), "{:?}", report.capped);
}

/// A Python method that stores a weak digest of its own body on the object, and reads `self`
/// `uses` more times.
fn method_reading_self(uses: usize) -> String {
    let mut src = String::from(
        "import hashlib\n\n\nclass Page:\n    def render(self):\n        \
         self.stamp = hashlib.md5(self.body).hexdigest()\n",
    );
    for i in 0..uses {
        src.push_str(&format!("        self.part{i} = self.source{i}\n"));
    }
    src
}

/// An exported handler that hashes a request field into a label it renders, and reads `req`
/// `uses` more times.
fn handler_reading_req(uses: usize) -> String {
    let mut src = String::from(
        "const crypto = require(\"crypto\");\nfunction show(req, res) {\n  \
         const label = crypto.createHash(\"md5\").update(req.body.title).digest(\"hex\");\n  \
         render(label);\n",
    );
    for i in 0..uses {
        src.push_str(&format!("  log(req.query.field{i});\n"));
    }
    src.push_str("}\nmodule.exports = { show };\n");
    src
}

#[test]
fn parameters_read_often_are_decided_like_parameters_read_once() {
    // A parameter (`self`, `req`) read far more often than one local's uses are followed has
    // no binding inside the function, so the hashed input is decided the same way in a long
    // method as in a short one: no security use, no finding and no capped row.
    for uses in [2, 80, 2000] {
        let report = check("app/pages.py", &method_reading_self(uses));
        let weak = report
            .findings
            .iter()
            .filter(|f| f.rule_id == "py.weak-hash")
            .count();
        assert_eq!(weak, 0, "{uses} uses of self: {:?}", report.findings);
        assert!(
            report.capped.is_empty(),
            "{uses} uses of self: {:?}",
            report.capped
        );
        let report = check("src/show.js", &handler_reading_req(uses));
        assert_eq!(
            weak_hashes(&report),
            0,
            "{uses} uses of req: {:?}",
            report.findings
        );
        assert!(
            report.capped.is_empty(),
            "{uses} uses of req: {:?}",
            report.capped
        );
    }
}

#[test]
fn a_value_use_bound_keeps_the_match_and_writes_a_capped_row() {
    // More uses of one local than a value-use check reads: whether every use cuts the digest
    // short is not decided, so the weak hash is reported and the bound is listed.
    let uses = "    log(digest[:8])\n".repeat(80);
    let src = format!(
        "import hashlib\n\n\ndef fingerprints(data):\n    digest = hashlib.md5(data).hexdigest()\n{uses}"
    );
    let report = check("app/fingerprints.py", &src);
    let weak = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "py.weak-hash")
        .count();
    assert_eq!(weak, 1);
    assert!(
        report
            .capped
            .iter()
            .any(|c| c.stage == "py.weak-hash" && c.bound.contains("value-use")),
        "{:?}",
        report.capped
    );
    // With few enough uses the check is decided: every use is cut short, nothing is capped.
    let few = src.replace(&uses, &"    log(digest[:8])\n".repeat(8));
    let report = check("app/fingerprints.py", &few);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert!(report.capped.is_empty(), "{:?}", report.capped);
}

/// A module with a helper that returns a SHA-1 digest of plain text, and `n` callers that show
/// it.
fn helper_with_callers(n: usize) -> String {
    let mut src = String::from(
        "const crypto = require(\"crypto\");\n\
         function sumOfWords(words) {\n  return crypto.createHash(\"sha1\").update(words).digest(\"hex\");\n}\n",
    );
    let mut names = Vec::new();
    for i in 0..n {
        src.push_str(&format!(
            "function show{i}(label) {{\n  render(sumOfWords(label));\n}}\n"
        ));
        names.push(format!("show{i}"));
    }
    src.push_str(&format!("module.exports = {{ {} }};\n", names.join(", ")));
    src
}

#[test]
fn a_security_use_bound_keeps_the_match_and_writes_a_capped_row() {
    // More calls of the helper than the requirement reads: whether some caller uses the digest
    // for security is not decided, so the weak hash is reported and the bound is listed.
    let report = check("src/labels.js", &helper_with_callers(70));
    assert_eq!(weak_hashes(&report), 1, "{:?}", report.findings);
    assert!(
        report
            .capped
            .iter()
            .any(|c| c.stage == "js.weak-hash" && c.bound.contains("security-use")),
        "{:?}",
        report.capped
    );
    // With few enough calls the requirement is decided: no caller uses the digest for security.
    let report = check("src/labels.js", &helper_with_callers(8));
    assert_eq!(weak_hashes(&report), 0, "{:?}", report.findings);
    assert!(report.capped.is_empty(), "{:?}", report.capped);
}

/// A handler that echoes the caller's origin and allows credentials `n` statements later.
fn handler_allowing_credentials_late(n: usize) -> String {
    format!(
        "function allow(req, res) {{\n  \
         res.setHeader(\"Access-Control-Allow-Origin\", req.headers.origin);\n{}  \
         res.setHeader(\"Access-Control-Allow-Credentials\", \"true\");\n}}\n",
        "  res.setHeader(\"X-Page\", String(req.path));\n".repeat(n)
    )
}

/// A context that lowers a finding must not hold because a function is too large to read.
#[test]
fn a_context_a_bound_leaves_undecided_does_not_lower_the_finding() {
    let rule = "js.cors-credentials-any-origin";
    for (n, rows) in [(10, 0), (20_000, 1)] {
        let r = check("src/headers.js", &handler_allowing_credentials_late(n));
        let found: Vec<_> = r.findings.iter().filter(|f| f.rule_id == rule).collect();
        assert_eq!(found.len(), 1, "{n}");
        assert_eq!(found[0].blocking_cause, None, "{n}");
        assert_eq!(
            r.capped.iter().filter(|c| c.stage == rule).count(),
            rows,
            "{n}"
        );
    }
}
