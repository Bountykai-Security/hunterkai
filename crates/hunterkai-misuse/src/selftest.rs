//! The rule self-test: every rule's `must_match` snippets must produce a finding of that rule
//! that is misuse present, its `must_match_plausible` snippets only findings held at Plausible,
//! and its `must_not_match` snippets none. Code snippets of JavaScript-family rules run under
//! the JavaScript, TypeScript and TSX grammars alike, and every code snippet must parse without
//! errors, so a broken snippet can never pass by accident.

use hunterkai_core::ledger::FileStatus;
use hunterkai_core::{FileKind, Lang};

use crate::catalog::{Body, Rule, Snippet, catalog};
use crate::{
    CheckOptions, DevelopmentSettings, FileInput, MisuseFinding, ProjectUses, check_file_with,
};

/// The (path, kind) pairs a snippet runs under.
fn targets(rule: &Rule, snippet: &Snippet) -> Vec<String> {
    if let Some(p) = snippet.path.as_ref().or(rule.tests.path.as_ref()) {
        return vec![p.clone()];
    }
    match &rule.body {
        Body::Code(code) => code
            .sources
            .iter()
            .map(|(lang, _)| match lang {
                Lang::Python => "app/snippet.py".to_string(),
                Lang::JavaScript => "src/snippet.js".to_string(),
                Lang::TypeScript => "src/snippet.ts".to_string(),
                Lang::Tsx => "src/snippet.tsx".to_string(),
            })
            .collect(),
        Body::Text(_) => vec!["src/snippet.txt".to_string()],
        Body::Config(_) => vec!["config/snippet.env".to_string()],
        Body::Workflow(_) => vec![".github/workflows/snippet.yml".to_string()],
    }
}

/// Run one snippet as the file at `path`, the only file of its project.
pub(crate) fn run_snippet(path: &str, code: &str) -> Result<Vec<MisuseFinding>, String> {
    let kind = FileKind::from_path(path);
    let bytes = code.as_bytes();
    let units = if kind.is_code() {
        let units = hunterkai_parse::parse_file(kind, bytes, 512).map_err(|e| e.to_string())?;
        if let Some(u) = units.iter().find(|u| u.is_partial()) {
            return Err(format!(
                "snippet does not parse cleanly as {} (error ranges {:?})",
                u.lang.as_str(),
                u.error_ranges
            ));
        }
        units
    } else {
        Vec::new()
    };
    let input = FileInput {
        path,
        kind,
        bytes,
        units: &units,
    };
    let report = check_file_with(&input, &CheckOptions::default());
    // A snippet that could not be read (a workflow that is not valid YAML) must never pass a
    // must_not_match test by accident.
    if let Some(n) = report.not_checked.first() {
        return Err(format!("snippet not checked: {}", n.reason));
    }
    let mut uses = ProjectUses::default();
    uses.add_file(kind, &FileStatus::Analysed, report.project_uses.as_deref());
    let mut findings = report.findings;
    findings.retain(|f| uses.keeps(path, f));
    let mut settings = DevelopmentSettings::of(findings.iter().map(|f| (path, f)));
    settings.add_text(path, kind, Some(bytes));
    for f in &mut findings {
        settings.hold(path, f);
    }
    Ok(findings)
}

#[test]
fn every_rule_snippet_behaves() {
    let cat = catalog();
    assert!(
        cat.errors.is_empty(),
        "rule files do not load: {:#?}",
        cat.errors
    );
    let mut failures = Vec::new();
    for rule in &cat.rules {
        // Does a finding of the rule say what the snippet asks for?
        let says = |s: &Snippet, own: &[&MisuseFinding]| {
            s.message
                .as_ref()
                .is_none_or(|m| own.iter().any(|f| f.message.contains(m.as_str())))
        };
        for (kind, held, list) in [
            ("must_match", false, &rule.tests.must_match),
            (
                "must_match_plausible",
                true,
                &rule.tests.must_match_plausible,
            ),
        ] {
            for (i, s) in list.iter().enumerate() {
                for path in targets(rule, s) {
                    let found = match run_snippet(&path, &s.code) {
                        Ok(found) => found,
                        Err(e) => {
                            failures.push(format!("{} {kind}[{i}] as {path}: {e}", rule.id));
                            continue;
                        }
                    };
                    let own: Vec<&MisuseFinding> =
                        found.iter().filter(|f| f.rule_id == rule.id).collect();
                    let is_held = |f: &&MisuseFinding| f.blocking_cause.is_some();
                    let tier_ok = if held {
                        !own.is_empty() && own.iter().all(is_held)
                    } else {
                        !own.iter().all(is_held)
                    };
                    if !tier_ok || !says(s, &own) {
                        failures.push(format!(
                            "{} {kind}[{i}] as {path}: got {:?}",
                            rule.id,
                            found
                                .iter()
                                .map(|f| (f.rule_id.as_str(), f.blocking_cause, f.message.as_str()))
                                .collect::<Vec<_>>()
                        ));
                    }
                }
            }
        }
        for (i, s) in rule.tests.must_not_match.iter().enumerate() {
            for path in targets(rule, s) {
                match run_snippet(&path, &s.code) {
                    Ok(found) => {
                        if let Some(f) = found.iter().find(|f| f.rule_id == rule.id) {
                            failures.push(format!(
                                "{} must_not_match[{i}] as {path}: fired at line {}",
                                rule.id, f.span.start_line
                            ));
                        }
                    }
                    Err(e) => {
                        failures.push(format!("{} must_not_match[{i}] as {path}: {e}", rule.id))
                    }
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} snippet failures:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn every_rule_has_both_kinds_of_snippet() {
    for rule in &catalog().rules {
        assert!(!rule.tests.must_match.is_empty(), "{}", rule.id);
        assert!(!rule.tests.must_not_match.is_empty(), "{}", rule.id);
    }
}

#[test]
fn every_query_compiles_for_its_grammars() {
    let cat = catalog();
    for rule in &cat.rules {
        if let Body::Code(code) = &rule.body {
            for (lang, src) in &code.sources {
                let q = tree_sitter::Query::new(&hunterkai_parse::language(*lang), src);
                assert!(
                    q.is_ok(),
                    "{} does not compile for {lang:?}: {:?}",
                    rule.id,
                    q.err()
                );
            }
            assert!(!code.sources.is_empty(), "{}", rule.id);
        }
    }
    for lq in cat.all_queries() {
        assert_eq!(lq.parts.len(), 1, "combined {:?} query fell back", lq.lang);
        let part = &lq.parts[0];
        assert_eq!(part.pattern_rules.len(), part.query.pattern_count());
        assert!(part.pattern_rules.iter().all(|r| !r.is_empty()));
        // Identical patterns are shared: the "every call" pattern serves many rules at once.
        assert!(
            part.pattern_rules.iter().any(|r| r.len() > 3),
            "{:?}: no shared pattern",
            lq.lang
        );
    }
}

#[test]
fn every_rule_keeps_all_of_its_patterns() {
    // Splitting a rule's query into shared patterns must never lose a pattern of the rule.
    let cat = catalog();
    for lq in cat.all_queries() {
        for (ri, rule) in cat.rules.iter().enumerate() {
            let Body::Code(code) = &rule.body else {
                continue;
            };
            let Some((_, src)) = code.sources.iter().find(|(l, _)| *l == lq.lang) else {
                continue;
            };
            let own = tree_sitter::Query::new(&hunterkai_parse::language(lq.lang), src)
                .map(|q| q.pattern_count())
                .unwrap_or(0);
            let shared = lq
                .parts
                .iter()
                .map(|p| p.pattern_rules.iter().filter(|r| r.contains(&ri)).count())
                .sum::<usize>();
            assert!(shared >= 1 && shared <= own, "{} on {:?}", rule.id, lq.lang);
        }
    }
}
