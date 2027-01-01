//! Running code rules: the patterns of a grammar's rules over each parsed unit, then the
//! predicates of every rule that uses the matched pattern. `patterns.rs` matches the patterns;
//! tree-sitter's query cursor does where that file says so, with the same matches.

use std::cell::Cell;
use std::ops::ControlFlow;
use std::time::{Duration, Instant};

use hunterkai_parse::Node;
use tree_sitter::{QueryCursor, QueryCursorOptions, QueryCursorState, StreamingIterator};

use crate::catalog::{Body, Catalog, MATCH_LIMIT};
use crate::context::{FileContext, UnitContext};
use crate::predicates::{MatchContext, MatchOut, Predicate};
use crate::same_decision;
use crate::text::SecretRange;
use crate::{Capped, Held, Hit, masking};
use crate::{development, settings};

/// Most rule evaluations per unit (a match counts once for every rule sharing its pattern). A
/// dozen rules look at every call, so a large module needs a dozen evaluations per call; this
/// bound stops only pathological input, never an ordinary large file.
const MAX_EVALUATIONS_PER_UNIT: usize = 2_000_000;

/// How long the patterns of the code rules may take on one file, all its units together, when the
/// caller sets no limit of its own (a capped row). Tree-sitter's query cursor keeps every match it
/// has begun, so a file of a few kilobytes with thousands of them in one place can keep it busy for
/// minutes; an ordinary file stays far below the limit. What was found until then stands. The checks of
/// a match are not counted: they have bounds of their own.
pub const QUERY_LIMIT: Duration = Duration::from_secs(20);

/// The capped row of a rule whose value-use predicate (`truncated`, `hashed`, `only_reads`) or
/// check of the code around the match (`function_calls`, `definition_uses`,
/// `definition_in_file`, `guarded_by`) hit a work bound: the predicate answered no, so an
/// `unless` filter kept the match, and a `plausible` context left it misuse present.
pub(crate) const VALUE_USE_BOUND: &str = "a value-use check hit its work bound and answered no";

/// The capped row of a rule whose `security_use` requirement hit a work bound: the
/// requirement held, so the match is kept.
const SECURITY_USE_BOUND: &str = "a security-use check hit its work bound and kept the match";

/// The capped row of a rule that met a regex pattern too long for the nested-quantifier check.
const PATTERN_BOUND: &str = "a regex pattern was too long for the nested-quantifier check";

/// Run every applicable code rule over every unit of the file, for at most `limit`. The secrets
/// of hits that go into another one are added to `unreported`. Returns the
/// literals of the units whose matches a bound cut: a rule that knows one of them as a secret may
/// not have seen it.
pub(crate) fn run(
    cat: &Catalog,
    file: &FileContext<'_>,
    applies: &[bool],
    limit: Duration,
    hits: &mut Vec<Hit>,
    unreported: &mut Vec<SecretRange>,
    caps: &mut Vec<Capped>,
) -> Vec<SecretRange> {
    let mut unread = Vec::new();
    let clock = Clock::new(limit);
    for (ui, unit) in file.units.iter().enumerate() {
        let first = hits.len();
        let mut check = UnitCheck {
            cat,
            file,
            ui,
            unit,
            applies,
            clock: &clock,
            evaluations: 0,
            cut: false,
            hits: &mut *hits,
            caps: &mut *caps,
        };
        if !check.by_patterns() {
            check.by_queries();
        }
        if check.cut {
            masking::unread_literals(unit, &cat.secrets, &mut unread);
        }
        // What one hit says about a setting depends on the unit's other hits.
        if let Some(own) = hits.get_mut(first..) {
            settings::settle(own, |rule| cat.rules.get(rule).map(|r| r.fix_note.as_str()));
        }
        same_decision::join(unit, &cat.rules, hits, first);
        unreported.extend(settings::join_fallbacks(&cat.rules, hits, first));
    }
    unread
}

/// The time that matching the patterns has taken on a file, and may take.
struct Clock {
    limit: Duration,
    spent: Cell<Duration>,
    /// When it went on last.
    resumed: Cell<Instant>,
}

impl Clock {
    fn new(limit: Duration) -> Clock {
        Clock {
            limit,
            spent: Cell::new(Duration::ZERO),
            resumed: Cell::new(Instant::now()),
        }
    }

    /// Run `work` and count its time.
    fn time<T>(&self, work: impl FnOnce() -> T) -> T {
        self.resumed.set(Instant::now());
        let value = work();
        self.spent
            .set(self.spent.get() + self.resumed.get().elapsed());
        value
    }

    /// Is the time over, before work that is to be counted?
    fn is_over(&self) -> bool {
        self.spent.get() >= self.limit
    }

    /// Is the time over, in the middle of work that is counted?
    fn is_over_now(&self) -> bool {
        self.spent.get() + self.resumed.get().elapsed() >= self.limit
    }
}

/// The check of one unit.
struct UnitCheck<'c, 'a> {
    cat: &'c Catalog,
    file: &'c FileContext<'a>,
    /// The number of the unit in the file.
    ui: usize,
    unit: &'c UnitContext<'a>,
    applies: &'c [bool],
    clock: &'c Clock,
    evaluations: usize,
    /// A bound cut the matches of the unit.
    cut: bool,
    hits: &'c mut Vec<Hit>,
    caps: &'c mut Vec<Capped>,
}

impl<'a> UnitCheck<'_, 'a> {
    fn applies(&self, rule: usize) -> bool {
        self.applies.get(rule).copied().unwrap_or(false)
    }

    /// Match the rules' patterns over the unit's nodes. False when tree-sitter's cursor has to
    /// match them, and nothing was checked then. The nodes this looks at are bounded, so it is not
    /// stopped in the middle; where the time is over before it begins, the cursor says so.
    fn by_patterns(&mut self) -> bool {
        let unit = self.unit;
        if self.clock.is_over() {
            return false;
        }
        let Some(lp) = self.cat.patterns_for(unit.lang()) else {
            return false;
        };
        let wanted: Vec<bool> = lp
            .pattern_rules
            .iter()
            .map(|rules| rules.iter().any(|ri| self.applies(*ri)))
            .collect();
        let limit = MATCH_LIMIT as usize;
        let found = unit.nodes().and_then(|nodes| {
            let matches = self
                .clock
                .time(|| lp.patterns.matches(nodes, unit.src, limit, &wanted))?;
            Some((nodes, matches))
        });
        let Some((nodes, matches)) = found else {
            return false;
        };
        for (pattern, captures) in matches.iter() {
            let Some(rules) = lp.pattern_rules.get(pattern) else {
                continue;
            };
            let captured: Vec<(&str, Node<'_>)> = captures
                .iter()
                .filter_map(|&(name, at)| Some((lp.patterns.name(name), nodes.node(at)?)))
                .collect();
            if !self.evaluate(rules, &captured) {
                break;
            }
        }
        true
    }

    /// Match the rules' queries with tree-sitter's cursor.
    fn by_queries(&mut self) {
        let (unit, clock) = (self.unit, self.clock);
        let Some(lq) = self.cat.queries_for(unit.lang()) else {
            return;
        };
        for part in &lq.parts {
            let names = part.query.capture_names();
            let mut cursor = QueryCursor::new();
            cursor.set_match_limit(MATCH_LIMIT);
            self.evaluations = 0;
            let stopped = Cell::new(false);
            {
                let mut progress = |_: &QueryCursorState| {
                    if clock.is_over_now() {
                        stopped.set(true);
                        ControlFlow::Break(())
                    } else {
                        ControlFlow::Continue(())
                    }
                };
                let options = QueryCursorOptions::new().progress_callback(&mut progress);
                let root = unit.parsed.tree().root_node();
                let mut matches = cursor.matches_with_options(&part.query, root, unit.src, options);
                while let Some(m) = clock.time(|| matches.next()) {
                    let Some(rules) = part.pattern_rules.get(m.pattern_index) else {
                        continue;
                    };
                    if !rules.iter().any(|ri| self.applies(*ri)) {
                        continue;
                    }
                    let captured: Vec<(&str, Node<'_>)> = m
                        .captures()
                        .iter()
                        .filter_map(|c| {
                            Some((*names.get(c.index as usize)?, unit.parsed.node(c.node)?))
                        })
                        .collect();
                    if !self.evaluate(rules, &captured) {
                        break;
                    }
                }
            }
            if stopped.get() {
                self.cut = true;
                // A file has one row in the ledger, the first of its rows in text order: this one
                // comes before a match limit that the same queries reached.
                self.caps.push(Capped::new(
                    "code-rules",
                    format!(
                        "after {} s the queries of the code rules were stopped",
                        clock.limit.as_millis().div_ceil(1000)
                    ),
                ));
            }
            if cursor.did_exceed_match_limit() {
                self.cut = true;
                self.caps.push(Capped::new(
                    "code-rules",
                    format!(
                        "more than {MATCH_LIMIT} simultaneous query matches in a {} unit",
                        unit.lang().as_str()
                    ),
                ));
            }
        }
    }

    /// Evaluate the rules of a match. False past the bound on evaluations.
    fn evaluate(&mut self, rules: &[usize], captured: &[(&str, Node<'a>)]) -> bool {
        for &ri in rules {
            if !self.applies(ri) {
                continue;
            }
            self.evaluations += 1;
            if self.evaluations > MAX_EVALUATIONS_PER_UNIT {
                self.cut = true;
                self.caps.push(Capped::new(
                    "code-rules",
                    format!("more than {MAX_EVALUATIONS_PER_UNIT} rule evaluations in one unit"),
                ));
                return false;
            }
            if let Some(hit) = evaluate(self.cat, self.file, self.ui, ri, captured, self.caps) {
                self.hits.push(hit);
            }
        }
        true
    }
}

/// Add the rule's capped row for `bound`, once.
pub(crate) fn note_bound(caps: &mut Vec<Capped>, rule: &str, bound: &str) {
    if !caps.iter().any(|c| c.stage == rule && c.bound == bound) {
        caps.push(Capped::new(rule, bound));
    }
}

/// One rule over one match. A value-use predicate that hit a work bound adds a capped row for
/// the rule.
fn evaluate<'a>(
    cat: &Catalog,
    file: &FileContext<'a>,
    ui: usize,
    ri: usize,
    captured: &[(&str, Node<'a>)],
    caps: &mut Vec<Capped>,
) -> Option<Hit> {
    let unit = file.units.get(ui)?;
    let rule = cat.rules.get(ri)?;
    let Body::Code(code) = &rule.body else {
        return None;
    };
    let report = captured
        .iter()
        .find(|(n, _)| *n == code.report)
        .map(|(_, node)| *node)?;
    if unit.in_partial_region(report.start_byte(), report.end_byte()) {
        return None;
    }
    let cx = MatchContext {
        file,
        unit,
        caps: captured,
        report,
        problem: &rule.fix_note,
        secrets: &cat.secrets,
        configuration: cat.configuration.as_ref(),
        tokens: cat.tokens.as_ref(),
        tables: cat.tables.as_ref(),
    };
    let mut out = MatchOut::default();
    let matched = code.where_.iter().all(|p| p.eval(&cx, &mut out));
    let mut unless_out = MatchOut::default();
    let skipped = matched && code.unless.iter().any(|p| p.eval(&cx, &mut unless_out));
    if out.bounded || unless_out.bounded {
        note_bound(caps, &rule.id, VALUE_USE_BOUND);
    }
    if out.pattern_unchecked || unless_out.pattern_unchecked {
        note_bound(caps, &rule.id, PATTERN_BOUND);
    }
    if !matched || skipped {
        return None;
    }
    // Requirements run only for matches that survive `unless`: they are the costliest checks.
    let mut required_out = MatchOut::default();
    let required = code.requires.iter().all(|p| p.eval(&cx, &mut required_out));
    if required_out.kept {
        note_bound(caps, &rule.id, SECURITY_USE_BOUND);
    }
    if !required {
        return None;
    }
    let needs_project_use = code
        .project_use
        .as_ref()
        .is_some_and(|u| u.when.iter().all(|p| p.eval(&cx, &mut MatchOut::default())));
    let mut context_out = MatchOut::default();
    let held = code
        .plausible
        .iter()
        .find(|p| context_holds(&p.when, &cx, &mut context_out))
        .map(|p| Held {
            cause: p.cause,
            note: p.note.clone(),
            switch: context_out.switch.take(),
        });
    let held = Held::strongest(held, out.held);
    if context_out.bounded {
        note_bound(caps, &rule.id, VALUE_USE_BOUND);
    }
    let range = report.start_byte()..report.end_byte();
    let mut development = Vec::new();
    if let Some(asked) = &code.development {
        let (refusal, mut bounded) = development::refusal(cat, unit, report, &asked.exits);
        development.extend(refusal);
        if asked
            .when
            .iter()
            .all(|p| p.eval(&cx, &mut MatchOut::default()))
        {
            let is_secret = out.secret.is_some();
            let (signs, open) = development::signs(cat, file.path, unit, &range, is_secret);
            development.extend(signs);
            bounded |= open;
        }
        if bounded {
            note_bound(caps, &rule.id, VALUE_USE_BOUND);
        }
    }
    if let Some(tests) = &cat.test_data
        && tests.is_by_name(&rule.id)
        && tests.is_settings(file.path)
    {
        let (is_own, bounded) = development::of_test_settings(cat, unit, &range);
        if is_own {
            development.push(development::DevelopmentSign::TestSettings { started: false });
        }
        if bounded {
            note_bound(caps, &rule.id, VALUE_USE_BOUND);
        }
    }
    Some(Hit {
        rule: ri,
        range,
        unit: Some(ui),
        symbol: None,
        secret: out.secret,
        detail: None,
        needs_project_use,
        returned_by: required_out.returned_by,
        development,
        present: out.present,
        remark: out.remark,
        asked: Vec::new(),
        also: None,
        held,
    })
}

/// Does a `plausible` context hold, with no work bound in the way? A context only ever lowers a
/// finding, so one that a bound left undecided does not count: `not` would turn the bound's "no"
/// into a "yes".
fn context_holds(when: &Predicate, cx: &MatchContext<'_, '_>, out: &mut MatchOut) -> bool {
    let earlier = std::mem::take(&mut out.bounded);
    let holds = when.eval(cx, out);
    let undecided = out.bounded;
    out.bounded |= earlier;
    holds && !undecided
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MisuseFinding;
    use crate::context::UnitContext;
    use hunterkai_core::{BlockingCause, Lang};

    const RULES: &str = r#"
version: 1
family: python
rules:
  - id: py.demo
    class: weak-crypto
    title: Demo
    message: Demo message.
    fix_note: demo-note
    query: |
      (call function: (_) @callee) @report
    where:
      - path: { capture: callee, is: ["demo.risky"] }
    plausible:
      - when: { scope: { kind: function, matches: '^preview_' } }
        cause: assumed-safe-use
        note: Only a preview.
      - when: { scope: { kind: function, matches: '^(preview|setting)_' } }
        cause: configured-setting
        note: Only when a setting asks for it.
    tests:
      must_match: |
        import demo
        demo.risky()
      must_match_plausible: |
        import demo
        def preview_page():
            demo.risky()
      must_not_match: |
        import demo
        demo.fine()
"#;

    fn findings(cat: &Catalog, src: &str) -> Vec<MisuseFinding> {
        assert!(cat.all_errors().is_empty(), "{:?}", cat.all_errors());
        let parsed = hunterkai_parse::parse(Lang::Python, src.as_bytes(), 512).unwrap();
        let file = FileContext {
            bytes: src.as_bytes(),
            units: vec![UnitContext::new(&parsed, src.as_bytes())],
            answers: &[],
            path: "demo.py",
        };
        let (mut hits, mut caps) = (Vec::new(), Vec::new());
        run(
            cat,
            &file,
            &[true],
            QUERY_LIMIT,
            &mut hits,
            &mut Vec::new(),
            &mut caps,
        );
        crate::render(cat, &file, src.as_bytes(), hits, &[], &mut caps)
    }

    #[test]
    fn a_context_holds_the_finding_at_plausible_and_says_why() {
        let cat = Catalog::load(&[("demo.yaml", RULES)]);
        let of = |function: &str| {
            let src = format!("import demo\n\ndef {function}():\n    demo.risky()\n");
            let found = findings(&cat, &src);
            assert_eq!(found.len(), 1);
            (found[0].blocking_cause, found[0].message.clone())
        };
        assert_eq!(of("page"), (None, "Demo message.".to_string()));
        // The first context that holds decides.
        assert_eq!(
            of("preview_page"),
            (
                Some(BlockingCause::AssumedSafeUse),
                "Only a preview. Demo message.".to_string()
            )
        );
        assert_eq!(
            of("setting_page"),
            (
                Some(BlockingCause::ConfiguredSetting),
                "Only when a setting asks for it. Demo message.".to_string()
            )
        );
    }

    #[test]
    fn a_site_reported_twice_is_held_only_when_both_hits_are() {
        let cat = Catalog::load(&[("demo.yaml", RULES)]);
        // The inner call sits in a lambda bound to a name no context knows.
        let src =
            "import demo\n\ndef preview_page():\n    demo.risky(plain=lambda: demo.risky())\n";
        let found = findings(&cat, src);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].blocking_cause, None);
    }

    #[test]
    fn contexts_are_checked_when_the_rules_load() {
        let fails = |from: &str, to: &str, want: &str| {
            let text = RULES.replacen(from, to, 1);
            assert_ne!(text, RULES);
            let cat = Catalog::load(&[("demo.yaml", &text)]);
            assert!(
                cat.errors.iter().any(|e| e.contains(want)),
                "{want}: {:?}",
                cat.errors
            );
        };
        fails("cause: assumed-safe-use", "cause: weak-edge", "cause is");
        fails("note: Only a preview.", "note: ' '", "needs a `note`");
        fails(
            "must_match_plausible: |",
            "path: a.py\n      must_not_match_: |",
            "unknown field",
        );
        let without = RULES
            .split("    plausible:")
            .next()
            .unwrap_or_default()
            .to_string()
            + "    tests:"
            + RULES.split("    tests:").nth(1).unwrap_or_default();
        let cat = Catalog::load(&[("demo.yaml", &without)]);
        assert!(
            cat.errors.iter().any(|e| e.contains("go together")),
            "{:?}",
            cat.errors
        );
    }
}
