//! The coverage ledger of one scan, assembled with [`hunterkai_ledger::LedgerBuilder`].
//!
//! * **Files.** One row per file of the universe with its final status: the universe's own
//!   rows, the status the analysis workers reported, and `not-analysed` for dependency
//!   lockfiles (dependency versions are not checked in this version). One row per skipped
//!   directory. The ledger's universe kind is the universe's: `git` when Git's listing guided the
//!   walk (`hunterkai_universe::listing`).
//! * **Config.** The in-tree configuration rows of [`crate::trust`].
//! * **Flow accounting.** Call sites by edge strength, library calls without a model that received
//!   tainted data, the modelled libraries the scan imports, and the web frameworks without a
//!   model that code outside test scope uses (`modelled: false`).
//! * **Layers.** One row per analysis layer with a deterministic work count, and one `capped` row
//!   per work bound the flow analysis reached (`<stage>:<bound>`, or `coarser:<stage>:<bound>`
//!   where past the bound the results are coarser, with the work each bound counts) and per work
//!   bound lowering reached (`lowering:<bound>` or `coarser:lowering:<bound>`, with the places
//!   summed over the modules: `hunterkai_ir::Module::bound_hits`). The main
//!   `bind`, `taint`, `witness` and `stored` rows are `capped` only when a bound stopped their
//!   stage ([`MAIN_ROWS`]); a bound that cut a list or gave a coarser answer has its own row and
//!   leaves the main row `ran`. The universe
//!   says how it was listed: `universe:git` (`ran`, with the entries Git listed) and
//!   `universe:uncounted-directories` (`ran`, with the skipped directories whose files were not
//!   counted), or one `universe:git:<reason>` row when the walk ran alone (`skipped` when the
//!   root is not a Git working tree, `unavailable` when Git failed, `capped` at a bound). The
//!   `worker-memory-cap` row says whether the operating system enforced the analysis workers'
//!   memory cap: `ran` with the cap in MiB as its work, or `unavailable` when this platform (or
//!   the operating system at run time) could not enforce it. The `misuse` row is `capped` when
//!   test or fixture files that production code imports were not checked again with the
//!   production misuse rules: with a `misuse:imported-test-code` row counting the files when the
//!   analysis workers had stopped, and with a `misuse:imports-unresolved` row counting the files
//!   on such paths when the imports between modules could not be resolved (so which of them
//!   production code imports is unknown). It is `capped` too, with a `misuse:setting-defaults`
//!   row counting the files, when findings that a setting holds back were not checked against
//!   what other files give the setting because the workers had stopped. Layer rows
//!   carry `wall_ms: 0`: the stored ledger is deterministic, so the same tree gives a
//!   byte-identical ledger; the run's measured times are kept in its `timings.json`.
//! * **Sinks without a witness.** One `sinks_without_witness` row per sink whose dangerous
//!   values carry a class but whose (sink, class) group got no witness, so no candidate: the
//!   sink, the class, the sink atom and why (`capped`, `shared-state` or `not-found`).
//! * **Classes.** Every vulnerability class with its state and a coverage statement derived from
//!   the spec packs and the misuse rules (never a promise to find every bug). The statement names
//!   the rules of the class that are held for review ([`crate::tiering::HeldRules`]); the class is
//!   `held` when every rule of it is.
//! * **Candidates.** Flow findings counted by tier: every candidate ends in exactly one state.
//!
//! The builder sorts every list and checks conservation; a failure is an engine bug and fails
//! the scan rather than write a ledger that does not add up.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::OnceLock;

use hunterkai_core::ledger::SinkRow;
use hunterkai_core::ledger::{
    ClassRow, ConfigRow, CoverageLedger, FileStatus, FrameworkRow, LayerRow,
};
use hunterkai_core::record::Finding;
use hunterkai_core::{ClaimType, LangFamily, VulnClass};
use hunterkai_flow::bounds::{Bound, Effect};
use hunterkai_flow::{CappedStage, FlowResult, UnwitnessedSink};
use hunterkai_ir::{LoweringBound, Module};
use hunterkai_ledger::{LedgerBuilder, LedgerError};
use hunterkai_misuse::{RuleInfo, mask_known_secrets};
use hunterkai_specs::SpecSet;
use hunterkai_specs::flow_rules::HeldForReview;
use hunterkai_universe::Universe;

use crate::redact::{Syntax, redact_fragment};

/// The `what` of a dependency lockfile's `not-analysed` row.
pub const NOT_ANALYSED_LOCKFILE: &str = "dependency lockfile";

/// The layer row counting the test, fixture and example files that were not checked again with
/// the production misuse rules because the imports between modules could not be resolved.
pub const LAYER_IMPORTS_UNRESOLVED: &str = "misuse:imports-unresolved";

/// Names listed in one class statement before "and N more".
const NAMES_IN_STATEMENT: usize = 6;

fn names_phrase(names: &[String]) -> String {
    let mut s = names
        .iter()
        .take(NAMES_IN_STATEMENT)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if names.len() > NAMES_IN_STATEMENT {
        let _ = write!(s, " and {} more", names.len() - NAMES_IN_STATEMENT);
    }
    s
}

/// Every class with its state and coverage statement, from the spec packs and the misuse rules.
pub fn class_rows(specs: &SpecSet) -> Vec<ClassRow> {
    class_rows_of(specs, &hunterkai_misuse::rules())
}

/// [`class_rows`] with these misuse rules.
fn class_rows_of(specs: &SpecSet, rules: &[RuleInfo]) -> Vec<ClassRow> {
    let marked = crate::tiering::HeldRules::of(specs, rules);
    VulnClass::ALL
        .iter()
        .map(|&class| {
            let packs: Vec<String> = specs
                .packs()
                .iter()
                .filter(|p| p.sinks.iter().any(|s| s.class == class))
                .map(|p| p.pack.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let rule_ids: Vec<String> = rules
                .iter()
                .filter(|r| r.class == class)
                .map(|r| r.id.clone())
                .collect();
            let mut parts: Vec<String> = Vec::new();
            if !packs.is_empty() {
                parts.push(format!(
                    "flows into the sinks of {} spec {} ({})",
                    packs.len(),
                    if packs.len() == 1 { "pack" } else { "packs" },
                    names_phrase(&packs)
                ));
            }
            parts.extend(stored_part(specs, class));
            parts.extend(pointer_part(specs, class));
            if !rule_ids.is_empty() {
                parts.push(format!(
                    "{} local {} ({})",
                    rule_ids.len(),
                    if rule_ids.len() == 1 { "rule" } else { "rules" },
                    names_phrase(&rule_ids)
                ));
            }
            let mut every_rule = specs.flow_rules_of(class);
            every_rule.extend(rule_ids);
            let held = |which: HeldForReview| -> Vec<String> {
                let ids = every_rule.iter().filter(|id| marked.held(id) == which);
                ids.cloned().collect()
            };
            let held_rules = held(HeldForReview::All);
            let held_through_functions = held(HeldForReview::ThroughFunctions);
            let (state, mut statement) = if parts.is_empty() {
                ("not-applicable", "Not checked in this version.".to_string())
            } else if class.is_held() {
                (
                    "held",
                    format!(
                        "Precision for this class is not measured yet, so its findings are \
                         Plausible; checks {}.",
                        parts.join("; ")
                    ),
                )
            } else {
                // With every rule of the class held for all its findings, none of them is listed by
                // default: the class is held like one whose precision is not measured.
                let all_held = held_rules.len() == every_rule.len() && !held_rules.is_empty();
                (
                    if all_held { "held" } else { "enabled" },
                    format!("Checks {}.", parts.join("; ")),
                )
            };
            if !held_rules.is_empty() {
                let _ = write!(
                    statement,
                    " Held for review, so at most Plausible: {}.",
                    names_phrase(&held_rules)
                );
            }
            if !held_through_functions.is_empty() {
                let _ = write!(
                    statement,
                    " Held for findings that pass through several functions, so these are at most \
                     Plausible: {}.",
                    names_phrase(&held_through_functions)
                );
            }
            ClassRow {
                class,
                state: state.to_string(),
                statement,
            }
        })
        .collect()
}

/// "N spec pack(s) (names)".
fn packs_phrase(packs: &[String]) -> String {
    format!(
        "{} spec {} ({})",
        packs.len(),
        if packs.len() == 1 { "pack" } else { "packs" },
        names_phrase(packs)
    )
}

/// Packs (sorted names) whose rows `pick` says yes to.
fn packs_with(specs: &SpecSet, pick: impl Fn(&hunterkai_specs::SpecPack) -> bool) -> Vec<String> {
    specs
        .packs()
        .iter()
        .filter(|p| pick(p))
        .map(|p| p.pack.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// How stored cross-site scripting is checked: request data written through the stored-value
/// writes of the packs and read back into the sinks of reflected and DOM cross-site scripting.
fn stored_part(specs: &SpecSet, class: VulnClass) -> Option<String> {
    if class != VulnClass::XssStored {
        return None;
    }
    let writes = packs_with(specs, |p| p.stored_writes.iter().any(|w| !w.builds));
    let sinks = packs_with(specs, |p| {
        p.sinks
            .iter()
            .any(|s| matches!(s.class, VulnClass::XssReflected | VulnClass::XssDom))
    });
    if writes.is_empty() || sinks.is_empty() {
        return None;
    }
    Some(format!(
        "request data written through the database writes of {} and read back into the \
         cross-site scripting sinks of {}; the store between them is modelled, not proved",
        packs_phrase(&writes),
        packs_phrase(&sinks)
    ))
}

/// How the review pointers of a class are found: the request-forgery rules of the packs give
/// cross-site request forgery its Assist pointers.
fn pointer_part(specs: &SpecSet, class: VulnClass) -> Option<String> {
    if class != VulnClass::Csrf {
        return None;
    }
    let packs = packs_with(specs, |p| !p.csrf.is_empty());
    (!packs.is_empty()).then(|| {
        format!(
            "state-changing routes that trust a cookie session with no CSRF control in their \
             application, as Assist pointers (never findings) from the request-forgery rules of \
             {}",
            packs_phrase(&packs)
        )
    })
}

/// [`class_rows`] of the built-in spec packs, computed once.
pub fn builtin_class_rows(specs: &SpecSet) -> &'static [ClassRow] {
    static ROWS: OnceLock<Vec<ClassRow>> = OnceLock::new();
    ROWS.get_or_init(|| class_rows(specs))
}

/// What happened in the scan, for the ledger.
pub struct ScanAccount<'a> {
    pub universe: &'a Universe,
    /// The final status of each universe file the analysis decided (by universe index).
    pub statuses: &'a [Option<FileStatus>],
    pub config: Vec<ConfigRow>,
    /// The flow result, or `None` when the flow analysis could not run.
    pub flow: Option<&'a FlowResult>,
    /// Files sent to the analysis workers.
    pub jobs: u64,
    /// Modules lowered.
    pub modules: u64,
    /// Misuse findings reported by the rules.
    pub misuse_findings: u64,
    /// Test, fixture and example files that production code imports but that were not checked
    /// again with the production misuse rules, because the analysis workers had stopped.
    pub imported_unchecked: u64,
    /// Test, fixture and example files (modules the production misuse rules skip) that were not
    /// checked again with those rules because the imports between modules could not be
    /// resolved: whether production code imports them is unknown.
    pub imports_unresolved: u64,
    /// Files with findings that a setting holds back which were not checked against what the
    /// other files give the setting ([`crate::setting_defaults`]), because the analysis workers
    /// had stopped.
    pub settings_unasked: u64,
    /// The bounds reached while finding the modules each module names in a string
    /// (`hunterkai_flow::ModuleLinks::capped`) and while masking names
    /// ([`crate::records::mask_names`]), each written as its own `capped` row.
    pub link_capped: &'a [CappedStage],
    /// The analysis workers stopped before every file was analysed.
    pub pool_stopped: bool,
    /// Files not analysed because their bytes did not fit in the scan's analysed-source budget
    /// (`crate::budgets`): the `parse` layer row is then `capped`, and the
    /// [`crate::budgets::LAYER_SOURCE_BYTES`] row counts them.
    pub source_bytes_left_out: u64,
    /// The memory cap of each analysis worker, in MiB.
    pub worker_memory_mib: u64,
    /// The operating system enforced that cap on every worker.
    pub worker_memory_enforced: bool,
    pub findings: &'a [Finding],
    pub classes: &'a [ClassRow],
    /// The work bounds of lowering the modules reached, each with its places summed over the
    /// modules ([`lowering_bounds`]).
    pub lowering_bounds: BTreeMap<LoweringBound, u64>,
}

/// The work bounds of lowering that `modules` reached, each with its places summed over them.
pub fn lowering_bounds(modules: &[Module]) -> BTreeMap<LoweringBound, u64> {
    let mut out: BTreeMap<LoweringBound, u64> = BTreeMap::new();
    for m in modules {
        for (&bound, &n) in &m.bound_hits {
            let total = out.entry(bound).or_insert(0);
            *total = total.saturating_add(n);
        }
    }
    out
}

/// The main flow rows, each with the stages whose stopping bounds ([`Effect::Stops`]) turn it
/// `capped`. A bound of these stages that truncates a list or gives a coarser answer writes its
/// own row and leaves the main row `ran`: what its stage found until the end stands.
pub const MAIN_ROWS: [(&str, &[&str]); 4] = [
    ("bind", &["binding"]),
    ("taint", &["summaries", "propagation"]),
    ("witness", &["witness", "chop", "candidates"]),
    ("stored", &["stored"]),
];

/// The stages whose stopping bounds turn the main row `name` capped ([`MAIN_ROWS`]).
fn main_row_stages(name: &str) -> &'static [&'static str] {
    MAIN_ROWS
        .iter()
        .find(|(row, _)| *row == name)
        .map_or(&[], |(_, stages)| stages)
}

/// True when `cap` is the row of a bound that stopped its stage.
fn stops_its_stage(cap: &CappedStage) -> bool {
    Bound::ALL
        .iter()
        .any(|b| b.effect() == Effect::Stops && b.row_stage() == cap.stage && b.name() == cap.bound)
}

/// True when a bound that stops a stage of the main row `name` was reached.
fn main_row_capped(flow: &FlowResult, name: &str) -> bool {
    let stages = main_row_stages(name);
    flow.capped
        .iter()
        .any(|c| stages.contains(&c.stage.as_str()) && stops_its_stage(c))
}

fn layer(name: &str, state: &str, work: u64) -> LayerRow {
    LayerRow {
        name: name.to_string(),
        state: state.to_string(),
        wall_ms: 0,
        work,
    }
}

/// Assemble and check the ledger.
pub fn build_ledger(a: &ScanAccount<'_>) -> Result<CoverageLedger, LedgerError> {
    let mut b = LedgerBuilder::new(a.universe.kind);
    for (i, f) in a.universe.files.iter().enumerate() {
        let status = match (&f.status, a.statuses.get(i).cloned().flatten()) {
            (Some(s), _) => s.clone(),
            (None, Some(s)) => s,
            (None, None) => FileStatus::Capped {
                stage: "analysis".into(),
                bound: "the file was not analysed before the scan ended".into(),
            },
        };
        b.add_file(f.row(status))?;
    }
    for d in &a.universe.skipped_dirs {
        b.add_skipped_dir(d.clone())?;
    }
    for c in &a.config {
        b.add_config(c.clone());
    }
    for c in a.classes {
        b.set_class(c.clone());
    }
    let ran = |capped: bool| if capped { "capped" } else { "ran" };
    b.set_layer(layer("universe", "ran", a.universe.file_count()));
    for row in a.universe.git.layer_rows() {
        b.set_layer(row);
    }
    b.set_layer(layer(
        "parse",
        ran(a.pool_stopped || a.source_bytes_left_out > 0),
        a.jobs,
    ));
    // Capped for no other reason: the reports tell by this row that the workers stopped
    // (`hunterkai_report::scan_failures`). A bound that lowering reaches has a row of its own.
    b.set_layer(layer("lower", ran(a.pool_stopped), a.modules));
    for (bound, &n) in &a.lowering_bounds {
        b.set_layer(layer(&bound.layer(), "capped", n));
    }
    b.set_layer(if a.worker_memory_enforced {
        layer("worker-memory-cap", "ran", a.worker_memory_mib)
    } else {
        layer("worker-memory-cap", "unavailable", 0)
    });
    match a.flow {
        Some(flow) => {
            let capped_in = |name: &str| main_row_capped(flow, name);
            let c = &flow.counters;
            b.set_layer(layer("bind", ran(capped_in("bind")), c.binding_visits));
            b.set_layer(layer(
                "taint",
                ran(capped_in("taint")),
                c.summary_visits.saturating_add(c.propagation_visits),
            ));
            b.set_layer(layer("witness", ran(capped_in("witness")), c.witness_steps));
            // The stored-values stage and what it modelled, so that a scan with no stored
            // result says where the chain from a write to a read stopped. A scan without
            // stored-write rows or sinks that render HTML skips the stage.
            if c.stored_ran {
                b.set_layer(layer("stored", ran(capped_in("stored")), c.stored_visits));
                for (name, work) in [
                    ("stored:write-groups", c.stored_write_groups),
                    ("stored:request-writes", c.stored_request_writes),
                    ("stored:reads", c.stored_reads),
                    ("stored:pairs", c.stored_pairs),
                ] {
                    b.set_layer(layer(name, "ran", work));
                }
            } else {
                b.set_layer(layer("stored", "skipped", 0));
            }
            for cap in &flow.capped {
                b.set_layer(layer(
                    &format!("{}:{}", cap.stage, cap.bound),
                    "capped",
                    cap.hits,
                ));
            }
            b.add_call_sites(flow.call_sites);
            for u in &flow.unmodelled_calls {
                b.add_unmodelled_call(&callee_name(&u.callee, u.family), u.family, u.tainted_calls);
            }
            for fw in &flow.frameworks {
                for module in &fw.modules {
                    b.add_framework(FrameworkRow {
                        name: module.clone(),
                        family: fw.family,
                        modelled: true,
                    });
                }
            }
            for row in &flow.unmodelled_frameworks {
                b.add_framework(row.clone());
            }
        }
        None => {
            for name in ["bind", "taint", "witness", "stored"] {
                b.set_layer(layer(name, "unavailable", 0));
            }
        }
    }
    for cap in a.link_capped {
        b.set_layer(layer(
            &format!("{}:{}", cap.stage, cap.bound),
            "capped",
            cap.hits,
        ));
    }
    b.set_layer(layer(
        "misuse",
        ran(a.imported_unchecked > 0 || a.imports_unresolved > 0 || a.settings_unasked > 0),
        a.misuse_findings,
    ));
    if a.imported_unchecked > 0 {
        b.set_layer(layer(
            "misuse:imported-test-code",
            "capped",
            a.imported_unchecked,
        ));
    }
    if a.imports_unresolved > 0 {
        b.set_layer(layer(
            LAYER_IMPORTS_UNRESOLVED,
            "capped",
            a.imports_unresolved,
        ));
    }
    if a.settings_unasked > 0 {
        b.set_layer(layer(
            "misuse:setting-defaults",
            "capped",
            a.settings_unasked,
        ));
    }
    if a.source_bytes_left_out > 0 {
        b.set_layer(layer(
            crate::budgets::LAYER_SOURCE_BYTES,
            "capped",
            a.source_bytes_left_out,
        ));
    }
    b.set_layer(layer("tier", "ran", a.findings.len() as u64));
    for f in a
        .findings
        .iter()
        .filter(|f| f.claim_type == ClaimType::Flow)
    {
        b.add_candidates(f.tier, 1)?;
    }
    let mut ledger = b.build()?;
    if let Some(flow) = a.flow {
        ledger.sinks_without_witness = sink_rows(&flow.unwitnessed);
    }
    Ok(ledger)
}

/// The callee of an unmodelled call as the ledger names it. A string literal in it (an option of
/// an earlier call of the chain) says nothing about the library and can hold a secret, so its
/// contents are left out.
fn callee_name(callee: &str, family: LangFamily) -> String {
    let syntax = match family {
        LangFamily::Python => Syntax::Python,
        LangFamily::Js => Syntax::JavaScript,
    };
    if callee.contains(['"', '\'', '`']) {
        mask_known_secrets(&redact_fragment(syntax, callee))
    } else {
        mask_known_secrets(callee)
    }
}

/// Longest text of a ledger sink row, in characters.
pub const SINK_ROW_TEXT_CHARS: usize = 1_024;

/// The ledger rows of the sinks whose (sink, class) group got no witness: sorted, without
/// duplicates, with known secrets masked in paths and every text cut to
/// [`SINK_ROW_TEXT_CHARS`] characters.
pub fn sink_rows(sinks: &[UnwitnessedSink]) -> Vec<SinkRow> {
    let cut = |s: &str| -> String { s.chars().take(SINK_ROW_TEXT_CHARS).collect() };
    let mut rows: Vec<SinkRow> = sinks
        .iter()
        .map(|u| SinkRow {
            path: cut(&mask_known_secrets(&u.location.path)),
            line: u.location.span.start_line,
            class: u.class,
            sink: cut(&u.sink_atom),
            state: cut(&u.reason),
        })
        .collect();
    rows.sort();
    rows.dedup();
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sinks_without_a_witness_become_sorted_masked_rows() {
        use hunterkai_core::Span;
        use hunterkai_core::record::Location;
        let sink = |path: &str, line: u32, reason: &str| UnwitnessedSink {
            class: VulnClass::SqlInjection,
            sink_atom: "t.db.execute".into(),
            location: Location {
                path: path.into(),
                span: Span {
                    start_line: line,
                    ..Span::default()
                },
                symbol: None,
                snippet: None,
            },
            reason: reason.into(),
        };
        // A file named like an AWS access key ID, which no row may show. It stands here in two
        // pieces, so that no secret scanner lists this file.
        let key = format!("{}{}", "AK", "IAQ7Z3RW5TXN2KJ4MB");
        let long = "d/".repeat(SINK_ROW_TEXT_CHARS);
        let rows = sink_rows(&[
            sink("b.py", 3, "capped"),
            sink("a.py", 9, "not-found"),
            sink("b.py", 3, "capped"),
            sink(&format!("keys/{key}.py"), 1, "shared-state"),
            sink(&long, 2, "capped"),
        ]);
        assert_eq!(rows.len(), 4, "{rows:?}");
        assert_eq!((rows[0].path.as_str(), rows[0].line), ("a.py", 9));
        assert_eq!(rows[0].state, "not-found");
        assert_eq!((rows[1].path.as_str(), rows[1].line), ("b.py", 3));
        assert!(rows.iter().all(|r| !r.path.contains(&key[4..])));
        assert!(
            rows.iter()
                .all(|r| r.path.chars().count() <= SINK_ROW_TEXT_CHARS)
        );
        assert!(sink_rows(&[]).is_empty());
    }

    fn capped(stage: &str, bound: &str) -> CappedStage {
        CappedStage {
            stage: stage.into(),
            bound: bound.into(),
            hits: 1,
        }
    }

    #[test]
    fn only_a_bound_that_stops_its_stage_caps_the_main_row() {
        let with = |caps: Vec<CappedStage>| FlowResult {
            capped: caps,
            ..FlowResult::default()
        };
        // The per-value cap and the path length truncate the facts of some values; binding
        // itself ran to its end.
        let truncated = with(vec![
            capped("binding", "max_paths_per_value"),
            capped("binding", "max_path_bytes"),
        ]);
        assert!(!main_row_capped(&truncated, "bind"));
        let stopped = with(vec![capped("binding", "max_binding_visits")]);
        assert!(main_row_capped(&stopped, "bind"));
        assert!(!main_row_capped(&stopped, "taint"));
        let witness = with(vec![capped("chop", "max_chop_nodes")]);
        assert!(main_row_capped(&witness, "witness"));
        let stored = with(vec![capped("stored", "max_stored_writes")]);
        assert!(main_row_capped(&stored, "stored"));
        // A coarser answer or a row of another stage never caps a main row.
        let coarser = with(vec![
            capped("coarser:binding", "max_binding_visits"),
            capped("call-graph", "max_call_graph_edges"),
            capped("served-paths", "max_served_roots"),
        ]);
        for (name, _) in MAIN_ROWS {
            assert!(!main_row_capped(&coarser, name), "{name}");
        }
    }

    #[test]
    fn every_stopping_bound_caps_one_main_row() {
        // Each bound that stops its stage names a stage of exactly one main row, so the row
        // says `capped` when it is reached; the other stages' rows stand alone.
        for b in Bound::ALL {
            let rows = MAIN_ROWS
                .iter()
                .filter(|(_, stages)| stages.contains(&b.stage()))
                .count();
            match b.effect() {
                Effect::Stops => assert_eq!(rows, 1, "{b:?}"),
                Effect::Truncates | Effect::Coarser | Effect::Assumes => {
                    assert!(rows <= 1, "{b:?}");
                }
            }
        }
    }

    #[test]
    fn the_report_knows_every_assumption_row() {
        // A report gives an assumption row as a note with what was assumed, never as lost work.
        let assumed: Vec<String> = Bound::ALL
            .iter()
            .filter(|b| b.effect() == Effect::Assumes)
            .map(|b| b.layer())
            .collect();
        let reported = hunterkai_report::ASSUMPTION_LAYERS.map(|(name, _)| name);
        assert_eq!(assumed, reported);
    }

    #[test]
    fn every_class_has_one_row_with_a_statement() {
        let specs = SpecSet::builtin().unwrap();
        let rows = class_rows(&specs);
        assert_eq!(rows.len(), VulnClass::ALL.len());
        for r in &rows {
            assert!(["enabled", "held", "not-applicable"].contains(&r.state.as_str()));
            assert!(r.statement.ends_with('.'));
            assert!(!r.statement.to_lowercase().contains("every bug"));
        }
        let state = |c: VulnClass| rows.iter().find(|r| r.class == c).unwrap().state.clone();
        assert_eq!(state(VulnClass::SqlInjection), "enabled");
        assert_eq!(state(VulnClass::XssReflected), "held");
        assert_eq!(state(VulnClass::WeakCrypto), "enabled");
        assert_eq!(state(VulnClass::BusinessLogic), "not-applicable");
    }

    #[test]
    fn a_class_row_names_the_rules_held_for_review() {
        let builtin = SpecSet::builtin().unwrap();
        // The shipped rules without their marks, then with the marks of `flow` and `misuse`.
        let marked = |flow: &[&str], value: HeldForReview, misuse: &[&str]| {
            let mut packs = builtin.packs().to_vec();
            for p in &mut packs {
                p.flow_rules.clear();
            }
            for (family, file) in [("py", "python/builtins"), ("js", "js/core")] {
                let pack = packs.iter_mut().find(|p| p.pack == file).unwrap();
                let ids = flow.iter().filter(|id| id.starts_with(family));
                pack.flow_rules = ids
                    .map(|id| hunterkai_specs::flow_rules::FlowRule {
                        id: id.to_string(),
                        held_for_review: value,
                    })
                    .collect();
            }
            let mut rules = hunterkai_misuse::rules();
            for r in &mut rules {
                r.held_for_review = misuse.contains(&r.id.as_str());
            }
            class_rows_of(&SpecSet::new(packs).unwrap(), &rules)
        };
        let rows = |flow: &[&str], misuse: &[&str]| marked(flow, HeldForReview::All, misuse);
        let row = |rows: &[ClassRow], class: VulnClass| -> ClassRow {
            rows.iter().find(|r| r.class == class).unwrap().clone()
        };
        let plain = rows(&[], &[]);
        assert!(plain.iter().all(|r| !r.statement.contains("for review")));

        // One rule of the class: the class stays checked and names the rule.
        let one = rows(&["py.ssrf"], &["py.weak-hash"]);
        for (class, rule) in [
            (VulnClass::Ssrf, "py.ssrf"),
            (VulnClass::WeakCrypto, "py.weak-hash"),
        ] {
            let (now, before) = (row(&one, class), row(&plain, class));
            assert_eq!(now.state, "enabled", "{class:?}");
            assert_eq!(
                now.statement,
                format!(
                    "{} Held for review, so at most Plausible: {rule}.",
                    before.statement
                )
            );
        }
        // No other row changes.
        for (now, before) in one.iter().zip(&plain) {
            let marked = [VulnClass::Ssrf, VulnClass::WeakCrypto].contains(&now.class);
            assert_eq!(now != before, marked, "{:?}", now.class);
        }

        // Every rule of the class: no finding of it can be listed by default, so it is held.
        let every = row(&rows(&["py.ssrf", "js.ssrf"], &[]), VulnClass::Ssrf);
        assert_eq!(every.state, "held");
        assert!(
            every
                .statement
                .ends_with(" Held for review, so at most Plausible: js.ssrf, py.ssrf."),
            "{}",
            every.statement
        );
        // A class held for another reason keeps that reason.
        let xss = row(&rows(&["js.xss-dom"], &[]), VulnClass::XssDom);
        assert_eq!(xss.state, "held");
        assert!(xss.statement.contains("not measured yet"));
        assert!(
            xss.statement.ends_with(" at most Plausible: js.xss-dom."),
            "{}",
            xss.statement
        );

        // Held for the findings that pass through several functions, a rule still lists the
        // others, so its class stays checked whatever the number of such rules.
        let through = HeldForReview::ThroughFunctions;
        let part = marked(&["py.ssrf", "js.ssrf"], through, &["py.weak-hash"]);
        let ssrf = row(&part, VulnClass::Ssrf);
        assert_eq!(ssrf.state, "enabled");
        assert_eq!(
            ssrf.statement,
            format!(
                "{} Held for findings that pass through several functions, so these are at most \
                 Plausible: js.ssrf, py.ssrf.",
                row(&plain, VulnClass::Ssrf).statement
            )
        );
        assert_eq!(
            row(&part, VulnClass::WeakCrypto),
            row(&one, VulnClass::WeakCrypto)
        );
    }

    #[test]
    fn stored_xss_and_csrf_rows_say_how_they_are_checked() {
        let specs = SpecSet::builtin().unwrap();
        let rows = class_rows(&specs);
        let row = |c: VulnClass| rows.iter().find(|r| r.class == c).unwrap().clone();
        let stored = row(VulnClass::XssStored);
        assert_eq!(stored.state, "held");
        assert!(
            stored.statement.contains("database writes of")
                && stored.statement.contains("modelled, not proved"),
            "{}",
            stored.statement
        );
        let csrf = row(VulnClass::Csrf);
        assert_eq!(csrf.state, "enabled");
        assert!(
            csrf.statement.contains("local rules") && csrf.statement.contains("Assist pointers"),
            "{}",
            csrf.statement
        );
        // No percentage, no promise.
        for r in [&stored, &csrf] {
            assert!(!r.statement.contains('%'));
            assert!(r.statement.ends_with('.'));
        }
    }
}
