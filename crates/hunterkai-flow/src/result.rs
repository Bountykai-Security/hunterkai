//! What one flow analysis returns: candidates with witnesses, plus the accounting the coverage
//! ledger needs (call-site totals, unmodelled calls, frameworks, routes, work counters and caps),
//! and the structure graph queries over a finished scan read (the call graph between the scan's
//! functions and the check sites on each candidate's chop).

use hunterkai_core::atoms::SinkPosition;
use hunterkai_core::hash::hash_fields;
use hunterkai_core::ledger::{CallSiteTotals, FrameworkRow, UnmodelledCall};
use hunterkai_core::record::{AtomUse, Location, WitnessStep};
use hunterkai_core::{BlockingCause, EdgeTier, LangFamily, Span, VulnClass};
use hunterkai_specs::{SinkKind, SourceLabel};
use serde::{Deserialize, Serialize};

/// Most check sites kept per candidate in [`FlowResult::chop_checks`].
pub const MAX_CHECK_SITES: usize = 64;

/// Most sanitizer calls kept per candidate in [`ChopChecks::sanitizers`].
pub const MAX_SANITIZER_CALLS: usize = 8;

/// How a source was recognised.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SourceKind {
    /// A spec source atom matched the value's API path.
    Api,
    /// A callback, decorator or class-method rule marked a handler parameter as a source.
    TypedParam,
    /// A `param_sources` naming heuristic matched a field read of a handler parameter.
    ParamHeuristic,
}

/// One flow candidate: tainted data of one class reaches one sink from one root cause.
///
/// Engine-only results are "candidate, not yet judged"; the tier is decided by `hunterkai-engine`
/// from [`FlowCandidate::blocking_cause`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FlowCandidate {
    pub class: VulnClass,
    /// Language family of the sink's module (rule ids are written per family).
    pub family: LangFamily,
    /// Id of the sink atom that fired.
    pub sink_atom: String,
    pub sink_kind: SinkKind,
    /// Fix-note id of the sink atom.
    pub fix_note: String,
    /// The sink call, store or JSX element. `symbol` is the enclosing function's qualified name.
    pub sink: Location,
    /// Source text of the sink's callee (calls and JSX) or the stored field (stores), as the
    /// lowerer recorded it. Repository data: escape before display.
    pub sink_text: String,
    /// Where the tainted data landed inside the dangerous argument, when string building decided
    /// it (`query-text`, `url-host`, ...); `None` when the whole argument is tainted.
    pub position: Option<SinkPosition>,
    /// Source atom ids at the root cause, the root-cause atom first.
    pub source_atoms: Vec<String>,
    pub source: Location,
    pub source_kind: SourceKind,
    pub source_label: SourceLabel,
    /// A stable description of the source for occurrence ids: the matched API path, or the
    /// parameter position for typed parameters.
    pub source_text: String,
    /// Evidence chain, source first, sink last.
    pub witness: Vec<WitnessStep>,
    /// Weakest edge on the witness.
    pub edge_tier: EdgeTier,
    /// Spec atoms and rules the witness rests on, sorted.
    pub atoms: Vec<AtomUse>,
    /// Sanitizer atom ids applied to values on the chop (sorted, unique).
    pub sanitizers_on_chop: Vec<String>,
    /// Checks applied to values on the chop whose results leave the chop (sorted, unique).
    pub guards_on_chop: Vec<String>,
    /// What the chop holds besides these: of more than twice [`MAX_CHECK_SITES`] checks, a
    /// candidate names the first [`MAX_CHECK_SITES`] descriptions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unlisted_guards: Option<UnlistedGuards>,
    /// True when no value on the chop lies in a partial range of its module.
    pub region_complete: bool,
    /// A work bound was hit while computing this candidate or a summary it uses.
    pub capped: bool,
    /// The first reason (design section 6, rule 1) that keeps this candidate Plausible.
    pub blocking_cause: Option<BlockingCause>,
    /// Further source sites of the same root cause that also reach the sink, counted up to 8.
    pub alt_witnesses: u8,
    /// Where those further source sites are: the places, besides `source`, whose data reaches
    /// the sink. At most 8, unique, sorted by path and position.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub other_sources: Vec<Location>,
    /// A `when` or `unless` condition of the sink atom that could not be decided at this site,
    /// described from spec data (`only if field `shell` of argument 2 is true`), or else the
    /// place in the argument where the value does harm and may not be (`only if the value is
    /// the program to run, the first element of the argument list`), or else the condition
    /// under which the source's values, or any at this sink, do harm
    /// ([`hunterkai_specs::SourceAtom::harmful_only_if`],
    /// [`hunterkai_specs::SinkAtom::harmful_only_if`]). The sink may not apply, or the value
    /// may do no harm there, so the candidate stays Plausible (`undecided-condition`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undecided_condition: Option<String>,
    /// Stores into state kept across calls (a module-level name, an object module-level code
    /// creates) the witness passes through: data a call stored there and another call reads
    /// back, possibly in another request. Any such store keeps the candidate Plausible
    /// (`shared-state`).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub shared_state_hops: u32,
    /// Database stores the witness passes through: a value a request wrote through an ORM or
    /// database client and a later read of the same model brought back (stored cross-site
    /// scripting). The store is modelled from spec data, not proved, so any such hop keeps the
    /// candidate Plausible (`modelled-store`).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub stored_hops: u32,
    /// Every way of the data to the sink hands it to another function of the project. Said only of
    /// a candidate nothing else keeps at Plausible, of a rule held for review for the findings that
    /// pass through functions ([`hunterkai_specs::flow_rules::HeldForReview::ThroughFunctions`]):
    /// its rule holds it. False for any other candidate, however its data travels.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub passes_functions: bool,
}

impl FlowCandidate {
    /// How many checks the chop holds besides [`FlowCandidate::guards_on_chop`].
    pub fn unlisted_guard_count(&self) -> usize {
        self.unlisted_guards
            .as_ref()
            .map_or(0, |u| u.count as usize)
    }
}

/// The checks on a candidate's chop that it does not name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnlistedGuards {
    /// How many descriptions they have.
    pub count: u32,
    /// A digest of these descriptions, so that what stands on every check of the finding also sees
    /// a change of one that is not named.
    pub digest: String,
}

impl UnlistedGuards {
    /// The unlisted checks of a path that several lists describe.
    pub(crate) fn joined<'g>(
        lists: impl Iterator<Item = &'g UnlistedGuards>,
    ) -> Option<UnlistedGuards> {
        lists.cloned().reduce(|a, b| UnlistedGuards {
            count: a.count.saturating_add(b.count),
            digest: hash_fields(&[&a.digest, &b.digest]).to_hex().to_string(),
        })
    }
}

/// The places among `places` other than `source`, as [`FlowCandidate::other_sources`] lists them:
/// unique, sorted by path and position, at most `most`.
pub(crate) fn places_besides(
    source: &Location,
    places: impl Iterator<Item = Location>,
    most: usize,
) -> Vec<Location> {
    let mut out: Vec<Location> = places.filter(|p| p != source).collect();
    out.sort_by(|a, b| {
        let place = |l: &Location| (l.span.start_byte, l.span.end_byte);
        (&a.path, place(a), &a.symbol).cmp(&(&b.path, place(b), &b.symbol))
    });
    out.dedup();
    out.truncate(most);
    out
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

fn is_zero_count(n: &u64) -> bool {
    *n == 0
}

/// A framework or library found through the `detect` list of a spec pack.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameworkDetected {
    /// Pack name.
    pub pack: String,
    pub family: LangFamily,
    /// Library or framework names the pack models.
    pub models: Vec<String>,
    /// Imported module names that triggered the detection (sorted, at most 8).
    pub modules: Vec<String>,
}

/// A route registration found by a callback or decorator rule with a `route_arg`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteFact {
    /// Callback or decorator rule id.
    pub rule: String,
    /// The registration call or decorator.
    pub location: Location,
    /// Qualified name of the handler function.
    pub handler: String,
    /// The route path when it is a string constant. Repository data: escape before display.
    pub route: Option<String>,
}

/// How a call reaches a function of the scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CallVia {
    /// The call's callee is the function: a direct call, a method call, or a match by method
    /// name on a receiver of unknown type ([`CallEdge::name_based`]).
    Direct,
    /// Instantiating a class of the scan runs the function, its constructor.
    Constructor,
    /// A library call that a callback rule models calls the function, which the scan passed it.
    Callback,
}

/// A function of the scan named by the call graph.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionSite {
    /// Repository-relative path of its module.
    pub path: String,
    /// Qualified name, as witness steps name their enclosing function. Repository data: escape
    /// before display.
    pub qualname: String,
    /// The definition.
    pub span: Span,
}

/// One call from a function of the scan to a function of the scan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallEdge {
    /// Index into [`CallGraph::functions`] of the calling function.
    pub caller: u32,
    /// Index into [`CallGraph::functions`] of the called function.
    pub callee: u32,
    /// The call site, in the caller's module.
    pub span: Span,
    /// The tier of the call's resolution (callback edges are hand-written models: `strict`).
    pub edge: EdgeTier,
    pub via: CallVia,
    /// The callee was found only by method name on a receiver of unknown type.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub name_based: bool,
}

/// Calls between the scan's own functions. Library code is never part of it: a library call
/// appears only when a callback rule says the library calls a function the scan passed it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallGraph {
    /// The functions the calls connect, plus every function that encloses a witness step or a
    /// check site of a candidate, or that a route rule registered as a handler. Sorted by path,
    /// definition start and name.
    pub functions: Vec<FunctionSite>,
    /// The calls, in program order (modules by path, then call sites), at most
    /// [`crate::FlowOptions::max_call_graph_edges`].
    pub calls: Vec<CallEdge>,
    /// Calls left out at that bound (a capped marker records it too).
    pub calls_omitted: u64,
}

/// A check on a candidate's chop that could be a guard, and where it is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckSite {
    /// The description [`FlowCandidate::guards_on_chop`] lists for it.
    pub description: String,
    /// The comparison, negation or check call whose result is the check. `symbol` is the
    /// enclosing function's qualified name.
    pub location: Location,
}

/// A call on a candidate's chop whose result a spec atom calls clean for the candidate's class.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizerCall {
    /// Source text of the callee, as the lowerer recorded it (`html.escape`). Repository data:
    /// escape before display.
    pub callee: String,
    /// The call. `symbol` is the enclosing function's qualified name.
    pub location: Location,
}

/// The sites of the checks on one candidate's chop, and the sanitizer calls there that concern
/// the candidate.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChopChecks {
    /// Sorted by description, path and position; at most [`MAX_CHECK_SITES`].
    pub sites: Vec<CheckSite>,
    /// Sites left out at that bound.
    pub omitted: u32,
    /// The calls that take a value of the chop and are a sanitizer for the candidate's class,
    /// sorted by path and position; at most [`MAX_SANITIZER_CALLS`].
    /// [`FlowCandidate::sanitizers_on_chop`] lists the atoms of every sanitizer call, whatever it
    /// protects against. The candidate's sink is never among these calls: `redirect(target)`
    /// may return a value that is clean for another class, and does not protect from itself.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sanitizers: Vec<SanitizerCall>,
    /// Sanitizer calls left out at that bound.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub sanitizers_omitted: u32,
}

/// A stage that reached a work bound: one [`crate::bounds::Bound`], whose ledger row is
/// `<stage>:<bound>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CappedStage {
    /// The bound's stage (`binding`, `summaries`, `witness`, `call-graph`, ...), written
    /// `coarser:<stage>` when past the bound the results are coarser, never fewer
    /// ([`crate::bounds::Bound::row_stage`]).
    pub stage: String,
    /// The bound's name: a [`crate::WorkBounds`] field, a [`crate::FlowOptions`] field such as
    /// `max_call_graph_edges`, or the name of a fixed bound ([`crate::bounds::Bound::name`]).
    pub bound: String,
    /// The work its row reports: what was cut, counted as each [`crate::bounds::Bound`] says
    /// (most count the distinct functions, calls or values where it was reached).
    pub hits: u64,
}

/// Work counters of one analysis (measurements of this run).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowCounters {
    pub modules: u64,
    pub functions: u64,
    pub values: u64,
    pub calls: u64,
    pub stores: u64,
    /// Field slots, module-level name slots and captured-variable slots.
    pub slots: u64,
    pub binding_rounds: u32,
    pub binding_visits: u64,
    /// Values and slots whose API path or entity set reached the per-value cap, plus each time
    /// a path longer than its bound was asked for: the sum of `capped_values` and the events
    /// behind `too_long_paths`, kept so profiles of different versions compare.
    pub values_with_capped_paths: u64,
    /// Values and field slots whose facts reached the per-value cap in the last binding round:
    /// the work of the `binding:max_paths_per_value` row.
    #[serde(default)]
    pub capped_values: u64,
    /// Distinct API paths left unbuilt because they were longer than their bound, each counted
    /// once however often it was asked for: the work of the `binding:max_path_bytes` row.
    #[serde(default)]
    pub too_long_paths: u64,
    pub edges: u64,
    pub summary_functions: u64,
    pub summary_visits: u64,
    /// Parameter-to-sink facts recorded in function summaries.
    pub summary_param_sink_facts: u64,
    pub propagation_visits: u64,
    pub sources: u64,
    pub sink_sites: u64,
    pub sink_firings: u64,
    pub witness_steps: u64,
    /// Method calls on receivers of unknown type whose name matched methods of the scan, none
    /// of which could be the target (another language, arguments that do not fit, a class no
    /// module related to the call refers to): they are unresolved and counted as `unknown` call
    /// sites.
    #[serde(default)]
    pub unresolved_name_matches: u64,
    /// The stored-values stage ran: the scan has stored-write rows and sinks that render HTML.
    #[serde(default)]
    pub stored_ran: bool,
    /// Units of `max_stored_visits` the stored-values stage spent.
    #[serde(default)]
    pub stored_visits: u64,
    /// (write call, rule, model, field) groups the stored-write rows matched.
    #[serde(default)]
    pub stored_write_groups: u64,
    /// Write groups whose values carry request data, with a witness from a source.
    #[serde(default)]
    pub stored_request_writes: u64,
    /// Stored reads: field reads of read objects whose field a request may have written.
    #[serde(default)]
    pub stored_reads: u64,
    /// (write group, read group) pairs of one model and field: the stores modelled.
    #[serde(default)]
    pub stored_pairs: u64,
    /// Steps of the stored-values stage's two witness searches (searches, expansions and
    /// chops). With `witness_steps`, the steps of the main search, at most
    /// `max_witness_total_steps` in all.
    #[serde(default)]
    pub stored_witness_steps: u64,
    /// Calls in production code whose callee held a function, a class or an instance defined in
    /// test code ([`crate::FlowOptions::test_code_files`]), or that would hand a library a
    /// callback of test code: left out, since no production module runs test code. Always 0
    /// without test code, and then not written.
    #[serde(default, skip_serializing_if = "is_zero_count")]
    pub test_code_calls_left_out: u64,
    /// The most node visits one class's key pass of a witness search took (the root causes
    /// that may reach the search's start nodes), against `max_propagation_visits`.
    #[serde(default)]
    pub max_class_key_visits: u64,
}

/// Everything one analysis returns. Every list is in a stable order.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct FlowResult {
    pub candidates: Vec<FlowCandidate>,
    pub call_sites: CallSiteTotals,
    /// Library calls without a model that received tainted data, most frequent first.
    pub unmodelled_calls: Vec<UnmodelledCall>,
    pub frameworks: Vec<FrameworkDetected>,
    /// The web frameworks without a model that code outside test scope uses, as coverage ledger
    /// rows (`modelled: false`), by family and name: request data entering through them is not
    /// followed. Empty, and then not written, when there are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unmodelled_frameworks: Vec<FrameworkRow>,
    pub routes: Vec<RouteFact>,
    pub counters: FlowCounters,
    pub capped: Vec<CappedStage>,
    /// Calls between the scan's own functions, for graph queries over a finished scan.
    #[serde(default)]
    pub call_graph: CallGraph,
    /// The check sites of each candidate's chop: `chop_checks[i]` belongs to `candidates[i]`.
    #[serde(default)]
    pub chop_checks: Vec<ChopChecks>,
    /// Review pointers (Assist tier): observations for a person to check, never vulnerability
    /// claims. In path and position order.
    #[serde(default)]
    pub assists: Vec<AssistPointer>,
    /// The sinks whose dangerous values carry a class that got no witness for it, so no
    /// candidate: listed for the coverage ledger instead of being dropped. In path, position,
    /// class and atom order.
    #[serde(default)]
    pub unwitnessed: Vec<UnwitnessedSink>,
    /// The modules left out of the analysis, by path in path order: their values did not fit
    /// in what the modules before them left of [`crate::WorkBounds::max_program_values`]. The
    /// binding stage's `max_program_values` capped row counts them. Empty, and then not written,
    /// when every module joined.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub left_out_modules: Vec<String>,
}

/// A (sink, class) group of the witness search that ended without a witness: the class's taint
/// reaches the sink's dangerous values, but no evidence chain from a source was found, so the
/// sink was not checked for that class. A group whose only witnesses start in test code
/// ([`crate::FlowOptions::test_code_files`]) is listed too when the search was cut before a
/// production root cause that may reach the sink: it has no production witness.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnwitnessedSink {
    pub class: VulnClass,
    /// Id of the sink atom (for a stored value, the stored-write row or the rendering sink).
    pub sink_atom: String,
    /// The sink call, store or JSX element.
    pub location: Location,
    /// Why: `capped` (a work bound stopped the search, or the stage's budget was spent before
    /// it), `shared-state` (every path from a source passes through more stores into state kept
    /// across calls than a witness follows) or `not-found`.
    pub reason: String,
}

/// A review pointer: something the scan shows that a person should check, such as a
/// cookie-authenticated, state-changing route with no CSRF control in the scan. The engine
/// reports it at the Assist tier with a `fact` claim, never as a vulnerability.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssistPointer {
    pub class: VulnClass,
    pub family: LangFamily,
    /// What the pointer is about, a stable id (`csrf-unprotected-route`).
    pub kind: String,
    /// The construct to review (the route registration).
    pub location: Location,
    /// Qualified name of the function the pointer is about (the route's handler). Repository
    /// data: escape before display.
    pub handler: String,
    /// The spec rules the pointer rests on, sorted.
    pub atoms: Vec<AtomUse>,
}

impl FlowResult {
    /// True when any stage reached a work bound.
    pub fn is_capped(&self) -> bool {
        !self.capped.is_empty()
    }

    /// True when a stage stopped at a work bound ([`crate::bounds::Effect::Stops`]), so that
    /// some of its results may be missing; a bound that only truncates a list or gives a
    /// coarser answer does not count.
    pub fn is_stopped(&self) -> bool {
        use crate::bounds::{Bound, Effect};
        self.capped.iter().any(|c| {
            Bound::ALL.iter().any(|b| {
                b.effect() == Effect::Stops && b.row_stage() == c.stage && b.name() == c.bound
            })
        })
    }
}
