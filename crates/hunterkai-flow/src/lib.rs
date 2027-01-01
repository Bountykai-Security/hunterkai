//! Binding, API paths, call resolution and taint propagation with witnesses.
//!
//! [`analyze`] takes every lowered module of one scan plus the spec packs and returns flow
//! candidates with their evidence, and the accounting the coverage ledger needs. The stages
//! follow `docs/engine-design.md`, sections 3 to 6:
//!
//! 1. **Bind** (`resolve`, `classes`, `bind`, `rules`): resolve imports to modules of the scan
//!    or to external API paths, give every value its API paths (at most 8) and the functions,
//!    classes, instances, modules and objects it may refer to, then apply callback, decorator
//!    and class-method rules to type handler parameters. Binding repeats in rounds until the
//!    parameter types settle. A field store that a later store of the same function replaces
//!    before any other reader could see it is left out of the field first (`overwrites`).
//! 2. **Resolve calls** (`calls`): internal targets with an edge tier (strict, wide, weak), name
//!    matches on unknown receivers, spec models, and `unknown` for everything else.
//! 3. **Build the graph** (`graph`): local edges, field and name slots, call edges, spec models
//!    and default edges for unresolved calls. The edge into the element of a filtered
//!    comprehension keeps every class but those the characters its check allows rule out
//!    (`checks`), and the edges into an operator those its result can carry (`operators`).
//! 4. **Summarise** (`summary`) every function bottom-up over call-graph components, and add
//!    summary edges at call sites. Closures run in the call that created them, and functions
//!    passed as parameters with their own caller's data (`closures`); a keyed read of a call
//!    result keeps the returned literal's entries apart (`returns`).
//! 5. **Propagate** (`propagate`) class masks from the sources in two states (up and down), so
//!    no witness uses an unrealisable call/return path.
//! 6. **Fire sinks** (`sinks`) under their conditions, field paths and positions, then search
//!    **witnesses** (`witness`) and decide each candidate's first blocking cause. A field path
//!    keeps the positions and keys of literals through merges, parameters, returns and spreads
//!    (`sinks`, `arguments`), and a witness through state kept across calls (a module-level
//!    name or object a call stores into) stays Plausible. Upload sinks first keep only the
//!    sites whose written path lies under a served root (`served`, with the symbolic path
//!    values of `symbolic`). SQL query text does not fire for a word a character check proves
//!    when it lands inside quotes (`checks`), nor a file path for one name in a directory the
//!    program fixes, once calls have replaced the path separators of it (`path_names`).
//! 7. **Stored values** (`stored`): request data a database write stores and a later read of
//!    the same model brings back is carried from the reads to the cross-site scripting sinks,
//!    and each read witness is joined to the write witness of its field. The store is modelled
//!    from spec data, not proved, so these candidates stay Plausible (`modelled-store`).
//!
//! Library and framework knowledge comes only from the spec packs: the engine never names a
//! library or an application. Every loop has a work bound from [`WorkBounds`]; reaching one
//! records a [`CappedStage`] and flags the affected candidates, it never hangs. The output is
//! deterministic: modules are processed in path order and every list is sorted.
//!
//! [`bounds`] names the bounds that write a capped row ([`bounds::Bound`]), counts where a bound
//! was reached by distinct units ([`bounds::BoundHits`]), and keeps the registry a test checks
//! every work bound of the source against.
//!
//! # IR conventions this crate relies on
//!
//! Beyond the `hunterkai-ir` docs, the analysis reads the lowerers' language conventions:
//!
//! * a Python parameter default is a value of the parent function (defaults run where the
//!   function is defined); a JavaScript default is a value of the function itself;
//! * a call of kind [`hunterkai_ir::CallKind::Decorator`] applies a decorator to the function or
//!   class in its first argument; when the decorator is not code of the scan, the result keeps
//!   referring to the decorated definition;
//! * a constant subscript (`xs[0]`, `d["k"]`) is a field read named by the key;
//! * a subscript whose key is a container literal is a part of the value, not one element: a
//!   slice (`xs[1:]`, the tuple of its bounds), a starred target or an array rest element after
//!   other elements (the array of its start), or a multi-part key.
//!
//! # From results to records
//!
//! [`FlowCandidate`] carries what a [`hunterkai_core::record::Finding`] needs from the flow stage
//! (locations, witness, atoms, sanitizers and guards on the chop, region completeness, the
//! first blocking cause); the engine adds the tier, occurrence id and cone signature.
//! [`FlowResult`] also fills the coverage ledger: `call_sites`, `unmodelled_calls`,
//! `frameworks` (each pack found is modelled), `unmodelled_frameworks` (web frameworks in use
//! that no pack models) and one capped row per [`CappedStage`].
//! A sink whose (sink, class) group got no witness is listed with the reason
//! ([`UnwitnessedSink`]), never dropped.
//!
//! For graph queries over a finished scan, [`FlowResult`] carries the call graph between the
//! scan's own functions ([`callgraph`], bounded) and, per candidate, the sites of the checks on
//! its chop ([`ChopChecks`]). Neither changes a candidate or its tier.
//!
//! Analyses that need what binding found but live outside this crate (the engine's route
//! inventory) run through [`analyze_with`], which lends them a read-only [`view::ProgramView`]
//! of the bound program once the taint has been propagated. They change nothing here.
//! [`analyze_handing_over`] also hands the caller the tables the analysis built for itself
//! ([`Leftovers`]) once the result is out, so that freeing them, which takes a while for a large
//! program, can run on another thread.
//!
//! [`testkit`] is test support: a small builder for hand-written IR and inline spec packs.
//!
//! [`stages`] marks where each sub-stage of [`analyze_with`] starts, for the engine's profile of
//! a scan. The marks go to an observer the caller installs on its thread; they never change the
//! analysis.
//!
//! **Threads.** The analysis uses up to [`FlowOptions::thread_count`] threads. Binding builds
//! the parts of its static facts that read only the program on ranges of functions and puts
//! them together in function order; the binding worklist itself runs on the calling thread.
//! Call resolution splits its work into fixed chunks whose results land in their own places
//! ([`parallel`]). The searches and the chops of the witnesses, those of the stored values
//! included, run ahead of their turn on several threads, and each result is taken over in the
//! order of the groups. So the result is byte-identical at every thread count. Every other
//! sub-stage runs on the calling thread.

mod applications;
mod argument_vectors;
mod arguments;
mod bind;
pub mod bounds;
mod call_results;
pub mod callgraph;
mod calls;
mod checked_objects;
mod checked_types;
mod checks;
mod class_region;
mod class_uses;
mod classes;
mod closures;
mod converted;
mod deciding;
mod direct_ways;
mod doubled_quotes;
mod edge_list;
mod facts;
mod filled_objects;
mod filled_texts;
mod frame_readers;
mod frameworks;
mod function_lists;
mod graph;
mod imports;
mod insertions;
mod lengths;
mod library_classes;
mod library_fields;
mod mapping_names;
mod marks;
mod module_names;
mod named_modules;
mod near_sanitizers;
mod operator_values;
mod operators;
mod option_values;
pub mod options;
mod overwrites;
pub mod parallel;
mod path_names;
mod paths;
mod program;
mod propagate;
mod reach;
mod replacements;
mod request_forgery;
mod resolve;
pub mod result;
mod returns;
mod rules;
mod served;
mod shell_words;
mod sinks;
mod sources;
pub mod stages;
mod stored;
mod summary;
mod symbolic;
mod test_code;
pub mod testkit;
mod texts;
mod threads;
mod unchanged;
mod unfollowed;
mod url_parts;
pub mod view;
mod witness;

use std::collections::BTreeMap;

use rustc_hash::FxHashSet;

use hunterkai_core::LangFamily;
use hunterkai_core::ledger::UnmodelledCall;
use hunterkai_ir::Module;
use hunterkai_specs::SpecSet;

use crate::bind::{Rounds, Static};
use crate::bounds::{Bound, BoundHits, HitLog};
use crate::calls::Resolution;
use crate::resolve::{Env, Tables};

pub use imports::module_imports;
pub use library_classes::{ClassesAround, LibraryClasses, library_classes};
pub use named_modules::{ModuleLinks, module_links};
pub use options::{FlowOptions, MAX_PROGRAM_VALUES, MAX_THREADS, WorkBounds};
pub use request_forgery::CSRF_POINTER;
pub use result::UnwitnessedSink;
pub use result::{
    AssistPointer, CallEdge, CallGraph, CallVia, CappedStage, CheckSite, ChopChecks, FlowCandidate,
    FlowCounters, FlowResult, FrameworkDetected, FunctionSite, MAX_CHECK_SITES,
    MAX_SANITIZER_CALLS, RouteFact, SanitizerCall, SourceKind, UnlistedGuards,
};
pub use witness::MAX_ALT;

/// Records capped stages, merged by (stage, bound).
#[derive(Default)]
struct Caps(BTreeMap<(String, String), u64>);

impl Caps {
    fn hit(&mut self, stage: &str, bound: &str, n: u64) {
        if n > 0 {
            *self
                .0
                .entry((stage.to_string(), bound.to_string()))
                .or_default() += n;
        }
    }

    /// Record a bound reached at `n` distinct units: the row `<stage>:<name>`, or
    /// `coarser:<stage>:<name>` for a coarser result ([`Bound::layer`]).
    fn hit_bound(&mut self, b: Bound, n: u64) {
        self.hit(&b.row_stage(), b.name(), n);
    }

    /// Record every bound of the scan's merged hits. Called once, so that each row counts
    /// distinct units.
    fn hit_bounds(&mut self, hits: BoundHits) {
        for (b, n) in hits.finish() {
            self.hit_bound(b, n);
        }
    }

    fn into_vec(self) -> Vec<CappedStage> {
        self.0
            .into_iter()
            .map(|((stage, bound), hits)| CappedStage { stage, bound, hits })
            .collect()
    }
}

/// Analyse every module of one scan.
pub fn analyze(modules: &[Module], specs: &SpecSet, opts: &FlowOptions) -> FlowResult {
    analyze_with(modules, specs, opts, |_| ()).0
}

/// Analyse every module of one scan, and let `inspect` read the bound program (see
/// [`view::ProgramView`]) before it is dropped. `inspect` runs once, after the propagation and
/// the witnesses, and cannot change the analysis.
pub fn analyze_with<T>(
    modules: &[Module],
    specs: &SpecSet,
    opts: &FlowOptions,
    inspect: impl FnOnce(&view::ProgramView<'_>) -> T,
) -> (FlowResult, T) {
    analyze_handing_over(modules, specs, opts, inspect, drop)
}

/// What the analysis built for itself and no longer needs once its result is out: the binding
/// tables and facts, the sources, the summaries, the taint masks and the value-flow graph's
/// edges and indexes. Dropping it frees most of the analysis's memory, which takes a while for a
/// large program. It holds only owned data and nothing reads it again, so a caller may drop it
/// on another thread ([`analyze_handing_over`]).
pub struct Leftovers {
    _parts: Box<dyn Send>,
}

/// [`analyze_with`], handing the analysis's [`Leftovers`] to `hand_over` instead of dropping
/// them, once the result is complete. The rest of what the analysis built (what borrows the
/// modules or the spec packs) is dropped before this returns.
pub fn analyze_handing_over<T>(
    modules: &[Module],
    specs: &SpecSet,
    opts: &FlowOptions,
    inspect: impl FnOnce(&view::ProgramView<'_>) -> T,
    hand_over: impl FnOnce(Leftovers),
) -> (FlowResult, T) {
    stages::enter(stages::FlowStage::Program);
    let prog = program::Program::with_bounds(modules, &opts.bounds);
    let hits = HitLog::default();
    let env = Env {
        prog: &prog,
        specs,
        opts,
        hits: &hits,
    };
    let mut caps = Caps::default();
    caps.hit("binding", "max_program_values", prog.left_out.len() as u64);
    stages::enter(stages::FlowStage::BindingTables);
    let mut t = Tables::new(&env);
    let mut binding = Rounds::default();
    let mut st = Static::build(&env, &mut t);

    // 1. Binding rounds until the rule-given parameter types settle.
    let mut typed = st.ann.clone();
    let mut rounds = 0u32;
    let mut binding_visits = 0u64;
    let mut binding_capped = false;
    let (bound, mut rules) = loop {
        rounds += 1;
        stages::enter(stages::FlowStage::Binding);
        let b = binding.run(&env, &mut t, &st, &typed);
        binding_visits += b.visits;
        if b.capped {
            binding_capped = true;
            caps.hit("binding", "max_binding_visits", 1);
        }
        stages::enter(stages::FlowStage::BindingRules);
        let r = rules::apply_rules(&env, &mut t, &st, &b.facts);
        let next = rules::merged_typings(&st, &r);
        if rules::typing_key(&next) == rules::typing_key(&typed) {
            break (b, r);
        }
        if rounds >= opts.bounds.max_binding_rounds.max(1) {
            binding_capped = true;
            caps.hit("binding", "max_binding_rounds", 1);
            break (b, r);
        }
        binding.retire(b);
        typed = next;
    };
    drop(binding);
    st.binding_done(&mut t);
    let capped_values = bound.capped_values;
    let mut facts = bound.facts;
    facts.settle();

    // 2. Calls, sinks and sources.
    stages::enter(stages::FlowStage::CallResolution);
    let calls = calls::resolve_calls(&env, &mut t, &st, &facts);
    stages::enter(stages::FlowStage::SinkSites);
    let mut sites = sinks::find_sinks(&env, &mut t, &st, &facts, &calls);
    stages::enter(stages::FlowStage::ServedPaths);
    // Upload sinks: keep the sites that write under a served root (`served`).
    let mut served_stats = served::ServedStats::default();
    if sites.iter().any(|s| s.atom.served.is_some()) {
        let mut ev = symbolic::PathEval::new(&env, &t, &st, &facts, &calls);
        let roots = served::served_roots(&mut ev, &mut served_stats);
        served::attach_served_sites(
            &mut ev,
            &roots,
            &rules.registrations,
            &mut sites,
            &mut served_stats,
        );
    }
    caps.hit("served-paths", "max_path_steps", served_stats.budget_cuts);
    caps.hit(
        "served-paths",
        "max_served_roots",
        served_stats.roots_dropped,
    );
    stages::enter(stages::FlowStage::RequestForgery);
    // Review pointers: state-changing routes on a cookie session with no CSRF control in the
    // application, the modules its imports connect.
    let applications = request_forgery::applications(&env, &mut t);
    let assists = request_forgery::csrf_pointers(&request_forgery::Inputs {
        env: &env,
        t: &t,
        st: &st,
        facts: &facts,
        calls: &calls,
        applications: &applications,
    });
    stages::enter(stages::FlowStage::Sources);
    let look = converted::Look {
        env: &env,
        t: &t,
        st: &st,
        facts: &facts,
        calls: &calls,
        applications: &applications,
        changed: Default::default(),
    };
    let converted = converted::Converted::of(&look);
    let mut sources =
        sources::find_sources(&env, &mut t, &st, &facts, &rules, &typed, &converted.params);

    // 3-4. Graph and summaries.
    stages::enter(stages::FlowStage::GraphBuild);
    let mut graph = graph::build(&env, &mut t, &st, &facts, &calls);
    let source_nodes: FxHashSet<u32> = sources.iter().map(|s| s.node).collect();
    // A value a library fills in itself is no request data, whatever row names its path.
    sources.retain(|s| !graph.library.is_own(s.node));
    let look = converted::Look {
        env: &env,
        t: &t,
        st: &st,
        facts: &facts,
        calls: &calls,
        applications: &applications,
        changed: Default::default(),
    };
    checked_objects::settle(&look, &mut graph, &source_nodes, &converted);
    operators::settle(&env, &mut graph, &sources);
    stages::enter(stages::FlowStage::ArgumentRefinement);
    arguments::refine(&env, &mut graph, &source_nodes);
    lengths::settle(&env, &t, &calls, &mut graph, &source_nodes);
    texts::settle(
        &env,
        &t,
        &st,
        &facts,
        &calls,
        &sites,
        &mut graph,
        &mut sources,
    );
    facts.grow(graph.n_nodes as usize, graph.n_nodes as usize);
    stages::enter(stages::FlowStage::Summaries);
    let mut sums = summary::compute(&env, &st, &graph, &calls, &sites);
    caps.hit(
        "summaries",
        "max_summary_iterations",
        sums.iterations_capped,
    );
    caps.hit(
        "summaries",
        "max_summary_visits",
        u64::from(sums.visits_capped),
    );
    stages::enter(stages::FlowStage::SummaryEdges);
    summary::add_summary_edges(&env, &st, &mut graph, &calls, &sums);
    // The edges say what the summaries said: from here on only which functions' summaries were
    // cut is read.
    let summary_functions = sums.per_fn.len() as u64;
    sums.per_fn = Vec::new();
    graph.closures.summaries_done();
    // No edge is added from here on: the room the edge list kept for growth is given back
    // before the propagation and the witnesses, where the analysis holds the most memory.
    graph.edges.shrink_to_fit();

    // 5. Propagation.
    stages::enter(stages::FlowStage::Propagation);
    let seeds: Vec<(u32, u64)> = sources.iter().map(|s| (s.node, s.classes)).collect();
    let is_shared = |e: &graph::Edge| witness::is_shared_hop(&prog, &t, &graph, e);
    let bound = opts.bounds.max_propagation_visits;
    let masks = propagate::propagate(&graph, &seeds, bound, is_shared);
    caps.hit(
        "propagation",
        "max_propagation_visits",
        u64::from(masks.capped),
    );

    // 6. Sinks and witnesses.
    stages::enter(stages::FlowStage::SinkFiring);
    let mask_fn = |n: u32| masks.all(n);
    let seed_fn = |n: u32| masks.seed(n);
    let const_fn = |n: u32, budget: &mut sinks::TextBudget| {
        sinks::const_str_within(&env, &t, &st, n, 0, budget)
    };
    let taint = sinks::Taint {
        graph: &graph,
        mask: &mask_fn,
        seeds: &seed_fn,
        consts: &const_fn,
        st: &st,
        facts: &facts,
        calls: &calls,
        landings: sinks::SharedLandings::new(&env),
    };
    let firings = sinks::fire(&env, &t, &taint, &sites);
    stages::enter(stages::FlowStage::WitnessSearch);
    let chops = std::sync::OnceLock::new();
    let wctx = witness::WitnessCtx {
        env: &env,
        t: &t,
        graph: &graph,
        masks: &masks,
        calls: &calls,
        sites: &sites,
        sources: &sources,
        sums: &sums,
        rules: &rules,
        global_capped: binding_capped || masks.capped,
        chops: &chops,
    };
    let mut wstats = witness::WitnessStats::default();
    // One witness budget for the scan: the main search, then the stored-values stage's two.
    let mut witness_budget = witness::ScanBudget::new(
        opts.bounds.max_witness_total_steps,
        stored::may_run(&env, &sites),
    );
    let mut found = witness::candidates(
        &wctx,
        &firings,
        witness::WitnessRun::Main,
        &mut witness_budget,
        &mut wstats,
    );
    caps.hit("witness", "max_witness_steps", wstats.searches_capped);
    caps.hit("chop", "max_chop_nodes", wstats.chops_capped);
    caps.hit("candidates", "max_candidates", wstats.candidates_dropped);
    caps.hit(
        "witness",
        "max_witness_total_steps",
        wstats.groups_dropped + wstats.budget_cuts,
    );
    caps.hit("witness", "max_shared_state_hops", wstats.shared_state_cuts);
    caps.hit("witness", "max_class_key_visits", wstats.class_key_cuts);
    stages::enter(stages::FlowStage::StoredValues);
    // Stored cross-site scripting: request data written to a database and read back (`stored`).
    let mut sstats = stored::StoredStats::default();
    found.extend(stored::candidates(
        &stored::Inputs {
            env: &env,
            t: &t,
            st: &st,
            facts: &facts,
            calls: &calls,
            graph: &graph,
            masks: &masks,
            sources: &sources,
            sites: &sites,
            sums: &sums,
            rules: &rules,
            global_capped: binding_capped || masks.capped,
            applications: &applications,
            chops: &chops,
        },
        &mut witness_budget,
        &mut sstats,
    ));
    caps.hit(
        "stored",
        "max_stored_visits",
        u64::from(sstats.visits_capped),
    );
    caps.hit("stored", "max_stored_writes", sstats.writes_dropped);
    caps.hit("stored", "max_stored_reads", sstats.reads_dropped);
    caps.hit(
        "stored",
        "max_propagation_visits",
        u64::from(sstats.propagation_capped),
    );
    let sw = &sstats.witness;
    caps.hit("stored", "max_witness_steps", sw.searches_capped);
    caps.hit("stored", "max_chop_nodes", sw.chops_capped);
    caps.hit("stored", "max_candidates", sw.candidates_dropped);
    caps.hit(
        "stored",
        "max_witness_total_steps",
        sw.groups_dropped + sw.budget_cuts,
    );
    caps.hit("stored", "max_shared_state_hops", sw.shared_state_cuts);
    caps.hit("stored", "max_class_key_visits", sw.class_key_cuts);
    // What the chops were asked about is not read again.
    drop(chops);
    stages::enter(stages::FlowStage::CallGraph);
    found.sort_by(|(a, _), (b, _)| {
        (
            &a.sink.path,
            a.sink.span.start_byte,
            a.sink.span.end_byte,
            &a.sink_atom,
            a.class,
            &a.source.path,
            a.source.span.start_byte,
            a.source.span.end_byte,
            &a.source_atoms,
        )
            .cmp(&(
                &b.sink.path,
                b.sink.span.start_byte,
                b.sink.span.end_byte,
                &b.sink_atom,
                b.class,
                &b.source.path,
                b.source.span.start_byte,
                b.source.span.end_byte,
                &b.source_atoms,
            ))
    });

    // The call graph graph queries read, then candidates and their check sites apart.
    let call_graph = callgraph::build(
        &prog,
        &calls,
        &found,
        &rules.routes,
        opts.max_call_graph_edges,
    );
    caps.hit(
        "call-graph",
        "max_call_graph_edges",
        call_graph.calls_omitted,
    );
    let (candidates, chop_checks): (Vec<FlowCandidate>, Vec<ChopChecks>) =
        found.into_iter().unzip();

    // Accounting.
    stages::enter(stages::FlowStage::Accounting);
    let unmodelled_calls = unmodelled(&env, &t, &calls, &masks);
    let (frameworks, unmodelled_frameworks) = frameworks::in_use(&env, &mut t, &facts);
    stages::enter(stages::FlowStage::Inspection);
    let inspected = inspect(&view::ProgramView {
        env: &env,
        t: &t,
        st: &st,
        facts: &facts,
        calls: &calls,
        masks: &masks,
    });
    // The bounds the stages noted where they were reached, the inspection's included, merged
    // over the scan: one row per bound, its work the distinct units noted (`bounds`).
    let mut bound_hits = hits.take();
    bound_hits.merge(std::mem::take(&mut st.overwrites.hits));
    caps.hit_bounds(bound_hits);
    // The binder's own counts, once every stage has asked for its paths: values whose facts
    // reached the per-value cap in the last round, and the distinct paths left unbuilt for
    // their length.
    let too_long_paths = t.paths.too_long_paths();
    caps.hit_bound(Bound::PathsPerValue, capped_values);
    caps.hit_bound(Bound::PathBytes, too_long_paths);
    let counters = FlowCounters {
        modules: prog.mods.len() as u64,
        functions: prog.fns.len() as u64,
        values: u64::from(prog.n_values),
        calls: u64::from(prog.n_calls()),
        stores: u64::from(prog.n_stores()),
        slots: t.slots.len() as u64,
        binding_rounds: rounds,
        binding_visits,
        values_with_capped_paths: capped_values + t.paths.too_long,
        capped_values,
        too_long_paths,
        edges: graph.edges.len() as u64,
        summary_functions,
        summary_visits: sums.visits,
        summary_param_sink_facts: sums.param_sink_facts,
        propagation_visits: masks.visits,
        sources: sources.len() as u64,
        sink_sites: sites.len() as u64,
        sink_firings: firings.len() as u64,
        witness_steps: wstats.steps,
        unresolved_name_matches: calls.iter().filter(|c| c.name_unresolved).count() as u64,
        stored_ran: sstats.ran,
        stored_visits: sstats.visits,
        stored_write_groups: sstats.write_groups,
        stored_request_writes: sstats.request_writes,
        stored_reads: sstats.reads,
        stored_pairs: sstats.pairs,
        stored_witness_steps: sstats.witness.steps,
        test_code_calls_left_out: calls.iter().filter(|c| c.test_code_left_out).count() as u64,
        max_class_key_visits: wstats.class_key_visits.max(sstats.witness.class_key_visits),
    };
    // The sinks of both witness searches whose groups got no witness, for the coverage ledger.
    let mut unwitnessed = std::mem::take(&mut wstats.unwitnessed);
    unwitnessed.append(&mut sstats.witness.unwitnessed);
    witness::sort_unwitnessed(&mut unwitnessed);
    let result = FlowResult {
        candidates,
        call_sites: calls::call_site_totals(&calls),
        unmodelled_calls,
        frameworks,
        unmodelled_frameworks,
        routes: std::mem::take(&mut rules.routes),
        counters,
        capped: caps.into_vec(),
        call_graph,
        chop_checks,
        assists,
        unwitnessed,
        left_out_modules: prog.left_out.iter().map(|p| p.to_string()).collect(),
    };
    stages::finish();
    let graph_parts = (
        std::mem::take(&mut graph.edges),
        std::mem::take(&mut graph.fwd),
        std::mem::take(&mut graph.bwd),
        std::mem::take(&mut graph.home.slots),
        std::mem::take(&mut graph.heap),
        std::mem::take(&mut graph.closures),
        std::mem::take(&mut graph.returns),
        std::mem::take(&mut graph.element_stores),
        std::mem::take(&mut graph.rewritten),
        std::mem::take(&mut graph.key_calls),
    );
    hand_over(Leftovers {
        _parts: Box::new((
            t,
            st,
            typed,
            rules,
            facts,
            sources,
            sums,
            masks,
            firings,
            applications,
            graph_parts,
        )),
    });
    (result, inspected)
}

/// Library calls without a model whose receiver or arguments carry taint, counted per callee
/// path. Calls on values of unknown origin (`?`) are not library calls and are left out.
fn unmodelled(
    env: &Env<'_, '_>,
    t: &Tables,
    calls: &[calls::CallInfo<'_>],
    masks: &propagate::Masks,
) -> Vec<UnmodelledCall> {
    let prog = env.prog;
    let mut counts: BTreeMap<(String, LangFamily), u64> = BTreeMap::new();
    for gc in 0..prog.n_calls() {
        let info = &calls[gc as usize];
        if info.resolution != Resolution::Unknown {
            continue;
        }
        let g = prog.call_fn[gc as usize];
        let Some(fam) = prog.family_of_fn(g) else {
            continue;
        };
        let call = prog.call(gc);
        let tainted = call
            .receiver
            .into_iter()
            .chain(call.args.iter().map(|a| a.value))
            .filter_map(|v| prog.node(g, v))
            .any(|n| masks.all(n) != 0);
        if !tainted {
            continue;
        }
        let mut paths: Vec<&str> = info
            .ledger_paths()
            .map(|p| t.paths.get(p))
            .filter(|p| !p.starts_with('?'))
            .collect();
        paths.sort_unstable();
        if let Some(p) = paths.first() {
            *counts.entry((p.to_string(), fam)).or_default() += 1;
        }
    }
    let mut out: Vec<UnmodelledCall> = counts
        .into_iter()
        .map(|((callee, family), n)| UnmodelledCall {
            callee,
            family,
            tainted_calls: n,
        })
        .collect();
    out.sort_by(|a, b| {
        b.tainted_calls
            .cmp(&a.tainted_calls)
            .then_with(|| a.callee.cmp(&b.callee))
    });
    out
}
