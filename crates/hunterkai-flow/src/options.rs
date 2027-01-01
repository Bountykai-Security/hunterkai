//! Options of one flow analysis: enabled source labels, the fan-out limit, work bounds, the
//! threads it may use, the files that are test code or in test scope, and the tests of the files.

use hunterkai_core::decisions::Decisions;
use hunterkai_core::project::PathAlias;
use hunterkai_specs::SourceLabel;
use serde::{Deserialize, Serialize};

/// Deterministic work bounds. Every loop of the analysis counts its work against one of these;
/// reaching a bound stops that stage early and records a [`crate::CappedStage`], it never hangs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkBounds {
    /// API paths (and, separately, internal entities) kept per value. The design fixes 8.
    pub max_paths_per_value: usize,
    /// Longest API path kept, in bytes. Longer paths are dropped (counted as capped paths).
    pub max_path_bytes: usize,
    /// Binding rounds: each round recomputes API paths with the parameter types found by the
    /// callback, decorator and class-method rules of the previous round.
    pub max_binding_rounds: u32,
    /// Node visits of one binding round.
    pub max_binding_visits: u64,
    /// Summary computations per strongly connected component of the call graph, times its size.
    pub max_summary_iterations: u64,
    /// Node visits of all summary computations together.
    pub max_summary_visits: u64,
    /// Node visits of the main propagation.
    pub max_propagation_visits: u64,
    /// Search steps of a (sink, class) group's first witness search, and of one expansion of a
    /// summary edge inside a witness. A group cut by it before every root cause has its witness
    /// is searched again from `max_witness_total_steps`, so it never alone leaves a group
    /// without a witness.
    pub max_witness_steps: u64,
    /// Nodes of one chop (the values between a root cause and a sink).
    pub max_chop_nodes: u64,
    /// Search, expansion and chop steps of every witness search of one scan together: the main
    /// search and the stored-values stage's two, in that order, each with a share of what the
    /// ones before it left. Once spent, the remaining (sink, class) groups get no witness; they
    /// are counted in a capped marker and listed as sinks without a witness.
    pub max_witness_total_steps: u64,
    /// Candidates kept; further firings are counted and dropped with a capped marker.
    pub max_candidates: usize,
    /// Depth of nested summary expansion inside one witness.
    pub max_expansion_depth: u32,
    /// Depth of re-export chains and other name-resolution chains.
    pub max_resolution_depth: u32,
    /// Work of the stored-values stage: write and read calls checked, values visited on the
    /// walks back to where a model object comes from, and values visited on the walks from a
    /// read to the fields it reads.
    #[serde(default = "default_stored_visits")]
    pub max_stored_visits: u64,
    /// Steps of all landings of one propagation together: of every question where the taint is
    /// inside a value at a sink. Once spent, the taint counts for the whole value at the sinks
    /// that are left, so nothing is lost there. The stored-values stage's two propagations have
    /// as many each.
    #[serde(default = "default_landing_total_steps")]
    pub max_landing_total_steps: u64,
    /// Values of one scan's program, which the memory the analysis takes grows with. Modules
    /// join the program in path order while their values fit; a module that does not fit is
    /// left out of the analysis (a later, smaller one may still join), the binding stage's
    /// `max_program_values` capped row counts the modules left out, and
    /// [`crate::FlowResult::left_out_modules`] lists them. At most [`MAX_PROGRAM_VALUES`].
    #[serde(default = "default_program_values")]
    pub max_program_values: u64,
    /// Steps that look for checks on the ways to the sinks, for all findings of one scan
    /// together: a place on a way back from a sink, or a condition asked about a value. Once
    /// spent, the remaining findings stay as they are.
    #[serde(default = "default_deciding_steps")]
    pub max_deciding_steps: u64,
    /// Steps that look for a way to a sink without a call in between, for all findings of one scan
    /// together: a value reached from a source, or an edge out of it. Taken only for the rules held
    /// for review for the findings that pass through several functions. Once spent, the remaining
    /// findings of these rules count as such findings and are held.
    #[serde(default = "default_direct_way_steps")]
    pub max_direct_way_steps: u64,
}

fn default_stored_visits() -> u64 {
    5_000_000
}

fn default_landing_total_steps() -> u64 {
    20_000_000
}

fn default_program_values() -> u64 {
    12_000_000
}

fn default_deciding_steps() -> u64 {
    1_000_000
}

fn default_direct_way_steps() -> u64 {
    10_000_000
}

/// Most values one program may hold, whatever [`WorkBounds::max_program_values`] says
/// (defined with the program).
pub use crate::program::MAX_PROGRAM_VALUES;

impl Default for WorkBounds {
    fn default() -> Self {
        WorkBounds {
            max_paths_per_value: 8,
            max_path_bytes: 512,
            max_binding_rounds: 4,
            max_binding_visits: 20_000_000,
            max_summary_iterations: 16,
            max_summary_visits: 50_000_000,
            max_propagation_visits: 50_000_000,
            max_witness_steps: 200_000,
            max_chop_nodes: 500_000,
            max_witness_total_steps: 50_000_000,
            max_candidates: 20_000,
            max_expansion_depth: 4,
            max_resolution_depth: 16,
            max_stored_visits: default_stored_visits(),
            max_landing_total_steps: default_landing_total_steps(),
            max_program_values: default_program_values(),
            max_deciding_steps: default_deciding_steps(),
            max_direct_way_steps: default_direct_way_steps(),
        }
    }
}

/// Options of one analysis.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowOptions {
    /// Source labels that create findings. Default: only `user-input`.
    pub enabled_labels: Vec<SourceLabel>,
    /// Largest fan-out still called `wide`; more possible targets give `weak` edges.
    pub k_max: u32,
    pub bounds: WorkBounds,
    /// Module-path aliases of the scanned JavaScript and TypeScript projects (from their
    /// `tsconfig.json` and `jsconfig.json` files; see `hunterkai_javascript::tsconfig`).
    #[serde(default)]
    pub path_aliases: Vec<PathAlias>,
    /// Most calls the exported call graph lists ([`crate::callgraph::MAX_CALL_EDGES`] by
    /// default). The calls beyond it are counted and a `call-graph` capped marker is recorded;
    /// the analysis itself is not affected.
    #[serde(default = "default_call_graph_edges")]
    pub max_call_graph_edges: usize,
    /// Threads the analysis may use for the work it can share out (the program-only part of
    /// binding's static facts, call resolution, and the searches and chops of the witnesses):
    /// `0` (the default) means one per available core. The count is capped at [`MAX_THREADS`]. The result never depends on it: work done on several threads
    /// is put together in a fixed order.
    #[serde(default)]
    pub threads: usize,
    /// The files of the scan that are test code: unit tests and fixtures (test modules, and
    /// files in test or fixture directories) that no production module imports or names in a
    /// string ([`crate::module_links`]), directly or through other test files, sorted. The
    /// caller decides it from paths and the imports of the scan (the engine's test scope,
    /// `docs/engine-design.md`, section 1); example code is not test code. A source in test
    /// code never runs in the application, so its root causes are kept apart from those of
    /// production sources of the same atom: a witness from a unit test never stands in for a
    /// production flow. Empty (the default) when the caller does not know which files are test
    /// code; the analysis then treats every file alike.
    #[serde(default)]
    pub test_code_files: Vec<String>,
    /// Every file of the scan in test scope, sorted: the test code of
    /// [`FlowOptions::test_code_files`] and the example code that no production module
    /// imports or names. The modules outside it are production code. A call in production code
    /// never resolves to a function, class or callback defined in test code, since only a value
    /// a test put there could bring one to it, which never happens when the application runs; a
    /// call in example code may, as an example may import test helpers. Empty (the default) when
    /// the caller does not know the test scope; with test code listed and this list empty, every
    /// module outside the test code is production code.
    #[serde(default)]
    pub test_scope_files: Vec<String>,
    /// The tests of the scanned files and the code that runs only on one outcome of them, one
    /// table per file (see [`hunterkai_core::decisions`]). The caller has them written by the
    /// worker that parses the file. With them a flow behind a check the engine cannot work out
    /// is held for review; without them (the default) such a flow is listed like any other.
    #[serde(default)]
    pub decisions: Vec<Decisions>,
}

/// Most threads one analysis uses (defined with the parallel helpers, [`crate::parallel`]).
pub use crate::parallel::MAX_THREADS;

fn default_call_graph_edges() -> usize {
    crate::callgraph::MAX_CALL_EDGES
}

impl Default for FlowOptions {
    fn default() -> Self {
        FlowOptions {
            enabled_labels: vec![SourceLabel::UserInput],
            k_max: 3,
            bounds: WorkBounds::default(),
            path_aliases: Vec::new(),
            max_call_graph_edges: default_call_graph_edges(),
            threads: 0,
            test_code_files: Vec::new(),
            test_scope_files: Vec::new(),
            decisions: Vec::new(),
        }
    }
}

impl FlowOptions {
    /// True when sources with this label create findings.
    pub fn label_enabled(&self, label: SourceLabel) -> bool {
        self.enabled_labels.contains(&label)
    }

    /// The number of threads to use: [`FlowOptions::threads`], or the available cores when it
    /// is `0`, from 1 to [`MAX_THREADS`] ([`crate::parallel::thread_count`]).
    pub fn thread_count(&self) -> usize {
        crate::parallel::thread_count(self.threads)
    }
}
