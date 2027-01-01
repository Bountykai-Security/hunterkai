//! Sub-stage boundaries of one flow analysis, for profiling.
//!
//! [`crate::analyze_with`] marks where each of its sub-stages starts ([`FlowStage`]), and a few
//! stages mark the parts of their work: a nested **step** (the witness search, which the main
//! witnesses and the stored values both run, and the mask propagation) and the **parts** of a
//! stage or step (the searches and chops of a witness search). The marks go to the
//! [`StageObserver`] installed on the calling thread, if any; without one a mark costs a
//! thread-local read and nothing else. The engine installs an observer to write each scan's
//! profile (`docs/engine-design.md`, section 13).
//!
//! Marks never change the analysis: they carry no data out of it and take nothing from the
//! observer, so a run with an observer gives the same [`crate::FlowResult`] as one without.
//!
//! The observer is per thread. Work that a stage hands to other threads is measured where the
//! stage's own thread marks its start and end, which is what a stage's wall time means; marks
//! made on other threads are not recorded.
//!
//! The sequence of marks one analysis makes:
//!
//! * [`Mark::Stage`] for each sub-stage, in the order of [`FlowStage::ALL`] (the binding stages
//!   repeat once per binding round); a stage ends where the next one starts;
//! * inside a stage, [`Mark::Open`] and [`Mark::Close`] around a nested step, always balanced,
//!   and [`Mark::Part`] when the innermost stage or step starts a new part of its work (a part
//!   ends at the next part or where its stage or step ends);
//! * [`Mark::Finished`] once, at the end of the analysis.

use std::cell::RefCell;
use std::marker::PhantomData;
use std::sync::Arc;

/// A sub-stage of [`crate::analyze_with`], in the order the analysis runs them. The names are
/// the profile's (`docs/engine-design.md`, section 13, has the map: inputs, outputs and what
/// each reads from the others).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FlowStage {
    /// `program`: global ids for the modules, functions, values, calls, stores and classes.
    Program,
    /// `binding-tables`: the path, name and slot tables and the static binding facts.
    BindingTables,
    /// `binding`: one binding round (API paths, entities and call targets to a fixpoint).
    Binding,
    /// `binding-rules`: callback, decorator and class-method rules after a binding round.
    BindingRules,
    /// `call-resolution`: targets, edge tiers and spec models of every call site.
    CallResolution,
    /// `sink-sites`: the call, store and JSX sites sink atoms match, with their conditions.
    SinkSites,
    /// `served-paths`: served roots and the upload sites that write under them.
    ServedPaths,
    /// `request-forgery`: the applications of the scan and the CSRF review pointers.
    RequestForgery,
    /// `sources`: the values whose taint starts a flow.
    Sources,
    /// `graph-build`: the value-flow graph.
    GraphBuild,
    /// `argument-refinement`: field-wise edges for parameters that only receive literals.
    ArgumentRefinement,
    /// `summaries`: function summaries over the call graph's strongly connected components.
    Summaries,
    /// `summary-edges`: the summary edges at the call sites with targets of the scan.
    SummaryEdges,
    /// `propagation`: class masks from every source over the graph.
    Propagation,
    /// `sink-firing`: the sink sites whose dangerous values carry their class.
    SinkFiring,
    /// `witness-search`: witnesses, chops and candidates of the firings.
    WitnessSearch,
    /// `stored-values`: database writes and reads, and the stored cross-site scripting flows.
    StoredValues,
    /// `call-graph`: the candidates in their stable order, and the exported call graph.
    CallGraph,
    /// `accounting`: unmodelled library calls and the frameworks detected.
    Accounting,
    /// `inspection`: the caller's read-only look at the bound program (the engine's route
    /// inventory).
    Inspection,
}

impl FlowStage {
    /// Every stage, in the order the analysis runs them.
    pub const ALL: [FlowStage; 20] = [
        FlowStage::Program,
        FlowStage::BindingTables,
        FlowStage::Binding,
        FlowStage::BindingRules,
        FlowStage::CallResolution,
        FlowStage::SinkSites,
        FlowStage::ServedPaths,
        FlowStage::RequestForgery,
        FlowStage::Sources,
        FlowStage::GraphBuild,
        FlowStage::ArgumentRefinement,
        FlowStage::Summaries,
        FlowStage::SummaryEdges,
        FlowStage::Propagation,
        FlowStage::SinkFiring,
        FlowStage::WitnessSearch,
        FlowStage::StoredValues,
        FlowStage::CallGraph,
        FlowStage::Accounting,
        FlowStage::Inspection,
    ];

    /// The stage's name in profiles: kebab-case, stable.
    pub fn name(self) -> &'static str {
        match self {
            FlowStage::Program => "program",
            FlowStage::BindingTables => "binding-tables",
            FlowStage::Binding => "binding",
            FlowStage::BindingRules => "binding-rules",
            FlowStage::CallResolution => "call-resolution",
            FlowStage::SinkSites => "sink-sites",
            FlowStage::ServedPaths => "served-paths",
            FlowStage::RequestForgery => "request-forgery",
            FlowStage::Sources => "sources",
            FlowStage::GraphBuild => "graph-build",
            FlowStage::ArgumentRefinement => "argument-refinement",
            FlowStage::Summaries => "summaries",
            FlowStage::SummaryEdges => "summary-edges",
            FlowStage::Propagation => "propagation",
            FlowStage::SinkFiring => "sink-firing",
            FlowStage::WitnessSearch => "witness-search",
            FlowStage::StoredValues => "stored-values",
            FlowStage::CallGraph => "call-graph",
            FlowStage::Accounting => "accounting",
            FlowStage::Inspection => "inspection",
        }
    }
}

/// Names of the nested steps and parts the analysis marks (`docs/engine-design.md`,
/// section 13).
pub mod names {
    /// Step: one witness search over a set of firings (`witness-search`, and twice inside
    /// `stored-values`).
    pub const WITNESSES: &str = "witnesses";
    /// Step: one mask propagation over the graph (`propagation`, and once inside
    /// `stored-values`).
    pub const MASK_PROPAGATION: &str = "mask-propagation";
    /// Part of `witnesses`: the source index, the chop index and the (sink, class) groups.
    pub const WITNESS_INDEX: &str = "index";
    /// Part of `witnesses`: the backward searches of every group, under the stage budget.
    pub const WITNESS_SEARCHES: &str = "searches";
    /// Part of `witnesses`: summary edges expanded into the callees' own steps.
    pub const WITNESS_EXPANSIONS: &str = "expansions";
    /// Part of `witnesses`: the chops (guards, sanitizers and regions on each witness's path).
    pub const WITNESS_CHOPS: &str = "chops";
    /// Part of `witnesses`: the candidates built from the witnesses and chops.
    pub const WITNESS_RECORDS: &str = "records";
    /// Part of `witnesses`: one candidate kept per construct, class and root cause.
    pub const WITNESS_MERGE: &str = "merge";
    /// Part of `summaries`: the call edges, argument uses, returns and sink nodes they read.
    pub const SUMMARY_INPUTS: &str = "inputs";
    /// Part of `summaries`: the strongly connected components and their fixpoints.
    pub const SUMMARY_COMPONENTS: &str = "components";
    /// Part of `call-resolution`: what every call reads, built on the analysis thread (the calls
    /// that build decorators, the import reach of calls matched by name) while a helper lays
    /// out the call list.
    pub const CALL_INPUTS: &str = "inputs";
    /// Part of `call-resolution`: the spec models of the callee and result paths the calls
    /// look up, each answered once, on the stage's threads.
    pub const CALL_LOOKUPS: &str = "lookups";
    /// Part of `call-resolution`: every call site, on the stage's threads.
    pub const CALL_SITES: &str = "sites";
}

/// One mark of the analysis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mark {
    /// A sub-stage starts; the one before it, with its open steps and parts, ends.
    Stage(FlowStage),
    /// A nested step starts inside the innermost open stage or step.
    Open(&'static str),
    /// A part of the innermost open stage or step starts; its previous part ends.
    Part(&'static str),
    /// The innermost open step ends, with its open part.
    Close,
    /// The analysis ends: the last stage, with its open steps and parts, ends.
    Finished,
}

/// Receives the marks of the analyses that run on the thread it is installed on.
pub trait StageObserver: Send + Sync {
    /// One mark, in the order the analysis makes them. Called on the analysis's own thread.
    fn mark(&self, mark: Mark);
}

thread_local! {
    static OBSERVER: RefCell<Option<Arc<dyn StageObserver>>> = const { RefCell::new(None) };
}

/// The observer installed on this thread, if any (to install it on another thread that runs an
/// analysis for this one).
pub fn current() -> Option<Arc<dyn StageObserver>> {
    OBSERVER.with(|o| o.borrow().clone())
}

/// Install `observer` on this thread until the returned guard is dropped; the observer that was
/// installed before is restored then. `None` installs nothing for the guard's lifetime.
#[must_use = "the observer is uninstalled when the guard is dropped"]
pub fn install(observer: Option<Arc<dyn StageObserver>>) -> Installed {
    let previous = OBSERVER.with(|o| o.replace(observer));
    Installed {
        previous,
        _not_send: PhantomData,
    }
}

/// Keeps an observer installed on its thread; restores the previous one when dropped.
pub struct Installed {
    previous: Option<Arc<dyn StageObserver>>,
    /// The guard restores a thread-local, so it must stay on its thread.
    _not_send: PhantomData<*const ()>,
}

impl Drop for Installed {
    fn drop(&mut self) {
        let previous = self.previous.take();
        OBSERVER.with(|o| {
            o.replace(previous);
        });
    }
}

/// Send a mark to this thread's observer. The observer is cloned out of the thread-local before
/// it is called, so the thread-local is not borrowed while the observer runs.
fn send(mark: Mark) {
    let Some(observer) = current() else {
        return;
    };
    observer.mark(mark);
}

/// A sub-stage of the analysis starts.
pub(crate) fn enter(stage: FlowStage) {
    send(Mark::Stage(stage));
}

/// The analysis ends.
pub(crate) fn finish() {
    send(Mark::Finished);
}

/// A part of the innermost open stage or step starts.
pub(crate) fn part(name: &'static str) {
    send(Mark::Part(name));
}

/// A nested step starts; it ends when the returned guard is dropped.
#[must_use = "the step ends when the guard is dropped"]
pub(crate) fn step(name: &'static str) -> Step {
    send(Mark::Open(name));
    Step {
        _not_send: PhantomData,
    }
}

/// An open nested step; dropping it ends the step.
pub(crate) struct Step {
    _not_send: PhantomData<*const ()>,
}

impl Drop for Step {
    fn drop(&mut self) {
        send(Mark::Close);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Log(Mutex<Vec<Mark>>);

    impl StageObserver for Log {
        fn mark(&self, mark: Mark) {
            if let Ok(mut v) = self.0.lock() {
                v.push(mark);
            }
        }
    }

    fn marks(log: &Log) -> Vec<Mark> {
        log.0.lock().map(|v| v.clone()).unwrap_or_default()
    }

    #[test]
    fn stage_names_are_unique_kebab_case_and_in_run_order() {
        let mut seen = std::collections::BTreeSet::new();
        for (i, s) in FlowStage::ALL.iter().enumerate() {
            let n = s.name();
            assert!(!n.is_empty() && n.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'));
            assert!(seen.insert(n), "{n} twice");
            if let Some(next) = FlowStage::ALL.get(i + 1) {
                assert!(s < next, "{n} out of order");
            }
        }
    }

    #[test]
    fn marks_reach_the_installed_observer_only_while_it_is_installed() {
        let log = Arc::new(Log::default());
        enter(FlowStage::Program);
        {
            let _installed = install(Some(log.clone()));
            enter(FlowStage::Program);
            {
                let _s = step(names::WITNESSES);
                part(names::WITNESS_SEARCHES);
            }
            finish();
        }
        enter(FlowStage::Binding);
        assert_eq!(
            marks(&log),
            vec![
                Mark::Stage(FlowStage::Program),
                Mark::Open(names::WITNESSES),
                Mark::Part(names::WITNESS_SEARCHES),
                Mark::Close,
                Mark::Finished,
            ]
        );
        assert!(current().is_none());
    }

    #[test]
    fn nested_installs_restore_the_previous_observer() {
        let outer = Arc::new(Log::default());
        let inner = Arc::new(Log::default());
        let _a = install(Some(outer.clone()));
        {
            let _b = install(Some(inner.clone()));
            enter(FlowStage::Sources);
            let _c = install(None);
            enter(FlowStage::GraphBuild);
        }
        enter(FlowStage::Summaries);
        assert_eq!(marks(&inner), vec![Mark::Stage(FlowStage::Sources)]);
        assert_eq!(marks(&outer), vec![Mark::Stage(FlowStage::Summaries)]);
    }

    #[test]
    fn observers_are_per_thread() {
        let log = Arc::new(Log::default());
        let _installed = install(Some(log.clone()));
        std::thread::scope(|s| {
            s.spawn(|| enter(FlowStage::Program));
        });
        assert!(marks(&log).is_empty());
        let shared = current();
        std::thread::scope(|s| {
            s.spawn(|| {
                let _there = install(shared);
                enter(FlowStage::Program);
            });
        });
        assert_eq!(marks(&log), vec![Mark::Stage(FlowStage::Program)]);
    }
}
