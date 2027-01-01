//! The profile of one scan: where its time and memory went, per stage of the pipeline and per
//! sub-stage of the flow analysis (`docs/engine-design.md`, section 13).
//!
//! Every scan writes `profile.json` into its run state, next to `timings.json`. Like those
//! timings it is a measurement of one run on one machine: it is never part of the findings, the
//! coverage ledger, the evidence, the reports or any other deterministic output, and nothing in
//! the engine reads it back.
//!
//! * [`ScanProfiler`] marks where each [`ScanStage`] of [`crate::scan`] starts. A stage ends
//!   where the next one starts.
//! * During the flow stage a [`FlowRecorder`] is installed as the flow analysis's stage
//!   observer ([`hunterkai_flow::stages`]) and records its sub-stages, nested steps and parts on
//!   the same clock.
//! * At each mark the profiler reads the wall clock and the process counters the operating
//!   system reports ([`process`]): CPU time of the engine process, CPU time of the worker
//!   processes it has waited for, and the engine's resident memory and its peak so far. The
//!   analysis workers' own peaks are read as each worker retires ([`WorkerPeaks`]).
//! * Each entry of the profile sums every time its stage, step or part ran (`entries` says how
//!   many): its wall time, the CPU time spent meanwhile, the resident memory when it first
//!   started and when it last ended, and the process's peak so far when it ended, with
//!   `raised_peak` set when that peak grew while it ran (then the peak is that entry's own).
//! * The profiler times its own readings and reports their total (`profiler`), which is the
//!   cost profiling adds to the scan.

pub mod process;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use hunterkai_flow::stages::{self, Installed, Mark, StageObserver};
use hunterkai_flow::{CappedStage, FlowCounters};
use serde::{Deserialize, Serialize};

use crate::supervisor::PoolStats;
use process::Sample;

/// File name of the profile inside a run directory.
pub const PROFILE_FILE: &str = "profile.json";

/// Format version of `profile.json`.
pub const PROFILE_VERSION: u32 = 1;

/// A stage of one scan ([`crate::scan`]), in the order a scan runs them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ScanStage {
    /// `setup`: the spec packs, the scan root, the state directory, the scan lock and the run
    /// directory.
    Setup,
    /// `universe`: the walk that lists every file.
    Universe,
    /// `configuration`: in-tree configuration, the route policy and the analysis jobs.
    Configuration,
    /// `workers`: parsing, lowering and the misuse rules, in the analysis worker processes.
    Workers,
    /// `imports`: the imports between the lowered modules, for test scope and the production
    /// misuse rules.
    Imports,
    /// `imported-test-code`: test and fixture files that production code imports, checked again
    /// in the workers with the production misuse rules.
    ImportedTestCode,
    /// `setting-defaults`: the files whose findings a setting holds back, checked again in the
    /// workers with what the other files give the setting.
    SettingDefaults,
    /// `gather`: the workers' reports gathered per file.
    Gather,
    /// `flow`: the flow analysis with the route inventory (the sub-stages are in the profile's
    /// `flow` section), and freeing the lowered modules.
    Flow,
    /// `route-policy`: the route policy's violations.
    RoutePolicy,
    /// `records`: tiers, finding records, occurrence ids, dispositions and test scope.
    Records,
    /// `slices`: the redacted evidence slices of the flow findings.
    Slices,
    /// `graph`: the call graph and check sites the graph queries read.
    Graph,
    /// `diff`: a diff scan's wait for its change set and its selection (empty otherwise).
    Diff,
    /// `ledger`: the coverage ledger.
    Ledger,
    /// `columns`: the line shapes behind the reports' character columns.
    Columns,
    /// `verify-bundle`: the verify bundle.
    VerifyBundle,
    /// `run-state`: findings, ledger, evidence, graph, inventory, metadata and bundle written.
    RunState,
    /// `reports`: the four reports rendered and written.
    Reports,
}

impl ScanStage {
    /// Every stage, in the order a scan runs them.
    pub const ALL: [ScanStage; 19] = [
        ScanStage::Setup,
        ScanStage::Universe,
        ScanStage::Configuration,
        ScanStage::Workers,
        ScanStage::Imports,
        ScanStage::ImportedTestCode,
        ScanStage::SettingDefaults,
        ScanStage::Gather,
        ScanStage::Flow,
        ScanStage::RoutePolicy,
        ScanStage::Records,
        ScanStage::Slices,
        ScanStage::Graph,
        ScanStage::Diff,
        ScanStage::Ledger,
        ScanStage::Columns,
        ScanStage::VerifyBundle,
        ScanStage::RunState,
        ScanStage::Reports,
    ];

    /// The stage's name in the profile: kebab-case, stable.
    pub fn name(self) -> &'static str {
        match self {
            ScanStage::Setup => "setup",
            ScanStage::Universe => "universe",
            ScanStage::Configuration => "configuration",
            ScanStage::Workers => "workers",
            ScanStage::Imports => "imports",
            ScanStage::ImportedTestCode => "imported-test-code",
            ScanStage::SettingDefaults => "setting-defaults",
            ScanStage::Gather => "gather",
            ScanStage::Flow => "flow",
            ScanStage::RoutePolicy => "route-policy",
            ScanStage::Records => "records",
            ScanStage::Slices => "slices",
            ScanStage::Graph => "graph",
            ScanStage::Diff => "diff",
            ScanStage::Ledger => "ledger",
            ScanStage::Columns => "columns",
            ScanStage::VerifyBundle => "verify-bundle",
            ScanStage::RunState => "run-state",
            ScanStage::Reports => "reports",
        }
    }
}

/// What an entry of the profile measures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EntryKind {
    /// A stage of the scan, or a sub-stage of the flow analysis.
    Stage,
    /// A step nested in a stage (or in another step).
    Step,
    /// A part of a stage or step.
    Part,
}

/// One stage, step or part of the profile, summed over every time it ran.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileEntry {
    /// The stage's name; a nested step or part follows its parents' names after `/`
    /// (`witness-search/witnesses/searches`).
    pub name: String,
    pub kind: EntryKind,
    /// 0 for a stage, one more for each level of nesting.
    pub depth: u32,
    /// How many times it ran.
    pub entries: u32,
    /// Wall time, in microseconds.
    pub wall_us: u64,
    /// CPU time of the engine process meanwhile (every thread), in microseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_us: Option<u64>,
    /// CPU time of the worker processes the engine waited for meanwhile, in microseconds. Read
    /// at the stages of the scan only: the flow analysis starts no process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_cpu_us: Option<u64>,
    /// Resident memory of the engine process when it first started, in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rss_start_bytes: Option<u64>,
    /// Resident memory of the engine process when it last ended, in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rss_end_bytes: Option<u64>,
    /// The engine process's peak resident memory so far when it last ended, in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peak_rss_bytes: Option<u64>,
    /// The process's peak grew while it ran: `peak_rss_bytes` is then its own peak. Otherwise
    /// its own peak was at most the peak before it started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raised_peak: Option<bool>,
}

/// How a measure is taken on this platform, or why it is not.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Measure {
    pub measured: bool,
    /// The counter read, or why there is none.
    pub source: String,
}

impl Measure {
    fn of(source: Result<&'static str, &'static str>) -> Measure {
        match source {
            Ok(s) => Measure {
                measured: true,
                source: s.to_string(),
            },
            Err(why) => Measure {
                measured: false,
                source: why.to_string(),
            },
        }
    }
}

/// What this platform reports ([`process`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Measures {
    /// Wall time: measured everywhere, with the monotonic clock.
    pub wall: Measure,
    /// CPU time of the engine process.
    pub cpu: Measure,
    /// CPU time of the worker processes.
    pub worker_cpu: Measure,
    /// Resident memory of the engine process.
    pub memory: Measure,
    /// Peak resident memory of each worker process.
    pub worker_memory: Measure,
}

impl Measures {
    fn current() -> Measures {
        let s = process::sources();
        Measures {
            wall: Measure::of(Ok("the monotonic clock")),
            cpu: Measure::of(s.cpu),
            worker_cpu: Measure::of(s.children_cpu),
            memory: Measure::of(s.memory),
            worker_memory: Measure::of(s.worker_memory),
        }
    }
}

/// The whole scan.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileTotals {
    /// Wall time from the start of the scan to the profile, in microseconds.
    pub wall_us: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_cpu_us: Option<u64>,
    /// The engine process's peak resident memory, in bytes. It is the process's own high-water
    /// mark, so in a long-running `serve` process it covers the earlier requests too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peak_rss_bytes: Option<u64>,
    /// The sum of every measured worker's own peak resident memory, in bytes: an upper bound of
    /// the memory the workers held at the same time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_peak_rss_bytes_sum: Option<u64>,
    /// The highest peak resident memory of one worker, in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_peak_rss_bytes_max: Option<u64>,
    /// Worker processes started (one-shot workers of bisections included).
    pub workers_started: u32,
    /// Workers whose peak was read (a worker that crashed has none to read).
    pub workers_measured: u32,
}

/// Counts of the scan's work, for reading its times per unit.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileWork {
    /// Files in the universe.
    pub files: u64,
    /// Files sent to the analysis workers.
    pub analysed_files: u64,
    /// Lowered modules the flow analysis received.
    pub modules: u64,
    /// Flow candidates.
    pub candidates: u64,
}

/// The flow analysis: its sub-stages and the work counters it keeps.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowProfile {
    /// The analysis made its last mark (it did not fail part way).
    pub finished: bool,
    /// Sub-stages, steps and parts, in the order each first started.
    pub stages: Vec<ProfileEntry>,
    /// The work counters of the analysis ([`FlowCounters`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counters: Option<FlowCounters>,
    /// The work bounds it reached.
    #[serde(default)]
    pub capped: Vec<CappedStage>,
}

/// What profiling itself cost.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfilerCost {
    /// Readings taken at the stages of the scan.
    pub marks: u64,
    /// Time spent taking them, in microseconds.
    pub self_us: u64,
    /// Readings taken in the flow analysis.
    pub flow_marks: u64,
    /// Time spent taking them, in microseconds (part of the flow stage's wall time).
    pub flow_self_us: u64,
}

/// The platform the scan ran on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Platform {
    pub os: String,
    pub arch: String,
}

/// `profile.json`: where one scan's time and memory went.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanProfile {
    pub version: u32,
    pub scan_id: String,
    pub engine_version: String,
    /// The pipeline key of the scan (the spec packs and rules it ran with).
    pub pipeline_key: String,
    pub platform: Platform,
    /// The analysis workers the scan could use at a time (`crate::pool_size`).
    pub workers: u32,
    pub measures: Measures,
    pub totals: ProfileTotals,
    pub work: ProfileWork,
    /// The stages of the scan, in the order they ran.
    pub stages: Vec<ProfileEntry>,
    pub flow: FlowProfile,
    pub profiler: ProfilerCost,
}

/// A point on the profile's clock: wall time since the scan started and the counters then.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Point {
    pub wall_ns: u64,
    pub sample: Sample,
}

/// A sum of differences between readings that stays missing once one reading was missing, so
/// a total never silently leaves out a stretch it could not read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Sum {
    #[default]
    Empty,
    Total(u64),
    Missing,
}

impl Sum {
    fn add(&mut self, start: Option<u64>, end: Option<u64>) {
        *self = match (*self, start, end) {
            (Sum::Missing, _, _) | (_, None, _) | (_, _, None) => Sum::Missing,
            (Sum::Empty, Some(s), Some(e)) => Sum::Total(e.saturating_sub(s)),
            (Sum::Total(t), Some(s), Some(e)) => Sum::Total(t.saturating_add(e.saturating_sub(s))),
        };
    }

    fn micros(self) -> Option<u64> {
        match self {
            Sum::Total(ns) => Some(ns / 1_000),
            Sum::Empty | Sum::Missing => None,
        }
    }
}

/// The running sums of one entry.
#[derive(Clone, Debug)]
struct Acc {
    kind: EntryKind,
    depth: u32,
    entries: u32,
    wall_ns: u64,
    cpu: Sum,
    children_cpu: Sum,
    rss_start: Option<u64>,
    rss_end: Option<u64>,
    peak: Option<u64>,
    raised_peak: Option<bool>,
}

/// An open stage or step.
#[derive(Clone, Debug)]
struct Frame {
    path: String,
    depth: u32,
    start: Point,
    /// The part running now, with its start.
    part: Option<(String, Point)>,
}

/// Stages, nested steps and parts on one clock, summed per name. The marks may come in any
/// order: an unbalanced close or a part outside every stage is ignored, and whatever is still
/// open at the end is closed there.
#[derive(Clone, Debug, Default)]
pub struct Timeline {
    order: Vec<String>,
    accs: BTreeMap<String, Acc>,
    stack: Vec<Frame>,
}

impl Timeline {
    /// A stage starts; everything open ends.
    pub fn stage(&mut self, name: &str, at: Point) {
        self.close_all(at);
        self.push(name.to_string(), EntryKind::Stage, 0, at);
    }

    /// A step starts inside the innermost open stage or step (or as a stage of its own when
    /// nothing is open).
    pub fn open(&mut self, name: &str, at: Point) {
        let (path, depth) = match self.stack.last() {
            Some(parent) => (format!("{}/{name}", parent.path), parent.depth + 1),
            None => (name.to_string(), 0),
        };
        self.push(path, EntryKind::Step, depth, at);
    }

    /// A part of the innermost open stage or step starts; its previous part ends.
    pub fn part(&mut self, name: &str, at: Point) {
        let Some(top) = self.stack.last_mut() else {
            return;
        };
        let previous = top.part.take();
        let path = format!("{}/{name}", top.path);
        let depth = top.depth + 1;
        top.part = Some((path.clone(), at));
        if let Some((p, start)) = previous {
            self.record(&p, start, at);
        }
        self.register(&path, EntryKind::Part, depth);
    }

    /// The innermost open step ends. A stage is never closed this way.
    pub fn close(&mut self, at: Point) {
        if self.stack.len() > 1
            && let Some(frame) = self.stack.pop()
        {
            self.end(frame, at);
        }
    }

    /// Everything open ends.
    pub fn close_all(&mut self, at: Point) {
        while let Some(frame) = self.stack.pop() {
            self.end(frame, at);
        }
    }

    /// Whether a stage or step is open.
    pub fn is_open(&self) -> bool {
        !self.stack.is_empty()
    }

    /// The entries, in the order each first started.
    pub fn entries(&self) -> Vec<ProfileEntry> {
        self.order
            .iter()
            .filter_map(|name| {
                let a = self.accs.get(name)?;
                (a.entries > 0).then(|| ProfileEntry {
                    name: name.clone(),
                    kind: a.kind,
                    depth: a.depth,
                    entries: a.entries,
                    wall_us: a.wall_ns / 1_000,
                    cpu_us: a.cpu.micros(),
                    worker_cpu_us: a.children_cpu.micros(),
                    rss_start_bytes: a.rss_start,
                    rss_end_bytes: a.rss_end,
                    peak_rss_bytes: a.peak,
                    raised_peak: a.raised_peak,
                })
            })
            .collect()
    }

    fn push(&mut self, path: String, kind: EntryKind, depth: u32, at: Point) {
        self.register(&path, kind, depth);
        self.stack.push(Frame {
            path,
            depth,
            start: at,
            part: None,
        });
    }

    fn register(&mut self, path: &str, kind: EntryKind, depth: u32) {
        if !self.accs.contains_key(path) {
            self.order.push(path.to_string());
            self.accs.insert(
                path.to_string(),
                Acc {
                    kind,
                    depth,
                    entries: 0,
                    wall_ns: 0,
                    cpu: Sum::Empty,
                    children_cpu: Sum::Empty,
                    rss_start: None,
                    rss_end: None,
                    peak: None,
                    raised_peak: None,
                },
            );
        }
    }

    fn end(&mut self, frame: Frame, at: Point) {
        if let Some((p, start)) = frame.part {
            self.record(&p, start, at);
        }
        self.record(&frame.path, frame.start, at);
    }

    fn record(&mut self, path: &str, start: Point, end: Point) {
        let Some(a) = self.accs.get_mut(path) else {
            return;
        };
        if a.entries == 0 {
            a.rss_start = start.sample.rss_bytes;
        }
        a.entries = a.entries.saturating_add(1);
        a.wall_ns = a
            .wall_ns
            .saturating_add(end.wall_ns.saturating_sub(start.wall_ns));
        a.cpu.add(start.sample.cpu_ns, end.sample.cpu_ns);
        a.children_cpu
            .add(start.sample.children_cpu_ns, end.sample.children_cpu_ns);
        a.rss_end = end.sample.rss_bytes;
        if let Some(p) = end.sample.peak_rss_bytes {
            a.peak = Some(a.peak.map_or(p, |q| q.max(p)));
        }
        if let (Some(before), Some(after)) =
            (start.sample.peak_rss_bytes, end.sample.peak_rss_bytes)
        {
            a.raised_peak = Some(a.raised_peak.unwrap_or(false) || after > before);
        }
    }
}

fn nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A clock and the cost of reading it.
#[derive(Clone, Copy, Debug)]
struct Clock {
    origin: Instant,
    marks: u64,
    self_ns: u64,
}

impl Clock {
    fn new(origin: Instant) -> Clock {
        Clock {
            origin,
            marks: 0,
            self_ns: 0,
        }
    }

    /// Read the wall clock and the counters, and count what reading them cost.
    fn point(&mut self, children: bool) -> Point {
        let before = Instant::now();
        let sample = process::sample(children);
        let point = Point {
            wall_ns: nanos(before.saturating_duration_since(self.origin)),
            sample,
        };
        self.marks = self.marks.saturating_add(1);
        self.self_ns = self.self_ns.saturating_add(nanos(before.elapsed()));
        point
    }
}

/// The flow analysis's stage observer: records its marks on the scan's clock.
pub struct FlowRecorder {
    state: Mutex<FlowState>,
}

struct FlowState {
    clock: Clock,
    timeline: Timeline,
    finished: bool,
}

/// What a [`FlowRecorder`] recorded.
#[derive(Clone, Debug, Default)]
struct FlowRecord {
    stages: Vec<ProfileEntry>,
    finished: bool,
    marks: u64,
    self_ns: u64,
}

impl FlowRecorder {
    fn new(origin: Instant) -> FlowRecorder {
        FlowRecorder {
            state: Mutex::new(FlowState {
                clock: Clock::new(origin),
                timeline: Timeline::default(),
                finished: false,
            }),
        }
    }

    /// The recorded sub-stages, whatever is still open (an analysis that failed part way)
    /// closed now; with the readings taken and their cost.
    fn take(&self) -> FlowRecord {
        let mut s = lock(&self.state);
        if s.timeline.is_open() {
            let at = s.clock.point(false);
            s.timeline.close_all(at);
        }
        FlowRecord {
            stages: s.timeline.entries(),
            finished: s.finished,
            marks: s.clock.marks,
            self_ns: s.clock.self_ns,
        }
    }
}

impl StageObserver for FlowRecorder {
    fn mark(&self, mark: Mark) {
        let mut s = lock(&self.state);
        let at = s.clock.point(false);
        match mark {
            Mark::Stage(stage) => s.timeline.stage(stage.name(), at),
            Mark::Open(name) => s.timeline.open(name, at),
            Mark::Part(name) => s.timeline.part(name, at),
            Mark::Close => s.timeline.close(at),
            Mark::Finished => {
                s.timeline.close_all(at);
                s.finished = true;
            }
        }
    }
}

/// A [`FlowRecorder`] installed on the scan's thread for the flow stage. The flow analysis's
/// own thread takes the observer over from it (see [`crate::inventory::analyse`]).
pub struct FlowWatch {
    recorder: Arc<FlowRecorder>,
    installed: Installed,
}

/// The peaks of the analysis workers of one pool, read as each worker retires.
#[derive(Debug, Default)]
pub struct WorkerPeaks {
    sum: AtomicU64,
    max: AtomicU64,
    measured: AtomicU32,
}

impl WorkerPeaks {
    /// Read the peak resident memory of a running worker, where the platform reports it.
    pub fn record(&self, pid: u32) {
        let Some(bytes) = process::peak_rss_of(pid) else {
            return;
        };
        let _ = self
            .sum
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |s| {
                Some(s.saturating_add(bytes))
            });
        self.max.fetch_max(bytes, Ordering::SeqCst);
        let _ = self
            .measured
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                Some(n.saturating_add(1))
            });
    }

    /// Add what was read to a pool's measurements.
    pub fn add_to(&self, stats: &mut PoolStats) {
        stats.worker_peak_rss_sum = stats
            .worker_peak_rss_sum
            .saturating_add(self.sum.load(Ordering::SeqCst));
        stats.worker_peak_rss_max = stats
            .worker_peak_rss_max
            .max(self.max.load(Ordering::SeqCst));
        stats.workers_measured = stats
            .workers_measured
            .saturating_add(self.measured.load(Ordering::SeqCst));
    }
}

/// What the profile needs from the finished scan.
pub struct ProfileInput<'a> {
    pub scan_id: &'a str,
    pub pipeline_key: &'a str,
    /// Analysis worker processes the scan ran.
    pub workers: usize,
    pub pool: &'a PoolStats,
    /// The work counters of the flow analysis; `None` when it failed.
    pub flow: Option<FlowCounters>,
    /// The work bounds the flow analysis hit.
    pub flow_capped: Vec<CappedStage>,
    pub work: ProfileWork,
}

/// The profile of one scan while it runs.
pub struct ScanProfiler {
    clock: Clock,
    timeline: Timeline,
    start: Point,
    flow: FlowRecord,
}

impl ScanProfiler {
    /// Start profiling a scan: its clock starts now, in the `setup` stage.
    pub fn start() -> ScanProfiler {
        let mut clock = Clock::new(Instant::now());
        let start = clock.point(true);
        let mut timeline = Timeline::default();
        timeline.stage(ScanStage::Setup.name(), start);
        ScanProfiler {
            clock,
            timeline,
            start,
            flow: FlowRecord::default(),
        }
    }

    /// A stage of the scan starts; the one before it ends.
    pub fn enter(&mut self, stage: ScanStage) {
        let at = self.clock.point(true);
        self.timeline.stage(stage.name(), at);
    }

    /// Record the flow analysis's sub-stages until [`ScanProfiler::flow_done`]: a
    /// [`FlowRecorder`] is installed as this thread's stage observer.
    pub fn watch_flow(&self) -> FlowWatch {
        let recorder = Arc::new(FlowRecorder::new(self.clock.origin));
        let observer: Arc<dyn StageObserver> = recorder.clone();
        FlowWatch {
            recorder,
            installed: stages::install(Some(observer)),
        }
    }

    /// Keep what the flow recorder saw, and uninstall it.
    pub fn flow_done(&mut self, watch: FlowWatch) {
        let FlowWatch {
            recorder,
            installed,
        } = watch;
        drop(installed);
        self.flow = recorder.take();
    }

    /// The finished profile. The last stage ends now.
    pub fn finish(mut self, input: &ProfileInput<'_>) -> ScanProfile {
        let end = self.clock.point(true);
        self.timeline.close_all(end);
        let mut cpu = Sum::Empty;
        cpu.add(self.start.sample.cpu_ns, end.sample.cpu_ns);
        let mut children = Sum::Empty;
        children.add(
            self.start.sample.children_cpu_ns,
            end.sample.children_cpu_ns,
        );
        let worker_memory = process::sources().worker_memory.is_ok();
        let pool = input.pool;
        let flow = std::mem::take(&mut self.flow);
        ScanProfile {
            version: PROFILE_VERSION,
            scan_id: input.scan_id.to_string(),
            engine_version: hunterkai_core::ENGINE_VERSION.to_string(),
            pipeline_key: input.pipeline_key.to_string(),
            platform: Platform {
                os: std::env::consts::OS.to_string(),
                arch: std::env::consts::ARCH.to_string(),
            },
            workers: u32::try_from(input.workers).unwrap_or(u32::MAX),
            measures: Measures::current(),
            totals: ProfileTotals {
                wall_us: end.wall_ns / 1_000,
                cpu_us: cpu.micros(),
                worker_cpu_us: children.micros(),
                peak_rss_bytes: end.sample.peak_rss_bytes,
                worker_peak_rss_bytes_sum: (worker_memory && pool.workers_measured > 0)
                    .then_some(pool.worker_peak_rss_sum),
                worker_peak_rss_bytes_max: (worker_memory && pool.workers_measured > 0)
                    .then_some(pool.worker_peak_rss_max),
                workers_started: pool.started,
                workers_measured: pool.workers_measured,
            },
            work: input.work.clone(),
            stages: self.timeline.entries(),
            flow: FlowProfile {
                finished: flow.finished,
                stages: flow.stages,
                counters: input.flow.clone(),
                capped: input.flow_capped.clone(),
            },
            profiler: ProfilerCost {
                marks: self.clock.marks,
                self_us: self.clock.self_ns / 1_000,
                flow_marks: flow.marks,
                flow_self_us: flow.self_ns / 1_000,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(ms: u64, cpu_ms: Option<u64>, rss: Option<u64>, peak: Option<u64>) -> Point {
        Point {
            wall_ns: ms * 1_000_000,
            sample: Sample {
                cpu_ns: cpu_ms.map(|c| c * 1_000_000),
                children_cpu_ns: None,
                rss_bytes: rss,
                peak_rss_bytes: peak,
            },
        }
    }

    fn by_name(entries: &[ProfileEntry]) -> BTreeMap<&str, &ProfileEntry> {
        entries.iter().map(|e| (e.name.as_str(), e)).collect()
    }

    #[test]
    fn stages_end_where_the_next_starts_and_repeat_into_one_entry() {
        let mut t = Timeline::default();
        t.stage("binding", at(0, Some(0), Some(10), Some(10)));
        t.stage("binding-rules", at(5, Some(4), Some(30), Some(30)));
        t.stage("binding", at(7, Some(6), Some(20), Some(30)));
        t.stage("call-resolution", at(10, Some(9), Some(25), Some(35)));
        t.close_all(at(11, Some(10), Some(25), Some(35)));
        let e = t.entries();
        assert_eq!(
            e.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(),
            ["binding", "binding-rules", "call-resolution"]
        );
        let m = by_name(&e);
        let b = m["binding"];
        assert_eq!((b.entries, b.wall_us, b.cpu_us), (2, 8_000, Some(7_000)));
        assert_eq!(b.rss_start_bytes, Some(10));
        assert_eq!(b.rss_end_bytes, Some(25));
        assert_eq!(b.peak_rss_bytes, Some(35));
        assert_eq!(b.raised_peak, Some(true));
        let r = m["binding-rules"];
        assert_eq!((r.entries, r.wall_us), (1, 2_000));
        // The peak did not grow while the rules ran.
        assert_eq!(r.raised_peak, Some(false));
        assert_eq!(r.peak_rss_bytes, Some(30));
    }

    #[test]
    fn steps_and_parts_nest_under_their_stage() {
        let mut t = Timeline::default();
        t.stage("witness-search", at(0, None, None, None));
        t.open("witnesses", at(1, None, None, None));
        t.part("index", at(1, None, None, None));
        t.part("searches", at(2, None, None, None));
        t.open("deeper", at(3, None, None, None));
        t.close(at(4, None, None, None));
        t.part("chops", at(6, None, None, None));
        t.close(at(9, None, None, None));
        t.stage("stored-values", at(10, None, None, None));
        t.open("witnesses", at(11, None, None, None));
        t.part("searches", at(11, None, None, None));
        t.close(at(12, None, None, None));
        t.open("witnesses", at(13, None, None, None));
        t.part("searches", at(13, None, None, None));
        t.close(at(15, None, None, None));
        t.close_all(at(16, None, None, None));
        let e = t.entries();
        let names: Vec<(&str, u32, EntryKind)> = e
            .iter()
            .map(|x| (x.name.as_str(), x.depth, x.kind))
            .collect();
        assert_eq!(
            names,
            vec![
                ("witness-search", 0, EntryKind::Stage),
                ("witness-search/witnesses", 1, EntryKind::Step),
                ("witness-search/witnesses/index", 2, EntryKind::Part),
                ("witness-search/witnesses/searches", 2, EntryKind::Part),
                ("witness-search/witnesses/deeper", 2, EntryKind::Step),
                ("witness-search/witnesses/chops", 2, EntryKind::Part),
                ("stored-values", 0, EntryKind::Stage),
                ("stored-values/witnesses", 1, EntryKind::Step),
                ("stored-values/witnesses/searches", 2, EntryKind::Part),
            ]
        );
        let m = by_name(&e);
        assert_eq!(m["witness-search"].wall_us, 10_000);
        assert_eq!(m["witness-search/witnesses"].wall_us, 8_000);
        assert_eq!(m["witness-search/witnesses/index"].wall_us, 1_000);
        // A part keeps running across a nested step.
        assert_eq!(m["witness-search/witnesses/searches"].wall_us, 4_000);
        assert_eq!(m["witness-search/witnesses/deeper"].wall_us, 1_000);
        assert_eq!(m["witness-search/witnesses/chops"].wall_us, 3_000);
        assert_eq!(m["stored-values/witnesses"].entries, 2);
        assert_eq!(m["stored-values/witnesses/searches"].wall_us, 3_000);
        // No reading of CPU or memory: the entries say nothing about them.
        assert_eq!(m["stored-values"].cpu_us, None);
        assert_eq!(m["stored-values"].raised_peak, None);
    }

    #[test]
    fn unbalanced_marks_are_absorbed() {
        let mut t = Timeline::default();
        // A part and a close with nothing open, a close that would end the stage itself.
        t.part("lost", at(0, None, None, None));
        t.close(at(0, None, None, None));
        t.open("orphan", at(1, None, None, None));
        t.close(at(2, None, None, None));
        t.stage("sources", at(3, None, None, None));
        t.close(at(4, None, None, None));
        t.open("left-open", at(5, None, None, None));
        t.close_all(at(8, None, None, None));
        let e = t.entries();
        let m = by_name(&e);
        assert!(!m.contains_key("lost"));
        assert_eq!(m["orphan"].depth, 0);
        assert_eq!(m["sources"].wall_us, 5_000);
        assert_eq!(m["sources/left-open"].wall_us, 3_000);
        assert!(!t.is_open());
    }

    #[test]
    fn a_missing_reading_leaves_the_sum_missing() {
        let mut t = Timeline::default();
        t.stage("a", at(0, Some(1), None, None));
        t.stage("a", at(1, Some(2), None, None));
        t.stage("b", at(2, None, None, None));
        t.stage("a", at(3, Some(3), None, None));
        t.close_all(at(4, Some(4), None, None));
        let e = t.entries();
        let m = by_name(&e);
        // `a` ran three times; one stretch had no CPU reading at its end.
        assert_eq!(m["a"].entries, 3);
        assert_eq!(m["a"].cpu_us, None);
        assert_eq!(m["b"].cpu_us, None);
    }

    #[test]
    fn backwards_readings_never_underflow() {
        let mut t = Timeline::default();
        t.stage("a", at(5, Some(9), Some(4), Some(9)));
        t.close_all(at(1, Some(2), Some(1), Some(3)));
        let e = t.entries();
        assert_eq!(e[0].wall_us, 0);
        assert_eq!(e[0].cpu_us, Some(0));
        assert_eq!(e[0].raised_peak, Some(false));
    }

    #[test]
    fn the_flow_recorder_takes_marks_in_any_state() {
        let rec = FlowRecorder::new(Instant::now());
        rec.mark(Mark::Close);
        rec.mark(Mark::Part("x"));
        rec.mark(Mark::Stage(hunterkai_flow::stages::FlowStage::Program));
        rec.mark(Mark::Open("witnesses"));
        // The analysis failed here: what is open is closed when the profile is taken.
        let taken = rec.take();
        assert!(!taken.finished);
        assert_eq!(taken.marks, 5);
        let names: Vec<&str> = taken.stages.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["program", "program/witnesses"]);
        rec.mark(Mark::Finished);
        assert!(rec.take().finished);
    }

    #[test]
    fn scan_stage_names_are_unique_kebab_case_and_in_run_order() {
        let mut seen = std::collections::BTreeSet::new();
        for (i, s) in ScanStage::ALL.iter().enumerate() {
            let n = s.name();
            assert!(!n.is_empty() && n.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'));
            assert!(seen.insert(n), "{n} twice");
            if let Some(next) = ScanStage::ALL.get(i + 1) {
                assert!(s < next, "{n} out of order");
            }
        }
    }

    #[test]
    fn worker_peaks_add_up_and_saturate() {
        let peaks = WorkerPeaks::default();
        peaks.record(std::process::id());
        peaks.record(std::process::id());
        let mut stats = PoolStats {
            worker_peak_rss_sum: u64::MAX - 1,
            ..PoolStats::default()
        };
        peaks.add_to(&mut stats);
        if process::sources().worker_memory.is_ok() {
            assert_eq!(stats.workers_measured, 2);
            assert_eq!(stats.worker_peak_rss_sum, u64::MAX);
            assert!(stats.worker_peak_rss_max > 0);
        } else {
            assert_eq!(stats.workers_measured, 0);
            assert_eq!(stats.worker_peak_rss_sum, u64::MAX - 1);
        }
    }

    #[test]
    fn a_profile_round_trips_through_json() {
        let mut p = ScanProfiler::start();
        p.enter(ScanStage::Universe);
        let watch = p.watch_flow();
        hunterkai_flow::stages::current()
            .expect("installed")
            .mark(Mark::Stage(hunterkai_flow::stages::FlowStage::Program));
        hunterkai_flow::stages::current()
            .expect("installed")
            .mark(Mark::Finished);
        p.flow_done(watch);
        assert!(hunterkai_flow::stages::current().is_none());
        let pool = PoolStats::default();
        let profile = p.finish(&ProfileInput {
            scan_id: "s1",
            pipeline_key: "specs1-x",
            workers: 2,
            pool: &pool,
            flow: None,
            flow_capped: Vec::new(),
            work: ProfileWork::default(),
        });
        assert_eq!(profile.version, PROFILE_VERSION);
        assert!(profile.flow.finished);
        assert_eq!(profile.flow.stages.len(), 1);
        assert_eq!(profile.stages.len(), 2);
        assert_eq!(profile.profiler.flow_marks, 2);
        assert_eq!(profile.totals.worker_peak_rss_bytes_sum, None);
        let json = serde_json::to_string(&profile).expect("serializes");
        let back: ScanProfile = serde_json::from_str(&json).expect("parses");
        assert_eq!(back, profile);
    }
}
