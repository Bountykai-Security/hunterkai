//! Supervised worker processes: parsing, lowering and misuse rules run outside the engine's own
//! process, so a file that aborts a grammar's C code costs one worker, never the scan.
//!
//! [`analyse_files`] runs a pool of worker processes (this binary, re-executed as
//! `hunterkai-engine worker`), as many as the source needs. Each pool slot takes a batch of files
//! from a shared queue (largest files first), sends it to its worker and receives one report per
//! file, in order, each within [`PoolConfig::file_limit`]. A new worker first loads its rules and
//! reports ready, within [`PoolConfig::startup_limit`], so a slow start (a busy machine, say) is
//! never charged to a file. A worker that is not ready in time counts as one that could not be
//! started.
//!
//! When a worker crashes, stops answering or breaks the protocol:
//!
//! 1. the reports it sent are kept, and the worker is stopped (killed when it hangs);
//! 2. the files of the batch it had not answered are **bisected one at a time**: each runs alone
//!    in a fresh, one-shot worker. A file that crashes alone is the culprit: it gets a `crashed`
//!    row, or a `capped` row when its worker stopped at the memory cap; a file that hangs alone
//!    gets a `capped` row. The files after the culprit go back to the queue, since a worker
//!    analyses files in order and never started them;
//! 3. the slot starts a replacement worker for its next batch.
//!
//! **Restarts scale with the work done** ([`RestartBudget`]): a scan may restart crashed workers
//! a floor number of times plus once for every few files analysed without a crash, so a large
//! repository with a scattering of hostile files keeps isolating and naming each culprit. Only
//! systematic failure stops the pool: workers that crash on more files than they analyse (once
//! the floor is spent), or a worker that cannot be started at all. The slot that meets it stops,
//! the other slots finish what they can, and the files still queued get `capped` rows that say
//! why. Every file therefore ends with exactly one report, whatever happens to the workers.
//!
//! **The pool grows when files turn out to be trouble.** [`PoolConfig::workers`] follows the
//! amount of source, which says nothing about files that end their worker or hold it for long.
//! So at the first worker that crashes, hangs or does not start, or once slow files took [`SLOW_BEFORE_GROWTH`]
//! for each worker, the pool starts its other slots, up to [`PoolConfig::most_workers`]. Each has
//! a first worker that is no restart, and files that analyse well earn restarts beside those that
//! do not: a few files at the head of the queue cannot use up what the rest needs, and a file
//! that hangs does not hold up all others.
//!
//! **Many slow files.** The queries of the code rules stop after a limit on each file, but many
//! files that each reach it could still hold a scan for hours. So the pool adds up the time of
//! the files that take [`SLOW_FILE`] or longer: past [`PoolConfig::slow_files_budget`] for each
//! worker the pool may grow to, the queries get only [`SLOW_FILE`] on each file of the batches still to be sent. A file
//! they are cut on has a `capped` row that says after how long.
//!
//! **Memory.** Every worker runs under a per-process memory cap that the operating system
//! enforces ([`PoolConfig::memory_cap`]): a job object's process memory limit on Windows, the
//! data-segment resource limit (`RLIMIT_DATA`) on Linux. A worker that reaches it fails an
//! allocation and stops; its standard error says so, and the file it was analysing gets a
//! `capped` row naming the cap. Where the cap cannot be applied (another platform, or the
//! operating system refused it), [`PoolStats::memory_cap_unenforced`] says why, and the coverage
//! ledger says the cap is not enforced: never silently.

use std::collections::{BTreeMap, VecDeque};
use std::io::{self, BufReader, BufWriter, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::thread::{JoinHandle, Scope};
use std::time::{Duration, Instant};

use hunterkai_core::ledger::FileStatus;

use crate::files::FileReport;
use crate::profile::WorkerPeaks;
use crate::wire::{self, Batch, FileJob, JobSettings, WorkerReady};

/// How many worker restarts a scan allows: [`RestartBudget::floor`], plus one for every
/// [`RestartBudget::files_per_restart`] files the workers analysed without a crash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestartBudget {
    /// Restarts allowed before any file is analysed.
    pub floor: u32,
    /// Files analysed without a crash that earn one more restart (at least 1).
    pub files_per_restart: u32,
}

impl RestartBudget {
    /// The restarts allowed once `analysed` files were analysed without a crash.
    pub fn allowed(&self, analysed: u64) -> u64 {
        u64::from(self.floor).saturating_add(analysed / u64::from(self.files_per_restart.max(1)))
    }
}

/// A file that takes this long is slow: its time counts towards
/// [`PoolConfig::slow_files_budget`], and once that is spent, the queries of the code rules get
/// this long on a file.
pub const SLOW_FILE: Duration = Duration::from_secs(1);

/// How long slow files ([`SLOW_FILE`]) may take each worker, on average, before the pool grows
/// from [`PoolConfig::workers`] to [`PoolConfig::most_workers`].
pub const SLOW_BEFORE_GROWTH: Duration = Duration::from_secs(10);

/// How the pool runs.
#[derive(Clone, Debug)]
pub struct PoolConfig {
    /// The engine binary to run as `<program> worker`.
    pub program: PathBuf,
    /// Worker processes the pool starts with (at least one).
    pub workers: usize,
    /// Worker processes the pool may grow to when files crash, hang or are slow. A smaller number
    /// than [`PoolConfig::workers`] counts as that one.
    pub most_workers: usize,
    /// Most files in one batch.
    pub max_batch_files: usize,
    /// Batches stop growing once their files hold this many bytes.
    pub max_batch_bytes: u64,
    /// Backstop: a worker that sends nothing for this long while working on a file is stopped.
    pub file_limit: Duration,
    /// How long a new worker may take to load its rules and report ready.
    pub startup_limit: Duration,
    /// How long slow files ([`SLOW_FILE`]) may take each worker the pool may grow to, on average,
    /// before the queries of the code rules get less time on each further file.
    pub slow_files_budget: Duration,
    /// How many times the scan may restart a worker that crashed or hung.
    pub restarts: RestartBudget,
    /// Memory each worker process may use, in bytes, enforced by the operating system where it
    /// can be.
    pub memory_cap: u64,
    pub settings: JobSettings,
}

/// What happened to the workers of one run of the pool (measurements of this run).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PoolStats {
    /// The most workers the pool could use at a time: its slots, those it grew by included.
    pub slots: usize,
    /// Worker processes started, one-shot workers of bisections included.
    pub started: u32,
    /// Workers restarted after a crash or a hang.
    pub restarts: u32,
    /// Workers that crashed or broke the protocol.
    pub crashes: u32,
    /// Workers stopped because they stopped answering.
    pub hangs: u32,
    /// Workers that stopped because they reached the memory cap.
    pub memory_stops: u32,
    /// Files run alone to find a culprit.
    pub isolated: u32,
    /// The pool stopped before every file was analysed (workers crashed on most files, or no
    /// worker could be started); the files left have `capped` rows that say why.
    pub stopped: bool,
    /// Why the memory cap was not enforced on every worker, when it was not.
    pub memory_cap_unenforced: Option<String>,
    /// The sum of the peak resident memory of every worker whose peak was read, in bytes, where
    /// the platform reports it ([`crate::profile`]): an upper bound of what the workers held at
    /// once.
    pub worker_peak_rss_sum: u64,
    /// The highest peak resident memory of one worker, in bytes.
    pub worker_peak_rss_max: u64,
    /// Workers whose peak resident memory was read.
    pub workers_measured: u32,
}

impl PoolStats {
    /// Add the measurements of another run of the pool in the same scan.
    pub fn absorb(&mut self, other: &PoolStats) {
        self.slots = self.slots.max(other.slots);
        self.started = self.started.saturating_add(other.started);
        self.restarts = self.restarts.saturating_add(other.restarts);
        self.crashes = self.crashes.saturating_add(other.crashes);
        self.hangs = self.hangs.saturating_add(other.hangs);
        self.memory_stops = self.memory_stops.saturating_add(other.memory_stops);
        self.isolated = self.isolated.saturating_add(other.isolated);
        self.stopped |= other.stopped;
        if self.memory_cap_unenforced.is_none() {
            self.memory_cap_unenforced = other.memory_cap_unenforced.clone();
        }
        self.worker_peak_rss_sum = self
            .worker_peak_rss_sum
            .saturating_add(other.worker_peak_rss_sum);
        self.worker_peak_rss_max = self.worker_peak_rss_max.max(other.worker_peak_rss_max);
        self.workers_measured = self.workers_measured.saturating_add(other.workers_measured);
    }
}

/// Process-wide list of running workers, so they can be ended when the engine has to exit at
/// once (its client went away in the middle of a scan).
mod registry {
    use super::*;

    type Children = BTreeMap<u64, Arc<Mutex<Child>>>;

    fn children() -> &'static Mutex<Children> {
        static CHILDREN: OnceLock<Mutex<Children>> = OnceLock::new();
        CHILDREN.get_or_init(|| Mutex::new(BTreeMap::new()))
    }

    pub(super) fn add(child: Arc<Mutex<Child>>) -> u64 {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let key = NEXT.fetch_add(1, Ordering::SeqCst);
        lock(children()).insert(key, child);
        key
    }

    pub(super) fn remove(key: u64) {
        lock(children()).remove(&key);
    }

    pub(super) fn kill_all() {
        let all: Vec<Arc<Mutex<Child>>> = lock(children()).values().cloned().collect();
        for child in all {
            let mut c = lock(&child);
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

/// End every running worker process (for an engine that must exit now).
pub fn kill_all_workers() {
    registry::kill_all();
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The operating system's per-process memory cap, applied to each worker right after it starts
/// (before it reports ready, so before it reads any file).
mod memory_cap {
    use std::process::Child;

    /// Why this platform has no cap the engine can apply, or `None` when it has one.
    pub(super) fn unsupported() -> Option<&'static str> {
        if cfg!(any(windows, target_os = "linux", target_os = "android")) {
            None
        } else {
            Some("this operating system offers no per-process memory cap the engine can apply")
        }
    }

    /// The cap of one pool's workers.
    pub(super) struct MemoryCap {
        /// The job object every worker joins: its process memory limit is the cap, and closing
        /// it (the engine ends, however it ends) ends every worker still in it.
        #[cfg(windows)]
        job: Result<win_custody::Job, String>,
        /// The data-segment limit each worker gets, in bytes.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        bytes: u64,
    }

    impl MemoryCap {
        /// The cap of `bytes` per worker process.
        #[cfg(windows)]
        pub(super) fn new(bytes: u64) -> MemoryCap {
            let limits = win_custody::JobLimits::new()
                .kill_on_close(true)
                .process_memory(usize::try_from(bytes).unwrap_or(usize::MAX));
            MemoryCap {
                job: win_custody::Job::create(&limits)
                    .map_err(|e| format!("the job object could not be created ({e})")),
            }
        }

        /// The cap of `bytes` per worker process.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        pub(super) fn new(bytes: u64) -> MemoryCap {
            MemoryCap { bytes }
        }

        /// No cap on this platform.
        #[cfg(not(any(windows, target_os = "linux", target_os = "android")))]
        pub(super) fn new(_bytes: u64) -> MemoryCap {
            MemoryCap {}
        }

        /// Put a new worker in the job object, or say why it could not be.
        #[cfg(windows)]
        pub(super) fn apply(&self, child: &Child) -> Result<(), String> {
            match &self.job {
                Ok(job) => job
                    .assign(child)
                    .map_err(|e| format!("the worker could not join the job object ({e})")),
                Err(e) => Err(e.clone()),
            }
        }

        /// Set a new worker's data-segment limit (`RLIMIT_DATA`), or say why it could not be. The
        /// soft limit becomes the cap, or the hard limit when that is lower; the hard limit is
        /// left as it was.
        ///
        /// A worker that reaches the cap ends with a signal, so the soft limit of its core file
        /// becomes 0 first: where core files are switched on, each would hold as much as the cap,
        /// the scanned source among it. The cap stands without it, so a failure there is no
        /// failure of the cap.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        pub(super) fn apply(&self, child: &Child) -> Result<(), String> {
            use rlimit::Resource;
            let pid = i32::try_from(child.id())
                .map_err(|_| "the worker's process id is out of range".to_string())?;
            let mut core = (0u64, 0u64);
            if rlimit::prlimit(pid, Resource::CORE, None, Some((&mut core.0, &mut core.1))).is_ok()
            {
                let _ = rlimit::prlimit(pid, Resource::CORE, Some((0, core.1)), None);
            }
            let mut current = (0u64, 0u64);
            rlimit::prlimit(
                pid,
                Resource::DATA,
                None,
                Some((&mut current.0, &mut current.1)),
            )
            .map_err(|e| format!("the worker's data limit could not be read ({e})"))?;
            let hard = current.1;
            rlimit::prlimit(
                pid,
                Resource::DATA,
                Some((self.bytes.min(hard), hard)),
                None,
            )
            .map_err(|e| format!("the worker's data limit could not be set ({e})"))
        }

        /// No cap on this platform: say so.
        #[cfg(not(any(windows, target_os = "linux", target_os = "android")))]
        pub(super) fn apply(&self, _child: &Child) -> Result<(), String> {
            Err(unsupported()
                .unwrap_or("no memory cap on this platform")
                .to_string())
        }
    }
}

/// Text a worker's standard error carries when an allocation failed: the Rust runtime's message
/// and the two of the grammars' allocator. The worker silences panic messages, so nothing a
/// repository controls reaches its standard error.
const OUT_OF_MEMORY_MARKERS: [&[u8]; 3] = [
    b"memory allocation of ",
    b"failed to allocate ",
    b"failed to reallocate ",
];

/// Read a worker's standard error to its end, keeping nothing but whether it reported a failed
/// allocation (memory stays bounded whatever the worker writes).
fn watch_stderr(mut stderr: impl Read, out_of_memory: &AtomicBool) {
    let longest = OUT_OF_MEMORY_MARKERS
        .iter()
        .map(|m| m.len())
        .max()
        .unwrap_or(0);
    let mut window: Vec<u8> = Vec::with_capacity(8 * 1024 + longest);
    let mut chunk = [0u8; 8 * 1024];
    loop {
        match stderr.read(&mut chunk) {
            Ok(0) => return,
            Ok(n) => {
                window.extend_from_slice(chunk.get(..n).unwrap_or_default());
                if OUT_OF_MEMORY_MARKERS
                    .iter()
                    .any(|m| window.windows(m.len()).any(|w| w == *m))
                {
                    out_of_memory.store(true, Ordering::SeqCst);
                }
                // Keep only enough of the end to find a marker split across two reads.
                let keep = window.len().saturating_sub(longest);
                window.drain(..keep);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

/// A message from a worker's reader thread.
enum Event {
    /// The worker's first frame, with its engine version.
    Ready(String),
    Report(Box<FileReport>),
    Ended,
}

/// What waiting for the next report gave.
enum Next {
    Report(Box<FileReport>),
    Ended,
    Silent,
}

/// How a worker ended.
struct Ending {
    /// Its exit status, described.
    how: String,
    /// It reported a failed allocation.
    out_of_memory: bool,
}

/// One running worker process.
struct WorkerProcess {
    child: Arc<Mutex<Child>>,
    key: u64,
    stdin: Option<BufWriter<ChildStdin>>,
    events: mpsc::Receiver<Event>,
    out_of_memory: Arc<AtomicBool>,
    stderr_reader: Option<JoinHandle<()>>,
    /// Where the worker's peak memory goes when it retires (set by the pool that runs it).
    peaks: Option<Arc<WorkerPeaks>>,
}

impl WorkerProcess {
    /// Start a worker, put it under the memory cap and wait until it reports ready. A worker
    /// that cannot be put under the cap still runs; `capped` is set to why.
    fn spawn(
        program: &Path,
        startup_limit: Duration,
        cap: &memory_cap::MemoryCap,
        uncapped: &mut Option<String>,
    ) -> io::Result<WorkerProcess> {
        let mut child = Command::new(program)
            .arg("worker")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Err(why) = cap.apply(&child) {
            *uncapped = Some(why);
        }
        let (Some(stdin), Some(stdout), Some(stderr)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::other("the worker's pipes are missing"));
        };
        let out_of_memory = Arc::new(AtomicBool::new(false));
        let flag = out_of_memory.clone();
        let stderr_reader = std::thread::Builder::new()
            .name("worker-stderr".into())
            .spawn(move || watch_stderr(stderr, &flag));
        let stderr_reader = match stderr_reader {
            Ok(h) => h,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        };
        let (tx, events) = mpsc::channel();
        let reader = std::thread::Builder::new()
            .name("worker-reader".into())
            .spawn(move || {
                let mut r = BufReader::new(stdout);
                match wire::read_frame::<_, WorkerReady>(&mut r) {
                    Ok(Some(ready)) => {
                        if tx.send(Event::Ready(ready.version)).is_err() {
                            return;
                        }
                    }
                    Ok(None) | Err(_) => {
                        let _ = tx.send(Event::Ended);
                        return;
                    }
                }
                loop {
                    match wire::read_report(&mut r) {
                        Ok(Some(report)) => {
                            if tx.send(Event::Report(Box::new(report))).is_err() {
                                break;
                            }
                        }
                        Ok(None) | Err(_) => {
                            let _ = tx.send(Event::Ended);
                            break;
                        }
                    }
                }
            });
        if let Err(e) = reader {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stderr_reader.join();
            return Err(e);
        }
        let child = Arc::new(Mutex::new(child));
        let key = registry::add(child.clone());
        WorkerProcess {
            child,
            key,
            stdin: Some(BufWriter::new(stdin)),
            events,
            out_of_memory,
            stderr_reader: Some(stderr_reader),
            peaks: None,
        }
        .ready(startup_limit)
    }

    /// Wait for the worker's ready frame. A worker that ends, stays silent past the limit, answers
    /// out of turn or runs another engine version is stopped, and its start counts as failed.
    fn ready(self, limit: Duration) -> io::Result<WorkerProcess> {
        let expected = WorkerReady::current().version;
        let failure = match self.events.recv_timeout(limit) {
            Ok(Event::Ready(version)) if version == expected => return Ok(self),
            Ok(Event::Ready(version)) => {
                self.stop(true);
                format!("the worker runs engine version {version}, not {expected}")
            }
            Ok(Event::Report(_)) => {
                self.stop(true);
                "the worker answered before it reported ready".to_string()
            }
            Ok(Event::Ended) | Err(RecvTimeoutError::Disconnected) => {
                let ending = self.stop(false);
                format!("the worker ended before it reported ready ({})", ending.how)
            }
            Err(RecvTimeoutError::Timeout) => {
                self.stop(true);
                format!(
                    "the worker did not report ready within {} s",
                    limit.as_secs().max(1)
                )
            }
        };
        Err(io::Error::other(failure))
    }

    fn send(&mut self, batch: &Batch) -> io::Result<()> {
        match self.stdin.as_mut() {
            Some(w) => wire::write_frame(w, batch),
            None => Err(io::Error::other("the worker's input is closed")),
        }
    }

    fn next(&self, limit: Duration) -> Next {
        match self.events.recv_timeout(limit) {
            Ok(Event::Report(r)) => Next::Report(r),
            // A second ready frame breaks the protocol, like a stream that ends.
            Ok(Event::Ready(_) | Event::Ended) | Err(RecvTimeoutError::Disconnected) => Next::Ended,
            Err(RecvTimeoutError::Timeout) => Next::Silent,
        }
    }

    /// Read the worker's peak resident memory for the profile, once, while it still runs (before
    /// its input is closed). A worker that has already ended has no peak to read.
    fn read_peak(&mut self) {
        let Some(peaks) = self.peaks.take() else {
            return;
        };
        let mut child = lock(&self.child);
        if matches!(child.try_wait(), Ok(None)) {
            peaks.record(child.id());
        }
    }

    /// Stop the worker and describe how it ended. A worker that ended on its own is given a
    /// moment to exit, so its own exit status is reported; one that hangs is killed.
    fn stop(mut self, kill_now: bool) -> Ending {
        self.read_peak();
        drop(self.stdin.take());
        let status = {
            let mut child = lock(&self.child);
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut status = None;
            if !kill_now {
                while Instant::now() < deadline {
                    match child.try_wait() {
                        Ok(Some(s)) => {
                            status = Some(Ok(s));
                            break;
                        }
                        Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                        Err(e) => {
                            status = Some(Err(e));
                            break;
                        }
                    }
                }
            }
            match status {
                Some(s) => s,
                None => {
                    let _ = child.kill();
                    child.wait()
                }
            }
        };
        registry::remove(self.key);
        // The process is gone, so its standard error has ended and the reader finishes.
        if let Some(reader) = self.stderr_reader.take() {
            let _ = reader.join();
        }
        Ending {
            how: describe(status),
            out_of_memory: self.out_of_memory.load(Ordering::SeqCst),
        }
    }
}

impl Drop for WorkerProcess {
    fn drop(&mut self) {
        self.read_peak();
        // Closing the input ends a healthy worker; give it a moment, then make sure it is gone.
        drop(self.stdin.take());
        let mut child = lock(&self.child);
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            match child.try_wait() {
                Ok(Some(_)) | Err(_) => break,
                Ok(None) => std::thread::sleep(Duration::from_millis(5)),
            }
        }
        if matches!(child.try_wait(), Ok(None)) {
            let _ = child.kill();
            let _ = child.wait();
        }
        drop(child);
        registry::remove(self.key);
        if let Some(reader) = self.stderr_reader.take() {
            let _ = reader.join();
        }
    }
}

/// A short, deterministic description of how a worker process ended.
fn describe(status: io::Result<ExitStatus>) -> String {
    let Ok(status) = status else {
        return "no exit status".into();
    };
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return format!("signal {signal}");
        }
    }
    match status.code() {
        Some(c) if (0..256).contains(&c) => format!("exit status {c}"),
        // Windows reports exceptions as NTSTATUS values; print them the way they are documented.
        Some(c) => format!("exit status 0x{:08X}", c as u32),
        None => "no exit status".into(),
    }
}

/// How a batch ended early.
enum Failure {
    Crash,
    Hang,
}

/// What running one file alone gave.
enum Alone {
    Report(Box<FileReport>),
    Crashed(Ending),
    Hung,
    NoWorker(String),
}

struct Pool<'a> {
    jobs: &'a [FileJob],
    cfg: &'a PoolConfig,
    queue: Mutex<VecDeque<usize>>,
    results: Mutex<Vec<Option<FileReport>>>,
    restarts_used: AtomicU64,
    /// Files the workers analysed without crashing; each few earn a restart.
    analysed: AtomicU64,
    /// Milliseconds the workers spent on slow files.
    slow_ms: AtomicU64,
    /// The pool has started every slot it may have.
    grown: AtomicBool,
    stats: Mutex<PoolStats>,
    done: AtomicU64,
    /// Why slots stopped, for the rows of files left in the queue.
    stop_reason: Mutex<Option<String>>,
    memory: memory_cap::MemoryCap,
    progress: &'a (dyn Fn(u64) + Sync),
    cancel: &'a AtomicBool,
    /// The peaks of the workers this pool ran, read as each one retires.
    peaks: Arc<WorkerPeaks>,
}

impl<'a> Pool<'a> {
    fn new(
        jobs: &'a [FileJob],
        cfg: &'a PoolConfig,
        progress: &'a (dyn Fn(u64) + Sync),
        cancel: &'a AtomicBool,
    ) -> Pool<'a> {
        let mut order: Vec<usize> = (0..jobs.len()).collect();
        // Largest files first, so the pool finishes together; ties in job order.
        order.sort_by(|&a, &b| jobs[b].size.cmp(&jobs[a].size).then(a.cmp(&b)));
        Pool {
            jobs,
            cfg,
            queue: Mutex::new(order.into_iter().collect()),
            results: Mutex::new(vec![None; jobs.len()]),
            restarts_used: AtomicU64::new(0),
            analysed: AtomicU64::new(0),
            slow_ms: AtomicU64::new(0),
            grown: AtomicBool::new(false),
            stats: Mutex::new(PoolStats {
                memory_cap_unenforced: memory_cap::unsupported().map(str::to_string),
                ..PoolStats::default()
            }),
            done: AtomicU64::new(0),
            stop_reason: Mutex::new(None),
            memory: memory_cap::MemoryCap::new(cfg.memory_cap),
            progress,
            cancel,
            peaks: Arc::new(WorkerPeaks::default()),
        }
    }

    /// The slots the pool starts with, and the most it may have: never more than there are files.
    fn slots(&self) -> (usize, usize) {
        let files = self.jobs.len().max(1);
        let first = self.cfg.workers.clamp(1, files);
        (first, self.cfg.most_workers.clamp(first, files))
    }

    /// Start the slots numbered `numbers`, each on a thread of its own.
    fn start_slots<'scope>(
        &'scope self,
        scope: &'scope Scope<'scope, '_>,
        numbers: std::ops::Range<usize>,
    ) {
        for n in numbers {
            let spawned = std::thread::Builder::new()
                .name(format!("pool-slot-{n}"))
                .spawn_scoped(scope, move || self.run_slot(scope));
            match spawned {
                Ok(_) => self.stat(|s| s.slots += 1),
                Err(e) => self.stopping(format!("a pool thread could not be started ({e})")),
            }
        }
    }

    /// Start the slots the pool did not start with, once.
    fn grow<'scope>(&'scope self, scope: &'scope Scope<'scope, '_>) {
        if !self.grown.swap(true, Ordering::SeqCst) {
            let (first, most) = self.slots();
            self.start_slots(scope, first..most);
        }
    }

    /// Whether slow files took the workers the pool started with as long as they may before it
    /// grows.
    fn held_up(&self) -> bool {
        let (first, _) = self.slots();
        self.slow_each(first) >= SLOW_BEFORE_GROWTH
    }

    /// How long slow files took each of `workers`, on average.
    fn slow_each(&self, workers: usize) -> Duration {
        Duration::from_millis(self.slow_ms.load(Ordering::SeqCst) / workers.max(1) as u64)
    }

    fn take_batch(&self) -> Option<Vec<usize>> {
        let mut q = lock(&self.queue);
        let mut batch = Vec::new();
        let mut bytes = 0u64;
        while let Some(&i) = q.front() {
            if !batch.is_empty()
                && (batch.len() >= self.cfg.max_batch_files.max(1)
                    || bytes >= self.cfg.max_batch_bytes)
            {
                break;
            }
            q.pop_front();
            bytes = bytes.saturating_add(self.jobs[i].size);
            batch.push(i);
        }
        (!batch.is_empty()).then_some(batch)
    }

    fn requeue_front(&self, files: &[usize]) {
        let mut q = lock(&self.queue);
        for &i in files.iter().rev() {
            q.push_front(i);
        }
    }

    /// Keep a file's report (the first one only). `analysed` marks a report a worker sent, as
    /// opposed to a row the supervisor wrote for a culprit.
    fn store(&self, i: usize, report: FileReport, analysed: bool) {
        let mut results = lock(&self.results);
        if let Some(slot) = results.get_mut(i)
            && slot.is_none()
        {
            *slot = Some(report);
            let done = self.done.fetch_add(1, Ordering::SeqCst) + 1;
            drop(results);
            if analysed {
                self.analysed.fetch_add(1, Ordering::SeqCst);
            }
            (self.progress)(done);
        }
    }

    /// Take one restart from the budget, if the work done so far still allows one.
    fn take_restart(&self) -> bool {
        let allowed = self
            .cfg
            .restarts
            .allowed(self.analysed.load(Ordering::SeqCst));
        self.restarts_used
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |used| {
                (used < allowed).then_some(used + 1)
            })
            .is_ok()
    }

    fn stopping(&self, reason: String) {
        let mut r = lock(&self.stop_reason);
        if r.is_none() {
            *r = Some(reason);
        }
    }

    fn stat(&self, f: impl FnOnce(&mut PoolStats)) {
        f(&mut lock(&self.stats));
    }

    /// What the next files are analysed with.
    fn settings(&self) -> JobSettings {
        let (_, most) = self.slots();
        let spent = self.slow_each(most);
        settings_after(&self.cfg.settings, spent, self.cfg.slow_files_budget)
    }

    /// The worker's answer on the file it analyses now. A slow one counts, and may be the one that
    /// makes the pool grow.
    fn next_report<'scope>(
        &'scope self,
        scope: &'scope Scope<'scope, '_>,
        w: &WorkerProcess,
    ) -> Next {
        let started = Instant::now();
        let next = w.next(self.cfg.file_limit);
        let took = started.elapsed();
        if took >= SLOW_FILE {
            let ms = u64::try_from(took.as_millis()).unwrap_or(u64::MAX);
            self.slow_ms.fetch_add(ms, Ordering::SeqCst);
            if self.held_up() {
                self.grow(scope);
            }
        }
        next
    }

    fn spawn(&self) -> io::Result<WorkerProcess> {
        let mut uncapped = None;
        let w = WorkerProcess::spawn(
            &self.cfg.program,
            self.cfg.startup_limit,
            &self.memory,
            &mut uncapped,
        )?;
        let mut w = w;
        w.peaks = Some(self.peaks.clone());
        self.stat(|s| {
            s.started += 1;
            if s.memory_cap_unenforced.is_none() {
                s.memory_cap_unenforced = uncapped;
            }
        });
        Ok(w)
    }

    /// One pool slot: batches until the queue is empty, the scan is cancelled or the slot stops.
    fn run_slot<'scope>(&'scope self, scope: &'scope Scope<'scope, '_>) {
        let mut worker: Option<WorkerProcess> = None;
        let mut crashed_before = false;
        loop {
            if self.cancel.load(Ordering::SeqCst) {
                return;
            }
            let Some(batch) = self.take_batch() else {
                return;
            };
            if worker.is_none() {
                if crashed_before {
                    if !self.take_restart() {
                        self.requeue_front(&batch);
                        self.stopping(format!(
                            "analysis workers crashed on more files than they analysed, beyond \
                             the {} restarts every scan allows, so the scan stopped restarting \
                             them",
                            self.cfg.restarts.floor
                        ));
                        return;
                    }
                    self.stat(|s| s.restarts += 1);
                }
                match self.spawn() {
                    Ok(w) => worker = Some(w),
                    Err(e) => {
                        self.requeue_front(&batch);
                        self.grow(scope);
                        self.stopping(format!("an analysis worker could not be started ({e})"));
                        return;
                    }
                }
            }
            let Some(w) = worker.as_mut() else {
                return;
            };
            if let Err((answered, failure)) = self.run_batch(scope, w, &batch) {
                let kill_now = matches!(failure, Failure::Hang);
                if let Some(w) = worker.take() {
                    let ending = w.stop(kill_now);
                    if ending.out_of_memory {
                        self.stat(|s| s.memory_stops += 1);
                    }
                }
                self.stat(|s| match failure {
                    Failure::Crash => s.crashes += 1,
                    Failure::Hang => s.hangs += 1,
                });
                crashed_before = true;
                let started = self.bisect(scope, batch.get(answered..).unwrap_or_default());
                // The files after the culprit are back in the queue for the new slots.
                self.grow(scope);
                if !started {
                    return;
                }
            }
        }
    }

    /// Send one batch and collect its reports. On failure, how many files were answered.
    fn run_batch<'scope>(
        &'scope self,
        scope: &'scope Scope<'scope, '_>,
        w: &mut WorkerProcess,
        batch: &[usize],
    ) -> Result<(), (usize, Failure)> {
        let message = Batch {
            settings: self.settings(),
            jobs: batch.iter().map(|&i| self.jobs[i].clone()).collect(),
        };
        if w.send(&message).is_err() {
            return Err((0, Failure::Crash));
        }
        for (k, &i) in batch.iter().enumerate() {
            match self.next_report(scope, w) {
                Next::Report(r) if r.id == self.jobs[i].id => self.store(i, *r, true),
                Next::Report(_) | Next::Ended => return Err((k, Failure::Crash)),
                Next::Silent => return Err((k, Failure::Hang)),
            }
        }
        Ok(())
    }

    /// Run the unanswered files of a failed batch one at a time until the culprit is found;
    /// the files after it go back to the queue. Returns `false` when no worker could be started,
    /// which stops the slot (its files go back to the queue for the other slots).
    fn bisect<'scope>(
        &'scope self,
        scope: &'scope Scope<'scope, '_>,
        unanswered: &[usize],
    ) -> bool {
        for (pos, &i) in unanswered.iter().enumerate() {
            if self.cancel.load(Ordering::SeqCst) {
                return false;
            }
            let id = self.jobs[i].id;
            match self.run_alone(scope, i) {
                Alone::Report(r) => {
                    self.stat(|s| s.isolated += 1);
                    self.store(i, *r, true);
                }
                Alone::Crashed(ending) => {
                    self.stat(|s| {
                        s.isolated += 1;
                        if ending.out_of_memory {
                            s.memory_stops += 1;
                        }
                    });
                    let row = if ending.out_of_memory {
                        self.out_of_memory(id)
                    } else {
                        crashed(id, &ending.how)
                    };
                    self.store(i, row, false);
                    self.requeue_front(unanswered.get(pos + 1..).unwrap_or_default());
                    return true;
                }
                Alone::Hung => {
                    self.stat(|s| s.isolated += 1);
                    self.store(i, hung(id, self.cfg.file_limit), false);
                    self.requeue_front(unanswered.get(pos + 1..).unwrap_or_default());
                    return true;
                }
                Alone::NoWorker(e) => {
                    self.requeue_front(unanswered.get(pos..).unwrap_or_default());
                    self.stopping(format!("an analysis worker could not be started ({e})"));
                    return false;
                }
            }
        }
        true
    }

    /// Analyse one file in a fresh worker of its own.
    fn run_alone<'scope>(&'scope self, scope: &'scope Scope<'scope, '_>, i: usize) -> Alone {
        let mut w = match self.spawn() {
            Ok(w) => w,
            Err(e) => return Alone::NoWorker(e.to_string()),
        };
        let message = Batch {
            settings: self.settings(),
            jobs: vec![self.jobs[i].clone()],
        };
        if w.send(&message).is_err() {
            return Alone::Crashed(w.stop(false));
        }
        match self.next_report(scope, &w) {
            Next::Report(r) if r.id == self.jobs[i].id => Alone::Report(r),
            Next::Report(_) | Next::Ended => Alone::Crashed(w.stop(false)),
            Next::Silent => {
                w.stop(true);
                Alone::Hung
            }
        }
    }

    /// The row of a file whose worker, running it alone, failed an allocation.
    fn out_of_memory(&self, id: u32) -> FileReport {
        let enforced = lock(&self.stats).memory_cap_unenforced.is_none();
        let bound = if enforced {
            format!(
                "the analysis worker reached its memory cap of {} MiB on this file",
                self.cfg.memory_cap / (1024 * 1024)
            )
        } else {
            "the analysis worker ran out of memory on this file".to_string()
        };
        FileReport::status_only(
            id,
            FileStatus::Capped {
                stage: "worker".into(),
                bound,
            },
        )
    }
}

/// The settings of a batch, once slow files took each worker `spent` of its `budget`.
fn settings_after(settings: &JobSettings, spent: Duration, budget: Duration) -> JobSettings {
    let mut settings = settings.clone();
    if spent >= budget {
        let less = u64::try_from(SLOW_FILE.as_millis()).unwrap_or(u64::MAX);
        settings.query_limit_ms = settings.query_limit_ms.min(less);
    }
    settings
}

fn crashed(id: u32, how: &str) -> FileReport {
    FileReport::status_only(
        id,
        FileStatus::Crashed {
            detail: format!(
                "the analysis worker stopped on this file ({how}); running the file alone \
                 reproduced it"
            ),
        },
    )
}

fn hung(id: u32, limit: Duration) -> FileReport {
    FileReport::status_only(
        id,
        FileStatus::Capped {
            stage: "worker".into(),
            bound: format!("no result within {} s", limit.as_secs().max(1)),
        },
    )
}

/// Analyse every job in supervised worker processes. Returns one report per job, in job order,
/// whatever happens to the workers. `progress` is called with the number of files done so far.
pub fn analyse_files(
    jobs: &[FileJob],
    cfg: &PoolConfig,
    progress: &(dyn Fn(u64) + Sync),
    cancel: &AtomicBool,
) -> (Vec<FileReport>, PoolStats) {
    let pool = Pool::new(jobs, cfg, progress, cancel);
    std::thread::scope(|scope| pool.start_slots(scope, 0..pool.slots().0));
    let stop_reason = lock(&pool.stop_reason).clone();
    let mut stats = lock(&pool.stats).clone();
    pool.peaks.add_to(&mut stats);
    let results = pool
        .results
        .into_inner()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    // The pool stopped early only when files were left without a report for that reason; a
    // slot that stopped while the others finished the queue cost nothing.
    stats.stopped = stop_reason.is_some() && results.iter().any(Option::is_none);
    let reason = stop_reason
        .unwrap_or_else(|| "the scan was stopped before this file was analysed".to_string());
    let reports = results
        .into_iter()
        .zip(jobs)
        .map(|(r, job)| {
            r.unwrap_or_else(|| {
                FileReport::status_only(
                    job.id,
                    FileStatus::Capped {
                        stage: "worker".into(),
                        bound: reason.clone(),
                    },
                )
            })
        })
        .collect();
    (reports, stats)
}

#[cfg(test)]
mod tests {
    use hunterkai_core::FileKind;

    use super::*;
    use crate::wire::NativePath;

    #[cfg(target_os = "linux")]
    #[test]
    fn a_capped_process_leaves_no_core_file() {
        let mut child = Command::new("sleep").arg("60").spawn().unwrap();
        let applied = memory_cap::MemoryCap::new(512 << 20).apply(&child);
        let limits = std::fs::read_to_string(format!("/proc/{}/limits", child.id()));
        child.kill().unwrap();
        child.wait().unwrap();
        applied.unwrap();
        let limits = limits.unwrap();
        // The soft limit, after the name of the limit.
        let soft = |name: &str| {
            let line = limits.lines().find_map(|l| l.strip_prefix(name)).unwrap();
            line.split_whitespace().next().unwrap().to_string()
        };
        assert_eq!(soft("Max core file size"), "0");
        assert_eq!(soft("Max data size"), (512u64 << 20).to_string());
    }

    #[test]
    fn exit_statuses_are_described_deterministically() {
        assert_eq!(describe(Err(io::Error::other("x"))), "no exit status");
    }

    #[test]
    fn the_restart_budget_grows_with_the_files_analysed() {
        let budget = RestartBudget {
            floor: 16,
            files_per_restart: 1,
        };
        assert_eq!(budget.allowed(0), 16);
        assert_eq!(budget.allowed(1_000), 1_016);
        let coarse = RestartBudget {
            floor: 2,
            files_per_restart: 10,
        };
        assert_eq!(coarse.allowed(9), 2);
        assert_eq!(coarse.allowed(25), 4);
        // A zero rate is read as one, never a division by zero.
        let zero = RestartBudget {
            floor: 0,
            files_per_restart: 0,
        };
        assert_eq!(zero.allowed(5), 5);
        assert_eq!(budget.allowed(u64::MAX), u64::MAX);
    }

    fn settings() -> JobSettings {
        JobSettings {
            max_depth: 512,
            parse_limit_ms: 30_000,
            query_limit_ms: 20_000,
            watchdog_ms: 120_000,
            questions: Vec::new(),
        }
    }

    /// A pool of `workers` that may grow to `most_workers`, over `files` small files. It starts
    /// nothing.
    fn with_pool(files: u32, workers: usize, most_workers: usize, check: impl FnOnce(&Pool<'_>)) {
        let jobs: Vec<FileJob> = (0..files)
            .map(|id| FileJob {
                id,
                path: format!("file_{id}.py"),
                abs: NativePath::new(Path::new("no-such-file")),
                kind: FileKind::from_path("file.py"),
                size: 100,
                hash: None,
                imported_by_production: false,
                answers: Vec::new(),
                reported: Vec::new(),
            })
            .collect();
        let cfg = PoolConfig {
            program: PathBuf::from("no-such-program"),
            workers,
            most_workers,
            max_batch_files: 16,
            max_batch_bytes: 1 << 20,
            file_limit: Duration::from_secs(60),
            startup_limit: Duration::from_secs(60),
            slow_files_budget: Duration::from_secs(180),
            restarts: RestartBudget {
                floor: 16,
                files_per_restart: 1,
            },
            memory_cap: 1 << 30,
            settings: settings(),
        };
        let never = AtomicBool::new(false);
        check(&Pool::new(&jobs, &cfg, &|_| {}, &never));
    }

    #[test]
    fn a_pool_has_as_many_slots_as_it_may_and_no_more_than_files() {
        let slots = |files, workers, most| {
            let mut slots = (0, 0);
            with_pool(files, workers, most, |pool| slots = pool.slots());
            slots
        };
        assert_eq!(slots(100, 1, 16), (1, 16));
        assert_eq!(slots(5, 1, 16), (1, 5));
        assert_eq!(slots(5, 8, 16), (5, 5));
        assert_eq!(slots(100, 4, 4), (4, 4));
        assert_eq!(slots(100, 4, 1), (4, 4));
        assert_eq!(slots(0, 0, 0), (1, 1));
    }

    #[test]
    fn slow_files_make_the_pool_grow_long_before_they_cost_the_queries_their_time() {
        with_pool(100, 2, 16, |pool| {
            let after = |seconds: u64| {
                pool.slow_ms.store(seconds * 1000, Ordering::SeqCst);
                (pool.held_up(), pool.settings().query_limit_ms)
            };
            assert_eq!(after(19), (false, 20_000));
            assert_eq!(after(20), (true, 20_000));
            // The time is that of the workers the pool grows to, not of those it started with.
            assert_eq!(after(2 * 180), (true, 20_000));
            assert_eq!(after(16 * 180 - 1), (true, 20_000));
            assert_eq!(after(16 * 180), (true, 1_000));
        });
    }

    #[test]
    fn queries_get_less_time_once_slow_files_used_up_their_budget() {
        let settings = settings();
        let limit = |settings: &JobSettings, spent: u64| {
            let after = settings_after(
                settings,
                Duration::from_secs(spent),
                Duration::from_secs(180),
            );
            assert_eq!(
                (after.max_depth, after.parse_limit_ms, after.watchdog_ms),
                (512, 30_000, 120_000)
            );
            after.query_limit_ms
        };
        assert_eq!(limit(&settings, 0), 20_000);
        assert_eq!(limit(&settings, 179), 20_000);
        assert_eq!(limit(&settings, 180), 1_000);
        // A shorter limit stays as it is.
        let short = JobSettings {
            query_limit_ms: 300,
            ..settings
        };
        assert_eq!(limit(&short, 180), 300);
    }

    #[test]
    fn out_of_memory_markers_are_found_across_reads() {
        // The marker split over two chunks is still found; other text is not mistaken for it.
        struct Chunks(Vec<Vec<u8>>);
        impl Read for Chunks {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.0.is_empty() {
                    return Ok(0);
                }
                let c = self.0.remove(0);
                buf[..c.len()].copy_from_slice(&c);
                Ok(c.len())
            }
        }
        fn scan(chunks: &[&[u8]]) -> bool {
            let flag = AtomicBool::new(false);
            watch_stderr(Chunks(chunks.iter().map(|c| c.to_vec()).collect()), &flag);
            flag.load(Ordering::SeqCst)
        }
        assert!(scan(&[b"memory allocation of 1048576 bytes failed\n"]));
        assert!(scan(&[b"xx memory alloc", b"ation of 12 bytes failed"]));
        assert!(scan(&[b"tree-sitter failed to allo", b"cate 64 bytes"]));
        assert!(scan(&[
            b"tree-sitter failed to real",
            b"locate 861240 bytes"
        ]));
        assert!(!scan(&[b"hunterkai-engine worker: broken pipe\n"]));
        assert!(!scan(&[]));
    }
}
