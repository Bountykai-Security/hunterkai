//! The worker process: `hunterkai-engine worker`, started by the supervisor, never by people.
//!
//! A worker first loads its rules and writes a [`WorkerReady`] frame, so start-up time is never
//! charged to a file. It then reads [`Batch`]es from standard input and answers every job, in
//! order, with one [`FileReport`](crate::files::FileReport) frame on standard output. It analyses one file at a
//! time on a thread with a large stack, so a file that aborts the process (in a grammar's C
//! code, say) is the one file in flight, which lets the supervisor name it.
//!
//! A watchdog thread ends the worker when one file takes far longer than any supervisor waits,
//! so a worker whose supervisor is gone never keeps running on a hostile file. At the end of its
//! input the worker exits with status 0.
//!
//! Debug builds read `HUNTERKAI_WORKER_FAULTS` for fault injection in tests: a list of
//! `abort:<text>`, `exit:<text>` or `hang:<text>` entries separated by `;`, each applied to the
//! files whose path contains the text, `grow:<text>`, which makes the worker allocate memory in
//! 64 MiB steps (up to 1 GiB) on such a file, `rules:<text>`, which makes the local rules fail on
//! such a file, and `slow-start:<milliseconds>`, a delay before the worker reports ready. Release
//! builds have no such hook.

use std::io::{self, BufReader, BufWriter};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use hunterkai_misuse::SettingQuestions;

use crate::files;
use crate::wire::{self, Batch, WorkerReady};

/// Stack of the analysis thread. Lowering needs well under 1 MiB at its nesting bounds; the rest
/// is margin for parsing and the misuse rules.
pub const ANALYSIS_STACK_BYTES: usize = 64 * 1024 * 1024;

/// Exit status of a worker that its watchdog ended.
pub const WATCHDOG_EXIT: u8 = 124;

/// Run a worker until its input ends.
///
/// Panic messages are silenced: a panic in the analysis of one file is caught and reported in its
/// ledger row, and its message could carry repository text. The worker's standard error then
/// holds only engine-written lines, and the runtime's own report of a failed allocation, which
/// the supervisor reads to tell a worker stopped by the memory cap from one that crashed.
pub fn run() -> ExitCode {
    std::panic::set_hook(Box::new(|_| {}));
    let thread = std::thread::Builder::new()
        .name("analysis".into())
        .stack_size(ANALYSIS_STACK_BYTES)
        .spawn(serve);
    match thread.map(|t| t.join()) {
        Ok(Ok(Ok(()))) => ExitCode::SUCCESS,
        Ok(Ok(Err(e))) => {
            eprintln!("hunterkai-engine worker: {e}");
            ExitCode::from(2)
        }
        Ok(Err(_)) | Err(_) => ExitCode::from(3),
    }
}

/// Ends the process when one file runs past its limit.
struct Watchdog {
    busy: Arc<AtomicBool>,
    started_ms: Arc<AtomicU64>,
    limit_ms: Arc<AtomicU64>,
    epoch: Instant,
}

impl Watchdog {
    fn start() -> Watchdog {
        let dog = Watchdog {
            busy: Arc::new(AtomicBool::new(false)),
            started_ms: Arc::new(AtomicU64::new(0)),
            limit_ms: Arc::new(AtomicU64::new(u64::MAX)),
            epoch: Instant::now(),
        };
        let (busy, started, limit, epoch) = (
            dog.busy.clone(),
            dog.started_ms.clone(),
            dog.limit_ms.clone(),
            dog.epoch,
        );
        let spawned = std::thread::Builder::new()
            .name("watchdog".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(Duration::from_millis(500));
                    if !busy.load(Ordering::SeqCst) {
                        continue;
                    }
                    let now = u64::try_from(epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
                    let since = now.saturating_sub(started.load(Ordering::SeqCst));
                    if since > limit.load(Ordering::SeqCst) {
                        std::process::exit(i32::from(WATCHDOG_EXIT));
                    }
                }
            });
        if let Err(e) = spawned {
            eprintln!("hunterkai-engine worker: no watchdog ({e})");
        }
        dog
    }

    fn begin(&self, limit_ms: u64) {
        let now = u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.limit_ms.store(limit_ms, Ordering::SeqCst);
        self.started_ms.store(now, Ordering::SeqCst);
        self.busy.store(true, Ordering::SeqCst);
    }

    fn end(&self) {
        self.busy.store(false, Ordering::SeqCst);
    }
}

fn serve() -> io::Result<()> {
    let mut input = BufReader::new(io::stdin().lock());
    let mut output = BufWriter::new(io::stdout().lock());
    faults::at_start();
    files::prepare();
    wire::write_frame(&mut output, &WorkerReady::current())?;
    let watchdog = Watchdog::start();
    while let Some(batch) = wire::read_frame::<_, Batch>(&mut input)? {
        let questions = SettingQuestions::new(batch.settings.questions.clone());
        if questions.is_empty() {
            files::prepare_for(&batch.jobs);
        }
        for job in &batch.jobs {
            watchdog.begin(batch.settings.watchdog_ms);
            faults::inject(&job.path, !questions.is_empty());
            let report = if questions.is_empty() {
                files::analyse(job, &batch.settings)
            } else {
                files::answer(job, &batch.settings, &questions)
            };
            watchdog.end();
            wire::write_report(&mut output, report)?;
        }
    }
    Ok(())
}

#[cfg(debug_assertions)]
pub(crate) mod faults {
    //! Fault injection for tests (debug builds only).

    /// Delay start-up as configured by a `slow-start:<milliseconds>` entry, if any.
    pub fn at_start() {
        let Ok(spec) = std::env::var("HUNTERKAI_WORKER_FAULTS") else {
            return;
        };
        for entry in spec.split(';') {
            if let Some(ms) = entry
                .strip_prefix("slow-start:")
                .and_then(|ms| ms.parse::<u64>().ok())
            {
                std::thread::sleep(std::time::Duration::from_millis(ms));
            }
        }
    }

    /// Allocate memory in 64 MiB steps, up to 1 GiB, and keep it until the file is done: a worker
    /// under a smaller memory cap fails an allocation and stops.
    fn grow() {
        let mut held: Vec<Vec<u8>> = Vec::new();
        for _ in 0..16 {
            held.push(vec![0u8; 64 * 1024 * 1024]);
        }
        std::hint::black_box(&held);
    }

    /// Apply the faults configured for a file, if any. One whose action starts with `asked-`
    /// applies only when the file is asked about settings.
    pub fn inject(path: &str, asked: bool) {
        let Ok(spec) = std::env::var("HUNTERKAI_WORKER_FAULTS") else {
            return;
        };
        for entry in spec.split(';') {
            let Some((action, text)) = entry.split_once(':') else {
                continue;
            };
            if text.is_empty() || !path.contains(text) {
                continue;
            }
            let action = match action.strip_prefix("asked-") {
                Some(action) if asked => action,
                Some(_) => continue,
                None => action,
            };
            match action {
                "abort" => std::process::abort(),
                "exit" => std::process::exit(70),
                "grow" => grow(),
                "hang" => loop {
                    std::thread::sleep(std::time::Duration::from_secs(60));
                },
                _ => {}
            }
        }
    }

    /// Fail as the local rules would, on a file that a `rules:<text>` entry names, if any does.
    pub fn in_local_rules(path: &str) {
        let Ok(spec) = std::env::var("HUNTERKAI_WORKER_FAULTS") else {
            return;
        };
        let named = |entry: &str| {
            entry
                .strip_prefix("rules:")
                .is_some_and(|text| !text.is_empty() && path.contains(text))
        };
        assert!(!spec.split(';').any(named), "planted by a test");
    }
}

#[cfg(not(debug_assertions))]
pub(crate) mod faults {
    /// Release builds inject nothing.
    #[inline(always)]
    pub fn in_local_rules(_path: &str) {}

    /// Release builds inject nothing.
    #[inline(always)]
    pub fn at_start() {}

    /// Release builds inject nothing.
    #[inline(always)]
    pub fn inject(_path: &str, _asked: bool) {}
}
