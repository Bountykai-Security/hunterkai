//! Scan progress: phases, and a reporter that paces notifications.
//!
//! A scan reports its phase and how far it got through [`Progress`]. The JSON-RPC sidecar turns
//! each update into a `progress` notification (`docs/rpc.md`, section 3.10), which must arrive
//! at least every 10 seconds and at most about 10 times a second. [`Pacer`] keeps both promises
//! whatever the scan does: a phase change is sent at once, updates within a phase are coalesced
//! to one every [`MIN_INTERVAL`], and a heartbeat thread repeats the last update when nothing
//! was sent for [`HEARTBEAT`], also while a long stage (the flow analysis, say) reports nothing.

use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Shortest gap between two updates of the same phase.
pub const MIN_INTERVAL: Duration = Duration::from_millis(100);

/// Longest silence: the last update is repeated after this long.
pub const HEARTBEAT: Duration = Duration::from_secs(5);

/// A phase of a scan, in the order a scan goes through them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Phase {
    /// The scan has an id; no file has been read yet.
    Started,
    /// Listing the files of the tree.
    Universe,
    /// Parsing files (in the analysis workers, which also lower them and run the misuse rules).
    Parse,
    /// Lowering files to the IR.
    Lower,
    /// Binding modules into one program.
    Bind,
    /// Propagating taint and searching witnesses.
    Taint,
    /// Running the misuse rules.
    Misuse,
    /// Assigning tiers and building finding records.
    Tier,
    /// Writing the run state and reports.
    Write,
    /// Finished.
    Done,
}

impl Phase {
    /// The phase's name in `progress` notifications.
    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Started => "started",
            Phase::Universe => "universe",
            Phase::Parse => "parse",
            Phase::Lower => "lower",
            Phase::Bind => "bind",
            Phase::Taint => "taint",
            Phase::Misuse => "misuse",
            Phase::Tier => "tier",
            Phase::Write => "write",
            Phase::Done => "done",
        }
    }
}

/// One progress update of one scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Update {
    pub scan_id: String,
    pub phase: Phase,
    /// Files or work units of the phase done so far.
    pub done: u64,
    /// Files or work units of the phase in all, when known.
    pub total: Option<u64>,
}

/// Where a scan reports its progress. Implementations must be cheap and must not block for long:
/// the analysis threads call them.
pub trait Progress: Sync {
    fn update(&self, update: Update);
}

/// A [`Progress`] that discards every update (the one-shot CLI).
pub struct Silent;

impl Progress for Silent {
    fn update(&self, _update: Update) {}
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

struct PacerState {
    /// The newest update, sent or not.
    last: Option<Update>,
    /// The newest update has not been sent yet.
    pending: bool,
    /// When an update was last sent.
    sent_at: Instant,
    stopped: bool,
}

struct PacerShared {
    state: Mutex<PacerState>,
    wake: Condvar,
    send: Box<dyn Fn(&Update) + Send + Sync>,
}

impl PacerShared {
    fn send_locked(&self, state: &mut PacerState) {
        if let Some(u) = &state.last {
            (self.send)(u);
        }
        state.pending = false;
        state.sent_at = Instant::now();
    }
}

/// Paces updates for a sink with rate limits (see the module docs). Dropping the pacer, or
/// calling [`Pacer::finish`], sends a pending update and stops the heartbeat.
pub struct Pacer {
    shared: Arc<PacerShared>,
    heartbeat: Option<JoinHandle<()>>,
}

impl Pacer {
    /// A pacer sending to `send`, which is called with no other call of it in flight.
    pub fn new(send: impl Fn(&Update) + Send + Sync + 'static) -> Pacer {
        Pacer::with_intervals(send, HEARTBEAT)
    }

    /// A pacer with a custom heartbeat interval (tests).
    pub fn with_intervals(
        send: impl Fn(&Update) + Send + Sync + 'static,
        heartbeat: Duration,
    ) -> Pacer {
        let shared = Arc::new(PacerShared {
            state: Mutex::new(PacerState {
                last: None,
                pending: false,
                sent_at: Instant::now(),
                stopped: false,
            }),
            wake: Condvar::new(),
            send: Box::new(send),
        });
        let worker = shared.clone();
        let tick = heartbeat
            .min(MIN_INTERVAL * 5)
            .max(Duration::from_millis(10));
        let heartbeat_thread = std::thread::Builder::new()
            .name("progress-heartbeat".into())
            .spawn(move || {
                let mut state = lock(&worker.state);
                loop {
                    if state.stopped {
                        return;
                    }
                    let since = state.sent_at.elapsed();
                    let due = (state.pending && since >= MIN_INTERVAL)
                        || (state.last.is_some() && since >= heartbeat);
                    if due {
                        worker.send_locked(&mut state);
                    }
                    state = match worker.wake.wait_timeout(state, tick) {
                        Ok((s, _)) => s,
                        Err(poisoned) => poisoned.into_inner().0,
                    };
                }
            })
            .ok();
        Pacer {
            shared,
            heartbeat: heartbeat_thread,
        }
    }

    /// Send what is pending and stop the heartbeat.
    pub fn finish(mut self) {
        self.stop();
    }

    fn stop(&mut self) {
        {
            let mut state = lock(&self.shared.state);
            if state.pending {
                self.shared.send_locked(&mut state);
            }
            state.stopped = true;
        }
        self.shared.wake.notify_all();
        if let Some(t) = self.heartbeat.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Pacer {
    fn drop(&mut self) {
        if self.heartbeat.is_some() {
            self.stop();
        }
    }
}

impl Progress for Pacer {
    fn update(&self, update: Update) {
        let mut state = lock(&self.shared.state);
        if state.stopped {
            return;
        }
        let phase_changed = state
            .last
            .as_ref()
            .is_none_or(|l| l.phase != update.phase || l.scan_id != update.scan_id);
        state.last = Some(update);
        state.pending = true;
        if phase_changed || state.sent_at.elapsed() >= MIN_INTERVAL {
            self.shared.send_locked(&mut state);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn update(phase: Phase, done: u64) -> Update {
        Update {
            scan_id: "s-1".into(),
            phase,
            done,
            total: Some(100),
        }
    }

    fn recorder() -> (
        Arc<Mutex<Vec<Update>>>,
        impl Fn(&Update) + Send + Sync + 'static,
    ) {
        let seen: Arc<Mutex<Vec<Update>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = seen.clone();
        (seen, move |u: &Update| lock(&sink).push(u.clone()))
    }

    #[test]
    fn phase_changes_are_sent_at_once_and_updates_are_coalesced() {
        let (seen, sink) = recorder();
        let pacer = Pacer::with_intervals(sink, Duration::from_secs(60));
        pacer.update(update(Phase::Started, 0));
        for i in 0..1000 {
            pacer.update(update(Phase::Parse, i));
        }
        pacer.update(update(Phase::Done, 1000));
        pacer.finish();
        let seen = lock(&seen);
        assert_eq!(seen.first().map(|u| u.phase), Some(Phase::Started));
        assert_eq!(seen.last().map(|u| u.phase), Some(Phase::Done));
        assert!(seen.iter().any(|u| u.phase == Phase::Parse));
        // A thousand updates in a few milliseconds are not a thousand notifications.
        assert!(seen.len() < 50, "{} updates sent", seen.len());
    }

    #[test]
    fn the_heartbeat_repeats_the_last_update() {
        let (seen, sink) = recorder();
        let pacer = Pacer::with_intervals(sink, Duration::from_millis(20));
        pacer.update(update(Phase::Bind, 3));
        std::thread::sleep(Duration::from_millis(300));
        pacer.finish();
        let seen = lock(&seen);
        assert!(seen.len() >= 3, "only {} updates sent", seen.len());
        assert!(seen.iter().all(|u| u.phase == Phase::Bind && u.done == 3));
    }

    #[test]
    fn a_pending_update_is_sent_when_the_pacer_finishes() {
        let (seen, sink) = recorder();
        let pacer = Pacer::with_intervals(sink, Duration::from_secs(60));
        pacer.update(update(Phase::Parse, 1));
        pacer.update(update(Phase::Parse, 2));
        pacer.finish();
        assert_eq!(lock(&seen).last().map(|u| u.done), Some(2));
    }
}
