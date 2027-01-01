//! Freeing a scan's largest structures off its critical path.
//!
//! The lowered modules of a large scan, and the tables the flow analysis builds over them, hold
//! millions of small allocations, and freeing them takes a noticeable share of the scan. Once
//! the flow result is out the scan reads neither again, so it hands them to
//! [`Releases::later`], which drops each on a thread of its own while the scan builds its
//! records and writes its reports. Only owned data crosses to such a thread, and nothing reads
//! it again.
//!
//! A scan waits for its releases before it returns: dropping [`Releases`] joins every thread it
//! started. So no release outlives the scan that started it: a process that runs one scan after
//! another (`serve`) never holds more than the scan it runs, and no thread is still freeing
//! memory when the process exits.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;

/// The name of the thread that drops the tables the flow analysis built for itself.
pub const FLOW_RELEASE: &str = "flow-release";

/// The name of the thread that drops a scan's lowered modules.
pub const IR_RELEASE: &str = "ir-release";

/// The name of the thread that drops the flow result once the records are made of it.
pub const RESULT_RELEASE: &str = "result-release";

/// Values handed to a release in this process and not dropped yet.
static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

/// The values handed to a release in this process that are not dropped yet: zero whenever no
/// scan is running.
pub fn in_flight() -> usize {
    IN_FLIGHT.load(Ordering::SeqCst)
}

/// Counts one value in flight until it is dropped, on its release thread or, when no thread
/// could start, where the release was asked for.
struct InFlight;

impl InFlight {
    fn enter() -> InFlight {
        IN_FLIGHT.fetch_add(1, Ordering::SeqCst);
        InFlight
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        IN_FLIGHT.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The releases one scan started. Dropping it waits until every one of them has dropped its
/// value.
#[derive(Default)]
pub struct Releases {
    started: Mutex<Vec<JoinHandle<()>>>,
}

impl Releases {
    /// No release started yet.
    pub fn new() -> Releases {
        Releases::default()
    }

    fn started(&self) -> MutexGuard<'_, Vec<JoinHandle<()>>> {
        // A release that panicked shares nothing with the list: keep using it.
        self.started.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Drop `value` on a thread named `name` while the caller goes on. When no thread can
    /// start, `value` is dropped before this returns.
    pub fn later<T: Send + 'static>(&self, name: &str, value: T) {
        let counted = InFlight::enter();
        let release = move || {
            drop(value);
            drop(counted);
        };
        // When the thread cannot start, `spawn` drops the closure, and the value with it.
        if let Ok(handle) = std::thread::Builder::new().name(name.into()).spawn(release) {
            self.started().push(handle);
        }
    }

    /// Wait until every release started so far has dropped its value.
    pub fn wait(&self) {
        let started = std::mem::take(&mut *self.started());
        for handle in started {
            // A release that panicked has dropped what it could; there is nothing to recover.
            let _ = handle.join();
        }
    }
}

impl Drop for Releases {
    fn drop(&mut self) {
        self.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    /// Records the name of the thread that drops it, a while after it is asked to drop.
    struct Slow {
        dropped: Arc<AtomicBool>,
        on: Arc<Mutex<String>>,
    }

    impl Drop for Slow {
        fn drop(&mut self) {
            std::thread::sleep(Duration::from_millis(50));
            let here = std::thread::current().name().unwrap_or("").to_string();
            *self.on.lock().unwrap_or_else(PoisonError::into_inner) = here;
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn a_release_runs_beside_the_caller_and_dropping_the_releases_waits_for_it() {
        let dropped = Arc::new(AtomicBool::new(false));
        let on = Arc::new(Mutex::new(String::new()));
        let releases = Releases::new();
        releases.later(
            "test-release",
            Slow {
                dropped: Arc::clone(&dropped),
                on: Arc::clone(&on),
            },
        );
        assert!(!dropped.load(Ordering::SeqCst), "the caller does not wait");
        drop(releases);
        assert!(dropped.load(Ordering::SeqCst));
        assert_eq!(
            *on.lock().unwrap_or_else(PoisonError::into_inner),
            "test-release"
        );
    }

    #[test]
    fn waiting_twice_or_with_nothing_started_returns_at_once() {
        let releases = Releases::new();
        releases.wait();
        releases.later("test-release", vec![1u8; 16]);
        releases.wait();
        releases.wait();
        assert!(releases.started().is_empty());
    }
}
