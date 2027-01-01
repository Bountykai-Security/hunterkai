//! Work shared out over threads once the flow analysis is done: slices, records, run files and
//! reports.
//!
//! What a thread takes is never what decides the output: results come back in the order of the
//! items, and an item's result depends only on the item. The calling thread works too, so the work
//! is done even when no other thread can start.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Items a thread takes at a time: neighbours, which often read the same files.
const ITEMS_AT_ONCE: usize = 16;

/// A panic on one of the threads reaches the caller, so what it left behind is never read.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Run `work` on `threads` threads, the calling one included. A thread that cannot start is left
/// out.
fn on_threads(threads: usize, work: impl Fn() + Sync) {
    std::thread::scope(|scope| {
        for _ in 1..threads {
            let _ = std::thread::Builder::new()
                .name("scan-helper".into())
                .spawn_scoped(scope, &work);
        }
        work();
    });
}

/// `make` for every index below `count`, in order, worked out on up to `threads` threads.
pub fn map<T: Send>(threads: usize, count: usize, make: impl Fn(usize) -> T + Sync) -> Vec<T> {
    let next = Mutex::new((0..count).step_by(ITEMS_AT_ONCE));
    let done: Mutex<BTreeMap<usize, Vec<T>>> = Mutex::new(BTreeMap::new());
    on_threads(threads.min(count.div_ceil(ITEMS_AT_ONCE)), || {
        loop {
            let Some(first) = lock(&next).next() else {
                return;
            };
            let last = count.min(first.saturating_add(ITEMS_AT_ONCE));
            let made = (first..last).map(&make).collect();
            lock(&done).insert(first, made);
        }
    });
    let done = done.into_inner().unwrap_or_else(PoisonError::into_inner);
    done.into_values().flatten().collect()
}

/// One piece of work that shares nothing with the others it is done with.
pub type Task<'a, E> = Box<dyn FnOnce() -> Result<(), E> + Send + 'a>;

/// Do all tasks on up to `threads` threads and give the first error in their order. A task that
/// fails does not keep the others from being done.
pub fn all<E: Send>(threads: usize, tasks: Vec<Task<'_, E>>) -> Result<(), E> {
    let threads = threads.min(tasks.len());
    let waiting = Mutex::new(tasks.into_iter().enumerate());
    let failed = Mutex::new(BTreeMap::new());
    on_threads(threads, || {
        loop {
            let Some((i, task)) = lock(&waiting).next() else {
                return;
            };
            if let Err(e) = task() {
                lock(&failed).insert(i, e);
            }
        }
    });
    let failed = failed.into_inner().unwrap_or_else(PoisonError::into_inner);
    failed.into_values().next().map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn results_come_in_the_order_of_the_items_at_every_number_of_threads() {
        for count in [0, 1, 15, 16, 17, 32, 500] {
            for threads in [0, 1, 2, 7, 64] {
                let made = map(threads, count, |i| i * i);
                let expected: Vec<usize> = (0..count).map(|i| i * i).collect();
                assert_eq!(made, expected, "{count} items, {threads} threads");
            }
        }
    }

    #[test]
    fn every_task_is_done_and_the_first_error_is_given() {
        for threads in [0, 1, 3, 64] {
            let done = AtomicUsize::new(0);
            let task = |fails: Option<&'static str>| -> Task<'_, &'static str> {
                let done = &done;
                Box::new(move || {
                    done.fetch_add(1, Ordering::SeqCst);
                    fails.map_or(Ok(()), Err)
                })
            };
            assert_eq!(all(threads, (0..9).map(|_| task(None)).collect()), Ok(()));
            let some = vec![task(None), task(Some("one")), task(Some("two")), task(None)];
            assert_eq!(all(threads, some), Err("one"));
            assert_eq!(done.load(Ordering::SeqCst), 13, "{threads} threads");
        }
        assert_eq!(all::<()>(4, Vec::new()), Ok(()));
    }

    #[test]
    #[should_panic(expected = "scoped thread panicked")]
    fn a_panic_on_a_helper_reaches_the_caller() {
        let caller = std::thread::current().id();
        map(4, 200, |_| {
            if std::thread::current().id() != caller {
                panic!("planted by a test");
            }
            // The helpers get their share before the caller has done everything.
            std::thread::sleep(std::time::Duration::from_millis(5));
        });
    }
}
