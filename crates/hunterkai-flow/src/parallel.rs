//! Deterministic parallel work for the sub-stages that run on several threads.
//!
//! A stage that runs in parallel splits its items into fixed chunks, hands the chunks to its
//! threads in a fixed order and writes each chunk's results into that chunk's own slots. A
//! chunk's results depend only on its items and on what the stage built before the threads
//! started, never on which thread took the chunk or when, so the output is the one a single
//! thread gives, at every thread count. Each thread may keep a context of its own (a memo of
//! lookups it has made): such a context must only ever save work, never change a result. Two
//! pieces of work that do not depend on each other may also run side by side ([`join`]).
//!
//! The calling thread works too, so a stage always finishes even when no helper thread can be
//! started. A panic on any thread reaches the caller once every thread has stopped, as it would
//! on one thread.

use std::sync::Mutex;

/// Most threads one flow analysis uses: the bound of the scan's analysis workers.
pub const MAX_THREADS: usize = 64;

/// Stack of each helper thread. The work handed to helpers recurses only within fixed bounds;
/// this is margin, and it is reserved, not committed.
const HELPER_STACK_BYTES: usize = 16 * 1024 * 1024;

/// The threads an analysis uses for a request of `requested`: the machine's available
/// parallelism for 0, and never more than [`MAX_THREADS`].
pub fn thread_count(requested: usize) -> usize {
    let n = if requested == 0 {
        std::thread::available_parallelism().map_or(1, |n| n.get())
    } else {
        requested
    };
    n.clamp(1, MAX_THREADS)
}

/// How a stage spreads its chunks over threads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Split {
    /// Threads, the calling one included (at least 1).
    threads: usize,
    /// When set, the chunks are handed out in a shuffled order drawn from this seed rather
    /// than in index order. Only tests set it, to show that the order does not matter.
    shuffle: Option<u64>,
}

impl Split {
    /// A split over [`thread_count`] threads of `requested`, handing its chunks out in index
    /// order (in tests, in the order [`with_shuffled_chunks`] asks for).
    pub fn new(requested: usize) -> Split {
        Split {
            threads: thread_count(requested),
            shuffle: test_shuffle(),
        }
    }

    /// The same split over at most `threads` threads (at least one): for work whose threads each
    /// need room of their own, or that is too small to be worth all of them.
    pub fn at_most(&self, threads: usize) -> Split {
        Split {
            threads: self.threads.min(threads).max(1),
            shuffle: self.shuffle,
        }
    }

    /// True when the work goes to more than the calling thread.
    pub fn shares(&self) -> bool {
        self.threads > 1
    }

    /// A split that hands its chunks out in an order shuffled by `seed`.
    #[cfg(test)]
    pub fn shuffled(requested: usize, seed: u64) -> Split {
        Split {
            threads: thread_count(requested),
            shuffle: Some(seed),
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Tests only: the seed the splits made on this thread shuffle their chunks with.
    static SHUFFLE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn test_shuffle() -> Option<u64> {
    SHUFFLE.with(std::cell::Cell::get)
}

#[cfg(not(test))]
fn test_shuffle() -> Option<u64> {
    None
}

/// Tests only: run `f` with every split made on this thread handing its chunks out in an order
/// shuffled by `seed`, so a test can show that a whole analysis does not depend on the order.
#[cfg(test)]
pub(crate) fn with_shuffled_chunks<R>(seed: u64, f: impl FnOnce() -> R) -> R {
    SHUFFLE.with(|s| s.set(Some(seed)));
    let out = f();
    SHUFFLE.with(|s| s.set(None));
    out
}

/// Fill `slots` chunk by chunk, each of `chunk` slots (the last one may be shorter), on up to
/// the threads of `split`. `work(context, first, slots)` fills one chunk whose first slot
/// has index `first` in `slots`; each thread gets its own context from `init`. Every chunk is
/// filled exactly once.
pub(crate) fn fill<T, C, I, W>(slots: &mut [T], chunk: usize, split: &Split, init: I, work: W)
where
    T: Send,
    I: Fn() -> C + Sync,
    W: Fn(&mut C, usize, &mut [T]) + Sync,
{
    let chunk = chunk.max(1);
    let mut jobs: Vec<(usize, &mut [T])> = slots
        .chunks_mut(chunk)
        .enumerate()
        .map(|(i, c)| (i * chunk, c))
        .collect();
    if let Some(seed) = split.shuffle {
        shuffle(&mut jobs, seed);
    }
    let threads = split.threads.min(jobs.len()).max(1);
    if threads == 1 {
        let mut context = init();
        for (first, c) in jobs {
            work(&mut context, first, c);
        }
        return;
    }
    let queue = Mutex::new(jobs.into_iter());
    let drain = || {
        let mut context = init();
        // A poisoned queue means another thread panicked: stop here, its panic is resumed
        // below.
        while let Some((first, c)) = queue.lock().ok().and_then(|mut q| q.next()) {
            work(&mut context, first, c);
        }
    };
    std::thread::scope(|scope| {
        let helpers: Vec<_> = (1..threads)
            .filter_map(|_| {
                std::thread::Builder::new()
                    .name("flow-worker".into())
                    .stack_size(HELPER_STACK_BYTES)
                    .spawn_scoped(scope, drain)
                    .ok()
            })
            .collect();
        drain();
        for helper in helpers {
            if let Err(panic) = helper.join() {
                std::panic::resume_unwind(panic);
            }
        }
    });
}

/// Run `here` on the calling thread and `there` beside it on a helper thread, when `split` has
/// two threads or more (one after the other otherwise, or when no helper can be started), and
/// return both results. The two must not depend on each other: then running them at once
/// changes neither result.
pub(crate) fn join<A, B>(
    split: &Split,
    here: impl FnOnce() -> A,
    there: impl Fn() -> B + Sync,
) -> (A, B)
where
    B: Send,
{
    if split.threads < 2 {
        let a = here();
        return (a, there());
    }
    std::thread::scope(|scope| {
        let helper = std::thread::Builder::new()
            .name("flow-worker".into())
            .stack_size(HELPER_STACK_BYTES)
            .spawn_scoped(scope, &there);
        let a = here();
        let b = match helper.map(|h| h.join()) {
            Ok(Ok(b)) => b,
            Ok(Err(panic)) => std::panic::resume_unwind(panic),
            // No helper could be started: run it here.
            Err(_) => there(),
        };
        (a, b)
    })
}

/// Shuffle `items` in place with a fixed pseudo-random sequence drawn from `seed`
/// (Fisher-Yates over a xorshift generator): the same seed always gives the same order.
fn shuffle<T>(items: &mut [T], seed: u64) {
    let mut state = seed | 1;
    for i in (1..items.len()).rev() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let j = (state % (i as u64 + 1)) as usize;
        items.swap(i, j);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Each slot gets a value computed from its own index only.
    fn squares(n: usize, chunk: usize, split: &Split) -> Vec<u64> {
        let mut slots = vec![0u64; n];
        fill(
            &mut slots,
            chunk,
            split,
            || (),
            |(), first, c| {
                for (i, s) in c.iter_mut().enumerate() {
                    let x = (first + i) as u64;
                    *s = x * x + 1;
                }
            },
        );
        slots
    }

    #[test]
    fn thread_counts_are_bounded() {
        assert_eq!(thread_count(1), 1);
        assert_eq!(thread_count(5), 5);
        assert_eq!(thread_count(MAX_THREADS + 10), MAX_THREADS);
        let auto = thread_count(0);
        assert!((1..=MAX_THREADS).contains(&auto));
    }

    #[test]
    fn every_split_fills_the_same_slots() {
        let expected: Vec<u64> = (0..1000u64).map(|x| x * x + 1).collect();
        for threads in [1, 2, 3, 4, 8, 16] {
            for chunk in [1, 7, 64, 1000, 5000] {
                assert_eq!(squares(1000, chunk, &Split::new(threads)), expected);
                for seed in [1, 2, 99] {
                    assert_eq!(
                        squares(1000, chunk, &Split::shuffled(threads, seed)),
                        expected
                    );
                }
            }
        }
    }

    #[test]
    fn every_chunk_is_filled_exactly_once() {
        for threads in [1, 3, 8] {
            let calls = AtomicUsize::new(0);
            let contexts = AtomicUsize::new(0);
            let mut slots = vec![0u32; 777];
            fill(
                &mut slots,
                10,
                &Split::shuffled(threads, 7),
                || {
                    contexts.fetch_add(1, Ordering::Relaxed);
                },
                |(), _, c| {
                    calls.fetch_add(1, Ordering::Relaxed);
                    for s in c.iter_mut() {
                        *s += 1;
                    }
                },
            );
            assert!(slots.iter().all(|&s| s == 1));
            assert_eq!(calls.load(Ordering::Relaxed), 78);
            assert!((1..=threads).contains(&contexts.load(Ordering::Relaxed)));
        }
    }

    #[test]
    fn empty_and_tiny_inputs_need_no_threads() {
        assert!(squares(0, 16, &Split::new(8)).is_empty());
        assert_eq!(squares(1, 16, &Split::new(8)), vec![1]);
        // A chunk size of zero is taken as one.
        assert_eq!(squares(3, 0, &Split::new(2)), vec![1, 2, 5]);
    }

    #[test]
    fn shuffles_are_permutations_fixed_by_their_seed() {
        let mut a: Vec<u32> = (0..50).collect();
        let mut b = a.clone();
        shuffle(&mut a, 42);
        shuffle(&mut b, 42);
        assert_eq!(a, b);
        assert_ne!(a, (0..50).collect::<Vec<u32>>());
        a.sort_unstable();
        assert_eq!(a, (0..50).collect::<Vec<u32>>());
    }

    #[test]
    fn joined_work_gives_both_results_at_every_thread_count() {
        for threads in [1, 2, 8] {
            let mut here_ran = false;
            let (a, b) = join(
                &Split::new(threads),
                || {
                    here_ran = true;
                    (0..100u64).sum::<u64>()
                },
                || vec![7u8; 3],
            );
            assert!(here_ran);
            assert_eq!((a, b), (4950, vec![7, 7, 7]));
        }
    }

    #[test]
    fn a_panic_beside_the_caller_reaches_it() {
        let result = std::panic::catch_unwind(|| {
            join(
                &Split::new(2),
                || 1,
                || -> u8 { panic!("the helper fails") },
            )
        });
        assert!(result.is_err());
    }

    #[test]
    fn a_panic_on_a_helper_reaches_the_caller() {
        let result = std::panic::catch_unwind(|| {
            let mut slots = vec![0u8; 64];
            fill(
                &mut slots,
                1,
                &Split::new(4),
                || (),
                |(), first, _| {
                    assert!(first != 40, "chunk 40 fails");
                },
            );
        });
        assert!(result.is_err());
    }
}
