//! Work shared out over threads, put back together in a fixed order.
//!
//! [`map_in_order`] applies a function to every item of a list on up to a given number of
//! threads (the calling thread included) and returns the results in the order of the items,
//! whatever order the threads took them in. A caller that combines the results in that order
//! gets the same answer at every thread count. The items must be independent: a function that
//! reads what another item's call writes has no place here.
//!
//! In this crate's own tests the items can be run one by one in a shuffled order instead
//! ([`shuffled`]), to show that the order of the work changes nothing.

use std::sync::atomic::{AtomicUsize, Ordering};

/// Apply `f` to each item on up to `threads` threads; the results in item order.
pub(crate) fn map_in_order<T, R, F>(threads: usize, items: &[T], f: F) -> Vec<R>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> R + Sync,
{
    #[cfg(test)]
    if let Some(order) = test_order(items.len()) {
        return run_in_order(items, &f, &order);
    }
    let threads = threads.min(items.len());
    if threads <= 1 {
        return items.iter().map(&f).collect();
    }
    let next = AtomicUsize::new(0);
    let work = || {
        let mut done: Vec<(usize, R)> = Vec::new();
        loop {
            let i = next.fetch_add(1, Ordering::Relaxed);
            let Some(item) = items.get(i) else { break };
            done.push((i, f(item)));
        }
        done
    };
    let mut parts: Vec<Vec<(usize, R)>> = std::thread::scope(|s| {
        let helpers: Vec<_> = (1..threads)
            .filter_map(|_| {
                std::thread::Builder::new()
                    .name("flow-shared".into())
                    .spawn_scoped(s, work)
                    .ok()
            })
            .collect();
        let mut parts = vec![work()];
        for h in helpers {
            match h.join() {
                Ok(p) => parts.push(p),
                // A helper that panicked took its items with it: the panic goes on here.
                Err(e) => std::panic::resume_unwind(e),
            }
        }
        parts
    });
    let mut slots: Vec<Option<R>> = Vec::with_capacity(items.len());
    slots.resize_with(items.len(), || None);
    for (i, r) in parts.drain(..).flatten() {
        slots[i] = Some(r);
    }
    // Every index was taken exactly once by the shared counter.
    slots.into_iter().flatten().collect()
}

/// Run the items one by one in `order` (a permutation of their indices); results in item
/// order.
#[cfg(test)]
fn run_in_order<T, R>(items: &[T], f: &impl Fn(&T) -> R, order: &[usize]) -> Vec<R> {
    let mut slots: Vec<Option<R>> = Vec::with_capacity(items.len());
    slots.resize_with(items.len(), || None);
    for &i in order {
        slots[i] = Some(f(&items[i]));
    }
    slots.into_iter().flatten().collect()
}

#[cfg(test)]
thread_local! {
    /// Seed of the shuffled order [`map_in_order`] runs its items in on this thread, if set.
    static SHUFFLE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// Run `f` with every [`map_in_order`] on this thread taking its items one by one, in an
/// order shuffled by `seed`.
#[cfg(test)]
pub(crate) fn shuffled<R>(seed: u64, f: impl FnOnce() -> R) -> R {
    let before = SHUFFLE.with(|s| s.replace(Some(seed)));
    let r = f();
    SHUFFLE.with(|s| s.set(before));
    r
}

/// Whether [`shuffled`] is in force on this thread: work meant for other threads then stays
/// on this one, where the shuffled order applies. Never in a build of the product.
pub(crate) fn shuffling() -> bool {
    #[cfg(test)]
    {
        SHUFFLE.with(|s| s.get().is_some())
    }
    #[cfg(not(test))]
    {
        false
    }
}

/// The shuffled order of `n` items when [`shuffled`] is in force (a Fisher-Yates shuffle
/// driven by a small linear congruential generator).
#[cfg(test)]
fn test_order(n: usize) -> Option<Vec<usize>> {
    let seed = SHUFFLE.with(|s| s.get())?;
    let mut order: Vec<usize> = (0..n).collect();
    let mut state = seed ^ 0x9e37_79b9_7f4a_7c15;
    for i in (1..n).rev() {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let j = ((state >> 33) % (i as u64 + 1)) as usize;
        order.swap(i, j);
    }
    Some(order)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn results_keep_item_order_at_every_thread_count() {
        let items: Vec<u64> = (0..1000).collect();
        let want: Vec<u64> = items.iter().map(|x| x * x + 1).collect();
        for threads in [0, 1, 2, 3, 8, 64] {
            assert_eq!(map_in_order(threads, &items, |x| x * x + 1), want);
        }
        assert!(map_in_order(4, &[] as &[u64], |x| *x).is_empty());
    }

    #[test]
    fn shuffled_runs_visit_every_item_once_in_another_order() {
        let items: Vec<usize> = (0..50).collect();
        let seen = std::sync::Mutex::new(Vec::new());
        let out = shuffled(7, || {
            map_in_order(4, &items, |&i| {
                if let Ok(mut s) = seen.lock() {
                    s.push(i);
                }
                i * 2
            })
        });
        assert_eq!(out, items.iter().map(|i| i * 2).collect::<Vec<_>>());
        let seen = seen.into_inner().unwrap_or_default();
        assert_ne!(seen, items, "the order is shuffled");
        let mut sorted = seen.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, items);
        // Outside `shuffled` the hook is off again.
        assert!(test_order(3).is_none());
    }
}
