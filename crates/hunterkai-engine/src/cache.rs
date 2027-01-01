//! A cache with a byte budget, for repository text the engine reads again after the analysis
//! (snippets, slices). A hostile tree can put findings into many large files; the budget keeps
//! the engine's memory bounded whatever it holds, and an evicted entry is simply read again.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Values kept up to a total size, the oldest evicted first.
pub struct BoundedCache<V> {
    entries: BTreeMap<String, (V, usize)>,
    order: VecDeque<String>,
    bytes: usize,
    budget: usize,
}

impl<V: Clone> BoundedCache<V> {
    /// A cache holding at most `budget` bytes of values (as measured by the caller).
    pub fn new(budget: usize) -> BoundedCache<V> {
        BoundedCache {
            entries: BTreeMap::new(),
            order: VecDeque::new(),
            bytes: 0,
            budget,
        }
    }

    /// The cached value of `key`.
    pub fn get(&self, key: &str) -> Option<V> {
        self.entries.get(key).map(|(v, _)| v.clone())
    }

    /// Keep `value` (of `size` bytes) under `key`, evicting the oldest entries to stay within
    /// the budget. A value larger than the whole budget is not kept.
    pub fn insert(&mut self, key: &str, value: V, size: usize) {
        if let Some((_, old)) = self.entries.remove(key) {
            self.bytes = self.bytes.saturating_sub(old);
            self.order.retain(|k| k != key);
        }
        if size > self.budget {
            return;
        }
        while self.bytes + size > self.budget {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some((_, n)) = self.entries.remove(&oldest) {
                self.bytes = self.bytes.saturating_sub(n);
            }
        }
        self.entries.insert(key.to_string(), (value, size));
        self.order.push_back(key.to_string());
        self.bytes += size;
    }

    /// Bytes held.
    pub fn bytes(&self) -> usize {
        self.bytes
    }
}

/// A [`BoundedCache`] that several threads read and fill: the budget is that of one cache,
/// whatever the number of threads. Two threads may make the same value at the same time; either
/// is kept.
pub struct Shared<V>(Mutex<BoundedCache<V>>);

impl<V: Clone> Shared<V> {
    /// A cache holding at most `budget` bytes of values (as measured by the caller).
    pub fn new(budget: usize) -> Shared<V> {
        Shared(Mutex::new(BoundedCache::new(budget)))
    }

    fn cache(&self) -> MutexGuard<'_, BoundedCache<V>> {
        // No caller's code runs under the lock.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The cached value of `key`.
    pub fn get(&self, key: &str) -> Option<V> {
        self.cache().get(key)
    }

    /// Keep `value` (of `size` bytes) under `key` ([`BoundedCache::insert`]).
    pub fn insert(&self, key: &str, value: V, size: usize) {
        self.cache().insert(key, value, size);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shared_cache_has_one_budget() {
        let c: Shared<usize> = Shared::new(100);
        std::thread::scope(|s| {
            for t in 0..4 {
                let c = &c;
                s.spawn(move || {
                    for i in 0..200 {
                        c.insert(&format!("{t}-{i}"), i, 7);
                        assert!(c.get(&format!("{t}-{i}")).is_none_or(|v| v == i));
                        assert!(c.cache().bytes() <= 100);
                    }
                });
            }
        });
        assert_eq!(c.cache().bytes(), 98);
    }

    #[test]
    fn the_budget_holds_and_the_oldest_go_first() {
        let mut c: BoundedCache<u32> = BoundedCache::new(10);
        c.insert("a", 1, 4);
        c.insert("b", 2, 4);
        c.insert("c", 3, 4);
        assert_eq!(c.get("a"), None);
        assert_eq!(c.get("b"), Some(2));
        assert_eq!(c.get("c"), Some(3));
        assert!(c.bytes() <= 10);
        c.insert("huge", 9, 11);
        assert_eq!(c.get("huge"), None);
        c.insert("b", 5, 1);
        assert_eq!(c.get("b"), Some(5));
        assert_eq!(c.bytes(), 5);
    }
}
