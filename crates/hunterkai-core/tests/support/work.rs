//! What a piece of work costs, for tests that say that it is bounded. A test that limits the time
//! that passes fails on a busy machine, although nothing is wrong with the code. The test files
//! that use this one name its path in a `#[path]` attribute.

// Each test file uses a part of it.
#![allow(dead_code)]

use std::time::{Duration, Instant};

/// The time a processor has worked for this thread, which Linux gives in a file.
fn worked() -> Option<Duration> {
    let times = std::fs::read_to_string("/proc/thread-self/schedstat").ok()?;
    let nanos = times.split_whitespace().next()?.parse().ok()?;
    Some(Duration::from_nanos(nanos))
}

/// What a piece of work cost.
struct Cost {
    /// The time a processor worked for it, where the system says that.
    work: Option<Duration>,
    /// The time that passed. On a busy machine a thread also waits, and waiting is no work.
    clock: Duration,
}

/// Does `f`, which starts no thread, and says what it cost.
fn measured<T>(f: impl FnOnce() -> T) -> (T, Cost) {
    let (start, before) = (Instant::now(), worked());
    let made = f();
    // A thread that has just begun reads zero. After the work, zero means that the system does
    // not count, or that it was too little to be counted.
    let after = worked().filter(|w| !w.is_zero());
    let cost = Cost {
        work: after.zip(before).map(|(a, b)| a.saturating_sub(b)),
        clock: start.elapsed(),
    };
    (made, cost)
}

/// What `f`, which starts no thread, gives. It may cost `most`, and four times as much where the
/// time that passes is all there is to measure.
pub fn within<T>(most: Duration, f: impl FnOnce() -> T) -> T {
    let (made, cost) = measured(f);
    let (cost, most) = match cost.work {
        Some(work) => (work, most),
        None => (cost.clock, most * 4),
    };
    assert!(cost < most, "cost {cost:?}, more than {most:?}");
    eprintln!("cost {cost:?}, may cost {most:?}");
    made
}

/// Asserts that reading the text that `make` writes for `size` costs about as much as reading
/// eight texts for an eighth of it. Two costs are compared and none is limited, so neither a slow
/// machine nor a busy one decides the test.
pub fn assert_linear(what: &str, size: usize, make: impl Fn(usize) -> String, read: impl Fn(&str)) {
    let (large, small) = (make(size), make(size / 8));
    let cost = |f: &dyn Fn()| {
        let ((), cost) = measured(f);
        cost.work.unwrap_or(cost.clock)
    };
    // Work that grows with the square of the size would cost eight times as much in one text as in
    // eight. Other programs can only add to a cost, so the least of a few turns counts.
    let (mut one, mut eight) = (Duration::MAX, Duration::MAX);
    for _ in 0..5 {
        one = one.min(cost(&|| read(&large)));
        eight = eight.min(cost(&|| (0..8).for_each(|_| read(&small))));
        if one < eight * 3 {
            eprintln!("{what}: {one:?} in one text, {eight:?} in eight");
            return;
        }
    }
    panic!("{what}: size {size} costs {one:?} in one text and {eight:?} in eight");
}
