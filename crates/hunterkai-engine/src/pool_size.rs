//! How many analysis workers a scan uses.
//!
//! A user who gives a number (`--threads`, [`ScanConfig::threads`]) gets it. Without one, a
//! worker for every core is the wrong answer for most repositories: each is a process that loads
//! the rules and compiles the code patterns of every language it meets before it is of any use,
//! and holds them until the scan has read the last file. So the number follows the work, the
//! bytes of the files to analyse, and never exceeds the cores.
//!
//! The number is where a scan starts. Bytes do not tell which files end their worker or hold it
//! for long, so when files do, the pool grows to the scan's threads ([`crate::supervisor`]): the
//! limits on restarts and on slow files leave out no more than with a worker for every core.
//! `docs/engine-design.md` ("How many workers") describes it too.

use hunterkai_core::config::ScanConfig;

use crate::scan::MAX_WORKERS;

/// Up to this many workers, each needs [`FIRST_BYTES`] of source; every other one [`MORE_BYTES`].
const FIRST: usize = 4;

/// Bytes of source that make up for the start of one of the first workers: they shorten the
/// wait for the whole scan, which is mostly the wait for the files.
const FIRST_BYTES: u64 = 1 << 20;

/// Bytes of source that make up for the start and the memory of every other worker: from there
/// on the flow analysis takes most of the time, and it starts when the last file is read.
const MORE_BYTES: u64 = 4 << 20;

/// The scan's threads: the user's number, otherwise one for each of the machine's `cores`.
pub fn threads(config: &ScanConfig, cores: usize) -> usize {
    config.threads.unwrap_or(cores).clamp(1, MAX_WORKERS)
}

/// The analysis workers a scan of `bytes` of source starts with: the user's number, otherwise what
/// the source keeps busy, at most one for each of the `cores`.
pub fn workers(config: &ScanConfig, cores: usize, bytes: u64) -> usize {
    let threads = threads(config, cores);
    if config.threads.is_some() {
        return threads;
    }
    let busy = |each: u64| usize::try_from(bytes.div_ceil(each)).unwrap_or(MAX_WORKERS);
    let workers = busy(FIRST_BYTES).min(FIRST).max(busy(MORE_BYTES));
    workers.clamp(1, threads)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1 << 20;

    #[test]
    fn a_number_the_user_gives_is_obeyed() {
        for given in [1, 3, 16, 64] {
            let config = ScanConfig {
                threads: Some(given),
                ..ScanConfig::default()
            };
            for bytes in [0, MIB, 1000 * MIB, u64::MAX] {
                assert_eq!(workers(&config, 8, bytes), given);
            }
            assert_eq!(threads(&config, 8), given);
        }
        let beyond = |n| ScanConfig {
            threads: Some(n),
            ..ScanConfig::default()
        };
        assert_eq!(workers(&beyond(0), 8, MIB), 1);
        assert_eq!(workers(&beyond(1000), 8, MIB), MAX_WORKERS);
    }

    #[test]
    fn without_a_number_the_workers_follow_the_source_up_to_the_cores() {
        let config = ScanConfig::default();
        let on = |cores, mib: u64| workers(&config, cores, mib * MIB);
        assert_eq!([on(16, 0), on(16, 1), on(16, 2)], [1, 1, 2]);
        assert_eq!([on(16, 4), on(16, 16), on(16, 17)], [4, 4, 5]);
        assert_eq!([on(16, 40), on(16, 400), on(2, 3)], [10, 16, 2]);
        assert_eq!([on(1, 400), on(2, 400), on(8, 400)], [1, 2, 8]);
        assert_eq!(workers(&config, 128, u64::MAX), MAX_WORKERS);
        assert_eq!(threads(&config, 128), MAX_WORKERS);
        assert_eq!(threads(&config, 0), 1);
    }
}
