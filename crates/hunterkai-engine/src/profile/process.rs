//! What the operating system reports about a process's CPU time and memory.
//!
//! The engine reads these counters without running any program and without unsafe code, so
//! what it can report depends on the operating system:
//!
//! | Measure | Linux | macOS | Windows |
//! |---|---|---|---|
//! | CPU time of the engine process (every thread) | yes: `clock_gettime(CLOCK_PROCESS_CPUTIME_ID)` | yes: the same clock | no |
//! | CPU time of the worker processes | yes: `cutime` and `cstime` of `/proc/self/stat` (the children the engine has waited for), in clock ticks | no | no |
//! | Resident memory of the engine process, now and its peak so far | yes: `VmRSS` and `VmHWM` of `/proc/self/status` | no | no |
//! | Peak resident memory of each worker process | yes: `VmHWM` of `/proc/<pid>/status`, read while the worker is still running | no | no |
//!
//! macOS and Windows keep these counters behind system calls that only unsafe code (or a
//! binding the engine does not depend on) can make; there the profile says each measure is
//! unavailable, and wall times are still measured. Every reader here is total: a missing file,
//! a field that is absent or does not parse, or a value out of range gives `None`, never a
//! panic.

/// One reading of the engine process's counters. `None` where the operating system does not
/// report a counter (see the module docs) or the reading failed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sample {
    /// CPU time of the engine process, every thread, user and system, in nanoseconds.
    pub cpu_ns: Option<u64>,
    /// CPU time of the child processes the engine has waited for (the analysis workers, and
    /// Git in a diff scan), user and system, in nanoseconds.
    pub children_cpu_ns: Option<u64>,
    /// Resident memory of the engine process now, in bytes.
    pub rss_bytes: Option<u64>,
    /// The highest resident memory of the engine process so far, in bytes.
    pub peak_rss_bytes: Option<u64>,
}

/// How each measure is taken on this platform, or why it is not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sources {
    pub cpu: Result<&'static str, &'static str>,
    pub children_cpu: Result<&'static str, &'static str>,
    pub memory: Result<&'static str, &'static str>,
    pub worker_memory: Result<&'static str, &'static str>,
}

/// Why a counter is not read on this platform.
#[cfg_attr(
    any(target_os = "linux", target_os = "android"),
    allow(dead_code, reason = "Linux reports every counter")
)]
const NOT_REPORTED: &str = "this operating system keeps this counter behind system calls the \
                            engine does not make (it has no unsafe code)";

/// How each measure is taken on this platform.
pub fn sources() -> Sources {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        Sources {
            cpu: Ok("clock_gettime(CLOCK_PROCESS_CPUTIME_ID)"),
            children_cpu: Ok("/proc/self/stat cutime + cstime"),
            memory: Ok("/proc/self/status VmRSS and VmHWM"),
            worker_memory: Ok("/proc/<pid>/status VmHWM of each running worker"),
        }
    }
    #[cfg(target_vendor = "apple")]
    {
        Sources {
            cpu: Ok("clock_gettime(CLOCK_PROCESS_CPUTIME_ID)"),
            children_cpu: Err(NOT_REPORTED),
            memory: Err(NOT_REPORTED),
            worker_memory: Err(NOT_REPORTED),
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    {
        Sources {
            cpu: Err(NOT_REPORTED),
            children_cpu: Err(NOT_REPORTED),
            memory: Err(NOT_REPORTED),
            worker_memory: Err(NOT_REPORTED),
        }
    }
}

/// Read the engine process's counters. `children` also reads the CPU time of its children,
/// which costs one more file read on Linux; the flow stages, which start no process, skip it.
pub fn sample(children: bool) -> Sample {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let status = std::fs::read_to_string("/proc/self/status").ok();
        let children_cpu_ns = if children {
            std::fs::read_to_string("/proc/self/stat")
                .ok()
                .and_then(|s| parse_stat_times(&s))
                .and_then(|t| ticks_to_ns(t.cutime.saturating_add(t.cstime), clock_ticks()))
        } else {
            None
        };
        Sample {
            cpu_ns: process_cpu_ns(),
            children_cpu_ns,
            rss_bytes: status
                .as_deref()
                .and_then(|s| parse_status_bytes(s, "VmRSS")),
            peak_rss_bytes: status
                .as_deref()
                .and_then(|s| parse_status_bytes(s, "VmHWM")),
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = children;
        Sample {
            cpu_ns: process_cpu_ns(),
            ..Sample::default()
        }
    }
}

/// The peak resident memory of another process of this user (a running analysis worker), in
/// bytes, where the operating system reports it. A process that has ended (or crashed and not
/// been waited for yet) reports nothing.
pub fn peak_rss_of(pid: u32) -> Option<u64> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        std::fs::read_to_string(format!("/proc/{pid}/status"))
            .ok()
            .and_then(|s| parse_status_bytes(&s, "VmHWM"))
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = pid;
        None
    }
}

/// CPU time of this process, every thread, in nanoseconds.
fn process_cpu_ns() -> Option<u64> {
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    {
        use rustix::time::{ClockId, clock_gettime};
        let t = clock_gettime(ClockId::ProcessCPUTime);
        let secs = u64::try_from(t.tv_sec).ok()?;
        let nanos = u64::try_from(t.tv_nsec).ok()?;
        secs.checked_mul(1_000_000_000)?.checked_add(nanos)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    {
        None
    }
}

/// Clock ticks per second of the times in `/proc/<pid>/stat`.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn clock_ticks() -> u64 {
    rustix::param::clock_ticks_per_second()
}

/// `ticks` clock ticks in nanoseconds; `None` for a tick rate of zero or an overflow.
pub fn ticks_to_ns(ticks: u64, per_second: u64) -> Option<u64> {
    if per_second == 0 {
        return None;
    }
    let ns = u128::from(ticks) * 1_000_000_000 / u128::from(per_second);
    u64::try_from(ns).ok()
}

/// The CPU times of `/proc/<pid>/stat`, in clock ticks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatTimes {
    /// User time of the process.
    pub utime: u64,
    /// System time of the process.
    pub stime: u64,
    /// User time of the children it has waited for.
    pub cutime: u64,
    /// System time of the children it has waited for.
    pub cstime: u64,
}

/// Parse the CPU times of a `/proc/<pid>/stat` line: fields 14 to 17. The second field, the
/// command name in parentheses, may itself hold spaces and parentheses (a process names itself),
/// so the fields are counted after the last `)`.
pub fn parse_stat_times(text: &str) -> Option<StatTimes> {
    let after = text.get(text.rfind(')')? + 1..)?;
    // After the command come field 3 (state) onwards; utime is field 14, index 11 here.
    let mut fields = after.split_ascii_whitespace().skip(11);
    let mut next = || fields.next()?.parse::<u64>().ok();
    Some(StatTimes {
        utime: next()?,
        stime: next()?,
        cutime: next()?,
        cstime: next()?,
    })
}

/// A `key:   <n> kB` line of `/proc/<pid>/status`, in bytes.
pub fn parse_status_bytes(text: &str, key: &str) -> Option<u64> {
    let line = text.lines().find_map(|l| {
        let (k, rest) = l.split_once(':')?;
        (k == key).then_some(rest)
    })?;
    let mut parts = line.split_ascii_whitespace();
    let n: u64 = parts.next()?.parse().ok()?;
    match parts.next() {
        Some("kB") => n.checked_mul(1024),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_times_are_read_after_the_command_name() {
        let line = "4242 (hunterkai-engine) S 1 4242 4242 0 -1 4194560 1200 0 0 0 \
                    731 95 2210 340 20 0 9 0 12345 1000000 5000 18446744073709551615";
        assert_eq!(
            parse_stat_times(line),
            Some(StatTimes {
                utime: 731,
                stime: 95,
                cutime: 2210,
                cstime: 340
            })
        );
        // A command name with spaces and parentheses of its own.
        let odd = "7 (a) b (c d)) R 1 7 7 0 -1 0 0 0 0 0 5 6 7 8 20 0 1 0 1 1 1";
        assert_eq!(
            parse_stat_times(odd),
            Some(StatTimes {
                utime: 5,
                stime: 6,
                cutime: 7,
                cstime: 8
            })
        );
    }

    #[test]
    fn hostile_stat_lines_give_nothing() {
        for text in [
            "",
            "no parenthesis at all 1 2 3",
            "1 (x) S 1 2",
            "1 (x) S 1 2 3 4 5 6 7 8 9 10 -5 6 7 8",
            "1 (x) S 1 2 3 4 5 6 7 8 9 10 99999999999999999999999 6 7 8",
            "1 (x) S 1 2 3 4 5 6 7 8 9 10 11 12 13",
            "1 (x)",
        ] {
            assert_eq!(parse_stat_times(text), None, "{text:?}");
        }
    }

    #[test]
    fn status_lines_are_read_in_bytes() {
        let status = "Name:\thunterkai-engine\nVmPeak:\t  999 kB\nVmHWM:\t  204800 kB\n\
                      VmRSS:\t  102400 kB\nThreads:\t9\n";
        assert_eq!(parse_status_bytes(status, "VmHWM"), Some(204_800 * 1024));
        assert_eq!(parse_status_bytes(status, "VmRSS"), Some(102_400 * 1024));
        assert_eq!(parse_status_bytes(status, "VmSwap"), None);
        // Prefixes never match another key, and a missing or foreign unit gives nothing.
        assert_eq!(parse_status_bytes("VmHWMx:\t5 kB\n", "VmHWM"), None);
        assert_eq!(parse_status_bytes("VmHWM:\t5\n", "VmHWM"), None);
        assert_eq!(parse_status_bytes("VmHWM:\t5 MB\n", "VmHWM"), None);
        assert_eq!(parse_status_bytes("VmHWM:\t-5 kB\n", "VmHWM"), None);
        assert_eq!(
            parse_status_bytes("VmHWM:\t18446744073709551615 kB\n", "VmHWM"),
            None
        );
    }

    #[test]
    fn ticks_convert_without_overflow() {
        assert_eq!(ticks_to_ns(250, 100), Some(2_500_000_000));
        assert_eq!(ticks_to_ns(3, 0), None);
        assert_eq!(ticks_to_ns(u64::MAX, 1), None);
        assert_eq!(ticks_to_ns(u64::MAX, 1_000_000_000), Some(u64::MAX));
    }

    #[test]
    fn readings_match_what_the_platform_reports() {
        let s = sample(true);
        let src = sources();
        assert_eq!(s.cpu_ns.is_some(), src.cpu.is_ok());
        assert_eq!(s.peak_rss_bytes.is_some(), src.memory.is_ok());
        assert_eq!(s.rss_bytes.is_some(), src.memory.is_ok());
        assert_eq!(s.children_cpu_ns.is_some(), src.children_cpu.is_ok());
        if let (Some(now), Some(peak)) = (s.rss_bytes, s.peak_rss_bytes) {
            assert!(peak >= now && now > 0);
        }
        // This process is running, so its own peak is readable by id where peaks are reported.
        assert_eq!(
            peak_rss_of(std::process::id()).is_some(),
            src.worker_memory.is_ok()
        );
        assert_eq!(sample(false).children_cpu_ns, None);
    }

    #[test]
    fn cpu_time_never_goes_back() {
        let a = sample(false).cpu_ns;
        let mut x = 0u64;
        for i in 0..200_000u64 {
            x = x.wrapping_mul(31).wrapping_add(i);
        }
        std::hint::black_box(x);
        let b = sample(false).cpu_ns;
        if let (Some(a), Some(b)) = (a, b) {
            assert!(b >= a);
        }
    }
}
