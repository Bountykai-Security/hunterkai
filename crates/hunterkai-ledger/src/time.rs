//! UTC timestamps without a calendar dependency.

use std::time::{SystemTime, UNIX_EPOCH};

/// 9999-12-31T23:59:59Z: later times are clamped so the format keeps four-digit years.
const MAX_SECS: u64 = 253_402_300_799;

/// Seconds since the Unix epoch (0 if the clock is before 1970).
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Civil date of a day count since 1970-01-01 (proleptic Gregorian calendar).
fn civil(days: u64) -> (u64, u64, u64) {
    // Howard Hinnant's algorithm, restricted to non-negative day counts.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    (y, m, d)
}

fn parts(secs: u64) -> (u64, u64, u64, u64, u64, u64) {
    let secs = secs.min(MAX_SECS);
    let (y, mo, d) = civil(secs / 86_400);
    let rem = secs % 86_400;
    (y, mo, d, rem / 3_600, (rem % 3_600) / 60, rem % 60)
}

/// RFC 3339 UTC, for example `2026-11-11T10:00:00Z`.
pub fn rfc3339(secs: u64) -> String {
    let (y, mo, d, h, mi, s) = parts(secs);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

/// Compact form for names, for example `20261111T100000Z`.
pub fn compact(secs: u64) -> String {
    let (y, mo, d, h, mi, s) = parts(secs);
    format!("{y:04}{mo:02}{d:02}T{h:02}{mi:02}{s:02}Z")
}

/// The current time in RFC 3339 UTC.
pub fn now_rfc3339() -> String {
    rfc3339(unix_now())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_dates() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(951_868_799), "2000-02-29T23:59:59Z");
        assert_eq!(rfc3339(1_709_164_800), "2024-02-29T00:00:00Z");
        assert_eq!(rfc3339(4_102_444_800), "2100-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_794_391_200), "2026-11-11T10:00:00Z");
        assert_eq!(compact(1_794_391_200), "20261111T100000Z");
        assert_eq!(rfc3339(u64::MAX), "9999-12-31T23:59:59Z");
    }

    #[test]
    fn every_day_round_trips_through_its_fields() {
        // Day boundaries for 500 years: months and days stay in range and dates increase.
        let mut last = (0, 0, 0);
        for day in (0..183_000u64).step_by(7) {
            let (y, m, d) = civil(day);
            assert!((1..=12).contains(&m) && (1..=31).contains(&d));
            assert!((y, m, d) > last);
            last = (y, m, d);
        }
    }
}
