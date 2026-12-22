//! The clock of the gateway: the one place that reads the time of the tool's machine, and the one
//! conversion of a time to a day. `main.rs` takes the times of plans and of its answers from it,
//! and the day that `check_flow.rs` gives to the checks.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

/// The current time.
pub fn now() -> SystemTime {
    SystemTime::now()
}

/// The current time in seconds since 1970-01-01T00:00:00Z, and 0 before it.
pub fn unix_secs() -> u64 {
    now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// The current day in UTC, and 1970-01-01 before it.
pub fn today_utc() -> Date {
    Date::of(unix_secs())
}

/// A day in UTC. It prints as `YYYY-MM-DD`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Date {
    year: i64,
    month: i64,
    day: i64,
}

impl Date {
    /// The day of a time in seconds since 1970-01-01T00:00:00Z.
    pub fn of(secs: u64) -> Date {
        let days = (secs / 86_400) as i64;
        // Civil date from days since the epoch (Howard Hinnant's `civil_from_days`).
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = yoe + era * 400 + i64::from(month <= 2);
        Date { year, month, day }
    }
}

impl fmt::Display for Date {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_day_prints_as_year_month_and_day() {
        for (secs, day) in [
            (0, "1970-01-01"),
            (86_399, "1970-01-01"),
            (86_400, "1970-01-02"),
            // A leap day of a year that 400 divides, and the day after it.
            (951_868_799, "2000-02-29"),
            (951_868_800, "2000-03-01"),
            (1_709_164_800, "2024-02-29"),
            // The last second of a year and the first of the next.
            (1_798_761_599, "2026-12-31"),
            (1_798_761_600, "2027-01-01"),
            (1_797_508_800, "2026-12-17"),
        ] {
            assert_eq!(Date::of(secs).to_string(), day, "{secs}");
        }
    }

    #[test]
    fn today_is_the_day_of_the_clock() {
        // The day can change between two reads of the clock, and then the last two agree.
        let (before, today, after) = (Date::of(unix_secs()), today_utc(), Date::of(unix_secs()));
        assert!(today == before || today == after);
    }
}
