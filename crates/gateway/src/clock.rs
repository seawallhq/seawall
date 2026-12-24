//! The clock of the gateway: the one place that reads the time of the tool's machine, and the one
//! conversion of a time to a day. `main.rs` takes the times of plans and of its answers from it,
//! and the day that `check_flow.rs` gives to the checks.
//!
//! With the feature `test-faults`, the environment variable `SEAWALL_TEST_NOW` sets the time, which
//! then stands still. A build without the feature has none of that code. Timeouts do not use this
//! module, so they follow the real time in both builds.

#[cfg(feature = "test-faults")]
use std::ffi::OsStr;
use std::fmt;
#[cfg(feature = "test-faults")]
use std::sync::OnceLock;
#[cfg(feature = "test-faults")]
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

/// The environment variable that sets the time.
#[cfg(feature = "test-faults")]
const VARIABLE: &str = "SEAWALL_TEST_NOW";

/// The time that [`set_from_env`] set.
#[cfg(feature = "test-faults")]
static SET: OnceLock<SystemTime> = OnceLock::new();

/// The current time, or the set time in a build with the feature `test-faults`.
pub fn now() -> SystemTime {
    #[cfg(feature = "test-faults")]
    if let Some(time) = SET.get() {
        return *time;
    }
    SystemTime::now()
}

/// Sets the time from `SEAWALL_TEST_NOW`. Without the variable, the time stays that of the machine.
/// `main` calls it once, before anything reads the time.
#[cfg(feature = "test-faults")]
pub fn set_from_env() -> Result<(), String> {
    if let Some(value) = std::env::var_os(VARIABLE) {
        let time = parse(&value)?;
        SET.get_or_init(|| time);
    }
    Ok(())
}

/// The time of a value of the variable.
#[cfg(feature = "test-faults")]
fn parse(value: &OsStr) -> Result<SystemTime, String> {
    value
        .to_str()
        .and_then(|text| protocol::plan_block::parse_utc(text).ok())
        .map(|secs| UNIX_EPOCH + Duration::from_secs(secs))
        .ok_or_else(|| format!("{VARIABLE} is not a UTC time in the form YYYY-MM-DDTHH:MM:SSZ"))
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

    #[cfg(feature = "test-faults")]
    #[test]
    fn the_set_time_has_one_form() {
        use std::os::unix::ffi::OsStrExt;

        for (text, secs) in [
            ("1970-01-01T00:00:00Z", 0),
            ("2028-02-29T00:00:00Z", 1_835_395_200),
            ("9999-12-31T23:59:59Z", 253_402_300_799),
        ] {
            let time = UNIX_EPOCH + Duration::from_secs(secs);
            assert_eq!(parse(OsStr::new(text)), Ok(time), "{text}");
        }
        let wrong: [&[u8]; 16] = [
            b"",
            b"2031-03-04",
            b"2031-03-04T05:06:07",
            b"2031-03-04t05:06:07z",
            b"2031-03-04 05:06:07Z",
            b"2031-03-04T05:06:07+00:00",
            b"2031-03-04T05:06:07.5Z",
            b" 2031-03-04T05:06:07Z",
            b"2031-03-04T05:06:07Z\n",
            b"2031-02-29T00:00:00Z",
            b"2031-13-01T00:00:00Z",
            b"2031-03-04T24:00:00Z",
            b"2031-03-04T05:06:60Z",
            b"1969-12-31T23:59:59Z",
            b"1930000000",
            b"2031-03-04T05:06:07\xff",
        ];
        for value in wrong {
            let value = OsStr::from_bytes(value);
            let message = "SEAWALL_TEST_NOW is not a UTC time in the form YYYY-MM-DDTHH:MM:SSZ";
            assert_eq!(parse(value), Err(message.into()), "{value:?}");
        }
    }
}
