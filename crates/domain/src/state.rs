//! The proof state of each domain, folded from the record.
//!
//! The state is computed, never stored. The caller hands the lines of the record to
//! [`Domains::add`] in their order, such as from `evidence::read_chain`.
//! docs/designs/domain_assessment.md, "Ownership proof" and "Record", gives the rules.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use serde_json::Value;

use crate::lookup::valid_name;
use crate::proof::{LAPSE, record_name, valid_token};

/// The domains that have a token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Domains {
    states: BTreeMap<String, DomainState>,
    /// The lapse interval.
    lapse: Duration,
}

impl Default for Domains {
    /// No domain, with the lapse interval [`LAPSE`].
    fn default() -> Self {
        Domains {
            states: BTreeMap::new(),
            lapse: LAPSE,
        }
    }
}

/// The proof state of one domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainState {
    pub token: String,
    /// The latest result with this token.
    pub latest: Option<ProofResult>,
    /// A failed proof came at least the lapse interval after the earliest failed one, with no good
    /// one since.
    pub lapsed: bool,
    /// The earliest time of the failed proofs since the latest good one, or since the token.
    failing_since: Option<i64>,
}

/// The result of one proof check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProofResult {
    /// In Unix seconds.
    pub time: i64,
    pub proved: bool,
}

/// A line that the fold does not accept. The caller then has no state, because a line that it cannot
/// read could change it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadLine {
    /// The number of the line in the record, when it has one.
    pub seq: Option<u64>,
    pub(crate) problem: &'static str,
}

impl fmt::Display for BadLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.seq {
            Some(seq) => write!(f, "record line {seq}: {}", self.problem),
            None => write!(f, "a record line without a `seq`: {}", self.problem),
        }
    }
}

impl std::error::Error for BadLine {}

impl Domains {
    /// No domain, with another lapse interval than [`LAPSE`].
    #[cfg(feature = "test-ranges")]
    pub fn with_lapse(lapse: Duration) -> Self {
        Domains {
            lapse,
            ..Domains::default()
        }
    }

    /// Adds the next line of the record. A line of another kind than `proof` changes nothing.
    pub fn add(&mut self, line: &Value) -> Result<(), BadLine> {
        self.fold(line).map_err(|problem| BadLine {
            seq: line["seq"].as_u64(),
            problem,
        })
    }

    /// The state of a domain, or `None` when it has no token.
    pub fn get(&self, domain: &str) -> Option<&DomainState> {
        self.states.get(domain)
    }

    fn fold(&mut self, line: &Value) -> Result<(), &'static str> {
        match line["kind"].as_str() {
            Some("proof") => {}
            Some(_) => return Ok(()),
            None => return Err("the kind is not a text"),
        }
        if line["inputs"]["method"] != "dns" {
            return Err("the proof method is not `dns`");
        }
        let domain = line["target"]
            .as_str()
            .filter(|domain| valid_name(&record_name(domain)))
            .ok_or("the target is not a domain")?;
        let time = line["time"]
            .as_str()
            .and_then(unix_time)
            .ok_or("the time has another form than YYYY-MM-DDTHH:MM:SSZ")?;
        match line["action"].as_str() {
            Some("domain_add") => {
                if !line["state"].is_null() {
                    return Err("a new token has a state");
                }
                let token = line["outputs"]["token"]
                    .as_str()
                    .filter(|token| valid_token(token))
                    .ok_or("the token is not 64 lower-case hex digits")?;
                // The results belong to the old token.
                let state = DomainState {
                    token: token.to_owned(),
                    latest: None,
                    lapsed: false,
                    failing_since: None,
                };
                self.states.insert(domain.to_owned(), state);
            }
            Some("domain_prove" | "daily" | "before_run") => {
                let proved = match line["state"].as_str() {
                    Some("proved") => true,
                    Some("not_proved") => false,
                    _ => return Err("the state is neither `proved` nor `not_proved`"),
                };
                let state = self.states.get_mut(domain);
                state
                    .ok_or("a proof result comes before the token of its domain")?
                    .add(ProofResult { time, proved }, self.lapse);
            }
            _ => return Err("the action of the proof line is not known"),
        }
        Ok(())
    }
}

impl DomainState {
    fn add(&mut self, result: ProofResult, lapse: Duration) {
        self.latest = Some(result);
        if result.proved {
            self.failing_since = None;
            self.lapsed = false;
            return;
        }
        // After a clock that was ahead, a later result can have the earliest time.
        let since = self.failing_since.unwrap_or(result.time).min(result.time);
        self.failing_since = Some(since);
        self.lapsed |= result.time.abs_diff(since) >= lapse.as_secs();
    }
}

/// The Unix seconds of a time in the form `YYYY-MM-DDTHH:MM:SSZ`, the only one that the gateway
/// writes.
fn unix_time(text: &str) -> Option<i64> {
    let bytes: &[u8; 20] = text.as_bytes().try_into().ok()?;
    let form = b"dddd-dd-ddTdd:dd:ddZ";
    let fits = bytes.iter().zip(form).all(|(byte, form)| match form {
        b'd' => byte.is_ascii_digit(),
        _ => byte == form,
    });
    if !fits {
        return None;
    }
    let number = |from: usize, to: usize| {
        let digits = bytes[from..to].iter();
        digits.fold(0, |sum, digit| sum * 10 + i64::from(digit - b'0'))
    };
    let (year, month, day) = (number(0, 4), number(5, 7), number(8, 10));
    let (hour, minute, second) = (number(11, 13), number(14, 16), number(17, 19));
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if !(1..=days_in_month).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    // A year that starts in March has its leap day at the end.
    let (year, month) = if month > 2 {
        (year, month - 3)
    } else {
        (year - 1, month + 9)
    };
    let leap_days = year.div_euclid(4) - year.div_euclid(100) + year.div_euclid(400);
    // 719,468 days lie between 1 March of the year 0 and 1 January 1970.
    let days = 365 * year + leap_days + (153 * month + 2) / 5 + day - 1 - 719_468;
    Some(((days * 24 + hour) * 60 + minute) * 60 + second)
}
