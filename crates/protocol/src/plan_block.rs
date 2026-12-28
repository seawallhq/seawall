//! The plan block: the eleven lines that an approver signs, built by the gateway at `fix_plan` and
//! checked by the helper before `apply`. "Approver-signed plans" of docs/designs/check_library.md
//! gives the form. The gateway, the command line and the helper share this one writer and parser.
//!
//! Like the parsers, this module asks no clock: the helper compares `not-after` with its own
//! clock, the arguments with its command line, and `recipe` with the checksum of its own recipe.
//! Nobody on a target can tell whether `finding` is true, so only its form is checked.

use std::fmt;

use crate::args::{
    valid_account_name, valid_check_id, valid_guard_delay, valid_plan_id, valid_port,
};
use crate::sshsig::valid_fingerprint;
use crate::steps::StepType;

/// The first line of a block of this version. No code reads a block of version 1, which had no
/// `finding` and no `recipe`.
pub const FIRST_LINE: &str = "seawall-plan 2";

/// The number of lines of a block, each of which ends in a line feed.
pub const LINES: usize = FIELDS.len() + 1;

/// The most bytes of a block.
pub const MAX_BLOCK: usize = 4096;

/// The last second that [`format_utc`] and [`parse_utc`] cover, 9999-12-31T23:59:59Z.
pub const MAX_TIME: u64 = 253_402_300_799;

/// The fields of the block after its first line, in their order.
const FIELDS: [&str; 10] = [
    "target",
    "host-key",
    "plan",
    "finding",
    "step",
    "args",
    "guard",
    "recipe",
    "not-after",
    "nonce",
];

/// The block does not have its form. The reason is always `plan_malformed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlanError;

impl PlanError {
    /// The refusal reason, `plan_malformed`.
    pub fn reason(self) -> &'static str {
        "plan_malformed"
    }
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason())
    }
}

impl std::error::Error for PlanError {}

/// The finding that a plan fixes, as the approver reads and signs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// The check id: [`valid_check_id`].
    pub check: String,
    /// The account or the port that the check found: [`valid_account_name`] or [`valid_port`].
    /// `None` for a check with one finding for each target.
    pub item: Option<String>,
}

impl Finding {
    /// The finding of the text `<check id>` or `<check id> <item>`.
    fn parse(text: &str) -> Result<Self, PlanError> {
        let (check, item) = match text.split_once(' ') {
            Some((check, item)) => (check, Some(item)),
            None => (text, None),
        };
        let valid = valid_check_id(check)
            && item.is_none_or(|item| valid_account_name(item) || valid_port(item));
        valid
            .then(|| Self {
                check: check.to_string(),
                item: item.map(str::to_string),
            })
            .ok_or(PlanError)
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.check)?;
        match &self.item {
            Some(item) => write!(f, " {item}"),
            None => Ok(()),
        }
    }
}

/// A plan block, its fields as values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanBlock {
    /// The target name: [`valid_target_name`].
    pub target: String,
    /// The SHA-256 fingerprint of the target's pinned host key, as `ssh-keygen -l` prints it.
    pub host_key: String,
    /// The plan id: [`valid_plan_id`].
    pub plan_id: String,
    /// The finding that the plan fixes.
    pub finding: Finding,
    /// The step type, one that the helper performs: [`StepType::implemented`].
    pub step: StepType,
    /// The parameter words of the step, which pass [`StepType::check_words`]. Empty for a step
    /// that takes none, written `-`.
    pub args: Vec<String>,
    /// The guard delay in seconds: [`valid_guard_delay`]. `None` for a step that has no guard
    /// delay, written `-`.
    pub guard: Option<u64>,
    /// The checksum of the recipe of the step, 64 lower-case hexadecimal digits:
    /// [`crate::recipe::checksum_of`].
    pub recipe: String,
    /// The plan's expiry, in Unix seconds, written as a UTC time.
    pub not_after: u64,
    /// 32 lower-case hexadecimal digits from the gateway's random source.
    pub nonce: String,
}

impl PlanBlock {
    /// The block's bytes: [`LINES`] lines, each ending in a line feed. An error when a field does not
    /// have its form, so that no block is written that [`PlanBlock::parse`] refuses.
    pub fn to_bytes(&self) -> Result<Vec<u8>, PlanError> {
        let args = if self.args.is_empty() {
            "-".to_string()
        } else {
            self.args.join(" ")
        };
        let guard = self
            .guard
            .map_or_else(|| "-".to_string(), |g| g.to_string());
        let text = format!(
            "{FIRST_LINE}\ntarget {}\nhost-key {}\nplan {}\nfinding {}\nstep {}\nargs {args}\nguard {guard}\nrecipe {}\nnot-after {}\nnonce {}\n",
            self.target,
            self.host_key,
            self.plan_id,
            self.finding,
            self.step.name(),
            self.recipe,
            format_utc(self.not_after)?,
            self.nonce,
        );
        // Parsing the text back checks every field, and a field with a line feed or a space
        // in it cannot come back equal.
        if Self::parse(text.as_bytes())? != *self {
            return Err(PlanError);
        }
        Ok(text.into_bytes())
    }

    /// The block of these bytes, if they have the form exactly: printable ASCII and line
    /// feeds, at most [`MAX_BLOCK`] bytes, [`LINES`] lines each ending in a line feed, the fields in
    /// their order, each name and value separated by one space.
    pub fn parse(bytes: &[u8]) -> Result<Self, PlanError> {
        let [
            target,
            host_key,
            plan_id,
            finding,
            step,
            args,
            guard,
            recipe,
            not_after,
            nonce,
        ] = field_values(bytes, FIRST_LINE, FIELDS)?;
        let step = StepType::implemented(step).ok_or(PlanError)?;
        let args: Vec<&str> = if args == "-" {
            Vec::new()
        } else {
            args.split(' ').collect()
        };
        let valid = valid_target_name(target)
            && valid_fingerprint(host_key)
            && valid_plan_id(plan_id)
            && step.check_words(&args).is_ok()
            && (guard == "-" || valid_guard_delay(guard))
            && lower_hex(recipe, 64)
            && valid_nonce(nonce);
        if !valid {
            return Err(PlanError);
        }
        Ok(Self {
            target: target.to_string(),
            host_key: host_key.to_string(),
            plan_id: plan_id.to_string(),
            finding: Finding::parse(finding)?,
            step,
            args: args.into_iter().map(str::to_string).collect(),
            guard: if guard == "-" {
                None
            } else {
                Some(guard.parse().map_err(|_| PlanError)?)
            },
            recipe: recipe.to_string(),
            not_after: parse_utc(not_after)?,
            nonce: nonce.to_string(),
        })
    }
}

/// The values of a signed block's fields, in the order of `names`: the framing that every kind of
/// block shares. The bytes are printable ASCII and line feeds, at most [`MAX_BLOCK`] of them. The
/// first line is `first_line`, and then comes one line for each name, with one space between the name
/// and its value. Each line ends in a line feed.
pub(crate) fn field_values<'a, const N: usize>(
    bytes: &'a [u8],
    first_line: &str,
    names: [&str; N],
) -> Result<[&'a str; N], PlanError> {
    if bytes.len() > MAX_BLOCK
        || !bytes
            .iter()
            .all(|&c| c == b'\n' || (0x20..=0x7e).contains(&c))
    {
        return Err(PlanError);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| PlanError)?;
    let lines: Vec<&str> = text
        .strip_suffix('\n')
        .ok_or(PlanError)?
        .split('\n')
        .collect();
    let [first, rest @ ..] = lines.as_slice() else {
        return Err(PlanError);
    };
    if *first != first_line || rest.len() != N {
        return Err(PlanError);
    }
    let mut values = [""; N];
    for ((value, line), name) in values.iter_mut().zip(rest).zip(names) {
        *value = line
            .strip_prefix(name)
            .and_then(|v| v.strip_prefix(' '))
            .filter(|v| !v.is_empty() && !v.starts_with(' ') && !v.ends_with(' '))
            .ok_or(PlanError)?;
    }
    Ok(values)
}

/// A target name: `^[a-z0-9][a-z0-9.-]{0,62}$`, the form of the gateway's scope file.
pub fn valid_target_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-')
}

/// A nonce: 32 lower-case hexadecimal digits.
pub fn valid_nonce(s: &str) -> bool {
    lower_hex(s, 32)
}

/// Whether the text is `len` lower-case hexadecimal digits.
pub(crate) fn lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// The UTC time of the Unix seconds, `YYYY-MM-DDTHH:MM:SSZ`. An error after [`MAX_TIME`].
pub fn format_utc(seconds: u64) -> Result<String, PlanError> {
    if seconds > MAX_TIME {
        return Err(PlanError);
    }
    let days = seconds / 86_400;
    let rest = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest / 60 % 60,
        rest % 60
    ))
}

/// The Unix seconds of a UTC time `YYYY-MM-DDTHH:MM:SSZ` from 1970-01-01T00:00:00Z to
/// 9999-12-31T23:59:59Z: a real date, with leap years, hour 0 to 23, minute and second 0 to 59.
pub fn parse_utc(s: &str) -> Result<u64, PlanError> {
    let b = s.as_bytes();
    let form = b.len() == 20
        && b.iter().enumerate().all(|(i, &c)| match i {
            4 | 7 => c == b'-',
            10 => c == b'T',
            13 | 16 => c == b':',
            19 => c == b'Z',
            _ => c.is_ascii_digit(),
        });
    if !form {
        return Err(PlanError);
    }
    let number = |from: usize, to: usize| -> u64 {
        b[from..to]
            .iter()
            .fold(0, |n, &c| n * 10 + u64::from(c - b'0'))
    };
    let (year, month, day) = (number(0, 4), number(5, 7), number(8, 10));
    let (hour, minute, second) = (number(11, 13), number(14, 16), number(17, 19));
    let valid = year >= 1970
        && (1..=12).contains(&month)
        && (1..=days_in_month(year, month)).contains(&day)
        && hour < 24
        && minute < 60
        && second < 60;
    if !valid {
        return Err(PlanError);
    }
    Ok(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second)
}

fn is_leap(year: u64) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

fn days_in_month(year: u64, month: u64) -> u64 {
    match month {
        2 if is_leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// The days since 1970-01-01 of a date from 1970 on, by Howard Hinnant's `days_from_civil`, with
/// years that start on 1 March so that the leap day is the last day of a year.
fn days_from_civil(year: u64, month: u64, day: u64) -> u64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y / 400;
    let yoe = y % 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The date of the days since 1970-01-01, by Howard Hinnant's `civil_from_days`.
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = era * 400 + yoe + u64::from(month <= 2);
    (year, month, day)
}
