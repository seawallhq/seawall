//! `apt_setting`: the value of a key from the output of `apt-config dump <key>`.
//!
//! No error holds a text of the output, because the value of a key of APT can hold a password.

use super::config::blank_url;
use super::{ParseError, all_digits, lines};
use crate::tables::AptValue;

const FORM: ParseError = ParseError("apt-config printed an unexpected form");

/// The words that APT reads as yes, in any case.
const YES: [&str; 6] = ["yes", "true", "with", "on", "enable", "1"];
/// The words that APT reads as no, in any case.
const NO: [&str; 6] = ["no", "false", "without", "off", "disable", "0"];

/// Whether APT reads the text as yes or as no, or `None` for any other text. APT takes some other
/// spellings, such as `01`, as yes, so a caller never takes `None` for a no.
pub(super) fn yes_or_no(text: &[u8]) -> Option<bool> {
    let is_one = |words: [&str; 6]| {
        let mut words = words.iter();
        words.any(|word| text.eq_ignore_ascii_case(word.as_bytes()))
    };
    if is_one(YES) {
        Some(true)
    } else if is_one(NO) {
        Some(false)
    } else {
        None
    }
}

/// The value of the key: `true` or `false` for a key that is a yes or a no, a number without leading
/// zeros or a word of letters for a key that is a number, the text for any other, or `unset`. APT
/// compares keys without regard to case, and the last value counts. An empty value is `unset`, as for
/// APT. A user and a password in a URL are blanked.
pub fn setting(key: &str, kind: AptValue, text: &str) -> Result<String, ParseError> {
    let mut found = "";
    for line in lines(text).filter(|l| !l.is_empty()) {
        let (name, rest) = line.split_once(' ').ok_or(FORM)?;
        let value = rest.strip_prefix('"').and_then(|r| r.strip_suffix("\";"));
        let value = value.ok_or(FORM)?;
        if name.eq_ignore_ascii_case(key) {
            found = value;
        }
    }
    if found.is_empty() {
        return Ok("unset".to_string());
    }
    match kind {
        AptValue::Text => Ok(blank_url(found)),
        AptValue::YesNo => match yes_or_no(found.as_bytes()) {
            Some(yes) => Ok(yes.to_string()),
            None => Err(ParseError(
                "the APT key has a value that is no plain yes or no",
            )),
        },
        // The shell of `apt.systemd.daily` compares the value with 0. The comparison fails for a word,
        // also for `false`, and the script goes on as for any number but 0. The shell also takes a sign
        // and a blank before the digits, so none of those is a clean value.
        AptValue::Number if found.bytes().all(|b| b.is_ascii_alphabetic()) => Ok(found.to_string()),
        AptValue::Number => Some(found)
            .filter(|text| all_digits(text))
            .and_then(|text| text.parse::<i64>().ok())
            .map(|number| number.to_string())
            .ok_or(ParseError(
                "the APT key has a value that is no plain number or word",
            )),
    }
}
