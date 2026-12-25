//! `apt_setting`: the value of a key from the output of `apt-config dump <key>`.
//!
//! No error holds a text of the output, because the value of a key of APT can hold a password.

use super::config::blank_url;
use super::{ParseError, lines};
use crate::tables::AptValue;

const FORM: ParseError = ParseError("apt-config printed an unexpected form");

/// The words that APT reads as yes, in any case.
const YES: [&str; 6] = ["yes", "true", "with", "on", "enable", "1"];
/// The words that APT reads as no, in any case.
const NO: [&str; 6] = ["no", "false", "without", "off", "disable", "0"];

/// The value of the key: `true` or `false` for a key that is a yes or a no, the text for any other,
/// or `unset`. APT compares keys without regard to case, and the last value counts. An empty value
/// is `unset`, as for APT. A user and a password in a URL are blanked.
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
    let is_one = |words: [&str; 6]| words.iter().any(|w| found.eq_ignore_ascii_case(w));
    match kind {
        AptValue::Text => Ok(blank_url(found)),
        AptValue::YesNo if is_one(YES) => Ok("true".to_string()),
        AptValue::YesNo if is_one(NO) => Ok("false".to_string()),
        // APT takes some other spellings, such as `01`, as yes, so none of them is a clean value.
        AptValue::YesNo => Err(ParseError(
            "the APT key has a value that is no plain yes or no",
        )),
    }
}
