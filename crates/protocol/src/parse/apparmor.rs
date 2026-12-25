//! `apparmor`: the counts that `aa-status` prints.

use super::{ParseError, all_digits, decimal, lines};

/// What follows the number in each line that counts, in the order of the value.
const COUNTS: [&str; 3] = [
    " profiles are in enforce mode.",
    " profiles are in complain mode.",
    " processes are unconfined but have a profile defined.",
];

/// `enabled <profiles in enforce mode> <in complain mode> <unconfined processes with a profile>`.
/// Each count must be there once. A line that starts with a blank is the name of a profile or a
/// process, which can hold any text.
pub fn counts(text: &str) -> Result<String, ParseError> {
    let mut found = [None; 3];
    for line in lines(text).filter(|l| !l.starts_with([' ', '\t'])) {
        for (count, label) in found.iter_mut().zip(COUNTS) {
            let Some(number) = line.strip_suffix(label) else {
                continue;
            };
            if !all_digits(number) || count.replace(decimal(number)).is_some() {
                return Err(FORM);
            }
        }
    }
    let [Some(enforce), Some(complain), Some(unconfined)] = found else {
        return Err(FORM);
    };
    Ok(format!("enabled {enforce} {complain} {unconfined}"))
}

const FORM: ParseError = ParseError("aa-status printed an unexpected form");
