//! `account_state`: the outputs of `passwd -S <name>` and `getent shadow <name>`, as
//! `fact_account_state` and `account_expiry` of the shell helper read them.
//!
//! The helper reads whether the account exists from the exit code of `getent passwd` (`absent` on
//! exit 2), runs the two commands and asks the clock. Field 2 of the shadow line, the password
//! hash, is never copied into a value or an error of this module (design rule 3: no fact prints
//! a secret).

use super::{ParseError, all_digits, fields, lines};

/// The status letter of `passwd -S`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Letter {
    /// `L`: the password is locked.
    L,
    /// `P`: the account has a usable password.
    P,
    /// `NP`: the account has no password.
    Np,
}

/// Reads the output of `passwd -S <name>`: exactly one line, at least 2 fields, field 1 equal to
/// `name`, field 2 `L`, `P` or `NP`.
pub fn status_letter(passwd_s: &str, name: &str) -> Result<Letter, ParseError> {
    let mut count = 0;
    let mut letter = "";
    for line in lines(passwd_s) {
        count += 1;
        let f = fields(line);
        if count == 1 && f.len() >= 2 && f[0] == name {
            letter = f[1];
        }
    }
    match (count, letter) {
        (1, "L") => Ok(Letter::L),
        (1, "P") => Ok(Letter::P),
        (1, "NP") => Ok(Letter::Np),
        _ => Err(ParseError("passwd -S printed an unexpected form")),
    }
}

/// Reads the output of `getent shadow <name>`: exactly one line of 9 `:`-separated fields, field 1
/// equal to `name`, field 8 empty (`None`, never expires) or 1 to 9 ASCII digits, the day after
/// 1970-01-01 on which the account expires. More than 9 digits is a date after the year 4700,
/// which the shell's `[ -ge ]` refuses.
pub fn expiry(getent_shadow: &str, name: &str) -> Result<Option<u64>, ParseError> {
    const FORM: ParseError = ParseError("cannot read the expiry date");
    let mut count = 0;
    let mut field8 = None;
    for line in lines(getent_shadow) {
        count += 1;
        // awk -F: reads an empty line as no field.
        let f: Vec<&str> = if line.is_empty() {
            Vec::new()
        } else {
            line.split(':').collect()
        };
        if count == 1 && f.len() == 9 && f[0] == name {
            field8 = Some(f[7]);
        }
    }
    let field = match (count, field8) {
        (1, Some(field)) => field,
        _ => return Err(FORM),
    };
    if field.is_empty() {
        return Ok(None);
    }
    if !all_digits(field) || field.len() > 9 {
        return Err(FORM);
    }
    field.parse().map(Some).map_err(|_| FORM)
}

/// The fact's value for an account that exists: `locked` when the letter is `L` and the expiry is
/// at least 1 and at most `today` (days since 1970-01-01), else `unlocked`. An empty expiry and 0
/// count as never: pam_unix refuses a login for 0, but shadow(5) says that 0 can mean "never", so
/// the fact errs toward a finding.
pub fn account_state(letter: Letter, expiry: Option<u64>, today: u64) -> &'static str {
    match (letter, expiry) {
        (Letter::L, Some(e)) if e >= 1 && today >= e => "locked",
        _ => "unlocked",
    }
}
