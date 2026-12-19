//! `ssh_password_login`: the output of `sshd -T` and the text of `/etc/ssh/sshd_config` with the
//! files its `Include` lines reach, as `fact_ssh_password_login`, `ssh_scan` and `ssh_include` of
//! the shell helper read them.
//!
//! The helper runs `sshd -T` and reads the files. It calls [`match_flags`] only when the global
//! `passwordauthentication` is `no`, as the shell does.

use super::{ParseError, fields, lines};

/// The deepest `Include` nesting that [`match_flags`] follows. The main file is depth 0.
pub const MAX_INCLUDE_DEPTH: usize = 16;

/// The global values of `sshd -T` that decide a password login.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Effective {
    /// `passwordauthentication yes`
    pub password: bool,
    /// `kbdinteractiveauthentication yes`
    pub kbd_interactive: bool,
    /// `usepam yes`
    pub use_pam: bool,
}

/// What the `Match` blocks of the configuration files can turn on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MatchFlags {
    /// A `Match` block sets `PasswordAuthentication yes`.
    pub password_yes: bool,
    /// A `Match` block sets `KbdInteractiveAuthentication yes`, or its old name
    /// `ChallengeResponseAuthentication yes`.
    pub kbd_yes: bool,
}

const SSHD_T_FORM: ParseError = ParseError(
    "sshd -T printed no single passwordauthentication, kbdinteractiveauthentication or usepam line",
);
const LINE_FORM: ParseError = ParseError("an sshd configuration line has an unexpected form");
const INCLUDE_IN_MATCH: ParseError = ParseError("an Include line inside a Match block");
const TOO_DEEP: ParseError = ParseError("Include lines nest too deep");

/// Reads the output of `sshd -T`. It must hold exactly one `passwordauthentication`, one
/// `kbdinteractiveauthentication` and one `usepam` line, each `yes` or `no`. Field 1 is the key
/// and field 2 the value.
pub fn effective(sshd_t: &str) -> Result<Effective, ParseError> {
    let (mut p, mut k, mut u) = ("", "", "");
    let (mut np, mut nk, mut nu) = (0, 0, 0);
    for line in lines(sshd_t) {
        let f = fields(line);
        let key = f.first().copied().unwrap_or("");
        let value = f.get(1).copied().unwrap_or("");
        match key {
            "passwordauthentication" => {
                p = value;
                np += 1;
            }
            "kbdinteractiveauthentication" => {
                k = value;
                nk += 1;
            }
            "usepam" => {
                u = value;
                nu += 1;
            }
            _ => {}
        }
    }
    let yes_no = |v: &str| match v {
        "yes" => Some(true),
        "no" => Some(false),
        _ => None,
    };
    match (np, nk, nu, yes_no(p), yes_no(k), yes_no(u)) {
        (1, 1, 1, Some(password), Some(kbd_interactive), Some(use_pam)) => Ok(Effective {
            password,
            kbd_interactive,
            use_pam,
        }),
        _ => Err(SSHD_T_FORM),
    }
}

/// Removes one pair of double quotes around the whole value.
fn unquote(v: &str) -> &str {
    if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
        &v[1..v.len() - 1]
    } else {
        v
    }
}

/// Scans the configuration text `main` of `/etc/ssh/sshd_config` and every file its `Include`
/// lines reach. `expand` gets an absolute pattern (a relative one is put under `/etc/ssh/` first)
/// and returns the texts of the files it matches, in glob order. A pattern that matches nothing
/// gives no text. The helper does the globbing and the reading.
///
/// The records of one file are handled in order, as `ssh_scan` does, so an `Include` before a bad
/// line is followed first. Per file: leading blanks and trailing blanks, tabs and `\r` are cut,
/// blank and `#` lines are skipped, and the keyword is `^[A-Za-z0-9]+`, lower-cased, followed by
/// `=` (with optional blanks) or by blanks and a value. `Match` starts the match part of the file,
/// which lasts to its end, as in sshd. An `Include` inside it is refused.
pub fn match_flags<F>(main: &str, mut expand: F) -> Result<MatchFlags, ParseError>
where
    F: FnMut(&str) -> Result<Vec<String>, ParseError>,
{
    let mut flags = MatchFlags::default();
    scan(main, 0, &mut expand, &mut flags)?;
    Ok(flags)
}

/// One record of a configuration line, as the awk program of `ssh_scan` prints it.
enum Record<'a> {
    None,
    Password,
    Kbd,
    /// The values of an `Include` line, then the error of a bad value after them, if any.
    Includes(Vec<&'a str>, Option<ParseError>),
}

/// Reads one line: the record it gives, with `in_match` updated, or the error of its form.
fn record<'a>(raw: &'a str, in_match: &mut bool) -> Result<Record<'a>, ParseError> {
    let line = raw
        .trim_start_matches([' ', '\t'])
        .trim_end_matches([' ', '\t', '\r']);
    if line.is_empty() || line.starts_with('#') {
        return Ok(Record::None);
    }
    let kw_len = line
        .bytes()
        .take_while(|c| c.is_ascii_alphanumeric())
        .count();
    if kw_len == 0 {
        return Err(LINE_FORM);
    }
    let kw = line[..kw_len].to_ascii_lowercase();
    let after = &line[kw_len..];
    let blanks = after.trim_start_matches([' ', '\t']);
    let rest = if let Some(v) = blanks.strip_prefix('=') {
        v.trim_start_matches([' ', '\t'])
    } else if blanks.len() < after.len() {
        blanks
    } else {
        return Err(LINE_FORM);
    };
    if rest.is_empty() {
        return Err(LINE_FORM);
    }
    match kw.as_str() {
        "match" => {
            *in_match = true;
            Ok(Record::None)
        }
        "include" => {
            if *in_match {
                return Err(INCLUDE_IN_MATCH);
            }
            let mut values = Vec::new();
            for v in fields(rest) {
                let v = unquote(v);
                if v.is_empty() || v.contains('"') {
                    // The values before this one are followed first, as the shell follows the
                    // records that the awk program printed before its error.
                    return Ok(Record::Includes(values, Some(LINE_FORM)));
                }
                values.push(v);
            }
            Ok(Record::Includes(values, None))
        }
        "passwordauthentication"
        | "kbdinteractiveauthentication"
        | "challengeresponseauthentication"
            if *in_match =>
        {
            let first = rest.split([' ', '\t']).next().unwrap_or("");
            if unquote(first).eq_ignore_ascii_case("yes") {
                Ok(if kw == "passwordauthentication" {
                    Record::Password
                } else {
                    Record::Kbd
                })
            } else {
                Ok(Record::None)
            }
        }
        _ => Ok(Record::None),
    }
}

fn scan<F>(
    text: &str,
    depth: usize,
    expand: &mut F,
    flags: &mut MatchFlags,
) -> Result<(), ParseError>
where
    F: FnMut(&str) -> Result<Vec<String>, ParseError>,
{
    if depth > MAX_INCLUDE_DEPTH {
        return Err(TOO_DEEP);
    }
    let mut in_match = false;
    for raw in lines(text) {
        match record(raw, &mut in_match)? {
            Record::None => {}
            Record::Password => flags.password_yes = true,
            Record::Kbd => flags.kbd_yes = true,
            Record::Includes(values, error) => {
                for v in values {
                    let pattern = if v.starts_with('/') {
                        v.to_string()
                    } else {
                        format!("/etc/ssh/{v}")
                    };
                    for included in expand(&pattern)? {
                        scan(&included, depth + 1, expand, flags)?;
                    }
                }
                if let Some(e) = error {
                    return Err(e);
                }
            }
        }
    }
    Ok(())
}

/// The fact's value: `enabled` when the global `passwordauthentication` is yes, when the global
/// triple is no, yes, yes (keyboard-interactive login through PAM asks for the password), when a
/// `Match` block sets `PasswordAuthentication yes`, or when one sets keyboard-interactive yes and
/// the global triple is no, no, yes (`UsePAM` is global only). `disabled` otherwise.
pub fn password_login(global: Effective, flags: MatchFlags) -> &'static str {
    let Effective {
        password,
        kbd_interactive,
        use_pam,
    } = global;
    if password
        || (kbd_interactive && use_pam)
        || flags.password_yes
        || (flags.kbd_yes && !kbd_interactive && use_pam)
    {
        "enabled"
    } else {
        "disabled"
    }
}
