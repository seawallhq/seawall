//! The facts of the SSH server, from the output of `sshd -T` and the text of
//! `/etc/ssh/sshd_config` with the files its `Include` lines reach: `ssh_password_login`, as
//! `fact_ssh_password_login`, `ssh_scan` and `ssh_include` of the shell helper read it,
//! `sshd_option` ([`option`]) and `sshd_match_keywords` ([`match_keywords`]). For `sshd_host_keys`,
//! [`host_keys`] gives the paths.
//!
//! The helper runs `sshd -T` and reads the files. It calls [`match_flags`] only when the global
//! `passwordauthentication` is `no`, as the shell does.

use std::collections::BTreeSet;

use super::{ParseError, fields, lines};
use crate::args::valid_sshd_keyword;
use crate::facts::Fact;

/// The deepest `Include` nesting that [`match_flags`] and [`match_keywords`] follow. The main file
/// is depth 0.
pub const MAX_INCLUDE_DEPTH: usize = 16;

/// The most `Include` patterns and included files together that one scan follows. Files that include
/// each other several times would otherwise make a few files very long to read.
pub const MAX_INCLUDES: usize = 1024;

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
    /// A `Match` block sets `KbdInteractiveAuthentication yes`, or the same under one of its old
    /// names, `ChallengeResponseAuthentication` and `SKeyAuthentication`.
    pub kbd_yes: bool,
}

const SSHD_T_FORM: ParseError = ParseError(
    "sshd -T printed no single passwordauthentication, kbdinteractiveauthentication or usepam line",
);
const NO_DUMP: ParseError = ParseError("sshd -T printed no port line");
const OPTION_FORM: ParseError = ParseError("sshd -T printed a line of the keyword with no value");
const OPTION_UNSET: ParseError =
    ParseError("the value of the keyword is a word that reads as not set");
const HOST_KEY_FORM: ParseError =
    ParseError("sshd -T printed a hostkey line with no absolute path");
const LINE_FORM: ParseError = ParseError("an sshd configuration line has an unexpected form");
const INCLUDE_IN_MATCH: ParseError = ParseError("an Include line inside a Match block");
const TOO_DEEP: ParseError = ParseError("Include lines nest too deep");
const TOO_MANY: ParseError = ParseError("Include lines name too many files");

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

/// The keywords whose value never leaves the target, because it can hold a credential: the value of
/// an environment variable, or the arguments of a command.
const SECRET_KEYWORDS: [&str; 5] = [
    "setenv",
    "forcecommand",
    "authorizedkeyscommand",
    "authorizedprincipalscommand",
    "subsystem",
];

/// The keywords that list users and groups. `sshd -T` prints no line for an empty list, so the word
/// `none` is the name of a user or a group there.
const NAME_LISTS: [&str; 4] = ["allowusers", "allowgroups", "denyusers", "denygroups"];

/// The value of `sshd_option`: the text after the keyword on each line of `sshd -T` whose first
/// field is `keyword`, one value per line in the order of the output, or `unset` when no line has
/// it. A keyword of [`SECRET_KEYWORDS`] gives `set` in place of its value, and keeps `none`.
///
/// Refused: an output with no `port` line, which is no output of `sshd -T`, a line of the keyword
/// with no value, and a value that would read as not set although it is set: one of the unset words
/// of the fact. `none` is refused only for a keyword of [`NAME_LISTS`], because `sshd -T` prints it
/// for a string with no value, such as `banner none`.
pub fn option(sshd_t: &str, keyword: &str) -> Result<String, ParseError> {
    let mut dump = false;
    let mut values = Vec::new();
    for line in lines(sshd_t) {
        let line = line.trim_matches([' ', '\t']);
        let (key, value) = line.split_once([' ', '\t']).unwrap_or((line, ""));
        dump |= key == "port";
        if key == keyword {
            values.push(value.trim_start_matches([' ', '\t']));
        }
    }
    if !dump {
        return Err(NO_DUMP);
    }
    if values.is_empty() {
        return Ok("unset".to_string());
    }
    if values.contains(&"") {
        return Err(OPTION_FORM);
    }
    if SECRET_KEYWORDS.contains(&keyword) {
        let none = values.iter().all(|v| *v == "none");
        return Ok(if none { "none" } else { "set" }.to_string());
    }
    let names = NAME_LISTS.contains(&keyword);
    let unset_words = Fact::SshdOption.value_form().unset_words();
    if values
        .iter()
        .any(|v| unset_words.contains(v) && (names || *v != "none"))
    {
        return Err(OPTION_UNSET);
    }
    Ok(values.join("\n"))
}

/// The paths of the `hostkey` lines of `sshd -T`, as bytes, in the order of the output and with its
/// repeats. sshd prints a path with no quotes and no escapes, so all that follows the blank is the
/// path. It lists its default keys also when their files do not exist.
///
/// sshd puts its working directory and a `/` before a relative path, so in `/` the path `keys/k`
/// prints as `//keys/k`: a run of `/` at the start is one `/` here. `HostKey none` prints as
/// `(null)`, and names no file.
///
/// Refused: an output with no `port` line, which is no output of `sshd -T`, and any other value that
/// does not start with `/`.
pub fn host_keys(sshd_t: &[u8]) -> Result<Vec<Vec<u8>>, ParseError> {
    let mut dump = false;
    let mut paths = Vec::new();
    for line in sshd_t.split(|&byte| byte == b'\n') {
        dump |= line.starts_with(b"port ");
        let value = match line.strip_prefix(b"hostkey") {
            Some([b' ', value @ ..]) => value,
            Some([]) => return Err(HOST_KEY_FORM),
            // Another keyword, such as `hostkeyagent`.
            _ => continue,
        };
        if matches!(value, b"(null)" | b"none") {
            continue;
        }
        let slashes = value.iter().take_while(|&&byte| byte == b'/').count();
        if slashes == 0 {
            return Err(HOST_KEY_FORM);
        }
        paths.push(value[slashes - 1..].to_vec());
    }
    if dump { Ok(paths) } else { Err(NO_DUMP) }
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
/// line is followed first. Per file: blanks, tabs and `\r` are cut at both ends, and a form feed at the end,
/// blank and `#` lines are skipped, and the keyword is `^[A-Za-z0-9]+`, lower-cased, followed by
/// `=` (with optional blanks) or by blanks and a value. `Match` starts the match part of the file,
/// which lasts to its end, as in sshd. An `Include` inside it is refused. So are includes that nest
/// deeper than [`MAX_INCLUDE_DEPTH`], and more than [`MAX_INCLUDES`] patterns and files in all. An
/// old name of a keyword counts as its new name. The shell did not read `SKeyAuthentication`.
pub fn match_flags<F>(main: &str, mut expand: F) -> Result<MatchFlags, ParseError>
where
    F: FnMut(&str) -> Result<Vec<String>, ParseError>,
{
    let mut flags = MatchFlags::default();
    scan(main, 0, &mut 0, &mut expand, &mut |keyword, rest| {
        let first = rest.split([' ', '\t']).next().unwrap_or("");
        if unquote(first).eq_ignore_ascii_case("yes") {
            match newer_name(keyword) {
                "passwordauthentication" => flags.password_yes = true,
                "kbdinteractiveauthentication" => flags.kbd_yes = true,
                _ => {}
            }
        }
    })?;
    Ok(flags)
}

/// The old names that sshd takes in a `Match` block, each with its name in newer OpenSSH releases.
/// OpenSSH 8.2 and 8.4 refuse `SKeyAuthentication` there, and their `sshd -T` still prints the last
/// two old names. OpenSSH 8.2 and 8.4 also refuse `ChallengeResponseAuthentication` in a `Match`
/// block.
const OLD_NAMES: [(&str, &str); 4] = [
    (
        "challengeresponseauthentication",
        "kbdinteractiveauthentication",
    ),
    ("skeyauthentication", "kbdinteractiveauthentication"),
    ("pubkeyacceptedkeytypes", "pubkeyacceptedalgorithms"),
    ("hostbasedacceptedkeytypes", "hostbasedacceptedalgorithms"),
];

/// The name of a lower-case keyword in newer OpenSSH releases: that of [`OLD_NAMES`] for an old
/// name, and the keyword itself for any other.
fn newer_name(keyword: &str) -> &str {
    OLD_NAMES
        .iter()
        .find(|(old, _)| *old == keyword)
        .map_or(keyword, |(_, name)| *name)
}

/// The value of `sshd_match_keywords`: the lower-case keyword of each line inside a `Match` block,
/// one per line, sorted, each once, or `none`. An old name gives the name of newer OpenSSH
/// releases, on every release.
/// The value holds no value of an option and no condition of a `Match` line.
///
/// `main`, `expand` and the rules of the scan are those of [`match_flags`]. A keyword in a `Match`
/// block that is not a [`valid_sshd_keyword`], or is the word `none`, is refused: sshd has no such
/// keyword, and `none` would read as no keyword.
pub fn match_keywords<F>(main: &str, mut expand: F) -> Result<String, ParseError>
where
    F: FnMut(&str) -> Result<Vec<String>, ParseError>,
{
    let mut keywords = BTreeSet::new();
    scan(main, 0, &mut 0, &mut expand, &mut |keyword, _| {
        keywords.insert(newer_name(keyword).to_string());
    })?;
    if keywords
        .iter()
        .any(|k| k == "none" || !valid_sshd_keyword(k))
    {
        return Err(LINE_FORM);
    }
    if keywords.is_empty() {
        return Ok("none".to_string());
    }
    Ok(keywords.into_iter().collect::<Vec<_>>().join("\n"))
}

/// One record of a configuration line, as the awk program of `ssh_scan` prints it.
enum Record<'a> {
    None,
    /// A line inside a `Match` block: its lower-case keyword and the text after it.
    InMatch(String, &'a str),
    /// The values of an `Include` line, then the error of a bad value after them, if any.
    Includes(Vec<&'a str>, Option<ParseError>),
}

/// The blanks of `sshd` at the start of a line and after a keyword. Between two values, only the first two are.
const BLANKS: [char; 3] = [' ', '\t', '\r'];

/// A line without what `sshd` cuts from it: a form feed goes only at the end. `None` for a line with a NUL, because
/// `sshd` ends it there and joins the next one to it.
fn trimmed(raw: &str) -> Option<&str> {
    let line = raw
        .trim_start_matches(BLANKS)
        .trim_end_matches([' ', '\t', '\r', '\x0c']);
    (!raw.contains('\0')).then_some(line)
}

/// The values after a keyword: after blanks, after one `=`, or after both. `None` when none of them is there.
fn after_keyword(after: &str) -> Option<&str> {
    let blanks = after.trim_start_matches(BLANKS);
    match blanks.strip_prefix('=') {
        Some(values) => Some(values.trim_start_matches(BLANKS)),
        None => (blanks.len() < after.len()).then_some(blanks),
    }
}

/// The values of a line, still with their quotes. `sshd` ends them at a word that starts with `#`.
fn values(text: &str) -> impl Iterator<Item = &str> {
    fields(text)
        .into_iter()
        .take_while(|word| !word.starts_with('#'))
}

/// Reads one line: the record it gives, with `in_match` updated, or the error of its form.
fn record<'a>(raw: &'a str, in_match: &mut bool) -> Result<Record<'a>, ParseError> {
    let line = trimmed(raw).ok_or(LINE_FORM)?;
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
    let rest = after_keyword(&line[kw_len..]).ok_or(LINE_FORM)?;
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
            let mut patterns = Vec::new();
            for v in values(rest) {
                let v = unquote(v);
                if v.is_empty() || v.contains(['"', '\'']) {
                    // The values before this one are followed first, as the shell follows the
                    // records that the awk program printed before its error.
                    return Ok(Record::Includes(patterns, Some(LINE_FORM)));
                }
                patterns.push(v);
            }
            // sshd refuses a line with no value.
            let error = patterns.is_empty().then_some(LINE_FORM);
            Ok(Record::Includes(patterns, error))
        }
        _ if *in_match => Ok(Record::InMatch(kw, rest)),
        _ => Ok(Record::None),
    }
}

/// Scans one file and the files that it includes, and hands each line inside a `Match` block to
/// `in_match_line`: its lower-case keyword and the text after it. `includes` counts the patterns and
/// the files of the whole scan.
fn scan<F>(
    text: &str,
    depth: usize,
    includes: &mut usize,
    expand: &mut F,
    in_match_line: &mut dyn FnMut(&str, &str),
) -> Result<(), ParseError>
where
    F: FnMut(&str) -> Result<Vec<String>, ParseError>,
{
    if depth > MAX_INCLUDE_DEPTH {
        return Err(TOO_DEEP);
    }
    let count = |includes: &mut usize| {
        *includes += 1;
        if *includes > MAX_INCLUDES {
            Err(TOO_MANY)
        } else {
            Ok(())
        }
    };
    let mut in_match = false;
    for raw in lines(text) {
        match record(raw, &mut in_match)? {
            Record::None => {}
            Record::InMatch(keyword, rest) => in_match_line(&keyword, rest),
            Record::Includes(values, error) => {
                for v in values {
                    let pattern = if v.starts_with('/') {
                        v.to_string()
                    } else {
                        format!("/etc/ssh/{v}")
                    };
                    count(includes)?;
                    for included in expand(&pattern)? {
                        count(includes)?;
                        scan(&included, depth + 1, includes, expand, in_match_line)?;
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

/// The places that a configuration text makes sshd open.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Opened {
    /// The patterns of the `Include` lines, each absolute.
    pub includes: Vec<String>,
    /// The paths of the `HostKey` lines, each absolute.
    pub host_keys: Vec<String>,
    /// The paths of the `HostCertificate` lines, each absolute.
    pub certificates: Vec<String>,
    /// Whether every line could be read. With a line that could not, sshd may open another place too.
    pub whole: bool,
}

/// The places that one configuration text names, also inside a `Match` block and after a line with an error.
/// It judges no line: where [`match_flags`] stops, `sshd -T` can still go on and skip a file that it cannot
/// see.
pub fn opened(text: &str) -> Opened {
    let mut opened = Opened {
        whole: true,
        ..Opened::default()
    };
    for line in lines(text) {
        let Some(line) = trimmed(line) else {
            opened.whole = false;
            continue;
        };
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let end = line.find(|c: char| !c.is_ascii_alphanumeric());
        let (keyword, rest) = line.split_at(end.unwrap_or(line.len()));
        let after = after_keyword(rest);
        // A keyword in quotes, or with a quote right after it.
        if keyword.is_empty() || !rest.is_empty() && after.is_none() {
            opened.whole = false;
            continue;
        }
        let (places, folder) = match keyword.to_ascii_lowercase().as_str() {
            "include" => (&mut opened.includes, "/etc/ssh/"),
            // sshd runs in `/`.
            "hostkey" => (&mut opened.host_keys, "/"),
            "hostcertificate" => (&mut opened.certificates, "/"),
            _ => continue,
        };
        for word in values(after.unwrap_or_default()) {
            let place = unquote(word);
            if place.is_empty() || place.contains(['"', '\'', '\\']) || place.starts_with('~') {
                opened.whole = false;
            } else if place.starts_with('/') {
                places.push(place.to_string());
            } else if folder != "/" || !place.eq_ignore_ascii_case("none") {
                places.push(format!("{folder}{place}"));
            }
        }
    }
    opened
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
