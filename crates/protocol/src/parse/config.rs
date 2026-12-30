//! `config_value`: the value of one key of a configuration file, as the program that owns the file
//! reads it: its comments, its quoting, the order of its files, and which of two values counts.
//!
//! [`value`] takes the texts of the main file and of its drop-ins. The syntaxes with include lines
//! get the included texts from an expand function, as [`super::sshd`] does, so nothing here reads a
//! file. The value is printed as the file has it, except where two spellings mean the same to the
//! program and a check compares one: `yes` and `no` of systemd, the action words of auditd in lower
//! case, whole numbers in their shortest form, a `UMASK` that starts with `0` as three octal digits,
//! and `unlock_time = never` as `0`. Of a URL, only the scheme, the host and the port are printed, and
//! only the scheme when the host is not certain. A key that has no value of its own prints `present`.
//! Where auditd writes no file, its keys print `sent`, `no` and `unused`, which are words of this
//! parser. A line that the program refuses is an error, so a file that the program does not start with
//! never gives a value.

use std::collections::BTreeMap;

use super::{ParseError, all_digits, is_space};
use crate::tables::{ConfigFile, ConfigParser};

mod aide;
mod chrony;
mod rsyslog;
mod ssh_client;

pub use aide::{checked_config, checked_database, name_matches};

/// The deepest nesting of included files. The main file is depth 0.
pub const MAX_INCLUDE_DEPTH: usize = 16;

/// The most files that one value reads, so that files which include each other end.
const MAX_FILES: usize = 1024;

/// The value of a key that no file sets.
const UNSET: &str = "unset";

/// The value of a key that has no value of its own.
const PRESENT: &str = "present";

/// What stands for the parts of a URL that can hold a secret.
const BLANKED: &str = "<blanked>";

const NOT_A_NUMBER: ParseError = ParseError("a number in the file is not valid");
const REFUSED_LINE: ParseError = ParseError("the file has a line that its program refuses");

/// The files that an include line names. The path is as the file has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Include {
    /// `$IncludeConfig` and `include(file="...")` of rsyslog: a file, a folder or a pattern.
    Rsyslog {
        /// The path or pattern.
        path: String,
        /// `mode="optional"`: a missing file is no error.
        optional: bool,
    },
    /// `Include` of the SSH client: a path or pattern. A missing file is no error.
    SshClient(String),
    /// `include` of chrony: a path or pattern.
    Chrony(String),
    /// `confdir` and `sourcedir` of chrony: the files of the folders whose names end in the suffix.
    ChronyFolders {
        /// The folders, 1 to 10.
        folders: Vec<String>,
        /// `.conf` or `.sources`.
        suffix: &'static str,
    },
    /// `@@include` and `@@x_include` of aide: a file, or the files of a folder whose names match
    /// the expression ([`name_matches`]).
    Aide {
        /// The file or folder.
        path: String,
        /// The regular expression, for a folder.
        expression: Option<String>,
        /// `@@x_include`: aide runs a file that its owner can execute and reads the output. The
        /// expand function runs nothing and leaves such a file out. aide reads any other file as
        /// it is, also one that starts with `#!`.
        runs: bool,
    },
    /// `plugin_dir` of auditd: the folder with the settings of its plugins. A missing folder is no
    /// error.
    AuditdPlugins(String),
}

/// Gives the texts of the files that an include line names, in reading order.
pub type Expand<'a> = &'a mut dyn FnMut(&Include) -> Result<Vec<String>, ParseError>;

/// The texts of a configuration file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Texts {
    /// The main file, or `None` when it does not exist.
    pub main: Option<String>,
    /// The files of the drop-in folders, in the order of [`drop_ins`].
    pub drop_ins: Vec<String>,
    /// The version of the package `aide`, for `aide.conf`: its releases read an exclusion in two
    /// ways. `None` when it is not known.
    pub aide_version: Option<String>,
}

/// The value of `key` in the file, or `unset`.
pub fn value(
    file: &ConfigFile,
    key: &str,
    texts: &Texts,
    expand: Expand<'_>,
) -> Result<String, ParseError> {
    let main = texts.main.as_deref().unwrap_or_default();
    let mut includes = Includes { expand, files: 0 };
    let found = match file.parser {
        ConfigParser::LoginDefs => login_defs(key, main)?,
        ConfigParser::UseraddDefaults => useradd_defaults(key, main)?,
        ConfigParser::Pwquality => {
            // libpwquality reads the drop-ins first, so the main file beats them.
            let ordered = texts.drop_ins.iter().map(String::as_str).chain([main]);
            pwquality(key, ordered)?
        }
        ConfigParser::Faillock => faillock(key, main)?,
        ConfigParser::Systemd { section } => {
            let ordered = [main]
                .into_iter()
                .chain(texts.drop_ins.iter().map(String::as_str));
            systemd(section, key, ordered)?
        }
        ConfigParser::Chrony => chrony::value(key, main, &mut includes)?,
        ConfigParser::Auditd => auditd(key, main, &mut includes)?,
        ConfigParser::Rsyslog => rsyslog::value(key, main, &mut includes)?,
        ConfigParser::SshClient => ssh_client::value(key, main, &mut includes)?,
        ConfigParser::Aide => aide::value(key, main, texts.aide_version.as_deref(), &mut includes)?,
        ConfigParser::NoKey => return Err(ParseError("no fact reads a key of this file")),
    };
    Ok(found.unwrap_or_else(|| UNSET.to_string()))
}

/// The paths of the drop-ins of a file, in reading order, from the names in its folders.
pub fn drop_ins(file: &ConfigFile, folders: &[(&str, Vec<String>)]) -> Vec<String> {
    const SUFFIX: &str = ".conf";
    if file.parser == ConfigParser::Pwquality {
        // libpwquality also reads a hidden file, and wants the first `.conf` at the end of the name.
        return sorted(folders, |name| {
            name.find(SUFFIX)
                .is_some_and(|at| at + SUFFIX.len() == name.len())
        });
    }
    by_name(folders, SUFFIX)
}

/// The paths of the files in `folders` whose names end in `suffix`, sorted by name. Of two files
/// with one name, only the one in the first folder is in the list. A hidden file is not in it. Each
/// folder is its path and the names in it.
pub fn by_name(folders: &[(&str, Vec<String>)], suffix: &str) -> Vec<String> {
    sorted(folders, |name| {
        name.ends_with(suffix) && !name.starts_with('.')
    })
}

fn sorted(folders: &[(&str, Vec<String>)], wanted: impl Fn(&str) -> bool) -> Vec<String> {
    let mut found: Vec<(&str, &str)> = Vec::new();
    for (folder, names) in folders {
        for name in names {
            if wanted(name) && !found.iter().any(|(known, _)| known == name) {
                found.push((name, folder));
            }
        }
    }
    found.sort_unstable();
    found
        .into_iter()
        .map(|(name, folder)| format!("{}/{name}", folder.trim_end_matches('/')))
        .collect()
}

/// The expand function with the limits on the depth and on the number of files.
struct Includes<'a> {
    expand: Expand<'a>,
    files: usize,
}

impl Includes<'_> {
    /// The texts of an include line in a file of this depth.
    fn texts(&mut self, include: &Include, depth: usize) -> Result<Vec<String>, ParseError> {
        let texts = (self.expand)(include)?;
        self.files = self.files.saturating_add(texts.len());
        if !texts.is_empty() && depth >= MAX_INCLUDE_DEPTH {
            return Err(ParseError("the included files are nested too deeply"));
        }
        if self.files > MAX_FILES {
            return Err(ParseError("the file includes too many files"));
        }
        Ok(texts)
    }
}

/// A whole number with an optional sign, in its shortest form.
fn whole_number(text: &str) -> Option<i64> {
    let digits = text.strip_prefix(['-', '+']).unwrap_or(text);
    if !all_digits(digits) {
        return None;
    }
    text.parse().ok()
}

/// A number that the program reads as C does, where `010` and `0x10` are not decimal. Such a form is
/// an error, because its value is not the one that a reader sees. `None` is no number.
fn c_number(text: &str) -> Result<Option<i64>, ParseError> {
    let digits = text.strip_prefix(['-', '+']).unwrap_or(text);
    if digits.len() > 1
        && digits.starts_with('0')
        && digits.bytes().all(|c| c.is_ascii_alphanumeric())
    {
        return Err(NOT_A_NUMBER);
    }
    Ok(whole_number(text))
}

/// `/etc/login.defs`: a name, blanks, and a value that can stand in `"`. A `#` starts a comment only
/// at the start of a line. A line with a name alone is ignored.
fn login_defs(key: &str, text: &str) -> Result<Option<String>, ParseError> {
    let blanks = [' ', '\t'];
    let mut found = None;
    for line in text.split('\n') {
        let line = line.trim_matches(blanks);
        let Some((name, rest)) = line.split_once(blanks) else {
            continue;
        };
        if name.starts_with('#') || name != key {
            continue;
        }
        let value = rest.trim_start_matches([' ', '\t', '"']);
        let value = value.split('"').next().unwrap_or_default();
        found = match (value, key) {
            ("", _) => None,
            (_, "ENCRYPT_METHOD") => Some(value.to_string()),
            (_, "UMASK") => Some(umask(value)),
            _ => Some(c_number(value)?.map_or_else(|| value.to_string(), |n| n.to_string())),
        };
    }
    Ok(found)
}

/// A mask that starts with `0`, as three octal digits. Any other text stays as it is: without the
/// `0`, the programs that read the key do not agree on the number.
fn umask(value: &str) -> String {
    let octal = value.starts_with('0') && all_digits(value);
    match u32::from_str_radix(value, 8) {
        Ok(mask) if octal && mask <= 0o777 => format!("{mask:03o}"),
        _ => value.to_string(),
    }
}

/// `/etc/default/useradd`: `KEY=value` with no blank before the `=`. A value that is no number sets
/// the default, as an empty one does.
fn useradd_defaults(key: &str, text: &str) -> Result<Option<String>, ParseError> {
    let mut found = None;
    for line in text.split('\n') {
        if let Some((name, value)) = line.split_once('=')
            && name == key
        {
            found = c_number(value.trim_start_matches(is_space))?
                .filter(|n| *n >= -1)
                .map(|n| n.to_string());
        }
    }
    Ok(found)
}

/// The name and the value of a line of `pwquality.conf` and `faillock.conf`: a `#` starts a comment
/// anywhere, and blanks, one `=` or both stand between the two.
fn name_and_value(line: &str) -> Option<(&str, &str)> {
    let line = line.split('#').next().unwrap_or_default();
    let line = line.trim_matches(is_space);
    if line.is_empty() {
        return None;
    }
    let end = line.find(|c| is_space(c) || c == '=').unwrap_or(line.len());
    let (name, rest) = line.split_at(end);
    let rest = rest.trim_start_matches(is_space);
    let rest = rest.strip_prefix('=').unwrap_or(rest);
    Some((name, rest.trim_start_matches(is_space)))
}

/// `pwquality.conf`, over its files in reading order. libpwquality stops at a name that it does not
/// know and at a value that is no number, and reports an error, so either is one here.
fn pwquality<'a>(
    key: &str,
    texts: impl Iterator<Item = &'a str>,
) -> Result<Option<String>, ParseError> {
    const NUMBERS: [&str; 15] = [
        "difok",
        "minlen",
        "dcredit",
        "ucredit",
        "lcredit",
        "ocredit",
        "minclass",
        "maxrepeat",
        "maxclassrepeat",
        "maxsequence",
        "gecoscheck",
        "dictcheck",
        "usercheck",
        "usersubstr",
        "enforcing",
    ];
    const RETRY: &str = "retry";
    const TEXTS: [&str; 2] = ["badwords", "dictpath"];
    const FLAGS: [&str; 2] = ["enforce_for_root", "local_users_only"];
    let mut found = None;
    for text in texts {
        for (name, value) in text.split('\n').filter_map(name_and_value) {
            let name = name.to_ascii_lowercase();
            let name = name.as_str();
            let value = if NUMBERS.contains(&name) || name == RETRY {
                whole_number(value)
                    .and_then(|n| i32::try_from(n).ok())
                    .ok_or(NOT_A_NUMBER)?
                    .to_string()
            } else if FLAGS.contains(&name) {
                PRESENT.to_string()
            } else if TEXTS.contains(&name) {
                continue;
            } else {
                return Err(REFUSED_LINE);
            };
            if name == key {
                found = Some(value);
            }
        }
    }
    Ok(found)
}

/// The number that `pam_faillock` takes for the setting `name`, in `faillock.conf` or on the line of
/// the module, without a leading `+`. The C library skips white space and reads the number at the
/// start of the value, whatever follows it. `never` is the 0 of `unlock_time`. `None` for a value with
/// no number, which leaves the earlier one in force. The caller checks the range.
pub(super) fn faillock_number<'a>(name: &str, value: &'a str) -> Option<&'a str> {
    if name == "unlock_time" && value == "never" {
        return Some("0");
    }
    leading_number(value)
}

/// The number at the start of a value as the C library reads it: after white space, with one optional
/// sign, whatever follows it. Without a leading `+`. `None` for a value with no number there.
fn leading_number(value: &str) -> Option<&str> {
    let value = value.trim_start_matches(is_space);
    let digits = value.strip_prefix(['-', '+']).unwrap_or(value);
    let length = digits
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(digits.len());
    let number = &value[..value.len() - digits.len() + length];
    (length > 0).then(|| number.strip_prefix('+').unwrap_or(number))
}

/// The number that `pam_unix` of linux-pam 1.4.0 to 1.5.3 takes for an argument on its line. It reads
/// the number at the start of the value with `strtol` and keeps its low 32 bits. A value with no
/// number is 0. Version 1.7.0 gives the same number for each value that it takes.
pub(super) fn unix_number(value: &str) -> i32 {
    let Some(number) = leading_number(value) else {
        return 0;
    };
    let limit = if number.starts_with('-') {
        i64::MIN
    } else {
        i64::MAX
    };
    number.parse().unwrap_or(limit) as i32
}

/// `faillock.conf`. A number that `pam_faillock` cannot read keeps the earlier one, and a flag
/// needs no value.
fn faillock(key: &str, text: &str) -> Result<Option<String>, ParseError> {
    /// The longest time that `pam_faillock` takes: 7 days.
    const MAX_TIME_INTERVAL: i64 = 604_800;
    let mut found = None;
    for (name, value) in text.split('\n').filter_map(name_and_value) {
        if name != key {
            continue;
        }
        if matches!(key, "audit" | "even_deny_root") {
            found = Some(PRESENT.to_string());
            continue;
        }
        let Some(number) = faillock_number(key, value) else {
            continue;
        };
        let number = whole_number(number);
        let max = if key == "deny" {
            i64::from(u16::MAX)
        } else {
            MAX_TIME_INTERVAL
        };
        match number {
            Some(n) if (0..=max).contains(&n) => found = Some(n.to_string()),
            // A time over the maximum is ignored. A negative number and a count over the maximum
            // turn into another number, which is not in the file.
            Some(n) if n > max && key != "deny" => {}
            _ => return Err(NOT_A_NUMBER),
        }
    }
    Ok(found)
}

/// What a line of a systemd file does to the value of its key.
enum Assignment {
    Set(String),
    /// Adds words to those of earlier lines.
    Add(String),
    /// The value goes back to the default, whatever came before.
    Clear,
    /// systemd logs the line and ignores it.
    Ignored,
}

/// A systemd file and its drop-ins, in reading order: the keys of one section, the last value
/// wins. A line that starts with `#` or `;` is a comment, also inside a line that a `\` continues.
fn systemd<'a>(
    section: &str,
    key: &str,
    texts: impl Iterator<Item = &'a str>,
) -> Result<Option<String>, ParseError> {
    let mut found: Option<String> = None;
    for text in texts {
        let mut inside = false;
        for line in systemd_lines(text) {
            let line = line.trim_matches(is_space);
            if let Some(header) = line.strip_prefix('[') {
                inside = header.strip_suffix(']').ok_or(REFUSED_LINE)? == section;
                continue;
            }
            let Some((name, value)) = line.split_once('=') else {
                continue;
            };
            if !inside || name.trim_end_matches(is_space) != key {
                continue;
            }
            match assignment(section, key, value.trim_start_matches(is_space)) {
                Assignment::Set(value) => found = Some(value),
                Assignment::Add(words) => {
                    found = Some(match found.take() {
                        Some(earlier) => format!("{earlier} {words}"),
                        None => words,
                    });
                }
                Assignment::Clear => found = None,
                Assignment::Ignored => {}
            }
        }
    }
    Ok(found)
}

/// The lines of a systemd file without its comments. A line that ends in an odd number of `\` goes
/// on in the next line, with a blank for the last `\`.
fn systemd_lines(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut joined = String::new();
    for line in text.trim_start_matches('\u{feff}').split('\n') {
        if line.trim_start_matches(is_space).starts_with(['#', ';']) {
            continue;
        }
        joined.push_str(line);
        let slashes = joined.len() - joined.trim_end_matches('\\').len();
        if slashes % 2 == 1 {
            joined.pop();
            joined.push(' ');
            continue;
        }
        lines.push(std::mem::take(&mut joined));
    }
    if !joined.is_empty() {
        lines.push(joined);
    }
    lines
}

/// How systemd reads the value of a key of [`crate::tables::CONFIG_KEYS`].
fn assignment(section: &str, key: &str, value: &str) -> Assignment {
    let one_of = |words: &[&str]| {
        if words.contains(&value) {
            Assignment::Set(value.to_string())
        } else {
            Assignment::Ignored
        }
    };
    let yes_or_no = |on: bool| Assignment::Set(if on { "yes" } else { "no" }.to_string());
    match (section, key) {
        ("Journal", "Storage") => one_of(&["auto", "volatile", "persistent", "none"]),
        ("Coredump", "Storage") => one_of(&["none", "external", "journal"]),
        // An empty value turns the compression on.
        (_, "Compress") if value.is_empty() => yes_or_no(true),
        (_, "Compress") => match boolean(value) {
            Some(on) => yes_or_no(on),
            // A size turns the compression on for larger entries.
            None if is_size(value) => Assignment::Set(value.to_string()),
            None => Assignment::Ignored,
        },
        (_, "ForwardToSyslog") => boolean(value).map_or(Assignment::Ignored, yes_or_no),
        (_, "NTP" | "URL") if value.is_empty() => Assignment::Clear,
        (_, "NTP") => Assignment::Add(
            value
                .split(is_space)
                .filter(|word| !word.is_empty())
                .collect::<Vec<_>>()
                .join(" "),
        ),
        (_, "URL") => Assignment::Set(blank_url(value)),
        _ => Assignment::Ignored,
    }
}

/// A boolean of systemd, in any letter case.
fn boolean(value: &str) -> Option<bool> {
    let is = |words: &[&str]| words.iter().any(|word| word.eq_ignore_ascii_case(value));
    if is(&["1", "yes", "y", "true", "t", "on"]) {
        Some(true)
    } else if is(&["0", "no", "n", "false", "f", "off"]) {
        Some(false)
    } else {
        None
    }
}

fn after_digits(text: &str) -> &str {
    text.trim_start_matches(|c: char| c.is_ascii_digit())
}

/// Whether systemd reads the text as a size: one or more numbers, each with an optional unit, from
/// the largest unit to the smallest, such as `512K` or `1G 500M`.
fn is_size(value: &str) -> bool {
    let mut units = ["E", "P", "T", "G", "M", "K", "B", ""].as_slice();
    let mut rest = value;
    loop {
        rest = rest.trim_start_matches(is_space);
        rest = rest.strip_prefix('+').unwrap_or(rest);
        let after = after_digits(rest);
        if after.len() == rest.len() {
            return false;
        }
        rest = after;
        // The digits after the point can be missing.
        if let Some(fraction) = rest.strip_prefix('.') {
            rest = after_digits(fraction);
        }
        rest = rest.trim_start_matches(is_space);
        let Some(at) = units.iter().position(|unit| rest.starts_with(unit)) else {
            return false;
        };
        rest = &rest[units[at].len()..];
        if rest.is_empty() {
            return true;
        }
        units = &units[at + 1..];
    }
}

/// The URL without the parts that can hold a secret: the user and the password, and what follows the
/// host and the port, such as a token in the path or the query. When a `/`, `?` or `#` stands between
/// the scheme and the last `@`, the text after that `@` can be the host, after a password that is not
/// escaped, or a part of the path or the query. Such a URL prints no host, only its scheme.
pub(super) fn blank_url(url: &str) -> String {
    let is_scheme = |text: &str| {
        !text.is_empty()
            && text
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
    };
    let start = match url.find("://") {
        Some(at) if is_scheme(&url[..at]) => at + 3,
        _ => 0,
    };
    let (scheme, rest) = url.split_at(start);
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (host, after) = rest.split_at(end);
    if after.contains('@') {
        return format!("{scheme}{BLANKED}");
    }
    let (user, host) = match host.rfind('@') {
        Some(at) => (BLANKED, &host[at..]),
        None => ("", host),
    };
    match after {
        "" | "/" => format!("{scheme}{user}{host}{after}"),
        _ => format!("{scheme}{user}{host}{}{BLANKED}", &after[..1]),
    }
}

/// The settings of `auditd.conf` that count only for the file that auditd writes. The two numbers
/// `max_log_file` and `num_logs` are not here, because their values stay numbers.
const FILE_SETTINGS: [&str; 8] = [
    "admin_space_left",
    "admin_space_left_action",
    "disk_error_action",
    "disk_full_action",
    "log_file",
    "max_log_file_action",
    "space_left",
    "space_left_action",
];

/// The value of a key of [`FILE_SETTINGS`] when auditd writes no file.
const UNUSED: &str = "unused";

/// What auditd takes as the value of a key of `auditd.conf`.
enum Setting {
    /// One of these words, in any case.
    Word(&'static [&'static str]),
    /// One of these words. After `exec` comes the path of a program.
    Action(&'static [&'static str]),
    /// A number from the first to the second one.
    Number(i64, i64),
    /// A number, or a share up to `99%`.
    Space,
    /// A file whose folder has at least 4 characters.
    LogFile,
    /// The name or the number of a group. Whether it exists is not known.
    Group,
    /// Two ports with `-` between, or one.
    Ports,
    /// Any word.
    Text,
}

const YES_NO: Setting = Setting::Word(&["yes", "no"]);
const PORT: i64 = u16::MAX as i64;
const INT: i64 = i32::MAX as i64;

/// The keys of auditd 3.0.7 to 4.0.2, which have the same ones. auditd does not start with another key.
/// The packages of Ubuntu do not use the keys of `tcp_`, so auditd starts there with any value of them.
/// This parser refuses what auditd refuses on Debian.
fn auditd_setting(name: &str) -> Option<Setting> {
    use Setting::{Action, Group, LogFile, Number, Ports, Space, Text, Word};
    Some(match name {
        "local_events" | "write_logs" | "verify_email" | "use_libwrap" | "enable_krb5"
        | "distribute_network" => YES_NO,
        "log_file" => LogFile,
        "log_format" => Word(&["raw", "nolog", "enriched"]),
        "log_group" => Group,
        "flush" => Word(&["none", "incremental", "incremental_async", "data", "sync"]),
        "freq" | "priority_boost" | "max_restarts" => Number(0, INT),
        "num_logs" => Number(0, 999),
        "name_format" => Word(&["none", "hostname", "fqd", "numeric", "user"]),
        "dispatcher" | "name" | "disp_qos" | "krb5_principal" | "krb5_key_file" | "plugin_dir"
        | "action_mail_acct" => Text,
        "max_log_file" | "end_of_event_timeout" => Number(0, i64::MAX),
        "max_log_file_action" => Word(&["ignore", "syslog", "suspend", "rotate", "keep_logs"]),
        "space_left" | "admin_space_left" => Space,
        "space_left_action" | "admin_space_left_action" => Action(&[
            "ignore", "syslog", "rotate", "email", "exec", "suspend", "single", "halt",
        ]),
        "disk_full_action" => Action(&[
            "ignore", "syslog", "rotate", "exec", "suspend", "single", "halt",
        ]),
        "disk_error_action" => Action(&["ignore", "syslog", "exec", "suspend", "single", "halt"]),
        "tcp_listen_port" | "tcp_listen_queue" => Number(1, PORT),
        "tcp_max_per_addr" => Number(1, 1024),
        "tcp_client_ports" => Ports,
        "tcp_client_max_idle" => Number(0, INT),
        "transport" => Word(&["tcp", "krb5"]),
        "q_depth" => Number(0, 99_999),
        "overflow_action" => Word(&["ignore", "syslog", "suspend", "single", "halt"]),
        _ => return None,
    })
}

/// The value of a line, as auditd takes it. The option of an action, such as the program of `exec`, is
/// not in it.
fn auditd_value(name: &str, value: &str, options: &[&str]) -> Result<String, ParseError> {
    let setting = auditd_setting(name).ok_or(REFUSED_LINE)?;
    let word = value.to_ascii_lowercase();
    if !options.is_empty() && !matches!(setting, Setting::Action(_)) {
        return Err(REFUSED_LINE);
    }
    let taken = match setting {
        Setting::Word(words) => words.contains(&word.as_str()).then_some(word),
        Setting::Action(words) => {
            let program = options.first().is_some_and(|path| path.starts_with('/'));
            let known = words.contains(&word.as_str()) && (word != "exec" || program);
            known.then_some(word)
        }
        Setting::Number(least, most) => {
            let number = auditd_number(value)?;
            (least..=most).contains(&number).then(|| number.to_string())
        }
        Setting::Space => match value.strip_suffix('%') {
            Some(share) => {
                let share = auditd_number(share)?;
                (share <= 99).then(|| format!("{share}%"))
            }
            None => Some(auditd_number(value)?.to_string()),
        },
        // The case of a path counts. auditd takes one word, so the path has no blank.
        Setting::LogFile => (!has_short_folder(value)).then(|| value.to_string()),
        Setting::Ports => {
            let (least, most) = value.split_once('-').unwrap_or((value, value));
            let (least, most) = (auditd_number(least)?, auditd_number(most)?);
            (least <= most && most <= PORT).then(|| value.to_string())
        }
        // auditd reads the digits at the start as the number of a group, and does not look at the rest.
        Setting::Group => (value.starts_with(|c: char| c.is_ascii_digit())
            || !value.contains(char::is_control))
        .then(|| value.to_string()),
        Setting::Text => Some(value.to_string()),
    };
    taken.ok_or(REFUSED_LINE)
}

/// Whether auditd takes this account for its mail. It looks at the form only while `verify_email` is
/// `yes`, which is the default.
fn is_mail_account(account: &str) -> bool {
    let known = |c: char| c.is_ascii_alphanumeric() || "@.-_".contains(c);
    let dot_after_at = account
        .split_once('@')
        .is_none_or(|(_, host)| host.contains('.'));
    account.len() >= 2 && account.chars().all(known) && dot_after_at
}

/// Whether auditd stops after the last line, because two of its settings do not fit together. A
/// `space_left` of 0 or without a line also stops it. The parser gives that value, because the checks
/// have a finding for it.
fn is_refused_together(last: &BTreeMap<String, String>) -> bool {
    // A share is no number here, and auditd compares no shares.
    let number = |key| last.get(key).and_then(|value| value.parse::<i64>().ok());
    let limits = number("space_left").zip(number("admin_space_left"));
    let flush = last.get("flush").map_or("none", String::as_str);
    let names_itself = last
        .get("name_format")
        .is_some_and(|format| format == "user");
    limits.is_some_and(|(space, admin)| 0 < space && space <= admin)
        || (flush.starts_with("incremental") && number("freq").unwrap_or(0) == 0)
        || (names_itself && !last.contains_key("name"))
}

/// `auditd.conf`: a name, `=` and a value with blanks between. A tab is part of a word. A `#` starts a
/// comment only as the first word. The last line of a key counts. auditd does not start with a line that
/// it refuses, so such a line is an error, whatever its key is.
///
/// `write_logs` says what becomes of the records: `yes` for the file of auditd, `sent` for no file and
/// an active plugin that gets them, and `no` for neither. `log_format = nolog` is an older form of
/// `write_logs = no`.
fn auditd(
    key: &str,
    text: &str,
    includes: &mut Includes<'_>,
) -> Result<Option<String>, ParseError> {
    let mut last = BTreeMap::new();
    let mut writes = None;
    for line in auditd_lines(text) {
        let words = auditd_words(line);
        if words.first().is_none_or(|word| word.starts_with('#')) {
            continue;
        }
        let [name, "=", value, options @ ..] = words.as_slice() else {
            return Err(REFUSED_LINE);
        };
        let name = name.to_ascii_lowercase();
        let value = auditd_value(&name, value, options)?;
        match (name.as_str(), value.as_str()) {
            ("write_logs", _) => writes = Some(value == "yes"),
            ("log_format", "nolog") => writes = Some(false),
            ("action_mail_acct", account) => {
                let verifies = last.get("verify_email").is_none_or(|word| word == "yes");
                if verifies && !is_mail_account(account) {
                    return Err(REFUSED_LINE);
                }
            }
            _ => {}
        }
        last.insert(name, value);
    }
    if is_refused_together(&last) {
        return Err(REFUSED_LINE);
    }
    let found = last.remove(key);
    if writes != Some(false) {
        // auditd opens a path without a `/` at the start from its own folder, which is not known.
        if key == "log_file" && found.as_ref().is_some_and(|path| !path.starts_with('/')) {
            return Err(REFUSED_LINE);
        }
        return Ok(if key == "write_logs" {
            writes.map(|_| "yes".to_string())
        } else {
            found
        });
    }
    if key == "write_logs" {
        let plugins = last.remove("plugin_dir");
        let plugins = plugins.unwrap_or_else(|| "/etc/audit/plugins.d".to_string());
        let texts = includes.texts(&Include::AuditdPlugins(plugins), 0)?;
        let sent = texts.iter().any(|text| is_active_plugin(text));
        return Ok(Some(if sent { "sent" } else { "no" }.to_string()));
    }
    if FILE_SETTINGS.contains(&key) {
        return Ok(Some(UNUSED.to_string()));
    }
    Ok(found)
}

/// The most bytes that auditd reads at once from one of its files, with the line feed.
const AUDITD_READ: usize = 159;

/// The lines that auditd reads in `auditd.conf` and in the file of a plugin, without their line feeds.
/// It passes over a line of more than 158 bytes, and over a last line without a line feed. After a NUL,
/// it does not see the line feed, so it passes over that line and the next one.
fn auditd_lines(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let (mut lines, mut at, mut passes_over) = (Vec::new(), 0, false);
    while at < bytes.len() {
        let most = &bytes[at..bytes.len().min(at + AUDITD_READ)];
        let feed = most.iter().position(|byte| *byte == b'\n');
        let end = at + feed.map_or(most.len(), |feed| feed + 1);
        if feed.is_none() || bytes[at..end].contains(&0) {
            passes_over = true;
        } else if passes_over {
            passes_over = false;
        } else {
            lines.push(&text[at..end - 1]);
        }
        at = end;
    }
    lines
}

/// The words of a line of auditd, which has only blanks between them.
fn auditd_words(line: &str) -> Vec<&str> {
    line.split(' ').filter(|word| !word.is_empty()).collect()
}

/// Whether auditd starts the plugin of this file: it is `active` and names a program. auditd skips a
/// file with a line or a value that it refuses. Whether the program is there and what it does with the
/// records is not known.
fn is_active_plugin(text: &str) -> bool {
    let (mut active, mut builtin, mut path) = (false, false, None);
    for line in auditd_lines(text) {
        let words = auditd_words(line);
        if words.first().is_none_or(|word| word.starts_with('#')) {
            continue;
        }
        let [name, "=", value, options @ ..] = words.as_slice() else {
            return false;
        };
        let word = value.to_ascii_lowercase();
        match (name.to_ascii_lowercase().as_str(), word.as_str()) {
            ("args", _) => continue,
            ("active", "yes" | "no") => active = word == "yes",
            ("type", "always" | "builtin") => builtin = word == "builtin",
            ("direction", "out") | ("format", "binary" | "string") => {}
            ("path", _) if word.starts_with("builtin_") || !has_short_folder(value) => {
                path = Some(word);
            }
            _ => return false,
        }
        if !options.is_empty() {
            return false;
        }
    }
    // auditd 3.0 starts a `builtin` plugin only by this name, and a program only with `always`. Later
    // versions start more, so this never takes a plugin as started that one of them leaves out.
    active
        && path.is_some_and(|path| match path.strip_prefix("builtin_") {
            Some(name) => builtin && name == "af_unix",
            None => !builtin,
        })
}

/// Whether the folder of a path has fewer than 4 characters, such as `/` for the program `/opt`, or no
/// folder at all.
/// auditd refuses such a path.
fn has_short_folder(path: &str) -> bool {
    let folder = path.trim_end_matches('/').rsplit_once('/');
    folder.is_none_or(|(folder, _)| folder.trim_end_matches('/').len() < 4)
}

/// A number of `auditd.conf`, which has only digits and is always decimal.
fn auditd_number(text: &str) -> Result<i64, ParseError> {
    if !all_digits(text) {
        return Err(NOT_A_NUMBER);
    }
    whole_number(text).ok_or(NOT_A_NUMBER)
}
