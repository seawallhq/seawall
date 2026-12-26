//! `audit_status`, `audit_ruleset` and `audit_ruleset_persisted`: the output of `auditctl -s` and
//! `auditctl -l`, and the text of the files of `/etc/audit/rules.d`.
//!
//! A line of a listing and one of a file have the same form, so one reader takes both. It accepts only
//! the forms that the rule files of the distributions and the usual hardening guides have, and refuses
//! every other line. The rules are then compared with those of
//! [`AUDIT_RULES`](crate::tables::AUDIT_RULES). Where it is not sure that a rule is covered, the rule
//! counts as missing.
//!
//! A listing hides five things: a `never` rule on a path has the form of a watch, a watch does not tell
//! `path` from `dir`, `arch` does not name the machine, a blank in a path looks like the end of it, and
//! a line feed in a path or a key looks like the end of the rule.

use std::collections::HashSet;

use super::{ParseError, all_digits, lines};
use crate::sums::Arch;
use crate::tables::{AUDIT_FOLDERS, AUDIT_RULES, audit_rules_of};

const STATUS_FORM: ParseError = ParseError("auditctl -s printed an unexpected form");
const NO_LISTING: ParseError = ParseError("auditctl -l printed nothing");
const RULE_FORM: ParseError = ParseError("an audit rule has a form that is not known");
const RULE_TEXT: ParseError =
    ParseError("an audit rule has a quote, a backslash or a control character");
const RULE_LENGTH: ParseError = ParseError("a line of the audit rules is too long");
const RULE_CALL: ParseError =
    ParseError("an audit rule has a system call that is not known for this server");
const RULE_FOLDER: ParseError = ParseError("an audit rule has dir for a file or path for a folder");
const RULE_TWICE: ParseError = ParseError("an audit rule is there twice");
const NO_RULESET: ParseError = ParseError("the audit ruleset is not known");

/// The most bytes of a line that `auditctl` reads at once. It takes the rest for a new line.
const MAX_LINE: usize = 6142;

/// The value of `audit_status` from `auditctl -s`: `<enabled flag> <failure flag> <backlog limit>`.
///
/// Each of the three lines must be there once, as a name and a number. The other lines are skipped,
/// whatever their form.
pub fn audit_status(auditctl_s: &str) -> Result<String, ParseError> {
    let mut values = [None; 3];
    for line in lines(auditctl_s) {
        let mut words = line.split(' ');
        let name = words.next().unwrap_or_default();
        let names = ["enabled", "failure", "backlog_limit"];
        let Some(i) = names.iter().position(|n| *n == name) else {
            continue;
        };
        match (words.next(), words.next()) {
            (Some(number), None) if all_digits(number) => {
                if values[i].replace(number).is_some() {
                    return Err(STATUS_FORM);
                }
            }
            _ => return Err(STATUS_FORM),
        }
    }
    let [Some(enabled), Some(failure), Some(backlog)] = values else {
        return Err(STATUS_FORM);
    };
    Ok(format!("{enabled} {failure} {backlog}"))
}

/// The rules of the output of `auditctl -l`, which is `No rules` for none.
pub fn loaded(auditctl_l: &str, arch: Arch) -> Result<Vec<Rule>, ParseError> {
    match auditctl_l.trim_end_matches('\n') {
        "" => Err(NO_LISTING),
        "No rules" => Ok(Vec::new()),
        // One blank stands between two words, so with two in a row the first one is the end of a path.
        listing if listing.contains("  ") => Err(RULE_FORM),
        // The program prints a watch in its short form. So a rule in the long form that says no more than
        // a watch has a path with blanks, such as `/etc/sudoers -F perm=wa`.
        listing => read(listing, arch, |rule, words| {
            let watch = rule.width == Width::None && rule.calls.is_none() && rule.others.is_empty();
            let limits = rule.perm.is_some() || rule.key.is_some();
            if words[0] == "-a" && rule.path.is_some() && watch && limits {
                return Err(RULE_FORM);
            }
            Ok(())
        }),
    }
}

/// The rules of the text of all rule files together, for a server of this architecture. A rule that is
/// there twice is refused, because `auditctl` stops at the second one.
pub fn rules(text: &str, arch: Arch) -> Result<Vec<Rule>, ParseError> {
    let rules = read(text, arch, |rule, words| {
        let Some(perm) = rule.perm.as_deref() else {
            return Ok(());
        };
        // `auditctl` 4 adds the calls that `perm` stands for to the calls of the rule.
        if rule.calls.is_some() {
            return Err(RULE_FORM);
        }
        // On a 64-bit ARM server, it stops at a `perm` that stands for a call that the kernel does not
        // have. Only `x` stands for none.
        let all = rule.width == Width::B64 || rule.width == Width::None && words.contains(&"-S");
        if arch == Arch::Aarch64 && all && perm != "x" {
            return Err(RULE_CALL);
        }
        Ok(())
    })?;
    let mut seen = HashSet::new();
    if rules.iter().all(|rule| seen.insert(rule)) {
        Ok(rules)
    } else {
        Err(RULE_TWICE)
    }
}

/// The rules of a text with one rule in a line. Empty lines, comments and settings are skipped. A line
/// of any other form is refused, because it can take a rule away or end the load. So is a rule that
/// `check` refuses from the rule and its words.
fn read(
    text: &str,
    arch: Arch,
    check: impl Fn(&Rule, &[&str]) -> Result<(), ParseError>,
) -> Result<Vec<Rule>, ParseError> {
    let mut rules = Vec::new();
    for line in lines(text) {
        if line.len() > MAX_LINE {
            return Err(RULE_LENGTH);
        }
        let comment = line.starts_with('#');
        let refused = |c: char| match c {
            '\t' | '"' | '\'' | '\\' => !comment,
            _ => c.is_control(),
        };
        if line.contains(refused) {
            return Err(RULE_TEXT);
        }
        if comment || line.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.ends_with(' ') {
            return Err(RULE_FORM);
        }
        let words: Vec<&str> = line.split(' ').filter(|word| !word.is_empty()).collect();
        if is_setting(&words) {
            continue;
        }
        let rule = Rule::read(&words)?;
        let mut calls = rule.calls.iter().flatten();
        if !calls.all(|call| exists(call, rule.width, arch)) {
            return Err(RULE_CALL);
        }
        check(&rule, &words)?;
        rules.push(rule);
    }
    Ok(rules)
}

/// Whether the line only sets the audit system, and leaves the rules on. `augenrules` moves `-D`
/// before the first rule and `-e` behind the last one.
fn is_setting(words: &[&str]) -> bool {
    match words {
        ["-D" | "-i" | "-c" | "--loginuid-immutable"] => true,
        ["-f", number] => ["0", "1", "2"].contains(number),
        ["-e", number] => ["1", "2"].contains(number),
        ["-b", number] => number_of(number).is_some(),
        // The kernel refuses more than ten minutes, counted in ticks of at least 1/100 second.
        ["--backlog_wait_time", number] => number_of(number).is_some_and(|n| n <= 60_000),
        _ => false,
    }
}

/// The value of the two ruleset facts: `complete`, or `missing <n>` with the number of rules of the
/// table that `rules` does not cover on a server of this architecture.
pub fn ruleset(name: &str, arch: Arch, rules: &[Rule]) -> Result<String, ParseError> {
    let mut missing = 0;
    for text in audit_rules_of(name).ok_or(NO_RULESET)? {
        let words: Vec<&str> = text.split(' ').collect();
        let mut wanted = Rule::read(&words)?;
        if let Some(calls) = &mut wanted.calls {
            calls.retain(|call| exists(call, wanted.width, arch));
            if calls.is_empty() {
                continue;
            }
        }
        let hidden = rules.iter().any(|rule| rule.can_hide(&wanted));
        if hidden || !wanted.is_covered(rules) {
            missing += 1;
        }
    }
    Ok(match missing {
        0 => "complete".to_string(),
        n => format!("missing {n}"),
    })
}

/// The system calls that a rule can name. `auditctl` ends the load at a name that it does not know.
const CALLS: [&str; 98] = [
    "accept",
    "acct",
    "adjtimex",
    "bind",
    "bpf",
    "chmod",
    "chown",
    "clock_settime",
    "clone",
    "close",
    "connect",
    "creat",
    "create_module",
    "delete_module",
    "execve",
    "execveat",
    "fallocate",
    "fchmod",
    "fchmodat",
    "fchown",
    "fchownat",
    "fgetxattr",
    "finit_module",
    "flistxattr",
    "fremovexattr",
    "fsconfig",
    "fsetxattr",
    "fsmount",
    "fsopen",
    "ftruncate",
    "futimesat",
    "getxattr",
    "init_module",
    "io_uring_setup",
    "kexec_file_load",
    "lchown",
    "lgetxattr",
    "link",
    "linkat",
    "listxattr",
    "llistxattr",
    "lremovexattr",
    "lsetxattr",
    "memfd_create",
    "mkdir",
    "mkdirat",
    "mknod",
    "mknodat",
    "mount",
    "move_mount",
    "msgctl",
    "msgget",
    "open",
    "open_by_handle_at",
    "open_tree",
    "openat",
    "openat2",
    "pivot_root",
    "process_vm_readv",
    "process_vm_writev",
    "ptrace",
    "query_module",
    "quotactl",
    "readlink",
    "readlinkat",
    "reboot",
    "removexattr",
    "rename",
    "renameat",
    "renameat2",
    "rmdir",
    "rt_sigreturn",
    "semctl",
    "semget",
    "setdomainname",
    "sethostname",
    "setns",
    "setresuid",
    "setsockopt",
    "settimeofday",
    "setuid",
    "setxattr",
    "shmctl",
    "shmget",
    "socket",
    "stime",
    "swapoff",
    "swapon",
    "symlink",
    "symlinkat",
    "truncate",
    "umount2",
    "unlink",
    "unlinkat",
    "unshare",
    "userfaultfd",
    "utimensat",
    "utimes",
];

/// Those of [`CALLS`] that a 64-bit ARM kernel does not have, for its own programs.
const NOT_ON_AARCH64: [&str; 18] = [
    "chmod",
    "chown",
    "creat",
    "create_module",
    "futimesat",
    "lchown",
    "link",
    "mkdir",
    "mknod",
    "open",
    "query_module",
    "readlink",
    "rename",
    "rmdir",
    "stime",
    "symlink",
    "unlink",
    "utimes",
];

/// Whether `auditctl` knows the system call on a server of this architecture, for programs of the
/// width.
fn exists(call: &str, width: Width, arch: Arch) -> bool {
    let absent: &[&str] = match (arch, width) {
        (Arch::X86_64, Width::B32) => &["accept", "kexec_file_load"],
        (Arch::X86_64, _) => &["stime"],
        (Arch::Aarch64, Width::B32) => &["create_module", "query_module"],
        (Arch::Aarch64, _) => &NOT_ON_AARCH64,
    };
    CALLS.contains(&call) && !absent.contains(&call)
}

/// One audit rule.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Rule {
    list: List,
    never: bool,
    width: Width,
    /// The system calls in order, or `None` for all of them.
    calls: Option<Vec<String>>,
    /// The file or folder of a watch, or of a rule with `path` or `dir`, with no slash at its end.
    path: Option<String>,
    /// The letters of `rwxa` that the rule names, in order.
    perm: Option<String>,
    /// Every other field and comparison, in one text for each meaning.
    others: Vec<String>,
    key: Option<String>,
}

/// The list of the kernel that a rule is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum List {
    Exit,
    Task,
    /// Another one. The rules that the reader takes there hide nothing of the table.
    Other,
}

/// The programs that a rule is about, from its `arch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Width {
    B64,
    B32,
    /// The rule has no `arch`.
    None,
}

impl Rule {
    /// The rule of the words of a line.
    fn read(words: &[&str]) -> Result<Self, ParseError> {
        let mut rule = Self {
            list: List::Exit,
            never: false,
            width: Width::None,
            calls: None,
            path: None,
            perm: None,
            others: Vec::new(),
            key: None,
        };
        let (pairs, rest) = words.as_chunks::<2>();
        let ([first, options @ ..], []) = (pairs, rest) else {
            return Err(RULE_FORM);
        };
        // The key stands last.
        let options = match options {
            [before @ .., [option, value]] if let Some(key) = key_of(option, value) => {
                rule.key = Some(key.to_string());
                before
            }
            _ => options,
        };
        match (*first, options) {
            (["-w", path], []) => {
                rule.path = Some(path_of(path)?);
                rule.perm = perm_of("rwxa");
            }
            (["-w", path], [["-p", perm]]) => {
                rule.path = Some(path_of(path)?);
                rule.perm = Some(perm_of(perm).ok_or(RULE_FORM)?);
            }
            (["-a", "always,exit" | "exit,always"], [_, ..]) => rule.add_options(options)?,
            (["-a", "never,exit" | "exit,never"], [_, ..]) => {
                rule.never = true;
                rule.add_options(options)?;
            }
            (["-a", "never,task" | "task,never"], []) if rule.key.is_none() => {
                rule.list = List::Task;
                rule.never = true;
            }
            (["-a", place], [["-F", field]]) if rule.key.is_none() => {
                let known = match place {
                    "never,filesystem" => ["fstype=tracefs", "fstype=debugfs"].contains(field),
                    "never,user" => field.strip_prefix("subj_type=").is_some_and(is_name),
                    // Records of programs, which no rule of the table makes.
                    "always,exclude" => {
                        ["msgtype=CRED_REFR", "msgtype=CRYPTO_KEY_USER"].contains(field)
                    }
                    _ => false,
                };
                if !known {
                    return Err(RULE_FORM);
                }
                rule.list = List::Other;
                rule.others.push(format!("{place} {field}"));
            }
            _ => return Err(RULE_FORM),
        }
        Ok(rule)
    }

    /// Adds the options of a rule of the `exit` list, without its key. `arch` stands first.
    fn add_options(&mut self, options: &[[&str; 2]]) -> Result<(), ParseError> {
        let options = match options {
            [["-F", "arch=b64"], rest @ ..] => {
                self.width = Width::B64;
                rest
            }
            [["-F", "arch=b32"], rest @ ..] => {
                self.width = Width::B32;
                rest
            }
            _ => options,
        };
        if options.is_empty() {
            return Err(RULE_FORM);
        }
        let mut calls = Vec::new();
        for option in options {
            match *option {
                ["-S", names] => calls.extend(names.split(',')),
                ["-F", field] => self.add_field(field)?,
                ["-C", "uid!=euid" | "euid!=uid"] => self.add_other("-C uid!=euid".to_string())?,
                ["-C", "auid!=obj_uid"] => self.add_other("-C auid!=obj_uid".to_string())?,
                _ => return Err(RULE_FORM),
            }
        }
        // `auditctl` takes a key only behind a call or a path, and `perm` stands for the uses of a path.
        if self.path.is_none() && (self.perm.is_some() || self.key.is_some() && calls.is_empty()) {
            return Err(RULE_FORM);
        }
        calls.sort_unstable();
        calls.dedup();
        match calls[..] {
            [] | ["all"] => {}
            // Without `arch`, the numbers of the calls hold for one width only.
            _ if self.width == Width::None || calls.contains(&"all") => return Err(RULE_FORM),
            _ => self.calls = Some(calls.into_iter().map(str::to_string).collect()),
        }
        Ok(())
    }

    /// Adds a `-F` field: a name, an operator and a value. Each can be there once.
    fn add_field(&mut self, field: &str) -> Result<(), ParseError> {
        let (name, operator, value) = ["!=", ">=", "=", "&"]
            .into_iter()
            .find_map(|operator| {
                let (name, value) = field.split_once(operator)?;
                Some((name, operator, value))
            })
            .ok_or(RULE_FORM)?;
        let value = match (name, operator) {
            ("path" | "dir", "=") if self.path.is_none() => {
                let path = path_of(value)?;
                if name == "path" && value.ends_with('/') {
                    return Err(RULE_FORM);
                }
                let folder = AUDIT_FOLDERS.contains(&merged(&path).as_str());
                if folder && name == "path" || !folder && name == "dir" && is_watched(&path) {
                    return Err(RULE_FOLDER);
                }
                self.path = Some(path);
                return Ok(());
            }
            ("perm", "=") if self.perm.is_none() => {
                self.perm = Some(perm_of(value).ok_or(RULE_FORM)?);
                return Ok(());
            }
            // The highest number is another name of `unset`, so `>=` does not take it.
            ("auid", "=" | "!=") if ["unset", "-1", "4294967295"].contains(&value) => {
                "unset".to_string()
            }
            ("auid", ">=" | "=") | ("uid" | "euid", "=")
                if let Some(id) = number_of(value)
                    && id != u32::MAX =>
            {
                id.to_string()
            }
            // `auditctl` ends the load at a user that the server does not have.
            ("uid" | "euid", "=") if value == "root" => "0".to_string(),
            ("subj_type", "=") if is_name(value) => value.to_string(),
            ("a0" | "a1" | "a2" | "a3", "=" | "&") => {
                format!("{:#x}", argument_of(value).ok_or(RULE_FORM)?)
            }
            ("exit", "=") if ["-EACCES", "-EPERM", "-EINVAL", "-EIO"].contains(&value) => {
                value.to_string()
            }
            ("success", "=") if ["0", "1"].contains(&value) => value.to_string(),
            ("exe", "=") if !value.ends_with('/') => path_of(value)?,
            _ => return Err(RULE_FORM),
        };
        self.add_other(format!("{name}{operator}{value}"))
    }

    fn add_other(&mut self, other: String) -> Result<(), ParseError> {
        // The text up to the value: a field can be there once with each operator.
        let start = |text: &str| text.trim_end_matches(|c| !"=&".contains(c)).to_string();
        if self.others.iter().any(|o| start(o) == start(&other)) {
            return Err(RULE_FORM);
        }
        self.others.push(other);
        Ok(())
    }

    /// Whether `rules` record everything that this rule of the table records. A rule of system calls
    /// can be covered by several rules, each with some of its calls. Any other needs one rule for its
    /// path, with no `arch`: the newer form of a watch, with one, is not taken.
    fn is_covered(&self, rules: &[Self]) -> bool {
        let wider: Vec<&Self> = rules
            .iter()
            .filter(|r| r.has_no_more_limits(self))
            .collect();
        match &self.calls {
            None => wider
                .iter()
                .any(|r| r.path.is_some() && r.width == Width::None && r.calls.is_none()),
            Some(calls) => calls.iter().all(|call| {
                wider.iter().any(|r| {
                    let width = match r.width {
                        // The rule holds for both widths, and is counted for its own only.
                        Width::None => Width::B64,
                        width => width,
                    };
                    width == self.width && r.calls.as_ref().is_none_or(|c| c.contains(call))
                })
            }),
        }
    }

    /// Whether this is a rule that records, and it has no field that `wanted` lacks. A field is
    /// compared as a text, so a wider range, such as `auid>=500`, is another field.
    fn has_no_more_limits(&self, wanted: &Self) -> bool {
        let path = |rule: &Self| rule.path.as_deref().map(merged);
        self.list == List::Exit
            && !self.never
            && (self.path.is_none() || path(self) == path(wanted))
            && self.perm.as_ref().is_none_or(|own| {
                let perm = wanted.perm.as_ref();
                perm.is_some_and(|perm| perm.chars().all(|c| own.contains(c)))
            })
            && self
                .others
                .iter()
                .all(|field| wanted.others.contains(field))
    }

    /// Whether this rule can keep an event of `wanted` out of the log. Its place in the list and the
    /// fields that make it narrower do not count.
    fn can_hide(&self, wanted: &Self) -> bool {
        self.never
            && (self.width == wanted.width || [self.width, wanted.width].contains(&Width::None))
            && match (&self.calls, &wanted.calls) {
                (Some(own), Some(calls)) => own.iter().any(|call| calls.contains(call)),
                _ => true,
            }
    }
}

/// The key of `-k <key>` or `-F key=<key>`.
fn key_of<'a>(option: &str, value: &'a str) -> Option<&'a str> {
    let key = match option {
        "-k" => value,
        "-F" => value.strip_prefix("key=")?,
        _ => return None,
    };
    let known = key.len() <= 128
        && !key.starts_with(['-', '.'])
        && !key.is_empty()
        && key
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c));
    known.then_some(key)
}

/// The accesses of `-p` or `perm` in order: letters of `rwxa`, each once.
fn perm_of(letters: &str) -> Option<String> {
    let mut perm: Vec<char> = letters.chars().collect();
    perm.sort_unstable();
    perm.dedup();
    let known =
        !perm.is_empty() && perm.len() == letters.len() && perm.iter().all(|c| "rwxa".contains(*c));
    known.then(|| perm.into_iter().collect())
}

/// A whole number of 32 bits, with no zero before it.
fn number_of(text: &str) -> Option<u32> {
    let known = all_digits(text) && (text == "0" || !text.starts_with('0'));
    known.then(|| text.parse().ok()).flatten()
}

/// The value of an argument of a system call, as a number of C.
fn argument_of(text: &str) -> Option<u32> {
    let (digits, radix) = if let Some(digits) = text.strip_prefix("0x") {
        (digits, 16)
    } else if text.starts_with('0') {
        (text, 8)
    } else {
        (text, 10)
    };
    let known = digits.bytes().all(|c| c.is_ascii_hexdigit());
    known.then(|| u32::from_str_radix(digits, radix).ok())?
}

/// The name of a type of SELinux.
fn is_name(word: &str) -> bool {
    word.len() <= 32
        && word.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
        && word
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"_-".contains(&c))
}

/// A path from the root in its plain form, with no slash at its end.
fn path_of(text: &str) -> Result<String, ParseError> {
    let path = text.strip_suffix('/').unwrap_or(text);
    let plain = |part: &str| {
        !["", ".", ".."].contains(&part)
            && part
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-+@:".contains(&c))
    };
    match path.strip_prefix('/') {
        Some(parts) if path.len() <= 255 && parts.split('/').all(plain) => Ok(path.to_string()),
        _ => Err(RULE_FORM),
    }
}

/// Whether a rule of the table names the path.
fn is_watched(path: &str) -> bool {
    let path = merged(path);
    AUDIT_RULES
        .iter()
        .flat_map(|(_, rules)| rules.iter().flat_map(|rule| rule.split(' ')))
        .any(|word| word.strip_prefix("path=").unwrap_or(word) == path)
}

/// The path with the folders of a merged `/usr`.
fn merged(path: &str) -> String {
    let old = ["/bin", "/sbin"].iter().any(|dir| {
        path.strip_prefix(dir)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    });
    if old {
        format!("/usr{path}")
    } else {
        path.to_string()
    }
}
