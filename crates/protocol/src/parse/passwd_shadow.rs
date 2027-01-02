//! `account_state`, `accounts` and `groups`, and the owner names of `root_path`.
//!
//! `account_state` reads the line of the account in `/etc/shadow` ([`account_shadow`]). The account fix
//! reads the outputs of `passwd -S <name>` and `getent shadow <name>` ([`status_letter`] and
//! [`expiry`]), as `fact_account_state` and `account_expiry` of the shell helper did.
//!
//! The helper reads whether the account exists from the exit code of `getent passwd` (`absent` on
//! exit 2) and asks the clock. Field 2 of the shadow line, the password hash, is never copied into a
//! value or an error of this module (design rule 3: no fact prints a secret). [`without_hashes`] takes
//! it out of the text before the file reader sends the text to the check service.

use std::collections::{HashMap, HashSet};

use super::{FileMeta, ParseError, all_digits, fields, id, is_space, lines, word};
use crate::facts::HOME_NOT_MOUNTED;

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

// --- The files /etc/passwd, /etc/shadow and /etc/group ------------------------------------------
//
// They are read as glibc's `files` source reads them: leading blanks are dropped, and an empty
// line and a line that starts with `#` are skipped. A line of any other form is an error, also
// the NIS entries that start with `+` or `-`, so no line is left out in silence.

const PASSWD_LINE: ParseError = ParseError("a line of /etc/passwd has an unexpected form");
const SHADOW_LINE: ParseError = ParseError("a line of /etc/shadow has an unexpected form");
const GROUP_LINE: ParseError = ParseError("a line of /etc/group has an unexpected form");

/// The state of a password field. The field itself is never kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Password {
    /// The field is empty: a login needs no password.
    Empty,
    /// The field starts with `!` or `*`: no password matches.
    Locked,
    /// The field is anything else.
    Set,
}

impl Password {
    fn of(field: &str) -> Self {
        if field.is_empty() {
            Self::Empty
        } else if field.starts_with(['!', '*']) {
            Self::Locked
        } else {
            Self::Set
        }
    }
}

/// A line of `/etc/passwd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    name: String,
    /// `None` for `x`: the password is in `/etc/shadow`.
    password: Option<Password>,
    uid: u32,
    gid: u32,
    home: String,
    shell: String,
}

impl Account {
    /// The user id.
    pub fn uid(&self) -> u32 {
        self.uid
    }

    /// The home folder as the file has it.
    pub fn home(&self) -> &str {
        &self.home
    }
}

/// A line of `/etc/shadow`, without its password field. An empty number is `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shadow {
    name: String,
    password: Password,
    last_change: Option<u32>,
    /// Minimum, maximum, warning, inactive and expiry.
    aging: [Option<u32>; 5],
}

/// A line of `/etc/group`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    name: String,
    gid: u32,
    members: Vec<String>,
}

impl Group {
    /// The group id.
    pub fn gid(&self) -> u32 {
        self.gid
    }
}

/// Reads each line that is not empty and no comment. The last of the `fields` fields of a line
/// holds the rest of it.
fn entries<T>(
    text: &str,
    fields: usize,
    error: ParseError,
    read: impl Fn(&[&str]) -> Option<T>,
) -> Result<Vec<T>, ParseError> {
    text.split('\n')
        .map(|line| line.trim_start_matches(is_space))
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let f: Vec<&str> = line.splitn(fields, ':').collect();
            if f.len() != fields || f[0].is_empty() || f[0].starts_with(['+', '-']) {
                return Err(error);
            }
            read(&f).ok_or(error)
        })
        .collect()
}

/// Reads `/etc/passwd`.
pub fn passwd(text: &str) -> Result<Vec<Account>, ParseError> {
    entries(text, 7, PASSWD_LINE, |f| {
        Some(Account {
            name: f[0].to_string(),
            password: (f[1] != "x").then(|| Password::of(f[1])),
            uid: id(f[2])?,
            gid: id(f[3])?,
            home: f[5].to_string(),
            shell: f[6].to_string(),
        })
    })
}

/// Reads `/etc/shadow`.
pub fn shadow(text: &str) -> Result<Vec<Shadow>, ParseError> {
    let number = |field: &str| match field {
        "" => Some(None),
        _ => id(field).map(Some),
    };
    entries(text, 9, SHADOW_LINE, |f| {
        // The last field is reserved: its form is checked, and its value is not used.
        number(f[8])?;
        Some(Shadow {
            name: f[0].to_string(),
            password: Password::of(f[1]),
            last_change: number(f[2])?,
            aging: [
                number(f[3])?,
                number(f[4])?,
                number(f[5])?,
                number(f[6])?,
                number(f[7])?,
            ],
        })
    })
}

/// Reads `/etc/group`.
pub fn group(text: &str) -> Result<Vec<Group>, ParseError> {
    entries(text, 4, GROUP_LINE, |f| {
        // No account name holds a colon, so a fifth field is no member.
        if f[3].contains(':') {
            return None;
        }
        Some(Group {
            name: f[0].to_string(),
            gid: id(f[2])?,
            members: f[3]
                .split(',')
                .map(|member| member.trim_start_matches(is_space))
                .filter(|member| !member.is_empty())
                .map(str::to_string)
                .collect(),
        })
    })
}

/// The text of `/etc/shadow` with the kind of each password in place of the password: an empty field,
/// `!` for a locked one, or the name of the method. [`shadow`] and [`account_shadow`] read the kinds
/// as they read the file. An empty line and a comment are left out, because a comment can hold an old
/// hash. A line of any other form refuses the whole file, so no hash can stand in another field.
pub fn without_hashes(text: &str) -> Result<String, ParseError> {
    let mut kept = String::with_capacity(text.len());
    for line in text.split('\n') {
        let line = line.trim_start_matches(is_space);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields: Vec<&str> = line.split(':').collect();
        let number = |field: &&str| field.is_empty() || id(field).is_some();
        if fields.len() != 9 || !fields[2..].iter().all(number) {
            return Err(SHADOW_LINE);
        }
        fields[1] = kind_of(fields[1]);
        kept.push_str(&fields.join(":"));
        kept.push('\n');
    }
    Ok(kept)
}

/// The kind of a password field, which holds no part of the field.
fn kind_of(field: &str) -> &'static str {
    const METHODS: [(&str, &str); 9] = [
        ("$y$", "yescrypt"),
        ("$gy$", "gost-yescrypt"),
        ("$6$", "sha512"),
        ("$5$", "sha256"),
        ("$2a$", "bcrypt"),
        ("$2b$", "bcrypt"),
        ("$2x$", "bcrypt"),
        ("$2y$", "bcrypt"),
        ("$1$", "md5"),
    ];
    match Password::of(field) {
        Password::Empty => return "",
        Password::Locked => return "!",
        Password::Set => {}
    }
    if let Some((_, name)) = METHODS.iter().find(|(start, _)| field.starts_with(start)) {
        return name;
    }
    let plain = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'/');
    if field.len() == 13 && field.bytes().all(plain) {
        return "des";
    }
    "unknown"
}

/// The status letter that `passwd -S` prints for an account, and its expiry as [`expiry`] reads it,
/// from the text of `/etc/shadow`, with or without its hashes. An account with no line, or with two,
/// is an error.
pub fn account_shadow(text: &str, name: &str) -> Result<(Letter, Option<u64>), ParseError> {
    let text = without_hashes(text)?;
    let of_account = |line: &&str| line.split(':').next() == Some(name);
    let mut found = text.lines().filter(of_account);
    let (Some(line), None) = (found.next(), found.next()) else {
        return Err(ParseError(
            "/etc/shadow does not have exactly one line for the account",
        ));
    };
    let letter = match Password::of(line.split(':').nth(1).unwrap_or_default()) {
        Password::Empty => Letter::Np,
        Password::Locked => Letter::L,
        Password::Set => Letter::P,
    };
    Ok((letter, expiry(line, name)?))
}

/// What the lines of `accounts` need beside `/etc/passwd`.
pub struct AccountContext<'a> {
    /// The lines of `/etc/shadow`. The first line of a name counts.
    pub shadow: &'a [Shadow],
    /// The lines of `/etc/group`.
    pub groups: &'a [Group],
    /// `UID_MIN`: an account with a UID below it is a system account.
    pub uid_min: u32,
    /// Today, in days since 1970-01-01.
    pub today: u64,
}

/// Why a home folder has no mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HomeError {
    /// It is in a folder that the account of the helper may not enter, so nothing is known about it.
    Closed,
    /// It is behind an automount that is not mounted, so nothing is known about it.
    NotMounted,
    /// Any other error, such as a loop of links or a mount that refuses the look.
    Unreadable,
}

/// The value of `accounts`: one line per account, in the order of the file. `stat` gives a home
/// folder after links, or `None` when the path is absent. An error of it prints `closed`,
/// `not-mounted` or `unreadable` for that account only, because a user can cause one in their own home. It is called
/// only with a path that starts with `/`, because any other home would resolve against the caller's
/// folder.
pub fn accounts_value(
    accounts: &[Account],
    context: &AccountContext,
    mut stat: impl FnMut(&str) -> Result<Option<FileMeta>, HomeError>,
) -> Result<String, ParseError> {
    if accounts.is_empty() {
        return Err(ParseError("/etc/passwd holds no account"));
    }
    let mut by_name: HashMap<&str, &Shadow> = HashMap::new();
    for entry in context.shadow {
        by_name.entry(&entry.name).or_insert(entry);
    }
    let gids: HashSet<u32> = context.groups.iter().map(|g| g.gid).collect();
    let yes_no = |yes: bool| if yes { "yes" } else { "no" };
    let mut lines = Vec::with_capacity(accounts.len());
    for account in accounts {
        let shadow = by_name.get(account.name.as_str());
        let state = match (account.password, shadow) {
            (Some(Password::Empty), _) => "empty",
            (Some(Password::Locked), _) => "locked",
            (Some(Password::Set), _) => "in-passwd",
            (None, Some(shadow)) => match shadow.password {
                Password::Empty => "empty",
                Password::Locked => "locked",
                Password::Set => "set",
            },
            // No password matches an `x` with no line in /etc/shadow.
            (None, None) => "locked",
        };
        let aging = shadow
            .map_or([None; 5], |s| s.aging)
            .map(|days| days.map_or("-1".to_string(), |d| d.to_string()))
            .join(" ");
        let future = shadow
            .and_then(|s| s.last_change)
            .is_some_and(|day| u64::from(day) > context.today);
        let home = if account.home.starts_with('/') {
            stat(&account.home)
        } else {
            Ok(None)
        };
        let (mode, owned) = match home {
            Ok(Some(meta)) => (
                format!("{:04o}", meta.mode),
                // An account with UID 0 owns a folder of root itself.
                match meta.uid {
                    uid if uid == account.uid => "yes",
                    0 => "root",
                    _ => "no",
                },
            ),
            Ok(None) => ("absent".to_string(), "-"),
            Err(HomeError::Closed) => ("closed".to_string(), "-"),
            Err(HomeError::NotMounted) => (HOME_NOT_MOUNTED.to_string(), "-"),
            Err(HomeError::Unreadable) => ("unreadable".to_string(), "-"),
        };
        let shell = match account.shell.as_str() {
            "" => "/bin/sh".to_string(),
            shell => word(shell),
        };
        lines.push(format!(
            "{} {} {} {shell} {state} {aging} {} {} {mode} {} {owned}",
            word(&account.name),
            account.uid,
            account.gid,
            yes_no(future),
            yes_no(gids.contains(&account.gid)),
            yes_no(account.uid < context.uid_min),
        ));
    }
    Ok(lines.join("\n"))
}

/// The value of `groups`: one line per group, in the order of the file.
pub fn groups_value(groups: &[Group]) -> Result<String, ParseError> {
    if groups.is_empty() {
        return Err(ParseError("/etc/group holds no group"));
    }
    let lines: Vec<String> = groups
        .iter()
        .map(|group| {
            let members: Vec<String> = group.members.iter().map(|m| word(m)).collect();
            let members = match members.join(",") {
                none if none.is_empty() => "-".to_string(),
                members => members,
            };
            format!("{} {} {members}", word(&group.name), group.gid)
        })
        .collect();
    Ok(lines.join("\n"))
}

/// The name that `root_path` prints for the owner `uid` of a folder.
pub fn owner_name(accounts: &[Account], uid: u32) -> String {
    name_of(accounts.iter().map(|a| (a.uid, a.name.as_str())), uid)
}

/// The name that `root_path` prints for the group `gid` of a folder.
pub fn group_name(groups: &[Group], gid: u32) -> String {
    name_of(groups.iter().map(|g| (g.gid, g.name.as_str())), gid)
}

/// The name of an id: `root` for 0, else the first name with the id. The number stands for an id
/// with no name, and for another id that is named `root`, so only id 0 ever prints `root`.
fn name_of<'a>(mut names: impl Iterator<Item = (u32, &'a str)>, wanted: u32) -> String {
    if wanted == 0 {
        return "root".to_string();
    }
    match names.find(|(id, _)| *id == wanted) {
        Some((_, name)) if name != "root" => word(name),
        _ => wanted.to_string(),
    }
}
