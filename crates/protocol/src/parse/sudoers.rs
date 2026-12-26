//! `sudo_defaults` and `sudo_rules`: the output of `cvtsudoers -c '' -f sudoers`, as "Sudo values" of
//! docs/designs/check_library.md says.
//!
//! The helper puts the text of each included file in the place of its include line ([`include`]) and
//! hands the result to `cvtsudoers`, which prints the merged configuration. It does not name the file
//! of a rule, so [`rules`] also reads the output for each drop-in alone and matches the texts of the
//! rules.
//!
//! The output is bytes, because a sudoers file can hold bytes that are no UTF-8. Such a byte prints as
//! its own escape, so two rules that differ only in it stay two lines.
//!
//! A form that the parser does not know is a [`ParseError`], never a skipped line: a rule that the
//! helper cannot read must not look like a rule that is not there.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use super::ParseError;
use crate::facts::{escape, escape_with, valid_escaped, valid_escaped_with};
use crate::tables::SUDO_DEFAULT_VALUES;

const FORM: ParseError = ParseError("cvtsudoers printed a line of an unexpected form");
const COUNT: ParseError =
    ParseError("the plain and the expanded output of cvtsudoers differ in their statements");

/// The main file, the first field of a rule that no drop-in gives.
const MAIN_FILE: &str = "/etc/sudoers";
/// The folder of the drop-ins, with its final slash.
const DROP_IN_DIR: &str = "/etc/sudoers.d/";

/// The scopes of a setting, with the character after `Defaults` that gives each.
const SCOPES: [(&str, u8); 5] = [
    ("all", b' '),
    ("user", b':'),
    ("host", b'@'),
    ("runas", b'>'),
    ("command", b'!'),
];

/// The tags of a command, in the order that field 4 of a rule prints them. The second of each pair
/// turns the first off.
const TAGS: [(&str, &str); 8] = [
    ("EXEC", "NOEXEC"),
    ("FOLLOW", "NOFOLLOW"),
    ("INTERCEPT", "NOINTERCEPT"),
    ("LOG_INPUT", "NOLOG_INPUT"),
    ("LOG_OUTPUT", "NOLOG_OUTPUT"),
    ("MAIL", "NOMAIL"),
    ("PASSWD", "NOPASSWD"),
    ("SETENV", "NOSETENV"),
];

/// The options of a command, which the fact leaves out.
const OPTIONS: [&str; 8] = [
    "APPARMOR_PROFILE",
    "CHROOT",
    "CWD",
    "NOTAFTER",
    "NOTBEFORE",
    "ROLE",
    "TIMEOUT",
    "TYPE",
];

const ALIASES: [&str; 4] = ["User_Alias ", "Host_Alias ", "Runas_Alias ", "Cmnd_Alias "];
const DIGESTS: [&str; 4] = ["sha224:", "sha256:", "sha384:", "sha512:"];

/// The character that a member of a list escapes besides those of every word, because the list
/// uses it itself.
const LIST_EXTRA: &[u8] = b",";
/// The same for a member of field 3.
const RUN_AS_EXTRA: &[u8] = b",():";

/// The value of `sudo_defaults` from the plain output for `/etc/sudoers`: `none`, or one line
/// `<name> <value> <scope>` per setting, sorted. An entry that a later one replaces for sure is left
/// out. sudo applies the entries for everyone, a host, a user and a run-as user in the order of the
/// files, and the last one that matches wins. After them it applies those for a command. So an entry
/// that sudo takes for sure ([`sudo_takes`]) replaces an earlier one of the same scope and list, and
/// one for everyone replaces an earlier one of each scope but `command`. sudo skips an entry that it
/// does not take, and the earlier one stays in force. Lists that differ in their text can overlap in
/// part, so both entries stay.
pub fn defaults(plain: impl AsRef<[u8]>) -> Result<String, ParseError> {
    /// The scope, the list and the line of an entry.
    type Entry = (&'static str, Vec<u8>, String);
    // The entries of each name that no later one replaces.
    let mut names: BTreeMap<String, Vec<Entry>> = BTreeMap::new();
    for statement in statements(plain.as_ref(), false)? {
        let Statement::Defaults {
            scope,
            list,
            settings,
        } = statement
        else {
            continue;
        };
        for setting in settings {
            let entries = names.entry(setting.name).or_default();
            if setting.taken {
                entries.retain(|(earlier, members, _)| {
                    let same = *earlier == scope && *members == list;
                    !same && (scope != "all" || *earlier == "command")
                });
            }
            entries.push((scope, list.clone(), format!("{} {scope}", setting.line)));
        }
    }
    let lines: BTreeSet<String> = names
        .into_values()
        .flatten()
        .map(|(_, _, line)| line)
        .collect();
    Ok(or_none(lines.into_iter().collect()))
}

/// The value of `sudo_rules`: `none`, or one line `<file> <users> <run-as> <tags> <command>` per
/// command of a rule, in the order that sudo reads them. `plain` and `expanded` are the outputs for
/// `/etc/sudoers` without and with `-e`. `drop_ins` holds the name of each file of
/// `/etc/sudoers.d` and its plain output, in the order of the names.
///
/// Rule `i` of the plain output is rule `i` of the expanded one. Each rule of a drop-in claims one
/// unclaimed rule of the same text, which gives the file. A rule without a claim gets
/// `/etc/sudoers`. The output of a drop-in also holds the rules of the files that it includes, so
/// they get the name of the drop-in. Of identical lines only the last stays, because the last match
/// wins. No rule is left out, also not the one that an earlier version of Seawall installed: nothing
/// uses it any more, so a target that still has it gets a finding.
pub fn rules<T>(
    plain: &T,
    expanded: &T,
    drop_ins: &[(String, T::Owned)],
) -> Result<String, ParseError>
where
    T: AsRef<[u8]> + ToOwned<Owned: AsRef<[u8]>> + ?Sized,
{
    let plain = statements(plain.as_ref(), false)?;
    let expanded = statements(expanded.as_ref(), true)?;
    let total = (plain.len(), expanded.len());
    let (plain, expanded) = (rules_of(plain), rules_of(expanded));
    // The total too, so that a rule that looks like a `Defaults` line cannot hide another one.
    if total.0 != total.1 || plain.len() != expanded.len() {
        return Err(COUNT);
    }
    let mut unclaimed: HashMap<&[u8], VecDeque<usize>> = HashMap::new();
    for (i, rule) in plain.iter().enumerate() {
        unclaimed.entry(&rule.text).or_default().push_back(i);
    }
    let mut files: Vec<Option<&str>> = vec![None; plain.len()];
    for (name, output) in drop_ins {
        for rule in rules_of(statements(output.as_ref(), false)?) {
            if let Some(i) = unclaimed
                .get_mut(rule.text.as_slice())
                .and_then(VecDeque::pop_front)
            {
                files[i] = Some(name);
            }
        }
    }
    let mut lines = Vec::new();
    for (rule, file) in expanded.iter().zip(files) {
        let file = match file {
            Some(name) => format!("{DROP_IN_DIR}{}", escape(name.as_bytes())),
            None => MAIN_FILE.to_string(),
        };
        lines.extend(rule.commands.iter().map(|c| format!("{file} {c}")));
    }
    let mut seen = HashSet::new();
    let mut kept: Vec<String> = lines
        .into_iter()
        .rev()
        .filter(|line| seen.insert(line.clone()))
        .collect();
    kept.reverse();
    Ok(or_none(kept))
}

fn or_none(lines: Vec<String>) -> String {
    if lines.is_empty() {
        "none".to_string()
    } else {
        lines.join("\n")
    }
}

/// Whether the word is field 1 of a line of `sudo_defaults`.
pub(crate) fn valid_setting(word: &str) -> bool {
    valid_setting_name(word.strip_prefix('!').unwrap_or(word))
}

fn valid_setting_name(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

/// Whether field 2 of a line of `sudo_defaults` can stand next to field 1. A `logfile` prints only
/// an absolute path, and any other text as `set`.
pub fn valid_setting_value(name: &str, value: &str) -> bool {
    match name {
        "logfile" => {
            matches!(value, "-" | "set") || (value.starts_with('/') && valid_escaped(value))
        }
        "timestamp_timeout" => {
            matches!(value, "-" | "set")
                || value.parse::<i64>().is_ok_and(|n| n.to_string() == value)
        }
        _ if name.starts_with('!') => value == "-",
        _ => matches!(value, "-" | "set"),
    }
}

/// Whether the word is field 1 of a line of `sudo_rules`.
pub(crate) fn valid_file(word: &str) -> bool {
    word == MAIN_FILE
        || word
            .strip_prefix(DROP_IN_DIR)
            .is_some_and(|name| valid_escaped(name) && is_drop_in(name))
}

/// Whether the word is field 2 of a line of `sudo_rules`.
pub(crate) fn valid_users(word: &str) -> bool {
    valid_list(word, LIST_EXTRA)
}

/// Whether the word is field 3 of a line of `sudo_rules`.
pub(crate) fn valid_run_as(word: &str) -> bool {
    match word.split_once(':') {
        None => matches!(word, "-" | "()") || valid_list(word, RUN_AS_EXTRA),
        Some((users, groups)) => {
            (users.is_empty() || valid_list(users, RUN_AS_EXTRA))
                && valid_list(groups, RUN_AS_EXTRA)
        }
    }
}

/// Whether the word is field 4 of a line of `sudo_rules`.
pub(crate) fn valid_tags(word: &str) -> bool {
    word == "-" || {
        let places: Vec<Option<usize>> = word.split(',').map(tag_place).collect();
        places.iter().all(Option::is_some) && places.windows(2).all(|w| w[0] < w[1])
    }
}

/// Whether the word is field 5 of a line of `sudo_rules`.
pub(crate) fn valid_command(word: &str) -> bool {
    let name = word.strip_prefix('!').unwrap_or(word);
    matches!(name, "sudoedit" | "list")
        || valid_alias(name)
        || (valid_escaped(name)
            && (name.starts_with('/') || (name.starts_with('^') && name.ends_with('$'))))
}

/// Whether sudo reads a file of this name in `/etc/sudoers.d`: it skips a name with a `.` or a
/// final `~`.
pub fn is_drop_in(name: &str) -> bool {
    !name.is_empty() && !name.contains(['.', '/']) && !name.ends_with('~')
}

/// What an include line of a sudoers file names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Include<'a> {
    /// One file.
    File(&'a str),
    /// The files of a folder.
    Folder(&'a str),
}

/// The include of a line, or `None` for any other line. `continues` says that the line before it ends
/// in a backslash ([`goes_on`]).
///
/// Only the plain form is read: blanks, the word, blanks, an absolute path of ASCII letters, digits,
/// `_`, `.`, `/` and `-`, and blanks. sudo knows more forms, such as a path in quotes. Each of them is
/// an error, because a line that is left in the text would lose its rules in silence: `cvtsudoers`
/// skips a file that it may not read, and exits 0.
pub fn include(line: &[u8], continues: bool) -> Result<Option<Include<'_>>, ParseError> {
    const ODD: ParseError = ParseError("an include line of sudo has a form that is not read");
    let line = line.strip_suffix(b"\n").unwrap_or(line).trim_ascii_start();
    let Some(rest) = line
        .strip_prefix(b"@include")
        .or_else(|| line.strip_prefix(b"#include"))
    else {
        return Ok(None);
    };
    let folder = rest.strip_prefix(b"dir");
    let rest = folder.unwrap_or(rest);
    match rest.first() {
        None | Some(b' ' | b'\t' | b'\r' | b'\\') => {}
        // A comment, such as `#includes`.
        Some(_) if line.starts_with(b"#") => return Ok(None),
        Some(_) => return Err(ODD),
    }
    let blank = |c: &u8| matches!(c, b' ' | b'\t');
    let path = std::str::from_utf8(rest).map_err(|_| ODD)?;
    let path = path.trim_matches([' ', '\t']);
    let plain = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'/' | b'-');
    if continues || !rest.first().is_some_and(blank) || !path.starts_with('/') {
        return Err(ODD);
    }
    if !path.bytes().all(plain) {
        return Err(ODD);
    }
    Ok(Some(match folder {
        Some(_) => Include::Folder(path),
        None => Include::File(path),
    }))
}

/// Whether sudo reads the next line as a part of this one: it ends in a backslash. Blanks after the
/// backslash change nothing.
pub fn goes_on(line: &[u8]) -> bool {
    line.trim_ascii_end().ends_with(b"\\")
}

/// Whether the word is one tag of a command, such as `NOPASSWD`.
pub fn is_tag(word: &str) -> bool {
    tag_place(word).is_some()
}

/// The place of the tag's pair in [`TAGS`].
fn tag_place(word: &str) -> Option<usize> {
    TAGS.iter()
        .position(|(on, off)| word == *on || word == *off)
}

fn valid_list(list: &str, extra: &[u8]) -> bool {
    list.split(',')
        .all(|m| valid_escaped_with(m.strip_prefix('!').unwrap_or(m), extra))
}

/// The name of an alias, or `ALL`, which has the same form.
fn valid_alias(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_uppercase())
        && name
            .bytes()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
}

/// One statement of the output. An alias definition is left out.
enum Statement {
    Defaults {
        scope: &'static str,
        /// The text of the list that the scope binds, empty for `all`.
        list: Vec<u8>,
        settings: Vec<Setting>,
    },
    Rule(Rule),
}

struct Setting {
    /// The name, without the `!` of a negated setting.
    name: String,
    /// Fields 1 and 2 of its line.
    line: String,
    /// Whether sudo takes it for sure, so that it replaces the earlier value.
    taken: bool,
}

struct Rule {
    /// The rule as `cvtsudoers` prints it, unfolded.
    text: Vec<u8>,
    /// Fields 2 to 5 of each of its commands.
    commands: Vec<String>,
}

fn rules_of(statements: Vec<Statement>) -> Vec<Rule> {
    statements
        .into_iter()
        .filter_map(|s| match s {
            Statement::Rule(rule) => Some(rule),
            Statement::Defaults { .. } => None,
        })
        .collect()
}

/// The statements of an output, in order. `expanded` says that `-e` made it. Then it has no alias
/// definition, so a line that looks like one is the rule of a user with that name. Its `Defaults`
/// lines are not read further, because the commands of a `Defaults!` line can have arguments there,
/// with nothing between them and the settings. The plain output has the same lines.
fn statements(output: &[u8], expanded: bool) -> Result<Vec<Statement>, ParseError> {
    let mut statements = Vec::new();
    for line in unfold(output) {
        if line.is_empty() || (!expanded && is_alias_definition(&line)) {
            continue;
        }
        let scope = line.strip_prefix(b"Defaults").and_then(|rest| {
            let first = rest.first()?;
            SCOPES.iter().find(|(_, c)| c == first)
        });
        let mut cursor = Cursor {
            bytes: &line,
            at: 0,
        };
        statements.push(match scope {
            Some(&(scope, _)) => {
                cursor.at = "Defaults".len() + 1;
                let (list, settings) = if expanded {
                    Default::default()
                } else {
                    (cursor.binding(scope)?, cursor.settings()?)
                };
                Statement::Defaults {
                    scope,
                    list,
                    settings,
                }
            }
            None => {
                let commands = cursor.rule()?;
                Statement::Rule(Rule {
                    text: line,
                    commands,
                })
            }
        });
    }
    Ok(statements)
}

fn is_alias_definition(line: &[u8]) -> bool {
    let name = ALIASES.iter().find_map(|kind| {
        let rest = line.strip_prefix(kind.as_bytes())?;
        let end = rest.windows(3).position(|text| text == b" = ")?;
        std::str::from_utf8(&rest[..end]).ok()
    });
    name.is_some_and(valid_alias)
}

/// The lines of the output, each folded line joined. `cvtsudoers` folds a long line at a blank,
/// also inside quotes: a backslash, a line feed and four blanks. A value can end in a backslash at
/// the end of a line, so the four blanks of the next line decide.
fn unfold(output: &[u8]) -> Vec<Vec<u8>> {
    let mut lines: Vec<Vec<u8>> = Vec::new();
    for line in output.split(|&byte| byte == b'\n') {
        if let (Some(rest), Some(last)) = (line.strip_prefix(b"    "), lines.last_mut())
            && last.ends_with(b"\\")
        {
            last.pop();
            last.push(b' ');
            last.extend_from_slice(rest);
        } else {
            lines.push(line.to_vec());
        }
    }
    lines
}

/// What a word is. `cvtsudoers` always escapes `:` and `=` in a member.
#[derive(Clone, Copy, PartialEq, Eq)]
enum WordKind {
    /// A user, a group, a host or a run-as member.
    Member,
    /// The value of a setting.
    Value,
}

/// A place in one unfolded line.
struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Cursor<'_> {
    fn rest(&self) -> &[u8] {
        &self.bytes[self.at..]
    }

    fn peek(&self) -> Option<u8> {
        self.rest().first().copied()
    }

    fn next_is(&self, text: &str) -> bool {
        self.rest().starts_with(text.as_bytes())
    }

    /// Steps over the text when it comes next.
    fn eat(&mut self, text: &str) -> bool {
        let next = self.next_is(text);
        if next {
            self.at += text.len();
        }
        next
    }

    /// Steps over the longest run of these bytes, which can be empty. Each caller wants ASCII only.
    fn take_while(&mut self, wanted: impl Fn(u8) -> bool) -> String {
        let mut run = String::new();
        while let Some(byte) = self.peek().filter(|&b| wanted(b)) {
            run.push(char::from(byte));
            self.at += 1;
        }
        run
    }

    /// One word up to a blank, a comma or the end, unescaped. In quotes, a backslash is an escape
    /// only before `"`. Outside, it is one only before the characters that `cvtsudoers` escapes, and
    /// any other backslash belongs to the word.
    fn word(&mut self, kind: WordKind) -> Result<Vec<u8>, ParseError> {
        let mut word = Vec::new();
        if self.eat("\"") {
            while !self.eat("\"") {
                if self.next_is("\\\"") {
                    self.at += 1;
                }
                word.push(self.peek().ok_or(FORM)?);
                self.at += 1;
            }
        } else {
            while let Some(byte) = self.peek() {
                match byte {
                    b' ' | b',' => break,
                    // Either a name that ends in a backslash and a separator, or a name that ends in
                    // a comma.
                    b'\\' if self.next_is("\\, ") => return Err(FORM),
                    b'\\' => {
                        if let Some(&escaped @ (b',' | b':' | b'=' | b'#' | b'"')) =
                            self.rest().get(1)
                        {
                            word.push(escaped);
                            self.at += 1;
                        } else {
                            word.push(byte);
                        }
                    }
                    b'"' => return Err(FORM),
                    // `%:` starts the name of a non-Unix group.
                    b':' if kind == WordKind::Member && word != b"%" => return Err(FORM),
                    b'=' if kind == WordKind::Member => return Err(FORM),
                    _ => word.push(byte),
                }
                self.at += 1;
            }
        }
        if word.is_empty() { Err(FORM) } else { Ok(word) }
    }

    /// A user or host list, up to and with the blank after it.
    fn members(&mut self) -> Result<Vec<String>, ParseError> {
        let mut members = Vec::new();
        loop {
            let negated = self.eat("!");
            let word = self.word(WordKind::Member)?;
            members.push(member(negated, &word, LIST_EXTRA));
            if self.eat(", ") {
                continue;
            }
            return if self.eat(" ") {
                Ok(members)
            } else {
                Err(FORM)
            };
        }
    }

    /// The text of the list of a `Defaults` line, after its scope character.
    fn binding(&mut self, scope: &str) -> Result<Vec<u8>, ParseError> {
        let start = self.at;
        match scope {
            "all" => {}
            "command" => self.command_binding()?,
            _ => {
                self.members()?;
            }
        }
        Ok(self.bytes[start..self.at].to_vec())
    }

    /// The settings of a `Defaults` line, after its list.
    fn settings(&mut self) -> Result<Vec<Setting>, ParseError> {
        let mut settings = Vec::new();
        loop {
            settings.push(self.setting()?);
            if self.peek().is_none() {
                return Ok(settings);
            }
            if !self.eat(", ") {
                return Err(FORM);
            }
        }
    }

    /// The commands of a `Defaults!` line, which have no arguments, up to and with the blank after
    /// them.
    fn command_binding(&mut self) -> Result<(), ParseError> {
        loop {
            self.eat("!");
            self.command_name()?;
            if self.eat(", ") {
                continue;
            }
            return if self.eat(" ") { Ok(()) } else { Err(FORM) };
        }
    }

    fn setting(&mut self) -> Result<Setting, ParseError> {
        let negated = self.eat("!");
        let name = self.take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_');
        if !valid_setting_name(&name) {
            return Err(FORM);
        }
        let (line, taken) = if negated {
            (format!("!{name} -"), sudo_takes(&name, true, None))
        } else if self.eat("=") {
            let value = self.word(WordKind::Value)?;
            (
                format!("{name} {}", setting_value(&name, &value)),
                sudo_takes(&name, false, Some(&value)),
            )
        } else if self.eat("+=") || self.eat("-=") {
            // Only a list takes these, and they change its earlier value.
            self.word(WordKind::Value)?;
            (format!("{name} set"), false)
        } else {
            (format!("{name} -"), sudo_takes(&name, false, None))
        };
        Ok(Setting { name, line, taken })
    }

    /// A rule: a user list, then one or more parts `<hosts> = <commands>` with ` : ` between them.
    /// Gives fields 2 to 5 of each command.
    fn rule(&mut self) -> Result<Vec<String>, ParseError> {
        let users = self.members()?.join(",");
        let mut commands = Vec::new();
        loop {
            self.members()?;
            if !self.eat("= ") {
                return Err(FORM);
            }
            // The run-as part and the tags hold for the next commands too, up to the end of the part.
            let mut run_as = "-".to_string();
            let mut tags = [None; TAGS.len()];
            loop {
                if self.eat("(") {
                    run_as = self.run_as()?;
                }
                self.options_and_tags(&mut tags)?;
                let command = self.command()?;
                commands.push(format!("{users} {run_as} {} {command}", tag_list(&tags)));
                if !self.eat(", ") {
                    break;
                }
            }
            if self.peek().is_none() {
                return Ok(commands);
            }
            if !self.eat(" : ") {
                return Err(FORM);
            }
        }
    }

    /// The run-as part after its `(`, up to and with the blank after its `)`.
    fn run_as(&mut self) -> Result<String, ParseError> {
        if self.eat(") ") {
            return Ok("()".to_string());
        }
        let mut value = String::new();
        if !self.eat(" : ") {
            let (users, closed) = self.run_as_members()?;
            value = users;
            if closed {
                return Ok(value);
            }
        }
        let (groups, closed) = self.run_as_members()?;
        if !closed {
            return Err(FORM);
        }
        value.push(':');
        value.push_str(&groups);
        Ok(value)
    }

    /// One list of a run-as part, and whether the `)` ended it. `cvtsudoers` does not escape a `)`
    /// in a name, so only the last one before a blank closes the part.
    fn run_as_members(&mut self) -> Result<(String, bool), ParseError> {
        let mut members = Vec::new();
        loop {
            let negated = self.eat("!");
            let quoted = self.peek() == Some(b'"');
            let mut word = self.word(WordKind::Member)?;
            if quoted && self.eat(")") {
                word.push(b')');
            }
            if self.eat(", ") {
                members.push(member(negated, &word, RUN_AS_EXTRA));
                continue;
            }
            let closed = !self.eat(" : ");
            if closed && (!self.eat(" ") || word.pop() != Some(b')') || word.is_empty()) {
                return Err(FORM);
            }
            members.push(member(negated, &word, RUN_AS_EXTRA));
            return Ok((members.join(","), closed));
        }
    }

    /// The options, which are left out, and the tags before a command.
    fn options_and_tags(
        &mut self,
        tags: &mut [Option<&'static str>; TAGS.len()],
    ) -> Result<(), ParseError> {
        loop {
            let start = self.at;
            let name = self.take_while(|c| c.is_ascii_uppercase() || c == b'_');
            if self.eat(":") {
                let place = tag_place(&name).ok_or(FORM)?;
                let (on, off) = TAGS[place];
                tags[place] = Some(if name == on { on } else { off });
            } else if self.eat("=") {
                if !OPTIONS.contains(&name.as_str()) {
                    return Err(FORM);
                }
                while self.peek().is_some_and(|c| c != b' ') {
                    self.at += 1;
                }
            } else {
                self.at = start;
                return Ok(());
            }
            if !self.eat(" ") {
                return Err(FORM);
            }
        }
    }

    /// A command with its digests and arguments, up to its separator. Gives field 5.
    fn command(&mut self) -> Result<String, ParseError> {
        while DIGESTS.iter().any(|kind| self.eat(kind)) {
            let digest =
                self.take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'='));
            let more = self.eat(",");
            if digest.is_empty()
                || !self.eat(" ")
                || (more && !DIGESTS.iter().any(|kind| self.next_is(kind)))
            {
                return Err(FORM);
            }
        }
        let negated = self.eat("!");
        let name = self.command_name()?;
        if name.starts_with(['/', '^']) || name == "sudoedit" {
            self.arguments()?;
        }
        Ok(if negated { format!("!{name}") } else { name })
    }

    /// A command without its arguments: a pattern, a path, or a word such as `ALL`.
    fn command_name(&mut self) -> Result<String, ParseError> {
        match self.peek() {
            Some(b'^') => self.pattern(),
            Some(b'/') => self.path(),
            _ => {
                let word = self.take_while(|c| c.is_ascii_alphanumeric() || c == b'_');
                if valid_alias(&word) || matches!(word.as_str(), "sudoedit" | "list") {
                    Ok(word)
                } else {
                    Err(FORM)
                }
            }
        }
    }

    /// A path up to a blank or a comma. sudo accepts a backslash in a path only as an escape, so a
    /// path never ends in one.
    fn path(&mut self) -> Result<String, ParseError> {
        let mut path = Vec::new();
        while let Some(byte) = self.peek() {
            match byte {
                b' ' | b',' => break,
                b'\\' => {
                    self.at += 1;
                    let escaped = self
                        .peek()
                        .filter(|c| matches!(c, b' ' | b',' | b':' | b'=' | b'#' | b'"'));
                    path.push(escaped.ok_or(FORM)?);
                }
                b':' | b'=' => return Err(FORM),
                _ => path.push(byte),
            }
            self.at += 1;
        }
        Ok(escape(&path))
    }

    /// A pattern from its `^` to its first `$` without a backslash before it. `cvtsudoers` escapes
    /// no comma, colon or blank in it. sudo reads a `$` after two backslashes in two ways, so an even
    /// number of them is refused.
    fn pattern(&mut self) -> Result<String, ParseError> {
        let start = self.at;
        let mut backslashes = 0usize;
        while let Some(byte) = self.peek() {
            self.at += 1;
            match byte {
                b'\\' => backslashes += 1,
                b'$' if backslashes == 0 => {
                    return if matches!(self.peek(), None | Some(b' ' | b',')) {
                        Ok(escape(&self.bytes[start..self.at]))
                    } else {
                        Err(FORM)
                    };
                }
                b'$' if backslashes.is_multiple_of(2) => return Err(FORM),
                _ => backslashes = 0,
            }
        }
        Err(FORM)
    }

    /// Steps over the arguments of a command, up to `, `, ` : ` or the end. Only the first argument
    /// can be a pattern.
    fn arguments(&mut self) -> Result<(), ParseError> {
        if self.eat(" ^") {
            self.at -= 1;
            self.pattern()?;
            return if self.at_separator() {
                Ok(())
            } else {
                Err(FORM)
            };
        }
        while !self.at_separator() {
            match self.peek() {
                // Either an argument that ends in a backslash and a separator, or an escaped comma.
                // It is an escaped comma for sure when no command can start after it.
                Some(b'\\') if self.next_is("\\, ") => {
                    if starts_command(&self.rest()[3..]) {
                        return Err(FORM);
                    }
                    self.at += 3;
                }
                Some(b'\\') if matches!(self.rest().get(1), Some(b',' | b':')) => self.at += 2,
                Some(b',' | b':') => return Err(FORM),
                _ => self.at += 1,
            }
        }
        Ok(())
    }

    fn at_separator(&self) -> bool {
        self.peek().is_none() || self.next_is(", ") || self.next_is(" : ")
    }
}

/// Whether the text after a comma and a blank can be the next command of a rule.
fn starts_command(text: &[u8]) -> bool {
    text.first()
        .is_none_or(|c| matches!(c, b'/' | b'^' | b'!' | b'(') || c.is_ascii_uppercase())
        || ["sudoedit", "list"]
            .iter()
            .chain(&DIGESTS)
            .any(|word| text.starts_with(word.as_bytes()))
}

fn member(negated: bool, word: &[u8], extra: &[u8]) -> String {
    let mark = if negated { "!" } else { "" };
    format!("{mark}{}", escape_with(word, extra))
}

/// Field 4: the tags in force, or `-`.
fn tag_list(tags: &[Option<&str>]) -> String {
    let set: Vec<&str> = tags.iter().flatten().copied().collect();
    if set.is_empty() {
        "-".to_string()
    } else {
        set.join(",")
    }
}

/// Whether every supported sudo takes a setting in this form for sure, as `defaults.c` of sudo 1.9.9 to
/// 1.9.16 does. It knows the settings that a check reads. For any other name it is false, so no entry
/// of that name is left out.
fn sudo_takes(name: &str, negated: bool, value: Option<&[u8]>) -> bool {
    match (name, value) {
        ("authenticate" | "use_pty", value) => value.is_none(),
        ("exempt_group" | "logfile" | "timestamp_timeout", None) => negated,
        ("exempt_group", Some(_)) => true,
        ("logfile", Some(path)) => is_log_path(path),
        // sudo keeps the minutes as seconds.
        ("timestamp_timeout", Some(text)) => {
            minutes(text).is_some_and(|n| n.checked_mul(60).is_some())
        }
        _ => false,
    }
}

/// Whether sudo takes the text as the path of its log file: absolute and shorter than `PATH_MAX`.
fn is_log_path(text: &[u8]) -> bool {
    text.starts_with(b"/") && text.len() < 4096
}

/// Field 2 of a setting with `=`: the value only for a name of [`SUDO_DEFAULT_VALUES`], because the
/// others are free text that can hold a secret. A value that sudo does not take is `set` too.
fn setting_value(name: &str, value: &[u8]) -> String {
    if !SUDO_DEFAULT_VALUES.contains(&name) {
        return "set".to_string();
    }
    if name == "timestamp_timeout" {
        return minutes(value).map_or("set".to_string(), |n| n.to_string());
    }
    if name == "logfile" && !is_log_path(value) {
        return "set".to_string();
    }
    escape(value)
}

/// A number of minutes as a whole number, rounded away from zero, so that a value above a bound
/// stays above it and a negative one stays negative. `None` for a text that is not an optional sign
/// and digits with at most one `.`, and for a number outside `i64`.
fn minutes(value: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(value).ok()?;
    let (negative, digits) = match text.strip_prefix('-') {
        Some(digits) => (true, digits),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    let (whole, fraction) = digits.split_once('.').unwrap_or((digits, ""));
    if whole.len() + fraction.len() == 0
        || !whole
            .bytes()
            .chain(fraction.bytes())
            .all(|c| c.is_ascii_digit())
    {
        return None;
    }
    let whole: i64 = if whole.is_empty() {
        0
    } else {
        whole.parse().ok()?
    };
    let up = i64::from(fraction.bytes().any(|c| c != b'0'));
    let rounded = whole.checked_add(up)?;
    Some(if negative { -rounded } else { rounded })
}
