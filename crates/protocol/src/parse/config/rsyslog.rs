//! `rsyslog.conf`: the widest mode of new log files, and whether a file has a network input or an
//! action that forwards.
//!
//! The scanner follows the lexer of rsyslog, because its comments cannot be found by a search: the
//! `/*` of `$IncludeConfig /etc/rsyslog.d/*.conf` starts none. Where a statement, a selector or an
//! action can start, `#` and `/*` start a comment. A directive and an action of the old syntax go
//! to the end of the line, whatever they hold. `name(...)` and the condition of `if` have rules of
//! their own. Every letter case is the same.

use super::{Include, Includes, PRESENT, REFUSED_LINE};
use crate::parse::ParseError;

/// The mode of a new log file that no setting names.
const DEFAULT_MODE: u32 = 0o644;

/// The modules that can listen on the network: the key, the module, and the directive of the old
/// syntax that starts a listener, in lower case.
const LISTENERS: [(&str, &str, Option<&str>); 7] = [
    ("input_imtcp", "imtcp", Some("$inputtcpserverrun")),
    ("input_imudp", "imudp", Some("$udpserverrun")),
    ("input_imptcp", "imptcp", Some("$inputptcpserverrun")),
    ("input_imrelp", "imrelp", Some("$inputrelpserverrun")),
    ("input_imgssapi", "imgssapi", Some("$inputgssserverrun")),
    ("input_imdtls", "imdtls", None),
    ("input_imczmq", "imczmq", None),
];

/// The statements that take `name(...)`.
const OBJECTS: [&str; 15] = [
    "main_queue",
    "timezone",
    "parser",
    "global",
    "template",
    "ruleset",
    "property",
    "constant",
    "input",
    "module",
    "lookup_table",
    "dyn_stats",
    "percentile_stats",
    "include",
    "action",
];

#[derive(Default)]
struct State {
    /// The bits of every mode that a log file can be created with, or `None` without a mode.
    modes: Option<u32>,
    /// Why the mode of an action is not known. It says nothing about the other keys.
    mode_error: Option<ParseError>,
    /// The mode of the `$FileCreateMode` that holds at this place, or `None` where the default
    /// holds. It counts only when an action uses it.
    legacy_mode: Option<u32>,
    /// The mode that `module(load="builtin:omfile")` gives the `action()` lines after it.
    module_mode: Option<Result<u32, ParseError>>,
    /// Whether a `module()` line that gives no mode can be the first one for omfile, because its
    /// `load` is not in the files.
    module_unknown: bool,
    /// Whether an action rotates its file by size.
    rotates: bool,
    /// Whether each module of `LISTENERS` has an input.
    inputs: [bool; LISTENERS.len()],
    forward: Forward,
}

/// The actions of the modules that forward, `omfwd` and `omrelp`.
#[derive(Default)]
struct Forward {
    on: bool,
    /// Whether text that is not in the files decides if an action is on.
    unknown: bool,
}

impl Forward {
    fn add(&mut self, enabled: Option<bool>) {
        match enabled {
            Some(on) => self.on |= on,
            None => self.unknown = true,
        }
    }

    fn present(&self) -> Result<bool, ParseError> {
        if self.unknown && !self.on {
            return Err(UNKNOWN_TEXT);
        }
        Ok(self.on)
    }
}

/// The value of `$FileCreateMode`, of an input key of `LISTENERS` or of `action_forward`.
pub(super) fn value(
    key: &str,
    main: &str,
    includes: &mut Includes<'_>,
) -> Result<Option<String>, ParseError> {
    let mut state = State::default();
    read(main, 0, &mut state, includes)?;
    let present = match key {
        "action_forward" => state.forward.present()?,
        _ => match LISTENERS.iter().position(|(name, ..)| *name == key) {
            Some(listener) => state.inputs[listener],
            None => return state.file_mode(),
        },
    };
    Ok(present.then(|| PRESENT.to_string()))
}

fn read(
    text: &str,
    depth: usize,
    state: &mut State,
    includes: &mut Includes<'_>,
) -> Result<(), ParseError> {
    let text = join_lines(text)?;
    let mut scanner = Scanner {
        text: &text,
        at: 0,
        line_start: true,
    };
    while let Some(statement) = scanner.next()? {
        let include = match statement {
            Statement::Directive(line) => {
                state.directive(line)?;
                continue;
            }
            Statement::LegacyAction(action) => {
                state.legacy_action(action);
                continue;
            }
            Statement::IncludeConfig(path) => Include::Rsyslog {
                path: path.to_string(),
                optional: false,
            },
            Statement::Object(name, parameters) => {
                if name != "include" {
                    state.object(name, &parameters)?;
                    continue;
                }
                match included(&parameters)? {
                    Some(include) => include,
                    None => continue,
                }
            }
        };
        for text in includes.texts(&include, depth)? {
            read(&text, depth + 1, state, includes)?;
        }
    }
    Ok(())
}

impl State {
    fn directive(&mut self, line: &str) -> Result<(), ParseError> {
        let end = line.find([' ', '\t']).unwrap_or(line.len());
        let (name, value) = line.split_at(end);
        match name.to_ascii_lowercase().as_str() {
            "$filecreatemode" => self.legacy_mode = Some(file_mode(value.trim())?),
            "$resetconfigvariables" => self.legacy_mode = None,
            name => self.add_input(|(_, _, directive)| *directive == Some(name)),
        }
        Ok(())
    }

    fn add_input(&mut self, is: impl Fn(&(&str, &str, Option<&str>)) -> bool) {
        if let Some(listener) = LISTENERS.iter().position(is) {
            self.inputs[listener] = true;
        }
    }

    fn add_mode(&mut self, mode: u32) {
        self.modes = Some(self.modes.unwrap_or(0) | mode);
    }

    /// Adds the mode that the old syntax has at this place.
    fn add_legacy_mode(&mut self) {
        self.add_mode(self.legacy_mode.unwrap_or(DEFAULT_MODE));
    }

    /// The value of `$FileCreateMode` after the whole configuration. Each mode holds for some of
    /// the files only, so all of them count.
    fn file_mode(mut self) -> Result<Option<String>, ParseError> {
        if let Some(error) = self.mode_error {
            return Err(error);
        }
        // The file after a rotation by size gets the mode that the old syntax has at the end,
        // whatever the action says.
        if self.rotates {
            self.add_legacy_mode();
        }
        Ok(self.modes.map(|modes| format!("{modes:04o}")))
    }

    fn legacy_action(&mut self, action: &str) {
        if let Some(target) = action.strip_prefix('@') {
            self.forward.on |= names_a_host(target.strip_prefix('@').unwrap_or(target));
            return;
        }
        // rsyslog compares this name in exact letters, and reads no options in brackets after it.
        if let Some(target) = action.strip_prefix(":omrelp:") {
            self.forward.on |= starts_a_host(target);
            return;
        }
        let file = match action.get(..8) {
            Some(start) if start.eq_ignore_ascii_case(":omfile:") => &action[8..],
            _ => action,
        };
        let file = file.strip_prefix('-').unwrap_or(file);
        // An output channel, `$name`, has a size limit.
        self.rotates |= file.starts_with('$');
        if file.starts_with(['/', '.', '?', '$']) {
            self.add_legacy_mode();
        }
    }

    fn object(&mut self, name: &str, parameters: &[Parameter]) -> Result<(), ParseError> {
        if name == "module" {
            self.module(parameters);
            return Ok(());
        }
        if !matches!(name, "input" | "action") {
            return Ok(());
        }
        let Some(kind) = parameters.iter().find(|p| p.name == "type") else {
            return Ok(());
        };
        // Text in backticks comes from the environment of rsyslog.
        let kind = kind.value.as_ref().ok_or(UNKNOWN_TEXT)?;
        let kind = kind.to_ascii_lowercase();
        match (name, kind.as_str()) {
            // An imptcp input with a path listens on a Unix socket only.
            ("input", "imptcp") if parameters.iter().any(|p| p.name == "path") => {}
            // Any other argument counts, so a listener that is turned off is still reported.
            ("input", kind) => self.add_input(|(_, module, _)| *module == kind),
            (_, "omfwd" | "omrelp") => self.forward.add(enabled(parameters)),
            (_, "omfile") => self.omfile(parameters),
            _ => {}
        }
        Ok(())
    }

    /// Reads the mode that a `module()` line gives the `omfile` actions after it. rsyslog takes
    /// the first line for the module, and compares its name in exact letters.
    fn module(&mut self, parameters: &[Parameter]) {
        let Some(load) = parameters.iter().find(|p| p.name == "load") else {
            return;
        };
        let on = enabled(parameters);
        if on == Some(false) || self.module_mode.is_some() {
            return;
        }
        match &load.value {
            Some(load) if load != "builtin:omfile" => return,
            // This line can be the one for omfile, whose files then have the default mode.
            None if !parameters.iter().any(|p| p.name == CREATE_MODE) => {
                self.module_unknown = true;
                return;
            }
            _ => {}
        }
        self.module_mode = Some(if load.value.is_none() || on.is_none() {
            Err(UNKNOWN_TEXT)
        } else {
            match create_mode(parameters).map(|mode| mode.unwrap_or(DEFAULT_MODE)) {
                // The earlier line gives the default, so only that mode is sure.
                Ok(mode) if self.module_unknown && mode != DEFAULT_MODE => Err(UNKNOWN_TEXT),
                mode => mode,
            }
        });
    }

    /// Reads the mode of an `action(type="omfile")`, which never takes `$FileCreateMode`.
    fn omfile(&mut self, parameters: &[Parameter]) {
        // An action that text outside the files turns on or off counts as on.
        if enabled(parameters) == Some(false) {
            return;
        }
        self.rotates |= parameters.iter().any(|p| p.name == "rotation.sizelimit");
        let mode = match create_mode(parameters) {
            Ok(None) => self.module_mode.unwrap_or(Ok(DEFAULT_MODE)),
            Ok(Some(mode)) => Ok(mode),
            Err(error) => Err(error),
        };
        match mode {
            Ok(mode) => self.add_mode(mode),
            Err(error) => self.mode_error = Some(error),
        }
    }
}

/// The parameter for the mode of new files, in lower case.
const CREATE_MODE: &str = "filecreatemode";

/// The bits of every `fileCreateMode` of one statement, or `None` when it has none. A mode is a
/// `0` and three or four octal digits.
fn create_mode(parameters: &[Parameter]) -> Result<Option<u32>, ParseError> {
    const NOT_A_MODE: ParseError = ParseError("a fileCreateMode is not a mode");
    let mut modes = None;
    for parameter in parameters.iter().filter(|p| p.name == CREATE_MODE) {
        let digits = parameter.value.as_ref().ok_or(UNKNOWN_TEXT)?;
        let octal = digits.starts_with('0') && digits.bytes().all(|c| matches!(c, b'0'..=b'7'));
        if !octal || !matches!(digits.len(), 4 | 5) {
            return Err(NOT_A_MODE);
        }
        let mode = u32::from_str_radix(digits, 8).map_err(|_| NOT_A_MODE)?;
        modes = Some(modes.unwrap_or(0) | mode);
    }
    Ok(modes)
}

const UNKNOWN_TEXT: ParseError =
    ParseError("the rsyslog configuration has text that is not in its files");

/// Whether `config.enabled` leaves a statement on. `None` when its value is not in the file.
fn enabled(parameters: &[Parameter]) -> Option<bool> {
    match parameters.iter().find(|p| p.name == "config.enabled") {
        Some(parameter) => parameter.value.as_ref().map(|value| value == "on"),
        None => Some(true),
    }
}

/// The files of an `include(...)`, or `None` for one that is turned off or names nothing.
fn included(parameters: &[Parameter]) -> Result<Option<Include>, ParseError> {
    if !enabled(parameters).ok_or(UNKNOWN_TEXT)? {
        return Ok(None);
    }
    let find = |name: &str| parameters.iter().find(|p| p.name == name);
    if find("text").is_some() {
        return Err(UNKNOWN_TEXT);
    }
    let Some(file) = find("file") else {
        return Ok(None);
    };
    Ok(Some(Include::Rsyslog {
        path: file.value.clone().ok_or(UNKNOWN_TEXT)?,
        optional: find("mode").is_some_and(|mode| mode.value.as_deref() == Some("optional")),
    }))
}

/// The value of `$FileCreateMode`: a `0` and three octal digits, then nothing but a comment.
fn file_mode(value: &str) -> Result<u32, ParseError> {
    const NOT_A_MODE: ParseError = ParseError("a $FileCreateMode is not a mode");
    let (digits, rest) = value.split_at_checked(4).ok_or(NOT_A_MODE)?;
    let octal = digits.starts_with('0') && digits.bytes().all(|c| matches!(c, b'0'..=b'7'));
    if !octal || !(rest.is_empty() || rest.starts_with([' ', '\t', '#'])) {
        return Err(NOT_A_MODE);
    }
    if !matches!(rest.trim_start().chars().next(), None | Some('#')) {
        return Err(NOT_A_MODE);
    }
    u32::from_str_radix(digits, 8).map_err(|_| NOT_A_MODE)
}

/// Whether the text after the `@` or `@@` of an action starts with a host, after options in
/// brackets.
fn names_a_host(target: &str) -> bool {
    let target = match target.strip_prefix('(') {
        Some(options) => match options.split_once(')') {
            Some((_, host)) => host,
            None => return false,
        },
        None => target,
    };
    starts_a_host(target)
}

fn starts_a_host(target: &str) -> bool {
    target.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '[')
}

/// The longest line that rsyslog reads as one. It splits a longer one, and the rest of a comment
/// then counts as a line of its own.
const MAX_LINE: usize = 10_238;

/// Joins each line that ends in `\` with the next one, whose leading blanks go: rsyslog does this
/// before it looks for comments. The trailing blanks of every line go too. An empty or blank line
/// ends a line that goes on.
fn join_lines(text: &str) -> Result<String, ParseError> {
    let mut joined = String::with_capacity(text.len() + 1);
    let mut goes_on = false;
    for line in text.strip_suffix('\n').unwrap_or(text).split('\n') {
        if line.len() > MAX_LINE {
            return Err(ParseError(
                "a line of the rsyslog configuration is too long",
            ));
        }
        let line = if goes_on {
            line.trim_start_matches(super::is_space)
        } else {
            line
        };
        let line = line.trim_end_matches(super::is_space);
        let before = line.strip_suffix('\\');
        goes_on = before.is_some();
        joined.push_str(before.unwrap_or(line));
        if !goes_on {
            joined.push('\n');
        }
    }
    Ok(joined)
}

/// What the scanner finds. Everything else, such as a selector or a keyword, says nothing about
/// the keys.
enum Statement<'a> {
    /// A `$` line, up to its end.
    Directive(&'a str),
    /// The path of `$IncludeConfig`.
    IncludeConfig(&'a str),
    /// An action of the old syntax, up to the end of its line.
    LegacyAction(&'a str),
    /// `name(...)`, the name in lower case.
    Object(&'static str, Vec<Parameter>),
}

struct Parameter {
    /// In lower case.
    name: String,
    /// The text, or `None` for text in backticks and for a list.
    value: Option<String>,
}

struct Scanner<'a> {
    text: &'a str,
    at: usize,
    /// Whether only blanks stand between the start of the line and this place.
    line_start: bool,
}

impl<'a> Scanner<'a> {
    fn rest(&self) -> &'a str {
        &self.text[self.at..]
    }

    /// Goes over `length` bytes and returns them.
    fn take(&mut self, length: usize) -> &'a str {
        let taken = &self.rest()[..length];
        self.at += length;
        self.line_start = false;
        taken
    }

    /// Goes to the end of the line, before its line feed.
    fn take_line(&mut self) -> &'a str {
        let rest = self.rest();
        self.take(rest.find('\n').unwrap_or(rest.len()))
    }

    fn skip_blanks(&mut self) {
        let rest = self.rest();
        self.take(rest.len() - rest.trim_start_matches([' ', '\t', '\n']).len());
    }

    /// Goes over a `/* */` comment. One without an end hides the rest of the configuration, so it
    /// is an error.
    fn skip_comment(&mut self) -> Result<(), ParseError> {
        let end = self.rest()[2..].find("*/").ok_or(REFUSED_LINE)?;
        self.take(end + 4);
        Ok(())
    }

    /// Goes over a string and returns its text with the `\` forms replaced.
    fn take_string(&mut self) -> Result<String, ParseError> {
        let mut text = String::new();
        let mut chars = self.rest().char_indices();
        let quote = chars.next().map(|(_, c)| c);
        while let Some((at, c)) = chars.next() {
            if Some(c) == quote {
                self.take(at + 1);
                return Ok(text);
            }
            if c != '\\' {
                text.push(c);
                continue;
            }
            let (at, escaped) = chars.next().ok_or(REFUSED_LINE)?;
            let code = &self.rest()[at..];
            let digits = code
                .bytes()
                .take(3)
                .take_while(|c| matches!(c, b'0'..=b'7'))
                .count();
            match u8::from_str_radix(&code[..digits], 8) {
                Ok(byte) => {
                    text.push(char::from(byte));
                    // The digits are one byte each.
                    chars.by_ref().take(digits - 1).for_each(drop);
                }
                Err(_) => text.push(escaped),
            }
        }
        Err(REFUSED_LINE)
    }

    /// The next statement, or `None` at the end of the text.
    fn next(&mut self) -> Result<Option<Statement<'a>>, ParseError> {
        loop {
            let rest = self.rest();
            let mut chars = rest.chars();
            let Some(first) = chars.next() else {
                return Ok(None);
            };
            let second = chars.next().filter(|c| *c != '\n');
            match first {
                '\n' => {
                    self.take(1);
                    self.line_start = true;
                }
                ' ' | '\t' => self.at += 1,
                '#' => {
                    self.take_line();
                }
                '/' if second == Some('*') => self.skip_comment()?,
                '$' if second.is_some_and(|c| c.is_ascii_alphabetic()) => {
                    const INCLUDE: &str = "$includeconfig";
                    let is_include = rest
                        .get(..INCLUDE.len())
                        .is_some_and(|start| start.eq_ignore_ascii_case(INCLUDE));
                    if !is_include {
                        return Ok(Some(Statement::Directive(self.take_line())));
                    }
                    self.take(INCLUDE.len());
                    self.skip_blanks();
                    let rest = self.rest();
                    let end = rest.find([' ', '\t', '\n']).unwrap_or(rest.len());
                    if end == 0 {
                        return Err(REFUSED_LINE);
                    }
                    // rsyslog reads on after the path, so a comment can follow it.
                    return Ok(Some(Statement::IncludeConfig(self.take(end))));
                }
                ':' => {
                    let filter = property_filter(rest).filter(|_| self.line_start);
                    if let Some(length) = filter {
                        self.take(length);
                    } else if names_a_module(rest) {
                        return Ok(Some(Statement::LegacyAction(self.take_line())));
                    } else {
                        self.take(1);
                    }
                }
                '/' | '|' | '.' | '-' | '@' | '^' | '?' | '~' | '>' if second.is_some() => {
                    return Ok(Some(Statement::LegacyAction(self.take_line())));
                }
                // The selector of a program or of a host.
                '!' | '+' => {
                    self.take(rest.find([' ', '\t', '\n']).unwrap_or(rest.len()));
                }
                _ => {
                    if let Some(statement) = self.word()? {
                        return Ok(Some(statement));
                    }
                }
            }
        }
    }

    /// Goes over a selector, a keyword with its condition, or another word. Returns a statement
    /// `name(...)`.
    fn word(&mut self) -> Result<Option<Statement<'a>>, ParseError> {
        let rest = self.rest();
        let length = rest
            .bytes()
            .take_while(|c| {
                c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'+' | b',' | b';')
            })
            .count();
        let object = OBJECTS.into_iter().find_map(|name| {
            let after = strip_word(rest, name)?;
            let bracket = after
                .trim_start_matches([' ', '\t', '\n'])
                .strip_prefix('(')?;
            Some((name, rest.len() - bracket.len()))
        });
        if let Some((name, length)) = object {
            self.take(length);
            return Ok(Some(Statement::Object(name, self.parameters()?)));
        }
        if self.line_start
            && let Some(selector) = priority_filter(rest).filter(|selector| *selector >= length)
        {
            self.take(selector);
            return Ok(None);
        }
        if length == 0 {
            // A bracket, `&`, `*`, or a character that rsyslog skips with an error.
            self.take(rest.chars().next().map_or(0, char::len_utf8));
            return Ok(None);
        }
        let word = self.take(length).to_ascii_lowercase();
        match word.as_str() {
            "if" | "foreach" | "set" | "reset" | "unset" | "call_indirect" => {
                self.skip_condition()?;
            }
            "call" => {
                self.skip_blanks();
                let rest = self.rest();
                self.take(rest.find([' ', '\t', '\n']).unwrap_or(rest.len()));
            }
            "reload_lookup_table" => self.skip_call()?,
            _ => {}
        }
        Ok(None)
    }

    /// Goes over the condition of `if` to its `then`, the list of `foreach` to its `do`, and an
    /// assignment to its `;`. Only `/* */` is a comment here.
    fn skip_condition(&mut self) -> Result<(), ParseError> {
        loop {
            let rest = self.rest();
            let first = rest.chars().next().ok_or(REFUSED_LINE)?;
            match first {
                '"' | '\'' | '`' => {
                    self.take_string()?;
                }
                '/' if rest.starts_with("/*") => self.skip_comment()?,
                ';' => {
                    self.take(1);
                    return Ok(());
                }
                '$' => {
                    // A variable, such as $!then, is one word.
                    let name = rest[1..].trim_start_matches(|c: char| {
                        c.is_ascii_alphanumeric()
                            || matches!(c, '@' | '_' | '!' | '-' | '.' | '[' | ']' | '$' | '/')
                    });
                    // `$x/*` divides nothing: the comment starts after the name.
                    let length = rest.len() - name.len();
                    let length = rest[..length].find("/*").unwrap_or(length);
                    self.take(length.max(1));
                }
                c if c.is_ascii_alphabetic() => {
                    let length = rest
                        .bytes()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == b'_')
                        .count();
                    let word = self.take(length);
                    if ["then", "do"]
                        .iter()
                        .any(|end| end.eq_ignore_ascii_case(word))
                    {
                        return Ok(());
                    }
                }
                c => {
                    self.take(c.len_utf8());
                }
            }
        }
    }

    /// Goes over the brackets of `reload_lookup_table(...)`.
    fn skip_call(&mut self) -> Result<(), ParseError> {
        loop {
            match self.rest().chars().next().ok_or(REFUSED_LINE)? {
                '"' | '\'' => {
                    self.take_string()?;
                }
                ')' => {
                    self.take(1);
                    return Ok(());
                }
                c => {
                    self.take(c.len_utf8());
                }
            }
        }
    }

    /// The parameters of `name(...)`, after the opening bracket.
    fn parameters(&mut self) -> Result<Vec<Parameter>, ParseError> {
        let mut parameters = Vec::new();
        loop {
            self.skip_inside()?;
            let rest = self.rest();
            if rest.starts_with(')') {
                self.take(1);
                return Ok(parameters);
            }
            let length = rest
                .bytes()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.'))
                .count();
            if length == 0 {
                return Err(REFUSED_LINE);
            }
            let name = self.take(length).to_ascii_lowercase();
            self.skip_inside()?;
            if !self.rest().starts_with('=') {
                return Err(REFUSED_LINE);
            }
            self.take(1);
            self.skip_inside()?;
            let value = if self.rest().starts_with('[') {
                self.skip_list()?;
                None
            } else {
                self.text_value()?
            };
            parameters.push(Parameter { name, value });
        }
    }

    /// Goes over blanks and comments between the parameters of `name(...)`.
    fn skip_inside(&mut self) -> Result<(), ParseError> {
        loop {
            self.skip_blanks();
            if self.rest().starts_with('#') {
                self.take_line();
            } else if self.rest().starts_with("/*") {
                self.skip_comment()?;
            } else {
                return Ok(());
            }
        }
    }

    /// A text in `"`, or `None` for one in backticks. rsyslog takes no other form.
    fn text_value(&mut self) -> Result<Option<String>, ParseError> {
        match self.rest().chars().next() {
            Some('"') => self.take_string().map(Some),
            Some('`') => self.take_string().map(|_| None),
            _ => Err(REFUSED_LINE),
        }
    }

    /// Goes over a list of texts, `["a", "b"]`.
    fn skip_list(&mut self) -> Result<(), ParseError> {
        self.take(1);
        loop {
            self.skip_inside()?;
            if self.rest().starts_with(']') {
                self.take(1);
                return Ok(());
            }
            if self.rest().starts_with(',') {
                self.take(1);
            } else {
                self.text_value()?;
            }
        }
    }
}

/// The text after `word` when the text starts with it, in any letter case.
fn strip_word<'a>(text: &'a str, word: &str) -> Option<&'a str> {
    let (start, rest) = text.split_at_checked(word.len())?;
    start.eq_ignore_ascii_case(word).then_some(rest)
}

/// Whether the text starts with `:name:`, an action of a module.
fn names_a_module(text: &str) -> bool {
    text[1..].split_once(':').is_some_and(|(name, _)| {
        !name.is_empty() && name.bytes().all(|c| c.is_ascii_alphanumeric())
    })
}

/// The length of a property filter, `:property, [!]operation, "value"`, at the start of the text.
fn property_filter(text: &str) -> Option<usize> {
    let is_name = |c: char| c.is_ascii_alphabetic() || c == '-';
    let rest = text.strip_prefix(':')?;
    let rest = rest.strip_prefix('$').unwrap_or(rest);
    let after_name = rest.trim_start_matches(is_name);
    let rest = after_name.trim_start_matches(' ').strip_prefix(',')?;
    let rest = rest.trim_start_matches(' ');
    let rest = rest.strip_prefix('!').unwrap_or(rest);
    let after_operation = rest.trim_start_matches(|c: char| c.is_ascii_alphabetic());
    let rest = after_operation.trim_start_matches(' ').strip_prefix(',')?;
    let mut value = rest.trim_start_matches(' ').strip_prefix('"')?;
    // Only `\"` is not the end of the value.
    loop {
        let quote = value.find('"')?;
        let escaped = value[..quote].ends_with('\\');
        value = &value[quote + 1..];
        if !escaped {
            return Some(text.len() - value.len());
        }
    }
}

/// The length of a selector such as `auth,authpriv.*;mail.none` at the start of the text.
fn priority_filter(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let run = |from: usize, is: fn(u8) -> bool| {
        from + bytes[from..].iter().take_while(|c| is(**c)).count()
    };
    let names = run(0, |c| c.is_ascii_alphabetic() || c == b'*');
    if names == 0 {
        return None;
    }
    let dot = run(names, |c| matches!(c, b'0'..=b'7'));
    if !matches!(bytes.get(dot), Some(b'.' | b',')) {
        return None;
    }
    let end = run(dot + 1, |c| {
        c.is_ascii_alphabetic()
            || matches!(c, b'0'..=b'7' | b',' | b'!' | b'=' | b';' | b'.' | b'*')
    });
    (end > dot + 1).then_some(end)
}
