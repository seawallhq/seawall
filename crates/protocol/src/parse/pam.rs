//! `pam_stack`: the rules of a PAM service, with `include`, `substack` and `@include` replaced by the
//! rules that they reach, as `libpam` reads them.
//!
//! A rule that `libpam` cannot use fails every login that reaches it, so the stack cannot be read
//! then: the helper never prints a stack that PAM would not run. The arguments of a module are free
//! text and can hold a password, so only those of [`PAM_ARGUMENTS`] are printed.

use super::{ParseError, config};
use crate::facts::PAM_TYPES;
use crate::tables::{PAM_ARGUMENTS, PamArgument};

/// The most files that a chain of includes opens, the service file with them: `libpam` refuses
/// the next one.
pub const MAX_DEPTH: usize = 16;

/// The most rules of an expanded stack.
pub const MAX_RULES: usize = 4096;

/// The most files that one stack reads, so that files which include each other end.
const MAX_FILES: usize = 1024;

/// What stands for an argument that is not printed.
pub const BLANKED: &str = "<blanked>";

/// Where `libpam` looks for a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lookup {
    /// A service, `include` or `substack`: `/etc/pam.d`, then `/usr/lib/pam.d`.
    Service,
    /// `@include`: `/etc/pam.d` only.
    AtInclude,
}

const MISSING: ParseError = ParseError("an included PAM file is missing");
const NOT_A_RULE: ParseError = ParseError("a PAM file has a rule that PAM cannot use");

/// The words that `pam_unix.so` knows by their start: the word that lets an empty password in, and
/// the hashes. The module compares no more than these letters, so `nullok_secure` is `nullok` to it
/// and `desX` is `des`.
const UNIX_WORDS: [&str; 9] = [
    "nullok",
    "md5",
    "bigcrypt",
    "sha256",
    "sha512",
    "blowfish",
    "des",
    "gost_yescrypt",
    "yescrypt",
];

/// The arguments of `pam_unix.so` that are a number.
const UNIX_NUMBERS: [&str; 3] = ["remember", "minlen", "rounds"];

/// The arguments of `pam_faillock.so` that are a number.
const FAILLOCK_NUMBERS: [&str; 3] = ["deny", "unlock_time", "fail_interval"];

/// The control words of a rule.
const CONTROLS: [&str; 4] = ["required", "requisite", "sufficient", "optional"];

/// The results that a bracketed control can name.
const RESULTS: [&str; 33] = [
    "success",
    "open_err",
    "symbol_err",
    "service_err",
    "system_err",
    "buf_err",
    "perm_denied",
    "auth_err",
    "cred_insufficient",
    "authinfo_unavail",
    "user_unknown",
    "maxtries",
    "new_authtok_reqd",
    "acct_expired",
    "session_err",
    "cred_unavail",
    "cred_expired",
    "cred_err",
    "no_module_data",
    "conv_err",
    "authtok_err",
    "authtok_recover_err",
    "authtok_lock_busy",
    "authtok_disable_aging",
    "try_again",
    "ignore",
    "abort",
    "authtok_expired",
    "module_unknown",
    "bad_item",
    "conv_again",
    "incomplete",
    "default",
];

/// The actions that a bracketed control can name, next to a jump count.
const ACTIONS: [&str; 6] = ["ignore", "ok", "done", "bad", "die", "reset"];

/// The stack of `service`: one line `<type> <control> <module> <arguments>` for each rule,
/// `absent` when the service has no file, `none` when it has no rule. `load` gives the text of a
/// file by its name, or `None` when no folder of the [`Lookup`] has it.
pub fn stack(
    service: &str,
    mut load: impl FnMut(&str, Lookup) -> Result<Option<String>, ParseError>,
) -> Result<String, ParseError> {
    let Some(text) = load(service, Lookup::Service)? else {
        return Ok("absent".to_string());
    };
    let mut expansion = Expansion {
        load: &mut load,
        files: 1,
        rules: Vec::new(),
    };
    expansion.file(&text, None, 1)?;
    if expansion.rules.is_empty() {
        return Ok("none".to_string());
    }
    Ok(expansion.rules.join("\n"))
}

type Load<'a> = &'a mut dyn FnMut(&str, Lookup) -> Result<Option<String>, ParseError>;

struct Expansion<'a> {
    load: Load<'a>,
    files: usize,
    rules: Vec<String>,
}

impl Expansion<'_> {
    /// Adds the rules of a file. `wanted` is the type that an `include` or `substack` line asks
    /// for: the rules of other types are left out.
    fn file(
        &mut self,
        text: &str,
        wanted: Option<&'static str>,
        depth: usize,
    ) -> Result<(), ParseError> {
        for line in assemble(text)? {
            let mut rest = line.as_str();
            let Some(first) = token(&mut rest) else {
                continue;
            };
            if first.eq_ignore_ascii_case("@include") {
                let name = token(&mut rest).ok_or(NOT_A_RULE)?;
                self.include(&name, Lookup::AtInclude, wanted, depth)?;
                continue;
            }
            let name = first.strip_prefix('-').unwrap_or(&first);
            // PAM turns a rule with an unknown type into one that always fails, whatever type an
            // include asks for.
            let rule_type = PAM_TYPES
                .into_iter()
                .find(|t| t.eq_ignore_ascii_case(name))
                .ok_or(NOT_A_RULE)?;
            if wanted.is_some_and(|w| w != rule_type) {
                continue;
            }
            let control = token(&mut rest).ok_or(NOT_A_RULE)?;
            let target = token(&mut rest).ok_or(NOT_A_RULE)?;
            if ["include", "substack"]
                .iter()
                .any(|word| control.eq_ignore_ascii_case(word))
            {
                self.include(&target, Lookup::Service, Some(rule_type), depth)?;
                continue;
            }
            let rule = rule(rule_type, &control, &target, rest)?;
            if self.rules.len() == MAX_RULES {
                return Err(ParseError("the PAM stack has too many rules"));
            }
            self.rules.push(rule);
        }
        Ok(())
    }

    fn include(
        &mut self,
        name: &str,
        lookup: Lookup,
        wanted: Option<&'static str>,
        depth: usize,
    ) -> Result<(), ParseError> {
        if name.is_empty() || name.contains('/') {
            return Err(ParseError("a PAM include names a path"));
        }
        if depth == MAX_DEPTH || self.files == MAX_FILES {
            return Err(ParseError("the PAM includes are nested too deeply"));
        }
        self.files += 1;
        let text = (self.load)(name, lookup)?.ok_or(MISSING)?;
        self.file(&text, wanted, depth + 1)
    }
}

/// The lines of a file as `libpam` puts them together: a `#` starts a comment, a line that ends in
/// `\` goes on in the next one unless it has a comment, and empty lines are left out.
fn assemble(text: &str) -> Result<Vec<String>, ParseError> {
    let mut lines = Vec::new();
    let mut joined = String::new();
    let mut open = false;
    let mut parts = 0;
    for line in text.strip_suffix('\n').unwrap_or(text).split('\n') {
        let (part, goes_on) = match line.split_once('#') {
            Some((before, _)) => (before, false),
            None => match line.trim_end().strip_suffix('\\') {
                Some(before) => (before, true),
                None => (line, false),
            },
        };
        joined.push_str(part);
        joined.push(' ');
        parts += 1;
        open = goes_on;
        if goes_on {
            continue;
        }
        let line = std::mem::take(&mut joined);
        if !line.trim().is_empty() {
            lines.push(line);
        } else if parts > 1 {
            // A joined line with no word is a rule with no type to PAM.
            return Err(NOT_A_RULE);
        }
        parts = 0;
    }
    if open {
        // PAM refuses a file that ends inside a line.
        return Err(NOT_A_RULE);
    }
    Ok(lines)
}

/// Takes the next token of a line. A token that starts with `[` runs to the first `]` without a
/// `\` before it, and loses its brackets.
fn token(rest: &mut &str) -> Option<String> {
    let text = rest.trim_start_matches([' ', '\t']);
    if text.is_empty() {
        *rest = "";
        return None;
    }
    let Some(inner) = text.strip_prefix('[') else {
        let end = text.find([' ', '\t']).unwrap_or(text.len());
        *rest = &text[end..];
        return Some(text[..end].to_string());
    };
    let mut token = String::new();
    let mut chars = inner.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        match c {
            ']' => {
                *rest = &inner[at + 1..];
                return Some(token);
            }
            '\\' if chars.next_if(|(_, next)| *next == ']').is_some() => token.push(']'),
            _ => token.push(c),
        }
    }
    *rest = "";
    Some(token)
}

/// The printed form of a rule.
fn rule(
    rule_type: &str,
    control: &str,
    module: &str,
    arguments: &str,
) -> Result<String, ParseError> {
    let control = match CONTROLS
        .iter()
        .find(|word| word.eq_ignore_ascii_case(control))
    {
        Some(word) => word.to_string(),
        None => {
            let pairs = control_pairs(control).ok_or(NOT_A_RULE)?;
            format!("[{}]", pairs.join(","))
        }
    };
    if module.is_empty()
        || module
            .chars()
            .any(|c| c == ',' || c.is_whitespace() || c.is_control())
    {
        return Err(ParseError(
            "a PAM rule names a module in an unexpected form",
        ));
    }
    let mut rest = arguments;
    let mut printed = Vec::new();
    while let Some(argument) = token(&mut rest) {
        printed.push(print_argument(module, &argument).unwrap_or(BLANKED.to_string()));
    }
    let arguments = if printed.is_empty() {
        "-".to_string()
    } else {
        printed.join(",")
    };
    Ok(format!("{rule_type} {control} {module} {arguments}"))
}

/// The pairs `<result>=<action>` of the text between the brackets of a control, without the blanks
/// that can stand around each `=`. `None` when PAM cannot read the text.
fn control_pairs(control: &str) -> Option<Vec<String>> {
    let mut rest = control.trim_ascii_start();
    let mut pairs = Vec::new();
    while !rest.is_empty() {
        let result = RESULTS.iter().find(|word| rest.starts_with(**word))?;
        let after = rest[result.len()..].trim_ascii_start().strip_prefix('=')?;
        let after = after.trim_ascii_start();
        let length = match ACTIONS.iter().find(|word| after.starts_with(**word)) {
            Some(word) => word.len(),
            None => {
                let end = after
                    .find(|c: char| !c.is_ascii_digit())
                    .unwrap_or(after.len());
                // A jump goes over 1 rule or more.
                after[..end]
                    .parse::<i32>()
                    .ok()
                    .filter(|count| *count > 0)?;
                end
            }
        };
        let (action, after) = after.split_at(length);
        pairs.push(format!("{result}={action}"));
        rest = after.trim_ascii_start();
    }
    (!pairs.is_empty()).then_some(pairs)
}

/// Whether the word is field 2 of a line of `pam_stack`: a word of [`CONTROLS`], or a list in brackets
/// as [`rule`] prints it, with one pair between two commas.
pub(crate) fn valid_control(word: &str) -> bool {
    let list = word
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'));
    match list {
        None => CONTROLS.contains(&word),
        Some(list) => list
            .split(',')
            .all(|pair| control_pairs(pair).is_some_and(|pairs| pairs == [pair])),
    }
}

/// The printed form of an argument, or `None` for one that [`PAM_ARGUMENTS`] does not let through.
fn print_argument(module: &str, argument: &str) -> Option<String> {
    let module = module.rsplit('/').next().unwrap_or(module);
    if module == "pam_unix.so"
        && let Some(word) = UNIX_WORDS.iter().find(|word| argument.starts_with(**word))
    {
        return Some(word.to_string());
    }
    let (name, value) = match argument.split_once('=') {
        Some((name, value)) => (name, Some(value)),
        None => (argument, None),
    };
    // The number that the module takes, so that a check compares what is in force. The parser does not
    // know the version of the module. Version 1.7.0 of pam_unix refuses `remember=5x`, and earlier ones
    // take the 5, so the 5 is printed.
    if module == "pam_unix.so"
        && UNIX_NUMBERS.contains(&name)
        && let Some(value) = value
    {
        return Some(format!("{name}={}", config::unix_number(value)));
    }
    if module == "pam_faillock.so"
        && FAILLOCK_NUMBERS.contains(&name)
        && let Some(value) = value
    {
        return config::faillock_number(name, value).map(|number| format!("{name}={number}"));
    }
    PAM_ARGUMENTS
        .iter()
        .any(|(listed, form)| *listed == name && fits(*form, value))
        .then(|| argument.to_string())
}

/// Whether the value of an argument has the form of its entry in [`PAM_ARGUMENTS`].
fn fits(form: PamArgument, value: Option<&str>) -> bool {
    match (form, value) {
        (PamArgument::Flag, None) => true,
        (PamArgument::Number, Some(value)) => {
            super::all_digits(value.strip_prefix('-').unwrap_or(value))
        }
        (PamArgument::Group, Some(value)) => {
            value.len() <= 32
                && value.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
                && value
                    .bytes()
                    .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
        }
        _ => false,
    }
}
