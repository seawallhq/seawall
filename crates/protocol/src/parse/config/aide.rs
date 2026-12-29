//! `aide.conf`: whether a selection line names a path that no exclusion takes away. An exclusion is
//! a line that starts with `!/` or `-/`. aide drops a path when the expression of such a line matches
//! it, wherever the line stands. A `-/` line that matches a folder above the path drops it too. A
//! `!/` line does so only in the releases before [`WATCHES_BELOW`], and never for the folder `/`.
//! What the parser cannot tell errs toward `unset`: a selection line that depends on a condition or a
//! variable does not count, an exclusion that can match counts, also inside a condition, and an
//! unknown version of aide counts as an old one.
//!
//! Three things are not seen. The output of a program that aide runs is not read. A variable that
//! gets its default in `@@ifndef` or `@@if not defined` counts as that default, although a program or
//! the command line of aide can set it first. A variable whose value is not known stands for any
//! text, but not for a `|` that ends the expression before it.

use std::collections::HashMap;
use std::rc::Rc;

use super::{Include, Includes, PRESENT, REFUSED_LINE};
use crate::debver::{compare_part, split_debian_version, valid_debian_version};
use crate::parse::ParseError;

/// The first release that is known to read the files in a folder that only a `!/` line matches. The
/// releases 0.17.4 to 0.18.6 leave them out. No release between the two was tried.
const WATCHES_BELOW: &str = "0.19.1";

/// The most bytes of one value or expression after its variables are replaced. The longest one of
/// the packaged files has 1795 characters.
const MAX_TEXT: usize = 16 * 1024;

/// The most bytes of all values and expressions together. The packaged files have less than 70,000.
const MAX_ALL_TEXTS: usize = 1024 * 1024;

/// The most conditions that are open at the same time in one file.
const MAX_CONDITIONS: usize = 64;

/// The character that stands for any text in a value or an expression.
const ANY: char = '\0';
const ANY_TEXT: &str = "\0";

/// `present` when a selection line, plain or with `=`, names exactly the path `key` and no exclusion
/// can match it. `version` is the package version of aide, or `None` when it is not known.
pub(super) fn value(
    key: &str,
    main: &str,
    version: Option<&str>,
    includes: &mut Includes<'_>,
) -> Result<Option<String>, ParseError> {
    let mut reading = Reading {
        key,
        watches_below: version.is_some_and(watches_below),
        variables: Variables::new(),
        left: MAX_ALL_TEXTS,
        selected: false,
        excluded: false,
    };
    reading.file(main, 0, includes)?;
    Ok((reading.selected && !reading.excluded).then(|| PRESENT.to_string()))
}

/// The configuration file that `dailyaidecheck` reads, from the text of `/etc/default/aide`. That file
/// is a shell script, so a `CONFIG=` that is anything but a plain path at the start of a line is an
/// error. `None` when no line has one.
pub fn checked_config(text: &str) -> Result<Option<&str>, ParseError> {
    let plain = |c: u8| c.is_ascii_alphanumeric() || b"/._-".contains(&c);
    let mut found = None;
    for line in text.lines() {
        let line = line.trim_matches([' ', '\t', '\r']);
        if line.starts_with('#') || !line.contains("CONFIG=") {
            continue;
        }
        let value = line.strip_prefix("CONFIG=").map(|value| {
            let inner = |quote| value.strip_prefix(quote)?.strip_suffix(quote);
            inner('"').or_else(|| inner('\'')).unwrap_or(value)
        });
        found = Some(
            value
                .filter(|value| value.starts_with('/') && value.bytes().all(plain))
                .ok_or(ParseError(
                    "the path of the aide configuration is not plain",
                ))?,
        );
    }
    Ok(found)
}

/// The database that `dailyaidecheck` needs, from the text of its configuration file. As the script
/// does, it takes the first line of the main file that starts with `database_in` and has a `file:/`
/// path, up to the next `:`. `None` when there is no such line, and the script takes the packaged path.
pub fn checked_database(text: &str) -> Option<&str> {
    let space = |c: char| c.is_ascii_whitespace() || c == '\x0b';
    text.split('\n').find_map(|line| {
        let value = line.strip_prefix("database_in")?.trim_start_matches(space);
        let value = value.strip_prefix('=')?.trim_start_matches(space);
        let path = value.strip_prefix("file:")?;
        path.starts_with('/').then(|| path.split(':').next())?
    })
}

/// Whether this version is [`WATCHES_BELOW`] or later. Only the upstream part counts, because an epoch
/// says nothing about the release.
fn watches_below(version: &str) -> bool {
    let (_, upstream, _) = split_debian_version(version);
    valid_debian_version(version) && compare_part(upstream, WATCHES_BELOW).is_ge()
}

/// The value of each variable that a line defined. [`ANY`] stands for what is not known. A variable
/// that no line defined has no entry.
type Variables = HashMap<String, Rc<str>>;

/// An open condition.
struct Block {
    /// The variables in front of it.
    before: Variables,
    /// The variables at the end of the part before `@@else`.
    first: Option<Variables>,
    /// The variable of `@@ifndef` or `@@if not defined`.
    default: Option<String>,
}

impl Block {
    fn new(line: &str, before: Variables) -> Self {
        let words: Vec<&str> = line.split([' ', '\t']).filter(|w| !w.is_empty()).collect();
        let default = match words.as_slice() {
            ["@@ifndef", name] | ["@@if", "not", "defined", name] => Some(name.to_string()),
            _ => None,
        };
        Self {
            before,
            first: None,
            default,
        }
    }

    /// Takes `@@else`, with the variables at the end of the part before it.
    fn other_way(&mut self, after: Variables) -> Variables {
        self.first = Some(match self.first.take() {
            Some(first) => join(&first, &after),
            None => after,
        });
        self.before.clone()
    }

    /// The variables after the condition, from those at the end of its last part.
    fn end(self, after: Variables) -> Variables {
        if let Some(first) = &self.first {
            return join(first, &after);
        }
        let mut joined = join(&self.before, &after);
        // The part runs when the variable has no value, and otherwise it keeps the one it had.
        if let Some(name) = self.default
            && let Some(value) = self.before.get(&name).or_else(|| after.get(&name))
        {
            joined.insert(name, value.clone());
        }
        joined
    }
}

/// The variables after a condition whose two ways end with these. One that differs can be any text.
fn join(one: &Variables, other: &Variables) -> Variables {
    one.keys()
        .chain(other.keys())
        .map(|name| {
            let value = match (one.get(name), other.get(name)) {
                (Some(a), Some(b)) if a == b => a.clone(),
                _ => ANY_TEXT.into(),
            };
            (name.clone(), value)
        })
        .collect()
}

/// What the lines so far say about the path.
struct Reading<'a> {
    key: &'a str,
    /// Whether aide reads the files in a folder that a `!/` line matches.
    watches_below: bool,
    variables: Variables,
    /// How many bytes of [`MAX_ALL_TEXTS`] are left.
    left: usize,
    selected: bool,
    excluded: bool,
}

impl Reading<'_> {
    fn file(
        &mut self,
        text: &str,
        depth: usize,
        includes: &mut Includes<'_>,
    ) -> Result<(), ParseError> {
        let mut blocks: Vec<Block> = Vec::new();
        for line in text.split('\n') {
            let line = line.trim_matches([' ', '\t', '\r']);
            if line.starts_with("@@if") {
                if blocks.len() == MAX_CONDITIONS {
                    return Err(ParseError("the conditions are nested too deeply"));
                }
                blocks.push(Block::new(line, self.variables.clone()));
            } else if line.starts_with("@@else") {
                if let Some(block) = blocks.last_mut() {
                    self.variables = block.other_way(std::mem::take(&mut self.variables));
                }
            } else if line.starts_with("@@endif") {
                let block = blocks.pop().ok_or(REFUSED_LINE)?;
                self.variables = block.end(std::mem::take(&mut self.variables));
            } else if line.starts_with('/') || line.starts_with("=/") {
                let words = words(line.strip_prefix('=').unwrap_or(line));
                // A selection line has its attributes after the path.
                if let [Some(path), _, ..] = words.as_slice()
                    && blocks.is_empty()
                {
                    self.selected |= path == self.key || path.strip_suffix('$') == Some(self.key);
                }
            } else if line.starts_with("!/") || line.starts_with("-/") {
                // The restriction after the expression is ignored, so the line can only match more.
                let above = match (line.starts_with('-'), self.watches_below) {
                    (true, _) => Above::All,
                    (false, false) => Above::AllButRoot,
                    (false, true) => Above::None,
                };
                let expression = self.first_word(&line[1..]);
                self.excluded |= excludes(&expression, self.key, above);
            } else if let Some((directive, rest)) = line.split_once([' ', '\t']) {
                match directive {
                    "@@define" => self.define(rest),
                    "@@undef" => {
                        let name = rest.split([' ', '\t']).find(|word| !word.is_empty());
                        self.variables.remove(name.unwrap_or_default());
                    }
                    // The files can hold an exclusion.
                    "@@include" | "@@x_include" if !blocks.is_empty() => self.excluded = true,
                    "@@include" => self.include(rest, false, depth, includes)?,
                    "@@x_include" => self.include(rest, true, depth, includes)?,
                    _ => {}
                }
            }
        }
        while let Some(block) = blocks.pop() {
            self.variables = block.end(std::mem::take(&mut self.variables));
        }
        Ok(())
    }

    fn include(
        &mut self,
        rest: &str,
        runs: bool,
        depth: usize,
        includes: &mut Includes<'_>,
    ) -> Result<(), ParseError> {
        const VARIABLE: ParseError = ParseError("an aide include has a variable in its path");
        let include = match words(rest).as_slice() {
            [Some(path)] => Include::Aide {
                path: path.clone(),
                expression: None,
                runs,
            },
            [Some(path), Some(expression)] => Include::Aide {
                path: path.clone(),
                expression: Some(expression.clone()),
                runs,
            },
            // With a prefix, the paths of the files are not the paths that aide reads. The files can
            // hold an exclusion.
            [_, _, _] => {
                self.excluded = true;
                return Ok(());
            }
            [] => return Err(REFUSED_LINE),
            _ => return Err(VARIABLE),
        };
        for text in includes.texts(&include, depth)? {
            self.file(&text, depth + 1, includes)?;
        }
        Ok(())
    }

    /// Takes the name and the value of a `@@define`. The variables in the value are replaced here, so
    /// a later change of one of them does not count.
    fn define(&mut self, rest: &str) {
        let rest = rest.trim_start_matches([' ', '\t']);
        let (name, value) = rest.split_once([' ', '\t']).unwrap_or((rest, ""));
        let value = self.first_word(value);
        self.variables.insert(name.to_string(), value.into());
    }

    /// The first word of a text, with the escapes of [`words`] and with the variables replaced. One
    /// with no known value gives [`ANY`], and so does a word that is too long.
    fn first_word(&mut self, text: &str) -> String {
        let mut rest = text.trim_start_matches([' ', '\t']);
        let mut word = String::new();
        while let Some(c) = rest.chars().next().filter(|c| !matches!(c, ' ' | '\t')) {
            let variable = rest
                .strip_prefix("@@{")
                .and_then(|rest| rest.split_once('}'));
            if let Some((name, after)) = variable {
                word.push_str(self.variables.get(name).map_or(ANY_TEXT, |value| value));
                rest = after;
            } else {
                rest = &rest[c.len_utf8()..];
                let escaped = rest.chars().next().filter(|_| c == '\\');
                if let Some(next @ ('\\' | '@' | ' ')) = escaped {
                    word.push(next);
                    rest = &rest[1..];
                } else {
                    word.push(c);
                }
            }
            if word.len() > MAX_TEXT.min(self.left) {
                word = ANY_TEXT.to_string();
                break;
            }
        }
        self.left = self.left.saturating_sub(word.len());
        word
    }
}

/// The words of a line. A `\` keeps the `\`, the `@` or the blank after it. A word with a variable,
/// `@@{NAME}`, is `None`.
fn words(line: &str) -> Vec<Option<String>> {
    let mut words = Vec::new();
    let mut chars = line.chars().peekable();
    loop {
        while chars.next_if(|c| matches!(c, ' ' | '\t')).is_some() {}
        if chars.peek().is_none() {
            return words;
        }
        let mut word = String::new();
        let mut variable = false;
        while let Some(c) = chars.next_if(|c| !matches!(c, ' ' | '\t')) {
            if c == '\\' {
                word.push(
                    chars
                        .next_if(|next| matches!(next, '\\' | '@' | ' '))
                        .unwrap_or('\\'),
                );
                continue;
            }
            word.push(c);
            variable |= word.ends_with("@@{");
        }
        words.push((!variable).then_some(word));
    }
}

type Chars<'a> = std::iter::Peekable<std::str::Chars<'a>>;

/// One character of an expression.
enum Atom {
    Any,
    One(char),
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

impl Atom {
    fn matches(&self, c: char) -> bool {
        match self {
            Self::Any => true,
            Self::One(one) => *one == c,
            Self::Class { negated, ranges } => {
                ranges.iter().any(|(low, high)| (*low..=*high).contains(&c)) != *negated
            }
        }
    }
}

/// An atom with the fewest and the most times that it can stand.
type Part = (Atom, usize, Option<usize>);

/// Whether the file name matches the regular expression of an include: anywhere in the name, unless
/// `^` or `$` bind it. It reads plain characters, `.`, bracket classes and `*`, `+` and `?`. `None`
/// for an expression with anything else.
pub fn name_matches(expression: &str, name: &str) -> Option<bool> {
    let (expression, from_start) = match expression.strip_prefix('^') {
        Some(rest) => (rest, true),
        None => (expression, false),
    };
    let (expression, to_end) = match expression.strip_suffix('$') {
        Some(rest) if !rest.ends_with('\\') => (rest, true),
        _ => (expression, false),
    };
    let parts = parts(expression)?;
    let name: Vec<char> = name.chars().collect();
    let starts = if from_start { 0..=0 } else { 0..=name.len() };
    Some(
        starts
            .into_iter()
            .any(|start| matches_from(&parts, &name, start, to_end)),
    )
}

/// Whether the parts match the name from one place on, up to its end with `to_end`.
fn matches_from(parts: &[Part], name: &[char], start: usize, to_end: bool) -> bool {
    // The places in the name that the parts so far can end at.
    let mut ends = vec![false; name.len() + 1];
    ends[start] = true;
    for part in parts {
        ends = step(part, name, &ends);
        if !ends.contains(&true) {
            return false;
        }
    }
    if to_end {
        ends[name.len()]
    } else {
        ends.contains(&true)
    }
}

/// The places that one part can end at, from the places that it can start at.
fn step((atom, min, max): &Part, name: &[char], starts: &[bool]) -> Vec<bool> {
    let mut ends = vec![false; starts.len()];
    for (start, _) in starts.iter().enumerate().filter(|(_, reached)| **reached) {
        let longest = name[start..]
            .iter()
            .take(max.unwrap_or(usize::MAX))
            .take_while(|c| atom.matches(**c))
            .count();
        for count in *min..=longest {
            ends[start + count] = true;
        }
    }
    ends
}

fn parts(expression: &str) -> Option<Vec<Part>> {
    let mut parts = Vec::new();
    let mut chars = expression.chars().peekable();
    while let Some(c) = chars.next() {
        let atom = match c {
            '.' => Atom::Any,
            '[' => class(&mut chars)?,
            '\\' => Atom::One(chars.next().filter(char::is_ascii_punctuation)?),
            '^' | '$' | '(' | ')' | '|' | '{' | '}' | '*' | '+' | '?' => return None,
            _ => Atom::One(c),
        };
        let (min, max) = match chars.peek() {
            Some('*') => (0, None),
            Some('+') => (1, None),
            Some('?') => (0, Some(1)),
            _ => (1, Some(1)),
        };
        if (min, max) != (1, Some(1)) {
            chars.next();
        }
        parts.push((atom, min, max));
    }
    Some(parts)
}

/// A bracket class after its `[`.
fn class(chars: &mut Chars<'_>) -> Option<Atom> {
    let negated = chars.next_if_eq(&'^').is_some();
    let mut ranges = Vec::new();
    loop {
        let low = match chars.next()? {
            ']' if !ranges.is_empty() => return Some(Atom::Class { negated, ranges }),
            '\\' => chars.next().filter(char::is_ascii_punctuation)?,
            // A named class, such as [:alpha:].
            '[' if chars.peek() == Some(&':') => return None,
            c => c,
        };
        let mut ahead = chars.clone();
        if ahead.next() == Some('-')
            && let Some(high) = ahead.next().filter(|c| !matches!(c, ']' | '\\' | '['))
        {
            if high < low {
                return None;
            }
            *chars = ahead;
            ranges.push((low, high));
        } else {
            ranges.push((low, low));
        }
    }
}

/// The folders above the path that an exclusion drops the path with.
enum Above {
    All,
    AllButRoot,
    None,
}

/// Whether the expression of an exclusion can match the path or one of these folders above it. aide
/// matches it from the start and with no end. The answer is `true` for an expression that
/// [`loose_parts`] cannot read.
fn excludes(expression: &str, path: &str, above: Above) -> bool {
    let Some((parts, to_end)) = loose_parts(expression) else {
        return true;
    };
    let path: Vec<char> = path.chars().collect();
    // The shortest text to try. The root folder is the first character of the path.
    let shortest = match above {
        Above::All => 1,
        Above::AllButRoot => 2,
        Above::None => path.len(),
    };
    (shortest..=path.len())
        .filter(|end| *end == 1 || path.get(*end).is_none_or(|c| *c == '/'))
        .any(|end| matches_from(&parts, &path[..end], 0, to_end))
}

/// The parts of an expression that matches at least what aide matches, and whether a final `$` binds
/// the end. A group is any text, and a `^` or a `$` in the middle is left out. `None` for an
/// expression that can match everything: one with a `|` outside a group, with a form such as `(?i)`,
/// with an escaped letter or digit outside a class, or that is not balanced.
fn loose_parts(expression: &str) -> Option<(Vec<Part>, bool)> {
    let mut parts = Vec::new();
    let mut to_end = false;
    let mut chars = expression.chars().peekable();
    while let Some(c) = chars.next() {
        let atom = match c {
            '^' => continue,
            '$' => {
                to_end = chars.peek().is_none();
                continue;
            }
            '.' | ANY => Atom::Any,
            '(' => {
                skip_group(&mut chars)?;
                Atom::Any
            }
            '[' => loose_class(&mut chars)?,
            '\\' => Atom::One(chars.next().filter(char::is_ascii_punctuation)?),
            ')' | '|' | '{' | '*' | '+' | '?' => return None,
            _ => Atom::One(c),
        };
        let (min, max) = loose_times(&mut chars)?;
        parts.push(match c {
            '(' | ANY => (atom, 0, None),
            _ => (atom, min, max),
        });
    }
    Some((parts, to_end))
}

/// How often an atom can stand, from the quantifier after it. Any count in braces is any number of
/// times. Braces with something else are plain text, which gives `None`.
fn loose_times(chars: &mut Chars<'_>) -> Option<(usize, Option<usize>)> {
    let times = match chars.peek() {
        Some('*' | '{') => (0, None),
        Some('+') => (1, None),
        Some('?') => (0, Some(1)),
        _ => return Some((1, Some(1))),
    };
    if chars.next() == Some('{') {
        chars.next().filter(char::is_ascii_digit)?;
        while chars.next_if(char::is_ascii_digit).is_some() {}
        if chars.next_if_eq(&',').is_some() {
            while chars.next_if(char::is_ascii_digit).is_some() {}
        }
        chars.next().filter(|c| *c == '}')?;
    }
    // A lazy or a possessive quantifier matches no more than the plain one.
    chars.next_if(|c| matches!(c, '?' | '+'));
    Some(times)
}

/// Goes to the end of a group, after its `(`.
fn skip_group(chars: &mut Chars<'_>) -> Option<()> {
    let special = |chars: &mut Chars<'_>| matches!(chars.peek(), Some('?' | '*'));
    let mut depth = 1_usize;
    if special(chars) {
        return None;
    }
    while depth > 0 {
        match chars.next()? {
            '(' if special(chars) => return None,
            '(' => depth += 1,
            ')' => depth -= 1,
            '[' => {
                loose_class(chars)?;
            }
            '\\' => skip_escape(chars)?,
            _ => {}
        }
    }
    Some(())
}

/// Goes past the character after a `\`. `None` for `\Q`, `\E` and `\c`, which change how the
/// characters after them are read, and for a variable with no known value.
fn skip_escape(chars: &mut Chars<'_>) -> Option<()> {
    chars
        .next()
        .filter(|c| !matches!(c, 'Q' | 'E' | 'c' | &ANY))
        .map(|_| ())
}

/// The atom of a class, after its `[`. One that [`class`] does not read as aide does is any character.
fn loose_class(chars: &mut Chars<'_>) -> Option<Atom> {
    let exact = class(&mut chars.clone());
    chars.next_if_eq(&'^');
    // A `]` that comes first is a character of the class.
    let mut last = chars.next_if_eq(&']');
    let mut plain = true;
    loop {
        let c = chars.next()?;
        match c {
            ']' if last.is_some() => break,
            ANY => return None,
            // `class` reads no range that ends in an escape or in a `[`.
            '\\' => {
                skip_escape(chars)?;
                plain &= last != Some('-');
            }
            '[' if chars.next_if_eq(&':').is_some() => {
                while chars
                    .next_if(|c| c.is_ascii_alphabetic() || *c == '^')
                    .is_some()
                {}
                if (chars.next()?, chars.next()?) != (':', ']') {
                    return None;
                }
            }
            '[' => plain &= last != Some('-'),
            _ => {}
        }
        last = Some(c);
    }
    Some(exact.filter(|_| plain).unwrap_or(Atom::Any))
}
