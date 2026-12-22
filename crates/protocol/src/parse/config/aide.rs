//! `aide.conf`: whether a selection line names a path. A line that depends on a condition, a
//! variable or a prefix does not count, which errs toward `unset`. A `!` or `-` line that excludes
//! the path is not seen, so the value can be `present` for a file that aide does not watch.

use super::{Include, Includes, PRESENT, REFUSED_LINE};
use crate::parse::ParseError;

/// `present` when a selection line, plain or with `=`, names exactly the path `key`.
pub(super) fn value(
    key: &str,
    main: &str,
    includes: &mut Includes<'_>,
) -> Result<Option<String>, ParseError> {
    Ok(selects(key, main, 0, includes)?.then(|| PRESENT.to_string()))
}

fn selects(
    key: &str,
    text: &str,
    depth: usize,
    includes: &mut Includes<'_>,
) -> Result<bool, ParseError> {
    let mut found = false;
    let mut conditions = 0_usize;
    for line in text.split('\n') {
        let line = line.trim_matches([' ', '\t', '\r']);
        if line.starts_with("@@if") {
            conditions += 1;
            continue;
        }
        if line.starts_with("@@endif") {
            conditions = conditions.checked_sub(1).ok_or(REFUSED_LINE)?;
            continue;
        }
        if conditions > 0 {
            continue;
        }
        if line.starts_with('/') || line.starts_with("=/") {
            let words = words(line.strip_prefix('=').unwrap_or(line));
            // A selection line has its attributes after the path.
            if let [Some(path), _, ..] = words.as_slice() {
                found |= path == key || path.strip_suffix('$') == Some(key);
            }
            continue;
        }
        let Some((directive, rest)) = line.split_once([' ', '\t']) else {
            continue;
        };
        let runs = match directive {
            "@@include" => false,
            "@@x_include" => true,
            _ => continue,
        };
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
            // With a prefix, the paths of the files are not the paths that aide reads.
            [_, _, _] => continue,
            [] => return Err(REFUSED_LINE),
            _ => return Err(VARIABLE),
        };
        for text in includes.texts(&include, depth)? {
            found |= selects(key, &text, depth + 1, includes)?;
        }
    }
    Ok(found)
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
    Some(starts.into_iter().any(|start| {
        // The places in the name that the parts so far can end at.
        let mut ends = vec![false; name.len() + 1];
        ends[start] = true;
        for part in &parts {
            ends = step(part, &name, &ends);
        }
        if to_end {
            ends[name.len()]
        } else {
            ends.contains(&true)
        }
    }))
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
fn class(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Option<Atom> {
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
