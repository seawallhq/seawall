//! `sysctl` and `sysctl_persisted`: the running value of a kernel setting, and the value that
//! `systemd-sysctl` sets at boot from the files of the `sysctl.d` folders.
//!
//! The program makes one list of assignments from all files and then writes them in order, so
//! [`persisted`] builds the same list and replays it for one key.

use super::ParseError;

/// A pattern that glob(3) reads in a way that this reader does not know.
const PATTERN: ParseError =
    ParseError("a sysctl.d file has a pattern that the helper does not read");

/// One assignment in the list of the program.
struct Assignment {
    /// The key with `/` between its parts, which can be a pattern.
    path: String,
    /// The value. `None` for a key alone after `-`, which only keeps a pattern from setting it.
    value: Option<String>,
}

/// The value as one line: each run of blanks and line feeds is one space, and an empty value is
/// `empty`.
pub fn one_line(value: &str) -> String {
    let words: Vec<&str> = value
        .split(super::is_space)
        .filter(|w| !w.is_empty())
        .collect();
    if words.is_empty() {
        return "empty".to_string();
    }
    words.join(" ")
}

/// The value that the files set for the key, or `unset`. The texts are in the order in which the
/// program reads the files. A carriage return and a NUL byte end a line, as they do there.
pub fn persisted<T: AsRef<str>>(key: &str, texts: &[T]) -> Result<String, ParseError> {
    let mut list: Vec<Assignment> = Vec::new();
    for line in texts
        .iter()
        .flat_map(|text| text.as_ref().split(['\n', '\r', '\0']))
    {
        let Some(new) = assignment(line) else {
            continue;
        };
        if let Some(at) = list.iter().position(|old| old.path == new.path) {
            // The same value again keeps the first place, and another one goes to the end.
            if list[at].value == new.value {
                continue;
            }
            list.remove(at);
        }
        list.push(new);
    }
    let key = path(key);
    let named = list.iter().any(|a| a.path == key);
    let mut found = None;
    for Assignment { path, value } in &list {
        let sets = if path.contains(['*', '?', '[']) {
            // A key that has a line of its own is never set by a pattern.
            value.is_some() && !named && matches(path, &key)?
        } else {
            *path == key
        };
        if sets && let Some(value) = value {
            found = Some(one_line(value));
        }
    }
    Ok(found.unwrap_or_else(|| "unset".to_string()))
}

/// The assignment of a line, or `None` for a comment and for a line that the program ignores.
fn assignment(line: &str) -> Option<Assignment> {
    let line = line.trim_matches(super::is_space);
    if line.starts_with(['#', ';']) {
        return None;
    }
    // A `-` before an assignment only says that a failed write is no error.
    let name = line.strip_prefix('-');
    let (key, value) = match line.split_once('=') {
        Some((key, value)) => (key.strip_prefix('-').unwrap_or(key), Some(value)),
        None => (name?, None),
    };
    Some(Assignment {
        path: path(key.trim_matches(super::is_space)),
        value: value.map(|v| v.trim_matches(super::is_space).to_string()),
    })
}

/// The key as a path below `/proc/sys`. The first separator says which one the key uses: after a
/// `/`, a `.` is a part of a name, and after a `.`, a `/` stands for a `.` in a name.
fn path(key: &str) -> String {
    let swapped: String = match key.find(['/', '.']) {
        Some(at) if key[at..].starts_with('.') => key
            .chars()
            .map(|c| match c {
                '.' => '/',
                '/' => '.',
                c => c,
            })
            .collect(),
        _ => key.to_string(),
    };
    let parts: Vec<&str> = swapped
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect();
    parts.join("/")
}

/// Whether the pattern matches the path. No part of the pattern matches a `/`.
fn matches(pattern: &str, path: &str) -> Result<bool, ParseError> {
    if pattern.contains(['{', '\\']) || ["[:", "[.", "[="].iter().any(|c| pattern.contains(c)) {
        return Err(PATTERN);
    }
    let patterns: Vec<&str> = pattern.split('/').collect();
    let names: Vec<&str> = path.split('/').collect();
    Ok(patterns.len() == names.len()
        && patterns.iter().zip(&names).all(|(pattern, name)| {
            let pattern: Vec<char> = pattern.chars().collect();
            let name: Vec<char> = name.chars().collect();
            matches_name(&pattern, &name)
        }))
}

/// Whether a pattern of one name matches it.
fn matches_name(pattern: &[char], name: &[char]) -> bool {
    let (mut p, mut n) = (0, 0);
    // The place after the last `*`, and how much of the name that star has taken.
    let mut star: Option<(usize, usize)> = None;
    while n < name.len() {
        if pattern.get(p) == Some(&'*') {
            star = Some((p + 1, n));
            p += 1;
            continue;
        }
        if let Some(next) = one(&pattern[p..], name[n]) {
            p += next;
            n += 1;
            continue;
        }
        let Some((after, taken)) = star else {
            return false;
        };
        star = Some((after, taken + 1));
        (p, n) = (after, taken + 1);
    }
    pattern[p..].iter().all(|c| *c == '*')
}

/// The length of the first part of the pattern when it matches the character.
fn one(pattern: &[char], c: char) -> Option<usize> {
    let first = *pattern.first()?;
    if first == '['
        && let Some((matched, length)) = class(pattern, c)
    {
        return matched.then_some(length);
    }
    (first == '?' || first == c).then_some(1)
}

/// Whether the `[...]` at the start of the pattern holds the character, and its length. `None` for a
/// `[` with no end, which stands for itself.
fn class(pattern: &[char], c: char) -> Option<(bool, usize)> {
    let negated = matches!(pattern.get(1), Some('!' | '^'));
    let start = if negated { 2 } else { 1 };
    // A `]` right at the start is a member.
    let end = start + 1 + pattern.get(start + 1..)?.iter().position(|c| *c == ']')?;
    let mut members = &pattern[start..end];
    let mut found = false;
    while let Some(low) = members.first() {
        let (high, used) = match members {
            [_, '-', high, ..] => (high, 3),
            _ => (low, 1),
        };
        found |= (*low..=*high).contains(&c);
        members = &members[used..];
    }
    Some((found != negated, end + 1))
}
