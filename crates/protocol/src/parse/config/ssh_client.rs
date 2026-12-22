//! `/etc/ssh/ssh_config`: the values that hold for every host, so those outside every block and
//! those in `Host *` and `Match all`. The first value wins, as `ssh` reads it.

use super::{Include, Includes, REFUSED_LINE};
use crate::parse::ParseError;

/// The value of `Ciphers` or `MACs`. A list that changes the default one is printed as
/// [`algorithms`] says.
pub(super) fn value(
    key: &str,
    main: &str,
    includes: &mut Includes<'_>,
) -> Result<Option<String>, ParseError> {
    let mut found = None;
    read(key, main, 0, true, &mut found, includes)?;
    Ok(found)
}

/// Reads a file. `general` says whether the line that includes it holds for every host: in the file
/// of another block, no line does.
fn read(
    key: &str,
    text: &str,
    depth: usize,
    general: bool,
    found: &mut Option<String>,
    includes: &mut Includes<'_>,
) -> Result<(), ParseError> {
    let mut active = general;
    for line in text.split('\n') {
        let Some((keyword, rest)) = keyword(line) else {
            continue;
        };
        if keyword.eq_ignore_ascii_case("host") {
            let hosts = arguments(rest)?;
            active = general
                && hosts.iter().any(|host| host == "*")
                && !hosts.iter().any(|host| host.starts_with('!'));
        } else if keyword.eq_ignore_ascii_case("match") {
            let criteria = arguments(rest)?;
            active =
                general && matches!(criteria.as_slice(), [one] if one.eq_ignore_ascii_case("all"));
        } else if keyword.eq_ignore_ascii_case("include") {
            for path in arguments(rest)? {
                for text in includes.texts(&include(&path)?, depth)? {
                    read(key, &text, depth + 1, active, found, includes)?;
                }
            }
        } else if keyword.eq_ignore_ascii_case(key) {
            let values = arguments(rest)?;
            let [value] = values.as_slice() else {
                return Err(REFUSED_LINE);
            };
            let value = algorithms(value)?;
            if active && found.is_none() {
                *found = Some(value);
            }
        }
    }
    Ok(())
}

/// The list of a value, each item as one word. A `+`, `^` or `-` before the first item is for the
/// whole list, which then changes the default one. The word `default` stands for that one: `+a,b`
/// adds to its end and gives `default,a,b`, `^a,b` adds to its start and gives `a,b,default`, and
/// `-a,b` removes from it and gives `default,-a,-b`. So an item without a `-` is one that ssh offers.
fn algorithms(value: &str) -> Result<String, ParseError> {
    const DEFAULT: &str = "default";
    if let Some(removed) = value.strip_prefix('-') {
        let removed = removed.split(',').filter(|item| !item.is_empty());
        return Ok(removed.fold(DEFAULT.to_string(), |list, item| format!("{list},-{item}")));
    }
    let list = value.strip_prefix(['+', '^']).unwrap_or(value);
    if list.is_empty() {
        return Err(REFUSED_LINE);
    }
    Ok(match value.chars().next() {
        Some('+') => format!("{DEFAULT},{list}"),
        Some('^') => format!("{list},{DEFAULT}"),
        _ => list.to_string(),
    })
}

/// The include of a path. A path that is not absolute is in `/etc/ssh`.
fn include(path: &str) -> Result<Include, ParseError> {
    // ssh fills these in for the user and the host of a connection.
    if path.is_empty() || path.starts_with('~') || path.contains(['%', '$']) {
        return Err(ParseError("an Include path depends on the connection"));
    }
    Ok(Include::SshClient(if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/etc/ssh/{path}")
    }))
}

/// The keyword of a line and the text after it: blanks, one `=` or both stand between the two.
/// `None` for a blank line and a comment.
fn keyword(line: &str) -> Option<(&str, &str)> {
    let blanks = [' ', '\t', '\r', '\u{c}'];
    let line = line.trim_matches(blanks);
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let (keyword, rest) = match line.strip_prefix('"') {
        Some(quoted) => quoted.split_once('"')?,
        None => line.split_at(line.find([' ', '\t', '\r', '=', '"']).unwrap_or(line.len())),
    };
    let rest = rest.trim_start_matches(blanks);
    let rest = rest.strip_prefix('=').unwrap_or(rest);
    Some((keyword, rest.trim_start_matches(blanks)))
}

/// The arguments of a line. An argument can stand in `"` or `'`, a `\` keeps the quote, the `\` or
/// the blank after it, and a `#` at the start of an argument starts a comment.
fn arguments(text: &str) -> Result<Vec<String>, ParseError> {
    let mut found = Vec::new();
    let mut chars = text.chars().peekable();
    loop {
        while chars.next_if(|c| matches!(c, ' ' | '\t')).is_some() {}
        if matches!(chars.peek(), None | Some('#')) {
            return Ok(found);
        }
        let mut argument = String::new();
        let mut quote = None;
        while let Some(c) = chars.next_if(|c| quote.is_some() || !matches!(c, ' ' | '\t')) {
            match (c, quote) {
                ('\\', _) => {
                    let kept = chars.next_if(|next| {
                        matches!(next, '\'' | '"' | '\\') || (quote.is_none() && *next == ' ')
                    });
                    argument.push(kept.unwrap_or('\\'));
                }
                ('"' | '\'', None) => quote = Some(c),
                (_, Some(open)) if open == c => quote = None,
                _ => argument.push(c),
            }
        }
        if quote.is_some() {
            return Err(REFUSED_LINE);
        }
        found.push(argument);
    }
}
