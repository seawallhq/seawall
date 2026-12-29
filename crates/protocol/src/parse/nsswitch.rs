//! `scan`: the sources that the C library asks for an account or a group, from `/etc/nsswitch.conf`.

use super::ParseError;

const FORM: ParseError = ParseError("/etc/nsswitch.conf has an unexpected form");

/// The sources of the database, such as `files` and `systemd` for `passwd`, without the actions in
/// brackets. An error for a database with no line or more than one, and for a line without a source.
pub fn sources<'a>(text: &'a str, database: &str) -> Result<Vec<&'a str>, ParseError> {
    let mut found = text.lines().filter_map(|line| {
        let line = line.split('#').next().unwrap_or_default();
        let (name, rest) = line.split_once(':')?;
        (name.trim() == database).then_some(rest)
    });
    let (Some(mut rest), None) = (found.next(), found.next()) else {
        return Err(FORM);
    };
    let mut sources = Vec::new();
    while let Some((before, action)) = rest.split_once('[') {
        sources.extend(before.split_whitespace());
        rest = action.split_once(']').ok_or(FORM)?.1;
    }
    sources.extend(rest.split_whitespace());
    let valid = |s: &&str| {
        s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
    };
    if sources.is_empty() || !sources.iter().all(valid) {
        return Err(FORM);
    }
    Ok(sources)
}
