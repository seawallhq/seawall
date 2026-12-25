//! `kernel_cmdline`: a parameter of `/proc/cmdline`, read as the kernel reads its command line
//! (`next_arg` and `parse_args`).

use super::is_space;

/// The value of the last use of the parameter, `present` for a use with no value, or `absent`. `-`
/// and `_` in a name are equal. What follows the word `--` is for the first process, not for the
/// kernel.
pub fn parameter(name: &str, text: &str) -> String {
    let mut found = "absent".to_string();
    let mut rest = text.trim_start_matches(is_space);
    while !rest.is_empty() {
        let (word, after) = rest.split_at(word_end(rest));
        rest = after.trim_start_matches(is_space);
        let (key, value) = split(word);
        if key == "--" && value.is_none() {
            break;
        }
        if key.replace('-', "_") == name.replace('-', "_") {
            found = match value {
                None | Some("") => "present".to_string(),
                Some(value) => value.to_string(),
            };
        }
    }
    found
}

/// The end of the first word: a blank outside double quotes.
fn word_end(text: &str) -> usize {
    let mut quoted = false;
    let end = text.find(|c: char| {
        quoted ^= c == '"';
        is_space(c) && !quoted
    });
    end.unwrap_or(text.len())
}

/// The name and the value of a word, without the quotes around the whole word or the value.
fn split(word: &str) -> (&str, Option<&str>) {
    let word = match word.strip_prefix('"') {
        Some(rest) => rest.strip_suffix('"').unwrap_or(rest),
        None => word,
    };
    // A `=` as the first character is a part of the name.
    match word.char_indices().find(|(i, c)| *i > 0 && *c == '=') {
        None => (word, None),
        Some((at, _)) => {
            let value = &word[at + 1..];
            let value = match value.strip_prefix('"') {
                Some(rest) => rest.strip_suffix('"').unwrap_or(rest),
                None => value,
            };
            (&word[..at], Some(value))
        }
    }
}
