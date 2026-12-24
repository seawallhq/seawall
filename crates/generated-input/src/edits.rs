//! Edits of a text: the way from a fixture to a broken or an unusual input.

use proptest::collection::vec;
use proptest::prelude::*;
use proptest::sample::{Index, select};

/// The most edits of one text. A few edits keep most of the fixture, so a reader gets past its
/// first check.
const MAX_EDITS: usize = 8;

/// The longest text that edits make, in bytes. Lines that are repeated again and again would
/// otherwise measure how much memory a very long text needs.
const MAX_TEXT: usize = 256 << 10;

/// Words that a text of a server can hold at a place where a reader does not expect them.
const WORDS: [&str; 26] = [
    "",
    "0",
    "-1",
    "00",
    "65536",
    "4294967296",
    "99999999999999999999",
    "\"",
    "'",
    "\\",
    "{",
    "}",
    "(",
    ")",
    "#",
    "@",
    "!",
    "=",
    ",",
    ":",
    "\t",
    "\r",
    "\0",
    "\u{feff}",
    "é",
    "\u{2028}",
];

/// One edit of a text. Each index is a place in the text as it is at that time.
#[derive(Debug, Clone)]
pub enum Edit {
    RemoveLine(Index),
    /// Repeats a line so many times more.
    RepeatLine(Index, usize),
    SwapLines(Index, Index),
    /// Puts a line of the text at another place too.
    CopyLine(Index, Index),
    /// Ends the text there.
    Cut(Index),
    ReplaceWord(Index, String),
    /// Puts a word of the text at the place of another.
    CopyWord(Index, Index),
    Insert(Index, String),
    RemoveCharacter(Index),
}

/// The byte range of each word of a text.
fn words(text: &str) -> Vec<(usize, usize)> {
    let start = text.as_ptr() as usize;
    text.split_whitespace()
        .map(|w| (w.as_ptr() as usize - start, w.len()))
        .collect()
}

/// The byte place of a character, or the end of the text.
fn place(text: &str, index: Index) -> usize {
    let places = text.char_indices().map(|(i, _)| i).chain([text.len()]);
    let places: Vec<usize> = places.collect();
    *index.get(&places)
}

impl Edit {
    /// The text after the edit. An edit of a line or a word leaves a text without one as it is.
    pub fn apply(&self, text: &str) -> String {
        let mut lines: Vec<&str> = text.split_inclusive('\n').collect();
        let words = words(text);
        let replaced = |at: Index, new: &str| {
            let (start, len) = *at.get(&words);
            format!("{}{new}{}", &text[..start], &text[start + len..])
        };
        match self {
            Self::Cut(at) => return text[..place(text, *at)].to_string(),
            Self::Insert(at, new) => {
                let (before, after) = text.split_at(place(text, *at));
                return format!("{before}{new}{after}");
            }
            Self::RemoveCharacter(at) => {
                let (before, after) = text.split_at(place(text, *at));
                let mut after = after.chars();
                after.next();
                return format!("{before}{}", after.as_str());
            }
            _ if words.is_empty() => return text.to_string(),
            Self::ReplaceWord(at, new) => return replaced(*at, new),
            Self::CopyWord(from, to) => {
                let (start, len) = *from.get(&words);
                return replaced(*to, &text[start..start + len]);
            }
            Self::RemoveLine(at) => {
                lines.remove(at.index(lines.len()));
            }
            Self::RepeatLine(at, times) => {
                let i = at.index(lines.len());
                let line = lines[i];
                lines.splice(i..i, std::iter::repeat_n(line, *times));
            }
            Self::SwapLines(a, b) => {
                let (a, b) = (a.index(lines.len()), b.index(lines.len()));
                lines.swap(a, b);
            }
            Self::CopyLine(from, to) => {
                let line = *from.get(&lines);
                lines.insert(to.index(lines.len()), line);
            }
        }
        lines.concat()
    }
}

/// A word that an edit puts in: one of the list, a short one of any characters, or a long one.
fn word() -> impl Strategy<Value = String> {
    prop_oneof![
        4 => select(&WORDS[..]).prop_map(str::to_string),
        2 => vec(any::<char>(), 1..4).prop_map(String::from_iter),
        1 => (select(&WORDS[..]), 2..2000_usize).prop_map(|(w, n)| w.repeat(n)),
    ]
}

fn edit() -> impl Strategy<Value = Edit> {
    let at = any::<Index>;
    prop_oneof![
        at().prop_map(Edit::RemoveLine),
        (at(), 1..200_usize).prop_map(|(a, n)| Edit::RepeatLine(a, n)),
        (at(), at()).prop_map(|(a, b)| Edit::SwapLines(a, b)),
        (at(), at()).prop_map(|(a, b)| Edit::CopyLine(a, b)),
        at().prop_map(Edit::Cut),
        (at(), word()).prop_map(|(a, w)| Edit::ReplaceWord(a, w)),
        (at(), at()).prop_map(|(a, b)| Edit::CopyWord(a, b)),
        (at(), word()).prop_map(|(a, w)| Edit::Insert(a, w)),
        at().prop_map(Edit::RemoveCharacter),
    ]
}

/// Edits that are applied one after the other. It can be none.
pub fn edits() -> impl Strategy<Value = Vec<Edit>> {
    vec(edit(), 0..=MAX_EDITS)
}

/// One of the texts, after some edits. An edit that makes it too long is left out.
pub fn edited(texts: Vec<String>) -> impl Strategy<Value = String> {
    (select(texts), edits()).prop_map(|(text, edits)| {
        edits.iter().fold(text, |text, edit| {
            let next = edit.apply(&text);
            if next.len() > MAX_TEXT { text } else { next }
        })
    })
}
