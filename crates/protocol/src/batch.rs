//! The input and the output framing of the helper's `inspect batch`, from "Batched reads" of
//! docs/designs/check_library.md. The helper reads a list of facts on standard input, one
//! `<fact> [<argument words>]` per line, and prints each fact behind a header line
//! `#seawall <index> <status> <length>`. [`check_input`] and [`words`] hold the rules of the
//! input that do not depend on the fact. The fact and argument checks of a line are those of a
//! single `inspect`, in the helper. [`header`] writes a header line and [`parse_output`] reads
//! the whole output back.

use std::fmt;
use std::str::FromStr;

/// The most lines of a batch.
pub const MAX_LINES: usize = 512;

/// The most bytes of a batch.
pub const MAX_BYTES: usize = 65_536;

/// The seconds from the moment the input passed its checks after which the helper starts no `scan` and
/// no entry after it: each entry not started by then gets [`EntryStatus::Skipped`].
pub const DEADLINE_SECONDS: u64 = 400;

/// The same limit for every other entry. An entry that has started runs to its end. Only its calls to the
/// other services of the reads end at the limit. So slow facts leave a `scan` that follows the 240 seconds
/// that it can take. A program that the check service runs itself has no limit: when it hangs, no later entry
/// starts, also not the `scan`, and systemd ends the service. In a batch without a `scan`, the gateway waits
/// no longer than this.
pub const FACTS_SECONDS: u64 = 120;

/// The fact word that starts a batch: `inspect batch`. A line of a batch cannot use it.
pub const BATCH: &str = "batch";

/// The first word of a header line.
pub const HEADER_WORD: &str = "#seawall";

/// The reason, without the helper's prefix, of an entry whose fact the helper does not know.
pub const UNKNOWN_FACT: &str = "unknown fact";

/// Why the helper refuses a whole batch, before it reads any fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchError {
    /// Standard input cannot be read.
    Unreadable,
    /// More than [`MAX_BYTES`] bytes.
    TooBig,
    /// The bytes are not UTF-8.
    NotUtf8,
    /// No line at all.
    Empty,
    /// More than [`MAX_LINES`] lines.
    TooManyLines,
    /// The line, counted from 1, is not words separated by one space: it is empty, has a
    /// leading, trailing or doubled space, a tab or a carriage return.
    Spacing {
        /// The line number, from 1.
        line: usize,
    },
}

impl BatchError {
    /// The reason of the refusal, without the helper's prefix.
    pub fn reason(self) -> String {
        match self {
            Self::Unreadable => "the batch cannot be read".to_string(),
            Self::TooBig => format!("the batch is over {MAX_BYTES} bytes"),
            Self::NotUtf8 => "the batch is not UTF-8".to_string(),
            Self::Empty => "the batch is empty".to_string(),
            Self::TooManyLines => format!("the batch is over {MAX_LINES} lines"),
            Self::Spacing { line } => {
                line_reason(line, "the line is not words separated by one space")
            }
        }
    }
}

/// The reason of a refused line: `batch line <n>: <reason>`, with the line number from 1.
pub fn line_reason(line: usize, reason: &str) -> String {
    format!("batch line {line}: {reason}")
}

/// The checks of the whole input, in this order: its size, UTF-8, at least one line, then the
/// number of lines. Returns the lines without their line feeds. A line is the bytes up to a line
/// feed, and the last line may lack its line feed.
pub fn check_input(input: &[u8]) -> Result<Vec<&str>, BatchError> {
    if input.len() > MAX_BYTES {
        return Err(BatchError::TooBig);
    }
    let text = std::str::from_utf8(input).map_err(|_| BatchError::NotUtf8)?;
    if text.is_empty() {
        return Err(BatchError::Empty);
    }
    let text = text.strip_suffix('\n').unwrap_or(text);
    let lines: Vec<&str> = text.split('\n').collect();
    if lines.len() > MAX_LINES {
        return Err(BatchError::TooManyLines);
    }
    Ok(lines)
}

/// The words of a line, numbered from 1, when they are separated by exactly one space.
pub fn words(line: &str, number: usize) -> Result<Vec<&str>, BatchError> {
    let words: Vec<&str> = line.split(' ').collect();
    if words
        .iter()
        .any(|w| w.is_empty() || w.contains(['\t', '\r']))
    {
        return Err(BatchError::Spacing { line: number });
    }
    Ok(words)
}

/// The input checks of [`check_input`], then the spacing check of [`words`] on each line in
/// input order. The helper runs the fact and argument checks of each line between the spacing
/// checks, so a line with a refused argument stops the batch before a later line's spacing.
pub fn split_lines(input: &[u8]) -> Result<Vec<Vec<&str>>, BatchError> {
    check_input(input)?
        .into_iter()
        .enumerate()
        .map(|(i, line)| words(line, i + 1))
        .collect()
}

/// The status of one entry of the output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryStatus {
    /// `0`: the bytes are the fact's value.
    Ok,
    /// `1`: the helper cannot read the fact. The bytes are its stderr line.
    Cannot,
    /// `64`: the helper does not know the fact, or the id that a table fact takes. The bytes are
    /// its stderr line.
    Refused,
    /// `skipped`: the entry did not start before the deadline. No bytes.
    Skipped,
}

impl EntryStatus {
    /// Every status, in the order of the header words `0`, `1`, `64` and `skipped`.
    pub const ALL: [Self; 4] = [Self::Ok, Self::Cannot, Self::Refused, Self::Skipped];

    /// The word of the status in a header line.
    pub fn word(self) -> &'static str {
        match self {
            Self::Ok => "0",
            Self::Cannot => "1",
            Self::Refused => "64",
            Self::Skipped => "skipped",
        }
    }

    /// The status of this header word, if there is one.
    pub fn from_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.word() == word)
    }
}

/// The header line of an entry, with its line feed: `#seawall <index> <status> <length>\n`.
/// The index counts from 1, and the length is the number of bytes that follow the line, before
/// the entry's closing line feed.
pub fn header(index: usize, status: EntryStatus, length: usize) -> String {
    format!("{HEADER_WORD} {index} {} {length}\n", status.word())
}

/// One entry of a batch's output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry<'a> {
    /// The index, from 1, the line number of the fact in the batch.
    pub index: usize,
    /// The status.
    pub status: EntryStatus,
    /// The bytes after the header line, without the closing line feed.
    pub bytes: &'a [u8],
}

/// Why [`parse_output`] refuses an output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FramingError {
    /// The header line of this entry is missing its line feed, or is not four words that start
    /// with `#seawall`.
    BadHeader {
        /// The position of the entry, from 1.
        entry: usize,
    },
    /// The index is not the position of the entry.
    IndexOrder {
        /// The position of the entry, from 1.
        entry: usize,
    },
    /// The status is not `0`, `1`, `64` or `skipped`.
    UnknownStatus {
        /// The position of the entry, from 1.
        entry: usize,
    },
    /// The length is not a decimal with no leading zero, or a `skipped` entry has bytes.
    BadLength {
        /// The position of the entry, from 1.
        entry: usize,
    },
    /// The length runs past the end of the output.
    PastEnd {
        /// The position of the entry, from 1.
        entry: usize,
    },
    /// The bytes are not followed by a line feed.
    MissingLineFeed {
        /// The position of the entry, from 1.
        entry: usize,
    },
}

impl fmt::Display for FramingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (what, entry) = match *self {
            Self::BadHeader { entry } => ("a malformed header line", entry),
            Self::IndexOrder { entry } => ("an index out of order", entry),
            Self::UnknownStatus { entry } => ("an unknown status", entry),
            Self::BadLength { entry } => ("a malformed length", entry),
            Self::PastEnd { entry } => ("a length past the end", entry),
            Self::MissingLineFeed { entry } => ("no line feed after its bytes", entry),
        };
        write!(f, "batch entry {entry}: {what}")
    }
}

/// The number of a decimal with no sign and no leading zero, `0` or `[1-9][0-9]*`, if it fits the
/// type.
pub(crate) fn decimal<T: FromStr>(word: &str) -> Option<T> {
    let digits = !word.is_empty() && word.bytes().all(|b| b.is_ascii_digit());
    if !digits || (word.len() > 1 && word.starts_with('0')) {
        return None;
    }
    word.parse().ok()
}

/// Reads the output of a batch back into its entries, in order. An empty output has no entry.
///
/// The output does not say how many lines the batch had, so an output cut between two entries
/// parses as `Ok` with fewer entries. The caller compares the number of entries with the number
/// of lines it sent, and treats a different number as a failed batch.
pub fn parse_output(output: &[u8]) -> Result<Vec<Entry<'_>>, FramingError> {
    let mut entries = Vec::new();
    let mut rest = output;
    while !rest.is_empty() {
        let entry = entries.len() + 1;
        let Some(end) = rest.iter().position(|&b| b == b'\n') else {
            return Err(FramingError::BadHeader { entry });
        };
        let line =
            std::str::from_utf8(&rest[..end]).map_err(|_| FramingError::BadHeader { entry })?;
        let [word, index, status, length] = line.split(' ').collect::<Vec<_>>()[..] else {
            return Err(FramingError::BadHeader { entry });
        };
        if word != HEADER_WORD {
            return Err(FramingError::BadHeader { entry });
        }
        if decimal(index) != Some(entry) {
            return Err(FramingError::IndexOrder { entry });
        }
        let status = EntryStatus::from_word(status).ok_or(FramingError::UnknownStatus { entry })?;
        let length = decimal(length).ok_or(FramingError::BadLength { entry })?;
        if status == EntryStatus::Skipped && length != 0 {
            return Err(FramingError::BadLength { entry });
        }
        let body = &rest[end + 1..];
        if body.len() < length {
            return Err(FramingError::PastEnd { entry });
        }
        if body.get(length) != Some(&b'\n') {
            return Err(FramingError::MissingLineFeed { entry });
        }
        entries.push(Entry {
            index: entry,
            status,
            bytes: &body[..length],
        });
        rest = &body[length + 1..];
    }
    Ok(entries)
}
