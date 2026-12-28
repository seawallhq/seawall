//! The header blocks of the installed packages, from the bytes of the RPM database.
//!
//! On releases 9 and 10 of the Red Hat family, the database is a SQLite file, `rpmdb.sqlite`, with
//! pages of 4096 bytes and a write-ahead log, `rpmdb.sqlite-wal`. Its table `Packages` has one row
//! for each package: a number and a header block. [`packages`] reads only the parts of the format
//! that rpm uses (<https://sqlite.org/fileformat2.html>), and any other form is an error. So another
//! kind of database is never an empty list.
//!
//! The frames of a sound log count as SQLite counts them: from the start, while the salts are those
//! of the header and the running checksum is right. The first other frame ends that part, and this is
//! no error: rpm starts the log again from its beginning and leaves old frames behind the new ones.
//! Frames after the last commit do not count.
//!
//! A log with an incomplete last frame or an invalid header is an error here, although SQLite reads
//! on. SQLite drops the incomplete frame, or takes no frame at all from the log. But a file that is
//! cut or unknown does not show whether a commit is lost, and an old list could hide a weak package.
//! So the answer must be "not sure". The next write of rpm makes the log sound again.
//!
//! The input is not trusted, so the work has limits. Each page counts once, for the trees and the
//! overflow chains together, so no loop is possible. The limits come from measured servers:
//!
//! *   [`MAX_MAIN`]: 1,347 packages, all installed again in one update, gave a file of 148 MiB on
//!     release 10. On release 9, 1,256 packages gave 114 MiB. The file does not get smaller, because
//!     its free pages stay in it.
//! *   [`MAX_LOG`]: the log is empty after an update. During one, it reached 42 MiB on release 10. On
//!     release 9, it can reach 929 MiB, more than a small server has memory for. There the list
//!     cannot be read until the update ends.
//! *   [`MAX_ROW`]: the largest header block had 6 MiB.

use std::collections::{BTreeMap, BTreeSet};

use super::ParseError;

/// The most bytes of the main file.
pub const MAX_MAIN: usize = 256 << 20;
/// The most bytes of the log.
pub const MAX_LOG: usize = 64 << 20;
/// The most bytes of one row, with the few bytes in front of its header block.
pub const MAX_ROW: usize = 8 << 20;
/// The most packages.
pub const MAX_PACKAGES: usize = 10_000;

/// The size of a page.
const PAGE: usize = 4096;
type Page = [u8; PAGE];
/// The size of a frame of the log: 24 bytes, then a page.
const FRAME: usize = 24 + PAGE;
/// The most pages from the root of a tree to a leaf, the limit of SQLite itself.
const MAX_DEPTH: usize = 20;

/// The most bytes of a row that a leaf holds without an overflow chain.
const MAX_LOCAL: usize = PAGE - 35;
/// The fewest bytes that a leaf holds of a row with a chain.
const MIN_LOCAL: usize = (PAGE - 12) * 32 / 255 - 23;
/// The bytes of a row in a page of a chain, after the number of the next page.
const LINK: usize = PAGE - 4;

const OUTSIDE_PAGE: ParseError = ParseError("a cell of the RPM database is outside its page");
const LOG_CUT: ParseError = ParseError("the log of the RPM database is cut");
const COLUMNS: ParseError =
    ParseError("a row of the RPM database has an unexpected number of columns");
const RECORD: ParseError = ParseError("a row of the RPM database does not fill its record");
const SCHEMA: ParseError = ParseError("the schema of the RPM database has an unexpected row");

/// Gives each header block of the table `Packages` to `header`, in the order of the row numbers, and
/// returns what `header` made of them. `main` is the whole main file and `log` the whole log, empty
/// when there is none. An error of `header` ends the read. No package at all is an error too.
pub fn packages<T>(
    main: &[u8],
    log: &[u8],
    mut header: impl FnMut(&[u8]) -> Result<T, ParseError>,
) -> Result<Vec<T>, ParseError> {
    if main.len() > MAX_MAIN {
        return Err(ParseError("the RPM database is too large"));
    }
    if log.len() > MAX_LOG {
        return Err(ParseError("the log of the RPM database is too large"));
    }
    let mut database = Database::new(main, log)?;
    let mut root = None;
    database.rows(1, &mut |row| {
        let [kind, name, _, page, _] = record(row)?;
        let Value::Text(name) = name else {
            return Err(SCHEMA);
        };
        if !name.eq_ignore_ascii_case(b"Packages") {
            return Ok(());
        }
        if root.is_some() {
            return Err(ParseError(
                "the RPM database has two entries with the name Packages",
            ));
        }
        let (Value::Text(b"table"), Value::Integer(page)) = (kind, page) else {
            return Err(ParseError("Packages of the RPM database is not a table"));
        };
        // Page 1 is the root of the schema.
        root = Some(u32::try_from(page).ok().filter(|p| *p > 1).ok_or(SCHEMA)?);
        Ok(())
    })?;
    let root = root.ok_or(ParseError("the RPM database has no table Packages"))?;
    let mut found = Vec::new();
    database.rows(root, &mut |row| {
        if found.len() == MAX_PACKAGES {
            return Err(ParseError("the RPM database has too many packages"));
        }
        // The row number is the column `hnum`, so SQLite stores NULL in its place.
        let [Value::Null, Value::Blob(block)] = record(row)? else {
            return Err(ParseError(
                "a row of the table Packages is not a number and a header block",
            ));
        };
        found.push(header(block)?);
        Ok(())
    })?;
    if found.is_empty() {
        return Err(ParseError("the RPM database has no packages"));
    }
    Ok(found)
}

/// The pages of the last commit.
struct Database<'a> {
    main: &'a [Page],
    log: BTreeMap<u32, &'a Page>,
    /// How many pages the database has.
    pages: u32,
    /// The pages that were read.
    visited: BTreeSet<u32>,
}

impl<'a> Database<'a> {
    fn new(main: &'a [u8], log: &'a [u8]) -> Result<Self, ParseError> {
        let cut = ParseError("the RPM database is cut");
        let (main, []) = main.as_chunks() else {
            return Err(cut);
        };
        let oldest = main.first().ok_or(cut)?;
        let Committed {
            pages: log,
            size: committed,
        } = committed(log)?;
        // Before the first checkpoint, page 1 of the main file does not have every field.
        let first = log.get(&1).copied().unwrap_or(oldest);
        if !first.starts_with(b"SQLite format 3\0") {
            return Err(ParseError("the RPM database is not a SQLite file"));
        }
        for (good, reason) in [
            (
                usize::from(u16_at(first, 16)?) == PAGE,
                "the RPM database has an unexpected page size",
            ),
            (
                first[18..20] == [2, 2],
                "the RPM database has an unexpected journal mode",
            ),
            (
                first[20] == 0,
                "the RPM database has reserved bytes in its pages",
            ),
            (
                u32_at(first, 44)? == 4,
                "the RPM database has an unexpected schema format",
            ),
            (
                u32_at(first, 52)? == 0,
                "the RPM database has an unexpected vacuum mode",
            ),
            (
                u32_at(first, 56)? == 1,
                "the RPM database has an unexpected text encoding",
            ),
        ] {
            if !good {
                return Err(ParseError(reason));
            }
        }
        let pages = match committed {
            Some(pages) => pages,
            None => {
                // The number of pages counts only when the last writer wrote it.
                if u32_at(first, 24)? != u32_at(first, 92)? {
                    return Err(ParseError("the RPM database has an old number of pages"));
                }
                let pages = u32_at(first, 28)?;
                if main.len() < pages as usize {
                    return Err(cut);
                }
                pages
            }
        };
        Ok(Self {
            main,
            log,
            pages,
            visited: BTreeSet::new(),
        })
    }

    /// The page of this number, which nothing has read before.
    fn page(&mut self, number: u32) -> Result<&'a Page, ParseError> {
        if number == 0 || number > self.pages {
            return Err(ParseError(
                "a page number of the RPM database is out of range",
            ));
        }
        let page = match self.log.get(&number) {
            Some(page) => page,
            None => self
                .main
                .get(number as usize - 1)
                .ok_or(ParseError("a page of the RPM database is missing"))?,
        };
        if !self.visited.insert(number) {
            return Err(ParseError("a page of the RPM database is used twice"));
        }
        Ok(page)
    }

    /// Gives the record of each row of a table to `row`.
    fn rows(
        &mut self,
        root: u32,
        row: &mut dyn FnMut(&[u8]) -> Result<(), ParseError>,
    ) -> Result<(), ParseError> {
        self.tree(root, 1, &mut 0, row)
    }

    /// The rows below one page of a table. `depth` is 1 for the root, and `last` the last row number.
    fn tree(
        &mut self,
        number: u32,
        depth: usize,
        last: &mut u64,
        row: &mut dyn FnMut(&[u8]) -> Result<(), ParseError>,
    ) -> Result<(), ParseError> {
        if depth > MAX_DEPTH {
            return Err(ParseError("a table of the RPM database is too deep"));
        }
        let page = self.page(number)?;
        // The file header is in front of the first page.
        let start = if number == 1 { 100 } else { 0 };
        let (is_leaf, head) = match page[start] {
            5 => (false, 12),
            13 => (true, 8),
            _ => {
                return Err(ParseError(
                    "a page of the RPM database has an unexpected type",
                ));
            }
        };
        let cells = usize::from(u16_at(page, start + 3)?);
        // A table with no row is one empty leaf. SQLite makes page 1 an interior page with no cell
        // when the rows of the schema need all of another page.
        if cells == 0 && !(is_leaf && depth == 1 || !is_leaf && number == 1) {
            return Err(ParseError("a page of the RPM database is empty"));
        }
        let first = start + head;
        let end = first + 2 * cells;
        let pointers = page.get(first..end).ok_or(OUTSIDE_PAGE)?;
        for pointer in pointers.as_chunks().0 {
            let mut at = usize::from(u16::from_be_bytes(*pointer));
            if at < end {
                return Err(OUTSIDE_PAGE);
            }
            if !is_leaf {
                let child = u32_at(page, at)?;
                at += 4;
                // The largest row number below the child. The rows themselves show their order.
                varint(page, &mut at).ok_or(OUTSIDE_PAGE)?;
                self.tree(child, depth + 1, last, row)?;
                continue;
            }
            let size = varint(page, &mut at).ok_or(OUTSIDE_PAGE)?;
            let row_number = varint(page, &mut at).ok_or(OUTSIDE_PAGE)?;
            if !(1..=u64::from(u32::MAX)).contains(&row_number) {
                return Err(ParseError(
                    "a row number of the RPM database is out of range",
                ));
            }
            if row_number <= *last {
                return Err(ParseError(
                    "the row numbers of the RPM database do not rise",
                ));
            }
            *last = row_number;
            row(&self.payload(page, at, size)?)?;
        }
        if !is_leaf {
            self.tree(u32_at(page, start + 8)?, depth + 1, last, row)?;
        }
        Ok(())
    }

    /// The `size` bytes of a row that start at `at` of its leaf and go on in an overflow chain.
    fn payload(&mut self, leaf: &[u8], at: usize, size: u64) -> Result<Vec<u8>, ParseError> {
        let size = usize::try_from(size)
            .ok()
            .filter(|size| *size <= MAX_ROW)
            .ok_or(ParseError("a row of the RPM database is too large"))?;
        let local = if size <= MAX_LOCAL {
            size
        } else {
            let rest = MIN_LOCAL + (size - MIN_LOCAL) % LINK;
            if rest <= MAX_LOCAL { rest } else { MIN_LOCAL }
        };
        let mut payload = Vec::with_capacity(size);
        payload.extend_from_slice(leaf.get(at..at + local).ok_or(OUTSIDE_PAGE)?);
        if local == size {
            return Ok(payload);
        }
        let mut next = u32_at(leaf, at + local)?;
        while payload.len() < size {
            if next == 0 {
                return Err(ParseError(
                    "an overflow chain of the RPM database ends early",
                ));
            }
            let page = self.page(next)?;
            next = u32_at(page, 0)?;
            payload.extend_from_slice(&page[4..4 + LINK.min(size - payload.len())]);
        }
        if next != 0 {
            return Err(ParseError(
                "an overflow chain of the RPM database does not end",
            ));
        }
        Ok(payload)
    }
}

/// The committed part of the log.
#[derive(Default)]
struct Committed<'a> {
    /// The newest page of each number.
    pages: BTreeMap<u32, &'a Page>,
    /// How many pages the database has after the last commit. `None` without a commit.
    size: Option<u32>,
}

fn committed(log: &[u8]) -> Result<Committed<'_>, ParseError> {
    let mut found = Committed::default();
    if log.is_empty() {
        return Ok(found);
    }
    let (header, frames) = log.split_at_checked(32).ok_or(LOG_CUT)?;
    // The last bit says in which byte order the checksum takes its words.
    let mut sum = match u32_at(header, 0)? {
        0x377f_0682 => Checksum::new(u32::from_le_bytes),
        0x377f_0683 => Checksum::new(u32::from_be_bytes),
        _ => {
            return Err(ParseError(
                "the log of the RPM database has an unexpected start",
            ));
        }
    };
    if u32_at(header, 4)? != 3_007_000 {
        return Err(ParseError(
            "the log of the RPM database has an unexpected version",
        ));
    }
    if u32_at(header, 8)? as usize != PAGE {
        return Err(ParseError(
            "the log of the RPM database has an unexpected page size",
        ));
    }
    sum.add(&header[..24]);
    if !sum.is(&header[24..]) {
        return Err(ParseError(
            "the log of the RPM database has a wrong checksum",
        ));
    }
    let (frames, []) = frames.as_chunks::<FRAME>() else {
        return Err(LOG_CUT);
    };
    let mut waiting = Vec::new();
    for frame in frames {
        let Some((head, page)) = frame.split_last_chunk() else {
            break;
        };
        let number = u32_at(head, 0)?;
        if number == 0 || head[8..16] != header[16..24] {
            break;
        }
        sum.add(&head[..8]);
        sum.add(page);
        if !sum.is(&head[16..]) {
            break;
        }
        waiting.push((number, page));
        // The last frame of a transaction holds the size of the database after it.
        let after = u32_at(head, 4)?;
        if after != 0 {
            found.pages.extend(waiting.drain(..));
            found.size = Some(after);
        }
    }
    Ok(found)
}

/// The running checksum of the log.
struct Checksum {
    word: fn([u8; 4]) -> u32,
    sums: (u32, u32),
}

impl Checksum {
    fn new(word: fn([u8; 4]) -> u32) -> Self {
        Self { word, sums: (0, 0) }
    }

    /// Adds bytes, a multiple of 8.
    fn add(&mut self, bytes: &[u8]) {
        let (mut a, mut b) = self.sums;
        for [a0, a1, a2, a3, b0, b1, b2, b3] in bytes.as_chunks().0 {
            let word = (self.word)([*a0, *a1, *a2, *a3]);
            a = a.wrapping_add(word).wrapping_add(b);
            let word = (self.word)([*b0, *b1, *b2, *b3]);
            b = b.wrapping_add(word).wrapping_add(a);
        }
        self.sums = (a, b);
    }

    /// Whether these are the 8 bytes of the checksum. The log always stores it in big-endian order.
    fn is(&self, stored: &[u8]) -> bool {
        let (a, b) = self.sums;
        stored == [a.to_be_bytes(), b.to_be_bytes()].concat()
    }
}

/// A column of a row.
#[derive(Debug, Clone, Copy)]
enum Value<'a> {
    Null,
    Integer(i64),
    Real,
    Text(&'a [u8]),
    Blob(&'a [u8]),
}

/// The columns of a row, which must be `N` and use every byte.
fn record<const N: usize>(row: &[u8]) -> Result<[Value<'_>; N], ParseError> {
    let mut at = 0;
    let end = varint(row, &mut at).and_then(|end| usize::try_from(end).ok());
    let (kinds, mut body) = end
        .and_then(|end| row.split_at_checked(end))
        .ok_or(RECORD)?;
    let mut values = [Value::Null; N];
    for value in &mut values {
        if at >= kinds.len() {
            return Err(COLUMNS);
        }
        let kind = varint(kinds, &mut at).ok_or(RECORD)?;
        let len = match kind {
            0 | 8 | 9 => 0,
            1..=4 => kind,
            5 => 6,
            6 | 7 => 8,
            10 | 11 => return Err(RECORD),
            _ => (kind - 12) / 2,
        };
        let (bytes, rest) = usize::try_from(len)
            .ok()
            .and_then(|len| body.split_at_checked(len))
            .ok_or(RECORD)?;
        body = rest;
        *value = match kind {
            0 => Value::Null,
            7 => Value::Real,
            8 => Value::Integer(0),
            9 => Value::Integer(1),
            1..=6 => Value::Integer(integer(bytes)),
            _ if kind % 2 == 0 => Value::Blob(bytes),
            _ => Value::Text(bytes),
        };
    }
    if at != kinds.len() {
        return Err(COLUMNS);
    }
    if !body.is_empty() {
        return Err(RECORD);
    }
    Ok(values)
}

/// A signed number in big-endian order, of at most 8 bytes.
fn integer(bytes: &[u8]) -> i64 {
    let is_negative = bytes.first().is_some_and(|byte| *byte >= 0x80);
    let sign = if is_negative { -1 } else { 0 };
    bytes
        .iter()
        .fold(sign, |value, byte| value << 8 | i64::from(*byte))
}

/// The number of 1 to 9 bytes at `at`, which then is the place after it. `None` when the bytes end
/// inside it.
fn varint(bytes: &[u8], at: &mut usize) -> Option<u64> {
    let mut value = 0;
    for _ in 0..8 {
        let byte = *bytes.get(*at)?;
        *at += 1;
        value = value << 7 | u64::from(byte & 0x7f);
        if byte < 0x80 {
            return Some(value);
        }
    }
    let byte = *bytes.get(*at)?;
    *at += 1;
    Some(value << 8 | u64::from(byte))
}

fn u16_at(bytes: &[u8], at: usize) -> Result<u16, ParseError> {
    let found = bytes.get(at..).and_then(|rest| rest.first_chunk());
    found.map(|b| u16::from_be_bytes(*b)).ok_or(OUTSIDE_PAGE)
}

fn u32_at(bytes: &[u8], at: usize) -> Result<u32, ParseError> {
    let found = bytes.get(at..).and_then(|rest| rest.first_chunk());
    found.map(|b| u32::from_be_bytes(*b)).ok_or(OUTSIDE_PAGE)
}
