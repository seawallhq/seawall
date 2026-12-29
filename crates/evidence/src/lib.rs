//! The record of Seawall: an append-only chain of JSON lines.
//!
//! Each line is one JSON object with the keys of [`KEYS`] in that order, no whitespace between
//! tokens, and one line feed at the end. `prev` is the SHA-256 fingerprint of the previous line,
//! and the first line of the record uses 64 zeros.
//!
//! The record is a directory of files named `evidence-NNNNNN.jsonl`, numbered from
//! `evidence-000001.jsonl` with no gap. The chain goes on from the last line of one file to the
//! first line of the next. Other file names in the directory are ignored. Only the last file can
//! be empty.
//!
//! The design's `append` is [`Writer::append`]: open a [`Writer`] with [`Writer::open`], then
//! append each event. `append` returns only after the line is on disk, and an error means that
//! the caller must not start the action. [`read_all`] reads every line, [`verify_chain`]
//! checks the whole chain, and [`read_chain`] does both in one pass. A [`Snapshot`] fixes the end
//! of the record, so a read can go on while the writer appends. One writer per directory: the
//! crate takes no lock. A caller that locks the directory opens it with [`open_folder`], takes the
//! lock through that handle and gives the handle to [`Writer::open_in`], so the lock and the writer
//! belong to the same directory. A writer goes on only in the directory that it opened: while
//! another one is at the path, `append` is an error and writes nothing.
//!
//! A [`Follower`] checks the files side by side, follows the record while it grows, and reads a part
//! of what it checked again.
//!
//! [`audit`] checks a whole folder made for an auditor: the record, an anchor, the list of the
//! files and the stored content that the record names.

pub mod audit;
mod event;
mod follow;
mod writer;

use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

pub use event::{Event, KEYS, Kind, MIN_VERSION, REASONS, State, VERSION};
pub use follow::{Follower, News, Tip};
pub use writer::{Writer, fingerprint, open_folder};

/// The `prev` of the first line of a record.
pub const ZERO_FINGERPRINT: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// An error of the record.
#[derive(Debug)]
pub enum Error {
    /// Reading or writing the record failed.
    Io(io::Error),
    /// The event's version is outside [`MIN_VERSION`] to [`VERSION`], its kind does not exist in
    /// its version, or its kind does not allow its state in its version.
    StateNotAllowed {
        /// The version of the event.
        version: u64,
        /// The kind of the event.
        kind: Kind,
        /// The state of the event.
        state: Option<State>,
    },
    /// The event's version is lower than the version of the last line of the record.
    VersionLowered {
        /// The version of the event.
        version: u64,
        /// The version of the last line of the record.
        previous: u64,
    },
    /// A file or a line is not in the record's format.
    Malformed {
        /// The file.
        file: PathBuf,
        /// The line number, from 1, or 0 when the problem is the file itself.
        line: usize,
        /// What is wrong.
        reason: String,
    },
    /// A line does not continue the chain from the line before it.
    BrokenChain {
        /// The file.
        file: PathBuf,
        /// The line number, from 1.
        line: usize,
        /// What is wrong.
        reason: String,
    },
}

impl Error {
    /// The reason that the commands print for this error.
    pub fn reason(&self) -> &'static str {
        match self {
            Error::Io(_) => "record_io",
            Error::BrokenChain { .. } => "record_broken",
            Error::Malformed { .. }
            | Error::StateNotAllowed { .. }
            | Error::VersionLowered { .. } => "record_malformed",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "record I/O error: {e}"),
            Error::StateNotAllowed {
                version,
                kind,
                state,
            } => f.write_str(&version_problem(*version, *kind, *state)),
            Error::VersionLowered { version, previous } => {
                f.write_str(&lowered(*version, *previous))
            }
            Error::Malformed {
                file,
                line: 0,
                reason,
            } => {
                write!(f, "{}: malformed file: {reason}", file.display())
            }
            Error::Malformed { file, line, reason } => {
                write!(
                    f,
                    "{} line {line}: malformed line: {reason}",
                    file.display()
                )
            }
            Error::BrokenChain { file, line, reason } => {
                write!(f, "{} line {line}: broken chain: {reason}", file.display())
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

/// The text for a version outside the range, a kind that does not exist in its version, or a
/// state that the kind does not allow in its version. The reader and the writer give the same
/// texts.
fn version_problem(version: u64, kind: Kind, state: Option<State>) -> String {
    if !(MIN_VERSION..=VERSION).contains(&version) {
        format!("v is {version}, not from {MIN_VERSION} to {VERSION}")
    } else if !kind.exists_in(version) {
        format!("kind {} does not exist in version {version}", kind.name())
    } else {
        format!(
            "kind {} does not allow state {} in version {version}",
            kind.name(),
            state.map_or("null", State::name)
        )
    }
}

/// The text for a line whose `v` is lower than the `v` of the line before it.
fn lowered(version: u64, previous: u64) -> String {
    format!("v is {version}, lower than v {previous} of the previous line")
}

/// Reads the lines of every file of the record in order, each parsed as JSON.
///
/// It does not check the chain: use [`verify_chain`] for that. A missing directory is an I/O
/// error, and a directory with no record files gives no lines.
pub fn read_all(dir: impl AsRef<Path>) -> Result<Vec<Value>, Error> {
    let mut out = Vec::new();
    for_each_line(&Snapshot::unbounded(dir.as_ref())?, |file, line_no, raw| {
        let value = serde_json::from_str(raw).map_err(|e| malformed(file, line_no, e))?;
        out.push(value);
        Ok(())
    })?;
    Ok(out)
}

/// Checks every line of the record and the chain across all files, and returns the last
/// fingerprint, or 64 zeros for a record with no lines.
///
/// Each line must end with a line feed, hold exactly the keys of [`KEYS`] with their types, have
/// a `v` from [`MIN_VERSION`] to [`VERSION`] that is not lower than the `v` of the line before
/// it, a kind that exists in its version and a state that its kind allows in its version, and be
/// byte for byte the line that [`Event::to_line`] rebuilds from its fields. Its `seq` must be the previous `seq` plus 1,
/// from 1, and its `prev` the fingerprint of the previous line. The error names the first
/// failure with its file and line number.
pub fn verify_chain(dir: impl AsRef<Path>) -> Result<String, Error> {
    walk_chain(&Snapshot::unbounded(dir.as_ref())?, |_, _, _| Ok(()))
}

/// Checks the chain as [`verify_chain`] does and calls `f` with each line, parsed as JSON, in
/// the same pass. Returns the last fingerprint, or 64 zeros for a record with no lines.
///
/// One pass means that the fingerprint covers exactly the lines that `f` saw, also while the
/// gateway appends. `f` sees each line after it has passed its checks, so on an error it has
/// already seen the lines before the failure: a caller never takes them for the whole record.
pub fn read_chain(dir: impl AsRef<Path>, mut f: impl FnMut(Value)) -> Result<String, Error> {
    read_values(&Snapshot::unbounded(dir.as_ref())?, &mut f)
}

/// The record as it is at one moment: its files and the length of the last one.
///
/// The writer only appends, so the lines of a snapshot stay as they are while the record grows.
/// The caller takes the snapshot while no append runs, or its last line can be cut. The read
/// needs no such care.
#[derive(Debug, Clone)]
pub struct Snapshot {
    files: Vec<PathBuf>,
    /// The bytes of the last file that belong to the snapshot.
    last_len: u64,
}

impl Snapshot {
    /// Fixes the end of the record in `dir`. It reads no line. A missing directory is an I/O
    /// error.
    pub fn take(dir: impl AsRef<Path>) -> Result<Snapshot, Error> {
        let files = record_files(dir.as_ref())?;
        let last_len = match files.last() {
            Some(last) => fs::metadata(last)?.len(),
            None => 0,
        };
        Ok(Snapshot { files, last_len })
    }

    /// The files of the record with no fixed end: the last file is read to its end.
    fn unbounded(dir: &Path) -> Result<Snapshot, Error> {
        Ok(Snapshot {
            files: record_files(dir)?,
            last_len: u64::MAX,
        })
    }

    /// Reads the lines of the snapshot as [`read_chain`] reads those of the record, and returns
    /// the fingerprint of the snapshot's last line.
    pub fn read_chain(&self, mut f: impl FnMut(Value)) -> Result<String, Error> {
        read_values(self, &mut f)
    }
}

/// Checks the chain and calls `f` with each line, parsed as JSON.
fn read_values(record: &Snapshot, f: &mut impl FnMut(Value)) -> Result<String, Error> {
    walk_chain(record, |file, line_no, raw| {
        let value = serde_json::from_str(raw).map_err(|e| malformed(file, line_no, e))?;
        f(value);
        Ok(())
    })
}

/// Checks every line and the chain, calls `f` with each line that passed, and returns the last
/// fingerprint.
fn walk_chain(
    record: &Snapshot,
    mut f: impl FnMut(&Path, usize, &str) -> Result<(), Error>,
) -> Result<String, Error> {
    let mut chain = Chain::after(Link::start());
    for_each_line(record, |file, line_no, raw| {
        chain.line(file, line_no, raw)?;
        f(file, line_no, raw)
    })?;
    Ok(chain
        .last
        .map_or_else(|| ZERO_FINGERPRINT.to_string(), |last| last.fingerprint))
}

/// What the chain needs of one line.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Link {
    seq: u64,
    prev: String,
    version: u64,
    time: String,
    fingerprint: String,
}

impl Link {
    /// What the first line of a record follows.
    fn start() -> Link {
        Link::before(1, ZERO_FINGERPRINT.to_string())
    }

    /// What the line with this `seq` and `prev` follows, when the line before it is not at hand.
    fn before(seq: u64, prev: String) -> Link {
        Link {
            seq: seq.saturating_sub(1),
            prev: ZERO_FINGERPRINT.to_string(),
            version: MIN_VERSION,
            time: String::new(),
            fingerprint: prev,
        }
    }

    /// Checks that this line, at `line_no` of `file`, continues the chain from `last`.
    fn follows(&self, last: &Link, file: &Path, line_no: usize) -> Result<(), Error> {
        if self.version < last.version {
            return Err(malformed(
                file,
                line_no,
                lowered(self.version, last.version),
            ));
        }
        let broken = |reason: String| Error::BrokenChain {
            file: file.to_path_buf(),
            line: line_no,
            reason,
        };
        if Some(self.seq) != last.seq.checked_add(1) {
            return Err(broken(format!(
                "seq {} does not follow seq {}",
                self.seq, last.seq
            )));
        }
        if self.prev != last.fingerprint {
            return Err(broken(format!(
                "prev {} is not the fingerprint {} of the previous line",
                self.prev, last.fingerprint
            )));
        }
        Ok(())
    }
}

/// The checks of the lines of a record, one line after the other. The read of a whole record and
/// the read of one file alone both use it, so they refuse the same lines with the same texts.
///
/// With no `last`, the first line has nothing to follow. It is kept in `first`, and the caller
/// compares it with the end of the file before.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Chain {
    first: Option<Link>,
    last: Option<Link>,
}

impl Chain {
    /// A chain that goes on after `last`.
    fn after(last: Link) -> Chain {
        Chain {
            first: None,
            last: Some(last),
        }
    }

    /// Checks the next line, without its line feed.
    fn line(&mut self, file: &Path, line_no: usize, raw: &str) -> Result<(), Error> {
        let (event, seq, prev) = parse_line(file, line_no, raw)?;
        let link = Link {
            seq,
            prev,
            version: event.version,
            time: event.time,
            fingerprint: fingerprint(raw),
        };
        if let Some(last) = &self.last {
            link.follows(last, file, line_no)?;
        }
        if self.first.is_none() {
            self.first = Some(link.clone());
        }
        self.last = Some(link);
        Ok(())
    }
}

/// The name of record file number `n`.
pub(crate) fn file_name(n: u64) -> String {
    format!("evidence-{n:06}.jsonl")
}

/// The number of the record file with this name, or none for any other name. Only the canonical
/// spelling counts, so each number has one name.
pub(crate) fn record_number(name: &str) -> Option<u64> {
    let digits = name.strip_prefix("evidence-")?.strip_suffix(".jsonl")?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok().filter(|n| file_name(*n) == name)
}

/// Whether the text is 64 lower-case hexadecimal characters: a fingerprint or a digest.
pub(crate) fn is_digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The record files of `dir`, in order from number 1, named `evidence-NNNNNN.jsonl`.
///
/// Other names in the directory are ignored. A gap in the numbering is an error, and a missing
/// directory is an I/O error.
pub fn record_files(dir: &Path) -> Result<Vec<PathBuf>, Error> {
    match record_files_to_gap(dir)? {
        (files, None) => Ok(files),
        (_, Some(gap)) => Err(gap),
    }
}

/// The files before the first missing number, and the error that names the missing file.
fn record_files_to_gap(dir: &Path) -> Result<(Vec<PathBuf>, Option<Error>), Error> {
    let mut numbers = Vec::new();
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name();
        numbers.extend(name.to_str().and_then(record_number));
    }
    numbers.sort_unstable();
    let mut files = Vec::with_capacity(numbers.len());
    for (i, n) in numbers.into_iter().enumerate() {
        let expected = i as u64 + 1;
        if n != expected {
            let gap = Error::Malformed {
                file: dir.join(file_name(expected)),
                line: 0,
                reason: format!("missing file before {}", file_name(n)),
            };
            return Ok((files, Some(gap)));
        }
        files.push(dir.join(file_name(n)));
    }
    Ok((files, None))
}

/// Calls `f` with each line of the record, without its line feed. A file before the last that
/// is empty, a line with no line feed and a line that is not UTF-8 are errors.
fn for_each_line(
    record: &Snapshot,
    mut f: impl FnMut(&Path, usize, &str) -> Result<(), Error>,
) -> Result<(), Error> {
    let count = record.files.len();
    for (i, file) in record.files.iter().enumerate() {
        let len = if i + 1 < count {
            u64::MAX
        } else {
            record.last_len
        };
        let mut bytes = Vec::new();
        fs::File::open(file)?.take(len).read_to_end(&mut bytes)?;
        if bytes.is_empty() {
            if i + 1 < count {
                return Err(Error::Malformed {
                    file: file.clone(),
                    line: 0,
                    reason: "empty file before the last file".into(),
                });
            }
            continue;
        }
        for (idx, chunk) in bytes.split_inclusive(|&b| b == b'\n').enumerate() {
            let line_no = idx + 1;
            let Some(body) = chunk.strip_suffix(b"\n") else {
                return Err(malformed(file, line_no, "no line feed at the end"));
            };
            let raw = std::str::from_utf8(body).map_err(|e| malformed(file, line_no, e))?;
            f(file, line_no, raw)?;
        }
    }
    Ok(())
}

fn malformed(file: &Path, line: usize, reason: impl fmt::Display) -> Error {
    Error::Malformed {
        file: file.to_path_buf(),
        line,
        reason: reason.to_string(),
    }
}

/// Parses one line without its line feed and checks its keys, types, version, and its kind and
/// state under its own version, and that it is byte for byte the line that [`Event::to_line`]
/// rebuilds. Returns the event, `seq` and `prev`.
pub(crate) fn parse_line(
    file: &Path,
    line_no: usize,
    raw: &str,
) -> Result<(Event, u64, String), Error> {
    let bad = |reason: String| malformed(file, line_no, reason);
    let value: Value = serde_json::from_str(raw).map_err(|e| bad(e.to_string()))?;
    let Value::Object(obj) = value else {
        return Err(bad("not a JSON object".into()));
    };
    if obj.len() != KEYS.len() || KEYS.iter().any(|k| !obj.contains_key(*k)) {
        return Err(bad(format!("the keys are not exactly {}", KEYS.join(","))));
    }
    let v = uint(&obj, "v").map_err(&bad)?;
    if !(MIN_VERSION..=VERSION).contains(&v) {
        return Err(bad(format!(
            "v is {v}, not from {MIN_VERSION} to {VERSION}"
        )));
    }
    let seq = uint(&obj, "seq").map_err(&bad)?;
    let kind_name = string(&obj, "kind").map_err(&bad)?;
    let kind =
        Kind::from_name(&kind_name).ok_or_else(|| bad(format!("unknown kind {kind_name}")))?;
    let state = match &obj["state"] {
        Value::Null => None,
        Value::String(s) => {
            Some(State::from_name(s).ok_or_else(|| bad(format!("unknown state {s}")))?)
        }
        _ => return Err(bad("state is not a string or null".into())),
    };
    if !kind.allows(v, state) {
        return Err(bad(version_problem(v, kind, state)));
    }
    let prev = string(&obj, "prev").map_err(&bad)?;
    if !is_digest(&prev) {
        return Err(bad(
            "prev is not 64 lower-case hexadecimal characters".into()
        ));
    }
    let event = Event {
        version: v,
        installation: string(&obj, "installation").map_err(&bad)?,
        time: string(&obj, "time").map_err(&bad)?,
        corr: opt_string(&obj, "corr").map_err(&bad)?,
        kind,
        component: opt_string(&obj, "component").map_err(&bad)?,
        target: opt_string(&obj, "target").map_err(&bad)?,
        action: opt_string(&obj, "action").map_err(&bad)?,
        inputs: obj["inputs"].clone(),
        outputs: obj["outputs"].clone(),
        state,
    };
    // Covers key order, whitespace and the encoding of every value.
    if event.to_line(seq, &prev) != raw {
        return Err(bad("not the canonical form of its fields".into()));
    }
    Ok((event, seq, prev))
}

fn uint(obj: &Map<String, Value>, key: &str) -> Result<u64, String> {
    obj[key]
        .as_u64()
        .ok_or_else(|| format!("{key} is not an unsigned integer"))
}

fn string(obj: &Map<String, Value>, key: &str) -> Result<String, String> {
    obj[key]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| format!("{key} is not a string"))
}

fn opt_string(obj: &Map<String, Value>, key: &str) -> Result<Option<String>, String> {
    match &obj[key] {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s.clone())),
        _ => Err(format!("{key} is not a string or null")),
    }
}
