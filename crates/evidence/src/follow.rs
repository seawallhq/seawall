//! Follows the record while the gateway writes it, and reads parts of it again.
//!
//! A [`Follower`] checks files side by side, one thread for each file. A file read alone shows that
//! each line continues the line before it in the same file. The follower then compares the first
//! line of each file with the end of the file before. Together these are the checks of
//! [`crate::verify_chain`], with the same texts.
//!
//! [`Follower::poll`] reads only what is new. It knows by a stamp of each file (device, inode,
//! length and ctime) that nobody changed what it checked. ctime and not mtime, because an edit can
//! put mtime back.
//!
//! The follower writes nothing and takes no lock. See docs/designs/seawall.md, "Record".

use std::fs::{self, File, Metadata};
use std::io::{Read, Seek, SeekFrom};
use std::ops::Range;
use std::os::unix::fs::MetadataExt;
use std::panic;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use serde_json::Value;

use crate::{Chain, Error, Link, ZERO_FINGERPRINT, malformed, record_files};

/// A mark is kept for the first line of a file and for each line this many lines after a mark.
const MARK_LINES: usize = 256;

/// The pause before a second read of something that did not fit. The gateway can be in the middle
/// of a write, or can take back its newest line.
const PAUSE: Duration = Duration::from_millis(100);

/// The last line that was checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tip {
    /// The `seq` of the line.
    pub seq: u64,
    /// The fingerprint of the line.
    pub fingerprint: String,
    /// The `prev` of the line: the fingerprint of the line before it.
    pub prev: String,
}

/// What [`Follower::poll`] found.
#[derive(Debug, PartialEq, Eq)]
pub enum News<T> {
    /// What the caller's function kept of the new lines, in order. Everything that was checked
    /// before is as it was.
    Lines(Vec<T>),
    /// Something that was checked before changed or is gone, or a new line does not fit. The caller
    /// reads the whole record again with a new follower.
    Again,
}

/// What a file looked like when it was read. An edit changes the ctime also when it keeps the
/// length and puts the mtime back, and a file that replaces another one has another inode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    dev: u64,
    ino: u64,
    len: u64,
    ctime: (i64, i64),
}

impl Stamp {
    fn of(meta: &Metadata) -> Stamp {
        Stamp {
            dev: meta.dev(),
            ino: meta.ino(),
            len: meta.len(),
            ctime: (meta.ctime(), meta.ctime_nsec()),
        }
    }
}

/// A place in a file from which a read can start.
#[derive(Debug, Clone)]
struct Mark {
    /// The `seq` of the line at this place.
    seq: u64,
    /// The fingerprint before that line.
    prev: String,
    /// The number of lines before it in the file.
    lines: usize,
    /// The number of bytes before it in the file.
    bytes: u64,
}

/// What was checked of one file, from its first line on.
#[derive(Debug, Clone, Default)]
struct Checked {
    chain: Chain,
    lines: usize,
    bytes: u64,
    marks: Vec<Mark>,
}

impl Checked {
    /// Checks the lines in `bytes`, which come next in the file, and adds to `items` what `f` keeps
    /// of each. With `open_end`, a last line without its line feed is not a line yet. Without it,
    /// such a line is an error.
    fn take<T>(
        &mut self,
        path: &Path,
        bytes: &[u8],
        open_end: bool,
        f: &impl Fn(Value) -> Option<T>,
        items: &mut Vec<T>,
    ) -> Result<(), Error> {
        for chunk in bytes.split_inclusive(|&b| b == b'\n') {
            let line_no = self.lines + 1;
            let Some(body) = chunk.strip_suffix(b"\n") else {
                if open_end {
                    break;
                }
                return Err(malformed(path, line_no, "no line feed at the end"));
            };
            let raw = std::str::from_utf8(body).map_err(|e| malformed(path, line_no, e))?;
            self.chain.line(path, line_no, raw)?;
            if self.lines.is_multiple_of(MARK_LINES)
                && let Some(link) = &self.chain.last
            {
                self.marks.push(Mark {
                    seq: link.seq,
                    prev: link.prev.clone(),
                    lines: self.lines,
                    bytes: self.bytes,
                });
            }
            let value = serde_json::from_str(raw).map_err(|e| malformed(path, line_no, e))?;
            items.extend(f(value));
            self.lines += 1;
            self.bytes += chunk.len() as u64;
        }
        Ok(())
    }
}

/// One file of the record.
#[derive(Debug, Clone)]
struct RecordFile {
    path: PathBuf,
    /// The length at the last look.
    len: u64,
    /// The stamp at the last read and what was checked, or `None` before the first read.
    read: Option<(Stamp, Checked)>,
}

/// The first read of one file alone.
struct FirstRead<T> {
    path: PathBuf,
    /// What was checked before the end or before the first failure.
    checked: Checked,
    items: Vec<T>,
    /// The stamp of the file, or its first failure.
    end: Result<Stamp, Error>,
}

impl<T> FirstRead<T> {
    /// Compares the first line with the line `before` it, when that one is known, and gives the
    /// file or its first failure. A first line that does not fit is an earlier failure than one
    /// inside the file.
    fn join(self, before: Option<&Link>) -> Result<(RecordFile, Vec<T>), Error> {
        join(before, &self.path, &self.checked)?;
        let stamp = self.end?;
        let file = RecordFile {
            path: self.path,
            len: stamp.len,
            read: Some((stamp, self.checked)),
        };
        Ok((file, self.items))
    }
}

/// What a look at the record found: the files that changed or are new, by index, and the items.
struct Found<T> {
    files: Vec<(usize, RecordFile)>,
    items: Vec<T>,
}

/// Checks the record in one directory, follows it and reads parts of it again.
#[derive(Debug)]
pub struct Follower {
    dir: PathBuf,
    files: Vec<RecordFile>,
}

impl Follower {
    /// Lists the files of the record in `dir`. It reads no line. A missing directory is an I/O
    /// error, and a record file that is not a regular file is malformed.
    pub fn open(dir: impl AsRef<Path>) -> Result<Follower, Error> {
        let dir = dir.as_ref().to_path_buf();
        let files = twice(|| {
            record_files(&dir)?
                .into_iter()
                .map(|path| {
                    let len = look_at(&path)?.len;
                    Ok(RecordFile {
                        path,
                        len,
                        read: None,
                    })
                })
                .collect()
        })?;
        Ok(Follower { dir, files })
    }

    /// The number of files.
    pub fn files(&self) -> usize {
        self.files.len()
    }

    /// The bytes of the lines that were checked, and the bytes of all files.
    pub fn bytes(&self) -> (u64, u64) {
        let checked = self.files.iter().filter_map(|f| f.read.as_ref());
        (
            checked.map(|(_, checked)| checked.bytes).sum(),
            self.files.iter().map(|f| f.len).sum(),
        )
    }

    /// The `time` of the first line of the file with this index, or `None` when the file was not
    /// read or has no line.
    pub fn begins(&self, index: usize) -> Option<&str> {
        let (_, checked) = self.files.get(index)?.read.as_ref()?;
        Some(&checked.chain.first.as_ref()?.time)
    }

    /// Reads and checks the files with these indexes, one thread for each file, so the caller gives
    /// few files at once. Calls `f` with each line and returns what it keeps, in the order of the
    /// record.
    ///
    /// It compares the first line of each file with the end of the file before, also when that file
    /// was read in an earlier call, and the end of the last one with the file after. When something
    /// does not fit, it reads the files once more after a short pause. The error is the first one in
    /// the order of the record. After an error, nothing of the call counts as checked.
    pub fn check<T: Send>(
        &mut self,
        range: Range<usize>,
        f: impl Fn(&Value) -> Option<T> + Sync,
    ) -> Result<Vec<T>, Error> {
        let start = range.start;
        let (files, items) = twice(|| self.side_by_side(range.clone(), &|value| f(&value)))?;
        for (slot, file) in self.files[start..].iter_mut().zip(files) {
            *slot = file;
        }
        Ok(items)
    }

    fn side_by_side<T: Send>(
        &self,
        range: Range<usize>,
        f: &(impl Fn(Value) -> Option<T> + Sync),
    ) -> Result<(Vec<RecordFile>, Vec<T>), Error> {
        let after = range.end;
        let mut before = match range.start.checked_sub(1) {
            None => Some(Link::start()),
            Some(i) => self.link(i, |chain| chain.last.as_ref()).cloned(),
        };
        let reads: Vec<FirstRead<T>> = thread::scope(|scope| {
            let threads: Vec<_> = self.files[range.clone()]
                .iter()
                .zip(range)
                .map(|(file, i)| {
                    let read = move || first_read(&file.path, i + 1 == self.files.len(), f);
                    // Without a thread, the file is read here.
                    thread::Builder::new()
                        .spawn_scoped(scope, read)
                        .map_err(|_| read)
                })
                .collect();
            threads
                .into_iter()
                .map(|thread| match thread {
                    Ok(thread) => thread.join().unwrap_or_else(|e| panic::resume_unwind(e)),
                    Err(read) => read(),
                })
                .collect()
        });
        let mut files = Vec::with_capacity(reads.len());
        let mut items = Vec::new();
        for read in reads {
            let last = read.checked.chain.last.clone();
            let (file, kept) = read.join(before.as_ref())?;
            before = last.or(before);
            files.push(file);
            items.extend(kept);
        }
        if let Some(next) = self.files.get(after)
            && let Some((_, checked)) = &next.read
        {
            join(before.as_ref(), &next.path, checked)?;
        }
        Ok((files, items))
    }

    /// Whether each file that was read still has the stamp of its last read. A file can change between
    /// two calls of [`Follower::check`], because the gateway takes back a line that was alone in the
    /// last file and then writes to the file before it. The end that a later file is compared with
    /// is then an old one, so an error of `check` does not show that the record is broken.
    pub fn unchanged(&self) -> Result<bool, Error> {
        as_read(&self.files)
    }

    /// Whether the record still has as many files as this follower knows. After an I/O error, it
    /// tells a file that is gone, which a new try cannot read, from an error that can end. When the
    /// folder cannot be listed, that is an I/O error too.
    ///
    /// It looks at no stamp, because the gateway may have written since the last look.
    pub fn has_every_file(&self) -> Result<bool, Error> {
        match record_files(&self.dir) {
            Ok(paths) => Ok(paths.len() >= self.files.len()),
            Err(Error::Io(e)) => Err(Error::Io(e)),
            // A number is missing between two files.
            Err(_) => Ok(false),
        }
    }

    /// Looks for new lines, calls `f` with each and returns what it keeps. It reads the complete
    /// new lines of the last file and of new files. A last line without its line feed is not a line
    /// yet.
    ///
    /// When the last file changed and has no new line, it is read again, and its end must be the
    /// end that was checked. That is a write that the gateway took back before its line was whole.
    /// It is read again also when half a line is new, so half a line does not hide a change.
    /// When a new file appears, the file before it is read once more as a whole, so an edit that
    /// hid behind new lines is found then. Anything else that does not fit is looked at once more
    /// after a short pause, and is then [`News::Again`].
    ///
    /// The follower changes only when everything fits, so a failed call can be made again and no
    /// line comes twice. Before the last file was read with [`Follower::check`], there is no news.
    pub fn poll<T>(&mut self, f: impl Fn(&Value) -> Option<T>) -> Result<News<T>, Error> {
        match twice(|| self.look(&|value| f(&value))) {
            Ok(Some(found)) => {
                for (i, file) in found.files {
                    match self.files.get_mut(i) {
                        Some(slot) => *slot = file,
                        None => self.files.push(file),
                    }
                }
                Ok(News::Lines(found.items))
            }
            Err(Error::Io(e)) => Err(Error::Io(e)),
            Ok(None) | Err(_) => Ok(News::Again),
        }
    }

    /// The changes since the last look, or `None` when a file that was checked is another one.
    fn look<T>(&self, f: &impl Fn(Value) -> Option<T>) -> Result<Option<Found<T>>, Error> {
        let mut found = Found {
            files: Vec::new(),
            items: Vec::new(),
        };
        let paths = record_files(&self.dir)?;
        let known = self.files.len();
        if paths.len() < known {
            return Ok(None);
        }
        let mut before = Some(Link::start());
        if let Some((file, older)) = self.files.split_last() {
            // The end of the file before the last one, or `None` while that file is not read.
            if let Some(i) = older.len().checked_sub(1) {
                before = self.link(i, |chain| chain.last.as_ref()).cloned();
            }
            if !as_read(older)? {
                return Ok(None);
            }
            let Some((old, checked)) = &file.read else {
                return Ok(Some(found));
            };
            let is_last = paths.len() == known;
            if !is_last || look_at(&file.path)? != *old {
                let (mut open, stamp) = open(&file.path)?;
                if (stamp.dev, stamp.ino) != (old.dev, old.ino) || stamp.len < checked.bytes {
                    return Ok(None);
                }
                let mut next = checked.clone();
                if is_last {
                    let new = read_part(&mut open, checked.bytes, stamp.len)?;
                    next.take(&file.path, &new, true, f, &mut found.items)?;
                }
                if !is_last || next.lines == checked.lines {
                    let all = read_part(&mut open, 0, stamp.len)?;
                    next = read_again(&file.path, &all, checked, is_last, f, &mut found.items)?;
                }
                // The file can have had no line at the last look, so its first line can be new. When
                // the file before is not read, its `check` compares them.
                join(before.as_ref(), &file.path, &next)?;
                before = next.chain.last.clone().or(before);
                let file = RecordFile {
                    path: file.path.clone(),
                    len: stamp.len,
                    read: Some((stamp, next)),
                };
                found.files.push((known - 1, file));
            }
        }
        for (i, path) in paths.iter().enumerate().skip(known) {
            let read = first_read(path, i + 1 == paths.len(), f);
            let last = read.checked.chain.last.clone();
            let (file, kept) = read.join(before.as_ref())?;
            before = last.or(before);
            found.files.push((i, file));
            found.items.extend(kept);
        }
        Ok(Some(found))
    }

    /// Reads the checked lines with a `seq` from `from` to `to` again, both included. Lines that
    /// were not checked yet, or that the record does not have, are not in the answer.
    ///
    /// It reads from the mark before the first line to the mark after the last one and compares
    /// both ends, so each line is the line that was checked, also when somebody built the chain
    /// again. When a line is not, it reads once more after a short pause and then gives an error and
    /// no line.
    pub fn part(&self, from: u64, to: u64) -> Result<Vec<Value>, Error> {
        twice(|| {
            let mut lines = Vec::new();
            for file in &self.files {
                self.part_of(file, from, to, &mut lines)?;
            }
            Ok(lines)
        })
    }

    fn part_of(
        &self,
        file: &RecordFile,
        from: u64,
        to: u64,
        lines: &mut Vec<Value>,
    ) -> Result<(), Error> {
        let Some((_, checked)) = &file.read else {
            return Ok(());
        };
        let (Some(first), Some(last)) = (&checked.chain.first, &checked.chain.last) else {
            return Ok(());
        };
        if from > to || first.seq > to || last.seq < from {
            return Ok(());
        }
        let after = |seq| checked.marks.partition_point(|m| m.seq <= seq);
        // The first mark is at the first line of the file, so there is always one at or before.
        let start = &checked.marks[after(from).saturating_sub(1)];
        let (end, fingerprint) = match checked.marks.get(after(to)) {
            Some(mark) => (mark.bytes, &mark.prev),
            None => (checked.bytes, &last.fingerprint),
        };
        let bytes = read_part(&mut open(&file.path)?.0, start.bytes, end)?;
        let mut part = Checked {
            chain: Chain::after(Link::before(start.seq, start.prev.clone())),
            lines: start.lines,
            bytes: start.bytes,
            marks: Vec::new(),
        };
        let wanted = |value: Value| {
            let seq = value["seq"].as_u64()?;
            (from..=to).contains(&seq).then_some(value)
        };
        part.take(&file.path, &bytes, false, &wanted, lines)?;
        let same = part.bytes == end
            && part
                .chain
                .last
                .is_some_and(|last| last.fingerprint == *fingerprint);
        if same {
            Ok(())
        } else {
            Err(changed(&file.path, part.lines))
        }
    }

    /// The last line that was checked, or `None` when there is none.
    pub fn tip(&self) -> Option<Tip> {
        // Only the last file can have no line, so the last line is in one of the last two files.
        let count = self.files.len();
        let link = (count.saturating_sub(2)..count)
            .rev()
            .find_map(|i| self.link(i, |chain| chain.last.as_ref()))?;
        Some(Tip {
            seq: link.seq,
            fingerprint: link.fingerprint.clone(),
            prev: link.prev.clone(),
        })
    }

    /// The fingerprint of the checked line with this `seq`, or `None` when there is no such line.
    /// The fingerprint at 0 is the one before the first line, 64 zeros.
    pub fn fingerprint_at(&self, seq: u64) -> Result<Option<String>, Error> {
        if seq == 0 {
            return Ok(Some(ZERO_FINGERPRINT.to_string()));
        }
        let mut ends = (0..self.files.len()).filter_map(|i| self.link(i, |c| c.last.as_ref()));
        if let Some(end) = ends.find(|end| end.seq == seq) {
            return Ok(Some(end.fingerprint.clone()));
        }
        // The line after it holds the fingerprint. A line that has none after it is an end.
        let next = self.part(seq.saturating_add(1), seq.saturating_add(1))?;
        Ok(next
            .first()
            .and_then(|line| line["prev"].as_str())
            .map(str::to_string))
    }

    /// A link of the chain of one file, or `None` when the file was not read or has no line.
    fn link(&self, index: usize, of: impl Fn(&Chain) -> Option<&Link>) -> Option<&Link> {
        let (_, checked) = self.files[index].read.as_ref()?;
        of(&checked.chain)
    }
}

/// Runs a read, and runs it once more after a pause when it fails.
fn twice<T>(mut read: impl FnMut() -> Result<T, Error>) -> Result<T, Error> {
    read().or_else(|_| {
        thread::sleep(PAUSE);
        read()
    })
}

/// The stamp of a record file. It looks before anything opens the file, because the open of a named
/// pipe waits for a writer.
fn look_at(path: &Path) -> Result<Stamp, Error> {
    let meta = fs::metadata(path)?;
    if !meta.is_file() {
        return Err(malformed(path, 0, "not a regular file"));
    }
    Ok(Stamp::of(&meta))
}

/// Opens a record file. The stamp is the one of the open file, from before any read.
fn open(path: &Path) -> Result<(File, Stamp), Error> {
    look_at(path)?;
    let file = File::open(path)?;
    let stamp = Stamp::of(&file.metadata()?);
    Ok((file, stamp))
}

/// The bytes of the file from `start` to `end`, or to the end of the file when that comes first.
fn read_part(file: &mut File, start: u64, end: u64) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    file.seek(SeekFrom::Start(start))?;
    file.take(end.saturating_sub(start))
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Reads one file for the first time, from its first line on.
fn first_read<T>(path: &Path, is_last: bool, f: &impl Fn(Value) -> Option<T>) -> FirstRead<T> {
    let mut checked = Checked::default();
    let mut items = Vec::new();
    let mut read = || {
        let (mut file, stamp) = open(path)?;
        let bytes = read_part(&mut file, 0, stamp.len)?;
        if bytes.is_empty() && !is_last {
            return Err(empty(path));
        }
        checked.take(path, &bytes, is_last, f, &mut items)?;
        Ok(stamp)
    };
    let end = read();
    FirstRead {
        path: path.to_path_buf(),
        checked,
        items,
        end,
    }
}

/// Checks a whole file again. Its first lines must be those of `old`. Lines after them are new, and
/// `items` gets what `f` keeps of them.
fn read_again<T>(
    path: &Path,
    bytes: &[u8],
    old: &Checked,
    is_last: bool,
    f: &impl Fn(Value) -> Option<T>,
    items: &mut Vec<T>,
) -> Result<Checked, Error> {
    if bytes.is_empty() && !is_last {
        return Err(empty(path));
    }
    let known = usize::try_from(old.bytes).unwrap_or(usize::MAX);
    let Some((known, new)) = bytes.split_at_checked(known) else {
        return Err(changed(path, old.lines));
    };
    let mut next = Checked::default();
    next.take(path, known, false, &|_| None, items)?;
    if next.chain != old.chain {
        return Err(changed(path, old.lines));
    }
    next.take(path, new, is_last, f, items)?;
    Ok(next)
}

/// Whether each of these files that was read still has the stamp of its last read.
fn as_read(files: &[RecordFile]) -> Result<bool, Error> {
    for file in files {
        if let Some((stamp, _)) = &file.read
            && look_at(&file.path)? != *stamp
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Checks that the first line of a file continues the chain from `before`, when both are known.
fn join(before: Option<&Link>, path: &Path, checked: &Checked) -> Result<(), Error> {
    match (before, &checked.chain.first) {
        (Some(before), Some(first)) => first.follows(before, path, 1),
        _ => Ok(()),
    }
}

fn empty(path: &Path) -> Error {
    malformed(path, 0, "empty file before the last file")
}

fn changed(path: &Path, line: usize) -> Error {
    Error::BrokenChain {
        file: path.to_path_buf(),
        line,
        reason: "the lines are not those that were checked before".to_string(),
    }
}
