//! The read of the RPM database, which rpm can write at the same time. The helper takes no lock and
//! writes nothing. `protocol::parse::rpmdb` parses the bytes. No fact uses this read yet.
//!
//! [`read`] takes both files whole and then reads them again, piece by piece, against the first copy.
//! It also compares the [`Stamp`] of each file from before the first read with the one from after the
//! second. A write changes the times of its file, and a replaced file has another inode. So with
//! equal stamps, the copies are the state of the disk at one moment, and SQLite takes one committed
//! list from any such state.
//!
//! The bytes alone do not show this. rpm empties the log after its work, so whole transactions can run
//! between two reads, and a page can change and change back. The stamps alone miss a write in the same
//! clock tick as the last write before the first stamp, at most 10 ms, and there the bytes still help.
//! A mix then needs the first read and several transactions inside that one tick.
//!
//! A try fails when something differs, and also when the main file is missing: a rebuild of the
//! database moves the old folder away before the new one takes its place.

use std::io::{self, ErrorKind, Read};
use std::path::Path;

use protocol::parse::ParseError;
use protocol::parse::rpmdb::{MAX_LOG, MAX_MAIN, packages};
use protocol::release::{Family, release_of};

/// How often the files are read when they change during the read.
const TRIES: usize = 3;

/// The size of a piece of the second read.
const PIECE: usize = 64 * 1024;

/// One of the two files of the database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    /// `rpmdb.sqlite`.
    Main,
    /// `rpmdb.sqlite-wal`, which can be missing.
    Log,
}

impl Part {
    /// The name of the file in the folder of the database.
    pub fn name(self) -> &'static str {
        match self {
            Self::Main => "rpmdb.sqlite",
            Self::Log => "rpmdb.sqlite-wal",
        }
    }

    fn limit(self) -> usize {
        match self {
            Self::Main => MAX_MAIN,
            Self::Log => MAX_LOG,
        }
    }

    fn cannot(self, why: &dyn std::fmt::Display) -> String {
        format!("{} cannot be read: {why}", self.name())
    }
}

/// What changes when a file is written or replaced. A time is its seconds and its nanoseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stamp {
    /// The device of the file system.
    pub device: u64,
    /// The inode.
    pub inode: u64,
    /// The size in bytes.
    pub size: u64,
    /// The last change of the content.
    pub modified: (i64, i64),
    /// The last change of the content or the metadata.
    pub changed: (i64, i64),
}

/// The two files. Both methods give `None` when the file is missing, and the reason when it cannot be
/// opened.
pub trait Files {
    /// Opens a file at its start.
    fn open(&self, part: Part) -> Result<Option<impl Read>, String>;
    /// The stamp of a file.
    fn stamp(&self, part: Part) -> Result<Option<Stamp>, String>;
    /// Waits before a new try, so that a short write of rpm can end.
    fn pause(&self);
}

/// The folder of the database on a release of the Red Hat family, such as `rocky 9.9`.
pub fn folder(release: &str) -> Result<&'static Path, String> {
    let release = release_of(release);
    let major = release.split_once(' ').map(|(_, major)| major);
    match (Family::of(release), major) {
        (Some(Family::RedHat), Some("9")) => Ok(Path::new("/var/lib/rpm")),
        // `/var/lib/rpm` is a link there, and the helper refuses links.
        (Some(Family::RedHat), Some("10")) => Ok(Path::new("/usr/lib/sysimage/rpm")),
        _ => Err("the place of the RPM database is not known for this release".to_string()),
    }
}

/// Gives the header block of each package to `header` and returns what it made of them.
pub fn read<T>(
    files: &impl Files,
    header: impl FnMut(&[u8]) -> Result<T, ParseError>,
) -> Result<Vec<T>, String> {
    let mut tries = 1;
    loop {
        let why = match copies(files)? {
            Ok((main, log)) => return packages(&main, &log, header).map_err(|e| e.0.to_string()),
            Err(why) => why,
        };
        if tries == TRIES {
            return Err(why);
        }
        files.pause();
        tries += 1;
    }
}

/// The main file and the log.
type Copies = (Vec<u8>, Vec<u8>);

/// One try to copy both files as they were at one moment. The inner error is the reason of a failed
/// try, and a new one can succeed. The outer error is final.
fn copies(files: &impl Files) -> Result<Result<Copies, String>, String> {
    let before = stamps(files)?;
    let Some(stamp) = before.0 else {
        return Ok(Err(Part::Main.cannot(&"it does not exist")));
    };
    let main = whole(files, Part::Main, stamp.size)?;
    let log = whole(files, Part::Log, before.1.map_or(0, |stamp| stamp.size))?;
    let is_one_moment = is_same(files, Part::Main, &main)?
        && is_same(files, Part::Log, &log)?
        && stamps(files)? == before;
    Ok(if is_one_moment {
        Ok((main, log))
    } else {
        Err("the RPM database changed during the read".to_string())
    })
}

/// The stamps of the main file and of the log.
fn stamps(files: &impl Files) -> Result<(Option<Stamp>, Option<Stamp>), String> {
    Ok((files.stamp(Part::Main)?, files.stamp(Part::Log)?))
}

/// All bytes of a file, none for a missing one. `size` is only a guess that saves memory.
fn whole(files: &impl Files, part: Part, size: u64) -> Result<Vec<u8>, String> {
    let limit = part.limit();
    let size = usize::try_from(size).map_or(limit, |size| size.min(limit));
    let mut bytes = Vec::with_capacity(size + 1);
    if let Some(file) = files.open(part)? {
        file.take(limit as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| part.cannot(&e))?;
    }
    if bytes.len() > limit {
        return Err(part.cannot(&"it is too large"));
    }
    Ok(bytes)
}

/// Whether a file still has the bytes of the first read.
fn is_same(files: &impl Files, part: Part, first: &[u8]) -> Result<bool, String> {
    match files.open(part)? {
        Some(file) => has_bytes(file, first).map_err(|e| part.cannot(&e)),
        None => Ok(first.is_empty()),
    }
}

fn has_bytes(mut file: impl Read, first: &[u8]) -> io::Result<bool> {
    let mut left = first;
    let mut piece = vec![0; PIECE];
    loop {
        match file.read(&mut piece) {
            Ok(0) => return Ok(left.is_empty()),
            Ok(n) => match left.strip_prefix(&piece[..n]) {
                Some(rest) => left = rest,
                None => return Ok(false),
            },
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;

    use super::*;
    use crate::rpmdb_file::{FRAME, Log, PAGE, Pages, database, package};

    type Blocks = Vec<Vec<u8>>;

    const CHANGED: &str = "the RPM database changed during the read";

    fn blocks(files: &impl Files) -> Result<Blocks, String> {
        read(files, |block| Ok(block.to_vec()))
    }

    /// One write to the disk.
    #[derive(Clone)]
    enum Step {
        Write(Part, usize, Vec<u8>),
        /// Leaves no byte of the log.
        CutLog,
        /// Takes the main file away until the next pause of the reader.
        HideMain,
    }

    /// What the writer does after each piece that the reader gets.
    type Writer<'a> = Box<dyn FnMut(usize) -> Vec<Step> + 'a>;

    /// Two files in memory. The reader sees each write at once, as on a real disk.
    struct Disk<'a> {
        files: RefCell<[Vec<u8>; 2]>,
        stamps: Cell<[i64; 2]>,
        /// Whether a write changes the stamp of its file.
        has_stamps: bool,
        /// The pieces that the reader got.
        pieces: Cell<usize>,
        /// How often the reader opened the main file.
        opened: Cell<usize>,
        /// Whether the main file is missing.
        is_hidden: Cell<bool>,
        pauses: Cell<usize>,
        writer: RefCell<Writer<'a>>,
    }

    impl<'a> Disk<'a> {
        fn new(
            main: &Pages,
            has_stamps: bool,
            writer: impl FnMut(usize) -> Vec<Step> + 'a,
        ) -> Self {
            Self {
                files: RefCell::new([main.bytes(), Vec::new()]),
                stamps: Cell::new([0; 2]),
                has_stamps,
                pieces: Cell::new(0),
                opened: Cell::new(0),
                is_hidden: Cell::new(false),
                pauses: Cell::new(0),
                writer: RefCell::new(Box::new(writer)),
            }
        }

        fn write(&self, step: Step) {
            let mut files = self.files.borrow_mut();
            let part = match step {
                Step::Write(part, at, bytes) => {
                    let file = &mut files[part as usize];
                    file.resize(file.len().max(at + bytes.len()), 0);
                    file[at..at + bytes.len()].copy_from_slice(&bytes);
                    part
                }
                Step::CutLog => {
                    files[Part::Log as usize].clear();
                    Part::Log
                }
                Step::HideMain => return self.is_hidden.set(true),
            };
            if self.has_stamps {
                let mut stamps = self.stamps.get();
                stamps[part as usize] += 1;
                self.stamps.set(stamps);
            }
        }
    }

    /// An open file of a [`Disk`], which gives one page at a time.
    struct Open<'d, 'a> {
        disk: &'d Disk<'a>,
        part: Part,
        at: usize,
    }

    impl Read for Open<'_, '_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let n = {
                let files = self.disk.files.borrow();
                let left = files[self.part as usize].get(self.at..).unwrap_or_default();
                let n = left.len().min(buffer.len()).min(PAGE);
                buffer[..n].copy_from_slice(&left[..n]);
                n
            };
            self.at += n;
            let piece = self.disk.pieces.get();
            self.disk.pieces.set(piece + 1);
            let steps = (self.disk.writer.borrow_mut())(piece);
            steps.into_iter().for_each(|step| self.disk.write(step));
            Ok(n)
        }
    }

    impl Files for Disk<'_> {
        fn open(&self, part: Part) -> Result<Option<impl Read>, String> {
            if part == Part::Main {
                if self.is_hidden.get() {
                    return Ok(None);
                }
                self.opened.set(self.opened.get() + 1);
            }
            Ok(Some(Open {
                disk: self,
                part,
                at: 0,
            }))
        }

        fn stamp(&self, part: Part) -> Result<Option<Stamp>, String> {
            if part == Part::Main && self.is_hidden.get() {
                return Ok(None);
            }
            let time = (0, self.stamps.get()[part as usize]);
            Ok(Some(Stamp {
                device: 1,
                inode: 1,
                size: 0,
                modified: time,
                changed: time,
            }))
        }

        fn pause(&self) {
            self.pauses.set(self.pauses.get() + 1);
            self.is_hidden.set(false);
        }
    }

    /// Two packages on different pages.
    fn state(version: u8) -> (Pages, Blocks) {
        let blocks: Blocks = [1, 2].map(|row| vec![16 * row + version; 3000]).to_vec();
        let rows: Vec<_> = (1..).zip(blocks.iter().map(|b| package(b))).collect();
        (database(&rows, 1), blocks)
    }

    /// The writes of a transaction to a new or restarted log.
    fn transaction(from: &Pages, to: &Pages, salt: u8) -> Vec<Step> {
        let mut log = Log::new([salt; 8], false);
        log.commit(from, to);
        let (header, frames) = log.bytes.split_at(32);
        let frames = frames.chunks(FRAME).enumerate();
        let frames = frames.map(|(i, frame)| Step::Write(Part::Log, 32 + i * FRAME, frame.into()));
        [Step::Write(Part::Log, 0, header.into())]
            .into_iter()
            .chain(frames)
            .collect()
    }

    fn checkpoint(from: &Pages, to: &Pages) -> Vec<Step> {
        let pages = from.0.iter().zip(&to.0).enumerate();
        pages
            .filter(|(_, (old, new))| old != new)
            .map(|(i, (_, new))| Step::Write(Part::Main, i * PAGE, new.clone()))
            .collect()
    }

    /// The pieces of a read that nothing disturbs.
    fn quiet_pieces(main: &Pages, want: &Blocks) -> usize {
        let disk = Disk::new(main, false, |_| Vec::new());
        assert!(blocks(&disk).as_ref() == Ok(want));
        disk.pieces.get()
    }

    /// The first writer leaves the stamps as they are, as in one clock tick, so only the bytes show it.
    /// The second one brings old bytes back, so only the stamps show it.
    #[test]
    fn a_writer_during_the_read() {
        let [(a, in_a), (b, in_b), (c, in_c)] = [state(1), state(2), state(3)];
        let pieces = quiet_pieces(&a, &in_a);

        let steps: VecDeque<Step> = [
            transaction(&a, &b, 1),
            checkpoint(&a, &b),
            transaction(&b, &c, 2),
            checkpoint(&b, &c),
            vec![Step::CutLog],
        ]
        .concat()
        .into();
        let (mut lists, mut errors) = (0, 0);
        for start in 0..=pieces {
            // How many pieces the reader gets for one write.
            for pause in 1..=6 {
                let mut steps = steps.clone();
                let disk = Disk::new(&a, false, |piece| {
                    let is_turn = piece >= start && (piece - start) % pause == 0;
                    let step = if is_turn { steps.pop_front() } else { None };
                    step.into_iter().collect()
                });
                match blocks(&disk) {
                    Ok(list) => {
                        assert!([&in_a, &in_b, &in_c].contains(&&list), "{start} {pause}");
                        lists += 1;
                    }
                    Err(e) => {
                        assert_eq!(e, CHANGED, "{start} {pause}");
                        errors += 1;
                    }
                }
            }
        }
        assert!(lists > 0 && errors > 0, "{lists} lists, {errors} errors");

        // A writer that never stops. Each try opens the main file twice.
        let disk = Disk::new(&a, false, |piece| {
            let count = (piece as u64).to_be_bytes().to_vec();
            vec![Step::Write(Part::Main, 3 * PAGE, count)]
        });
        assert_eq!(blocks(&disk), Err(CHANGED.to_string()));
        assert_eq!(disk.opened.get(), 6);

        // Each turn is a whole transaction with its checkpoint and the cut of the log.
        let turn = |from: &Pages, to: &Pages| {
            let mut steps = transaction(from, to, 1);
            steps.extend(checkpoint(from, to));
            steps.push(Step::CutLog);
            steps
        };
        let (forth, back) = (turn(&a, &b), turn(&b, &a));
        for first in 0..pieces {
            for second in first + 1..pieces {
                for third in second + 1..pieces {
                    let disk = Disk::new(&a, true, |piece| {
                        if piece == first || piece == third {
                            forth.clone()
                        } else if piece == second {
                            back.clone()
                        } else {
                            Vec::new()
                        }
                    });
                    let list = blocks(&disk);
                    assert!(
                        list.as_ref() == Ok(&in_a) || list.as_ref() == Ok(&in_b),
                        "{first} {second} {third}"
                    );
                }
            }
        }
    }

    /// The main file goes away before the read or at any point of it, and is back after one pause.
    #[test]
    fn a_main_file_that_is_missing_for_a_moment() {
        let (main, want) = state(1);
        let pieces = quiet_pieces(&main, &want);
        for start in 0..=pieces {
            let disk = Disk::new(&main, false, |piece| {
                let is_turn = piece + 1 == start;
                is_turn.then_some(Step::HideMain).into_iter().collect()
            });
            disk.is_hidden.set(start == 0);
            assert!(blocks(&disk).as_ref() == Ok(&want), "{start}");
            assert_eq!(disk.pauses.get(), 1, "{start}");
        }
    }

    /// Files of which one never ends.
    struct Endless {
        part: Part,
        taken: Cell<usize>,
    }

    struct Zeros<'a>(Option<&'a Cell<usize>>);

    impl Read for Zeros<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let Some(taken) = self.0 else {
                return Ok(0);
            };
            buffer.fill(0);
            taken.set(taken.get() + buffer.len());
            Ok(buffer.len())
        }
    }

    impl Files for Endless {
        fn open(&self, part: Part) -> Result<Option<impl Read>, String> {
            Ok(Some(Zeros((part == self.part).then_some(&self.taken))))
        }

        fn stamp(&self, _: Part) -> Result<Option<Stamp>, String> {
            Ok(Some(Stamp {
                device: 1,
                inode: 1,
                size: 0,
                modified: (0, 0),
                changed: (0, 0),
            }))
        }

        fn pause(&self) {}
    }

    #[test]
    fn more_than_the_limit() {
        for (part, limit) in [(Part::Main, MAX_MAIN), (Part::Log, MAX_LOG)] {
            let files = Endless {
                part,
                taken: Cell::new(0),
            };
            assert_eq!(blocks(&files), Err(part.cannot(&"it is too large")));
            assert_eq!(files.taken.get(), limit + 1, "{part:?}");
        }
    }

    #[test]
    fn the_folder_of_a_release() {
        for (release, want) in [
            ("rocky 9.9", Some("/var/lib/rpm")),
            ("rhel 10.3", Some("/usr/lib/sysimage/rpm")),
            ("rocky 8.10", None),
            ("rocky 11", None),
            ("debian 13", None),
        ] {
            assert_eq!(folder(release).ok(), want.map(Path::new), "{release}");
        }
    }
}
