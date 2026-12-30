//! The source: reads the record, checks it, and follows it while the gateway writes.
//!
//! A [`Source`] has no thread, no socket and no timer of its own. Its caller calls
//! [`Source::advance`] again and again. Each call does one piece of work with a bound: it reads a
//! few files side by side, or looks once for new lines.
//!
//! The first load goes from the newest file back, so the states of the last 30 days are there
//! early. The older files follow. When something that was checked changes, the source hides every
//! state, reads the whole record again and looks for the last line that it knew.
//!
//! After a break, the source reads the record from its first line to the first break. The states stay
//! hidden, and [`Source::record_lines`] gives the lines before the break to a person.
//!
//! An I/O error loses no work: the next call does the same step again. The source begins again only
//! when a file is gone or something that was checked changed during the error.
//!
//! See docs/designs/seawall.md, "Record" and "11. `crates/web/`".

use std::mem;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use evidence::{Error, Follower, News, Tip};
use protocol::plan_block::parse_utc;
use serde_json::Value;

use crate::fold::{Fold, Step};

/// The pause between two calls of [`Source::advance`] when there is nothing more to do.
pub const POLL: Duration = Duration::from_millis(500);

/// The first view opens when the files of this many seconds are read.
const FIRST_SECONDS: u64 = 30 * 24 * 60 * 60;

/// Why there is no state to show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trouble {
    /// The record is being read: for the first time, or again because something in it changed.
    Reading,
    /// A line does not fit. It stays so until [`Source::check_again`].
    Broken {
        /// The file.
        file: PathBuf,
        /// The line number, from 1, or 0 when the problem is the file itself.
        line: usize,
        /// What is wrong.
        reason: String,
    },
    /// The record is whole, but the last line that was known is not in it. It stays so until
    /// [`Source::check_again`], which finds the line only when the record that has it is back.
    ///
    /// To accept another record in the same folder, such as a new one after a damaged folder was
    /// moved aside, the caller makes a new [`Source`]. Only a person decides that, because the new
    /// source knows no earlier line and cannot see a loss from before.
    Lost {
        /// The `seq` of the line.
        seq: u64,
        /// The fingerprint of the line.
        fingerprint: String,
    },
    /// The record cannot be read. The next [`Source::advance`] does the same step again, and the
    /// first one that works shows the same view as before the error. When a file is gone, or
    /// something that was checked changed, the source begins again instead.
    Unreadable(String),
}

impl From<Error> for Trouble {
    fn from(error: Error) -> Trouble {
        match error {
            Error::Malformed { file, line, reason } | Error::BrokenChain { file, line, reason } => {
                Trouble::Broken { file, line, reason }
            }
            error => Trouble::Unreadable(error.to_string()),
        }
    }
}

/// The states, and how much of the record they come from.
#[derive(Debug, Clone, Copy)]
pub struct View<'a> {
    /// The states.
    pub fold: &'a Fold,
    /// Whether every line of the record is checked. Before that, the fold has only the newest files.
    pub whole: bool,
    /// The bytes of the lines that are checked.
    pub checked: u64,
    /// The bytes of the record at the last look.
    pub total: u64,
    /// The `seq` of a line that was the newest one and is gone. The gateway takes back its newest
    /// line when the disk refuses it, so this is a note and no alarm.
    ///
    /// It stays as long as the source, also when new lines come and after
    /// [`Source::check_again`], because a person who can write to the folder can remove a newest
    /// line too, and nothing else shows that. A later line that is taken back replaces it.
    pub taken_back: Option<u64>,
}

/// What the source knows of the lines before a break.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Before {
    /// The read from the first line to the first break goes on.
    Reading,
    /// The lines before the break fit, and [`Source::record_lines`] gives them.
    Read,
    /// The first line does not fit.
    NoneFits,
    /// The read found no break, or a file changed or went away meanwhile, so another record can be
    /// there. The trouble is still the first one, and nobody read the lines before it.
    NotRead,
}

/// The lines that [`Source::record_lines`] can give.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extent {
    /// The `seq` of the first one. While older lines are still unread, it is the first line of the
    /// newest part, and the checked lines before it are left out because of the hole between them.
    pub first: Option<u64>,
    /// The last one.
    pub last: Option<Tip>,
}

/// What the next call of [`Source::advance`] does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Lists the files.
    Start,
    /// Reads the files before `end`, the newest first. Nothing is shown yet.
    Newest { end: usize },
    /// Reads the files from `next` to `end`, the oldest first, beside the open view. Looks for new
    /// lines between two reads.
    Older { next: usize, end: usize, look: bool },
    /// Reads all files from `next` on, and then looks for the last known line. Nothing is shown.
    All { next: usize },
    /// Looks for new lines.
    Follow,
    /// Reads all files from `next` on up to the first break, beside the trouble.
    Locate { next: usize },
    /// Does nothing until [`Source::check_again`].
    Halt,
}

/// The record in one directory as a source of states.
#[derive(Debug)]
pub struct Source {
    dir: PathBuf,
    /// How many files are read side by side.
    workers: usize,
    stage: Stage,
    follower: Option<Follower>,
    trouble: Option<Trouble>,
    /// The fold that a view shows, or `None` while nothing is shown.
    shown: Option<Fold>,
    /// The fold from the first line on, until it has every line.
    older: Fold,
    /// The steps of the lines after the older files, one part for each read. In the stage
    /// `Newest`, the newest part comes first, and after that the oldest.
    kept: Vec<Vec<Step>>,
    /// The last line that was checked. It outlives a read of the whole record, which looks for it.
    known: Option<Tip>,
    /// Lines up to this `seq` had a line after them, so the gateway cannot take them back.
    settled: u64,
    taken_back: Option<u64>,
    /// The clock at the end of the last read of everything.
    read_at: Option<u64>,
    /// The break that the stage `Locate` found and did not report yet.
    found: Option<Error>,
    before: Before,
}

impl Source {
    /// A source for the record in `dir`. It reads nothing before the first [`Source::advance`].
    pub fn open(dir: impl Into<PathBuf>) -> Source {
        Source {
            dir: dir.into(),
            workers: thread::available_parallelism().map_or(2, |n| n.get().clamp(2, 8)),
            stage: Stage::Start,
            follower: None,
            trouble: None,
            shown: None,
            older: Fold::default(),
            kept: Vec::new(),
            known: None,
            settled: 0,
            taken_back: None,
            read_at: None,
            found: None,
            before: Before::NotRead,
        }
    }

    /// The same with a fixed number of files side by side, so that each machine gives the same steps.
    #[cfg(test)]
    pub(crate) fn with_workers(dir: impl Into<PathBuf>, workers: usize) -> Source {
        Source {
            workers,
            ..Source::open(dir)
        }
    }

    /// The states, or the trouble that hides them all.
    pub fn view(&self) -> Result<View<'_>, &Trouble> {
        if let Some(trouble) = &self.trouble {
            return Err(trouble);
        }
        let (Some(fold), Some(follower)) = (&self.shown, &self.follower) else {
            return Err(&Trouble::Reading);
        };
        let (checked, total) = follower.bytes();
        Ok(View {
            fold,
            whole: fold.whole(),
            checked,
            total,
            taken_back: self.taken_back,
        })
    }

    /// The bytes of the lines that are checked, and the bytes of the record at the last look. It says
    /// how far a read is while there is no view.
    pub fn progress(&self) -> (u64, u64) {
        self.follower.as_ref().map_or((0, 0), Follower::bytes)
    }

    /// Does the next piece of work. `now` is the clock in Unix seconds. It picks where the first
    /// view opens and gives the time of [`Source::read_at`], and never decides what is checked. Returns
    /// whether there is more to do at once. When not, the caller waits for [`POLL`].
    ///
    /// After an I/O error, the view gives [`Trouble::Unreadable`] and all work is kept, so the next
    /// call does the same step again. During the first load it looks for changes before that, so a
    /// record that was replaced during the error is read from its start. When a file that the source
    /// knows is gone, no new try can read it, so the source begins again.
    ///
    /// After a break, the calls read the lines before it. Then only [`Source::check_again`] ends the
    /// trouble: an I/O error, a repair or another record in the folder does not.
    pub fn advance(&mut self, now: u64) -> bool {
        match self.stage {
            Stage::Halt => return false,
            Stage::Locate { next } => {
                return self.locate(next).unwrap_or_else(|_| {
                    // The error changed nothing, so the next call can do the step again. Without one of
                    // its files, another record is in the folder, and no new try can read this one.
                    if self.file_is_gone() {
                        self.not_located();
                    }
                    false
                });
            }
            _ => {}
        }
        match self.work(now) {
            Ok(more) => {
                self.trouble = None;
                more
            }
            Err(trouble) => {
                match trouble {
                    // The step changed nothing, so the next call can do it again.
                    Trouble::Unreadable(_) if !self.file_is_gone() => {}
                    Trouble::Unreadable(_) | Trouble::Reading => self.start_again(),
                    Trouble::Broken { .. } => {
                        self.start_again();
                        self.stage = Stage::Locate { next: 0 };
                        self.before = Before::Reading;
                    }
                    Trouble::Lost { .. } => {
                        self.start_again();
                        self.stage = Stage::Halt;
                    }
                }
                self.trouble = Some(trouble);
                // The read up to the break begins at once.
                matches!(self.stage, Stage::Locate { .. })
            }
        }
    }

    /// Whether a file that the source knows is missing. A folder that cannot be listed, such as one
    /// that was moved away for a moment, does not count.
    fn file_is_gone(&self) -> bool {
        self.follower
            .as_ref()
            .is_some_and(|follower| matches!(follower.has_every_file(), Ok(false)))
    }

    /// Hides every state and reads the whole record again, starting with the next
    /// [`Source::advance`]. The last known line must still be there, also after a trouble. It is the
    /// way out of [`Trouble::Broken`] and [`Trouble::Lost`].
    ///
    /// While a read of everything goes on, it changes nothing. So calls that come again and again
    /// cannot keep that read from its end.
    ///
    /// It keeps the note [`View::taken_back`], because nothing else shows that loss. The loss of the
    /// line before the one that was taken back stays an alarm.
    pub fn check_again(&mut self) {
        match self.stage {
            Stage::Start | Stage::Newest { .. } | Stage::Older { .. } | Stage::All { .. } => {}
            Stage::Follow | Stage::Locate { .. } | Stage::Halt => {
                self.trouble = None;
                self.start_again();
            }
        }
    }

    /// The clock at the end of the last read of everything, or `None` before the first one.
    pub fn read_at(&self) -> Option<u64> {
        self.read_at
    }

    /// What is known of the lines before a break. It says nothing without [`Trouble::Broken`].
    pub fn before(&self) -> Before {
        self.before
    }

    /// The lines that [`Source::record_lines`] can give. It is empty while the record is being read
    /// for the first view, and after a trouble that leaves no line.
    pub fn extent(&self) -> Extent {
        let start = match (&self.trouble, self.stage) {
            (Some(Trouble::Broken { .. }), Stage::Halt) | (None, Stage::Follow) => Some(0),
            (None, Stage::Older { end, .. }) => Some(end),
            _ => None,
        };
        let known = self.follower.as_ref().zip(start);
        Extent {
            first: known.and_then(|(follower, start)| follower.first_seq(start)),
            last: known.and_then(|(follower, _)| follower.tip()),
        }
    }

    /// Reads lines again for a person who looks at the record itself. It does what
    /// [`Source::lines`] does, and after a break it also gives the lines before it.
    ///
    /// After a break, a line that cannot be read or is another one gives [`Trouble::Unreadable`] and
    /// changes nothing: the break stays, with its place.
    pub fn record_lines(&mut self, from: u64, to: u64) -> Result<Vec<Value>, Trouble> {
        match (&self.trouble, self.before, &self.follower) {
            (Some(Trouble::Broken { .. }), Before::Read, Some(follower)) => follower
                .part(from, to)
                .map_err(|error| Trouble::Unreadable(error.to_string())),
            _ => self.lines(from, to),
        }
    }

    /// Reads the lines with a `seq` from `from` to `to` again, both included, and checks that they
    /// are the lines that the states come from. Lines that are not checked yet are not in the
    /// answer.
    ///
    /// While there is a trouble, it gives the trouble and no line. When a line is another one, it
    /// gives no line either, hides every state, and the source reads the whole record again.
    ///
    /// An I/O error gives [`Trouble::Unreadable`] and changes nothing: the view stays open, because
    /// its states come from lines that were checked, and the caller can ask again.
    /// [`Source::advance`] reports only what it meets itself. While the source follows, it does not
    /// read older files, so this call can give the error each time while the view stays open.
    pub fn lines(&mut self, from: u64, to: u64) -> Result<Vec<Value>, Trouble> {
        self.view().map_err(Trouble::clone)?;
        let Some(follower) = &self.follower else {
            return Err(Trouble::Reading);
        };
        follower
            .part(from, to)
            .map_err(|error| match Trouble::from(error) {
                Trouble::Unreadable(reason) => Trouble::Unreadable(reason),
                // The read of the whole record says what is wrong.
                _ => {
                    self.start_again();
                    Trouble::Reading
                }
            })
    }

    /// Shows nothing and begins from the first file. The last known line stays known.
    fn start_again(&mut self) {
        self.stage = Stage::Start;
        self.follower = None;
        self.shown = None;
        self.older = Fold::default();
        self.kept.clear();
        self.found = None;
        self.before = Before::NotRead;
    }

    /// Reads the next files of a broken record up to its first break. The first load reads the newest
    /// files first, so the break that it met can have an earlier one before it. An error changes
    /// nothing.
    fn locate(&mut self, next: usize) -> Result<bool, Error> {
        let Some(follower) = &mut self.follower else {
            let (follower, gap) = Follower::open_to_break(&self.dir)?;
            self.follower = Some(follower);
            self.found = gap;
            return Ok(true);
        };
        if next < follower.files() {
            let stop = (next + self.workers).min(follower.files());
            let error = follower.check_to_break(next..stop)?;
            let next = match error {
                Some(error) => {
                    self.found = Some(error);
                    // The follower dropped the files after the break.
                    follower.files()
                }
                None => stop,
            };
            self.stage = Stage::Locate { next };
            return Ok(true);
        }
        // A file that changed since its read can belong to another record.
        let same = follower.unchanged()?;
        let some_fit = follower.tip().is_some();
        self.stage = Stage::Halt;
        match self.found.take() {
            Some(error) if same => {
                self.trouble = Some(error.into());
                self.before = if some_fit {
                    Before::Read
                } else {
                    Before::NoneFits
                };
            }
            _ => self.not_located(),
        }
        Ok(false)
    }

    /// Ends the search for the first break without one. The first trouble stays.
    fn not_located(&mut self) {
        self.stage = Stage::Halt;
        self.follower = None;
        self.found = None;
        self.before = Before::NotRead;
    }

    fn work(&mut self, now: u64) -> Result<bool, Trouble> {
        let mut follower = match self.follower.take() {
            Some(follower) => follower,
            None => {
                let follower = Follower::open(&self.dir)?;
                // After a first read, the last known line must be found, so nothing is shown before
                // the whole record is read.
                self.stage = match self.known {
                    None => Stage::Newest {
                        end: follower.files(),
                    },
                    Some(_) => Stage::All { next: 0 },
                };
                follower
            }
        };
        let more = self.go_on(&mut follower, now);
        // `None` after the call means that the source begins again.
        if self.stage != Stage::Start {
            self.follower = Some(follower);
        }
        more
    }

    /// Does the step of the stage. A step changes nothing before its reads worked, so it can be done
    /// again after an I/O error.
    fn go_on(&mut self, follower: &mut Follower, now: u64) -> Result<bool, Trouble> {
        // Another record can be in the folder since the error. Its lines must not be compared with
        // the old ones, because a healthy line would then look broken. `All` finds that itself.
        let after_error = matches!(self.trouble, Some(Trouble::Unreadable(_)));
        let reads = matches!(
            self.stage,
            Stage::Newest { .. } | Stage::Older { look: false, .. }
        );
        if after_error && reads && self.look(follower)? {
            return Ok(true);
        }
        match self.stage {
            Stage::Start | Stage::Locate { .. } | Stage::Halt => {}
            Stage::Newest { end } => {
                let start = end.saturating_sub(self.workers);
                self.kept.push(follower.check(start..end, Step::of)?);
                self.known = follower.tip();
                let old = |time: &str| {
                    parse_utc(time).is_ok_and(|time| time.saturating_add(FIRST_SECONDS) < now)
                };
                if start > 0 && !follower.begins(start).is_some_and(old) {
                    self.stage = Stage::Newest { end: start };
                    return Ok(true);
                }
                self.kept.reverse();
                let mut fold = if start == 0 {
                    Fold::default()
                } else {
                    Fold::of_newest()
                };
                add(&mut fold, &self.kept);
                self.shown = Some(fold);
                if start == 0 {
                    self.kept.clear();
                    self.stage = Stage::Follow;
                    self.read_at = Some(now);
                } else {
                    self.stage = Stage::Older {
                        next: 0,
                        end: start,
                        look: false,
                    };
                }
            }
            Stage::Older {
                next,
                end,
                look: true,
            } => {
                let again = self.look(follower)?;
                if !again {
                    self.stage = Stage::Older {
                        next,
                        end,
                        look: false,
                    };
                }
            }
            Stage::Older {
                next,
                end,
                look: false,
            } => {
                let stop = (next + self.workers).min(end);
                add(&mut self.older, &[follower.check(next..stop, Step::of)?]);
                if stop < end {
                    self.stage = Stage::Older {
                        next: stop,
                        end,
                        look: true,
                    };
                    return Ok(true);
                }
                add(&mut self.older, &self.kept);
                self.kept.clear();
                self.shown = Some(mem::take(&mut self.older));
                self.stage = Stage::Follow;
                self.read_at = Some(now);
            }
            Stage::All { next } if next < follower.files() => {
                let stop = (next + self.workers).min(follower.files());
                let steps = match follower.check(next..stop, Step::of) {
                    // A file that was read before is another one now, so its end is an old one. That
                    // is no broken line: the gateway can have taken back its newest line.
                    Err(Error::Malformed { .. } | Error::BrokenChain { .. })
                        if !follower.unchanged()? =>
                    {
                        self.start_again();
                        return Ok(true);
                    }
                    steps => steps?,
                };
                add(&mut self.older, &[steps]);
                self.stage = Stage::All { next: stop };
            }
            // A step of its own, so an error here does not add the steps of the last files twice.
            Stage::All { .. } => {
                self.find_known(follower)?;
                self.shown = Some(mem::take(&mut self.older));
                self.stage = Stage::Follow;
                self.read_at = Some(now);
            }
            Stage::Follow => return self.look(follower),
        }
        Ok(true)
    }

    /// Looks for new lines once and adds them to the shown fold, and during the first load also to
    /// the kept steps. Returns whether the source has to begin again.
    fn look(&mut self, follower: &mut Follower) -> Result<bool, Trouble> {
        match follower.poll(Step::of)? {
            News::Lines(steps) => {
                let steps = [steps];
                if let Some(fold) = &mut self.shown {
                    add(fold, &steps);
                }
                match self.stage {
                    // The newest part comes first.
                    Stage::Newest { .. } => self.kept.splice(..0, steps).for_each(drop),
                    Stage::Older { .. } => self.kept.extend(steps),
                    _ => {}
                }
                self.known = follower.tip();
                Ok(false)
            }
            News::Again => {
                self.start_again();
                Ok(true)
            }
        }
    }

    /// Looks for the last known line in a record that was read as a whole.
    ///
    /// The gateway takes back its newest line when the disk refuses it, and can then write another
    /// one in its place. Only a line that has no line after it can go that way. So the line before
    /// it must be the one that it followed, and is settled from then on.
    fn find_known(&mut self, follower: &Follower) -> Result<(), Trouble> {
        let fingerprint_at = |seq| {
            follower.fingerprint_at(seq).map_err(|e| match e {
                Error::Io(e) => Trouble::Unreadable(e.to_string()),
                // A line changed after it was read, such as a newest line that was taken back.
                _ => Trouble::Reading,
            })
        };
        if let Some(known) = &self.known
            && fingerprint_at(known.seq)?.as_ref() != Some(&known.fingerprint)
        {
            let before = known.seq.saturating_sub(1);
            if known.seq <= self.settled || fingerprint_at(before)?.as_ref() != Some(&known.prev) {
                return Err(Trouble::Lost {
                    seq: known.seq,
                    fingerprint: known.fingerprint.clone(),
                });
            }
            self.taken_back = Some(known.seq);
            self.settled = before;
        }
        self.known = follower.tip();
        Ok(())
    }
}

/// Adds the steps to a fold, in order.
fn add(fold: &mut Fold, parts: &[Vec<Step>]) {
    for step in parts.iter().flatten() {
        fold.step(step);
    }
}
