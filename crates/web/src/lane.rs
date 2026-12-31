//! The lane of a server or of one check: what the record says about each part of the time.
//!
//! The page draws these pieces and decides nothing. A piece is the word of the checks at its two
//! ends, or the note that nobody knows the time between them.

use std::collections::BTreeSet;

use std::sync::Arc;

use checks::LeftOut;
use serde_json::{Value, json};

use crate::fold::{CLOCK_DIFFERENCE, FRESH_SECONDS, Word};
use crate::plans::{Plan, PlanLine};

/// A line of the record that a fact names, with its time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Place {
    pub(crate) seq: u64,
    /// The time, or `None` when it does not say when the line was written.
    pub(crate) time: Option<u64>,
    /// Whether it is the end line of a complete run, and not a line about the server alone.
    pub(crate) run_end: bool,
}

/// One check of what the lane is about.
#[derive(Debug, Clone)]
pub(crate) struct Point {
    pub(crate) seq: u64,
    pub(crate) time: Option<u64>,
    pub(crate) word: Word,
    pub(crate) clean_but_old: bool,
    /// The time of the complete run that the word rests on.
    pub(crate) run_time: Option<u64>,
    /// The check that is the only reason for a word other than clean.
    pub(crate) only: Option<String>,
    /// Whether `seq` is the end line of a complete run, and not a line about the server alone.
    pub(crate) run_end: bool,
    /// For a clean word: what the scans left out. The lane does not show it, and the history does.
    pub(crate) left_out: Arc<LeftOut>,
}

/// A line of a fix that changes a lane.
#[derive(Debug, Clone)]
pub(crate) struct Event {
    pub(crate) seq: u64,
    pub(crate) time: Option<u64>,
    pub(crate) plan: String,
    pub(crate) check: String,
    pub(crate) what: What,
}

impl Event {
    pub(crate) fn place(&self) -> Place {
        Place {
            seq: self.seq,
            time: self.time,
            run_end: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum What {
    /// The fix is applied and its health checks passed.
    Kept,
    /// The reverse of the fix began, or nobody knows how it ended.
    Leaves,
    /// The fix is reversed. For a fix that was never kept, `began` is the time of its start.
    Reversed { began: Option<u64> },
}

/// The events of a plan, in the order of the record. Only the `outcome` line of `apply` with
/// `applied` says that a fix was kept, and only the one of `reverse` with `reversed` that it was
/// undone.
pub(crate) fn events(plan: &Plan) -> impl Iterator<Item = Event> + '_ {
    let seconds = |line: &PlanLine| protocol::plan_block::parse_utc(&line.at.time).ok();
    let began = plan
        .lines
        .iter()
        .find(|line| line.kind == "intent" && line.action == "apply")
        .and_then(seconds);
    plan.lines.iter().filter_map(move |line| {
        let what = match (&*line.kind, &*line.action, line.state.as_deref()) {
            ("outcome", "apply", Some("applied")) => What::Kept,
            ("outcome", "reverse", Some("reversed")) => What::Reversed { began },
            ("intent" | "outcome", "reverse", _) => What::Leaves,
            _ => return None,
        };
        Some(Event {
            seq: line.at.seq,
            time: seconds(line),
            plan: plan.id.clone(),
            check: plan.check.clone(),
            what,
        })
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// The checks at both ends said the same.
    Known,
    /// Nobody looked since the last check.
    Since,
    /// A fix was kept, and nobody looked since then.
    Kept,
    /// Not known.
    Gap,
}

/// A part of the time. An end of `None` is now, and so is a start of `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Piece {
    kind: Kind,
    word: Option<Word>,
    from: Option<u64>,
    to: Option<u64>,
    checks: Vec<u64>,
}

/// What a fix did last, when nobody checked since then.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LastFix {
    Kept,
    Undone,
}

/// A kept fix left after the last check, and that check was clean. So the check says nothing about
/// the server now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Left {
    /// Whether a line says that the fix is undone. Without one, only its reverse began.
    pub(crate) undone: bool,
    /// The last line of the reverse.
    pub(crate) line: Place,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Lane {
    pub(crate) pieces: Vec<Piece>,
    /// The kind of each mark and its time. `kept` is where the line leaves the low level, and `back`
    /// where such a line comes back. `part` is a fix that was kept while something else is still
    /// wrong. `undone` is the start of a fix that was never kept.
    marks: Vec<(&'static str, u64)>,
    /// When the word of the last check began.
    pub(crate) since: Option<Place>,
    /// The last fix since the last check, and its line.
    pub(crate) fix: Option<(LastFix, Place)>,
    /// It stands where the lane has a gap after a clean check because of a fix.
    pub(crate) left: Option<Left>,
}

/// The name of a word in the answer.
pub(crate) fn name(word: Word) -> &'static str {
    match word {
        Word::Problem => "problem",
        Word::CheckFailed => "check_failed",
        Word::NotChecked => "not_checked",
        Word::Clean => "clean",
    }
}

/// Whether the time between two checks in a row counts as known: both have the same word, and for
/// `Clean` the later one came before the earlier one was old. A re-test does not make a run younger,
/// so the age comes from the complete run. Otherwise a server that nobody checked for a week would
/// look clean for that week.
pub(crate) fn joins(word: Word, run_time: Option<u64>, next: Word, time: u64) -> bool {
    word == next && (word != Word::Clean || run_time.is_some_and(|run| time <= run + FRESH_SECONDS))
}

/// The checks of the same word that are joined, up to now.
struct Stretch {
    word: Word,
    from: u64,
    /// The first check.
    first: Place,
    last: u64,
    run_time: Option<u64>,
    only: Option<String>,
    checks: Vec<u64>,
}

/// What the time after the last check of the stretch looks like.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum After {
    Nothing,
    /// A fix was kept at this time.
    High(u64),
    /// The kept fix left at this time, and nobody knows how that ended.
    Unknown(u64),
    /// The kept fix was undone at this time.
    Back(u64),
}

struct Builder {
    lane: Lane,
    stretch: Option<Stretch>,
    after: After,
    /// The plan whose fix the high line shows.
    high: Option<String>,
    /// Kept fixes beside something else that is wrong.
    part: BTreeSet<String>,
    /// Every plan whose fix was kept.
    kept: BTreeSet<String>,
    /// The kept fix of a check left that the last look found good. So no other fix makes the lane
    /// high until the next look.
    lost: bool,
    /// A check that gives no known word came after the stretch.
    loose: Option<Loose>,
    /// The latest time so far. No later line can stand before it, whatever its clock said.
    floor: u64,
}

struct Loose {
    /// The place of the first one.
    from: Option<u64>,
    /// The word of the last one, when that check has no place on the axis.
    now: Option<Word>,
}

impl Builder {
    fn piece(&mut self, kind: Kind, word: Option<Word>, from: u64, to: Option<u64>) {
        if to != Some(from) {
            self.lane.pieces.push(Piece {
                kind,
                word,
                from: Some(from),
                to,
                checks: Vec::new(),
            });
        }
    }

    /// Ends the stretch at `to`, which is its last check or a fix that was kept.
    fn end_stretch(&mut self, to: u64) {
        if let Some(stretch) = &mut self.stretch {
            self.lane.pieces.push(Piece {
                kind: Kind::Known,
                word: Some(stretch.word),
                from: Some(stretch.from),
                to: Some(to),
                checks: std::mem::take(&mut stretch.checks),
            });
        }
    }

    /// Ends what stands after the stretch at `to`, or lets it go on until now. It does nothing for
    /// `After::Nothing`.
    fn end_after(&mut self, to: Option<u64>) {
        let word = self.stretch.as_ref().map(|s| s.word);
        match self.after {
            After::Nothing => {}
            After::High(from) => self.piece(Kind::Kept, None, from, to),
            After::Unknown(from) => self.piece(Kind::Gap, None, from, to),
            After::Back(from) => self.piece(Kind::Since, word, from, to),
        }
    }

    /// Draws the time from the last check of the stretch to `to`, when no fix is between them.
    fn tail(&mut self, to: Option<u64>, now: u64) {
        let Some(stretch) = &self.stretch else {
            return;
        };
        let (word, last) = (stretch.word, stretch.last);
        let old = stretch.run_time.map_or(last, |run| run + FRESH_SECONDS);
        self.end_stretch(last);
        // After a check without a place, nobody knows since when a clean server is not clean.
        let sure = match &self.loose {
            None => true,
            Some(loose) => word == Word::Clean && loose.from.is_some() && loose.now.is_none(),
        };
        if !sure {
            self.piece(Kind::Gap, None, last, to);
        } else if word == Word::Clean && to.unwrap_or(now) > old {
            self.piece(Kind::Since, Some(word), last, Some(old));
            self.piece(Kind::Gap, None, old, to);
        } else {
            self.piece(Kind::Since, Some(word), last, to);
        }
    }

    /// Changes what stands after the stretch at `time`. A fix is only applied after its problem was
    /// found again, so the bar is whole up to a fix that was kept.
    fn turn(&mut self, after: After, time: u64) {
        if self.after != After::Nothing {
            self.end_after(Some(time));
        } else if matches!(after, After::High(_)) {
            self.end_stretch(time);
        } else {
            self.tail(Some(time), time);
        }
        self.after = after;
    }

    fn event(&mut self, event: &Event, now: u64) {
        // A plan names no machine. A line from before the first check of this machine is about another
        // one, or about a time that nobody knows, so it changes nothing in the lane. But when a fix that
        // was kept then is undone later, nobody knows whether the server is still as it was checked.
        let Some(stretch) = &self.stretch else {
            if event.what == What::Kept {
                self.kept.insert(event.plan.clone());
            }
            return;
        };
        let time = place(event.time, now, self.floor).unwrap_or(self.floor);
        self.floor = time;
        let clean = stretch.word == Word::Clean;
        let alone = stretch.only.as_ref() == Some(&event.check);
        let own = self.high.as_ref() == Some(&event.plan);
        let was_kept = !self.kept.insert(event.plan.clone());
        let high = matches!(self.after, After::High(_));
        // The high line says that nothing is wrong any more. Without one of the kept fixes, nobody
        // knows that.
        self.lost |= was_kept && !alone && event.what != What::Kept;
        match event.what {
            What::Kept => {
                if clean || self.loose.is_some() {
                    return;
                }
                self.lane.fix = Some((LastFix::Kept, event.place()));
                if alone && !high && !self.lost {
                    self.turn(After::High(time), time);
                    self.high = Some(event.plan.clone());
                    self.lane.marks.push(("kept", time));
                } else {
                    self.part.insert(event.plan.clone());
                    self.lane.marks.push(("part", time));
                }
            }
            What::Leaves => {
                if !was_kept {
                    self.kept.remove(&event.plan);
                } else if high
                    || (own && !matches!(self.after, After::Unknown(_)))
                    || (clean && self.after == After::Nothing)
                {
                    self.turn(After::Unknown(time), time);
                }
                // Without a kept fix, the text about another one says too little.
                if self.part.remove(&event.plan) || own || (was_kept && high) {
                    self.lane.fix = None;
                }
            }
            What::Reversed { began } => {
                if own {
                    self.turn(After::Back(time), time);
                    self.lane.marks.push(("back", time));
                } else if was_kept && clean {
                    // A check found the server clean while the fix was there. Without the fix, that
                    // check says nothing.
                    if self.after == After::Nothing {
                        self.turn(After::Unknown(time), time);
                    }
                    self.lane.marks.push(("back", time));
                } else {
                    if was_kept && high {
                        self.turn(After::Unknown(time), time);
                    }
                    let began = place(began, now, 0).filter(|_| !was_kept);
                    self.lane.marks.push(("undone", began.unwrap_or(time)));
                }
                self.lane.fix = Some((LastFix::Undone, event.place()));
            }
        }
        if was_kept && clean && event.what != What::Kept {
            let undone = matches!(event.what, What::Reversed { .. });
            // A later line of a reverse does not take back that a fix is undone.
            if undone || self.lane.left.is_none_or(|left| !left.undone) {
                self.lane.left = Some(Left {
                    undone,
                    line: event.place(),
                });
            }
        }
    }

    fn point(&mut self, point: &Point, now: u64) {
        self.lane.fix = None;
        self.lane.left = None;
        self.part.clear();
        self.lost = false;
        let time = place(point.time, now, self.floor);
        let Some(time) = time.filter(|_| !point.clean_but_old) else {
            // Nobody knows more from here on than that the last word is no longer sure.
            if let Some(time) = time {
                self.floor = time;
            }
            if self.after != After::Nothing {
                self.turn(After::Unknown(self.floor), self.floor);
            }
            let from = self.loose.as_ref().map_or(time, |loose| loose.from);
            let lost = time.is_none() && !point.clean_but_old && point.word != Word::Clean;
            self.loose = Some(Loose {
                from,
                now: lost.then_some(point.word),
            });
            return;
        };
        self.floor = time;
        if let Some(stretch) = &mut self.stretch {
            if self.after == After::Nothing
                && self.loose.is_none()
                && joins(stretch.word, stretch.run_time, point.word, time)
            {
                stretch.last = time;
                stretch.run_time = point.run_time;
                stretch.only = point.only.clone();
                stretch.checks.push(time);
                return;
            }
            let last = stretch.last;
            if self.after == After::Nothing {
                self.end_stretch(last);
                self.piece(Kind::Gap, None, last, Some(time));
            } else {
                self.end_after(Some(time));
            }
        } else if let Some(from) = self.loose.as_ref().and_then(|loose| loose.from) {
            self.piece(Kind::Gap, None, from, Some(time));
        }
        self.stretch = Some(Stretch {
            word: point.word,
            from: time,
            first: Place {
                seq: point.seq,
                time: Some(time),
                run_end: point.run_end,
            },
            last: time,
            run_time: point.run_time,
            only: point.only.clone(),
            checks: vec![time],
        });
        self.after = After::Nothing;
        self.high = None;
        self.loose = None;
    }

    /// Draws the time from the last check to now.
    fn end(mut self, now: u64) -> Lane {
        let lost = self.loose.as_ref().and_then(|loose| loose.now);
        if let Some(stretch) = &self.stretch {
            self.lane.since = self.loose.is_none().then_some(stretch.first);
            if self.after == After::Nothing {
                self.tail(None, now);
            } else {
                self.end_after(None);
            }
        } else if let Some(loose) = &self.loose {
            self.piece(Kind::Gap, None, loose.from.unwrap_or_default(), None);
        }
        if lost.is_some() {
            self.lane.pieces.push(Piece {
                kind: Kind::Since,
                word: lost,
                from: None,
                to: None,
                checks: Vec::new(),
            });
        }
        self.lane
    }
}

/// The place of a time on the axis, or `None` when it cannot be read or is after now.
fn place(time: Option<u64>, now: u64, floor: u64) -> Option<u64> {
    time.filter(|time| *time <= now.saturating_add(CLOCK_DIFFERENCE))
        .map(|time| time.min(now).max(floor))
}

/// The lane of these checks and events, which are each in the order of the record.
pub(crate) fn lane(points: &[Point], events: &[Event], now: u64) -> Lane {
    let mut builder = Builder {
        lane: Lane::default(),
        stretch: None,
        after: After::Nothing,
        high: None,
        part: BTreeSet::new(),
        kept: BTreeSet::new(),
        lost: false,
        loose: None,
        floor: 0,
    };
    let mut events = events.iter().peekable();
    for point in points {
        while let Some(event) = events.next_if(|event| event.seq < point.seq) {
            builder.event(event, now);
        }
        builder.point(point, now);
    }
    for event in events {
        builder.event(event, now);
    }
    builder.end(now)
}

impl Lane {
    /// The lane in the answer, from `start` on. Many checks of one stretch are thinned to one in an
    /// hour, or in 5 minutes of the last day. The first and the last one stay.
    pub(crate) fn answer(&self, start: u64, now: u64) -> (Value, Value) {
        let pieces = self
            .pieces
            .iter()
            .filter(|piece| piece.to.is_none_or(|to| to >= start))
            .map(|piece| {
                let mut value = json!({
                    "kind": match piece.kind {
                        Kind::Known => "known",
                        Kind::Since => "since",
                        Kind::Kept => "kept",
                        Kind::Gap => "gap",
                    },
                    "from": piece.from,
                    "to": piece.to,
                });
                if let Some(word) = piece.word {
                    value["word"] = json!(name(word));
                }
                if piece.kind == Kind::Known {
                    value["checks"] = json!(thinned(&piece.checks, start, now));
                }
                value
            })
            .collect();
        let marks = self
            .marks
            .iter()
            .filter(|(_, at)| *at >= start)
            .map(|(kind, at)| json!({"kind": kind, "at": at}))
            .collect();
        (pieces, marks)
    }
}

fn thinned(checks: &[u64], start: u64, now: u64) -> Vec<u64> {
    let day = now.saturating_sub(24 * 60 * 60);
    let mut out = Vec::new();
    let mut last_part = None;
    for (index, time) in checks.iter().enumerate() {
        if *time < start {
            continue;
        }
        let part = match *time >= day {
            true => (true, time / (5 * 60)),
            false => (false, time / (60 * 60)),
        };
        if last_part != Some(part) || index + 1 == checks.len() {
            out.push(*time);
        }
        last_part = Some(part);
    }
    out
}
