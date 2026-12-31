//! The list of servers that the page shows: one pure function from the states of the record to the
//! data of each row.
//!
//! The page computes no state. What it shows about a server is here, and a trouble of the record
//! leaves nothing here but the names.

use std::collections::BTreeMap;
use std::sync::Arc;

use checks::{CheckLine, LeftOut, Library, State};
use gateway::report::rank;
use gateway::scope::{Scope, Target};
use protocol::plan_block::parse_utc;
use serde_json::{Value, json};

use crate::fixes;
use crate::fold::{
    Answer, At, CLOCK_DIFFERENCE, Contact, Fold, Lanes, Moment, Server, Try, Word, age,
    silent_since,
};
use crate::gateway::Counts;
use crate::lane::{self, Event, Lane, LastFix, Left, Place, Point, lane};
use crate::source::{Trouble, View};
use crate::text::safe;

/// The longest range of the page.
pub(crate) const RANGE: u64 = 30 * 24 * 60 * 60;
/// The most items of one problem that the page gets. It says how many more there are.
const MOST_ITEMS: usize = 20;

/// How far a run is that goes now, by the gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Progress {
    /// The id of the run.
    pub(crate) id: String,
    /// The servers that had their turn, with the one that has it now.
    pub(crate) begun: usize,
    pub(crate) total: usize,
    /// The servers that are checked now.
    pub(crate) checking: Vec<String>,
}

/// The gateway does not answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Silence {
    /// The last time it answered, in Unix seconds, or `None` when it never did since the start of
    /// the program.
    pub(crate) since: Option<u64>,
}

/// What the program knows from the gateway itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Live {
    pub(crate) silence: Option<Silence>,
    pub(crate) run: Option<Progress>,
    /// What it says about the plans that the program asked about.
    pub(crate) plans: Counts,
    /// It moves with each change of `plans`.
    pub(crate) changes: u64,
}

/// Why no state can be shown.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Hidden<'a> {
    /// The record. While it is being read, `read` has the bytes that are checked and all bytes.
    Record {
        trouble: &'a Trouble,
        read: (u64, u64),
    },
    /// The scope file does not load.
    Scope(&'a str),
}

/// The data of the list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct List {
    /// The servers of the scope file, in its order.
    pub(crate) names: Vec<String>,
    /// What is the same for all servers.
    pub(crate) shared: Value,
    /// The row of each server. It is empty while no state can be shown.
    pub(crate) servers: BTreeMap<String, Value>,
}

/// The list without any state, with the reason.
pub(crate) fn hidden(scope: Option<&Scope>, why: Hidden) -> List {
    List {
        names: scope.map(names).unwrap_or_default(),
        shared: json!({"trouble": trouble(why)}),
        servers: BTreeMap::new(),
    }
}

/// The reason in the answer.
pub(crate) fn trouble(why: Hidden) -> Value {
    match why {
        Hidden::Scope(reason) => json!({"kind": "scope", "reason": safe(reason)}),
        Hidden::Record { trouble, read } => match trouble {
            Trouble::Reading => json!({"kind": "reading", "percent": percent(read)}),
            Trouble::Broken { line, reason, file } => json!({
                "kind": "broken",
                "file": file.file_name().map(|name| safe(&name.to_string_lossy())),
                "line": line,
                "reason": safe(reason),
            }),
            Trouble::Lost { seq, .. } => json!({"kind": "lost", "line": seq}),
            Trouble::Unreadable(reason) => json!({"kind": "unreadable", "reason": safe(reason)}),
        },
    }
}

/// The list at `now` in Unix seconds.
pub(crate) fn shown(view: &View, scope: &Scope, library: &Library, live: &Live, now: u64) -> List {
    let run = live
        .run
        .as_ref()
        .map(|run| json!({"begun": run.begun, "total": run.total, "checking": run.checking}));
    let silence = live.silence.map(|silence| json!({"since": silence.since}));
    List {
        names: names(scope),
        shared: json!({
            "whole": view.whole,
            "percent": percent((view.checked, view.total)),
            "taken_back": view.taken_back,
            "run": run,
            "silence": silence,
            "fixes": fixes::rows(view, scope, library, live, now),
        }),
        servers: scope
            .targets
            .iter()
            .map(|target| {
                let own = Own::of(view.fold, target, library, now);
                (target.name.clone(), row(&own))
            })
            .collect(),
    }
}

fn names(scope: &Scope) -> Vec<String> {
    scope.targets.iter().map(|t| t.name.clone()).collect()
}

/// The whole percent of the record that is checked. It says 100 only when nothing is left.
pub(crate) fn percent((checked, total): (u64, u64)) -> u64 {
    match total {
        0 => 0,
        _ => u64::try_from(u128::from(checked) * 100 / u128::from(total)).unwrap_or(100),
    }
}

/// The time, or `None` when it is after now, as the time of a wrong clock is.
pub(crate) fn known_time(time: Option<u64>, now: u64) -> Option<u64> {
    time.filter(|time| *time <= now.saturating_add(CLOCK_DIFFERENCE))
}

fn seconds(time: &str) -> Option<u64> {
    parse_utc(time).ok()
}

/// What the record says about one server now. The list and the detail read it, so both follow one
/// rule.
pub(crate) struct Own<'a> {
    pub(crate) target: &'a Target,
    pub(crate) library: &'a Library,
    pub(crate) now: u64,
    /// The state, or `None` while older lines are still being read.
    pub(crate) server: Option<Server>,
    pub(crate) moments: &'a [Moment],
    pub(crate) lanes: Option<&'a Lanes>,
    contacts: &'a [Contact],
    /// The lines of the fixes, in the order of the record.
    pub(crate) events: Vec<Event>,
    /// The lines that do not count as accepted.
    pub(crate) wrong: Vec<CheckLine>,
}

impl<'a> Own<'a> {
    pub(crate) fn of(
        fold: &'a Fold,
        target: &'a Target,
        library: &'a Library,
        now: u64,
    ) -> Own<'a> {
        let (name, profile, identity) = (&target.name, &target.profile, target.identity());
        let server = match fold.server(name, profile, &identity, now) {
            Answer::NotReadYet => None,
            Answer::Known(server) => Some(server),
        };
        let plans = fold.plans().iter().filter(|plan| plan.server == *name);
        let mut events: Vec<Event> = plans.flat_map(lane::events).collect();
        events.sort_by_key(|event| event.seq);
        let wrong = server.as_ref();
        let wrong = wrong.map(|server| fold.unaccepted(name, profile, &identity, server));
        Own {
            target,
            library,
            now,
            server,
            moments: fold.moments(name, profile, &identity),
            lanes: fold.lanes(name, profile, &identity),
            contacts: fold.contacts(name),
            events,
            wrong: wrong.unwrap_or_default(),
        }
    }

    /// The looks at the whole server.
    pub(crate) fn points(&self) -> Vec<Point> {
        self.moments.iter().map(point).collect()
    }

    pub(crate) fn lane(&self) -> Lane {
        lane(&self.points(), &self.events, self.now)
    }

    /// The looks at one check, in the order of the record. A span of the fold names its first and its
    /// last line and those of re-tests, so the complete runs between them give the other times.
    pub(crate) fn points_of(&self, check: &str) -> Vec<Point> {
        let spans = self.lanes.and_then(|lanes| lanes.checks.get(check));
        let mut points = Vec::new();
        for span in spans.into_iter().flatten() {
            let word = word_of(span.state);
            let mut add = |seq, time, run_end| {
                points.push(Point {
                    seq,
                    time,
                    word,
                    clean_but_old: false,
                    run_time: time,
                    only: Some(check.to_string()),
                    run_end,
                    left_out: Arc::clone(&span.left_out),
                });
            };
            let at = |at: &At| (at.seq, seconds(&at.time));
            let (first, last) = (at(&span.first), at(&span.last));
            add(first.0, first.1, false);
            let mut retests = span.retests.iter().map(at).peekable();
            let from = self.moments.partition_point(|moment| moment.seq <= first.0);
            for moment in &self.moments[from..] {
                if moment.seq >= last.0 {
                    break;
                }
                // The run of the first line has its look already.
                if moment.complete && moment.run > first.0 {
                    while let Some((seq, time)) = retests.next_if(|(seq, _)| *seq < moment.seq) {
                        add(seq, time, false);
                    }
                    add(moment.seq, moment.time, true);
                }
            }
            for (seq, time) in retests.filter(|(seq, _)| *seq < last.0) {
                add(seq, time, false);
            }
            if last.0 != first.0 {
                add(last.0, last.1, false);
            }
        }
        points
    }

    pub(crate) fn events_of(&self, check: &str) -> Vec<Event> {
        let own = self.events.iter().filter(|event| event.check == check);
        own.cloned().collect()
    }

    pub(crate) fn lane_of(&self, check: &str) -> Lane {
        lane(&self.points_of(check), &self.events_of(check), self.now)
    }

    /// Since when the server has its word. For a failed one, it is the start of the reason: the first
    /// line of the unbroken row of tries that failed for the same reason. The list and the page of one
    /// server both take it from here.
    pub(crate) fn since(&self, lane: &Lane) -> Option<Place> {
        let failed = self.server.as_ref();
        let Some(server) = failed.filter(|server| server.word == Word::CheckFailed) else {
            return lane.since;
        };
        // A target line that is only not checked stands beside the checks that failed.
        let whole = server.lines.no_checks.as_ref();
        if whole.is_some_and(|whole| whole.state != "not_checked") {
            return self.known_place(&self.began(server)?.at);
        }
        let parts = self.parts();
        let starts = parts.iter().filter_map(|line| self.part_began(line));
        // Before the word began, something else was wrong too.
        let start = starts.min_by_key(|start| start.seq);
        start
            .into_iter()
            .chain(lane.since)
            .max_by_key(|start| start.seq)
    }

    /// Since when a problem is there, or a check fails for the same reason.
    pub(crate) fn part_since(&self, line: &CheckLine, lane: &Lane) -> Option<Place> {
        match line.state {
            State::CheckFailed => self.part_began(line),
            _ => lane.since,
        }
    }

    /// The first line of the newest span of a failed check. The fold splits the spans by reason.
    fn part_began(&self, line: &CheckLine) -> Option<Place> {
        self.known_place(&self.lanes?.checks.get(&line.check)?.last()?.first)
    }

    /// The first try of the row that ends with the line about the whole server.
    fn began(&self, server: &Server) -> Option<&Try> {
        self.lanes?
            .began(server.lines.no_checks_seq?, self.contacts)
    }

    /// Since when the server gives no answer. `None` when it did answer in a way after that, or when
    /// the word comes from something else.
    fn no_answer_since(&self) -> Option<u64> {
        let server = self.server.as_ref()?;
        let seq = server.lines.no_checks_seq?;
        if server.word != Word::CheckFailed || !silent_since(self.contacts, seq) {
            return None;
        }
        self.known_place(&self.began(server)?.at)?.time
    }

    /// The place of a line whose time says when it was written.
    fn known_place(&self, at: &At) -> Option<Place> {
        age(&at.time, self.now).0?;
        Some(place(at))
    }

    /// The fix that left after the last line of this check, when that line is clean.
    pub(crate) fn left(&self, check: &str) -> Option<Left> {
        // Only a fix can leave, and most checks have none.
        self.events.iter().find(|event| event.check == check)?;
        self.lane_of(check).left
    }

    /// The clean checks whose fix left since then, in the order of their ids.
    fn all_left(&self, server: &Server) -> Vec<Left> {
        let clean = server.lines.of_profile();
        clean
            .filter(|(_, line)| line.state == State::Clean)
            .filter_map(|(check, _)| self.left(check))
            .collect()
    }

    /// The fix that left while the word of the server is clean. The list and the page of one server both
    /// name this one. When several fixes left, it is one whose undo did not end, because nobody knows
    /// whether that fix is still there. A re-test of another check can give the lane of the server a new
    /// look, but the check of the fix has none.
    pub(crate) fn server_left(&self, lane: &Lane) -> Option<Left> {
        let server = self.server.as_ref()?;
        if server.word != Word::Clean && !server.clean_but_old {
            return None;
        }
        let all = self.all_left(server).into_iter().chain(lane.left);
        all.max_by_key(|left| (!left.undone, left.line.seq))
    }

    /// The problems and then the checks that failed, each in the order of `seawall report`.
    pub(crate) fn parts(&self) -> Vec<&CheckLine> {
        let mut parts: Vec<_> = self
            .wrong
            .iter()
            .filter(|line| matches!(line.state, State::Finding | State::CheckFailed))
            .collect();
        parts.sort_by_key(|line| {
            let exposure = self.library.check(&line.check).map_or("", |c| c.exposure());
            (line.state != State::Finding, rank(exposure), &line.check)
        });
        parts
    }

    /// The number of checks with each state. A clean check whose fix left counts as not checked.
    pub(crate) fn count(&self, server: &Server) -> Value {
        let wrong = |state| self.wrong.iter().filter(|line| line.state == state).count();
        let (problems, failed) = (wrong(State::Finding), wrong(State::CheckFailed));
        let clean = server.lines.of_profile();
        let clean = clean.filter(|(_, line)| line.state == State::Clean);
        let clean = clean.count();
        let left = self.all_left(server).len();
        json!({
            "problem": problems,
            "check_failed": failed,
            "not_checked": self.wrong.len() - problems - failed + left,
            "clean": clean - left,
            "all": server.lines.of_profile().count(),
        })
    }

    /// What the scans of the checks left out that [`Own::count`] counts as clean and `of` takes.
    pub(crate) fn left_out(&self, server: &Server, of: impl Fn(&str) -> bool) -> LeftOut {
        let lines = server.lines.of_profile();
        let clean = lines.filter(|(check, line)| {
            !line.left_out.is_empty() && of(check) && self.left(check).is_none()
        });
        LeftOut::together(clean.map(|(_, line)| &line.left_out))
    }

    /// The title of a check line, and its items. With `plain`, the title is the one of the
    /// explanation, and `{item}` in it stands for the only item. Otherwise it is the title of the check,
    /// which says the good state.
    pub(crate) fn title(&self, line: &CheckLine) -> Value {
        let check = self.library.check(&line.check);
        let own = check.map_or_else(|| safe(&line.check), |check| check.title().to_string());
        let explanation = check.and_then(|check| check.explanation());
        let explanation = explanation.filter(|_| line.state == State::Finding);
        let plain = explanation.map(|explanation| match &explanation.problem_one {
            Some(one) if line.items.len() == 1 => one,
            _ => &explanation.problem,
        });
        let items = line.items.iter().take(MOST_ITEMS);
        let items: Vec<String> = items.map(|item| safe(item)).collect();
        json!({
            "check": safe(&line.check),
            "title": plain.unwrap_or(&own),
            "plain": plain.is_some(),
            "word": lane::name(word_of(line.state)),
            "reason": line.reason.as_deref().map(safe),
            "more_items": line.items.len() - items.len(),
            "items": items,
        })
    }

    /// The newest line that changed something of this server.
    fn newest_line(&self) -> Option<u64> {
        let tries = self.lanes.and_then(|lanes| lanes.tries.last());
        [
            self.moments.last().map(|moment| moment.seq),
            tries.map(|last| last.at.seq),
            self.events.last().map(|event| event.seq),
        ]
        .into_iter()
        .max()
        .flatten()
    }
}

/// The row of one server.
fn row(own: &Own) -> Value {
    let name = &own.target.name;
    let Some(server) = &own.server else {
        return json!({"name": name, "not_read_yet": true});
    };
    let Some(checked) = &server.checked else {
        return json!({"name": name, "word": "not_checked", "never": true});
    };
    let start = own.now.saturating_sub(RANGE);
    let lane = own.lane();
    let (pieces, marks) = lane.answer(start, own.now);
    let parts: Vec<Value> = own
        .parts()
        .into_iter()
        .map(|line| {
            let mut part = own.title(line);
            let lane = own.lane_of(&line.check);
            let (pieces, marks) = lane.answer(start, own.now);
            part["line"] = json!(server.lines.seqs.get(&line.check));
            part["since"] = json!(own.part_since(line, &lane).map(|since| since.time));
            part["fix"] = json!(fix(&lane));
            part["lane"] = pieces;
            part["marks"] = marks;
            part
        })
        .collect();
    let whole = server.lines.no_checks.as_ref();
    let left = own.server_left(&lane);
    // The last check was clean only with the fix, so it says nothing about now.
    let word = match left {
        Some(_) => Word::NotChecked,
        None => server.word,
    };
    let row = json!({
        "name": name,
        "line": own.newest_line(),
        "word": lane::name(word),
        "old": server.old,
        // A time after now is the time of a wrong clock.
        "checked": age(checked, own.now).0,
        "clean_until": server.clean_until.as_deref().and_then(seconds),
        "clean_but_old": server.clean_but_old,
        // The newest look at the server, also a re-test, which does not move `checked`.
        "looked": own.moments.last().and_then(|last| known_time(last.time, own.now)),
        "since": own.since(&lane).map(|since| since.time),
        "no_answer_since": own.no_answer_since(),
        "fix": fix(&lane),
        "left": left.map(|left| if left.undone { "undone" } else { "leaving" }),
        "whole": whole.map(|whole| json!({
            "state": safe(&whole.state),
            "reason": whole.reason.as_deref().map(safe),
        })),
        "count": own.count(server),
        "parts": parts,
        "lane": pieces,
        "marks": marks,
    });
    without(row, &own.left_out(server, |_| true))
}

/// The value with the words for what the scans behind a clean result left out, when there is something.
pub(crate) fn without(mut value: Value, left_out: &LeftOut) -> Value {
    if let Some(words) = left_out.words() {
        value["without"] = json!(words);
    }
    value
}

pub(crate) fn fix(lane: &Lane) -> Option<&'static str> {
    lane.fix.map(|(fix, _)| match fix {
        LastFix::Kept => "kept",
        LastFix::Undone => "undone",
    })
}

fn point(moment: &Moment) -> Point {
    Point {
        seq: moment.seq,
        time: moment.time,
        word: moment.word,
        clean_but_old: moment.clean_but_old,
        run_time: moment.run_time,
        only: moment.only.clone(),
        run_end: moment.complete,
        left_out: Arc::clone(&moment.left_out),
    }
}

pub(crate) fn word_of(state: State) -> Word {
    match state {
        State::Finding => Word::Problem,
        State::CheckFailed => Word::CheckFailed,
        State::NotChecked | State::Skipped => Word::NotChecked,
        State::Clean => Word::Clean,
    }
}

/// The line of the fold with its time, for the detail.
pub(crate) fn place(at: &At) -> Place {
    Place {
        seq: at.seq,
        time: seconds(&at.time),
        run_end: false,
    }
}
