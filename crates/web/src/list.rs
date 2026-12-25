//! The list of servers that the page shows: one pure function from the states of the record to the
//! data of each row.
//!
//! The page computes no state. What it shows about a server is here, and a trouble of the record
//! leaves nothing here but the names.

use std::collections::BTreeMap;

use checks::{Library, State};
use gateway::report::rank;
use gateway::scope::{Scope, Target};
use protocol::plan_block::parse_utc;
use serde_json::{Value, json};

use crate::fold::{Answer, At, CLOCK_DIFFERENCE, Fold, Moment, Word};
use crate::lane::{self, Event, LastFix, Point, lane};
use crate::source::{Trouble, View};
use crate::text::safe;

/// The longest range of the page.
const RANGE: u64 = 30 * 24 * 60 * 60;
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
    let trouble = match why {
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
    };
    List {
        names: scope.map(names).unwrap_or_default(),
        shared: json!({"trouble": trouble}),
        servers: BTreeMap::new(),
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
        }),
        servers: scope
            .targets
            .iter()
            .map(|target| (target.name.clone(), row(view.fold, target, library, now)))
            .collect(),
    }
}

fn names(scope: &Scope) -> Vec<String> {
    scope.targets.iter().map(|t| t.name.clone()).collect()
}

/// The whole percent of the record that is checked. It says 100 only when nothing is left.
fn percent((checked, total): (u64, u64)) -> u64 {
    match total {
        0 => 0,
        _ => u64::try_from(u128::from(checked) * 100 / u128::from(total)).unwrap_or(100),
    }
}

fn seconds(time: &str) -> Option<u64> {
    parse_utc(time).ok()
}

/// The row of one server.
fn row(fold: &Fold, target: &Target, library: &Library, now: u64) -> Value {
    let (name, profile, identity) = (&target.name, &target.profile, target.identity());
    let server = match fold.server(name, profile, &identity, now) {
        Answer::NotReadYet => return json!({"name": name, "not_read_yet": true}),
        Answer::Known(server) => server,
    };
    let Some(checked) = &server.checked else {
        return json!({"name": name, "word": "not_checked", "never": true});
    };
    let start = now.saturating_sub(RANGE);
    let moments = fold.moments(name, profile, &identity);
    let events: Vec<Event> = {
        let plans = fold.plans().iter().filter(|plan| plan.server == *name);
        let mut events: Vec<Event> = plans.flat_map(lane::events).collect();
        events.sort_by_key(|event| event.seq);
        events
    };
    let points: Vec<Point> = moments.iter().map(point).collect();
    let own = lane(&points, &events, now);
    let (pieces, marks) = own.answer(start, now);

    let wrong = fold.unaccepted(name, profile, &identity, &server);
    let count = |state| wrong.iter().filter(|line| line.state == state).count();
    let (problems, failed) = (count(State::Finding), count(State::CheckFailed));
    let title = |check: &str| match library.check(check) {
        Some(check) => check.title().to_string(),
        None => safe(check),
    };
    let mut parts: Vec<_> = wrong
        .iter()
        .filter(|line| matches!(line.state, State::Finding | State::CheckFailed))
        .collect();
    // A finding before a check that failed, and then in the order of `seawall report`.
    parts.sort_by_key(|line| {
        let exposure = library.check(&line.check).map_or("", |c| c.exposure());
        (line.state != State::Finding, rank(exposure), &line.check)
    });
    let parts: Vec<Value> = parts
        .into_iter()
        .map(|line| {
            let points = points_of(fold, target, &identity, moments, &line.check);
            let events: Vec<Event> = events
                .iter()
                .filter(|event| event.check == line.check)
                .cloned()
                .collect();
            let part = lane(&points, &events, now);
            let (pieces, marks) = part.answer(start, now);
            let items: Vec<String> = line
                .items
                .iter()
                .take(MOST_ITEMS)
                .map(|i| safe(i))
                .collect();
            json!({
                "check": safe(&line.check),
                "title": title(&line.check),
                "word": lane::name(word_of(line.state)),
                "reason": line.reason.as_deref().map(safe),
                "more_items": line.items.len() - items.len(),
                "items": items,
                "since": part.since,
                "fix": fix(part.fix),
                "lane": pieces,
                "marks": marks,
            })
        })
        .collect();
    let passed = server.lines.checks.values();
    let passed = passed.filter(|line| line.state == State::Clean).count();
    let whole = server.lines.no_checks.as_ref();
    json!({
        "name": name,
        "word": lane::name(server.word),
        "old": server.old,
        // A time after now is the time of a wrong clock.
        "checked": seconds(checked).filter(|time| *time <= now + CLOCK_DIFFERENCE),
        "clean_until": server.clean_until.as_deref().and_then(seconds),
        "clean_but_old": server.clean_but_old,
        "since": own.since,
        "fix": fix(own.fix),
        "whole": whole.map(|whole| json!({
            "state": safe(&whole.state),
            "reason": whole.reason.as_deref().map(safe),
        })),
        "count": {
            "problem": problems,
            "check_failed": failed,
            "not_checked": wrong.len() - problems - failed,
            "clean": passed,
            "all": server.lines.checks.len(),
        },
        "parts": parts,
        "lane": pieces,
        "marks": marks,
    })
}

fn fix(fix: Option<LastFix>) -> Option<&'static str> {
    fix.map(|fix| match fix {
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
    }
}

fn word_of(state: State) -> Word {
    match state {
        State::Finding => Word::Problem,
        State::CheckFailed => Word::CheckFailed,
        State::NotChecked | State::Skipped => Word::NotChecked,
        State::Clean => Word::Clean,
    }
}

/// The looks at one check. A span of the fold names only its first and its last line, so the
/// complete runs between them give the other times.
fn points_of(
    fold: &Fold,
    target: &Target,
    identity: &Value,
    moments: &[Moment],
    check: &str,
) -> Vec<Point> {
    let spans = fold
        .lanes(&target.name, &target.profile, identity)
        .and_then(|lanes| lanes.checks.get(check));
    let mut points = Vec::new();
    for span in spans.into_iter().flatten() {
        let word = word_of(span.state);
        let mut add = |seq, time| {
            points.push(Point {
                seq,
                time,
                word,
                clean_but_old: false,
                run_time: time,
                only: Some(check.to_string()),
            });
        };
        let at = |at: &At| (at.seq, seconds(&at.time));
        let (first, last) = (at(&span.first), at(&span.last));
        add(first.0, first.1);
        let from = moments.partition_point(|moment| moment.seq <= first.0);
        for moment in &moments[from..] {
            if moment.seq >= last.0 {
                break;
            }
            // The run of the first line has its look already.
            if moment.complete && moment.run > first.0 {
                add(moment.seq, moment.time);
            }
        }
        if last.0 != first.0 {
            add(last.0, last.1);
        }
    }
    points
}
