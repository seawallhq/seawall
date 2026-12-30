//! The detail of one server, and of one check on it.
//!
//! [`detail`] is a pure function of the states of the record. Each fact in the answer has `line`, the
//! `seq` of its line in the record, or `from`: `scope`, `library`, `both` or `none`. Of what was
//! read on a server, the fold holds only the keys of the items and the left-out folders, so [`Needs`] says
//! which lines have the values, and [`Needs::fill`] puts them in.

use std::collections::{BTreeMap, BTreeSet};

use checks::{CheckLine, LeftOut, Library, State};
use gateway::report::Whole;
use gateway::scope::{Scope, Target};
use serde_json::{Value, json};

use crate::advice;
use crate::fold::{CLOCK_DIFFERENCE, Fold, Server, Word, age};
use crate::lane::{self, Lane, Left, Place, Point, What, joins};
use crate::list::{Own, RANGE, fix, known_time, place, without};
use crate::source::{Trouble, View};
use crate::text::{lines, safe};

/// The most servers of one group that the answer names. It has the number of all.
const MOST_SERVERS: usize = 5;
/// The most parts of the history of a server or of a check. The answer has the number of the others.
const MOST_HISTORY: usize = 20;
/// The most values of one check.
const MOST_VALUES: usize = 20;
/// How many lines before a check line can hold a value of the check. A run of `check` writes the
/// lines of its reads for a server before the check lines.
const LOOK_BACK: u64 = 2_000;

/// What a request asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Question {
    /// The name of the server.
    pub(crate) server: String,
    /// The id of a check, for the detail of one problem.
    pub(crate) check: Option<String>,
}

/// The lines that must be read again for the values of the answer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Needs {
    /// The line that names the system of the server.
    system: Option<u64>,
    /// The line that gives the state of the check.
    check: Option<u64>,
}

/// The detail at `now` in Unix seconds, without the values. `None` when the scope file does not have
/// the server, or when neither the library nor the record of the server has the check.
pub(crate) fn detail(
    view: &View,
    scope: &Scope,
    library: &Library,
    question: &Question,
    now: u64,
) -> Option<(Value, Needs)> {
    let target = scope.get(&question.server)?;
    let own = Own::of(view.fold, target, library, now);
    let mut answer = own_server(&own);
    answer["now"] = json!(now);
    answer["whole"] = json!(view.whole);
    let mut needs = Needs {
        system: own.server.as_ref().and_then(system_line),
        check: None,
    };
    if let Some(check) = &question.check {
        let has_line = own.lanes.is_some_and(|l| l.checks.contains_key(check))
            || line_of(&own, check).is_some();
        if library.check(check).is_none() && !has_line {
            return None;
        }
        needs.check = seq_of(&own, check);
        answer["problem"] = problem(&own, check, view.fold, scope);
    }
    Some((answer, needs))
}

/// The line of the check with the highest `seq` has the system of the server, and so has the target
/// line. A gate line has none, because nothing was read.
fn system_line(server: &Server) -> Option<u64> {
    let lines = &server.lines;
    let target = lines
        .no_checks
        .as_ref()
        .filter(|w| w.state == "not_checked");
    let target = target.and(lines.no_checks_seq);
    lines.seqs.values().max().copied().or(target)
}

/// The line of a check of the profile. A required check outside the profile has none here.
fn line_of<'a>(own: &'a Own, check: &str) -> Option<&'a CheckLine> {
    let line = own.server.as_ref()?.lines.checks.get(check)?;
    (!line.outside_profile).then_some(line)
}

fn seq_of(own: &Own, check: &str) -> Option<u64> {
    line_of(own, check)?;
    own.server.as_ref()?.lines.seqs.get(check).copied()
}

/// A line that a fact names, with its time. The time is null when it does not say when the line was
/// written.
fn named(line: Place, now: u64) -> Value {
    let time = known_time(line.time, now);
    let mut value = json!({"line": line.seq, "time": time});
    if line.run_end {
        value["run_end"] = json!(true);
    }
    value
}

/// The value with the keys of the other one.
fn with(mut value: Value, more: Value) -> Value {
    if let (Value::Object(value), Value::Object(more)) = (&mut value, more) {
        value.extend(more);
    }
    value
}

fn fix_of(lane: &Lane, now: u64) -> Option<Value> {
    let (_, line) = lane.fix?;
    Some(with(named(line, now), json!({"kind": fix(lane)})))
}

fn left_of(left: Option<Left>, now: u64) -> Option<Value> {
    left.map(|left| with(named(left.line, now), json!({"undone": left.undone})))
}

/// The line that gives the state of a check, with its time and whether it is old.
fn state_line(own: &Own, check: &str) -> Option<Value> {
    let seq = seq_of(own, check)?;
    let spans = own.lanes.and_then(|lanes| lanes.checks.get(check));
    let at = spans
        .into_iter()
        .flatten()
        .rev()
        .flat_map(|span| [&span.last, &span.first])
        .find(|at| at.seq == seq);
    let (time, old) = at.map_or((None, true), |at| age(&at.time, own.now));
    Some(json!({"line": seq, "time": time, "old": old}))
}

/// The line for the whole server, with its reason.
fn whole_line(own: &Own, server: &Server) -> Option<Value> {
    let Whole { state, reason, .. } = server.lines.no_checks.as_ref()?;
    let seq = server.lines.no_checks_seq?;
    let tries = own.lanes.into_iter().flat_map(|lanes| &lanes.tries);
    let time = tries
        .rev()
        .find(|last| last.at.seq == seq)
        .and_then(|last| age(&last.at.time, own.now).0);
    Some(json!({
        "line": seq,
        "time": time,
        "state": safe(state),
        "reason": reason.as_deref().map(safe),
    }))
}

/// What one check on one server is, in the words of the screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Group {
    Problem,
    NotKnown,
    NotInProfile,
    /// Only for a clean line that is fresh and that nothing speaks against.
    Clean,
}

/// The case of a check on a server. The first one that fits counts, and only the last one says that
/// the problem is not there.
fn standing(own: &Own, check: &str) -> (Group, Value) {
    let unknown = |case: &str, more| (Group::NotKnown, with(json!({"case": case}), more));
    let line = line_of(own, check);
    let state = state_line(own, check).unwrap_or_default();
    if let Some(line) = line {
        let more = json!({
            "reason": line.reason.as_deref().map(safe),
            "requirement": requirement(own, line),
        });
        match line.state {
            State::Finding => {
                return (Group::Problem, with(json!({"case": "problem"}), state));
            }
            State::CheckFailed => return unknown("check_failed", with(state, more)),
            State::NotChecked | State::Skipped => {
                return unknown("not_checked", with(state, more));
            }
            State::Clean => {}
        }
    }
    let profile = &own.target.profile;
    let place = json!({"profile": safe(profile), "from": "both"});
    if line.is_none() {
        match own.library.profile(profile) {
            None => return unknown("no_profile", place),
            Some(checks) if checks.iter().all(|known| known.id() != check) => {
                let value = with(json!({"case": "not_in_profile"}), place);
                return (Group::NotInProfile, value);
            }
            Some(_) => {}
        }
    }
    let none = || json!({"from": "none"});
    let Some(server) = &own.server else {
        return unknown("not_read_yet", none());
    };
    if server.checked.is_none() {
        return unknown("never", none());
    }
    if let Some(whole) = whole_line(own, server) {
        return unknown("whole", whole);
    }
    let Some(line) = line else {
        return unknown("no_line", with(none(), json!({"run": last_run(own)})));
    };
    if let Some(left) = own.left(check) {
        return unknown(
            "left",
            with(state, json!({"left": left_of(Some(left), own.now)})),
        );
    }
    let state = without(state, &line.left_out);
    if state["old"] != false {
        return unknown("old", state);
    }
    (Group::Clean, with(json!({"case": "clean"}), state))
}

/// The check that must be clean before this one, when that is the reason of the line.
fn requirement(own: &Own, line: &CheckLine) -> Option<Value> {
    let id = line.requirement.as_ref()?;
    let title = own.library.check(id).map(|check| check.title());
    Some(json!({"check": safe(id), "title": title}))
}

/// The end line of the last complete run.
fn last_run(own: &Own) -> Option<Value> {
    let run = own.moments.iter().rev().find(|moment| moment.complete)?;
    let line = Place {
        seq: run.seq,
        time: run.time,
        run_end: true,
    };
    Some(named(line, own.now))
}

/// The server with everything but the values.
fn own_server(own: &Own) -> Value {
    let target = own.target;
    let base = json!({
        "name": target.name,
        "address": {
            "host": safe(&target.host),
            "port": target.port,
            "profile": safe(&target.profile),
            "from": "scope",
        },
    });
    let Some(server) = &own.server else {
        return with(base, json!({"not_read_yet": true}));
    };
    if server.checked.is_none() {
        let more = json!({"word": "not_checked", "never": true, "first_look": first_look(own)});
        return with(base, more);
    }
    let lane = own.lane();
    let (pieces, marks) = lane.answer(own.now.saturating_sub(RANGE), own.now);
    let parts = own.parts();
    let problems: Vec<&CheckLine> = parts
        .iter()
        .copied()
        .filter(|line| line.state == State::Finding)
        .collect();
    let only = match problems[..] {
        [line] => Some(explained(own.library, &line.check)),
        _ => None,
    };
    let lines = server.lines.of_profile();
    let lines: Vec<&u64> = lines
        .filter_map(|(check, _)| server.lines.seqs.get(check))
        .collect();
    let more = json!({
        "word": lane::name(server.word),
        "old": server.old,
        "clean_but_old": server.clean_but_old,
        "since": own.since(&lane).map(|since| named(since, own.now)),
        "fix": fix_of(&lane, own.now),
        "left": left_of(own.server_left(&lane), own.now),
        "whole_line": whole_line(own, server),
        "last_run": last_run(own),
        "looked": last_look(own),
        "tried": last_try(own, server),
        "system": {"from": "none"},
        "count": with(own.count(server), ends(lines.into_iter())),
        "problems": problems.iter().map(|line| part(own, line)).collect::<Vec<_>>(),
        "not_known": not_known(own, server, &parts),
        "only": only,
        "areas": areas(own, server),
        "history": history(own, &own.points(), None),
        "lane": pieces,
        "marks": marks,
    });
    with(base, without(more, &own.left_out(server, |_| true)))
}

/// The first and the last line that a count is made of.
fn ends<'a>(lines: impl Iterator<Item = &'a u64> + Clone) -> Value {
    match (lines.clone().min(), lines.max()) {
        (Some(first), Some(last)) => json!({"line": first, "last_line": last}),
        _ => json!({"from": "none"}),
    }
}

/// One problem or failed check of a server, with the line that gives its state.
fn part(own: &Own, line: &CheckLine) -> Value {
    let lane = own.lane_of(&line.check);
    let (pieces, marks) = lane.answer(own.now.saturating_sub(RANGE), own.now);
    let part = with(
        own.title(line),
        state_line(own, &line.check).unwrap_or_default(),
    );
    let more = json!({
        "since": own.part_since(line, &lane).map(|since| named(since, own.now)),
        "fix": fix_of(&lane, own.now),
        "lane": pieces,
        "marks": marks,
    });
    with(part, more)
}

/// The checks that say nothing about the server, each with its reason.
fn not_known(own: &Own, server: &Server, parts: &[&CheckLine]) -> Value {
    let entry = |line: &CheckLine| {
        let value = with(
            own.title(line),
            state_line(own, &line.check).unwrap_or_default(),
        );
        with(value, json!({"requirement": requirement(own, line)}))
    };
    let failed = parts.iter().filter(|l| l.state == State::CheckFailed);
    let mut not_checked = Vec::new();
    let mut not_needed = Vec::new();
    for (check, line) in server.lines.of_profile() {
        match line.state {
            State::NotChecked | State::Skipped if own.wrong.contains(line) => {
                not_checked.push(entry(line));
            }
            State::NotChecked | State::Skipped => not_needed.push(entry(line)),
            State::Clean => {
                if let Some(left) = own.left(check) {
                    let left = json!({"left": left_of(Some(left), own.now)});
                    not_checked.push(with(entry(line), left));
                }
            }
            State::Finding | State::CheckFailed => {}
        }
    }
    json!({
        "failed": failed.map(|line| part(own, line)).collect::<Vec<_>>(),
        "not_checked": not_checked,
        "not_needed": not_needed,
    })
}

/// The newest line of a check. A run that was stopped does not count.
fn last_look(own: &Own) -> Option<Value> {
    let spans = own.lanes?.checks.values().flatten();
    let last = spans.map(|span| &span.last).max_by_key(|at| at.seq)?;
    Some(named(place(last), own.now))
}

/// The newest try that checked nothing, when it came after every line of the state.
fn last_try(own: &Own, server: &Server) -> Option<Value> {
    let last = own.lanes?.tries.last()?;
    if server.lines.seqs.values().any(|seq| *seq > last.at.seq) {
        return None;
    }
    let more = json!({
        "state": safe(&last.whole.state),
        "reason": last.whole.reason.as_deref().map(safe),
    });
    Some(with(named(place(&last.at), own.now), more))
}

/// The name of the area of a check in the answer. It is empty for a check that the library does not
/// have.
fn area_of<'a>(library: &'a Library, check: &str) -> &'a str {
    library.check(check).map_or("", |check| check.area())
}

/// The areas of the checks that the state of the server has, the worst one first.
fn areas(own: &Own, server: &Server) -> Vec<Value> {
    let mut areas: BTreeMap<&str, Vec<(Word, u64)>> = BTreeMap::new();
    for (check, line) in server.lines.of_profile() {
        let word = match line.state {
            State::Finding => Word::Problem,
            State::CheckFailed => Word::CheckFailed,
            State::Clean if own.left(check).is_none() => Word::Clean,
            State::Clean | State::NotChecked | State::Skipped => Word::NotChecked,
        };
        let seq = server.lines.seqs.get(check).copied().unwrap_or_default();
        let area = area_of(own.library, check);
        areas.entry(area).or_default().push((word, seq));
    }
    let sure = !server.old && server.lines.no_checks.is_none();
    let mut rows: Vec<(Word, Value)> = areas
        .into_iter()
        .map(|(area, lines)| {
            let count = |word| lines.iter().filter(|(own, _)| *own == word).count();
            let worst = lines.iter().map(|(word, _)| *word).min();
            let mut sign = worst.unwrap_or(Word::NotChecked);
            if !sure {
                sign = sign.min(Word::NotChecked);
            }
            let row = json!({
                "area": area,
                "sign": lane::name(sign),
                "problem": count(Word::Problem),
                "check_failed": count(Word::CheckFailed),
                "not_checked": count(Word::NotChecked),
                "clean": count(Word::Clean),
            });
            let left_out = own.left_out(server, |check| area_of(own.library, check) == area);
            let row = with(row, ends(lines.iter().map(|(_, seq)| seq)));
            (sign, without(row, &left_out))
        })
        .collect();
    // A stable sort, so equal ones stay in the order of their names.
    rows.sort_by_key(|(sign, _)| *sign);
    rows.into_iter().map(|(_, row)| row).collect()
}

/// The number of checks of the profile in each area, for a server that was never checked. The number
/// is null for a profile that the library does not have.
fn first_look(own: &Own) -> Value {
    let Some(checks) = own.library.profile(&own.target.profile) else {
        return json!({"areas": null, "from": "both"});
    };
    let mut areas: BTreeMap<&str, usize> = BTreeMap::new();
    for check in &checks {
        *areas.entry(check.area()).or_default() += 1;
    }
    let areas = areas.into_iter();
    let areas: Vec<Value> = areas
        .map(|(a, n)| json!({"area": a, "checks": n}))
        .collect();
    json!({"areas": areas, "all": checks.len(), "from": "library"})
}

/// The text of the library about a check, or `None` when the library does not have the check.
fn explained(library: &Library, id: &str) -> Option<Value> {
    let check = library.check(id)?;
    let explanation = check.explanation();
    Some(json!({
        "means": explanation.map(|explanation| &explanation.means),
        "why": explanation.map(|explanation| &explanation.why),
        "advice": advice::answer(check.advice()),
        "from": "library",
    }))
}

/// What happened to a server, or to one check on it, the newest first. Looks in a row that say the
/// same are one part, by the rule of the lanes. For clean looks, [`LeftOut::means_the_same`] decides whether
/// their left-out folders say the same too. A kept fix that begins to leave ends a clean part, and it has no
/// part of its own, because no line says that it is undone.
fn history(own: &Own, points: &[Point], check: Option<&str>) -> Value {
    struct Stretch<'a> {
        first: &'a Point,
        last: &'a Point,
        checks: usize,
    }
    enum Part<'a> {
        Looks(Stretch<'a>),
        Fix(Value),
    }
    let seen = |point: &Point| {
        let latest = own.now.saturating_add(CLOCK_DIFFERENCE);
        point.time.filter(|time| *time <= latest)
    };
    let line = |point: &Point| {
        let line = Place {
            seq: point.seq,
            time: point.time,
            run_end: point.run_end,
        };
        named(line, own.now)
    };
    let mut kept = BTreeSet::new();
    let events = own.events.iter();
    // Without a value, a kept fix begins to leave.
    let mut events = events
        .filter(|event| check.is_none_or(|check| event.check == check))
        .filter_map(|event| {
            let kind = match event.what {
                What::Kept => "kept",
                What::Reversed { .. } => "undone",
                What::Leaves => return kept.contains(&event.plan).then_some((event.seq, None)),
            };
            kept.insert(&event.plan);
            let title = own.library.check(&event.check).map(|check| check.title());
            let more = json!({"fix": kind, "check": safe(&event.check), "title": title});
            let value = with(named(event.place(), own.now), more);
            Some((event.seq, Some(value)))
        })
        .peekable();
    let mut parts: Vec<Part> = Vec::new();
    for point in points {
        let mut left = false;
        while let Some((_, event)) = events.next_if(|(seq, _)| *seq < point.seq) {
            left |= event.is_none();
            // A plan names no machine, so a line from before the first look can be about another one.
            if !parts.is_empty() {
                parts.extend(event.map(Part::Fix));
            }
        }
        if let Some(Part::Looks(stretch)) = parts.last_mut()
            && stretch.last.clean_but_old == point.clean_but_old
            && stretch.last.left_out.means_the_same(&point.left_out)
            && !(left && point.word == Word::Clean)
            && let (Some(_), Some(time)) = (seen(stretch.last), seen(point))
            && joins(stretch.last.word, stretch.last.run_time, point.word, time)
        {
            stretch.last = point;
            stretch.checks += 1;
        } else {
            parts.push(Part::Looks(Stretch {
                first: point,
                last: point,
                checks: 1,
            }));
        }
    }
    if !parts.is_empty() {
        parts.extend(events.filter_map(|(_, event)| event.map(Part::Fix)));
    }
    let older = parts.len().saturating_sub(MOST_HISTORY);
    let parts = parts.iter().rev().take(MOST_HISTORY);
    let parts: Vec<Value> = parts
        .map(|part| match part {
            Part::Fix(event) => event.clone(),
            Part::Looks(stretch) => {
                let looks = json!({
                    "word": lane::name(stretch.last.word),
                    "clean_but_old": stretch.last.clean_but_old,
                    "checks": stretch.checks,
                    "first": line(stretch.first),
                    "last": line(stretch.last),
                });
                without(looks, &stretch.last.left_out)
            }
        })
        .collect();
    json!({"parts": parts, "older": older})
}

/// One check on this server, and what Seawall knows about it on the other servers.
fn problem(own: &Own, check: &str, fold: &Fold, scope: &Scope) -> Value {
    let lane = own.lane_of(check);
    let (pieces, marks) = lane.answer(own.now.saturating_sub(RANGE), own.now);
    let nobody = CheckLine {
        check: check.to_string(),
        state: State::NotChecked,
        reason: None,
        items: Vec::new(),
        requirement: None,
        outside_profile: false,
        left_out: LeftOut::default(),
    };
    let line = line_of(own, check);
    let since = line.map_or(lane.since, |line| own.part_since(line, &lane));
    let (_, state) = standing(own, check);
    let more = json!({
        "in_library": own.library.check(check).is_some(),
        "standing": state,
        "since": since.map(|since| named(since, own.now)),
        "fix": fix_of(&lane, own.now),
        "explained": explained(own.library, check),
        "values": null,
        "others": others(own, check, fold, scope),
        "history": history(own, &own.points_of(check), Some(check)),
        "lane": pieces,
        "marks": marks,
    });
    with(own.title(line.unwrap_or(&nobody)), more)
}

/// Every other server of the scope file, each one in one group.
fn others(own: &Own, check: &str, fold: &Fold, scope: &Scope) -> Value {
    let mut problem = Vec::new();
    let mut not_known = Vec::new();
    let mut not_in_profile = 0;
    let mut clean: Vec<u64> = Vec::new();
    let mut clean_with_left_out = 0;
    let mut targets: Vec<&Target> = scope.targets.iter().collect();
    targets.retain(|target| target.name != own.target.name);
    targets.sort_by_key(|target| &target.name);
    for target in &targets {
        let other = Own::of(fold, target, own.library, own.now);
        let (group, state) = standing(&other, check);
        let name = json!({"name": target.name});
        match group {
            Group::Problem => {
                let lane = other.lane_of(check);
                let more = json!({
                    "since": lane.since.map(|since| named(since, own.now)),
                    "fix": fix_of(&lane, own.now),
                });
                problem.push(with(with(name, state), more));
            }
            Group::NotKnown => not_known.push(with(name, state)),
            Group::NotInProfile => not_in_profile += 1,
            Group::Clean => {
                clean_with_left_out += usize::from(state["without"].is_string());
                clean.extend(seq_of(&other, check));
            }
        }
    }
    let group = |mut servers: Vec<Value>| {
        let count = servers.len();
        servers.truncate(MOST_SERVERS);
        json!({"count": count, "servers": servers})
    };
    json!({
        "all": targets.len(),
        "problem": group(problem),
        "not_known": group(not_known),
        "not_in_profile": {"count": not_in_profile, "from": "both"},
        "clean": with(
            json!({"count": clean.len(), "with_left_out": clean_with_left_out}),
            ends(clean.iter()),
        ),
    })
}

impl Needs {
    /// Puts the values into the answer. `read` gives the checked lines of the record from one `seq` to
    /// another. When it cannot read them now, the answer says so and keeps every state, because the
    /// lines of the states were checked. Any other trouble is an error, and then no state counts.
    pub(crate) fn fill(
        self,
        answer: &mut Value,
        mut read: impl FnMut(u64, u64) -> Result<Vec<Value>, Trouble>,
    ) -> Result<(), Trouble> {
        let mut read = |from, to| match read(from, to) {
            Ok(lines) => Ok(Some(lines)),
            Err(Trouble::Unreadable(_)) => Ok(None),
            Err(trouble) => Err(trouble),
        };
        let mut one = |seq| -> Result<Option<Value>, Trouble> {
            let lines = read(seq, seq)?;
            Ok(lines.and_then(|lines| lines.into_iter().find(|line| line["seq"] == seq)))
        };
        if let Some(seq) = self.system {
            let place = json!({"line": seq});
            answer["system"] = match one(seq)? {
                None => with(place, json!({"unread": true})),
                Some(line) => with(place, system(&line["outputs"])),
            };
        }
        let Some(seq) = self.check else {
            return Ok(());
        };
        answer["problem"]["values"] = match one(seq)? {
            None => json!({"line": seq, "unread": true}),
            Some(line) => {
                let from = seq.saturating_sub(LOOK_BACK);
                let reads = line["outputs"]["reads"].as_array();
                let reads = reads.into_iter().flatten().filter_map(Value::as_u64);
                let reads: Vec<u64> = reads.filter(|read| (from..seq).contains(read)).collect();
                let before = match (reads.iter().min(), reads.iter().max()) {
                    (Some(first), Some(last)) => read(*first, *last)?,
                    _ => Some(Vec::new()),
                };
                match before {
                    None => json!({"line": seq, "unread": true}),
                    Some(before) => values(&line, &reads, &before),
                }
            }
        };
        Ok(())
    }
}

fn system(outputs: &Value) -> Value {
    json!({
        "text": outputs["os_release"].as_str().map(safe),
        "reason": outputs["os_release_reason"].as_str().map(safe),
    })
}

/// The values that the check line rests on: those of its `read` lines, or its own results when it does
/// not name all of them.
fn values(line: &Value, reads: &[u64], before: &[Value]) -> Value {
    let named = line["outputs"]["reads"].as_array().map_or(0, Vec::len);
    let own: Vec<&Value> = before
        .iter()
        .filter(|read| reads.iter().any(|seq| read["seq"] == *seq))
        .filter(|read| {
            // The `seq` alone is only a number. The value must be of this run and of this server.
            let same = |key: &str| read[key] == line[key];
            read["kind"] == "read" && same("corr") && same("target") && same("action")
        })
        .collect();
    let results = line["outputs"]["results"].as_array();
    // Every run reads the system first, for all checks. It has its own place on the page.
    let is_system = |outputs: &Value| outputs["fact"] == "os_release";
    let of_check = results.is_some_and(|results| results.iter().any(is_system));
    let mut all: Vec<Value> = if named > 0 && own.len() == named {
        own.iter()
            .filter(|read| of_check || !is_system(&read["outputs"]))
            .map(|read| value(&read["seq"], &read["outputs"]))
            .collect()
    } else {
        let results = results.into_iter().flatten();
        results.map(|result| value(&line["seq"], result)).collect()
    };
    let more = all.len().saturating_sub(MOST_VALUES);
    all.truncate(MOST_VALUES);
    json!({"all": all, "more": more, "line": line["seq"]})
}

/// One value, from the outputs of a `read` line or from a result of a check line.
fn value(seq: &Value, outputs: &Value) -> Value {
    let text = |key: &str| outputs[key].as_str();
    let answer = json!({
        "line": seq,
        "fact": text("fact").map(safe),
        "argument": text("argument").map(safe),
    });
    let status = text("status").filter(|status| *status != "complete");
    let more = match (text("value"), text("value_head")) {
        (Some(value), _) => {
            let (text, whole) = lines(value);
            json!({"text": text, "cut": !whole})
        }
        (None, Some(head)) => json!({"text": lines(head).0, "cut": true}),
        (None, None) => json!({
            "text": null,
            "reason": text("read_reason").or(status).map(safe),
            "detail": text("detail").map(safe),
        }),
    };
    with(answer, more)
}
