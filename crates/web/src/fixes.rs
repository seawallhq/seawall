//! The fixes for the page: the rows of the list, and the detail of one fix.
//!
//! The record decides what a fix is, and the gateway only confirms it: whether a plan still waits,
//! whether a started fix still runs, and whether it still holds a kept fix. [`said`] takes only an answer
//! that fits the record as it is now, and [`Shown::of`] is the one place that brings the two together.
//!
//! The fold holds no user, no result of a health check and no reason of an outcome. [`Needs`] names the
//! lines that have them, and [`Needs::fill`] reads those again.

use std::cmp::Reverse;

use checks::Library;
use gateway::scope::Scope;
use protocol::plan_block::parse_utc;
use serde_json::{Value, json};

use crate::gateway::{About, Says, Why};
use crate::list::{Live, known_time};
use crate::plans::{Plan, PlanLine, PlanState};
use crate::sentence::caller;
use crate::source::{Trouble, View};
use crate::text::safe;

/// The most fixes with an end that the list has. It has the number of the older ones.
const MOST_ENDED: usize = 100;

/// What the page shows about a fix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Shown {
    Waiting,
    /// It was never approved in time.
    Expired,
    /// The gateway does not have the plan any more, and it never ran.
    Forgotten,
    /// Nobody knows whether it still waits.
    MaybeWaits,
    Running,
    Undoing,
    /// The gateway knows an end that the record does not have: of a fix that started, or of the undo of a
    /// kept fix.
    Missed,
    /// A step of it started, and the gateway has not said yet whether it still runs.
    MaybeRuns,
    /// It started, and nobody knows whether it still runs.
    Open,
    /// The record says that the end is not known.
    Unknown,
    UndoFailed,
    Kept,
    Undone,
    /// The record says that it is not applied. The server can have had it for a time.
    NotApplied,
    Declined,
    /// The gateway stopped while it made the plan.
    NotMade,
}

impl Shown {
    /// What a plan is at `now`, with what [`said`] gives about it.
    fn of(plan: &Plan, said: Option<Option<Says>>, now: u64) -> Shown {
        match plan.state {
            PlanState::Planned | PlanState::Approved => {
                let expires = parse_utc(&plan.expires).ok();
                match said.flatten() {
                    _ if expires.is_some_and(|expires| expires <= now) => Shown::Expired,
                    Some(Says::Gone) => Shown::Forgotten,
                    Some(Says::Pending) if expires.is_some() => Shown::Waiting,
                    _ => Shown::MaybeWaits,
                }
            }
            PlanState::Applying | PlanState::ReverseDue | PlanState::Reversing => match said {
                None => Shown::MaybeRuns,
                Some(Some(Says::Running)) if plan.state == PlanState::Applying => Shown::Running,
                Some(Some(Says::Running)) => Shown::Undoing,
                Some(Some(says)) if says.is_end() => Shown::Missed,
                Some(_) => Shown::Open,
            },
            PlanState::Unknown => Shown::Unknown,
            PlanState::ReverseFailed => Shown::UndoFailed,
            // An undo runs although the gateway cannot write its lines. Only the gateway knows of it then.
            PlanState::Applied => match said.flatten() {
                Some(Says::Running) => Shown::Undoing,
                Some(Says::Reversed | Says::ReverseFailed | Says::Unknown) => Shown::Missed,
                _ => Shown::Kept,
            },
            PlanState::Reversed => Shown::Undone,
            PlanState::Failed => Shown::NotApplied,
            PlanState::Declined => Shown::Declined,
            PlanState::NotKept => Shown::NotMade,
            PlanState::Expired => Shown::Expired,
        }
    }

    /// The name in the answer, and the one of its group in the list.
    fn names(self) -> (&'static str, &'static str) {
        match self {
            Shown::Waiting => ("waiting", "waits"),
            Shown::Expired => ("expired", "no_fix"),
            Shown::Forgotten => ("forgotten", "no_fix"),
            Shown::MaybeWaits => ("maybe_waits", "not_known"),
            Shown::Running => ("running", "runs"),
            Shown::Undoing => ("undoing", "runs"),
            Shown::Missed => ("missed", "no_end"),
            Shown::MaybeRuns => ("maybe_runs", "not_known"),
            Shown::Open => ("open", "no_end"),
            Shown::Unknown => ("unknown", "no_end"),
            Shown::UndoFailed => ("undo_failed", "no_end"),
            Shown::Kept => ("kept", "kept"),
            Shown::Undone => ("undone", "undone"),
            Shown::NotApplied => ("not_applied", "no_fix"),
            Shown::Declined => ("declined", "declined"),
            Shown::NotMade => ("not_made", "no_fix"),
        }
    }

    /// Whether somebody still has something to do or to wait for, so the list always has it.
    fn is_open(self) -> bool {
        matches!(self.names().1, "waits" | "not_known" | "runs" | "no_end")
    }
}

/// What only the gateway knows about a plan, or `None` when the record says it all.
pub(crate) fn about(plan: &Plan) -> Option<About> {
    let why = match plan.state {
        PlanState::Planned | PlanState::Approved => Why::Waits,
        PlanState::Applying | PlanState::ReverseDue | PlanState::Reversing => Why::Started,
        PlanState::Applied => Why::Kept,
        _ => return None,
    };
    let line = last(plan).map_or(0, |line| line.at.seq);
    Some(About { why, line })
}

/// What the gateway says about the plan as it stands in the record now. The outer `None` means that no
/// answer to this question is sure yet, and the inner one that nobody knows.
fn said(plan: &Plan, live: &Live) -> Option<Option<Says>> {
    let now = about(plan)?;
    let (asked, says) = *live.plans.get(&plan.id)?;
    // The next step of a fix that ran a moment ago runs. An end is only the end of its own step.
    let runs = (now.why, asked.why, says) == (Why::Started, Why::Started, Some(Says::Running));
    (runs || asked == now).then_some(says)
}

/// The plans that the program asks the gateway about, the most important first: those that started, then
/// those that a page has open (`watched`), then the others that wait.
pub(crate) fn questions(view: &View, watched: &[String], now: u64) -> Vec<(String, About)> {
    let wanted = |plan: &Plan, about: &About| match about.why {
        Why::Waits => !parse_utc(&plan.expires).is_ok_and(|expires| expires <= now),
        Why::Started => true,
        Why::Kept => watched.contains(&plan.id),
    };
    let plans = view.fold.plans().iter().rev();
    let mut questions: Vec<(String, About)> = plans
        .filter_map(|plan| Some((plan, about(plan)?)))
        .filter(|(plan, about)| wanted(plan, about))
        .map(|(plan, about)| (plan.id.clone(), about))
        .collect();
    // A stable sort, so the newest stay first.
    questions.sort_by_key(|(id, about)| (about.why != Why::Started, !watched.contains(id)));
    questions
}

/// Whether the gateway can say something about the plan `id` that the record does not say.
pub(crate) fn is_asked(view: &View, id: &str) -> bool {
    let mut plans = view.fold.plans().iter();
    plans.any(|plan| plan.id == id && about(plan).is_some())
}

/// The fixes of the list, the newest first.
pub(crate) fn rows(view: &View, scope: &Scope, library: &Library, live: &Live, now: u64) -> Value {
    let mut plans: Vec<(&Plan, Shown)> = view
        .fold
        .plans()
        .iter()
        .map(|plan| (plan, Shown::of(plan, said(plan, live), now)))
        .collect();
    plans.sort_by_key(|(plan, _)| Reverse(last(plan).map(|line| line.at.seq)));
    let mut ended = 0;
    plans.retain(|(_, shown)| {
        ended += usize::from(!shown.is_open());
        shown.is_open() || ended <= MOST_ENDED
    });
    let rows = plans.into_iter();
    let rows: Vec<Value> = rows
        .map(|(plan, shown)| row(plan, shown, scope, library, now))
        .collect();
    json!({
        "rows": rows,
        "older": ended.saturating_sub(MOST_ENDED),
        // An open fix asks again when this moves.
        "answers": live.changes,
    })
}

/// The last line that says something about the state. A refusal says nothing, but for a plan that ended
/// with one.
fn last(plan: &Plan) -> Option<&PlanLine> {
    let mut lines = plan.lines.iter().rev();
    let ended = matches!(plan.state, PlanState::NotKept | PlanState::Expired);
    lines.find(|line| ended || line.kind != "refusal")
}

fn seconds(time: &str) -> Option<u64> {
    parse_utc(time).ok()
}

/// What the list and the detail both have.
fn row(plan: &Plan, shown: Shown, scope: &Scope, library: &Library, now: u64) -> Value {
    let expires = seconds(&plan.expires);
    let time = match shown {
        Shown::Expired => expires,
        _ => last(plan).and_then(|line| known_time(seconds(&line.at.time), now)),
    };
    let check = library.check(&plan.check);
    let explanation = check.and_then(|check| check.explanation());
    let (state, group) = shown.names();
    json!({
        "id": plan.id,
        "server": safe(&plan.server),
        "in_scope": scope.get(&plan.server).is_some(),
        "check": safe(&plan.check),
        // The good state, which the fix is for.
        "title": check.map(|check| check.title()),
        "problem": explanation.map(|explanation| &explanation.problem),
        "state": state,
        "group": group,
        "time": time,
        "expires": expires,
        "guard_delay": plan.guard_delay,
    })
}

/// The lines that must be read again for the detail, by `seq`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Needs {
    asked: Option<u64>,
    approved: Option<u64>,
    declined: Option<u64>,
    started: Option<u64>,
    undo: Option<u64>,
    /// The last result of the run of the apply. A result that the gateway found later has no health checks.
    applied: Option<u64>,
    /// The last result of all.
    ended: Option<u64>,
}

/// The detail of the plan `id` at `now`, without what stands only in its lines. `None` when the record
/// does not have the plan.
pub(crate) fn detail(
    view: &View,
    scope: &Scope,
    library: &Library,
    live: &Live,
    id: &str,
    now: u64,
) -> Option<(Value, Needs)> {
    let plans = view.fold.plans();
    let Some(index) = plans.iter().position(|plan| plan.id == id) else {
        // An older line can still have it.
        return (!view.whole).then(|| (json!({"id": id, "not_read_yet": true}), Needs::default()));
    };
    let plan = &plans[index];
    let said = said(plan, live);
    let (shown, says) = (Shown::of(plan, said, now), said.flatten());
    let mut answer = row(plan, shown, scope, library, now);
    answer["now"] = json!(now);
    // Whether the gateway still takes `fix_reverse`. It keeps a failed undo and an unknown end over a
    // restart, and it can have such a plan without a block, for which `plan_show` says that it has none.
    answer["undo"] = json!(match shown {
        Shown::UndoFailed | Shown::Unknown => Some("held"),
        Shown::Kept => Some(match says {
            Some(Says::Applied) => "held",
            Some(Says::Gone) => "lost",
            _ => "not_known",
        }),
        _ => None,
    });
    // What a person can still do, and never the end itself, because the record does not have it.
    answer["missed"] = json!((shown == Shown::Missed).then(|| json!({
        // The record has the fix as kept, and misses its undo.
        "kept": plan.state == PlanState::Applied,
        "undo": matches!(says, Some(Says::Applied | Says::ReverseFailed | Says::Unknown)),
        "settle": says == Some(Says::Unknown),
    })));
    // Only the last one counts: an older one that was undone is not "the last time".
    let mut before = plans[..index].iter().rev().filter(|old| {
        let known = [PlanState::Applied, PlanState::Reversed, PlanState::Failed];
        old.check == plan.check && known.contains(&old.state)
    });
    let before = before.next().filter(|old| old.state == PlanState::Reversed);
    answer["before"] = json!(before.map(|old| {
        let time = last(old).and_then(|line| known_time(seconds(&line.at.time), now));
        json!({"id": old.id, "server": safe(&old.server), "time": time})
    }));
    let seq = |fits: &dyn Fn(&PlanLine) -> bool| {
        let mut lines = plan.lines.iter().rev();
        lines.find(|line| fits(line)).map(|line| line.at.seq)
    };
    let find = |kind: &str, action: &str| {
        seq(&|line| line.kind == kind && (action.is_empty() || line.action == action))
    };
    let needs = Needs {
        asked: find("check", "fix_plan"),
        approved: find("approval", ""),
        declined: find("decline", ""),
        started: find("intent", "apply"),
        undo: find("intent", "reverse"),
        applied: seq(&|line| line.kind == "outcome" && line.action == "apply" && !line.recovered),
        ended: find("outcome", ""),
    };
    Some((answer, needs))
}

impl Needs {
    /// Puts what the lines say into the detail. `read` gives the checked lines from one `seq` to another.
    /// When it cannot read them now, the answer says so and keeps the state. Any other trouble is an
    /// error, and then no state counts.
    pub(crate) fn fill(
        &self,
        answer: &mut Value,
        mut read: impl FnMut(u64, u64) -> Result<Vec<Value>, Trouble>,
    ) -> Result<(), Trouble> {
        let now = answer["now"].as_u64().unwrap_or_default();
        let mut unread = false;
        let mut one = |seq: Option<u64>| -> Result<Value, Trouble> {
            let Some(seq) = seq else {
                return Ok(Value::Null);
            };
            match read(seq, seq) {
                Ok(lines) => Ok(lines.into_iter().next().unwrap_or_default()),
                Err(Trouble::Unreadable(_)) => {
                    unread = true;
                    Ok(Value::Null)
                }
                Err(trouble) => Err(trouble),
            }
        };
        let place = |line: &Value| {
            let time = line["time"].as_str().and_then(seconds);
            json!({"line": line["seq"], "time": known_time(time, now)})
        };
        let text = |value: &Value| value.as_str().map(safe);
        // A person stands only at a line that is their act.
        for (key, seq) in [
            ("asked", self.asked),
            ("approved", self.approved),
            ("declined", self.declined),
        ] {
            let line = one(seq)?;
            if line.is_null() {
                continue;
            }
            answer[key] = place(&line);
            answer[key]["who"] = json!(caller(&line["inputs"]));
            if key == "asked" {
                answer["argument"] = json!(text(&line["outputs"]["plan"]["argument"]));
            }
            if key == "declined" {
                answer[key]["reason"] = json!(text(&line["inputs"]["request"]["reason"]));
            }
        }
        let started = one(self.started)?;
        if !started.is_null() {
            answer["started"] = place(&started);
        }
        let undo = one(self.undo)?;
        if !undo.is_null() {
            answer["undo_started"] = place(&undo);
        }
        let applied = one(self.applied)?;
        let health = applied["outputs"]["health"].as_array();
        let health = health.into_iter().flatten().map(|health| {
            json!({
                "name": text(&health["health"]),
                "argument": text(&health["argument"]),
                "item": text(&health["item"]),
                "passed": health["passed"] == true,
                "reason": text(&health["reason"]),
                "line": applied["seq"],
            })
        });
        answer["health"] = health.collect();
        let ended = one(self.ended)?;
        if !ended.is_null() {
            let by = by(&ended);
            answer["ended"] = place(&ended);
            answer["ended"]["action"] = json!(text(&ended["action"]));
            answer["ended"]["by"] = json!(by);
            let who = (by == Some("person")).then(|| caller(&ended["inputs"]));
            answer["ended"]["who"] = json!(who.flatten());
            answer["ended"]["reason"] = json!(reason(&ended["outputs"]));
            if answer["state"] == "unknown" {
                answer["first"] = json!(first(&ended));
            }
        }
        answer["unread"] = json!(unread);
        Ok(())
    }
}

/// Why a result is not the wanted one. A look for the end has a `reason`. The run of an apply or of an undo
/// has the answer of the executor to each request, with its `error` and often a `detail`.
fn reason(outputs: &Value) -> Option<String> {
    if let Some(reason) = outputs["reason"].as_str() {
        return Some(safe(reason));
    }
    let answers = ["reverse", "apply", "confirm"].map(|step| &outputs[step]);
    let answer = answers.into_iter().find(|answer| answer["ok"] == false)?;
    let error = answer["error"].as_str()?;
    Some(match answer["detail"].as_str() {
        Some(detail) => safe(&format!("{error}: {detail}")),
        None => safe(error),
    })
}

/// Who brought a result, by its own line: a person with an undo, Seawall in the run of the approval, or
/// Seawall when it looked for the end later. A line of an earlier intent never says that.
fn by(ended: &Value) -> Option<&'static str> {
    if ended["outputs"]["recovered"] == true {
        return Some("found");
    }
    match ended["inputs"]["request"]["op"].as_str() {
        Some("fix_reverse") => Some("person"),
        Some("fix_approve") => Some("seawall"),
        _ => None,
    }
}

/// What to do before a `fix_settle`, by the last result of a fix whose end is not known. It follows the
/// table of `seawall fix approve` in docs/agents.md, and "The fix_reverse operation" there.
fn first(ended: &Value) -> &'static str {
    match ended["outputs"]["reason"].as_str() {
        // The undo of a person ran and changed nothing, so it changes nothing again.
        _ if by(ended) == Some("person") => "nothing",
        None | Some("plan_in_use") => "undo",
        Some(_) => "repair",
    }
}
