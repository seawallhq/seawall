//! The fixes, from lines of a record and an answer of the gateway to what the page shows.

use std::collections::BTreeMap;

use checks::Library;
use evidence::{Event, Kind, State};
use serde_json::{Value, json};

use crate::fixes::{about, detail, questions, rows};
use crate::gateway::{About, Says, Why};
use crate::list::Live;
use crate::list_tests::{BAD, CLEAN, HOSTILE, HOUR, NOW, ROOT, Record, time};
use crate::source::Trouble;
use crate::support::{LOGIN, event};

const MINUTE: u64 = 60;

/// One plan of a test, and when it was made.
struct Fix {
    id: String,
    server: &'static str,
    check: &'static str,
    guard_delay: Option<u64>,
    made: u64,
}

impl Fix {
    fn new(n: u64, server: &'static str, made: u64) -> Fix {
        Fix {
            id: format!("p{n:016x}"),
            server,
            check: LOGIN,
            guard_delay: Some(300),
            made,
        }
    }

    /// One line, so many seconds after the plan. `by` is the operation and the user of its request.
    fn line(&self, step: &Step, after: u64) -> Event {
        let Step {
            kind,
            action,
            state,
            by,
            more,
        } = step;
        let plan = json!({
            "plan_id": self.id,
            "check": self.check,
            "argument": null,
            "expires": time(self.made + HOUR),
            "guard_delay": self.guard_delay,
        });
        let mut outputs = match kind {
            Kind::Check => json!({"check": self.check, "reason": null, "plan": plan}),
            Kind::Outcome | Kind::Refusal => json!({"plan_id": self.id}),
            _ => plan,
        };
        let mut inputs = json!({
            "caller": {"uid": 1001, "user": by.1},
            "request": {"op": by.0, "plan_id": self.id},
        });
        for (key, value) in more.as_object().into_iter().flatten() {
            match key.as_str() {
                "why" => inputs["request"]["reason"] = value.clone(),
                _ => outputs[key] = value.clone(),
            }
        }
        let at = time(self.made + after);
        let state = State::from_name(state);
        let server = Some(self.server);
        Event {
            inputs,
            ..event(&at, *kind, action, &self.id, server, outputs, state)
        }
    }
}

struct Step {
    kind: Kind,
    action: &'static str,
    state: &'static str,
    by: (&'static str, &'static str),
    more: Value,
}

fn step(kind: Kind, action: &'static str, state: &'static str, by: &'static str) -> Step {
    let more = Value::Null;
    Step {
        kind,
        action,
        state,
        by: (by, if by == "fix_plan" { "anna" } else { "ben" }),
        more,
    }
}

impl Step {
    fn with(self, more: Value) -> Step {
        Step { more, ..self }
    }
}

fn plan() -> Step {
    step(Kind::Check, "fix_plan", "finding", "fix_plan")
}

fn approve() -> Step {
    step(Kind::Approval, "fix_approve", "", "fix_approve")
}

fn apply() -> Step {
    step(Kind::Intent, "apply", "", "fix_approve")
}

fn health(passed: bool) -> Value {
    json!([
        {"health": "ssh_reconnect", "argument": null, "passed": true, "reason": null,
         "detail": "host key SHA256:x"},
        {"health": "tcp_connect", "argument": "22", "passed": passed,
         "reason": if passed { Value::Null } else { json!("timeout") }, "detail": "10.0.0.7"},
    ])
}

fn applied() -> Step {
    step(Kind::Outcome, "apply", "applied", "fix_approve")
        .with(json!({"apply": {"ok": true}, "health": health(true)}))
}

/// The apply worked, and one health check did not pass.
fn unproved() -> Step {
    step(Kind::Outcome, "apply", "failed", "fix_approve")
        .with(json!({"apply": {"ok": true}, "health": health(false)}))
}

fn ended(action: &'static str, state: &'static str) -> Step {
    step(Kind::Outcome, action, state, "fix_approve")
}

/// The undo that a person asked for.
fn undo() -> Step {
    step(Kind::Intent, "reverse", "", "fix_reverse")
}

/// The result of an undo that a person asked for, with the answer of the executor as the gateway keeps it.
fn undo_ended(state: &'static str) -> Step {
    let answer = match state {
        "reversed" => json!({"ok": true}),
        "failed" => {
            json!({"ok": false, "error": "executor_unreachable", "detail": "connection refused"})
        }
        _ => json!({"ok": false, "error": "helper_refused", "detail": "no saved state"}),
    };
    step(Kind::Outcome, "reverse", state, "fix_reverse").with(json!({"reverse": answer}))
}

/// The apply worked and passed its checks, and no answer to the confirm came.
fn lost_confirm() -> Step {
    let confirm = json!({"ok": false, "error": "executor_no_response", "detail": "closed"});
    step(Kind::Outcome, "apply", "unknown", "fix_approve")
        .with(json!({"apply": {"ok": true}, "health": health(true), "confirm": confirm}))
}

/// The undo that Seawall began by itself.
fn own_undo() -> Step {
    step(Kind::Intent, "reverse", "", "fix_approve")
}

/// The lines of one fix, each a few seconds after the last one.
fn add(record: &mut Record, fix: &Fix, steps: Vec<Step>) {
    let mut after = 0;
    let lines = steps.iter().map(|step| {
        after += match step.kind {
            Kind::Check => 0,
            Kind::Approval | Kind::Decline => 2 * MINUTE,
            Kind::Intent => 1,
            _ => 9,
        };
        fix.line(step, after)
    });
    let lines: Vec<Event> = lines.collect();
    record.add(lines);
}

/// The gateway answers the question that the record has now. The outer `None` says that no answer is sure
/// yet. A plan without a question has an old answer.
fn live(record: &Record, id: &str, said: Option<Option<Says>>) -> Live {
    let mut plans = record.fold.plans().iter();
    let old = About {
        why: Why::Started,
        line: 0,
    };
    let about = plans.find(|plan| plan.id == id).and_then(about);
    Live {
        plans: said
            .map(|says| (id.to_string(), (about.unwrap_or(old), says)))
            .into_iter()
            .collect(),
        ..Live::default()
    }
}

impl Record {
    /// The detail of a fix, with what stands in its lines.
    pub(crate) fn fix_detail(&self, live: &Live, id: &str) -> Option<Value> {
        let library = Library::built_in().unwrap();
        let view = self.view(self.fold.whole());
        let (mut answer, needs) = detail(&view, &self.scope, &library, live, id, NOW)?;
        let read = |from: u64, to: u64| {
            let place = |seq: u64| usize::try_from(seq).unwrap();
            Ok(self.lines[place(from) - 1..place(to)].to_vec())
        };
        needs.fill(&mut answer, read).unwrap();
        Some(answer)
    }
}

/// Each row names what a wrong page says. The record decides, and the answer of the gateway confirms.
#[test]
fn the_record_and_the_gateway_give_the_state_of_a_fix() {
    use Says::{Applied, Gone, Pending, Running, Unknown};
    let waits = || vec![plan()];
    let started = || vec![plan(), approve(), apply()];
    let undoing = || [started(), vec![applied(), undo()]].concat_steps();
    let kept = || [started(), vec![applied()]].concat_steps();
    let after = |step: Step| [started(), vec![step]].concat_steps();
    let recovered =
        |step: Step, reason: Value| after(step.with(json!({"recovered": true, "reason": reason})));
    let failed_undo = || [undoing(), vec![undo_ended("failed")]].concat_steps();
    let nothing_undone = || [undoing(), vec![undo_ended("unknown")]].concat_steps();
    // The lines, the minutes since the plan, the answer, the state and its group, and parts of the detail.
    type Case = (
        &'static str,
        Vec<Step>,
        u64,
        Option<Option<Says>>,
        &'static str,
        &'static str,
        Value,
    );
    let nothing = || json!({"undo": null, "missed": null});
    let cases: Vec<Case> = vec![
        (
            "a waiting plan is not shown",
            waits(),
            5,
            Some(Some(Pending)),
            "waiting",
            "waits",
            nothing(),
        ),
        (
            "a plan that nobody confirmed waits",
            waits(),
            5,
            None,
            "maybe_waits",
            "not_known",
            nothing(),
        ),
        (
            "a plan that the gateway forgot waits",
            waits(),
            5,
            Some(Some(Gone)),
            "forgotten",
            "no_fix",
            nothing(),
        ),
        (
            "a plan that runs already waits",
            waits(),
            5,
            Some(Some(Running)),
            "maybe_waits",
            "not_known",
            nothing(),
        ),
        (
            "a plan waits after its expiry",
            waits(),
            60,
            Some(Some(Pending)),
            "expired",
            "no_fix",
            nothing(),
        ),
        (
            "an approved plan that was never sent runs",
            vec![plan(), approve()],
            5,
            Some(Some(Pending)),
            "waiting",
            "waits",
            nothing(),
        ),
        (
            "a fix that runs has no end",
            started(),
            5,
            Some(Some(Running)),
            "running",
            "runs",
            nothing(),
        ),
        (
            "a started fix waits",
            started(),
            5,
            Some(Some(Pending)),
            "open",
            "no_end",
            nothing(),
        ),
        (
            "a started fix runs, and nobody said so",
            started(),
            5,
            Some(None),
            "open",
            "no_end",
            nothing(),
        ),
        (
            "a fix that started a moment ago has no known end, and nobody was asked yet",
            started(),
            5,
            None,
            "maybe_runs",
            "not_known",
            nothing(),
        ),
        (
            "a started fix never ran",
            started(),
            5,
            Some(Some(Gone)),
            "open",
            "no_end",
            nothing(),
        ),
        (
            "a started fix is kept by the word of the gateway",
            started(),
            5,
            Some(Some(Applied)),
            "missed",
            "no_end",
            json!({"undo": null, "missed": {"kept": false, "undo": true, "settle": false}}),
        ),
        (
            "a settle has nothing to find",
            started(),
            5,
            Some(Some(Says::Reversed)),
            "missed",
            "no_end",
            json!({"missed": {"undo": false, "settle": false}}),
        ),
        (
            "a settle that can help is not named",
            started(),
            5,
            Some(Some(Unknown)),
            "missed",
            "no_end",
            json!({"missed": {"undo": true, "settle": true}}),
        ),
        (
            "an undo that runs is a fix that runs",
            undoing(),
            5,
            Some(Some(Running)),
            "undoing",
            "runs",
            nothing(),
        ),
        (
            "a fix is kept while its undo runs",
            undoing(),
            5,
            Some(None),
            "open",
            "no_end",
            nothing(),
        ),
        (
            "a fix whose proof failed runs on",
            after(unproved()),
            5,
            Some(Some(Running)),
            "undoing",
            "runs",
            nothing(),
        ),
        (
            "an old answer hides the end of the record",
            kept(),
            5,
            Some(Some(Pending)),
            "kept",
            "kept",
            json!({"undo": "not_known"}),
        ),
        (
            "an undo command works",
            kept(),
            5,
            Some(Some(Applied)),
            "kept",
            "kept",
            json!({"undo": "held"}),
        ),
        (
            "a lost undo command works",
            kept(),
            5,
            Some(Some(Gone)),
            "kept",
            "kept",
            json!({"undo": "lost"}),
        ),
        (
            "a fix that the gateway undid stays kept, or a restart is said to bring the undo",
            kept(),
            5,
            Some(Some(Says::Reversed)),
            "missed",
            "no_end",
            json!({"undo": null, "missed": {"kept": true, "undo": false, "settle": false}}),
        ),
        (
            "a fix whose undo failed stays kept",
            kept(),
            5,
            Some(Some(Says::ReverseFailed)),
            "missed",
            "no_end",
            json!({"missed": {"kept": true, "undo": true, "settle": false}}),
        ),
        (
            "a fix whose undo has an unknown end stays kept",
            kept(),
            5,
            Some(Some(Unknown)),
            "missed",
            "no_end",
            json!({"missed": {"kept": true, "undo": true, "settle": true}}),
        ),
        (
            "a fix stays kept while an undo runs that the record misses",
            kept(),
            5,
            Some(Some(Running)),
            "undoing",
            "runs",
            nothing(),
        ),
        (
            "nobody learns why an undo failed, or its text turns the page around",
            [
                undoing(),
                vec![undo_ended("failed").with(json!({"reverse": {
                    "ok": false, "error": "executor_unreachable", "detail": "no\u{202e} socket",
                }}))],
            ]
            .concat_steps(),
            5,
            None,
            "undo_failed",
            "no_end",
            json!({"ended": {"reason": "executor_unreachable: no‹U+202E› socket"}}),
        ),
        (
            "nobody learns why an apply failed",
            after(ended("apply", "failed").with(
                json!({"reason": null, "apply": {"ok": false, "error": "helper_refused"}, "health": []}),
            )),
            5,
            None,
            "not_applied",
            "no_fix",
            json!({"ended": {"reason": "helper_refused"}}),
        ),
        (
            "the health checks go away after a settle, or the lost confirm is not named",
            [
                after(lost_confirm()),
                vec![ended("apply", "unknown")
                    .with(json!({"recovered": true, "reason": "nonce_unreadable"}))],
            ]
            .concat_steps(),
            5,
            None,
            "unknown",
            "no_end",
            json!({"ended": {"reason": "nonce_unreadable", "line": 5}, "first": "repair", "health": [
                {"name": "ssh_reconnect", "passed": true, "line": 4},
                {"name": "tcp_connect", "passed": true, "line": 4},
            ]}),
        ),
        (
            "nobody learns that the confirm was lost",
            after(lost_confirm()),
            5,
            None,
            "unknown",
            "no_end",
            json!({"ended": {"reason": "executor_no_response: closed"}, "first": "undo"}),
        ),
        (
            "a failed undo is lost, because its plan has no block",
            failed_undo(),
            5,
            Some(Some(Gone)),
            "undo_failed",
            "no_end",
            json!({"undo": "held"}),
        ),
        (
            "a fix that is not applied is undone",
            after(ended("apply", "failed")),
            5,
            None,
            "not_applied",
            "no_fix",
            nothing(),
        ),
        (
            "an undo by a person has nobody",
            [undoing(), vec![undo_ended("reversed")]].concat_steps(),
            5,
            None,
            "undone",
            "undone",
            json!({"ended": {"by": "person", "who": "ben"}}),
        ),
        (
            "an undo that changed nothing gets the credit for an end that Seawall found later",
            [
                nothing_undone(),
                vec![ended("reverse", "reversed").with(json!({"recovered": true}))],
            ]
            .concat_steps(),
            5,
            None,
            "undone",
            "undone",
            json!({"ended": {"by": "found", "who": null}}),
        ),
        (
            "an undo by Seawall has a person",
            [
                after(unproved()),
                vec![own_undo(), ended("reverse", "reversed")],
            ]
            .concat_steps(),
            5,
            None,
            "undone",
            "undone",
            json!({"ended": {"by": "seawall", "who": null}, "health": [
                {"name": "ssh_reconnect", "passed": true, "reason": null},
                {"name": "tcp_connect", "argument": "22", "passed": false, "reason": "timeout"},
            ]}),
        ),
        (
            "a plan that the gateway did not keep waits",
            vec![
                plan(),
                step(Kind::Refusal, "fix_plan", "", "fix_plan").with(json!({"reason": "stopped"})),
            ],
            5,
            Some(Some(Pending)),
            "not_made",
            "no_fix",
            nothing(),
        ),
        (
            "an unknown end after an apply has no way out",
            after(ended("apply", "unknown")),
            5,
            None,
            "unknown",
            "no_end",
            json!({"undo": "held", "first": "undo"}),
        ),
        (
            "a plan in use needs a repair",
            after(ended("apply", "unknown").with(json!({"reason": "plan_in_use"}))),
            5,
            None,
            "unknown",
            "no_end",
            json!({"first": "undo"}),
        ),
        (
            "the undo that changed nothing comes again and again",
            nothing_undone(),
            5,
            None,
            "unknown",
            "no_end",
            json!({"first": "nothing"}),
        ),
        (
            "the undo that Seawall began by itself counts as one that a person tried",
            [
                after(unproved()),
                vec![own_undo(), ended("reverse", "unknown")],
            ]
            .concat_steps(),
            5,
            None,
            "unknown",
            "no_end",
            json!({"first": "undo"}),
        ),
        (
            "a settlement that found the plan on the server asks for a settlement",
            recovered(ended("reverse", "unknown"), Value::Null),
            5,
            None,
            "unknown",
            "no_end",
            json!({"first": "undo", "ended": {"by": "found"}}),
        ),
        (
            "a reason of the recovery is not shown",
            recovered(ended("apply", "unknown"), json!("not_in_scope")),
            5,
            None,
            "unknown",
            "no_end",
            json!({"first": "repair", "ended": {"reason": "not_in_scope", "by": "found"}}),
        ),
    ];
    for (fault, steps, minutes, says, state, group, parts) in cases {
        let mut record = Record::new(&["web-01"]);
        let fix = Fix::new(1, "web-01", NOW - minutes * MINUTE);
        add(&mut record, &fix, steps);
        let live = live(&record, &fix.id, says);
        let answer = record.fix_detail(&live, &fix.id).unwrap();
        assert_eq!(
            (&answer["state"], &answer["group"]),
            (&json!(state), &json!(group)),
            "{fault}"
        );
        assert_has(&answer, &parts, fault);
        // The list says the same.
        let library = Library::built_in().unwrap();
        let list = rows(&record.view(true), &record.scope, &library, &live, NOW);
        assert_eq!(list["rows"][0]["state"], state, "{fault}");
    }
}

/// Each row names the false state that an old answer gives for some seconds. The record goes on, and the
/// gateway was not asked again.
#[test]
fn an_old_answer_says_nothing_about_a_new_step() {
    use Says::{Applied, Pending, Running, Unknown};
    let started = || vec![plan(), approve(), apply()];
    let kept = || [started(), vec![applied()]].concat_steps();
    let tried = || [kept(), vec![undo()]].concat_steps();
    type Case = (
        &'static str,
        Vec<Step>,
        Says,
        Vec<Step>,
        &'static str,
        Value,
    );
    let cases: Vec<Case> = vec![
        (
            "the undo of a kept fix has an end that the record misses",
            kept(),
            Applied,
            vec![undo()],
            "maybe_runs",
            json!({"missed": null, "undo": null}),
        ),
        (
            "an approved plan still waits",
            vec![plan()],
            Pending,
            vec![approve()],
            "maybe_waits",
            json!({}),
        ),
        (
            "a fix that started has no known end",
            vec![plan()],
            Pending,
            vec![approve(), apply()],
            "maybe_runs",
            json!({}),
        ),
        (
            "the undo after a missed end is missed too",
            started(),
            Applied,
            vec![undo()],
            "maybe_runs",
            json!({"missed": null}),
        ),
        (
            "a second undo has the end of the first one",
            tried(),
            Unknown,
            vec![undo_ended("unknown"), undo()],
            "maybe_runs",
            json!({"missed": null}),
        ),
        (
            "nobody knows whether Seawall's own undo runs",
            started(),
            Running,
            vec![unproved(), own_undo()],
            "undoing",
            json!({}),
        ),
        (
            "the gateway said already that it can undo the fix",
            started(),
            Running,
            vec![applied()],
            "kept",
            json!({"undo": "not_known"}),
        ),
    ];
    for (fault, before, says, after, state, parts) in cases {
        let fix = Fix::new(1, "web-01", NOW - 5 * MINUTE);
        let mut record = Record::new(&["web-01"]);
        add(&mut record, &fix, before);
        let live = live(&record, &fix.id, Some(Some(says)));
        add(&mut record, &fix, after);
        let answer = record.fix_detail(&live, &fix.id).unwrap();
        assert_eq!(answer["state"], state, "{fault}");
        assert_has(&answer, &parts, fault);
    }
}

/// A server that left the scope file gets a link and a command that the gateway refuses, or a plan
/// without a time to end waits for ever. The page never says "waiting" for a plan of a record that is
/// not read to its first line.
#[test]
fn a_fix_with_a_part_missing_says_so() {
    let mut record = Record::new(&["web-01"]);
    let fix = Fix::new(1, "gone-01", NOW - 5 * MINUTE);
    add(
        &mut record,
        &fix,
        vec![plan().with(json!({"plan": {
            "plan_id": fix.id, "check": "no-such-check",
        }}))],
    );
    let answer = record
        .fix_detail(&live(&record, &fix.id, Some(Some(Says::Pending))), &fix.id)
        .unwrap();
    let parts = json!({"state": "maybe_waits", "in_scope": false, "title": null, "expires": null,
        "guard_delay": null});
    assert_has(&answer, &parts, "a part is missing");
    let other = "p00000000000000ff";
    assert_eq!(record.fix_detail(&Live::default(), other), None);
    record.fold = crate::fold::Fold::of_newest();
    let answer = record.fix_detail(&Live::default(), other).unwrap();
    assert_eq!(answer["not_read_yet"], true);
}

/// A disk that cannot be read now takes the state off the page, or a missing part looks like one that the
/// record does not have. A line that is another one than before still gives an answer.
#[test]
fn a_fix_whose_lines_cannot_be_read_keeps_its_state() {
    let mut record = Record::new(&["web-01"]);
    let fix = Fix::new(1, "web-01", NOW - 5 * MINUTE);
    let unknown = ended("apply", "unknown").with(json!({"reason": "unreachable"}));
    add(&mut record, &fix, vec![plan(), approve(), apply(), unknown]);
    let library = Library::built_in().unwrap();
    let view = record.view(true);
    let live = Live::default();
    let (mut answer, needs) = detail(&view, &record.scope, &library, &live, &fix.id, NOW).unwrap();
    let unreadable = |_, _| Err(Trouble::Unreadable("no".to_string()));
    needs.fill(&mut answer, unreadable).unwrap();
    let parts = json!({"state": "unknown", "unread": true, "health": []});
    assert_has(&answer, &parts, "unreadable");
    for part in ["asked", "ended", "first"] {
        assert_eq!(answer.get(part), None, "{part}");
    }
    let changed = needs.fill(&mut answer, |_, _| Err(Trouble::Reading));
    assert!(changed.is_err());
}

/// "Last time" names an older fix, although a later one was kept.
#[test]
fn only_the_last_fix_for_a_problem_is_the_last_time() {
    let mut record = Record::new(&["web-01"]);
    let start = NOW - 50 * MINUTE;
    let kept = || vec![plan(), approve(), apply(), applied()];
    let undone = [kept(), vec![undo(), undo_ended("reversed")]].concat_steps();
    let fixes = [undone, vec![plan()], kept(), vec![plan()]];
    for (n, steps) in (1..).zip(fixes) {
        add(&mut record, &Fix::new(n, "web-01", start + n), steps);
    }
    let before = |n: u64| {
        let id = format!("p{n:016x}");
        let answer = record.fix_detail(&Live::default(), &id).unwrap();
        answer["before"]["id"].as_str().map(str::to_string)
    };
    assert_eq!(before(3).unwrap(), format!("p{:016x}", 1));
    assert_eq!(before(4), None);
}

/// Every key of `parts` with its value.
fn assert_has(value: &Value, parts: &Value, fault: &str) {
    match parts {
        Value::Object(parts) => {
            for (key, part) in parts {
                assert!(value.get(key).is_some(), "{fault}: no {key} in {value}");
                assert_has(&value[key], part, fault);
            }
        }
        Value::Array(parts) => {
            assert_eq!(value.as_array().map(Vec::len), Some(parts.len()), "{fault}");
            for (index, part) in parts.iter().enumerate() {
                assert_has(&value[index], part, fault);
            }
        }
        _ => assert_eq!(value, parts, "{fault}"),
    }
}

/// The gateway is asked about plans that it cannot say anything new about. Many waiting plans take the place
/// of one that started, or of one that a page has open. The list grows without an end.
#[test]
fn the_newest_and_the_open_fixes_come_first() {
    let mut record = Record::new(&["web-01"]);
    let start = NOW - 50 * MINUTE;
    let done = || vec![plan(), approve(), apply(), applied()];
    for (n, steps) in [
        (1, vec![plan(), approve(), apply()]),
        (2, vec![plan()]),
        (3, done()),
        (4, done()),
    ] {
        add(&mut record, &Fix::new(n, "web-01", start + n), steps);
    }
    add(
        &mut record,
        &Fix::new(5, "web-01", NOW - 2 * HOUR),
        vec![plan()],
    );
    for n in 6..=110 {
        add(&mut record, &Fix::new(n, "web-01", start + n), done());
    }
    let id = |n: u64| format!("p{n:016x}");
    let asked = |watched: &[String]| -> Vec<String> {
        let asked = questions(&record.view(true), watched, NOW);
        asked.into_iter().map(|(id, _)| id).collect()
    };
    assert_eq!(asked(&[id(3)]), [id(1), id(3), id(2)]);
    assert_eq!(asked(&[]), [id(1), id(2)]);
    let library = Library::built_in().unwrap();
    let list = rows(
        &record.view(true),
        &record.scope,
        &library,
        &Live::default(),
        NOW,
    );
    let shown = list["rows"].as_array().unwrap();
    let shown: Vec<&str> = shown
        .iter()
        .map(|row| row["id"].as_str().unwrap())
        .collect();
    assert_eq!((shown.len(), &list["older"]), (102, &json!(8)));
    assert_eq!(
        (shown[0], shown[100], shown[101]),
        (&*id(110), &*id(2), &*id(1))
    );
}

trait Steps {
    fn concat_steps(self) -> Vec<Step>;
}

impl<const N: usize> Steps for [Vec<Step>; N] {
    fn concat_steps(self) -> Vec<Step> {
        self.into_iter().flatten().collect()
    }
}

/// A fix in each state of the page, and what the gateway says about them.
pub(crate) fn every_state() -> (Record, Live) {
    let mut record = Record::new(&[
        "app-01", "app-02", "cache-01", "db-01", "db-02", "log-01", "mail-01", "mail-02",
        "shop-01", "shop-02", "vpn-01", "vpn-02", "web-01", "web-02", "web-03",
    ]);
    let names: Vec<String> = record
        .scope
        .targets
        .iter()
        .map(|t| t.name.clone())
        .collect();
    let clean = ["log-01", "web-03"];
    for hours in [54, 30, 6] {
        let state = |name: &str| {
            if clean.contains(&name) { CLEAN } else { BAD }
        };
        let day: Vec<_> = names.iter().map(|name| (&**name, state(name))).collect();
        record.check(&time(NOW - hours * HOUR), &day);
    }
    let mut says = BTreeMap::new();
    let mut n = 0;
    let mut fix = |server: &'static str, minutes: u64, said: Option<Says>, steps: Vec<Step>| {
        n += 1;
        let mut fix = Fix::new(n, server, NOW - minutes * MINUTE);
        if server == "vpn-02" {
            (fix.guard_delay, fix.check) = (None, ROOT);
        }
        add(&mut record, &fix, steps);
        says.insert(fix.id, said);
    };
    let started = || vec![plan(), approve(), apply()];
    let and = |mut steps: Vec<Step>, more: Vec<Step>| {
        steps.extend(more);
        steps
    };
    let settled = |reason: Value| {
        let found = json!({"recovered": true, "reason": reason});
        and(started(), vec![ended("apply", "unknown").with(found)])
    };
    // The ended ones first, as the record has them.
    fix(
        "log-01",
        47 * 60,
        Some(Says::Applied),
        and(started(), vec![applied()]),
    );
    fix(
        "web-03",
        46 * 60,
        Some(Says::Gone),
        and(started(), vec![applied()]),
    );
    fix(
        "mail-01",
        45 * 60,
        None,
        and(
            started(),
            vec![unproved(), own_undo(), ended("reverse", "reversed")],
        ),
    );
    fix(
        "mail-02",
        44 * 60,
        None,
        and(started(), vec![applied(), undo(), undo_ended("reversed")]),
    );
    let decline = step(Kind::Decline, "fix_decline", "", "fix_decline");
    fix(
        "shop-01",
        43 * 60,
        None,
        vec![plan(), decline.with(json!({"why": HOSTILE[0]}))],
    );
    fix(
        "shop-02",
        42 * 60,
        None,
        and(started(), vec![ended("apply", "failed")]),
    );
    fix("cache-01", 41 * 60, None, vec![plan()]);
    let stopped = step(Kind::Refusal, "fix_plan", "", "fix_plan");
    fix(
        "cache-01",
        40 * 60,
        None,
        vec![plan(), stopped.with(json!({"reason": "stopped"}))],
    );
    fix(
        "db-02",
        39 * 60,
        None,
        and(started(), vec![applied(), undo(), undo_ended("failed")]),
    );
    fix("gone-01", 38 * 60, None, settled(json!("not_in_scope")));
    fix("app-01", 37 * 60, None, settled(Value::Null));
    fix("app-02", 36 * 60, None, settled(json!("nonce_unreadable")));
    fix(
        "db-01",
        35 * 60,
        None,
        and(started(), vec![applied(), undo(), undo_ended("unknown")]),
    );
    fix("web-01", 50, Some(Says::Unknown), started());
    fix("vpn-01", 45, None, started());
    fix("web-02", 40, Some(Says::Gone), vec![plan()]);
    fix("log-01", 35, None, vec![plan()]);
    fix("mail-01", 30, Some(Says::Pending), vec![plan()]);
    fix("vpn-02", 25, Some(Says::Pending), vec![plan()]);
    fix("shop-02", 6, Some(Says::Running), started());
    fix(
        "mail-02",
        5,
        Some(Says::Running),
        and(started(), vec![unproved(), own_undo()]),
    );
    // Its first line came a moment ago, so no answer is sure yet.
    fix("cache-01", 4, None, started());
    let plans = record.fold.plans();
    let newest = plans.last().unwrap().id.clone();
    let asked = plans
        .iter()
        .filter_map(|plan| Some((plan.id.clone(), (about(plan)?, says[&plan.id]))))
        .filter(|(id, _)| *id != newest);
    let live = Live {
        plans: asked.collect(),
        changes: 1,
        ..Live::default()
    };
    (record, live)
}
