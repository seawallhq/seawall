//! Tests of the fold: the states of servers, the lanes, and the plans.

mod support;

use std::path::Path;
use std::sync::Arc;

use checks::Library;
use evidence::{Event, Kind, State, Writer, ZERO_FINGERPRINT, read_chain};
use gateway::report::Scanner;
use protocol::plan_block::parse_utc;
use serde_json::{Value, json};
use support::{
    LOGIN, ROOT, TempDir, append, complete, event, identity, plan, planned, result, run, whole,
};
use web::{Answer, Fold, PlanState, Server, Source, Word};

const TIME: &str = "2026-12-20T12:00:00Z";

/// The record lines of these events, with `seq` from 1.
fn lines(events: &[Event]) -> Vec<Value> {
    let line = |(i, event): (usize, &Event)| {
        serde_json::from_str(&event.to_line(i as u64 + 1, ZERO_FINGERPRINT)).unwrap()
    };
    events.iter().enumerate().map(line).collect()
}

fn fold(events: &[Event]) -> Fold {
    let mut fold = Fold::default();
    for line in lines(events) {
        fold.line(&line);
    }
    fold
}

/// The state of web-1 with the profile `strict` this many seconds after `TIME`.
fn server(fold: &Fold, after: u64) -> Server {
    let now = parse_utc(TIME).unwrap() + after;
    match fold.server("web-1", "strict", &identity("web-1"), now) {
        Answer::Known(server) => server,
        Answer::NotReadYet => panic!("the fold is whole"),
    }
}

/// A complete run on web-1 with `beside` before the `complete` line.
fn run_with(corr: &str, checks: &[(&str, &str)], beside: &[Event]) -> Vec<Event> {
    let mut events = complete(TIME, corr, "web-1", checks);
    let end = events.pop().unwrap();
    events.extend_from_slice(beside);
    events.push(end);
    events
}

/// The start of a re-test and its lines for these checks on web-1.
fn retest(corr: &str, checks: &[(&str, &str)]) -> Vec<Event> {
    let mut events = vec![run(TIME, "retest", corr, "started", "", &["web-1"])];
    let line = |(check, state): &(&str, &str)| result(TIME, "retest", corr, "web-1", check, state);
    events.extend(checks.iter().map(line));
    events
}

/// The fault: each check keeps its own copy of the paths of a scan, so a run with other containers adds one
/// for each check.
#[test]
fn the_checks_of_a_scan_share_its_left_out_folders() {
    let mut fold = Fold::default();
    let mut events = complete(TIME, "r1", "web-1", &[(LOGIN, "clean"), (ROOT, "clean")]);
    for event in &mut events[1..3] {
        event.outputs["results"] =
            json!([{"fact": "scan", "argument": "/srv", "scan": {"left_out": []}}]);
    }
    lines(&events).iter().for_each(|line| fold.line(line));
    let lanes = fold.lanes("web-1", "strict", &identity("web-1")).unwrap();
    let of = |check: &str| &lanes.checks[check][0].left_out;
    assert!(!of(LOGIN).is_empty() && Arc::ptr_eq(of(LOGIN), of(ROOT)));
}

/// F1. The fault that only this test finds: the page and `seawall report` differ.
#[test]
fn the_report_of_the_fold_is_the_answer_of_the_operation() {
    let mut events = complete(TIME, "r1", "web-1", &[(LOGIN, "finding"), (ROOT, "clean")]);
    events.extend(complete(TIME, "r2", "web-2", &[(LOGIN, "clean")]));
    let mut stopped = complete(TIME, "r3", "web-1", &[(LOGIN, "clean")]);
    stopped.pop();
    stopped.push(run(TIME, "check", "r3", "stopped", "strict", &["web-1"]));
    events.extend(stopped);
    for (corr, phase) in [("r4", "started"), ("r4", "complete")] {
        events.push(run(TIME, "check", corr, phase, "baseline", &["web-1"]));
    }
    let mut elsewhere = complete(TIME, "r5", "web-3", &[(LOGIN, "clean")]);
    elsewhere[0].outputs["hosts"]["web-3"]["port"] = json!(2222);
    events.extend(elsewhere);
    events.push(run(TIME, "check", "r6", "started", "strict", &["web-4"]));
    events.push(whole(
        TIME,
        "check",
        "r6",
        "web-4",
        "refused",
        "host_key_mismatch",
    ));
    events.push(run(TIME, "check", "r6", "complete", "strict", &["web-4"]));
    events.extend(retest("t1", &[(LOGIN, "clean")]));

    let tmp = TempDir::new();
    let dir = tmp.record();
    append(&mut Writer::open(&dir, 2000).unwrap(), &events);
    let mut source = Source::open(&dir);
    while source.advance(parse_utc(TIME).unwrap()) {}
    let library = Library::built_in().unwrap();
    let servers = || {
        ["web-1", "web-2", "web-3", "web-4", "web-5"]
            .into_iter()
            .flat_map(|name| ["strict", "baseline"].map(|profile| (name, profile, identity(name))))
    };
    let mut scanner = Scanner::default();
    read_chain(&dir, |line| scanner.line(&line)).unwrap();
    let expected = scanner.finish(servers(), &library);
    assert_eq!(
        source.view().unwrap().fold.report(servers(), &library),
        expected
    );
    let findings = |i: usize| expected.0[i]["findings"].as_array().unwrap().len();
    assert_eq!((findings(0), findings(2)), (1, 0));
}

/// F2. The fault that only this test finds: old or unknown is shown as clean, or a problem
/// disappears.
#[test]
fn a_server_has_the_word_of_its_worst_line() {
    const HOURS_36: u64 = 36 * 60 * 60;
    let words = [
        (vec![(LOGIN, "clean"), (ROOT, "clean")], Word::Clean),
        (
            vec![(LOGIN, "clean"), (ROOT, "not_checked")],
            Word::NotChecked,
        ),
        (
            vec![(LOGIN, "check_failed"), (ROOT, "not_checked")],
            Word::CheckFailed,
        ),
        (
            vec![(LOGIN, "check_failed"), (ROOT, "finding")],
            Word::Problem,
        ),
        (vec![], Word::NotChecked),
    ];
    for (checks, word) in words {
        let on_time = fold(&complete(TIME, "r1", "web-1", &checks));
        assert_eq!(server(&on_time, HOURS_36).word, word, "{checks:?}");
        let old = server(&on_time, HOURS_36 + 1);
        assert!(old.old);
        let clean = word == Word::Clean;
        assert_eq!(
            old.word,
            if clean { Word::NotChecked } else { word },
            "{checks:?}"
        );
        assert_eq!(old.clean_until, clean.then(|| TIME.to_string()));

        // A run after now: 5 minutes are the difference of two clocks, and more is no time of a run.
        for (time, ahead) in [
            ("2026-12-20T12:05:00Z", false),
            ("2026-12-20T12:05:01Z", true),
        ] {
            let run = server(&fold(&complete(time, "r1", "web-1", &checks)), 0);
            assert_eq!(run.old, ahead, "{checks:?} {time}");
            let own = if ahead && clean {
                Word::NotChecked
            } else {
                word
            };
            assert_eq!(run.word, own, "{checks:?} {time}");
            assert_eq!(run.clean_until, None, "{checks:?} {time}");
            assert_eq!(run.checked.as_deref(), Some(time));
        }
    }
    for (state, word) in [
        ("refused", Word::CheckFailed),
        ("check_failed", Word::CheckFailed),
        ("not_checked", Word::NotChecked),
    ] {
        let gate = whole(TIME, "check", "r1", "web-1", state, "unreachable");
        assert_eq!(
            server(&fold(&run_with("r1", &[], &[gate])), 0).word,
            word,
            "{state}"
        );
    }
    let mut odd = complete(TIME, "r1", "web-1", &[(LOGIN, "clean")]);
    odd[2].time = "yesterday".to_string();
    let odd = server(&fold(&odd), 0);
    assert_eq!((odd.word, odd.clean_until), (Word::NotChecked, None));
    assert_eq!(server(&Fold::default(), 0).checked, None);

    // A re-test after the run, of the same machine and of another one under the same name.
    for (run_state, retest_state, word) in [
        ("finding", "clean", Word::Clean),
        ("clean", "finding", Word::Problem),
    ] {
        let run = complete(TIME, "r1", "web-1", &[(LOGIN, run_state)]);
        let own = server(&fold(&run), 0).word;
        let test = retest("t1", &[(LOGIN, retest_state), (ROOT, "finding")]);
        let both = [run.clone(), test.clone()].concat();
        assert_eq!(server(&fold(&both), 0).word, word, "{retest_state}");
        // An older re-test says nothing.
        let before = [test.clone(), run.clone()].concat();
        assert_eq!(server(&fold(&before), 0).word, own, "{retest_state}");
        // An old server names no clean day when the run had a finding, or when it has one now.
        let old = server(&fold(&both), HOURS_36 + 1);
        let clean = word == Word::Clean;
        let old_word = if clean { Word::NotChecked } else { word };
        assert_eq!(old.word, old_word, "{retest_state}");
        assert_eq!(old.clean_until, None, "{retest_state}");
        let mut other = test;
        other[0].outputs["hosts"]["web-1"]["host_key"] = json!("SHA256:b");
        let both = [run, other].concat();
        assert_eq!(server(&fold(&both), 0).word, own, "{retest_state}");

        // Beside the run, the higher line of the two gives the state.
        let checks = [(LOGIN, run_state)];
        let test = retest("t1", &[(LOGIN, retest_state)]);
        let after = fold(&run_with("r1", &checks, &test));
        assert_eq!(server(&after, 0).word, word, "{retest_state}");
        assert_eq!(server(&after, 0).lines.seqs[LOGIN], 4);
        let mut events = run_with("r1", &checks, &[]);
        events.splice(1..1, test);
        assert_eq!(server(&fold(&events), 0).word, own, "{retest_state}");
    }
}

/// F2, for a check that did not run because of its requirement: only a line of its own makes it
/// clean.
#[test]
fn a_clean_requirement_makes_no_check_clean_that_did_not_run() {
    let waits = |action: &str, corr: &str| {
        let mut line = result(TIME, action, corr, "web-1", ROOT, "not_checked");
        line.outputs["reason"] = json!("requirement_not_met");
        line.outputs["requirement"] = json!(LOGIN);
        line
    };
    let word = |events: &[Event]| server(&fold(events), 0).word;
    let mut events = run_with("r1", &[(LOGIN, "finding")], &[waits("check", "r1")]);
    assert_eq!(word(&events), Word::Problem);
    events.extend(retest("t1", &[(LOGIN, "clean")]));
    assert_eq!(word(&events), Word::NotChecked);
    events.extend(retest("t2", &[(ROOT, "clean")]));
    assert_eq!(word(&events), Word::Clean);
    // A re-test that could not run the check, after a run in which both were clean.
    let mut events = complete(TIME, "r1", "web-1", &[(LOGIN, "clean"), (ROOT, "clean")]);
    events.extend(retest("t1", &[]));
    events.push(waits("retest", "t1"));
    assert_eq!(word(&events), Word::NotChecked);
}

/// The spans of `LOGIN` as the first and last `seq` of each with its state, and the `seq` of each
/// try.
fn lane(events: &[Event]) -> (Vec<(u64, u64, State)>, Vec<u64>) {
    let fold = fold(events);
    let lanes = fold.lanes("web-1", "strict", &identity("web-1")).unwrap();
    let state = |s: &web::Span| State::from_name(s.state.as_str()).unwrap();
    let spans = lanes.checks[LOGIN].iter();
    (
        spans.map(|s| (s.first.seq, s.last.seq, state(s))).collect(),
        lanes.tries.iter().map(|t| t.at.seq).collect(),
    )
}

/// F3. The fault that only this test finds: unknown time is filled, a failed try disappears, or a
/// newer line stands before an older one.
#[test]
fn the_lanes_fill_no_unknown_time() {
    use State::{Clean, Finding};
    let ok = |corr: &str| complete(TIME, corr, "web-1", &[(LOGIN, "clean")]);
    let bad = |corr: &str| complete(TIME, corr, "web-1", &[(LOGIN, "finding")]);
    let gate = |action: &str, corr: &str, state: &str| {
        whole(TIME, action, corr, "web-1", state, "unreachable")
    };
    let mut stopped = bad("r2");
    stopped.pop();
    stopped.push(run(TIME, "check", "r2", "stopped", "strict", &["web-1"]));
    let cases = [
        (
            "the same",
            [ok("r1"), ok("r2")].concat(),
            vec![(2, 5, Clean)],
            vec![],
        ),
        (
            "a change",
            [ok("r1"), bad("r2"), ok("r3")].concat(),
            vec![(2, 2, Clean), (5, 5, Finding), (8, 8, Clean)],
            vec![],
        ),
        (
            "a stopped run",
            [ok("r1"), stopped, ok("r3")].concat(),
            vec![(2, 8, Clean)],
            vec![],
        ),
        (
            "a refused try",
            [
                ok("r1"),
                run_with("r2", &[], &[gate("check", "r2", "refused")]),
                ok("r3"),
            ]
            .concat(),
            vec![(2, 2, Clean), (8, 8, Clean)],
            vec![5],
        ),
        (
            "a failed try of a re-test",
            [
                ok("r1"),
                retest("t1", &[]),
                vec![gate("retest", "t1", "check_failed")],
                ok("r3"),
            ]
            .concat(),
            vec![(2, 2, Clean), (7, 7, Clean)],
            vec![5],
        ),
        (
            // The target line comes before the check lines of its run.
            "a target line of a run with a line of the check",
            {
                let mut run = ok("r2");
                run.insert(1, gate("check", "r2", "not_checked"));
                [ok("r1"), run].concat()
            },
            vec![(2, 6, Clean)],
            vec![5],
        ),
        (
            "a target line of a re-test with a line of the check",
            {
                let mut test = retest("t1", &[(LOGIN, "clean")]);
                test.insert(1, gate("retest", "t1", "not_checked"));
                [ok("r1"), test].concat()
            },
            vec![(2, 6, Clean)],
            vec![5],
        ),
        (
            "a target line of a re-test after its line of the check",
            [
                ok("r1"),
                retest("t1", &[(LOGIN, "clean")]),
                vec![gate("retest", "t1", "not_checked")],
                ok("r3"),
            ]
            .concat(),
            vec![(2, 8, Clean)],
            vec![6],
        ),
        (
            "a complete run without the check",
            [
                ok("r1"),
                complete(TIME, "r2", "web-1", &[(ROOT, "clean")]),
                ok("r3"),
            ]
            .concat(),
            vec![(2, 2, Clean), (8, 8, Clean)],
            vec![],
        ),
        (
            "a re-test beside a run, after its line",
            [
                ok("r1"),
                run_with(
                    "r2",
                    &[(LOGIN, "clean")],
                    &retest("t1", &[(LOGIN, "finding")]),
                ),
            ]
            .concat(),
            vec![(2, 5, Clean), (7, 7, Finding)],
            vec![],
        ),
        (
            "a re-test beside a run, before its line",
            {
                let mut run = ok("r2");
                run.splice(1..1, retest("t1", &[(LOGIN, "finding")]));
                [ok("r1"), run].concat()
            },
            vec![(2, 2, Clean), (6, 6, Finding), (7, 7, Clean)],
            vec![],
        ),
        (
            "a re-test beside the first run",
            run_with(
                "r1",
                &[(LOGIN, "clean")],
                &retest("t1", &[(LOGIN, "finding")]),
            ),
            vec![(2, 2, Clean), (4, 4, Finding)],
            vec![],
        ),
        (
            "a re-test and its failed try before the first run",
            [
                retest("t1", &[(LOGIN, "finding")]),
                vec![gate("retest", "t1", "check_failed")],
                ok("r1"),
            ]
            .concat(),
            vec![(2, 2, Finding), (5, 5, Clean)],
            vec![3],
        ),
        (
            "a re-test before the first run of a new profile",
            [
                vec![
                    run(TIME, "check", "r0", "started", "baseline", &["web-1"]),
                    run(TIME, "check", "r0", "complete", "baseline", &["web-1"]),
                ],
                retest("t1", &[(LOGIN, "finding")]),
                ok("r1"),
            ]
            .concat(),
            vec![(4, 4, Finding), (6, 6, Clean)],
            vec![],
        ),
    ];
    for (name, events, spans, tries) in cases {
        assert_eq!(lane(&events), (spans, tries), "{name}");
    }
    // A re-test counts at once, also while a run of `check` is open.
    let mut open = [ok("r1"), bad("r2")].concat();
    open.pop();
    open.extend(retest("t1", &[(LOGIN, "clean")]));
    assert_eq!(lane(&open), (vec![(2, 7, Clean)], vec![]));
}

/// F4. The fault that only this test finds: a fix is shown as kept or undone without its line, a
/// refused request changes the state of a fix, or a line makes a plan that never was.
#[test]
fn a_plan_has_the_state_of_its_last_line() {
    let record = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runs/signed-plans");
    let mut signed = Fold::default();
    read_chain(record, |line| signed.line(&line)).unwrap();
    assert_eq!(signed.plans().len(), 12);
    for plan in signed.plans() {
        assert_eq!(plan.state, PlanState::Reversed);
        assert_eq!(plan.lines.len(), 6);
        assert!(!plan.server.is_empty() && !plan.check.is_empty() && !plan.expires.is_empty());
    }

    let line = |kind, action, outputs, state| {
        event(TIME, kind, action, "p1", Some("web-1"), outputs, state)
    };
    let made = || planned(TIME, "p1", "web-1");
    let approval = || line(Kind::Approval, "fix_approve", plan("p1"), None);
    let intent = |action| line(Kind::Intent, action, plan("p1"), None);
    let ended = |action, state| line(Kind::Outcome, action, json!({}), Some(state));
    let refusal =
        |action, reason: &str| line(Kind::Refusal, action, json!({ "reason": reason }), None);
    let mut ran = ended("apply", State::Failed);
    ran.outputs = json!({ "apply": { "ok": true } });
    let applied = || ended("apply", State::Applied);
    let declined = || line(Kind::Decline, "fix_decline", plan("p1"), None);
    let cases = [
        (vec![made()], PlanState::Planned),
        (vec![made(), approval()], PlanState::Approved),
        (vec![intent("apply")], PlanState::Applying),
        (vec![made(), applied()], PlanState::Applied),
        (
            vec![made(), ended("apply", State::Failed)],
            PlanState::Failed,
        ),
        (vec![made(), ran], PlanState::ReverseDue),
        (
            vec![made(), ended("apply", State::Unknown)],
            PlanState::Unknown,
        ),
        (
            vec![made(), applied(), intent("reverse")],
            PlanState::Reversing,
        ),
        (
            vec![made(), ended("reverse", State::Failed)],
            PlanState::ReverseFailed,
        ),
        (
            vec![made(), ended("reverse", State::Unknown)],
            PlanState::Unknown,
        ),
        (
            vec![made(), applied(), ended("apply", State::WatchFailed)],
            PlanState::Unknown,
        ),
        (
            vec![made(), applied(), ended("reverse", State::NotStarted)],
            PlanState::Unknown,
        ),
        (
            vec![
                made(),
                applied(),
                refusal("fix_approve", "plan_not_pending"),
            ],
            PlanState::Applied,
        ),
        (
            vec![made(), applied(), refusal("fix_approve", "plan_expired")],
            PlanState::Applied,
        ),
        (
            vec![made(), applied(), refusal("fix_reverse", "busy")],
            PlanState::Applied,
        ),
        (
            vec![made(), refusal("fix_approve", "signature_invalid")],
            PlanState::Planned,
        ),
        (
            vec![made(), refusal("fix_approve", "stopped")],
            PlanState::Planned,
        ),
        (
            vec![made(), refusal("fix_plan", "stopped")],
            PlanState::NotKept,
        ),
        (
            vec![made(), refusal("fix_approve", "plan_expired")],
            PlanState::Expired,
        ),
        (
            vec![made(), refusal("fix_decline", "plan_expired")],
            PlanState::Expired,
        ),
        (vec![made(), approval(), declined()], PlanState::Declined),
        (
            vec![
                made(),
                declined(),
                refusal("fix_approve", "plan_not_pending"),
            ],
            PlanState::Declined,
        ),
    ];
    for (events, state) in cases {
        let fold = fold(&events);
        let plan = &fold.plans()[0];
        assert_eq!(plan.state, state, "{events:?}");
        assert_eq!((plan.check.as_str(), plan.guard_delay), (LOGIN, Some(120)));
        let last = events.last().unwrap();
        let reason = last.outputs["reason"].as_str();
        assert_eq!(plan.lines.len(), events.len());
        assert_eq!(plan.lines.last().unwrap().reason.as_deref(), reason);
    }

    let mut domains = intent("run");
    domains.outputs = json!({ "domains": ["example.org"] });
    let none = [
        refusal("fix_approve", "unknown_plan"),
        domains,
        ended("run", State::Completed),
        refusal("domain_daily", "run_in_progress"),
    ];
    assert!(fold(&none).plans().is_empty());
}

/// F5. The fault that only this test finds: the values of a server stay in memory.
#[test]
fn the_fold_holds_no_value_that_was_read() {
    let tmp = TempDir::new();
    let dir = tmp.record();
    let mut events = complete(TIME, "r1", "web-1", &[(LOGIN, "finding")]);
    let read = json!({ "fact": "sshd_config", "argument": null, "value": "read-value" });
    events.insert(
        1,
        event(TIME, Kind::Read, "check", "r1", Some("web-1"), read, None),
    );
    events.push(planned(TIME, "p1", "web-1"));
    append(&mut Writer::open(&dir, 1 << 20).unwrap(), &events);
    let mut source = Source::open(&dir);
    while source.advance(parse_utc(TIME).unwrap()) {}
    assert!(!format!("{source:?}").contains("read-value"));
    let lines = source.lines(2, 3).unwrap();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["outputs"]["value"], "read-value");
    assert_eq!(lines[1]["outputs"]["results"][0]["value"], "read-value");
}
