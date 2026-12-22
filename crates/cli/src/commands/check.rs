//! `check`: starts a run of checks in the gateway and follows it through `status` until it ends,
//! then prints one line for each result.
//!
//! The gateway answers `check` at once with the run's `corr`. The command prints `run: <corr>`,
//! asks `status` of the run at once and then every 2 seconds, and prints each target's line as
//! the target is done. When the run has ended, it asks the results of each target that was
//! checked, also in part, and prints them as `<target> <check> <state> [<reason>]`. It exits with the run's
//! `exit`, which the gateway computes. With `--json`, it prints only the one JSON object at the
//! end. An interrupted command line leaves the run going, and `seawall status --run <corr>`
//! follows it again.

use std::collections::BTreeSet;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use gateway::limits::RETEST_MAX_RESPONSE;
use serde_json::{Map, Value};

use crate::commands::status::{RunStatus, run_status, target_text};
use crate::gateway::{Limits, ask_map, refusal, str_of, string_or_null, with_reason};
use crate::output::Outcome;

/// `retest`, which answers when its checks are done and makes one call for each read: 20 targets at
/// 110 calls of 30 seconds each, 3300 seconds, plus a minute. The calls of a target are the gate,
/// `os_release` and each read of the library once. The gateway crate gives the size, from the values
/// of the library. The test `the_retest_limits_hold_every_read_of_the_library` fails when the
/// library outgrows them. The timeout of packaging/seawall-retest.service is a minute longer.
pub(crate) const CHECK_LIMITS: Limits = Limits {
    read_timeout: Duration::from_secs(66060),
    max_response: RETEST_MAX_RESPONSE,
    timeout_hint: "The gateway can still be checking: seawall status shows the states that the \
                   gateway has written so far",
};

/// The `check` request, which the gateway answers as soon as the run has started.
const START_LIMITS: Limits = Limits {
    read_timeout: Duration::from_secs(60),
    max_response: 1024 * 1024,
    timeout_hint: "The gateway can still have started the run",
};

/// The pause between two `status` requests of a run.
const POLL: Duration = Duration::from_secs(2);

/// The longest time one target of a run can take: the largest `check_deadline_seconds`.
const TARGET_BOUND: Duration = Duration::from_secs(3600);

/// The time that the command follows a run beyond the bound of its targets.
const FOLLOW_MARGIN: Duration = Duration::from_secs(120);

/// How long the command follows a run of `targets` targets before it gives up: each target at
/// the largest check deadline, plus a margin. The run cannot go on longer unless the gateway is
/// stuck.
fn follow_bound(targets: usize) -> Duration {
    TARGET_BOUND * u32::try_from(targets).unwrap_or(u32::MAX) + FOLLOW_MARGIN
}

pub(crate) fn check(
    socket: &Path,
    target: Option<&str>,
    profile: Option<&str>,
    as_json: bool,
) -> Outcome {
    check_within(socket, target, profile, as_json, POLL, follow_bound)
}

/// `check` with the pause between two `status` requests and the bound of a run of a number of
/// targets given, so that a test can pass short ones.
fn check_within(
    socket: &Path,
    target: Option<&str>,
    profile: Option<&str>,
    as_json: bool,
    poll: Duration,
    bound: impl Fn(usize) -> Duration,
) -> Outcome {
    let mut request = Map::new();
    request.insert("op".into(), Value::from("check"));
    if let Some(name) = target {
        request.insert("target".into(), Value::from(name));
    }
    if let Some(name) = profile {
        request.insert("profile".into(), Value::from(name));
    }
    let (corr, targets) = match ask_map(socket, request, &START_LIMITS).and_then(started) {
        Ok(started) => started,
        Err(outcome) => return outcome,
    };
    let bound = bound(targets);
    let give_up = Instant::now() + bound;
    if !as_json {
        println!("run: {corr}");
    }
    let mut printed = BTreeSet::new();
    let status = loop {
        let status = match run_status(socket, &corr, None) {
            Ok(status) => status,
            Err(outcome) => return lost(outcome, &corr, false),
        };
        let running = status.state() == "running";
        for item in status.targets() {
            let name = str_of(item.get("target")).to_string();
            let progress = str_of(item.get("progress"));
            let done = progress == "done" || !running;
            if done && printed.insert(name) && !as_json {
                println!("{}", target_text(item));
            }
        }
        if !running {
            break status;
        }
        if Instant::now() >= give_up {
            let detail = format!("the run did not end within {} seconds", bound.as_secs());
            return lost(Outcome::failure("run_timeout", detail, None), &corr, false);
        }
        thread::sleep(poll);
    };
    let mut results = Vec::new();
    for item in status.targets() {
        if !matches!(str_of(item.get("progress")), "done" | "partial") {
            continue;
        }
        match run_status(socket, &corr, Some(str_of(item.get("target")))) {
            Ok(result) => results.push(result),
            Err(outcome) => return lost(outcome, &corr, true),
        }
    }
    finish(&corr, status, &results)
}

/// The `corr` and the number of targets of the answer to `check`, or the outcome of a refusal.
/// A refusal `run_in_progress` names the run that is going, so the text says how to follow it.
fn started(response: Map<String, Value>) -> Result<(String, usize), Outcome> {
    if let Some(mut outcome) = refusal(&response, "check") {
        if response.get("error").and_then(Value::as_str) == Some("run_in_progress")
            && let Some(corr) = response.get("corr").and_then(Value::as_str)
        {
            outcome.error_text = Some(format!(
                "check refused: run_in_progress: the run {corr} is going. \
                 seawall status --run {corr} follows it"
            ));
        }
        return Err(outcome);
    }
    let targets = response
        .get("targets")
        .and_then(Value::as_array)
        .map(Vec::len);
    match (response.get("corr").and_then(Value::as_str), targets) {
        (Some(corr), Some(targets)) if !corr.is_empty() => Ok((corr.to_string(), targets)),
        _ => Err(Outcome::failure(
            "bad_response",
            "the answer to check has no corr or no targets array".into(),
            None,
        )),
    }
}

/// The outcome of a `status` request that failed while the command followed a run, or of a run
/// that did not end in time: its error and the run's `corr`. `ended` says that an earlier answer
/// gave the end of the run. Before that, only an unreachable gateway and a timeout leave it open
/// whether the run goes on. Any other error is an answer of the gateway.
fn lost(mut outcome: Outcome, corr: &str, ended: bool) -> Outcome {
    outcome.json.insert("corr".into(), Value::from(corr));
    let text = outcome.error_text.take().unwrap_or_default();
    let error = str_of(outcome.json.get("error"));
    let run = if ended {
        format!("The run {corr} has ended: seawall status --run {corr} shows it")
    } else if matches!(error, "gateway_unreachable" | "run_timeout") {
        format!("The run can still be going: seawall status --run {corr} follows it")
    } else {
        format!("The run is {corr}")
    };
    outcome.error_text = Some(format!("{text}. {run}"));
    outcome
}

/// The outcome of a run that has ended: the lines of each target in today's form, the run's
/// state and `exit`, and the latest fingerprint. A run that did not complete says so on
/// standard error.
fn finish(corr: &str, status: RunStatus, results: &[RunStatus]) -> Outcome {
    let mut lines = Vec::new();
    let mut entries = Vec::new();
    let mut fingerprint = status.fingerprint();
    for result in results {
        for entry in result.lines() {
            lines.push(check_line(entry));
            entries.push(entry.clone());
        }
        fingerprint = result.fingerprint().or(fingerprint);
    }
    let state = status.state().to_string();
    let code = status.exit();
    let mut json = Map::new();
    json.insert("ok".into(), Value::Bool(true));
    json.insert("corr".into(), Value::from(corr));
    json.insert("state".into(), Value::from(state.as_str()));
    json.insert("exit".into(), Value::from(code));
    json.insert("targets".into(), Value::from(status.targets().to_vec()));
    json.insert("lines".into(), Value::from(entries));
    Outcome {
        json,
        lines,
        error_text: (state != "complete").then(|| format!("the run {corr} is {state}")),
        fingerprint,
        code,
    }
}

/// The text line of an entry of `lines` in a `check`, `status` or `fix_plan` response:
/// `<target> <check> <state> [<reason>]`.
pub(crate) fn check_line(item: &Value) -> String {
    let name = str_of(item.get("target"));
    // A gate entry has no check id. `-` keeps four columns and is never a check id.
    let check = item.get("check").and_then(Value::as_str).unwrap_or("-");
    let state = str_of(item.get("state"));
    with_reason(format!("{name} {check} {state}"), item)
}

/// An entry of `lines` in a `check` response. `results` is passed through and not checked.
pub(crate) fn check_check_item(item: &Value) -> Result<(), String> {
    let Value::Object(item) = item else {
        return Err("a line is not a JSON object".into());
    };
    if !item.get("target").is_some_and(Value::is_string)
        || !item.get("state").is_some_and(Value::is_string)
    {
        return Err("a line has no string target or state".into());
    }
    if !item
        .get("check")
        .is_some_and(|c| c.is_string() || c.is_null())
    {
        return Err("a line's check is not a string or null".into());
    }
    if !string_or_null(item, "reason") {
        return Err("a line's reason is not a string or null".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;

    use checks::{Fact, Library};
    use gateway::read::CALL_TIMEOUT;

    use crate::commands::status::{STATUS_LIMITS, parse_run_status};

    const FP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const FP2: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    /// The limit of `retest` is the longest run of the gateway, plus a minute.
    #[test]
    fn the_retest_limit_covers_the_gateway() {
        use gateway::limits::{CALL_SECONDS, RETEST_CALLS, TARGETS};
        let longest = TARGETS * RETEST_CALLS * CALL_SECONDS + 60;
        assert_eq!(CHECK_LIMITS.read_timeout, Duration::from_secs(longest));
    }

    fn status(state: &str, exit: u8, targets: &str) -> RunStatus {
        parse_run_status(
            format!(
                r#"{{"ok":true,"corr":"r1","state":"{state}","exit":{exit},"targets":[{targets}],"fingerprint":"{FP}"}}"#
            )
            .as_bytes(),
        )
        .unwrap()
    }

    fn results(target: &str, lines: &str) -> RunStatus {
        parse_run_status(
            format!(
                r#"{{"ok":true,"corr":"r1","state":"complete","exit":1,"targets":[],"target":"{target}","lines":[{lines}],"fingerprint":"{FP2}"}}"#
            )
            .as_bytes(),
        )
        .unwrap()
    }

    const WEB: &str = r#"{"target":"web-1","profile":"baseline","progress":"done","counts":{"clean":1,"finding":1,"check_failed":1,"not_checked":0,"refused":0},"gate":null}"#;
    const DB: &str = r#"{"target":"db-1","profile":"strict","progress":"done","counts":{"clean":0,"finding":0,"check_failed":0,"not_checked":0,"refused":1},"gate":{"state":"refused","reason":"host_key_mismatch"}}"#;

    #[test]
    fn a_run_with_a_finding_and_a_gate_entry() {
        let web = results(
            "web-1",
            &format!(
                r#"{{"target":"web-1","check":"ssh-password-login","state":"finding","reason":null,"results":[],"fingerprint":"{FP}"}},{{"target":"web-1","check":"open-port","state":"check_failed","reason":"read_failed","results":[{{"argument":null}}],"fingerprint":"{FP}"}}"#
            ),
        );
        let db = results(
            "db-1",
            &format!(
                r#"{{"target":"db-1","check":null,"state":"refused","reason":"host_key_mismatch","results":[],"fingerprint":"{FP}"}}"#
            ),
        );
        let o = finish(
            "r1",
            status("complete", 1, &format!("{WEB},{DB}")),
            &[web, db],
        );
        assert_eq!(o.code, 1);
        assert_eq!(
            o.lines,
            [
                "web-1 ssh-password-login finding",
                "web-1 open-port check_failed read_failed",
                "db-1 - refused host_key_mismatch",
            ]
        );
        assert_eq!(o.fingerprint.as_deref(), Some(FP2));
        assert_eq!(o.error_text, None);
        assert_eq!(o.json["lines"][1]["results"][0]["argument"], Value::Null);
        assert_eq!(o.json["corr"], "r1");
        assert_eq!(o.json["state"], "complete");
        assert_eq!(o.json["exit"], 1);
        assert_eq!(o.json["targets"][1]["gate"]["reason"], "host_key_mismatch");
    }

    #[test]
    fn a_clean_run_exits_0_and_a_stopped_run_says_so() {
        let o = finish("r1", status("complete", 0, ""), &[]);
        assert_eq!(o.code, 0);
        assert!(o.lines.is_empty());
        assert_eq!(o.fingerprint.as_deref(), Some(FP));
        let json: Value = serde_json::from_str(&o.json_line()).unwrap();
        assert_eq!(json["error"], Value::Null);
        assert_eq!(json["lines"], serde_json::json!([]));

        let o = finish("r1", status("stopped", 1, WEB), &[]);
        assert_eq!(o.code, 1);
        assert_eq!(o.error_text.as_deref(), Some("the run r1 is stopped"));
        assert_eq!(o.json["ok"], true);
    }

    #[test]
    fn the_answer_to_check() {
        let answer = |line: &str| started(crate::gateway::parse_gateway(line.as_bytes()).unwrap());
        assert_eq!(
            answer(&format!(
                r#"{{"ok":true,"corr":"r1","targets":[],"fingerprint":"{FP}"}}"#
            ))
            .unwrap(),
            ("r1".to_string(), 0)
        );
        // Only run_in_progress names the running run.
        let o = answer(&format!(
            r#"{{"ok":false,"error":"record_failed","corr":"r2","fingerprint":"{FP}"}}"#
        ))
        .unwrap_err();
        assert_eq!(
            o.error_text.as_deref(),
            Some("check refused: record_failed")
        );
        let o = answer(&format!(
            r#"{{"ok":false,"error":"not_in_scope","fingerprint":"{FP}"}}"#
        ))
        .unwrap_err();
        assert_eq!(o.error_text.as_deref(), Some("check refused: not_in_scope"));
        assert_eq!(o.fingerprint.as_deref(), Some(FP));
        let o = answer(&format!(
            r#"{{"ok":false,"error":"run_in_progress","corr":"r2","fingerprint":"{FP}"}}"#
        ))
        .unwrap_err();
        assert_eq!(o.code, 1);
        assert_eq!(o.json["corr"], "r2");
        assert!(
            o.error_text
                .as_deref()
                .unwrap()
                .contains("seawall status --run r2"),
            "{:?}",
            o.error_text
        );
        for bad in [
            format!(r#"{{"ok":true,"targets":[],"fingerprint":"{FP}"}}"#),
            format!(r#"{{"ok":true,"corr":"","targets":[],"fingerprint":"{FP}"}}"#),
            format!(r#"{{"ok":true,"corr":"r1","fingerprint":"{FP}"}}"#),
        ] {
            assert_eq!(
                answer(&bad).unwrap_err().json["error"],
                "bad_response",
                "{bad}"
            );
        }
    }

    /// The most targets that the limits are for.
    const TARGETS: usize = 20;

    #[test]
    fn the_retest_limits_hold_every_read_of_the_library() {
        let library = Library::built_in().unwrap();
        let checks = library.profile("strict").unwrap();
        // The gate and os_release come before the reads of the checks, and os_release is read once,
        // also when a check reads it.
        let reads: BTreeSet<_> = checks
            .iter()
            .flat_map(|c| c.needed_reads())
            .filter(|read| read.fact != Fact::OsRelease)
            .collect();
        let calls = 2 + reads.len();
        assert_eq!(calls, 110);
        let time = CALL_TIMEOUT * u32::try_from(TARGETS * calls).unwrap();
        assert!(time < CHECK_LIMITS.read_timeout, "{time:?}");
        // An answer repeats a value for each check that reads it.
        let values = checks.iter().flat_map(|c| c.needed_reads());
        let bytes: usize = values.map(|k| k.fact.max_output()).sum();
        assert!(TARGETS * bytes < usize::try_from(CHECK_LIMITS.max_response).unwrap());
        // `fix plan` runs one check on one target.
        let largest = checks.iter().map(|c| c.needed_reads().len()).max().unwrap();
        let time = CALL_TIMEOUT * u32::try_from(2 + largest).unwrap();
        assert!(time < Duration::from_secs(360), "{time:?}");
    }

    /// systemd stops the service a minute after the command would give up by itself.
    #[test]
    fn the_retest_service_waits_longer_than_the_command() {
        let unit = include_str!("../../../../packaging/seawall-retest.service");
        let seconds = |line: &str, prefix: &str, end: &str| -> Option<u64> {
            line.strip_prefix(prefix)?.strip_suffix(end)?.parse().ok()
        };
        let read = CHECK_LIMITS.read_timeout.as_secs();
        let timeout = unit
            .lines()
            .find_map(|l| seconds(l, "TimeoutStartSec=", ""));
        assert_eq!(timeout, Some(read + 60));
        let comment = unit.lines().find_map(|l| {
            seconds(
                l,
                "# The read timeout of seawall retest, ",
                " seconds, plus a minute.",
            )
        });
        assert_eq!(comment, Some(read));
    }

    #[test]
    fn the_follow_bound_grows_with_the_targets() {
        assert_eq!(follow_bound(0), Duration::from_secs(120));
        assert_eq!(follow_bound(2), Duration::from_secs(7320));
    }

    #[test]
    fn a_lost_gateway_names_the_run() {
        let o = lost(
            Outcome::failure("gateway_unreachable", "cannot connect".into(), None),
            "r1",
            false,
        );
        assert_eq!(o.json["corr"], "r1");
        assert_eq!(o.json["error"], "gateway_unreachable");
        assert_eq!(
            o.error_text.as_deref(),
            Some(
                "gateway_unreachable: cannot connect. The run can still be going: seawall status --run r1 follows it"
            )
        );
        // The text of a read timeout says once that the run can still be going.
        let detail = format!("no answer in time: x. {}", STATUS_LIMITS.timeout_hint);
        let o = lost(
            Outcome::failure("gateway_unreachable", detail, None),
            "r1",
            false,
        );
        let text = o.error_text.unwrap();
        assert_eq!(text.matches(STILL_GOING).count(), 1, "{text}");
    }

    const STILL_GOING: &str = "can still be going";

    /// A fake gateway on a socket of its own: it answers one connection with each line, and closes
    /// each later connection with no answer. With `repeat`, it answers every later connection with
    /// the last line instead. The thread ends with the test process.
    fn fake_gateway(name: &str, answers: Vec<String>, repeat: bool) -> PathBuf {
        let socket = std::env::temp_dir().join(format!("chk-{}-{name}", std::process::id()));
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).unwrap();
        thread::spawn(move || {
            let mut answers = answers.into_iter();
            let mut last = None;
            for stream in listener.incoming() {
                let stream = stream.unwrap();
                let mut request = String::new();
                BufReader::new(&stream).read_line(&mut request).unwrap();
                let again = last.take().filter(|_| repeat);
                if let Some(answer) = answers.next().or(again) {
                    (&stream)
                        .write_all(format!("{answer}\n").as_bytes())
                        .unwrap();
                    last = Some(answer);
                }
            }
        });
        socket
    }

    /// Follows a run of `web-1` against a fake gateway that gives these answers after `check`.
    fn follow(name: &str, answers: &[String], repeat: bool) -> Outcome {
        let started = format!(
            r#"{{"ok":true,"corr":"r1","targets":[{{"target":"web-1","profile":"baseline"}}],"fingerprint":"{FP}"}}"#
        );
        let answers = [&[started], answers].concat();
        let socket = fake_gateway(name, answers, repeat);
        let bound = |targets: usize| {
            assert_eq!(targets, 1);
            Duration::from_millis(100)
        };
        let outcome = check_within(&socket, None, None, true, Duration::from_millis(10), bound);
        let _ = std::fs::remove_file(&socket);
        assert_eq!(outcome.code, 1);
        assert_eq!(outcome.json["corr"], "r1");
        outcome
    }

    fn run_answer(state: &str, targets: &str) -> String {
        format!(
            r#"{{"ok":true,"corr":"r1","state":"{state}","exit":1,"targets":[{targets}],"fingerprint":"{FP}"}}"#
        )
    }

    #[test]
    fn a_run_that_does_not_end_is_run_timeout() {
        let o = follow("t", &[run_answer("running", "")], true);
        assert_eq!(o.json["error"], "run_timeout");
        assert_eq!(
            o.error_text.as_deref(),
            Some(
                "run_timeout: the run did not end within 0 seconds. The run can still be going: seawall status --run r1 follows it"
            )
        );
    }

    #[test]
    fn an_answer_with_an_error_names_the_run_and_no_more() {
        for (name, answer, error) in [
            ("u", r#"{"ok":false,"error":"unknown_run"}"#, "unknown_run"),
            (
                "r",
                r#"{"ok":false,"error":"record_unreadable","detail":"x"}"#,
                "record_unreadable",
            ),
            ("b", "not json", "bad_response"),
        ] {
            let o = follow(name, &[answer.to_string()], false);
            assert_eq!(o.json["error"], error);
            let text = o.error_text.unwrap();
            assert!(text.contains(error), "{text}");
            assert!(text.ends_with(". The run is r1"), "{text}");
            assert!(!text.contains(STILL_GOING), "{text}");
        }
    }

    #[test]
    fn a_failed_request_for_the_results_says_that_the_run_has_ended() {
        let complete = run_answer("complete", WEB);
        let refused = r#"{"ok":false,"error":"record_unreadable"}"#.to_string();
        for (name, answers, error) in [
            ("e", vec![complete.clone()], "gateway_unreachable"),
            ("f", vec![complete, refused], "record_unreadable"),
        ] {
            let o = follow(name, &answers, false);
            assert_eq!(o.json["error"], error);
            let text = o.error_text.unwrap();
            assert!(
                text.ends_with(". The run r1 has ended: seawall status --run r1 shows it"),
                "{text}"
            );
            assert!(!text.contains(STILL_GOING), "{text}");
        }
    }
}
