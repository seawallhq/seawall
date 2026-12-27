//! `retest`: asks the gateway to run again the checks behind closed findings, open findings that
//! only a person can fix and open findings with a declined plan, and every check with `retest = "always"` on every target. The
//! gateway starts a run and answers at once, and the command follows the run as `check` does. It
//! prints the lines of `check` and what the gateway skipped, and only then ends. An interrupted
//! command line leaves the run going.

use std::path::Path;

use serde_json::{Map, Value};

use crate::commands::check::{TIMING, Timing, follow, lost, results, started};
use crate::commands::status::{RECORD_READ_TIMEOUT, Results, RunStatus};
use crate::gateway::{
    Limits, ask_map, check_list, entries, refusal, request, response_fingerprint, str_of,
};
use crate::output::Outcome;

/// The `retest` request. The gateway reads its record before it starts the run, and answers with
/// the names of the targets and what it skipped. Both limits do not depend on the checks.
const RETEST_START_LIMITS: Limits = Limits {
    read_timeout: RECORD_READ_TIMEOUT,
    max_response: 1024 * 1024,
    timeout_hint: "The gateway can still have started the re-test. While it goes, seawall retest \
                   answers run_in_progress with its run id. The record has the id too, as the corr \
                   of the run line started with action retest",
};

pub(crate) fn retest(socket: &Path, as_json: bool) -> Outcome {
    retest_within(socket, as_json, &TIMING)
}

pub(crate) fn retest_within(socket: &Path, as_json: bool, timing: &Timing) -> Outcome {
    let answer = match ask_map(socket, request("retest", Vec::new()), &RETEST_START_LIMITS) {
        Ok(answer) => answer,
        Err(outcome) => return outcome,
    };
    let checked = check_list(&answer, "skipped", check_skipped_item)
        .and_then(|()| check_list(&answer, "skipped_checks", check_skipped_check))
        .map_err(|detail| Outcome::failure("bad_response", detail, None));
    // With nothing to check on any target, the gateway starts no run.
    if answer.get("corr") == Some(&Value::Null) && refusal(&answer, "retest").is_none() {
        let none = answer.get("targets").and_then(Value::as_array);
        return match checked {
            Err(outcome) => outcome,
            Ok(()) if none.is_some_and(Vec::is_empty) => {
                finish(&answer, None, Results::new(as_json))
            }
            Ok(()) => Outcome::failure(
                "bad_response",
                "the answer to retest has targets and no corr".into(),
                None,
            ),
        };
    }
    let (corr, targets) = match started(&answer, "retest") {
        Ok(started) => started,
        Err(outcome) => return outcome,
    };
    let status = checked.and_then(|()| follow(socket, &corr, targets, timing, |_| {}));
    let status = match status {
        Ok(status) => status,
        Err(outcome) => return failed(outcome, &corr, None),
    };
    match results(socket, &corr, &status, timing, as_json) {
        Ok(results) => finish(&answer, Some((&corr, &status)), results),
        Err(outcome) => failed(outcome, &corr, Some(status.state())),
    }
}

/// The outcome of an error after the start of the run: the error, the run's `corr` and its
/// `state` when an answer gave its end, else null.
fn failed(outcome: Outcome, corr: &str, state: Option<&str>) -> Outcome {
    let mut outcome = lost(outcome, corr, state.is_some());
    outcome.json.insert("state".into(), Value::from(state));
    outcome
}

/// The outcome of a re-test: the results, which are printed already as text, then `skipped:
/// <name>` for each target that the scope file does not hold, and `skipped check: <target> <check
/// id>` for each pair whose check id names no built-in check. `answer` is the answer to the
/// request, and `run` the run with its last status, or `None` when there was nothing to check. The
/// fingerprint is that of the last result line, or of the last answer when there is none. A run
/// that did not complete adds its `corr` and `state` and says so on standard error.
fn finish(
    answer: &Map<String, Value>,
    run: Option<(&str, &RunStatus)>,
    results: Results,
) -> Outcome {
    let mut lines = Vec::new();
    let mut json = Map::new();
    json.insert("ok".into(), Value::Bool(true));
    for name in entries(answer, "skipped") {
        lines.push(format!("skipped: {}", str_of(Some(name))));
    }
    for item in entries(answer, "skipped_checks") {
        lines.push(format!(
            "skipped check: {} {}",
            str_of(item.get("target")),
            str_of(item.get("check"))
        ));
    }
    for key in ["skipped", "skipped_checks"] {
        json.insert(key.into(), answer.get(key).cloned().unwrap_or_default());
    }
    json.insert("lines".into(), Value::from(results.entries));
    let mut error_text = None;
    if let Some((corr, status)) = run
        && status.state() != "complete"
    {
        let state = status.state();
        json.insert("corr".into(), Value::from(corr));
        json.insert("state".into(), Value::from(state));
        error_text = Some(format!(
            "the run {corr} is {state}: seawall status --run {corr} shows it"
        ));
    }
    let clean = results.all_clean && run.is_none_or(|(_, status)| status.exit() == 0);
    Outcome {
        json,
        lines,
        error_text,
        fingerprint: results
            .last_line
            .or(results.last_answer)
            .or_else(|| run.and_then(|(_, status)| status.fingerprint()))
            .or_else(|| response_fingerprint(answer)),
        code: if clean { 0 } else { 1 },
    }
}

/// An entry of `skipped` in a `retest` response: a target name.
fn check_skipped_item(item: &Value) -> Result<(), String> {
    if item.is_string() {
        Ok(())
    } else {
        Err("a skipped target is not a string".into())
    }
}

/// An entry of `skipped_checks` in a `retest` response.
fn check_skipped_check(item: &Value) -> Result<(), String> {
    if item.get("target").is_some_and(Value::is_string)
        && item.get("check").is_some_and(Value::is_string)
    {
        Ok(())
    } else {
        Err("a skipped check has no string target or check".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A timeout of the start request leaves open whether the run goes, and the command does not
    /// know its id: the text says where the id is.
    #[test]
    fn the_hint_of_the_start_request_says_where_the_run_id_is() {
        let hint = RETEST_START_LIMITS.timeout_hint;
        for part in [
            "can still have started",
            "run_in_progress",
            "corr",
            "started",
        ] {
            assert!(hint.contains(part), "{hint}");
        }
        assert_eq!(RETEST_START_LIMITS.read_timeout, RECORD_READ_TIMEOUT);
    }
}
