//! `check`: starts a run of checks in the gateway and follows it through `status` until it ends,
//! then prints one line for each result.
//!
//! The gateway answers `check` at once with the run's `corr`. The command prints `run: <corr>`,
//! asks `status` of the run at once and then every 2 seconds, and prints each target's line as
//! the target is done. When the run has ended, it asks the results of each target that was
//! checked, also in part, page by page, and prints them as `<target> <check> <state> [<reason>]`.
//! It exits with the run's `exit`, which the gateway computes. With `--json`, it prints only the
//! one JSON object at the end. An interrupted command line leaves the run going, and `seawall
//! status --run <corr>` follows it again. `retest` follows its run with [`follow`] and reads its
//! results with [`results`] too.

use std::collections::BTreeSet;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use gateway::limits::valid_reason;
use protocol::args::valid_plan_id;
use protocol::plan_block::parse_utc;
use serde_json::{Map, Value};

use crate::commands::status::{
    Pages, PagesEnd, Results, RunStatus, line_count, pages_bound, run_status, target_lines,
};
use crate::gateway::{Limits, ask_map, refusal, str_of, string_or_null, with_reason};
use crate::output::{Outcome, print_line};

/// The `check` request, which the gateway answers as soon as the run has started.
const START_LIMITS: Limits = Limits {
    read_timeout: Duration::from_secs(60),
    max_response: 1024 * 1024,
    timeout_hint: "The gateway can still have started the run",
};

/// The times of a command that follows a run. A test passes short ones.
pub(crate) struct Timing {
    /// The pause between two `status` requests of the run.
    pub(crate) poll: Duration,
    /// How long the command follows a run of a number of targets.
    pub(crate) follow: fn(usize) -> Duration,
    /// How long the command reads the results of a number of targets.
    pub(crate) pages: fn(usize) -> Duration,
}

pub(crate) const TIMING: Timing = Timing {
    poll: Duration::from_secs(2),
    follow: follow_bound,
    pages: pages_bound,
};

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
    check_within(socket, target, profile, as_json, &TIMING)
}

fn check_within(
    socket: &Path,
    target: Option<&str>,
    profile: Option<&str>,
    as_json: bool,
    timing: &Timing,
) -> Outcome {
    let mut request = Map::new();
    request.insert("op".into(), Value::from("check"));
    if let Some(name) = target {
        request.insert("target".into(), Value::from(name));
    }
    if let Some(name) = profile {
        request.insert("profile".into(), Value::from(name));
    }
    let answer = ask_map(socket, request, &START_LIMITS);
    let (corr, targets) = match answer.and_then(|answer| started(&answer, "check")) {
        Ok(started) => started,
        Err(outcome) => return outcome,
    };
    if !as_json {
        print_line(&format!("run: {corr}"));
    }
    let mut printed = BTreeSet::new();
    let status = follow(socket, &corr, targets, timing, |status| {
        let running = status.state() == "running";
        for item in status.targets() {
            let name = str_of(item.get("target")).to_string();
            let progress = str_of(item.get("progress"));
            let done = progress == "done" || !running;
            if done && printed.insert(name) && !as_json {
                target_lines(item).iter().for_each(|line| print_line(line));
            }
        }
    });
    let status = match status {
        Ok(status) => status,
        Err(outcome) => return lost(outcome, &corr, false),
    };
    match results(socket, &corr, &status, timing, as_json) {
        Ok(results) => finish(&corr, status, results),
        Err(outcome) => lost(outcome, &corr, true),
    }
}

/// Asks `status` of the run until it has ended, gives each answer to `seen`, and returns the
/// last one. The error is the outcome of a request that failed, or `run_timeout`.
pub(crate) fn follow(
    socket: &Path,
    corr: &str,
    targets: usize,
    timing: &Timing,
    mut seen: impl FnMut(&RunStatus),
) -> Result<RunStatus, Outcome> {
    let bound = (timing.follow)(targets);
    let give_up = Instant::now() + bound;
    loop {
        let status = run_status(socket, corr, None)?;
        seen(&status);
        if status.state() != "running" {
            return Ok(status);
        }
        if Instant::now() >= give_up {
            let detail = format!("the run did not end within {} seconds", bound.as_secs());
            return Err(Outcome::failure("run_timeout", detail, None));
        }
        thread::sleep(timing.poll);
    }
}

/// Reads the results of each target of an ended run that was checked, also in part. As text, it
/// prints the lines of each page as it arrives. The error is the outcome of the page that failed.
pub(crate) fn results(
    socket: &Path,
    corr: &str,
    status: &RunStatus,
    timing: &Timing,
    as_json: bool,
) -> Result<Results, Outcome> {
    let mut results = Results::new(as_json);
    let end = PagesEnd::after((timing.pages)(status.targets().len()));
    for item in status.targets() {
        if !matches!(str_of(item.get("progress")), "done" | "partial") {
            continue;
        }
        let count =
            line_count(item).map_err(|detail| Outcome::failure("bad_response", detail, None))?;
        let mut pages = Pages::new(socket, corr, str_of(item.get("target")), Some(count), end);
        while let Some(mut page) = pages.next()? {
            results.add(&mut page);
        }
    }
    Ok(results)
}

/// The `corr` and the number of targets of the answer to `check` or `retest`, or the outcome of a
/// refusal. A refusal `run_in_progress` names the run that is going, so the text says how to
/// follow it.
pub(crate) fn started(
    response: &Map<String, Value>,
    command: &str,
) -> Result<(String, usize), Outcome> {
    if let Some(mut outcome) = refusal(response, command) {
        if response.get("error").and_then(Value::as_str) == Some("run_in_progress")
            && let Some(corr) = response.get("corr").and_then(Value::as_str)
        {
            outcome.error_text = Some(format!(
                "{command} refused: run_in_progress: the run {corr} is going. \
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
            format!("the answer to {command} has no corr or no targets array"),
            None,
        )),
    }
}

/// The outcome of a `status` request that failed while the command followed a run, or of a run
/// that did not end in time: its error and the run's `corr`. `ended` says that an earlier answer
/// gave the end of the run. Before that, only an unreachable gateway and a timeout leave it open
/// whether the run goes on. Any other error is an answer of the gateway.
pub(crate) fn lost(mut outcome: Outcome, corr: &str, ended: bool) -> Outcome {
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

/// The outcome of a run that has ended: the lines of each target, which are printed already as
/// text, the run's state and `exit`, and the latest fingerprint. A run that did not complete says
/// so on standard error.
fn finish(corr: &str, status: RunStatus, results: Results) -> Outcome {
    let fingerprint = results.last_answer.or(status.fingerprint());
    let state = status.state().to_string();
    let code = status.exit();
    let mut json = Map::new();
    json.insert("ok".into(), Value::Bool(true));
    json.insert("corr".into(), Value::from(corr));
    json.insert("state".into(), Value::from(state.as_str()));
    json.insert("exit".into(), Value::from(code));
    json.insert("targets".into(), Value::from(status.targets().to_vec()));
    json.insert("lines".into(), Value::from(results.entries));
    Outcome {
        json,
        lines: Vec::new(),
        error_text: (state != "complete").then(|| format!("the run {corr} is {state}")),
        fingerprint,
        code,
    }
}

/// The text line of an entry of `lines` in a `check`, `status` or `fix_plan` response:
/// `<target> <check> <state> [<reason>]`, and after `cannot_tell` the words of [`cannot_tell_place`].
/// One more line follows for each of the first packages without an answer, and for each declined finding
/// that the entry shows gone.
pub(crate) fn check_line(item: &Value) -> String {
    let name = str_of(item.get("target"));
    // A gate entry has no check id. `-` keeps four columns and is never a check id.
    let check = item.get("check").and_then(Value::as_str).unwrap_or("-");
    let state = str_of(item.get("state"));
    let text = with_reason(format!("{name} {check} {state}"), item);
    let reason = item.get("reason").and_then(Value::as_str);
    let mut text = match cannot_tell_place(reason, item.get("results")) {
        Some(place) => format!("{text} {place}"),
        None => text,
    };
    let packages = item.get(UNANSWERED).and_then(Value::as_array);
    let packages = packages.map_or(&[][..], Vec::as_slice);
    let shown = &packages[..packages.len().min(MOST_PACKAGES)];
    for package in shown {
        let (key, reason) = (str_of(package.get("key")), str_of(package.get("reason")));
        // The key has ASCII characters only.
        let key = match key.get(..MOST_OF_A_KEY) {
            Some(start) if start.len() < key.len() => format!("{start}..."),
            _ => key.to_string(),
        };
        text.push_str(&format!("\n  {key}: no answer, {reason}"));
    }
    let all = item.get(UNANSWERED_COUNT).and_then(Value::as_u64);
    let more = all.unwrap_or(0).saturating_sub(shown.len() as u64);
    if more > 0 {
        text.push_str(&format!("\n  And {more} more without an answer."));
    }
    let marks = item.get(NOT_CHANGED).and_then(Value::as_array);
    for mark in marks.into_iter().flatten() {
        let since = str_of(mark.get("since"));
        text.push_str("\n  ");
        text.push_str(&match mark.get("item").and_then(Value::as_str) {
            Some(item) => format!("{item}: clean since the check at {since}."),
            None => format!("Clean since the check at {since}."),
        });
        text.push_str(" Seawall did not make this change.");
    }
    if let Some(more) = item.get(NOT_CHANGED_MORE).and_then(Value::as_u64) {
        text.push_str(&format!("\n  And {more} more that Seawall did not change."));
    }
    text
}

/// The installed packages that the check has no answer for.
const UNANSWERED: &str = "unanswered";
/// The number of all of them, also of those that [`UNANSWERED`] lacks.
const UNANSWERED_COUNT: &str = "unanswered_count";
/// The most packages under one check line.
const MOST_PACKAGES: usize = 20;
/// The most characters of the name of a package. The status file of the target sets no limit on it.
const MOST_OF_A_KEY: usize = 200;

/// Whether the counts of a check line and its packages without an answer have their form, so that no
/// text of theirs can change what a terminal shows. A line without the fields lacks nothing.
fn counts_have_form(item: &Map<String, Value>) -> bool {
    let word = |reason: &str| {
        !reason.is_empty() && reason.bytes().all(|c| c.is_ascii_lowercase() || c == b'_')
    };
    let package = |package: &Value| {
        let key = str_of(package.get("key"));
        // The fact escapes every other character.
        let shown = key.bytes().all(|c| c.is_ascii_graphic());
        !key.is_empty() && shown && word(str_of(package.get("reason")))
    };
    let packages = match (item.get(UNANSWERED), item.get(UNANSWERED_COUNT)) {
        (None, None) => true,
        (Some(Value::Array(packages)), Some(count)) => {
            packages.iter().all(package)
                && count.as_u64().is_some_and(|n| n >= packages.len() as u64)
        }
        _ => false,
    };
    packages && item.get("item_count").is_none_or(Value::is_u64)
}

/// The declined findings that a check line shows gone.
const NOT_CHANGED: &str = "not_changed_by_seawall";
/// The number of those that did not fit into [`NOT_CHANGED`].
const NOT_CHANGED_MORE: &str = "not_changed_by_seawall_more";

/// Whether the declined findings of a check line have their form, so that no text of theirs can change
/// what a terminal shows. A line without the fields has none.
fn not_changed_has_form(item: &Map<String, Value>) -> bool {
    let time = |value: Option<&Value>| parse_utc(str_of(value)).is_ok();
    let mark = |mark: &Value| {
        valid_plan_id(str_of(mark.get("plan_id")))
            && time(mark.get("since"))
            && match mark.get("item") {
                Some(Value::Null) => true,
                Some(Value::String(item)) => valid_reason(item),
                _ => false,
            }
    };
    let marks = match item.get(NOT_CHANGED) {
        None => true,
        Some(marks) => marks.as_array().is_some_and(|m| m.iter().all(mark)),
    };
    marks && item.get(NOT_CHANGED_MORE).is_none_or(Value::is_u64)
}

/// The words after the reason `cannot_tell` of a check that read the kernel, and no read of which has
/// this reason.
const NO_KERNEL_VERSION: &str = "the running kernel has no installed package or no known version";

/// What a check with the reason `cannot_tell` could not tell: the file and the line of the first read
/// that ended with it, or [`NO_KERNEL_VERSION`].
pub(crate) fn cannot_tell_place<'a>(
    reason: Option<&str>,
    results: Option<&'a Value>,
) -> Option<&'a str> {
    reason.filter(|reason| *reason == "cannot_tell")?;
    let results = results?.as_array()?;
    let is = |key: &str, text: &str| results.iter().find(|read| str_of(read.get(key)) == text);
    let Some(read) = is("read_reason", "cannot_tell") else {
        return is("fact", "kernel_release").map(|_| NO_KERNEL_VERSION);
    };
    let detail = str_of(read.get("detail"));
    protocol::cannot_tell_place(&detail[detail.find(protocol::CANNOT_TELL)?..])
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
    if !not_changed_has_form(item) {
        return Err(format!("a line's {NOT_CHANGED} does not have its form"));
    }
    if !counts_have_form(item) {
        return Err("a line's item_count or unanswered does not have its form".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;

    use crate::commands::status::{STATUS_LIMITS, parse_run_status};

    const FP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const FP2: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn status(state: &str, exit: u8, targets: &str) -> RunStatus {
        parse_run_status(
            format!(
                r#"{{"ok":true,"corr":"r1","state":"{state}","exit":{exit},"targets":[{targets}],"fingerprint":"{FP}"}}"#
            )
            .as_bytes(),
        )
        .unwrap()
    }

    /// The results of one page with these entries, for `--json`.
    fn results_of(lines: &str) -> Results {
        let mut page = parse_run_status(
            format!(
                r#"{{"ok":true,"corr":"r1","state":"complete","exit":1,"targets":[],"lines":[{lines}],"fingerprint":"{FP2}"}}"#
            )
            .as_bytes(),
        )
        .unwrap();
        let mut results = Results::new(true);
        results.add(&mut page);
        results
    }

    const WEB: &str = r#"{"target":"web-1","profile":"baseline","progress":"done","counts":{"clean":1,"finding":1,"check_failed":1,"not_checked":0,"refused":0},"gate":null}"#;
    const DB: &str = r#"{"target":"db-1","profile":"strict","progress":"done","counts":{"clean":0,"finding":0,"check_failed":0,"not_checked":0,"refused":1},"gate":{"state":"refused","reason":"host_key_mismatch"}}"#;

    #[test]
    fn a_run_with_a_finding_and_a_gate_entry() {
        let results = results_of(&format!(
            r#"{{"target":"web-1","check":"ssh-password-login","state":"finding","reason":null,"results":[{{"read_reason":"cannot_tell","detail":"seawall-helper: cannot read shell_settings: cannot tell: /etc/profile line 3"}}],"fingerprint":"{FP}"}},{{"target":"web-1","check":"open-port","state":"check_failed","reason":"read_failed","results":[{{"argument":null}}],"fingerprint":"{FP}"}},{{"target":"db-1","check":null,"state":"refused","reason":"host_key_mismatch","results":[],"fingerprint":"{FP}"}},{{"target":"db-1","check":"accounts-root-umask","state":"check_failed","reason":"cannot_tell","results":[{{"read_reason":"cannot_tell","detail":"seawall-helper: cannot read shell_settings: cannot tell: /root/.bashrc line 12"}}],"fingerprint":"{FP}"}}"#
        ));
        let lines: Vec<String> = results.entries.iter().map(check_line).collect();
        assert_eq!(
            lines,
            [
                "web-1 ssh-password-login finding",
                "web-1 open-port check_failed read_failed",
                "db-1 - refused host_key_mismatch",
                "db-1 accounts-root-umask check_failed cannot_tell /root/.bashrc line 12",
            ]
        );
        let o = finish("r1", status("complete", 1, &format!("{WEB},{DB}")), results);
        assert_eq!(o.code, 1);
        // The lines are printed already, page by page.
        assert!(o.lines.is_empty());
        assert_eq!(o.fingerprint.as_deref(), Some(FP2));
        assert_eq!(o.error_text, None);
        assert_eq!(o.json["lines"][1]["results"][0]["argument"], Value::Null);
        assert_eq!(o.json["corr"], "r1");
        assert_eq!(o.json["state"], "complete");
        assert_eq!(o.json["exit"], 1);
        assert_eq!(o.json["targets"][1]["gate"]["reason"], "host_key_mismatch");
    }

    #[test]
    fn a_line_says_why_a_kernel_cannot_be_compared() {
        let entry = serde_json::json!({
            "target": "web-1", "check": "c", "state": "check_failed", "reason": "cannot_tell",
            "results": [
                {"fact": "package_versions", "value": "x"},
                {"fact": "kernel_release", "value": "6.12.121+deb13-amd64"},
            ],
        });
        assert_eq!(
            check_line(&entry),
            "web-1 c check_failed cannot_tell \
             the running kernel has no installed package or no known version"
        );
    }

    #[test]
    fn a_line_names_the_packages_without_an_answer() {
        let entry = |count: usize, all: Value| {
            let package =
                |n| serde_json::json!({"key": format!("p{n}:amd64"), "reason": "no_advisory_data"});
            serde_json::json!({
                "target": "web-1", "check": "c", "state": "check_failed",
                "reason": "no_advisory_data", "results": [],
                "unanswered": (1..=count).map(package).collect::<Vec<_>>(),
                "unanswered_count": all,
            })
        };
        let text = |count: usize, all: usize| {
            let entry = entry(count, all.into());
            assert_eq!(check_check_item(&entry), Ok(()));
            check_line(&entry)
        };
        let head = "web-1 c check_failed no_advisory_data";
        assert_eq!(
            text(1, 1),
            format!("{head}\n  p1:amd64: no answer, no_advisory_data")
        );
        let twenty = text(20, 20);
        assert_eq!(twenty.lines().count(), 21);
        assert_eq!(
            text(21, 21),
            format!("{twenty}\n  And 1 more without an answer.")
        );
        assert_eq!(
            text(500, 700),
            format!("{twenty}\n  And 680 more without an answer.")
        );
        // The name of a package in the status file has no limit on its length.
        let mut long = entry(1, 1.into());
        long["unanswered"][0]["key"] = format!("{}:amd64", "p".repeat(601)).into();
        assert_eq!(check_check_item(&long), Ok(()));
        let start = "p".repeat(200);
        assert_eq!(
            check_line(&long),
            format!("{head}\n  {start}...: no answer, no_advisory_data")
        );

        let whole = serde_json::json!({
            "target": "web-1", "check": "c", "state": "finding", "reason": null, "item_count": 501,
        });
        assert_eq!(check_check_item(&whole), Ok(()));
        let package = |key: &str, reason: &str| serde_json::json!([{"key": key, "reason": reason}]);
        for (key, bad) in [
            ("item_count", Value::from("501")),
            (
                "unanswered",
                package("a\u{1b}[2Jb:amd64", "no_advisory_data"),
            ),
            ("unanswered", package("a:amd64", "a\nb")),
            ("unanswered", serde_json::json!([{"key": "a:amd64"}])),
            ("unanswered", Value::Null),
            ("unanswered_count", Value::Null),
            ("unanswered_count", 0.into()),
        ] {
            let mut entry = entry(1, 1.into());
            entry[key] = bad;
            assert!(check_check_item(&entry).is_err(), "{entry}");
        }
    }

    #[test]
    fn a_line_says_which_change_seawall_did_not_make() {
        let line = |marks: Value| {
            serde_json::json!({
                "target": "web-1", "check": "c", "state": "clean", "reason": null, "results": [],
                "not_changed_by_seawall": marks,
            })
        };
        let mark = |item: Value, since: &str| serde_json::json!({"plan_id": "p1", "item": item, "since": since});
        let at = "2026-12-26T10:00:00Z";
        let mut entry = line(Value::from(vec![
            mark(Value::Null, at),
            mark("guest".into(), at),
        ]));
        entry["not_changed_by_seawall_more"] = 2.into();
        assert_eq!(check_check_item(&entry), Ok(()));
        assert_eq!(
            check_line(&entry),
            format!(
                "web-1 c clean\n  \
                 Clean since the check at {at}. Seawall did not make this change.\n  \
                 guest: clean since the check at {at}. Seawall did not make this change.\n  \
                 And 2 more that Seawall did not change."
            )
        );
        for bad in [
            mark("a\nb".into(), at),
            mark(1.into(), at),
            mark(Value::Null, "now"),
            Value::Null,
        ] {
            let entry = line(Value::from(vec![bad]));
            assert!(check_check_item(&entry).is_err(), "{entry}");
        }
    }

    #[test]
    fn a_clean_run_exits_0_and_a_stopped_run_says_so() {
        let o = finish("r1", status("complete", 0, ""), Results::new(true));
        assert_eq!(o.code, 0);
        assert!(o.lines.is_empty());
        assert_eq!(o.fingerprint.as_deref(), Some(FP));
        let json: Value = serde_json::from_str(&o.json_line()).unwrap();
        assert_eq!(json["error"], Value::Null);
        assert_eq!(json["lines"], serde_json::json!([]));

        let o = finish("r1", status("stopped", 1, WEB), Results::new(true));
        assert_eq!(o.code, 1);
        assert_eq!(o.error_text.as_deref(), Some("the run r1 is stopped"));
        assert_eq!(o.json["ok"], true);
    }

    #[test]
    fn the_answer_to_check() {
        let answer = |line: &str| {
            started(
                &crate::gateway::parse_gateway(line.as_bytes()).unwrap(),
                "check",
            )
        };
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
        gateway_with(name, answers, repeat, Duration::ZERO)
    }

    /// A fake gateway that waits longer than the bound of the test before each page.
    fn slow_gateway(name: &str, answers: Vec<String>) -> PathBuf {
        gateway_with(name, answers, false, Duration::from_millis(700))
    }

    fn gateway_with(
        name: &str,
        answers: Vec<String>,
        repeat: bool,
        page_delay: Duration,
    ) -> PathBuf {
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
                    if answer.contains(r#""lines""#) {
                        thread::sleep(page_delay);
                    }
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
    fn follow_run(name: &str, answers: &[String], repeat: bool) -> Outcome {
        let started = format!(
            r#"{{"ok":true,"corr":"r1","targets":[{{"target":"web-1","profile":"baseline"}}],"fingerprint":"{FP}"}}"#
        );
        let answers = [&[started], answers].concat();
        let socket = fake_gateway(name, answers, repeat);
        let bound = |targets: usize| {
            assert_eq!(targets, 1);
            Duration::from_millis(100)
        };
        let timing = Timing {
            poll: Duration::from_millis(10),
            follow: bound,
            pages: pages_bound,
        };
        let outcome = check_within(&socket, None, None, true, &timing);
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
        let o = follow_run("t", &[run_answer("running", "")], true);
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
            let o = follow_run(name, &[answer.to_string()], false);
            assert_eq!(o.json["error"], error);
            let text = o.error_text.unwrap();
            assert!(text.contains(error), "{text}");
            assert!(text.ends_with(". The run is r1"), "{text}");
            assert!(!text.contains(STILL_GOING), "{text}");
        }
    }

    /// Correct pages that come too slowly: the loop ends with the run's id.
    #[test]
    fn slow_pages_are_run_timeout() {
        let complete = run_answer("complete", WEB);
        let page = format!(
            r#"{{"ok":true,"corr":"r1","state":"complete","exit":1,"targets":[{WEB}],"target":"web-1","lines":[{{"target":"web-1","check":"a","state":"clean","reason":null,"results":[],"fingerprint":"{FP}"}}],"from":0,"next":1,"fingerprint":"{FP}"}}"#
        );
        let started = format!(
            r#"{{"ok":true,"corr":"r1","targets":[{{"target":"web-1","profile":null}}],"skipped":[],"skipped_checks":[],"fingerprint":"{FP}"}}"#
        );
        // The bound passes before the second page, however fast the first one came.
        let timing = Timing {
            poll: Duration::from_millis(10),
            follow: |_| Duration::from_secs(10),
            pages: |targets| {
                assert_eq!(targets, 1);
                Duration::from_millis(500)
            },
        };
        let answers = vec![started, complete, page];
        for command in ["check", "retest"] {
            let socket = slow_gateway(command, answers.clone());
            let o = match command {
                "check" => check_within(&socket, None, None, true, &timing),
                _ => crate::commands::retest::retest_within(&socket, true, &timing),
            };
            let _ = std::fs::remove_file(&socket);
            assert_eq!(o.code, 1);
            assert_eq!(o.json["error"], "run_timeout");
            assert_eq!(o.json["corr"], "r1");
            let text = o.error_text.unwrap();
            assert!(
                text.ends_with(". The run r1 has ended: seawall status --run r1 shows it"),
                "{text}"
            );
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
            let o = follow_run(name, &answers, false);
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
