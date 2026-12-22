//! `status`: reads the latest state of each check from the record, without the gateway. With
//! `--run <corr>`, it asks the gateway instead about one run of `check`: the run's state, each
//! target's line and, with `--results --target <name>`, that target's lines. `check` follows
//! its run with the same request.

use std::collections::BTreeMap;
use std::path::Path;
use std::thread;
use std::time::Duration;

use checks::Library;
use gateway::limits::RESULTS_MAX_RESPONSE;
use serde_json::{Map, Value};

use crate::commands::check::{check_check_item, check_line};
use crate::gateway::{Limits, ask_map, refusal, str_of, with_reason};
use crate::output::Outcome;
use crate::record::{RETRY_DELAY, record_failure};

/// `status` of a run without results: a few lines per target.
pub(crate) const STATUS_LIMITS: Limits = Limits {
    read_timeout: Duration::from_secs(60),
    max_response: 1024 * 1024,
    timeout_hint: "The gateway can still be reading the record",
};

/// `status` of a run with the results of one target. The gateway crate gives the size, from the
/// values of the library.
const RESULTS_LIMITS: Limits = Limits {
    read_timeout: Duration::from_secs(60),
    max_response: RESULTS_MAX_RESPONSE,
    timeout_hint: "The gateway can still be reading the record",
};

/// The answer to `status` of a run, in the form that [`parse_run_status`] checked.
#[derive(Debug)]
pub(crate) struct RunStatus(Map<String, Value>);

impl RunStatus {
    /// `running`, `complete`, `stopped` or `interrupted`.
    pub(crate) fn state(&self) -> &str {
        str_of(self.0.get("state"))
    }

    /// The exit code of the run so far, 0 or 1.
    pub(crate) fn exit(&self) -> u8 {
        u8::from(self.0.get("exit").and_then(Value::as_u64) != Some(0))
    }

    /// Each target's line: `target`, `profile`, `progress`, `counts`, `gate` and `no_checks`.
    pub(crate) fn targets(&self) -> &[Value] {
        self.0
            .get("targets")
            .and_then(Value::as_array)
            .map_or(&[], Vec::as_slice)
    }

    /// The entries of one target's lines, when the request asked for its results.
    pub(crate) fn lines(&self) -> &[Value] {
        self.0
            .get("lines")
            .and_then(Value::as_array)
            .map_or(&[], Vec::as_slice)
    }

    pub(crate) fn fingerprint(&self) -> Option<String> {
        self.0
            .get("fingerprint")
            .and_then(Value::as_str)
            .map(str::to_string)
    }
}

/// Asks the gateway `status` of the run `corr`, with the results of `target` when given. The
/// error is the outcome of a refusal, such as `unknown_run`, of a failed exchange or of a bad
/// response.
pub(crate) fn run_status(
    socket: &Path,
    corr: &str,
    target: Option<&str>,
) -> Result<RunStatus, Outcome> {
    let mut request = Map::new();
    request.insert("op".into(), Value::from("status"));
    request.insert("corr".into(), Value::from(corr));
    let limits = match target {
        Some(name) => {
            request.insert("results".into(), Value::Bool(true));
            request.insert("target".into(), Value::from(name));
            &RESULTS_LIMITS
        }
        None => &STATUS_LIMITS,
    };
    let response = ask_map(socket, request, limits)?;
    if let Some(outcome) = refusal(&response, "status") {
        return Err(outcome);
    }
    check_run_status(response).map_err(|detail| Outcome::failure("bad_response", detail, None))
}

/// Parses an answer to `status` of a run and checks its form.
#[cfg(test)]
pub(crate) fn parse_run_status(line: &[u8]) -> Result<RunStatus, String> {
    check_run_status(crate::gateway::parse_gateway(line)?)
}

/// Checks the form of an accepted answer to `status` of a run: a string `corr` and `state`,
/// `exit` 0 or 1, a `targets` array of objects with a string `target` and `progress`, and,
/// when there, a `lines` array of entries in the form of a `check` answer.
fn check_run_status(map: Map<String, Value>) -> Result<RunStatus, String> {
    if !map.get("corr").is_some_and(Value::is_string)
        || !map.get("state").is_some_and(Value::is_string)
    {
        return Err("the status of the run has no string corr or state".into());
    }
    if !matches!(map.get("exit").and_then(Value::as_u64), Some(0 | 1)) {
        return Err("the status of the run has no exit 0 or 1".into());
    }
    let Some(targets) = map.get("targets").and_then(Value::as_array) else {
        return Err("the status of the run has no targets array".into());
    };
    for item in targets {
        if !item.get("target").is_some_and(Value::is_string)
            || !item.get("progress").is_some_and(Value::is_string)
        {
            return Err("a target of the run has no string target or progress".into());
        }
    }
    if let Some(lines) = map.get("lines") {
        let Some(lines) = lines.as_array() else {
            return Err("the lines of the run are not an array".into());
        };
        lines.iter().try_for_each(check_check_item)?;
    }
    Ok(RunStatus(map))
}

/// The text line of a target of a run: `<target> <profile> <state> [<reason>]` for a target
/// stopped at the gate, `<target> <profile> clean=<n> finding=<n> check_failed=<n>
/// not_checked=<n> [<reason>]` for a target that is done, the same with `partial` before the counts
/// for a target with some lines missing, and `<target> <profile> <progress>` otherwise. The reason
/// after the counts is that of `no_checks`, the target line. An older gateway sends no such field.
pub(crate) fn target_text(item: &Value) -> String {
    let name = str_of(item.get("target"));
    let profile = item.get("profile").and_then(Value::as_str).unwrap_or("-");
    if let Some(gate) = item.get("gate").filter(|g| g.is_object()) {
        return with_reason(
            format!("{name} {profile} {}", str_of(gate.get("state"))),
            gate,
        );
    }
    let mark = match str_of(item.get("progress")) {
        "done" => "",
        "partial" => "partial ",
        progress => return format!("{name} {profile} {progress}"),
    };
    let count = |state: &str| {
        item.get("counts")
            .and_then(|c| c.get(state))
            .and_then(Value::as_u64)
            .unwrap_or(0)
    };
    let text = format!(
        "{name} {profile} {mark}clean={} finding={} check_failed={} not_checked={}",
        count("clean"),
        count("finding"),
        count("check_failed"),
        count("not_checked")
    );
    match item.get("no_checks").filter(|n| n.is_object()) {
        Some(no_checks) => with_reason(text, no_checks),
        None => text,
    }
}

/// `status --run <corr>`: one `status` request to the gateway. It prints `run <corr> <state>`,
/// each target's line and, with a target, that target's lines, and exits with the run's `exit`.
pub(crate) fn run(socket: &Path, corr: &str, target: Option<&str>) -> Outcome {
    let status = match run_status(socket, corr, target) {
        Ok(status) => status,
        Err(outcome) => return outcome,
    };
    let mut lines = vec![format!("run {corr} {}", status.state())];
    lines.extend(status.targets().iter().map(target_text));
    lines.extend(status.lines().iter().map(check_line));
    let fingerprint = status.fingerprint();
    let code = status.exit();
    Outcome {
        json: status.0,
        lines,
        error_text: None,
        fingerprint,
        code,
    }
}

/// The latest state of one check on one target, from its record line.
#[derive(Debug, PartialEq)]
struct CheckState {
    state: String,
    reason: Option<String>,
    seq: Value,
    time: Value,
}

/// The check column of the target line, which has no check id. `-` is never a check id.
const TARGET_LINE: &str = "-";

/// The latest line of each pair of target and check id, sorted by target and then check id.
#[derive(Debug)]
struct Latest {
    states: BTreeMap<(String, String), CheckState>,
    /// The built-in library, or `None` when it does not load.
    library: Option<Library>,
}

impl Latest {
    fn new(library: Option<Library>) -> Latest {
        Latest {
            states: BTreeMap::new(),
            library,
        }
    }

    /// Whether a line of this check shows that the target has checks for its release, so that its
    /// target line no longer holds. The line of a check that runs on every release does not show
    /// it. The line of a check that the library does not have, as in an old record, does. Without
    /// a library, no line does, so the target line stays.
    fn replaces_the_target_line(&self, check: &str) -> bool {
        self.library.as_ref().is_some_and(|library| {
            library
                .check(check)
                .is_none_or(|check| check.names_exact_releases())
        })
    }

    /// Keeps the line when it is the result of one check on one target: kind `check`,
    /// component `gateway`, action `check` or `retest`, a string `target` and a string
    /// `outputs.check`. The target line of a target on which no check that names exact releases ran
    /// (`outputs.check` null and `outputs.checks` 0) counts as the pair of the target and `-`,
    /// until the line of such a check replaces it. Lines with action `fix_plan` do not count. A later line of the same
    /// pair replaces the earlier one. A reason that is not a string counts as null.
    fn add(&mut self, line: &Value) {
        let is = |key: &str, want: &str| line.get(key).and_then(Value::as_str) == Some(want);
        if !(is("kind", "check")
            && is("component", "gateway")
            && (is("action", "check") || is("action", "retest")))
        {
            return;
        }
        let target_line = line.pointer("/outputs/check") == Some(&Value::Null)
            && line.pointer("/outputs/checks") == Some(&Value::from(0));
        let check = if target_line {
            Some(TARGET_LINE)
        } else {
            line.pointer("/outputs/check").and_then(Value::as_str)
        };
        let (Some(target), Some(check), Some(state)) = (
            line.get("target").and_then(Value::as_str),
            check,
            line.get("state").and_then(Value::as_str),
        ) else {
            return;
        };
        if !target_line && self.replaces_the_target_line(check) {
            self.states
                .remove(&(target.to_string(), TARGET_LINE.to_string()));
        }
        self.states.insert(
            (target.to_string(), check.to_string()),
            CheckState {
                state: state.to_string(),
                reason: line
                    .pointer("/outputs/reason")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                seq: line.get("seq").cloned().unwrap_or(Value::Null),
                time: line.get("time").cloned().unwrap_or(Value::Null),
            },
        );
    }

    /// The outcome: one line per pair, exit 0 when every pair is `clean`. The JSON of a target line
    /// has `check` null, as in `check --json`.
    fn outcome(self, fingerprint: String) -> Outcome {
        let mut lines = Vec::new();
        let mut checks = Vec::new();
        let mut all_clean = true;
        for ((target, check), entry) in self.states {
            all_clean &= entry.state == "clean";
            let text = format!("{target} {check} {}", entry.state);
            lines.push(match &entry.reason {
                Some(reason) => format!("{text} {reason}"),
                None => text,
            });
            let mut item = Map::new();
            item.insert("target".into(), Value::from(target));
            let check = (check != TARGET_LINE).then_some(check);
            item.insert("check".into(), Value::from(check));
            item.insert("state".into(), Value::from(entry.state));
            item.insert(
                "reason".into(),
                entry.reason.map_or(Value::Null, Value::from),
            );
            item.insert("seq".into(), entry.seq);
            item.insert("time".into(), entry.time);
            checks.push(Value::Object(item));
        }
        let mut outcome = Outcome::success(
            vec![("checks", Value::from(checks))],
            lines,
            Some(fingerprint),
        );
        outcome.code = if all_clean { 0 } else { 1 };
        outcome
    }
}

/// Reads the record in one pass with `read_chain`, once more after a short wait when it fails,
/// and prints the latest state of each check and target.
pub(crate) fn status(record: &Path) -> Outcome {
    let read = || {
        let mut latest = Latest::new(Library::built_in().ok());
        evidence::read_chain(record, |line| latest.add(&line)).map(|fp| (latest, fp))
    };
    let result = read().or_else(|_| {
        thread::sleep(RETRY_DELAY);
        read()
    });
    match result {
        Ok((latest, fp)) => latest.outcome(fp),
        Err(e) => record_failure(&e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn built_in() -> Latest {
        Latest::new(Some(Library::built_in().unwrap()))
    }

    /// A record line as `read_chain` passes it, with the fields that `status` reads.
    fn record_line(seq: u64, kind: &str, action: &str, target: Value, outputs: Value) -> Value {
        let state = if kind == "refusal" {
            Value::Null
        } else {
            outputs
                .get("state")
                .cloned()
                .unwrap_or(Value::from("clean"))
        };
        serde_json::json!({
            "seq": seq,
            "time": format!("2026-12-18T00:00:{seq:02}Z"),
            "kind": kind,
            "component": "gateway",
            "target": target,
            "action": action,
            "outputs": outputs,
            "state": state,
        })
    }

    fn checked(seq: u64, target: &str, check: &str, state: &str, reason: Value) -> Value {
        let mut line = record_line(
            seq,
            "check",
            "check",
            Value::from(target),
            serde_json::json!({"check": check, "reason": reason, "results": []}),
        );
        line["state"] = Value::from(state);
        line
    }

    #[test]
    fn status_keeps_the_latest_line_of_each_pair_in_sorted_order() {
        let lines = [
            checked(1, "web-1", "open-port", "finding", Value::Null),
            checked(2, "db-1", "open-port", "clean", Value::Null),
            checked(
                3,
                "web-1",
                "account-lock",
                "check_failed",
                Value::from("read_failed"),
            ),
            // Lines that do not count.
            record_line(
                4,
                "check",
                "scope_check",
                Value::from("web-1"),
                serde_json::json!({"host_key": "x"}),
            ),
            record_line(
                5,
                "check",
                "check",
                Value::from("web-1"),
                serde_json::json!({"reason": "unreachable", "detail": "x"}),
            ),
            record_line(
                6,
                "check",
                "check",
                Value::Null,
                serde_json::json!({"targets": 0}),
            ),
            record_line(
                7,
                "refusal",
                "check",
                Value::from("web-1"),
                serde_json::json!({"reason": "host_key_mismatch"}),
            ),
            record_line(
                8,
                "check",
                "check",
                Value::from(1),
                serde_json::json!({"check": "open-port"}),
            ),
            {
                let mut l = checked(9, "web-1", "open-port", "clean", Value::Null);
                l["component"] = Value::from("helper");
                l
            },
            // The later run changes the state, and a reason that is not a string counts as null.
            checked(10, "web-1", "open-port", "clean", Value::from(5)),
        ];
        let mut latest = built_in();
        for line in &lines {
            latest.add(line);
        }
        let o = latest.outcome(FP.to_string());
        assert_eq!(
            o.lines,
            [
                "db-1 open-port clean",
                "web-1 account-lock check_failed read_failed",
                "web-1 open-port clean",
            ]
        );
        assert_eq!(o.code, 1);
        let json: Value = serde_json::from_str(&o.json_line()).unwrap();
        assert_eq!(json["ok"], true);
        assert_eq!(json["error"], Value::Null);
        assert_eq!(json["fingerprint"], FP);
        assert_eq!(
            json["checks"][2],
            serde_json::json!({"target": "web-1", "check": "open-port", "state": "clean", "reason": null, "seq": 10, "time": "2026-12-18T00:00:10Z"})
        );
        assert_eq!(json["checks"][1]["reason"], "read_failed");
    }

    #[test]
    fn status_counts_retest_lines_and_not_fix_plan_lines() {
        let mut latest = built_in();
        latest.add(&checked(
            1,
            "web-1",
            "ssh-password-login",
            "clean",
            Value::Null,
        ));
        let mut planned = checked(2, "web-1", "ssh-password-login", "finding", Value::Null);
        planned["action"] = Value::from("fix_plan");
        latest.add(&planned);
        assert_eq!(latest.states.values().next().unwrap().state, "clean");
        let mut retested = checked(3, "web-1", "ssh-password-login", "finding", Value::Null);
        retested["action"] = Value::from("retest");
        latest.add(&retested);
        let o = latest.outcome(FP.to_string());
        assert_eq!(o.lines, ["web-1 ssh-password-login finding"]);
        assert_eq!(o.code, 1);
    }

    #[test]
    fn status_counts_the_target_line_until_a_check_line_replaces_it() {
        let mut latest = built_in();
        let target_line = record_line(
            1,
            "check",
            "check",
            Value::from("web-1"),
            serde_json::json!({
                "check": null,
                "checks": 0,
                "reason": "no_checks_for_distribution",
                "os_release": "debian 12",
                "state": "not_checked",
            }),
        );
        latest.add(&target_line);
        let o = latest.outcome(FP.to_string());
        assert_eq!(o.lines, ["web-1 - not_checked no_checks_for_distribution"]);
        assert_eq!(o.code, 1);
        let json: Value = serde_json::from_str(&o.json_line()).unwrap();
        assert!(json["checks"][0]["check"].is_null(), "{json}");
        assert!(json["checks"][0].get("check").is_some(), "{json}");

        let mut latest = built_in();
        latest.add(&target_line);
        latest.add(&checked(2, "web-1", "a", "clean", Value::Null));
        let o = latest.outcome(FP.to_string());
        assert_eq!(o.lines, ["web-1 a clean"]);
        assert_eq!(o.code, 0);
    }

    #[test]
    fn a_check_of_every_release_leaves_the_target_line() {
        const RELEASE: &str = "boot-os-supported";
        const TARGET: &str = "web-1 - not_checked no_checks_for_distribution";
        let target_line = |seq, action: &str| {
            record_line(
                seq,
                "check",
                action,
                Value::from("web-1"),
                serde_json::json!({
                    "check": null,
                    "checks": 0,
                    "reason": "no_checks_for_distribution",
                    "os_release": "ubuntu 22.04",
                    "state": "not_checked",
                }),
            )
        };
        let release = |seq, action: &str| {
            let mut line = checked(seq, "web-1", RELEASE, "clean", Value::Null);
            line["action"] = Value::from(action);
            line
        };
        let outcome = |lines: &[Value], mut latest: Latest| {
            lines.iter().for_each(|line| latest.add(line));
            let outcome = latest.outcome(FP.to_string());
            (outcome.lines, outcome.code)
        };
        let both = vec![TARGET.to_string(), format!("web-1 {RELEASE} clean")];
        let first = [target_line(1, "check"), release(2, "check")];
        // A run that ended between the two lines: the first run, then one after a complete run.
        assert_eq!(outcome(&first[..1], built_in()), (vec![TARGET.into()], 1));
        let cut = [&first[..], &[target_line(3, "check")]].concat();
        assert_eq!(outcome(&cut, built_in()), (both.clone(), 1));
        // A complete run, and a retest after it.
        assert_eq!(outcome(&first, built_in()), (both.clone(), 1));
        let retest = [
            &first[..],
            &[target_line(3, "retest"), release(4, "retest")],
        ]
        .concat();
        assert_eq!(outcome(&retest, built_in()), (both, 1));

        // The line of a check that names exact releases removes the target line, except when the
        // library did not load.
        let login = checked(3, "web-1", "ssh-password-login", "clean", Value::Null);
        let upgraded = [&first[..], &[login]].concat();
        let (lines, code) = outcome(&upgraded, built_in());
        assert_eq!(lines.len(), 2);
        assert_eq!((lines.contains(&TARGET.to_string()), code), (false, 0));
        let (lines, code) = outcome(&upgraded, Latest::new(None));
        assert_eq!((lines.contains(&TARGET.to_string()), code), (true, 1));
    }

    #[test]
    fn the_line_of_a_target_of_a_run() {
        let line = |item: Value| target_text(&item);
        assert_eq!(
            line(
                serde_json::json!({"target": "web-1", "profile": "baseline", "progress": "done",
                "counts": {"clean": 3, "finding": 1, "check_failed": 0, "not_checked": 2, "refused": 0},
                "gate": null})
            ),
            "web-1 baseline clean=3 finding=1 check_failed=0 not_checked=2"
        );
        assert_eq!(
            line(
                serde_json::json!({"target": "db-1", "profile": "strict", "progress": "done",
                "counts": {"refused": 1}, "gate": {"state": "refused", "reason": "host_key_mismatch"}})
            ),
            "db-1 strict refused host_key_mismatch"
        );
        assert_eq!(
            line(
                serde_json::json!({"target": "db-1", "profile": "strict", "progress": "waiting",
                "counts": {}, "gate": null})
            ),
            "db-1 strict waiting"
        );
        assert_eq!(
            line(
                serde_json::json!({"target": "db-1", "profile": "strict", "progress": "partial",
                "counts": {"clean": 2, "finding": 1}, "gate": null})
            ),
            "db-1 strict partial clean=2 finding=1 check_failed=0 not_checked=0"
        );
        let counts = "old-1 baseline clean=0 finding=1 check_failed=0 not_checked=1";
        for (no_checks, reason) in [
            (
                serde_json::json!({"state": "not_checked", "reason": "no_checks_for_distribution"}),
                " no_checks_for_distribution",
            ),
            (Value::Null, ""),
        ] {
            assert_eq!(
                line(
                    serde_json::json!({"target": "old-1", "profile": "baseline", "progress": "done",
                    "counts": {"finding": 1, "not_checked": 1}, "gate": null, "no_checks": no_checks})
                ),
                format!("{counts}{reason}")
            );
        }
    }

    #[test]
    fn the_form_of_the_status_of_a_run() {
        let ok = format!(
            r#"{{"ok":true,"corr":"r1","state":"running","exit":0,"targets":[{{"target":"web-1","progress":"checking"}}],"fingerprint":"{FP}"}}"#
        );
        let status = parse_run_status(ok.as_bytes()).unwrap();
        assert_eq!(status.state(), "running");
        assert_eq!(status.exit(), 0);
        assert_eq!(status.targets().len(), 1);
        assert!(status.lines().is_empty());
        assert_eq!(status.fingerprint().as_deref(), Some(FP));
        for bad in [
            ok.replace(r#""corr":"r1","#, ""),
            ok.replace(r#""exit":0"#, r#""exit":2"#),
            ok.replace(r#""exit":0"#, r#""exit":"0""#),
            ok.replace(
                r#""targets":[{"target":"web-1","progress":"checking"}]"#,
                r#""targets":{}"#,
            ),
            ok.replace(r#""progress":"checking""#, r#""progress":1"#),
            ok.replace(
                r#""fingerprint""#,
                r#""lines":[{"target":"web-1"}],"fingerprint""#,
            ),
            ok.replace(r#""fingerprint""#, r#""lines":{},"fingerprint""#),
            ok.replace(&format!(r#","fingerprint":"{FP}""#), ""),
        ] {
            assert!(parse_run_status(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn status_exit_code() {
        for (state, code) in [
            ("clean", 0),
            ("finding", 1),
            ("check_failed", 1),
            ("not_checked", 1),
        ] {
            let mut latest = built_in();
            latest.add(&checked(1, "web-1", "a", "clean", Value::Null));
            latest.add(&checked(2, "web-2", "a", state, Value::Null));
            assert_eq!(latest.outcome(FP.to_string()).code, code, "{state}");
        }
        let o = built_in().outcome(FP.to_string());
        assert_eq!(o.code, 0);
        assert!(o.lines.is_empty());
        assert_eq!(o.json["checks"], serde_json::json!([]));
    }
}
