//! `status`: reads the latest state of each check from the record, without the gateway.

use std::collections::BTreeMap;
use std::path::Path;
use std::thread;

use serde_json::{Map, Value};

use crate::output::Outcome;
use crate::record::{RETRY_DELAY, record_failure};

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
#[derive(Debug, Default)]
struct Latest(BTreeMap<(String, String), CheckState>);

impl Latest {
    /// Keeps the line when it is the result of one check on one target: kind `check`,
    /// component `gateway`, action `check` or `retest`, a string `target` and a string
    /// `outputs.check`. The target line of a target on which no check ran (`outputs.check` null
    /// and `outputs.checks` 0) counts as the pair of the target and `-`, until a check line of
    /// the target replaces it. Lines with action `fix_plan` do not count. A later line of the same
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
        if !target_line {
            self.0
                .remove(&(target.to_string(), TARGET_LINE.to_string()));
        }
        self.0.insert(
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

    /// The outcome: one line per pair, exit 0 when every pair is `clean`.
    fn outcome(self, fingerprint: String) -> Outcome {
        let mut lines = Vec::new();
        let mut checks = Vec::new();
        let mut all_clean = true;
        for ((target, check), entry) in self.0 {
            all_clean &= entry.state == "clean";
            let text = format!("{target} {check} {}", entry.state);
            lines.push(match &entry.reason {
                Some(reason) => format!("{text} {reason}"),
                None => text,
            });
            let mut item = Map::new();
            item.insert("target".into(), Value::from(target));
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
        let mut latest = Latest::default();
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
        let mut latest = Latest::default();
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
        let mut latest = Latest::default();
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
        assert_eq!(latest.0.values().next().unwrap().state, "clean");
        let mut retested = checked(3, "web-1", "ssh-password-login", "finding", Value::Null);
        retested["action"] = Value::from("retest");
        latest.add(&retested);
        let o = latest.outcome(FP.to_string());
        assert_eq!(o.lines, ["web-1 ssh-password-login finding"]);
        assert_eq!(o.code, 1);
    }

    #[test]
    fn status_counts_the_target_line_until_a_check_line_replaces_it() {
        let mut latest = Latest::default();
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

        let mut latest = Latest::default();
        latest.add(&target_line);
        latest.add(&checked(2, "web-1", "a", "clean", Value::Null));
        let o = latest.outcome(FP.to_string());
        assert_eq!(o.lines, ["web-1 a clean"]);
        assert_eq!(o.code, 0);
    }

    #[test]
    fn status_exit_code() {
        for (state, code) in [
            ("clean", 0),
            ("finding", 1),
            ("check_failed", 1),
            ("not_checked", 1),
        ] {
            let mut latest = Latest::default();
            latest.add(&checked(1, "web-1", "a", "clean", Value::Null));
            latest.add(&checked(2, "web-2", "a", state, Value::Null));
            assert_eq!(latest.outcome(FP.to_string()).code, code, "{state}");
        }
        let o = Latest::default().outcome(FP.to_string());
        assert_eq!(o.code, 0);
        assert!(o.lines.is_empty());
        assert_eq!(o.json["checks"], serde_json::json!([]));
    }
}
