//! `seawall-record-trace`: turns the record of a run into traces for `everystate conform`.
//!
//! It reads the record files of a record folder, such as an `evidence export` folder, and writes
//! two JSON Lines traces for each plan id (the `corr` of the lines of a plan): one in the actions of
//! `specs/Record.tla` and one in the actions of `specs/FixFlow.tla`. The trace format and the
//! mapping of each record line are in the README and in `specs/README.md`.
//!
//! It does not check the chain of fingerprints, which `scripts/verify_chain.py` does, so that an
//! altered record still reaches the conformance check. It does not judge the order of the lines
//! either: that is the conformance check's job.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde_json::{Map, Value, json};

/// The usage line of a usage error.
const USAGE: &str = "usage: seawall-record-trace <record folder> <out folder>";

/// The name that every plan of a trace takes, the one plan constant of the conform configs.
const PLAN: &str = "p1";

/// One trace line: the action of the spec, its arguments after the plan, and the values of the
/// spec variables after it that the line fixes. `None` leaves the variables unconstrained.
#[derive(Debug, Clone, PartialEq)]
struct Step {
    action: &'static str,
    params: Vec<&'static str>,
    state: Option<Value>,
}

/// The traces of one plan.
#[derive(Debug, Clone, PartialEq)]
struct PlanTrace {
    /// The plan id, the `corr` of its lines.
    plan: String,
    /// The lines of the trace for `specs/Record.tla`, the initial state first.
    record: Vec<String>,
    /// The lines of the trace for `specs/FixFlow.tla`, the initial state first.
    fixflow: Vec<String>,
    /// The `seq` of the recovery line where the FixFlow trace ends, which does not model a
    /// restart of the gateway.
    fixflow_cut: Option<u64>,
}

/// What a record holds: the traces of its plans and the number of lines with no plan.
#[derive(Debug, Clone, PartialEq)]
struct Converted {
    plans: Vec<PlanTrace>,
    no_plan: usize,
}

/// The plan ids that the helper and the gateway accept, so that a plan id is a safe file name.
fn valid_plan_id(id: &str) -> bool {
    let mut chars = id.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    id.len() <= 64
        && (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// A string field of a line, or null.
fn text<'a>(line: &'a Value, key: &str) -> Result<Option<&'a str>, String> {
    match line.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(format!("the field {key} is not a string or null")),
    }
}

/// The line as `specs/Record.tla` holds it in its variable `log`.
fn log_entry(kind: &str, action: &str, state: Option<&str>) -> Value {
    json!({ "kind": kind, "action": action, "state": state.unwrap_or("none") })
}

/// Whether the line is an outcome that the recovery at a start wrote.
fn recovered(line: &Value) -> bool {
    line.pointer("/inputs/op").and_then(Value::as_str) == Some("recover")
}

/// The action of `specs/Record.tla` that writes a line of a plan.
fn record_action(line: &Value, kind: &str, action: &str) -> Result<&'static str, String> {
    Ok(match (kind, action) {
        ("outcome", "apply" | "reverse") if recovered(line) => "Recover",
        ("check", "fix_plan") => "PlanLine",
        ("refusal", "fix_plan") => "PlanDropped",
        ("refusal", "fix_approve" | "fix_reverse") => "Refuse",
        ("approval", "fix_approve") => "WriteApproval",
        ("intent", "apply") => "WriteIntent",
        ("outcome", "apply") => "OutcomeApply",
        ("intent", "reverse") => "IntentReverse",
        ("outcome", "reverse") => "OutcomeReverse",
        _ => {
            return Err(format!(
                "no action of the record spec writes a {kind} line with action {action}"
            ));
        }
    })
}

/// The action of `specs/FixFlow.tla` for a line of a plan, its arguments after the plan, and
/// the plan state of the gateway after it when the line fixes it. A recovery line has none.
fn fixflow_step(line: &Value, kind: &str, action: &str, state: Option<&str>) -> Option<Step> {
    let step = |action: &'static str, gw: Option<&'static str>| Step {
        action,
        params: Vec::new(),
        state: gw.map(|g| json!({ "gw": { PLAN: g } })),
    };
    Some(match (kind, action, state) {
        ("outcome", ..) if recovered(line) => return None,
        ("check", "fix_plan", _) => {
            // A plan with a guard delay (a reachability-affecting step) arms the guard timer.
            let guard = line
                .pointer("/outputs/plan/guard_delay")
                .is_some_and(|g| !g.is_null());
            Step {
                action: "GwPlan",
                params: Vec::new(),
                state: Some(json!({ "gw": { PLAN: "pending" }, "guard": { PLAN: guard } })),
            }
        }
        ("refusal", "fix_plan", _) => step("GwDrop", Some("dropped")),
        ("refusal", "fix_approve", _)
            if line.pointer("/outputs/reason").and_then(Value::as_str) == Some("plan_expired") =>
        {
            step("GwExpire", Some("expired"))
        }
        ("refusal", ..) => step("GwRefuse", None),
        ("approval", ..) => step("GwApprove", Some("approved")),
        ("intent", "apply", _) => step("GwSendApply", None),
        ("outcome", "apply", Some("applied")) => step("GwApplied", Some("applied")),
        ("outcome", "apply", Some("unknown")) => step("GwApplyUnknown", Some("unknown")),
        ("outcome", "apply", _) => {
            // A failed health check after an ok apply, or an apply that failed.
            if line.pointer("/outputs/apply/ok").and_then(Value::as_bool) == Some(true) {
                step("GwHealthFailed", Some("rev_wait"))
            } else {
                step("GwApplyFailed", Some("failed"))
            }
        }
        ("intent", "reverse", _) => step("GwSendReverse", Some("reversing")),
        ("outcome", "reverse", state) => {
            let gw = match state {
                Some("reversed") => "reversed",
                Some("failed") => "reverse_failed",
                _ => "unknown",
            };
            Step {
                action: "GwReverseDone",
                params: vec![gw],
                state: Some(json!({ "gw": { PLAN: gw } })),
            }
        }
        // record_action refused every other line first.
        _ => return None,
    })
}

/// One line of a trace: the action with the plan and its other arguments, and the state.
fn trace_line(step: &Step) -> String {
    let mut params = vec![Value::from(PLAN)];
    params.extend(step.params.iter().map(|p| Value::from(*p)));
    let mut line = Map::new();
    line.insert("action".into(), Value::from(step.action));
    line.insert("params".into(), Value::Array(params));
    if let Some(state) = &step.state {
        line.insert("state".into(), state.clone());
    }
    Value::Object(line).to_string()
}

/// Converts the lines of a record, in write order. A line with a `corr` belongs to that plan;
/// a line with none, such as a gate line or a plain check line, is counted and skipped.
fn convert(lines: &[Value]) -> Result<Converted, String> {
    let mut plans: Vec<PlanTrace> = Vec::new();
    let mut logs: Vec<Vec<Value>> = Vec::new();
    let mut no_plan = 0;
    for (n, line) in lines.iter().enumerate() {
        let at = |e: String| format!("line {}: {e}", n + 1);
        if !line.is_object() {
            return Err(at("not a JSON object".into()));
        }
        let Some(corr) = text(line, "corr").map_err(at)? else {
            no_plan += 1;
            continue;
        };
        if !valid_plan_id(corr) {
            return Err(at(format!("the corr {corr:?} is not a plan id")));
        }
        let kind = text(line, "kind").map_err(at)?.unwrap_or("");
        let action = text(line, "action").map_err(at)?.unwrap_or("");
        let state = text(line, "state").map_err(at)?;
        let record = record_action(line, kind, action).map_err(at)?;
        let index = match plans.iter().position(|p| p.plan == corr) {
            Some(i) => i,
            None => {
                plans.push(PlanTrace {
                    plan: corr.to_string(),
                    record: vec![json!({ "state": { "log": { PLAN: [] } } }).to_string()],
                    fixflow: vec![
                        json!({ "state": { "gw": { PLAN: "none" }, "lines": 0 } }).to_string(),
                    ],
                    fixflow_cut: None,
                });
                logs.push(Vec::new());
                plans.len() - 1
            }
        };
        let (trace, log) = (&mut plans[index], &mut logs[index]);
        log.push(log_entry(kind, action, state));
        trace.record.push(trace_line(&Step {
            action: record,
            params: Vec::new(),
            state: Some(json!({ "log": { PLAN: log.clone() } })),
        }));
        if trace.fixflow_cut.is_some() {
            continue;
        }
        match fixflow_step(line, kind, action, state) {
            Some(mut step) => {
                // The count of the plan's record lines so far, which no unlogged step of the
                // spec can raise.
                let mut values = step.state.take().unwrap_or_else(|| json!({}));
                values["lines"] = json!(log.len());
                step.state = Some(values);
                trace.fixflow.push(trace_line(&step));
            }
            None => {
                trace.fixflow_cut = Some(line.get("seq").and_then(Value::as_u64).unwrap_or(0));
            }
        }
    }
    Ok(Converted { plans, no_plan })
}

/// The record files of a folder, `evidence-NNNNNN.jsonl`, in name order, which is write order.
fn record_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
    let mut files = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let digits = name
            .strip_prefix("evidence-")
            .and_then(|rest| rest.strip_suffix(".jsonl"));
        if digits.is_some_and(|d| d.len() == 6 && d.bytes().all(|b| b.is_ascii_digit())) {
            files.push(entry.path());
        }
    }
    files.sort();
    if files.is_empty() {
        return Err(format!("{} holds no record file", dir.display()));
    }
    Ok(files)
}

/// Reads every line of the record files of a folder.
fn read_record(dir: &Path) -> Result<Vec<Value>, String> {
    let mut lines = Vec::new();
    for file in record_files(dir)? {
        let shown = file.display();
        let text = fs::read_to_string(&file).map_err(|e| format!("cannot read {shown}: {e}"))?;
        for (n, line) in text.lines().enumerate() {
            let value = serde_json::from_str(line)
                .map_err(|e| format!("{shown} line {}: not JSON: {e}", n + 1))?;
            lines.push(value);
        }
    }
    Ok(lines)
}

/// Writes the two traces of each plan to the out folder, which it creates when missing.
fn write_traces(out: &Path, converted: &Converted) -> Result<(), String> {
    fs::create_dir_all(out).map_err(|e| format!("cannot create {}: {e}", out.display()))?;
    for plan in &converted.plans {
        for (suffix, lines) in [("record", &plan.record), ("fixflow", &plan.fixflow)] {
            let path = out.join(format!("{}.{suffix}.jsonl", plan.plan));
            let mut body = lines.join("\n");
            body.push('\n');
            fs::write(&path, body).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        }
    }
    Ok(())
}

/// Runs the program on its arguments and gives the lines of standard output.
fn run(args: &[String]) -> Result<Vec<String>, (u8, String)> {
    let [record, out] = args else {
        return Err((2, USAGE.to_string()));
    };
    let fail = |e: String| (1, e);
    let lines = read_record(Path::new(record)).map_err(fail)?;
    let converted = convert(&lines).map_err(fail)?;
    write_traces(Path::new(out), &converted).map_err(fail)?;
    let mut output: Vec<String> = converted
        .plans
        .iter()
        .filter_map(|p| {
            p.fixflow_cut.map(|seq| {
                format!(
                    "record-trace: {} fixflow trace ends before the recovery line {seq}",
                    p.plan
                )
            })
        })
        .collect();
    output.push(format!(
        "record-trace: {} plans, {} lines with no plan",
        converted.plans.len(),
        converted.no_plan
    ));
    Ok(output)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(lines) => {
            for line in lines {
                println!("{line}");
            }
            ExitCode::SUCCESS
        }
        Err((code, error)) => {
            eprintln!("record-trace: {error}");
            ExitCode::from(code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A record line of plan `corr` with the fields that the converter reads.
    fn line(corr: Option<&str>, kind: &str, action: &str, state: Option<&str>) -> Value {
        json!({ "corr": corr, "kind": kind, "action": action, "state": state, "outputs": {} })
    }

    fn actions(trace: &[String]) -> Vec<String> {
        trace
            .iter()
            .skip(1)
            .map(|l| {
                let v: Value = serde_json::from_str(l).unwrap();
                v["action"].as_str().unwrap().to_string()
            })
            .collect()
    }

    fn applied_plan(id: &str) -> Vec<Value> {
        let mut outcome = line(Some(id), "outcome", "apply", Some("applied"));
        outcome["outputs"] = json!({ "apply": { "ok": true } });
        vec![
            line(Some(id), "check", "fix_plan", Some("finding")),
            line(Some(id), "approval", "fix_approve", None),
            line(Some(id), "intent", "apply", None),
            outcome,
        ]
    }

    #[test]
    fn an_applied_plan_gives_both_traces() {
        let mut lines = vec![line(None, "check", "check", Some("clean"))];
        lines.extend(applied_plan("p0a"));
        let c = convert(&lines).unwrap();
        assert_eq!(c.no_plan, 1);
        assert_eq!(c.plans.len(), 1);
        let p = &c.plans[0];
        assert_eq!(p.plan, "p0a");
        assert_eq!(p.record[0], r#"{"state":{"log":{"p1":[]}}}"#);
        assert_eq!(
            actions(&p.record),
            ["PlanLine", "WriteApproval", "WriteIntent", "OutcomeApply"]
        );
        assert_eq!(
            p.record[4],
            concat!(
                r#"{"action":"OutcomeApply","params":["p1"],"state":{"log":{"p1":["#,
                r#"{"action":"fix_plan","kind":"check","state":"finding"},"#,
                r#"{"action":"fix_approve","kind":"approval","state":"none"},"#,
                r#"{"action":"apply","kind":"intent","state":"none"},"#,
                r#"{"action":"apply","kind":"outcome","state":"applied"}]}}}"#
            )
        );
        assert_eq!(p.fixflow[0], r#"{"state":{"gw":{"p1":"none"},"lines":0}}"#);
        assert_eq!(
            actions(&p.fixflow),
            ["GwPlan", "GwApprove", "GwSendApply", "GwApplied"]
        );
        assert_eq!(p.fixflow_cut, None);
    }

    #[test]
    fn a_failed_health_check_maps_to_the_reverse_of_the_run() {
        let id = Some("p0b");
        let mut failed = line(id, "outcome", "apply", Some("failed"));
        failed["outputs"] = json!({ "apply": { "ok": true }, "health": [] });
        let lines = vec![
            line(id, "check", "fix_plan", Some("finding")),
            line(id, "approval", "fix_approve", None),
            line(id, "intent", "apply", None),
            failed,
            line(id, "intent", "reverse", None),
            line(id, "outcome", "reverse", Some("reversed")),
        ];
        let p = &convert(&lines).unwrap().plans[0];
        assert_eq!(
            actions(&p.fixflow),
            [
                "GwPlan",
                "GwApprove",
                "GwSendApply",
                "GwHealthFailed",
                "GwSendReverse",
                "GwReverseDone"
            ]
        );
        assert_eq!(
            p.fixflow[6],
            r#"{"action":"GwReverseDone","params":["p1","reversed"],"state":{"gw":{"p1":"reversed"},"lines":6}}"#
        );
    }

    #[test]
    fn an_apply_that_failed_and_a_refusal_map_apart() {
        let id = Some("p0c");
        let mut refusal = line(Some("p0d"), "refusal", "fix_approve", None);
        refusal["outputs"] = json!({ "reason": "plan_expired" });
        let lines = vec![
            line(id, "check", "fix_plan", Some("finding")),
            line(id, "refusal", "fix_approve", None),
            line(id, "approval", "fix_approve", None),
            line(id, "intent", "apply", None),
            line(id, "outcome", "apply", Some("failed")),
            line(Some("p0d"), "check", "fix_plan", Some("finding")),
            refusal,
        ];
        let c = convert(&lines).unwrap();
        assert_eq!(
            actions(&c.plans[0].fixflow),
            [
                "GwPlan",
                "GwRefuse",
                "GwApprove",
                "GwSendApply",
                "GwApplyFailed"
            ]
        );
        assert_eq!(actions(&c.plans[1].fixflow), ["GwPlan", "GwExpire"]);
        assert_eq!(actions(&c.plans[1].record), ["PlanLine", "Refuse"]);
    }

    #[test]
    fn a_refusal_maps_in_any_plan_state() {
        // A refusal of a plan id that the gateway does not hold, then one while the plan runs.
        let id = Some("p0f");
        let mut unknown = line(id, "refusal", "fix_approve", None);
        unknown["outputs"] = json!({ "reason": "unknown_plan" });
        let mut busy = line(id, "refusal", "fix_approve", None);
        busy["outputs"] = json!({ "reason": "plan_not_pending" });
        let mut lines = vec![unknown];
        lines.extend(applied_plan("p0f"));
        lines.insert(4, busy);
        let p = &convert(&lines).unwrap().plans[0];
        assert_eq!(
            actions(&p.record),
            [
                "Refuse",
                "PlanLine",
                "WriteApproval",
                "WriteIntent",
                "Refuse",
                "OutcomeApply"
            ]
        );
        assert_eq!(
            actions(&p.fixflow),
            [
                "GwRefuse",
                "GwPlan",
                "GwApprove",
                "GwSendApply",
                "GwRefuse",
                "GwApplied"
            ]
        );
    }

    #[test]
    fn a_person_s_reverse_maps_to_the_reverse_lines() {
        let mut lines = applied_plan("p0e");
        lines.push(line(Some("p0e"), "intent", "reverse", None));
        lines.push(line(Some("p0e"), "outcome", "reverse", Some("failed")));
        let p = &convert(&lines).unwrap().plans[0];
        assert_eq!(actions(&p.record)[4..], ["IntentReverse", "OutcomeReverse"]);
        assert_eq!(
            p.fixflow[6],
            r#"{"action":"GwReverseDone","params":["p1","reverse_failed"],"state":{"gw":{"p1":"reverse_failed"},"lines":6}}"#
        );
    }

    #[test]
    fn a_recovery_line_ends_the_fixflow_trace_only() {
        let id = Some("p0f");
        let mut recovery = line(id, "outcome", "apply", Some("unknown"));
        recovery["inputs"] = json!({ "op": "recover" });
        recovery["seq"] = json!(9);
        let lines = vec![
            line(id, "check", "fix_plan", Some("finding")),
            line(id, "approval", "fix_approve", None),
            line(id, "intent", "apply", None),
            recovery,
            line(id, "intent", "reverse", None),
        ];
        let p = &convert(&lines).unwrap().plans[0];
        assert_eq!(actions(&p.record)[3..], ["Recover", "IntentReverse"]);
        assert_eq!(actions(&p.fixflow), ["GwPlan", "GwApprove", "GwSendApply"]);
        assert_eq!(p.fixflow_cut, Some(9));
    }

    #[test]
    fn a_line_out_of_order_still_converts() {
        let mut lines = applied_plan("p0g");
        lines.swap(1, 2);
        let p = &convert(&lines).unwrap().plans[0];
        assert_eq!(
            actions(&p.record),
            ["PlanLine", "WriteIntent", "WriteApproval", "OutcomeApply"]
        );
    }

    #[test]
    fn an_unknown_kind_or_action_of_a_plan_fails() {
        let lines = vec![line(Some("p0h"), "placed", "apply", None)];
        let e = convert(&lines).unwrap_err();
        assert_eq!(
            e,
            "line 1: no action of the record spec writes a placed line with action apply"
        );
        let lines = vec![line(Some("p0h"), "intent", "confirm", None)];
        assert!(convert(&lines).is_err());
        let lines = vec![line(Some("../x"), "intent", "apply", None)];
        assert_eq!(
            convert(&lines).unwrap_err(),
            r#"line 1: the corr "../x" is not a plan id"#
        );
        assert!(convert(&[json!("text")]).is_err());
    }

    #[test]
    fn the_record_of_the_fix_range_test_converts() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runs/fixes");
        let lines = read_record(&dir).unwrap();
        assert_eq!(lines.len(), 112);
        let c = convert(&lines).unwrap();
        assert_eq!(c.plans.len(), 12);
        assert_eq!(c.no_plan, 40);
        assert!(c.plans.iter().all(|p| p.fixflow_cut.is_none()));
        let first = &c.plans[0];
        assert_eq!(first.plan, "pce91868a6b071a52");
        assert_eq!(
            actions(&first.fixflow),
            [
                "GwPlan",
                "GwApprove",
                "GwSendApply",
                "GwApplied",
                "GwSendReverse",
                "GwReverseDone"
            ]
        );
    }

    #[test]
    fn the_program_writes_two_traces_for_each_plan() {
        let base = std::env::temp_dir().join(format!("record-trace-test-{}", std::process::id()));
        let record = base.join("record");
        let out = base.join("out");
        fs::create_dir_all(&record).unwrap();
        let body: Vec<String> = applied_plan("p0i").iter().map(Value::to_string).collect();
        fs::write(record.join("evidence-000001.jsonl"), body.join("\n") + "\n").unwrap();
        fs::write(record.join("notes.txt"), "not a record file").unwrap();
        let args = [record.display().to_string(), out.display().to_string()];
        let output = run(&args).unwrap();
        assert_eq!(output, ["record-trace: 1 plans, 0 lines with no plan"]);
        let written = fs::read_to_string(out.join("p0i.record.jsonl")).unwrap();
        assert_eq!(written.lines().count(), 5);
        assert!(out.join("p0i.fixflow.jsonl").is_file());
        assert_eq!(run(&args[..1]).unwrap_err().0, 2);
        let empty = base.join("empty");
        fs::create_dir_all(&empty).unwrap();
        let e = run(&[empty.display().to_string(), out.display().to_string()]).unwrap_err();
        assert_eq!(e.0, 1);
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn plan_ids_follow_the_helper_s_form() {
        assert!(valid_plan_id("pce91868a6b071a52"));
        assert!(valid_plan_id("_a-1"));
        assert!(!valid_plan_id(""));
        assert!(!valid_plan_id("1p"));
        assert!(!valid_plan_id("-p"));
        assert!(!valid_plan_id("p/1"));
        assert!(!valid_plan_id(&"p".repeat(65)));
    }
}
