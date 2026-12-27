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
//!
//! With `--signed-plans`, it reads instead the `signed-plans.jsonl` that the case `signed-plans`
//! of `seawall-range-test` writes, one line per helper call, and writes one trace in the actions
//! of `specs/SignedPlans.tla`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde_json::{Map, Value, json};

/// The usage line of a usage error.
const USAGE: &str =
    "usage: seawall-record-trace <record folder> <out folder> | --signed-plans <file> <out folder>";

/// The name that every plan of a trace takes, the one plan constant of the conform configs.
const PLAN: &str = "p1";

/// The most recovery lines of one plan: `MaxRestarts` of `specs/Record.conform.cfg`. Each
/// restart of the gateway writes at most one recovery line for a plan, so a plan with more has
/// more restarts than the conform config allows. A line of `fix_settle` needs no restart, so it does
/// not count.
const MAX_RESTARTS: usize = 4;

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
    /// The `seq` of the first line of a recovery or of a `fix_settle`, where the FixFlow trace ends. Its
    /// conform config has no restart of the gateway and no `fix_settle`.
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

/// Whether the line is an outcome that a `fix_settle` of the running gateway wrote.
fn settled(line: &Value) -> bool {
    line.pointer("/inputs/request/op").and_then(Value::as_str) == Some("fix_settle")
}

/// The action of `specs/Record.tla` that writes a line of a plan.
fn record_action(line: &Value, kind: &str, action: &str) -> Result<&'static str, String> {
    Ok(match (kind, action) {
        ("outcome", "apply" | "reverse") if recovered(line) => "Recover",
        ("outcome", "apply" | "reverse") if settled(line) => "OutcomeSettle",
        ("check", "fix_plan") => "PlanLine",
        ("refusal", "fix_plan") => "PlanDropped",
        ("refusal", "fix_approve" | "fix_decline" | "fix_reverse") => "Refuse",
        ("approval", "fix_approve") => "WriteApproval",
        ("decline", "fix_decline") => "WriteDecline",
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
/// the plan state of the gateway after it when the line fixes it. A line of a recovery or of a
/// `fix_settle` has none.
fn fixflow_step(line: &Value, kind: &str, action: &str, state: Option<&str>) -> Option<Step> {
    let step = |action: &'static str, gw: Option<&'static str>| Step {
        action,
        params: Vec::new(),
        state: gw.map(|g| json!({ "gw": { PLAN: g } })),
    };
    Some(match (kind, action, state) {
        ("outcome", ..) if recovered(line) || settled(line) => return None,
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
        // A pending plan ends with nothing sent, by a stop or by a decline.
        ("refusal", "fix_plan", _) | ("decline", ..) => step("GwDrop", Some("dropped")),
        ("refusal", "fix_approve" | "fix_decline", _)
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

/// The actions of the lines of a run of domains: `run` of its `intent` and its `outcome`, `daily` and
/// `before_run` of a `proof`, `domain_daily` and `discover` of a refusal, and `outside_check` of a
/// `check`.
const DOMAIN_ACTIONS: [&str; 6] = [
    "run",
    "daily",
    "before_run",
    "domain_daily",
    "discover",
    "outside_check",
];

/// Converts the lines of a record, in write order. A line with a `corr` belongs to that plan;
/// a line with none, such as a gate line of `fix_plan` or a line of `draft_add`, `check_approve`
/// or `check_withdraw`, a line of a run, whose `corr` is the run's id (action `check` or
/// `retest`, or for a run of domains one of [`DOMAIN_ACTIONS`]), and a line of an import of
/// security data (action `import`, whose `corr` is the id of a run or of the import), belong to no
/// plan and are counted and skipped.
fn convert(lines: &[Value]) -> Result<Converted, String> {
    let mut plans: Vec<PlanTrace> = Vec::new();
    let mut logs: Vec<Vec<Value>> = Vec::new();
    let mut recoveries: Vec<usize> = Vec::new();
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
        // The `run`, `read`, gate, `check` and refusal lines of a run of checks, and the
        // `data_import` and refusal lines of an import.
        let action = text(line, "action").map_err(at)?;
        if matches!(action, Some("check" | "retest" | "import"))
            || action.is_some_and(|action| DOMAIN_ACTIONS.contains(&action))
        {
            no_plan += 1;
            continue;
        }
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
                recoveries.push(0);
                plans.len() - 1
            }
        };
        if kind == "outcome" && recovered(line) {
            recoveries[index] += 1;
            if recoveries[index] > MAX_RESTARTS {
                return Err(at(format!(
                    "the plan {corr} has more than {MAX_RESTARTS} recovery lines, the MaxRestarts of specs/Record.conform.cfg"
                )));
            }
        }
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

/// The name of record file number n, as `file_name` of `crates/evidence` gives it.
fn record_file_name(n: u64) -> String {
    format!("evidence-{n:06}.jsonl")
}

/// The record files of a folder in number order, which is write order. A file counts when its
/// name is the canonical name of its number, as `record_files` of `crates/evidence` reads them:
/// `evidence-000002.jsonl` and `evidence-1000000.jsonl` count, `evidence-2.jsonl` does not.
/// A gap in the numbers is not an error here.
fn record_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
    let mut numbered = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(digits) = name
            .strip_prefix("evidence-")
            .and_then(|rest| rest.strip_suffix(".jsonl"))
        else {
            continue;
        };
        if !digits.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if let Ok(n) = digits.parse::<u64>()
            && record_file_name(n) == name
        {
            numbered.push((n, entry.path()));
        }
    }
    numbered.sort_unstable_by_key(|(n, _)| *n);
    if numbered.is_empty() {
        return Err(format!("{} holds no record file", dir.display()));
    }
    Ok(numbered.into_iter().map(|(_, path)| path).collect())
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
    let fail = |e: String| (1, e);
    if let [flag, file, out] = args
        && flag == "--signed-plans"
    {
        return run_signed_plans(Path::new(file), Path::new(out)).map_err(fail);
    }
    let [record, out] = args else {
        return Err((2, USAGE.to_string()));
    };
    if record.starts_with("--") {
        return Err((2, USAGE.to_string()));
    }
    let lines = read_record(Path::new(record)).map_err(fail)?;
    let converted = convert(&lines).map_err(fail)?;
    write_traces(Path::new(out), &converted).map_err(fail)?;
    let mut output: Vec<String> = converted
        .plans
        .iter()
        .filter_map(|p| {
            p.fixflow_cut.map(|seq| {
                format!(
                    "record-trace: {} fixflow trace ends before the recovered line {seq}",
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

// ---------------------------------------------------------------------------------------------
// The signed-plans trace.

/// The file of the signed-plans trace in the out folder.
const SIGNED_PLANS_TRACE: &str = "signed-plans.signedplans.jsonl";

/// The most blocks of the trace: `Blocks = {1, ..., 7}` of `specs/SignedPlans.conform.cfg`.
const MAX_BLOCKS: u64 = 7;

/// The last clock of the trace: `MaxClock` of `specs/SignedPlans.conform.cfg`.
const MAX_CLOCK: u64 = 6;

/// The one helper process of the trace: `Slots = {1}`.
const SLOT: u64 = 1;

/// The key of the range's approver, the one key of `Enrolled`.
const ENROLLED: &str = "k1";

/// The key that no approvers file enrolls: `Rogue`.
const ROGUE: &str = "k3";

/// The signer of a message with no signature.
const UNSIGNED: &str = "none";

/// `Day` of the conform config: how long after its not-after a nonce file is kept.
const DAY: u64 = 1;

/// The standard error of a refusal of the helper, before its reason.
const REFUSED: &str = "seawall-helper: refused: ";

/// A call of the case: its role and its call.
type CaseCall = (&'static str, &'static str);

/// The calls of the case. A complete record holds each one once.
const CASE_CALLS: [CaseCall; 10] = [
    ("signature_missing", "apply"),
    ("plan_mismatch", "apply"),
    ("plan_expired", "apply"),
    ("key_unknown", "apply"),
    ("host_key_mismatch", "apply"),
    ("signed", "apply"),
    ("signed", "reverse"),
    ("replayed", "apply"),
    ("cancel", "cancel"),
    ("cancelled", "apply"),
];

/// The calls that name the plan of another call, each with that other call. Every other call names a
/// plan of its own.
const SHARED_PLANS: [(CaseCall, CaseCall); 3] = [
    (("signed", "reverse"), ("signed", "apply")),
    (("replayed", "apply"), ("signed", "apply")),
    (("cancelled", "apply"), ("cancel", "cancel")),
];

/// `NotAfter(b)` of `specs/SignedPlans.tla`.
fn not_after(block: u64) -> u64 {
    2 * block - 1
}

/// One line of `signed-plans.jsonl`: one helper call of the case.
#[derive(Debug, Clone, PartialEq)]
struct HelperCall {
    plan: String,
    role: String,
    /// `apply`, `cancel` for `apply cancel`, or `reverse`.
    call: String,
    exit: Option<u64>,
    stdout_empty: bool,
    stderr: String,
    /// Whether the object differs from its state before the call; `None` when the case did not
    /// read it.
    changed: Option<bool>,
}

/// Reads one line of `signed-plans.jsonl`.
fn helper_call(line: &Value) -> Result<HelperCall, String> {
    if !line.is_object() {
        return Err("not a JSON object".into());
    }
    let string = |key: &str| text(line, key)?.ok_or_else(|| format!("the field {key} is missing"));
    let plan = string("plan")?;
    if !valid_plan_id(plan) {
        return Err(format!("the plan {plan:?} is not a plan id"));
    }
    let call = string("call")?;
    if !matches!(call, "apply" | "cancel" | "reverse") {
        return Err(format!("the call {call:?} is not apply, cancel or reverse"));
    }
    let role = string("role")?;
    if (call == "cancel") != (role == "cancel") {
        return Err(format!("the call {call:?} has the role {role:?}"));
    }
    let exit = match line.get("exit") {
        None | Some(Value::Null) => None,
        Some(v) => Some(v.as_u64().ok_or("the field exit is not a number or null")?),
    };
    let stdout_empty = line
        .get("stdout_empty")
        .and_then(Value::as_bool)
        .ok_or("the field stdout_empty is not a boolean")?;
    let changed = match line.get("changed") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => return Err("the field changed is not a boolean or null".into()),
    };
    Ok(HelperCall {
        plan: plan.to_string(),
        role: role.to_string(),
        call: call.to_string(),
        exit,
        stdout_empty,
        stderr: string("stderr")?.to_string(),
        changed,
    })
}

/// The message of an apply or a cancel on the helper's standard input, from the role of the plan:
/// the key that signed it and whether its block differs from what the key signed. The second value
/// says whether an enrolled key signed the block, so that the trace signs and approves it first.
/// `host_key_mismatch` is an altered block: the signature covers the host key fingerprint.
fn message(role: &str) -> Result<(&'static str, bool, bool), String> {
    Ok(match role {
        "signature_missing" => (UNSIGNED, false, false),
        "plan_mismatch" | "host_key_mismatch" => (ENROLLED, true, true),
        "plan_expired" | "signed" | "replayed" | "cancel" | "cancelled" => (ENROLLED, false, true),
        "key_unknown" => (ROGUE, false, false),
        _ => return Err(format!("the role {role:?} is not a role of the case")),
    })
}

/// The one reason for which the helper refuses a plan of this role; `None` for a role that it must
/// not refuse. The five refused plans have their reason as the role.
fn refusal_reason(role: &str) -> Option<&str> {
    match role {
        "signed" | "cancel" => None,
        "replayed" | "cancelled" => Some("plan_replayed"),
        reason => Some(reason),
    }
}

/// What a call did, from its observed fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    /// Exit 64, no standard output, the helper's refusal line with the reason of the role, and the
    /// object unchanged.
    Refused,
    /// Exit 0, no output and the object changed.
    Applied,
    /// Exit 0 of a cancel, no output and the object unchanged.
    Cancelled,
}

/// The outcome of an apply or a cancel. Any other combination of the fields is an error. So is a
/// refusal for another reason than the one of the role, and a refusal of `signed` or `cancel`.
fn outcome(call: &HelperCall) -> Result<Outcome, String> {
    let Some(changed) = call.changed else {
        return Err("changed is null: the case did not read the object".into());
    };
    let refusal = refusal_reason(&call.role)
        .is_some_and(|reason| call.stderr.strip_prefix(REFUSED) == Some(reason));
    let cancel = call.call == "cancel";
    match (call.exit, call.stdout_empty, changed) {
        (Some(64), true, false) if refusal => Ok(Outcome::Refused),
        (Some(0), true, true) if call.stderr.is_empty() && !cancel => Ok(Outcome::Applied),
        (Some(0), true, false) if call.stderr.is_empty() && cancel => Ok(Outcome::Cancelled),
        _ => Err(format!(
            "exit {:?}, standard output {}, standard error {:?} and changed {changed} are not a refusal for the reason of the role {:?}, an applied step or a cancelled plan",
            call.exit,
            if call.stdout_empty {
                "empty"
            } else {
                "not empty"
            },
            call.stderr,
            call.role
        )),
    }
}

/// The helper's state that the trace follows, as the model computes it.
#[derive(Debug, Default)]
struct HelperState {
    clock: u64,
    /// The applies that changed the target: the block and whether the model counts it valid.
    applied: Vec<(u64, bool)>,
    used: Vec<u64>,
    nonces: Vec<u64>,
}

impl HelperState {
    /// The state of a line: the clock, the applies and the nonces, and `pc` and `msg` where the
    /// line gives them. Every line holds the applies and the nonces, so that no apply and no cancel
    /// can stand between two lines.
    fn observed(&self, pc: Option<&str>, msg: Option<&Value>) -> Value {
        let mut state = Map::new();
        state.insert("clock".into(), json!(self.clock));
        if let Some(pc) = pc {
            state.insert("pc".into(), json!({ SLOT.to_string(): pc }));
        }
        if let Some(msg) = msg {
            state.insert("msg".into(), json!({ SLOT.to_string(): msg }));
        }
        let applied: Vec<Value> = self
            .applied
            .iter()
            .map(|(b, ok)| json!({ "block": b, "ok": ok }))
            .collect();
        state.insert("applied".into(), Value::Array(applied));
        state.insert("used".into(), json!(self.used));
        state.insert("nonces".into(), json!(self.nonces));
        Value::Object(state)
    }

    /// `Cancel` of a block: its nonce file, and the block counts as used.
    fn cancel(&mut self, block: u64) {
        for set in [&mut self.used, &mut self.nonces] {
            if !set.contains(&block) {
                set.push(block);
                set.sort_unstable();
            }
        }
    }

    /// `Claim` of a message that applies: the apply with `ok` as the model computes it (an
    /// unaltered block that the enrolled key signed, inside its not-after, whose nonce never
    /// applied), its nonce file, then the removal of the old nonce files. An apply that the model
    /// counts invalid adds an entry that `Claim` never adds with every guard on, so the trace
    /// does not conform.
    fn claim(&mut self, block: u64, signer: &str, altered: bool) {
        let ok = signer == ENROLLED
            && !altered
            && self.clock <= not_after(block)
            && !self.used.contains(&block);
        if !self.applied.contains(&(block, ok)) {
            self.applied.push((block, ok));
            self.applied.sort_unstable();
        }
        self.cancel(block);
        let clock = self.clock;
        self.nonces.retain(|c| clock <= not_after(*c) + DAY);
    }
}

/// One line of the signed-plans trace.
fn signed_line(action: &str, params: Option<Value>, state: Value) -> String {
    let mut line = Map::new();
    line.insert("action".into(), Value::from(action));
    if let Some(params) = params {
        line.insert("params".into(), params);
    }
    line.insert("state".into(), state);
    Value::Object(line).to_string()
}

/// The signed-plans trace and the lines that the program prints for it.
#[derive(Debug, Clone, PartialEq)]
struct SignedTrace {
    lines: Vec<String>,
    notes: Vec<String>,
    calls: usize,
    blocks: u64,
}

/// Checks one call against the calls before it: the case sends it, and sends it once. The trace does
/// not show the reverse, so its place is checked here: after the apply of `signed` and before
/// `replayed`. `check_plans` compares the plans.
fn check_call(earlier: &[HelperCall], call: &HelperCall) -> Result<(), String> {
    let HelperCall { plan, role, .. } = call;
    let sent = |role: &str, name: &str| earlier.iter().any(|c| c.role == role && c.call == name);
    if !CASE_CALLS.contains(&(role.as_str(), call.call.as_str())) {
        return Err(format!(
            "the call {:?} of the role {role:?} is not in the case",
            call.call
        ));
    }
    if sent(role, &call.call) {
        return Err(format!(
            "the call {:?} of the role {role:?} comes a second time",
            call.call
        ));
    }
    if call.call == "reverse" && (!sent("signed", "apply") || sent("replayed", "apply")) {
        return Err(format!(
            "the reverse of {plan} does not come after the apply of the role \"signed\" and before the one of \"replayed\""
        ));
    }
    Ok(())
}

/// Checks that each call of `SHARED_PLANS` names the plan of its other call, wherever the two stand
/// in the file. A pair with a missing call is not compared. The trace does not show every wrong plan:
/// the model refuses the apply of any plan whose nonce is used.
fn check_plans(calls: &[HelperCall]) -> Result<(), String> {
    let find = |(role, name): CaseCall| {
        calls
            .iter()
            .enumerate()
            .find(|(_, c)| c.role == role && c.call == name)
    };
    for (call, other) in SHARED_PLANS {
        if let (Some((n, found)), Some((_, owner))) = (find(call), find(other))
            && found.plan != owner.plan
        {
            return Err(format!(
                "line {}: the call {:?} of the role {:?} names the plan {}, not {}, the plan of the call {:?} of the role {:?}",
                n + 1,
                found.call,
                found.role,
                found.plan,
                owner.plan,
                owner.call,
                owner.role
            ));
        }
    }
    Ok(())
}

/// Converts the calls of the case, in the order sent, into one trace in the actions of
/// `specs/SignedPlans.tla`. Each plan id gets a block number in the order of its first apply
/// or cancel. Each call of `CASE_CALLS` must come exactly once, and the calls must name seven plans.
/// Of the order, only the place of the reverse is checked here (`check_call`): `everystate conform`
/// judges the trace. The calls that are there are judged first, then their plans (`check_plans`),
/// and a missing call last. So the record of a run that stopped at a call whose fields fit no
/// outcome gives the error of that call.
/// The blocks that the case signed with an enrolled key are signed and approved first, at clock 0.
/// Before the call of the expired block, the clock ticks to its not-after plus one, so it is
/// expired then and every other block is valid at its call. A refused call is a `Start` that
/// leaves its slot idle, or for `replayed` and `cancelled` a `Start`, `TakeLock` and a `Claim`
/// that changes nothing; an applied call is a `Start`, `TakeLock` and a `Claim` that applies. A
/// cancel is one `Cancel`. `Start` and `Cancel` are applied under an `\E` over a set that depends
/// on the state, so everystate cannot name them: their lines name `Next`. The `pc` and `msg` of a
/// `Start` and the new nonce of a `Cancel` say which step it is. The reverse call is not in the
/// spec: it is checked and skipped.
fn convert_signed_plans(lines: &[Value]) -> Result<SignedTrace, String> {
    let mut calls = Vec::new();
    for (n, line) in lines.iter().enumerate() {
        calls.push(helper_call(line).map_err(|e| format!("line {}: {e}", n + 1))?);
    }
    if calls.is_empty() {
        return Err("the file holds no call".into());
    }
    let mut blocks: Vec<&str> = Vec::new();
    let mut signed: Vec<u64> = Vec::new();
    for (n, call) in calls.iter().enumerate() {
        let (_, _, enrolled) = message(&call.role).map_err(|e| format!("line {}: {e}", n + 1))?;
        if call.call == "reverse" || blocks.contains(&call.plan.as_str()) {
            continue;
        }
        blocks.push(&call.plan);
        let block = blocks.len() as u64;
        if block > MAX_BLOCKS {
            return Err(format!(
                "line {}: more than {MAX_BLOCKS} plans, the Blocks of specs/SignedPlans.conform.cfg",
                n + 1
            ));
        }
        if enrolled {
            signed.push(block);
        }
    }
    let mut state = HelperState::default();
    let mut out = vec![json!({ "state": state.observed(Some("idle"), None) }).to_string()];
    for block in &signed {
        let clock = state.observed(None, None);
        out.push(signed_line("Sign", Some(json!([block])), clock.clone()));
        out.push(signed_line(
            "Approve",
            Some(json!([block, ENROLLED])),
            clock,
        ));
    }
    let mut notes = Vec::new();
    for (n, call) in calls.iter().enumerate() {
        let at = |e: String| format!("line {}: {e}", n + 1);
        check_call(&calls[..n], call).map_err(at)?;
        if call.call == "reverse" {
            if call.exit != Some(0)
                || !call.stdout_empty
                || !call.stderr.is_empty()
                || call.changed != Some(true)
            {
                return Err(at(format!(
                    "the reverse of {} exited {:?} with standard output {}, standard error {:?} and changed {:?}, not exit 0, no output and the object restored",
                    call.plan,
                    call.exit,
                    if call.stdout_empty {
                        "empty"
                    } else {
                        "not empty"
                    },
                    call.stderr,
                    call.changed
                )));
            }
            notes.push(format!(
                "record-trace: signed-plans: the reverse of {} is not in SignedPlans.tla: checked and skipped",
                call.plan
            ));
            continue;
        }
        let block = blocks
            .iter()
            .position(|p| *p == call.plan)
            .map_or(0, |i| i as u64 + 1);
        let (signer, altered, _) = message(&call.role).map_err(at)?;
        let msg = json!({ "block": block, "signer": signer, "altered": altered });
        if call.role == "plan_expired" {
            if not_after(block) + 1 > MAX_CLOCK {
                return Err(at(format!(
                    "the expired plan {} is block {block}, and its clock {} passes {MAX_CLOCK}, the MaxClock of specs/SignedPlans.conform.cfg",
                    call.plan,
                    not_after(block) + 1
                )));
            }
            while state.clock < not_after(block) + 1 {
                state.clock += 1;
                out.push(signed_line("Tick", None, state.observed(None, None)));
            }
        }
        let start = |state: &HelperState, pc: &str| {
            signed_line("Next", None, state.observed(Some(pc), Some(&msg)))
        };
        match outcome(call).map_err(at)? {
            Outcome::Cancelled => {
                state.cancel(block);
                out.push(signed_line("Next", None, state.observed(None, None)));
            }
            Outcome::Refused if !matches!(call.role.as_str(), "replayed" | "cancelled") => {
                out.push(start(&state, "idle"));
            }
            outcome => {
                out.push(start(&state, "checked"));
                out.push(signed_line(
                    "TakeLock",
                    Some(json!([SLOT])),
                    state.observed(None, None),
                ));
                if outcome == Outcome::Applied {
                    state.claim(block, signer, altered);
                }
                out.push(signed_line(
                    "Claim",
                    Some(json!([SLOT])),
                    state.observed(Some("idle"), Some(&msg)),
                ));
            }
        }
    }
    check_plans(&calls)?;
    let missing = CASE_CALLS
        .iter()
        .find(|(role, name)| !calls.iter().any(|c| c.role == *role && c.call == *name));
    if let (Some((role, name)), Some(last)) = (missing, calls.last()) {
        return Err(format!(
            "the call {name:?} of the role {role:?} is missing, and the last line is the call {:?} of the role {:?}",
            last.call, last.role
        ));
    }
    if blocks.len() as u64 != MAX_BLOCKS {
        return Err(format!(
            "the calls name {} plans, not {MAX_BLOCKS}: two roles share a plan that the case does not share",
            blocks.len()
        ));
    }
    Ok(SignedTrace {
        lines: out,
        notes,
        calls: calls.len(),
        blocks: blocks.len() as u64,
    })
}

/// Reads `signed-plans.jsonl`, writes its trace to the out folder and gives the lines to print.
fn run_signed_plans(file: &Path, out: &Path) -> Result<Vec<String>, String> {
    let shown = file.display();
    let text = fs::read_to_string(file).map_err(|e| format!("cannot read {shown}: {e}"))?;
    let mut lines = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let value = serde_json::from_str(line)
            .map_err(|e| format!("{shown} line {}: not JSON: {e}", n + 1))?;
        lines.push(value);
    }
    let trace = convert_signed_plans(&lines).map_err(|e| format!("{shown} {e}"))?;
    fs::create_dir_all(out).map_err(|e| format!("cannot create {}: {e}", out.display()))?;
    let path = out.join(SIGNED_PLANS_TRACE);
    let mut body = trace.lines.join("\n");
    body.push('\n');
    fs::write(&path, body).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    let mut output = trace.notes;
    output.push(format!(
        "record-trace: signed-plans: {} calls, {} blocks",
        trace.calls, trace.blocks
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
    fn the_lines_of_a_check_run_belong_to_no_plan() {
        let run = Some("r0123456789abcdef");
        let mut lines = vec![
            line(run, "run", "check", None),
            line(run, "read", "check", None),
        ];
        lines.extend(applied_plan("p0r"));
        lines.insert(3, line(run, "refusal", "check", None));
        lines.insert(4, line(run, "check", "check", Some("finding")));
        lines.push(line(run, "refusal", "check", None));
        lines.push(line(run, "run", "check", None));
        let c = convert(&lines).unwrap();
        assert_eq!(c.no_plan, 6);
        // The lines of a re-test beside the plan are skipped too.
        let retest: Vec<Value> = lines
            .iter()
            .cloned()
            .map(|mut line| {
                if line["action"] == "check" {
                    line["action"] = json!("retest");
                }
                line
            })
            .collect();
        assert_eq!(convert(&retest).unwrap(), c);
        assert_eq!(c.plans.len(), 1);
        assert_eq!(c.plans[0].plan, "p0r");
        assert_eq!(
            actions(&c.plans[0].record),
            ["PlanLine", "WriteApproval", "WriteIntent", "OutcomeApply"]
        );
        assert_eq!(
            c,
            convert(&applied_plan("p0r"))
                .map(|mut c| {
                    c.no_plan = 6;
                    c
                })
                .unwrap()
        );
    }

    #[test]
    fn the_lines_of_check_files_belong_to_no_plan() {
        let plan = applied_plan("p0f");
        let mut lines = Vec::new();
        // One line between each two lines of the plan, and at both ends. The approval of a file is
        // not the approval of the plan.
        let files = [
            ("draft", "draft_add"),
            ("approval", "check_approve"),
            ("withdrawal", "check_withdraw"),
            ("refusal", "draft_add"),
            ("refusal", "check_approve"),
            ("refusal", "check_withdraw"),
        ];
        for n in 0..=plan.len().max(files.len()) {
            let (kind, action) = files[n % files.len()];
            lines.push(line(None, kind, action, None));
            lines.extend(plan.get(n).cloned());
        }
        let without = convert(&plan).unwrap();
        let mut with = convert(&lines).unwrap();
        assert_eq!(with.no_plan, without.no_plan + lines.len() - plan.len());
        with.no_plan = without.no_plan;
        assert_eq!(with, without);
    }

    #[test]
    fn the_lines_of_a_run_of_domains_belong_to_no_plan() {
        let run = Some("r0123456789abcdef");
        let plan = applied_plan("p0d");
        let lines = [
            plan[0].clone(),
            line(run, "intent", "run", None),
            plan[1].clone(),
            line(run, "proof", "daily", Some("proved")),
            line(run, "proof", "before_run", Some("proved")),
            line(run, "check", "outside_check", Some("finding")),
            line(run, "refusal", "discover", None),
            line(None, "proof", "domain_prove", Some("proved")),
            plan[2].clone(),
            line(run, "refusal", "domain_daily", None),
            line(run, "outcome", "run", Some("completed")),
            plan[3].clone(),
        ];
        let converted = convert(&lines).unwrap();
        assert_eq!(converted.no_plan, 8);
        assert_eq!(converted.plans, convert(&plan).unwrap().plans);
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
    fn a_decline_and_its_refusals_map_apart() {
        let refusal = |id, reason: &str| {
            let mut refusal = line(id, "refusal", "fix_decline", None);
            refusal["outputs"] = json!({ "reason": reason });
            refusal
        };
        let (declined, expired) = (Some("p0h"), Some("p0i"));
        let lines = [
            line(declined, "check", "fix_plan", Some("finding")),
            line(declined, "decline", "fix_decline", None),
            refusal(declined, "plan_not_pending"),
            line(expired, "check", "fix_plan", Some("finding")),
            refusal(expired, "plan_expired"),
        ];
        let c = convert(&lines).unwrap();
        for (plan, record, fixflow) in [
            (
                &c.plans[0],
                &["PlanLine", "WriteDecline", "Refuse"][..],
                &["GwPlan", "GwDrop", "GwRefuse"][..],
            ),
            (
                &c.plans[1],
                &["PlanLine", "Refuse"],
                &["GwPlan", "GwExpire"],
            ),
        ] {
            assert_eq!(actions(&plan.record), record);
            assert_eq!(actions(&plan.fixflow), fixflow);
        }
    }

    #[test]
    fn a_read_that_fails_before_the_approval_leaves_the_plan_pending() {
        let mut refusal = line(Some("p0g"), "refusal", "fix_approve", None);
        refusal["outputs"] = json!({ "reason": "read_failed", "detail": "x" });
        let mut lines = applied_plan("p0g");
        lines.insert(1, refusal);
        let p = &convert(&lines).unwrap().plans[0];
        assert_eq!(
            actions(&p.fixflow),
            [
                "GwPlan",
                "GwRefuse",
                "GwApprove",
                "GwSendApply",
                "GwApplied"
            ]
        );
        assert_eq!(p.fixflow_cut, None);
        let actions = actions(&p.record);
        assert_eq!(actions[..3], ["PlanLine", "Refuse", "WriteApproval"]);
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
    fn the_lines_of_a_settlement_are_no_recovery_lines() {
        let id = Some("p0s");
        let mut settlement = line(id, "outcome", "apply", Some("unknown"));
        settlement["inputs"] = json!({ "caller": {}, "request": { "op": "fix_settle" } });
        settlement["seq"] = json!(5);
        let mut lines = vec![
            line(id, "check", "fix_plan", Some("finding")),
            line(id, "approval", "fix_approve", None),
            line(id, "intent", "apply", None),
            line(id, "outcome", "apply", Some("unknown")),
        ];
        // More of them than a plan can have recovery lines.
        for _ in 0..=MAX_RESTARTS {
            lines.push(settlement.clone());
        }
        let p = &convert(&lines).unwrap().plans[0];
        assert_eq!(actions(&p.record)[4..], ["OutcomeSettle"; MAX_RESTARTS + 1]);
        assert_eq!(
            actions(&p.fixflow),
            ["GwPlan", "GwApprove", "GwSendApply", "GwApplyUnknown"]
        );
        assert_eq!(p.fixflow_cut, Some(5));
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
    fn the_lines_of_an_import_belong_to_no_plan() {
        let run = Some("r0123456789abcdef");
        let mut lines = applied_plan("p0k");
        lines.insert(1, line(run, "data_import", "import", None));
        lines.insert(3, line(run, "refusal", "import", None));
        let c = convert(&lines).unwrap();
        assert_eq!(c.no_plan, 2);
        assert_eq!(c.plans, convert(&applied_plan("p0k")).unwrap().plans);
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
    fn two_recovery_lines_convert_and_one_too_many_fails() {
        let id = Some("p0j");
        let mut lines = vec![
            line(id, "check", "fix_plan", Some("finding")),
            line(id, "approval", "fix_approve", None),
            line(id, "intent", "apply", None),
            line(id, "outcome", "apply", Some("unknown")),
        ];
        let mut recovery = line(id, "outcome", "apply", Some("unknown"));
        recovery["inputs"] = json!({ "op": "recover" });
        lines.push(recovery.clone());
        lines.push(recovery.clone());
        let p = &convert(&lines).unwrap().plans[0];
        assert_eq!(
            actions(&p.record)[3..],
            ["OutcomeApply", "Recover", "Recover"]
        );
        for _ in 2..MAX_RESTARTS {
            lines.push(recovery.clone());
        }
        assert!(convert(&lines).is_ok());
        lines.push(recovery);
        assert_eq!(
            convert(&lines).unwrap_err(),
            format!(
                "line {}: the plan p0j has more than 4 recovery lines, the MaxRestarts of specs/Record.conform.cfg",
                lines.len()
            )
        );
    }

    #[test]
    fn the_recovery_bound_is_the_conform_config_s() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../specs/Record.conform.cfg");
        let cfg = fs::read_to_string(path).unwrap();
        let bound: Vec<&str> = cfg
            .lines()
            .filter_map(|l| l.trim().strip_prefix("MaxRestarts = "))
            .collect();
        assert_eq!(bound, [MAX_RESTARTS.to_string()]);
    }

    #[test]
    fn the_clock_bound_is_the_conform_config_s() {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../specs/SignedPlans.conform.cfg");
        let cfg = fs::read_to_string(path).unwrap();
        let bound: Vec<&str> = cfg
            .lines()
            .filter_map(|l| l.trim().strip_prefix("MaxClock = "))
            .collect();
        assert_eq!(bound, [MAX_CLOCK.to_string()]);
    }

    #[test]
    fn record_files_of_any_number_sort_by_number() {
        let dir = std::env::temp_dir().join(format!("record-trace-files-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        for name in [
            "evidence-1000000.jsonl",
            "evidence-000002.jsonl",
            "evidence-000010.jsonl",
            "evidence-2.jsonl",
            "evidence-0000003.jsonl",
            "evidence-00000a.jsonl",
            "notes.txt",
        ] {
            fs::write(dir.join(name), "").unwrap();
        }
        let names: Vec<String> = record_files(&dir)
            .unwrap()
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            names,
            [
                "evidence-000002.jsonl",
                "evidence-000010.jsonl",
                "evidence-1000000.jsonl"
            ]
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The calls of the fixture, the ten calls of the case.
    fn signed_fixture() -> Vec<Value> {
        include_str!("../tests/fixtures/signed-plans.jsonl")
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    /// The action of each line of a signed-plans trace after the initial state.
    fn signed_actions(trace: &SignedTrace) -> Vec<String> {
        actions(&trace.lines)
    }

    /// A line of the trace as a JSON value.
    fn parsed(line: &str) -> Value {
        serde_json::from_str(line).unwrap()
    }

    /// The call of the fixture line, changed to exit 0 with the object changed.
    fn as_applied(mut call: Value) -> Value {
        call["exit"] = json!(0);
        call["stderr"] = json!("");
        call["changed"] = json!(true);
        call
    }

    #[test]
    fn the_signed_plans_fixture_converts() {
        let t = convert_signed_plans(&signed_fixture()).unwrap();
        assert_eq!((t.calls, t.blocks), (10, 7));
        assert_eq!(
            t.lines[0],
            r#"{"state":{"applied":[],"clock":0,"nonces":[],"pc":{"1":"idle"},"used":[]}}"#
        );
        let mut want = Vec::new();
        for _ in [2, 3, 5, 6, 7] {
            want.extend(["Sign", "Approve"]);
        }
        want.extend(["Next", "Next"]);
        want.extend(["Tick"; 6]);
        want.extend(["Next", "Next", "Next"]);
        want.extend(["Next", "TakeLock", "Claim"]);
        want.extend(["Next", "TakeLock", "Claim"]);
        // The cancel, and the apply of its block.
        want.push("Next");
        want.extend(["Next", "TakeLock", "Claim"]);
        assert_eq!(signed_actions(&t), want);
        assert_eq!(parsed(&t.lines[1])["params"], json!([2]));
        assert_eq!(parsed(&t.lines[2])["params"], json!([2, "k1"]));
        assert_eq!(
            t.lines[11],
            r#"{"action":"Next","state":{"applied":[],"clock":0,"msg":{"1":{"altered":false,"block":1,"signer":"none"}},"nonces":[],"pc":{"1":"idle"},"used":[]}}"#
        );
        assert_eq!(
            parsed(&t.lines[18])["state"],
            json!({ "applied": [], "clock": 6, "nonces": [], "used": [] })
        );
        let messages: Vec<Value> = t
            .lines
            .iter()
            .map(|l| parsed(l))
            .filter(|l| l["action"] == "Next" && !l["state"]["msg"].is_null())
            .map(|l| l["state"]["msg"]["1"].clone())
            .collect();
        let msg = |b: u64, s: &str, a: bool| json!({ "block": b, "signer": s, "altered": a });
        assert_eq!(
            messages,
            [
                msg(1, "none", false),
                msg(2, "k1", true),
                msg(3, "k1", false),
                msg(4, "k3", false),
                msg(5, "k1", true),
                msg(6, "k1", false),
                msg(6, "k1", false),
                msg(7, "k1", false),
            ]
        );
        let applied = json!({
            "applied": [{ "block": 6, "ok": true }],
            "clock": 6,
            "msg": { "1": msg(6, "k1", false) },
            "nonces": [6],
            "pc": { "1": "idle" },
            "used": [6],
        });
        assert_eq!(parsed(&t.lines[24])["state"], applied);
        assert_eq!(parsed(&t.lines[27])["state"], applied);
        // The cancel uses the block and applies nothing, and the refused apply changes nothing.
        let cancelled = json!({
            "applied": [{ "block": 6, "ok": true }],
            "clock": 6,
            "nonces": [6, 7],
            "used": [6, 7],
        });
        assert_eq!(parsed(&t.lines[28])["state"], cancelled);
        let last = parsed(&t.lines[31]);
        for key in ["applied", "nonces", "used"] {
            assert_eq!(last["state"][key], cancelled[key]);
        }
        // Every line gives the applies and the nonces.
        for line in &t.lines {
            for key in ["applied", "nonces", "used"] {
                assert!(parsed(line)["state"][key].is_array(), "{line}");
            }
        }
        assert_eq!(
            t.notes,
            [
                "record-trace: signed-plans: the reverse of signed-0000000000000006 is not in SignedPlans.tla: checked and skipped"
            ]
        );
    }

    #[test]
    fn each_refused_role_that_applied_maps_to_an_applying_claim() {
        for (index, role) in [
            "signature_missing",
            "plan_mismatch",
            "plan_expired",
            "key_unknown",
            "host_key_mismatch",
            "replayed",
            "cancelled",
        ]
        .into_iter()
        .enumerate()
        {
            let mut calls = signed_fixture();
            let at = match role {
                "replayed" => 7,
                "cancelled" => 9,
                _ => index,
            };
            calls[at] = as_applied(calls[at].clone());
            let t = convert_signed_plans(&calls).unwrap();
            let claims: Vec<Value> = t
                .lines
                .iter()
                .map(|l| parsed(l))
                .filter(|l| l["action"] == "Claim")
                .collect();
            let first_claim = t.lines.iter().position(|l| parsed(l)["action"] == "Claim");
            let start = &parsed(&t.lines[first_claim.unwrap() - 2]);
            // The signed apply comes first, and the apply of a used block adds an invalid entry.
            let invalid = match role {
                "replayed" => json!([{ "block": 6, "ok": false }, { "block": 6, "ok": true }]),
                "cancelled" => json!([{ "block": 6, "ok": true }, { "block": 7, "ok": false }]),
                _ => Value::Null,
            };
            if !invalid.is_null() {
                assert_eq!(claims.len(), 3, "{role}");
                assert_eq!(claims[2]["state"]["applied"], invalid, "{role}");
                continue;
            }
            assert_eq!(start["action"], "Next", "{role}");
            assert_eq!(start["state"]["pc"]["1"], "checked", "{role}");
            assert_eq!(claims.len(), 4, "{role}");
            let block = index as u64 + 1;
            assert_eq!(claims[0]["state"]["used"], json!([block]), "{role}");
            assert_eq!(
                claims[0]["state"]["applied"][0]["block"],
                json!(block),
                "{role}"
            );
            // Only the signed block is valid: every refused role applies as invalid.
            assert_eq!(
                claims[0]["state"]["applied"][0]["ok"],
                json!(false),
                "{role}"
            );
        }
    }

    #[test]
    fn the_expired_block_is_expired_at_its_call_and_the_others_are_valid() {
        let t = convert_signed_plans(&signed_fixture()).unwrap();
        let mut clock = 0;
        for line in t.lines.iter().map(|l| parsed(l)) {
            clock = line["state"]["clock"].as_u64().unwrap();
            let Some(block) = line["state"]["msg"]["1"]["block"].as_u64() else {
                continue;
            };
            assert_eq!(clock > not_after(block), block == 3, "block {block}");
        }
        assert_eq!(clock, 6);
    }

    #[test]
    fn a_call_that_is_neither_refused_nor_applied_fails() {
        let base = signed_fixture();
        let cases: [(&str, Value); 9] = [
            ("changed", json!(null)),
            ("changed", json!(true)),
            ("exit", json!(1)),
            ("exit", json!(null)),
            ("stdout_empty", json!(false)),
            ("stderr", json!("seawall-helper: refused: ")),
            ("stderr", json!("sudo: a password is required")),
            ("stderr", json!("seawall-helper: refused: a b")),
            // A reason of the helper that is not the one of the role.
            ("stderr", json!("seawall-helper: refused: plan_malformed")),
        ];
        for (key, value) in cases {
            let mut calls = base.clone();
            calls[0][key] = value.clone();
            let e = convert_signed_plans(&calls).unwrap_err();
            assert!(e.starts_with("line 1: "), "{key} {value}: {e}");
        }
        let mut calls = base.clone();
        calls[5]["stderr"] = json!("warning");
        assert!(convert_signed_plans(&calls).is_err());
        // The replayed plan refused for another reason than its used nonce.
        calls = base.clone();
        calls[7]["stderr"] = json!("seawall-helper: refused: plan_expired");
        let e = convert_signed_plans(&calls).unwrap_err();
        assert!(e.starts_with("line 8: "), "{e}");
        // The signed plan and the cancel, which the helper must not refuse, refused in full.
        for n in [5, 8] {
            let mut calls = base.clone();
            calls[n]["exit"] = json!(64);
            calls[n]["changed"] = json!(false);
            calls[n]["stderr"] = json!("seawall-helper: refused: plan_replayed");
            let e = convert_signed_plans(&calls).unwrap_err();
            assert!(e.starts_with(&format!("line {}: ", n + 1)), "{e}");
        }
        calls = base.clone();
        calls[6]["exit"] = json!(2);
        assert!(
            convert_signed_plans(&calls)
                .unwrap_err()
                .starts_with("line 7: the reverse of signed-0000000000000006 exited Some(2)")
        );
        // A cancel that changed the object, that failed or that the helper refused.
        for (key, value) in [
            ("changed", json!(true)),
            ("changed", json!(null)),
            ("exit", json!(1)),
            ("exit", json!(64)),
            ("stderr", json!("warning")),
        ] {
            let mut calls = base.clone();
            calls[8][key] = value.clone();
            let e = convert_signed_plans(&calls).unwrap_err();
            assert!(e.starts_with("line 9: "), "{key} {value}: {e}");
        }
        for (key, value) in [
            ("changed", json!(false)),
            ("changed", json!(null)),
            ("stderr", json!("warning")),
        ] {
            let mut calls = base.clone();
            calls[6][key] = value.clone();
            let e = convert_signed_plans(&calls).unwrap_err();
            assert!(
                e.starts_with("line 7: the reverse of"),
                "{key} {value}: {e}"
            );
        }
    }

    #[test]
    fn an_expired_plan_past_the_clock_bound_fails() {
        // The expired plan as the fourth plan: block 4 needs the clock 8.
        let mut calls = signed_fixture();
        let expired = calls.remove(2);
        calls.insert(3, expired);
        let e = convert_signed_plans(&calls).unwrap_err();
        assert!(e.starts_with("line 4: the expired plan signed-0000000000000003 is block 4, and its clock 8 passes 6"), "{e}");
    }

    #[test]
    fn a_malformed_call_fails() {
        let base = signed_fixture();
        let cases: [(&str, Value); 8] = [
            ("role", json!("other")),
            ("call", json!("confirm")),
            // The role of a cancel is `cancel`.
            ("call", json!("cancel")),
            ("plan", json!("../x")),
            ("plan", json!(null)),
            ("exit", json!("64")),
            ("stdout_empty", json!(null)),
            ("changed", json!("no")),
        ];
        for (key, value) in cases {
            let mut calls = base.clone();
            calls[6][key] = value.clone();
            assert!(
                convert_signed_plans(&calls).is_err(),
                "{key} {value} converted"
            );
        }
        assert!(convert_signed_plans(&[json!("text")]).is_err());
        assert!(convert_signed_plans(&[]).is_err());
        let mut calls = base.clone();
        let mut extra = calls[0].clone();
        extra["plan"] = json!("signed-0000000000000008");
        calls.push(extra);
        assert!(
            convert_signed_plans(&calls)
                .unwrap_err()
                .contains("more than 7 plans")
        );
        // Without the replayed plan, and with it twice.
        calls = base.clone();
        let replayed = calls.remove(7);
        let e = convert_signed_plans(&calls).unwrap_err();
        assert!(e.contains("\"replayed\" is missing"), "{e}");
        calls = base.clone();
        calls.push(replayed);
        let e = convert_signed_plans(&calls).unwrap_err();
        assert_eq!(
            e,
            r#"line 11: the call "apply" of the role "replayed" comes a second time"#
        );
    }

    #[test]
    fn a_record_that_the_case_cannot_write_fails() {
        let base = signed_fixture();
        let with = |n: usize, key: &str, value: &str| {
            let mut calls = base.clone();
            calls[n][key] = json!(value);
            calls
        };
        let moved = |from: usize, to: usize| {
            let mut calls = base.clone();
            let call = calls.remove(from);
            calls.insert(to, call);
            calls
        };
        // A run that stopped at a wrong refusal: the error names that call, not a missing one.
        let mut wrong_refusal = with(1, "stderr", "seawall-helper: refused: plan_malformed");
        wrong_refusal.truncate(2);
        // A reverse of the replayed plan, beside all the calls of the case.
        let mut foreign = base.clone();
        foreign.insert(7, with(6, "role", "replayed")[6].clone());
        let mut cancelled_first = moved(9, 8);
        cancelled_first[8]["plan"] = json!("signed-0000000000000006");
        let mut replayed_late = moved(7, 8);
        replayed_late[8]["plan"] = json!("signed-0000000000000007");
        let cases = [
            (wrong_refusal, "line 2: exit Some(64)"),
            // A run that stopped because the first plan applied.
            (
                vec![as_applied(base[0].clone())],
                r#"the call "apply" of the role "plan_mismatch" is missing, and the last line is the call "apply" of the role "signature_missing""#,
            ),
            (
                foreign,
                r#"line 8: the call "reverse" of the role "replayed" is not in the case"#,
            ),
            // The reverse before the signed plan applied, and after the replayed plan.
            (
                moved(6, 0),
                "line 1: the reverse of signed-0000000000000006 does not come",
            ),
            (
                moved(6, 9),
                "line 10: the reverse of signed-0000000000000006 does not come",
            ),
            (
                with(6, "plan", "signed-0000000000000001"),
                r#"line 7: the call "reverse" of the role "signed" names the plan signed-0000000000000001"#,
            ),
            (
                with(3, "plan", "signed-0000000000000001"),
                "the calls name 6 plans, not 7",
            ),
            // The cancelled plan named as the signed one, whose nonce is used too.
            (
                with(9, "plan", "signed-0000000000000006"),
                r#"line 10: the call "apply" of the role "cancelled" names the plan signed-0000000000000006"#,
            ),
            // The same call before the cancel, so that no earlier call has the right plan.
            (
                cancelled_first,
                r#"line 9: the call "apply" of the role "cancelled" names the plan signed-0000000000000006"#,
            ),
            // The replayed plan after the cancel and named as the cancelled one.
            (
                replayed_late,
                r#"line 9: the call "apply" of the role "replayed" names the plan signed-0000000000000007"#,
            ),
        ];
        for (calls, want) in cases {
            match convert_signed_plans(&calls) {
                Ok(_) => panic!("converted, not: {want}"),
                Err(e) => assert!(e.starts_with(want), "{e}, not: {want}"),
            }
        }
    }

    #[test]
    fn the_program_writes_the_signed_plans_trace() {
        let base = std::env::temp_dir().join(format!("record-trace-signed-{}", std::process::id()));
        let out = base.join("out");
        fs::create_dir_all(&base).unwrap();
        let file = base.join("signed-plans.jsonl");
        fs::write(&file, include_str!("../tests/fixtures/signed-plans.jsonl")).unwrap();
        let args = [
            "--signed-plans".to_string(),
            file.display().to_string(),
            out.display().to_string(),
        ];
        let output = run(&args).unwrap();
        assert_eq!(
            output.last().unwrap(),
            "record-trace: signed-plans: 10 calls, 7 blocks"
        );
        let written = fs::read_to_string(out.join(SIGNED_PLANS_TRACE)).unwrap();
        assert_eq!(written.lines().count(), 32);
        assert_eq!(run(&args[..2]).unwrap_err().0, 2);
        assert_eq!(run(&["--other".into(), args[2].clone()]).unwrap_err().0, 2);
        fs::write(&file, "not json\n").unwrap();
        assert_eq!(run(&args).unwrap_err().0, 1);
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
