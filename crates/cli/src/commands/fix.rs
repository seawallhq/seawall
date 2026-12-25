//! The fix commands of `seawall`: `fix plan`, the request of `fix approve`, `fix reverse` and `fix
//! settle`.
//! `commands/approve.rs` signs the plans of `fix approve` and writes the files of `fix export`.
//!
//! Each sends one request to the gateway socket through the exchange of `scope check` and
//! `check`, and follows their output rules. The design is docs/designs/seawall.md: "7.
//! `crates/cli/`", "CUJ 2: Approve and apply a reversible fix", "CUJ 3: A fix that can cut the
//! tool's access", "Closed lists" (the step types and the health types) and "Processes on the
//! tool's machine" (`fix_plan`, `fix_approve`, `fix_reverse` and `fix_settle`).
//!
//! Exit codes: 0 when `fix plan` made a plan, when `fix approve` ended `applied`, when `fix
//! reverse` ended `reversed`, and when `fix settle` left no plan of the target `unknown` or
//! `reverse_failed`. 1 otherwise.

use std::path::Path;
use std::time::Duration;

use protocol::args::{valid_plan_id, valid_port, valid_table_id, valid_unit_name};
use protocol::plan_block::{parse_utc, valid_target_name};
use protocol::steps::HealthType;
use serde_json::{Map, Value};

use super::check::{check_check_item, check_line};
use crate::gateway::{
    Limits, ask, check_list, entries, parse_answer, parse_gateway, refusal, request,
    response_fingerprint, str_of, string_or_null,
};
use crate::output::Outcome;

/// The longest response line of each fix and control command but `fix plan`: a plan, the states of
/// its health checks or a reason.
pub(crate) const MAX_RESPONSE: u64 = 1024 * 1024;

/// The text after a timeout of a request that writes record lines and runs no plan.
pub(crate) const REQUEST_HINT: &str = "The gateway can still be running the request. The record shows the \
                            lines that it wrote: see seawall evidence verify and the record files";

/// The text after a timeout of a request that runs a plan.
const PLAN_HINT: &str = "The gateway can still be running the plan. The outcome line of the plan \
                         id in the record gives its end: see seawall evidence verify and the \
                         record files";

/// `fix plan`: the gate, `os_release` and the reads of one check with all its requirements take at
/// most `FIX_PLAN_CALLS` calls of 30 seconds, 420 seconds, so 600 leaves room. The gateway crate
/// gives the size. The library loader bounds the reads, so a new check changes neither.
const FIX_PLAN_LIMITS: Limits = Limits {
    read_timeout: Duration::from_secs(600),
    max_response: gateway::limits::MAX_RESPONSE,
    timeout_hint: REQUEST_HINT,
};

/// `fix approve`: the state of the target before the step, `apply`, the health checks, then
/// `confirm` or `reverse`. The gateway crate gives the sum of their limits, 610 seconds, and a
/// minute is added. The path of a failed `apply` or a lost answer is shorter, 560 seconds: the state
/// before the step, `apply`, then `SETTLE_SECONDS`.
const FIX_APPROVE_LIMITS: Limits = Limits {
    read_timeout: Duration::from_secs(gateway::limits::FIX_APPROVE_SECONDS + 60),
    max_response: MAX_RESPONSE,
    timeout_hint: PLAN_HINT,
};

/// `fix reverse`: one executor request of at most 180 seconds, so 300 leaves room.
const FIX_REVERSE_LIMITS: Limits = Limits {
    read_timeout: Duration::from_secs(300),
    max_response: MAX_RESPONSE,
    timeout_hint: PLAN_HINT,
};

/// `fix settle`: the read of the record and the steps for the target. The gateway crate gives their
/// sum, 330 seconds, and a minute is added.
const FIX_SETTLE_LIMITS: Limits = Limits {
    read_timeout: Duration::from_secs(gateway::limits::FIX_SETTLE_SECONDS + 60),
    max_response: MAX_RESPONSE,
    timeout_hint: PLAN_HINT,
};

pub(crate) fn plan(socket: &Path, target: &str, check: &str, argument: Option<&str>) -> Outcome {
    let request = request(
        "fix_plan",
        vec![
            ("target", Value::from(target)),
            ("check", Value::from(check)),
            ("argument", argument.map_or(Value::Null, Value::from)),
        ],
    );
    ask(socket, request, &FIX_PLAN_LIMITS, |line| {
        plan_outcome(line, target)
    })
}

/// The line after the advice of a human-only finding.
const HUMAN_ONLY: &str = "a person must fix this: seawall applies no fix for a human-only check";

/// The line after the advice of a finding whose step type the helper does not perform yet.
const NOT_YET: &str = "a person must fix this: seawall does not apply this fix yet";

/// The outcome of a `fix_plan` response line. `target` is the target of the command line, which
/// the plan does not hold.
fn plan_outcome(line: &[u8], target: &str) -> Outcome {
    let response = match parse_plan(line) {
        Ok(response) => response,
        Err(detail) => return Outcome::failure("bad_response", detail, None),
    };
    let lines: Vec<String> = entries(&response, "lines").map(check_line).collect();
    let mut json = response.clone();
    json.insert("target".into(), Value::from(target));
    if let Some(mut outcome) = refusal(&response, "fix plan") {
        match str_of(response.get("error")) {
            // The gateway refused after the check ran, or before it with no lines.
            "not_a_finding" | "argument_not_in_file" | "plan_id_failed" => outcome.lines = lines,
            // A finding with no plan: the check line, the advice and who fixes it. A gateway
            // older than the advice sends no detail, and then no advice line is printed.
            error @ ("not_reversible" | "fix_not_yet_available") => {
                outcome.lines = lines;
                if let Some(detail) = response.get("detail").and_then(Value::as_str) {
                    outcome.lines.push(format!("advice: {detail}"));
                }
                let who = match error {
                    "not_reversible" => HUMAN_ONLY,
                    _ => NOT_YET,
                };
                outcome.lines.push(who.to_string());
            }
            _ => {}
        }
        outcome.json = json;
        return outcome;
    }
    let Some(plan) = response.get("plan").and_then(Value::as_object) else {
        return Outcome::failure("bad_response", "the response has no plan".into(), None);
    };
    let card = match fix_card(plan, target) {
        Ok(card) => card,
        Err(detail) => {
            let mut outcome =
                Outcome::failure("bad_response", detail, response_fingerprint(&response));
            outcome.lines = lines;
            return outcome;
        }
    };
    Outcome {
        json,
        lines: lines.into_iter().chain(card).collect(),
        error_text: None,
        fingerprint: response_fingerprint(&response),
        code: 0,
    }
}

/// Checks the form of a `fix_plan` response: the form of every response, `lines` in the form of
/// `check` when the response has them (always in an accepted one), and the plan of an accepted
/// one. The step type and the health types are checked by `fix_card`.
fn parse_plan(line: &[u8]) -> Result<Map<String, Value>, String> {
    let map = parse_gateway(line)?;
    let ok = map.get("ok") == Some(&Value::Bool(true));
    if ok || map.contains_key("lines") {
        check_list(&map, "lines", check_check_item)?;
    }
    if !ok {
        return Ok(map);
    }
    let Some(Value::Object(plan)) = map.get("plan") else {
        return Err("the response has no plan object".into());
    };
    for key in ["plan_id", "check", "step", "expires"] {
        if !plan.get(key).is_some_and(Value::is_string) {
            return Err(format!("the plan has no string {key}"));
        }
    }
    if !plan.contains_key("argument") || !string_or_null(plan, "argument") {
        return Err("the plan's argument is not a string or null".into());
    }
    let params_ok = plan
        .get("params")
        .and_then(Value::as_array)
        .is_some_and(|words| words.iter().all(Value::is_string));
    if !params_ok {
        return Err("the plan's params is not an array of strings".into());
    }
    if !plan
        .get("reachability_affecting")
        .is_some_and(Value::is_boolean)
    {
        return Err("the plan has no bool reachability_affecting".into());
    }
    if !plan
        .get("guard_delay")
        .is_some_and(|d| d.is_u64() || d.is_i64() || d.is_null())
    {
        return Err("the plan's guard_delay is not an integer or null".into());
    }
    let Some(health) = plan.get("health").and_then(Value::as_array) else {
        return Err("the plan has no health array".into());
    };
    for entry in health {
        let Value::Object(entry) = entry else {
            return Err("a health check of the plan is not a JSON object".into());
        };
        if !entry.get("health").is_some_and(Value::is_string) {
            return Err("a health check of the plan has no string health".into());
        }
        if !entry.contains_key("argument") || !string_or_null(entry, "argument") {
            return Err("a health check's argument is not a string or null".into());
        }
    }
    Ok(map)
}

/// The text of the step: what changes and what can break, or `None` for a step type outside
/// the closed list or with the wrong number of words.
fn step_text(step: &str, params: &[&str]) -> Option<(String, String)> {
    match (step, params) {
        ("ssh_disable_password_login", []) => Some((
            "password login over SSH is turned off".into(),
            "a person or a program that signs in with a password can no longer sign in".into(),
        )),
        ("account_lock", [name]) => Some((
            format!(
                "the password of the account {name} is locked and the account expires, so SSH \
                 refuses it a key login too"
            ),
            format!("every sign-in as {name} stops"),
        )),
        ("firewall_restrict_port", [port, allowed]) => Some((
            format!(
                "only {allowed} can open TCP connections to port {port}, also after a \
                 restart once the fix is confirmed"
            ),
            format!("a client of port {port} from another address is cut off"),
        )),
        _ => None,
    }
}

/// What a health check tests and what it does not test, or `None` for a health type outside
/// the closed list.
fn health_text(health: &str) -> Option<&'static str> {
    match health {
        "ssh_reconnect" => Some(
            "a new SSH connection as seawall-read with the pinned host key reads the helper \
             checksum. It does not test other accounts, other services or other clients",
        ),
        "tcp_connect" => Some(
            "a TCP connection from the tool's machine to the port opens. It does not test that \
             the service answers, or a client at another address",
        ),
        "ports_unchanged" => Some(
            "each port that listened before the step still listens, and each TCP port that then \
             accepted a connection from the tool's machine still does. The ports that the step \
             closes are left out. It does not test that a service answers",
        ),
        "units_unchanged" => Some(
            "no service that ran before the step failed, restarted by itself, is still starting or is \
             gone. The services that the step stops are left out. It does not test that a service \
             works",
        ),
        "fact_value" => Some(
            "the target is read again, and the value is the one that the step sets. When the step \
             sets none, the value from before the step passes, and so does active with the same unit \
             file state. It does not test what uses the value",
        ),
        _ => None,
    }
}

/// `<word>` or `<word> <argument>`.
pub(super) fn with_argument(word: &str, argument: Option<&str>) -> String {
    match argument {
        Some(argument) => format!("{word} {argument}"),
        None => word.to_string(),
    }
}

/// The lines of the fix card after the check lines. An error, for a step type or a health type
/// outside the closed lists, is the text for `bad_response` with the plan id, so the person can
/// still approve the plan or let it expire.
fn fix_card(plan: &Map<String, Value>, target: &str) -> Result<Vec<String>, String> {
    let id = str_of(plan.get("plan_id"));
    let check = str_of(plan.get("check"));
    let argument = plan.get("argument").and_then(Value::as_str);
    let step = str_of(plan.get("step"));
    let params: Vec<&str> = entries(plan, "params").filter_map(Value::as_str).collect();
    let Some((changes, breaks)) = step_text(step, &params) else {
        return Err(format!(
            "the plan {id} has the step {} that this command line does not know",
            with_argument(
                step,
                (!params.is_empty()).then(|| params.join(" ")).as_deref()
            )
        ));
    };
    let mut card = vec![
        format!("plan: {id}"),
        format!("target: {target}"),
        format!("finding: {check} {}", argument.unwrap_or("-")),
        format!("what changes: {changes}"),
        format!("what can break: {breaks}"),
    ];
    for entry in entries(plan, "health") {
        let health = str_of(entry.get("health"));
        let Some(text) = health_text(health) else {
            return Err(format!(
                "the plan {id} has the health check {health} that this command line does not know"
            ));
        };
        let words = with_argument(health, entry.get("argument").and_then(Value::as_str));
        card.push(format!("health check: {words}: {text}"));
    }
    card.push(match plan.get("guard_delay").and_then(Value::as_u64) {
        Some(delay) => format!(
            "guard delay: {delay} seconds: the target reverses the step by itself when the tool \
             does not confirm it within {delay} seconds"
        ),
        None => "guard delay: none: the step cannot cut the tool's access".into(),
    });
    card.push(format!(
        "reverse: seawall fix reverse {id}, by an approver, restores the state that the helper \
         saved before the step. A failed health check reverses the step by itself"
    ));
    card.push(format!(
        "approve: seawall fix approve {id}, by an approver, before {}",
        str_of(plan.get("expires"))
    ));
    Ok(card)
}

/// Sends `fix_approve` with the signature of the plan's block. `commands/approve.rs` gets the
/// block, with the plan id and the target, and the signature.
pub(crate) fn approve_signed(
    socket: &Path,
    plan_id: &str,
    target: &str,
    signature: &str,
) -> Outcome {
    let request = request(
        "fix_approve",
        vec![
            ("plan_id", Value::from(plan_id)),
            ("signature", Value::from(signature)),
        ],
    );
    ask(socket, request, &FIX_APPROVE_LIMITS, |line| {
        run_outcome(line, Run::Approve(target))
    })
}

pub(crate) fn reverse(socket: &Path, plan_id: &str) -> Outcome {
    let request = request("fix_reverse", vec![("plan_id", Value::from(plan_id))]);
    ask(socket, request, &FIX_REVERSE_LIMITS, |line| {
        run_outcome(line, Run::Reverse)
    })
}

/// Sends `fix_settle` for a target.
pub(crate) fn settle(socket: &Path, target: &str) -> Outcome {
    let request = request("fix_settle", vec![("target", Value::from(target))]);
    ask(socket, request, &FIX_SETTLE_LIMITS, |line| {
        settle_outcome(line, target)
    })
}

/// A request that runs a plan.
#[derive(Clone, Copy)]
enum Run<'a> {
    /// With the target of the plan's block, which a refusal does not hold.
    Approve(&'a str),
    Reverse,
}

impl Run<'_> {
    fn command(self) -> &'static str {
        match self {
            Run::Approve(_) => "fix approve",
            Run::Reverse => "fix reverse",
        }
    }

    /// The plan state of exit 0.
    fn success(self) -> &'static str {
        match self {
            Run::Approve(_) => "applied",
            Run::Reverse => "reversed",
        }
    }
}

/// The command that restarts the gateway. Its recovery takes the scope entry with the name of the
/// target, also with a new host key.
const RESTART: &str = "restart the gateway: sudo systemctl restart seawall-gatewayd.service";

/// The line before the advice when the gateway could not write the outcome of the plan.
const REPAIR_RECORD: &str = "what to do first: repair the write of the record, because the \
                             settlement of the plan must write its line";

/// Until when the signed block can still run.
#[derive(Clone, Copy, PartialEq)]
enum Wait {
    /// The end of the plan does not help: what is wrong must be repaired in any case.
    NoHelp,
    /// Nothing can be repaired, so the person waits for the end of the plan.
    Only,
    /// The person can wait for the end of the plan in place of the repair.
    Instead,
    /// With a new host key on the machine, only the end of the plan and a restart help.
    NewHostKey,
}

/// What a person does about the plan `plan` of `target` that `fix approve` or `fix settle` left
/// `unknown`: one line for each `reason` and `cancel_error` of the plan's answer. docs/agents.md,
/// "seawall fix approve", has the same table.
fn unknown_advice(plan: &Map<String, Value>, target: &str) -> String {
    let settle = format!("run seawall fix settle {target}");
    let field = |key: &str| plan.get(key).and_then(Value::as_str);
    let cancel = field("cancel_error");
    let (repair, wait) = match field("reason") {
        None | Some("plan_in_use") => {
            let id = str_of(plan.get("plan_id"));
            return format!(
                "what to do: run seawall fix reverse {id} first. When that changes nothing, {settle}"
            );
        }
        Some("block_not_used") => cancel_advice(cancel),
        Some(reason @ "target_changed") => (reason_advice(reason), Wait::NewHostKey),
        Some(reason) => (reason_advice(reason), Wait::NoHelp),
    };
    let until = match field("wait_until") {
        Some(time) => time.to_string(),
        // A gateway from before the field.
        None => "5 minutes after the plan's not-after time".into(),
    };
    match wait {
        Wait::NoHelp => format!("what to do: {repair}. Then {settle}"),
        Wait::Only => format!("what to do: {repair}: wait until {until}. Then {settle}"),
        Wait::Instead => format!(
            "what to do: {repair}. Then {settle}. If this cannot be repaired, wait until {until} \
             and then run the same command"
        ),
        Wait::NewHostKey => format!(
            "what to do: {repair}. Then {settle}. If that machine has a new host key, wait until \
             {until} and then {RESTART}"
        ),
    }
}

/// The repair for a `reason` other than `block_not_used`: a step on the target failed.
fn reason_advice(reason: &str) -> String {
    match reason {
        "scope_file_invalid" | "not_in_scope" => {
            "repair the scope file, or put the target back into it"
        }
        "target_changed" => {
            "the scope file gives the target another address or host key than at the apply: make \
             sure that the entry names the machine that got the plan"
        }
        "read_key_invalid" => "repair the read key on the tool's machine",
        "unreachable" | "deadline" => "repair the connection to the target",
        "host_key_mismatch" => {
            "find out why the target has another host key before you change the pin"
        }
        "helper_checksum_mismatch" | "helper_too_old" => {
            "do the whole of \"Replace an earlier helper\" in helper/install.md on the target, with the \
             steps of the way in"
        }
        "helper_refused" => {
            "repair the helper on the target. When the detail names an earlier version, do \"Replace \
             an earlier helper\" in helper/install.md"
        }
        "cannot_read" | "helper_failed" | "unexpected_value" => {
            "repair the helper or its four sockets on the target"
        }
        "write_lock_held" => {
            "wait until the run of the helper on the target ends, and look at that process when it \
             does not end"
        }
        "recovery_timeout" => {
            "the target or the executor answers too slowly: repair the connection or the executor"
        }
        _ => {
            return format!(
                "the gateway did not settle the plan: {reason}. \"The scope_check operation\" of \
                 docs/agents.md gives the cause: repair it"
            );
        }
    }
    .into()
}

/// The repair for a block that is not used, by the `error` of its `cancel`.
fn cancel_advice(error: Option<&str>) -> (String, Wait) {
    let repair = match error {
        Some("key_revoked" | "signature_invalid") => {
            return (
                "the gateway sends no cancel for this key, and there is nothing to repair".into(),
                Wait::Only,
            );
        }
        Some("plan_malformed") => {
            return (
                "the gateway cannot read the signed block, which usually comes from an earlier \
                 version, and there is nothing to repair"
                    .into(),
                Wait::Only,
            );
        }
        Some("key_unknown") => {
            "the key is not in the approvers file of the tool's machine: put its line back if \
             somebody removed it by mistake"
        }
        Some("approvers_file_invalid") => "repair the approvers files on the tool's machine",
        Some("write_key_invalid") => "repair the write key of the executor",
        Some("scope_file_invalid" | "not_in_scope") => {
            "repair the scope file that the executor reads"
        }
        Some("unreachable" | "host_key_mismatch") => {
            "repair the executor's connection to the target, or find out why the host key differs"
        }
        Some("helper_checksum_mismatch" | "helper_too_old") => {
            "do the whole of \"Replace an earlier helper\" in helper/install.md on the target, with the \
             steps of the way in"
        }
        Some("cannot_read" | "helper_failed") => {
            "repair the helper or the sockets of the write account on the target"
        }
        Some("helper_refused") => {
            "the target refused the signed plan: outputs.cancel.detail of the record line says why. \
             With plan_expired and a correct clock, only the wait helps. When it names an earlier \
             version, do \"Replace an earlier helper\" in helper/install.md. For any other reason, \
             repair the target's approvers file, clock or host key"
        }
        Some("mode_failed" | "no_result") => {
            "the helper failed to mark the plan as used: look at the sockets of the write account, \
             the helper and the disk on the target"
        }
        Some("executor_unreachable" | "executor_no_response" | "busy") => {
            "start or repair the executor service"
        }
        None => {
            "the executor said that it used the plan up, but the target does not show it: look at \
             the executor"
        }
        Some(error) => {
            let repair = format!("the cancel of the plan failed with {error}: repair the cause");
            return (repair, Wait::Instead);
        }
    };
    (repair.into(), Wait::Instead)
}

/// The outcome of a `fix_approve` or `fix_reverse` response line.
fn run_outcome(line: &[u8], run: Run) -> Outcome {
    let response = match parse_run(line, run) {
        Ok(response) => response,
        Err(detail) => return Outcome::failure("bad_response", detail, None),
    };
    let id = str_of(response.get("plan_id"));
    let state = str_of(response.get("state"));
    let unknown = match run {
        Run::Approve(target) if state == "unknown" => Some(target),
        _ => None,
    };
    if let Some(mut outcome) = refusal(&response, run.command()) {
        // `record_failed` after the intent: the flow finished, and the response says how.
        if response.contains_key("plan_id") {
            outcome.lines.push(format!("plan: {id}"));
        }
        if response.contains_key("state") {
            outcome.lines.push(format!("state: {state}"));
        }
        if let Some(target) = unknown {
            outcome.lines.push(REPAIR_RECORD.into());
            outcome.lines.push(unknown_advice(&response, target));
        }
        return outcome;
    }
    let mut lines = vec![
        format!("plan: {id}"),
        format!("target: {}", str_of(response.get("target"))),
        format!("state: {state}"),
    ];
    for entry in entries(&response, "health") {
        let words = with_argument(
            str_of(entry.get("health")),
            entry.get("argument").and_then(Value::as_str),
        );
        lines.push(if entry.get("passed") == Some(&Value::Bool(true)) {
            format!("health {words} passed")
        } else {
            let item = entry.get("item").and_then(Value::as_str);
            let reason = with_argument(str_of(entry.get("reason")), item);
            format!("health {words} failed {reason}")
        });
    }
    if let Some(target) = unknown {
        lines.push(unknown_advice(&response, target));
    }
    let success = state == run.success();
    Outcome {
        json: response.clone(),
        lines,
        error_text: (!success).then(|| format!("{}: plan {id} ended {state}", run.command())),
        fingerprint: response_fingerprint(&response),
        code: if success { 0 } else { 1 },
    }
}

/// The outcome of a `fix_settle` response line for `target`: the lines of each plan, with what to do
/// for one that is still `unknown`, and of each plan whose failed reverse keeps the target busy.
fn settle_outcome(line: &[u8], target: &str) -> Outcome {
    let response = match parse_settle(line) {
        Ok(response) => response,
        Err(detail) => return Outcome::failure("bad_response", detail, None),
    };
    let refused = refusal(&response, "fix settle");
    let plan_lines = |id: &str, state: &str| {
        [
            format!("plan: {id}"),
            format!("target: {target}"),
            format!("state: {state}"),
        ]
    };
    let mut lines = Vec::new();
    let mut unknown = Vec::new();
    for plan in entries(&response, "plans").filter_map(Value::as_object) {
        let id = str_of(plan.get("plan_id"));
        let state = str_of(plan.get("state"));
        lines.extend(plan_lines(id, state));
        if state != "unknown" {
            continue;
        }
        unknown.push(id);
        // In `record_failed`, a plan with no reason that the target does not list has no line yet,
        // and nothing else to repair.
        let listed = plan.get("listed") == Some(&Value::Bool(true));
        let again = refused.is_some() && !listed && !plan.contains_key("reason");
        lines.push(if again {
            format!("what to do: run seawall fix settle {target} again")
        } else {
            unknown_advice(plan, target)
        });
    }
    if let Some(mut outcome) = refused {
        if !unknown.is_empty() {
            lines.insert(0, REPAIR_RECORD.into());
        }
        if let Some(time) = response.get("next_try").and_then(Value::as_str) {
            lines.push(format!("next try: {time}"));
        }
        outcome.lines = lines;
        return outcome;
    }
    let mut left = Vec::new();
    if !unknown.is_empty() {
        left.push(format!("still unknown: {}", unknown.join(" ")));
    }
    let failed: Vec<&str> = entries(&response, "reverse_failed")
        .filter_map(Value::as_str)
        .collect();
    for id in &failed {
        lines.extend(plan_lines(id, "reverse_failed"));
        lines.push(format!(
            "what to do: run seawall fix reverse {id}. When that changes nothing, {RESTART}"
        ));
    }
    if !failed.is_empty() {
        let ids = failed.join(" ");
        left.push(format!("{target} is still busy, reverse failed: {ids}"));
    }
    if lines.is_empty() {
        lines.push(format!("no plan of {target} has an unknown end"));
    }
    Outcome {
        lines,
        error_text: (!left.is_empty()).then(|| format!("fix settle: {}", left.join(". "))),
        fingerprint: response_fingerprint(&response),
        code: if left.is_empty() { 0 } else { 1 },
        json: response,
    }
}

/// A field of a response and the form of its string.
type Field = (&'static str, fn(&str) -> bool);

const PLAN_ID: Field = ("plan_id", valid_plan_id);

/// A plan state is a lower-case word, as a refusal reason is.
const STATE: Field = ("state", valid_table_id);

const TARGET: Field = ("target", valid_target_name);

fn valid_time(time: &str) -> bool {
    parse_utc(time).is_ok()
}

/// The fields that an `unknown` end of `fix_approve` or `fix_settle` can have.
const UNKNOWN_FIELDS: [Field; 3] = [
    ("reason", valid_table_id),
    ("cancel_error", valid_table_id),
    ("wait_until", valid_time),
];

/// True when the value is a string of this form.
fn has_form(value: Option<&Value>, form: fn(&str) -> bool) -> bool {
    value.and_then(Value::as_str).is_some_and(form)
}

/// Checks that each of these fields that `map` has is of its form. `what` names the map in the error.
fn check_optional(map: &Map<String, Value>, what: &str, fields: &[Field]) -> Result<(), String> {
    for (key, form) in fields {
        if map.contains_key(*key) && !has_form(map.get(*key), *form) {
            return Err(format!("{what}'s {key} does not have its form"));
        }
    }
    Ok(())
}

/// Checks the form of a `fix_settle` response: the form of every response, the `target` and the
/// `plans`, which a refusal can leave out, the plan ids in `reverse_failed` when it is there, and the
/// `next_try` of a refusal. Only an answer with no plan can come without a fingerprint. As in
/// [`parse_run`], each string that the command prints has a closed form.
fn parse_settle(line: &[u8]) -> Result<Map<String, Value>, String> {
    let map = parse_answer(line)?;
    let accepted = map.get("ok") == Some(&Value::Bool(true));
    if accepted && !has_form(map.get(TARGET.0), TARGET.1) {
        return Err("the response has no target of its form".into());
    }
    check_optional(&map, "a refusal", &[TARGET, ("next_try", valid_time)])?;
    if accepted || map.contains_key("plans") {
        check_list(&map, "plans", check_settled_plan)?;
    }
    if map.contains_key("reverse_failed") {
        check_list(&map, "reverse_failed", |id| {
            has_form(Some(id), valid_plan_id)
                .then_some(())
                .ok_or_else(|| "a plan id of reverse_failed does not have its form".into())
        })?;
    }
    if accepted && entries(&map, "plans").next().is_some() && !map.contains_key("fingerprint") {
        return Err("the response has no fingerprint".into());
    }
    Ok(map)
}

/// A plan in a `fix_settle` response.
fn check_settled_plan(plan: &Value) -> Result<(), String> {
    let Value::Object(plan) = plan else {
        return Err("a plan is not a JSON object".into());
    };
    for (key, form) in [PLAN_ID, STATE] {
        if !has_form(plan.get(key), form) {
            return Err(format!("a plan has no {key} of its form"));
        }
    }
    if plan
        .get("listed")
        .is_some_and(|listed| !listed.is_boolean())
    {
        return Err("a plan's listed is not a bool".into());
    }
    check_optional(plan, "a plan", &UNKNOWN_FIELDS)
}

/// Checks the form of a `fix_approve` or `fix_reverse` response: the form of every response, a
/// `plan_id` and `state` in a refusal that has them, and in an accepted one a `plan_id`, `target`
/// and `state`, and for `fix_approve` the health checks that ran. A `fix_approve` response of both
/// kinds can also have the fields of [`UNKNOWN_FIELDS`]. Each string that the command
/// prints has a closed form, so it cannot add or hide a line on a terminal. An error does not name
/// the value.
fn parse_run(line: &[u8], run: Run) -> Result<Map<String, Value>, String> {
    let map = parse_gateway(line)?;
    let approve = matches!(run, Run::Approve(_));
    if approve {
        check_optional(&map, "the response", &UNKNOWN_FIELDS)?;
    }
    if map.get("ok") == Some(&Value::Bool(false)) {
        check_optional(&map, "a refusal", &[PLAN_ID, STATE])?;
        return Ok(map);
    }
    for (key, form) in [PLAN_ID, TARGET, STATE] {
        if !has_form(map.get(key), form) {
            return Err(format!("the response has no {key} of its form"));
        }
    }
    if approve {
        let Some(health) = map.get("health").and_then(Value::as_array) else {
            return Err("the response has no health array".into());
        };
        health.iter().try_for_each(check_health_result)?;
    }
    Ok(map)
}

/// The argument of a health check: the port of `tcp_connect`, or the read of `fact_value`, which is
/// the fact `unit` and its unit.
fn valid_health_argument(argument: &str) -> bool {
    valid_port(argument) || argument.strip_prefix("unit ").is_some_and(valid_unit_name)
}

/// The item of a failed health check: a port as `tcp/5432`, a unit, a value of the fact `unit` or
/// the name of a fact.
fn valid_health_item(item: &str) -> bool {
    let word = |word: &str| {
        !word.is_empty()
            && word
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"@._:/\\-".contains(&b))
    };
    item.len() <= 300 && item.split(' ').all(word)
}

/// A health check that ran, in a `fix_approve` response. A gateway older than `item` sends none.
fn check_health_result(entry: &Value) -> Result<(), String> {
    let Value::Object(entry) = entry else {
        return Err("a health check is not a JSON object".into());
    };
    if !has_form(entry.get("health"), |h| HealthType::from_name(h).is_some()) {
        return Err("a health check has no known health type".into());
    }
    let argument = entry.get("argument");
    if argument != Some(&Value::Null) && !has_form(argument, valid_health_argument) {
        return Err("a health check's argument is not a port, a unit or null".into());
    }
    let item = entry.get("item");
    if !matches!(item, None | Some(Value::Null)) && !has_form(item, valid_health_item) {
        return Err("a health check's item does not have its form".into());
    }
    match entry.get("passed") {
        Some(Value::Bool(true)) => Ok(()),
        Some(Value::Bool(false)) if has_form(entry.get("reason"), valid_table_id) => Ok(()),
        Some(Value::Bool(false)) => Err("a failed health check has no reason of its form".into()),
        _ => Err("a health check has no bool passed".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const FP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    const ID: &str = "p0123456789abcdef";

    fn line(target: &str, check: &str, state: &str) -> Value {
        json!({"target": target, "check": check, "state": state, "reason": null, "results": [], "fingerprint": FP})
    }

    fn plan_json(step: &str, params: &[&str], guard: Value, health: Value) -> Value {
        json!({
            "plan_id": ID,
            "check": "ssh-password-login",
            "argument": null,
            "step": step,
            "params": params,
            "reachability_affecting": !guard.is_null(),
            "guard_delay": guard,
            "health": health,
            "expires": "2026-12-18T12:00:00Z",
        })
    }

    fn plan_response(plan: Value) -> String {
        json!({"ok": true, "plan": plan, "lines": [line("web-1", "ssh-password-login", "finding")], "fingerprint": FP}).to_string()
    }

    fn plan_of(response: &str) -> Outcome {
        plan_outcome(response.as_bytes(), "web-1")
    }

    fn ssh_health() -> Value {
        json!([{"health": "ssh_reconnect", "argument": null}])
    }

    #[test]
    fn card_of_ssh_disable_password_login_with_a_guard_delay() {
        let o = plan_of(&plan_response(plan_json(
            "ssh_disable_password_login",
            &[],
            json!(300),
            ssh_health(),
        )));
        assert_eq!(o.code, 0);
        assert_eq!(o.error_text, None);
        assert_eq!(o.fingerprint.as_deref(), Some(FP));
        assert_eq!(
            o.lines,
            [
                "web-1 ssh-password-login finding".to_string(),
                format!("plan: {ID}"),
                "target: web-1".into(),
                "finding: ssh-password-login -".into(),
                "what changes: password login over SSH is turned off".into(),
                "what can break: a person or a program that signs in with a password can no longer sign in".into(),
                "health check: ssh_reconnect: a new SSH connection as seawall-read with the pinned host key reads the helper checksum. It does not test other accounts, other services or other clients".into(),
                "guard delay: 300 seconds: the target reverses the step by itself when the tool does not confirm it within 300 seconds".into(),
                format!("reverse: seawall fix reverse {ID}, by an approver, restores the state that the helper saved before the step. A failed health check reverses the step by itself"),
                format!("approve: seawall fix approve {ID}, by an approver, before 2026-12-18T12:00:00Z"),
            ]
        );
        let json: Value = serde_json::from_str(&o.json_line()).unwrap();
        assert_eq!(json["target"], "web-1");
        assert_eq!(json["error"], Value::Null);
        assert_eq!(json["detail"], Value::Null);
        assert_eq!(json["plan"]["plan_id"], ID);
        assert_eq!(json["fingerprint"], FP);
    }

    #[test]
    fn card_of_account_lock_without_a_guard_delay() {
        let mut plan = plan_json("account_lock", &["admin"], Value::Null, ssh_health());
        plan["check"] = json!("default-account-unlocked");
        plan["argument"] = json!("admin");
        let o = plan_of(&plan_response(plan));
        assert_eq!(o.code, 0);
        assert!(
            o.lines
                .contains(&"finding: default-account-unlocked admin".to_string())
        );
        assert!(o.lines.contains(
            &"what changes: the password of the account admin is locked and the account expires, so SSH refuses it a key login too".to_string()
        ));
        assert!(
            o.lines
                .contains(&"what can break: every sign-in as admin stops".to_string())
        );
        assert!(
            o.lines
                .contains(&"guard delay: none: the step cannot cut the tool's access".to_string())
        );
    }

    #[test]
    fn card_of_firewall_restrict_port_with_two_health_checks() {
        let health = json!([
            {"health": "ssh_reconnect", "argument": null},
            {"health": "tcp_connect", "argument": "8080"},
        ]);
        let o = plan_of(&plan_response(plan_json(
            "firewall_restrict_port",
            &["8080", "10.0.0.0/8"],
            json!(120),
            health,
        )));
        assert_eq!(o.code, 0);
        let health_lines: Vec<&String> = o
            .lines
            .iter()
            .filter(|l| l.starts_with("health check: "))
            .collect();
        assert_eq!(health_lines.len(), 2);
        assert!(health_lines[0].starts_with("health check: ssh_reconnect: "));
        assert_eq!(
            health_lines[1],
            "health check: tcp_connect 8080: a TCP connection from the tool's machine to the port opens. It does not test that the service answers, or a client at another address"
        );
        assert!(o.lines.contains(
            &"what changes: only 10.0.0.0/8 can open TCP connections to port 8080, also after a restart once the fix is confirmed".to_string()
        ));
        assert!(o.lines.contains(
            &"what can break: a client of port 8080 from another address is cut off".to_string()
        ));
        assert!(
            o.lines
                .iter()
                .any(|l| l.starts_with("guard delay: 120 seconds: "))
        );
    }

    #[test]
    fn not_a_finding_prints_its_lines() {
        let response = json!({"ok": false, "error": "not_a_finding", "lines": [line("web-1", "ssh-password-login", "clean")], "fingerprint": FP}).to_string();
        let o = plan_of(&response);
        assert_eq!(o.code, 1);
        assert_eq!(o.lines, ["web-1 ssh-password-login clean"]);
        assert_eq!(
            o.error_text.as_deref(),
            Some("fix plan refused: not_a_finding")
        );
        assert_eq!(o.fingerprint.as_deref(), Some(FP));
        let json: Value = serde_json::from_str(&o.json_line()).unwrap();
        assert_eq!(json["target"], "web-1");
        assert_eq!(json["error"], "not_a_finding");
    }

    #[test]
    fn not_reversible_prints_its_lines_and_the_advice() {
        let detail = "libde265-0 1.0.11-1 is installed, and 1.1.3-0+deb13u1 fixes it on debian 13";
        let response = json!({"ok": false, "error": "not_reversible", "detail": detail, "lines": [line("web-1", "package-below-fixed", "finding")], "fingerprint": FP}).to_string();
        let o = plan_of(&response);
        assert_eq!(o.code, 1);
        assert_eq!(
            o.lines,
            [
                "web-1 package-below-fixed finding".to_string(),
                format!("advice: {detail}"),
                HUMAN_ONLY.to_string(),
            ]
        );
        assert_eq!(
            o.error_text.as_deref(),
            Some("fix plan refused: not_reversible")
        );
        assert_eq!(o.fingerprint.as_deref(), Some(FP));

        // An older gateway sends no detail and no lines.
        let o = plan_of(
            &json!({"ok": false, "error": "not_reversible", "fingerprint": FP}).to_string(),
        );
        assert_eq!(o.lines, [HUMAN_ONLY]);
    }

    #[test]
    fn plan_of_a_step_that_is_not_available_yet_prints_the_advice() {
        let response = json!({"ok": false, "error": "fix_not_yet_available", "detail": "x y: Do it.", "lines": [line("web-1", "a", "finding")], "fingerprint": FP});
        let o = plan_of(&response.to_string());
        assert_eq!(o.code, 1);
        assert_eq!(o.lines, ["web-1 a finding", "advice: x y: Do it.", NOT_YET]);
        assert_eq!(
            o.error_text.as_deref(),
            Some("fix plan refused: fix_not_yet_available")
        );
        let o = plan_of(
            &json!({"ok": false, "error": "fix_not_yet_available", "fingerprint": FP}).to_string(),
        );
        assert_eq!(o.code, 1);
        assert_eq!(o.lines, [NOT_YET]);
    }

    #[test]
    fn a_refusal_after_the_check_prints_its_lines() {
        for error in ["argument_not_in_file", "plan_id_failed"] {
            let response = json!({"ok": false, "error": error, "lines": [line("web-1", "a", "finding")], "fingerprint": FP});
            assert_eq!(plan_of(&response.to_string()).lines, ["web-1 a finding"]);
            let response = json!({"ok": false, "error": error, "fingerprint": FP});
            assert!(plan_of(&response.to_string()).lines.is_empty());
        }
    }

    /// The limit is at least the longest `fix_plan`, plus a minute.
    #[test]
    fn the_plan_limit_covers_the_gateway() {
        use gateway::limits::{CALL_SECONDS, FIX_PLAN_CALLS};
        let longest = Duration::from_secs(FIX_PLAN_CALLS * CALL_SECONDS + 60);
        assert!(FIX_PLAN_LIMITS.read_timeout >= longest);
    }

    /// The limits are at least the longest `fix_approve`, `fix_reverse` and `fix_settle`, plus a minute, so
    /// the gateway answers before the command gives up.
    #[test]
    fn the_approve_reverse_and_settle_limits_cover_the_gateway() {
        use gateway::limits::{EXECUTOR_SECONDS, FIX_APPROVE_SECONDS, FIX_SETTLE_SECONDS};
        let settle = Duration::from_secs(FIX_SETTLE_SECONDS + 60);
        assert!(FIX_SETTLE_LIMITS.read_timeout >= settle);
        // After a timeout, the gateway can still finish the attempt.
        assert_eq!(FIX_SETTLE_LIMITS.timeout_hint, PLAN_HINT);
        let approve = Duration::from_secs(FIX_APPROVE_SECONDS + 60);
        assert!(FIX_APPROVE_LIMITS.read_timeout >= approve);
        let reverse = Duration::from_secs(EXECUTOR_SECONDS + 60);
        assert!(FIX_REVERSE_LIMITS.read_timeout >= reverse);
    }

    #[test]
    fn plan_refusal_with_and_without_a_fingerprint() {
        let o = plan_of(&format!(
            r#"{{"ok":false,"error":"target_busy","fingerprint":"{FP}"}}"#
        ));
        assert_eq!(o.code, 1);
        assert!(o.lines.is_empty());
        assert_eq!(
            o.error_text.as_deref(),
            Some("fix plan refused: target_busy")
        );
        assert_eq!(o.fingerprint.as_deref(), Some(FP));

        let o = plan_of(r#"{"ok":false,"error":"record_failed"}"#);
        assert_eq!(o.code, 1);
        assert_eq!(
            o.error_text.as_deref(),
            Some("fix plan refused: record_failed")
        );
        assert_eq!(o.fingerprint, None);
        let json: Value = serde_json::from_str(&o.json_line()).unwrap();
        assert_eq!(json["fingerprint"], Value::Null);
        assert_eq!(json["detail"], Value::Null);
    }

    fn bad_response(o: &Outcome) -> String {
        assert_eq!(o.code, 1);
        assert_eq!(o.json["error"], "bad_response", "{:?}", o.json);
        o.json["detail"].as_str().unwrap().to_string()
    }

    #[test]
    fn unknown_step_type_is_a_bad_response_with_the_plan_id() {
        for (step, params) in [
            ("reboot", &[][..]),
            ("account_lock", &[][..]),
            ("firewall_restrict_port", &["22"][..]),
        ] {
            let o = plan_of(&plan_response(plan_json(
                step,
                params,
                json!(300),
                ssh_health(),
            )));
            let detail = bad_response(&o);
            assert!(detail.contains(ID), "{detail}");
            assert_eq!(o.fingerprint.as_deref(), Some(FP));
        }
    }

    #[test]
    fn unknown_health_type_is_a_bad_response_with_the_plan_id() {
        let health = json!([{"health": "ping", "argument": null}]);
        let o = plan_of(&plan_response(plan_json(
            "ssh_disable_password_login",
            &[],
            json!(300),
            health,
        )));
        let detail = bad_response(&o);
        assert!(detail.contains(ID) && detail.contains("ping"), "{detail}");
    }

    #[test]
    fn bad_plan_forms() {
        let good = plan_json("ssh_disable_password_login", &[], json!(300), ssh_health());
        let edits: Vec<(&str, Value)> = vec![
            ("plan_id", json!(7)),
            ("check", Value::Null),
            ("step", json!(["x"])),
            ("expires", Value::Null),
            ("argument", json!(3)),
            ("params", json!([1])),
            ("params", json!("x")),
            ("reachability_affecting", json!("yes")),
            ("guard_delay", json!("300")),
            ("guard_delay", json!(1.5)),
            ("health", json!({})),
            ("health", json!([1])),
            ("health", json!([{"argument": null}])),
            ("health", json!([{"health": "tcp_connect", "argument": 22}])),
        ];
        for (key, value) in edits {
            let mut plan = good.clone();
            plan[key] = value;
            bad_response(&plan_of(&plan_response(plan)));
        }
        let mut plan = good.clone();
        plan.as_object_mut().unwrap().remove("argument");
        bad_response(&plan_of(&plan_response(plan)));
        for response in [
            json!({"ok": true, "lines": [], "fingerprint": FP}),
            json!({"ok": true, "plan": good, "fingerprint": FP}),
            json!({"ok": true, "plan": good, "lines": [], "fingerprint": "abc"}),
            json!({"ok": true, "plan": good, "lines": []}),
            json!({"ok": true, "plan": good, "lines": [{"target": 1}], "fingerprint": FP}),
            json!({"ok": false, "error": "not_a_finding", "lines": "x", "fingerprint": FP}),
            json!({"ok": false, "fingerprint": FP}),
        ] {
            bad_response(&plan_of(&response.to_string()));
        }
        bad_response(&plan_of("not json"));
    }

    fn approve_of(response: Value) -> Outcome {
        run_outcome(response.to_string().as_bytes(), Run::Approve("web-1"))
    }

    fn reverse_of(response: Value) -> Outcome {
        run_outcome(response.to_string().as_bytes(), Run::Reverse)
    }

    fn run_response(state: &str, health: Value) -> Value {
        json!({"ok": true, "plan_id": ID, "target": "web-1", "state": state, "health": health, "fingerprint": FP})
    }

    const SETTLES: &str = "run seawall fix settle web-1";
    const UNTIL: &str = "2026-12-25T10:05:00Z";

    /// The response of a plan that ended `unknown`, with these fields.
    fn unknown_response(reason: Option<&str>, cancel: Option<&str>, until: Option<&str>) -> Value {
        let mut response = run_response("unknown", json!([]));
        for (key, value) in [
            ("reason", reason),
            ("cancel_error", cancel),
            ("wait_until", until),
        ] {
            if let Some(value) = value {
                response[key] = json!(value);
            }
        }
        response
    }

    fn settle_of(response: Value) -> Outcome {
        settle_outcome(response.to_string().as_bytes(), "web-1")
    }

    /// The response of a `fix_settle` that left these plans.
    fn settle_response(plans: Value) -> Value {
        json!({"ok": true, "target": "web-1", "plans": plans, "fingerprint": FP})
    }

    /// The last line, which holds the advice. A plan of `fix settle` with the same fields gets the same
    /// advice.
    fn advice_of(response: Value) -> String {
        let settled = settle_of(settle_response(json!([response.clone()])));
        assert_eq!(settled.code, 1);
        let o = approve_of(response);
        assert_eq!(settled.lines, o.lines);
        assert_eq!(o.code, 1);
        assert_eq!(
            o.error_text,
            Some(format!("fix approve: plan {ID} ended unknown"))
        );
        assert_eq!(o.lines.len(), 4, "{:?}", o.lines);
        assert_eq!(o.lines[2], "state: unknown");
        o.lines[3].clone()
    }

    #[test]
    fn approve_unknown_says_what_to_repair_for_each_reason() {
        // A reason that the plan's end does not repair has no time to wait until, whatever the
        // `cancel` said.
        let rows: [(&[&str], &str); 10] = [
            (
                &["scope_file_invalid", "not_in_scope"],
                "repair the scope file, or put the target back into it",
            ),
            (
                &["read_key_invalid"],
                "repair the read key on the tool's machine",
            ),
            (
                &["unreachable", "deadline"],
                "repair the connection to the target",
            ),
            (
                &["host_key_mismatch"],
                "find out why the target has another host key before you change the pin",
            ),
            (
                &["helper_checksum_mismatch", "helper_too_old"],
                "do the whole of \"Replace an earlier helper\" in helper/install.md on the target, with \
                 the steps of the way in",
            ),
            (
                &["helper_refused"],
                "repair the helper on the target. When the detail names an earlier version, do \
                 \"Replace an earlier helper\" in helper/install.md",
            ),
            (
                &["cannot_read", "helper_failed", "unexpected_value"],
                "repair the helper or its four sockets on the target",
            ),
            (
                &["write_lock_held"],
                "wait until the run of the helper on the target ends, and look at that process \
                 when it does not end",
            ),
            (
                &["recovery_timeout"],
                "the target or the executor answers too slowly: repair the connection or the \
                 executor",
            ),
            (
                &["something_new"],
                "the gateway did not settle the plan: something_new. \"The scope_check \
                 operation\" of docs/agents.md gives the cause: repair it",
            ),
        ];
        for (reasons, repair) in rows {
            for reason in reasons {
                for cancel in [None, Some("key_revoked"), Some("unreachable")] {
                    assert_eq!(
                        advice_of(unknown_response(Some(reason), cancel, Some(UNTIL))),
                        format!("what to do: {repair}. Then {SETTLES}")
                    );
                }
            }
        }
        // Only a restart settles a plan of a machine that has a new host key.
        assert_eq!(
            advice_of(unknown_response(Some("target_changed"), None, Some(UNTIL))),
            format!(
                "what to do: the scope file gives the target another address or host key than at \
                 the apply: make sure that the entry names the machine that got the plan. Then \
                 {SETTLES}. If that machine has a new host key, wait until {UNTIL} and then restart \
                 the gateway: sudo systemctl restart seawall-gatewayd.service"
            )
        );
    }

    #[test]
    fn approve_unknown_with_a_block_that_is_not_used_says_why_or_until_when_to_wait() {
        for error in ["key_revoked", "signature_invalid"] {
            assert_eq!(
                advice_of(unknown_response(
                    Some("block_not_used"),
                    Some(error),
                    Some(UNTIL)
                )),
                format!(
                    "what to do: the gateway sends no cancel for this key, and there is nothing \
                     to repair: wait until {UNTIL}. Then {SETTLES}"
                )
            );
        }
        assert_eq!(
            advice_of(unknown_response(
                Some("block_not_used"),
                Some("plan_malformed"),
                Some(UNTIL)
            )),
            format!(
                "what to do: the gateway cannot read the signed block, which usually comes from an \
                 earlier version, and there is nothing to repair: wait until {UNTIL}. Then {SETTLES}"
            )
        );
        let rows: [(&[Option<&str>], &str); 12] = [
            (
                &[Some("key_unknown")],
                "the key is not in the approvers file of the tool's machine: put its line back if \
                 somebody removed it by mistake",
            ),
            (
                &[Some("approvers_file_invalid")],
                "repair the approvers files on the tool's machine",
            ),
            (
                &[Some("write_key_invalid")],
                "repair the write key of the executor",
            ),
            (
                &[Some("scope_file_invalid"), Some("not_in_scope")],
                "repair the scope file that the executor reads",
            ),
            (
                &[Some("unreachable"), Some("host_key_mismatch")],
                "repair the executor's connection to the target, or find out why the host key \
                 differs",
            ),
            (
                &[Some("helper_checksum_mismatch"), Some("helper_too_old")],
                "do the whole of \"Replace an earlier helper\" in helper/install.md on the target, with \
                 the steps of the way in",
            ),
            (
                &[Some("cannot_read"), Some("helper_failed")],
                "repair the helper or the sockets of the write account on the target",
            ),
            (
                &[Some("helper_refused")],
                "the target refused the signed plan: outputs.cancel.detail of the record line says \
                 why. With plan_expired and a correct clock, only the wait helps. When it names an \
                 earlier version, do \"Replace an earlier helper\" in helper/install.md. For any other \
                 reason, repair the target's approvers file, clock or host key",
            ),
            (
                &[Some("mode_failed"), Some("no_result")],
                "the helper failed to mark the plan as used: look at the sockets of the write \
                 account, the helper and the disk on the target",
            ),
            (
                &[
                    Some("executor_unreachable"),
                    Some("executor_no_response"),
                    Some("busy"),
                ],
                "start or repair the executor service",
            ),
            (
                &[None],
                "the executor said that it used the plan up, but the target does not show it: \
                 look at the executor",
            ),
            (
                &[Some("bad_response")],
                "the cancel of the plan failed with bad_response: repair the cause",
            ),
        ];
        for (errors, repair) in rows {
            for error in errors {
                // A gateway from before the field sends no time.
                for (until, words) in [
                    (Some(UNTIL), UNTIL),
                    (None, "5 minutes after the plan's not-after time"),
                ] {
                    assert_eq!(
                        advice_of(unknown_response(Some("block_not_used"), *error, until)),
                        format!(
                            "what to do: {repair}. Then {SETTLES}. If this cannot be repaired, \
                             wait until {words} and then run the same command"
                        )
                    );
                }
            }
        }
    }

    #[test]
    fn approve_unknown_with_a_plan_that_can_be_applied_names_the_reverse_first() {
        let advice = format!(
            "what to do: run seawall fix reverse {ID} first. When that changes nothing, {SETTLES}"
        );
        for reason in [None, Some("plan_in_use")] {
            for until in [None, Some(UNTIL)] {
                assert_eq!(advice_of(unknown_response(reason, None, until)), advice);
            }
        }
        // The line comes after the health checks.
        let health = json!([
            {"health": "ssh_reconnect", "argument": null, "passed": true, "reason": null}
        ]);
        let o = approve_of(run_response("unknown", health));
        assert_eq!(o.lines[3..], ["health ssh_reconnect passed".into(), advice]);
        // A reverse has no advice.
        let response = json!({"ok": true, "plan_id": ID, "target": "web-1", "state": "unknown", "fingerprint": FP});
        assert_eq!(reverse_of(response).lines.len(), 3);
    }

    #[test]
    fn record_failed_with_an_unknown_plan_names_the_record_first() {
        for (reason, advice) in [
            (
                Some("unreachable"),
                format!("what to do: repair the connection to the target. Then {SETTLES}"),
            ),
            (
                None,
                format!(
                    "what to do: run seawall fix reverse {ID} first. When that changes nothing, \
                     {SETTLES}"
                ),
            ),
        ] {
            let mut response = json!({"ok": false, "error": "record_failed", "plan_id": ID, "state": "unknown", "wait_until": UNTIL});
            if let Some(reason) = reason {
                response["reason"] = json!(reason);
            }
            let o = approve_of(response.clone());
            assert_eq!(o.code, 1);
            assert_eq!(
                o.lines,
                [
                    format!("plan: {ID}"),
                    "state: unknown".into(),
                    REPAIR_RECORD.into(),
                    advice,
                ]
            );
            assert_eq!(
                o.error_text.as_deref(),
                Some("fix approve refused: record_failed")
            );
            assert_eq!(reverse_of(response).lines.len(), 2);
        }
    }

    #[test]
    fn a_field_of_an_unknown_end_with_another_form_is_a_bad_response() {
        let refused =
            json!({"ok": false, "error": "record_failed", "plan_id": ID, "state": "unknown"});
        for base in [unknown_response(None, None, None), refused] {
            for (key, value) in [
                ("reason", json!("a\nstate: applied")),
                ("reason", json!("")),
                ("reason", Value::Null),
                ("cancel_error", json!("Key revoked")),
                ("cancel_error", json!(1)),
                ("wait_until", json!("tomorrow")),
                ("wait_until", json!("2026-12-25T10:05:00Z\n")),
                ("wait_until", json!("2026-13-25T10:05:00Z")),
                ("wait_until", json!(1_800_000_000)),
            ] {
                let mut response = base.clone();
                response[key] = value;
                let detail = bad_response(&approve_of(response));
                assert_eq!(
                    detail,
                    format!("the response's {key} does not have its form")
                );
            }
        }
    }

    #[test]
    fn settle_prints_each_plan_and_exits_0_when_none_is_left_unknown() {
        let other = "pfedcba9876543210";
        let o = settle_of(settle_response(json!([
            {"plan_id": ID, "state": "failed"},
            {"plan_id": other, "state": "reversed"},
        ])));
        assert_eq!((o.code, o.error_text), (0, None));
        assert_eq!(o.fingerprint.as_deref(), Some(FP));
        let settled = [
            format!("plan: {ID}"),
            "target: web-1".into(),
            "state: failed".into(),
            format!("plan: {other}"),
            "target: web-1".into(),
            "state: reversed".into(),
        ];
        assert_eq!(o.lines, settled);

        // One plan that is still `unknown` is enough for exit 1.
        let o = settle_of(settle_response(json!([
            {"plan_id": ID, "state": "failed"},
            {"plan_id": other, "state": "unknown", "reason": "write_lock_held"},
        ])));
        assert_eq!(o.code, 1);
        assert_eq!(
            o.error_text,
            Some(format!("fix settle: still unknown: {other}"))
        );
        assert_eq!(o.lines.len(), 7, "{:?}", o.lines);
        assert!(o.lines[6].starts_with("what to do: "), "{:?}", o.lines);

        // Nothing to settle: no line in the record, so no fingerprint.
        let o = settle_of(json!({"ok": true, "target": "web-1", "plans": []}));
        assert_eq!((o.code, o.error_text, o.fingerprint), (0, None, None));
        assert_eq!(o.lines, ["no plan of web-1 has an unknown end"]);

        // A plan whose reverse failed keeps the target busy, with and without a plan to settle.
        let failed = [
            format!("plan: {other}"),
            "target: web-1".into(),
            "state: reverse_failed".into(),
            format!(
                "what to do: run seawall fix reverse {other}. When that changes nothing, {RESTART}"
            ),
        ];
        let busy = format!("web-1 is still busy, reverse failed: {other}");
        let mut response = json!({"ok": true, "target": "web-1", "plans": []});
        response["reverse_failed"] = json!([other]);
        let o = settle_of(response);
        assert_eq!(
            (o.code, o.error_text),
            (1, Some(format!("fix settle: {busy}")))
        );
        assert_eq!(o.lines, failed);
        let mut response = settle_response(json!([{"plan_id": ID, "state": "unknown"}]));
        response["reverse_failed"] = json!([other]);
        let o = settle_of(response);
        assert_eq!(
            o.error_text,
            Some(format!("fix settle: still unknown: {ID}. {busy}"))
        );
        assert_eq!(o.lines[4..], failed);
    }

    #[test]
    fn settle_refusals_exit_1() {
        for (reason, fingerprint) in [("target_busy", None), ("not_in_scope", Some(FP))] {
            let mut response = json!({"ok": false, "error": reason});
            if let Some(fingerprint) = fingerprint {
                response["fingerprint"] = json!(fingerprint);
            }
            let o = settle_of(response);
            assert_eq!(o.code, 1);
            assert!(o.lines.is_empty(), "{:?}", o.lines);
            assert_eq!(o.error_text, Some(format!("fix settle refused: {reason}")));
            assert_eq!(o.fingerprint.as_deref(), fingerprint);
        }
        let o = settle_of(json!({"ok": false, "error": "settle_wait", "next_try": UNTIL}));
        assert_eq!(o.code, 1);
        assert_eq!(o.lines, [format!("next try: {UNTIL}")]);

        // The first plan got its line. The steps settled the second one, whose line failed. The target
        // lists the third one, so another settlement does not end it.
        let other = "pfedcba9876543210";
        let listed = "p00112233aabbccdd";
        let o = settle_of(
            json!({"ok": false, "error": "record_failed", "target": "web-1", "plans": [
                {"plan_id": ID, "state": "failed"},
                {"plan_id": other, "state": "unknown", "wait_until": UNTIL},
                {"plan_id": listed, "state": "unknown", "listed": true},
            ]}),
        );
        assert_eq!(o.code, 1);
        assert_eq!(
            o.lines,
            [
                REPAIR_RECORD.to_string(),
                format!("plan: {ID}"),
                "target: web-1".into(),
                "state: failed".into(),
                format!("plan: {other}"),
                "target: web-1".into(),
                "state: unknown".into(),
                "what to do: run seawall fix settle web-1 again".into(),
                format!("plan: {listed}"),
                "target: web-1".into(),
                "state: unknown".into(),
                format!(
                    "what to do: run seawall fix reverse {listed} first. When that changes nothing, \
                     {SETTLES}"
                ),
            ]
        );
    }

    #[test]
    fn bad_settle_forms() {
        let plan = |key: &str, value: Value| {
            let mut plan = json!({"plan_id": ID, "state": "unknown"});
            plan[key] = value;
            settle_response(json!([plan]))
        };
        for response in [
            json!({"ok": true, "plans": []}),
            json!({"ok": true, "target": "web-1"}),
            json!({"ok": true, "target": "web-1\u{1b}[2K", "plans": []}),
            // Plans without a fingerprint.
            json!({"ok": true, "target": "web-1", "plans": [{"plan_id": ID, "state": "failed"}]}),
            settle_response(json!([ID])),
            plan("plan_id", json!("p1\nstate: failed")),
            plan("state", json!("failed\u{202e}")),
            plan("state", Value::Null),
            plan("reason", json!("a\nb")),
            plan("cancel_error", json!(1)),
            plan("wait_until", json!("tomorrow")),
            plan("listed", json!("yes")),
            json!({"ok": true, "target": "web-1", "plans": [], "reverse_failed": ID}),
            json!({"ok": true, "target": "web-1", "plans": [], "reverse_failed": ["p1\nstate: failed"]}),
            json!({"ok": false, "error": "settle_wait", "next_try": "soon"}),
            json!({"ok": false, "error": "record_failed", "target": 1}),
            json!({"ok": false, "error": "record_failed", "plans": [{"plan_id": ID}]}),
        ] {
            bad_response(&settle_of(response));
        }
    }

    #[test]
    fn approve_each_plan_state() {
        let passed =
            json!([{"health": "ssh_reconnect", "argument": null, "passed": true, "reason": null}]);
        for state in ["applied", "reversed", "failed", "reverse_failed", "unknown"] {
            let o = approve_of(run_response(state, passed.clone()));
            assert_eq!(
                o.lines[..4],
                [
                    format!("plan: {ID}"),
                    "target: web-1".into(),
                    format!("state: {state}"),
                    "health ssh_reconnect passed".into(),
                ]
            );
            // Only `unknown` has advice.
            assert_eq!(o.lines.len(), if state == "unknown" { 5 } else { 4 });
            assert_eq!(o.fingerprint.as_deref(), Some(FP));
            if state == "applied" {
                assert_eq!(o.code, 0);
                assert_eq!(o.error_text, None);
            } else {
                assert_eq!(o.code, 1, "{state}");
                assert_eq!(
                    o.error_text,
                    Some(format!("fix approve: plan {ID} ended {state}"))
                );
                let json: Value = serde_json::from_str(&o.json_line()).unwrap();
                assert_eq!(json["error"], Value::Null);
                assert_eq!(json["state"], state);
            }
        }
    }

    #[test]
    fn approve_with_a_failed_health_check() {
        let health = json!([
            {"health": "ssh_reconnect", "argument": null, "passed": true, "reason": null},
            {"health": "tcp_connect", "argument": "8080", "passed": false, "reason": "connect_failed"},
        ]);
        let o = approve_of(run_response("reversed", health));
        assert_eq!(o.code, 1);
        assert_eq!(
            &o.lines[3..],
            [
                "health ssh_reconnect passed",
                "health tcp_connect 8080 failed connect_failed"
            ]
        );
    }

    #[test]
    fn approve_names_what_a_health_check_failed_on() {
        let escaped = "dev-disk\\x2dby.service";
        for (health, argument, reason, item, line) in [
            (
                "ports_unchanged",
                Value::Null,
                "port_lost",
                json!("tcp/5432"),
                "health ports_unchanged failed port_lost tcp/5432".to_string(),
            ),
            (
                "units_unchanged",
                Value::Null,
                "unit_lost",
                json!(escaped),
                format!("health units_unchanged failed unit_lost {escaped}"),
            ),
            (
                "fact_value",
                json!("unit getty@tty1.service"),
                "value_differs",
                json!("enabled inactive"),
                "health fact_value unit getty@tty1.service failed value_differs enabled inactive"
                    .to_string(),
            ),
            (
                "fact_value",
                json!("unit cron.service"),
                "timeout",
                Value::Null,
                "health fact_value unit cron.service failed timeout".to_string(),
            ),
            (
                "units_unchanged",
                Value::Null,
                "unit_lost",
                json!("a".repeat(300)),
                format!(
                    "health units_unchanged failed unit_lost {}",
                    "a".repeat(300)
                ),
            ),
        ] {
            let entry = json!([{
                "health": health,
                "argument": argument,
                "passed": false,
                "reason": reason,
                "item": item,
            }]);
            let o = approve_of(run_response("reversed", entry));
            assert_eq!(&o.lines[3..], [line]);
        }
    }

    #[test]
    fn a_health_item_or_argument_of_another_form_is_refused() {
        let entry = |argument: Value, item: Value| {
            run_response(
                "reversed",
                json!([{
                    "health": "fact_value",
                    "argument": argument,
                    "passed": false,
                    "reason": "value_differs",
                    "item": item,
                }]),
            )
        };
        let unit = || json!("unit cron.service");
        assert_eq!(approve_of(entry(unit(), json!("not-found"))).lines.len(), 4);
        for item in [
            json!(""),
            json!("a  b"),
            json!(" a"),
            json!("a "),
            json!("a\nstate: applied"),
            json!("a\u{1b}[2K"),
            json!("a\u{202e}"),
            json!("a;b"),
            json!("a".repeat(301)),
            json!(5432),
            json!(["a"]),
        ] {
            bad_response(&approve_of(entry(unit(), item)));
        }
        for argument in [
            json!("unit"),
            json!("unit "),
            json!("unit cron.service x"),
            json!("unit cron.service\n"),
            json!("listening_ports"),
            json!("package_version openssl"),
        ] {
            bad_response(&approve_of(entry(argument, Value::Null)));
        }
    }

    #[test]
    fn card_of_the_checks_that_compare_the_target() {
        let health = json!([
            {"health": "ports_unchanged", "argument": null, "expected_closed": [631]},
            {"health": "units_unchanged", "argument": null, "expected_stopped": []},
            {"health": "fact_value", "argument": "unit cron.service", "expected": ["enabled active"]},
        ]);
        let plan = plan_json("ssh_disable_password_login", &[], json!(300), health);
        let card = fix_card(plan.as_object().unwrap(), "web-1").unwrap();
        let lines: Vec<&String> = card
            .iter()
            .filter(|l| l.starts_with("health check: "))
            .collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with("health check: ports_unchanged: each port that listened"));
        assert!(lines[1].starts_with("health check: units_unchanged: no service that ran"));
        assert!(lines[2].starts_with("health check: fact_value unit cron.service: the target"));
        for health in HealthType::ALL {
            assert!(health_text(health.name()).is_some(), "{health:?}");
        }
    }

    #[test]
    fn record_failed_with_plan_id_and_state() {
        let response =
            json!({"ok": false, "error": "record_failed", "plan_id": ID, "state": "applied"});
        for o in [approve_of(response.clone()), reverse_of(response)] {
            assert_eq!(o.code, 1);
            assert_eq!(o.lines, [format!("plan: {ID}"), "state: applied".into()]);
            assert!(
                o.error_text
                    .as_deref()
                    .unwrap()
                    .ends_with("refused: record_failed")
            );
            assert_eq!(o.fingerprint, None);
        }
        let o = approve_of(json!({"ok": false, "error": "plan_expired", "fingerprint": FP}));
        assert!(o.lines.is_empty());
        assert_eq!(
            o.error_text.as_deref(),
            Some("fix approve refused: plan_expired")
        );
        assert_eq!(o.fingerprint.as_deref(), Some(FP));
    }

    #[test]
    fn bad_run_forms() {
        let health = |entry: Value| run_response("applied", json!([entry]));
        for response in [
            health(json!({"health": "ssh_reconnect", "argument": 1, "passed": true})),
            health(json!({"health": "ssh_reconnect", "passed": true})),
            health(
                json!({"health": "tcp_connect", "argument": "22", "passed": false, "reason": null}),
            ),
            health(json!({"health": "tcp_connect", "argument": "22", "passed": false})),
            health(json!({"health": "tcp_connect", "argument": "22", "passed": "no"})),
            health(json!({"argument": null, "passed": true})),
            health(json!(1)),
            json!({"ok": true, "plan_id": ID, "target": "web-1", "state": "applied", "fingerprint": FP}),
            json!({"ok": true, "plan_id": ID, "target": "web-1", "health": [], "fingerprint": FP}),
            json!({"ok": true, "plan_id": 1, "target": "web-1", "state": "applied", "health": [], "fingerprint": FP}),
            json!({"ok": true, "plan_id": ID, "state": "applied", "health": [], "fingerprint": FP}),
            json!({"ok": true, "plan_id": ID, "target": "web-1", "state": "applied", "health": []}),
            json!({"ok": false, "error": "record_failed", "plan_id": ID, "state": 3}),
            json!({"ok": false, "error": "record_failed", "plan_id": null}),
            json!({"ok": false, "error": "record_failed", "plan_id": "p1\nstate: applied"}),
            json!({"ok": false, "error": "record_failed", "state": "applied\u{202e}"}),
            json!({"ok": true, "plan_id": ID, "target": "web-1\u{1b}[2K", "state": "applied", "health": [], "fingerprint": FP}),
            health(json!({"health": "http_get", "argument": null, "passed": true})),
            health(json!({"health": "tcp_connect", "argument": "22\n", "passed": true})),
            health(
                json!({"health": "ssh_reconnect", "argument": null, "passed": false, "reason": "a\nb"}),
            ),
        ] {
            bad_response(&approve_of(response));
        }
    }

    #[test]
    fn reverse_reversed_and_unknown() {
        let response = json!({"ok": true, "plan_id": ID, "target": "web-1", "state": "reversed", "fingerprint": FP});
        let o = reverse_of(response);
        assert_eq!(o.code, 0);
        assert_eq!(
            o.lines,
            [
                format!("plan: {ID}"),
                "target: web-1".into(),
                "state: reversed".into()
            ]
        );
        assert_eq!(o.error_text, None);

        let response = json!({"ok": true, "plan_id": ID, "target": "web-1", "state": "unknown", "fingerprint": FP});
        let o = reverse_of(response);
        assert_eq!(o.code, 1);
        assert_eq!(
            o.error_text,
            Some(format!("fix reverse: plan {ID} ended unknown"))
        );
    }
}
