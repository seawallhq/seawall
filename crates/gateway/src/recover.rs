//! Recovery at start: the fix actions and the runs of domains that the record shows unfinished, and
//! the stop state. Also the settlement of a failed apply and the operation `fix_settle` in the running
//! gateway, which take the same steps.
//!
//! At start, before the socket binds, the gateway reads the whole record (`startup.rs`) and gives
//! each line to `Scanner`. It groups the fix lines (kinds `intent` and `outcome`, actions `apply` and
//! `reverse`) by `corr`, the plan id, and keeps the last `control` line for the stop state. A
//! plan is unsettled when its last fix line is an `intent`, an `outcome` with state `unknown`,
//! or an `outcome` apply `failed` after an `ok` apply (a failed health check whose reverse did
//! not reach the record). A plan whose last fix line is an `outcome` reverse `failed` is checked
//! too.
//!
//! An apply that the last gateway sent can still be on its way, so a target without a saved state
//! of the plan proves nothing alone. A plan is settled only when its signed block can never run
//! again and the target does not list the plan. `resolve` does this for each target, through the
//! trait `Live`, so the unit tests fake it:
//!
//! 1. The gate, as for every read.
//! 2. The executor's operation `cancel` for each plan, which uses up the nonce of its block. A block
//!    of a key that `fix_approve` refuses now, such as a revoked key, is never sent: the `cancel`
//!    can be the first to give it to the executor. Such a plan waits for its expiry.
//! 3. The helper's fact `nonce` for each plan. It alone says whether the block is used and no run
//!    of the helper holds the write lock: the answer to the `cancel` decides nothing. A block that
//!    is not used counts as dead only some time after its expiry.
//! 4. The fact `pending` once, when a plan can be settled.
//!
//! `resolve` gives the `outcome` lines to write and the plans to keep in the plan table.
//!
//! `settle` runs the same steps for one plan while the gateway runs: when the executor answered the
//! apply that the target is not changed, or when its answer was lost. `fix_flow::approve` calls it
//! before it writes the outcome.
//!
//! `fix_settle` reads the record with `Scanner` too, because the plan table holds neither the
//! approver's signature nor the action to settle. `claimed` chooses the plans that the request moved to
//! running, and `resolve` gives one `outcome` line for each.
//!
//! A run of domains is open when its `intent` line has no `outcome` line, whether it was going or
//! waiting. It gets the `outcome` `unknown` and does not start again: docs/designs/
//! domain_assessment.md, "Runs".
//!
//! See docs/designs/seawall.md, "The helper" (the saved state and the timer), "Closed lists"
//! (the fact `pending`), "Processes on the tool's machine" (`fix_approve`, `fix_settle`, Stop and "One plan
//! per target at a time"), "Record" (kinds and states, fix lines, write order and unfinished actions) and
//! "Detailed Implementation Plan", "5. `crates/gateway/`".

use std::collections::HashMap;
use std::time::Duration;

use evidence::State;
use protocol::facts::NONCE_VALUES;
use protocol::plan_block::{PlanBlock, parse_utc};
use serde_json::{Value, json};

use crate::fix_flow::{Plan, PlanState, Reply, cancel_request};
use crate::runs::{BEFORE_RUN, DAILY, DISCOVER, DOMAIN_DAILY, RUN};

/// The seconds after its expiry from which a block that is not used counts as dead: the target
/// refuses it by its own clock then, unless that clock is further behind the clock of the gateway.
pub const EXPIRY_MARGIN: u64 = 5 * 60;
/// The reason of a plan whose block is not used and can still run.
const BLOCK_NOT_USED: &str = "block_not_used";
/// The reason of a plan whose nonce is used while a run of the helper holds the write lock.
const WRITE_LOCK_HELD: &str = "write_lock_held";
/// The reason of a plan that was not settled in the time for its target.
const RECOVERY_TIMEOUT: &str = "recovery_timeout";

/// The reason of a plan that no key can be known for, because the record holds no signature.
const KEY_UNKNOWN: &str = "key_unknown";
/// The reason of a plan whose fix lines name no target.
const NO_TARGET: &str = "no_target";
/// The reasons that these steps give themselves. `Live` gives every other one, with its message.
const OWN_REASONS: [&str; 4] = [BLOCK_NOT_USED, WRITE_LOCK_HELD, RECOVERY_TIMEOUT, NO_TARGET];

/// What a plan found at start still needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Open {
    /// An apply or a reverse with no settled outcome: the action of the outcome to write.
    Unsettled(&'static str),
    /// A reverse failed: the step can still be applied.
    ReverseFailed,
}

/// A plan that recovery tries to settle.
#[derive(Debug, Clone, PartialEq)]
pub struct OpenPlan {
    pub plan_id: String,
    /// The `target` field of the plan's fix lines.
    pub target: Option<String>,
    pub open: Open,
    /// The `outputs` of the plan's apply intent, which hold the plan.
    pub plan: Option<Value>,
    /// The signature of the last approval line before that intent.
    pub signature: Option<String>,
}

/// A run of domains with no `outcome` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenRun {
    /// The run id, the `corr` of its lines.
    pub id: String,
    /// The `target` of its `intent` line: the domain of a `discover`, and none for a daily run.
    pub target: Option<String>,
    /// The domains that have their `proof` or `refusal` line of the run, in record order.
    pub domains: Vec<String>,
}

/// What the scan of the record found.
#[derive(Debug, Default, PartialEq)]
pub struct Scan {
    /// The open runs of domains, in the order of their `intent` lines.
    pub runs: Vec<OpenRun>,
    /// The open plans, in the order of their first fix line.
    pub open: Vec<OpenPlan>,
    /// Whether the last `control` line is a `stop`.
    pub stopped: bool,
}

/// The last fix line of a plan.
struct Last {
    intent: bool,
    action: &'static str,
    state: Option<String>,
    /// An `outcome` apply whose `outputs.apply` is an executor response with `ok` true.
    apply_ok: bool,
}

struct Track {
    target: Option<String>,
    plan: Option<Value>,
    signature: Option<String>,
    last: Last,
}

/// Reads the record one line at a time.
#[derive(Default)]
pub struct Scanner {
    order: Vec<String>,
    plans: HashMap<String, Track>,
    runs: Vec<OpenRun>,
    /// The signature of the last approval line of each plan.
    signatures: HashMap<String, Option<String>>,
    stopped: bool,
}

impl Scanner {
    /// Takes the next line of the record.
    pub fn line(&mut self, line: &Value) {
        let text = |key: &str| line.get(key).and_then(Value::as_str);
        let kind = text("kind");
        if kind == Some("control") {
            match text("action") {
                Some("stop") => self.stopped = true,
                Some("resume") => self.stopped = false,
                _ => {}
            }
            return;
        }
        if let Some(corr) = text("corr") {
            match (kind, text("action")) {
                (Some("intent"), Some(RUN)) => self.runs.push(OpenRun {
                    id: corr.to_owned(),
                    target: text("target").map(str::to_owned),
                    domains: Vec::new(),
                }),
                (Some("outcome"), Some(RUN)) => self.runs.retain(|run| run.id != corr),
                (Some("proof"), Some(DAILY | BEFORE_RUN))
                | (Some("refusal"), Some(DOMAIN_DAILY | DISCOVER)) => {
                    let run = self.runs.iter_mut().find(|run| run.id == corr);
                    // A `discover` that is not proved has a line of each kind.
                    if let (Some(run), Some(domain)) = (run, text("target"))
                        && !run.domains.iter().any(|known| known == domain)
                    {
                        run.domains.push(domain.to_owned());
                    }
                }
                _ => {}
            }
        }
        if kind == Some("approval") && text("action") == Some("fix_approve") {
            if let Some(plan_id) = text("corr") {
                let signature = line.pointer("/outputs/signature").and_then(Value::as_str);
                self.signatures
                    .insert(plan_id.to_string(), signature.map(str::to_owned));
            }
            return;
        }
        let intent = match kind {
            Some("intent") => true,
            Some("outcome") => false,
            _ => return,
        };
        let action = match text("action") {
            Some("apply") => "apply",
            Some("reverse") => "reverse",
            _ => return,
        };
        let Some(plan_id) = text("corr") else {
            return;
        };
        let outputs = line.get("outputs").unwrap_or(&Value::Null);
        let last = Last {
            intent,
            action,
            state: text("state").map(str::to_owned),
            apply_ok: !intent
                && action == "apply"
                && outputs.get("apply").and_then(|a| a.get("ok")) == Some(&Value::Bool(true)),
        };
        let target = text("target").map(str::to_owned);
        let track = match self.plans.get_mut(plan_id) {
            Some(track) => {
                track.last = last;
                track
            }
            None => {
                self.order.push(plan_id.to_string());
                self.plans.entry(plan_id.to_string()).or_insert(Track {
                    target: None,
                    plan: None,
                    signature: None,
                    last,
                })
            }
        };
        if target.is_some() {
            track.target = target;
        }
        if intent && action == "apply" {
            track.plan = Some(outputs.clone());
            track.signature = self.signatures.get(plan_id).cloned().flatten();
        }
    }

    /// The open plans and the stop state.
    pub fn finish(mut self) -> Scan {
        let mut open = Vec::new();
        for plan_id in self.order {
            let Some(track) = self.plans.remove(&plan_id) else {
                continue;
            };
            let last = &track.last;
            let state = last.state.as_deref();
            let kind = if last.intent || state == Some("unknown") {
                Open::Unsettled(last.action)
            } else if last.action == "apply" && state == Some("failed") && last.apply_ok {
                // The apply ran and a health check failed, so the reverse was next.
                Open::Unsettled("reverse")
            } else if last.action == "reverse" && state == Some("failed") {
                Open::ReverseFailed
            } else {
                continue;
            };
            open.push(OpenPlan {
                plan_id,
                target: track.target,
                open: kind,
                plan: track.plan,
                signature: track.signature,
            });
        }
        Scan {
            runs: self.runs,
            open,
            stopped: self.stopped,
        }
    }
}

/// The plans of a `fix_settle`, each unsettled, from the `open` plans of the record: one for each of
/// `plans`, which the request moved to running, and no other.
///
/// A failed write can leave the record behind the plan table. Only a `fix_reverse` whose lines both
/// failed to write leaves a plan `unknown` that the record shows with a failed reverse or as closed.
/// So the action to settle is then `reverse`. A plan that the record shows as closed comes from the
/// table, with no signature. The steps then send no `cancel`, and `nonce` and `pending` decide.
pub fn claimed(open: Vec<OpenPlan>, plans: &[Plan]) -> Vec<OpenPlan> {
    let mut open: HashMap<String, OpenPlan> =
        open.into_iter().map(|p| (p.plan_id.clone(), p)).collect();
    let choose = |plan: &Plan| match open.remove(&plan.id) {
        Some(listed) => OpenPlan {
            open: match listed.open {
                Open::ReverseFailed => Open::Unsettled("reverse"),
                unsettled => unsettled,
            },
            ..listed
        },
        None => OpenPlan {
            plan_id: plan.id.clone(),
            target: Some(plan.target.clone()),
            open: Open::Unsettled("reverse"),
            plan: Some(plan.json()),
            signature: None,
        },
    };
    plans.iter().map(choose).collect()
}

/// The expiry of a plan and the fingerprint of the host key of its target, as its signed block gives
/// them. A plan without a block that this version can read has no fingerprint, and the expiry of its
/// record line.
pub fn sealed(plan: &OpenPlan) -> (Option<u64>, Option<String>) {
    let Block { block, expires, .. } = Block::of(plan);
    (expires, block.map(|(block, _)| block.host_key))
}

/// The longest time of each part of the steps.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// All steps for one target together.
    pub target: Duration,
    /// The gate, and each read of a fact.
    pub read: Duration,
    /// One `cancel`.
    pub cancel: Duration,
}

/// Why the gateway accepts no `cancel` of a block: a reason of `fix_approve` and its detail.
pub type KeyRefusal = (&'static str, Option<String>);

/// The steps on a target, for the recovery at start, `fix_settle` and `settle`, each with the time it may take
/// at most. A step that fails gives its reason. The gate, the `cancel` and the two reads give the
/// message for their failure to `tell` themselves.
pub trait Live {
    /// The gate of a read.
    fn gate(&mut self, target: &str, limit: Duration) -> Result<(), &'static str>;
    /// Checks the key that signed the block with `text`, by the approvers files as they are now.
    fn key(&mut self, block: &PlanBlock, text: &str, signature: &str) -> Result<(), KeyRefusal>;
    /// Sends the `cancel` request of a plan to the executor.
    fn cancel(&mut self, request: &Value, limit: Duration) -> Reply;
    /// Reads the fact `nonce`: one of its values.
    fn nonce(
        &mut self,
        target: &str,
        nonce: &str,
        limit: Duration,
    ) -> Result<&'static str, &'static str>;
    /// Reads the fact `pending`: the plan ids.
    fn pending(&mut self, target: &str, limit: Duration) -> Result<Vec<String>, &'static str>;
    /// Takes a message for standard error.
    fn tell(&mut self, message: String);
    /// The current time in Unix seconds.
    fn now(&mut self) -> u64;
    /// The time since a fixed moment, from a clock that nobody can set.
    fn elapsed(&mut self) -> Duration;
}

/// The value of the fact `nonce`, or `None` for a text that is not one.
pub fn parse_nonce(value: &str) -> Option<&'static str> {
    NONCE_VALUES.into_iter().find(|known| *known == value)
}

/// The plan ids of a value of `pending`: one per line, or `none`.
pub fn parse_pending(value: &str) -> Vec<String> {
    if value == "none" {
        return Vec::new();
    }
    value
        .lines()
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}

/// One `outcome` line that recovery writes, with `corr` the plan id.
#[derive(Debug, Clone, PartialEq)]
pub struct OutcomeLine {
    pub plan_id: String,
    pub target: Option<String>,
    pub action: &'static str,
    pub state: State,
    pub outputs: Value,
}

impl OutcomeLine {
    /// Whether the target lists the plan in `pending`. Such a plan is not settled until a reverse or the
    /// timer takes it off the list.
    pub fn listed(&self) -> bool {
        let pending = self.outputs.get("pending").and_then(Value::as_array);
        pending.is_some_and(|ids| ids.iter().any(|id| *id == self.plan_id))
    }
}

impl OpenPlan {
    /// The `outcome` line of the plan, or `None` for a failed reverse that is not settled: the step
    /// can still be applied, as the last line of the plan says.
    fn line(&self, end: Settled) -> Option<OutcomeLine> {
        let action = match self.open {
            Open::Unsettled(action) => action,
            Open::ReverseFailed if end.settled => "reverse",
            Open::ReverseFailed => return None,
        };
        let mut outputs = end.outputs;
        outputs["plan_id"] = json!(self.plan_id);
        outputs["recovered"] = json!(true);
        Some(OutcomeLine {
            plan_id: self.plan_id.clone(),
            target: self.target.clone(),
            action,
            state: outcome_state(action, end.settled),
            outputs,
        })
    }
}

/// The message for a plan that is not settled.
fn stays_open(plan_id: &str, target: Option<&str>, why: &str) -> String {
    let on = target.map_or(String::new(), |name| format!(" on {name}"));
    format!("plan {plan_id}{on} stays open: {why}")
}

/// The lines of open plans that get no step, each not settled for this reason. It tells the reason.
pub fn left_open(
    plans: &[OpenPlan],
    reason: &'static str,
    live: &mut dyn Live,
) -> Vec<OutcomeLine> {
    let found = Found {
        open: Some(reason),
        ..Found::default()
    };
    let line = |plan: &OpenPlan| {
        let target = plan.target.as_deref();
        // No step of `live` ran for the plan, so none told the reason.
        live.tell(stays_open(&plan.plan_id, target, reason));
        plan.line(Settled::of(&plan.plan_id, target, &found, None, live))
    };
    plans.iter().filter_map(line).collect()
}

/// What recovery writes and keeps.
#[derive(Debug, Default, PartialEq)]
pub struct Resolution {
    /// The lines to write, in order.
    pub lines: Vec<OutcomeLine>,
    /// The plans to keep in the plan table, with their state.
    pub restore: Vec<(Plan, PlanState)>,
    /// The plan ids that stay open but are not kept: the plan does not parse, it has another plan
    /// id, or its lines name no target.
    pub unparsed: Vec<String>,
}

/// The outcome state of an unsettled `action` of a plan. It is `settled` when the block can never
/// run again and the target does not list the plan: the step is not applied, or the timer reversed
/// it.
fn outcome_state(action: &str, settled: bool) -> State {
    match action {
        _ if !settled => State::Unknown,
        "apply" => State::Failed,
        _ => State::Reversed,
    }
}

/// The time of one target.
struct Clock {
    start: Duration,
    limits: Limits,
}

impl Clock {
    /// The time of a step: its own limit or what is left, whichever is less.
    fn step(&self, live: &mut dyn Live, own: Duration) -> Result<Duration, &'static str> {
        let spent = live.elapsed().saturating_sub(self.start);
        match self.limits.target.saturating_sub(spent) {
            Duration::ZERO => Err(RECOVERY_TIMEOUT),
            left => Ok(own.min(left)),
        }
    }

    /// Runs a gate or a read in the time of its step. A failure after which no time is left is
    /// `recovery_timeout`, because the end of the time can have caused it.
    fn read<T>(
        &self,
        live: &mut dyn Live,
        read: impl FnOnce(&mut dyn Live, Duration) -> Result<T, &'static str>,
    ) -> Result<T, &'static str> {
        let limit = self.step(live, self.limits.read)?;
        read(live, limit).map_err(|reason| match self.step(live, self.limits.read) {
            Ok(_) => reason,
            Err(timeout) => timeout,
        })
    }
}

/// What recovery knows of the block of an open plan.
struct Block<'a> {
    /// The block and its text. `None` for an intent without a block of this plan and target. The
    /// helper refuses the apply of such a plan.
    block: Option<(PlanBlock, &'a str)>,
    /// Why the block of the intent does not parse, such as one of an earlier release.
    malformed: Option<&'static str>,
    /// The expiry of the block, or of the plan when there is no block.
    expires: Option<u64>,
}

impl Block<'_> {
    fn of(plan: &OpenPlan) -> Block<'_> {
        let text = |key: &str| plan.plan.as_ref()?.get(key)?.as_str();
        let parsed = text("block").map(|text| (PlanBlock::parse(text.as_bytes()), text));
        let malformed = match &parsed {
            Some((Err(error), _)) => Some(error.reason()),
            _ => None,
        };
        let block = parsed.and_then(|(block, text)| {
            let block = block.ok()?;
            let same = block.plan_id == plan.plan_id
                && Some(block.target.as_str()) == plan.target.as_deref();
            same.then_some((block, text))
        });
        let expires = match &block {
            Some((block, _)) => Some(block.not_after),
            None => text("expires").and_then(|time| parse_utc(time).ok()),
        };
        Block {
            block,
            malformed,
            expires,
        }
    }

    /// Whether the target refuses the block by its expiry.
    fn expired(&self, now: u64) -> bool {
        self.expires
            .is_some_and(|expires| now > expires.saturating_add(EXPIRY_MARGIN))
    }
}

/// What the steps for one plan gave.
#[derive(Default)]
struct Found {
    /// The executor's reply to the `cancel` as the outcome line keeps it, or in the same form why
    /// the gateway sent none. `None` when the gate of the target failed, the plan has no target,
    /// there was no block to use up, the block expired or no time was left.
    cancel: Option<Value>,
    /// The value of the fact `nonce`, when it was read.
    nonce: Option<&'static str>,
    /// Why the block can still run, or `None` when it cannot.
    open: Option<&'static str>,
}

/// What the steps for one target gave: one `Found` for each plan, and `pending` when it was read.
struct Steps {
    found: Vec<Found>,
    pending: Option<Vec<String>>,
}

/// The `cancel` of an outcome line when the gateway sent none, for this reason.
fn no_cancel(
    plan: &OpenPlan,
    target: &str,
    live: &mut dyn Live,
    reason: &str,
    detail: Option<String>,
) -> Value {
    live.tell(format!(
        "no cancel of plan {} on {target}: {reason}",
        plan.plan_id
    ));
    json!({ "ok": false, "error": reason, "detail": detail })
}

/// Runs the steps for the open plans of one target.
fn steps(target: &str, plans: &[&OpenPlan], live: &mut dyn Live, limits: Limits) -> Steps {
    let clock = Clock {
        start: live.elapsed(),
        limits,
    };
    if let Err(reason) = clock.read(live, |live, limit| live.gate(target, limit)) {
        return Steps::failed(plans, reason);
    }
    let blocks: Vec<Block> = plans.iter().map(|plan| Block::of(plan)).collect();
    let mut found = Vec::new();
    for (plan, block) in plans.iter().zip(&blocks) {
        let mut one = Found::default();
        if let Some((parsed, text)) = &block.block
            && !block.expired(live.now())
        {
            let signature = plan.signature.as_deref().ok_or((KEY_UNKNOWN, None));
            let key = signature.and_then(|s| live.key(parsed, text, s).map(|()| s));
            one.cancel = match key {
                Ok(signature) => clock.step(live, limits.cancel).ok().map(|limit| {
                    let request = cancel_request(parsed, text, signature);
                    live.cancel(&request, limit).outputs()
                }),
                Err((reason, detail)) => Some(no_cancel(plan, target, live, reason, detail)),
            };
        } else if let Some(reason) = block.malformed
            && !block.expired(live.now())
        {
            one.cancel = Some(no_cancel(plan, target, live, reason, None));
        }
        found.push(one);
    }
    for (one, block) in found.iter_mut().zip(&blocks) {
        // The time comes before the read. A block that is not used then stays so.
        let expired = block.expired(live.now());
        let nonce = match &block.block {
            Some((parsed, _)) => {
                match clock.read(live, |live, limit| live.nonce(target, &parsed.nonce, limit)) {
                    Ok(value) => Some(value),
                    Err(reason) => {
                        one.open = Some(reason);
                        continue;
                    }
                }
            }
            None => None,
        };
        one.nonce = nonce;
        one.open = match nonce {
            Some("used") => None,
            Some("held") => Some(WRITE_LOCK_HELD),
            _ if expired => None,
            _ => Some(BLOCK_NOT_USED),
        };
    }
    let mut pending = None;
    if found.iter().any(|one| one.open.is_none()) {
        match clock.read(live, |live, limit| live.pending(target, limit)) {
            Ok(ids) => pending = Some(ids),
            Err(reason) => {
                for one in &mut found {
                    one.open = one.open.or(Some(reason));
                }
            }
        }
    }
    Steps { found, pending }
}

impl Steps {
    /// The steps ended before the first of a plan.
    fn failed(plans: &[&OpenPlan], reason: &'static str) -> Steps {
        let found = plans.iter().map(|_| Found {
            open: Some(reason),
            ..Found::default()
        });
        Steps {
            found: found.collect(),
            pending: None,
        }
    }
}

/// What the steps gave for one plan.
#[derive(Debug, Clone, PartialEq)]
pub struct Settled {
    /// Whether the block can never run again and the target does not list the plan.
    pub settled: bool,
    /// `nonce`, `cancel`, `pending` and `reason`, as an `outcome` line keeps them.
    pub outputs: Value,
}

impl Settled {
    /// It tells why the plan stays open, unless a step of `live` did.
    fn of(
        plan_id: &str,
        target: Option<&str>,
        found: &Found,
        pending: Option<&[String]>,
        live: &mut dyn Live,
    ) -> Settled {
        let listed = pending.is_some_and(|ids| ids.iter().any(|id| id == plan_id));
        let why = match found.open {
            Some(reason) => OWN_REASONS.contains(&reason).then_some(reason),
            None => listed.then_some("the target still lists it in pending"),
        };
        if let Some(why) = why {
            live.tell(stays_open(plan_id, target, why));
        }
        Settled {
            settled: found.open.is_none() && !listed,
            outputs: json!({
                "nonce": found.nonce,
                "cancel": found.cancel,
                "pending": pending,
                "reason": found.open,
            }),
        }
    }
}

/// Runs the steps for one plan whose apply failed or got no answer, with the approver's signature
/// of its block.
pub fn settle(plan: &Plan, signature: &str, live: &mut dyn Live, limits: Limits) -> Settled {
    let open = OpenPlan {
        plan_id: plan.id.clone(),
        target: Some(plan.target.clone()),
        open: Open::Unsettled("apply"),
        plan: Some(plan.json()),
        signature: Some(signature.to_string()),
    };
    let Steps { found, pending } = steps(&plan.target, &[&open], live, limits);
    // One plan gives one `Found`. Without one, nothing shows that the block is used.
    let found = found.into_iter().next().unwrap_or(Found {
        open: Some(BLOCK_NOT_USED),
        ..Found::default()
    });
    let target = Some(plan.target.as_str());
    Settled::of(&plan.id, target, &found, pending.as_deref(), live)
}

/// Runs the steps for each target of the open plans, one target after the other, and gives the
/// lines and the plans to keep.
pub fn resolve(open: &[OpenPlan], live: &mut dyn Live, limits: Limits) -> Resolution {
    let mut targets: Vec<Option<&str>> = Vec::new();
    for plan in open {
        if !targets.contains(&plan.target.as_deref()) {
            targets.push(plan.target.as_deref());
        }
    }
    let mut resolution = Resolution::default();
    for target in targets {
        let plans: Vec<&OpenPlan> = open
            .iter()
            .filter(|p| p.target.as_deref() == target)
            .collect();
        let Steps { found, pending } = match target {
            Some(name) => steps(name, &plans, live, limits),
            None => Steps::failed(&plans, NO_TARGET),
        };
        for (plan, found) in plans.into_iter().zip(found) {
            let end = Settled::of(&plan.plan_id, target, &found, pending.as_deref(), live);
            let settled = end.settled;
            resolution.lines.extend(plan.line(end));
            if !settled {
                let keep = match plan.open {
                    Open::Unsettled(_) => PlanState::Unknown,
                    Open::ReverseFailed => PlanState::ReverseFailed,
                };
                let restored = match (&plan.target, &plan.plan) {
                    (Some(target), Some(outputs)) => {
                        Plan::from_json(target, outputs).filter(|p| p.id == plan.plan_id)
                    }
                    _ => None,
                };
                match restored {
                    Some(restored) => resolution.restore.push((restored, keep)),
                    None => resolution.unparsed.push(plan.plan_id.clone()),
                }
            }
        }
    }
    resolution
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::HashMap;

    /// The time of the recovery in these tests, and the expiry of every block.
    const NOW: u64 = 1_800_000_000;
    const EXPIRES: u64 = NOW + 3_600;

    /// The nonce of the block of a plan: the digits of its id after zeros.
    fn nonce_of(id: &str) -> String {
        format!("{:0>32}", id.trim_start_matches('p'))
    }

    /// The plan of password login on `target`, as an intent line holds it.
    fn plan_on(id: &str, target: &str) -> Value {
        let step = checks::StepType::SshDisablePasswordLogin;
        let block = PlanBlock {
            target: target.into(),
            host_key: format!("SHA256:{}", "A".repeat(43)),
            plan_id: id.into(),
            finding: protocol::plan_block::Finding {
                check: "ssh-password-login".into(),
                item: None,
            },
            step,
            args: Vec::new(),
            guard: Some(30),
            recipe: protocol::recipe::checksum_of(
                step,
                &[],
                id,
                Some(30),
                protocol::release::Family::Debian,
            )
            .unwrap(),
            not_after: EXPIRES,
            nonce: nonce_of(id),
        };
        json!({
            "plan_id": id,
            "check": "ssh-password-login",
            "argument": null,
            "step": "ssh_disable_password_login",
            "params": [],
            "reachability_affecting": true,
            "guard_delay": 30,
            "health": [{ "health": "ssh_reconnect", "argument": null }],
            "expires": crate::rfc3339(EXPIRES),
            "block": String::from_utf8(block.to_bytes().unwrap()).unwrap(),
        })
    }

    fn plan_json(id: &str) -> Value {
        plan_on(id, "web-1")
    }

    /// The approval line of a plan. `signature` is null when an earlier gateway wrote none.
    fn approval(id: &str, signature: Value) -> Value {
        let mut outputs = plan_json(id);
        outputs["signature"] = signature;
        line("approval", "fix_approve", Some(id), None, outputs)
    }

    /// A record line with these fields. The other keys do not matter to the scan.
    fn line(
        kind: &str,
        action: &str,
        corr: Option<&str>,
        state: Option<&str>,
        outputs: Value,
    ) -> Value {
        json!({
            "kind": kind,
            "action": action,
            "corr": corr,
            "target": "web-1",
            "state": state,
            "outputs": outputs,
        })
    }

    fn intent(id: &str, action: &str) -> Value {
        line("intent", action, Some(id), None, plan_json(id))
    }

    fn outcome(id: &str, action: &str, state: &str, outputs: Value) -> Value {
        line("outcome", action, Some(id), Some(state), outputs)
    }

    fn scan(lines: &[Value]) -> Scan {
        let mut scanner = Scanner::default();
        for l in lines {
            scanner.line(l);
        }
        scanner.finish()
    }

    /// The open plans as plan id and what they need.
    fn opened(lines: &[Value]) -> Vec<(String, Open)> {
        scan(lines)
            .open
            .into_iter()
            .map(|p| (p.plan_id, p.open))
            .collect()
    }

    fn ok_apply() -> Value {
        json!({ "ok": true, "error": null })
    }

    #[test]
    fn the_scan_finds_the_unsettled_plans() {
        let lines = [
            // An apply intent with no outcome.
            intent("p1", "apply"),
            // A reverse intent with no outcome.
            intent("p2", "apply"),
            outcome("p2", "apply", "applied", json!({ "apply": ok_apply() })),
            intent("p2", "reverse"),
            // An outcome `unknown`.
            intent("p3", "apply"),
            outcome("p3", "apply", "unknown", json!({ "apply": ok_apply() })),
            // Settled plans.
            intent("p4", "apply"),
            outcome("p4", "apply", "applied", json!({ "apply": ok_apply() })),
            intent("p5", "apply"),
            outcome("p5", "apply", "failed", json!({ "apply": ok_apply() })),
            intent("p5", "reverse"),
            outcome("p5", "reverse", "reversed", json!({})),
            intent("p6", "apply"),
            outcome("p6", "apply", "failed", json!({ "apply": { "ok": false } })),
            // An apply intent whose outcome write failed, then a reverse that finished.
            intent("p7", "apply"),
            intent("p7", "reverse"),
            outcome("p7", "reverse", "reversed", json!({})),
            // A reverse that failed.
            intent("p8", "apply"),
            outcome("p8", "apply", "applied", json!({ "apply": ok_apply() })),
            intent("p8", "reverse"),
            outcome("p8", "reverse", "failed", json!({})),
            // An ok apply whose health check failed and no reverse line after it.
            intent("p9", "apply"),
            outcome(
                "p9",
                "apply",
                "failed",
                json!({ "apply": ok_apply(), "health": [] }),
            ),
            // A stop before the apply.
            intent("p10", "apply"),
            outcome(
                "p10",
                "apply",
                "failed",
                json!({ "health": [], "stopped": true }),
            ),
            // Lines of other kinds and of no corr.
            line("check", "fix_plan", Some("p11"), Some("finding"), json!({})),
            line(
                "approval",
                "fix_approve",
                Some("p11"),
                None,
                plan_json("p11"),
            ),
            line("refusal", "fix_approve", Some("p12"), None, json!({})),
            line("intent", "apply", None, None, plan_json("p13")),
            line("intent", "fix_plan", Some("p14"), None, json!({})),
        ];
        assert_eq!(
            opened(&lines),
            [
                ("p1".into(), Open::Unsettled("apply")),
                ("p2".into(), Open::Unsettled("reverse")),
                ("p3".into(), Open::Unsettled("apply")),
                ("p8".into(), Open::ReverseFailed),
                ("p9".into(), Open::Unsettled("reverse")),
            ]
        );
        let open = scan(&lines).open;
        assert_eq!(open[0].target.as_deref(), Some("web-1"));
        assert_eq!(open[0].plan, Some(plan_json("p1")));
    }

    /// The outcome line of a call to the executor that ended at its limit. The executor can still run
    /// the request, so the start asks the target.
    #[test]
    fn a_call_that_ended_at_its_limit_is_settled_from_the_target() {
        let lost = Reply::Lost("no result within 180 seconds".into()).outputs();
        let apply = json!({ "plan_id": "p1", "apply": lost, "health": [] });
        let reverse = json!({ "plan_id": "p1", "reverse": lost });
        let applied = json!({ "plan_id": "p1", "apply": ok_apply(), "health": [] });
        let cases = [
            (
                "apply",
                State::Failed,
                vec![
                    intent("p1", "apply"),
                    outcome("p1", "apply", "unknown", apply),
                ],
            ),
            (
                "reverse",
                State::Reversed,
                vec![
                    intent("p1", "apply"),
                    outcome("p1", "apply", "applied", applied),
                    intent("p1", "reverse"),
                    outcome("p1", "reverse", "unknown", reverse),
                ],
            ),
        ];
        for (action, end, lines) in cases {
            let open = scan(&lines).open;
            assert_eq!(open.len(), 1, "{action}");
            assert_eq!(open[0].open, Open::Unsettled(action));
            for (listed, state) in [(false, end), (true, State::Unknown)] {
                let answers = Answers {
                    pending: Ok(listed.then(|| "p1".to_string()).into_iter().collect()),
                    ..Answers::default()
                };
                let mut live = FakeLive::new(&[("web-1", answers)]);
                let resolution = resolve(&open, &mut live, LIMITS);
                let settled = settled(&resolution);
                assert_eq!(settled, [("p1", state, None)], "{action} {listed}");
                assert_eq!(resolution.lines[0].action, action);
                let kept: Vec<PlanState> = resolution.restore.iter().map(|(_, s)| *s).collect();
                let expected: &[PlanState] = if listed { &[PlanState::Unknown] } else { &[] };
                assert_eq!(kept, expected, "{action} {listed}");
            }
        }
    }

    #[test]
    fn a_recovered_outcome_settles_or_keeps_a_plan_open() {
        let recovered = |state| outcome("p1", "apply", state, json!({ "recovered": true }));
        let lines = [intent("p1", "apply"), recovered("unknown")];
        assert_eq!(opened(&lines), [("p1".into(), Open::Unsettled("apply"))]);
        let lines = [intent("p1", "apply"), recovered("failed")];
        assert!(opened(&lines).is_empty());
    }

    #[test]
    fn the_last_approval_before_the_last_apply_intent_gives_the_signature() {
        let signature = |lines: &[Value]| scan(lines).open[0].signature.clone();
        let first = approval("p1", json!("first"));
        let second = approval("p1", json!("second"));
        let apply = intent("p1", "apply");
        // The write of the first intent failed, so the plan was approved again.
        let both = [first.clone(), second.clone(), apply.clone()];
        assert_eq!(signature(&both).as_deref(), Some("second"));
        // An approval after the intent, and the approval of another plan.
        let after = [
            first.clone(),
            approval("p2", json!("other")),
            apply.clone(),
            second.clone(),
        ];
        assert_eq!(signature(&after).as_deref(), Some("first"));
        // A reverse has no approval line of its own.
        let reverse = [first.clone(), apply.clone(), intent("p1", "reverse")];
        assert_eq!(signature(&reverse).as_deref(), Some("first"));
        // The last approval counts also when it has no signature.
        for none in [Value::Null, json!(5)] {
            let lines = [first.clone(), approval("p1", none), apply.clone()];
            assert_eq!(signature(&lines), None);
        }
        assert_eq!(signature(&[apply]), None);
        // An approval alone opens nothing.
        assert!(scan(&[first]).open.is_empty());
    }

    #[test]
    fn the_last_control_line_gives_the_stop_state() {
        let control = |action: &str| json!({ "kind": "control", "action": action, "corr": null });
        assert!(!scan(&[]).stopped);
        assert!(scan(&[control("stop")]).stopped);
        assert!(!scan(&[control("stop"), control("resume")]).stopped);
        assert!(scan(&[control("resume"), control("stop"), control("stop")]).stopped);
    }

    /// A line of the run `id`, about this domain.
    fn run_line(kind: &str, action: &str, id: &str, domain: Option<&str>) -> Value {
        json!({ "kind": kind, "action": action, "corr": id, "target": domain })
    }

    #[test]
    fn a_run_without_an_outcome_is_open_with_the_domains_of_its_lines() {
        let open = |id: &str, target: Option<&str>, domains: &[&str]| OpenRun {
            id: id.into(),
            target: target.map(str::to_owned),
            domains: domains.iter().map(|d| d.to_string()).collect(),
        };
        let mut lines = vec![
            run_line("intent", "run", "r1", None),
            run_line("proof", "daily", "r1", Some("a.example")),
            run_line("outcome", "run", "r1", None),
            run_line("intent", "run", "r2", None),
            run_line("proof", "daily", "r2", Some("b.example")),
            run_line("intent", "run", "r3", None),
            run_line("refusal", "domain_daily", "r2", Some("a.example")),
            // Lines of no run: a check by hand, and refused requests.
            json!({ "kind": "proof", "action": "domain_prove", "corr": null, "target": "c.example" }),
            json!({ "kind": "refusal", "action": "domain_daily", "corr": null, "target": null }),
            // A run of `check` is none of these runs.
            run_line("run", "check", "r4", None),
            json!({ "kind": "control", "action": "stop", "corr": null }),
            // The domain of this run is not proved, so it has two lines.
            run_line("intent", "run", "r5", Some("a.example")),
            run_line("proof", "before_run", "r5", Some("a.example")),
            run_line("refusal", "discover", "r5", Some("a.example")),
        ];
        let found = scan(&lines);
        let discover = open("r5", Some("a.example"), &["a.example"]);
        let expected = [
            open("r2", None, &["b.example", "a.example"]),
            open("r3", None, &[]),
            discover.clone(),
        ];
        assert_eq!(found.runs, expected);
        assert!(found.stopped);
        assert!(found.open.is_empty());

        // A start that was cut off between two outcomes leaves the second run open.
        lines.push(run_line("outcome", "run", "r2", None));
        assert_eq!(scan(&lines).runs, [open("r3", None, &[]), discover]);
        lines.push(run_line("outcome", "run", "r3", None));
        lines.push(run_line("outcome", "run", "r5", Some("a.example")));
        assert!(scan(&lines).runs.is_empty());
    }

    /// The answers of a target. The default is a target where the `cancel` ran: each nonce is used,
    /// no run holds the lock and `pending` lists no plan.
    #[derive(Clone)]
    struct Answers {
        gate: Result<(), &'static str>,
        nonce: Result<&'static str, &'static str>,
        pending: Result<Vec<String>, &'static str>,
    }

    impl Default for Answers {
        fn default() -> Answers {
            Answers {
                gate: Ok(()),
                nonce: Ok("used"),
                pending: Ok(Vec::new()),
            }
        }
    }

    /// Answers from a map by target, keeps each call and its limit, and moves its own clock.
    struct FakeLive {
        targets: HashMap<String, Answers>,
        reply: Reply,
        now: u64,
        elapsed: Duration,
        /// The time that each step takes, by the first word of its call.
        takes: HashMap<&'static str, Duration>,
        calls: Vec<String>,
        limits: Vec<Duration>,
        requests: Vec<Value>,
        /// The signatures whose key is refused, with the reason.
        refused: HashMap<String, KeyRefusal>,
        /// The plans whose key was checked.
        keys: Vec<String>,
        /// What the executor does with a request, apart from its reply.
        acts: Option<fn(&Value, &mut Answers)>,
        /// The messages of the steps themselves.
        told: Vec<String>,
    }

    impl FakeLive {
        fn new(targets: &[(&str, Answers)]) -> FakeLive {
            FakeLive {
                targets: targets
                    .iter()
                    .map(|(name, answers)| (name.to_string(), answers.clone()))
                    .collect(),
                reply: Reply::Response(ok_apply()),
                now: NOW,
                elapsed: Duration::from_secs(7),
                takes: HashMap::new(),
                calls: Vec::new(),
                limits: Vec::new(),
                requests: Vec::new(),
                refused: HashMap::new(),
                keys: Vec::new(),
                acts: None,
                told: Vec::new(),
            }
        }

        /// Keeps the call and lets the step take its time, at most its limit.
        fn call(&mut self, step: &'static str, rest: &str, limit: Duration) {
            self.calls.push(format!("{step} {rest}"));
            self.limits.push(limit);
            let takes = self.takes.get(step).copied().unwrap_or_default();
            self.elapsed += takes.min(limit);
        }
    }

    impl Live for FakeLive {
        fn gate(&mut self, target: &str, limit: Duration) -> Result<(), &'static str> {
            self.call("gate", target, limit);
            self.targets[target].gate
        }

        fn key(
            &mut self,
            block: &PlanBlock,
            text: &str,
            signature: &str,
        ) -> Result<(), KeyRefusal> {
            assert_eq!(block.to_bytes().unwrap(), text.as_bytes());
            self.keys.push(block.plan_id.clone());
            self.refused.get(signature).cloned().map_or(Ok(()), Err)
        }

        fn cancel(&mut self, request: &Value, limit: Duration) -> Reply {
            self.call("cancel", request["plan_id"].as_str().unwrap(), limit);
            if let Some(acts) = self.acts {
                let target = request["target"].as_str().unwrap();
                acts(request, self.targets.get_mut(target).unwrap());
            }
            self.requests.push(request.clone());
            self.reply.clone()
        }

        fn nonce(
            &mut self,
            target: &str,
            nonce: &str,
            limit: Duration,
        ) -> Result<&'static str, &'static str> {
            self.call("nonce", nonce.trim_start_matches('0'), limit);
            self.targets[target].nonce
        }

        fn pending(&mut self, target: &str, limit: Duration) -> Result<Vec<String>, &'static str> {
            self.call("pending", target, limit);
            self.targets[target].pending.clone()
        }

        fn tell(&mut self, message: String) {
            self.told.push(message);
        }

        fn now(&mut self) -> u64 {
            self.now
        }

        fn elapsed(&mut self) -> Duration {
            self.elapsed
        }
    }

    const LIMITS: Limits = Limits {
        target: Duration::from_secs(150),
        read: Duration::from_secs(30),
        cancel: Duration::from_secs(60),
    };

    fn open(id: &str, target: &str, open: Open) -> OpenPlan {
        OpenPlan {
            plan_id: id.into(),
            target: Some(target.into()),
            open,
            plan: Some(plan_on(id, target)),
            signature: Some(format!("signature of {id}")),
        }
    }

    /// The plan id, the state and the reason of each line.
    fn settled(resolution: &Resolution) -> Vec<(&str, State, Option<&str>)> {
        resolution
            .lines
            .iter()
            .map(|l| (l.plan_id.as_str(), l.state, l.outputs["reason"].as_str()))
            .collect()
    }

    #[test]
    fn a_plan_settles_only_when_its_block_is_dead_and_it_is_not_listed() {
        // The state of a plan that settles, by what it needs.
        let kinds = [
            (Open::Unsettled("apply"), State::Failed),
            (Open::Unsettled("reverse"), State::Reversed),
            (Open::ReverseFailed, State::Reversed),
        ];
        let nonces = [Ok("unused"), Ok("held"), Ok("used"), Err("helper_too_old")];
        let margin = EXPIRES + EXPIRY_MARGIN;
        for (kind, end) in kinds {
            for nonce in nonces {
                for now in [NOW, EXPIRES + 1, margin, margin + 1] {
                    for listed in [false, true] {
                        let case = format!("{kind:?} {nonce:?} {now} {listed}");
                        let pending: &[&str] = if listed { &["p1"] } else { &[] };
                        let answers = Answers {
                            nonce,
                            pending: Ok(pending.iter().map(|s| s.to_string()).collect()),
                            ..Answers::default()
                        };
                        let mut live = FakeLive::new(&[("web-1", answers)]);
                        live.now = now;
                        let resolution = resolve(&[open("p1", "web-1", kind)], &mut live, LIMITS);

                        let expired = now > margin;
                        let reason = match nonce {
                            Err(reason) => Some(reason),
                            Ok("held") => Some("write_lock_held"),
                            Ok("unused") if !expired => Some("block_not_used"),
                            _ => None,
                        };
                        // An expired block gets no cancel, and `pending` is read only when it can
                        // settle the plan.
                        let mut calls = vec!["gate web-1"];
                        calls.extend((!expired).then_some("cancel p1"));
                        calls.push("nonce 1");
                        calls.extend(reason.is_none().then_some("pending web-1"));
                        assert_eq!(live.calls, calls, "{case}");
                        // The real `Live` tells the reason of a failed read itself.
                        let why = match reason {
                            Some(reason) => nonce.is_ok().then_some(reason),
                            None => listed.then_some("the target still lists it in pending"),
                        };
                        let told = why.map(|why| format!("plan p1 on web-1 stays open: {why}"));
                        assert_eq!(live.told, Vec::from_iter(told), "{case}");

                        let settles = reason.is_none() && !listed;
                        let state = if settles { end } else { State::Unknown };
                        if kind == Open::ReverseFailed && !settles {
                            assert!(resolution.lines.is_empty(), "{case}");
                        } else {
                            assert_eq!(settled(&resolution), [("p1", state, reason)], "{case}");
                            let cancel = if expired { Value::Null } else { ok_apply() };
                            let pending = match reason {
                                None => json!(pending),
                                Some(_) => Value::Null,
                            };
                            assert_eq!(
                                resolution.lines[0].outputs,
                                json!({
                                    "plan_id": "p1",
                                    "recovered": true,
                                    "nonce": nonce.ok(),
                                    "cancel": cancel,
                                    "pending": pending,
                                    "reason": reason,
                                }),
                                "{case}"
                            );
                        }
                        let kept: Vec<PlanState> =
                            resolution.restore.iter().map(|(_, state)| *state).collect();
                        let keeps = match kind {
                            Open::ReverseFailed => PlanState::ReverseFailed,
                            Open::Unsettled(_) => PlanState::Unknown,
                        };
                        assert_eq!(kept, if settles { vec![] } else { vec![keeps] }, "{case}");
                    }
                }
            }
        }
    }

    /// The plan of `open(id, target, ..)`, as the plan table holds it.
    fn plan_in_table(id: &str, target: &str) -> Plan {
        let mut plan = Plan::from_json(target, &plan_on(id, target)).unwrap();
        plan.expires = EXPIRES;
        plan
    }

    /// The settlement of one plan in the running gateway.
    fn settle_one(live: &mut FakeLive) -> Settled {
        settle(
            &plan_in_table("p1", "web-1"),
            "signature of p1",
            live,
            LIMITS,
        )
    }

    #[test]
    fn a_settlement_takes_only_the_claimed_plans() {
        let listed = vec![
            open("p1", "web-1", Open::Unsettled("apply")),
            open("p2", "web-1", Open::ReverseFailed),
            open("p4", "web-1", Open::Unsettled("apply")),
        ];
        let plans = ["p1", "p2", "p3"].map(|id| plan_in_table(id, "web-1"));
        let chosen = claimed(listed, &plans);
        let shown: Vec<_> = chosen
            .iter()
            .map(|p| (p.plan_id.as_str(), p.open, p.signature.is_some()))
            .collect();
        assert_eq!(
            shown,
            [
                ("p1", Open::Unsettled("apply"), true),
                ("p2", Open::Unsettled("reverse"), true),
                // The record shows it as closed, so only the table has it.
                ("p3", Open::Unsettled("reverse"), false),
            ]
        );
        // The block gives the expiry, which a restored plan does not have.
        let host_key = Some(format!("SHA256:{}", "A".repeat(43)));
        for plan in &chosen {
            assert_eq!(sealed(plan), (Some(EXPIRES), host_key.clone()));
        }
        // A block that does not parse has no host key, and the record line gives the expiry.
        let mut earlier = open("p1", "web-1", Open::Unsettled("apply"));
        let fields = earlier.plan.as_mut().unwrap();
        fields["block"] = json!("seawall-plan 1\n");
        fields["expires"] = json!(crate::rfc3339(EXPIRES + 60));
        assert_eq!(sealed(&earlier), (Some(EXPIRES + 60), None));

        let answers = Answers {
            nonce: Ok("used"),
            ..Answers::default()
        };
        let mut live = FakeLive::new(&[("web-1", answers)]);
        let resolution = resolve(&chosen, &mut live, LIMITS);
        assert_eq!(
            settled(&resolution),
            [
                ("p1", State::Failed, None),
                ("p2", State::Reversed, None),
                ("p3", State::Reversed, None),
            ]
        );
        assert!(!live.calls.contains(&"cancel p3".to_string()));
        assert_eq!(resolution.lines[2].outputs["cancel"]["error"], KEY_UNKNOWN);
    }

    #[test]
    fn a_failed_apply_settles_as_the_recovery_settles_it() {
        let nonces = [Ok("unused"), Ok("held"), Ok("used"), Err("helper_too_old")];
        let margin = EXPIRES + EXPIRY_MARGIN;
        let plans = [open("p1", "web-1", Open::Unsettled("apply"))];
        for nonce in nonces {
            for now in [NOW, EXPIRES + 1, margin, margin + 1] {
                for listed in [false, true] {
                    for pending in [Ok(()), Err("cannot_read")] {
                        let case = format!("{nonce:?} {now} {listed} {pending:?}");
                        let ids = if listed { vec!["p1".into()] } else { vec![] };
                        let answers = Answers {
                            nonce,
                            pending: pending.map(|()| ids),
                            ..Answers::default()
                        };
                        let mut at_start = FakeLive::new(&[("web-1", answers)]);
                        at_start.now = now;
                        let mut running = FakeLive::new(&[]);
                        running.targets = at_start.targets.clone();
                        running.now = now;
                        let resolution = resolve(&plans, &mut at_start, LIMITS);
                        let result = settle_one(&mut running);

                        let line = &resolution.lines[0];
                        assert_eq!(result.settled, line.state == State::Failed, "{case}");
                        let mut outputs = result.outputs.clone();
                        assert_eq!(outputs.as_object().unwrap().len(), 4, "{case}");
                        outputs["plan_id"] = json!("p1");
                        outputs["recovered"] = json!(true);
                        assert_eq!(outputs, line.outputs, "{case}");
                        assert_eq!(running.calls, at_start.calls, "{case}");
                        assert_eq!(running.requests, at_start.requests, "{case}");

                        let dead = nonce == Ok("used") || nonce == Ok("unused") && now > margin;
                        let settles = dead && !listed && pending.is_ok();
                        assert_eq!(result.settled, settles, "{case}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_settlement_sends_no_cancel_after_a_failed_gate_or_for_a_refused_key() {
        let gate = Answers {
            gate: Err("host_key_mismatch"),
            ..Answers::default()
        };
        let mut live = FakeLive::new(&[("web-1", gate)]);
        let result = settle_one(&mut live);
        assert_eq!(live.calls, ["gate web-1"]);
        assert!(!result.settled);
        assert_eq!(
            result.outputs,
            json!({
                "nonce": null,
                "cancel": null,
                "pending": null,
                "reason": "host_key_mismatch",
            })
        );

        for (nonce, settles) in [("used", true), ("unused", false)] {
            let answers = Answers {
                nonce: Ok(nonce),
                ..Answers::default()
            };
            let mut live = FakeLive::new(&[("web-1", answers)]);
            live.refused = HashMap::from([("signature of p1".into(), ("key_revoked", None))]);
            let result = settle_one(&mut live);
            assert!(live.requests.is_empty());
            assert_eq!(live.calls[..2], ["gate web-1", "nonce 1"]);
            assert_eq!(result.settled, settles);
            assert_eq!(result.outputs["cancel"]["error"], "key_revoked");
        }

        // The time ends during the `cancel`.
        let secs = Duration::from_secs;
        let mut live = FakeLive::new(&[("web-1", Answers::default())]);
        live.takes = HashMap::from([("gate", secs(30)), ("cancel", secs(60))]);
        let limits = Limits {
            target: secs(90),
            ..LIMITS
        };
        let result = settle(
            &plan_in_table("p1", "web-1"),
            "signature of p1",
            &mut live,
            limits,
        );
        assert_eq!(live.calls, ["gate web-1", "cancel p1"]);
        assert!(!result.settled);
        assert_eq!(result.outputs["reason"], "recovery_timeout");
    }

    #[test]
    fn a_step_that_fails_gives_unknown_with_its_reason() {
        let plans = [open("p1", "web-1", Open::Unsettled("apply"))];
        let gate = Answers {
            gate: Err("unreachable"),
            ..Answers::default()
        };
        let mut live = FakeLive::new(&[("web-1", gate)]);
        let resolution = resolve(&plans, &mut live, LIMITS);
        // Nothing goes to the executor when the gate fails.
        assert_eq!(live.calls, ["gate web-1"]);
        let line = &resolution.lines[0];
        assert_eq!(line.action, "apply");
        assert_eq!(line.target.as_deref(), Some("web-1"));
        assert_eq!(line.state, State::Unknown);
        assert_eq!(
            line.outputs,
            json!({
                "plan_id": "p1",
                "recovered": true,
                "nonce": null,
                "cancel": null,
                "pending": null,
                "reason": "unreachable",
            })
        );
        assert_eq!(resolution.restore.len(), 1);

        let pending = Answers {
            pending: Err("cannot_read"),
            ..Answers::default()
        };
        let mut live = FakeLive::new(&[("web-1", pending)]);
        let resolution = resolve(&plans, &mut live, LIMITS);
        assert_eq!(
            settled(&resolution),
            [("p1", State::Unknown, Some("cannot_read"))]
        );
        assert_eq!(resolution.lines[0].outputs["nonce"], "used");
        assert_eq!(resolution.lines[0].outputs["pending"], Value::Null);
    }

    #[test]
    fn the_plans_of_a_target_share_the_gate_and_the_read_of_pending() {
        let plans = [
            open("p1", "web-1", Open::Unsettled("apply")),
            open("p2", "web-2", Open::Unsettled("apply")),
            open("p3", "web-1", Open::Unsettled("reverse")),
            open("p4", "web-1", Open::Unsettled("apply")),
        ];
        let listed = Answers {
            pending: Ok(vec!["p1".into()]),
            ..Answers::default()
        };
        let mut live = FakeLive::new(&[("web-1", listed), ("web-2", Answers::default())]);
        let resolution = resolve(&plans, &mut live, LIMITS);
        assert_eq!(
            live.calls,
            [
                "gate web-1",
                "cancel p1",
                "cancel p3",
                "cancel p4",
                "nonce 1",
                "nonce 3",
                "nonce 4",
                "pending web-1",
                "gate web-2",
                "cancel p2",
                "nonce 2",
                "pending web-2",
            ]
        );
        assert_eq!(
            settled(&resolution),
            [
                ("p1", State::Unknown, None),
                ("p3", State::Reversed, None),
                ("p4", State::Failed, None),
                ("p2", State::Failed, None),
            ]
        );
        assert_eq!(resolution.lines[1].outputs["pending"], json!(["p1"]));
        assert_eq!(resolution.restore.len(), 1);
        assert_eq!(resolution.restore[0].0.id, "p1");
    }

    #[test]
    fn a_plan_without_a_target_stays_unknown() {
        let mut plan = open("p1", "web-1", Open::Unsettled("apply"));
        plan.target = None;
        let mut live = FakeLive::new(&[]);
        let resolution = resolve(&[plan], &mut live, LIMITS);
        assert!(live.calls.is_empty());
        assert_eq!(
            settled(&resolution),
            [("p1", State::Unknown, Some("no_target"))]
        );
        assert_eq!(live.told, ["plan p1 stays open: no_target"]);
        assert_eq!(resolution.unparsed, ["p1"]);
    }

    #[test]
    fn the_cancel_carries_the_signed_block_and_its_words() {
        let plan = open("p1", "web-1", Open::Unsettled("apply"));
        let mut live = FakeLive::new(&[("web-1", Answers::default())]);
        resolve(std::slice::from_ref(&plan), &mut live, LIMITS);
        assert_eq!(
            live.requests,
            [json!({
                "op": "cancel",
                "target": "web-1",
                "plan_id": "p1",
                "step": "ssh_disable_password_login",
                "params": [],
                "guard_delay": 30,
                "block": plan.plan.unwrap()["block"],
                "signature": "signature of p1",
            })]
        );
    }

    #[test]
    fn the_answer_to_the_cancel_decides_nothing() {
        let plans = [open("p1", "web-1", Open::Unsettled("apply"))];
        let error = |reason: &str| Reply::Response(json!({ "ok": false, "error": reason }));
        let replies = [
            Reply::Response(ok_apply()),
            // The next start after a cancel that ran: the nonce is used already.
            error("helper_refused"),
            error("mode_failed"),
            error("plan_in_use"),
            // An executor from before the operation, and a helper that is not current.
            error("unknown_operation"),
            error("helper_checksum_mismatch"),
            Reply::NotSent("no socket".into()),
            Reply::Lost("no answer".into()),
        ];
        for reply in replies {
            for (nonce, state, reason) in [
                ("used", State::Failed, None),
                ("unused", State::Unknown, Some("block_not_used")),
            ] {
                let answers = Answers {
                    nonce: Ok(nonce),
                    ..Answers::default()
                };
                let mut live = FakeLive::new(&[("web-1", answers)]);
                live.reply = reply.clone();
                let resolution = resolve(&plans, &mut live, LIMITS);
                assert_eq!(settled(&resolution), [("p1", state, reason)], "{reply:?}");
                assert_eq!(resolution.lines[0].outputs["cancel"], reply.outputs());
            }
        }
    }

    #[test]
    fn an_old_outcome_line_does_not_stand_in_for_the_nonce() {
        let in_use = json!({ "ok": false, "error": "plan_in_use" });
        for apply in [ok_apply(), in_use] {
            let lines = [
                approval("p1", json!("the signature")),
                intent("p1", "apply"),
                outcome("p1", "apply", "unknown", json!({ "apply": apply })),
            ];
            let answers = Answers {
                nonce: Ok("unused"),
                ..Answers::default()
            };
            let mut live = FakeLive::new(&[("web-1", answers)]);
            let resolution = resolve(&scan(&lines).open, &mut live, LIMITS);
            assert_eq!(live.requests.len(), 1);
            assert_eq!(
                settled(&resolution),
                [("p1", State::Unknown, Some("block_not_used"))]
            );
        }
    }

    /// An executor that a person took over sends `apply` with the block of the `cancel`.
    #[test]
    fn a_block_applied_in_place_of_the_cancel_is_not_failed() {
        let runs: fn(&Value, &mut Answers) = |request, target| {
            assert!(request["block"].is_string() && request["signature"].is_string());
            target.nonce = Ok("held");
        };
        let applied: fn(&Value, &mut Answers) = |request, target| {
            target.nonce = Ok("used");
            target.pending = Ok(vec![request["plan_id"].as_str().unwrap().into()]);
        };
        let unused = Answers {
            nonce: Ok("unused"),
            ..Answers::default()
        };
        for (acts, reason) in [(runs, Some("write_lock_held")), (applied, None)] {
            for reply in [
                Reply::Response(ok_apply()),
                Reply::Response(json!({ "ok": false, "error": "mode_failed" })),
                Reply::Lost("no answer".into()),
            ] {
                let mut live = FakeLive::new(&[("web-1", unused.clone())]);
                live.acts = Some(acts);
                live.reply = reply;
                let plans = [open("p1", "web-1", Open::Unsettled("apply"))];
                let resolution = resolve(&plans, &mut live, LIMITS);
                assert_eq!(settled(&resolution), [("p1", State::Unknown, reason)]);
                assert_eq!(resolution.restore.len(), 1);
            }
        }
    }

    #[test]
    fn a_plan_without_a_block_or_a_signature_gets_no_cancel() {
        let other = |key: &str, value: Value| {
            let mut plan = open("p1", "web-1", Open::Unsettled("apply"));
            plan.plan.as_mut().unwrap()[key] = value;
            plan
        };
        // No signature: the fact is still read.
        let mut plan = open("p1", "web-1", Open::Unsettled("apply"));
        plan.signature = None;
        let mut live = FakeLive::new(&[("web-1", Answers::default())]);
        let resolution = resolve(&[plan], &mut live, LIMITS);
        assert_eq!(live.calls, ["gate web-1", "nonce 1", "pending web-1"]);
        assert_eq!(settled(&resolution), [("p1", State::Failed, None)]);
        assert!(live.keys.is_empty());
        assert_eq!(
            resolution.lines[0].outputs["cancel"],
            json!({ "ok": false, "error": "key_unknown", "detail": null })
        );
        assert_eq!(live.told, ["no cancel of plan p1 on web-1: key_unknown"]);

        // No block, one that does not parse, and one of another plan or another target: the time
        // alone decides.
        for block in [
            Value::Null,
            json!("seawall-plan 1\n"),
            plan_json("p2")["block"].clone(),
            plan_on("p1", "web-2")["block"].clone(),
        ] {
            for (now, state, reason) in [
                (NOW, State::Unknown, Some("block_not_used")),
                (EXPIRES + EXPIRY_MARGIN + 1, State::Failed, None),
            ] {
                let mut live = FakeLive::new(&[("web-1", Answers::default())]);
                live.now = now;
                let resolution = resolve(&[other("block", block.clone())], &mut live, LIMITS);
                let calls: &[&str] = match reason {
                    Some(_) => &["gate web-1"],
                    None => &["gate web-1", "pending web-1"],
                };
                assert_eq!(live.calls, calls, "{block}");
                assert_eq!(settled(&resolution), [("p1", state, reason)], "{block}");
                assert_eq!(resolution.lines[0].outputs["nonce"], Value::Null);
                // Only a block that does not parse, such as one of an earlier release, has a reason.
                let cancel = match (&block, reason) {
                    (Value::String(text), Some(_)) if text == "seawall-plan 1\n" => {
                        json!({ "ok": false, "error": "plan_malformed", "detail": null })
                    }
                    _ => Value::Null,
                };
                assert_eq!(resolution.lines[0].outputs["cancel"], cancel, "{block}");
                let refused = cancel["error"].as_str();
                let mut told: Vec<String> = refused
                    .map(|reason| format!("no cancel of plan p1 on web-1: {reason}"))
                    .into_iter()
                    .collect();
                told.extend(reason.map(|r| format!("plan p1 on web-1 stays open: {r}")));
                assert_eq!(live.told, told, "{block}");
            }
        }

        // No block and an expiry that is missing or malformed.
        for expires in [Value::Null, json!("tomorrow"), json!(5)] {
            let mut plan = other("block", Value::Null);
            plan.plan.as_mut().unwrap()["expires"] = expires;
            let mut live = FakeLive::new(&[("web-1", Answers::default())]);
            live.now = u64::MAX;
            let resolution = resolve(&[plan], &mut live, LIMITS);
            assert_eq!(
                settled(&resolution),
                [("p1", State::Unknown, Some("block_not_used"))]
            );
        }
    }

    #[test]
    fn a_block_of_a_refused_key_is_not_sent_and_waits_for_its_expiry() {
        let refusals: [KeyRefusal; 4] = [
            ("key_revoked", None),
            ("key_unknown", None),
            ("signature_invalid", None),
            ("approvers_file_invalid", Some("no file".into())),
        ];
        let plans = [
            open("p1", "web-1", Open::Unsettled("apply")),
            open("p2", "web-1", Open::Unsettled("apply")),
        ];
        let margin = EXPIRES + EXPIRY_MARGIN;
        for refusal in refusals {
            for (nonce, now, state, reason) in [
                ("unused", NOW, State::Unknown, Some("block_not_used")),
                ("unused", margin, State::Unknown, Some("block_not_used")),
                ("unused", margin + 1, State::Failed, None),
                ("held", NOW, State::Unknown, Some("write_lock_held")),
                ("used", NOW, State::Failed, None),
            ] {
                let case = format!("{refusal:?} {nonce} {now}");
                let answers = Answers {
                    nonce: Ok(nonce),
                    ..Answers::default()
                };
                let mut live = FakeLive::new(&[("web-1", answers)]);
                live.now = now;
                live.refused = HashMap::from([("signature of p1".into(), refusal.clone())]);
                let resolution = resolve(&plans, &mut live, LIMITS);

                // The other plan of the target still gets its cancel. An expired block needs none,
                // so its key is not checked.
                let expired = now > margin;
                let mut calls = vec!["gate web-1"];
                calls.extend((!expired).then_some("cancel p2"));
                calls.extend(["nonce 1", "nonce 2"]);
                calls.extend(reason.is_none().then_some("pending web-1"));
                assert_eq!(live.calls, calls, "{case}");
                let keys: &[&str] = if expired { &[] } else { &["p1", "p2"] };
                assert_eq!(live.keys, keys, "{case}");

                assert_eq!(settled(&resolution)[0], ("p1", state, reason), "{case}");
                let cancel = match expired {
                    true => Value::Null,
                    false => json!({ "ok": false, "error": refusal.0, "detail": refusal.1 }),
                };
                assert_eq!(resolution.lines[0].outputs["cancel"], cancel, "{case}");
                let kept = resolution.restore.iter().any(|(plan, _)| plan.id == "p1");
                assert_eq!(kept, state == State::Unknown, "{case}");
            }
        }
    }

    #[test]
    fn the_time_of_a_target_ends_its_steps_and_the_next_target_starts() {
        let secs = Duration::from_secs;
        let plans = [
            open("p1", "web-1", Open::Unsettled("apply")),
            open("p2", "web-1", Open::Unsettled("apply")),
            open("p3", "web-2", Open::Unsettled("apply")),
        ];
        let targets = [("web-1", Answers::default()), ("web-2", Answers::default())];
        let states = [
            ("p1", State::Unknown, Some("recovery_timeout")),
            ("p2", State::Unknown, Some("recovery_timeout")),
            ("p3", State::Failed, None),
        ];
        // The gate and two cancels use up the 150 seconds, so no read starts.
        let mut live = FakeLive::new(&targets);
        live.takes = HashMap::from([("gate", secs(30)), ("cancel", secs(60))]);
        let resolution = resolve(&plans, &mut live, LIMITS);
        assert_eq!(settled(&resolution), states);
        assert_eq!(
            live.calls,
            [
                "gate web-1",
                "cancel p1",
                "cancel p2",
                "gate web-2",
                "cancel p3",
                "nonce 3",
                "pending web-2",
            ]
        );
        assert_eq!(
            live.limits,
            [30, 60, 60, 30, 60, 30, 30].map(secs),
            "{:?}",
            live.calls
        );
        assert_eq!(
            live.told,
            ["p1", "p2"].map(|id| format!("plan {id} on web-1 stays open: recovery_timeout"))
        );

        // A step gets what is left when that is less than its own limit: 150 - 20 - 2 * 58 = 14. A
        // read that this time cut off is a `recovery_timeout` too.
        let mut live = FakeLive::new(&targets);
        live.takes = HashMap::from([
            ("gate", secs(20)),
            ("cancel", secs(58)),
            ("nonce", secs(40)),
        ]);
        live.targets.get_mut("web-1").unwrap().nonce = Err("unreachable");
        let resolution = resolve(&plans, &mut live, LIMITS);
        assert_eq!(settled(&resolution), states);
        assert_eq!(live.calls[3], "nonce 1");
        assert_eq!(live.limits[..5], [30, 60, 60, 14, 30].map(secs));

        // A read that fails while time is left keeps its reason.
        let mut live = FakeLive::new(&targets);
        live.takes = HashMap::from([("nonce", secs(30))]);
        live.targets.get_mut("web-1").unwrap().nonce = Err("unreachable");
        let resolution = resolve(&plans, &mut live, LIMITS);
        assert_eq!(settled(&resolution)[0].2, Some("unreachable"));
    }

    /// The reads of `FakeLive` with the real call to an executor's socket.
    struct RealExecutor {
        reads: FakeLive,
        socket: std::path::PathBuf,
        wait: Duration,
    }

    impl Live for RealExecutor {
        fn gate(&mut self, target: &str, limit: Duration) -> Result<(), &'static str> {
            self.reads.gate(target, limit)
        }

        fn key(
            &mut self,
            block: &PlanBlock,
            text: &str,
            signature: &str,
        ) -> Result<(), KeyRefusal> {
            self.reads.key(block, text, signature)
        }

        fn cancel(&mut self, request: &Value, limit: Duration) -> Reply {
            self.reads.calls.push("cancel".into());
            let retry = crate::fix_flow::Retry::Start(&mut self.wait);
            crate::fix_flow::call(&self.socket, request, limit, retry)
        }

        fn nonce(
            &mut self,
            target: &str,
            nonce: &str,
            limit: Duration,
        ) -> Result<&'static str, &'static str> {
            self.reads.nonce(target, nonce, limit)
        }

        fn pending(&mut self, target: &str, limit: Duration) -> Result<Vec<String>, &'static str> {
            self.reads.pending(target, limit)
        }

        fn tell(&mut self, message: String) {
            self.reads.tell(message);
        }

        fn now(&mut self) -> u64 {
            self.reads.now()
        }

        fn elapsed(&mut self) -> Duration {
            self.reads.elapsed()
        }
    }

    #[test]
    fn an_executor_that_never_answers_does_not_stop_the_reads() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        let folder = crate::fix_flow::peers::Folder::new("recover");
        let bytes = folder.path("bytes.sock");
        crate::fix_flow::peers::send_single_bytes(&bytes);
        let full = folder.path("full.sock");
        let _full = runtime.block_on(crate::backlog::full_backlog(&full));
        for (socket, error) in [
            (bytes, "executor_no_response"),
            (full, "executor_unreachable"),
        ] {
            let mut live = RealExecutor {
                reads: FakeLive::new(&[("web-1", Answers::default())]),
                socket,
                wait: Duration::from_secs(60),
            };
            let limits = Limits {
                cancel: Duration::from_millis(500),
                ..LIMITS
            };
            let start = std::time::Instant::now();
            let plans = [open("p1", "web-1", Open::Unsettled("apply"))];
            let resolution = resolve(&plans, &mut live, limits);
            assert!(start.elapsed() < Duration::from_secs(5), "{error}");
            assert_eq!(
                live.reads.calls,
                ["gate web-1", "cancel", "nonce 1", "pending web-1"]
            );
            assert_eq!(settled(&resolution), [("p1", State::Failed, None)]);
            assert_eq!(resolution.lines[0].outputs["cancel"]["error"], error);
        }
    }

    #[test]
    fn the_values_of_the_facts() {
        assert_eq!(parse_pending("none"), Vec::<String>::new());
        assert_eq!(parse_pending("p1\np2"), ["p1", "p2"]);
        for value in ["unused", "held", "used"] {
            assert_eq!(parse_nonce(value), Some(value));
        }
        for value in ["", "Used", "used ", "none"] {
            assert_eq!(parse_nonce(value), None, "{value:?}");
        }
    }

    #[test]
    fn a_plan_restored_from_its_intent_equals_the_plan_of_the_flow() {
        let library = checks::Library::built_in().unwrap();
        // The plan of a built-in check for the finding item `key`, as `fix_plan` makes it.
        let spec = |id: &str, key: &str| {
            let item = checks::FindingItem {
                key: key.to_string(),
                fields: Vec::new(),
            };
            library
                .check(id)
                .unwrap()
                .plan(&item, &checks::PlanInputs::default())
                .unwrap()
        };
        let settings = gateway::config::Settings {
            guard_delay: 45,
            plan_expiry: 60,
            check_deadline: 900,
        };
        let seal = crate::fix_flow::Seal {
            host_key: format!("SHA256:{}", "A".repeat(43)),
            nonce: "0123456789abcdef0123456789abcdef".into(),
        };
        let plan = Plan::new(
            "p1".into(),
            "web-1",
            "debian 13",
            "management-port-public",
            spec("management-port-public", "8080"),
            Some("8080"),
            settings,
            1_000,
            &seal,
        )
        .unwrap();
        let restored = Plan::from_json("web-1", &plan.json()).unwrap();
        let mut expected = plan.clone();
        expected.found = None;
        expected.expires = 0;
        expected.state = PlanState::Unknown;
        assert_eq!(restored, expected);
        assert!(!restored.block.is_empty());
        // An intent line without a block, or with a null one, restores a plan without one.
        for block in [None, Some(Value::Null)] {
            let mut outputs = plan.json();
            let object = outputs.as_object_mut().unwrap();
            object.remove("block");
            if let Some(block) = block {
                object.insert("block".into(), block);
            }
            let restored = Plan::from_json("web-1", &outputs).unwrap();
            assert!(restored.block.is_empty());
            assert_eq!(restored.json()["block"], Value::Null);
        }
        let mut outputs = plan.json();
        outputs["block"] = json!(5);
        assert!(Plan::from_json("web-1", &outputs).is_none());
        let plan = Plan::new(
            "p2".into(),
            "web-2",
            "debian 13",
            "default-account-unlocked",
            spec("default-account-unlocked", "guest"),
            Some("guest"),
            settings,
            1_000,
            &seal,
        )
        .unwrap();
        let restored = Plan::from_json("web-2", &plan.json()).unwrap();
        assert_eq!(restored.guard_delay, None);
        assert_eq!(restored.params, ["guest"]);
        assert_eq!(restored.target, "web-2");
        assert_eq!(restored.json()["plan_id"], "p2");
    }

    #[test]
    fn outputs_that_do_not_parse_restore_nothing() {
        let mut bad = plan_json("p1");
        bad["step"] = json!("format_disk");
        // Declared, and not performed by the helper.
        let mut staged = plan_json("p1");
        staged["step"] = json!("sshd_set");
        staged["params"] = json!(["permitrootlogin-no"]);
        for outputs in [bad, staged, json!({}), json!("x"), Value::Null] {
            assert!(Plan::from_json("web-1", &outputs).is_none(), "{outputs}");
            let mut plan = open("p1", "web-1", Open::Unsettled("apply"));
            plan.plan = Some(outputs);
            let listed = Answers {
                pending: Ok(vec!["p1".into()]),
                ..Answers::default()
            };
            let mut live = FakeLive::new(&[("web-1", listed)]);
            let resolution = resolve(&[plan], &mut live, LIMITS);
            // The outcome is still written.
            assert_eq!(resolution.lines.len(), 1);
            assert!(resolution.restore.is_empty());
            assert_eq!(resolution.unparsed, ["p1"]);
        }
    }
}
