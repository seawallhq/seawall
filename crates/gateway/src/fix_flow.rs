//! The fix flow of the gateway: the operations `fix_plan`, `fix_approve`, `fix_decline`,
//! `fix_reverse` and `fix_settle`.
//!
//! This module holds the plan table, the plan id, the executor client,
//! the map from an executor response to an outcome state, and the run of an approved plan and of
//! a reverse. `main.rs` keeps the socket, the requests, the roles and the record writer, and
//! calls this module. The run takes the executor, the health checks, the settlement of a failed
//! apply and the record write as arguments, so the unit tests fake each one and can fail one chosen
//! record write.
//!
//! An apply that the gateway sent and that did not change the target ends `failed` only when its
//! signed block is used up on the target. `approve` asks for that settlement (`recover::settle`)
//! before it writes the outcome, and ends the plan `unknown` when the settlement leaves it open.
//!
//! `Table::start_decline` and `Table::start_approve` check the pending plan and move it under the same
//! lock, so a plan is either approved or declined and never both. `decline` writes the line of a
//! decline before the plan ends. A declined plan never becomes pending again.
//!
//! `Table::start_settle` moves every plan of one target in state `unknown` to running for a
//! `fix_settle`, and the drop guard of its `Claim` gives back each plan that got no end. The table
//! also keeps how long the next attempt on the target waits and how many requests it refused, so that
//! a repeated `fix_settle` cannot fill the record.
//!
//! The plans live in memory, under one lock, with the stop flag. A restart loses them, apart
//! from the plans that `recover.rs` restores at start in plan state `unknown` or
//! `reverse_failed` through `Table::restore`. While the gateway is stopped, the table makes no
//! pending plan and moves no plan to running for an apply, and `approve` sends no further step
//! of a running plan. The settlement of a failed apply still runs, because it only takes a
//! permission away. See docs/designs/seawall.md, "CUJ 2: Approve and apply a reversible fix",
//! "CUJ 3: A fix that can cut the tool's access", "Processes on the tool's machine" (the gateway
//! service, the executor service, Stop and "One plan per target at a time"), "Record" (kinds
//! and states, write order, unfinished actions) and "Detailed Implementation Plan", "5.
//! `crates/gateway/`".

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, ErrorKind, Read};
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use checks::{Fact, HealthSpec, PlanSpec, ReadKey, StepType};
use evidence::{Kind, State};
use gateway::approvers::Signer;
use gateway::config::Settings;
use gateway::limits::EXECUTOR_SECONDS;
use protocol::args::valid_table_id;
use protocol::kind::Kind as FixKind;
use protocol::names;
use protocol::plan_block::{Finding, PlanBlock, PlanError, format_utc};
use protocol::recipe::checksum_of;
use protocol::release::Family;
use protocol::steps::HealthType;
use serde_json::{Value, json};

use crate::health::{Before, Outcome};
use crate::recover::{EXPIRY_MARGIN, Settled};

/// The longest executor response line, without its line feed.
const MAX_RESPONSE: usize = 64 * 1024;
/// The most plans that run at once. Each run holds at most one executor connection at a time, so
/// the gateway itself holds at most the 8 connections that the executor serves. An executor that
/// hangs can still count a connection that the gateway closed at its limit, and then answers a later
/// request with `busy`.
const MAX_RUNNING: usize = 8;
/// How long the next `fix_settle` of a target waits after an attempt that left a plan `unknown`: the
/// first value after the first attempt, and the last one from then on.
const SETTLE_WAITS: [Duration; 6] = [
    Duration::from_secs(10),
    Duration::from_secs(20),
    Duration::from_secs(40),
    Duration::from_secs(80),
    Duration::from_secs(160),
    Duration::from_secs(300),
];
/// How long [`call`] waits before it tries to connect again.
const CONNECT_PAUSE: Duration = Duration::from_millis(250);

/// A new plan id: `p` and 16 lower-case hex digits from 8 bytes of `/dev/urandom`.
pub fn new_plan_id() -> io::Result<String> {
    let mut bytes = [0u8; 8];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(plan_id_from(bytes))
}

fn plan_id_from(bytes: [u8; 8]) -> String {
    format!("p{}", hex(&bytes))
}

/// A new nonce of a plan block: 32 lower-case hex digits from 16 bytes of `/dev/urandom`.
pub fn new_nonce() -> io::Result<String> {
    let mut bytes = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(hex(&bytes))
}

/// Lower-case hexadecimal.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The SHA-256 of the bytes, as 64 lower-case hex digits.
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex(&Sha256::digest(bytes))
}

/// The fields of a plan block that do not come from the plan itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seal {
    /// The SHA-256 fingerprint of the target's pinned host key, as `ssh-keygen -l` prints it.
    pub host_key: String,
    /// 32 lower-case hex digits from [`new_nonce`].
    pub nonce: String,
}

/// The state of a plan in the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanState {
    /// Waiting for an approver.
    Pending,
    /// The line of a decline is being written.
    Declining,
    /// An approver declined the plan. It can never run.
    Declined,
    /// An apply or a reverse runs now.
    Running,
    /// The step is applied and its health checks passed.
    Applied,
    /// The step was reversed.
    Reversed,
    /// The apply failed: the step is not applied.
    Failed,
    /// A reverse failed: the step is still applied.
    ReverseFailed,
    /// The result of the last action is not known.
    Unknown,
}

impl PlanState {
    /// The name in a response.
    pub fn name(self) -> &'static str {
        match self {
            PlanState::Pending => "pending",
            PlanState::Declining => "declining",
            PlanState::Declined => "declined",
            PlanState::Running => "running",
            PlanState::Applied => "applied",
            PlanState::Reversed => "reversed",
            PlanState::Failed => "failed",
            PlanState::ReverseFailed => "reverse_failed",
            PlanState::Unknown => "unknown",
        }
    }
}

/// A plan of one finding on one target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub id: String,
    pub target: String,
    pub check: String,
    pub argument: Option<String>,
    pub step: StepType,
    pub params: Vec<String>,
    /// The guard delay of a reachability-affecting step, from the configuration read at
    /// `fix_plan`. `None` for `account_lock`.
    pub guard_delay: Option<u64>,
    pub health: Vec<HealthSpec>,
    /// The state of the target immediately before the step, which its health checks compare. It is
    /// `None` before the approval, for a plan whose checks compare nothing, and for a restored
    /// plan, which is only reversed.
    pub before: Option<Before>,
    /// Seconds since the epoch at which the check of `fix_plan` found the weakness and the plan was
    /// made. `None` for a restored plan, because the record does not hold it ([`Plan::json`]).
    pub found: Option<u64>,
    /// Seconds since the epoch at which a pending plan expires.
    pub expires: u64,
    pub state: PlanState,
    /// The family of the target, from the `os_release` that `fix_plan` read. It decides the recipe and
    /// the units of the SSH server. Neither the block nor the record holds it.
    pub family: Family,
    /// The plan block that an approver signs, built at `fix_plan`. Empty for a plan that
    /// recovery restored from an intent line without one: such a plan is never pending, and no
    /// signature can verify over it.
    pub block: Vec<u8>,
}

impl Plan {
    /// A pending plan of the check `check` from the plan of its finding item (`Check::plan`),
    /// for a target with this value of `os_release`, made at `now` seconds since the epoch, with its
    /// plan block: the target, the fingerprint of the target's pinned host key, the plan id, the
    /// finding, the step, its words, the guard delay, the checksum of the recipe for the target's
    /// family, the expiry as `not-after` and the nonce. An error when the step has no recipe or a
    /// field does not have the block's form, which the forms of the scope
    /// file, the plan id, the area files and the configuration rule out.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: String,
        target: &str,
        os_release: &str,
        check: &str,
        plan: PlanSpec,
        argument: Option<&str>,
        settings: Settings,
        now: u64,
        seal: &Seal,
    ) -> Result<Plan, PlanError> {
        let mut plan = Plan {
            id,
            target: target.to_string(),
            check: check.to_string(),
            argument: argument.map(str::to_owned),
            step: plan.step,
            params: plan.words,
            guard_delay: plan
                .step
                .reachability_affecting()
                .then_some(settings.guard_delay),
            health: plan.health,
            before: None,
            found: Some(now),
            expires: now.saturating_add(settings.plan_expiry),
            state: PlanState::Pending,
            family: names::family_of(os_release),
            block: Vec::new(),
        };
        plan.block = PlanBlock {
            target: plan.target.clone(),
            host_key: seal.host_key.clone(),
            plan_id: plan.id.clone(),
            finding: Finding {
                check: plan.check.clone(),
                item: plan.argument.clone(),
            },
            step: plan.step,
            args: plan.params.clone(),
            guard: plan.guard_delay,
            recipe: checksum_of(
                plan.step,
                &plan.params,
                &plan.id,
                plan.guard_delay,
                plan.family,
            )
            .ok_or(PlanError)?,
            not_after: plan.expires,
            nonce: seal.nonce.clone(),
        }
        .to_bytes()?;
        Ok(plan)
    }

    /// The block as text, which is ASCII. `None` for a restored plan without a block.
    pub fn block_text(&self) -> Option<&str> {
        if self.block.is_empty() {
            return None;
        }
        std::str::from_utf8(&self.block).ok()
    }

    /// The SHA-256 of the block, or `None` for a restored plan without a block.
    pub fn block_sha256(&self) -> Option<String> {
        (!self.block.is_empty()).then(|| sha256_hex(&self.block))
    }

    /// The plan as the record and the response show it, with `before` once the approval read the
    /// state of the target. It leaves `found` out, because the answers have it as `found_at` and the
    /// record keeps its form.
    pub fn json(&self) -> Value {
        let health: Vec<Value> = self.health.iter().map(health_json).collect();
        let mut plan = json!({
            "plan_id": self.id,
            "check": self.check,
            "argument": self.argument,
            "step": self.step.name(),
            "params": self.params,
            "reachability_affecting": self.step.reachability_affecting(),
            "guard_delay": self.guard_delay,
            "health": health,
            "expires": crate::rfc3339(self.expires),
            "block": self.block_text(),
            "block_sha256": self.block_sha256(),
        });
        if let Some(before) = &self.before {
            plan["before"] = before.json();
        }
        plan
    }

    /// The plan that `json` shows, read back from the `outputs` of an intent line, with the
    /// target from the line's `target` field. `expires` is 0 and the state `unknown`: a
    /// restored plan is `unknown` or `reverse_failed`, and neither expires. The block is read back
    /// when the line has one, and is empty otherwise: a restored plan is only reversed, which
    /// needs no block, no state from before the step and no family. `None` when the outputs do not
    /// hold a plan.
    pub fn from_json(target: &str, outputs: &Value) -> Option<Plan> {
        let text = |key: &str| outputs.get(key).and_then(Value::as_str).map(str::to_owned);
        let step_name = text("step")?;
        let step = StepType::implemented(&step_name)?;
        let argument = match outputs.get("argument")? {
            Value::Null => None,
            Value::String(a) => Some(a.clone()),
            _ => return None,
        };
        let params = outputs
            .get("params")?
            .as_array()?
            .iter()
            .map(|p| p.as_str().map(str::to_owned))
            .collect::<Option<Vec<_>>>()?;
        let guard_delay = match outputs.get("guard_delay")? {
            Value::Null => None,
            value => Some(value.as_u64()?),
        };
        let health = outputs
            .get("health")?
            .as_array()?
            .iter()
            .map(health_from_json)
            .collect::<Option<Vec<_>>>()?;
        let block = match outputs.get("block") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::String(block)) => block.clone().into_bytes(),
            Some(_) => return None,
        };
        Some(Plan {
            id: text("plan_id")?,
            target: target.to_string(),
            check: text("check")?,
            argument,
            step,
            params,
            guard_delay,
            health,
            before: None,
            found: None,
            expires: 0,
            state: PlanState::Unknown,
            family: Family::Debian,
            block,
        })
    }

    fn expired(&self, now: u64) -> bool {
        now >= self.expires
    }
}

/// The name of a health check and its argument, as the record and the fix card write them.
pub fn health_name(check: &HealthSpec) -> (&'static str, Option<String>) {
    let (health, argument) = match check {
        HealthSpec::SshReconnect => (HealthType::SshReconnect, None),
        HealthSpec::TcpConnect { port } => (HealthType::TcpConnect, Some(port.to_string())),
        HealthSpec::PortsUnchanged { .. } => (HealthType::PortsUnchanged, None),
        HealthSpec::UnitsUnchanged { .. } => (HealthType::UnitsUnchanged, None),
        HealthSpec::FactValue { read, .. } => {
            let words = read.words.iter().map(String::as_str);
            let argument: Vec<&str> = std::iter::once(read.fact.name()).chain(words).collect();
            (HealthType::FactValue, Some(argument.join(" ")))
        }
    };
    (health.name(), argument)
}

/// A health check of a plan as the record and the response show it: its name, its argument and what
/// it leaves out or accepts. An `expected` of null means the value from before the step, or `active`
/// with the unit file state from before it.
fn health_json(check: &HealthSpec) -> Value {
    let (name, argument) = health_name(check);
    let mut shown = json!({ "health": name, "argument": argument });
    match check {
        HealthSpec::SshReconnect | HealthSpec::TcpConnect { .. } => {}
        HealthSpec::PortsUnchanged { expected_closed } => {
            shown["expected_closed"] = json!(expected_closed);
        }
        HealthSpec::UnitsUnchanged { expected_stopped } => {
            shown["expected_stopped"] = json!(expected_stopped);
        }
        HealthSpec::FactValue { expected, .. } => shown["expected"] = json!(expected),
    }
    shown
}

/// The health check that `health_json` shows, or `None` for an entry of another form.
fn health_from_json(shown: &Value) -> Option<HealthSpec> {
    let texts = |key: &str| -> Option<Vec<String>> {
        let list = shown.get(key)?.as_array()?;
        list.iter().map(|v| v.as_str().map(str::to_owned)).collect()
    };
    let health = HealthType::from_name(shown.get("health")?.as_str()?)?;
    Some(match (health, shown.get("argument")?) {
        (HealthType::SshReconnect, Value::Null) => HealthSpec::SshReconnect,
        (HealthType::TcpConnect, Value::String(port)) => HealthSpec::TcpConnect {
            port: port.parse().ok()?,
        },
        (HealthType::PortsUnchanged, Value::Null) => HealthSpec::PortsUnchanged {
            expected_closed: shown
                .get("expected_closed")?
                .as_array()?
                .iter()
                .map(|p| p.as_u64().and_then(|p| u16::try_from(p).ok()))
                .collect::<Option<Vec<u16>>>()?,
        },
        (HealthType::UnitsUnchanged, Value::Null) => HealthSpec::UnitsUnchanged {
            expected_stopped: texts("expected_stopped")?,
        },
        (HealthType::FactValue, Value::String(argument)) => {
            let mut words = argument.split(' ');
            let fact = Fact::from_name(words.next()?)?;
            let words: Vec<&str> = words.collect();
            fact.check_arguments(&words).ok()?;
            HealthSpec::FactValue {
                read: ReadKey {
                    fact,
                    words: words.into_iter().map(str::to_owned).collect(),
                },
                expected: match shown.get("expected")? {
                    Value::Null => None,
                    _ => Some(texts("expected")?),
                },
            }
        }
        _ => return None,
    })
}

/// The attempts of `fix_settle` on one target. The entry is there only while a plan of the target is
/// `unknown` or runs, so a later plan never meets an old wait or an old count.
#[derive(Default)]
struct Attempts {
    /// An attempt runs: the running plans of the target are those of its claim.
    running: bool,
    /// The attempts that left a plan `unknown`.
    ended: usize,
    /// When the next attempt can start.
    next: Option<Instant>,
    /// The refused requests that no line of the record counts yet.
    refused: u64,
}

#[derive(Default)]
struct Inner {
    plans: HashMap<String, Plan>,
    /// The attempts of `fix_settle` by target.
    attempts: HashMap<String, Attempts>,
    /// Targets whose `fix_plan` runs now.
    reserved: HashSet<String>,
    /// Set by `stop` and cleared by `resume`.
    stopped: bool,
}

impl Inner {
    /// The number of plans that run now.
    fn running(&self) -> usize {
        self.plans
            .values()
            .filter(|p| p.state == PlanState::Running)
            .count()
    }

    /// Refuses with `executor_busy` when `MAX_RUNNING` plans run now.
    fn room_to_run(&self) -> Result<(), &'static str> {
        if self.running() >= MAX_RUNNING {
            return Err("executor_busy");
        }
        Ok(())
    }

    /// Whether another plan of `target` keeps it from a new plan: a `fix_plan` that runs, or a
    /// plan that is pending and not expired, `declining`, running, `reverse_failed` or `unknown`. A
    /// `declining` plan counts, because it is pending again when its line cannot be written.
    fn busy_for_plan(&self, target: &str, now: u64) -> bool {
        self.reserved.contains(target)
            || self.plans.values().any(|p| {
                p.target == target
                    && match p.state {
                        PlanState::Pending => !p.expired(now),
                        PlanState::Declining
                        | PlanState::Running
                        | PlanState::ReverseFailed
                        | PlanState::Unknown => true,
                        PlanState::Declined
                        | PlanState::Applied
                        | PlanState::Reversed
                        | PlanState::Failed => false,
                    }
            })
    }

    /// Whether a plan of `target` other than `id` keeps a reverse of `id` from running: a
    /// `fix_plan` that runs, or another plan that is pending and not expired, `declining` or running.
    fn busy_for_reverse(&self, target: &str, id: &str, now: u64) -> bool {
        self.reserved.contains(target)
            || self.plans.values().any(|p| {
                p.target == target
                    && p.id != id
                    && match p.state {
                        PlanState::Pending => !p.expired(now),
                        PlanState::Declining | PlanState::Running => true,
                        PlanState::Declined
                        | PlanState::Applied
                        | PlanState::Reversed
                        | PlanState::Failed
                        | PlanState::ReverseFailed
                        | PlanState::Unknown => false,
                    }
            })
    }

    /// Whether a plan of `target` is in `state`.
    fn has(&self, target: &str, state: PlanState) -> bool {
        self.plans
            .values()
            .any(|p| p.target == target && p.state == state)
    }

    /// Sets the state of the plan `id` at the time `at`. When no plan of its target runs any more,
    /// an attempt of `fix_settle` that left a plan `unknown` ends and sets the wait for the next one,
    /// so no request comes between the two.
    fn set_state(&mut self, id: &str, state: PlanState, at: Instant) {
        let Some(plan) = self.plans.get_mut(id) else {
            return;
        };
        plan.state = state;
        let target = plan.target.clone();
        if self.has(&target, PlanState::Running) {
            return;
        }
        if !self.has(&target, PlanState::Unknown) {
            self.attempts.remove(&target);
        } else if let Some(attempts) = self.attempts.get_mut(&target)
            && attempts.running
        {
            let wait = SETTLE_WAITS[attempts.ended.min(SETTLE_WAITS.len() - 1)];
            attempts.running = false;
            attempts.ended += 1;
            attempts.next = Some(at + wait);
        }
    }

    /// Why a `fix_settle` of `target`, which has an `unknown` or a running plan, cannot start now,
    /// and for `settle_wait` how long it must still wait.
    fn settle_refusal(
        &self,
        target: &str,
        now: u64,
        at: Instant,
    ) -> Option<(&'static str, Option<Duration>)> {
        let waits = |p: &Plan| p.state == PlanState::Pending && !p.expired(now);
        if self.has(target, PlanState::Running)
            || self.has(target, PlanState::Declining)
            || self.reserved.contains(target)
            || self.plans.values().any(|p| p.target == target && waits(p))
        {
            return Some(("target_busy", None));
        }
        let next = self.attempts.get(target).and_then(|a| a.next);
        if let Some(left) = next.and_then(|next| next.checked_duration_since(at))
            && !left.is_zero()
        {
            return Some(("settle_wait", Some(left)));
        }
        self.room_to_run().err().map(|reason| (reason, None))
    }

    /// The pending plan `id`, or why it can be neither approved nor declined. An expired plan is
    /// removed.
    fn pending(&mut self, id: &str, now: u64) -> Result<&mut Plan, &'static str> {
        let plan = self.plans.get(id).ok_or("unknown_plan")?;
        if plan.state != PlanState::Pending {
            return Err("plan_not_pending");
        }
        if plan.expired(now) {
            self.plans.remove(id);
            return Err("plan_expired");
        }
        self.plans.get_mut(id).ok_or("unknown_plan")
    }

    /// The plan `id` that a reverse can run on, or why it cannot. A plan in state `unknown`
    /// can be reversed: its apply intent authorises the reverse ("Write order").
    fn reversible(&mut self, id: &str, now: u64) -> Result<&mut Plan, &'static str> {
        let plan = self.plans.get(id).ok_or("unknown_plan")?;
        if !matches!(
            plan.state,
            PlanState::Applied | PlanState::ReverseFailed | PlanState::Unknown
        ) {
            return Err("plan_not_applied");
        }
        if self.busy_for_reverse(&plan.target, id, now) {
            return Err("target_busy");
        }
        self.plans.get_mut(id).ok_or("unknown_plan")
    }
}

/// The plans of the gateway, under one lock. No lock is held while a target or the executor
/// is called.
#[derive(Default)]
pub struct Table(Mutex<Inner>);

impl Table {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        // No change of the table can panic between its assignments, so a panic leaves it whole.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Reserves `target` for a `fix_plan`, or refuses with `target_busy`. The reservation
    /// ends when it is dropped or turned into a plan.
    pub fn reserve(&self, target: &str, now: u64) -> Result<Reservation<'_>, &'static str> {
        let mut inner = self.lock();
        if inner.busy_for_plan(target, now) {
            return Err("target_busy");
        }
        inner.reserved.insert(target.to_string());
        Ok(Reservation {
            table: self,
            target: target.to_string(),
        })
    }

    /// The plan `id`, in any state.
    pub fn get(&self, id: &str) -> Option<Plan> {
        self.lock().plans.get(id).cloned()
    }

    /// The pending plan `id`, or `unknown_plan`, `plan_expired` or `plan_not_pending`. It
    /// does not change the plan, apart from removing an expired one.
    pub fn check_approve(&self, id: &str, now: u64) -> Result<Plan, &'static str> {
        self.lock().pending(id, now).map(|p| p.clone())
    }

    /// Refuses with `executor_busy` when `MAX_RUNNING` plans run now. It changes nothing and keeps
    /// no place: `start_approve` decides.
    pub fn room_to_run(&self) -> Result<(), &'static str> {
        self.lock().room_to_run()
    }

    /// Checks the plan again as `check_approve` does and moves it to running with the state
    /// `before` of the target, or refuses with `stopped` while the gateway is stopped, or with
    /// `executor_busy` when `MAX_RUNNING` plans run now. A refusal leaves the plan as it was, and
    /// an expired plan is removed.
    pub fn start_approve(
        &self,
        id: &str,
        now: u64,
        before: Option<Before>,
    ) -> Result<Plan, &'static str> {
        let mut inner = self.lock();
        inner.pending(id, now)?;
        if inner.stopped {
            return Err("stopped");
        }
        inner.room_to_run()?;
        let plan = inner.pending(id, now)?;
        plan.state = PlanState::Running;
        plan.before = before;
        Ok(plan.clone())
    }

    /// Checks the plan as `check_approve` does and moves it to `declining`, so no approval can start
    /// it from here on. A stopped gateway declines too, because a decline starts nothing. It takes no
    /// place of `MAX_RUNNING`: nothing goes to the executor. [`decline`] ends it.
    pub fn start_decline(&self, id: &str, now: u64) -> Result<Plan, &'static str> {
        let mut inner = self.lock();
        let plan = inner.pending(id, now)?;
        plan.state = PlanState::Declining;
        Ok(plan.clone())
    }

    /// The plan `id` when a reverse can run on it, or `unknown_plan`, `plan_not_applied` or
    /// `target_busy`. It does not change the plan.
    pub fn check_reverse(&self, id: &str, now: u64) -> Result<Plan, &'static str> {
        self.lock().reversible(id, now).map(|p| p.clone())
    }

    /// Checks the plan again as `check_reverse` does and moves it to running, or refuses with
    /// `executor_busy` when `MAX_RUNNING` plans run now. It returns the plan as it was before
    /// the move, so `reverse` knows whether it was `unknown`.
    pub fn start_reverse(&self, id: &str, now: u64) -> Result<Plan, &'static str> {
        let mut inner = self.lock();
        inner.reversible(id, now)?;
        inner.room_to_run()?;
        let plan = inner.reversible(id, now)?;
        let before = plan.clone();
        plan.state = PlanState::Running;
        Ok(before)
    }

    /// Starts a `fix_settle` of `target` at `now` seconds since the epoch and at the time `at` of the
    /// clock that nobody can set. It moves every plan of the target in state `unknown` to running, so
    /// no second `fix_settle` and no `fix_reverse` of the target runs beside it. A target can hold
    /// several such plans, which count as several of the `MAX_RUNNING` plans. A stop does not refuse it.
    ///
    /// A refusal changes no plan and no wait. It is counted for the target, for the next line of an
    /// attempt.
    pub fn start_settle(&self, target: &str, now: u64, at: Instant) -> SettleStart<'_> {
        let mut inner = self.lock();
        if !inner.has(target, PlanState::Running) && !inner.has(target, PlanState::Unknown) {
            return if inner.plans.values().any(|p| p.target == target) {
                SettleStart::Nothing
            } else {
                SettleStart::NoPlan
            };
        }
        let refusal = inner.settle_refusal(target, now, at);
        let attempts = inner.attempts.entry(target.to_string()).or_default();
        if let Some((reason, wait)) = refusal {
            attempts.refused += 1;
            return SettleStart::Refused(reason, wait);
        }
        attempts.running = true;
        let mut plans = Vec::new();
        for plan in inner.plans.values_mut() {
            if plan.target == target && plan.state == PlanState::Unknown {
                plans.push(plan.clone());
                plan.state = PlanState::Running;
            }
        }
        plans.sort_by(|a, b| a.id.cmp(&b.id));
        SettleStart::Claimed(Claim {
            table: self,
            target: target.to_string(),
            open: plans.iter().map(|p| p.id.clone()).collect(),
            plans,
            counted: false,
        })
    }

    /// Sets the state of the plan `id`. Every plan that runs ends here or in the drop of a [`Claim`].
    pub fn set_state(&self, id: &str, state: PlanState) {
        self.lock().set_state(id, state, Instant::now());
    }

    /// The ids of the plans of `target` whose reverse failed, in order. They keep it busy, and a
    /// `fix_settle` does not take them.
    pub fn reverse_failed(&self, target: &str) -> Vec<String> {
        let inner = self.lock();
        let failed = |p: &&Plan| p.target == target && p.state == PlanState::ReverseFailed;
        let mut ids: Vec<String> = inner
            .plans
            .values()
            .filter(failed)
            .map(|p| p.id.clone())
            .collect();
        ids.sort();
        ids
    }

    /// Keeps a plan that recovery found at start, in this state.
    pub fn restore(&self, mut plan: Plan, state: PlanState) {
        plan.state = state;
        self.lock().plans.insert(plan.id.clone(), plan);
    }

    /// Sets the stop flag: no new pending plan, no apply, no further step of a running plan.
    pub fn stop(&self) {
        self.lock().stopped = true;
    }

    /// Clears the stop flag.
    pub fn resume(&self) {
        self.lock().stopped = false;
    }

    /// Whether the gateway is stopped.
    pub fn stopped(&self) -> bool {
        self.lock().stopped
    }
}

/// What `Table::start_settle` gives.
pub enum SettleStart<'a> {
    /// The target has plans in the table, and none is `unknown` or runs.
    Nothing,
    /// The table has no plan of the target.
    NoPlan,
    /// The reason `target_busy`, `settle_wait` or `executor_busy`, and for `settle_wait` the time
    /// until the next attempt can start.
    Refused(&'static str, Option<Duration>),
    /// The `unknown` plans of the target run now.
    Claimed(Claim<'a>),
}

/// The plans of one `fix_settle`. Each one that has no end when the claim is dropped, also after an
/// error or a panic, is `unknown` again.
pub struct Claim<'a> {
    table: &'a Table,
    target: String,
    plans: Vec<Plan>,
    /// The ids of the plans with no end yet.
    open: Vec<String>,
    /// A line of the attempt has the count of the refused requests.
    counted: bool,
}

impl Claim<'_> {
    /// The plans as they were before the claim, by their ids.
    pub fn plans(&self) -> &[Plan] {
        &self.plans
    }

    /// Writes one line of the attempt with `write`, which gets its `outputs`. The first line that is
    /// written also has the count of the refused requests up to then as `refused_before`, when there
    /// were any. The table forgets them only after the write.
    pub fn write(
        &mut self,
        mut outputs: Value,
        write: impl FnOnce(Value) -> Option<String>,
    ) -> Option<String> {
        let count = |inner: &Inner| inner.attempts.get(&self.target).map_or(0, |a| a.refused);
        let refused = match self.counted {
            true => 0,
            false => count(&self.table.lock()),
        };
        if refused > 0 {
            outputs["refused_before"] = json!(refused);
        }
        let written = write(outputs)?;
        self.counted = true;
        if let Some(attempts) = self.table.lock().attempts.get_mut(&self.target) {
            attempts.refused -= refused;
        }
        Some(written)
    }

    /// Ends the plan `id` of the claim in this state, after its line is written.
    pub fn end(&mut self, id: &str, state: PlanState) {
        let Some(at) = self.open.iter().position(|open| open == id) else {
            return;
        };
        self.open.remove(at);
        self.table.set_state(id, state);
    }
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        let mut inner = self.table.lock();
        let at = Instant::now();
        for id in &self.open {
            inner.set_state(id, PlanState::Unknown, at);
        }
    }
}

/// A target reserved for one `fix_plan`.
pub struct Reservation<'a> {
    table: &'a Table,
    target: String,
}

impl Reservation<'_> {
    /// Keeps the plan as pending and ends the reservation in one step, so the target is never
    /// free in between. While the gateway is stopped, it refuses with `stopped` and keeps no
    /// plan, and the reservation ends.
    pub fn insert(self, plan: Plan) -> Result<(), &'static str> {
        let mut inner = self.table.lock();
        inner.reserved.remove(&self.target);
        // Drop runs next and finds the reservation gone.
        if inner.stopped {
            return Err("stopped");
        }
        inner.plans.insert(plan.id.clone(), plan);
        Ok(())
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        self.table.lock().reserved.remove(&self.target);
    }
}

/// What came back from one executor request.
#[derive(Debug, Clone, PartialEq)]
pub enum Reply {
    /// Nothing was sent to the executor: no connection to its socket was made.
    NotSent(String),
    /// The request may have reached the executor, and no response of the right form came back:
    /// a lost connection, a timeout, a line over 64 KiB or a line that is not a JSON object.
    Lost(String),
    /// The executor's response.
    Response(Value),
}

impl Reply {
    /// The reply as an outcome line keeps it.
    pub fn outputs(&self) -> Value {
        match self {
            Reply::NotSent(detail) => {
                json!({ "ok": false, "error": "executor_unreachable", "detail": detail })
            }
            Reply::Lost(detail) => {
                json!({ "ok": false, "error": "executor_no_response", "detail": detail })
            }
            Reply::Response(value) => value.clone(),
        }
    }
}

/// The executor's reasons that leave the target as before the request: every refusal before the
/// mode, `busy` (a connection over the executor's limit), `mode_failed` and `helper_refused`. For
/// an `apply` they are the executor's word alone, and its block can still be unused: `approve` ends
/// the plan `failed` only after the settlement.
const NOT_CHANGED: [&str; 16] = [
    "busy",
    "line_too_long",
    "malformed_request",
    "unknown_operation",
    "not_allowed",
    "scope_file_invalid",
    "not_in_scope",
    "write_key_invalid",
    "unreachable",
    "auth_refused",
    "host_key_mismatch",
    "cannot_read",
    "helper_failed",
    "helper_checksum_mismatch",
    "helper_refused",
    "mode_failed",
];

/// What one executor request did to the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// The mode ran to its end.
    Done,
    /// The target is as before the request.
    NotChanged,
    /// The target may have changed.
    Unknown,
}

/// The executor's reason when the helper's `apply` exits 3: another run of the helper held the
/// plan id or its nonce, such as a copy of the same signed block. That run can change the target,
/// so the apply outcome is `unknown` and carries this reason.
pub const PLAN_IN_USE: &str = "plan_in_use";

/// The effect of a reply. `mode_failed_changed`, `plan_in_use`, `no_result`, a reason the
/// gateway does not know, a lost connection and a response of another form all give `Unknown`.
pub fn effect(reply: &Reply) -> Effect {
    match reply {
        Reply::NotSent(_) => Effect::NotChanged,
        Reply::Lost(_) => Effect::Unknown,
        Reply::Response(value) => match (value.get("ok"), value.get("error")) {
            (Some(Value::Bool(true)), _) => Effect::Done,
            (Some(Value::Bool(false)), Some(Value::String(reason))) if reason == PLAN_IN_USE => {
                Effect::Unknown
            }
            (Some(Value::Bool(false)), Some(Value::String(reason)))
                if NOT_CHANGED.contains(&reason.as_str()) =>
            {
                Effect::NotChanged
            }
            _ => Effect::Unknown,
        },
    }
}

/// Sends one request to the executor and returns its reply.
pub trait Executor {
    fn send(&mut self, request: &Value) -> Reply;
}

/// Runs one health check of a plan.
pub trait HealthChecks {
    fn run(&mut self, check: &HealthSpec) -> Outcome;
}

/// The executor at a Unix socket: one [`call`] per request. An `apply` tries the connect once: the
/// gateway reads the stop flag before it sends `apply`, and a later attempt could send a change after
/// a stop. `confirm` and `reverse` end a change that is already on the target, so they wait for a
/// place in a full backlog.
pub struct SocketExecutor<'a> {
    socket: &'a Path,
    /// The longest time of one request. Only a test sets another one than `EXECUTOR_SECONDS`.
    limit: Duration,
}

impl<'a> SocketExecutor<'a> {
    pub fn new(socket: &'a Path) -> SocketExecutor<'a> {
        SocketExecutor {
            socket,
            limit: Duration::from_secs(EXECUTOR_SECONDS),
        }
    }
}

impl Executor for SocketExecutor<'_> {
    fn send(&mut self, request: &Value) -> Reply {
        let retry = match request["op"].as_str() {
            Some("confirm" | "reverse") => Retry::FullBacklog,
            _ => Retry::Never,
        };
        call(self.socket, request, self.limit, retry)
    }
}

/// Which failed connects [`call`] tries again, every [`CONNECT_PAUSE`] and never after its limit.
pub enum Retry<'a> {
    /// None: the connect is tried once.
    Never,
    /// A full backlog. Another error, such as the missing socket of a stopped executor, ends the
    /// call at once. macOS refuses a connect to a full backlog like one to a stale socket, so only
    /// Linux waits.
    FullBacklog,
    /// Each error of an executor that starts: a socket that is missing, refuses the connection, has
    /// a full backlog or has a mode that keeps the gateway out. Each new try takes its pause from
    /// this time, which the caller can keep for its next call. With nothing left, the connect is
    /// tried once.
    Start(&'a mut Duration),
}

impl Retry<'_> {
    /// Whether to try again after this error.
    fn again(&mut self, error: ErrorKind) -> bool {
        // A full backlog is `WouldBlock` on Linux and `ConnectionRefused` on macOS. The executor
        // opens the mode of its socket after the bind, so a connect in between is
        // `PermissionDenied`.
        match self {
            Retry::Never => false,
            Retry::FullBacklog => error == ErrorKind::WouldBlock,
            Retry::Start(left) => {
                let passes = matches!(
                    error,
                    ErrorKind::NotFound
                        | ErrorKind::ConnectionRefused
                        | ErrorKind::WouldBlock
                        | ErrorKind::PermissionDenied
                );
                match left.checked_sub(CONNECT_PAUSE) {
                    Some(rest) if passes => {
                        **left = rest;
                        true
                    }
                    _ => false,
                }
            }
        }
    }
}

/// The most bytes to read of a response line, its line feed included.
const RESPONSE_BYTES: u64 = MAX_RESPONSE as u64 + 1;

/// Sends one request to the executor on one connection and returns its reply. The connect, the
/// write and the read end together after `limit`, whatever the executor does: also when it accepts
/// no connection, takes no request or sends its answer one byte at a time.
///
/// One attempt to connect does not wait for a place in the backlog. `retry` says which failed
/// attempts are made again. Once a connection exists, the request is sent once, and every end without
/// a whole answer is [`Reply::Lost`]: the executor can still run the request.
pub fn call(socket: &Path, request: &Value, limit: Duration, retry: Retry<'_>) -> Reply {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build();
    let runtime = match runtime {
        Ok(runtime) => runtime,
        Err(e) => return Reply::NotSent(format!("starting the runtime of the socket: {e}")),
    };
    let mut text = request.to_string();
    text.push('\n');
    let mut connected = false;
    let result = runtime.block_on(async {
        let whole = async {
            let stream = connect(socket, retry).await?;
            connected = true;
            exchange(stream, text.as_bytes()).await
        };
        tokio::time::timeout(limit, whole)
            .await
            .unwrap_or_else(|_| Err(format!("no result within {} seconds", limit.as_secs())))
    });
    match result {
        Ok(value) => Reply::Response(value),
        Err(detail) if connected => Reply::Lost(detail),
        Err(detail) => Reply::NotSent(format!("connecting to {}: {detail}", socket.display())),
    }
}

/// The connection of [`call`].
async fn connect(socket: &Path, mut retry: Retry<'_>) -> Result<tokio::net::UnixStream, String> {
    loop {
        let error = match tokio::net::UnixStream::connect(socket).await {
            Ok(stream) => return Ok(stream),
            Err(e) => e,
        };
        if !retry.again(error.kind()) {
            return Err(error.to_string());
        }
        tokio::time::sleep(CONNECT_PAUSE).await;
    }
}

/// The write and the read of [`call`]. A write that fails can still have a response to read: the
/// executor answers a caller that it refuses before it reads the request.
async fn exchange(mut stream: tokio::net::UnixStream, request: &[u8]) -> Result<Value, String> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
    let written = stream.write_all(request).await;
    let mut line = Vec::new();
    let response = tokio::io::BufReader::new(stream)
        .take(RESPONSE_BYTES)
        .read_until(b'\n', &mut line)
        .await
        .map_err(|e| format!("reading the response: {e}"))
        .and_then(|_| parse_response(line));
    match (written, response) {
        (Err(e), Err(_)) => Err(format!("sending the request: {e}")),
        (_, response) => response,
    }
}

/// The response in what was read of a response line, up to `RESPONSE_BYTES`.
fn parse_response(mut line: Vec<u8>) -> Result<Value, String> {
    if line.last() != Some(&b'\n') {
        return Err(if line.len() > MAX_RESPONSE {
            format!("a response line over {MAX_RESPONSE} bytes")
        } else {
            "the connection ended before a whole response".to_string()
        });
    }
    line.pop();
    match serde_json::from_slice::<Value>(&line) {
        Ok(value) if value.is_object() => Ok(value),
        _ => Err("a response of another form".to_string()),
    }
}

/// One record line of the fix flow. `main.rs` adds the caller, the request, the target and
/// the plan id in `corr`.
#[derive(Debug, Clone, PartialEq)]
pub struct Line {
    pub kind: Kind,
    pub action: &'static str,
    pub outputs: Value,
    pub state: Option<State>,
}

/// Writes one record line and returns its fingerprint, or `None` when the write failed.
pub type WriteLine<'a> = dyn FnMut(Line) -> Option<String> + 'a;

/// The record lines after the intent of a run: a failed write does not stop the run, which
/// ends and then answers `record_failed`.
struct Lines<'a, 'b> {
    write: &'a mut WriteLine<'b>,
    failed: bool,
    last: Option<String>,
}

impl Lines<'_, '_> {
    fn write(&mut self, line: Line) {
        match (self.write)(line) {
            Some(fingerprint) => self.last = Some(fingerprint),
            None => self.failed = true,
        }
    }

    /// The response at the end of a run.
    fn response(self, plan: &Plan, state: PlanState, health: Option<Vec<Value>>) -> Value {
        if self.failed {
            return json!({
                "ok": false,
                "error": "record_failed",
                "plan_id": plan.id,
                "state": state.name(),
            });
        }
        let mut response = json!({
            "ok": true,
            "plan_id": plan.id,
            "target": plan.target,
            "state": state.name(),
            "fingerprint": self.last,
        });
        if let Some(health) = health {
            response["health"] = Value::Array(health);
        }
        response
    }
}

/// The fields that every executor request for a plan has.
fn request(op: &str, plan: &Plan) -> Value {
    json!({ "op": op, "target": plan.target, "plan_id": plan.id })
}

/// Sends `confirm` or `reverse`, the `op`, for a plan. The request names the kind of the fix, which the
/// step of the plan gives, and the target runs the call only in the service of this kind.
///
/// An `ok` counts only when it names the same kind. Every other `ok` becomes the error `kind_mismatch`,
/// which [`effect`] counts as unknown. An executor of an earlier version ignores the kind and runs the
/// call, and its `ok` names none.
fn end_plan(executor: &mut dyn Executor, op: &str, plan: &Plan) -> Reply {
    let kind = FixKind::of(plan.step).map(FixKind::name);
    let mut request = request(op, plan);
    request["kind"] = json!(kind);
    let reply = executor.send(&request);
    let answered = match &reply {
        Reply::Response(value) if value.get("ok") == Some(&Value::Bool(true)) => value.get("kind"),
        _ => return reply,
    };
    if kind.is_some() && answered.and_then(Value::as_str) == kind {
        return reply;
    }
    Reply::Response(json!({
        "ok": false,
        "error": "kind_mismatch",
        "detail": "the executor answered for no kind of fix or for another one: update the gateway and \
                   the executor to one version, then reverse the plan",
    }))
}

/// The executor's `apply` request for a plan, with its block and the approver's signature,
/// which the executor writes to the helper's standard input.
fn apply_request(plan: &Plan, signature: &str) -> Value {
    let mut request = request("apply", plan);
    request["step"] = json!(plan.step.name());
    request["params"] = json!(plan.params);
    request["guard_delay"] = json!(plan.guard_delay);
    request["block"] = json!(plan.block_text());
    request["signature"] = json!(signature);
    request
}

/// The executor's `cancel` request for a plan block and the approver's signature of it, with the
/// fields of the `apply` request. The recovery at start, the settlement of a failed apply and
/// `fix_settle` send it. `text` is the block that `block` was read from.
pub fn cancel_request(block: &PlanBlock, text: &str, signature: &str) -> Value {
    json!({
        "op": "cancel",
        "target": block.target,
        "plan_id": block.plan_id,
        "step": block.step.name(),
        "params": block.args,
        "guard_delay": block.guard,
        "block": text,
        "signature": signature,
    })
}

/// The approval of a plan: the key that signed its block and the armored signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    /// The key that `approvers::Approvers::check` found.
    pub signer: Signer,
    /// The armored `SSHSIG` signature over the block.
    pub signature: String,
}

/// The outcome state of an apply or a reverse from the effect of its reply.
fn outcome_state(effect: Effect, done: State) -> State {
    match effect {
        Effect::Done => done,
        Effect::NotChanged => State::Failed,
        Effect::Unknown => State::Unknown,
    }
}

/// The record write failed before any request went to the executor.
fn not_sent(table: &Table, plan: &Plan, back: PlanState) -> Value {
    table.set_state(&plan.id, back);
    json!({ "ok": false, "error": "record_failed" })
}

/// Ends a plan that `Table::start_decline` moved to `declining`: it writes the `decline` line and only
/// then sets the plan to `declined`. After a failed write the plan waits for its answer again.
///
/// Nothing goes to the target. A pending plan was never sent, and a `cancel` would be the first
/// request that gives its signed block to the executor. `commands_sha256` is the digest of the commands
/// by hand that the command line says it showed.
pub fn decline(
    table: &Table,
    plan: &Plan,
    commands_sha256: &str,
    write: &mut WriteLine<'_>,
) -> Value {
    let mut outputs = plan.json();
    outputs["commands_sha256"] = json!(commands_sha256);
    let line = Line {
        kind: Kind::Decline,
        action: "fix_decline",
        outputs,
        state: None,
    };
    let Some(fingerprint) = write(line) else {
        return not_sent(table, plan, PlanState::Pending);
    };
    table.set_state(&plan.id, PlanState::Declined);
    json!({
        "ok": true,
        "plan_id": plan.id,
        "target": plan.target,
        "state": PlanState::Declined.name(),
        "fingerprint": fingerprint,
    })
}

/// Settles a plan whose apply failed or got no answer, with the approver's signature of its block:
/// `recover::settle` on the live target.
pub type SettleFailed<'a> = dyn FnMut(&Plan, &str) -> Settled + 'a;

/// Adds to `entry` what a person needs to go on after an `unknown` end: the `reason` of the outcome
/// line `outputs`, the `error` of its `cancel` as `cancel_error`, and `wait_until`, the first second
/// at which the block with the expiry `expires` counts as dead. A field without a value is left out.
pub fn add_unknown(entry: &mut Value, outputs: &Value, expires: Option<u64>) {
    if let Some(reason) = outputs.get("reason").and_then(Value::as_str) {
        entry["reason"] = json!(reason);
    }
    if let Some(error) = outputs.get("cancel").and_then(cancel_error) {
        entry["cancel_error"] = json!(error);
    }
    // The recovery takes the block as dead only after the margin, not at its last second.
    let dead = expires.map(|expires| expires.saturating_add(EXPIRY_MARGIN + 1));
    if let Some(Ok(time)) = dead.map(format_utc) {
        entry["wait_until"] = json!(time);
    }
}

/// The response of `approve` at the end `end`. For an `unknown` end it also has the fields of
/// [`add_unknown`].
fn approve_response(
    lines: Lines<'_, '_>,
    plan: &Plan,
    end: PlanState,
    health: Vec<Value>,
    outputs: &Value,
) -> Value {
    let mut response = lines.response(plan, end, Some(health));
    if end == PlanState::Unknown {
        add_unknown(&mut response, outputs, Some(plan.expires));
    }
    response
}

/// The `error` of a `cancel` in an outcome line, or `None` when there was no `cancel` or its
/// answer is `ok`. The executor chooses the text, so only the form of a reason passes.
fn cancel_error(cancel: &Value) -> Option<&str> {
    if cancel.is_null() || cancel.get("ok") == Some(&Value::Bool(true)) {
        return None;
    }
    let error = cancel.get("error").and_then(Value::as_str);
    Some(
        error
            .filter(|e| valid_table_id(e))
            .unwrap_or("bad_response"),
    )
}

/// Runs an approved plan that `Table::start_approve` moved to running: the approval and the
/// intent lines, the apply, the health checks, then the confirm or the reverse, and the
/// outcome lines. It sets the end state of the plan and returns the response.
///
/// When the executor answered that the target is not changed, or its answer was lost, `settle`
/// uses up the signed block and reads the target. The plan then ends `failed` when no copy of the
/// block can run any more and the target does not list the plan, and `unknown` otherwise. An apply
/// that found no connection to the executor ends `failed` with no `settle`: the executor never got
/// the block. A write that failed after the connection opened counts as a lost answer.
///
/// It reads the stop flag before the apply, before each health check and before the confirm.
/// A stop before the apply sends nothing and ends the plan `failed`. A stop does not hold back
/// `settle`, which only takes a permission away. A stop after an `ok`
/// apply runs no further health check and no confirm, and ends the plan `unknown`, so its
/// target stays busy and a guard timer on it can still reverse the step. A failed health check
/// still runs its reverse, because the reverse restores a state in which the tool was
/// connected.
pub fn approve(
    table: &Table,
    plan: &Plan,
    approval: &Approval,
    executor: &mut dyn Executor,
    checks: &mut dyn HealthChecks,
    settle: &mut SettleFailed<'_>,
    write: &mut WriteLine<'_>,
) -> Value {
    // The approval line names the key that signed the block and keeps the signature, so the
    // record alone shows who approved the exact change.
    let mut approved = plan.json();
    approved["key_id"] = json!(approval.signer.key_id);
    approved["key_fingerprint"] = json!(approval.signer.fingerprint);
    approved["signature"] = json!(approval.signature);
    for (kind, action, outputs) in [
        (Kind::Approval, "fix_approve", approved),
        (Kind::Intent, "apply", plan.json()),
    ] {
        let line = Line {
            kind,
            action,
            outputs,
            state: None,
        };
        if write(line).is_none() {
            // Nothing went to the executor: the plan waits for its approval again.
            return not_sent(table, plan, PlanState::Pending);
        }
    }
    let mut lines = Lines {
        write,
        failed: false,
        last: None,
    };
    if table.stopped() {
        lines.write(Line {
            kind: Kind::Outcome,
            action: "apply",
            outputs: json!({ "plan_id": plan.id, "health": [], "stopped": true }),
            state: Some(State::Failed),
        });
        table.set_state(&plan.id, PlanState::Failed);
        return approve_response(lines, plan, PlanState::Failed, Vec::new(), &Value::Null);
    }
    let apply = executor.send(&apply_request(plan, &approval.signature));
    let applied = effect(&apply);
    if applied != Effect::Done {
        let mut outputs = json!({ "plan_id": plan.id, "apply": apply.outputs(), "health": [] });
        // Another run held the plan id or its nonce: the step can be applied by that run, so the
        // record and the response say why the outcome is `unknown`. A `fix_reverse` settles it when
        // the target holds a saved state of the plan. A `fix_settle` or a start of the gateway settles
        // it once the target can no longer run the block (`recover.rs`).
        if matches!(&apply, Reply::Response(value)
            if value.get("error").and_then(Value::as_str) == Some(PLAN_IN_USE))
        {
            outputs["reason"] = json!(PLAN_IN_USE);
        }
        let failed = match (&apply, applied) {
            // The executor never got the block, and a `cancel` would be the first to give it.
            (Reply::NotSent(_), _) => true,
            // The executor has the block, or can have it. Only the target shows that it is dead.
            (Reply::Lost(_), _) | (Reply::Response(_), Effect::NotChanged) => {
                let settled = settle(plan, &approval.signature);
                for key in ["nonce", "cancel", "pending", "reason"] {
                    outputs[key] = settled.outputs[key].clone();
                }
                settled.settled
            }
            (Reply::Response(_), _) => false,
        };
        let (state, end) = if failed {
            (State::Failed, PlanState::Failed)
        } else {
            (State::Unknown, PlanState::Unknown)
        };
        lines.write(Line {
            kind: Kind::Outcome,
            action: "apply",
            outputs: outputs.clone(),
            state: Some(state),
        });
        table.set_state(&plan.id, end);
        return approve_response(lines, plan, end, Vec::new(), &outputs);
    }
    let mut health = Vec::new();
    let mut passed = true;
    // After an `ok` apply, a stop ends the run with an outcome `unknown`.
    let stopped = |health: Vec<Value>, lines: &mut Lines<'_, '_>| {
        lines.write(Line {
            kind: Kind::Outcome,
            action: "apply",
            outputs: json!({
                "plan_id": plan.id,
                "apply": apply.outputs(),
                "health": health,
                "stopped": true,
            }),
            state: Some(State::Unknown),
        });
        table.set_state(&plan.id, PlanState::Unknown);
        health
    };
    for check in &plan.health {
        if table.stopped() {
            let health = stopped(health, &mut lines);
            return approve_response(lines, plan, PlanState::Unknown, health, &Value::Null);
        }
        let outcome = checks.run(check);
        let (name, argument) = health_name(check);
        health.push(outcome.outputs(name, argument.as_deref()));
        if !outcome.passed {
            passed = false;
            break;
        }
    }
    if passed {
        let mut outputs = json!({ "plan_id": plan.id, "apply": apply.outputs(), "health": health });
        let mut state = State::Applied;
        if plan.guard_delay.is_some() {
            if table.stopped() {
                let health = stopped(health, &mut lines);
                return approve_response(lines, plan, PlanState::Unknown, health, &Value::Null);
            }
            let confirm = end_plan(executor, "confirm", plan);
            if effect(&confirm) != Effect::Done {
                // The timer on the target can still reverse the step.
                state = State::Unknown;
            }
            outputs["confirm"] = confirm.outputs();
        }
        lines.write(Line {
            kind: Kind::Outcome,
            action: "apply",
            outputs,
            state: Some(state),
        });
        let end = if state == State::Applied {
            PlanState::Applied
        } else {
            PlanState::Unknown
        };
        table.set_state(&plan.id, end);
        return approve_response(lines, plan, end, health, &Value::Null);
    }
    lines.write(Line {
        kind: Kind::Outcome,
        action: "apply",
        outputs: json!({ "plan_id": plan.id, "apply": apply.outputs(), "health": health }),
        state: Some(State::Failed),
    });
    // No confirm went out, so the guard timer of a plan with a guard delay is still armed.
    let end = run_reverse(plan, plan.guard_delay.is_some(), executor, &mut lines);
    table.set_state(&plan.id, end);
    approve_response(lines, plan, end, health, &Value::Null)
}

/// Runs a reverse of a plan that `Table::start_reverse` moved to running, with `plan` as it
/// was before the move: the intent line, the reverse and the outcome line. It sets the end
/// state of the plan and returns the response.
pub fn reverse(
    table: &Table,
    plan: &Plan,
    executor: &mut dyn Executor,
    write: &mut WriteLine<'_>,
) -> Value {
    let mut lines = Lines {
        write,
        failed: false,
        last: None,
    };
    // A plan in state `unknown` can have no saved state on the target, so a reverse that
    // changes nothing leaves it `unknown` for a `fix_settle` or a later start to settle, not
    // `reverse_failed`.
    let end = run_reverse(plan, plan.state == PlanState::Unknown, executor, &mut lines);
    table.set_state(&plan.id, end);
    lines.response(plan, end, None)
}

/// The intent line, the reverse and the outcome line. The reverse runs even when the intent
/// write fails, because the apply intent authorises it (Record, "Write order"). When the guard
/// timer on the target is still armed, or the plan was `unknown`, a reverse that changed
/// nothing ends `unknown`, because the timer can still reverse the step (CUJ 3) or the target
/// may hold no saved state.
fn run_reverse(
    plan: &Plan,
    timer_armed: bool,
    executor: &mut dyn Executor,
    lines: &mut Lines<'_, '_>,
) -> PlanState {
    lines.write(Line {
        kind: Kind::Intent,
        action: "reverse",
        outputs: plan.json(),
        state: None,
    });
    let reply = end_plan(executor, "reverse", plan);
    let effect = match effect(&reply) {
        Effect::NotChanged if timer_armed => Effect::Unknown,
        effect => effect,
    };
    lines.write(Line {
        kind: Kind::Outcome,
        action: "reverse",
        outputs: json!({ "plan_id": plan.id, "reverse": reply.outputs() }),
        state: Some(outcome_state(effect, State::Reversed)),
    });
    match effect {
        Effect::Done => PlanState::Reversed,
        Effect::NotChanged => PlanState::ReverseFailed,
        Effect::Unknown => PlanState::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::VecDeque;
    use std::fs;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::thread;

    use gateway::config::load_settings;

    const NOW: u64 = 1_000_000;
    const SETTINGS: Settings = Settings {
        guard_delay: 30,
        plan_expiry: 60,
        check_deadline: 900,
    };

    /// The plan of the built-in check `id` for the finding item `key`.
    fn plan_spec(id: &str, key: &str) -> PlanSpec {
        let library = checks::Library::built_in().unwrap();
        let item = checks::FindingItem {
            key: key.to_string(),
            fields: Vec::new(),
        };
        library
            .check(id)
            .unwrap()
            .plan(&item, &checks::PlanInputs::default())
            .unwrap()
    }

    /// The host key fingerprint and the nonce of the test plans.
    fn seal() -> Seal {
        Seal {
            host_key: format!("SHA256:{}", "A".repeat(43)),
            nonce: "0123456789abcdef0123456789abcdef".into(),
        }
    }

    /// A pending plan of the check `id` with this argument on `target`. A check whose read
    /// takes no argument has the fact's name as its item key.
    fn plan_of(id: &str, argument: Option<&str>, target: &str, plan_id: &str) -> Plan {
        let planned = plan_spec(id, argument.unwrap_or("ssh_password_login"));
        Plan::new(
            plan_id.into(),
            target,
            "debian 13",
            id,
            planned,
            argument,
            SETTINGS,
            NOW,
            &seal(),
        )
        .unwrap()
    }

    /// The approval of the tests: a key id, its fingerprint and a signature, which this module
    /// only passes on.
    fn approval() -> Approval {
        Approval {
            signer: Signer {
                key_id: "alice".into(),
                fingerprint: format!("SHA256:{}", "B".repeat(43)),
            },
            signature: "-----BEGIN SSH SIGNATURE-----\nx\n-----END SSH SIGNATURE-----\n".into(),
        }
    }

    fn password_plan(plan_id: &str) -> Plan {
        plan_of("ssh-password-login", None, "web-1", plan_id)
    }

    /// A table that holds `plan` as pending.
    fn table_with(plan: &Plan) -> Table {
        let table = Table::default();
        table
            .reserve(&plan.target, NOW)
            .unwrap()
            .insert(plan.clone())
            .unwrap();
        table
    }

    fn ok() -> Reply {
        Reply::Response(json!({ "ok": true, "error": null }))
    }

    fn error(reason: &str) -> Reply {
        Reply::Response(json!({ "ok": false, "error": reason, "detail": "x" }))
    }

    /// An executor that keeps every request and answers from a queue for each operation, or
    /// `ok` with the kind of the request when the queue is empty.
    #[derive(Default)]
    struct FakeExecutor {
        sent: Vec<Value>,
        replies: HashMap<String, VecDeque<Reply>>,
    }

    impl FakeExecutor {
        fn answer(mut self, op: &str, reply: Reply) -> Self {
            self.replies.entry(op.into()).or_default().push_back(reply);
            self
        }

        fn ops(&self) -> Vec<&str> {
            self.sent
                .iter()
                .map(|r| r["op"].as_str().unwrap())
                .collect()
        }
    }

    impl Executor for FakeExecutor {
        fn send(&mut self, request: &Value) -> Reply {
            self.sent.push(request.clone());
            let op = request["op"].as_str().unwrap().to_string();
            self.replies
                .get_mut(&op)
                .and_then(VecDeque::pop_front)
                .unwrap_or_else(|| {
                    let kind = request.get("kind");
                    Reply::Response(json!({ "ok": true, "error": null, "kind": kind }))
                })
        }
    }

    /// Health checks that pass, apart from the ones named to fail.
    #[derive(Default)]
    struct FakeHealth {
        fail: Vec<HealthSpec>,
        ran: Vec<HealthSpec>,
    }

    impl HealthChecks for FakeHealth {
        fn run(&mut self, check: &HealthSpec) -> Outcome {
            self.ran.push(check.clone());
            let passed = !self.fail.contains(check);
            Outcome {
                passed,
                reason: (!passed).then_some("connect_failed"),
                detail: "fake".into(),
                item: None,
                after: None,
            }
        }
    }

    /// A record that keeps its lines and fails the write with this index, from 0.
    struct Record {
        lines: Vec<Line>,
        fail: Option<usize>,
        writes: usize,
    }

    impl Record {
        fn new(fail: Option<usize>) -> Record {
            Record {
                lines: Vec::new(),
                fail,
                writes: 0,
            }
        }

        fn write(&mut self, line: Line) -> Option<String> {
            let n = self.writes;
            self.writes += 1;
            if self.fail == Some(n) {
                return None;
            }
            self.lines.push(line);
            Some(format!("fp{n}"))
        }

        /// Each line as kind, action and state.
        fn shape(&self) -> Vec<(&str, &str, Option<&str>)> {
            self.lines
                .iter()
                .map(|l| (l.kind.name(), l.action, l.state.map(State::name)))
                .collect()
        }
    }

    /// A settlement with this result: the nonce, the reply of the `cancel`, `pending` and the
    /// reason, as `recover::settle` gives them.
    fn settled(nonce: Value, cancel: Value, pending: Value, reason: Value) -> Settled {
        Settled {
            settled: reason.is_null() && pending == json!([]),
            outputs: json!({
                "nonce": nonce,
                "cancel": cancel,
                "pending": pending,
                "reason": reason,
            }),
        }
    }

    /// The settlement of a block that is used up while the target lists no plan.
    fn used_up() -> Settled {
        settled(json!("used"), ok().outputs(), json!([]), Value::Null)
    }

    /// The settlement of a run that must not ask for one.
    fn no_settlement(_plan: &Plan, _signature: &str) -> Settled {
        panic!("a settlement ran");
    }

    fn run_approve(
        table: &Table,
        plan: &Plan,
        executor: &mut dyn Executor,
        health: &mut FakeHealth,
        record: &mut Record,
    ) -> Value {
        run_approve_with(table, plan, executor, health, &mut no_settlement, record)
    }

    fn run_approve_with(
        table: &Table,
        plan: &Plan,
        executor: &mut dyn Executor,
        health: &mut FakeHealth,
        settle: &mut SettleFailed<'_>,
        record: &mut Record,
    ) -> Value {
        let plan = table.start_approve(&plan.id, NOW, None).unwrap();
        approve(
            table,
            &plan,
            &approval(),
            executor,
            health,
            settle,
            &mut |l| record.write(l),
        )
    }

    fn run_reverse(
        table: &Table,
        id: &str,
        executor: &mut FakeExecutor,
        record: &mut Record,
    ) -> Value {
        let plan = table.start_reverse(id, NOW).unwrap();
        reverse(table, &plan, executor, &mut |l| record.write(l))
    }

    fn state(table: &Table, id: &str) -> PlanState {
        table.get(id).unwrap().state
    }

    #[test]
    fn a_plan_id_has_the_form_of_the_helper() {
        let valid = |s: &str| {
            let b = s.as_bytes();
            !b.is_empty()
                && b.len() <= 64
                && (b[0].is_ascii_alphabetic() || b[0] == b'_')
                && b.iter()
                    .all(|&c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
        };
        assert_eq!(
            plan_id_from([0, 1, 2, 0xab, 0xcd, 0xef, 0x10, 0xff]),
            "p000102abcdef10ff"
        );
        let id = new_plan_id().unwrap();
        assert_eq!(id.len(), 17, "{id}");
        assert!(
            id[1..]
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        );
        assert!(valid(&id), "{id}");
        assert_ne!(new_plan_id().unwrap(), id);
    }

    #[test]
    fn the_plan_shows_its_step_and_health() {
        let plan = plan_of("management-port-public", Some("8080"), "web-1", "p1");
        let shown = plan.json();
        assert_eq!(shown["step"], "firewall_restrict_port");
        assert_eq!(
            shown["params"],
            json!(["8080", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fd00::/8"])
        );
        assert_eq!(shown["reachability_affecting"], true);
        assert_eq!(shown["guard_delay"], 30);
        assert_eq!(
            shown["health"],
            json!([
                { "health": "ssh_reconnect", "argument": null },
                { "health": "tcp_connect", "argument": "8080" },
            ])
        );
        assert_eq!(shown["expires"], crate::rfc3339(NOW + 60));
        let lock = plan_of("default-account-unlocked", Some("guest"), "web-1", "p2").json();
        assert_eq!(lock["guard_delay"], Value::Null);
        assert_eq!(lock["reachability_affecting"], false);
        assert_eq!(lock["params"], json!(["guest"]));
    }

    #[test]
    fn a_second_plan_of_a_busy_target_is_refused() {
        let table = Table::default();
        let reservation = table.reserve("web-1", NOW).unwrap();
        assert_eq!(table.reserve("web-1", NOW).err(), Some("target_busy"));
        assert!(table.reserve("web-2", NOW).is_ok());
        drop(reservation);
        // A dropped reservation frees the target.
        let reservation = table.reserve("web-1", NOW).unwrap();
        reservation.insert(password_plan("p1")).unwrap();
        assert_eq!(table.reserve("web-1", NOW).err(), Some("target_busy"));
        assert_eq!(state(&table, "p1"), PlanState::Pending);
    }

    #[test]
    fn an_expired_plan_frees_its_target() {
        let plan = password_plan("p1");
        let table = table_with(&plan);
        let later = NOW + 60;
        assert!(table.reserve("web-1", later - 1).is_err());
        assert!(table.check_approve("p1", later - 1).is_ok());
        assert!(table.reserve("web-1", later).is_ok());
        assert_eq!(table.check_approve("p1", later).err(), Some("plan_expired"));
        assert!(table.get("p1").is_none());
        assert_eq!(table.check_approve("p1", later).err(), Some("unknown_plan"));
    }

    #[test]
    fn the_end_state_decides_whether_the_target_stays_busy() {
        for (end, busy) in [
            (PlanState::Running, true),
            (PlanState::Unknown, true),
            (PlanState::ReverseFailed, true),
            (PlanState::Applied, false),
            (PlanState::Reversed, false),
            (PlanState::Failed, false),
        ] {
            let table = table_with(&password_plan("p1"));
            table.set_state("p1", end);
            // Long after the expiry, so only the state counts.
            let later = NOW + 1_000;
            assert_eq!(table.reserve("web-1", later).is_err(), busy, "{end:?}");
        }
    }

    #[test]
    fn a_plan_is_approved_once() {
        let table = table_with(&password_plan("p1"));
        assert!(table.start_approve("p1", NOW, None).is_ok());
        assert_eq!(
            table.start_approve("p1", NOW, None).err(),
            Some("plan_not_pending")
        );
        assert_eq!(
            table.check_approve("p1", NOW).err(),
            Some("plan_not_pending")
        );
        assert_eq!(table.check_approve("p2", NOW).err(), Some("unknown_plan"));
    }

    /// Two threads ask at the same time, many times, so a check and a move in two holds of the lock
    /// would let both through.
    #[test]
    fn a_decline_and_an_approval_at_once_never_both_get_the_plan() {
        for _ in 0..500 {
            let table = table_with(&password_plan("p1"));
            let start = std::sync::Barrier::new(2);
            let (approved, declined) = thread::scope(|s| {
                let approval = s.spawn(|| {
                    start.wait();
                    table.start_approve("p1", NOW, None)
                });
                start.wait();
                let declined = table.start_decline("p1", NOW);
                (approval.join().unwrap(), declined)
            });
            let (end, loser) = match (approved, declined) {
                (Ok(_), Err(reason)) => (PlanState::Running, reason),
                (Err(reason), Ok(_)) => (PlanState::Declining, reason),
                both => panic!("{both:?}"),
            };
            assert_eq!(loser, "plan_not_pending");
            assert_eq!(state(&table, "p1"), end);
        }
    }

    /// During the write, the plan can become pending again, so its target takes no other work. The plan
    /// that a request needs beside it comes from a start of the gateway.
    #[test]
    fn a_decline_keeps_its_target_busy_until_its_line_is_written() {
        let digest = "a".repeat(64);
        for (other, writes) in [
            (None, false),
            (None, true),
            (Some(PlanState::Applied), false),
            (Some(PlanState::Unknown), false),
        ] {
            let table = table_with(&password_plan("p1"));
            if let Some(other) = other {
                put(&table, "p2", "web-1", other);
            }
            let plan = table.start_decline("p1", NOW).unwrap();
            let response = decline(&table, &plan, &digest, &mut |line| {
                assert_eq!(state(&table, "p1"), PlanState::Declining);
                assert_eq!(
                    table.start_decline("p1", NOW).err(),
                    Some("plan_not_pending")
                );
                let refused = match other {
                    None => table.reserve("web-1", NOW).err(),
                    Some(PlanState::Applied) => table.check_reverse("p2", NOW).err(),
                    Some(_) => match table.start_settle("web-1", NOW, Instant::now()) {
                        SettleStart::Refused(reason, None) => Some(reason),
                        _ => None,
                    },
                };
                assert_eq!(refused, Some("target_busy"), "{other:?}");
                assert_eq!((line.kind, line.action), (Kind::Decline, "fix_decline"));
                assert_eq!(line.outputs["commands_sha256"], digest);
                writes.then(|| "f".repeat(64))
            });
            if writes {
                assert_eq!(response["state"], "declined");
                assert_eq!(state(&table, "p1"), PlanState::Declined);
                assert_eq!(
                    table.check_approve("p1", NOW).err(),
                    Some("plan_not_pending")
                );
                assert!(table.reserve("web-1", NOW).is_ok());
            } else {
                assert_eq!(response, json!({ "ok": false, "error": "record_failed" }));
                assert!(table.check_approve("p1", NOW).is_ok(), "{other:?}");
            }
        }
    }

    #[test]
    fn a_refusal_after_the_plan_checks_leaves_the_plan_pending() {
        // `main.rs` refuses `scope_file_invalid`, `not_in_scope` and `read_key_invalid`
        // between `check_approve` and `start_approve`.
        let table = table_with(&password_plan("p1"));
        assert!(table.check_approve("p1", NOW).is_ok());
        assert_eq!(state(&table, "p1"), PlanState::Pending);
        assert_eq!(
            table.start_approve("p1", NOW, None).unwrap().state,
            PlanState::Running
        );
    }

    #[test]
    fn at_most_eight_plans_run_at_once() {
        let table = Table::default();
        for n in 0..=MAX_RUNNING {
            let plan = plan_of(
                "ssh-password-login",
                None,
                &format!("web-{n}"),
                &format!("p{n}"),
            );
            table
                .reserve(&plan.target, NOW)
                .unwrap()
                .insert(plan)
                .unwrap();
        }
        for n in 0..MAX_RUNNING {
            assert!(table.start_approve(&format!("p{n}"), NOW, None).is_ok());
        }
        let last = format!("p{MAX_RUNNING}");
        assert_eq!(
            table.start_approve(&last, NOW, None).err(),
            Some("executor_busy")
        );
        // The refusal leaves the plan pending, and an unknown plan is still `unknown_plan`.
        assert_eq!(state(&table, &last), PlanState::Pending);
        assert_eq!(
            table.start_approve("p99", NOW, None).err(),
            Some("unknown_plan")
        );
        table.set_state(&last, PlanState::Applied);
        assert_eq!(table.start_reverse(&last, NOW).err(), Some("executor_busy"));
        assert_eq!(state(&table, &last), PlanState::Applied);
        // A run that ends makes room.
        table.set_state("p0", PlanState::Applied);
        assert!(table.start_reverse(&last, NOW).is_ok());
    }

    #[test]
    fn a_plan_is_reversed_once_and_its_target_is_busy_meanwhile() {
        let table = table_with(&password_plan("p1"));
        assert_eq!(
            table.check_reverse("p1", NOW).err(),
            Some("plan_not_applied")
        );
        table.set_state("p1", PlanState::Applied);
        assert!(table.check_reverse("p1", NOW).is_ok());
        assert!(table.start_reverse("p1", NOW).is_ok());
        assert_eq!(
            table.start_reverse("p1", NOW).err(),
            Some("plan_not_applied")
        );
        assert_eq!(table.reserve("web-1", NOW).err(), Some("target_busy"));
        table.set_state("p1", PlanState::Reversed);
        assert!(table.reserve("web-1", NOW).is_ok());
    }

    #[test]
    fn a_reverse_waits_for_another_plan_of_the_target() {
        let table = table_with(&password_plan("p1"));
        table.set_state("p1", PlanState::Applied);
        table
            .reserve("web-1", NOW)
            .unwrap()
            .insert(plan_of(
                "default-account-unlocked",
                Some("guest"),
                "web-1",
                "p2",
            ))
            .unwrap();
        assert_eq!(table.check_reverse("p1", NOW).err(), Some("target_busy"));
        table.set_state("p2", PlanState::Failed);
        assert!(table.check_reverse("p1", NOW).is_ok());
    }

    #[test]
    fn a_failed_intent_write_sends_nothing() {
        let plan = password_plan("p1");
        let table = table_with(&plan);
        let mut executor = FakeExecutor::default();
        let mut health = FakeHealth::default();
        // Write 0 is the approval, write 1 the intent.
        let mut record = Record::new(Some(1));
        let response = run_approve(&table, &plan, &mut executor, &mut health, &mut record);
        assert_eq!(response, json!({ "ok": false, "error": "record_failed" }));
        assert!(executor.sent.is_empty());
        assert_eq!(record.shape(), [("approval", "fix_approve", None)]);
        assert_eq!(state(&table, "p1"), PlanState::Pending);

        let mut record = Record::new(Some(0));
        run_approve(&table, &plan, &mut executor, &mut health, &mut record);
        assert!(executor.sent.is_empty());
        assert!(record.lines.is_empty());
        assert_eq!(state(&table, "p1"), PlanState::Pending);
    }

    #[test]
    fn a_failed_write_after_the_intent_answers_with_the_end_state() {
        let plan = password_plan("p1");
        let table = table_with(&plan);
        let mut executor = FakeExecutor::default();
        let mut record = Record::new(Some(2));
        let response = run_approve(
            &table,
            &plan,
            &mut executor,
            &mut FakeHealth::default(),
            &mut record,
        );
        assert_eq!(
            response,
            json!({ "ok": false, "error": "record_failed", "plan_id": "p1", "state": "applied" })
        );
        assert_eq!(executor.ops(), ["apply", "confirm"]);
        assert_eq!(state(&table, "p1"), PlanState::Applied);
    }

    #[test]
    fn passed_health_checks_confirm_with_the_guard_delay_of_the_plan() {
        let dir = std::env::temp_dir().join(format!("gwf-{}-guard", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let config = dir.join("config.toml");
        fs::write(
            &config,
            "guard_delay_seconds = 45\nplan_expiry_seconds = 60\n",
        )
        .unwrap();
        let settings = load_settings(&config).unwrap();
        let planned = plan_spec("management-port-public", "8080");
        let plan = Plan::new(
            "p1".into(),
            "web-1",
            "debian 13",
            "management-port-public",
            planned,
            Some("8080"),
            settings,
            NOW,
            &seal(),
        )
        .unwrap();
        // An edit between the plan and the approval does not change the plan.
        fs::write(
            &config,
            "guard_delay_seconds = 600\nplan_expiry_seconds = 60\n",
        )
        .unwrap();
        fs::remove_dir_all(&dir).unwrap();

        let table = table_with(&plan);
        let mut executor = FakeExecutor::default();
        let mut health = FakeHealth::default();
        let mut record = Record::new(None);
        let response = run_approve(&table, &plan, &mut executor, &mut health, &mut record);
        assert_eq!(executor.ops(), ["apply", "confirm"]);
        assert_eq!(
            executor.sent[0],
            json!({
                "op": "apply",
                "target": "web-1",
                "plan_id": "p1",
                "step": "firewall_restrict_port",
                "params": ["8080", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fd00::/8"],
                "guard_delay": 45,
                "block": plan.block_text(),
                "signature": approval().signature,
            })
        );
        // The block is the one that the plan was made with, and names the same change.
        let block = protocol::plan_block::PlanBlock::parse(&plan.block).unwrap();
        assert_eq!(block.target, "web-1");
        assert_eq!(block.plan_id, "p1");
        assert_eq!(block.finding.to_string(), "management-port-public 8080");
        assert_eq!(block.step, StepType::FirewallRestrictPort);
        assert_eq!(block.args, plan.params);
        assert_eq!(block.guard, Some(45));
        let recipe = checksum_of(block.step, &plan.params, "p1", Some(45), Family::Debian);
        assert_eq!(Some(block.recipe), recipe);
        // A plan for a target of the other family has the recipe that its helper carries out.
        let red_hat = Plan::new(
            "p2".into(),
            "web-2",
            "rocky 9.9",
            "ssh-password-login",
            plan_spec("ssh-password-login", "ssh_password_login"),
            None,
            settings,
            NOW,
            &seal(),
        )
        .unwrap();
        let sum = |family| checksum_of(red_hat.step, &[], "p2", Some(45), family);
        let made = protocol::plan_block::PlanBlock::parse(&red_hat.block).unwrap();
        assert_eq!(Some(made.recipe), sum(Family::RedHat));
        assert_eq!(block.not_after, NOW + 60);
        assert_eq!(block.host_key, seal().host_key);
        assert_eq!(block.nonce, seal().nonce);
        // The approval line names the key and keeps the signature.
        let approved = &record.lines[0].outputs;
        assert_eq!(approved["plan_id"], "p1");
        assert_eq!(approved["key_id"], "alice");
        assert_eq!(approved["key_fingerprint"], approval().signer.fingerprint);
        assert_eq!(approved["signature"], approval().signature);
        assert_eq!(approved["block"], plan.block_text().unwrap());
        assert_eq!(approved["block_sha256"], sha256_hex(&plan.block));
        assert_eq!(approved["block_sha256"].as_str().unwrap().len(), 64);
        assert_eq!(
            executor.sent[1],
            json!({ "op": "confirm", "target": "web-1", "plan_id": "p1", "kind": "firewall" })
        );
        assert_eq!(
            health.ran,
            [
                HealthSpec::SshReconnect,
                HealthSpec::TcpConnect { port: 8080 }
            ]
        );
        assert_eq!(
            record.shape(),
            [
                ("approval", "fix_approve", None),
                ("intent", "apply", None),
                ("outcome", "apply", Some("applied")),
            ]
        );
        assert_eq!(record.lines[1].outputs, plan.json());
        let outcome = &record.lines[2].outputs;
        assert_eq!(outcome["plan_id"], "p1");
        assert_eq!(outcome["apply"]["ok"], true);
        assert_eq!(outcome["confirm"]["ok"], true);
        assert_eq!(outcome["health"].as_array().unwrap().len(), 2);
        assert_eq!(response["ok"], true);
        assert_eq!(response["state"], "applied");
        assert_eq!(response["target"], "web-1");
        assert_eq!(response["fingerprint"], "fp2");
        assert_eq!(response["health"], outcome["health"]);
        assert_eq!(state(&table, "p1"), PlanState::Applied);
    }

    #[test]
    fn an_account_lock_has_no_guard_delay_and_no_confirm() {
        let plan = plan_of("default-account-unlocked", Some("guest"), "web-1", "p1");
        let table = table_with(&plan);
        let mut executor = FakeExecutor::default();
        let mut record = Record::new(None);
        let response = run_approve(
            &table,
            &plan,
            &mut executor,
            &mut FakeHealth::default(),
            &mut record,
        );
        assert_eq!(executor.ops(), ["apply"]);
        assert_eq!(executor.sent[0]["guard_delay"], Value::Null);
        assert_eq!(response["state"], "applied");
        assert!(record.lines[2].outputs.get("confirm").is_none());
    }

    #[test]
    fn a_failed_confirm_ends_unknown_and_keeps_the_target_busy() {
        let plan = password_plan("p1");
        let table = table_with(&plan);
        let mut executor = FakeExecutor::default().answer("confirm", error("no_result"));
        let mut record = Record::new(None);
        let response = run_approve(
            &table,
            &plan,
            &mut executor,
            &mut FakeHealth::default(),
            &mut record,
        );
        assert_eq!(response["state"], "unknown");
        assert_eq!(response["wait_until"], WAIT_UNTIL);
        assert!(response.get("reason").is_none());
        assert_eq!(record.lines[2].state, Some(State::Unknown));
        assert_eq!(
            table.reserve("web-1", NOW + 1_000).err(),
            Some("target_busy")
        );
    }

    /// The fault: an `ok` for a fix of another kind, or of an executor that names no kind, counts, so
    /// the gateway shows a fix as applied or reversed that nobody confirmed or reversed.
    #[test]
    fn an_ok_for_another_kind_ends_no_plan() {
        let other = Reply::Response(json!({ "ok": true, "error": null, "kind": "account" }));
        for answer in [ok(), other] {
            for op in ["confirm", "reverse"] {
                let plan = password_plan("p1");
                let mut executor = FakeExecutor::default().answer(op, answer.clone());
                let mut record = Record::new(None);
                let response = if op == "confirm" {
                    let table = table_with(&plan);
                    let mut health = FakeHealth::default();
                    run_approve(&table, &plan, &mut executor, &mut health, &mut record)
                } else {
                    let table = Table::default();
                    table.restore(plan, PlanState::Applied);
                    run_reverse(&table, "p1", &mut executor, &mut record)
                };
                assert_eq!(response["state"], "unknown", "{op} {answer:?}");
                let last = record.lines.last().unwrap();
                assert_eq!(last.state, Some(State::Unknown), "{op}");
                assert_eq!(last.outputs[op]["error"], "kind_mismatch", "{op}");
            }
        }
    }

    #[test]
    fn a_failed_health_check_reverses() {
        let plan = plan_of("management-port-public", Some("8080"), "web-1", "p1");
        let table = table_with(&plan);
        let mut executor = FakeExecutor::default();
        let mut health = FakeHealth {
            fail: vec![HealthSpec::SshReconnect],
            ran: Vec::new(),
        };
        let mut record = Record::new(None);
        let response = run_approve(&table, &plan, &mut executor, &mut health, &mut record);
        assert_eq!(executor.ops(), ["apply", "reverse"]);
        assert_eq!(
            executor.sent[1],
            json!({ "op": "reverse", "target": "web-1", "plan_id": "p1", "kind": "firewall" })
        );
        // The first failed check stops the checks after it.
        assert_eq!(health.ran, [HealthSpec::SshReconnect]);
        assert_eq!(
            record.shape(),
            [
                ("approval", "fix_approve", None),
                ("intent", "apply", None),
                ("outcome", "apply", Some("failed")),
                ("intent", "reverse", None),
                ("outcome", "reverse", Some("reversed")),
            ]
        );
        assert_eq!(record.lines[2].outputs["health"][0]["passed"], false);
        assert_eq!(record.lines[4].outputs["reverse"]["ok"], true);
        assert_eq!(response["ok"], true);
        assert_eq!(response["state"], "reversed");
        assert_eq!(response["health"].as_array().unwrap().len(), 1);
        assert_eq!(state(&table, "p1"), PlanState::Reversed);
        assert!(table.reserve("web-1", NOW).is_ok());
    }

    /// A plan with each comparing check. No step that the helper performs has them, so the test puts
    /// them in a plan of another step.
    fn comparing_plan(plan_id: &str) -> Plan {
        let mut plan = password_plan(plan_id);
        plan.health = vec![
            HealthSpec::SshReconnect,
            HealthSpec::PortsUnchanged {
                expected_closed: vec![631],
            },
            HealthSpec::UnitsUnchanged {
                expected_stopped: vec!["cups.service".into()],
            },
            HealthSpec::FactValue {
                read: unit_read("rsyslog.service"),
                expected: Some(vec!["enabled active".into(), "static active".into()]),
            },
            HealthSpec::FactValue {
                read: unit_read("auditd.service"),
                expected: None,
            },
        ];
        plan
    }

    fn unit_read(unit: &str) -> ReadKey {
        ReadKey {
            fact: Fact::Unit,
            words: vec![unit.to_string()],
        }
    }

    fn before(value: &str) -> Before {
        Before::of(&[(unit_read("auditd.service"), value)], &[80, 443])
    }

    /// Health checks with a set outcome each, and the pass `fake` after the last.
    struct Outcomes(VecDeque<Outcome>);

    impl HealthChecks for Outcomes {
        fn run(&mut self, _check: &HealthSpec) -> Outcome {
            self.0.pop_front().unwrap_or(Outcome {
                passed: true,
                reason: None,
                detail: "fake".into(),
                item: None,
                after: None,
            })
        }
    }

    #[test]
    fn a_plan_with_comparing_checks_reads_back() {
        let plan = comparing_plan("p1");
        let mut shown = plan.json();
        assert!(shown.get("before").is_none());
        assert_eq!(
            shown["health"],
            json!([
                { "health": "ssh_reconnect", "argument": null },
                { "health": "ports_unchanged", "argument": null, "expected_closed": [631] },
                { "health": "units_unchanged", "argument": null, "expected_stopped": ["cups.service"] },
                {
                    "health": "fact_value",
                    "argument": "unit rsyslog.service",
                    "expected": ["enabled active", "static active"],
                },
                { "health": "fact_value", "argument": "unit auditd.service", "expected": null },
            ])
        );
        let read = |shown: &Value| Plan::from_json("web-1", shown);
        let restored = read(&shown).unwrap();
        assert_eq!(restored.health, plan.health);
        // A line with the state from before the step reads back without it.
        let with_before = Plan {
            before: Some(before("enabled active")),
            ..plan.clone()
        };
        shown = with_before.json();
        assert_eq!(shown["before"], before("enabled active").json());
        assert_eq!(read(&shown), Some(restored));
        // A line of an earlier version, whose checks have only a name and an argument.
        let today = plan_of("management-port-public", Some("8080"), "web-1", "p2");
        assert_eq!(read(&today.json()).unwrap().health, today.health);
        for (entry, key, value) in [
            (1, "expected_closed", json!([65536])),
            (1, "expected_closed", json!(null)),
            (1, "argument", json!("80")),
            (2, "expected_stopped", json!([1])),
            (3, "expected", json!("enabled active")),
            (3, "argument", json!("unit")),
            (3, "argument", json!("no_fact")),
            (3, "argument", json!(null)),
            (0, "health", json!("http_get")),
        ] {
            let mut shown = plan.json();
            shown["health"][entry][key] = value;
            assert_eq!(read(&shown), None, "{shown}");
        }
    }

    #[test]
    fn a_failed_comparing_check_reverses_and_the_record_holds_both_states() {
        let plan = comparing_plan("p1");
        let table = table_with(&plan);
        let mut executor = FakeExecutor::default();
        let mut record = Record::new(None);
        let state = before("enabled active");
        let running = table.start_approve("p1", NOW, Some(state.clone())).unwrap();
        let mut health = Outcomes(VecDeque::from([
            Outcome {
                passed: true,
                reason: None,
                detail: "fake".into(),
                item: None,
                after: None,
            },
            Outcome {
                item: Some("tcp/443".into()),
                after: Some(json!({ "accepted_ports": [80] })),
                ..Outcome::fail("port_lost", "x".into())
            },
        ]));
        let response = approve(
            &table,
            &running,
            &approval(),
            &mut executor,
            &mut health,
            &mut no_settlement,
            &mut |l| record.write(l),
        );
        assert_eq!(executor.ops(), ["apply", "reverse"]);
        assert_eq!(response["state"], "reversed");
        // The approval, the apply intent and the reverse intent hold the state before the step.
        for line in [0, 1, 3] {
            assert_eq!(record.lines[line].outputs["before"], state.json(), "{line}");
        }
        assert_eq!(state.json()["accepted_ports"], json!([80, 443]));
        assert_eq!(state.json()["reads"][0]["value"], "enabled active");
        let outcome = &record.lines[2].outputs["health"];
        assert_eq!(outcome.as_array().unwrap().len(), 2);
        assert_eq!(outcome[0]["item"], Value::Null);
        assert!(outcome[0].get("after").is_none());
        assert_eq!(outcome[1]["health"], "ports_unchanged");
        assert_eq!(outcome[1]["reason"], "port_lost");
        assert_eq!(outcome[1]["item"], "tcp/443");
        assert_eq!(outcome[1]["after"], json!({ "accepted_ports": [80] }));
        assert_eq!(&response["health"], outcome);
    }

    #[test]
    fn a_stop_between_comparing_checks_ends_unknown() {
        /// Checks that pass, the second of which meets a stop.
        struct StopAtSecond<'a>(&'a Table, usize);
        impl HealthChecks for StopAtSecond<'_> {
            fn run(&mut self, check: &HealthSpec) -> Outcome {
                self.1 += 1;
                if self.1 == 2 {
                    self.0.stop();
                }
                Outcomes(VecDeque::new()).run(check)
            }
        }
        let table = table_with(&comparing_plan("p1"));
        let state = before("enabled active");
        let running = table.start_approve("p1", NOW, Some(state)).unwrap();
        let mut executor = FakeExecutor::default();
        let mut record = Record::new(None);
        let response = approve(
            &table,
            &running,
            &approval(),
            &mut executor,
            &mut StopAtSecond(&table, 0),
            &mut no_settlement,
            &mut |l| record.write(l),
        );
        assert_eq!(executor.ops(), ["apply"]);
        assert_eq!(response["state"], "unknown");
        assert_eq!(response["health"].as_array().unwrap().len(), 2);
        assert_eq!(record.lines[2].outputs["stopped"], true);
    }

    #[test]
    fn a_refused_start_keeps_no_state_from_before_the_step() {
        let state = || Some(before("enabled active"));
        let kept = |table: &Table, id: &str| table.get(id).unwrap().before;
        let table = table_with(&comparing_plan("p1"));
        table.stop();
        assert_eq!(
            table.start_approve("p1", NOW, state()).err(),
            Some("stopped")
        );
        assert_eq!(kept(&table, "p1"), None);
        table.resume();
        // The first of two approvals starts the plan, and the state of the second is dropped.
        let first = table.start_approve("p1", NOW, state()).unwrap();
        assert_eq!(first.before, state());
        let second = Some(before("enabled inactive"));
        assert_eq!(
            table.start_approve("p1", NOW, second).err(),
            Some("plan_not_pending")
        );
        assert_eq!(kept(&table, "p1"), state());
        // After a failed record write, the next approval replaces the state.
        table.set_state("p1", PlanState::Pending);
        let again = Some(before("static active"));
        let plan = table.start_approve("p1", NOW, again.clone()).unwrap();
        assert_eq!(plan.before, again);

        let table = table_with(&comparing_plan("p1"));
        let refused = table.start_approve("p1", NOW + 60, state());
        assert_eq!(refused.err(), Some("plan_expired"));
        assert!(table.get("p1").is_none());

        let table = table_with(&comparing_plan("p1"));
        for n in 0..MAX_RUNNING {
            assert_eq!(table.room_to_run(), Ok(()));
            let mut plan = password_plan(&format!("r{n}"));
            plan.target = format!("db-{n}");
            table.restore(plan, PlanState::Running);
        }
        assert_eq!(table.room_to_run(), Err("executor_busy"));
        let refused = table.start_approve("p1", NOW, state());
        assert_eq!(refused.err(), Some("executor_busy"));
        assert_eq!(kept(&table, "p1"), None);
        assert_eq!(super::tests::state(&table, "p1"), PlanState::Pending);
    }

    /// The claim of a `fix_settle` of `target` at the time `at`.
    fn claim<'a>(table: &'a Table, target: &str, at: Instant) -> Claim<'a> {
        match table.start_settle(target, NOW, at) {
            SettleStart::Claimed(claim) => claim,
            SettleStart::Refused(reason, wait) => panic!("{reason} {wait:?}"),
            SettleStart::Nothing | SettleStart::NoPlan => panic!("nothing to settle"),
        }
    }

    /// The reason and the wait of the refusal of a `fix_settle` of `target` at `now` and `at`.
    fn refusal(
        table: &Table,
        target: &str,
        now: u64,
        at: Instant,
    ) -> (&'static str, Option<Duration>) {
        match table.start_settle(target, now, at) {
            SettleStart::Refused(reason, wait) => (reason, wait),
            SettleStart::Claimed(_) => panic!("claimed"),
            SettleStart::Nothing | SettleStart::NoPlan => panic!("nothing to settle"),
        }
    }

    /// Restores a plan with this id on `target`, as the start does.
    fn put(table: &Table, id: &str, target: &str, state: PlanState) {
        let mut plan = password_plan(id);
        plan.target = target.into();
        table.restore(plan, state);
    }

    /// The outputs of the next line of the claim.
    fn written(claim: &mut Claim) -> Value {
        let mut outputs = Value::Null;
        let line = claim.write(json!({}), |given| {
            outputs = given;
            Some("fp".into())
        });
        assert!(line.is_some());
        outputs
    }

    #[test]
    fn a_settlement_takes_every_unknown_plan_of_a_target_that_is_not_busy() {
        let at = Instant::now();
        let table = Table::default();
        assert!(matches!(
            table.start_settle("web-1", NOW, at),
            SettleStart::NoPlan
        ));
        put(&table, "p1", "web-1", PlanState::Applied);
        put(&table, "p2", "web-1", PlanState::ReverseFailed);
        assert!(matches!(
            table.start_settle("web-1", NOW, at),
            SettleStart::Nothing
        ));
        // A running plan comes before the answer that nothing is unknown.
        put(&table, "p3", "web-1", PlanState::Running);
        assert_eq!(refusal(&table, "web-1", NOW, at), ("target_busy", None));
        put(&table, "p3", "web-1", PlanState::Unknown);

        put(&table, "p4", "web-1", PlanState::Pending);
        assert_eq!(refusal(&table, "web-1", NOW, at), ("target_busy", None));
        put(&table, "p4", "web-1", PlanState::Unknown);
        put(&table, "p5", "web-1", PlanState::Pending);
        // An expired plan that waits for an approval holds nothing.
        put(&table, "u1", "db-1", PlanState::Unknown);
        let expired = NOW + SETTINGS.plan_expiry;
        let SettleStart::Claimed(claimed) = table.start_settle("web-1", expired, at) else {
            panic!("not claimed");
        };
        let ids: Vec<&str> = claimed.plans().iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, ["p3", "p4"]);
        let states = ["p1", "p2", "p3", "p4", "p5", "u1"].map(|id| state(&table, id));
        assert_eq!(
            states,
            [
                PlanState::Applied,
                PlanState::ReverseFailed,
                PlanState::Running,
                PlanState::Running,
                PlanState::Pending,
                PlanState::Unknown,
            ]
        );
        // The claim keeps a second settlement and a reverse out.
        assert_eq!(refusal(&table, "web-1", expired, at), ("target_busy", None));
        assert_eq!(
            table.start_reverse("p3", NOW).err(),
            Some("plan_not_applied")
        );

        // A `fix_plan` of the target that runs.
        let table = Table::default();
        let reserved = table.reserve("web-1", NOW).unwrap();
        put(&table, "p1", "web-1", PlanState::Unknown);
        assert_eq!(refusal(&table, "web-1", NOW, at), ("target_busy", None));
        drop(reserved);
        table.stop();
        claim(&table, "web-1", at);
    }

    #[test]
    fn the_next_settlement_waits_longer_after_each_attempt() {
        let table = Table::default();
        put(&table, "p1", "web-1", PlanState::Unknown);
        put(&table, "p2", "web-2", PlanState::Unknown);
        let mut at = Instant::now();
        for seconds in [10, 20, 40, 80, 160, 300, 300, 300] {
            let wait = Duration::from_secs(seconds);
            let mut attempt = claim(&table, "web-1", at);
            let before = Instant::now();
            attempt.end("p1", PlanState::Unknown);
            let after = Instant::now();
            // Many refusals do not make the wait longer.
            let early = before + wait - Duration::from_nanos(1);
            for _ in 0..3 {
                let (reason, left) = refusal(&table, "web-1", NOW, early);
                assert_eq!(reason, "settle_wait", "{seconds}");
                assert!(left.unwrap() <= after - before + Duration::from_nanos(1));
            }
            at = after + wait;
        }
        // The wait of one target holds no other.
        drop(claim(&table, "web-2", Instant::now()));

        // The wait comes before the limit of the plans that run.
        for n in 0..MAX_RUNNING {
            put(&table, &format!("r{n}"), "db-1", PlanState::Running);
        }
        assert_eq!(
            refusal(&table, "web-1", NOW, Instant::now()).0,
            "settle_wait"
        );
        assert_eq!(refusal(&table, "web-1", NOW, at), ("executor_busy", None));
        assert_eq!(state(&table, "p1"), PlanState::Unknown);
    }

    #[test]
    fn the_first_line_of_an_attempt_has_the_number_of_the_refused_requests() {
        let table = Table::default();
        put(&table, "p1", "web-1", PlanState::Unknown);
        put(&table, "u1", "web-2", PlanState::Unknown);
        let mut at = Instant::now();
        for n in 0..MAX_RUNNING {
            put(&table, &format!("r{n}"), "db-1", PlanState::Running);
        }
        assert_eq!(refusal(&table, "web-1", NOW, at).0, "executor_busy");
        table.set_state("r0", PlanState::Failed);

        let mut attempt = claim(&table, "web-1", at);
        assert_eq!(refusal(&table, "web-1", NOW, at).0, "target_busy");
        // A failed write forgets nothing.
        assert!(attempt.write(json!({}), |_| None).is_none());
        assert_eq!(written(&mut attempt), json!({ "refused_before": 2 }));
        // The next line of the attempt leaves the later refusal to the next attempt.
        assert_eq!(refusal(&table, "web-1", NOW, at).0, "target_busy");
        assert_eq!(written(&mut attempt), json!({}));
        attempt.end("p1", PlanState::Unknown);
        assert_eq!(refusal(&table, "web-1", NOW, at).0, "settle_wait");
        at = Instant::now() + SETTLE_WAITS[0];
        let mut attempt = claim(&table, "web-1", at);
        assert_eq!(written(&mut attempt), json!({ "refused_before": 2 }));
        drop(attempt);
        // The requests for one target are not counted for another.
        assert_eq!(written(&mut claim(&table, "web-2", at)), json!({}));
    }

    #[test]
    fn a_later_plan_meets_no_old_wait_and_no_old_count() {
        // How the last unknown plan ends, and whether the wait and the count then go.
        for (end, by_reverse, gone) in [
            (PlanState::Failed, false, true),
            (PlanState::Reversed, true, true),
            (PlanState::Unknown, true, false),
        ] {
            let table = Table::default();
            put(&table, "p1", "web-1", PlanState::Unknown);
            let now = Instant::now();
            drop(claim(&table, "web-1", now));
            assert_eq!(refusal(&table, "web-1", NOW, now).0, "settle_wait");
            if by_reverse {
                table.start_reverse("p1", NOW).unwrap();
                table.set_state("p1", end);
            } else {
                claim(&table, "web-1", Instant::now() + SETTLE_WAITS[0]).end("p1", end);
            }
            assert_eq!(table.lock().attempts.is_empty(), gone, "{end:?}");
            if !gone {
                assert_eq!(refusal(&table, "web-1", NOW, now).0, "settle_wait");
                continue;
            }
            put(&table, "p2", "web-1", PlanState::Unknown);
            let mut attempt = claim(&table, "web-1", Instant::now());
            assert_eq!(written(&mut attempt), json!({}), "{end:?}");
            attempt.end("p2", PlanState::Unknown);
            claim(&table, "web-1", Instant::now() + SETTLE_WAITS[0]);
        }
    }

    #[test]
    fn a_dropped_claim_gives_each_plan_without_an_end_back() {
        for panics in [false, true] {
            let table = Table::default();
            put(&table, "p1", "web-1", PlanState::Unknown);
            put(&table, "p2", "web-1", PlanState::Unknown);
            let attempt = || {
                let mut attempt = claim(&table, "web-1", Instant::now());
                attempt.end("p1", PlanState::Failed);
                assert!(!panics, "end the attempt for the test");
            };
            let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(attempt));
            assert_eq!(ended.is_err(), panics);
            assert_eq!(state(&table, "p1"), PlanState::Failed);
            assert_eq!(state(&table, "p2"), PlanState::Unknown);
            let (reason, _) = refusal(&table, "web-1", NOW, Instant::now());
            assert_eq!(reason, "settle_wait");
        }
    }

    #[test]
    fn a_failed_reverse_intent_write_still_reverses() {
        let plan = password_plan("p1");
        let table = table_with(&plan);
        let mut executor = FakeExecutor::default();
        let mut health = FakeHealth {
            fail: vec![HealthSpec::SshReconnect],
            ran: Vec::new(),
        };
        // Writes: approval, intent apply, outcome apply, intent reverse (fails), outcome.
        let mut record = Record::new(Some(3));
        let response = run_approve(&table, &plan, &mut executor, &mut health, &mut record);
        assert_eq!(executor.ops(), ["apply", "reverse"]);
        assert_eq!(
            response,
            json!({ "ok": false, "error": "record_failed", "plan_id": "p1", "state": "reversed" })
        );
        assert_eq!(record.lines.last().unwrap().action, "reverse");
    }

    #[test]
    fn an_apply_that_is_not_ok_ends_the_plan() {
        for (reply, end, outcome) in [
            (error("mode_failed_changed"), "unknown", State::Unknown),
            (error("plan_in_use"), "unknown", State::Unknown),
            (error("no_result"), "unknown", State::Unknown),
            (error("something_new"), "unknown", State::Unknown),
            (Reply::NotSent("no socket".into()), "failed", State::Failed),
        ] {
            let in_use = reply == error("plan_in_use");
            let plan = password_plan("p1");
            let table = table_with(&plan);
            let mut executor = FakeExecutor::default().answer("apply", reply);
            let mut health = FakeHealth::default();
            let mut record = Record::new(None);
            let response = run_approve(&table, &plan, &mut executor, &mut health, &mut record);
            assert_eq!(executor.ops(), ["apply"]);
            assert!(health.ran.is_empty());
            assert_eq!(record.lines.len(), 3);
            assert_eq!(record.lines[2].kind, Kind::Outcome);
            assert_eq!(record.lines[2].action, "apply");
            assert_eq!(record.lines[2].state, Some(outcome));
            assert_eq!(response["state"], end);
            assert_eq!(state(&table, "p1").name(), end);
            // No settlement ran, so the line has none of its fields. The response of an `unknown`
            // end says until when to wait.
            let outputs = &record.lines[2].outputs;
            for key in ["nonce", "cancel", "pending"] {
                assert!(outputs.get(key).is_none(), "{outputs}");
            }
            assert!(response.get("cancel_error").is_none(), "{response}");
            let until = (end == "unknown").then_some(WAIT_UNTIL);
            assert_eq!(response["wait_until"].as_str(), until, "{response}");
            // Only `plan_in_use` puts a reason in the outcome and in the response.
            let reason = &record.lines[2].outputs["reason"];
            if in_use {
                assert_eq!(reason, "plan_in_use");
                assert_eq!(response["reason"], "plan_in_use");
            } else {
                assert_eq!(reason, &Value::Null);
                assert!(response.get("reason").is_none(), "{response}");
            }
            if end == "unknown" {
                // The target stays busy, and an approver can reverse the plan.
                assert_eq!(
                    table.reserve("web-1", NOW + 1_000).err(),
                    Some("target_busy")
                );
                assert!(table.check_reverse("p1", NOW).is_ok());
            }
        }
    }

    /// Five minutes after the expiry of the test plans, `NOW` + 60.
    const WAIT_UNTIL: &str = "1970-01-12T13:52:41Z";

    #[test]
    fn a_failed_apply_ends_failed_only_when_its_block_is_used_up() {
        let used = used_up();
        let unused = |cancel: Value| {
            settled(
                json!("unused"),
                cancel,
                Value::Null,
                json!("block_not_used"),
            )
        };
        let failed_read = settled(Value::Null, Value::Null, Value::Null, json!("unreachable"));
        let held = settled(
            json!("held"),
            ok().outputs(),
            Value::Null,
            json!("write_lock_held"),
        );
        let listed = settled(json!("used"), ok().outputs(), json!(["p1"]), Value::Null);
        // The settlement, then `reason` and `cancel_error` of the response.
        let cases = [
            (used, None, None),
            (unused(ok().outputs()), Some("block_not_used"), None),
            (
                unused(error("helper_refused").outputs()),
                Some("block_not_used"),
                Some("helper_refused"),
            ),
            (
                unused(Reply::NotSent("x".into()).outputs()),
                Some("block_not_used"),
                Some("executor_unreachable"),
            ),
            // The executor chooses this text: only the form of a reason goes on.
            (
                unused(json!({ "ok": false, "error": "a\nstate: applied" })),
                Some("block_not_used"),
                Some("bad_response"),
            ),
            (
                unused(json!({ "ok": "yes" })),
                Some("block_not_used"),
                Some("bad_response"),
            ),
            (failed_read, Some("unreachable"), None),
            (held, Some("write_lock_held"), None),
            // The block is used, and the target lists the plan: no reason.
            (listed, None, None),
        ];
        let replies = NOT_CHANGED
            .iter()
            .map(|reason| error(reason))
            .chain([Reply::Lost("no answer".into())]);
        for reply in replies {
            for (answer, reason, cancel_error) in &cases {
                let case = format!("{reply:?} {answer:?}");
                let plan = password_plan("p1");
                let table = table_with(&plan);
                let mut executor = FakeExecutor::default().answer("apply", reply.clone());
                let mut record = Record::new(None);
                let mut calls = Vec::new();
                let mut settle = |plan: &Plan, signature: &str| {
                    calls.push((plan.id.clone(), plan.block.clone(), signature.to_string()));
                    answer.clone()
                };
                let response = run_approve_with(
                    &table,
                    &plan,
                    &mut executor,
                    &mut FakeHealth::default(),
                    &mut settle,
                    &mut record,
                );
                assert_eq!(
                    calls,
                    [("p1".into(), plan.block.clone(), approval().signature)],
                    "{case}"
                );
                assert_eq!(executor.ops(), ["apply"], "{case}");

                // One outcome line, with the four fields of the settlement.
                let end = if answer.settled { "failed" } else { "unknown" };
                assert_eq!(
                    record.shape(),
                    [
                        ("approval", "fix_approve", None),
                        ("intent", "apply", None),
                        ("outcome", "apply", Some(end)),
                    ],
                    "{case}"
                );
                let mut outputs = answer.outputs.clone();
                outputs["plan_id"] = json!("p1");
                outputs["apply"] = reply.outputs();
                outputs["health"] = json!([]);
                assert_eq!(record.lines[2].outputs, outputs, "{case}");

                let mut expected = json!({
                    "ok": true,
                    "plan_id": "p1",
                    "target": "web-1",
                    "state": end,
                    "health": [],
                    "fingerprint": "fp2",
                });
                if end == "unknown" {
                    expected["wait_until"] = json!(WAIT_UNTIL);
                }
                for (key, value) in [("reason", reason), ("cancel_error", cancel_error)] {
                    if let Some(value) = value {
                        expected[key] = json!(value);
                    }
                }
                assert_eq!(response, expected, "{case}");
                assert_eq!(state(&table, "p1").name(), end, "{case}");
                let later = NOW + 1_000;
                assert_eq!(table.reserve("web-1", later).is_ok(), answer.settled);
                assert_eq!(table.check_reverse("p1", NOW).is_ok(), !answer.settled);
            }
        }
    }

    /// The command line reads the same file in its own test, so both sides use one form.
    #[test]
    fn the_response_of_an_unknown_end_is_the_one_that_the_command_line_reads() {
        let file = include_str!("../tests/support/fix_approve_unknown.json");
        let expected: Value = serde_json::from_str(file).unwrap();
        let plan = password_plan("p0123456789abcdef");
        let table = table_with(&plan);
        let mut executor = FakeExecutor::default().answer("apply", error("unreachable"));
        let mut settle = |_: &Plan, _: &str| {
            settled(
                json!("unused"),
                error("helper_checksum_mismatch").outputs(),
                Value::Null,
                json!("block_not_used"),
            )
        };
        let mut response = run_approve_with(
            &table,
            &plan,
            &mut executor,
            &mut FakeHealth::default(),
            &mut settle,
            &mut Record::new(None),
        );
        // The record of these tests gives no real fingerprint.
        response["fingerprint"] = expected["fingerprint"].clone();
        assert_eq!(response, expected);
    }

    #[test]
    fn a_failed_outcome_write_after_the_settlement_answers_with_the_end_state() {
        let open = settled(
            json!("unused"),
            error("busy").outputs(),
            Value::Null,
            json!("block_not_used"),
        );
        for (answer, expected) in [
            (
                used_up(),
                json!({ "ok": false, "error": "record_failed", "plan_id": "p1", "state": "failed" }),
            ),
            (
                open,
                json!({
                    "ok": false,
                    "error": "record_failed",
                    "plan_id": "p1",
                    "state": "unknown",
                    "reason": "block_not_used",
                    "cancel_error": "busy",
                    "wait_until": WAIT_UNTIL,
                }),
            ),
        ] {
            let plan = password_plan("p1");
            let table = table_with(&plan);
            let mut executor = FakeExecutor::default().answer("apply", error("unreachable"));
            let mut record = Record::new(Some(2));
            let response = run_approve_with(
                &table,
                &plan,
                &mut executor,
                &mut FakeHealth::default(),
                &mut |_, _| answer.clone(),
                &mut record,
            );
            assert_eq!(response, expected);
            // The intent stays the last line, so the next start settles the plan.
            assert_eq!(record.shape().last(), Some(&("intent", "apply", None)));
            assert_eq!(state(&table, "p1").name(), expected["state"]);
        }
    }

    #[test]
    fn a_stop_does_not_hold_back_the_settlement_and_the_target_is_busy_meanwhile() {
        let plan = password_plan("p1");
        let table = table_with(&plan);
        let mut executor = StopOnApply {
            inner: FakeExecutor::default().answer("apply", error("unreachable")),
            table: &table,
        };
        let mut record = Record::new(None);
        let mut ran = false;
        let mut settle = |_: &Plan, _: &str| {
            ran = true;
            assert!(table.stopped());
            assert_eq!(state(&table, "p1"), PlanState::Running);
            assert_eq!(table.reserve("web-1", NOW).err(), Some("target_busy"));
            // Another target goes on: no lock of the table is held.
            assert!(table.reserve("web-2", NOW).is_ok());
            used_up()
        };
        let response = run_approve_with(
            &table,
            &plan,
            &mut executor,
            &mut FakeHealth::default(),
            &mut settle,
            &mut record,
        );
        assert!(ran);
        assert_eq!(response["state"], "failed");
        assert!(record.lines[2].outputs.get("stopped").is_none());
    }

    /// Runs an approval with a signature of this size through the real socket client: the state of
    /// the plan, and whether a settlement with this result ran.
    fn approve_at(socket: &Path, signature: usize, answer: &Settled) -> (Value, bool) {
        let plan = password_plan("p1");
        let table = table_with(&plan);
        let running = table.start_approve("p1", NOW, None).unwrap();
        let mut ran = false;
        let approval = Approval {
            signature: "s".repeat(signature),
            ..approval()
        };
        let mut record = Record::new(None);
        let response = approve(
            &table,
            &running,
            &approval,
            &mut SocketExecutor::new(socket),
            &mut FakeHealth::default(),
            &mut |_, _| {
                ran = true;
                answer.clone()
            },
            &mut |l| record.write(l),
        );
        let outputs = &record.lines[2].outputs;
        assert_eq!(outputs.get("nonce").is_some(), ran, "{outputs}");
        let error = if ran {
            "executor_no_response"
        } else {
            "executor_unreachable"
        };
        assert_eq!(outputs["apply"]["error"], error, "{outputs}");
        (response["state"].clone(), ran)
    }

    /// The border between a block that never left the gateway and one that can have.
    #[test]
    fn a_write_that_began_takes_the_settlement_and_an_apply_that_was_not_sent_does_not() {
        let folder = peers::Folder::new("border");
        let socket = folder.path("x.sock");
        let listed = settled(json!("used"), ok().outputs(), json!(["p1"]), Value::Null);
        let held = settled(
            json!("held"),
            ok().outputs(),
            Value::Null,
            json!("write_lock_held"),
        );
        // No socket: not one byte was written.
        assert_eq!(approve_at(&socket, 10, &listed), (json!("failed"), false));

        let answers = [
            (used_up(), "failed"),
            (listed, "unknown"),
            (held, "unknown"),
        ];
        let listener = UnixListener::bind(&socket).unwrap();
        // The executor reads this many bytes, or the whole request, and closes with no answer.
        // A request of 4 MiB fits in no socket buffer, so its write fails after it began.
        for (size, take) in [(4 * 1024 * 1024, Some(1)), (10, None)] {
            for (answer, end) in &answers {
                let state = thread::scope(|scope| {
                    scope.spawn(|| {
                        let (stream, _) = listener.accept().unwrap();
                        match take {
                            Some(n) => (&stream).read_exact(&mut vec![0; n]).unwrap(),
                            None => {
                                let mut line = String::new();
                                BufReader::new(&stream).read_line(&mut line).unwrap();
                                assert!(line.ends_with('\n'));
                            }
                        }
                    });
                    approve_at(&socket, size, answer)
                });
                assert_eq!(state, (json!(end), true), "{size}");
            }
        }

        // An executor that closes at once: the gateway had a connection.
        let state = thread::scope(|scope| {
            scope.spawn(|| drop(listener.accept().unwrap()));
            approve_at(&socket, 10, &answers[1].0)
        });
        assert_eq!(state, (json!("unknown"), true));
    }

    #[test]
    fn a_reverse_that_changes_nothing_keeps_a_plan_in_use_unknown() {
        // A copy of the block claimed the nonce, and its step failed and was restored, so the
        // target holds no saved state for it: the reverse exits 1, and only a `fix_settle` or a
        // start of the gateway settles the plan.
        let plan = password_plan("p1");
        let table = table_with(&plan);
        let mut executor = FakeExecutor::default()
            .answer("apply", error("plan_in_use"))
            .answer("reverse", error("mode_failed"));
        let mut health = FakeHealth::default();
        let mut record = Record::new(None);
        let response = run_approve(&table, &plan, &mut executor, &mut health, &mut record);
        assert_eq!(response["state"], "unknown");

        let mut record = Record::new(None);
        let response = run_reverse(&table, "p1", &mut executor, &mut record);
        assert_eq!(executor.ops(), ["apply", "reverse"]);
        assert_eq!(
            record.shape(),
            [
                ("intent", "reverse", None),
                ("outcome", "reverse", Some("unknown"))
            ]
        );
        assert_eq!(response["state"], "unknown");
        assert_eq!(
            table.reserve("web-1", NOW + 1_000).err(),
            Some("target_busy")
        );
    }

    #[test]
    fn a_failed_reverse_keeps_the_plan_reversible() {
        // An account lock has no guard timer that could reverse the step by itself.
        let plan = plan_of("default-account-unlocked", Some("guest"), "web-1", "p1");
        let table = table_with(&plan);
        let mut executor = FakeExecutor::default().answer("reverse", error("mode_failed"));
        let mut health = FakeHealth {
            fail: vec![HealthSpec::SshReconnect],
            ran: Vec::new(),
        };
        let mut record = Record::new(None);
        let response = run_approve(&table, &plan, &mut executor, &mut health, &mut record);
        assert_eq!(response["state"], "reverse_failed");
        assert_eq!(record.lines[4].action, "reverse");
        assert_eq!(record.lines[4].state, Some(State::Failed));
        assert_eq!(
            table.reserve("web-1", NOW + 1_000).err(),
            Some("target_busy")
        );

        let mut record = Record::new(None);
        let response = run_reverse(&table, "p1", &mut executor, &mut record);
        assert_eq!(executor.ops(), ["apply", "reverse", "reverse"]);
        assert_eq!(
            record.shape(),
            [
                ("intent", "reverse", None),
                ("outcome", "reverse", Some("reversed"))
            ]
        );
        assert_eq!(response["ok"], true);
        assert_eq!(response["state"], "reversed");
        assert!(response.get("health").is_none());
        assert!(table.reserve("web-1", NOW).is_ok());
    }

    #[test]
    fn a_failed_reverse_under_an_armed_guard_timer_ends_unknown() {
        let plan = password_plan("p1");
        let table = table_with(&plan);
        let mut executor = FakeExecutor::default().answer("reverse", error("unreachable"));
        let mut health = FakeHealth {
            fail: vec![HealthSpec::SshReconnect],
            ran: Vec::new(),
        };
        let mut record = Record::new(None);
        let response = run_approve(&table, &plan, &mut executor, &mut health, &mut record);
        assert_eq!(executor.ops(), ["apply", "reverse"]);
        assert_eq!(response["state"], "unknown");
        assert_eq!(record.lines[4].action, "reverse");
        assert_eq!(record.lines[4].state, Some(State::Unknown));
        assert_eq!(
            table.reserve("web-1", NOW + 1_000).err(),
            Some("target_busy")
        );
        // An approver can reverse a plan in state `unknown`.
        assert!(table.check_reverse("p1", NOW).is_ok());
    }

    /// An executor that sets the stop flag when it gets `apply`, as a `stop` that arrives while
    /// the apply runs.
    struct StopOnApply<'a> {
        inner: FakeExecutor,
        table: &'a Table,
    }

    impl Executor for StopOnApply<'_> {
        fn send(&mut self, request: &Value) -> Reply {
            if request["op"] == "apply" {
                self.table.stop();
            }
            self.inner.send(request)
        }
    }

    /// Health checks that set the stop flag and then fail, as a `stop` that arrives while a
    /// health check runs.
    struct StopThenFail<'a> {
        table: &'a Table,
    }

    impl HealthChecks for StopThenFail<'_> {
        fn run(&mut self, _check: &HealthSpec) -> Outcome {
            self.table.stop();
            Outcome::fail("connect_failed", "fake".into())
        }
    }

    #[test]
    fn a_stop_before_the_apply_sends_nothing() {
        let plan = password_plan("p1");
        let table = table_with(&plan);
        let running = table.start_approve("p1", NOW, None).unwrap();
        table.stop();
        let mut executor = FakeExecutor::default();
        let mut health = FakeHealth::default();
        let mut record = Record::new(None);
        let response = approve(
            &table,
            &running,
            &approval(),
            &mut executor,
            &mut health,
            &mut no_settlement,
            &mut |l| record.write(l),
        );
        assert!(executor.sent.is_empty());
        assert!(health.ran.is_empty());
        assert_eq!(
            record.shape(),
            [
                ("approval", "fix_approve", None),
                ("intent", "apply", None),
                ("outcome", "apply", Some("failed")),
            ]
        );
        assert_eq!(record.lines[2].outputs["stopped"], true);
        assert_eq!(response["state"], "failed");
        assert_eq!(state(&table, "p1"), PlanState::Failed);
    }

    #[test]
    fn a_stop_after_the_apply_runs_no_health_check_and_no_confirm() {
        let plan = password_plan("p1");
        let table = table_with(&plan);
        let mut executor = StopOnApply {
            inner: FakeExecutor::default(),
            table: &table,
        };
        let mut health = FakeHealth::default();
        let mut record = Record::new(None);
        let running = table.start_approve("p1", NOW, None).unwrap();
        let response = approve(
            &table,
            &running,
            &approval(),
            &mut executor,
            &mut health,
            &mut no_settlement,
            &mut |l| record.write(l),
        );
        assert_eq!(executor.inner.ops(), ["apply"]);
        assert!(health.ran.is_empty());
        assert_eq!(record.lines[2].action, "apply");
        assert_eq!(record.lines[2].state, Some(State::Unknown));
        assert_eq!(record.lines[2].outputs["stopped"], true);
        assert_eq!(record.lines[2].outputs["apply"]["ok"], true);
        assert_eq!(response["state"], "unknown");
        assert_eq!(response["wait_until"], WAIT_UNTIL);
        assert_eq!(state(&table, "p1"), PlanState::Unknown);
        table.resume();
        assert_eq!(
            table.reserve("web-1", NOW + 1_000).err(),
            Some("target_busy")
        );
    }

    #[test]
    fn a_stop_before_the_confirm_sends_no_confirm() {
        let plan = password_plan("p1");
        let table = table_with(&plan);
        // The one health check of the plan stops the gateway and passes.
        struct StopThenPass<'a>(&'a Table);
        impl HealthChecks for StopThenPass<'_> {
            fn run(&mut self, _check: &HealthSpec) -> Outcome {
                self.0.stop();
                Outcome {
                    passed: true,
                    reason: None,
                    detail: "fake".into(),
                    item: None,
                    after: None,
                }
            }
        }
        let mut executor = FakeExecutor::default();
        let mut record = Record::new(None);
        let running = table.start_approve("p1", NOW, None).unwrap();
        let response = approve(
            &table,
            &running,
            &approval(),
            &mut executor,
            &mut StopThenPass(&table),
            &mut no_settlement,
            &mut |l| record.write(l),
        );
        assert_eq!(executor.ops(), ["apply"]);
        assert_eq!(record.lines[2].state, Some(State::Unknown));
        assert_eq!(
            record.lines[2].outputs["health"].as_array().unwrap().len(),
            1
        );
        assert_eq!(response["state"], "unknown");
    }

    #[test]
    fn a_stop_after_a_failed_health_check_still_reverses() {
        let plan = password_plan("p1");
        let table = table_with(&plan);
        let mut executor = FakeExecutor::default();
        let mut record = Record::new(None);
        let running = table.start_approve("p1", NOW, None).unwrap();
        let response = approve(
            &table,
            &running,
            &approval(),
            &mut executor,
            &mut StopThenFail { table: &table },
            &mut no_settlement,
            &mut |l| record.write(l),
        );
        assert_eq!(executor.ops(), ["apply", "reverse"]);
        assert_eq!(response["state"], "reversed");
        assert!(table.stopped());
    }

    #[test]
    fn a_stopped_table_moves_no_plan_to_running() {
        let table = table_with(&password_plan("p1"));
        table.stop();
        assert_eq!(table.start_approve("p1", NOW, None).err(), Some("stopped"));
        assert_eq!(state(&table, "p1"), PlanState::Pending);
        table.resume();
        assert!(table.start_approve("p1", NOW, None).is_ok());
    }

    #[test]
    fn a_stopped_table_keeps_no_new_plan() {
        let table = Table::default();
        let reservation = table.reserve("web-1", NOW).unwrap();
        table.stop();
        assert_eq!(
            reservation.insert(password_plan("p1")).err(),
            Some("stopped")
        );
        assert!(table.get("p1").is_none());
        // The reservation ended with the refusal.
        table.resume();
        assert!(table.reserve("web-1", NOW).is_ok());
    }

    #[test]
    fn a_plan_in_state_unknown_can_be_reversed() {
        let plan = password_plan("p1");
        let table = Table::default();
        table.restore(plan, PlanState::Unknown);
        assert_eq!(table.reserve("web-1", NOW).err(), Some("target_busy"));
        let mut executor = FakeExecutor::default();
        let mut record = Record::new(None);
        let response = run_reverse(&table, "p1", &mut executor, &mut record);
        assert_eq!(executor.ops(), ["reverse"]);
        assert_eq!(
            record.shape(),
            [
                ("intent", "reverse", None),
                ("outcome", "reverse", Some("reversed"))
            ]
        );
        assert_eq!(response["state"], "reversed");
        assert!(table.reserve("web-1", NOW).is_ok());
    }

    #[test]
    fn a_reverse_of_an_unknown_plan_that_changes_nothing_stays_unknown() {
        // An account lock has no guard timer, so only the state `unknown` makes this `unknown`.
        let plan = plan_of("default-account-unlocked", Some("guest"), "web-1", "p1");
        let table = Table::default();
        table.restore(plan, PlanState::Unknown);
        let mut executor = FakeExecutor::default().answer("reverse", error("mode_failed"));
        let mut record = Record::new(None);
        let response = run_reverse(&table, "p1", &mut executor, &mut record);
        assert_eq!(record.lines[1].state, Some(State::Unknown));
        assert_eq!(response["state"], "unknown");
        assert_eq!(state(&table, "p1"), PlanState::Unknown);
    }

    #[test]
    fn executor_replies_map_to_effects() {
        let not_changed = [
            "busy",
            "line_too_long",
            "malformed_request",
            "unknown_operation",
            "not_allowed",
            "scope_file_invalid",
            "not_in_scope",
            "write_key_invalid",
            "unreachable",
            "auth_refused",
            "host_key_mismatch",
            "cannot_read",
            "helper_failed",
            "helper_checksum_mismatch",
            "helper_refused",
            "mode_failed",
        ];
        for reason in not_changed {
            assert_eq!(effect(&error(reason)), Effect::NotChanged, "{reason}");
        }
        for reason in [
            "mode_failed_changed",
            "plan_in_use",
            "no_result",
            "something_new",
        ] {
            assert_eq!(effect(&error(reason)), Effect::Unknown, "{reason}");
        }
        assert_eq!(effect(&ok()), Effect::Done);
        assert_eq!(effect(&Reply::NotSent("x".into())), Effect::NotChanged);
        assert_eq!(effect(&Reply::Lost("x".into())), Effect::Unknown);
        for value in [json!({}), json!({ "ok": "yes" }), json!({ "ok": false })] {
            assert_eq!(effect(&Reply::Response(value)), Effect::Unknown);
        }
    }

    #[test]
    fn the_socket_executor_reads_one_response() {
        let dir = std::env::temp_dir().join(format!("gwf-{}-sock", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("x.sock");
        let mut executor = SocketExecutor::new(&socket);
        assert_eq!(executor.limit, Duration::from_secs(EXECUTOR_SECONDS));
        assert!(matches!(executor.send(&json!({})), Reply::NotSent(_)));

        let listener = UnixListener::bind(&socket).unwrap();
        let answers: [&[u8]; 4] = [
            b"{\"ok\":true}\n",
            b"[1]\n",
            b"{\"ok\":tr",
            &[b' '; MAX_RESPONSE + 10],
        ];
        let server = thread::spawn(move || {
            let mut requests = Vec::new();
            for answer in answers {
                let (stream, _) = listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                requests.push(line);
                let _ = (&stream).write_all(answer);
            }
            requests
        });
        let request = json!({ "op": "confirm", "target": "web-1", "plan_id": "p1" });
        assert_eq!(
            executor.send(&request),
            Reply::Response(json!({ "ok": true }))
        );
        for _ in 0..3 {
            assert!(matches!(executor.send(&request), Reply::Lost(_)));
        }
        let requests = server.join().unwrap();
        assert_eq!(requests[0], format!("{request}\n"));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Longer than each limit of these tests, and shorter than a call that does not end.
    const SOON: Duration = Duration::from_secs(5);
    const SHORT: Duration = Duration::from_millis(600);

    /// A call that tries the connect once.
    fn call_once(socket: &Path, request: &Value, limit: Duration) -> Reply {
        call(socket, request, limit, Retry::Never)
    }

    #[test]
    fn a_call_sends_its_request_once_and_reads_one_response() {
        let folder = peers::Folder::new("call");
        let socket = folder.path("x.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        // The last peer closes without an answer.
        let answers: [&[u8]; 5] = [
            b"{\"ok\":true}\n",
            b"[1]\n",
            b"{\"ok\":tr",
            &[b' '; MAX_RESPONSE + 10],
            b"",
        ];
        let server = thread::spawn(move || {
            let mut requests = Vec::new();
            for answer in answers {
                let (stream, _) = listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                requests.push(line);
                let _ = (&stream).write_all(answer);
            }
            (listener, requests)
        });
        let request = json!({ "op": "cancel", "target": "web-1", "plan_id": "p1" });
        let mut retry = SOON;
        assert_eq!(
            call(&socket, &request, SOON, Retry::Start(&mut retry)),
            Reply::Response(json!({ "ok": true }))
        );
        for _ in 0..4 {
            let reply = call(&socket, &request, SOON, Retry::Start(&mut retry));
            assert!(matches!(reply, Reply::Lost(_)), "{reply:?}");
        }
        assert_eq!(retry, SOON);
        let (listener, requests) = server.join().unwrap();
        assert_eq!(requests, vec![format!("{request}\n"); 5]);
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            ErrorKind::WouldBlock,
            "a request went out twice"
        );
    }

    #[test]
    fn the_connect_waits_for_a_socket_that_appears_late() {
        let folder = peers::Folder::new("late");
        let socket = folder.path("x.sock");
        // A stale socket file, which refuses connections until the new listener is there.
        drop(UnixListener::bind(&socket).unwrap());
        let late = socket.clone();
        let server = thread::spawn(move || {
            thread::sleep(SHORT);
            fs::remove_file(&late).unwrap();
            thread::sleep(SHORT);
            let (stream, _) = UnixListener::bind(&late).unwrap().accept().unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            (&stream).write_all(b"{\"ok\":true}\n").unwrap();
        });
        let mut retry = Duration::from_secs(10);
        let reply = call(
            &socket,
            &json!({}),
            Duration::from_secs(20),
            Retry::Start(&mut retry),
        );
        assert_eq!(reply, Reply::Response(json!({ "ok": true })));
        assert!(retry <= Duration::from_secs(9), "{retry:?}");
        server.join().unwrap();
    }

    /// The executor binds its socket first and opens its mode after that.
    #[test]
    fn the_connect_waits_for_a_socket_that_opens_late() {
        if nix::unistd::geteuid().is_root() {
            crate::skip::skip("root connects to a socket of any mode");
            return;
        }
        let folder = peers::Folder::new("mode");
        let socket = folder.path("x.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o000)).unwrap();

        // A socket that stays closed ends the wait.
        let mut retry = CONNECT_PAUSE * 3;
        let start = Instant::now();
        let reply = call(&socket, &json!({}), SOON * 2, Retry::Start(&mut retry));
        assert!(matches!(reply, Reply::NotSent(_)), "{reply:?}");
        assert_eq!(retry, Duration::ZERO);
        assert!(start.elapsed() >= CONNECT_PAUSE * 3);
        assert!(start.elapsed() < SOON);

        let late = socket.clone();
        let server = thread::spawn(move || {
            thread::sleep(SHORT);
            fs::set_permissions(&late, fs::Permissions::from_mode(0o666)).unwrap();
            let (stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            (&stream).write_all(b"{\"ok\":true}\n").unwrap();
            line
        });
        let request = json!({ "op": "cancel" });
        let mut retry = Duration::from_secs(10);
        let reply = call(
            &socket,
            &request,
            Duration::from_secs(20),
            Retry::Start(&mut retry),
        );
        assert_eq!(reply, Reply::Response(json!({ "ok": true })));
        assert!(retry < Duration::from_secs(10), "{retry:?}");
        assert_eq!(server.join().unwrap(), format!("{request}\n"));
    }

    #[test]
    fn the_wait_for_a_socket_ends_and_is_shared_by_the_calls() {
        let folder = peers::Folder::new("wait");
        let socket = folder.path("x.sock");
        let mut retry = CONNECT_PAUSE * 3;
        let start = Instant::now();
        let reply = call(&socket, &json!({}), SOON * 2, Retry::Start(&mut retry));
        assert!(matches!(reply, Reply::NotSent(_)), "{reply:?}");
        assert!(start.elapsed() >= CONNECT_PAUSE * 3);
        assert!(start.elapsed() < SOON);
        assert_eq!(retry, Duration::ZERO);
        // The next call tries once.
        let start = Instant::now();
        let reply = call(&socket, &json!({}), SOON, Retry::Start(&mut retry));
        assert!(matches!(reply, Reply::NotSent(_)), "{reply:?}");
        assert!(start.elapsed() < CONNECT_PAUSE);

        // The limit of the call ends the wait too.
        let mut retry = Duration::from_secs(60);
        let start = Instant::now();
        let reply = call(&socket, &json!({}), SHORT, Retry::Start(&mut retry));
        assert!(matches!(reply, Reply::NotSent(_)), "{reply:?}");
        assert!(start.elapsed() < SOON);
    }

    #[test]
    fn another_connect_error_is_not_tried_again() {
        let folder = peers::Folder::new("error");
        // A path below a file.
        fs::write(folder.path("file"), "").unwrap();
        let mut retry = SOON;
        let reply = call(
            &folder.path("file/x.sock"),
            &json!({}),
            SOON,
            Retry::Start(&mut retry),
        );
        assert!(matches!(reply, Reply::NotSent(_)), "{reply:?}");
        assert_eq!(retry, SOON);
    }

    #[test]
    fn a_peer_that_sends_single_bytes_ends_at_the_deadline() {
        let folder = peers::Folder::new("bytes");
        let socket = folder.path("x.sock");
        peers::send_single_bytes(&socket);
        let start = Instant::now();
        let reply = call_once(&socket, &json!({}), SHORT);
        assert!(matches!(reply, Reply::Lost(_)), "{reply:?}");
        assert!(start.elapsed() >= SHORT);
        assert!(start.elapsed() < SOON, "{:?}", start.elapsed());
    }

    #[test]
    fn a_request_that_the_peer_does_not_take_ends_at_the_deadline() {
        let folder = peers::Folder::new("take");
        let socket = folder.path("x.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let peer = thread::spawn(move || listener.accept().unwrap());
        let request = json!({ "block": "b".repeat(8 * 1024 * 1024) });
        let start = Instant::now();
        let reply = call_once(&socket, &request, SHORT);
        assert!(matches!(reply, Reply::Lost(_)), "{reply:?}");
        assert!(start.elapsed() < SOON, "{:?}", start.elapsed());
        drop(peer.join().unwrap());
    }

    #[test]
    fn a_full_backlog_ends_at_the_deadline() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        let folder = peers::Folder::new("full");
        let socket = folder.path("x.sock");
        let _full = runtime.block_on(crate::backlog::full_backlog(&socket));
        let mut retry = Duration::from_secs(60);
        let start = Instant::now();
        let reply = call(&socket, &json!({}), SHORT, Retry::Start(&mut retry));
        assert!(matches!(reply, Reply::NotSent(_)), "{reply:?}");
        assert!(start.elapsed() >= SHORT);
        assert!(start.elapsed() < SOON, "{:?}", start.elapsed());
        // The backlog was tried again, and with no time to wait it is an error at once.
        assert!(retry < Duration::from_secs(60));
        let start = Instant::now();
        let reply = call_once(&socket, &json!({}), SOON);
        assert!(matches!(reply, Reply::NotSent(_)), "{reply:?}");
        assert!(start.elapsed() < CONNECT_PAUSE);
    }

    /// `apply` ends at once at a full backlog. `confirm` and `reverse` get the place that comes free
    /// after a moment, and send their request once. Only Linux tells a full backlog from a stale
    /// socket.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_confirm_and_a_reverse_wait_for_a_place_in_the_backlog() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        let folder = peers::Folder::new("place");
        for op in ["confirm", "reverse"] {
            let socket = folder.path(&format!("{op}.sock"));
            let (listener, waiting) = runtime.block_on(crate::backlog::full_backlog(&socket));
            let mut executor = SocketExecutor {
                socket: &socket,
                limit: Duration::from_secs(20),
            };
            let start = Instant::now();
            let reply = executor.send(&json!({ "op": "apply" }));
            assert!(matches!(reply, Reply::NotSent(_)), "{reply:?}");
            assert!(start.elapsed() < CONNECT_PAUSE);

            let listener = listener.into_std().unwrap();
            listener.set_nonblocking(false).unwrap();
            let server = thread::spawn(move || {
                thread::sleep(SHORT);
                // The connections that filled the backlog end without a request.
                drop(waiting);
                loop {
                    let (stream, _) = listener.accept().unwrap();
                    let mut line = String::new();
                    BufReader::new(&stream).read_line(&mut line).unwrap();
                    if !line.is_empty() {
                        (&stream).write_all(b"{\"ok\":true}\n").unwrap();
                        return (listener, line);
                    }
                }
            });
            let request = json!({ "op": op, "target": "web-1", "plan_id": "p1" });
            let start = Instant::now();
            let reply = executor.send(&request);
            assert_eq!(reply, Reply::Response(json!({ "ok": true })), "{op}");
            assert!(start.elapsed() >= SHORT, "{op}: {:?}", start.elapsed());
            let (listener, line) = server.join().unwrap();
            assert_eq!(line, format!("{request}\n"));
            listener.set_nonblocking(true).unwrap();
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                ErrorKind::WouldBlock,
                "{op}: a request went out twice"
            );
        }
    }

    /// A backlog that stays full ends `confirm` and `reverse` at the limit, with nothing sent.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_confirm_and_a_reverse_at_a_backlog_that_stays_full_end_at_the_limit() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        let folder = peers::Folder::new("stays");
        let socket = folder.path("x.sock");
        let _full = runtime.block_on(crate::backlog::full_backlog(&socket));
        let limit = Duration::from_secs(1);
        for op in ["confirm", "reverse"] {
            let mut executor = SocketExecutor {
                socket: &socket,
                limit,
            };
            let start = Instant::now();
            let reply = executor.send(&json!({ "op": op }));
            assert!(start.elapsed() >= limit, "{op}: {:?}", start.elapsed());
            assert!(start.elapsed() < SOON, "{op}: {:?}", start.elapsed());
            let Reply::NotSent(detail) = reply else {
                panic!("{op}: {reply:?}");
            };
            assert!(detail.ends_with("no result within 1 seconds"), "{detail}");
        }
    }

    /// The wait is for a full backlog only: a stopped executor ends every request at once.
    #[test]
    fn a_confirm_and_a_reverse_do_not_wait_for_a_stopped_executor() {
        let folder = peers::Folder::new("stopped");
        let stale = folder.path("stale.sock");
        drop(UnixListener::bind(&stale).unwrap());
        for socket in [stale, folder.path("missing.sock")] {
            for op in ["confirm", "reverse"] {
                let start = Instant::now();
                let reply = SocketExecutor::new(&socket).send(&json!({ "op": op }));
                assert!(matches!(reply, Reply::NotSent(_)), "{op}: {reply:?}");
                assert!(start.elapsed() < SOON, "{op}: {:?}", start.elapsed());
            }
        }
    }

    /// The limit of the calls to an executor that hangs. It also holds for the calls that the peer
    /// answers with `ok`, so it leaves a busy machine time for them.
    const HANG_LIMIT: Duration = Duration::from_secs(5);

    /// The executor at a socket with a short limit, and the operation and the time of each call.
    struct TimedExecutor<'a> {
        inner: SocketExecutor<'a>,
        calls: Vec<(String, Duration)>,
    }

    impl TimedExecutor<'_> {
        fn new(socket: &Path) -> TimedExecutor<'_> {
            TimedExecutor {
                inner: SocketExecutor {
                    socket,
                    limit: HANG_LIMIT,
                },
                calls: Vec::new(),
            }
        }
    }

    impl Executor for TimedExecutor<'_> {
        fn send(&mut self, request: &Value) -> Reply {
            let start = Instant::now();
            let reply = self.inner.send(request);
            let op = request["op"].as_str().unwrap().to_string();
            self.calls.push((op, start.elapsed()));
            reply
        }
    }

    /// A case of `an_executor_that_hangs_leaves_the_plan_unknown`.
    struct HangCase {
        plan: Plan,
        /// The plan is applied, and the case is its reverse. Otherwise the case is its approval.
        applied: bool,
        /// The first health check fails.
        unhealthy: bool,
        /// The operations that go to the executor. The peer answers all but the last with `ok`.
        ops: &'static [&'static str],
        /// The health checks that run.
        health: usize,
        /// The record lines.
        lines: &'static [(&'static str, &'static str, Option<&'static str>)],
    }

    fn hang_cases() -> [HangCase; 4] {
        // The step of the account lock has no guard delay, so no armed timer explains an `unknown`.
        let account = || plan_of("default-account-unlocked", Some("guest"), "web-1", "p1");
        [
            HangCase {
                plan: password_plan("p1"),
                applied: false,
                unhealthy: false,
                ops: &["apply"],
                health: 0,
                lines: &[
                    ("approval", "fix_approve", None),
                    ("intent", "apply", None),
                    ("outcome", "apply", Some("unknown")),
                ],
            },
            HangCase {
                plan: password_plan("p1"),
                applied: false,
                unhealthy: false,
                ops: &["apply", "confirm"],
                health: 1,
                lines: &[
                    ("approval", "fix_approve", None),
                    ("intent", "apply", None),
                    ("outcome", "apply", Some("unknown")),
                ],
            },
            HangCase {
                plan: account(),
                applied: true,
                unhealthy: false,
                ops: &["reverse"],
                health: 0,
                lines: &[
                    ("intent", "reverse", None),
                    ("outcome", "reverse", Some("unknown")),
                ],
            },
            HangCase {
                plan: account(),
                applied: false,
                unhealthy: true,
                ops: &["apply", "reverse"],
                health: 1,
                lines: &[
                    ("approval", "fix_approve", None),
                    ("intent", "apply", None),
                    ("outcome", "apply", Some("failed")),
                    ("intent", "reverse", None),
                    ("outcome", "reverse", Some("unknown")),
                ],
            },
        ]
    }

    fn check_hang(case: &HangCase, socket: &Path, name: &str) {
        let plan = &case.plan;
        let mut executor = TimedExecutor::new(socket);
        let mut health = FakeHealth::default();
        if case.unhealthy {
            health.fail = plan.health.clone();
        }
        let mut record = Record::new(None);
        let table = table_with(plan);
        let response = if case.applied {
            table.set_state(&plan.id, PlanState::Applied);
            let plan = table.start_reverse(&plan.id, NOW).unwrap();
            reverse(&table, &plan, &mut executor, &mut |l| record.write(l))
        } else {
            let plan = table.start_approve(&plan.id, NOW, None).unwrap();
            let write = &mut |l| record.write(l);
            // The settlement after an `apply` with no answer: the executor used nothing up.
            let mut open = |_: &Plan, _: &str| {
                assert_eq!(case.ops, ["apply"], "{name}");
                let reason = json!("block_not_used");
                settled(json!("unused"), Value::Null, Value::Null, reason)
            };
            approve(
                &table,
                &plan,
                &approval(),
                &mut executor,
                &mut health,
                &mut open,
                write,
            )
        };

        let ops: Vec<&str> = executor.calls.iter().map(|(op, _)| op.as_str()).collect();
        assert_eq!(ops, case.ops, "{name}");
        let (op, took) = executor.calls.last().unwrap();
        assert!(*took >= HANG_LIMIT, "{name}: {took:?}");
        assert!(
            *took < HANG_LIMIT + Duration::from_secs(10),
            "{name}: {took:?}"
        );
        assert_eq!(health.ran.len(), case.health, "{name}");

        assert_eq!(record.shape(), case.lines, "{name}");
        let outputs = &record.lines.last().unwrap().outputs;
        assert_eq!(
            outputs[op.as_str()],
            json!({
                "ok": false,
                "error": "executor_no_response",
                "detail": "no result within 5 seconds",
            }),
            "{name}"
        );
        if op == "confirm" {
            assert_eq!(outputs["apply"]["ok"], true, "{name}");
        }

        assert_eq!(response["state"], "unknown", "{name}");
        assert_eq!(state(&table, &plan.id), PlanState::Unknown, "{name}");
        assert_eq!(
            table.reserve(&plan.target, NOW).err(),
            Some("target_busy"),
            "{name}"
        );
        assert!(table.check_reverse(&plan.id, NOW).is_ok(), "{name}");
    }

    #[test]
    fn an_executor_that_hangs_leaves_the_plan_unknown() {
        let folder = peers::Folder::new("hang");
        let mut cases = Vec::new();
        for hang in [
            peers::Hang::NoAccept,
            peers::Hang::NoAnswer,
            peers::Hang::SingleBytes,
        ] {
            for case in hang_cases() {
                let name = format!("{hang:?} {}", case.ops.join(" "));
                let socket = folder.path(&format!("{}.sock", cases.len()));
                peers::answer_then_hang(&socket, case.ops.len() - 1, hang);
                cases.push((case, socket, name));
            }
        }
        thread::scope(|scope| {
            for (case, socket, name) in &cases {
                scope.spawn(move || check_hang(case, socket, name));
            }
        });
    }

    #[test]
    fn a_request_that_was_never_sent_is_not_unknown() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        let folder = peers::Folder::new("unsent");
        let full = folder.path("full.sock");
        let _full = runtime.block_on(crate::backlog::full_backlog(&full));
        for socket in [full, folder.path("missing.sock")] {
            let plan = password_plan("p1");
            let table = table_with(&plan);
            let plan = table.start_approve(&plan.id, NOW, None).unwrap();
            let mut executor = TimedExecutor::new(&socket);
            let mut record = Record::new(None);
            let response = approve(
                &table,
                &plan,
                &approval(),
                &mut executor,
                &mut FakeHealth::default(),
                &mut no_settlement,
                &mut |l| record.write(l),
            );
            let [(op, took)] = &executor.calls[..] else {
                panic!("{:?}", executor.calls);
            };
            assert_eq!(op, "apply");
            assert!(*took < HANG_LIMIT / 2, "{socket:?}: {took:?}");
            let line = record.lines.last().unwrap();
            assert_eq!(line.state, Some(State::Failed), "{socket:?}");
            assert_eq!(line.outputs["apply"]["error"], "executor_unreachable");
            assert_eq!(response["state"], "failed", "{socket:?}");
            assert_eq!(state(&table, "p1"), PlanState::Failed);
            assert!(table.reserve("web-1", NOW).is_ok(), "{socket:?}");
        }
    }
}

/// Peers at the executor's socket, for the tests of the call and of the recovery.
#[cfg(test)]
pub mod peers {
    use std::fs;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};
    use std::thread;
    use std::time::Duration;

    /// A new folder for the sockets of one test. The test removes it at its end.
    pub struct Folder(PathBuf);

    impl Folder {
        pub fn new(name: &str) -> Folder {
            let dir = std::env::temp_dir().join(format!("gwf-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Folder(dir)
        }

        pub fn path(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Accepts one connection at the path and sends it one byte every 50 ms, with no line feed,
    /// until the other side closes.
    pub fn send_single_bytes(socket: &Path) {
        answer_then_hang(socket, 0, Hang::SingleBytes);
    }

    /// How a peer hangs.
    #[derive(Debug, Clone, Copy)]
    pub enum Hang {
        /// It accepts no further connection and keeps its listener.
        NoAccept,
        /// It accepts one more connection and sends nothing.
        NoAnswer,
        /// It accepts one more connection and sends one byte every 50 ms, with no line feed.
        SingleBytes,
    }

    /// Listens at the path, answers the first `answers` requests with `ok` and then hangs. The
    /// socket is there when this returns.
    pub fn answer_then_hang(socket: &Path, answers: usize, hang: Hang) {
        let listener = UnixListener::bind(socket).unwrap();
        thread::spawn(move || {
            for _ in 0..answers {
                let (mut stream, _) = listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                stream.write_all(b"{\"ok\":true}\n").unwrap();
            }
            let mut stream = match hang {
                Hang::NoAccept => None,
                Hang::NoAnswer | Hang::SingleBytes => Some(listener.accept().unwrap().0),
            };
            if let (Hang::SingleBytes, Some(stream)) = (hang, &mut stream) {
                while stream.write_all(b" ").is_ok() {
                    thread::sleep(Duration::from_millis(50));
                }
                return;
            }
            // The listener and the stream stay open until the test process ends.
            loop {
                thread::park();
            }
        });
    }
}
