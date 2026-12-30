//! The plans of fixes, from their lines in the record.
//!
//! The lines are those that `fix_flow.rs`, `recover.rs` and the refusals of `main.rs` in
//! `crates/gateway/src` write.

use std::collections::BTreeMap;

use protocol::args::valid_plan_id;
use serde_json::Value;

use crate::fold::At;

/// What the last line that sets a state says about a plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanState {
    /// The plan was made. The record does not say whether it still waits: a gateway that starts
    /// again forgets a waiting plan and writes no line. The gateway answers that (`plan_show`).
    Planned,
    /// The gateway stopped while it made the plan, and kept none.
    NotKept,
    /// An approval or a decline came after the expiry, and the gateway removed the plan.
    Expired,
    /// An approver declined the plan, so it can never run.
    Declined,
    /// The approval is written, and the record has no line of the apply. The record does not say what
    /// became of the plan. When the gateway cannot write the `intent` line, the plan waits for a new
    /// approval, and a gateway that starts again forgets it. The gateway answers that (`plan_show`).
    Approved,
    /// The apply started.
    Applying,
    /// The fix was applied and its health checks passed.
    Applied,
    /// The apply failed, or the gateway found later that the fix is not applied, at a start or by a
    /// `fix_settle`. In that second case, the fix never ran or the timer of the server undid it, so the server can have had
    /// the fix for a time.
    Failed,
    /// The apply ran and a health check failed, so the reverse comes next.
    ReverseDue,
    /// The reverse started.
    Reversing,
    /// The fix was reversed.
    Reversed,
    /// The reverse failed: the fix can still be applied.
    ReverseFailed,
    /// Nobody knows the result, or the record has a result that this version does not know.
    Unknown,
}

/// One line of a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanLine {
    /// The place and time of the line.
    pub at: At,
    /// The kind: `check`, `approval`, `decline`, `intent`, `outcome` or `refusal`.
    pub kind: String,
    /// The action: `fix_plan`, `fix_approve`, `fix_decline`, `fix_reverse`, `apply` or `reverse`.
    pub action: String,
    /// The state of an `outcome` line, as the record has it.
    pub state: Option<String>,
    /// The reason of a refusal.
    pub reason: Option<String>,
    /// Whether the gateway wrote the `outcome` line when it looked for the end later. It has no health
    /// checks.
    pub recovered: bool,
}

/// One plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The plan id.
    pub id: String,
    /// The name of the server.
    pub server: String,
    /// The id of the check.
    pub check: String,
    /// The time at which a waiting plan expires, as the record has it.
    pub expires: String,
    /// The seconds until the server undoes the fix by itself, or `None` for a fix without a timer.
    pub guard_delay: Option<u64>,
    /// The state.
    pub state: PlanState,
    /// The lines of the plan, in the order of the record.
    pub lines: Vec<PlanLine>,
}

/// What a line does to the state of its plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Effect {
    Set(PlanState),
    /// The gateway removed a plan that waited.
    Expire,
    /// A refusal that says nothing about the plan itself.
    Keep,
}

/// The plan that a line holds.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Made {
    server: String,
    check: String,
    expires: String,
    guard_delay: Option<u64>,
}

/// What the fold needs of a line of a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PlanStep {
    id: String,
    line: PlanLine,
    effect: Effect,
    /// The plan, for a line that can start one.
    made: Option<Made>,
}

impl PlanStep {
    /// The step of a record line, or `None` for a line that belongs to no plan, such as the
    /// `intent` line of a run of domains.
    pub(crate) fn of(line: &Value) -> Option<PlanStep> {
        let (kind, action) = (line["kind"].as_str()?, line["action"].as_str()?);
        let id = line["corr"].as_str()?;
        let outputs = &line["outputs"];
        let state = line["state"].as_str();
        let reason = outputs["reason"].as_str();
        let mut made = None;
        let effect = match (kind, action) {
            ("check", "fix_plan") => {
                made = Some(Made::of(line, &outputs["plan"], id)?);
                Effect::Set(PlanState::Planned)
            }
            ("approval", "fix_approve") => Effect::Set(PlanState::Approved),
            ("decline", "fix_decline") => Effect::Set(PlanState::Declined),
            ("intent", "apply") => {
                made = Made::of(line, outputs, id);
                Effect::Set(PlanState::Applying)
            }
            ("intent", "reverse") => Effect::Set(PlanState::Reversing),
            // A state that is not listed for its action is unknown, and never the state before.
            ("outcome", "apply") => Effect::Set(match state {
                Some("applied") => PlanState::Applied,
                Some("failed") if outputs["apply"]["ok"] == true => PlanState::ReverseDue,
                Some("failed") => PlanState::Failed,
                _ => PlanState::Unknown,
            }),
            ("outcome", "reverse") => Effect::Set(match state {
                Some("reversed") => PlanState::Reversed,
                Some("failed") => PlanState::ReverseFailed,
                _ => PlanState::Unknown,
            }),
            ("refusal", "fix_plan" | "fix_approve" | "fix_decline" | "fix_reverse") => {
                match (action, reason) {
                    ("fix_plan", Some("stopped")) => Effect::Set(PlanState::NotKept),
                    ("fix_approve" | "fix_decline", Some("plan_expired")) => Effect::Expire,
                    _ => Effect::Keep,
                }
            }
            _ => return None,
        };
        Some(PlanStep {
            id: id.to_string(),
            line: PlanLine {
                at: At::of(line),
                kind: kind.to_string(),
                action: action.to_string(),
                state: state.filter(|_| kind == "outcome").map(str::to_string),
                reason: reason.filter(|_| kind == "refusal").map(str::to_string),
                recovered: outputs["recovered"] == true,
            },
            effect,
            made,
        })
    }

    /// The id of the plan, or `None` for a refusal, which can name a plan that never was.
    pub(crate) fn fix(&self) -> Option<&str> {
        (self.line.kind != "refusal" && valid_plan_id(&self.id)).then_some(&*self.id)
    }

    /// The branch that the record draws at this line: `open` where a fix leaves, `on` while it runs,
    /// and `kept` or `undone` where it ends well. Any other line has none, also a failed or an
    /// unknown end, so the branch stops there without a sign.
    pub(crate) fn mark(&self) -> Option<&'static str> {
        match self.effect {
            Effect::Set(PlanState::Approved) => Some("open"),
            Effect::Set(PlanState::Applying | PlanState::Reversing) => Some("on"),
            Effect::Set(PlanState::Applied) => Some("kept"),
            Effect::Set(PlanState::Reversed) => Some("undone"),
            Effect::Set(_) | Effect::Expire | Effect::Keep => None,
        }
    }
}

impl Made {
    /// The plan with this id in `plan`, on the target of `line`.
    fn of(line: &Value, plan: &Value, id: &str) -> Option<Made> {
        if plan["plan_id"] != id {
            return None;
        }
        Some(Made {
            server: line["target"].as_str()?.to_string(),
            check: plan["check"].as_str()?.to_string(),
            expires: plan["expires"].as_str().unwrap_or_default().to_string(),
            guard_delay: plan["guard_delay"].as_u64(),
        })
    }
}

/// The plans, in the order of their first line.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Plans {
    pub(crate) list: Vec<Plan>,
    by_id: BTreeMap<String, usize>,
}

impl Plans {
    /// Takes the next line of a plan. A line of a plan that no line started is left out.
    pub(crate) fn step(&mut self, step: &PlanStep) {
        let index = match (self.by_id.get(&step.id), &step.made) {
            (Some(index), _) => *index,
            (None, Some(made)) => {
                self.list.push(Plan {
                    id: step.id.clone(),
                    server: made.server.clone(),
                    check: made.check.clone(),
                    expires: made.expires.clone(),
                    guard_delay: made.guard_delay,
                    state: PlanState::Planned,
                    lines: Vec::new(),
                });
                self.by_id.insert(step.id.clone(), self.list.len() - 1);
                self.list.len() - 1
            }
            (None, None) => return,
        };
        let plan = &mut self.list[index];
        match step.effect {
            Effect::Set(state) => plan.state = state,
            Effect::Expire if matches!(plan.state, PlanState::Planned | PlanState::Approved) => {
                plan.state = PlanState::Expired;
            }
            Effect::Expire | Effect::Keep => {}
        }
        plan.lines.push(step.line.clone());
    }
}
