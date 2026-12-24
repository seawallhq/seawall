//! One record line of a run, as `status`, `report` and the page read it: what the line is about, its
//! state and the keys of its items, and no value that was read on the target.
//!
//! See docs/designs/check_library.md, "Changes to the gateway's check flow".

use checks::{CheckLine, Fact};
use serde_json::Value;

/// What `status` needs of one record line of a run. It never holds the line's `results` or the
/// fields of its items, which can be large.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunLine {
    /// The target, or `None` for a `run` line.
    pub target: Option<String>,
    /// What the line says.
    pub body: RunLineBody,
    /// The fingerprint of the line, or an empty text when it is not known.
    pub fingerprint: String,
}

/// What a record line of a run says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunLineBody {
    /// A `run` line: its phase, and the targets of the run in order.
    Run {
        /// `started`, `complete` or `stopped`.
        phase: String,
        /// The targets, in run order.
        targets: Vec<ListedTarget>,
    },
    /// A `read` line.
    Read,
    /// A `check` or `refusal` line.
    Result {
        /// What the line is about.
        subject: Subject,
        /// The state of the line, or `refused` for a refusal.
        state: String,
        /// The reason, when the line has one.
        reason: Option<String>,
        /// The keys of the items of a finding.
        items: Vec<String>,
        /// The id of the required check, for the reason `requirement_not_met`.
        requirement: Option<String>,
        /// The target's distribution, or `None` when the line gives none.
        distribution: Option<String>,
    },
}

/// A target as a `run` line lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedTarget {
    /// The name of the target.
    pub name: String,
    /// The profile of the target, in a run of `check` only.
    pub profile: Option<String>,
    /// The ids of the checks of the target, in the `started` line of a re-test only.
    pub checks: Option<Vec<String>>,
}

/// What a `check` or `refusal` line is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Subject {
    /// The gate, which stopped the target. The line has no `check` in its `outputs`.
    Gate,
    /// The target, on which no check that names exact releases ran. The line has `check` null.
    Target,
    /// The check of this id.
    Check(String),
}

impl RunLine {
    /// The line of this kind, target, `outputs` and state, with its fingerprint. `None` for a
    /// kind that a run does not write.
    pub fn new(
        kind: &str,
        target: Option<&str>,
        outputs: &Value,
        state: Option<&str>,
        fingerprint: String,
    ) -> Option<RunLine> {
        let text = |value: &Value| value.as_str().map(str::to_owned);
        let list = |key: &str| outputs[key].as_array().into_iter().flatten();
        let body = match kind {
            "run" => RunLineBody::Run {
                phase: text(&outputs["phase"]).unwrap_or_default(),
                targets: list("targets")
                    .filter_map(&text)
                    .map(|name| ListedTarget {
                        profile: text(&outputs["profiles"][name.as_str()]),
                        checks: outputs["checks"][name.as_str()]
                            .as_array()
                            .map(|ids| ids.iter().filter_map(&text).collect()),
                        name,
                    })
                    .collect(),
            },
            "read" => RunLineBody::Read,
            "check" | "refusal" => RunLineBody::Result {
                subject: match outputs.get("check") {
                    None => Subject::Gate,
                    Some(check) => text(check).map_or(Subject::Target, Subject::Check),
                },
                state: match kind {
                    "refusal" => "refused".to_owned(),
                    _ => state.unwrap_or_default().to_owned(),
                },
                reason: text(&outputs["reason"]),
                items: list("items").filter_map(|i| text(&i["key"])).collect(),
                requirement: text(&outputs["requirement"]),
                distribution: text(&outputs["os_release"])
                    .filter(|value| Fact::OsRelease.can_print(value)),
            },
            _ => return None,
        };
        Some(RunLine {
            target: target.map(str::to_owned),
            body,
            fingerprint,
        })
    }

    /// The line of a line of the record, with no fingerprint yet.
    pub fn of_record(line: &Value) -> Option<RunLine> {
        RunLine::new(
            line["kind"].as_str()?,
            line["target"].as_str(),
            &line["outputs"],
            line["state"].as_str(),
            String::new(),
        )
    }

    /// The phase of a `run` line.
    pub fn phase(&self) -> Option<&str> {
        match &self.body {
            RunLineBody::Run { phase, .. } => Some(phase),
            _ => None,
        }
    }

    /// The view that `counts_as_accepted` reads, or `None` for a line that is not the line of
    /// one check: a gate line, the target line, a `run` line or a `read` line.
    pub fn check_line(&self) -> Option<CheckLine> {
        let RunLineBody::Result {
            subject: Subject::Check(check),
            state,
            reason,
            items,
            requirement,
            ..
        } = &self.body
        else {
            return None;
        };
        let state = match state.as_str() {
            "clean" => checks::State::Clean,
            "finding" => checks::State::Finding,
            "check_failed" => checks::State::CheckFailed,
            "not_checked" => checks::State::NotChecked,
            _ => return None,
        };
        Some(CheckLine {
            check: check.clone(),
            state,
            reason: reason.clone(),
            items: items.clone(),
            requirement: requirement.clone(),
        })
    }
}
