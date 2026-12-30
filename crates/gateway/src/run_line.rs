//! One record line of a run, as `status`, `report` and the page read it: what the line is about, its
//! state and the keys of its items, and no value that was read on the target.
//!
//! See docs/designs/check_library.md, "Changes to the gateway's check flow".

use checks::{CheckLine, Fact};
use protocol::release::release_of;
use serde_json::Value;

/// The `profile` of a check line whose check is outside the run's profile and runs because a
/// check of the profile requires it.
pub const REQUIREMENT_PROFILE: &str = "requirement";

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
        /// The number of all items ([`CheckLine::item_count`]).
        item_count: Option<u64>,
        /// Whether a package has no answer ([`CheckLine::has_unanswered`]).
        has_unanswered: bool,
        /// The id of the required check, for the reason `requirement_not_met`.
        requirement: Option<String>,
        /// Whether the check is outside the profile of its run (`REQUIREMENT_PROFILE`).
        outside_profile: bool,
        /// The target's distribution, as the checks name it ([`release_of`]), or `None` when the
        /// line gives none.
        distribution: Option<String>,
        /// The number of checks of the library that had no rule for the release of the target.
        checks_without_rule: Option<u64>,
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
                item_count: item_count(outputs),
                // The writer adds the keys only when there is such a package.
                has_unanswered: outputs.get("unanswered").is_some()
                    || outputs.get("unanswered_count").is_some(),
                requirement: text(&outputs["requirement"]),
                outside_profile: outputs["profile"] == REQUIREMENT_PROFILE,
                distribution: text(&outputs["os_release"])
                    .filter(|value| Fact::OsRelease.can_print(value))
                    .map(|value| release_of(&value).to_owned()),
                checks_without_rule: outputs["checks_without_rule"].as_u64(),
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
            item_count,
            has_unanswered,
            requirement,
            outside_profile,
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
            item_count: *item_count,
            has_unanswered: *has_unanswered,
            requirement: requirement.clone(),
            outside_profile: *outside_profile,
        })
    }
}

/// The number of all items of a finding with these `outputs`. A line that keeps all of them has no
/// `item_count`, and so has every line of an earlier version. `None` for a count of another form, and for
/// one below the number of the items that are there.
fn item_count(outputs: &Value) -> Option<u64> {
    let kept = outputs["items"].as_array().map_or(0, Vec::len) as u64;
    match outputs.get("item_count") {
        None => Some(kept),
        Some(count) => count.as_u64().filter(|count| *count >= kept),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use checks::{Cover, Covers, counts_as_accepted};
    use serde_json::json;

    use super::*;

    /// `status` compares the lines of a target with the checks of its release.
    #[test]
    fn the_distribution_of_a_line_is_the_release_of_the_rules() {
        let outputs = json!({ "check": null, "checks": 0, "os_release": "rocky 9.9" });
        let line = RunLine::new("check", Some("web-1"), &outputs, None, String::new()).unwrap();
        let RunLineBody::Result { distribution, .. } = line.body else {
            panic!("{line:?}");
        };
        assert_eq!(distribution.as_deref(), Some("rocky 9"));
    }

    /// The faults: exceptions for the items that the line keeps accept a finding with more items, or one
    /// beside a package without an answer.
    #[test]
    fn exceptions_by_item_accept_only_a_finding_whose_items_are_all_there() {
        let keys: Vec<String> = (0..500).map(|n| format!("p{n}:amd64")).collect();
        let items: Vec<Value> = keys.iter().map(|key| json!({ "key": key })).collect();
        let accepted = |more: &[(&str, Value)], all: bool| {
            let mut outputs = json!({ "check": "a", "reason": null, "items": items });
            for (key, value) in more {
                outputs[*key] = value.clone();
            }
            let state = Some("finding");
            let line = RunLine::new("check", Some("web-1"), &outputs, state, String::new());
            let mut covers = Covers::default();
            let items = keys.iter().cloned().collect();
            covers.insert("a", Cover { all, items });
            let line = line.unwrap().check_line().unwrap();
            counts_as_accepted(&line, &BTreeMap::new(), &covers)
        };
        for count in [json!(501), json!(499), json!("501"), json!(-1), Value::Null] {
            let more = [("item_count", count)];
            assert!(!accepted(&more, false), "{more:?}");
            assert!(accepted(&more, true));
        }
        assert!(accepted(&[], false));
        assert!(accepted(&[("item_count", json!(500))], false));
        // A package without an answer can be a finding too.
        let package = json!([{ "key": "a:amd64", "reason": "no_advisory_data" }]);
        for more in [
            &[("unanswered", package), ("unanswered_count", json!(1))][..],
            &[("unanswered", Value::Null)],
            &[("unanswered_count", json!(1))],
        ] {
            assert!(!accepted(more, false), "{more:?}");
            assert!(accepted(more, true));
        }
    }
}
