//! Recovery at start: the fix actions and the runs of domains that the record shows unfinished, and
//! the stop state.
//!
//! At start, before the socket binds, the gateway reads the whole record (`startup.rs`) and gives
//! each line to `Scanner`. It groups the fix lines (kinds `intent` and `outcome`, actions `apply` and
//! `reverse`) by `corr`, the plan id, and keeps the last `control` line for the stop state. A
//! plan is unsettled when its last fix line is an `intent`, an `outcome` with state `unknown`,
//! or an `outcome` apply `failed` after an `ok` apply (a failed health check whose reverse did
//! not reach the record). A plan whose last fix line is an `outcome` reverse `failed` is checked
//! too. `resolve` reads the helper's fact `pending` once for each target of those plans,
//! through the `ReadPending` trait, so the unit tests fake it, and gives the `outcome` lines to
//! write and the plans to keep in the plan table.
//!
//! A run of domains is open when its `intent` line has no `outcome` line, whether it was going or
//! waiting. It gets the `outcome` `unknown` and does not start again: docs/designs/
//! domain_assessment.md, "Runs".
//!
//! See docs/designs/seawall.md, "The helper" (the saved state and the timer), "Closed lists"
//! (the fact `pending`), "Processes on the tool's machine" (Stop and "One plan per target at a
//! time"), "Record" (kinds and states, fix lines, write order and unfinished actions) and
//! "Detailed Implementation Plan", "5. `crates/gateway/`".

use std::collections::HashMap;

use evidence::State;
use serde_json::{Value, json};

use crate::fix_flow::{Plan, PlanState};
use crate::runs::{DOMAIN_DAILY, RUN};

/// What a plan found at start still needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Open {
    /// An apply or a reverse with no settled outcome: the action of the outcome to write.
    Unsettled(&'static str),
    /// A reverse failed: the step can still be applied.
    ReverseFailed,
}

/// A plan that recovery reads `pending` for.
#[derive(Debug, Clone, PartialEq)]
pub struct OpenPlan {
    pub plan_id: String,
    /// The `target` field of the plan's fix lines.
    pub target: Option<String>,
    pub open: Open,
    /// The `outputs` of the plan's apply intent, which hold the plan.
    pub plan: Option<Value>,
}

/// A run of domains with no `outcome` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenRun {
    /// The run id, the `corr` of its lines.
    pub id: String,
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
    last: Last,
}

/// Reads the record one line at a time.
#[derive(Default)]
pub struct Scanner {
    order: Vec<String>,
    plans: HashMap<String, Track>,
    runs: Vec<OpenRun>,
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
                    domains: Vec::new(),
                }),
                (Some("outcome"), Some(RUN)) => self.runs.retain(|run| run.id != corr),
                (Some("proof"), Some("daily")) | (Some("refusal"), Some(DOMAIN_DAILY)) => {
                    let run = self.runs.iter_mut().find(|run| run.id == corr);
                    if let (Some(run), Some(domain)) = (run, text("target")) {
                        run.domains.push(domain.to_owned());
                    }
                }
                _ => {}
            }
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
                    last,
                })
            }
        };
        if target.is_some() {
            track.target = target;
        }
        if intent && action == "apply" {
            track.plan = Some(outputs.clone());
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
            });
        }
        Scan {
            runs: self.runs,
            open,
            stopped: self.stopped,
        }
    }
}

/// Reads the fact `pending` on a target: the plan ids, or the reason it could not.
pub trait ReadPending {
    fn pending(&mut self, target: &str) -> Result<Vec<String>, &'static str>;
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

/// What recovery writes and keeps.
#[derive(Debug, Default, PartialEq)]
pub struct Resolution {
    /// The lines to write, in order.
    pub lines: Vec<OutcomeLine>,
    /// The plans to keep in the plan table, with their state.
    pub restore: Vec<(Plan, PlanState)>,
    /// The plan ids that stay open but whose plan does not parse, so they are not kept.
    pub unparsed: Vec<String>,
}

/// The outcome state of an unsettled `action` of `plan_id` from the read of `pending`.
pub fn outcome_state(
    action: &str,
    plan_id: &str,
    read: &Result<Vec<String>, &'static str>,
) -> State {
    match read {
        // The target holds a saved state or a timer of the plan.
        Ok(ids) if ids.iter().any(|id| id == plan_id) => State::Unknown,
        // No saved state: the step is not applied, or the timer reversed it.
        Ok(_) if action == "apply" => State::Failed,
        Ok(_) => State::Reversed,
        Err(_) => State::Unknown,
    }
}

/// Reads `pending` once for each target of the open plans, one target after the other, and
/// gives the lines and the plans to keep.
pub fn resolve(open: &[OpenPlan], read: &mut dyn ReadPending) -> Resolution {
    let mut targets: Vec<Option<&str>> = Vec::new();
    for plan in open {
        if !targets.contains(&plan.target.as_deref()) {
            targets.push(plan.target.as_deref());
        }
    }
    let mut resolution = Resolution::default();
    for target in targets {
        let pending = match target {
            Some(name) => read.pending(name),
            None => Err("no_target"),
        };
        for plan in open.iter().filter(|p| p.target.as_deref() == target) {
            let listed = matches!(&pending, Ok(ids) if ids.contains(&plan.plan_id));
            let outputs = json!({
                "plan_id": plan.plan_id,
                "recovered": true,
                "pending": pending.as_ref().ok(),
                "reason": pending.as_ref().err(),
            });
            let (line, keep) = match plan.open {
                Open::Unsettled(action) => {
                    let state = outcome_state(action, &plan.plan_id, &pending);
                    let line = OutcomeLine {
                        plan_id: plan.plan_id.clone(),
                        target: plan.target.clone(),
                        action,
                        state,
                        outputs,
                    };
                    (
                        Some(line),
                        (state == State::Unknown).then_some(PlanState::Unknown),
                    )
                }
                // Listed, or not read: the step can still be applied.
                Open::ReverseFailed if listed || pending.is_err() => {
                    (None, Some(PlanState::ReverseFailed))
                }
                Open::ReverseFailed => {
                    let line = OutcomeLine {
                        plan_id: plan.plan_id.clone(),
                        target: plan.target.clone(),
                        action: "reverse",
                        state: State::Reversed,
                        outputs,
                    };
                    (Some(line), None)
                }
            };
            resolution.lines.extend(line);
            if let Some(state) = keep {
                let restored = match (&plan.target, &plan.plan) {
                    (Some(target), Some(outputs)) => {
                        Plan::from_json(target, outputs).filter(|p| p.id == plan.plan_id)
                    }
                    _ => None,
                };
                match restored {
                    Some(restored) => resolution.restore.push((restored, state)),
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

    /// The plan of password login on `web-1`, as an intent line holds it.
    fn plan_json(id: &str) -> Value {
        json!({
            "plan_id": id,
            "check": "ssh-password-login",
            "argument": null,
            "step": "ssh_disable_password_login",
            "params": [],
            "reachability_affecting": true,
            "guard_delay": 30,
            "health": [{ "health": "ssh_reconnect", "argument": null }],
            "expires": "2026-12-18T10:00:00Z",
        })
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

    #[test]
    fn a_recovered_outcome_settles_or_keeps_a_plan_open() {
        let recovered = |state| outcome("p1", "apply", state, json!({ "recovered": true }));
        let lines = [intent("p1", "apply"), recovered("unknown")];
        assert_eq!(opened(&lines), [("p1".into(), Open::Unsettled("apply"))]);
        let lines = [intent("p1", "apply"), recovered("failed")];
        assert!(opened(&lines).is_empty());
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
        let open = |id: &str, domains: &[&str]| OpenRun {
            id: id.into(),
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
        ];
        let found = scan(&lines);
        let expected = [open("r2", &["b.example", "a.example"]), open("r3", &[])];
        assert_eq!(found.runs, expected);
        assert!(found.stopped);
        assert!(found.open.is_empty());

        // A start that was cut off between two outcomes leaves the second run open.
        lines.push(run_line("outcome", "run", "r2", None));
        assert_eq!(scan(&lines).runs, [open("r3", &[])]);
        lines.push(run_line("outcome", "run", "r3", None));
        assert!(scan(&lines).runs.is_empty());
    }

    /// Answers `pending` from a map, and counts the reads of each target.
    #[derive(Default)]
    struct FakePending {
        answers: HashMap<String, Result<Vec<String>, &'static str>>,
        reads: Vec<String>,
    }

    impl FakePending {
        fn with(mut self, target: &str, answer: Result<&[&str], &'static str>) -> Self {
            let answer = answer.map(|ids| ids.iter().map(|s| s.to_string()).collect());
            self.answers.insert(target.into(), answer);
            self
        }
    }

    impl ReadPending for FakePending {
        fn pending(&mut self, target: &str) -> Result<Vec<String>, &'static str> {
            self.reads.push(target.to_string());
            self.answers
                .get(target)
                .cloned()
                .unwrap_or(Err("unreachable"))
        }
    }

    fn open(id: &str, target: &str, open: Open) -> OpenPlan {
        OpenPlan {
            plan_id: id.into(),
            target: Some(target.into()),
            open,
            plan: Some(plan_json(id)),
        }
    }

    #[test]
    fn pending_maps_to_an_outcome_state() {
        let listed: Result<Vec<String>, &'static str> = Ok(vec!["p1".into(), "p2".into()]);
        let none = Ok(parse_pending("none"));
        assert_eq!(outcome_state("apply", "p1", &listed), State::Unknown);
        assert_eq!(outcome_state("reverse", "p2", &listed), State::Unknown);
        assert_eq!(outcome_state("apply", "p3", &listed), State::Failed);
        assert_eq!(outcome_state("reverse", "p3", &listed), State::Reversed);
        assert_eq!(outcome_state("apply", "p1", &none), State::Failed);
        assert_eq!(outcome_state("reverse", "p1", &none), State::Reversed);
        assert_eq!(
            outcome_state("apply", "p1", &Err("unreachable")),
            State::Unknown
        );
        assert_eq!(
            outcome_state("reverse", "p1", &Err("unreachable")),
            State::Unknown
        );
        assert_eq!(parse_pending("none"), Vec::<String>::new());
        assert_eq!(parse_pending("p1\np2"), ["p1", "p2"]);
    }

    #[test]
    fn an_unreachable_target_gives_unknown_with_the_reason() {
        let mut read = FakePending::default().with("web-1", Err("unreachable"));
        let resolution = resolve(&[open("p1", "web-1", Open::Unsettled("apply"))], &mut read);
        let line = &resolution.lines[0];
        assert_eq!(line.state, State::Unknown);
        assert_eq!(line.action, "apply");
        assert_eq!(line.plan_id, "p1");
        assert_eq!(line.target.as_deref(), Some("web-1"));
        assert_eq!(
            line.outputs,
            json!({ "plan_id": "p1", "recovered": true, "pending": null, "reason": "unreachable" })
        );
        assert_eq!(resolution.restore.len(), 1);
        assert_eq!(resolution.restore[0].1, PlanState::Unknown);
    }

    #[test]
    fn a_listed_plan_stays_unknown_and_an_unlisted_one_settles() {
        let plans = [
            open("p1", "web-1", Open::Unsettled("apply")),
            open("p2", "web-1", Open::Unsettled("reverse")),
            open("p3", "web-1", Open::Unsettled("apply")),
            open("p4", "web-1", Open::Unsettled("reverse")),
        ];
        let mut read = FakePending::default().with("web-1", Ok(&["p1", "p2"]));
        let resolution = resolve(&plans, &mut read);
        // Two plans of one target read `pending` once.
        assert_eq!(read.reads, ["web-1"]);
        let states: Vec<(&str, &str, State)> = resolution
            .lines
            .iter()
            .map(|l| (l.plan_id.as_str(), l.action, l.state))
            .collect();
        assert_eq!(
            states,
            [
                ("p1", "apply", State::Unknown),
                ("p2", "reverse", State::Unknown),
                ("p3", "apply", State::Failed),
                ("p4", "reverse", State::Reversed),
            ]
        );
        assert_eq!(resolution.lines[2].outputs["pending"], json!(["p1", "p2"]));
        assert_eq!(resolution.lines[2].outputs["reason"], Value::Null);
        let kept: Vec<&str> = resolution
            .restore
            .iter()
            .map(|(p, _)| p.id.as_str())
            .collect();
        assert_eq!(kept, ["p1", "p2"]);
    }

    #[test]
    fn none_lists_no_plan() {
        let mut read = FakePending::default().with("web-1", Ok(&[]));
        let resolution = resolve(&[open("p1", "web-1", Open::Unsettled("apply"))], &mut read);
        assert_eq!(resolution.lines[0].state, State::Failed);
        assert_eq!(resolution.lines[0].outputs["pending"], json!([]));
        assert!(resolution.restore.is_empty());
    }

    #[test]
    fn each_target_is_read_once_in_order() {
        let plans = [
            open("p1", "web-1", Open::Unsettled("apply")),
            open("p2", "web-2", Open::Unsettled("apply")),
            open("p3", "web-1", Open::Unsettled("apply")),
        ];
        let mut read = FakePending::default()
            .with("web-1", Ok(&[]))
            .with("web-2", Ok(&[]));
        resolve(&plans, &mut read);
        assert_eq!(read.reads, ["web-1", "web-2"]);
    }

    #[test]
    fn a_reverse_failed_plan_is_settled_by_pending() {
        let plans = [open("p1", "web-1", Open::ReverseFailed)];
        let mut read = FakePending::default().with("web-1", Ok(&[]));
        let resolution = resolve(&plans, &mut read);
        assert_eq!(resolution.lines.len(), 1);
        assert_eq!(resolution.lines[0].action, "reverse");
        assert_eq!(resolution.lines[0].state, State::Reversed);
        assert!(resolution.restore.is_empty());

        for answer in [Ok(&["p1"][..]), Err("unreachable")] {
            let mut read = FakePending::default().with("web-1", answer);
            let resolution = resolve(&plans, &mut read);
            assert!(resolution.lines.is_empty());
            assert_eq!(resolution.restore.len(), 1);
            assert_eq!(resolution.restore[0].1, PlanState::ReverseFailed);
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
            let mut read = FakePending::default().with("web-1", Ok(&["p1"]));
            let resolution = resolve(&[plan], &mut read);
            // The outcome is still written.
            assert_eq!(resolution.lines.len(), 1);
            assert!(resolution.restore.is_empty());
            assert_eq!(resolution.unparsed, ["p1"]);
        }
    }
}
