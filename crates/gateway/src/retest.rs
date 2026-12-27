//! The gateway operation `retest`: which pairs of target and check id of the record the re-test
//! runs. It also runs every check with `retest = "always"` on every target of the scope file,
//! which needs no record line: `check_flow::retest_checks` adds those checks to the pairs.
//!
//! A pair is closed when the record holds a check line of the pair with state `finding` and,
//! after it, either a check line of the pair with state `clean` or an `outcome` line, action
//! `apply`, state `applied`, whose `corr` is the plan id in `outputs.plan.plan_id` of a check
//! line of the pair. A check line of a pair is kind `check`, component `gateway`, action
//! `check`, `fix_plan` or `retest`, with a string `target` and a string `outputs.check`. A
//! closed pair stays closed, so every later `retest` runs it, also after a later finding or a
//! reversed plan. A closed pair whose check id names no built-in check is not run.
//!
//! An open pair that only a person can fix is a pair whose check id names a built-in check with
//! no plan (`Check::no_plan`: the check is human-only, or the helper does not perform its step),
//! that has a check line with state `finding`, and whose latest check line is not `clean`.
//! `retest` runs it too, so the timer writes the `clean` line once a person has fixed it. An open
//! pair whose step the helper performs is not run, with one exception.
//!
//! The exception is a pair with a declined plan: a line of kind `decline` whose `corr` is the id of a
//! plan of the pair. A person said no to the change by Seawall and can make it by hand, so `retest`
//! runs the pair while it is open.
//!
//! `Scanner` takes the record lines one at a time, as `evidence::read_chain` gives them, and
//! `finish` gives the selection. The module reads no file and runs no command.
//!
//! See docs/designs/seawall.md, "CUJ 4: A human-only finding", "CUJ 5: A weakness returns",
//! "Record" (kinds and states, fix lines), "Re-test" and "Detailed Implementation Plan",
//! "5. `crates/gateway/`".

use std::collections::{BTreeMap, BTreeSet, HashMap};

use checks::Library;
use serde_json::Value;

/// A pair of target and check id.
type Pair = (String, String);

/// What the record shows of one pair.
#[derive(Debug, Default)]
struct Track {
    /// A check line of the pair had state `finding`.
    finding: bool,
    /// The pair is closed.
    closed: bool,
    /// An approver declined a plan of the pair.
    declined: bool,
    /// The state of the latest check line of the pair.
    latest: String,
}

/// Reads the record one line at a time.
#[derive(Debug, Default)]
pub struct Scanner {
    pairs: BTreeMap<Pair, Track>,
    /// The pair of each plan id in `outputs.plan.plan_id` of a check line.
    plans: HashMap<String, Pair>,
}

/// The pairs of the record that `retest` runs and the pairs it cannot run.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Selection {
    /// The check ids to run on each target, both sorted.
    pub run: BTreeMap<String, BTreeSet<String>>,
    /// The closed pairs whose check id names no built-in check, sorted.
    pub skipped_checks: Vec<(String, String)>,
}

impl Scanner {
    /// Takes the next line of the record.
    pub fn line(&mut self, line: &Value) {
        let text = |key: &str| line.get(key).and_then(Value::as_str);
        if text("component") != Some("gateway") {
            return;
        }
        match (text("kind"), text("action")) {
            (Some("check"), Some("check" | "fix_plan" | "retest")) => self.check(line),
            (Some("outcome"), Some("apply")) if text("state") == Some("applied") => {
                let pair = text("corr").and_then(|corr| self.plans.get(corr));
                if let Some(track) = pair.and_then(|pair| self.pairs.get_mut(pair))
                    && track.finding
                {
                    track.closed = true;
                }
            }
            (Some("decline"), _) => {
                let pair = text("corr").and_then(|corr| self.plans.get(corr));
                if let Some(track) = pair.and_then(|pair| self.pairs.get_mut(pair)) {
                    track.declined = true;
                }
            }
            _ => {}
        }
    }

    /// Takes a check line of a pair.
    fn check(&mut self, line: &Value) {
        let (Some(target), Some(check), Some(state)) = (
            line.get("target").and_then(Value::as_str),
            line.pointer("/outputs/check").and_then(Value::as_str),
            line.get("state").and_then(Value::as_str),
        ) else {
            return;
        };
        let pair = (target.to_string(), check.to_string());
        if let Some(id) = line
            .pointer("/outputs/plan/plan_id")
            .and_then(Value::as_str)
        {
            self.plans.insert(id.to_string(), pair.clone());
        }
        let track = self.pairs.entry(pair).or_default();
        match state {
            "finding" => track.finding = true,
            "clean" if track.finding => track.closed = true,
            _ => {}
        }
        track.latest = state.to_string();
    }

    /// The selection, against the built-in library.
    pub fn finish(self, library: &Library) -> Selection {
        let mut selection = Selection::default();
        for ((target, check), track) in self.pairs {
            let file = library.check(&check);
            let open_for_a_person = file.is_some_and(|c| track.declined || c.no_plan().is_some())
                && track.finding
                && track.latest != "clean";
            if !(track.closed || open_for_a_person) {
                continue;
            }
            if file.is_none() {
                selection.skipped_checks.push((target, check));
                continue;
            }
            selection.run.entry(target).or_default().insert(check);
        }
        selection
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use serde_json::json;

    fn line(kind: &str, action: &str, target: &str, state: Option<&str>, outputs: Value) -> Value {
        json!({
            "kind": kind,
            "component": "gateway",
            "action": action,
            "target": target,
            "corr": null,
            "outputs": outputs,
            "state": state,
        })
    }

    /// A check line of `check` on `target` for `check` with this state.
    fn checked(target: &str, check: &str, state: &str) -> Value {
        line(
            "check",
            "check",
            target,
            Some(state),
            json!({ "check": check }),
        )
    }

    /// The check line of a `fix_plan` that made the plan `id`.
    fn planned(target: &str, check: &str, id: &str) -> Value {
        let mut l = line(
            "check",
            "fix_plan",
            target,
            Some("finding"),
            json!({ "check": check, "plan": { "plan_id": id } }),
        );
        l["corr"] = json!(id);
        l
    }

    fn outcome(target: &str, id: &str, action: &str, state: &str) -> Value {
        let mut l = line(
            "outcome",
            action,
            target,
            Some(state),
            json!({ "plan_id": id }),
        );
        l["corr"] = json!(id);
        l
    }

    fn select(lines: &[Value]) -> Selection {
        let mut scanner = Scanner::default();
        for l in lines {
            scanner.line(l);
        }
        scanner.finish(&Library::built_in().unwrap())
    }

    fn runs(pairs: &[(&str, &str)]) -> Selection {
        let mut selection = Selection::default();
        for (target, check) in pairs {
            selection
                .run
                .entry(target.to_string())
                .or_default()
                .insert(check.to_string());
        }
        selection
    }

    const LOGIN: &str = "ssh-password-login";
    const PORT: &str = "management-port-public";
    const PACKAGE: &str = "package-below-fixed";
    /// A reversible check whose step the helper does not perform.
    const DROP: &str = "firewall-default-drop";

    #[test]
    fn a_finding_then_a_clean_line_closes_the_pair() {
        let lines = [
            checked("web-1", LOGIN, "finding"),
            checked("web-1", LOGIN, "clean"),
        ];
        assert_eq!(select(&lines), runs(&[("web-1", LOGIN)]));
    }

    #[test]
    fn a_finding_alone_and_a_clean_line_alone_do_not_close() {
        assert_eq!(select(&[checked("web-1", LOGIN, "finding")]), runs(&[]));
        assert_eq!(select(&[checked("web-1", LOGIN, "clean")]), runs(&[]));
        // A clean line before the finding does not close it either.
        let lines = [
            checked("web-1", LOGIN, "clean"),
            checked("web-1", LOGIN, "finding"),
        ];
        assert_eq!(select(&lines), runs(&[]));
        // Nor does a check_failed line.
        let lines = [
            checked("web-1", LOGIN, "finding"),
            checked("web-1", LOGIN, "check_failed"),
        ];
        assert_eq!(select(&lines), runs(&[]));
    }

    #[test]
    fn an_open_human_only_finding_is_run() {
        assert_eq!(
            select(&[checked("web-1", PACKAGE, "finding")]),
            runs(&[("web-1", PACKAGE)])
        );
        // A check_failed line after the finding keeps it in the set.
        let lines = [
            checked("web-1", PACKAGE, "finding"),
            checked("web-1", PACKAGE, "check_failed"),
        ];
        assert_eq!(select(&lines), runs(&[("web-1", PACKAGE)]));
        // A human-only pair with no finding is not.
        assert_eq!(
            select(&[checked("web-1", PACKAGE, "check_failed")]),
            runs(&[])
        );
    }

    #[test]
    fn an_open_finding_whose_step_is_not_performed_is_run() {
        let library = Library::built_in().unwrap();
        let check = library.check(DROP).unwrap();
        assert_eq!(check.class(), checks::Class::Reversible);
        assert!(!check.step_is_performed());
        let open = checked("web-1", DROP, "finding");
        assert_eq!(
            select(std::slice::from_ref(&open)),
            runs(&[("web-1", DROP)])
        );
        // A check_failed line after the finding keeps it in the set.
        let failed = checked("web-1", DROP, "check_failed");
        assert_eq!(select(&[open.clone(), failed]), runs(&[("web-1", DROP)]));
        // A clean line closes the pair, and a closed pair is run too.
        let clean = checked("web-1", DROP, "clean");
        assert_eq!(select(&[open, clean]), runs(&[("web-1", DROP)]));
        // With no finding, it is not run.
        assert_eq!(select(&[checked("web-1", DROP, "clean")]), runs(&[]));
    }

    #[test]
    fn a_closed_human_only_pair_is_run() {
        let lines = [
            checked("web-1", PACKAGE, "finding"),
            checked("web-1", PACKAGE, "clean"),
        ];
        assert_eq!(select(&lines), runs(&[("web-1", PACKAGE)]));
    }

    #[test]
    fn an_open_finding_of_a_reversible_check_is_not_run() {
        let lines = [
            checked("web-1", PORT, "finding"),
            checked("web-1", LOGIN, "finding"),
        ];
        assert_eq!(select(&lines), runs(&[]));
    }

    #[test]
    fn an_open_finding_with_a_declined_plan_is_run() {
        let mut declined = line("decline", "fix_decline", "web-1", None, json!({}));
        declined["corr"] = json!("p1");
        let lines = [
            planned("web-1", LOGIN, "p1"),
            // The other finding of the target has no declined plan.
            checked("web-1", PORT, "finding"),
            declined,
        ];
        assert_eq!(select(&lines), runs(&[("web-1", LOGIN)]));
    }

    #[test]
    fn a_closed_pair_with_no_built_in_check_is_skipped() {
        let lines = [
            checked("web-1", "renamed-check", "finding"),
            checked("web-1", "renamed-check", "clean"),
            checked("db-1", "removed-check", "finding"),
            checked("db-1", "removed-check", "clean"),
            checked("web-1", LOGIN, "finding"),
            checked("web-1", LOGIN, "clean"),
            // Open, so neither run nor skipped.
            checked("web-1", "other-check", "finding"),
        ];
        let mut expected = runs(&[("web-1", LOGIN)]);
        expected.skipped_checks = vec![
            ("db-1".into(), "removed-check".into()),
            ("web-1".into(), "renamed-check".into()),
        ];
        assert_eq!(select(&lines), expected);
    }

    #[test]
    fn a_finding_then_an_applied_plan_closes_the_pair() {
        let lines = [
            planned("web-1", LOGIN, "p1"),
            outcome("web-1", "p1", "apply", "applied"),
        ];
        assert_eq!(select(&lines), runs(&[("web-1", LOGIN)]));
        // A plan that ended other than applied does not.
        let lines = [
            planned("web-1", LOGIN, "p1"),
            outcome("web-1", "p1", "apply", "failed"),
        ];
        assert_eq!(select(&lines), runs(&[]));
    }

    #[test]
    fn an_applied_plan_of_another_pair_does_not_close() {
        let lines = [
            checked("web-1", PORT, "finding"),
            planned("web-1", LOGIN, "p1"),
            outcome("web-1", "p1", "apply", "applied"),
        ];
        assert_eq!(select(&lines), runs(&[("web-1", LOGIN)]));
        // An outcome whose plan id no check line holds closes nothing.
        let lines = [
            checked("web-1", PORT, "finding"),
            outcome("web-1", "p9", "apply", "applied"),
        ];
        assert_eq!(select(&lines), runs(&[]));
    }

    #[test]
    fn a_fix_plan_line_of_the_pair_counts() {
        let mut clean = checked("web-1", LOGIN, "clean");
        clean["action"] = json!("fix_plan");
        let lines = [checked("web-1", LOGIN, "finding"), clean];
        assert_eq!(select(&lines), runs(&[("web-1", LOGIN)]));
        let mut retested = checked("web-1", LOGIN, "clean");
        retested["action"] = json!("retest");
        let lines = [planned("web-1", LOGIN, "p1"), retested];
        assert_eq!(select(&lines), runs(&[("web-1", LOGIN)]));
    }

    #[test]
    fn a_pair_stays_closed() {
        // After a later finding: the weakness returned.
        let lines = [
            checked("web-1", LOGIN, "finding"),
            checked("web-1", LOGIN, "clean"),
            checked("web-1", LOGIN, "finding"),
        ];
        assert_eq!(select(&lines), runs(&[("web-1", LOGIN)]));
        // After the plan that closed it was reversed.
        let lines = [
            planned("web-1", LOGIN, "p1"),
            outcome("web-1", "p1", "apply", "applied"),
            outcome("web-1", "p1", "reverse", "reversed"),
        ];
        assert_eq!(select(&lines), runs(&[("web-1", LOGIN)]));
    }

    #[test]
    fn other_lines_do_not_count() {
        let finding = checked("web-1", LOGIN, "finding");
        let mut others = Vec::new();
        for (key, value) in [
            ("kind", json!("refusal")),
            ("component", json!("executor")),
            ("component", Value::Null),
            ("action", json!("scope_check")),
            ("target", Value::Null),
        ] {
            let mut clean = checked("web-1", LOGIN, "clean");
            clean[key] = value;
            others.push(clean);
        }
        let mut no_check = checked("web-1", LOGIN, "clean");
        no_check["outputs"] = json!({});
        others.push(no_check);
        for other in others {
            assert_eq!(
                select(&[finding.clone(), other.clone()]),
                runs(&[]),
                "{other}"
            );
        }
        // An outcome of another component does not close the pair.
        let mut applied = outcome("web-1", "p1", "apply", "applied");
        applied["component"] = json!("executor");
        assert_eq!(select(&[planned("web-1", LOGIN, "p1"), applied]), runs(&[]));
    }

    #[test]
    fn targets_and_checks_come_sorted() {
        let mut lines = Vec::new();
        for (target, check) in [("web-2", PORT), ("db-1", LOGIN), ("web-2", LOGIN)] {
            lines.push(checked(target, check, "finding"));
            lines.push(checked(target, check, "clean"));
        }
        let selection = select(&lines);
        let order: Vec<(&String, Vec<&String>)> = selection
            .run
            .iter()
            .map(|(t, c)| (t, c.iter().collect()))
            .collect();
        assert_eq!(
            format!("{order:?}"),
            r#"[("db-1", ["ssh-password-login"]), ("web-2", ["management-port-public", "ssh-password-login"])]"#
        );
    }
}
