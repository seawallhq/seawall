//! The gateway operation `report`: the current state of each target, by area and exposure.
//!
//! The current state of a target is the set of its lines in the latest complete run of `check`
//! that lists it with the profile that the scope file gives the target. A run of another profile
//! does not count, so `check --profile baseline` cannot hide a finding of a check that only the
//! profile `strict` has. A run that stopped, was interrupted or still goes does not count, and neither
//! do the lines of a run of `retest` and of `fix_plan`. So a finding that was fixed since the last
//! run still shows until the next one, and a weakness that `retest` found again does not show until
//! then: `seawall status` shows it.
//!
//! A run counts only for the machine that it checked. Its `started` line holds the host, the
//! port and the host key of each target, and a target whose scope-file entry now has others, or
//! whose run has none, has no complete run.
//!
//! [`Step`] is the small part of a record line that the rule needs. A reader of many files makes the
//! steps side by side. [`Scanner`] takes them, or the lines as `evidence::read_chain` gives them, one
//! at a time and in the order of the record. It keeps the lines of the open run and the latest state
//! of each target in each profile. [`Scanner::finish`] gives the answer of the operation, and
//! [`Scanner::current`] the state of one target, for the page. Area and exposure come from the built-in library, because a record line holds
//! neither. The module reads no file and runs no command.
//!
//! See docs/designs/check_library.md, "Changes to the gateway's check flow" and "Exit codes".

use std::collections::BTreeMap;

use checks::{CheckLine, Covers, Library, State, counts_as_accepted};
use serde_json::{Value, json};

use crate::run_line::RunLine;

/// The exposures, in the order of their ranks 1 to 4.
const EXPOSURES: [&str; 4] = [
    "initial-access",
    "privilege-escalation",
    "detection",
    "hardening",
];

/// The area and the exposure of a check id that the library does not have.
const UNKNOWN: &str = "unknown";

/// The rank of an exposure: 1 to 4, and 5 for any other name.
pub fn rank(exposure: &str) -> usize {
    EXPOSURES
        .iter()
        .position(|e| *e == exposure)
        .unwrap_or(EXPOSURES.len())
        + 1
}

/// The operation whose run a step belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// A run of `check`.
    Check,
    /// A run of `retest`. The rule of `report` does not count it.
    Retest,
}

/// The part of a `run`, `check` or `refusal` line of a run that the rule needs. Of the values
/// that were read on the target, it holds only the keys of the items and the left-out folders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// The operation of the run.
    pub action: Action,
    /// The `seq` of the line.
    pub seq: u64,
    /// The `time` of the line.
    pub time: String,
    /// The id of the run.
    pub corr: String,
    /// What the line says.
    pub body: StepBody,
}

/// What a [`Step`] says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepBody {
    /// The run started on these targets.
    Started(Vec<StartedTarget>),
    /// The run ended.
    Ended {
        /// Whether every target had its turn. A run that was stopped is not complete.
        complete: bool,
    },
    /// A line about a target.
    Result {
        /// The name of the target.
        target: String,
        /// What it says.
        line: TargetLine,
        /// The number of checks of the library that had no rule for the release of the target.
        checks_without_rule: Option<u64>,
    },
}

/// A target of a run, as its `started` line lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartedTarget {
    /// The name.
    pub name: String,
    /// The profile. `None` in a re-test, and for a line without one, which matches no profile of a
    /// scope file.
    pub profile: Option<String>,
    /// The `scope::Target::identity` of the target in the run, or null in a line without one.
    pub identity: Value,
}

/// A line about a target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetLine {
    /// The line of one check.
    Check(CheckLine),
    /// A line that stands for the whole target.
    Whole(Whole),
}

/// The state and the reason of a line that stands for the whole target: a gate line or the target
/// line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Whole {
    /// `refused` or `check_failed` for a gate line, `not_checked` for the target line.
    pub state: String,
    /// The reason.
    pub reason: Option<String>,
    /// Whether the line says that nothing at all came back from the target. The answers of `report`
    /// and `status` do not show it.
    pub no_answer: bool,
}

impl Whole {
    /// What a `check` or `refusal` line says that is not the line of one check.
    pub fn of(line: &Value) -> Whole {
        let state = if line["kind"] == "refusal" {
            Some("refused")
        } else {
            line["state"].as_str()
        };
        Whole {
            state: state.unwrap_or_default().to_string(),
            reason: line["outputs"]["reason"].as_str().map(str::to_string),
            no_answer: line["outputs"]["no_answer"] == true,
        }
    }
}

impl Step {
    /// The step of a record line, or `None` for a line that belongs to no run of `check` or
    /// `retest`, or that says nothing about a target, such as a `read` line.
    pub fn of(line: &Value) -> Option<Step> {
        if line["component"] != "gateway" {
            return None;
        }
        let action = match line["action"].as_str() {
            Some("check") => Action::Check,
            Some("retest") => Action::Retest,
            _ => return None,
        };
        // A refusal of a request that started no run can have a null `corr`.
        let corr = line["corr"].as_str()?;
        let body = match line["kind"].as_str() {
            Some("run") => StepBody::of_run(&line["outputs"]),
            // A `run_in_progress` refusal has the run's `corr` and no target.
            Some("check" | "refusal") => StepBody::Result {
                target: line["target"].as_str()?.to_string(),
                line: TargetLine::of(line),
                checks_without_rule: line["outputs"]["checks_without_rule"].as_u64(),
            },
            _ => return None,
        };
        Some(Step {
            action,
            seq: line["seq"].as_u64().unwrap_or_default(),
            time: line["time"].as_str().unwrap_or_default().to_string(),
            corr: corr.to_string(),
            body,
        })
    }
}

impl StepBody {
    /// The body of a `run` line with these `outputs`.
    fn of_run(outputs: &Value) -> StepBody {
        if outputs["phase"] != "started" {
            return StepBody::Ended {
                complete: outputs["phase"] == "complete",
            };
        }
        let names = outputs["targets"].as_array().into_iter().flatten();
        StepBody::Started(
            names
                .filter_map(Value::as_str)
                .map(|name| StartedTarget {
                    name: name.to_string(),
                    profile: outputs["profiles"][name].as_str().map(str::to_string),
                    identity: outputs["hosts"][name].clone(),
                })
                .collect(),
        )
    }
}

impl TargetLine {
    /// A `check` or `refusal` line. A line that is not the line of one check stands for the whole
    /// target.
    fn of(line: &Value) -> TargetLine {
        if let Some(check) = RunLine::of_record(line).and_then(|line| line.check_line()) {
            return TargetLine::Check(check);
        }
        TargetLine::Whole(Whole::of(line))
    }
}

/// The lines of one target in one run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Lines {
    /// The check lines, by check id.
    pub checks: BTreeMap<String, CheckLine>,
    /// The `seq` of each check line, by check id. The answer of `report` does not show it.
    pub seqs: BTreeMap<String, u64>,
    /// The line that stands for the whole target, when there is one.
    pub no_checks: Option<Whole>,
    /// The `seq` of that line. The answer of `report` does not show it.
    pub no_checks_seq: Option<u64>,
    /// The number of checks of the library that had no rule for the release of the target, when a
    /// line has it.
    pub checks_without_rule: Option<u64>,
}

/// The state of one target after its latest complete run with one profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Current {
    /// The id of the run.
    pub corr: String,
    /// The `scope::Target::identity` of the target in the run, or null in a line without one.
    pub identity: Value,
    /// The `time` of the run's `complete` line.
    pub time: String,
    /// The lines of the target.
    pub lines: Lines,
}

/// The run whose `started` line was read last, until its end line.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OpenRun {
    corr: String,
    /// The targets of the run, by name, with their lines so far.
    targets: BTreeMap<String, (StartedTarget, Lines)>,
}

/// Reads the record one line at a time.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Scanner {
    open: Option<OpenRun>,
    /// By target name and profile. A run replaces the state of its own profile only.
    current: BTreeMap<(String, String), Current>,
}

impl Scanner {
    /// Takes the next line of the record.
    pub fn line(&mut self, line: &Value) {
        if let Some(step) = Step::of(line) {
            self.step(&step);
        }
    }

    /// Takes the step of the next line of the record. `started` opens the run, `complete` makes its
    /// lines the state of its targets, and `stopped` drops them.
    pub fn step(&mut self, step: &Step) {
        if step.action != Action::Check {
            return;
        }
        match &step.body {
            StepBody::Started(targets) => {
                self.open = Some(OpenRun {
                    corr: step.corr.clone(),
                    targets: targets
                        .iter()
                        .map(|t| (t.name.clone(), (t.clone(), Lines::default())))
                        .collect(),
                });
            }
            StepBody::Result {
                target,
                line,
                checks_without_rule,
            } => {
                if let Some(open) = self.open.as_mut().filter(|o| o.corr == step.corr)
                    && let Some((_, lines)) = open.targets.get_mut(target)
                {
                    lines.add(line, step.seq);
                    lines.checks_without_rule = lines.checks_without_rule.or(*checks_without_rule);
                }
            }
            StepBody::Ended { complete } => {
                let Some(open) = self.open.take_if(|o| o.corr == step.corr) else {
                    return;
                };
                if !complete {
                    return;
                }
                for (name, (target, lines)) in open.targets {
                    let Some(profile) = target.profile else {
                        continue;
                    };
                    let current = Current {
                        corr: open.corr.clone(),
                        identity: target.identity,
                        time: step.time.clone(),
                        lines,
                    };
                    self.current.insert((name, profile), current);
                }
            }
        }
    }

    /// The state of a target after its latest complete run with this profile, or `None` when it has
    /// none. When that run has another identity, it is a run of another machine and does not count.
    pub fn current(&self, name: &str, profile: &str, identity: &Value) -> Option<&Current> {
        self.current
            .get(&(name.to_string(), profile.to_string()))
            .filter(|c| c.identity == *identity)
    }

    /// The `targets` of the answer, in the order of `targets`, and whether every line of every
    /// target counts as accepted. A target with a gate line, with the target line or with no
    /// complete run does not. Each target comes with its name, its profile and its identity in
    /// the scope file. Only the latest complete run of that profile counts, and when that run has
    /// another identity, it is a run of another machine and does not count either.
    pub fn finish<'a>(
        &self,
        targets: impl IntoIterator<Item = (&'a str, &'a str, Value)>,
        library: &Library,
    ) -> (Vec<Value>, bool) {
        let mut accepted = true;
        let targets = targets
            .into_iter()
            .map(|(name, profile, identity)| {
                let current = self.current(name, profile, &identity);
                let (entry, ok) = entry(name, profile, current, library);
                accepted &= ok;
                entry
            })
            .collect();
        (targets, accepted)
    }
}

impl Lines {
    /// The check lines without those of the checks outside the profile, which are in no count.
    pub fn of_profile(&self) -> impl Iterator<Item = (&String, &CheckLine)> {
        self.checks.iter().filter(|(_, line)| !line.outside_profile)
    }

    /// Takes the next line of the target.
    fn add(&mut self, line: &TargetLine, seq: u64) {
        match line {
            TargetLine::Check(check) => {
                self.checks.insert(check.check.clone(), check.clone());
                self.seqs.insert(check.check.clone(), seq);
            }
            TargetLine::Whole(whole) => {
                self.no_checks = Some(whole.clone());
                self.no_checks_seq = Some(seq);
            }
        }
    }
}

/// Counts of check lines by state, for each area or exposure that has a line.
type Counts<'a> = BTreeMap<&'a str, BTreeMap<&'static str, u64>>;

/// Adds a line of this state to the counts of `name`.
fn count<'a>(counts: &mut Counts<'a>, name: &'a str, state: State) {
    let states = counts.entry(name).or_insert_with(|| {
        ["clean", "finding", "check_failed", "not_checked"]
            .into_iter()
            .map(|s| (s, 0))
            .collect()
    });
    *states.entry(state.as_str()).or_default() += 1;
}

/// The entry of one target in the answer, and whether all of its lines count as accepted.
pub fn entry(
    name: &str,
    profile: &str,
    current: Option<&Current>,
    library: &Library,
) -> (Value, bool) {
    let none = Lines::default();
    let lines = current.map_or(&none, |c| &c.lines);
    // A target with no line at all must never look clean.
    let no_checks = match &lines.no_checks {
        Some(whole) => Some(json!({ "state": whole.state, "reason": whole.reason })),
        None if lines.checks.is_empty() => {
            Some(json!({ "state": "not_checked", "reason": "no_complete_run" }))
        }
        None => None,
    };
    let mut accepted = no_checks.is_none();
    let mut by_area = Counts::new();
    let mut by_exposure = Counts::new();
    let mut findings = Vec::new();
    let mut left_out = Vec::new();
    for (id, line) in &lines.checks {
        accepted &= counts_as_accepted(line, &lines.checks, &Covers::default());
        if line.outside_profile {
            continue;
        }
        let check = library.check(id);
        let exposure = check.map_or(UNKNOWN, |c| c.exposure());
        count(
            &mut by_area,
            check.map_or(UNKNOWN, |c| c.area()),
            line.state,
        );
        count(&mut by_exposure, exposure, line.state);
        if line.state == State::Finding {
            findings.push((rank(exposure), id, line.items.len()));
        }
        if let Some(mut without) = line.left_out.answer() {
            without["check"] = json!(id);
            left_out.push(without);
        }
    }
    findings.sort();
    let findings: Vec<Value> = findings
        .into_iter()
        .map(|(rank, id, items)| json!({ "check": id, "rank": rank, "items": items }))
        .collect();
    let mut entry = json!({
        "target": name,
        "profile": current.map(|_| profile),
        "corr": current.map(|c| &c.corr),
        "time": current.map(|c| &c.time),
        "no_checks": no_checks,
        "by_area": by_area,
        "by_exposure": by_exposure,
        "findings": findings,
    });
    if let Some(number) = lines.checks_without_rule {
        entry["checks_without_rule"] = json!(number);
    }
    // A clean check whose scan left out folders does not read like one of the whole server.
    if !left_out.is_empty() {
        entry["left_out"] = Value::Array(left_out);
    }
    (entry, accepted)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOGIN: &str = "ssh-password-login";
    const PACKAGE: &str = "package-below-fixed";

    /// A record line of a `check` request.
    fn line(kind: &str, corr: Value, target: Value, state: Value, outputs: Value) -> Value {
        json!({
            "kind": kind,
            "component": "gateway",
            "action": "check",
            "time": "2026-12-18T00:00:00Z",
            "corr": corr,
            "target": target,
            "state": state,
            "outputs": outputs,
        })
    }

    /// The identity of the machine behind a target's name in these tests.
    fn identity(target: &str) -> Value {
        json!({ "host": target, "port": 22, "host_key": "SHA256:a" })
    }

    /// A `run` line of the run on these targets, each with the profile `strict`.
    fn run(corr: &str, phase: &str, targets: &[&str]) -> Value {
        run_of("strict", corr, phase, targets)
    }

    /// A `run` line of the run on these targets, each with this profile.
    fn run_of(profile: &str, corr: &str, phase: &str, targets: &[&str]) -> Value {
        let profiles: BTreeMap<&str, &str> = targets.iter().map(|t| (*t, profile)).collect();
        let mut outputs = json!({ "phase": phase, "targets": targets, "profiles": profiles });
        if phase == "started" {
            let hosts: BTreeMap<&str, Value> = targets.iter().map(|t| (*t, identity(t))).collect();
            outputs["hosts"] = json!(hosts);
        }
        line("run", json!(corr), Value::Null, Value::Null, outputs)
    }

    fn checked(corr: &str, target: &str, check: &str, state: &str) -> Value {
        let items = if state == "finding" {
            json!([{ "key": "a", "fields": [] }])
        } else {
            json!([])
        };
        line(
            "check",
            json!(corr),
            json!(target),
            json!(state),
            json!({ "check": check, "reason": null, "items": items }),
        )
    }

    /// A complete run of one target with these check lines.
    fn complete(corr: &str, target: &str, checks: &[(&str, &str)]) -> Vec<Value> {
        complete_of("strict", corr, target, checks)
    }

    fn complete_of(profile: &str, corr: &str, target: &str, checks: &[(&str, &str)]) -> Vec<Value> {
        let mut lines = vec![run_of(profile, corr, "started", &[target])];
        lines.extend(checks.iter().map(|(c, s)| checked(corr, target, c, s)));
        lines.push(run_of(profile, corr, "complete", &[target]));
        lines
    }

    /// The answer's `targets` and `exit` for these names, each with the profile `strict` in the
    /// scope file.
    fn report(lines: &[Value], names: &[&str]) -> (Vec<Value>, u8) {
        report_with(lines, names, &Library::built_in().unwrap())
    }

    fn report_with(lines: &[Value], names: &[&str], library: &Library) -> (Vec<Value>, u8) {
        report_as("strict", lines, names, library)
    }

    /// The answer for these names, each with this profile in the scope file.
    fn report_as(
        profile: &str,
        lines: &[Value],
        names: &[&str],
        library: &Library,
    ) -> (Vec<Value>, u8) {
        let mut scanner = Scanner::default();
        for l in lines {
            scanner.line(l);
        }
        let wanted = names.iter().map(|n| (*n, profile, identity(n)));
        let (targets, accepted) = scanner.finish(wanted, library);
        (targets, u8::from(!accepted))
    }

    fn counts(clean: u64, finding: u64, check_failed: u64, not_checked: u64) -> Value {
        json!({ "clean": clean, "finding": finding, "check_failed": check_failed, "not_checked": not_checked })
    }

    /// The entry of a target with no complete run.
    fn never(target: &str) -> Value {
        json!({
            "target": target, "profile": null, "corr": null, "time": null,
            "no_checks": { "state": "not_checked", "reason": "no_complete_run" },
            "by_area": {}, "by_exposure": {}, "findings": [],
        })
    }

    #[test]
    fn the_latest_complete_run_wins() {
        let mut lines = complete("r1", "web-1", &[(LOGIN, "finding"), (PACKAGE, "clean")]);
        let (targets, exit) = report(&lines, &["web-1"]);
        assert_eq!(exit, 1);
        assert_eq!(targets[0]["corr"], "r1");
        assert_eq!(targets[0]["findings"][0]["check"], LOGIN);
        let mut end = complete("r2", "web-1", &[(LOGIN, "clean")]);
        // The time is that of the `complete` line.
        end.last_mut().unwrap()["time"] = json!("2026-12-19T00:00:00Z");
        lines.extend(end);
        let (targets, exit) = report(&lines, &["web-1"]);
        assert_eq!(exit, 0);
        assert_eq!(
            targets,
            [json!({
                "target": "web-1", "profile": "strict", "corr": "r2",
                "time": "2026-12-19T00:00:00Z", "no_checks": null,
                // The check that the second run did not have is gone.
                "by_area": { "ssh": counts(1, 0, 0, 0) },
                "by_exposure": { "initial-access": counts(1, 0, 0, 0) },
                "findings": [],
            })]
        );
    }

    #[test]
    fn a_run_of_another_machine_under_the_same_name_does_not_count() {
        let lines = complete("r1", "web-1", &[(LOGIN, "clean")]);
        assert_eq!(report(&lines, &["web-1"]).1, 0);
        for (field, value) in [
            ("host", json!("web-1b")),
            ("port", json!(2222)),
            ("host_key", json!("SHA256:b")),
        ] {
            let mut lines = lines.clone();
            lines[0]["outputs"]["hosts"]["web-1"][field] = value;
            let answer = report(&lines, &["web-1"]);
            assert_eq!(answer, (vec![never("web-1")], 1), "{field}");
            // A run of the new machine counts.
            lines.extend(complete("r2", "web-1", &[(LOGIN, "clean")]));
            assert_eq!(report(&lines, &["web-1"]).1, 0, "{field}");
        }
        // A `started` line with no `hosts` says nothing about the machine.
        let mut lines = lines;
        lines[0]["outputs"].as_object_mut().unwrap().remove("hosts");
        assert_eq!(report(&lines, &["web-1"]), (vec![never("web-1")], 1));
    }

    #[test]
    fn a_run_of_another_profile_does_not_count() {
        let library = Library::built_in().unwrap();
        for (own, other) in [("strict", "baseline"), ("baseline", "strict")] {
            let plain = complete_of(own, "r1", "web-1", &[(LOGIN, "finding")]);
            let mut lines = plain.clone();
            lines.extend(complete_of(other, "r2", "web-1", &[(LOGIN, "clean")]));
            let answer = report_as(own, &lines, &["web-1"], &library);
            assert_eq!(answer, report_as(own, &plain, &["web-1"], &library));
            assert_eq!(answer.1, 1, "{own}");
            assert_eq!(answer.0[0]["corr"], "r1", "{own}");
            assert_eq!(answer.0[0]["profile"], own);
            assert_eq!(answer.0[0]["findings"][0]["check"], LOGIN, "{own}");
            // A target that only the other profile checked has no state.
            assert_eq!(
                report_as(own, &lines[plain.len()..], &["web-1"], &library),
                (vec![never("web-1")], 1),
                "{own}"
            );
        }
    }

    #[test]
    fn a_changed_profile_takes_effect_at_once() {
        let library = Library::built_in().unwrap();
        let mut lines = complete_of("baseline", "r1", "web-1", &[(LOGIN, "clean")]);
        assert_eq!(report_as("baseline", &lines, &["web-1"], &library).1, 0);
        // The scope file now says strict, and no strict run has completed.
        assert_eq!(report(&lines, &["web-1"]), (vec![never("web-1")], 1));
        // An earlier strict run counts, also when a baseline run came after it.
        lines.splice(0..0, complete("r0", "web-1", &[(LOGIN, "finding")]));
        let (targets, exit) = report(&lines, &["web-1"]);
        assert_eq!((&targets[0]["corr"], exit), (&json!("r0"), 1));
    }

    #[test]
    fn a_run_with_no_profile_does_not_count() {
        for profiles in [None, Some(json!({})), Some(json!({ "web-1": 1 }))] {
            let mut lines = complete("r1", "web-1", &[(LOGIN, "clean")]);
            let outputs = lines[0]["outputs"].as_object_mut().unwrap();
            outputs.remove("profiles");
            if let Some(profiles) = &profiles {
                outputs.insert("profiles".into(), profiles.clone());
            }
            let answer = report(&lines, &["web-1"]);
            assert_eq!(answer, (vec![never("web-1")], 1), "{profiles:?}");
        }
    }

    #[test]
    fn the_newest_run_of_the_profile_decides_the_machine() {
        // The newest strict run checked another machine: the older run of the right machine does
        // not come back.
        let mut lines = complete("r1", "web-1", &[(LOGIN, "clean")]);
        let mut other = complete("r2", "web-1", &[(LOGIN, "clean")]);
        other[0]["outputs"]["hosts"]["web-1"]["host"] = json!("web-1b");
        lines.extend(other);
        assert_eq!(report(&lines, &["web-1"]), (vec![never("web-1")], 1));
    }

    #[test]
    fn a_run_with_no_complete_line_does_not_count() {
        for end in [None, Some("stopped")] {
            let mut lines = complete("r1", "web-1", &[(LOGIN, "finding")]);
            lines.push(run("r2", "started", &["web-1", "web-2"]));
            lines.push(checked("r2", "web-1", LOGIN, "clean"));
            lines.extend(end.map(|phase| run("r2", phase, &["web-1", "web-2"])));
            let (targets, exit) = report(&lines, &["web-1", "web-2"]);
            assert_eq!(exit, 1);
            assert_eq!(targets[0]["corr"], "r1", "{end:?}");
            assert_eq!(targets[0]["findings"][0]["check"], LOGIN, "{end:?}");
            assert_eq!(targets[1], never("web-2"), "{end:?}");
            // A later run is read as usual, after an interrupted one too.
            lines.extend(complete("r3", "web-1", &[(LOGIN, "clean")]));
            let (targets, exit) = report(&lines, &["web-1"]);
            assert_eq!((&targets[0]["corr"], exit), (&json!("r3"), 0), "{end:?}");
        }
    }

    #[test]
    fn refusals_of_other_requests_change_nothing() {
        let not_in_scope = line(
            "refusal",
            Value::Null,
            json!("web-1"),
            Value::Null,
            json!({ "reason": "not_in_scope" }),
        );
        let run_in_progress = line(
            "refusal",
            json!("r1"),
            Value::Null,
            Value::Null,
            json!({ "reason": "run_in_progress", "corr": "r1" }),
        );
        let plain = complete("r1", "web-1", &[(LOGIN, "clean")]);
        let mut lines = plain.clone();
        lines.splice(1..1, [not_in_scope, run_in_progress]);
        assert_eq!(report(&lines, &["web-1"]), report(&plain, &["web-1"]));
        assert_eq!(report(&lines, &["web-1"]).1, 0);
    }

    #[test]
    fn a_run_of_one_target_leaves_the_others() {
        let mut lines = vec![
            run("r1", "started", &["web-1", "web-2"]),
            checked("r1", "web-1", LOGIN, "finding"),
            checked("r1", "web-2", LOGIN, "finding"),
            run("r1", "complete", &["web-1", "web-2"]),
        ];
        lines.extend(complete("r2", "web-1", &[(LOGIN, "clean")]));
        let (targets, exit) = report(&lines, &["web-1", "web-2"]);
        assert_eq!(targets[0]["corr"], "r2");
        assert_eq!(targets[1]["corr"], "r1");
        assert_eq!(exit, 1);
        assert_eq!(report(&lines, &["web-1"]).1, 0);
    }

    /// A finding takes some hundred bytes, whatever the size of its results, so the answer needs no
    /// pages: far more checks and the most targets stay below the limit of the command line.
    #[test]
    fn an_answer_with_400_findings_on_each_of_20_targets_stays_below_16_mib() {
        let checks: Vec<String> = (0..400).map(|n| format!("{n:0>64}")).collect();
        let checks: Vec<(&str, &str)> = checks.iter().map(|id| (id.as_str(), "finding")).collect();
        let names: Vec<String> = (0..20).map(|n| format!("{n:0>64}")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let lines: Vec<Value> = names
            .iter()
            .flat_map(|name| complete(&format!("r{name}"), name, &checks))
            .collect();
        let (targets, _) = report(&lines, &names);
        assert_eq!(targets[19]["findings"].as_array().unwrap().len(), 400);
        let bytes = json!(targets).to_string().len();
        assert!(bytes < 2 * 1024 * 1024, "{bytes}");
    }

    #[test]
    fn lines_outside_a_run_do_not_count() {
        let plain = complete("r1", "web-1", &[(LOGIN, "finding")]);
        let mut lines = plain.clone();
        for action in ["retest", "fix_plan"] {
            let mut other = checked("r1", "web-1", LOGIN, "clean");
            other["action"] = json!(action);
            // Inside the run and after it.
            lines.insert(2, other.clone());
            other["corr"] = Value::Null;
            lines.push(other);
        }
        let mut executor = checked("r1", "web-1", LOGIN, "clean");
        executor["component"] = json!("executor");
        lines.insert(2, executor);
        // A line of the run after its end, and a line of a target that the run does not list.
        lines.push(checked("r1", "web-1", LOGIN, "clean"));
        lines.insert(2, checked("r1", "web-9", LOGIN, "finding"));
        assert_eq!(report(&lines, &["web-1"]), report(&plain, &["web-1"]));
        assert_eq!(report(&lines, &["web-9"]).0, [never("web-9")]);
    }

    #[test]
    fn a_target_with_no_check_line_is_never_accepted() {
        let gate = |kind: &str, state: Value, reason: &str| {
            line(
                kind,
                json!("r1"),
                json!("web-1"),
                state,
                json!({ "reason": reason }),
            )
        };
        let mut target_line = gate("check", json!("not_checked"), "no_checks_for_distribution");
        target_line["outputs"]["check"] = Value::Null;
        for (line, state, reason) in [
            (
                gate("refusal", Value::Null, "host_key_mismatch"),
                "refused",
                "host_key_mismatch",
            ),
            (
                gate("check", json!("check_failed"), "unreachable"),
                "check_failed",
                "unreachable",
            ),
            (target_line, "not_checked", "no_checks_for_distribution"),
        ] {
            let mut lines = complete("r1", "web-1", &[]);
            lines.insert(1, line);
            let (targets, exit) = report(&lines, &["web-1"]);
            assert_eq!(exit, 1, "{reason}");
            assert_eq!(targets[0]["corr"], "r1");
            assert_eq!(targets[0]["profile"], "strict");
            assert_eq!(
                targets[0]["no_checks"],
                json!({ "state": state, "reason": reason })
            );
            assert_eq!(targets[0]["by_area"], json!({}));
            assert_eq!(targets[0].get("checks_without_rule"), None);
        }
        // No run, and a complete run that wrote no line of the target.
        assert_eq!(report(&[], &["web-1"]), (vec![never("web-1")], 1));
        let (targets, exit) = report(&complete("r1", "web-1", &[]), &["web-1"]);
        assert_eq!(targets[0]["no_checks"]["reason"], "no_complete_run");
        assert_eq!(exit, 1);
        // No target at all.
        assert_eq!(report(&[], &[]), (vec![], 0));
    }

    /// The number comes from any line of the target, also when none is the target line, and it changes
    /// no exit.
    #[test]
    fn a_target_shows_the_number_of_checks_with_no_rule() {
        let mut lines = complete("r1", "web-1", &[(LOGIN, "clean")]);
        lines[1]["outputs"]["checks_without_rule"] = json!(3);
        let (targets, exit) = report(&lines, &["web-1"]);
        assert_eq!(targets[0]["checks_without_rule"], 3);
        assert_eq!(exit, 0);
    }

    /// The fault: one helper with a full section makes the answer so large that no target is shown.
    #[test]
    fn a_clean_check_names_a_few_of_its_left_out_folders() {
        let mounts: Vec<String> = (0..64).map(|n| format!("/m{n}")).collect();
        let mut lines = complete("r1", "web-1", &[(LOGIN, "clean"), (PACKAGE, "clean")]);
        lines[1]["outputs"]["results"] =
            json!([{ "fact": "scan", "argument": null, "scan": { "left_out": mounts } }]);
        let (targets, exit) = report(&lines, &["web-1"]);
        assert_eq!(
            targets[0]["left_out"],
            json!([{ "check": LOGIN, "folders": ["/m0", "/m1", "/m2"], "more": 61 }])
        );
        assert_eq!(exit, 0);
    }

    #[test]
    fn requirement_not_met_follows_its_required_check() {
        for (state, want) in [("clean", 0), ("finding", 1), ("check_failed", 1)] {
            let mut lines = complete("r1", "web-1", &[(LOGIN, state), (PACKAGE, "not_checked")]);
            lines[2]["outputs"]["reason"] = json!("requirement_not_met");
            lines[2]["outputs"]["requirement"] = json!(LOGIN);
            let (targets, exit) = report(&lines, &["web-1"]);
            assert_eq!(exit, want, "{state}");
            assert_eq!(targets[0]["by_area"]["packages"], counts(0, 0, 0, 1));
        }
    }

    #[test]
    fn a_required_check_outside_the_profile_is_in_no_count() {
        for (state, want) in [("clean", 0), ("finding", 0), ("check_failed", 1)] {
            let mut lines = complete("r1", "web-1", &[(LOGIN, state), (PACKAGE, "not_checked")]);
            lines[1]["outputs"]["profile"] = json!("requirement");
            lines[2]["outputs"]["reason"] = json!("requirement_not_met");
            lines[2]["outputs"]["requirement"] = json!(LOGIN);
            let (targets, exit) = report(&lines, &["web-1"]);
            assert_eq!(exit, want, "{state}");
            assert_eq!(targets[0]["findings"], json!([]), "{state}");
            assert_eq!(
                targets[0]["by_area"],
                json!({ "packages": counts(0, 0, 0, 1) }),
                "{state}"
            );
        }
    }

    #[test]
    fn a_check_that_the_library_lacks_counts_as_unknown() {
        let lines = complete("r1", "web-1", &[("removed-check", "finding")]);
        let (targets, exit) = report(&lines, &["web-1"]);
        assert_eq!(exit, 1);
        assert_eq!(
            targets[0]["by_area"],
            json!({ "unknown": counts(0, 1, 0, 0) })
        );
        assert_eq!(
            targets[0]["by_exposure"],
            json!({ "unknown": counts(0, 1, 0, 0) })
        );
        assert_eq!(
            targets[0]["findings"],
            json!([{ "check": "removed-check", "rank": 5, "items": 1 }])
        );
    }

    #[test]
    fn findings_come_by_rank_then_id() {
        let check = |id: &str, exposure: &str| {
            format!(
                "[[check]]\nid = \"{id}\"\ntitle = \"t\"\nclass = \"human-only\"\narea = \"ssh\"\nexposure = \"{exposure}\"\n\
                 distributions = [\"debian 13\"]\nprofiles = [\"strict\"]\nadvice = \"a\"\n\
                 read = [{{ fact = \"ssh_password_login\", finding_when = {{ equals = \"enabled\" }} }}]\n"
            )
        };
        let ids = [
            ("a-hardening", "hardening"),
            ("b-detection", "detection"),
            ("c-escalation", "privilege-escalation"),
            ("e-access", "initial-access"),
            ("d-access", "initial-access"),
        ];
        let text: String = ids.iter().map(|(id, e)| check(id, e)).collect();
        let library = Library::parse_area("ssh", &text).unwrap();
        let mut found: Vec<(&str, &str)> = ids.iter().map(|(id, _)| (*id, "finding")).collect();
        found.push(("0-removed", "finding"));
        let (targets, _) = report_with(&complete("r1", "web-1", &found), &["web-1"], &library);
        let order: Vec<(u64, &str)> = targets[0]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| (f["rank"].as_u64().unwrap(), f["check"].as_str().unwrap()))
            .collect();
        assert_eq!(
            order,
            [
                (1, "d-access"),
                (1, "e-access"),
                (2, "c-escalation"),
                (3, "b-detection"),
                (4, "a-hardening"),
                (5, "0-removed"),
            ]
        );
    }

    #[test]
    fn the_ranks_of_the_exposures() {
        assert_eq!(rank("initial-access"), 1);
        assert_eq!(rank("privilege-escalation"), 2);
        assert_eq!(rank("detection"), 3);
        assert_eq!(rank("hardening"), 4);
        assert_eq!(rank("other"), 5);
        // Every check of the library has one of the four.
        let library = Library::built_in().unwrap();
        for check in library.profile("strict").unwrap() {
            assert!(rank(check.exposure()) < 5, "{}", check.id());
        }
    }
}
