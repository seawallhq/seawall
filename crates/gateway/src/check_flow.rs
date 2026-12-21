//! The gateway operation `check`: it runs the checks of the built-in library against a target
//! that passed the gate, through `read.rs`, and gives one record line for each check that the
//! target's distribution has.
//!
//! The library is built into the gateway, as the helper is: `main.rs` loads
//! `checks::Library::built_in()` once at start. The run on a target reads `os_release` first,
//! then each read of the checks once, in check-id order and read order. It evaluates the checks
//! with `Check::evaluate`, a required check before the checks that require it. The run takes the
//! read as a function, so the unit tests give it a fake read with no SSH. After a read ends as
//! `unreachable` or `host_key_mismatch`, the run connects to the target no more: each
//! remaining read fails with the cut-off reason, so an unreachable target costs one timeout.

use std::collections::{BTreeMap, BTreeSet};

use checks::{
    Check, Class, Context, Fact, FindingItem, Library, ReadKey, ReadOutcome, RequirementState,
    State,
};
use serde_json::{Value, json};

use gateway::read::ReadError;

/// A read that gave no value: the reason of `read.rs` and its text.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Failure {
    reason: &'static str,
    detail: String,
}

impl Failure {
    /// The outcome that the library evaluates: `deadline` for a read whose deadline passed,
    /// `read_failed` for every other failure.
    fn outcome(&self) -> ReadOutcome {
        let reason = if self.reason == "deadline" {
            "deadline"
        } else {
            "read_failed"
        };
        ReadOutcome::Failed {
            reason: reason.to_string(),
            detail: self.detail.clone(),
        }
    }
}

/// The reason of the target line: no check of the run lists the target's distribution, so the
/// target is `not_checked`.
pub const NO_CHECKS_FOR_DISTRIBUTION: &str = "no_checks_for_distribution";

/// One record line of a target: the line of one check, or the target line of a target on which
/// no check of the run has a line.
#[derive(Debug, PartialEq)]
pub struct Line {
    /// The id of the check, or `None` for the target line.
    pub check: Option<String>,
    /// `finding`, `clean`, `check_failed` or `not_checked`.
    pub state: &'static str,
    /// The reason of `check_failed` and `not_checked`, or `None`.
    pub reason: Option<String>,
    /// The items of a finding, empty for any other state.
    pub items: Vec<FindingItem>,
    /// The `outputs` of the record line.
    pub outputs: Value,
}

impl Line {
    /// The entry of the response's `lines` for this line on the target, with the fingerprint
    /// of its record line. The target line has no items and no results.
    pub fn entry(&self, target: &str, fingerprint: &str) -> Value {
        let list = |key: &str| self.outputs.get(key).cloned().unwrap_or_else(|| json!([]));
        json!({
            "target": target,
            "check": self.check,
            "state": self.state,
            "reason": self.reason,
            "items": list("items"),
            "results": list("results"),
            "fingerprint": fingerprint,
        })
    }
}

/// The name of a class, as an area file writes it.
fn class_name(class: Class) -> &'static str {
    match class {
        Class::Reversible => "reversible",
        Class::HumanOnly => "human-only",
    }
}

/// The argument of a read as the helper takes it: its words joined by one space, or `None`.
fn argument(key: &ReadKey) -> Option<String> {
    (!key.words.is_empty()).then(|| key.words.join(" "))
}

/// The reads of one target, each once, with the cut-off after a read that cut the target off.
struct Reader<R> {
    read: R,
    /// The failure that every further read gives, after a read that cut the target off.
    cut: Option<Failure>,
    values: BTreeMap<ReadKey, Result<String, Failure>>,
}

impl<R> Reader<R>
where
    R: FnMut(&str, Option<&str>) -> Result<String, ReadError>,
{
    /// Reads the key, unless it was read before, or gives the cut-off failure when an earlier
    /// read cut the target off.
    fn read(&mut self, key: &ReadKey) {
        if self.values.contains_key(key) {
            return;
        }
        let value = match &self.cut {
            Some(cut) => Err(cut.clone()),
            None => {
                let argument = argument(key);
                (self.read)(key.fact.name(), argument.as_deref()).map_err(|e| {
                    let cut = match e {
                        ReadError::Unreachable(_) => Some("not tried after an unreachable read"),
                        ReadError::HostKeyMismatch { .. } => {
                            Some("not tried after a host key mismatch")
                        }
                        _ => None,
                    };
                    if let Some(detail) = cut {
                        self.cut = Some(Failure {
                            reason: e.reason(),
                            detail: detail.into(),
                        });
                    }
                    Failure {
                        reason: e.reason(),
                        detail: e.detail(),
                    }
                })
            }
        };
        self.values.insert(key.clone(), value);
    }
}

/// The given checks and every check that they require, a required check before the checks that
/// require it, and in id order otherwise.
fn requirement_order<'a>(library: &'a Library, checks: &[&'a Check]) -> Vec<&'a Check> {
    fn visit<'a>(
        library: &'a Library,
        check: &'a Check,
        seen: &mut BTreeSet<String>,
        order: &mut Vec<&'a Check>,
    ) {
        if !seen.insert(check.id().to_string()) {
            return;
        }
        let mut required: Vec<&String> = check.requires().iter().collect();
        required.sort();
        for id in required {
            // The library refuses a `requires` that names no check, and a cycle.
            if let Some(required) = library.check(id) {
                visit(library, required, seen, order);
            }
        }
        order.push(check);
    }
    let mut given: Vec<&'a Check> = checks.to_vec();
    given.sort_by(|a, b| a.id().cmp(b.id()));
    let mut seen = BTreeSet::new();
    let mut order = Vec::new();
    for check in given {
        visit(library, check, &mut seen, &mut order);
    }
    order
}

/// Runs the checks on one target that passed the gate, with every check that they require. It
/// reads `os_release` first, then each read of the checks that the target's distribution has,
/// once. It gives one line for each check that is not `skipped`, in evaluation order, or the
/// target line when no check has a line.
pub fn run<R>(library: &Library, checks: &[&Check], read: R) -> Vec<Line>
where
    R: FnMut(&str, Option<&str>) -> Result<String, ReadError>,
{
    let order = requirement_order(library, checks);
    let mut reader = Reader {
        read,
        cut: None,
        values: BTreeMap::new(),
    };
    let os_release_key = ReadKey {
        fact: Fact::OsRelease,
        words: Vec::new(),
    };
    reader.read(&os_release_key);
    let os_release = reader.values[&os_release_key].clone();
    // A value that os_release cannot print is no distribution: every check is check_failed.
    let distribution = os_release
        .as_ref()
        .ok()
        .filter(|v| Fact::OsRelease.can_print(v))
        .cloned();
    let mut by_id = order.clone();
    by_id.sort_by(|a, b| a.id().cmp(b.id()));
    for check in by_id {
        // A check of another distribution writes no line, so its reads are not needed.
        if let Some(d) = &distribution
            && !check.distributions().iter().any(|x| x == d)
        {
            continue;
        }
        for key in check.needed_reads() {
            reader.read(&key);
        }
    }
    let outcomes: BTreeMap<ReadKey, ReadOutcome> = reader
        .values
        .iter()
        .map(|(key, value)| {
            let outcome = match value {
                Ok(v) => ReadOutcome::Complete(v.clone()),
                Err(failure) => failure.outcome(),
            };
            (key.clone(), outcome)
        })
        .collect();

    let mut requirements: BTreeMap<String, RequirementState> = BTreeMap::new();
    let mut lines = Vec::new();
    for check in order {
        let evaluation = check.evaluate(&Context {
            distribution: distribution.as_deref(),
            reads: &outcomes,
            requirements: &requirements,
        });
        let requirement = match evaluation.state {
            State::Clean => RequirementState::Clean,
            state => RequirementState::NotClean {
                state,
                reason: evaluation.reason.clone(),
            },
        };
        requirements.insert(check.id().to_string(), requirement);
        let state = match evaluation.state {
            State::Skipped => continue,
            state => state.as_str(),
        };
        let results: Vec<Value> = check
            .needed_reads()
            .iter()
            .map(|key| {
                let value = reader.values.get(key);
                let mut result = json!({
                    "fact": key.fact.name(),
                    "argument": argument(key),
                    "value": value.and_then(|v| v.as_ref().ok()),
                });
                if let Some(Err(failure)) = value {
                    result["read_reason"] = json!(failure.reason);
                    result["detail"] = json!(failure.detail);
                }
                result
            })
            .collect();
        let items: Vec<Value> = evaluation
            .items
            .iter()
            .map(|i| json!({ "key": i.key, "fields": i.fields }))
            .collect();
        let mut outputs = json!({
            "check": check.id(),
            "class": class_name(check.class()),
            "reason": evaluation.reason,
            "items": items,
            "results": results,
        });
        if let Some(requirement) = &evaluation.requirement {
            outputs["requirement"] = json!(requirement);
        }
        add_os_release(&mut outputs, &os_release);
        lines.push(Line {
            check: Some(check.id().to_string()),
            state,
            reason: evaluation.reason,
            items: evaluation.items,
            outputs,
        });
    }
    if lines.is_empty() {
        // Nothing was checked on the target, so the line must not count as clean.
        lines.push(Line {
            check: None,
            state: State::NotChecked.as_str(),
            reason: Some(NO_CHECKS_FOR_DISTRIBUTION.to_string()),
            items: Vec::new(),
            outputs: json!({
                "check": null,
                "checks": 0,
                "reason": NO_CHECKS_FOR_DISTRIBUTION,
                "os_release": os_release.as_ref().ok(),
            }),
        });
    }
    lines
}

/// Adds the value of `os_release` to the outputs of a line, or `null` with the reason and the text
/// of its failed read.
fn add_os_release(outputs: &mut Value, os_release: &Result<String, Failure>) {
    match os_release {
        Ok(value) => outputs["os_release"] = json!(value),
        Err(failure) => {
            outputs["os_release"] = Value::Null;
            outputs["os_release_reason"] = json!(failure.reason);
            outputs["os_release_detail"] = json!(failure.detail);
        }
    }
}

/// Whether the argument of a `fix_plan` fits the check: the words of one of its reads, joined
/// by one space, or `None` for a check with a read that takes no argument.
pub fn fits(check: &Check, argument: Option<&str>) -> bool {
    check.needed_reads().iter().any(|key| match argument {
        None => key.words.is_empty(),
        Some(a) => !key.words.is_empty() && key.words.join(" ") == a,
    })
}

/// The item of a finding line for the argument of a `fix_plan`: the item whose key is the
/// argument, or for `None` the item of the check's read that takes no argument, whose key is the
/// fact's name. `None` when the line is not a finding or has no such item.
pub fn finding_item<'a>(
    check: &Check,
    line: &'a Line,
    argument: Option<&str>,
) -> Option<&'a FindingItem> {
    if line.state != State::Finding.as_str() {
        return None;
    }
    let key = match argument {
        Some(a) => a.to_string(),
        None => check
            .needed_reads()
            .into_iter()
            .find(|k| k.words.is_empty())?
            .fact
            .name()
            .to_string(),
    };
    line.items.iter().find(|i| i.key == key)
}

/// The advice of a human-only finding item: `<item key> <item fields>: <advice of the check>`.
pub fn advice(check: &Check, item: &FindingItem) -> String {
    let mut head = item.key.clone();
    for field in &item.fields {
        head.push(' ');
        head.push_str(field);
    }
    format!("{head}: {}", check.advice())
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::HashMap;

    fn library() -> Library {
        Library::built_in().unwrap()
    }

    /// A fake read from a table of commands, which keeps the commands it was given. A command
    /// that the table does not hold gives `cannot_read`.
    struct Fake {
        replies: HashMap<String, Result<String, ReadError>>,
        calls: Vec<String>,
    }

    impl Fake {
        fn new(replies: &[(&str, Result<&str, ReadError>)]) -> Fake {
            Fake {
                replies: replies
                    .iter()
                    .map(|(c, r)| ((*c).to_string(), r.clone().map(str::to_owned)))
                    .collect(),
                calls: Vec::new(),
            }
        }

        fn read(&mut self, fact: &str, argument: Option<&str>) -> Result<String, ReadError> {
            let command = match argument {
                Some(a) => format!("{fact} {a}"),
                None => fact.to_string(),
            };
            self.calls.push(command.clone());
            self.replies
                .get(&command)
                .cloned()
                .unwrap_or_else(|| Err(ReadError::CannotRead("no such fact".into())))
        }
    }

    /// Runs the checks of these ids of the library with the fake read.
    fn run_ids(library: &Library, ids: &[&str], fake: &mut Fake) -> Vec<Line> {
        let checks: Vec<&Check> = ids.iter().map(|id| library.check(id).unwrap()).collect();
        run(library, &checks, |f: &str, a: Option<&str>| fake.read(f, a))
    }

    const ALL: [&str; 4] = [
        "default-account-unlocked",
        "management-port-public",
        "package-below-fixed",
        "ssh-password-login",
    ];

    #[test]
    fn a_line_holds_each_read() {
        let library = library();
        let mut fake = Fake::new(&[
            ("ssh_password_login", Ok("enabled")),
            ("os_release", Ok("debian 13")),
            ("package_version libde265-0", Ok("1.1.3-0+deb13u1")),
        ]);
        let lines = run_ids(
            &library,
            &["ssh-password-login", "package-below-fixed"],
            &mut fake,
        );
        assert_eq!(lines.len(), 2);
        let package = &lines[0];
        assert_eq!(package.check.as_deref(), Some("package-below-fixed"));
        assert_eq!(package.state, "clean");
        assert_eq!(package.outputs["class"], "human-only");
        assert_eq!(package.outputs["os_release"], "debian 13");
        assert!(package.outputs.get("os_release_reason").is_none());
        assert_eq!(
            package.outputs["results"],
            json!([{"fact": "package_version", "argument": "libde265-0", "value": "1.1.3-0+deb13u1"}])
        );
        let ssh = &lines[1];
        assert_eq!(ssh.state, "finding");
        assert_eq!(ssh.reason, None);
        assert_eq!(
            ssh.items,
            [FindingItem {
                key: "ssh_password_login".into(),
                fields: vec!["enabled".into()],
            }]
        );
        assert_eq!(
            ssh.outputs,
            json!({
                "check": "ssh-password-login",
                "class": "reversible",
                "reason": null,
                "items": [{"key": "ssh_password_login", "fields": ["enabled"]}],
                "results": [
                    {"fact": "ssh_password_login", "argument": null, "value": "enabled"}
                ],
                "os_release": "debian 13",
            })
        );
        assert_eq!(
            ssh.entry("web-1", "fp"),
            json!({
                "target": "web-1",
                "check": "ssh-password-login",
                "state": "finding",
                "reason": null,
                "items": [{"key": "ssh_password_login", "fields": ["enabled"]}],
                "results": [
                    {"fact": "ssh_password_login", "argument": null, "value": "enabled"}
                ],
                "fingerprint": "fp",
            })
        );
        drop(lines);
        assert_eq!(
            fake.calls,
            [
                "os_release",
                "package_version libde265-0",
                "ssh_password_login"
            ]
        );
    }

    #[test]
    fn os_release_is_read_once_and_first() {
        let library = library();
        let mut fake = Fake::new(&[("os_release", Ok("ubuntu 24.04"))]);
        let lines = run_ids(&library, &ALL, &mut fake);
        assert_eq!(lines.len(), 4);
        let mut expected = vec!["os_release".to_string()];
        for account in checks::ACCOUNTS {
            expected.push(format!("account_state {account}"));
        }
        expected.push("listening 8080".into());
        expected.push("package_version libde265-0".into());
        expected.push("ssh_password_login".into());
        assert_eq!(fake.calls, expected);
    }

    #[test]
    fn a_failed_read_gives_read_failed_with_its_reason_and_detail() {
        let library = library();
        let mut fake = Fake::new(&[
            ("os_release", Ok("debian 13")),
            ("account_state guest", Ok("unlocked")),
        ]);
        let lines = run_ids(
            &library,
            &["default-account-unlocked", "ssh-password-login"],
            &mut fake,
        );
        // guest is a finding, and the other accounts are unread: a finding wins.
        let accounts = &lines[0];
        assert_eq!(accounts.state, "finding");
        assert_eq!(accounts.reason, None);
        assert_eq!(
            accounts.outputs["items"],
            json!([{"key": "guest", "fields": ["unlocked"]}])
        );
        let admin = &accounts.outputs["results"][0];
        assert_eq!(
            *admin,
            json!({
                "fact": "account_state",
                "argument": "admin",
                "value": null,
                "read_reason": "cannot_read",
                "detail": "no such fact",
            })
        );
        let guest = &accounts.outputs["results"][2];
        assert_eq!(guest["value"], "unlocked");
        assert!(guest.get("read_reason").is_none());
        let ssh = &lines[1];
        assert_eq!(ssh.state, "check_failed");
        assert_eq!(ssh.reason.as_deref(), Some("read_failed"));
        assert_eq!(ssh.outputs["reason"], "read_failed");
        assert_eq!(ssh.outputs["results"][0]["read_reason"], "cannot_read");
        assert_eq!(ssh.outputs["results"][0]["detail"], "no such fact");
    }

    #[test]
    fn a_read_past_its_deadline_gives_deadline() {
        let library = library();
        let mut fake = Fake::new(&[
            ("os_release", Ok("debian 13")),
            (
                "ssh_password_login",
                Err(ReadError::Deadline("the deadline passed".into())),
            ),
        ]);
        let lines = run_ids(&library, &["ssh-password-login"], &mut fake);
        assert_eq!(lines[0].state, "check_failed");
        assert_eq!(lines[0].reason.as_deref(), Some("deadline"));
        assert_eq!(lines[0].outputs["results"][0]["read_reason"], "deadline");
    }

    #[test]
    fn a_failed_os_release_read_gives_no_distribution() {
        let library = library();
        for os_release in [
            Err(ReadError::CannotRead("no os-release".into())),
            Ok("not a distribution"),
        ] {
            let mut fake = Fake::new(&[
                ("os_release", os_release.clone()),
                ("ssh_password_login", Ok("enabled")),
            ]);
            let lines = run_ids(&library, &ALL, &mut fake);
            assert_eq!(lines.len(), 4);
            for line in &lines {
                assert_eq!(line.state, "check_failed", "{}", line.outputs);
                assert_eq!(line.reason.as_deref(), Some("no_distribution"));
                assert!(line.items.is_empty());
            }
            let ssh = &lines[3].outputs;
            assert_eq!(ssh["results"][0]["value"], "enabled");
            match os_release {
                Err(_) => {
                    assert_eq!(ssh["os_release"], Value::Null);
                    assert_eq!(ssh["os_release_reason"], "cannot_read");
                    assert_eq!(ssh["os_release_detail"], "no os-release");
                }
                Ok(value) => {
                    assert_eq!(ssh["os_release"], value);
                    assert!(ssh.get("os_release_reason").is_none());
                }
            }
        }
    }

    #[test]
    fn another_distribution_gives_the_target_line() {
        let library = library();
        let mut fake = Fake::new(&[("os_release", Ok("debian 12"))]);
        let lines = run_ids(&library, &ALL, &mut fake);
        assert_eq!(
            lines,
            [Line {
                check: None,
                state: "not_checked",
                reason: Some("no_checks_for_distribution".to_string()),
                items: Vec::new(),
                outputs: json!({
                    "check": null,
                    "checks": 0,
                    "reason": "no_checks_for_distribution",
                    "os_release": "debian 12",
                }),
            }]
        );
        assert_eq!(
            lines[0].entry("web-1", "fp"),
            json!({
                "target": "web-1",
                "check": null,
                "state": "not_checked",
                "reason": "no_checks_for_distribution",
                "items": [],
                "results": [],
                "fingerprint": "fp",
            })
        );
        drop(lines);
        // The checks of another distribution read nothing.
        assert_eq!(fake.calls, ["os_release"]);
    }

    /// An area file of `ssh` with a check `base` and a check `needs-base` that requires it.
    const REQUIRES: &str = r#"
[defaults]
area = "ssh"
class = "human-only"
distributions = ["debian 13"]
profiles = ["strict"]
exposure = "hardening"

[[check]]
id = "base"
title = "Password login is off"
advice = "Some advice."
read = [{ fact = "ssh_password_login", finding_when = { equals = "enabled" } }]

[[check]]
id = "needs-base"
title = "The port is closed"
advice = "Some advice."
requires = ["base"]
read = [{ fact = "listening", argument = "8080", finding_when = { equals = "non-local firewall=allowed" } }]
"#;

    #[test]
    fn a_required_check_that_is_not_clean_gives_requirement_not_met() {
        let library = Library::parse_area("ssh", REQUIRES).unwrap();
        let mut fake = Fake::new(&[
            ("os_release", Ok("debian 13")),
            ("ssh_password_login", Ok("enabled")),
            ("listening 8080", Ok("non-local firewall=allowed")),
        ]);
        // The required check is outside the given checks: it is read and gets its line too.
        let lines = run_ids(&library, &["needs-base"], &mut fake);
        let checks: Vec<Option<&str>> = lines.iter().map(|l| l.check.as_deref()).collect();
        assert_eq!(checks, [Some("base"), Some("needs-base")]);
        assert_eq!(lines[0].state, "finding");
        assert_eq!(lines[1].state, "not_checked");
        assert_eq!(lines[1].reason.as_deref(), Some("requirement_not_met"));
        assert_eq!(lines[1].outputs["requirement"], "base");
        assert!(lines[0].outputs.get("requirement").is_none());
        drop(lines);
        assert_eq!(
            fake.calls,
            ["os_release", "ssh_password_login", "listening 8080"]
        );

        // A clean required check lets the check run.
        let mut fake = Fake::new(&[
            ("os_release", Ok("debian 13")),
            ("ssh_password_login", Ok("disabled")),
            ("listening 8080", Ok("non-local firewall=allowed")),
        ]);
        let lines = run_ids(&library, &["needs-base", "base"], &mut fake);
        assert_eq!(lines[0].state, "clean");
        assert_eq!(lines[1].state, "finding");
        assert_eq!(lines[1].reason, None);
    }

    #[test]
    fn an_unreachable_os_release_read_cuts_the_target_off() {
        let library = library();
        let mut fake = Fake::new(&[(
            "os_release",
            Err(ReadError::Unreachable("connection refused".into())),
        )]);
        let lines = run_ids(&library, &ALL, &mut fake);
        assert_eq!(lines.len(), 4);
        for line in &lines {
            assert_eq!(line.state, "check_failed", "{}", line.outputs);
            assert_eq!(line.reason.as_deref(), Some("no_distribution"));
            assert_eq!(line.outputs["os_release"], Value::Null);
            assert_eq!(line.outputs["os_release_reason"], "unreachable");
            assert_eq!(line.outputs["os_release_detail"], "connection refused");
            let results = line.outputs["results"].as_array().unwrap();
            assert!(!results.is_empty());
            for result in results {
                assert_eq!(result["value"], Value::Null);
                assert_eq!(result["read_reason"], "unreachable");
                assert_eq!(result["detail"], "not tried after an unreachable read");
            }
        }
        drop(lines);
        assert_eq!(fake.calls, ["os_release"]);
    }

    #[test]
    fn a_host_key_mismatch_after_os_release_cuts_the_target_off() {
        let mismatch = ReadError::HostKeyMismatch {
            pinned: "SHA256:pin".into(),
            offered: "SHA256:other".into(),
        };
        let library = library();
        let mut fake = Fake::new(&[
            ("os_release", Ok("debian 13")),
            ("account_state admin", Ok("absent")),
            ("account_state debian", Err(mismatch)),
        ]);
        let lines = run_ids(&library, &ALL, &mut fake);
        assert_eq!(
            fake.calls,
            ["os_release", "account_state admin", "account_state debian"]
        );
        let accounts = lines[0].outputs["results"].as_array().unwrap();
        assert_eq!(accounts[0]["value"], "absent");
        assert_eq!(accounts[1]["read_reason"], "host_key_mismatch");
        assert_eq!(
            accounts[1]["detail"],
            "the target offered SHA256:other, the pin is SHA256:pin"
        );
        let after = accounts[2..].iter().chain(
            lines[1..]
                .iter()
                .flat_map(|l| l.outputs["results"].as_array().unwrap()),
        );
        let mut count = 0;
        for result in after {
            assert_eq!(result["read_reason"], "host_key_mismatch");
            assert_eq!(result["detail"], "not tried after a host key mismatch");
            count += 1;
        }
        // Five accounts, listening 8080, package_version and ssh_password_login.
        assert_eq!(count, 8);
        for line in &lines {
            assert_eq!(line.state, "check_failed");
            assert_eq!(line.reason.as_deref(), Some("read_failed"));
            assert_eq!(line.outputs["os_release"], "debian 13");
        }
    }

    #[test]
    fn the_argument_fits_a_read_of_the_check() {
        let library = library();
        let check = |id| library.check(id).unwrap();
        assert!(fits(check("package-below-fixed"), Some("libde265-0")));
        assert!(!fits(check("package-below-fixed"), Some("openssl")));
        assert!(!fits(check("package-below-fixed"), None));
        assert!(fits(check("default-account-unlocked"), Some("guest")));
        assert!(!fits(check("default-account-unlocked"), Some("root")));
        assert!(!fits(check("default-account-unlocked"), None));
        assert!(fits(check("management-port-public"), Some("8080")));
        assert!(!fits(check("management-port-public"), Some("22")));
        assert!(fits(check("ssh-password-login"), None));
        assert!(!fits(check("ssh-password-login"), Some("guest")));
    }

    #[test]
    fn the_finding_item_of_an_argument() {
        let library = library();
        let mut fake = Fake::new(&[
            ("os_release", Ok("debian 13")),
            ("ssh_password_login", Ok("enabled")),
            ("account_state guest", Ok("unlocked")),
            ("account_state pi", Ok("locked")),
        ]);
        let lines = run_ids(
            &library,
            &["default-account-unlocked", "ssh-password-login"],
            &mut fake,
        );
        let accounts = library.check("default-account-unlocked").unwrap();
        let ssh = library.check("ssh-password-login").unwrap();
        let key = |item: Option<&FindingItem>| item.map(|i| i.key.clone());
        assert_eq!(
            key(finding_item(accounts, &lines[0], Some("guest"))).as_deref(),
            Some("guest")
        );
        assert_eq!(finding_item(accounts, &lines[0], Some("pi")), None);
        assert_eq!(finding_item(accounts, &lines[0], None), None);
        assert_eq!(
            key(finding_item(ssh, &lines[1], None)).as_deref(),
            Some("ssh_password_login")
        );
    }

    #[test]
    fn the_advice_of_a_human_only_finding() {
        let library = library();
        let package = library.check("package-below-fixed").unwrap();
        let item = FindingItem {
            key: "libde265-0".into(),
            fields: vec!["1.0.11-1".into()],
        };
        let advice = advice(package, &item);
        assert_eq!(advice, format!("libde265-0 1.0.11-1: {}", package.advice()));
        assert!(advice.contains("1.1.3-0+deb13u1"));
        assert!(advice.contains("1.0.15-1ubuntu0.2"));
    }
}
