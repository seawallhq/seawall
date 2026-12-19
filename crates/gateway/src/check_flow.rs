//! The gateway operation `check`: it runs the tool's own check files against a target that
//! passed the gate, through `read.rs`, and gives one record line for each check file.
//!
//! The check files are built into the gateway, as the helper is. The per-target run takes the
//! read as a function, so the unit tests give it a fake read with no SSH. After a read ends as
//! `unreachable` or `host_key_mismatch`, the run connects to the target no more: each
//! remaining read fails with the cut-off reason, so an unreachable target costs one timeout.

use checks::{CheckFailed, CheckFile, Class, Fact, Finding, ReadFailed, State};
use serde_json::{Value, json};

use gateway::read::ReadError;

/// The tool's own check files, by file name, in file-name order.
const BUILT_IN: [(&str, &str); 4] = [
    (
        "default-account-unlocked.toml",
        include_str!("../../../checks-library/default-account-unlocked.toml"),
    ),
    (
        "management-port-public.toml",
        include_str!("../../../checks-library/management-port-public.toml"),
    ),
    (
        "package-below-fixed.toml",
        include_str!("../../../checks-library/package-below-fixed.toml"),
    ),
    (
        "ssh-password-login.toml",
        include_str!("../../../checks-library/ssh-password-login.toml"),
    ),
];

/// The built-in check files, parsed, in file-name order.
pub fn built_in() -> Result<Vec<CheckFile>, String> {
    BUILT_IN
        .iter()
        .map(|(name, text)| {
            checks::parse(text).map_err(|e| format!("the built-in check file {name}: {e}"))
        })
        .collect()
}

/// A read that gave no value: the reason of `read.rs` and its text.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Failure {
    reason: &'static str,
    detail: String,
}

/// One record line of a check file on a target.
#[derive(Debug, PartialEq)]
pub struct Line {
    /// `finding`, `check_failed` or `clean`.
    pub state: &'static str,
    /// The reason of the first `check_failed` read, or `None`.
    pub reason: Option<&'static str>,
    /// The `outputs` of the record line, with its `results`.
    pub outputs: Value,
}

/// The state of a line from the states of its reads: `finding` when any read is a finding,
/// else `check_failed` when any read is `check_failed`, else `clean`. The reason is that of
/// the first `check_failed` read, whatever the state.
fn line_state(states: &[State]) -> (&'static str, Option<&'static str>) {
    let reason = states.iter().find_map(|s| match s {
        State::CheckFailed(c) => Some(c.as_str()),
        _ => None,
    });
    let state = if states.contains(&State::Finding) {
        "finding"
    } else if reason.is_some() {
        "check_failed"
    } else {
        "clean"
    };
    (state, reason)
}

/// The name of a class, as a check file writes it.
fn class_name(class: Class) -> &'static str {
    match class {
        Class::Reversible => "reversible",
        Class::HumanOnly => "human-only",
    }
}

/// The run of the check files on one target that passed the gate.
pub struct Run<R> {
    read: R,
    /// The failure that every further read gives, after a read that cut the target off.
    cut: Option<Failure>,
    /// The read of `os_release`, when a file has the fact `package_version`.
    os_release: Option<Result<String, Failure>>,
}

impl<R> Run<R>
where
    R: FnMut(&str, Option<&str>) -> Result<String, ReadError>,
{
    /// Starts the run. It reads `os_release` once when one of the files has the fact
    /// `package_version`, and not otherwise.
    pub fn new<'a>(files: impl IntoIterator<Item = &'a CheckFile>, read: R) -> Self {
        let mut run = Run {
            read,
            cut: None,
            os_release: None,
        };
        if files
            .into_iter()
            .any(|f| f.detect.fact == Fact::PackageVersion)
        {
            run.os_release = Some(run.read("os_release", None));
        }
        run
    }

    /// One read, or the cut-off failure when an earlier read cut the target off.
    fn read(&mut self, fact: &str, argument: Option<&str>) -> Result<String, Failure> {
        if let Some(cut) = &self.cut {
            return Err(cut.clone());
        }
        (self.read)(fact, argument).map_err(|e| {
            let cut = match e {
                ReadError::Unreachable(_) => Some("not tried after an unreachable read"),
                ReadError::HostKeyMismatch { .. } => Some("not tried after a host key mismatch"),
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

    /// Runs one check file: one read for each argument in file order, or one read with no
    /// argument for a fact that takes none.
    pub fn check(&mut self, file: &CheckFile) -> Line {
        let arguments: Vec<Option<&str>> = if !file.detect.fact.arguments().is_empty() {
            file.detect
                .arguments
                .iter()
                .map(|a| Some(a.as_str()))
                .collect()
        } else {
            vec![None]
        };
        let package_version = file.detect.fact == Fact::PackageVersion;
        let os_release = self.os_release.clone();
        let mut states = Vec::with_capacity(arguments.len());
        let mut results = Vec::with_capacity(arguments.len());
        for argument in arguments {
            let value = self.read(file.detect.fact.name(), argument);
            let distribution = if package_version {
                Some(match &os_release {
                    Some(Ok(d)) => Ok(d.as_str()),
                    _ => Err(ReadFailed),
                })
            } else {
                None
            };
            let state = file.state(
                distribution,
                argument,
                value.as_deref().map_err(|_| ReadFailed),
            );
            let reason = match &state {
                State::CheckFailed(c) => Some(c.as_str()),
                _ => None,
            };
            let mut result = json!({
                "argument": argument,
                "value": value.as_ref().ok(),
                "state": state.as_str(),
                "reason": reason,
            });
            if let Err(failure) = &value {
                result["read_reason"] = json!(failure.reason);
                result["detail"] = json!(failure.detail);
            }
            if let State::CheckFailed(c @ CheckFailed::UnknownDistribution { .. }) = &state {
                result["detail"] = json!(c.to_string());
            }
            states.push(state);
            results.push(result);
        }
        let (state, reason) = line_state(&states);
        let mut outputs = json!({
            "check": file.id,
            "class": class_name(file.class),
            "fact": file.detect.fact.name(),
            "reason": reason,
            "results": results,
        });
        if package_version {
            match &os_release {
                Some(Ok(value)) => outputs["os_release"] = json!(value),
                Some(Err(failure)) => {
                    outputs["os_release"] = Value::Null;
                    outputs["os_release_reason"] = json!(failure.reason);
                    outputs["os_release_detail"] = json!(failure.detail);
                }
                None => outputs["os_release"] = Value::Null,
            }
        }
        Line {
            state,
            reason,
            outputs,
        }
    }
}

/// Whether the argument of a `fix_plan` fits the file: one of `detect.arguments` for a fact
/// that takes an argument, and none for a fact that takes none. A human-only file has no plan,
/// so this is the check of its argument that `CheckFile::plan` makes for a reversible file.
pub fn fits(file: &CheckFile, argument: Option<&str>) -> bool {
    match argument {
        None => file.detect.fact.arguments().is_empty(),
        Some(a) => {
            !file.detect.fact.arguments().is_empty() && file.detect.arguments.iter().any(|x| x == a)
        }
    }
}

/// The result for the argument in the `outputs` of a check line, when its state is `finding`.
pub fn finding_result<'a>(outputs: &'a Value, argument: Option<&str>) -> Option<&'a Value> {
    outputs["results"]
        .as_array()?
        .iter()
        .find(|r| r["argument"] == json!(argument) && r["state"] == "finding")
}

/// The advice of a human-only finding for the argument, from the check file and the `outputs`
/// of its check line, or `None` when the result for the argument is not a finding.
///
/// *   `package_version`: `<package> <installed version> is installed, and <fixed version> fixes
///     it on <distribution>`, with the fixed version of `detect.below` for the `os_release` of
///     the line.
/// *   Any other fact: `<fact> [<argument>] is <value>`.
pub fn advice(file: &CheckFile, outputs: &Value, argument: Option<&str>) -> Option<String> {
    let value = finding_result(outputs, argument)?["value"].as_str()?;
    let fact = file.detect.fact.name();
    if let (Finding::Below(below), Some(package), Some(distribution)) = (
        &file.detect.finding,
        argument,
        outputs["os_release"].as_str(),
    ) && let Some(fixed) = below.get(package).and_then(|d| d.get(distribution))
    {
        return Some(format!(
            "{package} {value} is installed, and {fixed} fixes it on {distribution}"
        ));
    }
    Some(match argument {
        Some(argument) => format!("{fact} {argument} is {value}"),
        None => format!("{fact} is {value}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::{BTreeSet, HashMap};
    use std::fs;
    use std::path::Path;

    #[test]
    fn built_in_files_are_the_files_of_the_library() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../checks-library");
        let on_disk: BTreeSet<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.ends_with(".toml"))
            .collect();
        let built: Vec<&str> = BUILT_IN.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            built,
            on_disk.iter().map(String::as_str).collect::<Vec<_>>(),
            "the built-in list, in file-name order"
        );
        let files = built_in().unwrap();
        for ((name, _), file) in BUILT_IN.iter().zip(&files) {
            assert_eq!(format!("{}.toml", file.id), *name);
        }
    }

    #[test]
    fn a_finding_wins_over_check_failed_and_clean() {
        let failed = State::CheckFailed(CheckFailed::ReadFailed);
        let other = State::CheckFailed(CheckFailed::UnexpectedValue);
        assert_eq!(line_state(&[State::Clean]), ("clean", None));
        assert_eq!(line_state(&[State::Clean, State::Clean]), ("clean", None));
        assert_eq!(
            line_state(&[State::Clean, failed.clone(), other.clone()]),
            ("check_failed", Some("read_failed"))
        );
        assert_eq!(
            line_state(&[other, State::Finding, failed]),
            ("finding", Some("unexpected_value"))
        );
        assert_eq!(line_state(&[State::Finding]), ("finding", None));
    }

    fn file(name: &str) -> CheckFile {
        built_in()
            .unwrap()
            .into_iter()
            .find(|f| f.id == name)
            .unwrap()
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

    #[test]
    fn a_line_holds_each_read() {
        let mut fake = Fake::new(&[
            ("ssh_password_login", Ok("enabled")),
            ("os_release", Ok("debian 13")),
            ("package_version libde265-0", Ok("1.1.3-0+deb13u1")),
        ]);
        let files = [file("ssh-password-login"), file("package-below-fixed")];
        let mut run = Run::new(&files, |f: &str, a: Option<&str>| fake.read(f, a));
        let line = run.check(&files[0]);
        assert_eq!(line.state, "finding");
        assert_eq!(line.reason, None);
        assert_eq!(
            line.outputs,
            json!({
                "check": "ssh-password-login",
                "class": "reversible",
                "fact": "ssh_password_login",
                "reason": null,
                "results": [
                    {"argument": null, "value": "enabled", "state": "finding", "reason": null}
                ],
            })
        );
        let line = run.check(&files[1]);
        assert_eq!(line.state, "clean");
        assert_eq!(line.outputs["class"], "human-only");
        assert_eq!(line.outputs["os_release"], "debian 13");
        assert!(line.outputs.get("os_release_reason").is_none());
        assert_eq!(line.outputs["results"][0]["argument"], "libde265-0");
        drop(run);
        assert_eq!(
            fake.calls,
            [
                "os_release",
                "ssh_password_login",
                "package_version libde265-0"
            ]
        );
    }

    #[test]
    fn no_os_release_read_without_a_package_version_file() {
        let mut fake = Fake::new(&[("ssh_password_login", Ok("disabled"))]);
        let files = [file("ssh-password-login")];
        let mut run = Run::new(&files, |f: &str, a: Option<&str>| fake.read(f, a));
        assert_eq!(run.check(&files[0]).state, "clean");
        drop(run);
        assert_eq!(fake.calls, ["ssh_password_login"]);
    }

    #[test]
    fn a_failed_read_gives_its_reason_and_detail() {
        let mut fake = Fake::new(&[
            (
                "os_release",
                Err(ReadError::CannotRead("no os-release".into())),
            ),
            ("package_version libde265-0", Ok("1.0.0")),
            ("account_state guest", Ok("unlocked")),
        ]);
        let files = [
            file("default-account-unlocked"),
            file("package-below-fixed"),
        ];
        let mut run = Run::new(&files, |f: &str, a: Option<&str>| fake.read(f, a));
        let line = run.check(&files[0]);
        // guest is a finding, and the other accounts are unread.
        assert_eq!(line.state, "finding");
        assert_eq!(line.reason, Some("read_failed"));
        let admin = &line.outputs["results"][0];
        assert_eq!(admin["argument"], "admin");
        assert_eq!(admin["value"], Value::Null);
        assert_eq!(admin["state"], "check_failed");
        assert_eq!(admin["reason"], "read_failed");
        assert_eq!(admin["read_reason"], "cannot_read");
        assert_eq!(admin["detail"], "no such fact");
        let guest = &line.outputs["results"][2];
        assert_eq!(guest["argument"], "guest");
        assert_eq!(guest["state"], "finding");
        assert!(guest.get("read_reason").is_none());
        let line = run.check(&files[1]);
        assert_eq!(line.state, "check_failed");
        assert_eq!(line.reason, Some("no_distribution"));
        assert_eq!(line.outputs["os_release"], Value::Null);
        assert_eq!(line.outputs["os_release_reason"], "cannot_read");
        assert_eq!(line.outputs["os_release_detail"], "no os-release");
    }

    #[test]
    fn an_unknown_distribution_gives_its_text() {
        let mut fake = Fake::new(&[
            ("os_release", Ok("fedora 41")),
            ("package_version libde265-0", Ok("1.0.0")),
        ]);
        let files = [file("package-below-fixed")];
        let mut run = Run::new(&files, |f: &str, a: Option<&str>| fake.read(f, a));
        let line = run.check(&files[0]);
        assert_eq!(line.state, "check_failed");
        assert_eq!(line.reason, Some("unknown_distribution"));
        let result = &line.outputs["results"][0];
        assert_eq!(result["reason"], "unknown_distribution");
        assert_eq!(
            result["detail"],
            "the check file has no fixed version of libde265-0 for the distribution fedora 41"
        );
        assert!(result.get("read_reason").is_none());
    }

    #[test]
    fn an_unreachable_os_release_read_cuts_the_target_off() {
        let mut fake = Fake::new(&[(
            "os_release",
            Err(ReadError::Unreachable("connection refused".into())),
        )]);
        let files = built_in().unwrap();
        let mut run = Run::new(&files, |f: &str, a: Option<&str>| fake.read(f, a));
        let lines: Vec<Line> = files.iter().map(|f| run.check(f)).collect();
        drop(run);
        assert_eq!(fake.calls, ["os_release"]);
        for line in &lines {
            assert_eq!(line.state, "check_failed", "{}", line.outputs);
            assert_eq!(line.reason, Some("read_failed"));
            for result in line.outputs["results"].as_array().unwrap() {
                assert_eq!(result["read_reason"], "unreachable");
                assert_eq!(result["detail"], "not tried after an unreachable read");
            }
        }
        let package = &lines[2].outputs;
        assert_eq!(package["os_release_reason"], "unreachable");
        assert_eq!(package["os_release_detail"], "connection refused");
    }

    #[test]
    fn a_host_key_mismatch_after_the_gate_cuts_the_target_off() {
        let mismatch = ReadError::HostKeyMismatch {
            pinned: "SHA256:pin".into(),
            offered: "SHA256:other".into(),
        };
        let mut fake = Fake::new(&[
            ("os_release", Ok("debian 13")),
            ("account_state admin", Ok("absent")),
            ("account_state debian", Err(mismatch)),
        ]);
        let files = built_in().unwrap();
        let mut run = Run::new(&files, |f: &str, a: Option<&str>| fake.read(f, a));
        let lines: Vec<Line> = files.iter().map(|f| run.check(f)).collect();
        drop(run);
        assert_eq!(
            fake.calls,
            ["os_release", "account_state admin", "account_state debian"]
        );
        let accounts = lines[0].outputs["results"].as_array().unwrap();
        assert_eq!(accounts[0]["state"], "clean");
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
        }
    }

    /// A human-only check file of another fact than `package_version`. None is built in.
    fn human_only(detect: &str) -> CheckFile {
        checks::parse(&format!(
            "id = \"advice-only\"\nclass = \"human-only\"\n\n[detect]\n{detect}\n"
        ))
        .unwrap()
    }

    #[test]
    fn the_argument_of_a_human_only_file() {
        let package = file("package-below-fixed");
        assert!(fits(&package, Some("libde265-0")));
        assert!(!fits(&package, Some("openssl")));
        assert!(!fits(&package, None));
        let account =
            human_only("fact = \"account_state\"\narguments = [\"guest\"]\nfinding = \"unlocked\"");
        assert!(fits(&account, Some("guest")));
        assert!(!fits(&account, Some("admin")));
        assert!(!fits(&account, None));
        let password = human_only("fact = \"ssh_password_login\"\nfinding = \"enabled\"");
        assert!(fits(&password, None));
        assert!(!fits(&password, Some("guest")));
    }

    #[test]
    fn the_advice_of_a_package_below_its_fixed_version() {
        let package = file("package-below-fixed");
        let outputs = json!({
            "os_release": "debian 13",
            "results": [{"argument": "libde265-0", "value": "1.0.11-1", "state": "finding", "reason": null}],
        });
        assert_eq!(
            advice(&package, &outputs, Some("libde265-0")).as_deref(),
            Some("libde265-0 1.0.11-1 is installed, and 1.1.3-0+deb13u1 fixes it on debian 13")
        );
        let clean = json!({
            "os_release": "debian 13",
            "results": [{"argument": "libde265-0", "value": "1.1.3-0+deb13u1", "state": "clean", "reason": null}],
        });
        assert_eq!(advice(&package, &clean, Some("libde265-0")), None);
        assert_eq!(advice(&package, &outputs, Some("openssl")), None);
    }

    #[test]
    fn the_advice_of_another_fact() {
        let password = human_only("fact = \"ssh_password_login\"\nfinding = \"enabled\"");
        let outputs = json!({
            "results": [{"argument": null, "value": "enabled", "state": "finding", "reason": null}],
        });
        assert_eq!(
            advice(&password, &outputs, None).as_deref(),
            Some("ssh_password_login is enabled")
        );
        let account =
            human_only("fact = \"account_state\"\narguments = [\"guest\"]\nfinding = \"unlocked\"");
        let outputs = json!({
            "results": [{"argument": "guest", "value": "unlocked", "state": "finding", "reason": null}],
        });
        assert_eq!(
            advice(&account, &outputs, Some("guest")).as_deref(),
            Some("account_state guest is unlocked")
        );
    }
}
