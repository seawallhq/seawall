//! Tests of the check files in checks-library/: each loads through the crate, matches its row
//! of the table in "Check files" of docs/designs/seawall.md, and lists what the test range
//! plants (range/README.md and range/machines.toml).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use checks::{
    ACCOUNTS, Check, CheckFile, CheckLine, Class, Comparison, Context, Cover, Covers, Evaluation,
    Fact, Finding, FindingItem, FormatError, Health, HealthCheck, HealthSpec, Library, NoPlan,
    PlanInputs, ReadKey, ReadOutcome, RequirementState, State, StepType, Unexpected,
    counts_as_accepted, library, load,
};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Every `*.toml` file of checks-library/, loaded, by id.
fn library() -> BTreeMap<String, CheckFile> {
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(repo().join("checks-library")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        let file = load(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        files.insert(file.id.clone(), file);
    }
    files
}

fn get<'a>(files: &'a BTreeMap<String, CheckFile>, id: &str) -> &'a CheckFile {
    files
        .get(id)
        .unwrap_or_else(|| panic!("no check file {id}"))
}

fn finding_value(file: &CheckFile) -> &str {
    match &file.detect.finding {
        Finding::Value(v) => v,
        Finding::Below(_) => panic!("{}: not a value finding", file.id),
    }
}

/// The fixed versions of package-below-fixed, by package and distribution.
fn below(file: &CheckFile) -> &BTreeMap<String, BTreeMap<String, String>> {
    match &file.detect.finding {
        Finding::Below(b) => b,
        Finding::Value(_) => panic!("{}: not a package finding", file.id),
    }
}

#[test]
fn four_files_one_per_row() {
    let files = library();
    let ids: Vec<&str> = files.keys().map(String::as_str).collect();
    assert_eq!(
        ids,
        [
            "default-account-unlocked",
            "management-port-public",
            "package-below-fixed",
            "ssh-password-login",
        ]
    );

    let ssh = get(&files, "ssh-password-login");
    assert_eq!(ssh.class, Class::Reversible);
    assert_eq!(ssh.detect.fact, Fact::SshPasswordLogin);
    assert_eq!(finding_value(ssh), "enabled");
    assert_eq!(
        ssh.fix.as_ref().unwrap().step,
        StepType::SshDisablePasswordLogin
    );
    assert_eq!(ssh.health, [Health::SshReconnect]);

    let account = get(&files, "default-account-unlocked");
    assert_eq!(account.class, Class::Reversible);
    assert_eq!(account.detect.fact, Fact::AccountState);
    assert_eq!(finding_value(account), "unlocked");
    assert_eq!(account.fix.as_ref().unwrap().step, StepType::AccountLock);
    assert_eq!(account.health, [Health::SshReconnect]);

    let port = get(&files, "management-port-public");
    assert_eq!(port.class, Class::Reversible);
    assert_eq!(port.detect.fact, Fact::Listening);
    assert_eq!(finding_value(port), "non-local firewall=allowed");
    assert_eq!(
        port.fix.as_ref().unwrap().step,
        StepType::FirewallRestrictPort
    );
    assert_eq!(port.health, [Health::SshReconnect, Health::TcpConnect]);

    let package = get(&files, "package-below-fixed");
    assert_eq!(package.class, Class::HumanOnly);
    assert_eq!(package.detect.fact, Fact::PackageVersion);
    assert!(package.fix.is_none());
    assert!(package.health.is_empty());
}

#[test]
fn lists_match_the_range() {
    let files = library();
    let account = get(&files, "default-account-unlocked");
    assert_eq!(account.detect.arguments, ACCOUNTS);
    assert!(account.detect.arguments.iter().any(|a| a == "guest"));
    assert_eq!(
        get(&files, "management-port-public").detect.arguments,
        ["8080"]
    );
    let package = get(&files, "package-below-fixed");
    assert_eq!(package.detect.arguments, ["libde265-0"]);
    let distributions: Vec<&str> = below(package)["libde265-0"]
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(distributions, ["debian 13", "ubuntu 24.04"]);
}

#[test]
fn package_matches_each_image() {
    let files = library();
    let package = get(&files, "package-below-fixed");
    let text = fs::read_to_string(repo().join("range/machines.toml")).unwrap();
    let machines: toml::Table = toml::from_str(&text).unwrap();
    // The value of os_release on the machines of each image of range/machines.toml: the
    // Debian image is Debian 13 (trixie) and the Ubuntu image Ubuntu 24.04 (noble).
    let distribution = BTreeMap::from([("debian", "debian 13"), ("ubuntu", "ubuntu 24.04")]);
    let images = machines["image"].as_table().unwrap();
    assert_eq!(images.len(), distribution.len());
    for (image, values) in images {
        let value = |key: &str| values[key].as_str().unwrap();
        let os_release = Some(Ok(distribution[image.as_str()]));
        let name = value("planted_package");
        assert_eq!(package.detect.arguments, [name], "{image}");
        assert_eq!(
            below(package)[name][distribution[image.as_str()]],
            value("fixed_version"),
            "{image}"
        );
        let state = |installed| package.state(os_release, Some(name), Ok(installed));
        assert_eq!(state(value("planted_version")), State::Finding, "{image}");
        assert_eq!(state(value("fixed_version")), State::Clean, "{image}");
    }
}

#[test]
fn planted_and_clean_values() {
    let files = library();
    let readme = fs::read_to_string(repo().join("range/README.md")).unwrap();
    // The values of the table "What is planted where": the argument, the value on a planted
    // machine and the value on a clean machine.
    for (id, argument, planted, clean) in [
        ("ssh-password-login", None, "enabled", "disabled"),
        (
            "default-account-unlocked",
            Some("guest"),
            "unlocked",
            "absent",
        ),
        (
            "management-port-public",
            Some("8080"),
            "non-local firewall=allowed",
            "not-listening",
        ),
    ] {
        let row = readme
            .lines()
            .find(|l| l.starts_with(&format!("| `{id}.toml` |")))
            .unwrap_or_else(|| panic!("no row {id} in range/README.md"));
        for value in [planted, clean] {
            assert!(row.contains(&format!("`{value}`")), "{id}: {value}");
        }
        let file = get(&files, id);
        assert_eq!(
            file.state(None, argument, Ok(planted)),
            State::Finding,
            "{id}"
        );
        assert_eq!(file.state(None, argument, Ok(clean)), State::Clean, "{id}");
    }
}

#[test]
fn reversible_files_plan_the_apply_words() {
    let files = library();
    let plan = get(&files, "ssh-password-login").plan(None).unwrap();
    assert_eq!(plan.step.name(), "ssh_disable_password_login");
    assert!(plan.parameters.is_empty());
    assert_eq!(plan.health, [HealthCheck::SshReconnect]);

    let plan = get(&files, "default-account-unlocked")
        .plan(Some("guest"))
        .unwrap();
    assert_eq!(plan.step.name(), "account_lock");
    assert_eq!(plan.parameters, ["guest"]);
    assert_eq!(plan.health, [HealthCheck::SshReconnect]);

    let plan = get(&files, "management-port-public")
        .plan(Some("8080"))
        .unwrap();
    assert_eq!(plan.step.name(), "firewall_restrict_port");
    assert_eq!(
        plan.parameters,
        ["8080", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fd00::/8"]
    );
    assert_eq!(
        plan.health,
        [HealthCheck::SshReconnect, HealthCheck::TcpConnect(8080)]
    );

    assert_eq!(
        get(&files, "package-below-fixed").plan(Some("libde265-0")),
        None
    );
}

// --- The library API ---------------------------------------------------------------------------

/// Parses one comparison from its TOML text, such as `{ equals = "a" }`.
fn comparison(text: &str) -> Comparison {
    let value: toml::Value =
        toml::from_str::<toml::Table>(&format!("c = {text}")).unwrap()["c"].clone();
    Comparison::parse(&value).unwrap_or_else(|e| panic!("{text}: {e}"))
}

fn comparison_refused(text: &str) {
    let value: toml::Value =
        toml::from_str::<toml::Table>(&format!("c = {text}")).unwrap()["c"].clone();
    assert!(
        matches!(
            Comparison::parse(&value),
            Err(FormatError::BadComparison(_))
        ),
        "{text}"
    );
}

fn item(key: &str, fields: &[&str]) -> FindingItem {
    FindingItem {
        key: key.to_string(),
        fields: fields.iter().map(|f| f.to_string()).collect(),
    }
}

/// Evaluates the comparison of `text` on each value: `clean` gives no item, `finding` the item
/// keyed by `key` with the value, and `unreadable` `Unexpected`.
fn compares(text: &str, clean: &[&str], finding: &[&str], unreadable: &[&str]) {
    let c = comparison(text);
    for value in clean {
        assert_eq!(c.evaluate("k", value), Ok(Vec::new()), "{text} {value:?}");
    }
    for value in finding {
        assert_eq!(
            c.evaluate("k", value),
            Ok(vec![item("k", &[value])]),
            "{text} {value:?}"
        );
    }
    for value in unreadable {
        assert_eq!(c.evaluate("k", value), Err(Unexpected), "{text} {value:?}");
    }
}

#[test]
fn value_comparisons() {
    compares("{ equals = \"enabled\" }", &["disabled"], &["enabled"], &[]);
    compares("{ not_equals = \"0\" }", &["0"], &["1", ""], &[]);
    compares("{ in = [\"a\", \"b\"] }", &["c"], &["a", "b"], &[]);
    compares("{ not_in = [\"a\", \"b\"] }", &["a", "b"], &["c"], &[]);
    compares(
        "{ int_below = 5 }",
        &["5", "6"],
        &["4", "-1"],
        &["x", "", "5.0", "-"],
    );
    compares(
        "{ int_above = 99999 }",
        &["99999", "-3"],
        &["100000"],
        &["unset", "1e6"],
    );
    compares(
        "{ mode_exceeds = \"0644\" }",
        &["0644", "0600", "0400"],
        &["0664", "0755", "4644"],
        &["644", "0648", "rw-r--r--"],
    );
    compares("{ owner_not = \"root\" }", &["root"], &["daemon"], &[]);
    compares(
        "{ group_not_in = [\"root\", \"shadow\"] }",
        &["root", "shadow"],
        &["users"],
        &[],
    );
    compares(
        "{ word_missing = \"noexec\" }",
        &["rw,nosuid,noexec", "a noexec"],
        &["rw,nosuid", ""],
        &[],
    );
    compares(
        "{ word_present = \"nullok\" }",
        &["pam_unix.so try_first_pass"],
        &["pam_unix.so nullok", "a,nullok"],
        &[],
    );
    compares(
        "{ list_has_any = [\"3des-cbc\", \"arcfour\"] }",
        &["aes128-ctr,aes256-ctr"],
        &["aes128-ctr,3des-cbc", "arcfour"],
        &[],
    );
    compares(
        "{ not_empty = true }",
        &["none", "", "\n"],
        &["p1", "p1\np2", "\np1"],
        &[],
    );
    compares(
        "{ version_below = \"1.0.15-1+deb13u1\" }",
        &["1.0.15-1+deb13u1", "1.0.16-1", "not-installed"],
        &["1.0.15-1", "1.0.14-2+deb13u3"],
        &["installed", ""],
    );
}

#[test]
fn line_comparisons() {
    let value = "alice 1000 users\nbob 0 root\ncarol 0 wheel";
    // has_line: one item per matching line, keyed by the line.
    let c = comparison("{ has_line = \"p2\" }");
    assert_eq!(c.evaluate("pending", "p1\np2"), Ok(vec![item("p2", &[])]));
    assert_eq!(c.evaluate("pending", "p1"), Ok(Vec::new()));
    // lacks_line: one item keyed by the read's key, with the given text.
    let c = comparison("{ lacks_line = \"p2\" }");
    assert_eq!(c.evaluate("pending", "p1\np2"), Ok(Vec::new()));
    assert_eq!(
        c.evaluate("pending", "p1"),
        Ok(vec![item("pending", &["p2"])])
    );
    // any_line: one item per matching line, keyed by field 1, with its fields.
    let c = comparison("{ any_line = { 2 = { equals = \"0\" }, 3 = { not_equals = \"root\" } } }");
    assert_eq!(
        c.evaluate("accounts", value),
        Ok(vec![item("carol", &["carol", "0", "wheel"])])
    );
    assert_eq!(c.evaluate("accounts", "alice 1000 users"), Ok(Vec::new()));
    assert_eq!(c.evaluate("accounts", "alice 1000"), Err(Unexpected));
    let c = comparison("{ any_line = { 2 = { int_below = 1000 } } }");
    assert_eq!(c.evaluate("accounts", "alice x users"), Err(Unexpected));
    // no_line: one item keyed by the read's key, with the field numbers of the table.
    let c = comparison("{ no_line = { 1 = { equals = \"dave\" }, 3 = { equals = \"users\" } } }");
    assert_eq!(
        c.evaluate("accounts", value),
        Ok(vec![item("accounts", &["1", "3"])])
    );
    let c = comparison("{ no_line = { 1 = { equals = \"alice\" } } }");
    assert_eq!(c.evaluate("accounts", value), Ok(Vec::new()));
    // A key of two argument words, as config_value has.
    let c = comparison("{ lacks_line = \"persistent\" }");
    assert_eq!(
        c.evaluate("journald Storage", "auto"),
        Ok(vec![item("journald Storage", &["persistent"])])
    );
    let c = comparison("{ not_equals = \"persistent\" }");
    assert_eq!(
        c.evaluate("journald Storage", "auto"),
        Ok(vec![item("journald Storage", &["auto"])])
    );
    // duplicate_field: one item per shared value, with field 1 of each line that shares it.
    let c = comparison("{ duplicate_field = 2 }");
    assert_eq!(
        c.evaluate("accounts", value),
        Ok(vec![item("0", &["bob", "carol"])])
    );
    assert_eq!(
        c.evaluate("accounts", "alice 1000\nbob 1001"),
        Ok(Vec::new())
    );
    assert_eq!(c.evaluate("accounts", "alice 1000\nbob"), Err(Unexpected));
}

#[test]
fn comparison_refusals() {
    for text in [
        "\"enabled\"",
        "{}",
        "{ equals = \"a\", in = [\"a\"] }",
        "{ matches = \"a\" }",
        "{ equals = 1 }",
        "{ in = [] }",
        "{ in = \"a\" }",
        "{ in = [1] }",
        "{ int_below = \"5\" }",
        "{ mode_exceeds = \"644\" }",
        "{ mode_exceeds = 644 }",
        "{ not_empty = false }",
        "{ duplicate_field = 0 }",
        "{ any_line = {} }",
        "{ any_line = { 0 = { equals = \"a\" } } }",
        "{ any_line = { x = { equals = \"a\" } } }",
        "{ any_line = { 01 = { equals = \"a\" } } }",
        "{ any_line = { 1 = { equals = \"a\" }, 01 = { equals = \"b\" } } }",
        "{ any_line = { 1 = { any_line = { 1 = { equals = \"a\" } } } } }",
        "{ no_line = { 1 = { no_line = { 1 = { equals = \"a\" } } } } }",
        "{ any_line = { 1 = { duplicate_field = 1 } } }",
        "{ no_line = { 1 = \"a\" } }",
    ] {
        comparison_refused(text);
    }
}

#[test]
fn comparisons_fit_the_value_forms() {
    let forms = [
        Fact::SshPasswordLogin,
        Fact::AccountState,
        Fact::Listening,
        Fact::PackageVersion,
        Fact::HelperChecksum,
        Fact::Pending,
        Fact::OsRelease,
        Fact::ApproverKeys,
    ]
    .map(|f| (f, f.value_form()));
    // The facts that each comparison fits, of today's 8. A single word such as `enabled` is
    // also a plan id, a value that `pending` can print.
    let cases: [(&str, &[Fact]); 25] = [
        (
            "{ equals = \"enabled\" }",
            &[Fact::SshPasswordLogin, Fact::Pending],
        ),
        (
            "{ not_equals = \"none\" }",
            &[Fact::Pending, Fact::ApproverKeys],
        ),
        (
            "{ in = [\"absent\", \"unlocked\"] }",
            &[Fact::AccountState, Fact::Pending],
        ),
        ("{ not_in = [\"debian 13\"] }", &[Fact::OsRelease]),
        ("{ int_below = 1 }", &[]),
        ("{ int_above = 1 }", &[]),
        ("{ mode_exceeds = \"0644\" }", &[]),
        ("{ owner_not = \"root\" }", &[]),
        ("{ group_not_in = [\"root\"] }", &[]),
        ("{ word_missing = \"a\" }", &[]),
        ("{ word_present = \"a\" }", &[]),
        ("{ list_has_any = [\"a\"] }", &[]),
        // The text of a line comparison must be a line that the form can print.
        ("{ has_line = \"p1\" }", &[Fact::Pending]),
        ("{ lacks_line = \"p1\" }", &[Fact::Pending]),
        (
            "{ has_line = \"none\" }",
            &[Fact::Pending, Fact::ApproverKeys],
        ),
        ("{ has_line = \"plan 1\" }", &[]),
        ("{ lacks_line = \"plan 1\" }", &[]),
        ("{ any_line = { 1 = { equals = \"a\" } } }", &[]),
        ("{ no_line = { 1 = { equals = \"a\" } } }", &[]),
        ("{ not_empty = true }", &[Fact::Pending, Fact::ApproverKeys]),
        ("{ duplicate_field = 1 }", &[]),
        ("{ version_below = \"1.0-1\" }", &[Fact::PackageVersion]),
        ("{ version_below = \"not a version\" }", &[]),
        ("{ equals = \"maybe\" }", &[Fact::Pending]),
        (
            "{ equals = \"not-installed\" }",
            &[Fact::PackageVersion, Fact::Pending],
        ),
    ];
    for (text, fits) in cases {
        let c = comparison(text);
        for (fact, form) in forms {
            assert_eq!(
                c.fits(form),
                fits.contains(&fact),
                "{text} on {}",
                fact.name()
            );
        }
    }
}

/// An area file of `ssh` for the evaluation tests, with the reads and keys given.
fn ssh_check(id: &str, keys: &str, reads: &[&str]) -> String {
    format!(
        "[[check]]\nid = \"{id}\"\narea = \"ssh\"\ntitle = \"A check\"\nclass = \"human-only\"\n\
         exposure = \"hardening\"\ndistributions = [\"debian 13\", \"ubuntu 24.04\"]\n\
         profiles = [\"strict\"]\nadvice = \"Some advice.\"\n{keys}\nread = [\n{}\n]\n",
        reads.join(",\n")
    )
}

const PASSWORD: &str = "{ fact = \"ssh_password_login\", finding_when = { equals = \"enabled\" } }";
const GUEST: &str = "{ fact = \"account_state\", argument = \"guest\", finding_when = { equals = \"unlocked\" }, unset_is = \"finding\" }";
const PORT: &str = "{ fact = \"listening\", argument = \"8080\", finding_when = { equals = \"non-local firewall=allowed\" }, finding_when_by_distribution = { \"ubuntu 24.04\" = { in = [\"non-local firewall=allowed\", \"non-local firewall=restricted\"] } } }";
const PENDING: &str =
    "{ fact = \"pending\", finding_when = { has_line = \"p1\" }, unset_is = \"clean\" }";

fn key(fact: Fact, words: &[&str]) -> ReadKey {
    ReadKey {
        fact,
        words: words.iter().map(|w| w.to_string()).collect(),
    }
}

fn complete(value: &str) -> ReadOutcome {
    ReadOutcome::Complete(value.to_string())
}

fn failed(reason: &str) -> ReadOutcome {
    ReadOutcome::Failed {
        reason: reason.to_string(),
        detail: "exit 1".to_string(),
    }
}

fn partial(value: &str) -> ReadOutcome {
    ReadOutcome::Partial {
        value: value.to_string(),
        reason: "output_limit".to_string(),
    }
}

fn evaluate(
    check: &Check,
    distribution: Option<&str>,
    reads: &[(ReadKey, ReadOutcome)],
    requirements: &[(&str, RequirementState)],
) -> Evaluation {
    let reads: BTreeMap<ReadKey, ReadOutcome> = reads.iter().cloned().collect();
    let requirements: BTreeMap<String, RequirementState> = requirements
        .iter()
        .map(|(id, s)| (id.to_string(), s.clone()))
        .collect();
    check.evaluate(&Context {
        distribution,
        reads: &reads,
        requirements: &requirements,
    })
}

fn one_check(text: &str, id: &str) -> Check {
    Library::parse_area("ssh", text)
        .unwrap_or_else(|e| panic!("{e}"))
        .check(id)
        .unwrap()
        .clone()
}

#[test]
fn evaluate_distribution_and_requirements() {
    let text = format!(
        "{}{}",
        ssh_check("base", "", &[PASSWORD]),
        ssh_check("needs-base", "requires = [\"base\"]", &[PASSWORD])
    );
    let check = one_check(&text, "needs-base");
    let password = key(Fact::SshPasswordLogin, &[]);
    let reads = [(password.clone(), complete("disabled"))];
    let e = evaluate(&check, None, &reads, &[("base", RequirementState::Clean)]);
    assert_eq!(e.state, library::State::CheckFailed);
    assert_eq!(e.reason.as_deref(), Some("no_distribution"));
    assert!(e.reads.is_empty());
    let e = evaluate(
        &check,
        Some("debian 12"),
        &reads,
        &[("base", RequirementState::Clean)],
    );
    assert_eq!(e.state, library::State::Skipped);
    assert_eq!(e.state.as_str(), "skipped");
    assert!(e.reads.is_empty() && e.reason.is_none());
    let not_accepted = RequirementState::NotClean {
        state: library::State::Finding,
        reason: None,
    };
    for requirements in [vec![], vec![("base", not_accepted)]] {
        let e = evaluate(&check, Some("debian 13"), &reads, &requirements);
        assert_eq!(e.state, library::State::NotChecked);
        assert_eq!(e.state.as_str(), "not_checked");
        assert_eq!(e.reason.as_deref(), Some("requirement_not_met"));
        assert_eq!(e.requirement.as_deref(), Some("base"));
        assert_eq!(e.reads, std::slice::from_ref(&password));
    }
    let e = evaluate(
        &check,
        Some("debian 13"),
        &reads,
        &[("base", RequirementState::Clean)],
    );
    assert_eq!(e.state, library::State::Clean);
    assert_eq!(e.state.as_str(), "clean");
    assert_eq!(e.reads, [password]);
}

#[test]
fn evaluate_reads() {
    let check = one_check(&ssh_check("c", "", &[GUEST]), "c");
    let guest = key(Fact::AccountState, &["guest"]);
    let run = |outcome: Option<ReadOutcome>| {
        let reads: Vec<(ReadKey, ReadOutcome)> =
            outcome.into_iter().map(|o| (guest.clone(), o)).collect();
        evaluate(&check, Some("debian 13"), &reads, &[])
    };
    let e = run(Some(complete("unlocked")));
    assert_eq!(e.state, library::State::Finding);
    assert_eq!(e.state.as_str(), "finding");
    assert_eq!(e.items, [item("guest", &["unlocked"])]);
    assert_eq!(run(Some(complete("locked"))).state, library::State::Clean);
    // unset_is: the unset word is a finding, with the word as its field.
    let e = run(Some(complete("absent")));
    assert_eq!(e.state, library::State::Finding);
    assert_eq!(e.items, [item("guest", &["absent"])]);
    // A value that the fact cannot print.
    let e = run(Some(complete("expired")));
    assert_eq!(e.state, library::State::CheckFailed);
    assert_eq!(e.state.as_str(), "check_failed");
    assert_eq!(e.reason.as_deref(), Some("unexpected_value"));
    // A failed read and an absent read.
    let e = run(Some(failed("helper_failed")));
    assert_eq!(e.state, library::State::CheckFailed);
    assert_eq!(e.reason.as_deref(), Some("helper_failed"));
    let e = run(None);
    assert_eq!(e.state, library::State::CheckFailed);
    assert_eq!(e.reason.as_deref(), Some("read_failed"));
    assert_eq!(e.reads, std::slice::from_ref(&guest));
    // A partial value never proves a whole-value comparison, finding or clean.
    for value in ["unlocked", "locked"] {
        let e = run(Some(partial(value)));
        assert_eq!(e.state, library::State::CheckFailed);
        assert_eq!(e.reason.as_deref(), Some("output_limit"));
        assert!(e.items.is_empty());
    }

    // unset_is = "clean", and a comparison that the value cannot satisfy.
    let check = one_check(&ssh_check("c", "", &[PENDING]), "c");
    let pending = key(Fact::Pending, &[]);
    let e = evaluate(
        &check,
        Some("debian 13"),
        &[(pending.clone(), complete("none"))],
        &[],
    );
    assert_eq!(e.state, library::State::Clean);
    let e = evaluate(
        &check,
        Some("debian 13"),
        &[(pending.clone(), complete("p0\np1"))],
        &[],
    );
    assert_eq!(e.items, [item("p1", &[])]);
    let e = evaluate(
        &check,
        Some("debian 13"),
        &[(pending, complete("p1\np0"))],
        &[],
    );
    assert_eq!(e.reason.as_deref(), Some("unexpected_value"));
}

#[test]
fn evaluate_partial_values() {
    // has_line: a complete line of a partial value proves the finding. The last line may be
    // cut, so it proves nothing.
    let check = one_check(&ssh_check("c", "", &[PENDING]), "c");
    let pending = key(Fact::Pending, &[]);
    let run = |check: &Check, value: &str| {
        evaluate(
            check,
            Some("debian 13"),
            &[(pending.clone(), partial(value))],
            &[],
        )
    };
    let e = run(&check, "p0\np1\np2");
    assert_eq!(e.state, library::State::Finding);
    assert_eq!(e.items, [item("p1", &[])]);
    for value in ["p0\np1", "p1", "p0\np2"] {
        let e = run(&check, value);
        assert_eq!(e.state, library::State::CheckFailed, "{value:?}");
        assert_eq!(e.reason.as_deref(), Some("output_limit"));
    }
    // lacks_line: the line may sit in the part that was cut, so a partial value never proves
    // its absence.
    let lacks =
        "{ fact = \"pending\", finding_when = { lacks_line = \"p1\" }, unset_is = \"clean\" }";
    let check = one_check(&ssh_check("c", "", &[lacks]), "c");
    for value in ["p0\np2\np3", "p0\np1\np2"] {
        let e = run(&check, value);
        assert_eq!(e.state, library::State::CheckFailed, "{value:?}");
        assert_eq!(e.reason.as_deref(), Some("output_limit"));
        assert!(e.items.is_empty());
    }
    // Complete lines that the fact cannot print are a failed read, as for a complete value.
    let check = one_check(&ssh_check("c", "", &[PENDING]), "c");
    let not_empty =
        "{ fact = \"pending\", finding_when = { not_empty = true }, unset_is = \"clean\" }";
    let not_empty = one_check(&ssh_check("c", "", &[not_empty]), "c");
    for (check, value) in [
        (&check, "plan 1\np1\np2"),
        (&not_empty, "plan 1\np"),
        (&not_empty, "\np1"),
    ] {
        let e = run(check, value);
        assert_eq!(e.state, library::State::CheckFailed, "{value:?}");
        assert_eq!(e.reason.as_deref(), Some("unexpected_value"));
        assert!(e.items.is_empty());
    }
}

#[test]
fn only_line_comparisons_prove_on_partial() {
    let proves = [
        "{ has_line = \"a\" }",
        "{ any_line = { 1 = { equals = \"a\" } } }",
        "{ duplicate_field = 1 }",
        "{ not_empty = true }",
    ];
    let never = [
        "{ equals = \"a\" }",
        "{ not_equals = \"a\" }",
        "{ in = [\"a\"] }",
        "{ not_in = [\"a\"] }",
        "{ int_below = 1 }",
        "{ int_above = 1 }",
        "{ mode_exceeds = \"0644\" }",
        "{ owner_not = \"root\" }",
        "{ group_not_in = [\"root\"] }",
        "{ word_missing = \"a\" }",
        "{ word_present = \"a\" }",
        "{ list_has_any = [\"a\"] }",
        "{ lacks_line = \"a\" }",
        "{ no_line = { 1 = { equals = \"a\" } } }",
        "{ version_below = \"1.0-1\" }",
    ];
    assert_eq!(proves.len() + never.len(), 19);
    for text in proves {
        assert!(comparison(text).proves_on_partial(), "{text}");
    }
    for text in never {
        assert!(!comparison(text).proves_on_partial(), "{text}");
    }
}

#[test]
fn evaluate_by_distribution() {
    let check = one_check(&ssh_check("c", "", &[PORT]), "c");
    let port = key(Fact::Listening, &["8080"]);
    let reads = [(port, complete("non-local firewall=restricted"))];
    assert_eq!(
        evaluate(&check, Some("debian 13"), &reads, &[]).state,
        library::State::Clean
    );
    let e = evaluate(&check, Some("ubuntu 24.04"), &reads, &[]);
    assert_eq!(e.state, library::State::Finding);
    assert_eq!(e.items, [item("8080", &["non-local firewall=restricted"])]);
}

#[test]
fn evaluate_combine() {
    let admin = GUEST.replace("guest", "admin");
    let reads_of = |guest: ReadOutcome, admin: Option<ReadOutcome>| {
        let mut reads = vec![(key(Fact::AccountState, &["guest"]), guest)];
        reads.extend(admin.map(|a| (key(Fact::AccountState, &["admin"]), a)));
        reads
    };
    let any = one_check(&ssh_check("c", "", &[GUEST, &admin, GUEST]), "c");
    let all = one_check(&ssh_check("c", "combine = \"all\"", &[GUEST, &admin]), "c");
    // needed_reads: no read twice, in read order.
    assert_eq!(
        any.needed_reads(),
        [
            key(Fact::AccountState, &["guest"]),
            key(Fact::AccountState, &["admin"])
        ]
    );
    let d = Some("debian 13");

    let e = evaluate(
        &any,
        d,
        &reads_of(complete("unlocked"), Some(failed("x"))),
        &[],
    );
    assert_eq!(e.state, library::State::Finding);
    assert_eq!(e.items, [item("guest", &["unlocked"])]);
    let e = evaluate(
        &any,
        d,
        &reads_of(complete("locked"), Some(failed("x"))),
        &[],
    );
    assert_eq!(
        (e.state, e.reason.as_deref()),
        (library::State::CheckFailed, Some("x"))
    );
    let e = evaluate(
        &any,
        d,
        &reads_of(complete("locked"), Some(complete("locked"))),
        &[],
    );
    assert_eq!(e.state, library::State::Clean);
    let e = evaluate(
        &any,
        d,
        &reads_of(complete("unlocked"), Some(complete("absent"))),
        &[],
    );
    assert_eq!(
        e.items,
        [item("guest", &["unlocked"]), item("admin", &["absent"])]
    );

    let e = evaluate(
        &all,
        d,
        &reads_of(complete("unlocked"), Some(complete("unlocked"))),
        &[],
    );
    assert_eq!(e.state, library::State::Finding);
    assert_eq!(
        e.items,
        [item("guest", &["unlocked"]), item("admin", &["unlocked"])]
    );
    let e = evaluate(
        &all,
        d,
        &reads_of(complete("unlocked"), Some(complete("locked"))),
        &[],
    );
    assert_eq!(e.state, library::State::Clean);
    let e = evaluate(
        &all,
        d,
        &reads_of(complete("locked"), Some(failed("x"))),
        &[],
    );
    assert_eq!(
        (e.state, e.reason.as_deref()),
        (library::State::CheckFailed, Some("x"))
    );
    let e = evaluate(&all, d, &reads_of(complete("unlocked"), None), &[]);
    assert_eq!(
        (e.state, e.reason.as_deref()),
        (library::State::CheckFailed, Some("read_failed"))
    );
    let e = evaluate(
        &all,
        d,
        &reads_of(complete("locked"), Some(partial("locked"))),
        &[],
    );
    assert_eq!(
        (e.state, e.reason.as_deref()),
        (library::State::CheckFailed, Some("output_limit"))
    );

    // Two items with one key and different fields both stay.
    let lacks = |line: &str| {
        format!(
            "{{ fact = \"pending\", finding_when = {{ lacks_line = \"{line}\" }}, unset_is = \"clean\" }}"
        )
    };
    let two = one_check(&ssh_check("c", "", &[&lacks("p1"), &lacks("p2")]), "c");
    let e = evaluate(&two, d, &[(key(Fact::Pending, &[]), complete("p3"))], &[]);
    assert_eq!(e.state, library::State::Finding);
    assert_eq!(
        e.items,
        [item("pending", &["p1"]), item("pending", &["p2"])]
    );
}

const PLAN_AREA: &str = r#"
[defaults]
area = "accounts"
class = "reversible"
distributions = ["debian 13"]
profiles = ["baseline", "strict"]
exposure = "initial-access"

[[check]]
id = "password"
title = "Password login is off"
advice = "Some advice."
read = [{ fact = "ssh_password_login", finding_when = { equals = "enabled" } }]
fix = { step = "ssh_disable_password_login" }

[[check]]
id = "account"
title = "The account is locked"
advice = "Some advice."
read = [{ fact = "account_state", argument = "guest", finding_when = { equals = "unlocked" }, unset_is = "clean" }]
fix = { step = "account_lock" }

[[check]]
id = "port"
title = "The port is restricted"
profiles = ["strict"]
advice = "Some advice."
read = [{ fact = "listening", argument = "8080", finding_when = { equals = "non-local firewall=allowed" } }]
fix = { step = "firewall_restrict_port", allowed = "10.0.0.0/8" }

[[check]]
id = "advice-only"
title = "Advice only"
class = "human-only"
advice = "Some advice."
read = [{ fact = "os_release", finding_when = { equals = "debian 12" } }]
"#;

#[test]
fn plans() {
    let library = Library::parse_area("accounts", PLAN_AREA).unwrap();
    let inputs = PlanInputs::default();
    let plan = |id: &str, key: &str| library.check(id).unwrap().plan(&item(key, &[]), &inputs);

    let p = plan("password", "ssh_password_login").unwrap();
    assert_eq!(p.step, StepType::SshDisablePasswordLogin);
    assert!(p.words.is_empty());
    assert_eq!(p.health, [HealthSpec::SshReconnect]);
    assert!(p.expected_closed_ports.is_empty() && p.expected_stopped_units.is_empty());

    let p = plan("account", "guest").unwrap();
    assert_eq!(p.step, StepType::AccountLock);
    assert_eq!(p.words, ["guest"]);
    assert_eq!(p.health, [HealthSpec::SshReconnect]);
    assert!(p.expected_closed_ports.is_empty());

    let p = plan("port", "8080").unwrap();
    assert_eq!(p.step, StepType::FirewallRestrictPort);
    assert_eq!(p.words, ["8080", "10.0.0.0/8"]);
    assert_eq!(
        p.health,
        [
            HealthSpec::SshReconnect,
            HealthSpec::TcpConnect { port: 8080 }
        ]
    );
    assert_eq!(p.expected_closed_ports, [8080]);
    assert!(p.expected_stopped_units.is_empty());

    assert_eq!(plan("advice-only", "os_release"), Err(NoPlan::HumanOnly));
    for (id, key) in [
        ("account", "root"),
        ("account", "nobody"),
        ("account", "Guest"),
        ("port", "http"),
        ("port", "0"),
        ("port", "080"),
    ] {
        assert_eq!(plan(id, key), Err(NoPlan::ArgumentRefused), "{id} {key}");
    }
}

#[test]
fn profiles() {
    let library = Library::parse_area("accounts", PLAN_AREA).unwrap();
    let ids = |name| -> Option<Vec<String>> {
        library
            .profile(name)
            .map(|checks| checks.iter().map(|c| c.id().to_string()).collect())
    };
    assert_eq!(
        ids("strict").unwrap(),
        ["account", "advice-only", "password", "port"]
    );
    assert_eq!(
        ids("baseline").unwrap(),
        ["account", "advice-only", "password"]
    );
    assert_eq!(ids("custom"), None);
}

#[test]
fn built_in_library_loads() {
    // checks-library/ holds no area file yet, so the built-in library is empty.
    let library = Library::built_in().unwrap();
    assert_eq!(library.profile("strict"), Some(Vec::new()));
    assert_eq!(library.profile("baseline"), Some(Vec::new()));
    assert!(library.check("ssh-password-login").is_none());
}

#[test]
fn library_files_are_areas_or_base_design_files() {
    let areas = fs::read_to_string(repo().join("crates/checks/src/areas.txt")).unwrap();
    let areas: Vec<&str> = areas.lines().collect();
    assert_eq!(areas.len(), 17);
    let base = [
        "default-account-unlocked",
        "management-port-public",
        "package-below-fixed",
        "ssh-password-login",
    ];
    for entry in fs::read_dir(repo().join("checks-library")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap();
        assert!(
            areas.contains(&stem) || base.contains(&stem),
            "{}: neither an area nor a check file of the base design",
            path.display()
        );
    }
}

fn line(
    check: &str,
    state: library::State,
    reason: Option<&str>,
    items: &[&str],
    requirement: Option<&str>,
) -> CheckLine {
    CheckLine {
        check: check.to_string(),
        state,
        reason: reason.map(str::to_string),
        items: items.iter().map(|i| i.to_string()).collect(),
        requirement: requirement.map(str::to_string),
    }
}

fn cover(all: bool, items: &[&str]) -> Cover {
    Cover {
        all,
        items: items.iter().map(|i| i.to_string()).collect::<BTreeSet<_>>(),
    }
}

#[test]
fn lines_count_as_accepted() {
    let none = Covers::default();
    let empty = BTreeMap::new();
    let accepted = |l: &CheckLine, state: &BTreeMap<String, CheckLine>, covers: &Covers| {
        counts_as_accepted(l, state, covers)
    };
    assert!(accepted(
        &line("a", library::State::Clean, None, &[], None),
        &empty,
        &none
    ));
    for (state, reason) in [
        (library::State::CheckFailed, Some("read_failed")),
        (library::State::CheckFailed, Some("deadline")),
        (library::State::NotChecked, Some("scan_incomplete")),
        (library::State::NotChecked, Some("helper_too_old")),
        (library::State::Skipped, None),
    ] {
        assert!(
            !accepted(&line("a", state, reason, &[], None), &empty, &none),
            "{reason:?}"
        );
    }

    let finding = line(
        "a",
        library::State::Finding,
        None,
        &["guest", "admin"],
        None,
    );
    assert!(!accepted(&finding, &empty, &none));
    let mut covers = Covers::default();
    covers.insert("a", cover(false, &["guest", "admin", "pi"]));
    assert!(accepted(&finding, &empty, &covers));
    covers.insert("a", cover(false, &["guest"]));
    assert!(!accepted(&finding, &empty, &covers));
    assert_eq!(covers.get("a"), Some(&cover(false, &["guest"])));
    assert_eq!(covers.get("b"), None);
    covers.insert("b", cover(true, &[]));
    assert!(!accepted(&finding, &empty, &covers));
    // A finding with no items counts only under a cover of every item.
    let bare = line("a", library::State::Finding, None, &[], None);
    covers.insert("a", cover(false, &[]));
    assert!(!accepted(&bare, &empty, &covers));
    covers.insert("a", cover(true, &[]));
    assert!(accepted(&bare, &empty, &covers));
    assert!(accepted(&finding, &empty, &covers));

    // A requirement counts as its required check counts, along a chain.
    let needs = |check: &str, requirement: &str| {
        line(
            check,
            library::State::NotChecked,
            Some("requirement_not_met"),
            &[],
            Some(requirement),
        )
    };
    let state: BTreeMap<String, CheckLine> = [
        needs("b", "c"),
        line("c", library::State::Clean, None, &[], None),
        needs("d", "e"),
        line("e", library::State::Finding, None, &["guest"], None),
    ]
    .into_iter()
    .map(|l| (l.check.clone(), l))
    .collect();
    assert!(accepted(&needs("a", "b"), &state, &none));
    assert!(!accepted(&needs("a", "d"), &state, &none));
    let mut covers = Covers::default();
    covers.insert("e", cover(false, &["guest"]));
    assert!(accepted(&needs("a", "d"), &state, &covers));
    // A missing required line, and a missing requirement id.
    assert!(!accepted(&needs("a", "z"), &state, &none));
    let no_id = line(
        "a",
        library::State::NotChecked,
        Some("requirement_not_met"),
        &[],
        None,
    );
    assert!(!accepted(&no_id, &state, &none));
    // A cycle of stored lines ends.
    let cycle: BTreeMap<String, CheckLine> = [needs("x", "y"), needs("y", "x")]
        .into_iter()
        .map(|l| (l.check.clone(), l))
        .collect();
    assert!(!accepted(&needs("x", "y"), &cycle, &none));
    let own: BTreeMap<String, CheckLine> = [needs("x", "x")]
        .into_iter()
        .map(|l| (l.check.clone(), l))
        .collect();
    assert!(!accepted(&needs("x", "x"), &own, &none));
}
