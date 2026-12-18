//! Tests of the check files in checks-library/: each loads through the crate, matches its row
//! of the table in "Check files" of docs/designs/seawall.md, and lists what the test range
//! plants (range/README.md and range/machines.toml).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use checks::{
    ACCOUNTS, CheckFile, Class, Fact, Finding, Health, HealthCheck, State, StepType, load,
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
    assert_eq!(plan.step.as_str(), "ssh_disable_password_login");
    assert!(plan.parameters.is_empty());
    assert_eq!(plan.health, [HealthCheck::SshReconnect]);

    let plan = get(&files, "default-account-unlocked")
        .plan(Some("guest"))
        .unwrap();
    assert_eq!(plan.step.as_str(), "account_lock");
    assert_eq!(plan.parameters, ["guest"]);
    assert_eq!(plan.health, [HealthCheck::SshReconnect]);

    let plan = get(&files, "management-port-public")
        .plan(Some("8080"))
        .unwrap();
    assert_eq!(plan.step.as_str(), "firewall_restrict_port");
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
