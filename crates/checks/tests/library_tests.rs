//! Tests of the check library: the built-in area files of checks-library/ (their profiles and
//! plans, what the test range plants, range/README.md and range/machines.toml) and the library API.

mod common;

use std::collections::BTreeMap;
use std::fs;

use checks::{
    ACCOUNTS, Check, CheckLine, Class, Covers, Evaluation, Fact, FindingItem, FormatError,
    HealthSpec, Library, NoPlan, PlanInputs, ReadKey, ReadOutcome, RequirementState, State,
    StepType, Unexpected, counts_as_accepted, library,
};

use checks::tables::range_release;
use protocol::facts::SCAN_CLASSES;

use common::{
    RELEASES, TODAY,
    accounts::ACCOUNT_CHECKS,
    audit::AUDIT_CHECKS,
    boot::BOOT_CHECKS,
    built_in, compares, comparison, complete, cover, evaluate, failed,
    files::FILES_CHECKS,
    get, item,
    kernel::{KMOD_CHECKS, SYSCTL_CHECKS},
    key, line,
    logging::LOGGING_CHECKS,
    mounts::mount_checks,
    pam::PAM_CHECKS,
    pam_stack, partial, repo,
    services::SERVICE_CHECKS,
    ssh_check,
    sshd::SSHD_CHECKS,
    state_of,
    time::TIME_CHECKS,
};

#[test]
fn the_checks_of_each_profile() {
    let library = built_in();
    // The checks that are not in `SSHD_CHECKS`, `SERVICE_CHECKS`, `ACCOUNT_CHECKS`, `PAM_CHECKS`,
    // `LOGGING_CHECKS`, `SYSCTL_CHECKS`, `KMOD_CHECKS`, `BOOT_CHECKS`, `TIME_CHECKS`, `mount_checks` or
    // `AUDIT_CHECKS`, whose checks are all `strict` only.
    const BOTH: &[&str] = &["baseline", "strict"];
    const STRICT: &[&str] = &["strict"];
    let (reversible, human_only) = (Class::Reversible, Class::HumanOnly);
    let (access, hardening) = ("initial-access", "hardening");
    let escalation = "privilege-escalation";
    let (findings, always) = ("findings", "always");
    // The id, the area, the class, the profiles, the exposure and the retest key, in id order.
    let mut rows = vec![
        (
            "boot-os-supported",
            "boot",
            human_only,
            BOTH,
            access,
            always,
        ),
        (
            "at-allow-exists",
            "cron",
            human_only,
            STRICT,
            escalation,
            findings,
        ),
        (
            "at-files-perms",
            "cron",
            reversible,
            BOTH,
            escalation,
            findings,
        ),
        (
            "cron-active",
            "cron",
            reversible,
            BOTH,
            "detection",
            findings,
        ),
        (
            "cron-allow-exists",
            "cron",
            human_only,
            STRICT,
            escalation,
            findings,
        ),
        (
            "cron-allow-perms",
            "cron",
            reversible,
            BOTH,
            escalation,
            findings,
        ),
        (
            "cron-crontab-perms",
            "cron",
            reversible,
            BOTH,
            escalation,
            findings,
        ),
        (
            "cron-d-perms",
            "cron",
            reversible,
            BOTH,
            escalation,
            findings,
        ),
        (
            "cron-daily-perms",
            "cron",
            reversible,
            BOTH,
            escalation,
            findings,
        ),
        (
            "cron-hourly-perms",
            "cron",
            reversible,
            BOTH,
            escalation,
            findings,
        ),
        (
            "cron-monthly-perms",
            "cron",
            reversible,
            BOTH,
            escalation,
            findings,
        ),
        (
            "cron-weekly-perms",
            "cron",
            reversible,
            BOTH,
            escalation,
            findings,
        ),
        (
            "default-account-unlocked",
            "accounts",
            reversible,
            BOTH,
            access,
            findings,
        ),
        (
            "files-hosts-equiv",
            "files",
            human_only,
            BOTH,
            access,
            findings,
        ),
        (
            "firewall-default-drop",
            "firewall",
            reversible,
            BOTH,
            access,
            findings,
        ),
        (
            "firewall-loopback-only-local",
            "firewall",
            reversible,
            BOTH,
            access,
            findings,
        ),
        (
            "firewall-one-manager",
            "firewall",
            human_only,
            BOTH,
            hardening,
            findings,
        ),
        (
            "firewall-open-ports-ruled",
            "firewall",
            human_only,
            STRICT,
            access,
            findings,
        ),
        (
            "firewall-seawall-tables-loaded",
            "firewall",
            human_only,
            BOTH,
            access,
            always,
        ),
        (
            "firewall-ufw-rate-limit",
            "firewall",
            human_only,
            STRICT,
            access,
            findings,
        ),
        (
            "firewall-unexpected-listener",
            "firewall",
            human_only,
            BOTH,
            access,
            findings,
        ),
        (
            "management-port-public",
            "firewall",
            reversible,
            BOTH,
            access,
            findings,
        ),
        (
            "package-below-fixed",
            "packages",
            human_only,
            BOTH,
            access,
            always,
        ),
        (
            "ssh-client-ciphers-fips",
            "ssh",
            human_only,
            STRICT,
            hardening,
            findings,
        ),
        (
            "ssh-client-macs-fips",
            "ssh",
            human_only,
            STRICT,
            hardening,
            findings,
        ),
        (
            "ssh-config-perms",
            "ssh",
            reversible,
            BOTH,
            escalation,
            findings,
        ),
        (
            "ssh-dropin-perms",
            "ssh",
            reversible,
            BOTH,
            escalation,
            findings,
        ),
        (
            "ssh-host-private-keys",
            "ssh",
            reversible,
            BOTH,
            escalation,
            findings,
        ),
        (
            "ssh-host-public-keys",
            "ssh",
            reversible,
            BOTH,
            hardening,
            findings,
        ),
        (
            "ssh-password-login",
            "ssh",
            reversible,
            BOTH,
            access,
            findings,
        ),
        (
            "su-restricted",
            "sudo",
            human_only,
            STRICT,
            escalation,
            findings,
        ),
        (
            "sudo-all-rules-listed",
            "sudo",
            human_only,
            STRICT,
            escalation,
            findings,
        ),
        (
            "sudo-installed",
            "sudo",
            human_only,
            BOTH,
            escalation,
            findings,
        ),
        (
            "sudo-logfile",
            "sudo",
            reversible,
            BOTH,
            "detection",
            findings,
        ),
        (
            "sudo-no-authenticate",
            "sudo",
            human_only,
            BOTH,
            escalation,
            findings,
        ),
        (
            "sudo-nopasswd-rules",
            "sudo",
            human_only,
            BOTH,
            escalation,
            findings,
        ),
        (
            "sudo-timestamp-timeout",
            "sudo",
            reversible,
            BOTH,
            escalation,
            findings,
        ),
        (
            "sudo-use-pty",
            "sudo",
            reversible,
            BOTH,
            escalation,
            findings,
        ),
        (
            "sudoers-dropin-perms",
            "sudo",
            reversible,
            BOTH,
            escalation,
            findings,
        ),
        (
            "sudoers-perms",
            "sudo",
            reversible,
            BOTH,
            escalation,
            findings,
        ),
    ];
    rows.extend(
        FILES_CHECKS
            .iter()
            .map(|row| (row.0, "files", reversible, BOTH, row.1, findings)),
    );
    let ids = |profile: &str| -> Vec<String> {
        let checks = library.profile(profile).unwrap();
        checks.iter().map(|c| c.id().to_string()).collect()
    };
    let mut expected: Vec<&str> = rows.iter().map(|r| r.0).collect();
    expected.extend(SSHD_CHECKS.iter().map(|row| row.0));
    expected.extend(SERVICE_CHECKS.iter().map(|row| row.0));
    expected.extend(ACCOUNT_CHECKS.iter().map(|row| row.0));
    expected.extend(PAM_CHECKS.iter().map(|row| row.0));
    expected.extend(LOGGING_CHECKS.iter().map(|row| row.0));
    expected.extend(SYSCTL_CHECKS.iter().map(|row| row.0));
    expected.extend(KMOD_CHECKS.iter().map(|row| row.0));
    expected.extend(BOOT_CHECKS.iter().map(|row| row.0));
    expected.extend(TIME_CHECKS.iter().map(|row| row.0));
    let mounts = mount_checks();
    expected.extend(mounts.iter().map(|row| row.0.as_str()));
    expected.extend(AUDIT_CHECKS.iter().map(|row| row.0));
    expected.sort_unstable();
    assert_eq!(ids("strict"), expected);
    assert_eq!(expected.len(), 325);
    let strict_only = |id: &str| {
        rows.iter().any(|r| r.0 == id && r.3 == STRICT)
            || SSHD_CHECKS.iter().any(|row| row.0 == id && !row.2)
            || SERVICE_CHECKS.iter().any(|row| row.0 == id && !row.2)
            || ACCOUNT_CHECKS.iter().any(|row| row.0 == id && !row.2)
            || PAM_CHECKS.iter().any(|row| row.0 == id && !row.2)
            || LOGGING_CHECKS.iter().any(|row| row.0 == id && !row.2)
            || SYSCTL_CHECKS.iter().any(|row| row.0 == id && !row.2)
            || KMOD_CHECKS.iter().any(|row| row.0 == id && !row.2)
            || BOOT_CHECKS.iter().any(|row| row.0 == id && !row.2)
            || TIME_CHECKS.iter().any(|row| row.0 == id && !row.2)
            || mounts.iter().any(|row| row.0 == id && !row.1)
            || AUDIT_CHECKS.iter().any(|row| row.0 == id)
    };
    expected.retain(|id| !strict_only(id));
    assert_eq!(ids("baseline"), expected);
    assert_eq!(expected.len(), 217);
    for (id, area, class, profiles, exposure, retest) in rows {
        let check = get(&library, id);
        assert_eq!(check.area(), area, "{id}");
        assert_eq!(check.class(), class, "{id}");
        assert_eq!(check.profiles(), profiles, "{id}");
        let distributions = match id {
            "boot-os-supported" => &[
                "debian *",
                "ubuntu *",
                "rhel 10",
                "rhel 9",
                "rocky 10",
                "rocky 9",
                "almalinux 10",
                "almalinux 9",
            ][..],
            // The order that draft::render writes.
            "package-below-fixed" => &["debian 12", "debian 13", "ubuntu 22.04", "ubuntu 24.04"],
            _ => &RELEASES,
        };
        assert_eq!(check.distributions(), distributions, "{id}");
        assert_eq!(check.names_exact_releases(), id != "boot-os-supported");
        assert_eq!(check.exposure(), exposure, "{id}");
        assert!(check.requires().is_empty(), "{id}");
        assert_eq!(check.retest(), retest, "{id}");
        let setting = SUDO_SETTINGS.iter().find(|(c, _)| *c == id).map(|e| e.1);
        assert_eq!(check.setting(), setting, "{id}");
    }
}

/// checks-library/README.md tells a person on which system a check was tested.
#[test]
fn the_readme_names_the_release_that_stands_in_for_another() {
    let text = fs::read_to_string(repo().join("checks-library/README.md")).unwrap();
    for release in [
        "rhel 9",
        "rocky 9",
        "almalinux 9",
        "rhel 10",
        "rocky 10",
        "almalinux 10",
    ] {
        let row = format!("| `{release}` | `{}` |", range_release(release));
        assert_eq!(text.lines().filter(|l| *l == row).count(), 1, "{row}");
    }
}

/// The checks of `sudo` with the step `sudo_default_set`, each with its setting.
const SUDO_SETTINGS: [(&str, &str); 3] = [
    ("sudo-logfile", "logfile"),
    ("sudo-timestamp-timeout", "timestamp_timeout-15"),
    ("sudo-use-pty", "use_pty"),
];

#[test]
fn reads_match_the_range() {
    let library = built_in();
    let words = |id: &str| -> Vec<(Fact, Vec<String>)> {
        get(&library, id)
            .needed_reads()
            .into_iter()
            .map(|k| (k.fact, k.words))
            .collect()
    };
    assert_eq!(
        words("ssh-password-login"),
        [(Fact::SshPasswordLogin, vec![])]
    );
    let accounts = words("default-account-unlocked");
    assert!(accounts.iter().all(|(f, _)| *f == Fact::AccountState));
    let names: Vec<String> = accounts.into_iter().map(|(_, w)| w.join(" ")).collect();
    assert_eq!(names, ACCOUNTS);
    assert!(names.iter().any(|a| a == "guest"));
    assert_eq!(
        words("management-port-public"),
        [(Fact::Listening, vec!["8080".to_string()])]
    );
    assert_eq!(
        words("package-below-fixed"),
        [(Fact::PackageVersion, vec!["libde265-0".to_string()])]
    );
}

#[test]
fn package_matches_each_image() {
    let library = built_in();
    let package = get(&library, "package-below-fixed");
    let text = fs::read_to_string(repo().join("range/machines.toml")).unwrap();
    let machines: toml::Table = toml::from_str(&text).unwrap();
    // The value of os_release on the machines of each image of range/machines.toml.
    let distribution = BTreeMap::from([
        ("debian", "debian 13"),
        ("ubuntu", "ubuntu 24.04"),
        ("debian12", "debian 12"),
        ("ubuntu2204", "ubuntu 22.04"),
    ]);
    let images = machines["image"].as_table().unwrap();
    assert_eq!(images.len(), distribution.len());
    for (image, values) in images {
        let value = |key: &str| values[key].as_str().unwrap();
        let name = value("planted_package");
        let key = ReadKey {
            fact: Fact::PackageVersion,
            words: vec![name.to_string()],
        };
        assert_eq!(
            package.needed_reads(),
            std::slice::from_ref(&key),
            "{image}"
        );
        let d = distribution[image.as_str()];
        let state = |installed| state_of(&package, d, &[(key.clone(), installed)]);
        assert_eq!(
            state(value("planted_version")),
            (State::Finding, None, vec![name.to_string()]),
            "{image}"
        );
        assert_eq!(state(value("fixed_version")).0, State::Clean, "{image}");
        assert_eq!(state("not-installed").0, State::Clean, "{image}");
        assert!(
            package.advice().contains(value("fixed_version")),
            "{image}: the advice names the fixed version"
        );
    }
    // Another distribution writes no line.
    let key = ReadKey {
        fact: Fact::PackageVersion,
        words: vec!["libde265-0".to_string()],
    };
    assert_eq!(
        state_of(&package, "ubuntu 26.04", &[(key, "1.0.0")]).0,
        State::Skipped
    );
}

#[test]
fn planted_and_clean_values() {
    let library = built_in();
    let readme = fs::read_to_string(repo().join("range/README.md")).unwrap();
    // The values of the table "What is planted where": the argument, the value on a planted
    // machine and the value on a clean machine.
    for (id, fact, argument, planted, clean) in [
        (
            "ssh-password-login",
            Fact::SshPasswordLogin,
            None,
            "enabled",
            "disabled",
        ),
        (
            "default-account-unlocked",
            Fact::AccountState,
            Some("guest"),
            "unlocked",
            "absent",
        ),
        (
            "management-port-public",
            Fact::Listening,
            Some("8080"),
            "non-local firewall=allowed",
            "not-listening",
        ),
    ] {
        let row = readme
            .lines()
            .find(|l| l.starts_with(&format!("| `{id}` |")))
            .unwrap_or_else(|| panic!("no row {id} in range/README.md"));
        for value in [planted, clean] {
            assert!(row.contains(&format!("`{value}`")), "{id}: {value}");
        }
        let check = get(&library, id);
        // Every read but the planted one gives the clean value.
        let values = |value: &str| -> Vec<(ReadKey, String)> {
            check
                .needed_reads()
                .into_iter()
                .map(|k| {
                    let planted_read =
                        k.fact == fact && k.words.first().map(String::as_str) == argument;
                    let v = if planted_read { value } else { clean };
                    (k, v.to_string())
                })
                .collect()
        };
        for distribution in RELEASES {
            let planted_values = values(planted);
            let planted_refs: Vec<(ReadKey, &str)> = planted_values
                .iter()
                .map(|(k, v)| (k.clone(), v.as_str()))
                .collect();
            let key = argument.unwrap_or(fact.name()).to_string();
            assert_eq!(
                state_of(&check, distribution, &planted_refs),
                (State::Finding, None, vec![key]),
                "{id} {distribution}"
            );
            let clean_values = values(clean);
            let clean_refs: Vec<(ReadKey, &str)> = clean_values
                .iter()
                .map(|(k, v)| (k.clone(), v.as_str()))
                .collect();
            assert_eq!(
                state_of(&check, distribution, &clean_refs),
                (State::Clean, None, vec![]),
                "{id} {distribution}"
            );
        }
        assert_eq!(
            state_of(&check, "ubuntu 26.04", &[]).0,
            State::Skipped,
            "{id}"
        );
    }
}

#[test]
fn reversible_checks_plan_the_apply_words() {
    let library = built_in();
    let inputs = PlanInputs::default();
    let item = |key: &str, field: &str| FindingItem {
        key: key.to_string(),
        fields: vec![field.to_string()],
    };
    let plan = get(&library, "ssh-password-login")
        .plan(&item("ssh_password_login", "enabled"), &inputs)
        .unwrap();
    assert_eq!(plan.step, StepType::SshDisablePasswordLogin);
    assert!(plan.words.is_empty());
    assert_eq!(plan.health, [HealthSpec::SshReconnect]);
    assert!(plan.expected_closed_ports.is_empty());

    let plan = get(&library, "default-account-unlocked")
        .plan(&item("guest", "unlocked"), &inputs)
        .unwrap();
    assert_eq!(plan.step, StepType::AccountLock);
    assert_eq!(plan.words, ["guest"]);
    assert_eq!(plan.health, [HealthSpec::SshReconnect]);
    assert!(plan.expected_closed_ports.is_empty());

    let plan = get(&library, "management-port-public")
        .plan(&item("8080", "non-local firewall=allowed"), &inputs)
        .unwrap();
    assert_eq!(plan.step, StepType::FirewallRestrictPort);
    assert_eq!(
        plan.words,
        ["8080", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fd00::/8"]
    );
    assert_eq!(
        plan.health,
        [
            HealthSpec::SshReconnect,
            HealthSpec::TcpConnect { port: 8080 }
        ]
    );
    assert_eq!(plan.expected_closed_ports, [8080]);

    assert_eq!(
        get(&library, "package-below-fixed").plan(&item("libde265-0", "1.0.0"), &inputs),
        Err(NoPlan::HumanOnly)
    );
    // The fix of these checks is a step type that the helper does not perform yet.
    for id in ["firewall-default-drop", "firewall-loopback-only-local"] {
        let check = get(&library, id);
        assert_eq!(check.no_plan(), Some(NoPlan::NotYetAvailable), "{id}");
        assert_eq!(
            check.plan(&item("none", "none"), &inputs),
            Err(NoPlan::NotYetAvailable),
            "{id}"
        );
    }
    assert_eq!(get(&library, "ssh-password-login").no_plan(), None);
}

/// An unset value that is a finding on one release only: the state follows the release, and
/// `fix_plan` takes the item of the finding.
#[test]
fn an_unset_value_can_be_a_finding_on_one_release_only() {
    let check = |by_distribution: &str| {
        let read = format!(
            "{{ fact = \"sudo_rules\", finding_when = {{ any_line = {{ 4 = {{ word_present = \"NOPASSWD\" }} }} }}, unset_is = \"clean\"{by_distribution} }}"
        );
        let library = Library::parse_area("ssh", &ssh_check("a-check", "", &[&read])).unwrap();
        library.check("a-check").unwrap().clone()
    };
    let with = check(", unset_is_by_distribution = { \"ubuntu 24.04\" = \"finding\" }");
    let state =
        |distribution| state_of(&with, distribution, &[(key(Fact::SudoRules, &[]), "none")]);
    assert_eq!(state("debian 13"), (State::Clean, None, vec![]));
    let item = vec!["sudo_rules".to_string()];
    assert_eq!(state("ubuntu 24.04"), (State::Finding, None, item));
    // The item of an unset value has no argument.
    assert!(with.can_have_item(None));
    assert!(!check("").can_have_item(None));
}

const PASSWORD: &str = "{ fact = \"ssh_password_login\", finding_when = { equals = \"enabled\" } }";

const GUEST: &str = "{ fact = \"account_state\", argument = \"guest\", finding_when = { equals = \"unlocked\" }, unset_is = \"finding\" }";

const PORT: &str = "{ fact = \"listening\", argument = \"8080\", finding_when = { equals = \"non-local firewall=allowed\" }, finding_when_by_distribution = { \"ubuntu 24.04\" = { in = [\"non-local firewall=allowed\", \"non-local firewall=restricted\"] } } }";

const PENDING: &str =
    "{ fact = \"pending\", finding_when = { has_line = \"p1\" }, unset_is = \"clean\" }";

fn one_check(text: &str, id: &str) -> Check {
    Library::parse_area("ssh", text)
        .unwrap_or_else(|e| panic!("{e}"))
        .check(id)
        .unwrap()
        .clone()
}

/// Checks with the reads and comparisons that the `ssh` area of the catalogue needs load, and give
/// a finding and clean.
#[test]
fn evaluate_sshd_reads() {
    let option = |keyword: &str, when: &str, unset_is: &str| {
        format!(
            "{{ fact = \"sshd_option\", argument = \"{keyword}\", finding_when = {{ {when} }}, unset_is = \"{unset_is}\" }}"
        )
    };
    let read = |keyword: &str| key(Fact::SshdOption, &[keyword]);
    let run = |check: &Check, reads: &[(ReadKey, &str)]| {
        let reads: Vec<(ReadKey, ReadOutcome)> = reads
            .iter()
            .map(|(k, v)| (k.clone(), complete(v)))
            .collect();
        let e = evaluate(check, Some("debian 13"), &reads, &[]);
        (e.state, e.items)
    };

    let lists = ["allowusers", "allowgroups", "denyusers", "denygroups"];
    let reads = lists.map(|k| option(k, "equals = \"unset\"", "finding"));
    let check = one_check(
        &ssh_check(
            "ssh-access-limited",
            "combine = \"all\"",
            &reads.each_ref().map(String::as_str),
        ),
        "ssh-access-limited",
    );
    let (state, items) = run(&check, &lists.map(|k| (read(k), "unset")));
    assert_eq!(state, State::Finding);
    assert_eq!(items, lists.map(|k| item(k, &["unset"])));
    let mut one_set = lists.map(|k| (read(k), "unset"));
    one_set[1].1 = "admins\nops";
    assert_eq!(run(&check, &one_set).0, State::Clean);

    let weak = option(
        "ciphers",
        "list_has_any = [\"3des-cbc\", \"aes256-cbc\"]",
        "finding",
    );
    let check = one_check(&ssh_check("c", "", &[&weak]), "c");
    let value = "aes128-ctr,aes256-cbc";
    assert_eq!(
        run(&check, &[(read("ciphers"), value)]),
        (State::Finding, vec![item("ciphers", &[value])])
    );
    assert_eq!(
        run(&check, &[(read("ciphers"), "aes128-ctr,aes256-ctr")]).0,
        State::Clean
    );

    // A keyword with one value per line: each line is an element of the list.
    let locale = option("acceptenv", "list_has_any = [\"LC_*\"]", "clean");
    let check = one_check(&ssh_check("c", "", &[&locale]), "c");
    let value = "LANG\nLC_*\nCOLORTERM\nNO_COLOR";
    assert_eq!(
        run(&check, &[(read("acceptenv"), value)]),
        (State::Finding, vec![item("acceptenv", &[value])])
    );
    assert_eq!(
        run(&check, &[(read("acceptenv"), "LANG\nCOLORTERM")]).0,
        State::Clean
    );

    let above = option("logingracetime", "int_above = 60", "finding");
    let zero = option("logingracetime", "equals = \"0\"", "finding");
    let check = one_check(&ssh_check("c", "", &[&above, &zero]), "c");
    for (value, state) in [
        ("120", State::Finding),
        ("0", State::Finding),
        ("60", State::Clean),
        ("1m", State::CheckFailed),
    ] {
        let got = run(&check, &[(read("logingracetime"), value)]).0;
        assert_eq!(got, state, "{value}");
    }

    let overrides = "{ fact = \"sshd_match_keywords\", finding_when = { any_line = { 1 = { in = [\"permitrootlogin\", \"x11forwarding\"] } } }, unset_is = \"clean\" }";
    let check = one_check(&ssh_check("c", "", &[overrides]), "c");
    let keywords = key(Fact::SshdMatchKeywords, &[]);
    assert_eq!(
        run(&check, &[(keywords.clone(), "banner\npermitrootlogin")]),
        (
            State::Finding,
            vec![item("permitrootlogin", &["permitrootlogin"])]
        )
    );
    for value in ["none", "banner"] {
        assert_eq!(
            run(&check, &[(keywords.clone(), value)]).0,
            State::Clean,
            "{value}"
        );
    }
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

/// The facts with fields, as whole checks. `unset_is` decides the value `none` before the
/// comparison reads fields.
#[test]
fn evaluate_lines_with_fields() {
    let read = |fact: &str, comparison: &str, unset: &str| {
        format!("{{ fact = \"{fact}\", finding_when = {comparison}{unset} }}")
    };
    let run = |fact: Fact, comparison: &str, unset: &str, value: &str| {
        let text = ssh_check("c", "", &[&read(fact.name(), comparison, unset)]);
        evaluate(
            &one_check(&text, "c"),
            Some("debian 13"),
            &[(key(fact, &[]), complete(value))],
            &[],
        )
    };
    let clean = ", unset_is = \"clean\"";
    let finding = ", unset_is = \"finding\"";

    let missing = "{ any_line = { 2 = { equals = \"missing\" } } }";
    for value in [
        "none",
        "seawall-p1 loaded",
        "seawall-p1 loaded\nseawall-p2 loaded",
    ] {
        let e = run(Fact::SeawallTables, missing, clean, value);
        assert_eq!(e.state, library::State::Clean, "{value:?}");
    }
    let e = run(
        Fact::SeawallTables,
        missing,
        clean,
        "seawall-p1 loaded\nseawall-p2 missing",
    );
    assert_eq!(e.state, library::State::Finding);
    assert_eq!(e.items, [item("seawall-p2", &["seawall-p2", "missing"])]);

    let open = "{ any_line = { 3 = { equals = \"non-local\" }, 5 = { equals = \"no\" } } }";
    for value in [
        "none",
        "tcp 22 non-local ssh.service yes",
        "tcp 22 non-local ssh.service yes\ntcp 53 local - no",
    ] {
        let e = run(Fact::ListeningPorts, open, clean, value);
        assert_eq!(e.state, library::State::Clean, "{value:?}");
    }
    let e = run(
        Fact::ListeningPorts,
        open,
        clean,
        "tcp 22 non-local ssh.service yes\ntcp 80 non-local - no",
    );
    assert_eq!(
        e.items,
        [item("tcp/80", &["tcp", "80", "non-local", "-", "no"])]
    );

    // `no_line` with `none` as a finding: one item.
    for (fact, comparison) in [
        (
            Fact::SeawallTables,
            "{ no_line = { 2 = { equals = \"loaded\" } } }",
        ),
        (
            Fact::ListeningPorts,
            "{ no_line = { 2 = { equals = \"22\" } } }",
        ),
    ] {
        let e = run(fact, comparison, finding, "none");
        assert_eq!(e.state, library::State::Finding, "{comparison}");
        assert_eq!(e.items.len(), 1, "{comparison}");
    }

    // A read of a fact that can print `none` must say what `none` means.
    for (fact, comparison) in [("seawall_tables", missing), ("listening_ports", open)] {
        let text = ssh_check("c", "", &[&read(fact, comparison, "")]);
        assert!(Library::parse_area("ssh", &text).is_err(), "{fact}");
    }
    let guard = "{ any_line = { 3 = { equals = \"no\" } } }";
    let e = run(Fact::FirewallInput, guard, "", "ufw drop no yes");
    assert_eq!(e.items, [item("ufw", &["ufw", "drop", "no", "yes"])]);
}

/// The evaluation of a check of the unit facts on Debian 13, with one complete value per read.
fn evaluate_units(reads: &[&str], values: &[(ReadKey, &str)]) -> Evaluation {
    let check = one_check(&ssh_check("c", "", reads), "c");
    let outcomes: Vec<(ReadKey, ReadOutcome)> = values
        .iter()
        .map(|(k, v)| (k.clone(), complete(v)))
        .collect();
    evaluate(&check, Some("debian 13"), &outcomes, &[])
}

#[test]
fn evaluate_unit() {
    let read = |unit: &str, table: &str| {
        format!(
            "{{ fact = \"unit\", argument = \"{unit}\", finding_when = {{ any_line = {table} }}, unset_is = \"clean\" }}"
        )
    };
    let active = "{ 2 = { equals = \"active\" } }";
    let service = key(Fact::Unit, &["avahi-daemon.service"]);
    let socket = key(Fact::Unit, &["avahi-daemon.socket"]);
    let one = read("avahi-daemon.service", active);
    for (value, items) in [
        ("not-found", vec![]),
        ("enabled inactive", vec![]),
        (
            "disabled active",
            vec![item("avahi-daemon.service", &["disabled", "active"])],
        ),
    ] {
        let e = evaluate_units(&[&one], &[(service.clone(), value)]);
        let state = if items.is_empty() {
            State::Clean
        } else {
            State::Finding
        };
        assert_eq!(e.state, state, "{value}");
        assert_eq!(e.items, items, "{value}");
    }
    let e = evaluate_units(&[&one], &[(service.clone(), "enabled sleeping")]);
    assert_eq!(e.state, State::CheckFailed);
    assert_eq!(e.reason.as_deref(), Some("unexpected_value"));
    // Two units with the same value are two items.
    let e = evaluate_units(
        &[&one, &read("avahi-daemon.socket", active)],
        &[
            (service.clone(), "enabled active"),
            (socket, "enabled active"),
        ],
    );
    assert_eq!(
        e.items,
        [
            item("avahi-daemon.service", &["enabled", "active"]),
            item("avahi-daemon.socket", &["enabled", "active"]),
        ]
    );
    // One unit read twice, for its unit file state and for its active state, is one item.
    let enabled = read("avahi-daemon.service", "{ 1 = { equals = \"enabled\" } }");
    let e = evaluate_units(&[&enabled, &one], &[(service, "enabled active")]);
    assert_eq!(
        e.items,
        [item("avahi-daemon.service", &["enabled", "active"])]
    );
}

#[test]
fn evaluate_active_units() {
    let failed_unit = "{ fact = \"active_units\", finding_when = { any_line = { 3 = { equals = \"failed\" } } } }";
    let restarts =
        "{ fact = \"active_units\", finding_when = { any_line = { 5 = { int_above = 0 } } } }";
    let units = key(Fact::ActiveUnits, &[]);
    let value = "a.service simple active running 0\n\
                 b.service oneshot failed failed 0\n\
                 c.service simple activating auto-restart 3";
    let e = evaluate_units(&[failed_unit, restarts], &[(units.clone(), value)]);
    assert_eq!(e.state, State::Finding);
    assert_eq!(
        e.items,
        [
            item(
                "b.service",
                &["b.service", "oneshot", "failed", "failed", "0"]
            ),
            item(
                "c.service",
                &["c.service", "simple", "activating", "auto-restart", "3"]
            ),
        ]
    );
    let clean = "a.service simple active running 0";
    let e = evaluate_units(&[failed_unit, restarts], &[(units, clean)]);
    assert_eq!(e.state, State::Clean);
}

/// `none` is a plain value of a configuration file, and only `unset` is its unset word.
#[test]
fn evaluate_configuration_reads() {
    const STORAGE: &str = "{ fact = \"config_value\", argument = \"coredump Storage\", finding_when = { not_equals = \"none\" }, unset_is = \"finding\" }";
    const LOGINS: &str = "{ fact = \"limits\", argument = \"maxlogins\", finding_when = { int_above = 10 }, unset_is = \"finding\" }";
    const STACK: &str = "{ fact = \"pam_stack\", argument = \"login\", finding_when = { no_line = { 3 = { equals = \"pam_unix.so\" } } }, unset_is = \"clean\" }";
    let state = |read: &str, fact: Fact, words: &[&str], value: &str| {
        let check = one_check(&ssh_check("c", "", &[read]), "c");
        let reads = [(key(fact, words), complete(value))];
        let e = evaluate(&check, Some("debian 13"), &reads, &[]);
        (e.state, e.items.into_iter().map(|i| i.key).next())
    };
    let clean = (State::Clean, None);
    let finding = |key: &str| (State::Finding, Some(key.to_string()));
    let storage = |value| state(STORAGE, Fact::ConfigValue, &["coredump", "Storage"], value);
    assert_eq!(storage("none"), clean);
    assert_eq!(storage("external"), finding("coredump Storage"));
    assert_eq!(storage("absent"), finding("coredump Storage"));
    assert_eq!(storage("unset"), finding("coredump Storage"));
    let logins = |value| state(LOGINS, Fact::Limits, &["maxlogins"], value);
    assert_eq!(logins("10"), clean);
    for value in ["11", "unlimited", "unset"] {
        assert_eq!(logins(value), finding("maxlogins"), "{value}");
    }
    let stack = |value| state(STACK, Fact::PamStack, &["login"], value);
    assert_eq!(stack("auth required pam_unix.so -"), clean);
    assert_eq!(stack("auth required pam_deny.so -"), finding("login"));
    for value in ["absent", "none"] {
        assert_eq!(stack(value), clean, "{value}");
    }
    // any_line: one item for the stack, keyed by the service, with each matching rule.
    const NULLOK: &str = "{ fact = \"pam_stack\", argument = \"common-auth\", finding_when = { any_line = { 3 = { equals = \"pam_unix.so\" }, 4 = { word_present = \"nullok\" } } }, unset_is = \"clean\" }";
    let rules = [
        "auth required pam_unix.so nullok",
        "auth required pam_deny.so -",
        "password required pam_unix.so nullok,yescrypt",
    ]
    .join("\n");
    let check = one_check(&ssh_check("c", "", &[NULLOK]), "c");
    let service = item(
        "common-auth",
        &[
            "auth required pam_unix.so nullok",
            "password required pam_unix.so nullok,yescrypt",
        ],
    );
    for outcome in [complete(&rules), partial(&format!("{rules}\nauth req"))] {
        let reads = [(key(Fact::PamStack, &["common-auth"]), outcome)];
        let e = evaluate(&check, Some("debian 13"), &reads, &[]);
        assert_eq!(e.items, std::slice::from_ref(&service));
    }
    // A read of each of them needs unset_is.
    for read in [STORAGE, LOGINS, STACK] {
        let text = read
            .replace(", unset_is = \"finding\"", "")
            .replace(", unset_is = \"clean\"", "");
        assert_ne!(text, read);
        let refused = Library::parse_area("ssh", &ssh_check("c", "", &[&text]));
        assert!(
            matches!(refused, Err(FormatError::BadUnsetIs(_))),
            "{refused:?}"
        );
    }
}

/// The line comparisons find an argument at any place in field 4, and can read a rule with no
/// argument.
#[test]
fn line_comparisons_on_pam_stacks() {
    let finds = |text: &str, value: &str| {
        !comparison(text)
            .evaluate("login", value, TODAY)
            .unwrap()
            .is_empty()
    };
    let nullok =
        "{ any_line = { 3 = { equals = \"pam_unix.so\" }, 4 = { word_present = \"nullok\" } } }";
    let weak =
        "{ any_line = { 3 = { equals = \"pam_unix.so\" }, 4 = { word_missing = \"yescrypt\" } } }";
    let no_unix = "{ no_line = { 3 = { equals = \"pam_unix.so\" } } }";
    let no_quality = "{ no_line = { 3 = { equals = \"pam_pwquality.so\" } } }";
    for machine in ["debian-13", "ubuntu-24.04", "debian-12", "ubuntu-22.04"] {
        let auth = pam_stack(machine, "common-auth");
        assert!(finds(nullok, &auth), "{auth}");
        assert!(!finds(no_unix, &auth), "{auth}");
        let password = pam_stack(machine, "common-password");
        assert!(!finds(nullok, &password), "{password}");
        assert!(!finds(weak, &password), "{password}");
        assert!(finds(no_quality, &password), "{password}");
    }
    for (arguments, found) in [
        ("nullok", true),
        ("nullok try_first_pass", true),
        ("try_first_pass nullok", true),
        ("db=x nullok audit", true),
        ("nullok_secure", true),
        ("", false),
        ("try_first_pass", false),
        ("db=nullok", false),
    ] {
        let text = format!("auth required pam_unix.so {arguments}");
        let stack = protocol::parse::pam::stack("s", |_, _| Ok(Some(text.clone()))).unwrap();
        assert_eq!(finds(nullok, &stack), found, "{stack}");
    }
}

/// A field with a list matches when every comparison of the list does.
#[test]
fn a_field_takes_a_list_of_comparisons() {
    let table =
        "{ 1 = { equals = \"a\" }, 2 = [{ word_present = \"x\" }, { word_missing = \"y\" }] }";
    let any = comparison(&format!("{{ any_line = {table} }}"));
    let no = comparison(&format!("{{ no_line = {table} }}"));
    for (line, matches) in [
        ("a x", true),
        ("a x,y", false),
        ("a z", false),
        ("b x", false),
    ] {
        assert_eq!(
            !any.evaluate("k", line, TODAY).unwrap().is_empty(),
            matches,
            "{line}"
        );
        assert_eq!(
            no.evaluate("k", line, TODAY).unwrap().is_empty(),
            matches,
            "{line}"
        );
    }
    // The item of no_line names each field once.
    assert_eq!(
        no.evaluate("k", "b x", TODAY),
        Ok(vec![item("k", &["1", "2"])])
    );
    // A false comparison settles the line, and otherwise one that cannot be read is an error.
    let c = comparison("{ any_line = { 1 = [{ int_above = 5 }, { equals = \"x\" }] } }");
    assert_eq!(c.evaluate("k", "y", TODAY), Ok(Vec::new()));
    assert_eq!(c.evaluate("k", "x", TODAY), Err(Unexpected::Value));
    // A list of one comparison is that comparison.
    assert_eq!(
        comparison("{ any_line = { 1 = [{ equals = \"a\" }] } }"),
        comparison("{ any_line = { 1 = { equals = \"a\" } } }")
    );
}

#[test]
fn word_int_above_reads_the_number_of_a_word() {
    let i64_over = "delay=9223372036854775808";
    let i128_over = format!("delay={}", "9".repeat(40));
    compares(
        "{ word_int_above = { delay = 3999999 } }",
        &[
            "delay=3999999",
            "delay=-1",
            "-",
            "nullok",
            "<blanked>",
            "remember=4000000",
            "xdelay=4000000",
            // The last word counts.
            "delay=4000000,delay=1",
        ],
        &[
            "delay=4000000",
            "nullok,delay=4000000,<blanked>",
            "delay=1,delay=4000000",
            i64_over,
        ],
        &["delay=", "delay=x", &i128_over],
    );
    compares(
        "{ word_int_above = { remember = -1 } }",
        &["obscure,yescrypt", "remember=-1"],
        &["remember=0", "remember=5"],
        &[],
    );
}

/// `unlimited` is above every bound.
#[test]
fn integer_comparisons_read_unlimited() {
    compares(
        "{ int_above = 10 }",
        &["10", "0", "-1"],
        // The last two are over the largest i64.
        &[
            "11",
            "unlimited",
            "9223372036854775808",
            "18446744073709551614",
        ],
        &["", "Unlimited", "unset", "infinity"],
    );
    compares(
        "{ int_below = 10 }",
        &["10", "unlimited", "18446744073709551614"],
        &["9", "-1"],
        &["", "unset"],
    );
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
        "{ support_ended = true }",
        "{ word_int_above = { delay = 1 } }",
    ];
    assert_eq!(proves.len() + never.len(), 21);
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

/// `first-and-any` needs a finding of the first read and of one other read.
#[test]
fn evaluate_first_and_any() {
    let read = |name: &str| GUEST.replace("guest", name);
    let reads = [read("guest"), read("admin"), read("test")];
    let reads: Vec<&str> = reads.iter().map(String::as_str).collect();
    let check = one_check(&ssh_check("c", "combine = \"first-and-any\"", &reads), "c");
    let run = |outcomes: [ReadOutcome; 3]| {
        let keys = ["guest", "admin", "test"].map(|name| key(Fact::AccountState, &[name]));
        let reads: Vec<_> = keys.into_iter().zip(outcomes).collect();
        let e = evaluate(&check, Some("debian 13"), &reads, &[]);
        let items: Vec<String> = e.items.into_iter().map(|i| i.key).collect();
        (e.state, e.reason, items)
    };
    let (yes, no) = (|| complete("unlocked"), || complete("locked"));
    let clean = (State::Clean, None, vec![]);
    let finding = |keys: &[&str]| {
        let keys = keys.iter().map(|k| k.to_string()).collect();
        (State::Finding, None, keys)
    };
    let failed_with = |reason: &str| (State::CheckFailed, Some(reason.to_string()), vec![]);
    assert_eq!(run([no(), yes(), yes()]), clean);
    assert_eq!(run([yes(), no(), no()]), clean);
    assert_eq!(run([no(), no(), no()]), clean);
    assert_eq!(run([yes(), yes(), no()]), finding(&["guest", "admin"]));
    assert_eq!(run([yes(), no(), yes()]), finding(&["guest", "test"]));
    // A failed read leaves the check open, unless the other reads are a finding.
    assert_eq!(run([failed("x"), yes(), yes()]), failed_with("x"));
    assert_eq!(run([yes(), failed("x"), no()]), failed_with("x"));
    assert_eq!(run([no(), no(), failed("x")]), failed_with("x"));
    assert_eq!(
        run([yes(), failed("x"), yes()]),
        finding(&["guest", "test"])
    );
    let old = run([yes(), failed("helper_too_old"), no()]);
    assert_eq!(old.0, State::NotChecked);
}

/// A read with `module_line`: each rule of the module has its own value, and a failed read is never
/// clean.
#[test]
fn a_module_line_beats_the_file() {
    const DENY: &str = "{ fact = \"config_value\", argument = \"faillock deny\", module_line = \"common-auth\", finding_when = { int_above = 5 }, unset_is = \"clean\" }";
    let check = one_check(&ssh_check("c", "", &[DENY]), "c");
    let (file, stack) = (
        key(Fact::ConfigValue, &["faillock", "deny"]),
        key(Fact::PamStack, &["common-auth"]),
    );
    assert_eq!(check.needed_reads(), [file.clone(), stack.clone()]);
    let run = |on_file: ReadOutcome, on_stack: ReadOutcome| {
        let reads = [(file.clone(), on_file), (stack.clone(), on_stack)];
        let e = evaluate(&check, Some("debian 13"), &reads, &[]);
        let fields: Vec<String> = e.items.iter().flat_map(|i| i.fields.clone()).collect();
        assert!(e.items.iter().all(|i| i.key == "faillock deny"));
        (e.state, e.reason, fields)
    };
    let rules = |arguments: &[&str]| {
        let rules = arguments.iter();
        let rules = rules.map(|a| format!("auth required /lib/security/pam_faillock.so {a}"));
        rules.collect::<Vec<_>>().join("\n")
    };
    let clean = (State::Clean, None, vec![]);
    let finding = |fields: &[&str]| {
        let fields = fields.iter().map(|f| f.to_string()).collect();
        (State::Finding, None, fields)
    };
    let failed_with = |reason: &str| (State::CheckFailed, Some(reason.to_string()), vec![]);
    // The item names the word of the line, or the value of the file.
    let one_weak = rules(&["preauth,deny=100", "authfail,deny=5"]);
    assert_eq!(
        run(complete("5"), complete(&one_weak)),
        finding(&["deny=100"])
    );
    let one_file = rules(&["preauth,deny=100", "authfail"]);
    assert_eq!(
        run(complete("9"), complete(&one_file)),
        finding(&["deny=100", "9"])
    );
    // Another module, a flag of the same name and a stack with no rule leave the file.
    for other in ["auth required pam_x.so deny=100", "none", "absent"] {
        assert_eq!(run(complete("5"), complete(other)), clean, "{other}");
        assert_eq!(
            run(complete("9"), complete(other)),
            finding(&["9"]),
            "{other}"
        );
    }
    assert_eq!(run(complete("5"), complete(&rules(&["deny"]))), clean);
    // Failed reads.
    let strong = rules(&["preauth,deny=5", "authfail,deny=5"]);
    assert_eq!(run(complete("5"), failed("x")), failed_with("x"));
    assert_eq!(run(complete("9"), failed("x")), failed_with("x"));
    assert_eq!(run(failed("x"), complete("none")), failed_with("x"));
    assert_eq!(
        run(failed("x"), complete(&rules(&["preauth"]))),
        failed_with("x")
    );
    assert_eq!(run(failed("x"), complete(&strong)), clean);
    assert_eq!(
        run(failed("x"), complete(&one_file)),
        finding(&["deny=100"])
    );
    assert_eq!(
        run(complete("5"), failed("helper_too_old")).0,
        State::NotChecked
    );
    let over = rules(&[&format!("deny={}", "9".repeat(40))]);
    let unexpected = failed_with("unexpected_value");
    assert_eq!(run(complete("5"), complete(&over)), unexpected);
    assert_eq!(run(complete("5"), complete("not a rule")), unexpected);
    // A cut stack proves only a finding on a line that arrived whole.
    let cut = |lines: &str| run(complete("5"), partial(lines));
    assert_eq!(cut(&format!("{one_weak}\nauth re")), finding(&["deny=100"]));
    assert_eq!(
        cut(&format!("{strong}\nauth re")),
        failed_with("output_limit")
    );
    assert_eq!(cut(&rules(&["deny=100"])), failed_with("output_limit"));
    let other = "auth required pam_x.so -\nauth re";
    assert_eq!(
        run(complete("9"), partial(other)),
        failed_with("output_limit")
    );
    // A weak rule hides a rule whose value cannot be used, and the evaluation says so.
    let hidden = rules(&["deny=100", &format!("deny={}", "9".repeat(40))]);
    for (stack, read_failed) in [(&one_weak, false), (&hidden, true)] {
        let reads = [
            (file.clone(), complete("5")),
            (key(Fact::PamStack, &["common-auth"]), complete(stack)),
        ];
        let e = evaluate(&check, Some("debian 13"), &reads, &[]);
        assert_eq!((e.state, e.read_failed), (State::Finding, read_failed));
    }
    // With no outcome for the stack, the check fails.
    let e = evaluate(&check, Some("debian 13"), &[(file, complete("5"))], &[]);
    assert_eq!(e.reason.as_deref(), Some("read_failed"));
}

/// `pam_faillock.so` ignores a time over 604800 on its line, and reads another number than the word has
/// for a negative number and for one that is too large for its type.
#[test]
fn a_faillock_argument_counts_as_the_module_reads_it() {
    let run = |id: &str, on_file: &str, arguments: &str| {
        let library = Library::built_in().unwrap();
        let check = library.check(id).unwrap();
        let requirements = [("pam-faillock-present", RequirementState::Clean)];
        let reads: Vec<(ReadKey, ReadOutcome)> = check
            .needed_reads()
            .into_iter()
            .map(|key| {
                let value = match key.fact {
                    // Through the parser of the helper.
                    Fact::PamStack => {
                        let words = arguments.replace(",", " ");
                        let text = format!("auth required pam_faillock.so {words}");
                        protocol::parse::pam::stack("s", |_, _| Ok(Some(text.clone()))).unwrap()
                    }
                    _ => on_file.to_string(),
                };
                (key, complete(&value))
            })
            .collect();
        let e = evaluate(check, Some("debian 13"), &reads, &requirements);
        let fields: Vec<String> = e.items.iter().flat_map(|i| i.fields.clone()).collect();
        (e.state, e.reason, fields.join(" "))
    };
    let clean = || (State::Clean, None, String::new());
    let finding = |field: &str| (State::Finding, None, field.to_string());
    let unexpected = || {
        let reason = Some("unexpected_value".to_string());
        (State::CheckFailed, reason, String::new())
    };
    let (deny, interval, unlock) = (
        "pam-faillock-deny",
        "pam-faillock-interval",
        "pam-faillock-unlock-time",
    );
    for (id, on_file, arguments, expected) in [
        // A time over the maximum leaves the file, or an earlier argument.
        (unlock, "unset", "unlock_time=2592000", finding("unset")),
        (unlock, "900", "unlock_time=2592000", clean()),
        (interval, "60", "fail_interval=2592000", finding("60")),
        (interval, "unset", "fail_interval=604801", clean()),
        (unlock, "unset", "unlock_time=604800", clean()),
        (unlock, "60", "unlock_time=900,unlock_time=604801", clean()),
        (
            unlock,
            "900",
            "unlock_time=60,unlock_time=604801",
            finding("unlock_time=60"),
        ),
        // The module reads another number than these words have.
        (deny, "5", "deny=-1", unexpected()),
        (deny, "5", "deny=65536", unexpected()),
        (interval, "900", "fail_interval=-1", unexpected()),
        (unlock, "900", "unlock_time=-1", unexpected()),
        (unlock, "900", "unlock_time=4294967296", unexpected()),
        (
            unlock,
            "900",
            "unlock_time=-1,unlock_time=604801",
            unexpected(),
        ),
        // A later argument that the module takes beats them.
        (deny, "9", "deny=-1,deny=5", clean()),
        (deny, "5", "deny=65535", finding("deny=65535")),
        // Zeros at the start change nothing, and 0 turns the lock off or keeps it closed.
        (deny, "5", "deny=00", finding("deny=00")),
        (deny, "9", "deny=05", clean()),
        (unlock, "60", "unlock_time=00", clean()),
        // The module reads the number at the start of the value.
        (
            interval,
            "900",
            "fail_interval=60s",
            finding("fail_interval=60"),
        ),
        (
            interval,
            "900",
            "fail_interval=+60",
            finding("fail_interval=60"),
        ),
        (interval, "60", "fail_interval=1000s", clean()),
        (interval, "900", "fail_interval=-1s", unexpected()),
        (deny, "5", "[deny= 100]", finding("deny=100")),
        (deny, "5", "deny=-5", unexpected()),
        (deny, "5", "deny=70000", unexpected()),
        (deny, "5", "deny=-1x", unexpected()),
        (deny, "5", "deny=70000x", unexpected()),
        (unlock, "60", "unlock_time=never", clean()),
        (unlock, "900", "unlock_time=2592000s", clean()),
        (unlock, "60", "unlock_time=2592000s", finding("60")),
        // A value with no number leaves the earlier one.
        (deny, "5", "deny=abc", clean()),
        (deny, "9", "deny=abc", finding("9")),
        (deny, "5", "deny=100,deny=abc", finding("deny=100")),
        (deny, "5", "[deny=- 5]", clean()),
    ] {
        assert_eq!(
            run(id, on_file, arguments),
            expected,
            "{id} {on_file} {arguments}"
        );
    }
}

/// A read whose fact is newer than the helper leaves the check open, unless the check is a finding
/// or another read failed.
#[test]
fn evaluate_reads_that_the_helper_does_not_know() {
    let admin = GUEST.replace("guest", "admin");
    let old = || failed("helper_too_old");
    let run = |keys: &str, guest: ReadOutcome, other: ReadOutcome| {
        let check = one_check(&ssh_check("c", keys, &[GUEST, &admin]), "c");
        let reads = [
            (key(Fact::AccountState, &["guest"]), guest),
            (key(Fact::AccountState, &["admin"]), other),
        ];
        let e = evaluate(&check, Some("debian 13"), &reads, &[]);
        assert_eq!(e.requirement, None);
        assert_eq!(e.reads.len(), 2);
        (e.state, e.reason)
    };
    let not_checked = (
        library::State::NotChecked,
        Some("helper_too_old".to_string()),
    );
    let read_failed = (library::State::CheckFailed, Some("read_failed".to_string()));
    let all = "combine = \"all\"";

    assert_eq!(
        run("", complete("unlocked"), old()),
        (library::State::Finding, None)
    );
    for keys in ["", all] {
        assert_eq!(run(keys, old(), failed("read_failed")), read_failed);
        assert_eq!(run(keys, failed("read_failed"), old()), read_failed);
        assert_eq!(run(keys, old(), old()), not_checked);
        assert_eq!(run(keys, complete("locked"), old()), not_checked);
    }
    assert_eq!(run(all, complete("unlocked"), old()), not_checked);
    assert_eq!(
        run(all, complete("unlocked"), failed("read_failed")),
        read_failed
    );
}

/// A value of `scan` with these lines, sorted by class, and this last line. Each `count` line counts
/// `more` lines of `cut` that did not print.
fn scan_value(lines: &[&str], (cut, more): (&str, usize), last: &str) -> String {
    let mut value = String::new();
    for class in SCAN_CLASSES {
        let own = lines.iter().filter(|l| l.split(' ').next() == Some(class));
        let own: Vec<&&str> = own.collect();
        for line in &own {
            value += &format!("{line}\n");
        }
        let count = own.len() + if class == cut { more } else { 0 };
        value += &format!("count {class} {count}\n");
        value += &format!("sha256 {class} {}\n", "0a".repeat(32));
    }
    value + "count left_out 0\n" + last
}

/// Only a complete scan that shows every line of the class, and that has an answer for each of them,
/// gives `clean`. A line that arrived gives a finding in any case, and says when it can lack items.
#[test]
fn evaluate_scans() {
    const MODIFIED: &str = "setuid 4755 root root passwd modified /usr/bin/a";
    const VERIFIED: &str = "setuid 4755 root root passwd verified /usr/bin/b";
    const UNKNOWN: &str = "setuid 4755 root root none unknown /usr/local/bin/c";
    const UNOWNED: &str = "unowned 4243 4243 /srv/d";
    const UNRESOLVED: &str = "unresolved 5000 5000 /srv/e";
    const WRITABLE: &str = "world_writable 0666 root root /srv/f";
    let state = ("setuid", "any_line = { 5 = { equals = \"modified\" } }");
    let package = ("setuid", "any_line = { 4 = { equals = \"none\" } }");
    let unowned = ("unowned", "not_empty = true");
    let writable = ("world_writable", "not_empty = true");
    let (none, whole, late) = (("", 0), "complete", "incomplete deadline");
    let finding = |key: &str, fields: &[&str], failed| {
        (State::Finding, None, vec![item(key, fields)], failed)
    };
    let modified = |failed| {
        let fields = ["4755", "root", "root", "passwd", "modified"];
        finding("/usr/bin/a", &fields, failed)
    };
    let four = |failed| finding("/srv/d", &["4243", "4243"], failed);
    let clean = (State::Clean, None, Vec::new(), false);
    let open = (
        State::NotChecked,
        Some("scan_incomplete"),
        Vec::new(),
        false,
    );
    let lookup = (
        State::CheckFailed,
        Some("owner_lookup_failed"),
        Vec::new(),
        false,
    );
    for ((class, condition), lines, cut, last, wanted) in [
        (writable, &[][..], none, whole, clean.clone()),
        (writable, &[], none, late, open.clone()),
        (
            writable,
            &[WRITABLE],
            none,
            whole,
            finding("/srv/f", &["0666", "root", "root"], false),
        ),
        (
            writable,
            &[WRITABLE],
            ("world_writable", 9),
            "incomplete output_limit",
            finding("/srv/f", &["0666", "root", "root"], true),
        ),
        // Another class ran out of space, and this one shows all its lines.
        (
            writable,
            &[MODIFIED],
            ("setuid", 9),
            "incomplete output_limit",
            clean.clone(),
        ),
        // The lines of another class say nothing about this one.
        (
            writable,
            &[MODIFIED, UNRESOLVED],
            ("setuid", 9),
            whole,
            clean.clone(),
        ),
        (unowned, &[], none, whole, clean.clone()),
        (unowned, &[UNOWNED], none, whole, four(false)),
        (unowned, &[UNRESOLVED], none, whole, lookup.clone()),
        (unowned, &[UNRESOLVED], none, late, lookup.clone()),
        // The lines of `unresolved` can all be among those that did not print.
        (unowned, &[], ("unresolved", 1), whole, lookup),
        (unowned, &[UNOWNED, UNRESOLVED], none, whole, four(true)),
        (state, &[VERIFIED], none, whole, clean.clone()),
        (state, &[VERIFIED], ("setuid", 1), whole, open.clone()),
        (state, &[MODIFIED], none, whole, modified(false)),
        (
            state,
            &[MODIFIED, VERIFIED],
            ("setuid", 1),
            whole,
            modified(true),
        ),
        // A file that nobody compared can be a changed one.
        (state, &[VERIFIED, UNKNOWN], none, whole, open),
        (state, &[MODIFIED, UNKNOWN], none, whole, modified(true)),
        // The package of such a file is known.
        (
            package,
            &[UNKNOWN],
            none,
            whole,
            finding(
                "/usr/local/bin/c",
                &["4755", "root", "root", "none", "unknown"],
                false,
            ),
        ),
        (package, &[VERIFIED], none, whole, clean),
    ] {
        let read = format!(
            "{{ fact = \"scan\", scan_class = \"{class}\", finding_when = {{ {condition} }} }}"
        );
        let check = one_check(&ssh_check("c", "", &[&read]), "c");
        let value = scan_value(lines, cut, last);
        assert!(Fact::Scan.can_print(&value), "{value}");
        let reads = [(key(Fact::Scan, &[]), complete(&value))];
        let e = evaluate(&check, Some("debian 13"), &reads, &[]);
        let got = (e.state, e.reason.as_deref(), e.items, e.read_failed);
        assert_eq!(got, wanted, "{class} {condition}: {lines:?} {cut:?} {last}");
    }
}

/// A read that failed wins over a scan that is not complete, and a finding of another read shows
/// that the scan is missing.
#[test]
fn evaluate_a_scan_beside_another_read() {
    let scan = "{ fact = \"scan\", scan_class = \"unread\", finding_when = { not_empty = true } }";
    let check = one_check(&ssh_check("c", "", &[scan, PASSWORD]), "c");
    let late = scan_value(&[], ("", 0), "incomplete deadline");
    for (password, wanted) in [
        (
            complete("disabled"),
            (State::NotChecked, Some("scan_incomplete"), false),
        ),
        (
            failed("read_failed"),
            (State::CheckFailed, Some("read_failed"), false),
        ),
        (complete("enabled"), (State::Finding, None, true)),
    ] {
        let reads = [
            (key(Fact::Scan, &[]), complete(&late)),
            (key(Fact::SshPasswordLogin, &[]), password),
        ];
        let e = evaluate(&check, Some("debian 13"), &reads, &[]);
        assert_eq!((e.state, e.reason.as_deref(), e.read_failed), wanted);
    }
}

/// The keys that an item of each built-in check can have.
#[test]
fn items_of_the_built_in_checks() {
    let library = built_in();
    for (id, fits, refused) in [
        ("ssh-password-login", None, Some("ssh_password_login")),
        ("default-account-unlocked", Some("guest"), Some("root")),
        ("management-port-public", Some("8080"), Some("22")),
        ("cron-d-perms", Some("cron_d"), Some("directory")),
        ("at-files-perms", Some("/etc/at.deny"), Some("file")),
        ("cron-active", Some("cron.service"), Some("cron")),
        ("package-below-fixed", Some("libde265-0"), Some("openssl")),
        (
            "accounts-inactive",
            Some("useradd_defaults INACTIVE"),
            Some("INACTIVE"),
        ),
        ("boot-os-supported", None, Some("os_release")),
        // The item of `file_meta` is the read, and one of `glob_meta` is a path.
        ("sudoers-perms", Some("sudoers"), Some("file")),
        (
            "sudoers-dropin-perms",
            Some("/etc/sudoers.d/a"),
            Some("file"),
        ),
        ("sudo-installed", Some("sudo"), Some("openssl")),
        ("su-restricted", Some("su"), Some("auth required")),
        // The item of `no_line` is the read, and `sudo_defaults` takes no argument.
        // A line that turns the setting off has the setting as its key, never the whole line.
        ("sudo-use-pty", None, Some("!use_pty - user")),
        ("sudo-logfile", None, Some("!logfile - user")),
    ] {
        let check = get(&library, id);
        assert!(check.can_have_item(fits), "{id}");
        assert!(!check.can_have_item(refused), "{id}");
        assert_eq!(check.can_have_item(None), fits.is_none(), "{id}");
        assert!(!check.can_have_item(Some("")), "{id}");
    }
    for (id, key) in [("sudo-use-pty", "!use_pty"), ("sudo-logfile", "!logfile")] {
        assert!(get(&library, id).can_have_item(Some(key)), "{id}");
    }
}

/// An item of `any_line` has field 1 of its line as the key, or for a socket its protocol and port,
/// never the whole line.
#[test]
fn items_of_a_line_with_fields() {
    for (fact, field, keys, line) in [
        (
            "listening_ports",
            "5 = { equals = \"no\" }",
            ["tcp/80", "udp/65535"],
            "tcp 80 non-local - no",
        ),
        (
            "firewall_input",
            "2 = { equals = \"accept\" }",
            ["none", "ufw"],
            "none accept no no",
        ),
        (
            "seawall_tables",
            "2 = { equals = \"missing\" }",
            ["seawall-p1", "seawall-p2"],
            "seawall-p1 missing",
        ),
    ] {
        let unset = if fact == "firewall_input" {
            ""
        } else {
            ", unset_is = \"clean\""
        };
        let read = format!(
            "{{ fact = \"{fact}\", finding_when = {{ any_line = {{ {field} }} }}{unset} }}"
        );
        let check = one_check(&ssh_check("c", "", &[&read]), "c");
        for key in keys {
            assert!(check.can_have_item(Some(key)), "{fact} {key}");
        }
        for key in [line, "80", "tcp", "tcp/", "tcp/no", "missing", fact, ""] {
            assert!(!check.can_have_item(Some(key)), "{fact} {key:?}");
        }
        assert!(!check.can_have_item(None), "{fact}");
    }
}

/// An item of `scan` has the path as its key: the last field of the line.
#[test]
fn items_of_a_scan() {
    for (class, condition) in [
        ("unowned", "not_empty = true"),
        ("setuid", "any_line = { 4 = { equals = \"none\" } }"),
    ] {
        let read = format!(
            "{{ fact = \"scan\", scan_class = \"{class}\", finding_when = {{ {condition} }} }}"
        );
        let check = one_check(&ssh_check("c", "", &[&read]), "c");
        assert!(check.can_have_item(Some("/srv/a\\040b")), "{class}");
        for key in ["4755", "a", "/a b", "scan", class, ""] {
            assert!(!check.can_have_item(Some(key)), "{class} {key:?}");
        }
        assert!(!check.can_have_item(None), "{class}");
    }
}

/// An item of `duplicate_field` has the shared value as its key, not the name in field 1.
#[test]
fn items_of_a_shared_value() {
    for fact in ["accounts", "groups"] {
        let read = format!("{{ fact = \"{fact}\", finding_when = {{ duplicate_field = 2 }} }}");
        let check = one_check(&ssh_check("c", "", &[&read]), "c");
        for key in ["0", "1000"] {
            assert!(check.can_have_item(Some(key)), "{fact} {key}");
        }
        for key in ["root", "-1", "007", fact, ""] {
            assert!(!check.can_have_item(Some(key)), "{fact} {key:?}");
        }
        assert!(!check.can_have_item(None), "{fact}");
    }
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
fn library_files_are_areas() {
    let areas = fs::read_to_string(repo().join("crates/checks/src/areas.txt")).unwrap();
    let areas: Vec<&str> = areas.lines().collect();
    assert_eq!(areas.len(), 17);
    for entry in fs::read_dir(repo().join("checks-library")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap();
        assert!(
            areas.contains(&stem),
            "{}: not an area of areas.txt",
            path.display()
        );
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
    // A finding of a required check outside the profile counts, and a check that failed does not.
    for (state, wanted) in [
        (library::State::Finding, true),
        (library::State::CheckFailed, false),
    ] {
        let outside = CheckLine {
            outside_profile: true,
            ..line("e", state, None, &["guest"], None)
        };
        let state = BTreeMap::from([("e".to_string(), outside)]);
        assert_eq!(accepted(&needs("a", "e"), &state, &none), wanted);
    }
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
