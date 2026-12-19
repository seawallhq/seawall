//! Tests of the check file format through the public API of the crate.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use checks::Library;
use checks::{
    ACCOUNTS, CheckFailed, Class, FACTS, FormatError, HEALTH_TYPES, HealthCheck, ReadFailed,
    STEP_TYPES, State, StepType, load, parse,
};
use protocol::steps::IMPLEMENTED_STEPS;

const SSH: &str = r#"
id = "ssh-password-login"
class = "reversible"
health = ["ssh_reconnect"]

[detect]
fact = "ssh_password_login"
finding = "enabled"

[fix]
step = "ssh_disable_password_login"
"#;

const ACCOUNT: &str = r#"
id = "default-account-unlocked"
class = "reversible"
health = ["ssh_reconnect"]

[detect]
fact = "account_state"
arguments = ["admin", "pi", "ubuntu"]
finding = "unlocked"

[fix]
step = "account_lock"
"#;

const PORT: &str = r#"
id = "management-port-public"
class = "reversible"
health = ["ssh_reconnect", "tcp_connect"]

[detect]
fact = "listening"
arguments = ["22", "3306"]
finding = "non-local firewall=allowed"

[fix]
step = "firewall_restrict_port"
allowed = "10.0.0.0/8,fd00::/8"
"#;

const PACKAGE: &str = r#"
id = "package-below-fixed"
class = "human-only"

[detect]
fact = "package_version"

[detect.below.openssh-server]
"debian 12" = "1:9.2p1-2+deb12u7"

[detect.below.libc6]
"debian 12" = "2.36-9+deb12u10"
"ubuntu 24.04" = "2.39-0ubuntu8.6"
"#;

/// The line of `PACKAGE` after which a key of `[detect]` goes.
const PACKAGE_FACT: &str = "fact = \"package_version\"\n";

/// A human-only file of `os_release`.
const OS_RELEASE: &str = r#"
id = "os-release"
class = "human-only"

[detect]
fact = "os_release"
finding = "debian 12"
"#;

/// Parses the text and returns the error, failing when the text is accepted.
fn refused(text: &str) -> FormatError {
    match parse(text) {
        Ok(file) => panic!("accepted: {file:?}"),
        Err(e) => e,
    }
}

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|s| s.to_string()).collect()
}

// --- The acceptance cases ----------------------------------------------------------------

#[test]
fn unknown_fact() {
    let text = SSH.replace("fact = \"ssh_password_login\"", "fact = \"ssh_root_login\"");
    assert!(matches!(refused(&text), FormatError::UnknownFact(_)));
}

#[test]
fn unknown_step_type() {
    let text = SSH.replace(
        "step = \"ssh_disable_password_login\"",
        "step = \"ssh_disable_login\"",
    );
    assert!(matches!(refused(&text), FormatError::UnknownStep(_)));
}

#[test]
fn missing_fix_on_a_reversible_file() {
    let text = SSH.replace("[fix]\nstep = \"ssh_disable_password_login\"\n", "");
    assert_eq!(refused(&text), FormatError::MissingFix);
}

#[test]
fn fix_on_a_human_only_file() {
    let text = format!("{PACKAGE}\n[fix]\nstep = \"account_lock\"\n");
    let error = refused(&text);
    assert!(matches!(error, FormatError::HumanOnly(_)));
    assert!(error.to_string().starts_with("fix:"), "{error}");
}

// --- More refusals ---------------------------------------------------------------------------

#[test]
fn missing_health_on_a_reversible_file() {
    let text = SSH.replace("health = [\"ssh_reconnect\"]\n", "");
    assert_eq!(refused(&text), FormatError::MissingHealth);
    let text = SSH.replace("health = [\"ssh_reconnect\"]", "health = []");
    assert_eq!(refused(&text), FormatError::MissingHealth);
}

#[test]
fn health_on_a_human_only_file() {
    let text = PACKAGE.replace(
        "class = \"human-only\"\n",
        "class = \"human-only\"\nhealth = [\"ssh_reconnect\"]\n",
    );
    let error = refused(&text);
    assert!(matches!(error, FormatError::HumanOnly(_)));
    assert!(error.to_string().starts_with("health:"), "{error}");
}

#[test]
fn unknown_key() {
    let top = SSH.replace("class = ", "reverse = \"none\"\nclass = ");
    assert!(matches!(refused(&top), FormatError::Toml(_)));
    let detect = SSH.replace("finding = ", "severity = \"high\"\nfinding = ");
    assert!(matches!(refused(&detect), FormatError::Toml(_)));
    let fix = format!("{SSH}delay = 30\n");
    assert!(matches!(refused(&fix), FormatError::Toml(_)));
}

#[test]
fn unknown_class() {
    let text = SSH.replace("class = \"reversible\"", "class = \"automatic\"");
    assert!(matches!(refused(&text), FormatError::Toml(_)));
}

#[test]
fn bad_id() {
    let text = SSH.replace("id = \"ssh-password-login\"", "id = \"SSH_login\"");
    assert!(matches!(refused(&text), FormatError::BadId(_)));
}

#[test]
fn unknown_health_type() {
    let text = SSH.replace("[\"ssh_reconnect\"]", "[\"http_get\"]");
    assert!(matches!(refused(&text), FormatError::BadHealth(_)));
    let text = SSH.replace(
        "[\"ssh_reconnect\"]",
        "[\"ssh_reconnect\", \"ssh_reconnect\"]",
    );
    assert!(matches!(refused(&text), FormatError::BadHealth(_)));
}

#[test]
fn tcp_connect_needs_listening() {
    let text = SSH.replace(
        "[\"ssh_reconnect\"]",
        "[\"ssh_reconnect\", \"tcp_connect\"]",
    );
    assert!(matches!(refused(&text), FormatError::BadHealth(_)));
}

#[test]
fn arguments_follow_the_fact() {
    let extra = SSH.replace("finding = ", "arguments = [\"22\"]\nfinding = ");
    assert!(matches!(refused(&extra), FormatError::BadArgument(_)));
    let missing = PORT.replace("arguments = [\"22\", \"3306\"]\n", "");
    assert!(matches!(refused(&missing), FormatError::BadArgument(_)));
    let empty = PORT.replace("[\"22\", \"3306\"]", "[]");
    assert!(matches!(refused(&empty), FormatError::BadArgument(_)));
    let many: Vec<String> = (1..=65).map(|p| format!("\"{p}\"")).collect();
    let many = PORT.replace("[\"22\", \"3306\"]", &format!("[{}]", many.join(", ")));
    assert!(matches!(refused(&many), FormatError::BadArgument(_)));
    let on_package = PACKAGE.replace(
        PACKAGE_FACT,
        &format!("{PACKAGE_FACT}arguments = [\"libc6\"]\n"),
    );
    assert!(matches!(refused(&on_package), FormatError::BadArgument(_)));
    let on_os_release = OS_RELEASE.replace("finding = ", "arguments = [\"x\"]\nfinding = ");
    assert!(matches!(
        refused(&on_os_release),
        FormatError::BadArgument(_)
    ));
}

#[test]
fn bad_argument_form() {
    for port in ["022", "0", "65536", "ssh"] {
        let text = PORT.replace("\"3306\"", &format!("\"{port}\""));
        assert!(
            matches!(refused(&text), FormatError::BadArgument(_)),
            "{port}"
        );
    }
    let text = ACCOUNT.replace("\"pi\"", "\"Pi\"");
    assert!(matches!(refused(&text), FormatError::BadArgument(_)));
    let text = PACKAGE.replace("[detect.below.libc6]", "[detect.below.Libc6]");
    assert!(matches!(refused(&text), FormatError::BadArgument(_)));
}

#[test]
fn repeated_argument() {
    let text = PORT.replace("[\"22\", \"3306\"]", "[\"22\", \"22\"]");
    assert!(matches!(refused(&text), FormatError::BadArgument(_)));
}

#[test]
fn finding_the_fact_cannot_print() {
    for (text, from, to) in [
        (SSH, "\"enabled\"", "\"yes\""),
        (ACCOUNT, "\"unlocked\"", "\"open\""),
        (PORT, "\"non-local firewall=allowed\"", "\"public\""),
        (SSH, "finding = \"enabled\"\n", ""),
    ] {
        let text = text.replace(from, to);
        assert!(matches!(refused(&text), FormatError::BadFinding(_)), "{to}");
    }
    let on_package = PACKAGE.replace(PACKAGE_FACT, &format!("{PACKAGE_FACT}finding = \"1.0\"\n"));
    assert!(matches!(refused(&on_package), FormatError::BadFinding(_)));
    for bad in [
        "debian",
        "Debian 12",
        "debian 12 bookworm",
        "debian  12",
        "",
    ] {
        let text = OS_RELEASE.replace("\"debian 12\"", &format!("\"{bad}\""));
        assert!(
            matches!(refused(&text), FormatError::BadFinding(_)),
            "{bad:?}"
        );
    }
    assert!(parse(OS_RELEASE).is_ok());
    let checksum = |finding: &str| {
        format!(
            "id = \"helper\"\nclass = \"human-only\"\n[detect]\nfact = \"helper_checksum\"\nfinding = \"{finding}\"\n"
        )
    };
    assert!(parse(&checksum(&"a".repeat(64))).is_ok());
    for bad in ["A".repeat(64), "a".repeat(63), "g".repeat(64)] {
        assert!(matches!(
            refused(&checksum(&bad)),
            FormatError::BadFinding(_)
        ));
    }
    let pending = |finding: &str| {
        format!(
            "id = \"pending\"\nclass = \"human-only\"\n[detect]\nfact = \"pending\"\nfinding = \"{finding}\"\n"
        )
    };
    assert!(parse(&pending("none")).is_ok());
    assert!(parse(&pending("p1")).is_ok());
    for bad in ["-p", "p1\\np2", "", "0p1", "1"] {
        assert!(
            matches!(refused(&pending(bad)), FormatError::BadFinding(_)),
            "{bad}"
        );
    }
}

#[test]
fn bad_fixed_version() {
    for version in ["latest", "", "1.0-", ":1.0"] {
        let text = PACKAGE.replace("\"2.36-9+deb12u10\"", &format!("\"{version}\""));
        assert!(
            matches!(refused(&text), FormatError::BadFixedVersion(_)),
            "{version}"
        );
    }
    let not_a_string = PACKAGE.replace("\"2.36-9+deb12u10\"", "2");
    assert!(matches!(
        refused(&not_a_string),
        FormatError::BadFixedVersion(_)
    ));
    let start = PACKAGE.find("[detect.below.openssh-server]").unwrap();
    let missing = &PACKAGE[..start];
    assert!(matches!(refused(missing), FormatError::BadFixedVersion(_)));
    let empty = format!("{missing}below = {{}}\n").replace("\n\nbelow", "\nbelow");
    assert!(matches!(refused(&empty), FormatError::BadFixedVersion(_)));
    let on_ssh = SSH.replace(
        "finding = ",
        "below = { libc6 = { \"debian 12\" = \"1.0\" } }\nfinding = ",
    );
    assert!(matches!(refused(&on_ssh), FormatError::BadFixedVersion(_)));
}

#[test]
fn flat_below_form_is_refused() {
    let flat = PACKAGE.replace(
        "[detect.below.openssh-server]\n\"debian 12\" = \"1:9.2p1-2+deb12u7\"\n",
        "",
    );
    let flat = flat.replace(
        "[detect.below.libc6]\n\"debian 12\" = \"2.36-9+deb12u10\"\n\"ubuntu 24.04\" = \"2.39-0ubuntu8.6\"\n",
        "",
    );
    let flat = flat.replace(
        PACKAGE_FACT,
        &format!("{PACKAGE_FACT}below = {{ libc6 = \"2.36-9+deb12u10\" }}\n"),
    );
    let error = refused(&flat);
    assert!(matches!(error, FormatError::BadFixedVersion(_)), "{error}");
    assert!(error.to_string().contains("libc6"), "{error}");
}

#[test]
fn bad_distribution_key() {
    for key in [
        "debian",
        "Debian 12",
        "debian  12",
        "debian 12 bookworm",
        " debian 12",
        "debian 12 ",
        "",
    ] {
        let text = PACKAGE.replace("\"ubuntu 24.04\" =", &format!("\"{key}\" ="));
        let error = refused(&text);
        assert!(
            matches!(error, FormatError::BadFixedVersion(_)),
            "{key:?}: {error}"
        );
        assert!(error.to_string().contains(&format!("{key:?}")), "{error}");
    }
}

#[test]
fn empty_package_table() {
    let text = PACKAGE.replace("\"debian 12\" = \"1:9.2p1-2+deb12u7\"\n", "");
    let error = refused(&text);
    assert!(matches!(error, FormatError::BadFixedVersion(_)), "{error}");
    assert!(error.to_string().contains("openssh-server"), "{error}");
}

#[test]
fn step_that_does_not_fit_the_fact() {
    let text = SSH.replace("\"ssh_disable_password_login\"\n", "\"account_lock\"\n");
    assert!(matches!(refused(&text), FormatError::StepMismatch(_)));
    let text = ACCOUNT.replace("\"account_lock\"", "\"firewall_restrict_port\"");
    assert!(matches!(refused(&text), FormatError::StepMismatch(_)));
}

#[test]
fn finding_the_step_does_not_repair() {
    for (text, from, to) in [
        (SSH, "\"enabled\"", "\"disabled\""),
        (ACCOUNT, "\"unlocked\"", "\"absent\""),
        (ACCOUNT, "\"unlocked\"", "\"locked\""),
        (PORT, "\"non-local firewall=allowed\"", "\"not-listening\""),
        (PORT, "\"non-local firewall=allowed\"", "\"local-only\""),
        (
            PORT,
            "\"non-local firewall=allowed\"",
            "\"non-local firewall=blocked\"",
        ),
    ] {
        let text = text.replace(from, to);
        assert!(matches!(refused(&text), FormatError::BadFinding(_)), "{to}");
    }
    let restricted = PORT.replace(
        "\"non-local firewall=allowed\"",
        "\"non-local firewall=restricted\"",
    );
    assert!(parse(&restricted).is_ok());
}

#[test]
fn account_outside_the_list() {
    for account in ["alice", "root", "seawall-read", "seawall-write"] {
        let text = ACCOUNT.replace("\"pi\"", &format!("\"{account}\""));
        assert!(
            matches!(refused(&text), FormatError::BadParameter(_)),
            "{account}"
        );
    }
}

#[test]
fn bad_parameters() {
    for allowed in [
        "",
        "10.0.0.1,",
        "10.0.0.1,,10.0.0.2",
        "10.0.0.1, 10.0.0.2",
        "10.0.0.1/8",
        "10.0.0.0/0",
        "2001:DB8::/32",
        "any",
    ] {
        let text = PORT.replace("10.0.0.0/8,fd00::/8", allowed);
        assert!(
            matches!(refused(&text), FormatError::BadParameter(_)),
            "{allowed:?}"
        );
    }
    let missing = PORT.replace("allowed = \"10.0.0.0/8,fd00::/8\"\n", "");
    assert!(matches!(refused(&missing), FormatError::BadParameter(_)));
    let extra = format!("{SSH}allowed = \"10.0.0.0/8\"\n");
    assert!(matches!(refused(&extra), FormatError::BadParameter(_)));
    let not_a_string = PORT.replace("\"10.0.0.0/8,fd00::/8\"", "[\"10.0.0.0/8\"]");
    assert!(matches!(refused(&not_a_string), FormatError::Toml(_)));
}

// --- Valid files and their plans --------------------------------------------------------------

#[test]
fn valid_files_load_and_plan() {
    let ssh = parse(SSH).unwrap();
    assert_eq!(ssh.class, Class::Reversible);
    let plan = ssh.plan(None).unwrap();
    assert_eq!(plan.check_id, "ssh-password-login");
    assert_eq!(plan.step, StepType::SshDisablePasswordLogin);
    assert!(plan.step.reachability_affecting());
    assert!(plan.parameters.is_empty());
    assert_eq!(plan.health, vec![HealthCheck::SshReconnect]);

    let account = parse(ACCOUNT).unwrap();
    let plan = account.plan(Some("pi")).unwrap();
    assert_eq!(plan.step, StepType::AccountLock);
    assert!(!plan.step.reachability_affecting());
    assert_eq!(plan.parameters, vec!["pi"]);
    assert_eq!(plan.health, vec![HealthCheck::SshReconnect]);

    let port = parse(PORT).unwrap();
    let plan = port.plan(Some("3306")).unwrap();
    assert_eq!(plan.step, StepType::FirewallRestrictPort);
    assert!(plan.step.reachability_affecting());
    assert_eq!(plan.parameters, vec!["3306", "10.0.0.0/8,fd00::/8"]);
    assert_eq!(
        plan.health,
        vec![HealthCheck::SshReconnect, HealthCheck::TcpConnect(3306)]
    );

    let package = parse(PACKAGE).unwrap();
    assert_eq!(package.class, Class::HumanOnly);
    assert!(package.fix.is_none());
    assert!(package.health.is_empty());
    assert_eq!(package.detect.arguments, vec!["libc6", "openssh-server"]);
    assert_eq!(package.plan(Some("libc6")), None);
}

#[test]
fn plan_only_for_listed_arguments() {
    let port = parse(PORT).unwrap();
    assert_eq!(port.plan(Some("8080")), None);
    assert_eq!(port.plan(None), None);
    let account = parse(ACCOUNT).unwrap();
    assert_eq!(account.plan(Some("guest")), None);
    assert_eq!(account.plan(None), None);
    let ssh = parse(SSH).unwrap();
    assert_eq!(ssh.plan(Some("22")), None);
}

#[test]
fn load_checks_the_file_name() {
    let dir = std::env::temp_dir().join(format!("checks-format-tests-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let good = dir.join("management-port-public.toml");
    fs::write(&good, PORT).unwrap();
    let bad = dir.join("port.toml");
    fs::write(&bad, PORT).unwrap();
    let loaded = load(&good);
    let renamed = load(&bad);
    let missing = load(&dir.join("absent.toml"));
    fs::remove_dir_all(&dir).unwrap();
    assert_eq!(loaded.unwrap().id, "management-port-public");
    assert!(matches!(renamed, Err(FormatError::FileName(_))));
    assert!(matches!(missing, Err(FormatError::Read(_))));
}

// --- States ----------------------------------------------------------------------------------

#[test]
fn states() {
    let failed = |reason| State::CheckFailed(reason);
    let ssh = parse(SSH).unwrap();
    let state = |argument, value| ssh.state(None, argument, value);
    assert_eq!(
        state(None, Err(ReadFailed)),
        failed(CheckFailed::ReadFailed)
    );
    assert_eq!(state(None, Ok("yes")), failed(CheckFailed::UnexpectedValue));
    assert_eq!(
        state(None, Ok("enabled\n")),
        failed(CheckFailed::UnexpectedValue)
    );
    assert_eq!(state(None, Ok("enabled")), State::Finding);
    assert_eq!(state(None, Ok("disabled")), State::Clean);
    assert_eq!(
        state(Some("22"), Ok("enabled")),
        failed(CheckFailed::ArgumentNotInFile)
    );
    // A file of another fact ignores the read of os_release.
    assert_eq!(
        ssh.state(Some(Err(ReadFailed)), None, Ok("enabled")),
        State::Finding
    );

    let port = parse(PORT).unwrap();
    let state = |argument, value| port.state(None, argument, value);
    let allowed = Ok("non-local firewall=allowed");
    assert_eq!(state(Some("22"), allowed), State::Finding);
    assert_eq!(state(Some("22"), Ok("local-only")), State::Clean);
    assert_eq!(
        state(Some("8080"), allowed),
        failed(CheckFailed::ArgumentNotInFile)
    );
    assert_eq!(state(None, allowed), failed(CheckFailed::ArgumentNotInFile));
    assert_eq!(
        state(Some("22"), Ok("open")),
        failed(CheckFailed::UnexpectedValue)
    );

    let account = parse(ACCOUNT).unwrap();
    let state = |argument, value| account.state(None, argument, value);
    assert_eq!(state(Some("pi"), Ok("unlocked")), State::Finding);
    assert_eq!(state(Some("pi"), Ok("absent")), State::Clean);
    assert_eq!(
        state(Some("pi"), Err(ReadFailed)),
        failed(CheckFailed::ReadFailed)
    );

    assert_eq!(State::Clean.as_str(), "clean");
    assert_eq!(State::Finding.as_str(), "finding");
    assert_eq!(failed(CheckFailed::ReadFailed).as_str(), "check_failed");
    let unknown = CheckFailed::UnknownDistribution {
        distribution: "debian 13".to_string(),
        package: "libc6".to_string(),
    };
    assert_eq!(failed(unknown.clone()).as_str(), "check_failed");
    for (reason, name) in [
        (CheckFailed::ReadFailed, "read_failed"),
        (CheckFailed::UnexpectedValue, "unexpected_value"),
        (CheckFailed::ArgumentNotInFile, "argument_not_in_file"),
        (CheckFailed::NoDistribution, "no_distribution"),
        (unknown, "unknown_distribution"),
    ] {
        assert_eq!(reason.as_str(), name);
        assert!(!reason.to_string().is_empty(), "{name}");
    }
}

#[test]
fn package_states() {
    let package = parse(PACKAGE).unwrap();
    let debian = Some(Ok("debian 12"));
    let state = |value| package.state(debian, Some("libc6"), Ok(value));
    assert_eq!(state("2.36-9+deb12u7"), State::Finding);
    assert_eq!(state("2.36-9+deb12u10"), State::Clean);
    assert_eq!(state("2.36-9+deb12u11"), State::Clean);
    assert_eq!(state("1:2.0"), State::Clean);
    assert_eq!(state("not-installed"), State::Clean);
    assert_eq!(
        state("unknown"),
        State::CheckFailed(CheckFailed::UnexpectedValue)
    );
    assert_eq!(
        package.state(debian, Some("zlib1g"), Ok("1.0")),
        State::CheckFailed(CheckFailed::ArgumentNotInFile)
    );
    assert_eq!(
        package.state(debian, None, Ok("1.0")),
        State::CheckFailed(CheckFailed::ArgumentNotInFile)
    );
    assert_eq!(
        package.state(debian, Some("libc6"), Err(ReadFailed)),
        State::CheckFailed(CheckFailed::ReadFailed)
    );
    assert_eq!(
        package.state(debian, Some("openssh-server"), Ok("1:9.2p1-2+deb12u6")),
        State::Finding
    );
    // Each distribution has its own fixed version.
    let ubuntu = Some(Ok("ubuntu 24.04"));
    assert_eq!(
        package.state(ubuntu, Some("libc6"), Ok("2.39-0ubuntu8.5")),
        State::Finding
    );
    assert_eq!(
        package.state(ubuntu, Some("libc6"), Ok("2.39-0ubuntu8.6")),
        State::Clean
    );
}

#[test]
fn package_states_need_the_distribution() {
    let package = parse(PACKAGE).unwrap();
    for os_release in [
        None,
        Some(Err(ReadFailed)),
        Some(Ok("debian")),
        Some(Ok("Debian 12")),
        Some(Ok("debian 12\n")),
        Some(Ok("")),
    ] {
        for value in ["2.36-9+deb12u7", "not-installed"] {
            assert_eq!(
                package.state(os_release, Some("libc6"), Ok(value)),
                State::CheckFailed(CheckFailed::NoDistribution),
                "{os_release:?}"
            );
        }
    }
    // A valid distribution with no entry for the package is never clean.
    for value in ["2.36-9+deb12u7", "99", "not-installed"] {
        let state = package.state(Some(Ok("debian 13")), Some("libc6"), Ok(value));
        let State::CheckFailed(reason) = state else {
            panic!("{value}: {state:?}");
        };
        assert_eq!(
            reason,
            CheckFailed::UnknownDistribution {
                distribution: "debian 13".to_string(),
                package: "libc6".to_string(),
            }
        );
        let text = reason.to_string();
        assert!(
            text.contains("debian 13") && text.contains("libc6"),
            "{text}"
        );
    }
    // openssh-server has a Debian 12 entry only.
    assert!(matches!(
        package.state(Some(Ok("ubuntu 24.04")), Some("openssh-server"), Ok("1.0")),
        State::CheckFailed(CheckFailed::UnknownDistribution { .. })
    ));
}

#[test]
fn os_release_states() {
    let file = parse(OS_RELEASE).unwrap();
    assert!(file.detect.arguments.is_empty());
    assert_eq!(file.state(None, None, Ok("debian 12")), State::Finding);
    assert_eq!(file.state(None, None, Ok("debian 13")), State::Clean);
    assert_eq!(file.state(None, None, Ok("ubuntu 24.04")), State::Clean);
    assert_eq!(
        file.state(None, None, Ok("Debian 12")),
        State::CheckFailed(CheckFailed::UnexpectedValue)
    );
    assert_eq!(
        file.state(None, None, Ok("debian")),
        State::CheckFailed(CheckFailed::UnexpectedValue)
    );
    assert_eq!(
        file.state(None, Some("x"), Ok("debian 12")),
        State::CheckFailed(CheckFailed::ArgumentNotInFile)
    );
    assert_eq!(
        file.state(None, None, Err(ReadFailed)),
        State::CheckFailed(CheckFailed::ReadFailed)
    );
}

#[test]
fn pending_states() {
    let file = parse(
        "id = \"pending\"\nclass = \"human-only\"\n[detect]\nfact = \"pending\"\nfinding = \"p1\"\n",
    )
    .unwrap();
    let state = |value| file.state(None, None, Ok(value));
    let unexpected = State::CheckFailed(CheckFailed::UnexpectedValue);
    assert_eq!(state("p1"), State::Finding);
    assert_eq!(state("none"), State::Clean);
    assert_eq!(state("p1\np2"), State::Finding);
    assert_eq!(state("p0\np1"), State::Finding);
    assert_eq!(state("p0\np2"), State::Clean);
    assert_eq!(state("p2\np1"), unexpected);
    assert_eq!(state("p1\np1"), unexpected);
    assert_eq!(state("p1\n"), unexpected);
    assert_eq!(state("-p"), unexpected);
}

// --- The one list ----------------------------------------------------------------------------

/// The line of "Closed lists" that starts with this bullet label.
fn design_bullet<'a>(design: &'a str, label: &str) -> &'a str {
    let start = format!("*   **{label}");
    design
        .lines()
        .find(|l| l.starts_with(&start))
        .unwrap_or_else(|| panic!("no bullet {label} in the design"))
}

/// Whether the back-quoted text is a name with its argument forms: `^[a-z_]+( <[a-z ]+>)*$`.
fn name_form(text: &str) -> bool {
    let mut parts = text.splitn(2, ' ');
    let name = parts.next().unwrap_or("");
    let name_ok = !name.is_empty() && name.bytes().all(|c| c.is_ascii_lowercase() || c == b'_');
    let mut rest = parts.next().map(|r| format!(" {r}")).unwrap_or_default();
    while !rest.is_empty() {
        let Some(after) = rest.strip_prefix(" <") else {
            return false;
        };
        let Some(end) = after.find('>') else {
            return false;
        };
        let inner = &after[..end];
        if inner.is_empty() || !inner.bytes().all(|c| c.is_ascii_lowercase() || c == b' ') {
            return false;
        }
        rest = after[end + 1..].to_string();
    }
    name_ok
}

/// The names of a bullet of "Closed lists": the text is cut at "The firewall part", and each
/// back-quoted text that matches [`name_form`], comes right after "** ", ": " or ". " and is
/// followed by " (", "." or the end of the line gives its first word.
fn design_names(bullet: &str) -> BTreeSet<String> {
    let text = bullet.split("The firewall part").next().unwrap();
    let mut names = BTreeSet::new();
    let mut quoted = text.split('`');
    let mut before = quoted.next().unwrap().to_string();
    while let (Some(inside), Some(after)) = (quoted.next(), quoted.next()) {
        let starts = before.ends_with("** ") || before.ends_with(": ") || before.ends_with(". ");
        let ends = after.is_empty() || after.starts_with(" (") || after.starts_with('.');
        if starts && ends && name_form(inside) {
            names.insert(inside.split(' ').next().unwrap().to_string());
        }
        before = after.to_string();
    }
    names
}

/// The back-quoted accounts of the accounts bullet, between its label and the first ". ".
fn design_accounts(bullet: &str) -> BTreeSet<String> {
    let list = bullet.split(":** ").nth(1).unwrap();
    let list = list.split(". ").next().unwrap();
    list.split('`')
        .skip(1)
        .step_by(2)
        .map(str::to_string)
        .collect()
}

/// The value of a "Status" cell of check_library.md: `built` is `Some(true)`, `not built yet` is
/// `Some(false)`, and any other cell is `None`.
fn built(status: &str) -> Option<bool> {
    match status {
        "built" => Some(true),
        "not built yet" => Some(false),
        _ => None,
    }
}

/// A row of a table of check_library.md: the back-quoted names of its first cell, and its
/// last cell, the "Status" cell, when the row has as many cells as the header.
struct Row {
    names: Vec<String>,
    status: Option<String>,
}

/// The cells of a table line, with `\|` kept inside its cell.
fn cells(line: &str) -> Vec<String> {
    let line = line.trim().trim_start_matches('|').trim_end_matches('|');
    line.replace("\\|", "\u{0}")
        .split('|')
        .map(|c| c.replace('\u{0}', "|").trim().to_string())
        .collect()
}

/// The rows of the first table of the design whose header line starts with `header`.
fn table_rows(design: &str, header: &str) -> Vec<Row> {
    let mut lines = design.lines().skip_while(|l| !l.starts_with(header));
    let width = cells(lines.next().unwrap_or_else(|| panic!("no table {header}"))).len();
    lines
        .skip(1)
        .take_while(|l| l.starts_with('|'))
        .map(|l| {
            let row = cells(l);
            let names = row[0]
                .split('`')
                .skip(1)
                .step_by(2)
                .map(str::to_string)
                .collect();
            let status = (row.len() == width).then(|| row[width - 1].clone());
            Row { names, status }
        })
        .collect()
}

/// The header of the fact table of "Sources and parsers".
const FACT_TABLE: &str = "| Facts | Source on the target | Module | Status |";
/// The header of the Status table of "Health types".
const HEALTH_TABLE: &str = "| Health type | Status |";
/// The header of the table of "Step types".
const STEP_TABLE: &str = "| Step type | Argument |";

/// Checks the rows of check_library.md against crates/protocol: a `built` fact or health type
/// row has each name in `FACTS` or `HEALTH_TYPES`, and a `built` step type row is in
/// `IMPLEMENTED_STEPS`. A `not built yet` row has no name there, so a feature that lands without
/// its document fails too. Each table needs a row, and each row a Status cell of one of the two
/// values.
fn rows_match(design: &str) -> Result<(), String> {
    let implemented: Vec<&str> = IMPLEMENTED_STEPS.iter().map(|s| s.name()).collect();
    let tables: [(&str, &[&str]); 3] = [
        (FACT_TABLE, &FACTS),
        (HEALTH_TABLE, &HEALTH_TYPES),
        (STEP_TABLE, &implemented),
    ];
    for (header, known) in tables {
        let rows = table_rows(design, header);
        if rows.is_empty() {
            return Err(format!("no row in the table {header}"));
        }
        for row in rows {
            let Some(is_built) = row.status.as_deref().and_then(built) else {
                return Err(format!("{:?} has no Status", row.names));
            };
            for name in &row.names {
                if known.contains(&name.as_str()) != is_built {
                    let status = if is_built { "built" } else { "not built yet" };
                    return Err(format!(
                        "{name} is {status} in the design, and crates/protocol disagrees"
                    ));
                }
            }
        }
    }
    Ok(())
}

#[test]
fn one_list_matches_the_design() {
    let design = fs::read_to_string(repo().join("docs/designs/seawall.md")).unwrap();
    let facts = design_bullet(&design, "Facts (inspect),**");
    let steps = design_bullet(&design, "Step types:**");
    let health = design_bullet(&design, "Health types,**");
    let accounts = design_bullet(&design, "Accounts that `account_lock` locks:**");
    assert_eq!(design_names(facts), set(&FACTS));
    assert_eq!(design_names(steps), set(&STEP_TYPES));
    assert_eq!(design_names(health), set(&HEALTH_TYPES));
    assert_eq!(design_accounts(accounts), set(&ACCOUNTS));
    // A rename in the design fails the comparison.
    let renamed = facts.replace("`pending` (", "`pending_plans` (");
    assert_ne!(design_names(&renamed), set(&FACTS));
    let renamed = steps.replace("`account_lock <name>`", "`lock_account <name>`");
    assert_ne!(design_names(&renamed), set(&STEP_TYPES));
    let renamed = health.replace("`ssh_reconnect`", "`ssh_login`");
    assert_ne!(design_names(&renamed), set(&HEALTH_TYPES));
    let renamed = accounts.replace("`guest`", "`visitor`");
    assert_ne!(design_accounts(&renamed), set(&ACCOUNTS));

    // The Status rows of check_library.md agree with crates/protocol.
    let library = fs::read_to_string(repo().join("docs/designs/check_library.md")).unwrap();
    assert_eq!(rows_match(&library), Ok(()));
    let status = |name: &str| {
        table_rows(&library, FACT_TABLE)
            .into_iter()
            .find(|r| r.names.iter().any(|n| n == name))
            .and_then(|r| r.status.as_deref().and_then(built))
    };
    assert_eq!(status("approver_keys"), Some(true));
    assert_eq!(status("scan"), Some(false));
    // A rename of a built name in the design fails the comparison.
    let renamed = library.replace(
        "| `ssh_reconnect`, `tcp_connect` | built |",
        "| `ssh_login`, `tcp_connect` | built |",
    );
    assert_ne!(renamed, library);
    assert!(rows_match(&renamed).is_err());
    let renamed = library.replace(
        "| `account_lock` | The base design's account list |",
        "| `lock_account` | The base design's account list |",
    );
    assert_ne!(renamed, library);
    assert!(rows_match(&renamed).is_err());
    // A not built yet row that names a fact of FACTS fails the comparison.
    let early = library.replace("| `grub_password` |", "| `os_release` |");
    assert_ne!(early, library);
    assert!(rows_match(&early).unwrap_err().contains("os_release"));
    // A built fact marked not built yet fails too.
    let late = library.replace("| `approvers` | built |", "| `approvers` | not built yet |");
    assert_ne!(late, library);
    assert!(rows_match(&late).unwrap_err().contains("approver_keys"));
    // A built health type marked not built yet fails too.
    let early = library.replace(
        "| `ssh_reconnect`, `tcp_connect` | built |",
        "| `ssh_reconnect`, `tcp_connect` | not built yet |",
    );
    assert_ne!(early, library);
    assert!(rows_match(&early).is_err());
    // A step type row with no Status cell fails the test.
    let row = "| `ssh_disable_password_login` | None | Unchanged | Unchanged | Unchanged | built |";
    assert!(library.contains(row));
    let cut = library.replace(
        row,
        "| `ssh_disable_password_login` | None | Unchanged | Unchanged | Unchanged |",
    );
    assert!(rows_match(&cut).is_err());
    assert_eq!(built("built"), Some(true));
    assert_eq!(built("not built yet"), Some(false));
    assert_eq!(built("later"), None);
}

// --- Area files ------------------------------------------------------------------------------

/// An area file of today's facts: `[defaults]`, a check that takes them all, and a check that
/// overrides some.
const SSH_AREA: &str = r#"
[defaults]
area = "ssh"
distributions = ["debian 13", "ubuntu 24.04"]
profiles = ["baseline", "strict"]
exposure = "initial-access"

[[check]]
id = "ssh-password-login"
title = "The SSH server refuses password login"
class = "reversible"
advice = "A person who logs in with a password and has no key can no longer log in."
read = [{ fact = "ssh_password_login", finding_when = { equals = "enabled" } }]
fix = { step = "ssh_disable_password_login" }

[[check]]
id = "ssh-no-pending-plan"
title = "No plan waits on the target"
class = "human-only"
exposure = "detection"
distributions = ["debian 13"]
profiles = ["strict"]
retest = "always"
requires = ["ssh-password-login"]
advice = "Confirm or reverse the plan that waits."
read = [{ fact = "pending", finding_when = { not_equals = "none" }, unset_is = "clean" }]
"#;

const ACCOUNTS_AREA: &str = r#"
[defaults]
area = "accounts"
class = "reversible"
distributions = ["debian 13"]
profiles = ["strict"]
exposure = "initial-access"

[[check]]
id = "default-account-unlocked"
title = "No default account is unlocked"
advice = "Locking an account stops its logins."
read = [
  { fact = "account_state", argument = "guest", finding_when = { equals = "unlocked" }, unset_is = "clean" },
  { fact = "account_state", argument = "admin", finding_when = { equals = "unlocked" }, unset_is = "clean" },
]
fix = { step = "account_lock" }
"#;

const FIREWALL_AREA: &str = r#"
[[check]]
id = "management-port-public"
area = "firewall"
title = "The management port is not open to every address"
class = "reversible"
exposure = "initial-access"
distributions = ["debian 13", "ubuntu 24.04"]
profiles = ["baseline", "strict"]
advice = "A client outside the allowed addresses can no longer connect."
read = [{ fact = "listening", argument = "8080", finding_when = { in = ["non-local firewall=allowed", "non-local firewall=restricted"] } }]
fix = { step = "firewall_restrict_port", allowed = "10.0.0.0/8,fd00::/8" }
"#;

const PACKAGES_AREA: &str = r#"
[[check]]
id = "package-below-fixed"
area = "packages"
title = "No package is below its fixed version"
class = "human-only"
exposure = "initial-access"
distributions = ["debian 13", "ubuntu 24.04"]
profiles = ["baseline", "strict"]
retest = "always"
advice = "Upgrade the package to its fixed version."
read = [{ fact = "package_version", argument = "libde265-0", finding_when = { version_below = "1.0.15-1+deb13u1" }, finding_when_by_distribution = { "ubuntu 24.04" = { version_below = "1.0.15-1ubuntu0.1" } } }]
"#;

/// Parses the area file and returns the error, failing when the file is accepted. The message
/// must name each of `names`: the area, the check id and the key.
fn area_refused(area: &str, text: &str, names: &[&str]) -> FormatError {
    let error = match Library::parse_area(area, text) {
        Ok(library) => panic!("accepted: {library:?}"),
        Err(e) => e,
    };
    let message = error.to_string();
    for name in names {
        assert!(message.contains(name), "{name:?} not in {message:?}");
    }
    error
}

/// Replaces one text of the file, which must be there.
fn with(text: &str, from: &str, to: &str) -> String {
    assert!(text.contains(from), "{from:?}");
    text.replacen(from, to, 1)
}

#[test]
fn area_files_load_with_defaults_and_overrides() {
    let library = Library::parse_area("ssh", SSH_AREA).unwrap();
    let ssh = library.check("ssh-password-login").unwrap();
    assert_eq!(ssh.area(), "ssh");
    assert_eq!(ssh.class(), Class::Reversible);
    assert_eq!(ssh.exposure(), "initial-access");
    assert_eq!(ssh.distributions(), ["debian 13", "ubuntu 24.04"]);
    assert_eq!(ssh.profiles(), ["baseline", "strict"]);
    assert_eq!(ssh.retest(), "findings");
    assert!(ssh.requires().is_empty());
    assert_eq!(ssh.title(), "The SSH server refuses password login");
    let pending = library.check("ssh-no-pending-plan").unwrap();
    assert_eq!(pending.class(), Class::HumanOnly);
    assert_eq!(pending.exposure(), "detection");
    assert_eq!(pending.distributions(), ["debian 13"]);
    assert_eq!(pending.profiles(), ["strict"]);
    assert_eq!(pending.retest(), "always");
    assert_eq!(pending.requires(), ["ssh-password-login"]);
    assert_eq!(pending.advice(), "Confirm or reverse the plan that waits.");
    assert!(library.check("nothing").is_none());

    for (area, text) in [
        ("accounts", ACCOUNTS_AREA),
        ("firewall", FIREWALL_AREA),
        ("packages", PACKAGES_AREA),
    ] {
        let library = Library::parse_area(area, text).unwrap_or_else(|e| panic!("{area}: {e}"));
        assert_eq!(library.profile("strict").unwrap().len(), 1, "{area}");
    }
}

#[test]
fn area_name_and_area_key() {
    area_refused("network", SSH_AREA, &["network"]);
    assert!(matches!(
        area_refused("network", SSH_AREA, &[]),
        FormatError::BadArea(_)
    ));
    let error = area_refused("sudo", SSH_AREA, &["sudo", "ssh-password-login", "area"]);
    assert!(matches!(error, FormatError::BadArea(_)));
    let text = with(SSH_AREA, "area = \"ssh\"", "area = \"network\"");
    let error = area_refused("ssh", &text, &["ssh", "ssh-password-login", "area"]);
    assert!(matches!(error, FormatError::BadArea(_)));
    let text = with(SSH_AREA, "area = \"ssh\"\n", "");
    let error = area_refused("ssh", &text, &["ssh", "ssh-password-login", "area"]);
    assert!(matches!(error, FormatError::BadArea(_)));
}

#[test]
fn area_id() {
    let text = with(
        SSH_AREA,
        "id = \"ssh-password-login\"",
        "id = \"SSH_login\"",
    );
    let error = area_refused("ssh", &text, &["ssh", "SSH_login", "id"]);
    assert!(matches!(error, FormatError::BadId(_)));
    let text = with(
        SSH_AREA,
        "id = \"ssh-no-pending-plan\"",
        "id = \"ssh-password-login\"",
    );
    let error = area_refused("ssh", &text, &["ssh", "ssh-password-login", "id"]);
    assert!(matches!(error, FormatError::RepeatedId(_)));
}

#[test]
fn area_title_and_advice() {
    let names = ["ssh", "ssh-password-login", "title"];
    for title in [String::new(), "t".repeat(101)] {
        let text = with(
            SSH_AREA,
            "title = \"The SSH server refuses password login\"",
            &format!("title = \"{title}\""),
        );
        assert!(matches!(
            area_refused("ssh", &text, &names),
            FormatError::BadTitle(_)
        ));
    }
    let text = with(
        SSH_AREA,
        "title = \"The SSH server refuses password login\"",
        &format!("title = \"{}\"", "é".repeat(100)),
    );
    assert!(Library::parse_area("ssh", &text).is_ok());
    let names = ["ssh", "ssh-password-login", "advice"];
    for advice in [String::new(), "a".repeat(601)] {
        let text = with(
            SSH_AREA,
            "advice = \"A person who logs in with a password and has no key can no longer log in.\"",
            &format!("advice = \"{advice}\""),
        );
        assert!(matches!(
            area_refused("ssh", &text, &names),
            FormatError::BadAdvice(_)
        ));
    }
    let text = with(
        SSH_AREA,
        "title = \"The SSH server refuses password login\"\n",
        "",
    );
    assert!(matches!(
        area_refused("ssh", &text, &["title"]),
        FormatError::Toml(_)
    ));
}

#[test]
fn area_class_and_exposure() {
    let names = ["ssh", "ssh-password-login", "class"];
    let text = with(SSH_AREA, "class = \"reversible\"", "class = \"automatic\"");
    assert!(matches!(
        area_refused("ssh", &text, &names),
        FormatError::BadClass(_)
    ));
    let text = with(SSH_AREA, "class = \"reversible\"\n", "");
    assert!(matches!(
        area_refused("ssh", &text, &names),
        FormatError::BadClass(_)
    ));
    let names = ["ssh", "ssh-password-login", "exposure"];
    let text = with(
        SSH_AREA,
        "exposure = \"initial-access\"",
        "exposure = \"remote\"",
    );
    assert!(matches!(
        area_refused("ssh", &text, &names),
        FormatError::BadExposure(_)
    ));
    let text = with(SSH_AREA, "exposure = \"initial-access\"\n", "");
    assert!(matches!(
        area_refused("ssh", &text, &names),
        FormatError::BadExposure(_)
    ));
}

#[test]
fn area_distributions_and_profiles() {
    let names = ["ssh", "ssh-password-login", "distributions"];
    for value in [
        "[]",
        "[\"debian 13\", \"debian 13\"]",
        "[\"Debian 13\"]",
        "[\"debian\"]",
    ] {
        let text = with(
            SSH_AREA,
            "distributions = [\"debian 13\", \"ubuntu 24.04\"]",
            &format!("distributions = {value}"),
        );
        assert!(
            matches!(
                area_refused("ssh", &text, &names),
                FormatError::BadDistributions(_)
            ),
            "{value}"
        );
    }
    let names = ["ssh", "ssh-password-login", "profiles"];
    for value in [
        "[]",
        "[\"strict\", \"strict\"]",
        "[\"strict\", \"custom\"]",
        "[\"baseline\"]",
    ] {
        let text = with(
            SSH_AREA,
            "profiles = [\"baseline\", \"strict\"]",
            &format!("profiles = {value}"),
        );
        assert!(
            matches!(
                area_refused("ssh", &text, &names),
                FormatError::BadProfiles(_)
            ),
            "{value}"
        );
    }
}

#[test]
fn area_reads() {
    let names = ["ssh", "ssh-password-login", "read"];
    let read =
        "read = [{ fact = \"ssh_password_login\", finding_when = { equals = \"enabled\" } }]";
    let text = with(SSH_AREA, read, "read = []");
    assert!(matches!(
        area_refused("ssh", &text, &names),
        FormatError::BadReads(_)
    ));
    let one = "{ fact = \"ssh_password_login\", finding_when = { equals = \"enabled\" } }";
    let nine = [one; 9].join(", ");
    let text = with(SSH_AREA, read, &format!("read = [{nine}]"));
    assert!(matches!(
        area_refused("ssh", &text, &names),
        FormatError::BadReads(_)
    ));
    let eight = [one; 8].join(", ");
    let text = with(SSH_AREA, read, &format!("read = [{eight}]"));
    let library = Library::parse_area("ssh", &text).unwrap();
    assert_eq!(
        library
            .check("ssh-password-login")
            .unwrap()
            .needed_reads()
            .len(),
        1
    );
}

#[test]
fn area_fact_and_argument() {
    let text = with(
        SSH_AREA,
        "fact = \"ssh_password_login\"",
        "fact = \"ssh_root_login\"",
    );
    let error = area_refused("ssh", &text, &["ssh", "ssh-password-login", "read[0].fact"]);
    assert!(matches!(error, FormatError::UnknownFact(_)));
    let names = ["accounts", "default-account-unlocked", "read[0].argument"];
    for (from, to) in [
        ("argument = \"guest\", ", ""),
        ("argument = \"guest\"", "argument = \"Guest\""),
        ("argument = \"guest\"", "argument = \"guest admin\""),
    ] {
        let text = with(ACCOUNTS_AREA, from, to);
        assert!(
            matches!(
                area_refused("accounts", &text, &names),
                FormatError::BadArgument(_)
            ),
            "{to}"
        );
    }
    let text = with(
        SSH_AREA,
        "fact = \"ssh_password_login\",",
        "fact = \"ssh_password_login\", argument = \"22\",",
    );
    let error = area_refused(
        "ssh",
        &text,
        &["ssh", "ssh-password-login", "read[0].argument"],
    );
    assert!(matches!(error, FormatError::BadArgument(_)));
}

#[test]
fn area_finding_when() {
    let names = ["ssh", "ssh-password-login", "read[0].finding_when"];
    for value in [
        "{ equals = \"enabled\", not_equals = \"disabled\" }",
        "{}",
        "{ matches = \"enabled\" }",
        "\"enabled\"",
        "{ equals = 1 }",
        "{ equals = \"maybe\" }",
        "{ mode_exceeds = \"0644\" }",
        "{ has_line = \"enabled\" }",
    ] {
        let text = with(
            SSH_AREA,
            "finding_when = { equals = \"enabled\" }",
            &format!("finding_when = {value}"),
        );
        assert!(
            matches!(
                area_refused("ssh", &text, &names),
                FormatError::BadComparison(_)
            ),
            "{value}"
        );
    }
    let text = with(SSH_AREA, "finding_when = { equals = \"enabled\" } ", "");
    assert!(matches!(
        area_refused("ssh", &text, &["finding_when"]),
        FormatError::Toml(_)
    ));
}

#[test]
fn area_finding_when_by_distribution() {
    let names = [
        "packages",
        "package-below-fixed",
        "read[0].finding_when_by_distribution.debian 12",
    ];
    let text = with(PACKAGES_AREA, "\"ubuntu 24.04\" = {", "\"debian 12\" = {");
    assert!(matches!(
        area_refused("packages", &text, &names),
        FormatError::BadComparison(_)
    ));
    let text = with(
        PACKAGES_AREA,
        "{ version_below = \"1.0.15-1ubuntu0.1\" }",
        "{ version_below = \"not a version\" }",
    );
    let error = area_refused("packages", &text, &["read[0].finding_when_by_distribution"]);
    assert!(matches!(error, FormatError::BadComparison(_)));
}

#[test]
fn area_unset_is() {
    let names = ["accounts", "default-account-unlocked", "read[0].unset_is"];
    let text = with(ACCOUNTS_AREA, ", unset_is = \"clean\"", "");
    assert!(matches!(
        area_refused("accounts", &text, &names),
        FormatError::BadUnsetIs(_)
    ));
    let text = with(
        ACCOUNTS_AREA,
        "unset_is = \"clean\"",
        "unset_is = \"unknown\"",
    );
    assert!(matches!(
        area_refused("accounts", &text, &names),
        FormatError::BadUnsetIs(_)
    ));
    let text = with(
        SSH_AREA,
        "finding_when = { equals = \"enabled\" }",
        "finding_when = { equals = \"enabled\" }, unset_is = \"clean\"",
    );
    let error = area_refused(
        "ssh",
        &text,
        &["ssh", "ssh-password-login", "read[0].unset_is"],
    );
    assert!(matches!(error, FormatError::BadUnsetIs(_)));
}

#[test]
fn area_combine_and_retest() {
    let text = with(SSH_AREA, "retest = \"always\"", "retest = \"never\"");
    let error = area_refused("ssh", &text, &["ssh", "ssh-no-pending-plan", "retest"]);
    assert!(matches!(error, FormatError::BadRetest(_)));
    let text = with(SSH_AREA, "retest = \"always\"", "combine = \"most\"");
    let error = area_refused("ssh", &text, &["ssh", "ssh-no-pending-plan", "combine"]);
    assert!(matches!(error, FormatError::BadCombine(_)));
    for combine in ["any", "all"] {
        let text = with(
            SSH_AREA,
            "retest = \"always\"",
            &format!("combine = \"{combine}\""),
        );
        assert!(Library::parse_area("ssh", &text).is_ok(), "{combine}");
    }
}

#[test]
fn area_requires() {
    let names = ["ssh", "ssh-no-pending-plan", "requires"];
    let text = with(
        SSH_AREA,
        "requires = [\"ssh-password-login\"]",
        "requires = [\"ssh-root-login\"]",
    );
    assert!(matches!(
        area_refused("ssh", &text, &names),
        FormatError::BadRequires(_)
    ));
    let text = with(
        SSH_AREA,
        "requires = [\"ssh-password-login\"]",
        "requires = [\"ssh-no-pending-plan\"]",
    );
    assert!(matches!(
        area_refused("ssh", &text, &names),
        FormatError::BadRequires(_)
    ));
    let text = with(
        SSH_AREA,
        "class = \"reversible\"\n",
        "class = \"reversible\"\nrequires = [\"ssh-no-pending-plan\"]\n",
    );
    let error = area_refused("ssh", &text, &["ssh", "requires", "cycle"]);
    assert!(matches!(error, FormatError::BadRequires(_)));
    let text = with(
        SSH_AREA,
        "requires = [\"ssh-password-login\"]",
        "requires = [\"ssh-password-login\", \"ssh-password-login\"]",
    );
    let error = area_refused(
        "ssh",
        &text,
        &["ssh-no-pending-plan", "requires", "repeated"],
    );
    assert!(matches!(error, FormatError::BadRequires(_)));
}

#[test]
fn area_fix() {
    let names = ["ssh", "ssh-password-login", "fix"];
    let text = with(
        SSH_AREA,
        "fix = { step = \"ssh_disable_password_login\" }\n",
        "",
    );
    assert!(matches!(
        area_refused("ssh", &text, &names),
        FormatError::NoFix(_)
    ));
    let text = with(
        PACKAGES_AREA,
        "retest = \"always\"\n",
        "retest = \"always\"\nfix = { step = \"account_lock\" }\n",
    );
    let error = area_refused(
        "packages",
        &text,
        &["packages", "package-below-fixed", "fix"],
    );
    assert!(matches!(error, FormatError::HumanOnly(_)));
    let text = with(
        SSH_AREA,
        "step = \"ssh_disable_password_login\"",
        "step = \"ssh_disable_login\"",
    );
    let error = area_refused("ssh", &text, &["ssh", "ssh-password-login", "fix.step"]);
    assert!(matches!(error, FormatError::UnknownStep(_)));
    let text = with(
        SSH_AREA,
        "step = \"ssh_disable_password_login\"",
        "step = \"account_lock\"",
    );
    let error = area_refused("ssh", &text, &["ssh", "ssh-password-login", "fix.step"]);
    assert!(matches!(error, FormatError::StepMismatch(_)));
    let text = with(
        SSH_AREA,
        "step = \"ssh_disable_password_login\"",
        "step = \"ssh_disable_password_login\", allowed = \"10.0.0.0/8\"",
    );
    let error = area_refused("ssh", &text, &["ssh", "ssh-password-login", "fix.allowed"]);
    assert!(matches!(error, FormatError::BadParameter(_)));
    let names = ["firewall", "management-port-public", "fix.allowed"];
    for to in ["", ", allowed = \"10.0.0.1/8\""] {
        let text = with(FIREWALL_AREA, ", allowed = \"10.0.0.0/8,fd00::/8\"", to);
        assert!(
            matches!(
                area_refused("firewall", &text, &names),
                FormatError::BadParameter(_)
            ),
            "{to}"
        );
    }
    let text = with(
        SSH_AREA,
        "step = \"ssh_disable_password_login\"",
        "step = \"ssh_disable_password_login\", delay = 30",
    );
    assert!(matches!(
        area_refused("ssh", &text, &["delay"]),
        FormatError::Toml(_)
    ));
}

#[test]
fn area_fix_arguments() {
    for account in ["root", "nobody"] {
        let text = with(
            ACCOUNTS_AREA,
            "argument = \"admin\"",
            &format!("argument = \"{account}\""),
        );
        let error = area_refused(
            "accounts",
            &text,
            &[
                "accounts",
                "default-account-unlocked",
                "account_state",
                account,
            ],
        );
        assert!(matches!(error, FormatError::BadParameter(_)), "{account}");
    }
    // The fact's own form refuses a port first, before the step's words.
    let text = with(FIREWALL_AREA, "argument = \"8080\"", "argument = \"http\"");
    let error = area_refused(
        "firewall",
        &text,
        &["firewall", "management-port-public", "read[0].argument"],
    );
    assert!(matches!(error, FormatError::BadArgument(_)));
}

#[test]
fn area_unknown_keys() {
    for (from, to, key) in [
        (
            "advice = \"Confirm",
            "evaluator = \"advisories_below_fixed\"\nadvice = \"Confirm",
            "evaluator",
        ),
        (
            "advice = \"Confirm",
            "refs = [\"cis-5.1\"]\nadvice = \"Confirm",
            "refs",
        ),
        (
            "advice = \"Confirm",
            "refs_reason = \"none\"\nadvice = \"Confirm",
            "refs_reason",
        ),
        (
            "exposure = \"initial-access\"\n",
            "exposure = \"initial-access\"\nseverity = \"high\"\n",
            "severity",
        ),
        (
            "finding_when = { not_equals = \"none\" }",
            "finding_when = { not_equals = \"none\" }, weight = 2",
            "weight",
        ),
    ] {
        let text = with(SSH_AREA, from, to);
        assert!(
            matches!(
                area_refused("ssh", &text, &[key, "line"]),
                FormatError::Toml(_)
            ),
            "{key}"
        );
    }
}
