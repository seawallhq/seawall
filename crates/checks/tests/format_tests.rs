//! Tests of the area-file format through the public API of the crate, and of the closed lists
//! against the design.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use checks::{
    ACCOUNTS, Class, Explanation, Fact, FormatError, HEALTH_TYPES, Library, Refs, STEP_TYPES,
};
use protocol::steps::{HealthType, IMPLEMENTED_STEPS, StepType};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|s| s.to_string()).collect()
}

// --- The one list ----------------------------------------------------------------------------

/// The bullet of "Closed lists" that starts with this label, its continuation lines joined with
/// one space.
fn design_bullet(design: &str, label: &str) -> String {
    let start = format!("*   **{label}");
    let mut lines = design.lines().skip_while(|l| !l.starts_with(&start));
    let first = lines
        .next()
        .unwrap_or_else(|| panic!("no bullet {label} in the design"));
    let rest = lines.map_while(|l| l.strip_prefix("    "));
    std::iter::once(first)
        .chain(rest)
        .collect::<Vec<_>>()
        .join(" ")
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
/// The header of the table of "Health types" that gives the health types of each step type.
const STEP_HEALTH_TABLE: &str = "| Step type | Health types |";
/// The header of the table of "Step types".
const STEP_TABLE: &str = "| Step type | Argument |";

/// The names of the facts that the helper reads.
fn implemented_facts() -> Vec<&'static str> {
    Fact::implemented().map(Fact::name).collect()
}

/// Checks the rows of check_library.md against crates/protocol: a `built` row names implemented
/// facts, a health type of `HEALTH_TYPES` or a step type of `IMPLEMENTED_STEPS`. A `not built yet`
/// row has no such name, so a feature that lands without its document fails too. Each table needs a
/// row, and each row a Status cell of one of the two values. The `not built yet` facts are the
/// declared facts.
fn rows_match(design: &str) -> Result<(), String> {
    let facts = implemented_facts();
    let implemented: Vec<&str> = IMPLEMENTED_STEPS.iter().map(|s| s.name()).collect();
    let tables: [(&str, &[&str]); 3] = [
        (FACT_TABLE, &facts),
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
    let planned: BTreeSet<String> = table_rows(design, FACT_TABLE)
        .into_iter()
        .filter(|r| r.status.as_deref().and_then(built) == Some(false))
        .flat_map(|r| r.names)
        .collect();
    let declared: BTreeSet<String> = Fact::ALL
        .iter()
        .filter(|f| !f.is_implemented())
        .map(|f| f.name().to_string())
        .collect();
    if planned != declared {
        let differ: Vec<&String> = planned.symmetric_difference(&declared).collect();
        return Err(format!(
            "{differ:?}: not built yet in the design or declared in crates/protocol, not both"
        ));
    }
    Ok(())
}

/// Checks the step types of check_library.md against crates/protocol. The rows of "Step types" are
/// `STEP_TYPES`, built or not. Each step type, performed or not, has the health types of its row in
/// "Health types": the names of that cell that the Status table lists.
fn steps_match(design: &str) -> Result<(), String> {
    let declared: Vec<String> = table_rows(design, STEP_TABLE)
        .into_iter()
        .flat_map(|r| r.names)
        .collect();
    if declared.len() != STEP_TYPES.len()
        || declared.into_iter().collect::<BTreeSet<_>>() != set(&STEP_TYPES)
    {
        return Err("the rows of Step types are not STEP_TYPES".to_string());
    }
    let known: Vec<String> = table_rows(design, HEALTH_TABLE)
        .into_iter()
        .flat_map(|r| r.names)
        .collect();
    let rows = table_rows(design, STEP_HEALTH_TABLE);
    for step in StepType::ALL {
        let name = step.name();
        // The last cell of this table is the list of health types.
        let cell = rows
            .iter()
            .find(|r| r.names.iter().any(|n| n == name))
            .and_then(|r| r.status.as_deref())
            .ok_or_else(|| format!("{name} has no row in Health types"))?;
        let listed: Vec<&str> = cell
            .split('`')
            .skip(1)
            .step_by(2)
            .filter(|n| known.iter().any(|k| k == n))
            .collect();
        let health: Vec<&str> = step
            .health()
            .iter()
            .copied()
            .map(HealthType::name)
            .collect();
        if listed != health {
            return Err(format!(
                "{name} has the health types {listed:?} in the design and {health:?} in crates/protocol"
            ));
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
    assert_eq!(design_names(&facts), set(&implemented_facts()));
    // The bullet of the base design lists the step types that the helper performs.
    let implemented: Vec<&str> = IMPLEMENTED_STEPS.iter().map(|s| s.name()).collect();
    assert_eq!(design_names(&steps), set(&implemented));
    assert_eq!(design_names(&health), set(&HEALTH_TYPES));
    assert_eq!(design_accounts(&accounts), set(&ACCOUNTS));
    // A rename in the design fails the comparison.
    let renamed = facts.replace("`pending` (", "`pending_plans` (");
    assert_ne!(design_names(&renamed), set(&implemented_facts()));
    let renamed = steps.replace("`account_lock <name>`", "`lock_account <name>`");
    assert_ne!(design_names(&renamed), set(&implemented));
    let renamed = health.replace("`ssh_reconnect`", "`ssh_login`");
    assert_ne!(design_names(&renamed), set(&HEALTH_TYPES));
    let renamed = accounts.replace("`guest`", "`visitor`");
    assert_ne!(design_accounts(&renamed), set(&ACCOUNTS));

    // The Status rows of check_library.md agree with crates/protocol.
    let library = fs::read_to_string(repo().join("docs/designs/check_library.md")).unwrap();
    assert_eq!(rows_match(&library), Ok(()));
    assert_eq!(steps_match(&library), Ok(()));
    // A renamed step type that is not built yet fails.
    let renamed = library.replace("| `sshd_set` | Table", "| `set_sshd` | Table");
    assert_ne!(renamed, library);
    assert!(steps_match(&renamed).unwrap_err().contains("STEP_TYPES"));
    // A step type whose row has one health type more or less fails, also one that the helper does
    // not perform.
    for (step, from, to) in [
        (
            "firewall_restrict_port",
            "`tcp_connect` (",
            "`tcp_connect`, `units_unchanged` (",
        ),
        (
            "firewall_default_drop",
            "`ports_unchanged` |",
            "`ports_unchanged`, `units_unchanged` |",
        ),
        ("firewall_default_drop", ", `ports_unchanged` |", " |"),
    ] {
        let row = format!("| `{step}` | `ssh_reconnect`");
        let line = library.lines().find(|l| l.starts_with(&row)).unwrap();
        let changed = library.replace(line, &with(line, from, to));
        let error = steps_match(&changed).unwrap_err();
        assert!(error.contains(step), "{error}");
    }
    let status = |name: &str| {
        table_rows(&library, FACT_TABLE)
            .into_iter()
            .find(|r| r.names.iter().any(|n| n == name))
            .and_then(|r| r.status.as_deref().and_then(built))
    };
    assert_eq!(status("approver_keys"), Some(true));
    assert_eq!(status("scan"), Some(true));
    // A rename of a built name in the design fails the comparison.
    let renamed = library.replace(
        "| `ssh_reconnect`, `tcp_connect`, `ports_unchanged`, `units_unchanged`, `fact_value` | built |",
        "| `ssh_login`, `tcp_connect`, `ports_unchanged`, `units_unchanged`, `fact_value` | built |",
    );
    assert_ne!(renamed, library);
    assert!(rows_match(&renamed).is_err());
    let renamed = library.replace(
        "| `account_lock` | The base design's account list |",
        "| `lock_account` | The base design's account list |",
    );
    assert_ne!(renamed, library);
    assert!(rows_match(&renamed).is_err());
    // A not built yet row that names a fact that the helper reads fails the comparison.
    let mut rows = library.lines().skip_while(|l| !l.starts_with(FACT_TABLE));
    let row = rows.find(|l| l.starts_with("| `scan` |")).unwrap();
    let planned = row.replace("| built |", "| not built yet |");
    let early = library.replace(row, &planned);
    assert_ne!(early, library);
    assert!(rows_match(&early).unwrap_err().contains("scan"));
    // So do a not built yet row of a fact that the closed list does not hold, and a declared fact
    // with no row.
    let more = library.replace(
        row,
        &format!("{row}\n{}", planned.replace("`scan`", "`no_fact`")),
    );
    assert!(rows_match(&more).unwrap_err().contains("no_fact"));
    for fact in Fact::ALL.iter().filter(|f| !f.is_implemented()) {
        let name = format!("`{}`", fact.name());
        let less = library.replace(&name, "`no_fact`");
        assert!(rows_match(&less).unwrap_err().contains(fact.name()));
    }
    // A built fact marked not built yet fails too.
    let late = library.replace("| `approvers` | built |", "| `approvers` | not built yet |");
    assert_ne!(late, library);
    assert!(rows_match(&late).unwrap_err().contains("approver_keys"));
    // A built health type marked not built yet fails too.
    let early = library.replace(
        "| `ssh_reconnect`, `tcp_connect`, `ports_unchanged`, `units_unchanged`, `fact_value` | built |",
        "| `ssh_reconnect`, `tcp_connect`, `ports_unchanged`, `units_unchanged`, `fact_value` | not built yet |",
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
/// must name each of `names`: the area, the check id or `[defaults]`, and the key.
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
    let error = area_refused("sudo", SSH_AREA, &["sudo: [defaults]: area: "]);
    assert!(matches!(error, FormatError::BadArea(_)));
    let text = with(SSH_AREA, "area = \"ssh\"", "area = \"network\"");
    let error = area_refused("ssh", &text, &["ssh: [defaults]: area: "]);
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
        area_refused("ssh", &text, &["ssh: [defaults]: exposure: "]),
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
    let names = ["ssh: [defaults]: distributions: "];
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
    let names = ["ssh: [defaults]: profiles: "];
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
fn area_evaluator() {
    // `combine` of the defaults needs two reads, and an evaluator has none of its own.
    let area = |keys: &str| {
        format!(
            "[defaults]\narea = \"packages\"\ncombine = \"first-and-any\"\n\n[[check]]\n\
             id = \"a-check\"\ntitle = \"A check\"\nclass = \"human-only\"\n\
             exposure = \"hardening\"\nprofiles = [\"strict\"]\nadvice = \"Some advice.\"\n{keys}\n"
        )
    };
    let debian = "distributions = [\"debian 13\"]";
    let pro = "evaluator = \"ubuntu_pro_only\"";
    let reboot = "evaluator = \"kernel_reboot_pending\"";
    let library = Library::parse_area("packages", &area(&format!("{debian}\n{reboot}"))).unwrap();
    let reads = library.check("a-check").unwrap().needed_reads();
    let facts: Vec<Fact> = reads.iter().map(|read| read.fact).collect();
    assert_eq!(facts, [Fact::PackageVersions, Fact::KernelRelease]);
    let read = "read = [{ fact = \"package_versions\", finding_when = { any_line = { 6 = { \
                not_equals = \"installed\" } } } }]";
    let kind = |keys: &str, key: &str| {
        let names = ["packages: a-check: ", &format!("{key}: ")];
        area_refused("packages", &area(keys), &names)
    };
    for keys in [
        "evaluator = \"ubuntu_pro\"".to_string(),
        format!("{pro}\n{read}"),
        format!("{pro}\nread = []"),
        format!("{pro}\ncombine = \"any\""),
    ] {
        let error = kind(&format!("{debian}\n{keys}"), "evaluator");
        assert!(matches!(error, FormatError::BadEvaluator(_)), "{keys}");
    }
    let error = kind(
        &format!("distributions = [\"debian *\"]\n{pro}"),
        "distributions",
    );
    assert!(matches!(error, FormatError::BadDistributions(_)));
    let error = kind(debian, "read");
    assert!(matches!(error, FormatError::BadReads(_)));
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

/// A read of `scan` names one class, compares the fields of that class only, and stands once in a
/// check. The excluded paths belong to a target, so a check has none.
#[test]
fn area_scan_class() {
    let old = PACKAGES_AREA.split_once("read = [").unwrap().1;
    let old = old.trim_end().strip_suffix(']').unwrap();
    let good = "{ fact = \"scan\", scan_class = \"setuid\", finding_when = { any_line = { 5 = { equals = \"modified\" } } } }";
    let area = |read: &str| with(PACKAGES_AREA, old, read);
    for read in [
        good,
        "{ fact = \"scan\", scan_class = \"unowned\", finding_when = { not_empty = true } }",
        "{ fact = \"scan\", scan_class = \"home_file\", finding_when = { any_line = { 1 = { in = [\"rhosts\", \"shosts\"] } } } }",
    ] {
        let loaded = Library::parse_area("packages", &area(read));
        assert!(loaded.is_ok(), "{read}: {}", loaded.unwrap_err());
    }
    let class = "scan_class = \"setuid\", ";
    let state = "any_line = { 5 = { equals = \"modified\" } }";
    type Kind = fn(&FormatError) -> bool;
    let bad_class: Kind = |e| matches!(e, FormatError::BadScanClass(_));
    let bad_comparison: Kind = |e| matches!(e, FormatError::BadComparison(_));
    let bad_argument: Kind = |e| matches!(e, FormatError::BadArgument(_));
    for (read, key, kind) in [
        (with(good, class, ""), "read[0].scan_class", bad_class),
        (
            with(good, "setuid", "suid"),
            "read[0].scan_class",
            bad_class,
        ),
        (
            with(
                old,
                "\"package_version\"",
                "\"package_version\", scan_class = \"setuid\"",
            ),
            "read[0].scan_class",
            bad_class,
        ),
        // `unowned` has three fields and `setuid` six, and its field 5 has no word `changed`.
        (
            with(good, "setuid", "unowned"),
            "read[0].finding_when",
            bad_comparison,
        ),
        (
            with(good, "5 = ", "7 = "),
            "read[0].finding_when",
            bad_comparison,
        ),
        (
            with(good, "modified", "changed"),
            "read[0].finding_when",
            bad_comparison,
        ),
        // The other comparisons read a whole value, or find that a line is absent.
        (
            with(good, state, "no_line = { 5 = { equals = \"verified\" } }"),
            "read[0].finding_when",
            bad_comparison,
        ),
        (
            with(
                good,
                state,
                "has_line = \"4755 root root passwd modified /a\"",
            ),
            "read[0].finding_when",
            bad_comparison,
        ),
        (
            with(good, class, &format!("{class}argument = \"/srv\", ")),
            "read[0].argument",
            bad_argument,
        ),
    ] {
        let error = area_refused(
            "packages",
            &area(&read),
            &["packages", "package-below-fixed", key],
        );
        assert!(kind(&error), "{read}: {error:?}");
    }
    let two = with(good, class, "scan_class = \"unread\", ");
    let two = with(&two, state, "not_empty = true");
    let error = area_refused(
        "packages",
        &area(&format!("{good}, {two}")),
        &["packages", "package-below-fixed", "read"],
    );
    assert!(matches!(error, FormatError::BadReads(_)), "{error:?}");
}

/// The helper does not read a declared fact, so no check can.
#[test]
fn a_declared_fact_is_unknown() {
    for fact in Fact::ALL.iter().filter(|f| !f.is_implemented()) {
        let name = fact.name();
        let text = SSH_AREA.replace("\"ssh_password_login\"", &format!("{name:?}"));
        assert_ne!(text, SSH_AREA);
        let error = Library::parse_area("ssh", &text).unwrap_err();
        assert!(matches!(error, FormatError::UnknownFact(_)), "{name}");
        assert!(error.to_string().contains(name), "{error}");
    }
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

/// `unset_is_by_distribution` changes `unset_is` for one release that the check lists.
#[test]
fn area_unset_is_by_distribution() {
    let key = |entry: &str| {
        let keys = format!("unset_is = \"clean\", unset_is_by_distribution = {{ {entry} }}");
        with(ACCOUNTS_AREA, "unset_is = \"clean\"", &keys)
    };
    for entry in [
        // `account_lock` cannot lock an absent account.
        "\"debian 13\" = \"finding\"",
        "\"debian 11\" = \"finding\"",
        "\"debian *\" = \"finding\"",
        "\"debian 13\" = \"unknown\"",
    ] {
        let names = [
            "default-account-unlocked",
            "read[0].unset_is_by_distribution",
        ];
        let error = area_refused("accounts", &key(entry), &names);
        assert!(matches!(error, FormatError::BadUnsetIs(_)), "{entry}");
    }
    // A fact that prints no unset value takes neither key.
    let text = with(
        SSH_AREA,
        "finding_when = { equals = \"enabled\" }",
        "finding_when = { equals = \"enabled\" }, unset_is_by_distribution = { \"debian 13\" = \"clean\" }",
    );
    let error = area_refused("ssh", &text, &["read[0].unset_is_by_distribution"]);
    assert!(matches!(error, FormatError::BadUnsetIs(_)));
}

#[test]
fn area_unset_is() {
    let names = ["accounts", "default-account-unlocked", "read[0].unset_is"];
    let text = with(ACCOUNTS_AREA, ", unset_is = \"clean\"", "");
    assert!(matches!(
        area_refused("accounts", &text, &names),
        FormatError::BadUnsetIs(_)
    ));
    // `account_lock` cannot lock an absent account.
    for word in ["unknown", "finding"] {
        let text = with(
            ACCOUNTS_AREA,
            "unset_is = \"clean\"",
            &format!("unset_is = \"{word}\""),
        );
        assert!(matches!(
            area_refused("accounts", &text, &names),
            FormatError::BadUnsetIs(_)
        ));
    }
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
    // first-and-any compares the first read with the others, so one read is too few.
    let combine = |text: &str| with(text, "retest = \"always\"", "combine = \"first-and-any\"");
    let error = area_refused(
        "ssh",
        &combine(SSH_AREA),
        &["ssh", "ssh-no-pending-plan", "combine", "two or more reads"],
    );
    assert!(matches!(error, FormatError::BadCombine(_)));
    let read =
        "{ fact = \"pending\", finding_when = { not_equals = \"none\" }, unset_is = \"clean\" }";
    let two = with(SSH_AREA, read, &format!("{read}, {read}"));
    assert!(Library::parse_area("ssh", &combine(&two)).is_ok());
    // A wrong default is refused on its own, also in a file with no check.
    for (key, value) in [
        ("class", "automatic"),
        ("combine", "most"),
        ("retest", "never"),
    ] {
        let text = format!("[defaults]\n{key} = \"{value}\"\n");
        let error = area_refused("ssh", &text, &[&format!("ssh: [defaults]: {key}: ")]);
        let kind = match key {
            "class" => matches!(error, FormatError::BadClass(_)),
            "combine" => matches!(error, FormatError::BadCombine(_)),
            _ => matches!(error, FormatError::BadRetest(_)),
        };
        assert!(kind, "{key}");
    }
}

/// An area file of one check of `os_release`, with these distributions and more keys.
fn release_area(distributions: &str, more: &str) -> String {
    format!(
        "[[check]]\nid = \"release\"\narea = \"boot\"\ntitle = \"A check\"\nclass = \"human-only\"\n\
         exposure = \"hardening\"\ndistributions = {distributions}\nprofiles = [\"strict\"]\n\
         advice = \"Some advice.\"\n{more}\n\
         [[check.read]]\nfact = \"os_release\"\nfinding_when = {{ support_ended = true }}\n"
    )
}

#[test]
fn a_pattern_stands_for_every_release_of_an_id() {
    let load = |text: &str| Library::parse_area("boot", text).unwrap_or_else(|e| panic!("{e}"));
    let library = load(&release_area("[\"debian *\", \"ubuntu 24.04\"]", ""));
    let check = library.check("release").unwrap();
    assert_eq!(check.distributions(), ["debian *", "ubuntu 24.04"]);
    assert!(!check.names_exact_releases());
    for (release, runs) in [
        ("debian 13", true),
        ("debian 99", true),
        ("ubuntu 24.04", true),
        ("ubuntu 22.04", false),
        ("fedora 40", false),
        ("debian-like 1", false),
    ] {
        assert_eq!(check.runs_on(release), runs, "{release}");
    }
    let library = load(&release_area("[\"debian 13\"]", ""));
    assert!(library.check("release").unwrap().names_exact_releases());

    // Another form, a minor release, and a pattern beside a release that it covers.
    let names = ["boot", "release", "distributions"];
    for distributions in [
        "[\"*\"]",
        "[\"* *\"]",
        "[\"debian 1*\"]",
        "[\"debian*\"]",
        "[\"debian  *\"]",
        "[\"debian 13 *\"]",
        "[\" *\"]",
        "[\"rocky 9.9\"]",
        "[\"debian *\", \"debian *\"]",
        "[\"debian *\", \"debian 13\"]",
        "[\"debian 13\", \"debian *\"]",
    ] {
        let error = area_refused("boot", &release_area(distributions, ""), &names);
        assert!(
            matches!(error, FormatError::BadDistributions(_)),
            "{distributions}"
        );
    }

    // A check that reads any other fact, alone or beside os_release.
    let password =
        "[[check.read]]\nfact = \"ssh_password_login\"\nfinding_when = { equals = \"enabled\" }\n";
    let both = release_area("[\"debian *\"]", password);
    let alone = both
        .split("[[check.read]]\nfact = \"os_release\"")
        .next()
        .unwrap();
    for text in [both.as_str(), alone] {
        let error = area_refused(
            "boot",
            text,
            &["release", "distributions", "ssh_password_login"],
        );
        assert!(matches!(error, FormatError::BadDistributions(_)));
    }
}

#[test]
fn a_comparison_by_distribution_names_one_release() {
    let by = |key: &str| {
        let text = release_area("[\"debian *\"]", "");
        format!(
            "{text}finding_when_by_distribution = {{ \"{key}\" = {{ equals = \"debian 13\" }} }}\n"
        )
    };
    assert!(Library::parse_area("boot", &by("debian 13")).is_ok());
    for key in ["debian *", "ubuntu 24.04"] {
        let error = area_refused("boot", &by(key), &["release", key]);
        assert!(matches!(error, FormatError::BadComparison(_)), "{key}");
    }
    // The pattern covers this key, but a target of it has the release `rocky 9`.
    let minor = by("rocky 9.9").replacen("debian *", "rocky *", 1);
    let error = area_refused("boot", &minor, &["release", "write \"rocky 9\""]);
    assert!(matches!(error, FormatError::BadComparison(_)));
}

#[test]
fn a_required_check_covers_a_pattern() {
    let area = |required: &str, requiring: &str| {
        let second = release_area(requiring, "requires = [\"release\"]").replacen(
            "id = \"release\"",
            "id = \"needs-release\"",
            1,
        );
        format!("{}{second}", release_area(required, ""))
    };
    for requiring in ["[\"debian *\"]", "[\"debian 13\"]"] {
        let text = area("[\"debian *\", \"ubuntu *\"]", requiring);
        assert!(Library::parse_area("boot", &text).is_ok(), "{requiring}");
    }
    let error = area_refused(
        "boot",
        &area("[\"debian 13\"]", "[\"debian *\"]"),
        &["needs-release", "requires", "debian *"],
    );
    assert!(matches!(error, FormatError::BadRequires(_)));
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
    let both_ways = with(
        SSH_AREA,
        "class = \"reversible\"\n",
        "class = \"reversible\"\nrequires = [\"ssh-no-pending-plan\"]\n",
    );
    let text = with(&both_ways, "distributions = [\"debian 13\"]\n", "");
    let error = area_refused("ssh", &text, &["ssh", "requires", "cycle"]);
    assert!(matches!(error, FormatError::BadRequires(_)));
    // The required check has no line on ubuntu 24.04, which the check that requires it lists. The
    // other way round, in `SSH_AREA`, the required check lists more, and the file loads.
    let error = area_refused(
        "ssh",
        &both_ways,
        &["ssh-password-login", "requires", "ubuntu 24.04"],
    );
    assert!(matches!(error, FormatError::BadRequires(_)));
    assert!(Library::parse_area("ssh", SSH_AREA).is_ok());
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

/// A check and all its requirements, direct and through another check, have at most 12 reads. A
/// read that two of them share counts in each.
#[test]
fn area_requires_total_reads() {
    let check = |id: &str, ports: std::ops::Range<u32>, requires: &[&str]| {
        let reads: Vec<String> = ports
            .map(|port| {
                format!("{{ fact = \"listening\", argument = \"{port}\", finding_when = {{ equals = \"non-local firewall=allowed\" }} }}")
            })
            .collect();
        format!(
            "\n[[check]]\nid = \"{id}\"\ntitle = \"The ports are closed\"\nadvice = \"Some advice.\"\nrequires = {requires:?}\nread = [{}]\n",
            reads.join(", ")
        )
    };
    let area = |checks: &[String]| {
        format!(
            "[defaults]\narea = \"ssh\"\nclass = \"human-only\"\ndistributions = [\"debian 13\"]\nprofiles = [\"strict\"]\nexposure = \"hardening\"\n{}",
            checks.concat()
        )
    };
    for last in [5, 6] {
        let direct = area(&[
            check("one", 1..5, &[]),
            check("two", 1..5, &[]),
            check("top", 1..last, &["one", "two"]),
        ]);
        let chain = area(&[
            check("one", 1..5, &[]),
            check("two", 1..5, &["one"]),
            check("top", 1..last, &["two"]),
        ]);
        // Both ways to `one` count its reads once.
        let both = area(&[
            check("one", 1..5, &[]),
            check("two", 1..5, &["one"]),
            check("top", 1..last, &["one", "two"]),
        ]);
        for text in [direct, chain, both] {
            if last == 5 {
                assert!(Library::parse_area("ssh", &text).is_ok(), "{text}");
            } else {
                let error = area_refused("ssh", &text, &["top", "requires", "13 reads", "12"]);
                assert!(matches!(error, FormatError::BadRequires(_)));
            }
        }
    }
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
    // Declared, and not performed by the helper.
    let text = with(
        SSH_AREA,
        "step = \"ssh_disable_password_login\"",
        "step = \"mount_option_add\"",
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

/// An area file with one check whose fix is `sshd_set`.
const SSHD_SET_AREA: &str = r#"
[[check]]
id = "ssh-max-sessions"
title = "At most 10 sessions"
area = "ssh"
class = "reversible"
exposure = "hardening"
distributions = ["debian 13"]
profiles = ["strict"]
read = [{ fact = "sshd_option", argument = "maxsessions", finding_when = { int_above = 10 }, unset_is = "finding" }]
fix = { step = "sshd_set", setting = "maxsessions-10" }
advice = "Set MaxSessions 10."
"#;

#[test]
fn area_fix_with_a_setting() {
    let library = Library::parse_area("ssh", SSHD_SET_AREA).unwrap();
    let check = library.check("ssh-max-sessions").unwrap();
    assert_eq!(check.class(), Class::Reversible);
    assert_eq!(check.setting(), Some("maxsessions-10"));
    assert!(!check.step_is_performed());
    let fix = "fix = { step = \"sshd_set\", setting = \"maxsessions-10\" }";
    let refused = |from: &str, to: &str, key: &str| {
        let text = with(SSHD_SET_AREA, from, to);
        area_refused("ssh", &text, &["ssh", "ssh-max-sessions", key])
    };
    for (to, key) in [
        ("fix = { step = \"sshd_set\" }", "fix.setting"),
        // Not in the table, in its case or its value.
        (
            "fix = { step = \"sshd_set\", setting = \"maxsessions-11\" }",
            "fix.setting",
        ),
        (
            "fix = { step = \"sshd_set\", setting = \"MaxSessions-10\" }",
            "fix.setting",
        ),
        (
            "fix = { step = \"sshd_set\", setting = \"\" }",
            "fix.setting",
        ),
        // A setting of a keyword that the check does not read.
        (
            "fix = { step = \"sshd_set\", setting = \"maxauthtries-4\" }",
            "fix.setting",
        ),
        (
            "fix = { step = \"sshd_set\", setting = \"maxsessions-10\", allowed = \"10.0.0.0/8\" }",
            "fix.allowed",
        ),
    ] {
        let error = refused(fix, to, key);
        assert!(matches!(error, FormatError::BadParameter(_)), "{to}");
    }
    let error = refused(
        "{ fact = \"sshd_option\", argument = \"maxsessions\", finding_when = { int_above = 10 }, unset_is = \"finding\" }",
        "{ fact = \"ssh_password_login\", finding_when = { equals = \"enabled\" } }",
        "fix.step",
    );
    assert!(matches!(error, FormatError::StepMismatch(_)));
    // A step type of today takes no setting.
    let text = with(
        SSH_AREA,
        "step = \"ssh_disable_password_login\"",
        "step = \"ssh_disable_password_login\", setting = \"maxsessions-10\"",
    );
    let error = area_refused("ssh", &text, &["ssh", "ssh-password-login", "fix.setting"]);
    assert!(matches!(error, FormatError::BadParameter(_)));
}

/// An area file with one check whose fix is `config_set`.
fn config_set_area(argument: &str, fix: &str) -> String {
    format!(
        "[[check]]\nid = \"c\"\narea = \"pam\"\ntitle = \"A check\"\nclass = \"reversible\"\n\
         exposure = \"hardening\"\ndistributions = [\"debian 13\"]\nprofiles = [\"strict\"]\n\
         advice = \"Some advice.\"\nread = [{{ fact = \"config_value\", argument = \"{argument}\", \
         finding_when = {{ equals = \"0\" }}, unset_is = \"finding\" }}]\nfix = {{ {fix} }}\n"
    )
}

/// `module_line` takes a service of `pam_stack`, on a setting that the helper prints as an argument of
/// the module.
#[test]
fn area_module_line() {
    let area = |argument: &str, service: &str| {
        let line = format!("module_line = \"{service}\", finding_when");
        config_set_area(
            argument,
            "step = \"config_set\", setting = \"faillock audit\"",
        )
        .replace("finding_when", &line)
    };
    Library::parse_area("pam", &area("faillock audit", "common-auth")).unwrap();
    for (argument, service) in [
        ("faillock audit", "no-such-service"),
        ("faillock audit", ""),
        ("faillock audit", "common-auth login"),
        ("pwquality maxrepeat", "common-password"),
        ("journald Storage", "common-auth"),
    ] {
        let text = area(argument, service);
        let error = area_refused("pam", &text, &["pam", "c", "read[0].module_line"]);
        assert!(matches!(error, FormatError::BadModuleLine(_)), "{argument}");
    }
    let text = with(
        SSH_AREA,
        "fact = \"ssh_password_login\"",
        "fact = \"ssh_password_login\", module_line = \"common-auth\"",
    );
    let error = area_refused("ssh", &text, &["ssh-password-login", "module_line"]);
    assert!(matches!(error, FormatError::BadModuleLine(_)));
}

/// Each entry of the PAM modules in the table of `config_set` loads for the check that reads its key.
#[test]
fn area_fix_config_set_of_the_pam_modules() {
    for (argument, setting) in [
        ("faillock audit", "faillock audit"),
        ("faillock deny", "faillock deny-5"),
        ("faillock even_deny_root", "faillock even_deny_root"),
        ("faillock fail_interval", "faillock fail_interval-900"),
        ("faillock unlock_time", "faillock unlock_time-900"),
        ("pwquality dictcheck", "pwquality dictcheck-1"),
        ("pwquality difok", "pwquality difok-8"),
        ("pwquality enforce_for_root", "pwquality enforce_for_root"),
        ("pwquality enforcing", "pwquality enforcing-1"),
        ("pwquality maxrepeat", "pwquality maxrepeat-3"),
        ("pwquality maxsequence", "pwquality maxsequence-3"),
        ("pwquality minclass", "pwquality minclass-4"),
        ("pwquality minlen", "pwquality minlen-14"),
    ] {
        let fix = format!("step = \"config_set\", setting = \"{setting}\"");
        let library = Library::parse_area("pam", &config_set_area(argument, &fix))
            .unwrap_or_else(|e| panic!("{setting}: {e}"));
        let check = library.check("c").unwrap();
        assert_eq!(check.setting(), Some(setting));
        assert!(!check.step_is_performed(), "{setting}");
    }
}

/// The table entry of a legacy key of rsyslog leaves out the `$` of the key.
#[test]
fn area_fix_config_set_of_rsyslog() {
    let fix = |setting: &str| format!("step = \"config_set\", setting = \"{setting}\"");
    let entry = "rsyslog FileCreateMode-0640";
    let area = |argument: &str, setting: &str| {
        config_set_area(argument, &fix(setting)).replace("equals = \"0\"", "equals = \"0644\"")
    };
    let library = Library::parse_area("pam", &area("rsyslog $FileCreateMode", entry)).unwrap();
    assert_eq!(library.check("c").unwrap().setting(), Some(entry));
    for (argument, setting) in [
        ("rsyslog $FileCreateMode", "rsyslog $FileCreateMode-0640"),
        ("rsyslog $FileCreateMode", "journald Compress-yes"),
        ("rsyslog action_forward", entry),
    ] {
        let text = area(argument, setting).replace("equals = \"0644\"", "equals = \"unset\"");
        let error = area_refused("pam", &text, &["pam", "c", "fix.setting"]);
        assert!(matches!(error, FormatError::BadParameter(_)), "{setting}");
    }
}

/// An area file can name `firewall_default_drop`, which the helper does not perform yet.
#[test]
fn area_fix_firewall_default_drop() {
    let area = |fact: &str, finding: &str, fix: &str| {
        format!(
            "[[check]]\nid = \"c\"\narea = \"firewall\"\ntitle = \"A check\"\nclass = \"reversible\"\n\
             exposure = \"hardening\"\ndistributions = [\"debian 13\"]\nprofiles = [\"strict\"]\n\
             advice = \"Some advice.\"\nread = [{{ fact = \"{fact}\", finding_when = {finding} }}]\n\
             fix = {{ {fix} }}\n"
        )
    };
    let step = "step = \"firewall_default_drop\"";
    let input = "{ any_line = { 2 = { not_equals = \"drop\" } } }";
    let library = Library::parse_area("firewall", &area("firewall_input", input, step)).unwrap();
    assert_eq!(library.check("c").unwrap().class(), Class::Reversible);

    let text = area(
        "firewall_input",
        input,
        &format!("{step}, allowed = \"10.0.0.0/8\""),
    );
    let error = area_refused("firewall", &text, &["firewall", "c", "fix.allowed"]);
    assert!(matches!(error, FormatError::BadParameter(_)));
    let text = area("ssh_password_login", "{ equals = \"enabled\" }", step);
    let error = area_refused("firewall", &text, &["c", "fix.step", "firewall_input"]);
    assert!(matches!(error, FormatError::StepMismatch(_)));
}

/// An area file with one check whose fix is `service_disable`.
const SERVICE_DISABLE_AREA: &str = r#"
[[check]]
id = "service-avahi-off"
title = "The Avahi discovery service is off"
area = "services"
class = "reversible"
exposure = "initial-access"
distributions = ["debian 13"]
profiles = ["strict"]
read = [{ fact = "unit", argument = "avahi-daemon.service", finding_when = { any_line = { 2 = { equals = "active" } } }, unset_is = "clean" }]
fix = { step = "service_disable", unit = "avahi" }
advice = "Mask avahi-daemon.service."
"#;

#[test]
fn area_fix_with_a_unit() {
    let library = Library::parse_area("services", SERVICE_DISABLE_AREA).unwrap();
    let check = library.check("service-avahi-off").unwrap();
    assert_eq!(check.class(), Class::Reversible);
    assert_eq!(check.unit(), Some("avahi"));
    assert_eq!(check.setting(), None);
    assert!(!check.step_is_performed());
    let refused = |from: &str, to: &str, key: &str| {
        let text = with(SERVICE_DISABLE_AREA, from, to);
        area_refused("services", &text, &["services", "service-avahi-off", key])
    };
    for (keys, key) in [
        ("", "fix.unit"),
        // Not in the table: a service that no step may stop, a unit name, another case.
        (", unit = \"ssh\"", "fix.unit"),
        (", unit = \"avahi-daemon.service\"", "fix.unit"),
        (", unit = \"Avahi\"", "fix.unit"),
        (", unit = \"\"", "fix.unit"),
        (
            ", unit = \"avahi\", setting = \"maxsessions-10\"",
            "fix.setting",
        ),
        (
            ", unit = \"avahi\", allowed = \"10.0.0.0/8\"",
            "fix.allowed",
        ),
    ] {
        let error = refused(", unit = \"avahi\"", keys, key);
        assert!(matches!(error, FormatError::BadParameter(_)), "{keys}");
    }
    let error = refused(
        "{ fact = \"unit\", argument = \"avahi-daemon.service\", finding_when = { any_line = { 2 = { equals = \"active\" } } }, unset_is = \"clean\" }",
        "{ fact = \"ssh_password_login\", finding_when = { equals = \"enabled\" } }",
        "fix.step",
    );
    assert!(matches!(error, FormatError::StepMismatch(_)));
    // Every other step type takes no unit entry.
    let text = with(
        SSHD_SET_AREA,
        "setting = \"maxsessions-10\"",
        "setting = \"maxsessions-10\", unit = \"avahi\"",
    );
    let error = area_refused("ssh", &text, &["ssh", "ssh-max-sessions", "fix.unit"]);
    assert!(matches!(error, FormatError::BadParameter(_)));
}

/// An area file of accounts with one reversible check, whose fix the helper does not perform yet.
fn account_step_area(read: &str, fix: &str) -> String {
    format!(
        "[[check]]\nid = \"c\"\narea = \"accounts\"\ntitle = \"A check\"\nclass = \"reversible\"\n\
         exposure = \"hardening\"\ndistributions = [\"debian 13\"]\nprofiles = [\"strict\"]\n\
         advice = \"Some advice.\"\nread = [{{ {read} }}]\nfix = {{ {fix} }}\n"
    )
}

/// The refusal of a plan for a finding of the one check of the area.
fn no_plan(text: &str) -> Option<checks::NoPlan> {
    let library = Library::parse_area("accounts", text).unwrap();
    let check = library.check("c").unwrap();
    assert_eq!(check.class(), Class::Reversible);
    check.no_plan()
}

#[test]
fn area_fix_config_set() {
    let read = "fact = \"config_value\", argument = \"login_defs PASS_MAX_DAYS\", finding_when = { int_above = 365 }, unset_is = \"finding\"";
    let setting = |text: &str| format!("step = \"config_set\", setting = \"{text}\"");
    let good = account_step_area(read, &setting("login_defs PASS_MAX_DAYS-365"));
    assert_eq!(no_plan(&good), Some(checks::NoPlan::NotYetAvailable));
    let library = Library::parse_area("accounts", &good).unwrap();
    let check = library.check("c").unwrap();
    assert_eq!(check.setting(), Some("login_defs PASS_MAX_DAYS-365"));

    for (fix, key, message) in [
        (
            "step = \"config_set\"".to_string(),
            "fix.setting",
            "needs a setting",
        ),
        (setting(""), "fix.setting", "is not a setting of config_set"),
        // One word, or a third one.
        (
            setting("PASS_MAX_DAYS-365"),
            "fix.setting",
            "is not a setting of config_set",
        ),
        (
            setting("login_defs PASS_MAX_DAYS-365 x"),
            "fix.setting",
            "is not a setting of config_set",
        ),
        (
            setting("login_defs  PASS_MAX_DAYS-365"),
            "fix.setting",
            "is not a setting of config_set",
        ),
        // Not in the table: another value, another file.
        (
            setting("login_defs PASS_MAX_DAYS-366"),
            "fix.setting",
            "is not a setting of config_set",
        ),
        (
            setting("faillock PASS_MAX_DAYS-365"),
            "fix.setting",
            "is not a setting of config_set",
        ),
        // A key that the check does not read.
        (
            setting("login_defs PASS_MIN_DAYS-1"),
            "fix.setting",
            "does not read login_defs PASS_MIN_DAYS",
        ),
        (
            format!(
                "{}, allowed = \"10.0.0.0/8\"",
                setting("login_defs PASS_MAX_DAYS-365")
            ),
            "fix.allowed",
            "",
        ),
    ] {
        let error = area_refused(
            "accounts",
            &account_step_area(read, &fix),
            &["accounts", "c", key, message],
        );
        assert!(matches!(error, FormatError::BadParameter(_)), "{fix}");
    }
    let other = "fact = \"accounts\", finding_when = { duplicate_field = 1 }";
    let text = account_step_area(other, &setting("login_defs PASS_MAX_DAYS-365"));
    let error = area_refused("accounts", &text, &["c", "fix.step", "config_value"]);
    assert!(matches!(error, FormatError::StepMismatch(_)));
}

#[test]
fn area_fix_of_the_account_steps() {
    let read = "fact = \"accounts\", finding_when = { any_line = { 5 = { equals = \"empty\" } } }";
    let other = "fact = \"groups\", finding_when = { duplicate_field = 1 }";
    for step in ["account_lock_empty", "account_nologin"] {
        let fix = format!("step = \"{step}\"");
        assert_eq!(
            no_plan(&account_step_area(read, &fix)),
            Some(checks::NoPlan::NotYetAvailable),
            "{step}"
        );
        let text = account_step_area(other, &fix);
        let error = area_refused("accounts", &text, &["c", "fix.step", "accounts"]);
        assert!(matches!(error, FormatError::StepMismatch(_)), "{step}");
        for (more, key) in [
            ("setting = \"login_defs PASS_MAX_DAYS-365\"", "fix.setting"),
            ("allowed = \"10.0.0.0/8\"", "fix.allowed"),
        ] {
            let text = account_step_area(read, &format!("{fix}, {more}"));
            let error = area_refused("accounts", &text, &["c", key]);
            assert!(
                matches!(error, FormatError::BadParameter(_)),
                "{step} {more}"
            );
        }
    }
}

/// An area file can name `file_restrict` with its key `path` and `glob_restrict` with its key
/// `glob`, which the helper does not perform yet.
#[test]
fn area_fix_file_restrict_and_glob_restrict() {
    let area = |fact: &str, fix: &str| {
        format!(
            "[[check]]\nid = \"c\"\narea = \"files\"\ntitle = \"A check\"\nclass = \"reversible\"\n\
             exposure = \"hardening\"\ndistributions = [\"debian 13\"]\nprofiles = [\"strict\"]\n\
             advice = \"Some advice.\"\nread = [{{ fact = {fact}, finding_when = {{ not_equals = \"absent\" }}, \
             unset_is = \"clean\" }}]\nfix = {{ {fix} }}\n"
        )
    };
    let passwd = "\"file_meta\", argument = \"passwd\"";
    let bin_dirs = "\"glob_meta\", argument = \"bin_dirs\"";
    for (fact, fix) in [
        (passwd, "step = \"file_restrict\", path = \"passwd\""),
        (bin_dirs, "step = \"glob_restrict\", glob = \"bin_dirs\""),
    ] {
        let library = Library::parse_area("files", &area(fact, fix)).unwrap();
        let check = library.check("c").unwrap();
        assert_eq!(check.class(), Class::Reversible, "{fix}");
        assert!(!check.step_is_performed(), "{fix}");
    }
    for (fact, fix, key, text) in [
        (
            passwd,
            "step = \"file_restrict\"",
            "fix.path",
            "needs a path",
        ),
        (
            bin_dirs,
            "step = \"glob_restrict\"",
            "fix.glob",
            "needs a glob",
        ),
        // No entry of the step's table.
        (
            passwd,
            "step = \"file_restrict\", path = \"/etc/passwd\"",
            "fix.path",
            "is not a path of file_restrict",
        ),
        // The fact reads at_allow, and the step does not take it.
        (
            "\"file_meta\", argument = \"at_allow\"",
            "step = \"file_restrict\", path = \"at_allow\"",
            "fix.path",
            "is not a path of file_restrict",
        ),
        (
            bin_dirs,
            "step = \"glob_restrict\", glob = \"passwd\"",
            "fix.glob",
            "is not a glob of glob_restrict",
        ),
        // An entry that the check does not read.
        (
            passwd,
            "step = \"file_restrict\", path = \"shadow\"",
            "fix.path",
            "the check does not read shadow",
        ),
        (
            bin_dirs,
            "step = \"glob_restrict\", glob = \"lib_dirs\"",
            "fix.glob",
            "the check does not read lib_dirs",
        ),
        // The key of another step.
        (
            passwd,
            "step = \"file_restrict\", path = \"passwd\", glob = \"bin_dirs\"",
            "fix.glob",
            "file_restrict takes no glob",
        ),
        (
            bin_dirs,
            "step = \"glob_restrict\", glob = \"bin_dirs\", path = \"passwd\"",
            "fix.path",
            "glob_restrict takes no path",
        ),
        (
            passwd,
            "step = \"file_restrict\", path = \"passwd\", setting = \"maxsessions-10\"",
            "fix.setting",
            "file_restrict takes no setting",
        ),
        (
            passwd,
            "step = \"file_restrict\", path = \"passwd\", allowed = \"10.0.0.0/8\"",
            "fix.allowed",
            "file_restrict takes no allowed addresses",
        ),
    ] {
        let error = area_refused("files", &area(fact, fix), &["files", "c", key, text]);
        assert!(matches!(error, FormatError::BadParameter(_)), "{fix}");
    }
    // A step whose fact the check does not read.
    let text = area(bin_dirs, "step = \"file_restrict\", path = \"passwd\"");
    let error = area_refused("files", &text, &["c", "fix.step", "file_meta"]);
    assert!(matches!(error, FormatError::StepMismatch(_)));
    // Another step type takes no path.
    let text = with(
        SSH_AREA,
        "step = \"ssh_disable_password_login\"",
        "step = \"ssh_disable_password_login\", path = \"passwd\"",
    );
    let error = area_refused("ssh", &text, &["ssh", "ssh-password-login", "fix.path"]);
    assert!(matches!(error, FormatError::BadParameter(_)));
}

/// An area file can name `sudo_default_set` with its key `setting`, which the helper does not
/// perform yet.
#[test]
fn area_fix_sudo_default_set() {
    let area = |read: &str, fix: &str| {
        format!(
            "[[check]]\nid = \"c\"\narea = \"sudo\"\ntitle = \"A check\"\nclass = \"reversible\"\n\
             exposure = \"hardening\"\ndistributions = [\"debian 13\"]\nprofiles = [\"strict\"]\n\
             advice = \"Some advice.\"\nread = [{{ {read}, unset_is = \"clean\" }}]\n\
             fix = {{ {fix} }}\n"
        )
    };
    let defaults =
        "fact = \"sudo_defaults\", finding_when = { any_line = { 1 = { equals = \"!use_pty\" } } }";
    let good = "step = \"sudo_default_set\", setting = \"use_pty\"";
    let library = Library::parse_area("sudo", &area(defaults, good)).unwrap();
    let check = library.check("c").unwrap();
    assert_eq!(check.setting(), Some("use_pty"));
    assert!(!check.step_is_performed());
    for (fix, key, text) in [
        (
            "step = \"sudo_default_set\"".to_string(),
            "fix.setting",
            "needs a setting",
        ),
        (
            "step = \"sudo_default_set\", setting = \"\"".to_string(),
            "fix.setting",
            "is not a setting of sudo_default_set",
        ),
        // A setting of another step.
        (
            "step = \"sudo_default_set\", setting = \"maxsessions-10\"".to_string(),
            "fix.setting",
            "is not a setting of sudo_default_set",
        ),
        (
            format!("{good}, path = \"sudoers\""),
            "fix.path",
            "sudo_default_set takes no path",
        ),
        (
            format!("{good}, glob = \"sudoers_d\""),
            "fix.glob",
            "sudo_default_set takes no glob",
        ),
        (
            format!("{good}, allowed = \"10.0.0.0/8\""),
            "fix.allowed",
            "sudo_default_set takes no allowed addresses",
        ),
    ] {
        let error = area_refused("sudo", &area(defaults, &fix), &["sudo", "c", key, text]);
        assert!(matches!(error, FormatError::BadParameter(_)), "{fix}");
    }
    // A check that does not read the fact of the step.
    let file =
        "fact = \"file_meta\", argument = \"sudoers\", finding_when = { not_equals = \"absent\" }";
    let error = area_refused(
        "sudo",
        &area(file, good),
        &["c", "fix.step", "sudo_defaults"],
    );
    assert!(matches!(error, FormatError::StepMismatch(_)));
}

/// `audit_rules_add` names a set of rules, and the check reads the rules of it that the kernel holds
/// now. The step takes no `allowed`.
#[test]
fn area_fix_of_the_audit_rules() {
    let area = |fact: &str, fix: &str| {
        format!(
            "[[check]]\nid = \"c\"\narea = \"audit\"\ntitle = \"A check\"\nclass = \"reversible\"\n\
             exposure = \"detection\"\ndistributions = [\"debian 13\"]\nprofiles = [\"strict\"]\n\
             advice = \"Some advice.\"\n\
             read = [{{ fact = \"{fact}\", argument = \"cron\", finding_when = {{ not_equals = \"complete\" }} }}]\n\
             fix = {{ step = \"audit_rules_add\"{fix} }}\n"
        )
    };
    let cron = ", ruleset = \"cron\"";
    Library::parse_area("audit", &area("audit_ruleset", cron)).unwrap();
    let refused = |fact, fix: &str, key, text| {
        area_refused("audit", &area(fact, fix), &["audit", "c", key, text])
    };
    let error = refused("audit_ruleset", "", "fix.ruleset", "needs a ruleset");
    assert!(matches!(error, FormatError::BadParameter(_)));
    let error = refused(
        "audit_ruleset_persisted",
        cron,
        "fix.step",
        "needs a read of audit_ruleset",
    );
    assert!(matches!(error, FormatError::StepMismatch(_)));
    let allowed = format!("{cron}, allowed = \"10.0.0.0/8\"");
    let error = refused(
        "audit_ruleset",
        &allowed,
        "fix.allowed",
        "audit_rules_add takes no allowed addresses",
    );
    assert!(matches!(error, FormatError::BadParameter(_)));
}

/// `sysctl_set` names a setting whose key the check reads, `kmod_disable` a module that it reads, and
/// `config_set` for the file `limits` an item of the fact `limits`. The helper performs none of
/// them yet.
#[test]
fn area_fix_of_the_kernel_steps() {
    let area = |read: &str, fix: &str| {
        format!(
            "[[check]]\nid = \"c\"\narea = \"sysctl\"\ntitle = \"A check\"\nclass = \"reversible\"\n\
             exposure = \"hardening\"\ndistributions = [\"debian 13\"]\nprofiles = [\"strict\"]\n\
             advice = \"Some advice.\"\nread = [{{ {read} }}]\nfix = {{ step = {fix} }}\n"
        )
    };
    let forward = "fact = \"sysctl\", argument = \"net.ipv4.ip_forward\", finding_when = { not_equals = \"0\" }, unset_is = \"finding\"";
    let kmod = |module: &str| {
        format!(
            "fact = \"kmod\", argument = \"{module}\", finding_when = {{ any_line = {{ 1 = {{ equals = \"loaded\" }} }} }}"
        )
    };
    let (usb, dccp) = (kmod("usb-storage"), kmod("dccp"));
    let (usb, dccp) = (usb.as_str(), dccp.as_str());
    let limits = |item: &str| {
        format!(
            "fact = \"limits\", argument = \"{item}\", finding_when = {{ not_equals = \"0\" }}, unset_is = \"finding\""
        )
    };
    let (core, logins) = (limits("core"), limits("maxlogins"));
    let (core, logins) = (core.as_str(), logins.as_str());
    let login_defs = "fact = \"config_value\", argument = \"login_defs UMASK\", finding_when = { equals = \"0\" }, unset_is = \"finding\"";

    for (read, fix) in [
        (
            forward,
            "\"sysctl_set\", setting = \"net.ipv4.ip_forward-0\"",
        ),
        (usb, "\"kmod_disable\", module = \"usb-storage\""),
        (core, "\"config_set\", setting = \"limits core-0\""),
        (logins, "\"config_set\", setting = \"limits maxlogins-10\""),
    ] {
        let library = Library::parse_area("sysctl", &area(read, fix)).unwrap();
        let check = library.check("c").unwrap();
        assert_eq!(check.no_plan(), Some(checks::NoPlan::NotYetAvailable));
    }
    for (read, fix, key, text) in [
        (forward, "\"sysctl_set\"", "fix.setting", "needs a setting"),
        (
            forward,
            "\"sysctl_set\", setting = \"net.ipv4.ip_forward-1\"",
            "fix.setting",
            "is not a setting of sysctl_set",
        ),
        (
            forward,
            "\"sysctl_set\", setting = \"net.ipv4.tcp_syncookies-1\"",
            "fix.setting",
            "does not read net.ipv4.tcp_syncookies",
        ),
        (
            forward,
            "\"sysctl_set\", setting = \"net.ipv4.ip_forward-0\", module = \"dccp\"",
            "fix.module",
            "sysctl_set takes no module",
        ),
        (usb, "\"kmod_disable\"", "fix.module", "needs a module"),
        (
            usb,
            "\"kmod_disable\", module = \"usb\"",
            "fix.module",
            "is not a module of kmod_disable",
        ),
        (
            dccp,
            "\"kmod_disable\", module = \"usb-storage\"",
            "fix.module",
            "the check does not read usb-storage",
        ),
        (
            logins,
            "\"config_set\", setting = \"limits core-0\"",
            "fix.setting",
            "does not read core",
        ),
    ] {
        let error = area_refused("sysctl", &area(read, fix), &["sysctl", "c", key, text]);
        assert!(matches!(error, FormatError::BadParameter(_)), "{fix}");
    }
    // A read of another fact does not serve the step.
    for (read, fix, fact) in [
        (
            usb,
            "\"sysctl_set\", setting = \"net.ipv4.ip_forward-0\"",
            "sysctl",
        ),
        (
            login_defs,
            "\"config_set\", setting = \"limits core-0\"",
            "limits",
        ),
        (
            core,
            "\"config_set\", setting = \"login_defs UMASK-027\"",
            "config_value",
        ),
    ] {
        let error = area_refused("sysctl", &area(read, fix), &["c", "fix.step", fact]);
        assert!(matches!(error, FormatError::StepMismatch(_)), "{fix}");
    }
}

/// `service_enable` names an entry of `units_enable` whose unit the check reads. The helper does not
/// perform it yet.
#[test]
fn area_fix_service_enable() {
    let area = |unit: &str, fix: &str| {
        format!(
            "[[check]]\nid = \"c\"\narea = \"cron\"\ntitle = \"A check\"\nclass = \"reversible\"\n\
             exposure = \"hardening\"\ndistributions = [\"debian 13\"]\nprofiles = [\"strict\"]\n\
             advice = \"Some advice.\"\nread = [{{ fact = \"unit\", argument = \"{unit}\", \
             finding_when = {{ not_equals = \"enabled active\" }}, unset_is = \"clean\" }}]\n\
             fix = {{ step = \"service_enable\"{fix} }}\n"
        )
    };
    let (service, timer) = ("cron.service", "dailyaidecheck.timer");
    for (unit, entry) in [
        (service, "cron"),
        ("rsyslog.service", "rsyslog"),
        (timer, "aide-timer"),
        ("logrotate.timer", "logrotate-timer"),
    ] {
        let text = area(unit, &format!(", unit = \"{entry}\""));
        let library = Library::parse_area("cron", &text).unwrap();
        let check = library.check("c").unwrap();
        assert_eq!(check.unit(), Some(entry));
        assert!(!check.step_is_performed(), "{entry}");
    }
    for (unit, fix, key, message) in [
        (service, "", "fix.unit", "service_enable needs a unit entry"),
        // Not in the table: a unit name, and an entry of units_disable.
        (
            service,
            ", unit = \"cron.service\"",
            "fix.unit",
            "is not an entry of units_enable",
        ),
        (
            service,
            ", unit = \"avahi\"",
            "fix.unit",
            "is not an entry of units_enable",
        ),
        // An entry whose unit the check does not read.
        (
            service,
            ", unit = \"auditd\"",
            "fix.unit",
            "does not read the unit of",
        ),
        (
            service,
            ", unit = \"aide-timer\"",
            "fix.unit",
            "does not read the unit of",
        ),
        (
            timer,
            ", unit = \"cron\"",
            "fix.unit",
            "does not read the unit of",
        ),
        // A timer that another entry stands for.
        (
            "logrotate.timer",
            ", unit = \"aide-timer\"",
            "fix.unit",
            "does not read the unit of",
        ),
        // The key of another step.
        (
            service,
            ", unit = \"cron\", path = \"cron_d\"",
            "fix.path",
            "takes no path",
        ),
        (
            service,
            ", unit = \"cron\", setting = \"maxsessions-10\"",
            "fix.setting",
            "",
        ),
        (
            service,
            ", unit = \"cron\", allowed = \"10.0.0.0/8\"",
            "fix.allowed",
            "",
        ),
    ] {
        let error = area_refused("cron", &area(unit, fix), &["cron", "c", key, message]);
        assert!(matches!(error, FormatError::BadParameter(_)), "{unit}{fix}");
    }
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
fn area_refs() {
    let marked = |keys: &str| {
        with(
            SSH_AREA,
            "advice = \"Confirm",
            &format!("{keys}\nadvice = \"Confirm"),
        )
    };
    let refs = |keys: &str| {
        let library = Library::parse_area("ssh", &marked(keys)).unwrap_or_else(|e| panic!("{e}"));
        // A mark is about its own check only.
        assert_eq!(library.check("ssh-password-login").unwrap().refs(), None);
        library
            .check("ssh-no-pending-plan")
            .unwrap()
            .refs()
            .cloned()
    };
    let longest = "r".repeat(200);
    assert_eq!(refs(""), None);
    assert_eq!(refs("refs = \"cis-pending\""), Some(Refs::CisPending));
    for reason in ["r", longest.as_str()] {
        assert_eq!(
            refs(&format!("refs = \"none\"\nrefs_reason = \"{reason}\"")),
            Some(Refs::NoBenchmark {
                reason: reason.to_string()
            })
        );
    }

    let too_long = format!("refs = \"none\"\nrefs_reason = \"{longest}r\"");
    for (keys, key, detail) in [
        ("refs = \"stig\"", "refs: ", "not none or cis-pending"),
        ("refs = \"\"", "refs: ", "not none or cis-pending"),
        ("refs = \"none\"", "refs_reason", "missing"),
        (
            "refs = \"none\"\nrefs_reason = \"\"",
            "refs_reason",
            "1 to 200",
        ),
        (too_long.as_str(), "refs_reason", "1 to 200"),
        (
            "refs = \"none\"\nrefs_reason = \"a\\nb\"",
            "refs_reason",
            "one line",
        ),
        (
            "refs = \"none\"\nrefs_reason = \"a \"",
            "refs_reason",
            "no blank",
        ),
        (
            "refs = \"cis-pending\"\nrefs_reason = \"a\"",
            "refs_reason",
            "takes no reason",
        ),
        ("refs_reason = \"a\"", "refs_reason", "needs refs"),
    ] {
        let names = ["ssh", "ssh-no-pending-plan", key, detail];
        let error = area_refused("ssh", &marked(keys), &names);
        assert!(matches!(error, FormatError::BadRefs(_)), "{keys}");
    }

    // A list is not a mark, and each check carries its own mark.
    let list = area_refused("ssh", &marked("refs = [\"x\"]"), &["refs", "line"]);
    assert!(matches!(list, FormatError::Toml(_)));
    for key in ["refs", "refs_reason"] {
        let defaults = format!("[defaults]\n{key} = \"none\"\n");
        let text = with(SSH_AREA, "[defaults]\n", &defaults);
        let error = area_refused("ssh", &text, &[key, "unknown field"]);
        assert!(matches!(error, FormatError::Toml(_)), "{key}");
    }
}

/// The step type alone gives the health checks of a fix.
#[test]
fn a_check_file_cannot_name_a_health_check() {
    let health = "health = [\"units_unchanged\"]\n";
    for (from, to) in [
        ("[defaults]\n", format!("[defaults]\n{health}")),
        (
            "id = \"ssh-password-login\"\n",
            format!("id = \"ssh-password-login\"\n{health}"),
        ),
        (
            "step = \"ssh_disable_password_login\"",
            "step = \"ssh_disable_password_login\", health = []".to_string(),
        ),
    ] {
        let text = with(SSH_AREA, from, &to);
        assert!(
            matches!(
                area_refused("ssh", &text, &["unknown field", "health"]),
                FormatError::Toml(_)
            ),
            "{to}"
        );
    }
}

#[test]
fn area_explanation() {
    // The four keys as TOML lines, without those that are `None`.
    let keys = |values: [Option<&str>; 4]| -> String {
        ["problem", "problem_one", "means", "why"]
            .iter()
            .zip(values)
            .filter_map(|(key, value)| Some(format!("{key} = \"{}\"\n", value?)))
            .collect()
    };
    let area = |keys: &str| {
        with(
            SSH_AREA,
            "advice = \"Confirm",
            &format!("{keys}advice = \"Confirm"),
        )
    };
    let explanation = |keys: &str| {
        let library = Library::parse_area("ssh", &area(keys)).unwrap_or_else(|e| panic!("{e}"));
        // An explanation is about its own check only.
        let other = library.check("ssh-password-login").unwrap();
        assert_eq!(other.explanation(), None);
        let check = library.check("ssh-no-pending-plan").unwrap();
        check.explanation().cloned()
    };
    assert_eq!(explanation(""), None);
    // The limits count characters, so a letter of two bytes counts once.
    let long = |n: usize| "é".repeat(n);
    let (short_text, long_text) = (long(60), long(300));
    let one = format!("{}{{item}}", long(54));
    for problem_one in [None, Some(one.as_str())] {
        let text = keys([
            Some(&short_text),
            problem_one,
            Some(&long_text),
            Some(&long_text),
        ]);
        assert_eq!(
            explanation(&text),
            Some(Explanation {
                problem: short_text.clone(),
                problem_one: problem_one.map(str::to_string),
                means: long_text.clone(),
                why: long_text.clone(),
            })
        );
    }

    let refused = |values: [Option<&str>; 4], key: &str, detail: &str| {
        let names = ["ssh: ssh-no-pending-plan", &format!(": {key}: "), detail];
        let error = area_refused("ssh", &area(&keys(values)), &names);
        assert!(
            matches!(error, FormatError::BadExplanation(_)),
            "{values:?}"
        );
    };
    let good = [Some("P"), Some("P {item}"), Some("M"), Some("W")];
    assert!(explanation(&keys(good)).is_some());
    let (over_60, over_300) = (long(61), long(301));
    let one_over = format!("{}{{item}}", long(55));
    for (i, key, over, limit) in [
        (0, "problem", &over_60, "1 to 60"),
        (1, "problem_one", &one_over, "1 to 60"),
        (2, "means", &over_300, "1 to 300"),
        (3, "why", &over_300, "1 to 300"),
    ] {
        for bad in ["", over.as_str(), "a\\nb {item}", " a {item}", "a {item} "] {
            let mut values = good;
            values[i] = Some(bad);
            refused(values, key, limit);
        }
        if key != "problem_one" {
            let mut values = good;
            values[i] = None;
            refused(values, key, "missing");
            for bad in ["a {item}", "a {", "a }"] {
                values[i] = Some(bad);
                refused(values, key, "brace");
            }
        }
    }
    refused([None, Some("P {item}"), None, None], "problem", "missing");
    for (bad, detail) in [
        ("P", "not 0 times"),
        ("{item} {item}", "not 2 times"),
        ("{item} {", "brace"),
    ] {
        refused(
            [good[0], Some(bad), good[2], good[3]],
            "problem_one",
            detail,
        );
    }

    // Each check carries its own explanation.
    for key in ["problem", "problem_one", "means", "why"] {
        let defaults = format!("[defaults]\n{key} = \"a\"\n");
        let text = with(SSH_AREA, "[defaults]\n", &defaults);
        let error = area_refused("ssh", &text, &[key, "unknown field"]);
        assert!(matches!(error, FormatError::Toml(_)), "{key}");
    }
}

#[test]
fn area_unknown_keys() {
    for (from, to, key) in [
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
