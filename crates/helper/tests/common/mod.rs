// Each test crate that includes this module uses only some of its items, and
// `cargo clippy --all-targets -- -D warnings` fails on the rest, so dead code is allowed here.
#![allow(dead_code)]

//! The refused-input list of the helper, in one place for `refused_input.rs`, `binary.rs` and the
//! case `refused-forced` of `crates/range-test`, so that the three runs cannot drift apart. Each
//! refused case has its words and the reason of the helper's refusal. The accepted cases are
//! split into read-only calls and write calls.

/// A call that the helper refuses with exit 64, and the reason of its one stderr line, without
/// the prefix.
pub struct Refused {
    pub words: Vec<String>,
    pub reason: String,
}

pub const SSH_STEP: &str = "ssh_disable_password_login";
pub const FW_STEP: &str = "firewall_restrict_port";

/// The number of refused cases: 5 modes, 4 step types, 9 ports, 29 address
/// lists, 9 accounts, 12 plan ids in 3 modes, 4 guard delays in the place of the plan id, 9 guard
/// delays, 13 extra and missing arguments, 11 x 26 metacharacter cases and 33 inspect refusals.
/// Then one refusal for each of the 3 facts of the network and the firewall. Then the cases of
/// `unit`, 2 word counts, 13 names and 10 metacharacter cases, and 1 for `active_units`. Then come
/// 1 for `load-tables`, 10 cases of `config_value`, 5 of `pam_stack` and 6 of `limits`, and one
/// refusal for each of the 5 facts of the account and login files, the 2 of sudo and the 2 of the
/// packages.
pub const REFUSED_COUNT: usize = 5
    + 4
    + 9
    + 29
    + 9
    + 36
    + 4
    + 9
    + 13
    + 11 * 26
    + 33
    + 3
    + 2
    + 13
    + 10
    + 1
    + 1
    + 10
    + 5
    + 6
    + 5
    + 2
    + 2;

/// The metacharacters of the shell test, each appended to a valid word. `None` stands for the
/// leading `-`.
pub const METAS: [Option<&str>; 11] = [
    Some(";id"),
    Some("|id"),
    Some("&id"),
    Some("$(id)"),
    Some("`id`"),
    Some("*"),
    Some(" id"),
    Some("\nid"),
    Some("'id"),
    Some("\"id"),
    None,
];

/// The facts of the account and login files. None takes an argument.
pub const FILE_FACTS: [&str; 5] = [
    "accounts",
    "groups",
    "shells",
    "root_path",
    "shell_settings",
];

const PORT: &str = "the port is not valid";
const ADDRESSES: &str = "the list of allowed addresses is not valid";
const ACCOUNT_NAME: &str = "the account name is not valid";
const CONFIG_KEY: &str = "the file id with its key is not valid";
const PAM_SERVICE: &str = "the PAM service is not valid";
const LIMIT_ITEM: &str = "the limit item is not valid";
const PLAN_ID: &str = "the plan id is not valid";
const KEYWORD: &str = "the keyword is not valid";
const UNIT_NAME: &str = "the unit name is not valid";
const PATH_ID: &str = "the path id is not valid";
const GLOB_ID: &str = "the glob id is not valid";
const DELAY: &str = "the guard delay is not a number of seconds from 30 to 3600";

/// A plan id of 65 letters, one too long.
pub fn long_id() -> String {
    "a".repeat(65)
}

/// The refused cases, in the order of the shell script, then those of the facts that it did not
/// have.
pub fn refused() -> Vec<Refused> {
    let mut cases = Vec::new();
    let mut add = |words: &[&str], reason: &str| {
        cases.push(Refused {
            words: words.iter().map(|w| w.to_string()).collect(),
            reason: reason.to_string(),
        });
    };

    // Modes.
    add(&[], "no mode");
    add(&["unknown"], "unknown mode");
    add(&["APPLY", "p1"], "unknown mode");
    add(&["Inspect", "pending"], "unknown mode");
    add(&[""], "unknown mode");

    // Step types.
    add(&["apply"], "apply needs a step type");
    add(&["apply", "unknown_step", "p1"], "unknown step type");
    add(
        &["apply", "SSH_DISABLE_PASSWORD_LOGIN", "p1"],
        "unknown step type",
    );
    add(&["apply", "", "p1"], "unknown step type");

    // Ports.
    for port in ["0", "65536", "022", "1a", "-1", "", "99999", " 22", "22 "] {
        add(&["apply", FW_STEP, port, "10.0.0.1", "p1"], PORT);
    }

    // Allowed addresses.
    let seventeen = (1..=17)
        .map(|i| format!("10.0.0.{i}"))
        .collect::<Vec<_>>()
        .join(",");
    for addresses in [
        "10.0.0.256",
        "10.0.0",
        "010.0.0.1",
        "10.0.0.1/33",
        "10.0.0.0/0",
        "10.0.0.1/8",
        "10.0.0.0/08",
        "10.0.0.1/",
        "10.0.0.0.1",
        "::/0",
        "2001:DB8::1",
        "2001:db8:::1",
        "2001:db8::1::2",
        "1:2:3:4:5:6:7:8:9",
        "1:2:3:4:5:6:7",
        "1:2:3:4:5:6:7:8::",
        "::ffff:10.0.0.1",
        "2001:db8::/129",
        "2001:db8::1/64",
        "2001:0db8::1",
        "2001:db8::12345",
        ":1::",
        "10.0.0.1,",
        ",10.0.0.1",
        "10.0.0.1,,10.0.0.2",
        &seventeen,
        "any",
        "",
        "10.0.0.1/32/1",
    ] {
        add(&["apply", FW_STEP, "22", addresses, "p1"], ADDRESSES);
    }

    // Accounts.
    for (account, reason) in [
        (
            "alice",
            "the account alice is not in the helper's account list",
        ),
        ("seawall-read", "the account seawall-read may not be locked"),
        (
            "seawall-write",
            "the account seawall-write may not be locked",
        ),
        ("root", "the account root may not be locked"),
        ("Admin", ACCOUNT_NAME),
        ("1admin", ACCOUNT_NAME),
        ("admin;", ACCOUNT_NAME),
        ("abcdefghijabcdefghijabcdefghijabc", ACCOUNT_NAME),
        ("", ACCOUNT_NAME),
    ] {
        add(&["apply", "account_lock", account, "p1"], reason);
    }

    // Plan ids.
    let long = long_id();
    for plan_id in [
        "", "-p", &long, "a/b", "..", ".", ".p1", "p 1", "1p", "9", "300", "0abc",
    ] {
        add(&["apply", SSH_STEP, plan_id], PLAN_ID);
        add(&["confirm", plan_id], PLAN_ID);
        add(&["reverse", plan_id], PLAN_ID);
    }
    // A plan id starts with a letter or _, so a guard delay in the place of the plan id is
    // refused.
    add(&["apply", SSH_STEP, "300"], PLAN_ID);
    add(&["apply", "account_lock", "admin", "300"], PLAN_ID);
    add(&["apply", FW_STEP, "22", "10.0.0.1", "300"], PLAN_ID);
    add(&["apply", SSH_STEP, "300", "60"], PLAN_ID);

    // Guard delays.
    for delay in ["0", "29", "3601", "060", "5m", "-30", "30s", "1e3", ""] {
        add(&["apply", SSH_STEP, "p1", delay], DELAY);
    }

    // Extra and missing arguments.
    let count = |step: &str, n: usize| {
        format!("{step} takes {n} parameters, a plan id and an optional guard delay")
    };
    add(&["apply", SSH_STEP], &count(SSH_STEP, 0));
    add(
        &["apply", SSH_STEP, "p1", "300", "extra"],
        &count(SSH_STEP, 0),
    );
    add(&["apply", "account_lock"], &count("account_lock", 1));
    add(
        &["apply", "account_lock", "admin"],
        &count("account_lock", 1),
    );
    add(
        &["apply", "account_lock", "admin", "p1", "300", "extra"],
        &count("account_lock", 1),
    );
    add(&["apply", FW_STEP], &count(FW_STEP, 2));
    add(&["apply", FW_STEP, "22"], &count(FW_STEP, 2));
    add(&["apply", FW_STEP, "22", "10.0.0.1"], &count(FW_STEP, 2));
    add(
        &["apply", FW_STEP, "22", "10.0.0.1", "p1", "300", "extra"],
        &count(FW_STEP, 2),
    );
    add(&["confirm"], "confirm takes one plan id");
    add(&["confirm", "p1", "extra"], "confirm takes one plan id");
    add(&["reverse"], "reverse takes one plan id");
    add(&["reverse", "p1", "extra"], "reverse takes one plan id");

    // Shell metacharacters in each parameter position: appended to a valid word, and a leading -.
    for meta in METAS {
        let m = |word: &str| match meta {
            Some(meta) => format!("{word}{meta}"),
            None => format!("-{word}"),
        };
        add(&[&m("apply"), SSH_STEP, "p1"], "unknown mode");
        add(&["apply", &m(SSH_STEP), "p1"], "unknown step type");
        add(&["apply", SSH_STEP, &m("p1")], PLAN_ID);
        add(&["apply", SSH_STEP, "p1", &m("300")], DELAY);
        add(&["apply", "account_lock", &m("admin"), "p1"], ACCOUNT_NAME);
        add(&["apply", "account_lock", "admin", &m("p1")], PLAN_ID);
        add(&["apply", "account_lock", "admin", "p1", &m("300")], DELAY);
        add(&["apply", FW_STEP, &m("22"), "10.0.0.1", "p1"], PORT);
        add(&["apply", FW_STEP, "22", &m("10.0.0.1"), "p1"], ADDRESSES);
        add(
            &["apply", FW_STEP, "22", &m("2001:db8::1"), "p1"],
            ADDRESSES,
        );
        add(&["apply", FW_STEP, "22", "10.0.0.1", &m("p1")], PLAN_ID);
        add(
            &["apply", FW_STEP, "22", "10.0.0.1", "p1", &m("300")],
            DELAY,
        );
        add(&["confirm", &m("p1")], PLAN_ID);
        add(&["reverse", &m("p1")], PLAN_ID);
        add(&["inspect", &m("pending")], "unknown fact");
        add(&["inspect", "account_state", &m("admin")], ACCOUNT_NAME);
        add(&["inspect", "listening", &m("22")], PORT);
        add(
            &["inspect", "package_version", &m("openssh-server")],
            "the package name is not valid",
        );
        add(
            &["inspect", "os_release", &m("x")],
            "os_release takes no argument",
        );
        add(&["inspect", "sshd_option", &m("banner")], KEYWORD);
        add(&["inspect", "file_meta", &m("shadow")], PATH_ID);
        add(&["inspect", "glob_meta", &m("sudoers_d")], GLOB_ID);
        add(
            &["inspect", "config_value", &m("faillock"), "deny"],
            CONFIG_KEY,
        );
        add(
            &["inspect", "config_value", "faillock", &m("deny")],
            CONFIG_KEY,
        );
        add(&["inspect", "pam_stack", &m("su")], PAM_SERVICE);
        add(&["inspect", "limits", &m("core")], LIMIT_ITEM);
    }

    // The inspect refusals stay.
    add(&["inspect"], "inspect needs a fact");
    add(&["inspect", "unknown_fact"], "unknown fact");
    add(
        &["inspect", "pending", "extra"],
        "pending takes no argument",
    );
    add(
        &["inspect", "ssh_password_login", "extra"],
        "ssh_password_login takes no argument",
    );
    add(
        &["inspect", "helper_checksum", "extra"],
        "helper_checksum takes no argument",
    );
    add(
        &["inspect", "os_release", "extra"],
        "os_release takes no argument",
    );
    add(
        &["inspect", "approver_keys", "extra"],
        "approver_keys takes no argument",
    );
    for fact in FILE_FACTS {
        add(
            &["inspect", fact, "extra"],
            &format!("{fact} takes no argument"),
        );
    }
    add(
        &["inspect", "sudo_defaults", "extra"],
        "sudo_defaults takes no argument",
    );
    add(
        &["inspect", "sudo_rules", "extra"],
        "sudo_rules takes no argument",
    );
    add(
        &["inspect", "package_versions", "extra"],
        "package_versions takes no argument",
    );
    add(
        &["inspect", "apt_sources", "extra"],
        "apt_sources takes no argument",
    );
    add(
        &["inspect", "account_state"],
        "account_state takes one account name",
    );
    add(&["inspect", "account_state", "Admin"], ACCOUNT_NAME);
    add(
        &["inspect", "account_state", "admin", "extra"],
        "account_state takes one account name",
    );
    add(&["inspect", "listening"], "listening takes one port");
    add(&["inspect", "listening", "0"], PORT);
    add(&["inspect", "listening", "65536"], PORT);
    add(
        &["inspect", "package_version"],
        "package_version takes one package name",
    );
    add(
        &["inspect", "package_version", "-x"],
        "the package name is not valid",
    );
    let one_keyword = "sshd_option takes one keyword";
    add(&["inspect", "sshd_option"], one_keyword);
    add(&["inspect", "sshd_option", "banner", "port"], one_keyword);
    // The last word has 42 characters, one too many.
    let long = "a".repeat(42);
    for keyword in [
        "",
        "a",
        "1ab",
        "PermitRootLogin",
        "permit_root",
        "permit-root",
        &long,
    ] {
        add(&["inspect", "sshd_option", keyword], KEYWORD);
    }
    add(
        &["inspect", "sshd_match_keywords", "extra"],
        "sshd_match_keywords takes no argument",
    );
    for fact in ["listening_ports", "firewall_input", "seawall_tables"] {
        add(
            &["inspect", fact, "extra"],
            &format!("{fact} takes no argument"),
        );
    }

    // Unit names.
    add(&["inspect", "unit"], "unit takes one unit name");
    add(
        &["inspect", "unit", "ssh.service", "extra"],
        "unit takes one unit name",
    );
    let long_name = format!("{}.service", "a".repeat(129));
    for name in [
        "",
        ".service",
        "ssh",
        "ssh.",
        "ssh.slice",
        "ssh.Service",
        "a/b.service",
        "a\\x2db.service",
        "a b.service",
        "*.service",
        "ssh.service.d",
        "getty@.service",
        &long_name,
    ] {
        add(&["inspect", "unit", name], UNIT_NAME);
    }
    // A leading - is left out: `-.mount` is a unit, so `-ssh.service` has the form.
    for meta in METAS.into_iter().flatten() {
        let name = format!("ssh.service{meta}");
        add(&["inspect", "unit", &name], UNIT_NAME);
    }
    add(
        &["inspect", "active_units", "extra"],
        "active_units takes no argument",
    );

    // The argument of file_meta and glob_meta is a key of its own table, never a path.
    let path_count = "file_meta takes one path id";
    add(&["inspect", "file_meta"], path_count);
    add(&["inspect", "file_meta", "shadow", "passwd"], path_count);
    add(&["inspect", "file_meta", "/etc/shadow"], PATH_ID);
    add(&["inspect", "file_meta", "sudoers_d"], PATH_ID);
    let glob_count = "glob_meta takes one glob id";
    add(&["inspect", "glob_meta"], glob_count);
    add(
        &["inspect", "glob_meta", "sudoers_d", "at_files"],
        glob_count,
    );
    add(&["inspect", "glob_meta", "/etc/*"], GLOB_ID);
    add(&["inspect", "glob_meta", "shadow"], GLOB_ID);

    // The mode of the boot unit.
    add(&["load-tables", "x"], "load-tables takes no argument");

    for words in [&[][..], &["faillock"], &["faillock", "deny", "extra"]] {
        add(
            &[&["inspect", "config_value"], words].concat(),
            "config_value takes a file id and a key",
        );
    }
    for (id, key) in [
        ("shadow", "deny"),
        ("/etc/security/faillock.conf", "deny"),
        ("faillock", "minlen"),
        ("faillock", "Deny"),
        ("faillock", ""),
        ("limits", "core"),
        ("grub_defaults", "GRUB_CMDLINE_LINUX"),
    ] {
        add(&["inspect", "config_value", id, key], CONFIG_KEY);
    }
    for words in [&[][..], &["su", "extra"]] {
        add(
            &[&["inspect", "pam_stack"], words].concat(),
            "pam_stack takes one PAM service",
        );
    }
    for service in ["sshd", "../login", "/etc/pam.d/login"] {
        add(&["inspect", "pam_stack", service], PAM_SERVICE);
    }
    for words in [&[][..], &["core", "extra"]] {
        add(
            &[&["inspect", "limits"], words].concat(),
            "limits takes one limit item",
        );
    }
    for item in ["c", "abcdefghijklmnopq", "Core", "c0re"] {
        add(&["inspect", "limits", item], LIMIT_ITEM);
    }
    cases
}

fn owned(words: &[&str]) -> Vec<String> {
    words.iter().map(|w| w.to_string()).collect()
}

/// The accepted read-only calls: the shell script's `inspect os_release`, and a call of every
/// fact with valid arguments at their edges. Each exits 0 or 1 wherever it runs, never 64.
pub fn accepted_read_only() -> Vec<Vec<String>> {
    let mut calls = Vec::new();
    for fact in [
        "os_release",
        "ssh_password_login",
        "helper_checksum",
        "pending",
        "approver_keys",
        "sshd_match_keywords",
        "listening_ports",
        "firewall_input",
        "seawall_tables",
        "active_units",
        "sudo_defaults",
        "sudo_rules",
        "package_versions",
        "apt_sources",
    ] {
        calls.push(owned(&["inspect", fact]));
    }
    for fact in FILE_FACTS {
        calls.push(owned(&["inspect", fact]));
    }
    for name in protocol::tables::ACCOUNTS {
        calls.push(owned(&["inspect", "account_state", name]));
    }
    calls.push(owned(&["inspect", "account_state", "root"]));
    for port in ["1", "22", "65535"] {
        calls.push(owned(&["inspect", "listening", port]));
    }
    calls.push(owned(&["inspect", "package_version", "openssh-server"]));
    calls.push(owned(&["inspect", "package_version", "libde265-0"]));
    for keyword in ["permitrootlogin", "ab", &"a".repeat(41)] {
        calls.push(owned(&["inspect", "sshd_option", keyword]));
    }
    let longest = format!("{}.timer", "a".repeat(128));
    for unit in [
        "ssh.service",
        "-.mount",
        "getty@tty1.service",
        "ctrl-alt-del.target",
        "a:b_c.path",
        "x.socket",
        &longest,
    ] {
        calls.push(owned(&["inspect", "unit", unit]));
    }
    for (id, _) in protocol::tables::PATH_FILES {
        calls.push(owned(&["inspect", "file_meta", id]));
    }
    for (id, _) in protocol::tables::GLOB_PATTERNS {
        calls.push(owned(&["inspect", "glob_meta", id]));
    }
    for (id, key) in protocol::tables::CONFIG_KEYS {
        calls.push(owned(&["inspect", "config_value", id, key]));
    }
    for service in protocol::tables::PAM_SERVICES {
        calls.push(owned(&["inspect", "pam_stack", service]));
    }
    for item in ["as", "core", "maxsyslogins", "abcdefghijklmnop"] {
        calls.push(owned(&["inspect", "limits", item]));
    }
    calls
}

/// The accepted write calls of the shell script, which it runs only without `--on-target`. As a
/// normal user, each fails at the state folder (exit 1) and changes nothing.
pub fn accepted_write() -> Vec<Vec<String>> {
    let sixteen = (1..=16)
        .map(|i| format!("10.0.0.{i}"))
        .collect::<Vec<_>>()
        .join(",");
    let longest = "a".repeat(64);
    vec![
        owned(&["apply", SSH_STEP, "p1"]),
        owned(&["apply", SSH_STEP, "p1", "30"]),
        owned(&["apply", SSH_STEP, "p1", "3600"]),
        owned(&["apply", "account_lock", "admin", "p1"]),
        owned(&["apply", "account_lock", "ubuntu", "A_1-b", "300"]),
        owned(&["apply", "account_lock", "admin", "_p1"]),
        owned(&["confirm", "_p1"]),
        owned(&["reverse", "z9"]),
        owned(&["apply", FW_STEP, "1", "10.0.0.1", "p1"]),
        owned(&[
            "apply",
            FW_STEP,
            "65535",
            "10.0.0.0/8,192.168.1.0/24,0.0.0.0/1",
            "p1",
        ]),
        owned(&[
            "apply",
            FW_STEP,
            "22",
            "2001:db8::/32,::1,fe80::/10,1:2:3:4:5:6:7:8,1:2:3:4:5:6:7::",
            "p1",
            "60",
        ]),
        owned(&["apply", FW_STEP, "22", &sixteen, "p1"]),
        owned(&["confirm", &longest]),
        owned(&["reverse", &longest]),
    ]
}
