// Each test crate that includes this module uses only some of its items, and
// `cargo clippy --all-targets -- -D warnings` fails on the rest, so dead code is allowed here.
#![allow(dead_code)]

//! The refused-input list of the helper, in one place for `refused_input.rs`, `binary.rs` and the
//! case `refused-forced` of `crates/range-test`, so that the three runs cannot drift apart. Each
//! refused case has its words and the reason of the helper's refusal. The accepted cases are
//! split into read-only calls and write calls.

pub mod facts;

use protocol::facts::Fact;

use facts::FactCases;

/// A call that the helper refuses with exit 64, and the reason of its one stderr line, without
/// the prefix.
pub struct Refused {
    pub words: Vec<String>,
    pub reason: String,
}

pub const SSH_STEP: &str = "ssh_disable_password_login";
pub const FW_STEP: &str = "firewall_restrict_port";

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

const PORT: &str = "the port is not valid";
const ADDRESSES: &str = "the list of allowed addresses is not valid";
const ACCOUNT_NAME: &str = "the account name is not valid";
const PLAN_ID: &str = "the plan id is not valid";
const DELAY: &str = "the guard delay is not a number of seconds from 30 to 3600";

/// A plan id of 65 letters, one too long.
pub fn long_id() -> String {
    "a".repeat(65)
}

/// The calls that the helper refuses with exit 64: those of the modes and the steps, then those of
/// each fact.
pub fn refused() -> Vec<Refused> {
    let mut cases = mode_refused();
    cases.extend(facts::all().into_iter().flat_map(|fact| fact.refused));
    cases
}

/// How many of the cases of [`mode_refused`] have each first word. `None` counts the calls with no
/// word or with an unknown mode.
const MODE_COUNTS: [(Option<&str>, usize); 7] = [
    (None, 17),
    (Some("apply"), 222),
    (Some("confirm"), 27),
    (Some("reverse"), 27),
    (Some("inspect"), 13),
    (Some("load-tables"), 1),
    (Some("load-ruleset"), 22),
];

/// Each mode and each fact has the number of cases that this folder states for it, and every fact
/// of the closed list has cases.
pub fn check_counts() {
    let cases = mode_refused();
    let mode = |case: &Refused| {
        let word = case.words.first()?;
        let modes = MODE_COUNTS.iter().filter_map(|(mode, _)| *mode);
        modes.into_iter().find(|mode| mode == word)
    };
    for (counted, want) in MODE_COUNTS {
        let got = cases.iter().filter(|case| mode(case) == counted).count();
        assert_eq!(got, want, "the refused cases of the mode {counted:?}");
    }
    assert_eq!(accepted_write().len(), 17);
    let facts = facts::all();
    for fact in Fact::ALL {
        let of_fact: Vec<&FactCases> = facts.iter().filter(|f| f.fact == *fact).collect();
        let [cases] = of_fact[..] else {
            panic!("{fact:?} has {} entries of cases", of_fact.len());
        };
        let got = (cases.refused.len(), cases.accepted.len());
        let want = (cases.counts.refused, cases.counts.accepted);
        assert_eq!(got, want, "the refused and the accepted cases of {fact:?}");
    }
}

/// The refused cases of the modes and the steps, with those of `inspect` that name no fact.
fn mode_refused() -> Vec<Refused> {
    let mut cases = Vec::new();
    let mut add = |words: &[&str], reason: &str| {
        cases.push(Refused {
            words: owned(words),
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
    for mode in ["confirm", "reverse"] {
        let takes = format!("{mode} takes a kind of fix and one plan id");
        add(&[mode], &takes);
        add(&[mode, "ssh", "p1", "extra"], &takes);
        let kind = "the kind of fix is not ssh, account or firewall";
        add(&[mode, "check", "p1"], kind);
        add(&[mode, "firewall", "a/b"], PLAN_ID);
    }

    // Shell metacharacters in each parameter position: appended to a valid word, and a leading -.
    for meta in METAS {
        let m = |word: &str| with_meta(word, meta);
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
    }

    // The words behind `apply cancel` have the checks of `apply`.
    add(&["cancel", SSH_STEP, "p1"], "unknown mode");
    add(&["apply", "cancel"], "apply needs a step type");
    for words in [
        &["cancel", SSH_STEP, "p1"][..],
        &["unknown_step", "p1"],
        &["p1"],
        &["", "p1"],
    ] {
        add(&[&["apply", "cancel"], words].concat(), "unknown step type");
    }
    add(&["apply", "Cancel", SSH_STEP, "p1"], "unknown step type");
    add(&["apply", "cancel", SSH_STEP], &count(SSH_STEP, 0));
    add(
        &["apply", "cancel", SSH_STEP, "p1", "300", "extra"],
        &count(SSH_STEP, 0),
    );
    add(
        &["apply", "cancel", "account_lock", "admin"],
        &count("account_lock", 1),
    );
    add(
        &["apply", "cancel", "account_lock", "root", "p1"],
        "the account root may not be locked",
    );
    add(&["apply", "cancel", FW_STEP, "0", "10.0.0.1", "p1"], PORT);
    add(&["apply", "cancel", FW_STEP, "22", "any", "p1"], ADDRESSES);
    add(&["apply", "cancel", SSH_STEP, "a/b"], PLAN_ID);
    add(&["apply", "cancel", SSH_STEP, "300"], PLAN_ID);
    add(&["apply", "cancel", SSH_STEP, "p1", "29"], DELAY);
    add(&["apply", "cancel", SSH_STEP, "p1;id"], PLAN_ID);

    // `inspect` with no fact of the closed list.
    add(&["inspect"], "inspect needs a fact");
    add(&["inspect", "unknown_fact"], "unknown fact");

    // The mode of the boot unit.
    add(&["load-tables", "x"], "load-tables takes no argument");

    // The mode of the drop-in of nftables.service, which names the file in an `include` line.
    let takes = "load-ruleset takes the path of a file or none";
    add(&["load-ruleset"], takes);
    add(&["load-ruleset", "/etc/nftables.conf", "x"], takes);
    let path = "the path of the ruleset file is not valid";
    for meta in METAS {
        add(
            &["load-ruleset", &with_meta("/etc/nftables.conf", meta)],
            path,
        );
    }
    for word in [
        "",
        "None",
        "etc/nftables.conf",
        "/etc/*.nft",
        "/etc/[a].nft",
        "/etc/a?.nft",
        "/etc/a\"b",
        "/etc/a\nb",
        &format!("/{}", "a".repeat(255)),
    ] {
        add(&["load-ruleset", word], path);
    }

    cases
}

/// The word with the metacharacters behind it, or with a leading `-` for `None`.
fn with_meta(word: &str, meta: Option<&str>) -> String {
    match meta {
        Some(meta) => format!("{word}{meta}"),
        None => format!("-{word}"),
    }
}

fn owned(words: &[&str]) -> Vec<String> {
    words.iter().map(|w| w.to_string()).collect()
}

/// The accepted read-only calls: calls of every fact that the helper reads, with valid arguments at
/// their edges. Each exits 0 or 1 wherever it runs, never 64.
pub fn accepted_read_only() -> Vec<Vec<String>> {
    let facts = facts::all().into_iter();
    facts.flat_map(|fact| fact.accepted).collect()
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
        owned(&["confirm", "ssh", "_p1"]),
        // The number of the words says that this is a plan id and no kind.
        owned(&["reverse", "ssh"]),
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
        owned(&["apply", "cancel", SSH_STEP, "p1"]),
        owned(&["apply", "cancel", "account_lock", "admin", "p1", "300"]),
        owned(&["apply", "cancel", FW_STEP, "22", "10.0.0.1,::1", "p1"]),
    ]
}
