//! The refused `inspect` cases of `helper/tests/refused_input.sh`, and its mode cases, run on
//! [`helper::parse_args`] on every host: each must be refused with the shell helper's reason. The
//! write modes are refused as a whole until CL0 task 6. A few valid calls must pass, so that the
//! refusals come from the rules and not from a check that refuses everything.

use helper::{Command, Refusal, parse_args};
use protocol::tables::ACCOUNTS;

const NO_WRITE: &str = "this build has no write modes";
const SSH_STEP: &str = "ssh_disable_password_login";
const FW_STEP: &str = "firewall_restrict_port";

/// The metacharacters of the shell test, each appended to a valid word.
const METAS: [&str; 10] = [
    ";id", "|id", "&id", "$(id)", "`id`", "*", " id", "\nid", "'id", "\"id",
];

struct Cases {
    count: usize,
    failed: Vec<String>,
}

impl Cases {
    fn refused(&mut self, words: &[&str], want: &str) {
        self.count += 1;
        match parse_args(words) {
            Err(Refusal(reason)) if reason == want => {}
            other => self
                .failed
                .push(format!("{words:?}: {other:?}, want {want:?}")),
        }
    }

    fn accepted(&mut self, words: &[&str]) {
        self.count += 1;
        if let Err(e) = parse_args(words) {
            self.failed.push(format!("{words:?}: refused {e:?}"));
        }
    }
}

#[test]
fn the_shell_helpers_refusals() {
    let mut c = Cases {
        count: 0,
        failed: Vec::new(),
    };

    // Modes.
    c.refused(&[], "no mode");
    c.refused(&["unknown"], "unknown mode");
    c.refused(&["APPLY", "p1"], "unknown mode");
    c.refused(&["Inspect", "pending"], "unknown mode");
    c.refused(&[""], "unknown mode");

    // The write modes, with valid words, until CL0 task 6.
    c.refused(&["apply", SSH_STEP, "p1"], NO_WRITE);
    c.refused(&["apply", "account_lock", "admin", "p1", "300"], NO_WRITE);
    c.refused(&["apply", FW_STEP, "22", "10.0.0.1", "p1"], NO_WRITE);
    c.refused(&["confirm", "p1"], NO_WRITE);
    c.refused(&["reverse", "p1"], NO_WRITE);

    // Shell metacharacters in each inspect position: appended to a valid word, and a leading -.
    let marked = |word: &str, meta: Option<&str>| match meta {
        Some(m) => format!("{word}{m}"),
        None => format!("-{word}"),
    };
    for meta in METAS.iter().copied().map(Some).chain([None]) {
        let m = |w: &str| marked(w, meta);
        c.refused(&[&m("apply"), SSH_STEP, "p1"], "unknown mode");
        c.refused(&["inspect", &m("pending")], "unknown fact");
        c.refused(
            &["inspect", "account_state", &m("admin")],
            "the account name is not valid",
        );
        c.refused(&["inspect", "listening", &m("22")], "the port is not valid");
        c.refused(
            &["inspect", "package_version", &m("openssh-server")],
            "the package name is not valid",
        );
        c.refused(
            &["inspect", "os_release", &m("x")],
            "os_release takes no argument",
        );
    }

    // The inspect refusals stay.
    c.refused(&["inspect"], "inspect needs a fact");
    c.refused(&["inspect", "unknown_fact"], "unknown fact");
    c.refused(
        &["inspect", "pending", "extra"],
        "pending takes no argument",
    );
    c.refused(
        &["inspect", "ssh_password_login", "extra"],
        "ssh_password_login takes no argument",
    );
    c.refused(
        &["inspect", "helper_checksum", "extra"],
        "helper_checksum takes no argument",
    );
    c.refused(
        &["inspect", "os_release", "extra"],
        "os_release takes no argument",
    );
    c.refused(
        &["inspect", "account_state"],
        "account_state takes one account name",
    );
    c.refused(
        &["inspect", "account_state", "Admin"],
        "the account name is not valid",
    );
    c.refused(
        &["inspect", "account_state", "admin", "extra"],
        "account_state takes one account name",
    );
    c.refused(&["inspect", "listening"], "listening takes one port");
    c.refused(&["inspect", "listening", "0"], "the port is not valid");
    c.refused(&["inspect", "listening", "65536"], "the port is not valid");
    c.refused(
        &["inspect", "package_version"],
        "package_version takes one package name",
    );
    c.refused(
        &["inspect", "package_version", "-x"],
        "the package name is not valid",
    );

    // Valid calls pass.
    for fact in [
        "ssh_password_login",
        "helper_checksum",
        "pending",
        "os_release",
    ] {
        c.accepted(&["inspect", fact]);
    }
    for name in ACCOUNTS {
        c.accepted(&["inspect", "account_state", name]);
    }
    c.accepted(&["inspect", "account_state", "root"]);
    for port in ["1", "22", "65535"] {
        c.accepted(&["inspect", "listening", port]);
    }
    c.accepted(&["inspect", "package_version", "openssh-server"]);
    c.accepted(&["inspect", "package_version", "libde265-0"]);

    assert!(c.failed.is_empty(), "{:#?}", c.failed);
    // 5 modes, 5 write modes, 11 x 6 metacharacter cases, 14 inspect refusals, 4 + 7 + 1 + 3 + 2
    // accepted calls: a dropped case changes the count.
    assert_eq!(c.count, 5 + 5 + 66 + 14 + 17);
}

#[test]
fn an_accepted_call_keeps_its_fact_and_argument() {
    let Ok(Command::Inspect { fact, argument }) =
        parse_args(&["inspect", "package_version", "openssh-server"])
    else {
        panic!("refused");
    };
    assert_eq!(fact.name(), "package_version");
    assert_eq!(argument.as_deref(), Some("openssh-server"));
}
