// Each test file that includes this module uses only some of its items, and
// `cargo clippy --all-targets -- -D warnings` fails on the rest, so dead code is allowed here.
#![allow(dead_code)]

//! The recorded outputs, the fake secret in them, and the functions that the tests of more than one
//! fact use.

use std::fs;
use std::path::{Path, PathBuf};

use protocol::args::ArgError;
use protocol::facts::Fact;
use protocol::parse::nft::{Firewall, firewall};
use protocol::parse::nft_input::RuledPorts;
use protocol::parse::ss::{Owner, Socket};
use protocol::parse::{FileMeta, ParseError};

pub const TOKEN: &str = "seawall-fixture-secret";

pub const MACHINES: [&str; 4] = [
    "debian-planted",
    "debian-clean",
    "ubuntu-planted",
    "ubuntu-clean",
];

pub fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

pub fn fixture(module: &str, name: &str) -> String {
    let path = fixtures().join(module).join(name);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The files of a fixture folder whose names start with the prefix, sorted.
pub fn fixture_names(module: &str, prefix: &str) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(fixtures().join(module))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with(prefix))
        .collect();
    names.sort();
    names
}

pub fn planted(machine: &str) -> bool {
    machine.ends_with("-planted")
}

/// The families that a socket serves, IPv4 and IPv6.
pub type Serves = (bool, bool);

pub const V4: Serves = (true, false);

pub const V6: Serves = (false, true);

pub fn socket(
    protocol: &'static str,
    port: u16,
    local: bool,
    (v4, v6): Serves,
    owner: Owner,
) -> Socket {
    Socket {
        protocol,
        port,
        local,
        v4,
        v6,
        owner,
    }
}

/// A ruleset of one inet table with a drop-policy input chain that holds the rules.
pub fn input(rules: &str) -> String {
    format!(
        "table inet filter {{\n\tchain input {{\n\t\ttype filter hook input priority filter; policy drop;\n{rules}\n\t}}\n}}\n"
    )
}

pub fn fw(ruleset: &str, port: u16) -> Result<Firewall, ParseError> {
    firewall(ruleset, port, true, true)
}

/// The ports of the list that the ruleset names, for a protocol and one of the two families.
pub fn ruled(ruleset: &str, protocol: &'static str, ports: &[u16]) -> Vec<u16> {
    let r = RuledPorts::read(ruleset).unwrap();
    ports
        .iter()
        .copied()
        .filter(|p| {
            [V4, V6].map(|f| r.has(&socket(protocol, *p, false, f, Owner::Unknown))) != [false; 2]
        })
        .collect()
}

/// A drop-policy input chain with one rule, beside named sets, an open chain and a loop.
pub fn open_chain(rule: &str) -> String {
    input(rule).replace(
        "table inet filter {\n",
        "table inet filter {\n\tset office {\n\t\ttype ipv4_addr\n\t\telements = { 10.1.1.1 comment \"a, b\", 10.1.1.2 }\n\t}\n\tset tcp_ports {\n\t\ttype inet_service\n\t\telements = { 22, 80,\n\t\t\t     443 }\n\t}\n\tchain open {\n\t\taccept\n\t}\n\tchain loop {\n\t\tjump loop\n\t}\n",
    )
}

/// A folder owned by the UID with the mode, for each home.
pub fn home(uid: u32, mode: u32) -> Option<FileMeta> {
    Some(FileMeta {
        kind: "directory",
        mode,
        uid,
        gid: 0,
    })
}

/// The fixture folders of the parsers that read the output of a program or a whole file. The other
/// folders have a test of their secrets of their own.
pub const SECRET_FOLDERS: [&str; 8] = [
    "os_release",
    "sshd",
    "passwd_shadow",
    "shell_settings",
    "dpkg_status",
    "ss",
    "nft",
    "systemd_show",
];

/// Gives every file of the fixture folders to `outputs`. No parser output or error holds the fake
/// secret, also on the files of another parser.
pub fn holds_no_secret(outputs: impl Fn(&str) -> Vec<String>) {
    let mut files = 0;
    for folder in SECRET_FOLDERS {
        for name in fixture_names(folder, "") {
            for out in outputs(&fixture(folder, &name)) {
                assert!(!out.contains(TOKEN), "{folder}/{name}: {out}");
            }
            files += 1;
        }
    }
    assert!(files >= 100, "{files} fixture files");
}

/// Each file of the folder holds the fake secret, so the parsers have one to leave out.
pub fn each_file_has_a_secret(folder: &str) {
    let names = fixture_names(folder, "");
    assert!(!names.is_empty(), "{folder}");
    for name in names {
        let text = fixture(folder, &name);
        assert!(text.contains(TOKEN), "{folder}/{name} holds no {TOKEN}");
    }
}

/// The fact takes no argument.
pub fn takes_no_argument(fact: Fact) {
    assert_eq!(fact.check_arguments(&[]), Ok(()), "{fact:?}");
    for words in [&["x"][..], &["x", "y"]] {
        let got = words.len();
        assert_eq!(
            fact.check_arguments(words),
            Err(ArgError::Count { expected: 0, got }),
            "{fact:?}"
        );
    }
}

/// The fact takes one argument: `good` has its form and `bad` does not.
pub fn takes_one_argument(fact: Fact, good: &str, bad: &str) {
    let count = |got| Err(ArgError::Count { expected: 1, got });
    assert_eq!(fact.check_arguments(&[]), count(0), "{fact:?}");
    assert_eq!(fact.check_arguments(&[good]), Ok(()), "{fact:?}");
    assert_eq!(fact.check_arguments(&[good, good]), count(2), "{fact:?}");
    let form = Err(ArgError::Form { index: 1 });
    assert_eq!(fact.check_arguments(&[bad]), form, "{fact:?}");
}

/// Every prefix of the text, also one that ends in a part of a character.
pub fn cuts(text: &str) -> Vec<String> {
    let bytes = [text.as_bytes(), "\u{e9}".as_bytes()].concat();
    (0..=bytes.len())
        .map(|end| String::from_utf8_lossy(&bytes[..end]).into_owned())
        .collect()
}

/// The result is a value of the fact's form or an error, and never the secret.
pub fn value_or_error(fact: Fact, value: Result<String, ParseError>) {
    let shown = format!("{value:?}");
    assert!(!shown.contains(TOKEN), "{shown}");
    if let Ok(value) = value {
        assert!(fact.can_print(&value), "{value}");
    }
}
