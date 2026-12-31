// Each test file that includes this module uses only some of its items, and
// `cargo clippy --all-targets -- -D warnings` fails on the rest, so dead code is allowed here.
#![allow(dead_code)]

//! The functions that the tests of more than one area use, and for each area the table of its
//! checks, which `library_tests.rs` also reads.

pub mod accounts;
pub mod audit;
pub mod boot;
pub mod files;
pub mod kernel;
pub mod logging;
pub mod mounts;
pub mod pam;
pub mod services;
pub mod sshd;
pub mod time;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use checks::{
    Check, CheckLine, Comparison, Context, Cover, Evaluation, Fact, FindingItem, LeftOut, Library,
    ReadKey, ReadOutcome, RequirementState, State, Unexpected, library,
};

/// The day of an evaluation that does not read the day.
pub const TODAY: &str = "2026-12-22";

/// The releases that every check lists.
pub const RELEASES: [&str; 4] = ["debian 13", "ubuntu 24.04", "debian 12", "ubuntu 22.04"];

pub fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The built-in library, which a test program parses once.
pub fn built_in() -> Library {
    static LIBRARY: std::sync::LazyLock<Library> =
        std::sync::LazyLock::new(|| Library::built_in().unwrap_or_else(|e| panic!("{e}")));
    LIBRARY.clone()
}

/// A check of the built-in library.
pub fn get(library: &Library, id: &str) -> Check {
    library
        .check(id)
        .unwrap_or_else(|| panic!("no check {id}"))
        .clone()
}

/// The state, the reason and the item keys of a check on a target of this distribution, with
/// one complete value for each read.
pub fn state_of(
    check: &Check,
    distribution: &str,
    values: &[(ReadKey, &str)],
) -> (State, Option<String>, Vec<String>) {
    let reads: BTreeMap<ReadKey, ReadOutcome> = values
        .iter()
        .map(|(k, v)| (k.clone(), ReadOutcome::Complete(v.to_string())))
        .collect();
    let requirements = BTreeMap::new();
    let e = check.evaluate(&Context {
        distribution: Some(distribution),
        reads: &reads,
        requirements: &requirements,
        today: TODAY,
        advisories: None,
    });
    (
        e.state,
        e.reason,
        e.items.into_iter().map(|i| i.key).collect(),
    )
}

/// The state and the item keys of a built-in check that reads one fact without an argument.
pub fn state_of_value(id: &str, fact: Fact, value: &str) -> (State, Vec<String>) {
    let check = get(&built_in(), id);
    assert_eq!(check.needed_reads(), [key(fact, &[])], "{id}");
    let (state, reason, items) = state_of(&check, "debian 13", &[(key(fact, &[]), value)]);
    assert_eq!(reason, None, "{id} {value:?}");
    (state, items)
}

/// The spellings of a shell that is no login shell: `/sbin` and `/bin` are links on both
/// distributions, so an account can name either path.
pub const NO_LOGIN_SHELLS: [&str; 6] = [
    "/usr/sbin/nologin",
    "/sbin/nologin",
    "/usr/bin/nologin",
    "/bin/nologin",
    "/usr/bin/false",
    "/bin/false",
];

/// Parses one comparison from its TOML text, such as `{ equals = "a" }`.
pub fn comparison(text: &str) -> Comparison {
    let value: toml::Value =
        toml::from_str::<toml::Table>(&format!("c = {text}")).unwrap()["c"].clone();
    Comparison::parse(&value).unwrap_or_else(|e| panic!("{text}: {e}"))
}

pub fn item(key: &str, fields: &[&str]) -> FindingItem {
    FindingItem {
        key: key.to_string(),
        fields: fields.iter().map(|f| f.to_string()).collect(),
    }
}

/// Evaluates the comparison of `text` on each value: `clean` gives no item, `finding` the item
/// keyed by `key` with the value, and `unreadable` `Unexpected::Value`.
pub fn compares(text: &str, clean: &[&str], finding: &[&str], unreadable: &[&str]) {
    let c = comparison(text);
    for value in clean {
        assert_eq!(
            c.evaluate("k", value, TODAY),
            Ok(Vec::new()),
            "{text} {value:?}"
        );
    }
    for value in finding {
        assert_eq!(
            c.evaluate("k", value, TODAY),
            Ok(vec![item("k", &[value])]),
            "{text} {value:?}"
        );
    }
    for value in unreadable {
        assert_eq!(
            c.evaluate("k", value, TODAY),
            Err(Unexpected::Value),
            "{text} {value:?}"
        );
    }
}

/// An area file of `ssh` for the evaluation tests, with the reads and keys given.
pub fn ssh_check(id: &str, keys: &str, reads: &[&str]) -> String {
    format!(
        "[[check]]\nid = \"{id}\"\narea = \"ssh\"\ntitle = \"A check\"\nclass = \"human-only\"\n\
         exposure = \"hardening\"\ndistributions = [\"debian 13\", \"ubuntu 24.04\"]\n\
         profiles = [\"strict\"]\nadvice = \"Some advice.\"\n{keys}\nread = [\n{}\n]\n",
        reads.join(",\n")
    )
}

pub fn key(fact: Fact, words: &[&str]) -> ReadKey {
    ReadKey {
        fact,
        words: words.iter().map(|w| w.to_string()).collect(),
    }
}

pub fn complete(value: &str) -> ReadOutcome {
    ReadOutcome::Complete(value.to_string())
}

pub fn failed(reason: &str) -> ReadOutcome {
    ReadOutcome::Failed {
        reason: reason.to_string(),
        detail: "exit 1".to_string(),
    }
}

pub fn partial(value: &str) -> ReadOutcome {
    ReadOutcome::Partial {
        value: value.to_string(),
        reason: "output_limit".to_string(),
    }
}

pub fn evaluate(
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
        today: TODAY,
        advisories: None,
    })
}

/// The stack of a service of a default machine, from the fixtures of crates/protocol.
pub fn pam_stack(machine: &str, service: &str) -> String {
    protocol::parse::pam::stack(service, |name, _| {
        let path = repo()
            .join("crates/protocol/tests/fixtures/pam")
            .join(format!("{machine}.{name}"));
        Ok(fs::read_to_string(path).ok())
    })
    .unwrap()
}

pub fn line(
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
        outside_profile: false,
        left_out: LeftOut::default(),
    }
}

pub fn cover(all: bool, items: &[&str]) -> Cover {
    Cover {
        all,
        items: items.iter().map(|i| i.to_string()).collect::<BTreeSet<_>>(),
    }
}
