//! The checks of `sysctl` and `kmod`, on values of their facts.

use crate::common;

use std::fs;

use checks::{Check, Class, Fact, NoPlan, State};

use common::{
    RELEASES, built_in, get,
    kernel::{KMOD_CHECKS, SYSCTL_CHECKS},
    key, repo, state_of,
};

/// What every check of the two areas has in common.
fn assert_check(check: &Check, area: &str, exposure: &str, baseline: bool, has_step: bool) {
    let id = check.id();
    assert_eq!(check.area(), area, "{id}");
    assert_eq!(check.exposure(), exposure, "{id}");
    let profiles: &[&str] = if baseline {
        &["baseline", "strict"]
    } else {
        &["strict"]
    };
    assert_eq!(check.profiles(), profiles, "{id}");
    assert_eq!(check.distributions(), RELEASES, "{id}");
    assert!(check.requires().is_empty(), "{id}");
    assert_eq!(check.retest(), "findings", "{id}");
    // The helper performs neither step, so a finding gives the advice and no plan.
    let (class, refusal) = if has_step {
        (Class::Reversible, NoPlan::NotYetAvailable)
    } else {
        (Class::HumanOnly, NoPlan::HumanOnly)
    };
    assert_eq!(check.class(), class, "{id}");
    assert_eq!(check.no_plan(), Some(refusal), "{id}");
}

#[test]
fn the_sysctl_checks_match_their_table() {
    let library = built_in();
    for (id, exposure, baseline, name, value, clean, finding) in SYSCTL_CHECKS {
        let check = get(&library, id);
        assert_check(&check, "sysctl", exposure, baseline, value.is_some());
        let setting = value.map(|v| format!("{name}-{v}"));
        assert_eq!(check.setting(), setting.as_deref(), "{id}");
        let (running, persisted) = (
            key(Fact::Sysctl, &[name]),
            key(Fact::SysctlPersisted, &[name]),
        );
        assert_eq!(
            check.needed_reads(),
            [running.clone(), persisted.clone()],
            "{id}"
        );
        // One of the two values is enough for a finding.
        let state = |now: &str, next: &str| {
            let values = [(running.clone(), now), (persisted.clone(), next)];
            let (state, reason, _) = state_of(&check, "debian 13", &values);
            assert_eq!(reason, None, "{id} {now} {next}");
            state
        };
        for good in clean {
            assert_eq!(state(good, good), State::Clean, "{id} {good}");
            for bad in finding {
                assert_eq!(state(good, bad), State::Finding, "{id} {good} {bad}");
                assert_eq!(state(bad, good), State::Finding, "{id} {bad} {good}");
            }
            // No file sets the key.
            assert_eq!(state(good, "unset"), State::Finding, "{id} {good}");
            // The kernel does not have it: with IPv6 off, no IPv6 key exists.
            let absent = if name.starts_with("net.ipv6.") {
                State::Clean
            } else {
                State::Finding
            };
            assert_eq!(state("absent", good), absent, "{id} {good}");
        }
        // The value that the step sets closes the finding.
        assert!(value.is_none_or(|v| clean.contains(&v)), "{id}");
    }
}

/// The states of the `sysctl` checks in the expected files, from what the stock images print. No
/// capture of the other two releases exists.
#[test]
fn the_expected_sysctl_states_are_those_of_the_images() {
    let library = built_in();
    for (image, distribution) in [("debian-13", "debian 13"), ("ubuntu-24.04", "ubuntu 24.04")] {
        let read = |path: String| fs::read_to_string(repo().join(path)).unwrap();
        let running = read(format!(
            "crates/checks/tests/fixtures/range/sysctl-a.clean.{image}"
        ));
        let files = read(format!(
            "crates/protocol/tests/fixtures/sysctl_d/{image}.cat-config"
        ));
        let expected: toml::Table =
            toml::from_str(&read(format!("checks-library/expected/{image}.toml"))).unwrap();
        for (id, _, _, name, ..) in SYSCTL_CHECKS {
            let now = running
                .lines()
                .find_map(|l| l.strip_prefix(name)?.strip_prefix(" = "))
                .unwrap_or("absent");
            let next = protocol::parse::sysctl_d::persisted(name, &[&files]).unwrap();
            let values = [
                (key(Fact::Sysctl, &[name]), now),
                (key(Fact::SysctlPersisted, &[name]), next.as_str()),
            ];
            let (state, ..) = state_of(&get(&library, id), distribution, &values);
            let word = match state {
                State::Finding => "finding",
                State::Clean => "clean",
                _ => panic!("{id} {image} {values:?}"),
            };
            assert_eq!(
                expected["expected"][id].as_str(),
                Some(word),
                "{id} {image} {values:?}"
            );
        }
    }
}

#[test]
fn the_kmod_checks_match_their_table() {
    let library = built_in();
    for (id, exposure, baseline, module) in KMOD_CHECKS {
        let check = get(&library, id);
        assert_check(&check, "kmod", exposure, baseline, true);
        let read = key(Fact::Kmod, &[module]);
        assert_eq!(check.needed_reads(), std::slice::from_ref(&read), "{id}");
        for (value, expected) in [
            ("loaded loadable", State::Finding),
            // The rule stops the next load, and the module is still there.
            ("loaded disabled", State::Finding),
            ("not-loaded loadable", State::Finding),
            ("not-loaded disabled", State::Clean),
            ("not-loaded absent", State::Clean),
        ] {
            let (state, reason, _) = state_of(&check, "debian 13", &[(read.clone(), value)]);
            assert_eq!((state, reason), (expected, None), "{id} {value}");
        }
    }
}
