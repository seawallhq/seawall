//! The checks of `boot` but `boot-os-supported`, on values of their facts.

use crate::common;

use checks::{Class, NoPlan, ReadKey, RequirementState, State};

use common::{RELEASES, boot::BOOT_CHECKS, built_in, complete, evaluate, get, state_of};

/// The checks that need the numbers of `apparmor`, which it gives only while AppArmor is on.
const NEEDS_APPARMOR: [&str; 2] = ["boot-apparmor-enforce", "boot-apparmor-no-unconfined"];

#[test]
fn the_boot_checks_match_their_table() {
    let library = built_in();
    for (id, exposure, baseline, has_step, setting, reads) in BOOT_CHECKS {
        let check = get(&library, id);
        assert_eq!(check.area(), "boot", "{id}");
        assert_eq!(check.exposure(), exposure, "{id}");
        let profiles: &[&str] = if baseline {
            &["baseline", "strict"]
        } else {
            &["strict"]
        };
        assert_eq!(check.profiles(), profiles, "{id}");
        assert_eq!(check.distributions(), RELEASES, "{id}");
        assert_eq!(check.retest(), "findings", "{id}");
        let requires: &[&str] = if NEEDS_APPARMOR.contains(&id) {
            &["boot-apparmor-installed"]
        } else {
            &[]
        };
        assert_eq!(check.requires(), requires, "{id}");
        let needed: Vec<String> = check
            .needed_reads()
            .iter()
            .map(|k| format!("{} {}", k.fact.name(), k.words.join(" ")))
            .collect();
        let needed: Vec<&str> = needed.iter().map(|k| k.trim_end()).collect();
        assert_eq!(needed, reads, "{id}");
        let (class, refusal) = if has_step {
            (Class::Reversible, NoPlan::NotYetAvailable)
        } else {
            (Class::HumanOnly, NoPlan::HumanOnly)
        };
        assert_eq!(check.class(), class, "{id}");
        assert_eq!(check.no_plan(), Some(refusal), "{id}");
        assert_eq!(check.setting(), setting, "{id}");
    }
}

#[test]
fn the_edge_values_of_the_boot_checks() {
    // The check, the values that are clean and the values that are a finding.
    type Case = (
        &'static str,
        &'static [&'static [&'static str]],
        &'static [&'static [&'static str]],
    );
    let cases: [Case; 14] = [
        (
            "boot-apparmor-at-boot",
            &[&["absent", "absent"], &["1", "apparmor"]],
            &[&["0", "absent"], &["absent", "selinux"]],
        ),
        (
            "boot-apparmor-installed",
            &[&["enabled 7 23 0"], &["enabled 0 0 0"]],
            &[&["disabled"]],
        ),
        (
            "boot-apt-authenticated",
            &[&["unset", "false", "none"], &["false", "unset", "none"]],
            &[
                &["true", "false", "none"],
                &["unset", "true", "none"],
                &["unset", "false", "trusted deb file:/srv ./ -"],
                &["unset", "false", "allow-insecure deb file:/srv ./ -"],
            ],
        ),
        (
            "boot-apt-remove-unused",
            &[&["true"]],
            &[&["false"], &["unset"]],
        ),
        (
            "boot-auto-security-updates",
            &[
                &["1", "unset", "2.12"],
                &["1d", "1", "2.12"],
                &["always", "unset", "2.12"],
            ],
            &[
                &["0", "unset", "2.12"],
                &["7", "unset", "2.12"],
                &["unset", "unset", "2.12"],
                // It turns every periodic run off.
                &["1", "0", "2.12"],
                // The settings file stays when the package is removed without a purge.
                &["1", "unset", "not-installed"],
            ],
        ),
        (
            "boot-banner-issue",
            &[&["no-os-info"], &["absent"]],
            &[&["os-info"]],
        ),
        (
            "boot-banner-motd",
            &[&["no-os-info"], &["absent"]],
            &[&["os-info"]],
        ),
        (
            "boot-console-lock-tool",
            &[&["2.2.2-12"]],
            &[&["not-installed"]],
        ),
        (
            "boot-core-dumps-limited",
            &[&["0"]],
            &[&["unset"], &["unlimited"], &["1"]],
        ),
        // Without the package nothing stores a dump. With it, only `Storage=none` stops that.
        (
            "boot-coredump-storage-off",
            &[&["not-installed", "unset"], &["257.13-1", "none"]],
            &[&["257.13-1", "unset"], &["257.13-1", "journal"]],
        ),
        ("boot-fips-mode", &[&["1"]], &[&["0"], &["absent"]]),
        (
            "boot-grub-cfg-perms",
            &[
                &["file 0600 root root"],
                &["file 0400 root adm"],
                &["absent"],
            ],
            &[
                &["file 0644 root root"],
                &["file 0444 root root"],
                &["file 0600 admin root"],
            ],
        ),
        ("boot-grub-password", &[&["set"]], &[&["unset"]]),
        (
            "boot-max-logins",
            &[&["10"], &["1"]],
            &[&["11"], &["unset"], &["unlimited"]],
        ),
    ];
    let library = built_in();
    for (id, clean, finding) in cases {
        let check = get(&library, id);
        let reads = check.needed_reads();
        for (expected, rows) in [(State::Clean, clean), (State::Finding, finding)] {
            for values in rows {
                assert_eq!(reads.len(), values.len(), "{id}");
                let values: Vec<(ReadKey, &str)> =
                    reads.iter().cloned().zip(values.iter().copied()).collect();
                let (state, reason, _) = state_of(&check, "debian 13", &values);
                assert_eq!((state, reason), (expected, None), "{id} {values:?}");
            }
        }
    }
}

/// Profiles in complain mode and processes without their profile are findings of their own. With
/// AppArmor off, neither check can say anything, and that is no failed read.
#[test]
fn the_numbers_of_apparmor() {
    let library = built_in();
    for (value, enforce, unconfined) in [
        ("enabled 7 0 0", State::Clean, State::Clean),
        ("enabled 7 23 0", State::Finding, State::Clean),
        ("enabled 0 0 1", State::Clean, State::Finding),
    ] {
        for (id, expected) in NEEDS_APPARMOR.into_iter().zip([enforce, unconfined]) {
            let check = get(&library, id);
            let reads = [(check.needed_reads()[0].clone(), complete(value))];
            let met = [("boot-apparmor-installed", RequirementState::Clean)];
            let e = evaluate(&check, Some("debian 13"), &reads, &met);
            assert_eq!((e.state, e.reason), (expected, None), "{id} {value}");
        }
    }
    for id in NEEDS_APPARMOR {
        let check = get(&library, id);
        let reads = [(check.needed_reads()[0].clone(), complete("disabled"))];
        let off = [(
            "boot-apparmor-installed",
            RequirementState::NotClean {
                state: State::Finding,
                reason: None,
            },
        )];
        let e = evaluate(&check, Some("debian 13"), &reads, &off);
        assert_eq!(e.state, State::NotChecked, "{id}");
        assert_eq!(e.reason.as_deref(), Some("requirement_not_met"), "{id}");
    }
}
