//! The checks of `mounts`, on values of their facts.

use crate::common;

use checks::{Check, Class, Fact, RequirementState, State};

use common::{RELEASES, built_in, complete, evaluate, get, key, mounts::MOUNT_FOLDERS};

fn assert_common(check: &Check, exposure: &str, baseline: bool) {
    let id = check.id();
    assert_eq!(check.area(), "mounts", "{id}");
    assert_eq!(check.exposure(), exposure, "{id}");
    let profiles: &[&str] = if baseline {
        &["baseline", "strict"]
    } else {
        &["strict"]
    };
    assert_eq!(check.profiles(), profiles, "{id}");
    assert_eq!(check.distributions(), RELEASES, "{id}");
    assert_eq!(check.class(), Class::HumanOnly, "{id}");
}

#[test]
fn the_mount_checks_match_their_table() {
    let library = built_in();
    for (name, argument, options, baseline) in MOUNT_FOLDERS {
        let mount = key(Fact::Mount, &[argument]);
        let separate = format!("mount-{name}-separate");
        let check = get(&library, &separate);
        assert_common(&check, "hardening", baseline);
        assert_eq!(
            check.needed_reads(),
            std::slice::from_ref(&mount),
            "{separate}"
        );
        assert!(check.requires().is_empty(), "{separate}");
        for option in options {
            let check = get(&library, &format!("mount-{name}-{option}"));
            assert_common(&check, "privilege-escalation", true);
            let persisted = key(Fact::MountPersisted, &[argument]);
            assert_eq!(
                check.needed_reads(),
                [mount.clone(), persisted],
                "{name} {option}"
            );
            assert_eq!(
                check.requires(),
                std::slice::from_ref(&separate),
                "{name} {option}"
            );
        }
    }
}

/// The values that `range/plants.toml` does not have.
#[test]
fn an_option_must_be_there_now_and_at_the_next_boot() {
    let library = built_in();
    for (name, argument, options, _) in MOUNT_FOLDERS {
        for option in options {
            let check = get(&library, &format!("mount-{name}-{option}"));
            let state = |now: &str, next: &str, mounted: RequirementState| {
                let reads = [
                    (key(Fact::Mount, &[argument]), complete(now)),
                    (key(Fact::MountPersisted, &[argument]), complete(next)),
                ];
                let separate = check.requires()[0].as_str();
                let e = evaluate(&check, Some("debian 13"), &reads, &[(separate, mounted)]);
                (e.state, e.reason)
            };
            let with = format!("ext4 rw,{option},relatime");
            let others = ["nodev", "nosuid", "noexec"].map(|o| if o == *option { "ro" } else { o });
            let others = others.join(",");
            for (now, next, wanted) in [
                (with.as_str(), format!("defaults,{option}"), State::Clean),
                (&with, others.clone(), State::Finding),
                // The mount is gone after the boot.
                (&with, "none".to_string(), State::Finding),
                (
                    &format!("ext4 {others}"),
                    option.to_string(),
                    State::Finding,
                ),
            ] {
                let got = state(now, &next, RequirementState::Clean);
                assert_eq!(got, (wanted, None), "{name} {option}: {now}, {next}");
            }
            let unmet = RequirementState::NotClean {
                state: State::Finding,
                reason: None,
            };
            let got = state("not-separate", "none", unmet);
            let reason = Some("requirement_not_met".to_string());
            assert_eq!(got, (State::NotChecked, reason), "{name} {option}");
        }
    }
}
