//! The checks of `services`, on values of their facts.

use crate::common;

use checks::{Class, Fact, NoPlan, PlanInputs, ReadKey, State};

use common::{RELEASES, built_in, get, item, services::SERVICE_CHECKS, state_of};

/// The key of a read that is written as its fact and its argument.
fn read_of(words: &str) -> ReadKey {
    let mut words = words.split(' ');
    let fact = Fact::from_name(words.next().unwrap()).unwrap();
    ReadKey {
        fact,
        words: words.map(str::to_string).collect(),
    }
}

#[test]
fn the_service_checks_match_their_table() {
    let library = built_in();
    for (id, exposure, baseline, unit, reads) in SERVICE_CHECKS {
        let check = get(&library, id);
        assert_eq!(check.area(), "services", "{id}");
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
        assert_eq!(check.unit(), unit, "{id}");
        assert_eq!(check.setting(), None, "{id}");
        let keys: Vec<ReadKey> = reads.iter().map(|r| read_of(r)).collect();
        assert_eq!(check.needed_reads(), keys, "{id}");
        // No check of the area becomes a plan: a person makes the change.
        let (class, refusal) = match unit {
            Some(_) => (Class::Reversible, NoPlan::NotYetAvailable),
            None => (Class::HumanOnly, NoPlan::HumanOnly),
        };
        assert_eq!(check.class(), class, "{id}");
        assert!(!check.step_is_performed(), "{id}");
        let found = item(keys[0].words.first().map_or("x", |w| w), &["x"]);
        assert_eq!(
            check.plan(&found, &PlanInputs::default()),
            Err(refusal),
            "{id}"
        );
    }
}

/// Each unit of each reversible check is a finding alone: when it is active, and when its unit file
/// state is `enabled`. A stopped unit in the state `generated` or `indirect` is clean, although it
/// can start at boot. The other units of the check are not installed.
#[test]
fn each_service_that_is_active_or_enabled_is_a_finding() {
    let library = built_in();
    for (id, _, _, unit, _) in SERVICE_CHECKS {
        if unit.is_none() || unit == Some("ctrl-alt-del") {
            continue;
        }
        let check = get(&library, id);
        for own in check.needed_reads() {
            let state = |value: &str| {
                let values: Vec<(ReadKey, &str)> = check
                    .needed_reads()
                    .into_iter()
                    .map(|k| {
                        if k == own {
                            (k, value)
                        } else {
                            (k, "not-found")
                        }
                    })
                    .collect();
                state_of(&check, "debian 13", &values)
            };
            let name = own.words.join(" ");
            for value in [
                "enabled active",
                "enabled inactive",
                "disabled active",
                "generated active",
                "indirect active",
            ] {
                // One item, also when both the running and the boot state are a finding.
                assert_eq!(
                    state(value),
                    (State::Finding, None, vec![name.clone()]),
                    "{id} {name} {value}"
                );
            }
            for value in [
                "disabled inactive",
                "masked inactive",
                "generated inactive",
                "indirect inactive",
                "not-found",
            ] {
                assert_eq!(state(value).0, State::Clean, "{id} {name} {value}");
            }
        }
    }
}

/// The command of each advice works on the units that the check finds. `systemctl mask` fails on a
/// unit file in `/etc/systemd/system`, where the telnet socket is, because no package ships it.
#[test]
fn the_advice_of_each_service_gives_a_command_that_works() {
    let library = built_in();
    for (id, _, _, unit, _) in SERVICE_CHECKS {
        if unit.is_none() {
            continue;
        }
        let check = get(&library, id);
        let advice = check.advice();
        let telnet = id == "service-telnet-server-off";
        assert_eq!(
            advice.contains("systemctl mask "),
            !telnet,
            "{id}: {advice}"
        );
        assert_eq!(
            advice.contains("systemctl disable --now inetutils-telnetd.socket"),
            telnet,
            "{id}: {advice}"
        );
    }
    // The package inetutils-inetd gives its unit the alias inetd.service, and a mask of an alias
    // fails while its link exists.
    let check = get(&library, "service-inetd-off");
    let advice = check.advice();
    assert!(advice.contains("use inetutils-inetd.service"), "{advice}");
    // update-exim4.conf reads its file as shell, where a bare semicolon ends the assignment.
    let check = get(&library, "service-mta-local-only");
    let advice = check.advice();
    assert!(
        advice.contains("dc_local_interfaces='127.0.0.1 ; ::1'"),
        "{advice}"
    );
    // A masked target leaves the reboot that systemd forces after more than 7 presses.
    let check = get(&library, "service-ctrl-alt-del-off");
    let advice = check.advice();
    assert!(advice.contains("CtrlAltDelBurstAction=none"), "{advice}");
    // On Ubuntu 24.04, a restart of a service that waits for its next start keeps the count, so
    // the reset comes first.
    let check = get(&library, "service-restart-loop");
    let advice = check.advice();
    let reset = advice.find("systemctl reset-failed");
    let restart = advice.find("systemctl restart");
    assert!(reset.is_some() && reset < restart, "{advice}");
}

#[test]
fn the_edge_values_of_the_other_service_checks() {
    let library = built_in();
    let cases: [(&str, &str, &[&str], &[&str]); 5] = [
        (
            "service-ssh-active",
            "unit ssh.service",
            &["enabled active", "disabled active"],
            &["enabled inactive", "enabled failed", "not-found"],
        ),
        (
            "service-ctrl-alt-del-off",
            "unit ctrl-alt-del.target",
            &["masked inactive"],
            &["disabled inactive", "enabled inactive", "not-found"],
        ),
        (
            "service-mta-local-only",
            "listening_ports",
            &[
                "none",
                "tcp 25 local postfix.service no",
                "tcp 2525 non-local postfix.service no",
                "tcp 22 non-local ssh.service no\ntcp 25 local postfix.service no",
                "tcp 465 local postfix.service no\ntcp 587 local postfix.service no",
            ],
            &[
                "tcp 25 non-local postfix.service no",
                "tcp 25 local postfix.service no\ntcp 25 non-local - no",
                "tcp 25 local postfix.service no\ntcp 465 non-local postfix.service no",
                "tcp 25 local postfix.service no\ntcp 587 non-local postfix.service no",
            ],
        ),
        (
            "service-failed-units",
            "active_units",
            &["a.service simple active running 0"],
            &["a.service simple failed failed 0"],
        ),
        (
            "service-restart-loop",
            "active_units",
            &[
                "a.service simple active running 0",
                "a.service simple active running 5",
                "getty@tty1.service idle active running 6",
                "serial-getty@ttyS0.service idle active running 40",
            ],
            &[
                "a.service simple active running 6",
                "a.service simple activating auto-restart 6\ngetty@tty1.service idle active running 6",
            ],
        ),
    ];
    for (id, read, clean, finding) in cases {
        let check = get(&library, id);
        let state = |value: &str| state_of(&check, "debian 13", &[(read_of(read), value)]).0;
        for value in clean {
            assert_eq!(state(value), State::Clean, "{id} {value}");
        }
        for value in finding {
            assert_eq!(state(value), State::Finding, "{id} {value}");
        }
    }
    // Each package alone is a finding.
    for (id, _, _, _, reads) in SERVICE_CHECKS {
        if !id.starts_with("package-") {
            continue;
        }
        let check = get(&library, id);
        for own in reads {
            let values = |value: &'static str| -> Vec<(ReadKey, &str)> {
                reads
                    .iter()
                    .map(|r| (read_of(r), if r == own { value } else { "not-installed" }))
                    .collect()
            };
            assert_eq!(
                state_of(&check, "debian 13", &values("1.0-1")),
                (State::Finding, None, read_of(own).words),
                "{id} {own}"
            );
            assert_eq!(
                state_of(&check, "debian 13", &values("not-installed")).0,
                State::Clean,
                "{id} {own}"
            );
        }
    }
}
