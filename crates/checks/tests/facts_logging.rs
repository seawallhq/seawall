//! The checks of `logging`, on values of their facts.

mod common;

use checks::{Class, NoPlan, PlanInputs, ReadKey, State};

use common::{
    RELEASES, built_in, get, item,
    logging::{LOGGING_CHECKS, LoggingFix},
    state_of,
};

#[test]
fn the_logging_checks_match_their_table() {
    let library = built_in();
    for (id, exposure, baseline, fix, reads) in LOGGING_CHECKS {
        let check = get(&library, id);
        assert_eq!(check.area(), "logging", "{id}");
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
        let needed: Vec<String> = check
            .needed_reads()
            .iter()
            .map(|k| format!("{} {}", k.fact.name(), k.words.join(" ")))
            .collect();
        assert_eq!(needed, reads, "{id}");
        // The helper performs no step of the area, so a finding gives the advice and no plan.
        let (class, setting, unit, refusal) = match fix {
            LoggingFix::Setting(s) => (Class::Reversible, Some(s), None, NoPlan::NotYetAvailable),
            LoggingFix::Unit(u) => (Class::Reversible, None, Some(u), NoPlan::NotYetAvailable),
            LoggingFix::Advice => (Class::HumanOnly, None, None, NoPlan::HumanOnly),
        };
        assert_eq!(check.class(), class, "{id}");
        assert_eq!(check.setting(), setting, "{id}");
        assert_eq!(check.unit(), unit, "{id}");
        assert_eq!(check.no_plan(), Some(refusal), "{id}");
        let words = check.needed_reads()[0].words.join(" ");
        assert_eq!(
            check.plan(&item(&words, &["x"]), &PlanInputs::default()),
            Err(refusal),
            "{id}"
        );
    }
}

/// The state of a `logging` check on a distribution with these values of its reads, in read order.
fn logging_state(id: &str, distribution: &str, values: &[&str]) -> State {
    let check = get(&built_in(), id);
    let reads = check.needed_reads();
    assert_eq!(reads.len(), values.len(), "{id}");
    let values: Vec<(ReadKey, &str)> = reads.into_iter().zip(values.iter().copied()).collect();
    let (state, reason, _) = state_of(&check, distribution, &values);
    assert_eq!(reason, None, "{id} {values:?}");
    state
}

#[test]
fn the_edge_values_of_the_logging_checks() {
    // The check, the values that are clean and the values that are a finding.
    type Case = (
        &'static str,
        &'static [&'static [&'static str]],
        &'static [&'static [&'static str]],
    );
    let cases: [Case; 10] = [
        (
            "logging-journal-remote-off",
            &[&["not-found"], &["disabled inactive"], &["masked inactive"]],
            &[
                &["enabled active"],
                &["disabled active"],
                &["enabled inactive"],
            ],
        ),
        (
            "logging-rsyslog-no-listen",
            &[&["unset"; 7]],
            &[
                &[
                    "present", "unset", "unset", "unset", "unset", "unset", "unset",
                ],
                &[
                    "unset", "present", "unset", "unset", "unset", "unset", "unset",
                ],
                &[
                    "unset", "unset", "present", "unset", "unset", "unset", "unset",
                ],
                &[
                    "unset", "unset", "unset", "present", "unset", "unset", "unset",
                ],
                &[
                    "unset", "unset", "unset", "unset", "present", "unset", "unset",
                ],
                &[
                    "unset", "unset", "unset", "unset", "unset", "present", "unset",
                ],
                &[
                    "unset", "unset", "unset", "unset", "unset", "unset", "present",
                ],
                &["present"; 7],
            ],
        ),
        // Without a running rsyslog, nothing is missing.
        (
            "logging-forward-to-syslog",
            &[
                &["yes", "enabled active"],
                &["no", "enabled inactive"],
                &["no", "not-found"],
                &["unset", "not-found"],
                &["unset", "disabled inactive"],
            ],
            &[&["no", "enabled active"], &["no", "disabled active"]],
        ),
        (
            "logging-journald-active",
            &[&["static active"]],
            &[&["static inactive"], &["static failed"], &["not-found"]],
        ),
        (
            "logging-journald-persistent",
            &[&["persistent"], &["auto"], &["unset"]],
            &[&["volatile"], &["none"]],
        ),
        (
            "logging-remote-host",
            &[
                &["present", "unset", "unset"],
                &["unset", "present", "unset"],
                &["unset", "unset", "https://log.example"],
                &["present", "present", "https://log.example"],
            ],
            &[&["unset", "unset", "unset"]],
        ),
        (
            "logging-rsyslog-active",
            &[&["not-found"], &["enabled active"], &["static active"]],
            &[
                &["disabled active"],
                &["disabled inactive"],
                &["enabled inactive"],
                &["enabled failed"],
                &["masked inactive"],
                &["masked active"],
            ],
        ),
        (
            "logging-rsyslog-file-mode",
            &[&["0640"], &["0600"], &["unset"]],
            &[&["0644"], &["0660"], &["0641"]],
        ),
        (
            "logging-journald-compress",
            &[&["yes"], &["512"], &["unset"]],
            &[&["no"]],
        ),
        (
            "logging-logrotate-present",
            &[&["enabled active"], &["disabled active"]],
            &[
                &["enabled inactive"],
                &["disabled inactive"],
                &["not-found"],
            ],
        ),
    ];
    for (id, clean, finding) in cases {
        for distribution in RELEASES {
            for values in clean {
                let state = logging_state(id, distribution, values);
                assert_eq!(state, State::Clean, "{id} {distribution} {values:?}");
            }
            for values in finding {
                let state = logging_state(id, distribution, values);
                assert_eq!(state, State::Finding, "{id} {distribution} {values:?}");
            }
        }
    }
}

/// Without the key, journald uses the default that it was built with: no on Debian 13 and Ubuntu
/// 24.04, and yes on Debian 12 and Ubuntu 22.04.
#[test]
fn an_unset_forward_to_syslog_is_a_finding_where_journald_does_not_forward() {
    for (distribution, expected) in [
        ("debian 13", State::Finding),
        ("ubuntu 24.04", State::Finding),
        ("debian 12", State::Clean),
        ("ubuntu 22.04", State::Clean),
    ] {
        let values = ["unset", "enabled active"];
        let state = logging_state("logging-forward-to-syslog", distribution, &values);
        assert_eq!(state, expected, "{distribution}");
    }
}
