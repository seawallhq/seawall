//! The checks of `time`, on values of their facts.

use crate::common;

use checks::{Class, NoPlan, PlanInputs, ReadKey, State};

use common::{RELEASES, built_in, get, item, state_of, time::TIME_CHECKS};

#[test]
fn the_time_checks_match_their_table() {
    let library = built_in();
    for (id, exposure, baseline, unit, reads) in TIME_CHECKS {
        let check = get(&library, id);
        assert_eq!(check.area(), "time", "{id}");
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
            .map(|k| {
                let line = format!("{} {}", k.fact.name(), k.words.join(" "));
                line.trim_end().to_string()
            })
            .collect();
        assert_eq!(needed, reads, "{id}");
        // The helper performs no step of the area, so a finding gives the advice and no plan.
        let (class, refusal) = match unit {
            Some(_) => (Class::Reversible, NoPlan::NotYetAvailable),
            None => (Class::HumanOnly, NoPlan::HumanOnly),
        };
        assert_eq!(check.class(), class, "{id}");
        assert_eq!(check.unit(), unit, "{id}");
        assert_eq!(check.no_plan(), Some(refusal), "{id}");
        assert_eq!(
            check.plan(&item(reads[0], &["x"]), &PlanInputs::default()),
            Err(refusal),
            "{id}"
        );
    }
}

/// The values that `range/plants.toml` does not have.
#[test]
fn the_edge_values_of_the_time_checks() {
    // The check, the values that are clean and the values that are a finding, in read order.
    type Case = (
        &'static str,
        &'static [&'static [&'static str]],
        &'static [&'static [&'static str]],
    );
    let cases: [Case; 6] = [
        (
            "time-daemon-active",
            &[&["enabled active", "not-found"]],
            &[&["not-found", "enabled failed"]],
        ),
        // The check reads what runs now, not what starts at the next boot.
        (
            "time-one-daemon",
            &[
                &["enabled active", "enabled inactive"],
                &["enabled inactive", "enabled active"],
            ],
            &[],
        ),
        // The chrony.conf of a removed chrony sets no server of the daemon that runs.
        (
            "time-servers-set",
            &[&["unset", "enabled active", "ntp.example"]],
            &[
                &["unset", "not-found", "ntp.example"],
                &["unset", "enabled active", "unset"],
            ],
        ),
        (
            "time-synchronised",
            &[],
            &[&["ntp=yes synced=no local_rtc=no"]],
        ),
        // The default of chrony is 10, so an unset value is clean.
        (
            "time-chrony-maxpoll",
            &[
                &["10", "enabled active"],
                &["unset", "enabled active"],
                &["12", "not-found"],
            ],
            &[&["11", "enabled active"]],
        ),
        ("time-chrony-user", &[&["_chrony"]], &[]),
    ];
    let library = built_in();
    for (id, clean, finding) in cases {
        let check = get(&library, id);
        let expected = clean
            .iter()
            .map(|values| (values, State::Clean))
            .chain(finding.iter().map(|values| (values, State::Finding)));
        for (values, expected) in expected {
            let reads = check.needed_reads();
            assert_eq!(reads.len(), values.len(), "{id}");
            let given: Vec<(ReadKey, &str)> =
                reads.into_iter().zip(values.iter().copied()).collect();
            for distribution in RELEASES {
                let (state, reason, _) = state_of(&check, distribution, &given);
                assert_eq!(
                    (state, reason),
                    (expected, None),
                    "{id} {distribution} {values:?}"
                );
            }
        }
    }
}
