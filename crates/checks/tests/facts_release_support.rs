//! The check of the free support of a release, on days before and after its end.

use crate::common;

use std::collections::BTreeMap;

use checks::{Context, Evaluation, Fact, library};
use protocol::release::release_of;

use common::{built_in, complete, get, item, key};

/// The evaluation of `boot-os-supported` on a target with this value of `os_release`, on the day
/// `today`.
fn support_on(value: &str, today: &str) -> Evaluation {
    get(&built_in(), "boot-os-supported").evaluate(&Context {
        distribution: Some(release_of(value)),
        reads: &BTreeMap::from([(key(Fact::OsRelease, &[]), complete(value))]),
        requirements: &BTreeMap::new(),
        today,
        advisories: None,
    })
}

#[test]
fn a_release_past_its_free_support_is_a_finding() {
    let finding = |release: &str, today: &str, fields: &[&str]| {
        let e = support_on(release, today);
        assert_eq!(e.state, library::State::Finding, "{release} {today}");
        assert_eq!(e.reason, None, "{release} {today}");
        let fields: Vec<&str> = std::iter::once(release_of(release))
            .chain(fields.iter().copied())
            .collect();
        assert_eq!(e.items, [item("os_release", &fields)], "{release} {today}");
    };
    let clean = |release: &str, today: &str| {
        let e = support_on(release, today);
        assert_eq!(e.state, library::State::Clean, "{release} {today}");
        assert!(e.reason.is_none() && e.items.is_empty());
    };
    for release in [
        "debian 13",
        "debian 12",
        "ubuntu 26.04",
        "ubuntu 24.04",
        "ubuntu 22.04",
    ] {
        clean(release, "2026-12-22");
    }
    // Past the free support, with extended support that still runs.
    finding(
        "debian 11",
        "2026-12-22",
        &[
            "free security support ended 2026-08-31",
            "Debian ELTS until 2031-06-30",
        ],
    );
    finding(
        "ubuntu 20.04",
        "2026-12-22",
        &[
            "free security support ended 2025-05-31",
            "Ubuntu Pro until 2030-05-31",
            "Ubuntu Pro with the Legacy add-on until 2035-05-31",
        ],
    );
    // Between the ends of two programmes.
    finding(
        "ubuntu 16.04",
        "2026-12-22",
        &[
            "free security support ended 2021-04-30",
            "Ubuntu Pro ended 2026-05-31",
            "Ubuntu Pro with the Legacy add-on until 2031-05-31",
        ],
    );
    // Past all support. These two are the oldest releases of the table.
    finding(
        "debian 7",
        "2026-12-22",
        &[
            "free security support ended 2018-05-31",
            "Debian ELTS ended 2020-06-30",
        ],
    );
    finding(
        "ubuntu 12.04",
        "2026-12-22",
        &[
            "free security support ended 2017-04-28",
            "Ubuntu Pro ended 2019-04-30",
        ],
    );
    finding(
        "ubuntu 23.10",
        "2026-12-22",
        &[
            "free security support ended 2024-07-11",
            "no extended support",
        ],
    );
    // The Red Hat family, also with a minor release.
    const NINE: (&str, &str) = ("2032-05-30", "2032-05-31");
    const TEN: (&str, &str) = ("2035-05-30", "2035-05-31");
    for (release, (before, end), support, extended) in [
        ("rhel 9", NINE, "maintenance", Some("2036-05-31")),
        ("rhel 9.9", NINE, "maintenance", Some("2036-05-31")),
        ("rhel 10", TEN, "maintenance", Some("2039-05-31")),
        ("rocky 9", NINE, "free security", None),
        ("rocky 9.9", NINE, "free security", None),
        ("rocky 10", TEN, "free security", None),
        ("almalinux 9", NINE, "free security", None),
        ("almalinux 10", TEN, "free security", None),
        ("almalinux 10.3", TEN, "free security", None),
    ] {
        clean(release, before);
        let extended = extended.map_or("no extended support".to_string(), |end| {
            format!("Red Hat extended life cycle support until {end}")
        });
        let ended = format!("{support} support ended {end}");
        finding(release, end, &[&ended, &extended]);
    }
    // The day before an end, the day of the end and the day after.
    clean("ubuntu 22.04", "2027-05-30");
    for today in ["2027-05-31", "2027-06-01"] {
        finding(
            "ubuntu 22.04",
            today,
            &[
                "free security support ended 2027-05-31",
                "Ubuntu Pro until 2032-05-31",
                "Ubuntu Pro with the Legacy add-on until 2037-05-31",
            ],
        );
    }
    for (today, word) in [
        ("2031-06-29", "until"),
        ("2031-06-30", "ended"),
        ("2031-07-01", "ended"),
    ] {
        finding(
            "debian 11",
            today,
            &[
                "free security support ended 2026-08-31",
                &format!("Debian ELTS {word} 2031-06-30"),
            ],
        );
    }
}

#[test]
fn a_release_that_the_table_does_not_hold_is_never_clean() {
    for release in ["debian 99", "debian 6", "ubuntu 27.04", "ubuntu 24.04.1"] {
        for today in ["2026-12-22", "2099-01-01"] {
            let e = support_on(release, today);
            assert_eq!(e.state, library::State::CheckFailed, "{release}");
            assert_eq!(e.reason.as_deref(), Some("release_unknown"), "{release}");
            assert!(e.items.is_empty());
        }
    }
    // Another distribution has no line, and neither has another release of the Red Hat family.
    for release in ["fedora 40", "centos 9", "rocky 8.10", "rocky 9.9.1"] {
        let state = support_on(release, "2026-12-22").state;
        assert_eq!(state, library::State::Skipped, "{release}");
    }
}

#[test]
fn a_day_before_the_table_was_read_is_never_clean() {
    assert_eq!(checks::tables::RELEASES_READ_ON, "2026-12-22");
    for release in ["debian 13", "debian 10", "debian 99"] {
        for today in [
            "2026-12-21",
            "1970-01-01",
            "",
            "2026-13-01",
            "9999",
            "2027-1-1",
        ] {
            let e = support_on(release, today);
            assert_eq!(e.state, library::State::CheckFailed, "{release} {today:?}");
            assert_eq!(
                e.reason.as_deref(),
                Some("clock_too_early"),
                "{release} {today:?}"
            );
        }
        let reason = support_on(release, "2026-12-22").reason;
        assert_ne!(reason.as_deref(), Some("clock_too_early"), "{release}");
    }
}
