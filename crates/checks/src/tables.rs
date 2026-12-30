//! The tables that several checks share: "Check format" of docs/designs/check_library.md and the
//! rows of docs/designs/check_library_catalogue.md.
//!
//! An area file writes its lists inline, so a person reads a check in one place. The tests here
//! hold the lists of checks-library/firewall.toml equal to these tables.

use protocol::names;
use protocol::release::{Family, release_of};

use crate::compare::Unexpected;

/// The TCP ports of management interfaces, which `management-port-public` reads.
pub const MANAGEMENT_PORTS: [u16; 1] = [8080];

/// The units that can listen on a non-local address without a finding of
/// `firewall-unexpected-listener`. The SSH port has the unit that opened it, `ssh.socket` on Ubuntu 24.04.
/// `networking.service` holds the DHCP client of an interface
/// that ifupdown starts at boot. A hotplug interface has it in `ifup@<interface>.service`, which
/// no exact name can hold, so the check leaves out the UDP ports of DHCP clients instead. The names are
/// those of the family.
pub fn expected_listeners(family: Family) -> Vec<&'static str> {
    let server = names::ssh(family);
    let units = [
        Some(server.service),
        Some(server.socket),
        Some("systemd-resolved.service"),
        names::CHRONY.get(Some(family)),
        Some("systemd-networkd.service"),
        names::NETWORK.get(Some(family)),
    ];
    units.into_iter().flatten().collect()
}

/// A release and the ends of its security support. Each end is a day, `YYYY-MM-DD`, and the support
/// has ended on that day.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupportedRelease {
    /// The release, as [`release_of`] gives it.
    pub release: &'static str,
    /// The name of the support that ends on `support_end`, as a finding says it.
    pub support: &'static str,
    /// The end of the security support that comes with the release: LTS for Debian, standard
    /// security maintenance for Ubuntu, maintenance support for RHEL.
    pub support_end: &'static str,
    /// The extended support programmes and the end of each, in time order. Empty when none exists.
    pub extended: &'static [(&'static str, &'static str)],
}

/// Paid, and from a third party.
const ELTS: &str = "Debian ELTS";
const PRO: &str = "Ubuntu Pro";
const LEGACY: &str = "Ubuntu Pro with the Legacy add-on";

/// The page calls it an add-on of RHEL, under more than one name.
const RHEL_EXTENDED: &str = "Red Hat extended life cycle support";

/// A release whose support is free.
const fn release(
    release: &'static str,
    support_end: &'static str,
    extended: &'static [(&'static str, &'static str)],
) -> SupportedRelease {
    SupportedRelease {
        release,
        support: "free security support",
        support_end,
        extended,
    }
}

/// A release of RHEL, whose updates need a subscription.
const fn rhel(
    release: &'static str,
    support_end: &'static str,
    extended: &'static [(&'static str, &'static str)],
) -> SupportedRelease {
    SupportedRelease {
        release,
        support: "maintenance support",
        support_end,
        extended,
    }
}

/// The day on which the pages of Debian and Ubuntu in [`SUPPORTED_RELEASES`] were read. A clock
/// before it is wrong, on every release.
pub const RELEASES_READ_ON: &str = "2026-12-22";

/// The table `supported_releases`, which `support_ended` reads. The dates come from the pages of
/// the publishers. Those of Debian and Ubuntu were read on [`RELEASES_READ_ON`], and those of the Red
/// Hat family on 2026-12-28:
///
/// *   <https://www.debian.org/releases/> for Debian: "End of LTS" and "End of ELTS". The page
///     marks the end of ELTS of Debian 7 as approximate.
/// *   <https://ubuntu.com/about/release-cycle> for Ubuntu 26.10 and the LTS releases from 14.04 to
///     26.04. It names only months.
/// *   <https://ubuntu.com/project/docs/release-team/list-of-releases/> for Ubuntu 12.04 LTS and
///     the ended interim releases. It names only a month for 25.10 and for the end of the extended
///     support of 12.04.
/// *   <https://access.redhat.com/product-life-cycles/api/v1/products?name=Red%20Hat%20Enterprise%20Linux>
///     for RHEL: "Maintenance support" and the add-on for the extended life cycle.
/// *   `SUPPORT_END` of `/etc/os-release` for Rocky Linux, in the packages
///     `rocky-release-9.9-1.1.el9` and `rocky-release-10.3-1.1.el10` of
///     <https://download.rockylinux.org/pub/rocky/>.
/// *   <https://wiki.almalinux.org/release-notes/> for AlmaLinux. Its `SUPPORT_END` is one day later.
///
/// An end that names only a month is the last day of that month.
///
/// The table starts at Debian 7 and Ubuntu 12.04, because older releases have no
/// `/etc/os-release`, so `os_release` prints no value for them.
#[rustfmt::skip]
pub const SUPPORTED_RELEASES: [SupportedRelease; 43] = [
    release("debian 13", "2030-06-30", &[(ELTS, "2035-06-30")]),
    release("debian 12", "2028-06-30", &[(ELTS, "2033-06-30")]),
    release("debian 11", "2026-08-31", &[(ELTS, "2031-06-30")]),
    release("debian 10", "2024-06-30", &[(ELTS, "2029-06-30")]),
    release("debian 9", "2022-07-01", &[(ELTS, "2027-06-30")]),
    release("debian 8", "2020-06-30", &[(ELTS, "2025-06-30")]),
    release("debian 7", "2018-05-31", &[(ELTS, "2020-06-30")]),
    release("ubuntu 26.04", "2031-05-31", &[(PRO, "2036-05-31"), (LEGACY, "2041-05-31")]),
    release("ubuntu 24.04", "2029-05-31", &[(PRO, "2034-05-31"), (LEGACY, "2039-05-31")]),
    release("ubuntu 22.04", "2027-05-31", &[(PRO, "2032-05-31"), (LEGACY, "2037-05-31")]),
    release("ubuntu 20.04", "2025-05-31", &[(PRO, "2030-05-31"), (LEGACY, "2035-05-31")]),
    release("ubuntu 18.04", "2023-05-31", &[(PRO, "2028-05-31"), (LEGACY, "2033-05-31")]),
    release("ubuntu 16.04", "2021-04-30", &[(PRO, "2026-05-31"), (LEGACY, "2031-05-31")]),
    release("ubuntu 14.04", "2019-04-30", &[(PRO, "2024-05-31"), (LEGACY, "2029-05-31")]),
    release("ubuntu 12.04", "2017-04-28", &[(PRO, "2019-04-30")]),
    release("ubuntu 26.10", "2027-07-31", &[]),
    release("ubuntu 25.10", "2026-07-31", &[]),
    release("ubuntu 25.04", "2026-01-15", &[]),
    release("ubuntu 24.10", "2025-07-10", &[]),
    release("ubuntu 23.10", "2024-07-11", &[]),
    release("ubuntu 23.04", "2024-01-25", &[]),
    release("ubuntu 22.10", "2023-07-20", &[]),
    release("ubuntu 21.10", "2022-07-14", &[]),
    release("ubuntu 21.04", "2022-01-20", &[]),
    release("ubuntu 20.10", "2021-07-22", &[]),
    release("ubuntu 19.10", "2020-07-17", &[]),
    release("ubuntu 19.04", "2020-01-23", &[]),
    release("ubuntu 18.10", "2019-07-18", &[]),
    release("ubuntu 17.10", "2018-07-19", &[]),
    release("ubuntu 17.04", "2018-01-13", &[]),
    release("ubuntu 16.10", "2017-07-20", &[]),
    release("ubuntu 15.10", "2016-07-28", &[]),
    release("ubuntu 15.04", "2016-02-04", &[]),
    release("ubuntu 14.10", "2015-07-23", &[]),
    release("ubuntu 13.10", "2014-07-17", &[]),
    release("ubuntu 13.04", "2014-01-27", &[]),
    release("ubuntu 12.10", "2014-05-16", &[]),
    rhel("rhel 10", "2035-05-31", &[(RHEL_EXTENDED, "2039-05-31")]),
    rhel("rhel 9", "2032-05-31", &[(RHEL_EXTENDED, "2036-05-31")]),
    release("rocky 10", "2035-05-31", &[]),
    release("rocky 9", "2032-05-31", &[]),
    release("almalinux 10", "2035-05-31", &[]),
    release("almalinux 9", "2032-05-31", &[]),
];

/// The release of the test range whose tests count for this release. The range does not run every
/// release of the Red Hat family: another one with the same major number stands in for it. Every
/// other release stands for itself. The table for people is in checks-library/README.md.
pub fn range_release(release: &str) -> &str {
    match release {
        "rhel 9" | "almalinux 9" => "rocky 9",
        "rhel 10" | "rocky 10" => "almalinux 10",
        _ => release,
    }
}

/// Whether the text is a real day in the form `YYYY-MM-DD`. Texts of this form sort in date order.
fn is_day(text: &str) -> bool {
    let b = text.as_bytes();
    let form = b.len() == 10
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            _ => c.is_ascii_digit(),
        });
    if !form {
        return false;
    }
    let number = |part: &[u8]| part.iter().fold(0, |n, c| n * 10 + u32::from(c - b'0'));
    let (year, month, day) = (number(&b[..4]), number(&b[5..7]), number(&b[8..]));
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=days).contains(&day)
}

/// The fields of the finding for a value of `os_release` whose security support has ended on the day
/// `today`, or `None` while it still runs: the release, the end of the support, and each extended
/// programme with its end. The day of an end counts as ended. The table has whole releases, so a
/// minor release that gets no more updates is not found.
///
/// A `today` that is no real day, or is before [`RELEASES_READ_ON`], is
/// [`Unexpected::Clock`] for every release. A release that the table does not hold is
/// [`Unexpected::Release`].
pub(crate) fn support_ended(value: &str, today: &str) -> Result<Option<Vec<String>>, Unexpected> {
    if !is_day(today) || today < RELEASES_READ_ON {
        return Err(Unexpected::Clock);
    }
    let release = release_of(value);
    let row = SUPPORTED_RELEASES
        .iter()
        .find(|row| row.release == release)
        .ok_or(Unexpected::Release)?;
    if today < row.support_end {
        return Ok(None);
    }
    let mut fields = vec![
        release.to_string(),
        format!("{} ended {}", row.support, row.support_end),
    ];
    if row.extended.is_empty() {
        fields.push("no extended support".to_string());
    }
    for (programme, end) in row.extended {
        let word = if today < *end { "until" } else { "ended" };
        fields.push(format!("{programme} {word} {end}"));
    }
    Ok(Some(fields))
}

#[cfg(test)]
mod tests {
    use protocol::args::valid_distribution;
    use protocol::facts::Fact;
    use protocol::recipe::NFTABLES_UNIT;
    use protocol::steps::StepType;
    use protocol::tables::UNITS_ENABLE;

    use super::*;
    use crate::compare::Comparison;
    use crate::library::{Library, pattern_id};

    #[test]
    fn the_firewall_area_holds_the_tables() {
        let library = Library::built_in().unwrap();
        let ports: Vec<String> = library
            .check("management-port-public")
            .unwrap()
            .reads
            .iter()
            .map(|r| r.key.words.join(" "))
            .collect();
        assert_eq!(ports, MANAGEMENT_PORTS.map(|p| p.to_string()));

        let check = library.check("firewall-unexpected-listener").unwrap();
        let reads = &check.reads;
        assert_eq!(reads.len(), 2);
        let units = |release: &String| {
            let units = expected_listeners(names::family_of(release));
            Comparison::NotIn(units.into_iter().map(str::to_string).collect())
        };
        let lists: Vec<Comparison> = check.distributions().iter().map(units).collect();
        assert!(!lists.is_empty());
        for read in reads {
            let Comparison::AnyLine(table) = &read.finding_when else {
                panic!("not any_line: {:?}", read.finding_when);
            };
            for units in &lists {
                assert_eq!(table.get(&4), Some(&vec![units.clone()]));
            }
            assert!(read.by_distribution.is_empty());
        }
    }

    /// The releases that every check with exact releases lists.
    const RELEASES: [&str; 4] = ["debian 13", "ubuntu 24.04", "debian 12", "ubuntu 22.04"];

    /// The releases that a check leaves out, as pairs of a check id and a release. Each pair has its
    /// reason in checks-library/README.md.
    const LEFT_OUT: [(&str, &str); 1] = [("audit-aide-scheduled", "ubuntu 22.04")];

    /// Whether each check has the releases given, once each and in any order, without those that
    /// `left_out` gives for it, and at least one.
    fn covered(
        checks: &[(&str, Vec<&str>)],
        releases: &[&str],
        left_out: &[(&str, &str)],
    ) -> Result<(), String> {
        for (id, release) in left_out {
            if !checks.iter().any(|(check, _)| check == id) {
                return Err(format!("{id}: no such check"));
            }
            if !releases.contains(release) {
                return Err(format!("{id}: {release} is not a release of the library"));
            }
        }
        for (id, listed) in checks {
            let wanted: Vec<&str> = releases
                .iter()
                .copied()
                .filter(|release| !left_out.contains(&(*id, *release)))
                .collect();
            if wanted.is_empty() {
                return Err(format!("{id}: no release is left"));
            }
            let (mut left, mut right) = (listed.clone(), wanted.clone());
            left.sort_unstable();
            right.sort_unstable();
            if left != right {
                return Err(format!("{id}: lists {listed:?}, not {wanted:?}"));
            }
        }
        Ok(())
    }

    #[test]
    fn the_checks_cover_every_release_of_the_library() {
        let library = Library::built_in().unwrap();
        let supported = |release: &str| SUPPORTED_RELEASES.iter().any(|row| row.release == release);
        for release in RELEASES {
            assert!(supported(release), "{release}");
        }
        let strict = library.profile("strict").unwrap();
        for check in &strict {
            let id = check.id();
            for release in check
                .distributions()
                .iter()
                .filter(|d| pattern_id(d).is_none())
            {
                assert!(
                    supported(release),
                    "{id}: {release} has no row in SUPPORTED_RELEASES"
                );
                // Without the stand-in, the check can have no plant that the range runs.
                let stand_in = range_release(release);
                assert!(
                    check.runs_on(stand_in),
                    "{id}: lists {release} and not {stand_in}, which stands in for it on the range"
                );
            }
        }
        // The fault: a check, a step, the firewall fix or the list of listeners names a unit whose name in
        // the Red Hat family nobody decided about.
        let mut units = expected_listeners(Family::Debian);
        units.push(NFTABLES_UNIT);
        for read in strict.iter().flat_map(|check| &check.reads) {
            if read.key.fact == Fact::Unit {
                units.push(read.key.words[0].as_str());
            }
        }
        for (step, entries) in [
            (StepType::ServiceEnable, UNITS_ENABLE),
            (
                StepType::ConfigSet,
                &["journald", "timesyncd", "auditd"][..],
            ),
        ] {
            units.extend(
                entries
                    .iter()
                    .map(|entry| step.unit_value(&[entry]).unwrap().unit),
            );
        }
        for unit in units {
            let known = names::UNITS.iter().any(|row| row.debian == unit);
            assert!(known, "{unit} has no row in names.rs");
        }
        // A pattern, such as "debian *", needs no list.
        let checks: Vec<(&str, Vec<&str>)> = strict
            .into_iter()
            .filter(|check| check.names_exact_releases())
            .map(|check| {
                let listed = check.distributions().iter().map(String::as_str).collect();
                (check.id(), listed)
            })
            .collect();
        assert_eq!(covered(&checks, &RELEASES, &LEFT_OUT), Ok(()));
    }

    #[test]
    fn a_release_is_left_out_only_with_an_entry() {
        let releases = ["debian 13", "debian 12"];
        let all = ("a", vec!["debian 13", "debian 12"]);
        let one = ("b", vec!["debian 13"]);
        let checks = [all.clone(), one.clone()];
        assert_eq!(covered(&checks, &releases, &[("b", "debian 12")]), Ok(()));
        let other_order = [("a", vec!["debian 12", "debian 13"])];
        assert_eq!(covered(&other_order, &releases, &[]), Ok(()));
        for (checks, left_out, error) in [
            (&checks[..], &[][..], "b: lists"),
            (&checks[..1], &[("a", "debian 12")][..], "a: lists"),
            (
                &[("a", vec!["debian 13", "debian 12", "debian 12"])][..],
                &[],
                "a: lists",
            ),
            (&checks[..1], &[("c", "debian 12")], "c: no such check"),
            (
                &checks[..1],
                &[("a", "debian 1")],
                "a: debian 1 is not a release of the library",
            ),
            (
                &[("a", vec![])][..],
                &[("a", "debian 13"), ("a", "debian 12")],
                "a: no release is left",
            ),
        ] {
            let got = covered(checks, &releases, left_out).unwrap_err();
            assert!(got.starts_with(error), "{got:?}, not {error:?}");
        }
    }

    #[test]
    fn the_rows_of_the_supported_releases_are_valid() {
        assert!(is_day(RELEASES_READ_ON));
        for (i, row) in SUPPORTED_RELEASES.iter().enumerate() {
            let name = row.release;
            assert!(valid_distribution(name), "{name}");
            assert!(Family::of(name).is_some(), "{name} has no family");
            assert!(
                SUPPORTED_RELEASES[..i].iter().all(|r| r.release != name),
                "{name} is repeated"
            );
            let mut before = row.support_end;
            assert!(is_day(before), "{name} {before}");
            for (programme, end) in row.extended {
                assert!(is_day(end), "{name} {end}");
                assert!(before < *end, "{name} {programme} {end}");
                before = end;
            }
        }
    }

    #[test]
    fn days() {
        for day in ["2026-12-22", "2024-02-29", "2000-02-29", "1970-01-01"] {
            assert!(is_day(day), "{day}");
        }
        for text in [
            "",
            "2026-13-01",
            "2026-00-10",
            "2026-04-31",
            "2026-01-00",
            "2026-02-29",
            "2100-02-29",
            "2026-1-01",
            "2026/01/01",
            "2026-01-01 ",
            "+026-01-01",
        ] {
            assert!(!is_day(text), "{text:?}");
        }
    }
}
