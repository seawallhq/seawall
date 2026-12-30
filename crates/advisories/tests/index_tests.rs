//! Tests of the index: how it is built, which fixes it gives and how old its data can be.

use std::collections::BTreeMap;

use advisories::form::{
    Channel, DataError, Entry, FORM_VERSION, Meta, RPM_FORM_VERSION, ReleaseFile, ReleaseMeta,
};
use advisories::index::{AdvisoryIndex, FreshIndex};
use advisories::rpm::{Module, RpmEntry, RpmFile};
use protocol::plan_block::parse_utc;

use Channel::{DebianElts, Free, UbuntuPro};

const DATA_TIME: &str = "2026-01-02T03:04:05Z";

fn file(release: &str, entries: &[(&str, &str, Channel)]) -> ReleaseFile {
    ReleaseFile {
        form_version: FORM_VERSION,
        release: release.to_string(),
        entries: entries
            .iter()
            .map(|(source, version, channel)| Entry {
                source: source.to_string(),
                version: version.to_string(),
                channel: *channel,
                ids: vec!["CVE-2026-0001".to_string()],
            })
            .collect(),
    }
}

fn meta(releases: &[(&str, usize)]) -> Meta {
    let release = |entries: usize| ReleaseMeta {
        url: "https://feed.example/data".to_string(),
        fetch_time: DATA_TIME.to_string(),
        feed_time: None,
        data_time: DATA_TIME.to_string(),
        download_sha256: "0".repeat(64),
        file_sha256: "0".repeat(64),
        entries: u32::try_from(entries).unwrap(),
    };
    Meta {
        form_version: FORM_VERSION,
        generation: "20260102T030405Z".to_string(),
        releases: releases
            .iter()
            .map(|(id, entries)| (id.to_string(), release(*entries)))
            .collect::<BTreeMap<_, _>>(),
    }
}

fn index(release: &str, entries: &[(&str, &str, Channel)]) -> AdvisoryIndex {
    AdvisoryIndex::build(file(release, entries), &meta(&[(release, entries.len())])).unwrap()
}

fn fresh(index: &AdvisoryIndex) -> FreshIndex<'_> {
    index.fresh(index.data_time(), 1).unwrap()
}

/// The versions of the free and of the subscription fixes.
fn fixes<'a>(
    index: &'a AdvisoryIndex,
    source: &str,
    installed: &str,
) -> (Vec<&'a str>, Vec<&'a str>) {
    let fixes = fresh(index).fixes_above(source, installed).unwrap();
    let versions = |entries: Vec<&'a Entry>| entries.iter().map(|e| e.version.as_str()).collect();
    (versions(fixes.free), versions(fixes.subscription))
}

const NONE: [&str; 0] = [];
const UBUNTUS: [&str; 4] = [
    "ubuntu-20.04",
    "ubuntu-22.04",
    "ubuntu-24.04",
    "ubuntu-26.04",
];

// --- Build -----------------------------------------------------------------------------------

#[test]
fn a_release_that_meta_does_not_list_is_missing() {
    let error = AdvisoryIndex::build(
        file("debian-13", &[("alpha", "1.0", Free)]),
        &meta(&[("debian-12", 1)]),
    )
    .unwrap_err();
    assert!(matches!(error, DataError::Missing(_)), "{error:?}");
}

#[test]
fn an_empty_release_is_missing_and_the_others_build() {
    let meta = meta(&[("debian-12", 0), ("debian-13", 1)]);
    let error = AdvisoryIndex::build(file("debian-12", &[]), &meta).unwrap_err();
    assert!(matches!(error, DataError::Missing(_)), "{error:?}");
    let index = AdvisoryIndex::build(file("debian-13", &[("alpha", "1.0", Free)]), &meta).unwrap();
    assert_eq!(index.release().id, "debian-13");
    assert_eq!(index.data_time(), parse_utc(DATA_TIME).unwrap());
}

#[test]
fn a_wrong_entry_count_is_invalid() {
    for count in [0, 2] {
        let error = AdvisoryIndex::build(
            file("debian-13", &[("alpha", "1.0", Free)]),
            &meta(&[("debian-13", count)]),
        )
        .unwrap_err();
        assert!(matches!(error, DataError::Invalid(_)), "{error:?}");
    }
}

#[test]
fn a_value_made_by_hand_is_checked_again() {
    let good = || file("debian-13", &[("alpha", "1.0", Free)]);
    let one = meta(&[("debian-13", 1)]);
    let build = |change: &dyn Fn(&mut ReleaseFile)| {
        let mut file = good();
        change(&mut file);
        AdvisoryIndex::build(file, &one).unwrap_err()
    };
    let error = build(&|f| f.entries[0].version = "1.0-".to_string());
    assert!(matches!(error, DataError::Invalid(_)), "{error:?}");
    let error = build(&|f| f.entries[0].channel = UbuntuPro);
    assert!(matches!(error, DataError::Invalid(_)), "{error:?}");
    let error = build(&|f| {
        let mut same = f.entries[0].clone();
        same.version = "0:1.0-0".to_string();
        f.entries.push(same);
    });
    assert!(error.to_string().contains("they are equal"), "{error}");
    let error = build(&|f| f.release = "debian-10".to_string());
    assert!(matches!(error, DataError::Invalid(_)), "{error:?}");
    let error = build(&|f| f.form_version = 2);
    assert!(matches!(error, DataError::UnknownForm(_)), "{error:?}");
    // The parser picks the form by the version, so only a file made by hand reaches this check.
    let mut rpm = rpm_file(true, &[("alpha", None, "0:1.0-1")]);
    rpm.form_version = FORM_VERSION;
    let error = AdvisoryIndex::build(rpm, &meta(&[("rocky-9", 1)])).unwrap_err();
    assert!(matches!(error, DataError::UnknownForm(_)), "{error:?}");

    for bad in ["", "2026-02-30T00:00:00Z", "1969-12-31T23:59:59Z"] {
        let mut meta = one.clone();
        meta.releases.get_mut("debian-13").unwrap().data_time = bad.to_string();
        let error = AdvisoryIndex::build(good(), &meta).unwrap_err();
        assert!(matches!(error, DataError::Invalid(_)), "{error:?}");
    }

    let mut later_form = one.clone();
    later_form.form_version = 2;
    let error = AdvisoryIndex::build(good(), &later_form).unwrap_err();
    assert!(matches!(error, DataError::UnknownForm(_)), "{error:?}");

    // The feed is older than the data time says, so `fresh` would accept old data.
    let mut old_feed = one.clone();
    old_feed.releases.get_mut("debian-13").unwrap().feed_time =
        Some("2025-12-03T03:04:05Z".to_string());
    let error = AdvisoryIndex::build(good(), &old_feed).unwrap_err();
    assert!(matches!(error, DataError::Invalid(_)), "{error:?}");
}

// --- Fixes -----------------------------------------------------------------------------------

#[test]
fn the_fixes_above_a_version_come_highest_first() {
    let index = index(
        "debian-13",
        &[
            ("alpha", "1.0-2", Free),
            ("beta", "9.0-1", Free),
            ("alpha", "1.0-10", Free),
            ("alpha-tools", "8.0-1", Free),
            ("alpha", "1.0-9", Free),
        ],
    );
    assert_eq!(
        fixes(&index, "alpha", "1.0-1"),
        (vec!["1.0-10", "1.0-9", "1.0-2"], vec![])
    );
    // Equal is not above.
    assert_eq!(fixes(&index, "alpha", "1.0-9"), (vec!["1.0-10"], vec![]));
    assert_eq!(fixes(&index, "alpha", "1.0-10"), (vec![], vec![]));
    for unknown in ["alph", "alpha-", "gamma", ""] {
        assert_eq!(fixes(&index, unknown, "0"), (vec![], vec![]), "{unknown}");
    }
    let entry = fresh(&index).fixes_above("beta", "1").unwrap().free[0];
    assert_eq!((entry.source.as_str(), entry.ids.len()), ("beta", 1));
}

#[test]
fn a_subscription_fix_counts_only_above_every_free_fix() {
    for (release, paid) in [("ubuntu-22.04", UbuntuPro), ("debian-11", DebianElts)] {
        let index = index(
            release,
            &[
                ("alpha", "1.0-1", paid),
                ("alpha", "1.0-3", Free),
                ("alpha", "1.0-3", paid),
                ("alpha", "1.0-4", paid),
                ("alpha", "1.0-5", paid),
                ("beta", "2.0-1", paid),
            ],
        );
        assert_eq!(
            fixes(&index, "alpha", "1.0-0"),
            (vec!["1.0-3"], vec!["1.0-5", "1.0-4"])
        );
        // At the last free fix, the subscription fixes stay.
        assert_eq!(
            fixes(&index, "alpha", "1.0-3"),
            (vec![], vec!["1.0-5", "1.0-4"])
        );
        assert_eq!(fixes(&index, "alpha", "1.0-4"), (vec![], vec!["1.0-5"]));
        assert_eq!(fixes(&index, "alpha", "1.0-5"), (vec![], vec![]));
        assert_eq!(fixes(&index, "beta", "1.0-1"), (vec![], vec!["2.0-1"]));
    }
}

#[test]
fn an_installed_version_outside_the_form_is_invalid() {
    let index = index("debian-13", &[("alpha", "1.0-1", Free)]);
    for source in ["alpha", "unknown"] {
        for bad in ["", "1.0-", "none", "1.0 1"] {
            let error = fresh(&index).fixes_above(source, bad).unwrap_err();
            assert!(matches!(error, DataError::Invalid(_)), "{error:?}");
        }
    }
}

#[test]
fn a_signed_kernel_finds_the_fixes_of_its_kernel() {
    let debian = index(
        "debian-12",
        &[("linux", "6.1.2-1", Free), ("linux-6.12", "6.12.2-1", Free)],
    );
    assert_eq!(
        fixes(&debian, "linux-signed-amd64", "6.1.1-1").0,
        ["6.1.2-1"]
    );
    assert_eq!(
        fixes(&debian, "linux-signed-6.12-arm64", "6.12.1-1").0,
        ["6.12.2-1"]
    );
    let ubuntu = index(
        "ubuntu-22.04",
        &[
            ("linux", "5.15.0-2.2", Free),
            ("linux-hwe-6.8", "6.8.0-2.2", Free),
        ],
    );
    assert_eq!(
        fixes(&ubuntu, "linux-signed", "5.15.0-1.1").0,
        ["5.15.0-2.2"]
    );
    assert_eq!(
        fixes(&ubuntu, "linux-signed-hwe-6.8", "6.8.0-1.1").0,
        ["6.8.0-2.2"]
    );
}

// --- FIPS versions ---------------------------------------------------------------------------

#[track_caller]
fn missing(index: &AdvisoryIndex, source: &str, installed: &str) {
    let error = fresh(index).fixes_above(source, installed).unwrap_err();
    assert!(matches!(error, DataError::Missing(_)), "{error:?}");
    assert!(error.to_string().contains(source), "{error}");
}

#[test]
fn a_fips_version_is_compared_with_fips_versions_only() {
    let free = ("openssl", "1.1.1f-1ubuntu2.24", Free);
    let both = index(
        "ubuntu-20.04",
        &[free, ("openssl", "1.1.1f-1ubuntu2.fips.24.4", UbuntuPro)],
    );
    assert_eq!(
        fixes(&both, "openssl", "1.1.1f-1ubuntu2.fips.7"),
        (vec![], vec!["1.1.1f-1ubuntu2.fips.24.4"])
    );
    assert_eq!(
        fixes(&both, "openssl", "1.1.1f-1ubuntu2.23"),
        (vec!["1.1.1f-1ubuntu2.24"], vec![])
    );
    assert_eq!(
        fixes(&both, "openssl", "1.1.1f-1ubuntu2.24"),
        (vec![], vec![])
    );
    // At the last FIPS fix there is an entry to compare with, so the answer is empty.
    assert_eq!(
        fixes(&both, "openssl", "1.1.1f-1ubuntu2.fips.24.4"),
        (vec![], vec![])
    );

    let free_only = index("ubuntu-20.04", &[free]);
    missing(&free_only, "openssl", "1.1.1f-1ubuntu2.fips.7");
    missing(&free_only, "gmp", "2:6.2.0+dfsg-4ubuntu0.1+Fips1");
}

#[test]
fn the_fips_marker_has_any_letter_case() {
    let index = index(
        "ubuntu-22.04",
        &[
            ("openssl", "3.0.2-0ubuntu1.29", Free),
            ("openssl", "3.0.2-0ubuntu1.29+Fips1", UbuntuPro),
        ],
    );
    assert_eq!(
        fixes(&index, "openssl", "3.0.2-0ubuntu1.25+Fips1"),
        (vec![], vec!["3.0.2-0ubuntu1.29+Fips1"])
    );
    assert_eq!(
        fixes(&index, "openssl", "3.0.2-0ubuntu1.25"),
        (vec!["3.0.2-0ubuntu1.29"], vec![])
    );
    missing(&index, "gmp", "2:6.2.1+dfsg-3ubuntu1+Fips1");
}

#[test]
fn every_entry_of_a_fips_source_counts() {
    let index = index(
        "ubuntu-20.04",
        &[
            ("linux-gcp-fips", "5.4.0-1067.71~20.04.1", UbuntuPro),
            ("linux-gcp-fips", "5.4.0-1173.183+fips1", UbuntuPro),
            ("linux-fips", "5.4.0-1100.110", UbuntuPro),
        ],
    );
    assert_eq!(
        fixes(&index, "linux-gcp-fips", "5.4.0-1067.71~20.04.1"),
        (vec![], vec!["5.4.0-1173.183+fips1"])
    );
    assert_eq!(
        fixes(&index, "linux-gcp-fips", "5.4.0-1000.1+fips1"),
        (
            vec![],
            vec!["5.4.0-1173.183+fips1", "5.4.0-1067.71~20.04.1"]
        )
    );
    assert_eq!(
        fixes(&index, "linux-signed-fips", "5.4.0-1099.109"),
        (vec![], vec!["5.4.0-1100.110"])
    );
}

#[test]
fn a_fips_source_with_no_entry_is_missing_also_without_the_marker() {
    let index = index(
        "ubuntu-20.04",
        &[("linux-fips", "5.4.0-1100.110", UbuntuPro)],
    );
    for installed in ["5.4.0-1100.110", "5.4.0-1100.110+fips1"] {
        missing(&index, "linux-aws-fips", installed);
        let error = fresh(&index)
            .fixes_above("linux-signed-aws-fips", installed)
            .unwrap_err();
        assert!(matches!(error, DataError::Missing(_)), "{error:?}");
    }
    // At the last fix there is an entry to compare with, so the answer is empty.
    assert_eq!(
        fixes(&index, "linux-fips", "5.4.0-1100.110"),
        (vec![], vec![])
    );
}

#[test]
fn the_fips_sources_that_the_feed_does_not_list_are_missing() {
    for release in UBUNTUS {
        let index = index(release, &[("linux-fips", "5.4.0-1100.110", UbuntuPro)]);
        for source in [
            "linux-meta-fips",
            "linux-meta-aws-fips",
            "linux-restricted-modules-fips",
            "linux-restricted-signatures-fips",
            "ubuntu-fips",
            "openjdk-11-fips",
        ] {
            missing(&index, source, "1.0-1");
            missing(&index, source, "1.0-1+fips1");
        }
    }
    // Ubuntu 26.04 has no FIPS ecosystem, so no FIPS version has an entry.
    let resolute = index("ubuntu-26.04", &[("openssl", "3.5.5-1ubuntu3.2", Free)]);
    missing(&resolute, "openssl", "3.5.5-1ubuntu3+Fips1");
}

#[test]
fn a_debian_version_has_no_fips_rule() {
    let index = index("debian-13", &[("alpha", "1.0-2", Free)]);
    assert_eq!(
        fixes(&index, "alpha", "1.0-1+fips1"),
        (vec!["1.0-2"], vec![])
    );
    assert_eq!(fixes(&index, "beta", "1.0-1+fips1"), (vec![], vec![]));
}

// --- Sources that the data does not cover ----------------------------------------------------

#[test]
fn the_bluefield_kernel_is_missing_where_the_data_does_not_cover_it() {
    for release in ["ubuntu-22.04", "ubuntu-24.04"] {
        let index = index(release, &[("linux", "5.15.0-2.2", Free)]);
        missing(&index, "linux-bluefield", "5.15.0-1.1");
        let error = fresh(&index)
            .fixes_above("linux-signed-bluefield", "5.15.0-1.1")
            .unwrap_err();
        assert!(matches!(error, DataError::Missing(_)), "{error:?}");
        assert_eq!(fixes(&index, "linux-aws", "5.15.0-1.1"), (vec![], vec![]));
    }
    // The feed of Ubuntu 20.04 has this kernel in an ecosystem that the data covers.
    let focal = index(
        "ubuntu-20.04",
        &[("linux-bluefield", "5.4.0-2.2", UbuntuPro)],
    );
    assert_eq!(
        fixes(&focal, "linux-signed-bluefield", "5.4.0-1.1"),
        (vec![], vec!["5.4.0-2.2"])
    );
}

/// The answer for a signed source names the kernel under the feed's name.
#[track_caller]
fn missing_signed(index: &AdvisoryIndex, kernel: &str, installed: &str) {
    let signed = kernel.replacen("linux", "linux-signed", 1);
    let error = fresh(index).fixes_above(&signed, installed).unwrap_err();
    assert!(matches!(error, DataError::Missing(_)), "{error:?}");
    let message = error.to_string();
    assert!(message.contains(index.release().id), "{message}");
    // The message does not say that the data has no fix: it can have one of the FIPS line.
    assert!(message.contains("no entry to compare"), "{message}");
    assert!(message.ends_with(&format!(" {kernel}")), "{message}");
}

#[test]
fn a_signed_kernel_with_no_entry_is_missing_on_ubuntu() {
    for release in UBUNTUS {
        let index = index(
            release,
            &[
                ("linux-aws", "7.0.0-3.3", Free),
                ("linux-gcp", "7.0.0-3.3+fips1", UbuntuPro),
            ],
        );
        // The last name is in no list and in no archive.
        for kernel in ["linux", "linux-vmware-6.17", "linux-later-9.9"] {
            missing_signed(&index, kernel, "7.0.0-1.1");
        }
        // The only entry is a FIPS version, which a normal version is not compared with.
        missing_signed(&index, "linux-gcp", "7.0.0-1.1");
        // With an entry to compare with, the answer can be empty.
        for (installed, free) in [
            ("7.0.0-1.1", &["7.0.0-3.3"][..]),
            ("7.0.0-3.3", &[]),
            ("7.0.0-4.4", &[]),
        ] {
            assert_eq!(
                fixes(&index, "linux-signed-aws", installed),
                (free.to_vec(), vec![])
            );
        }
    }
    // The rule is for Ubuntu only.
    let trixie = index("debian-13", &[("alpha", "1.0-1", Free)]);
    assert_eq!(
        fixes(&trixie, "linux-signed-amd64", "6.12.1-1"),
        (vec![], vec![])
    );
}

#[test]
fn a_kernel_for_which_the_feed_lists_no_fix_is_missing_until_it_has_an_entry() {
    let other = ("alpha", "1.0-1", Free);
    for (release, kernels) in [
        (
            "ubuntu-22.04",
            &[
                "linux-allwinner-5.17",
                "linux-azure-fde-5.19",
                "linux-mtk",
                "linux-nvidia-5.19",
                "linux-oracle-5.19",
                "linux-oracle-6.2",
                "linux-starfive-5.17",
                "linux-vmware-6.8",
            ][..],
        ),
        (
            "ubuntu-24.04",
            &[
                "linux-aws-6.11",
                "linux-azure-fde-6.14",
                "linux-azure-nvidia-6.17",
                "linux-nvidia-6.14",
                "linux-nvidia-bos-7.0",
                "linux-qcom",
                "linux-realtime-6.11",
                "linux-renesas",
                "linux-vmware-6.17",
            ][..],
        ),
        (
            "ubuntu-26.04",
            &[
                "linux-aws-7.3",
                "linux-aws-nvidia",
                "linux-azure-7.3",
                "linux-gcp-nvidia",
                "linux-hwe-7.3",
                "linux-nvidia-7.3",
                "linux-nvidia-tegra",
            ][..],
        ),
    ] {
        let without = index(release, &[other]);
        for kernel in kernels {
            missing(&without, kernel, "7.3.0-1.1");
            missing_signed(&without, kernel, "7.3.0-1.1");
            let with = index(release, &[other, (kernel, "7.3.0-2.2", Free)]);
            assert_eq!(
                fixes(&with, kernel, "7.3.0-1.1"),
                (vec!["7.3.0-2.2"], vec![])
            );
            assert_eq!(fixes(&with, kernel, "7.3.0-2.2"), (vec![], vec![]));
        }
        // A source with a similar name that is no kernel.
        assert_eq!(fixes(&without, "linux-base", "4.5"), (vec![], vec![]));
    }
    // The list is by release.
    for (release, kernel) in [
        ("ubuntu-22.04", "linux-vmware-6.17"),
        ("ubuntu-24.04", "linux-hwe-7.3"),
        ("ubuntu-26.04", "linux-oracle-6.2"),
    ] {
        let index = index(release, &[other]);
        assert_eq!(fixes(&index, kernel, "7.3.0-1.1"), (vec![], vec![]));
    }
}

#[test]
fn a_kernel_module_source_of_ubuntu_is_missing_until_it_has_an_entry() {
    let other = ("alpha", "1.0-1", Free);
    let without = index("ubuntu-26.04", &[other]);
    for source in [
        "linux-main-modules",
        "linux-main-modules-hwe-7.3",
        "linux-main-signed",
        "linux-main-signed-aws",
        "linux-restricted-modules",
        "linux-restricted-modules-nvidia-bos",
        "linux-restricted-signatures",
        "linux-restricted-signatures-oem-7.3",
        // In no archive on 2026-12-23: the rule covers later kernel lines too.
        "linux-main-modules-later-9.9",
    ] {
        missing(&without, source, "7.0.0-1.1");
        let with = index("ubuntu-26.04", &[other, (source, "7.0.0-2.2", Free)]);
        assert_eq!(
            fixes(&with, source, "7.0.0-1.1"),
            (vec!["7.0.0-2.2"], vec![])
        );
        assert_eq!(fixes(&with, source, "7.0.0-2.2"), (vec![], vec![]));
    }
    // An entry of one source is no entry of another one.
    let one = index("ubuntu-26.04", &[("linux-main-modules", "7.0.0-2.2", Free)]);
    missing(&one, "linux-main-modules-aws", "7.0.0-1.1");
    // Only the whole name, or a name that goes on with `-`, is a module source.
    for source in ["linux-main", "linux-main-modulesx", "linux-restricted"] {
        assert_eq!(fixes(&without, source, "7.0.0-1.1"), (vec![], vec![]));
    }
    // The rule is for every release of Ubuntu.
    for release in ["ubuntu-20.04", "ubuntu-22.04", "ubuntu-24.04"] {
        let index = index(release, &[other]);
        missing(&index, "linux-restricted-modules", "6.8.0-1.1");
    }
}

// --- Versions of each release ----------------------------------------------------------------

#[test]
fn the_versions_of_each_release_have_the_order_of_dpkg() {
    for (release, lower, higher) in [
        ("debian-11", "1.1.1w-0+deb11u5", "1.1.1w-0+deb11u10"),
        ("debian-12", "6.12.122-1~deb12u1", "6.12.122-1"),
        ("debian-13", "3.5.4-1", "3.5.4-1+deb13u1"),
        ("ubuntu-20.04", "5.15.0-1078.87~20.04.1", "5.15.0-1078.87"),
        (
            "ubuntu-20.04",
            "1.1.1f-1ubuntu2.24",
            "1.1.1f-1ubuntu2.24+esm1",
        ),
        ("ubuntu-22.04", "1.2.3-1", "1.2.3-1ubuntu0.22.04.1"),
    ] {
        let index = index(release, &[("alpha", lower, Free), ("alpha", higher, Free)]);
        assert_eq!(fixes(&index, "alpha", lower).0, [higher]);
        assert_eq!(fixes(&index, "alpha", higher).0, NONE);
        assert_eq!(fixes(&index, "alpha", "0").0, [higher, lower]);
    }
}

// --- Age -------------------------------------------------------------------------------------

#[test]
fn data_past_its_age_or_from_the_future_is_stale() {
    let index = index("debian-13", &[("alpha", "1.0-1", Free)]);
    let time = index.data_time();
    let week = 7 * 86_400;
    let stale = |now: u64| match index.fresh(now, 7) {
        Ok(_) => false,
        Err(DataError::Stale(_)) => true,
        Err(other) => panic!("{other:?}"),
    };
    assert!(!stale(time));
    assert!(!stale(time + week));
    assert!(stale(time + week + 1));
    assert!(!stale(time - 3600));
    assert!(stale(time - 3601));
    assert!(stale(0));
    assert!(stale(u64::MAX));
    assert!(index.fresh(u64::MAX, u32::MAX).is_err());
}

// --- RPM packages ----------------------------------------------------------------------------

/// A file of Rocky Linux 9. Each entry has a package, a stream of the module `nodejs` or none,
/// and a version.
fn rpm_file(complete: bool, entries: &[(&str, Option<&str>, &str)]) -> RpmFile {
    RpmFile {
        form_version: RPM_FORM_VERSION,
        release: "rocky-9".to_string(),
        complete,
        credits: vec!["Made-up data".to_string()],
        entries: entries
            .iter()
            .map(|(package, stream, version)| RpmEntry {
                package: package.to_string(),
                version: version.to_string(),
                module: stream.map(nodejs),
                ids: vec!["CVE-2026-0001".to_string()],
            })
            .collect(),
    }
}

fn rpm_index(complete: bool, entries: &[(&str, Option<&str>, &str)]) -> AdvisoryIndex {
    let meta = meta(&[("rocky-9", entries.len())]);
    AdvisoryIndex::build(rpm_file(complete, entries), &meta).unwrap()
}

fn nodejs(stream: &str) -> Module {
    Module {
        name: "nodejs".to_string(),
        stream: stream.to_string(),
    }
}

/// The versions of the fixes, or the reason of the error.
fn rpm_fixes<'a>(
    index: &'a AdvisoryIndex,
    package: &str,
    stream: Option<&str>,
    installed: &str,
) -> Result<Vec<&'a str>, &'static str> {
    let module = stream.map(nodejs);
    let fixes = fresh(index).rpm_fixes_above(package, module.as_ref(), installed);
    fixes
        .map(|fixes| fixes.iter().map(|e| e.version.as_str()).collect())
        .map_err(|error| match error {
            DataError::Missing(_) => "missing",
            DataError::Invalid(_) => "invalid",
            other => panic!("{other:?}"),
        })
}

/// An empty list reads as "no fix is missing", so data with gaps must never give one.
#[test]
fn data_that_is_not_complete_never_gives_an_empty_list() {
    let entries = [("alpha", None, "0:2.0-1")];
    for (package, installed, fixes) in [
        ("alpha", "0:1.0-1", &["0:2.0-1"][..]),
        ("alpha", "0:2.0-1", &[]),
        ("alpha", "0:3.0-1", &[]),
        ("absent", "0:1.0-1", &[]),
    ] {
        let answer = |complete| {
            let index = rpm_index(complete, &entries);
            rpm_fixes(&index, package, None, installed).map(|f| f.len())
        };
        assert_eq!(answer(true), Ok(fixes.len()), "{package} {installed}");
        let expected = if fixes.is_empty() {
            Err("missing")
        } else {
            Ok(fixes.len())
        };
        assert_eq!(answer(false), expected, "{package} {installed}");
    }
}

#[test]
fn rpm_fixes_come_in_rpm_order_with_the_epoch_first() {
    let index = rpm_index(
        true,
        &[
            ("openssh", None, "0:9.9p1-16.el9_9"),
            ("bind", None, "32:9.16.23-1.el9"),
            ("openssh", None, "0:9.9p1-16.el9_9.rocky.0.1"),
            ("openssh-server", None, "0:99-1"),
        ],
    );
    let (low, high) = ("0:9.9p1-16.el9_9", "0:9.9p1-16.el9_9.rocky.0.1");
    let fixes = |package, installed| rpm_fixes(&index, package, None, installed);
    assert_eq!(fixes("openssh", "0:9.9p1-9.el9"), Ok(vec![high, low]));
    assert_eq!(fixes("openssh", low), Ok(vec![high]));
    assert_eq!(fixes("openssh", high), Ok(vec![]));
    assert_eq!(
        fixes("bind", "2:9.18.0-1.el9"),
        Ok(vec!["32:9.16.23-1.el9"])
    );
}

#[test]
fn a_package_is_compared_with_its_own_stream_only() {
    let index = rpm_index(
        true,
        &[
            ("nodejs", Some("18"), "1:18.2-1.module_el9"),
            ("nodejs", Some("20"), "1:20.2-1.module_el9"),
            ("both", None, "0:1.2-1"),
            ("both", Some("18"), "0:3.2-1.module_el9"),
            ("normal", None, "0:1.2-1"),
        ],
    );
    let fixes = |package, stream, installed| rpm_fixes(&index, package, stream, installed);
    let installed = "1:18.1-1.module_el9";
    assert_eq!(
        fixes("nodejs", Some("18"), installed),
        Ok(vec!["1:18.2-1.module_el9"])
    );
    assert_eq!(fixes("both", None, "0:1.1-1"), Ok(vec!["0:1.2-1"]));
    // Entries of other streams only, a normal build among them, cannot answer.
    for (package, stream, installed) in [
        ("nodejs", Some("22"), "1:22.1-1.module_el9"),
        ("nodejs", None, "1:99.1-1"),
        ("normal", Some("18"), "0:9.1-1.module_el9"),
    ] {
        assert_eq!(
            fixes(package, stream, installed),
            Err("missing"),
            "{package}"
        );
    }
}

#[test]
fn an_installed_rpm_version_outside_the_form_is_invalid() {
    let index = rpm_index(true, &[("alpha", None, "0:1.0-1")]);
    for package in ["alpha", "absent"] {
        for bad in ["", "not-installed", "1.0-1", "0:1.0", "0:9.0-1.module_el9"] {
            let fixes = rpm_fixes(&index, package, None, bad);
            assert_eq!(fixes, Err("invalid"), "{package} {bad}");
        }
    }
}

/// Complete data has no entry of such a name, and an empty list would read as "no fix is missing".
#[test]
fn a_name_that_no_entry_can_have_is_invalid() {
    let index = rpm_index(true, &[("alpha", None, "0:2.0-1")]);
    let answers = [("alpha ", None), ("absent", Some("1 8"))]
        .map(|(package, stream)| rpm_fixes(&index, package, stream, "0:1.0-1"));
    assert_eq!(answers, [Err("invalid"), Err("invalid")]);
}

#[test]
fn a_question_for_the_other_form_is_invalid() {
    let rpm = rpm_index(true, &[("alpha", None, "0:1.0-1")]);
    let error = fresh(&rpm).fixes_above("alpha", "0:1.0-1").unwrap_err();
    assert!(matches!(error, DataError::Invalid(_)), "{error:?}");
    let debian = index("debian-13", &[("alpha", "1.0-1", Free)]);
    assert_eq!(rpm_fixes(&debian, "alpha", None, "0:1.0-1"), Err("invalid"));
}
