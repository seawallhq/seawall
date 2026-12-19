//! Debian version forms and order.

use std::cmp::Ordering;

use protocol::debver::{
    compare_debian_versions, compare_part, split_debian_version, valid_debian_version, weight,
};

#[test]
fn forms() {
    for ok in [
        "1.0",
        "1:2.3-4",
        "2.36-9+deb12u7",
        "1.0~rc1",
        "0",
        "1.2-3-4",
        "10:1a.b+c~d",
    ] {
        assert!(valid_debian_version(ok), "{ok}");
    }
    for bad in [
        "", "a1.0", "1.0-", ":1.0", "x:1.0", "1.0 ", "1.0-a_b", "-1", "1:", "1.0/2", "+1:2.0-1",
    ] {
        assert!(!valid_debian_version(bad), "{bad}");
    }
}

#[test]
fn split() {
    assert_eq!(split_debian_version("1.0"), (None, "1.0", None));
    assert_eq!(
        split_debian_version("1:2.3-4-5"),
        (Some("1"), "2.3-4", Some("5"))
    );
}

#[test]
fn compares_as_dpkg_does() {
    let cmp = compare_debian_versions;
    assert_eq!(cmp("1.0~rc1", "1.0"), Ordering::Less);
    assert_eq!(cmp("1:0.9", "2.0"), Ordering::Greater);
    assert_eq!(cmp("1.0-1", "1.0-2"), Ordering::Less);
    assert_eq!(cmp("2.30", "2.4"), Ordering::Greater);
    assert_eq!(cmp("1.0", "1.0"), Ordering::Equal);
    assert_eq!(cmp("1.0a", "1.0+"), Ordering::Less);
    assert_eq!(cmp("1.0", "1.0a"), Ordering::Less);
    assert_eq!(cmp("2.36-9+deb12u7", "2.36-9+deb12u10"), Ordering::Less);
    assert_eq!(cmp("1.01", "1.1"), Ordering::Equal);
    assert_eq!(cmp("0:1.0", "1.0"), Ordering::Equal);
}

#[test]
fn weights() {
    assert!(weight(Some(b'~')) < weight(None));
    assert!(weight(None) < weight(Some(b'a')));
    assert!(weight(Some(b'Z')) < weight(Some(b'a')));
    assert!(weight(Some(b'z')) < weight(Some(b'+')));
    assert!(weight(Some(b'+')) < weight(Some(b'.')));
    assert_eq!(weight(Some(b'7')), weight(None));
    assert_eq!(compare_part("", ""), Ordering::Equal);
    assert_eq!(compare_part("~~", "~~a"), Ordering::Less);
    assert_eq!(compare_part("~", ""), Ordering::Less);
    assert_eq!(compare_part("", "a"), Ordering::Less);
}

/// The order of deb-version(7): `~~` before `~~a` before `~` before the end before a letter
/// before every other character, digit runs as numbers, then the revision, and the epoch first.
/// `dpkg --compare-versions` gives the same order.
#[test]
fn sorts_as_deb_version_says() {
    let sorted = [
        "1.0~~", "1.0~~a", "1.0~", "1.0-0~1", "1.0", "1.0-1", "1.0-1.1", "1.0-2", "1.0-10", "1.0a",
        "1.0+", "1.0.1", "1.1", "1.9", "1.10", "2", "1:0.1", "2:0~1",
    ];
    let mut list = sorted.to_vec();
    list.reverse();
    list.sort_by(|a, b| compare_debian_versions(a, b));
    assert_eq!(list, sorted);
    for (i, a) in sorted.iter().enumerate() {
        assert!(valid_debian_version(a), "{a}");
        for b in &sorted[i + 1..] {
            assert_eq!(compare_debian_versions(a, b), Ordering::Less, "{a} {b}");
            assert_eq!(compare_debian_versions(b, a), Ordering::Greater, "{b} {a}");
        }
    }
}
