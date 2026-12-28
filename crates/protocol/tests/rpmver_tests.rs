//! RPM version form and order.

use std::cmp::Ordering::{self, Equal, Greater, Less};

use generated_input::check;
use generated_input::proptest::prelude::*;
use protocol::rpmver::RpmVersion;

/// The inputs of each property.
const CASES: u32 = 256;

fn parse(text: &str) -> RpmVersion<'_> {
    RpmVersion::parse(text).unwrap_or_else(|| panic!("refused: {text:?}"))
}

fn compare(a: &str, b: &str) -> Ordering {
    parse(a).compare(&parse(b))
}

/// RPM 4.16.1.3 and 4.19.1.1 give the same answer for each row.
#[test]
fn compares_as_rpm_does() {
    for (a, order, b) in [
        ("1.0~rc1", Less, "1.0"),
        ("1.0^git1", Greater, "1.0"),
        ("1.0^git1", Less, "1.0.1"),
        ("1.0^git1", Less, "1.0^git2"),
        ("1.0~rc1^git1", Greater, "1.0~rc1"),
        ("9.9p1", Less, "9.9p1.1"),
        ("16.el9_9", Less, "16.el9_9.rocky.0.1"),
        ("17.el9_9", Greater, "16.el9_9.rocky.0.1"),
        ("1.0a", Less, "1.0.1"),
        ("1.05", Equal, "1.5"),
        ("2_0", Equal, "2.0"),
        ("fc4", Equal, "fc.4"),
        ("10", Less, "10a"),
        ("a", Less, "1"),
        ("1.0.", Equal, "1.0"),
        // The rules inside a segment and between two segments.
        ("1.9", Less, "1.10"),
        ("1", Less, "1.0"),
        ("1.0^git1", Less, "1.0a"),
        ("1.ab", Less, "1.b"),
        ("1.A", Less, "1.a"),
        ("1+0", Equal, "1.0"),
        ("1.18446744073709551616", Greater, "1.18446744073709551615"),
        // The epoch, then the version, then the release.
        ("1:0.1-1", Greater, "2.0-1"),
        ("0:1.0-1", Equal, "1.0-1"),
        ("10:1", Greater, "9:1"),
        ("1.0-2", Less, "1.1-1"),
        ("1.0-1", Less, "1.0-2"),
        ("1.0", Less, "1.0-~1"),
    ] {
        assert_eq!(compare(a, b), order, "{a} {b}");
        assert_eq!(compare(b, a), order.reverse(), "{b} {a}");
    }
}

#[test]
fn forms() {
    for ok in ["4294967295:1", "1..0"] {
        assert!(RpmVersion::parse(ok).is_some(), "{ok:?}");
    }
    for bad in [
        "",
        "1:",
        "-1",
        "1.0-",
        ".",
        "1.0-~",
        ":1.0",
        "x:1.0",
        "+1:1.0",
        "4294967296:1",
        "1:2:3",
        "1-2-3",
        "1.0 1",
        "1.0/1",
        "1.0\n",
        "1.0\u{e9}",
    ] {
        assert!(RpmVersion::parse(bad).is_none(), "{bad:?}");
    }
}

#[test]
fn any_text_is_read_or_refused() {
    let text = || prop_oneof!["\\PC{0,12}", "[01aZ\u{e9}:~^._+ -]{0,12}"];
    check(CASES, (text(), text()), |(a, b)| {
        if let (Some(a), Some(b)) = (RpmVersion::parse(&a), RpmVersion::parse(&b)) {
            a.compare(&b);
        }
        Ok(())
    });
    let part = "[0-9A-Za-z._+~^]{0,6}[0-9A-Za-z][0-9A-Za-z._+~^]{0,6}";
    let built = (prop::option::of(any::<u32>()), part, prop::option::of(part));
    check(CASES, built, |(epoch, version, release)| {
        let epoch = epoch.map_or(String::new(), |e| format!("{e}:"));
        let release = release.map_or(String::new(), |r| format!("-{r}"));
        parse(&format!("{epoch}{version}{release}"));
        Ok(())
    });
}

/// The small alphabet makes equal and nearly equal parts common.
#[test]
fn the_order_is_consistent() {
    let version = || "(0:|1:)?[01a.~^]{0,3}[01a](-[01a.~^]{0,2}[01a])?";
    check(CASES, (version(), version(), version()), |(a, b, c)| {
        prop_assert_eq!(compare(&b, &a), compare(&a, &b).reverse());
        let mut sorted = [&a, &b, &c];
        sorted.sort_by(|a, b| compare(a, b));
        let [low, middle, high] = sorted;
        let steps = compare(low, middle).then(compare(middle, high));
        prop_assert_eq!(compare(low, high), steps, "{} {} {}", low, middle, high);
        Ok(())
    });
}
