//! The `[[domain]]` tables of the scope file.

use domain::net::ipnet::IpNet;
use gateway::scope::{Domain, parse};

const TARGET: &str = r#"
[[target]]
name = "web-1"
host = "192.0.2.1"
host_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJJMxwkNMB5ymiGms7byjP5enLOf1/+LHWnDXBMI/E8S"
"#;

/// A `[[domain]]` table with this name and these further lines.
fn table(name: &str, more: &str) -> String {
    format!("[[domain]]\nname = \"{name}\"\n{more}\n")
}

/// The line of a key with this list.
fn list<T: AsRef<str>>(key: &str, values: &[T]) -> String {
    let values: Vec<&str> = values.iter().map(AsRef::as_ref).collect();
    format!("{key} = {values:?}")
}

/// A table of `example.org` with these ranges.
fn with_ranges<T: AsRef<str>>(ranges: &[T]) -> String {
    table("example.org", &list("ranges", ranges))
}

fn with_selectors<T: AsRef<str>>(selectors: &[T]) -> String {
    table("example.org", &list("dkim_selectors", selectors))
}

fn domains(text: &str) -> Vec<Domain> {
    parse(text)
        .unwrap_or_else(|e| panic!("{e}: {text}"))
        .domains
}

/// Asserts that the file is refused with an error that holds this text.
fn refused(text: &str, expected: &str) {
    let error = parse(text).map(|_| ()).expect_err(text);
    assert!(error.contains(expected), "{error}: {text}");
}

/// A name of this length, in labels of at most 63 characters.
fn name_of(length: usize) -> String {
    let mut name = "a".repeat(length);
    for dot in (63..length - 1).step_by(64) {
        name.replace_range(dot..=dot, ".");
    }
    assert_eq!(name.len(), length);
    name
}

/// 65 ranges outside the reserved blocks.
fn many_ranges() -> Vec<String> {
    (0..65).map(|n| format!("8.8.{n}.0/24")).collect()
}

/// 33 selectors.
fn many_selectors() -> Vec<String> {
    (0..33).map(|n| format!("s{n}")).collect()
}

#[test]
fn the_values_of_a_table() {
    let text = format!(
        "{TARGET}{}{}",
        table(
            "example.org",
            "ranges = [\"8.8.8.0/24\", \"2a00:1450::/48\"]\ndkim_selectors = [\"s1\", \"2024.a_b-c\"]"
        ),
        table("xn--bcher-kva.example", ""),
    );
    let scope = parse(&text).expect("a scope");
    assert_eq!(scope.targets.len(), 1);
    let net = |text: &str| text.parse::<IpNet>().expect("a range");
    assert_eq!(
        scope.domains,
        [
            Domain {
                name: "example.org".into(),
                ranges: vec![net("8.8.8.0/24"), net("2a00:1450::/48")],
                dkim_selectors: vec!["s1".into(), "2024.a_b-c".into()],
            },
            Domain {
                name: "xn--bcher-kva.example".into(),
                ranges: Vec::new(),
                dkim_selectors: Vec::new(),
            },
        ]
    );
}

#[test]
fn a_file_without_a_domain_keeps_its_targets() {
    let scope = parse(TARGET).expect("a scope");
    assert!(scope.domains.is_empty());
    let target = scope.get("web-1").expect("the target");
    assert_eq!((target.host.as_str(), target.port), ("192.0.2.1", 22));
    assert!(domains("").is_empty());
}

#[test]
fn a_bad_domain_makes_the_whole_file_invalid() {
    refused(&format!("{TARGET}{}", table("Example.org", "")), "domain 1");
}

#[test]
fn the_keys() {
    refused(&table("example.org", "selectors = []"), "unknown field");
    refused(&table("example.org", "ranges = \"8.8.8.0/24\""), "");
    refused(&table("example.org", "dkim_selectors = [1]"), "");
    refused("[[domain]]\nranges = []\n", "name");
    refused("[domain]\nname = \"example.org\"\n", "");
    refused("[probe]\nhost = \"probe.example.net\"\n", "unknown field");
}

#[test]
fn the_names() {
    // The name of the proof record of a longer domain does not fit in the DNS.
    for name in ["a.b", "a.1b", &name_of(63 + 2), &name_of(238)] {
        assert_eq!(domains(&table(name, ""))[0].name, name);
    }
    let long_label = format!("{}.org", "a".repeat(64));
    for name in [
        "",
        "Example.org",
        "example.org.",
        "org",
        "_dmarc.example.org",
        "a_b.example.org",
        "-a.example.org",
        "a-.example.org",
        "a..example.org",
        "a b.example.org",
        &long_label,
        "1.2",
        &name_of(239),
        "192.0.2.10",
        "8.8.8.8",
        "2001:db8::1",
    ] {
        refused(&table(name, ""), "domain 1: the name");
    }
}

#[test]
fn a_domain_is_given_once() {
    let text = format!("{}{}", table("example.org", ""), table("example.org", ""));
    refused(&text, "domain 2: the name example.org is given twice");
}

#[test]
fn at_most_5_domains() {
    let tables = |count: usize| -> String {
        (0..count)
            .map(|n| table(&format!("d{n}.example"), ""))
            .collect()
    };
    assert_eq!(domains(&tables(5)).len(), 5);
    refused(&tables(6), "6 domains, over 5");
}

#[test]
fn the_width_of_a_range() {
    let widest = ["8.8.0.0/16", "2a00:1450::/48"];
    let narrowest = ["8.8.8.8/32", "2a00:1450::1/128"];
    for range in widest.iter().chain(&narrowest) {
        assert_eq!(domains(&with_ranges(&[range]))[0].ranges.len(), 1);
    }
    refused(&with_ranges(&["8.8.0.0/15"]), "is wider than /16");
    refused(&with_ranges(&["2a00:1450::/47"]), "is wider than /48");
}

#[test]
fn the_form_of_a_range() {
    refused(
        &with_ranges(&["8.8.8.8/24"]),
        "domain example.org: the range 8.8.8.8/24 is not in its network form, 8.8.8.0/24",
    );
    refused(
        &with_ranges(&["2a00:1450::1/64"]),
        "is not in its network form, 2a00:1450::/64",
    );
    for range in ["8.8.8.8", "8.8.8.0/33", " 8.8.8.0/24", "08.8.8.0/24", ""] {
        refused(&with_ranges(&[range]), "is not <address>/<prefix length>");
    }
}

#[test]
fn at_most_64_ranges() {
    let ranges = many_ranges();
    assert_eq!(domains(&with_ranges(&ranges[..64]))[0].ranges.len(), 64);
    refused(&with_ranges(&ranges), "65 ranges, over 64");
}

#[test]
fn a_range_in_a_reserved_block() {
    for range in [
        "0.0.0.0/16",
        "100.64.0.0/24",
        "127.0.0.0/24",
        "169.254.0.0/16",
        "192.0.0.0/24",
        // It holds the reserved blocks 192.0.0.0/24 and 192.0.2.0/24.
        "192.0.0.0/16",
        "198.18.0.0/16",
        "224.0.0.0/24",
        "255.255.255.255/32",
        "::/128",
        "::1/128",
        "::ffff:8.8.8.0/120",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "100::/64",
        "2002::/48",
        "fc00::/48",
        "fe80::/64",
        "fec0::/48",
        "ff00::/48",
    ] {
        refused(&with_ranges(&[range]), "overlaps a reserved block");
    }
}

/// Ranges in the blocks that only the feature `test-ranges` accepts.
const TEST_RANGES: [&str; 7] = [
    "10.0.0.0/16",
    "172.16.0.0/16",
    "192.168.0.0/24",
    "192.0.2.0/28",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "2001:db8:89::/48",
];

#[cfg(not(feature = "test-ranges"))]
#[test]
fn a_range_in_a_test_block_needs_the_feature() {
    for range in TEST_RANGES {
        refused(&with_ranges(&[range]), "overlaps a reserved block");
    }
}

/// This test has a name of its own, because `scripts/check.sh` runs each name once.
#[cfg(feature = "test-ranges")]
#[test]
fn a_range_in_a_test_block_with_the_feature() {
    for range in TEST_RANGES {
        assert_eq!(domains(&with_ranges(&[range]))[0].ranges.len(), 1);
    }
}

#[test]
fn the_selectors() {
    let longest = "a".repeat(63);
    let good = ["s1", "1", "a.b_c-d", &longest];
    assert_eq!(domains(&with_selectors(&good))[0].dkim_selectors, good);
    let long = "a".repeat(64);
    for bad in [
        "", "S1", ".a", "a.", "a..b", "a-", "_a", "-a", "a b", "é", &long,
    ] {
        refused(&with_selectors(&["s1", bad]), "the DKIM selector");
    }
    // `<selector>._domainkey.<domain>` has 253 characters at most.
    let under = |length| table(&name_of(length), &list("dkim_selectors", &[&longest]));
    assert_eq!(domains(&under(178))[0].dkim_selectors, [longest.as_str()]);
    refused(&under(179), "is over 253 characters");
    let many = many_selectors();
    assert_eq!(
        domains(&with_selectors(&many[..32]))[0]
            .dkim_selectors
            .len(),
        32
    );
    refused(&with_selectors(&many), "33 DKIM selectors, over 32");
}
