//! The rules that the files of `range/domain/` keep and that no program of the range checks.

use std::net::IpAddr;

fn pin(name: &str) -> &'static str {
    let pins = include_str!("../../../../range/domain/pins.env");
    pins.lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
        .expect("a pin")
}

#[test]
fn the_pins_name_the_toolchain_and_digests() {
    let toolchain = include_str!("../../../../rust-toolchain.toml");
    let version = toolchain
        .lines()
        .find_map(|line| line.strip_prefix("channel = \"")?.strip_suffix('"'))
        .expect("a channel");
    for (name, tag) in [
        ("RUST_IMAGE", format!("rust:{version}-slim-trixie")),
        ("DEBIAN_IMAGE", "debian:13-slim".to_owned()),
    ] {
        let digest = pin(name)
            .strip_prefix(&format!("docker.io/library/{tag}@sha256:"))
            .unwrap_or_else(|| panic!("{name} is not {tag}"));
        assert_eq!(digest.len(), 64, "{name}");
        assert!(digest.bytes().all(|byte| byte.is_ascii_hexdigit()));
    }
    let date = pin("DEBIAN_SNAPSHOT").as_bytes();
    assert_eq!((date.len(), date[8], date[15]), (16, b'T', b'Z'));
}

#[test]
fn the_two_range_test_zones_differ_only_in_the_proof() {
    let with = include_str!("../../../../range/domain/zones/range.test.zone");
    let without = include_str!("../../../../range/domain/zones/range.test-notoken.zone");
    let (proof, rest): (Vec<&str>, Vec<&str>) = with
        .lines()
        .partition(|line| line.starts_with("_seawall-proof "));
    assert_eq!(proof.len(), 1);
    assert_eq!(rest, without.lines().collect::<Vec<_>>());
}

/// The lines of one service of `compose.yaml`, without their indent.
fn service(name: &str) -> Vec<&'static str> {
    let compose = include_str!("../../../../range/domain/compose.yaml");
    let head = format!("  {name}:");
    compose
        .lines()
        .skip_while(|line| *line != head)
        .skip(1)
        .take_while(|line| line.starts_with("    "))
        .map(str::trim)
        .collect()
}

/// Compose before 5.6.0 refuses the context `service:builder` when the profile of `builder` is off. So
/// `builder` has no profile, and its scale keeps it from being started. Without `network_mode`, Compose
/// makes a default network for it, with a way out of the host.
#[test]
fn the_builder_is_always_enabled_and_never_started() {
    let builder = service("builder");
    assert!(builder.contains(&"scale: 0"), "{builder:?}");
    assert!(builder.contains(&"network_mode: none"), "{builder:?}");
    assert!(!builder.iter().any(|line| line.starts_with("profiles:")));
    for name in ["stub-ct", "tool"] {
        let lines = service(name);
        assert!(lines.contains(&r#"builder: "service:builder""#), "{name}");
        assert!(lines.contains(&"profiles: [lookup]"), "{name}");
    }
}

/// The lines of a provider file, each split at its one space: the value and the provider.
fn provider_lines(text: &str) -> Vec<(&str, &str)> {
    assert!(text.ends_with('\n'));
    let lines: Vec<(&str, &str)> = text
        .lines()
        .map(|line| line.split_once(' ').expect("one space"))
        .collect();
    assert!(!lines.is_empty());
    for (_, provider) in &lines {
        assert!((1..=32).contains(&provider.len()), "{provider}");
        let known = |byte: u8| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-');
        assert!(provider.bytes().all(known), "{provider}");
    }
    lines
}

#[test]
fn the_provider_files_keep_their_grammar() {
    let text = include_str!("../../../../range/domain/config/providers/ranges.txt");
    let mut ranges = Vec::new();
    for (word, _) in provider_lines(text) {
        let range: domain::net::ipnet::IpNet = word.parse().expect("a range");
        assert_eq!(range.trunc().to_string(), word, "not in its network form");
        ranges.push((range.addr().is_ipv6(), range));
    }
    assert!(ranges.is_sorted_by(|a, b| a < b), "not sorted");
    // The address of shop.range.test, in both families.
    for address in ["10.89.0.24", "2001:db8:89::24"] {
        let address: IpAddr = address.parse().expect("an address");
        assert!(ranges.iter().any(|(_, range)| range.contains(&address)));
    }

    let text = include_str!("../../../../range/domain/config/providers/cname-suffixes.txt");
    let suffixes = provider_lines(text);
    assert!(
        suffixes
            .iter()
            .all(|(suffix, _)| domain::lookup::valid_name(suffix))
    );
    assert!(suffixes.is_sorted_by(|a, b| a.0 < b.0), "not sorted");
}
