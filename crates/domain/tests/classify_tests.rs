//! The classes of an address and their order, with and without the feature `test-ranges`. The
//! addresses are ones that both builds treat alike.

use std::net::IpAddr;

use domain::classify::{Class, classify};
use domain::data::{Providers, parse_providers};
use domain::net::Policy;
use domain::net::ipnet::IpNet;

const RANGES: &str = "\
3.0.0.0/8 aws
3.5.0.0/16 github
8.8.8.0/24 azure
8.8.8.0/24 google-cloud
2600:1900::/28 google-cloud
";
const SUFFIXES: &str = "\
azure.example azure
cdn.azure.example fastly
github.io github
";

fn list() -> Providers {
    parse_providers(RANGES, SUFFIXES).expect("the list")
}

/// The class and the provider of an address of a host with this chain, where 3.0.0.0/8, 9.9.9.0/24,
/// 127.0.0.0/8 and 2600::/16 are declared.
fn class(address: &str, chain: &[&str]) -> (&'static str, Option<String>) {
    let address: IpAddr = address.parse().expect("an address");
    let chain: Vec<String> = chain.iter().map(|name| (*name).to_owned()).collect();
    let declared: Vec<IpNet> = ["3.0.0.0/8", "9.9.9.0/24", "127.0.0.0/8", "2600::/16"]
        .iter()
        .map(|range| range.parse().expect("a range"))
        .collect();
    let list = list();
    let class = classify(address, &chain, &declared, &list, Policy::standard());
    let provider = match class {
        Class::ThirdParty(provider) => Some(provider.to_owned()),
        _ => None,
    };
    (class.as_str(), provider)
}

fn third_party(provider: &str) -> (&'static str, Option<String>) {
    ("third_party", Some(provider.to_owned()))
}

#[test]
fn the_first_class_that_matches_holds() {
    // Reserved, also in a declared range and with a name at a provider.
    for address in ["127.0.0.1", "169.254.169.254", "::1", "::ffff:8.8.8.8"] {
        assert_eq!(class(address, &["a.github.io"]), ("reserved", None));
    }
    // A provider's address, also in a declared range.
    assert_eq!(class("3.1.1.1", &[]), third_party("aws"));
    assert_eq!(class("2600:1900::1", &[]), third_party("google-cloud"));
    // A name at a provider, also in a declared range.
    assert_eq!(class("9.9.9.9", &["a.github.io"]), third_party("github"));
    assert_eq!(class("1.1.1.1", &["a.github.io"]), third_party("github"));
    assert_eq!(class("9.9.9.9", &["www.own.example"]), ("declared", None));
    assert_eq!(class("2600::1", &[]), ("declared", None));
    assert_eq!(
        class("1.1.1.1", &["www.own.example"]),
        ("unconfirmed", None)
    );
    assert_eq!(class("1.1.1.1", &[]), ("unconfirmed", None));
}

#[test]
fn every_link_of_the_chain_counts() {
    let own = "www.own.example";
    for chain in [
        &["a.github.io", own][..],
        &[own, "a.github.io"],
        &[own, "a.github.io", own],
    ] {
        assert_eq!(class("9.9.9.9", chain), third_party("github"), "{chain:?}");
    }
}

#[test]
fn a_name_matches_a_suffix_at_a_dot() {
    for name in [
        "github.io",
        "a.github.io",
        "a.b.github.io",
        "A.GitHub.IO",
        "a.github.io.",
    ] {
        assert_eq!(class("1.1.1.1", &[name]), third_party("github"), "{name}");
    }
    for name in [
        "notgithub.io",
        "github.io.example",
        "io",
        "a.github.io..",
        "",
    ] {
        assert_eq!(class("1.1.1.1", &[name]), ("unconfirmed", None), "{name}");
    }
}

#[test]
fn the_longest_match_gives_the_provider() {
    assert_eq!(class("3.4.1.1", &[]), third_party("aws"));
    assert_eq!(class("3.5.1.1", &[]), third_party("github"));
    // Two providers of one range: the first by name.
    assert_eq!(class("8.8.8.8", &[]), third_party("azure"));
    // The address comes before the name.
    assert_eq!(class("3.4.1.1", &["a.github.io"]), third_party("aws"));
    let names = ["a.azure.example", "a.cdn.azure.example"];
    assert_eq!(class("1.1.1.1", &names[..1]), third_party("azure"));
    assert_eq!(class("1.1.1.1", &names[1..]), third_party("fastly"));
    assert_eq!(class("1.1.1.1", &names), third_party("fastly"));
}
