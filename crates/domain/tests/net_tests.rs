//! The reserved blocks and the address policy, with and without the feature `test-ranges`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use domain::net::Policy;
use domain::net::ipnet::IpNet;

/// Whether this build accepts the test blocks.
const HOOKS: bool = cfg!(feature = "test-ranges");

/// The blocks that no build accepts.
const NEVER: [&str; 19] = [
    "0.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "192.0.0.0/24",
    "198.18.0.0/15",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "::/128",
    "::1/128",
    "::ffff:0:0/96",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "100::/64",
    "2002::/16",
    "fc00::/7",
    "fe80::/10",
    "fec0::/10",
    "ff00::/8",
];

/// The blocks that a build with the feature accepts.
const TEST: [&str; 7] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "192.0.2.0/24",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "2001:db8::/32",
];

fn net(text: &str) -> IpNet {
    text.parse().expect("range")
}

fn ip(text: &str) -> IpAddr {
    text.parse().expect("address")
}

fn blocks() -> Vec<IpNet> {
    NEVER.iter().chain(&TEST).map(|text| net(text)).collect()
}

/// The addresses just before and just after a block, where they exist.
fn neighbours(block: &IpNet) -> Vec<IpAddr> {
    match (block.network(), block.broadcast()) {
        (IpAddr::V4(first), IpAddr::V4(last)) => {
            let before = first.to_bits().checked_sub(1);
            let after = last.to_bits().checked_add(1);
            let both = before.into_iter().chain(after);
            both.map(|bits| Ipv4Addr::from_bits(bits).into()).collect()
        }
        (IpAddr::V6(first), IpAddr::V6(last)) => {
            let before = first.to_bits().checked_sub(1);
            let after = last.to_bits().checked_add(1);
            let both = before.into_iter().chain(after);
            both.map(|bits| Ipv6Addr::from_bits(bits).into()).collect()
        }
        _ => unreachable!("one family"),
    }
}

#[test]
fn the_edges_of_each_block() {
    let policy = Policy::standard();
    for text in NEVER {
        let block = net(text);
        assert!(!policy.allows(block.network()), "first of {text}");
        assert!(!policy.allows(block.broadcast()), "last of {text}");
    }
    for text in TEST {
        let block = net(text);
        assert_eq!(policy.allows(block.network()), HOOKS, "first of {text}");
        assert_eq!(policy.allows(block.broadcast()), HOOKS, "last of {text}");
    }
    let blocks = blocks();
    let mut outside = 0;
    for block in &blocks {
        for address in neighbours(block) {
            if !blocks.iter().any(|other| other.contains(&address)) {
                assert!(policy.allows(address), "{address} next to {block}");
                outside += 1;
            }
        }
    }
    assert!(outside > 20, "{outside} neighbours checked");
}

#[test]
fn never_allowed_with_or_without_the_feature() {
    let policy = Policy::standard();
    for text in [
        "127.0.0.1",
        "::1",
        "169.254.169.254",
        "fe80::1",
        "224.0.0.1",
        "ff02::1",
        "::ffff:8.8.8.8",
        "::ffff:10.0.0.1",
        "::ffff:127.0.0.1",
        // 10.0.0.1 behind NAT64 and 6to4.
        "64:ff9b::a00:1",
        "64:ff9b:1::a00:1",
        "2002:a00:1::1",
        "fec0::1",
        "0.0.0.0",
        "255.255.255.255",
    ] {
        assert!(!policy.allows(ip(text)), "{text}");
    }
    for text in ["8.8.8.8", "2001:4860:4860::8888"] {
        assert!(policy.allows(ip(text)), "{text}");
    }
}

#[test]
fn ranges_overlap_in_both_directions() {
    let policy = Policy::standard();
    // Inside a block, the block itself, and around one.
    for text in [
        "127.1.0.0/16",
        "127.0.0.0/8",
        "126.0.0.0/7",
        "fe80:1::/48",
        "fe80::/10",
        "fe00::/8",
        "0.0.0.0/0",
        "::/0",
    ] {
        assert!(policy.overlaps_reserved(&net(text)), "{text}");
    }
    for text in ["10.1.0.0/16", "10.0.0.0/8", "2001:db8:1::/48"] {
        assert_eq!(policy.overlaps_reserved(&net(text)), !HOOKS, "{text}");
    }
    // Next to 10.0.0.0/8 and to 2001:db8::/32.
    for text in ["11.0.0.0/8", "8.0.0.0/7", "2001:db9::/32", "2600::/16"] {
        assert!(!policy.overlaps_reserved(&net(text)), "{text}");
    }
}

/// `scripts/check.sh` runs the tests above only in the build without the feature, so this test also
/// checks the standard policy of the build with it.
#[cfg(feature = "test-ranges")]
#[test]
fn the_loopback_policy_adds_two_addresses() {
    let standard = Policy::standard();
    for text in TEST {
        let block = net(text);
        assert!(standard.allows(block.network()), "first of {text}");
        assert!(standard.allows(block.broadcast()), "last of {text}");
        assert!(!standard.overlaps_reserved(&block), "{text}");
    }
    for text in NEVER {
        let block = net(text);
        assert!(!standard.allows(block.network()), "first of {text}");
        assert!(!standard.allows(block.broadcast()), "last of {text}");
        assert!(standard.overlaps_reserved(&block), "{text}");
    }
    for text in ["0.0.0.0/0", "::/0"] {
        assert!(standard.overlaps_reserved(&net(text)), "{text}");
    }
    let policy = Policy::loopback_for_tests();
    for text in ["127.0.0.1", "::1", "10.0.0.1", "8.8.8.8"] {
        assert!(policy.allows(ip(text)), "{text}");
    }
    for text in ["127.0.0.2", "::ffff:127.0.0.1", "169.254.0.1", "fe80::1"] {
        assert!(!policy.allows(ip(text)), "{text}");
    }
}
