//! The reserved address blocks and the address policy.
//!
//! Every connection of domain assessment asks [`Policy::allows`] first, so an answer from the
//! internet cannot send the tool to a private host. The blocks are the ones of
//! docs/designs/domain_assessment.md, "Scope file".

use std::net::IpAddr;

pub use ipnet;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};

/// A reserved block, and whether a build with the feature `test-ranges` accepts it.
struct Block {
    net: IpNet,
    test: bool,
}

const fn v4(a: u8, b: u8, c: u8, prefix: u8, test: bool) -> Block {
    let address = std::net::Ipv4Addr::new(a, b, c, 0);
    Block {
        net: IpNet::V4(Ipv4Net::new_assert(address, prefix)),
        test,
    }
}

const fn v6(bits: u128, prefix: u8, test: bool) -> Block {
    let address = std::net::Ipv6Addr::from_bits(bits);
    Block {
        net: IpNet::V6(Ipv6Net::new_assert(address, prefix)),
        test,
    }
}

const BLOCKS: [Block; 26] = [
    v4(0, 0, 0, 8, false),
    v4(10, 0, 0, 8, true),
    v4(100, 64, 0, 10, false),
    v4(127, 0, 0, 8, false),
    v4(169, 254, 0, 16, false),
    v4(172, 16, 0, 12, true),
    v4(192, 0, 0, 24, false),
    v4(192, 0, 2, 24, true),
    v4(192, 168, 0, 16, true),
    v4(198, 18, 0, 15, false),
    v4(198, 51, 100, 24, true),
    v4(203, 0, 113, 24, true),
    v4(224, 0, 0, 4, false),
    v4(240, 0, 0, 4, false),
    // ::/128, ::1/128, ::ffff:0:0/96 (IPv4-mapped), 64:ff9b::/96 and 64:ff9b:1::/48 (NAT64), and
    // 100::/64.
    v6(0, 128, false),
    v6(1, 128, false),
    v6(0xffff_0000_0000, 96, false),
    v6(0x0064_ff9b << 96, 96, false),
    v6(0x0064_ff9b_0001 << 80, 48, false),
    v6(0x0100 << 112, 64, false),
    // 2001:db8::/32, 2002::/16 (6to4), fc00::/7, fe80::/10, fec0::/10 and ff00::/8.
    v6(0x2001_0db8 << 96, 32, true),
    v6(0x2002 << 112, 16, false),
    v6(0xfc00 << 112, 7, false),
    v6(0xfe80 << 112, 10, false),
    v6(0xfec0 << 112, 10, false),
    v6(0xff00 << 112, 8, false),
];

/// The blocks that this build refuses.
fn refused_blocks() -> impl Iterator<Item = &'static IpNet> {
    BLOCKS
        .iter()
        .filter(|block| !(cfg!(feature = "test-ranges") && block.test))
        .map(|block| &block.net)
}

/// Which addresses the tool may connect to.
#[derive(Debug, Clone, Copy)]
pub struct Policy {
    #[cfg(feature = "test-ranges")]
    loopback: bool,
}

impl Policy {
    /// The policy of every program: no address of a reserved block. A build with the feature
    /// `test-ranges` accepts the private and the documentation blocks, and none of the others.
    pub fn standard() -> Self {
        Policy {
            #[cfg(feature = "test-ranges")]
            loopback: false,
        }
    }

    /// The standard policy, and 127.0.0.1 and ::1. Only for the tests of the crates: no program
    /// calls it, which `tests/policy_use.rs` checks.
    #[cfg(feature = "test-ranges")]
    pub fn loopback_for_tests() -> Self {
        Policy { loopback: true }
    }

    /// Whether the tool may connect to the address.
    pub fn allows(&self, address: IpAddr) -> bool {
        #[cfg(feature = "test-ranges")]
        if self.loopback
            && (address == IpAddr::from([127, 0, 0, 1])
                || address == IpAddr::V6(std::net::Ipv6Addr::LOCALHOST))
        {
            return true;
        }
        !refused_blocks().any(|block| block.contains(&address))
    }

    /// Whether the range shares an address with a block that this build refuses. The two loopback
    /// addresses of `loopback_for_tests` make no difference here.
    pub fn overlaps_reserved(&self, range: &IpNet) -> bool {
        // Two blocks of one family overlap only when one of them holds the other.
        refused_blocks().any(|block| block.contains(range) || range.contains(block))
    }
}
