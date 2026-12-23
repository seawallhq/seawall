//! The class of an address of a host: whether it is reserved, at a third party, in a range that the
//! operator declared, or none of these. docs/designs/domain_assessment.md, "Host classes and the
//! provider list", gives the classes and their order.

use std::cmp::Reverse;
use std::net::IpAddr;

use ipnet::IpNet;

use crate::data::Providers;
use crate::net::Policy;

/// The class of one address of a host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class<'a> {
    /// The address is in a reserved block.
    Reserved,
    /// The address, or a name that the host points to, is at this provider.
    ThirdParty(&'a str),
    /// The address is in a range that the operator declared.
    Declared,
    /// Any other address.
    Unconfirmed,
}

impl Class<'_> {
    pub fn as_str(&self) -> &'static str {
        match self {
            Class::Reserved => "reserved",
            Class::ThirdParty(_) => "third_party",
            Class::Declared => "declared",
            Class::Unconfirmed => "unconfirmed",
        }
    }
}

/// The class of `address`, which is an address of a host. The first class that matches holds, in
/// the order of [`Class`].
///
/// `chain` holds every CNAME target of the host that is known, not only the first: a chain can pass
/// through a name of the operator before it reaches a provider. `declared` holds the declared
/// ranges of the domain.
pub fn classify<'a>(
    address: IpAddr,
    chain: &[String],
    declared: &[IpNet],
    providers: &'a Providers,
    policy: Policy,
) -> Class<'a> {
    let provider = || {
        providers
            .of_address(address)
            .or_else(|| providers.of_chain(chain))
    };
    if !policy.allows(address) {
        Class::Reserved
    } else if let Some(provider) = provider() {
        Class::ThirdParty(provider)
    } else if declared.iter().any(|range| range.contains(&address)) {
        Class::Declared
    } else {
        Class::Unconfirmed
    }
}

impl Providers {
    /// The provider of the longest range that holds the address. The first by name when two
    /// providers have that range.
    fn of_address(&self, address: IpAddr) -> Option<&str> {
        self.ranges
            .iter()
            .filter(|entry| entry.range.contains(&address))
            .min_by_key(|entry| (Reverse(entry.range.prefix_len()), &entry.provider))
            .map(|entry| entry.provider.as_str())
    }

    /// The provider of the longest suffix that a name of the chain equals or ends in.
    fn of_chain(&self, chain: &[String]) -> Option<&str> {
        self.suffixes
            .iter()
            .filter(|entry| chain.iter().any(|name| is_under(name, &entry.suffix)))
            .max_by_key(|entry| entry.suffix.len())
            .map(|entry| entry.provider.as_str())
    }
}

/// Whether the name is the suffix or a name below it. Case and one dot at the end of the name do
/// not count.
fn is_under(name: &str, suffix: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    name.strip_suffix(suffix)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}
