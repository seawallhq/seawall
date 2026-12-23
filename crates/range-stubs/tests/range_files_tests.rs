//! The root hints and the provider list of the domain range, under the address rules of a
//! `test-ranges` build. Without the feature, the parsers refuse the range's addresses.
#![cfg(feature = "test-ranges")]

use std::net::IpAddr;

use domain::classify::{Class, classify};
use domain::net::Policy;

#[test]
fn the_root_hints_of_the_range_hold_both_addresses_of_root() {
    let text = include_str!("../../../range/domain/config/root-hints.txt");
    let hints = domain::data::parse_root_hints(text).expect("root-hints.txt");
    let addresses: Vec<IpAddr> = hints.iter().map(|hint| hint.address).collect();
    let root: [IpAddr; 2] =
        ["10.89.0.2", "2001:db8:89::2"].map(|text| text.parse().expect("an address"));
    assert_eq!(addresses, root);
}

#[test]
fn the_provider_list_of_the_range_holds_shop_and_its_suffix() {
    let list = domain::data::parse_providers(
        include_str!("../../../range/domain/config/providers/ranges.txt"),
        include_str!("../../../range/domain/config/providers/cname-suffixes.txt"),
    )
    .expect("the provider files");
    let class = |address: &str, chain: &[String]| {
        let address = address.parse().expect("an address");
        classify(address, chain, &[], &list, Policy::standard())
    };
    // The addresses of shop.range.test.
    for address in ["10.89.0.24", "2001:db8:89::24"] {
        assert_eq!(class(address, &[]), Class::ThirdParty("range-cdn"));
    }
    let chain = ["shop.cdn.range-infra".to_owned()];
    assert_eq!(class("10.89.0.21", &chain), Class::ThirdParty("range-cdn"));
    assert_eq!(class("10.89.0.21", &[]), Class::Unconfirmed);
}
