//! The root hints of the domain range, under the address rules of a `test-ranges` build. Without the
//! feature, the parser refuses the range's addresses.
#![cfg(feature = "test-ranges")]

use std::net::IpAddr;

#[test]
fn the_root_hints_of_the_range_hold_both_addresses_of_root() {
    let text = include_str!("../../../range/domain/config/root-hints.txt");
    let hints = domain::data::parse_root_hints(text).expect("root-hints.txt");
    let addresses: Vec<IpAddr> = hints.iter().map(|hint| hint.address).collect();
    let root: [IpAddr; 2] =
        ["10.89.0.2", "2001:db8:89::2"].map(|text| text.parse().expect("an address"));
    assert_eq!(addresses, root);
}
