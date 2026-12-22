//! The tables that several checks share: "Check format" of docs/designs/check_library.md and the
//! rows of docs/designs/check_library_catalogue.md.
//!
//! An area file writes its lists inline, so a person reads a check in one place. The tests here
//! hold the lists of checks-library/firewall.toml equal to these tables.

/// The TCP ports of management interfaces, which `management-port-public` reads.
pub const MANAGEMENT_PORTS: [u16; 1] = [8080];

/// The units that can listen on a non-local address without a finding of
/// `firewall-unexpected-listener`. `networking.service` holds the DHCP client of an interface
/// that ifupdown starts at boot. A hotplug interface has it in `ifup@<interface>.service`, which
/// no exact name can hold, so the check leaves out the UDP ports of DHCP clients instead.
pub const EXPECTED_LISTENERS: [&str; 5] = [
    "ssh.service",
    "systemd-resolved.service",
    "chrony.service",
    "systemd-networkd.service",
    "networking.service",
];

/// The supported releases, as `os_release` prints them, each with the last day of its standard
/// support. Ubuntu names only the month, so its day is the last of that month. No check reads
/// this table yet.
pub const SUPPORTED_RELEASES: [(&str, &str); 2] =
    [("debian 13", "2028-08-09"), ("ubuntu 24.04", "2029-05-31")];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compare::Comparison;
    use crate::library::Library;

    #[test]
    fn the_firewall_area_holds_the_tables() {
        let library = Library::built_in().unwrap();
        let ports: Vec<String> = library
            .check("management-port-public")
            .unwrap()
            .reads
            .iter()
            .map(|r| r.key.words.join(" "))
            .collect();
        assert_eq!(ports, MANAGEMENT_PORTS.map(|p| p.to_string()));

        let units = Comparison::NotIn(EXPECTED_LISTENERS.map(str::to_string).to_vec());
        let reads = &library.check("firewall-unexpected-listener").unwrap().reads;
        assert_eq!(reads.len(), 2);
        for read in reads {
            let Comparison::AnyLine(table) = &read.finding_when else {
                panic!("not any_line: {:?}", read.finding_when);
            };
            assert_eq!(table.get(&4), Some(&units));
            assert!(read.by_distribution.is_empty());
        }
    }

    #[test]
    fn the_supported_releases_are_the_distributions_of_the_checks() {
        let library = Library::built_in().unwrap();
        let releases = SUPPORTED_RELEASES.map(|(release, _)| release);
        for check in library.profile("strict").unwrap() {
            assert_eq!(check.distributions(), releases, "{}", check.id());
        }
    }
}
