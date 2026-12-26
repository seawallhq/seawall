//! The reads of `firewall_input` and `seawall_tables`: the ruleset, and the files of Seawall's tables.

use std::collections::BTreeSet;
use std::io;
use std::path::Path;

use protocol::args::valid_seawall_table;
use protocol::parse::nft_input::{self, UNSURE};

use super::{Cannot, Host, TABLES_DIR, from_ruleset};
use crate::fsops::FsError;

pub(super) fn firewall_input(host: &dyn Host) -> Result<String, Cannot> {
    from_ruleset(host, UNSURE.to_string(), nft_input::firewall_input)
}

/// The table of each file in [`TABLES_DIR`], and whether the running ruleset has it. The name of a
/// file gives its table, and a file of another name is left out.
pub(super) fn seawall_tables(host: &dyn Host) -> Result<String, Cannot> {
    let names = match host.list_names(Path::new(TABLES_DIR)) {
        Ok(names) => names,
        Err(FsError::Io(e)) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(_) => return Err(Cannot(format!("{TABLES_DIR} cannot be listed"))),
    };
    let tables: BTreeSet<String> = names
        .iter()
        .filter_map(|name| name.strip_suffix(".nft"))
        .filter(|table| valid_seawall_table(table))
        .map(str::to_string)
        .collect();
    if tables.is_empty() {
        return Ok("none".to_string());
    }
    let read = |text: &str| nft_input::seawall_tables(text, &tables);
    from_ruleset(host, read("")?, read)
}

#[cfg(test)]
mod tests {
    use protocol::facts::Fact;

    use super::*;
    use crate::inspect::testing::*;

    #[test]
    fn firewall_input_values_and_reasons() {
        let read = |fake: Fake| fake.read(Fact::FirewallInput, None);
        assert_eq!(
            read(Fake::new().program(RULESET, 0, "").program(
                RULESET_JSON,
                0,
                "{\"nftables\": []}"
            ))
            .unwrap(),
            "none accept no no"
        );
        let guard = [
            "iif \"lo\" accept",
            "ip saddr 127.0.0.0/8 drop",
            "ip6 saddr ::1 drop",
        ];
        let fake = Fake::new().rules("inet", "filter", &guard);
        for _ in 0..2 {
            assert_eq!(
                fake.read(Fact::FirewallInput, None).unwrap(),
                "nftables drop yes no"
            );
        }
        assert_eq!(
            read(Fake::new().program(RULESET, 1, "")).unwrap_err(),
            "nft list ruleset failed: exit 1 (10 tries, the rules may have changed during each of them)"
        );
        assert_eq!(
            read(Fake::new().program(RULESET, 0, "table inet f {\n")).unwrap_err(),
            "nft printed a ruleset of an unexpected form"
        );
    }

    #[test]
    fn seawall_tables_values_and_reasons() {
        let read = |fake: &Fake| fake.read(Fact::SeawallTables, None);
        let names = |names: &[&str]| Ok(names.iter().map(|n| n.to_string()).collect());
        // No folder, an empty one and one with other names only: `nft` does not run.
        let mut fake = Fake::new();
        assert_eq!(read(&fake).unwrap(), "none");
        for other in [
            &[][..],
            &[
                ".seawall-p1.nft.new",
                "seawall-p1",
                "seawall-p1.nft.bak",
                "seawall-0a.nft",
                "p1.nft",
                "README",
            ],
        ] {
            fake.tables = names(other);
            assert_eq!(read(&fake).unwrap(), "none", "{other:?}");
        }
        assert!(fake.ran.borrow().is_empty());

        let mut fake = Fake::new()
            .program(RULESET, 0, &fixture("nft", "restrict-port.nft"))
            .program(RULESET_JSON, 0, &fixture("nft_json", "restrict-port.json"));
        fake.tables = names(&["seawall-p2.nft", "seawall-p1.nft", "x.nft"]);
        for _ in 0..2 {
            assert_eq!(
                read(&fake).unwrap(),
                "seawall-p1 loaded\nseawall-p2 missing"
            );
        }
        let mut fake = Fake::new().program(RULESET, 1, "");
        fake.tables = names(&["seawall-p1.nft"]);
        assert_eq!(
            read(&fake).unwrap_err(),
            "nft list ruleset failed: exit 1 (10 tries, the rules may have changed during each of them)"
        );
        // A link, a file or a folder that cannot be opened.
        for kind in [
            (|| FsError::NotRegular) as fn() -> FsError,
            || FsError::Io(io::Error::from(io::ErrorKind::NotADirectory)),
            || {
                FsError::Io(io::Error::from_raw_os_error(
                    rustix::io::Errno::LOOP.raw_os_error(),
                ))
            },
            || FsError::Io(io::Error::from(io::ErrorKind::PermissionDenied)),
        ] {
            let mut fake = Fake::new().program(RULESET, 0, "");
            fake.tables = Err(kind);
            assert_eq!(
                read(&fake).unwrap_err(),
                "/etc/seawall-target/nftables cannot be listed"
            );
        }
    }
}
