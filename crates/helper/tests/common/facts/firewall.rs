//! The cases of `firewall_input` and `seawall_tables`.

use protocol::facts::Fact;

use super::{Counts, FactCases};

pub fn cases() -> Vec<FactCases> {
    let mut firewall_input = FactCases::new(
        Fact::FirewallInput,
        Counts {
            refused: 1,
            accepted: 1,
            refused_in_batch: 1,
            unknown_ids: 0,
        },
    );
    firewall_input.refuse(&["extra"], "firewall_input takes no argument");
    firewall_input.accept(&[]);

    let mut seawall_tables = FactCases::new(
        Fact::SeawallTables,
        Counts {
            refused: 1,
            accepted: 1,
            refused_in_batch: 1,
            unknown_ids: 0,
        },
    );
    seawall_tables.refuse(&["extra"], "seawall_tables takes no argument");
    seawall_tables.accept(&[]);
    vec![firewall_input, seawall_tables]
}
