//! The cases of `sudo_defaults` and `sudo_rules`.

use protocol::facts::Fact;

use super::{Counts, FactCases};

pub fn cases() -> Vec<FactCases> {
    let mut sudo_defaults = FactCases::new(
        Fact::SudoDefaults,
        Counts {
            refused: 1,
            accepted: 1,
            refused_in_batch: 1,
            unknown_ids: 0,
        },
    );
    sudo_defaults.refuse(&["extra"], "sudo_defaults takes no argument");
    sudo_defaults.accept(&[]);

    let mut sudo_rules = FactCases::new(
        Fact::SudoRules,
        Counts {
            refused: 1,
            accepted: 1,
            refused_in_batch: 1,
            unknown_ids: 0,
        },
    );
    sudo_rules.refuse(&["extra"], "sudo_rules takes no argument");
    sudo_rules.accept(&[]);
    vec![sudo_defaults, sudo_rules]
}
