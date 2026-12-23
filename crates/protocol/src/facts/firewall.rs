//! The firewall of a machine: `firewall_input` and `seawall_tables`.

use super::forms::{YES_NO, sorted_lines, split_fields};
use super::{Arguments, Compares, FactRecord, FieldForm, MAX_OUTPUT, ValueForm};
use crate::args::valid_seawall_table;

/// `firewall_input`: `<manager> <policy> <loopback_guard> <ssh_limit>`, each one word of a closed list.
pub(super) const FIREWALL_INPUT: FactRecord = FactRecord {
    name: "firewall_input",
    implemented: true,
    arguments: Arguments::NONE,
    value: ValueForm {
        fields: INPUT_FIELDS,
        ..ValueForm::one_line(|value| split_fields(INPUT_FIELDS, value).is_some())
    },
    max_output: MAX_OUTPUT,
};

/// `seawall_tables`: `none`, or lines `seawall-<plan id> <loaded|missing>`, sorted and with no table
/// twice.
pub(super) const SEAWALL_TABLES: FactRecord = FactRecord {
    name: "seawall_tables",
    implemented: true,
    arguments: Arguments::NONE,
    value: ValueForm::lines(valid_tables, TABLE_FIELDS, &[Compares::NotEmpty]),
    max_output: MAX_OUTPUT,
};

const INPUT_FIELDS: &[FieldForm] = &[
    FieldForm::OneOf(&["none", "ufw", "firewalld", "nftables", "mixed"]),
    FieldForm::OneOf(&["drop", "accept"]),
    YES_NO,
    YES_NO,
];

const TABLE_FIELDS: &[FieldForm] = &[
    FieldForm::Word(valid_seawall_table),
    FieldForm::OneOf(&["loaded", "missing"]),
];

fn valid_tables(value: &str) -> bool {
    value == "none" || sorted_lines(value, |line| split_fields(TABLE_FIELDS, line).map(|f| f[0]))
}

#[cfg(test)]
mod tests {
    use crate::facts::Fact;
    use crate::facts::testing::*;

    #[test]
    fn the_records() {
        shape(
            Fact::FirewallInput,
            Shape {
                max_output: 65_536,
                unset_words: UNSET,
                multi_line: false,
                fields: 4,
                arguments: 0,
                unknown_id: None,
            },
        );
        shape(
            Fact::SeawallTables,
            Shape {
                max_output: 65_536,
                unset_words: UNSET,
                multi_line: true,
                fields: 2,
                arguments: 0,
                unknown_id: None,
            },
        );
    }

    #[test]
    fn the_values() {
        prints(
            Fact::FirewallInput,
            &["none accept no no", "ufw drop yes yes", "mixed drop no no"],
            &[
                "",
                "none",
                "none accept no",
                "none accept no no no",
                "iptables accept no no",
                "ufw reject no no",
                "ufw drop no maybe",
                "ufw drop no no\nufw drop no no",
            ],
        );
        let longest = format!("seawall-{} loaded", "a".repeat(64));
        let over = format!("seawall-{} loaded", "a".repeat(65));
        prints(
            Fact::SeawallTables,
            &[
                "none",
                "seawall-p1 loaded",
                "seawall-a missing\nseawall-b loaded",
                longest.as_str(),
            ],
            &[
                "",
                "seawall-p1",
                "seawall-p1 loaded x",
                "seawall-p1 gone",
                "p1 loaded",
                "seawall- loaded",
                "seawall-0a loaded",
                "seawall-b loaded\nseawall-a loaded",
                "seawall-a loaded\nseawall-a missing",
                "none\nseawall-a loaded",
                over.as_str(),
            ],
        );
    }
}
