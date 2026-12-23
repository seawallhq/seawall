//! The settings and rules of sudo: `sudo_defaults` and `sudo_rules`.

use std::collections::HashSet;

use super::forms::{sorted_lines, split_fields, valid_escaped};
use super::{Arguments, Compares, FactRecord, FieldForm, ItemKey, MAX_OUTPUT, ValueForm};
use crate::parse::sudoers;

/// `sudo_defaults`: `none`, or lines `<name> <value> <scope>`.
pub(super) const SUDO_DEFAULTS: FactRecord = FactRecord {
    name: "sudo_defaults",
    implemented: true,
    arguments: Arguments::NONE,
    value: ValueForm::lines(valid_defaults, SETTING_FIELDS, &[Compares::NotEmpty]),
    max_output: MAX_OUTPUT,
};

/// `sudo_rules`: `none`, or lines `<file> <users> <run-as> <tags> <command>`. Field 1 is only the file
/// of the rule, so the whole line keys an item: with the file as the key, one accepted rule would
/// accept every rule of the file.
pub(super) const SUDO_RULES: FactRecord = FactRecord {
    name: "sudo_rules",
    implemented: true,
    arguments: Arguments::NONE,
    value: ValueForm {
        item_key: ItemKey::Line,
        ..ValueForm::lines(valid_rules, RULE_FIELDS, &[Compares::NotEmpty])
    },
    max_output: MAX_OUTPUT,
};

const SETTING_FIELDS: &[FieldForm] = &[
    // The name, with a leading `!` for a setting that is turned off.
    FieldForm::Word(sudoers::valid_setting),
    // `-`, `set`, a number of minutes or a path with escapes.
    FieldForm::Number(valid_escaped, i64::MIN, i64::MAX),
    FieldForm::OneOf(&["all", "user", "host", "runas", "command"]),
];

const RULE_FIELDS: &[FieldForm] = &[
    // `/etc/sudoers` or a file of `/etc/sudoers.d`.
    FieldForm::Word(sudoers::valid_file),
    // The users, joined by commas, each with a leading `!` when it is negated.
    FieldForm::Word(sudoers::valid_users),
    // `<users>`, `<users>:<groups>`, `:<groups>`, `()` or `-`.
    FieldForm::Word(sudoers::valid_run_as),
    FieldForm::SudoTags,
    // The command, with no arguments.
    FieldForm::Word(sudoers::valid_command),
];

fn valid_defaults(value: &str) -> bool {
    value == "none"
        || sorted_lines(value, |line| {
            let f = split_fields(SETTING_FIELDS, line)?;
            sudoers::valid_setting_value(f[0], f[1]).then_some(line)
        })
}

fn valid_rules(value: &str) -> bool {
    let mut seen = HashSet::new();
    value == "none"
        || value
            .split('\n')
            .all(|line| split_fields(RULE_FIELDS, line).is_some() && seen.insert(line))
}

#[cfg(test)]
mod tests {
    use crate::facts::Fact;
    use crate::facts::testing::*;

    #[test]
    fn the_records() {
        shape(
            Fact::SudoDefaults,
            Shape {
                max_output: 65_536,
                unset_words: UNSET,
                multi_line: true,
                fields: 3,
                arguments: 0,
                unknown_id: None,
            },
        );
        shape(
            Fact::SudoRules,
            Shape {
                max_output: 65_536,
                unset_words: UNSET,
                multi_line: true,
                fields: 5,
                arguments: 0,
                unknown_id: None,
            },
        );
    }
}
