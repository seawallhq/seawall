//! The accounts and groups of a machine: `account_state`, `accounts` and `groups`.

use super::forms::{
    COUNT, ESCAPED, MAX_COUNT, MEMBERS, NAME, YES_NO, all_lines, split_fields, valid_count,
};
use super::{
    ArgForm, Arguments, Compares, FactRecord, FieldForm, MAX_LONG_OUTPUT, MAX_OUTPUT, ValueForm,
};
use crate::args::valid_account_name;

/// `account_state <name>`
pub(super) const ACCOUNT_STATE: FactRecord = FactRecord {
    name: "account_state",
    implemented: true,
    arguments: Arguments {
        forms: &[ArgForm::word(valid_account_name)],
        takes: "one account name",
        refusal: "the account name is not valid",
        fit: None,
    },
    value: ValueForm::one_line(|value| matches!(value, "absent" | "locked" | "unlocked")),
    max_output: MAX_OUTPUT,
};

/// `accounts`: one line of 15 fields per account: name, UID, GID, shell, password state, minimum,
/// maximum, warning, inactive and expiry (each a number, or `-1` when empty),
/// `last_change_future`, `gid_known`, the mode of the home folder or one of [`NO_HOME_MODE`],
/// `system`, and `home_owned`: `yes` when the account owns its home folder, else `root` when root
/// does, `no` for any other owner, and `-` when the home folder has no mode.
pub(super) const ACCOUNTS: FactRecord = FactRecord {
    name: "accounts",
    implemented: true,
    arguments: Arguments::NONE,
    value: ValueForm::lines(valid_accounts, ACCOUNT_FIELDS, &[Compares::DuplicateField]),
    max_output: MAX_LONG_OUTPUT,
};

/// `groups`: one line of 3 fields per group: name, GID, and the members with commas between them or
/// `-`.
pub(super) const GROUPS: FactRecord = FactRecord {
    name: "groups",
    implemented: true,
    arguments: Arguments::NONE,
    value: ValueForm::lines(
        |value| all_lines(GROUP_FIELDS, value),
        GROUP_FIELDS,
        &[Compares::DuplicateField],
    ),
    max_output: MAX_LONG_OUTPUT,
};

/// The words in the place of the mode of a home folder.
const NO_HOME_MODE: &[&str] = &["absent", "closed", HOME_NOT_MOUNTED, "unreadable"];

/// The word for a home folder behind an automount that is not mounted. No check takes it as a finding or
/// as clean.
pub const HOME_NOT_MOUNTED: &str = "not-mounted";

/// A number of days: a decimal, or `-1` for an empty field.
const DAYS: FieldForm = FieldForm::Number(|word| word == "-1" || valid_count(word), -1, MAX_COUNT);

const ACCOUNT_FIELDS: &[FieldForm] = &[
    NAME,
    COUNT,
    COUNT,
    ESCAPED,
    FieldForm::OneOf(&["empty", "locked", "set", "in-passwd"]),
    DAYS,
    DAYS,
    DAYS,
    DAYS,
    DAYS,
    YES_NO,
    YES_NO,
    FieldForm::ModeOr(NO_HOME_MODE),
    YES_NO,
    FieldForm::OneOf(&["yes", "root", "no", "-"]),
];

const GROUP_FIELDS: &[FieldForm] = &[NAME, COUNT, MEMBERS];

fn valid_accounts(value: &str) -> bool {
    value.split('\n').all(|line| {
        split_fields(ACCOUNT_FIELDS, line)
            .is_some_and(|f| NO_HOME_MODE.contains(&f[12]) == (f[14] == "-"))
    })
}

#[cfg(test)]
mod tests {
    use crate::facts::Fact;
    use crate::facts::testing::*;

    #[test]
    fn the_records() {
        shape(
            Fact::AccountState,
            Shape {
                max_output: 65_536,
                unset_words: UNSET,
                multi_line: false,
                fields: 0,
                arguments: 1,
                unknown_id: None,
            },
        );
        shape(
            Fact::Accounts,
            Shape {
                max_output: 262_144,
                unset_words: UNSET,
                multi_line: true,
                fields: 15,
                arguments: 0,
                unknown_id: None,
            },
        );
        shape(
            Fact::Groups,
            Shape {
                max_output: 262_144,
                unset_words: UNSET,
                multi_line: true,
                fields: 3,
                arguments: 0,
                unknown_id: None,
            },
        );
        takes(Fact::AccountState, &["admin"], &["Admin"]);
        prints(
            Fact::AccountState,
            &["absent", "locked", "unlocked"],
            &["", "expired", "locked "],
        );
    }

    #[test]
    fn accounts_value_form() {
        let days: (&[&str], &[&str]) = (
            &["-1", "0", "4294967295"],
            &["-", "-0", "-2", "01", "4294967296", "x"],
        );
        let good = "root 0 0 /bin/bash locked 0 99999 7 -1 -1 no yes 0700 yes yes";
        field_cases(
            Fact::Accounts.value_form(),
            good,
            &[
                (1, NAME_GOOD, NAME_BAD),
                (2, ID_GOOD, ID_BAD),
                (3, ID_GOOD, ID_BAD),
                (4, &["/bin/sh", "x", "-"], &[]),
                (5, &["empty", "locked", "set", "in-passwd"], &["x", "Set"]),
                (6, days.0, days.1),
                (7, days.0, days.1),
                (8, days.0, days.1),
                (9, days.0, days.1),
                (10, days.0, days.1),
                (11, YES_OR_NO, NOT_YES_NO),
                (12, YES_OR_NO, NOT_YES_NO),
                (
                    13,
                    &["0000", "7777"],
                    &["700", "00700", "0800", "absent", "unreadable", "-"],
                ),
                (14, YES_OR_NO, NOT_YES_NO),
                (15, YES_OR_NO, NOT_YES_NO),
            ],
        );
        for word in ["absent", "closed", "not-mounted", "unreadable"] {
            let no_mode = with(&with(good, 13, word), 15, "-");
            assert!(Fact::Accounts.can_print(&no_mode));
            assert!(!Fact::Accounts.can_print(&with(&no_mode, 15, "yes")));
        }
        assert!(!Fact::Accounts.can_print("none"));
    }

    #[test]
    fn groups_value_form() {
        field_cases(
            Fact::Groups.value_form(),
            "adm 4 syslog,alice",
            &[
                (1, NAME_GOOD, NAME_BAD),
                (2, ID_GOOD, ID_BAD),
                (3, &["-", "a", "a,b,c"], &[",", "a,", ",a", "a,,b"]),
            ],
        );
        assert!(!Fact::Groups.can_print("none"));
    }
}
