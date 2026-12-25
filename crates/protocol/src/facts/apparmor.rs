//! The state of AppArmor: `apparmor`.

use super::forms::{COUNT, split_fields};
use super::{Arguments, FactRecord, FieldForm, ItemKey, MAX_OUTPUT, ValueForm};

/// `apparmor`: `disabled`, or `enabled <enforce> <complain> <unconfined>`: the profiles in each of
/// the two modes, and the processes that have a profile and run without it. Field 1 names nothing,
/// so the read keys an item.
pub(super) const APPARMOR: FactRecord = FactRecord {
    name: "apparmor",
    implemented: true,
    arguments: Arguments::NONE,
    value: ValueForm {
        unset_words: &[],
        fields: FIELDS,
        item_key: ItemKey::Read,
        ..ValueForm::one_line(|value| value == "disabled" || split_fields(FIELDS, value).is_some())
    },
    max_output: MAX_OUTPUT,
};

const FIELDS: &[FieldForm] = &[FieldForm::OneOf(&["enabled"]), COUNT, COUNT, COUNT];

#[cfg(test)]
mod tests {
    use crate::facts::Fact;
    use crate::facts::testing::*;

    #[test]
    fn the_record() {
        shape(
            Fact::Apparmor,
            Shape {
                max_output: 65_536,
                unset_words: &[],
                multi_line: false,
                fields: 4,
                arguments: 0,
                unknown_id: None,
            },
        );
        prints(
            Fact::Apparmor,
            &["disabled", "enabled 0 0 0", "enabled 7 23 4294967295"],
            &[
                "",
                "enabled",
                "enabled 7 23",
                "enabled 7 23 0 0",
                "enabled 07 23 0",
                "disabled 0 0 0",
                "enabled 7 23 4294967296",
            ],
        );
    }
}
