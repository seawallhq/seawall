//! The state of a kernel module: `kmod`.

use super::forms::split_fields;
use super::{ArgForm, Arguments, FactRecord, FieldForm, ItemKey, MAX_OUTPUT, ValueForm};
use crate::args::valid_module_name;

/// `kmod <module>`: `<loaded|not-loaded> <loadable|disabled|absent>`. Neither field names the
/// module, so the read keys an item.
pub(super) const KMOD: FactRecord = FactRecord {
    name: "kmod",
    implemented: true,
    arguments: Arguments {
        forms: &[ArgForm::word(valid_module_name)],
        takes: "one module name",
        refusal: "the module name is not valid",
        fit: None,
    },
    value: ValueForm {
        unset_words: &[],
        fields: FIELDS,
        item_key: ItemKey::Read,
        ..ValueForm::one_line(|value| split_fields(FIELDS, value).is_some())
    },
    max_output: MAX_OUTPUT,
};

const FIELDS: &[FieldForm] = &[
    FieldForm::OneOf(&["loaded", "not-loaded"]),
    FieldForm::OneOf(&["loadable", "disabled", "absent"]),
];

#[cfg(test)]
mod tests {
    use crate::facts::Fact;
    use crate::facts::testing::*;

    #[test]
    fn the_record() {
        shape(
            Fact::Kmod,
            Shape {
                max_output: 65_536,
                unset_words: &[],
                multi_line: false,
                fields: 2,
                arguments: 1,
                unknown_id: None,
            },
        );
        takes(Fact::Kmod, &["usb-storage"], &["usb storage"]);
        prints(
            Fact::Kmod,
            &["loaded loadable", "not-loaded disabled", "loaded absent"],
            &[
                "",
                "absent",
                "loaded",
                "loadable loaded",
                "loaded loadable x",
                "loaded loadable\nloaded loadable",
            ],
        );
    }
}
