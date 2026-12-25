//! A parameter of the running kernel's command line: `kernel_cmdline`.

use super::forms::valid_text;
use super::{ArgForm, Arguments, Compares, FactRecord, MAX_OUTPUT, ValueForm};
use crate::args::valid_table_id;
use crate::tables::CMDLINE_PARAMS;

/// `kernel_cmdline <parameter>`: the value of a parameter of [`CMDLINE_PARAMS`], `present` for one
/// with no value, or `absent`.
pub(super) const KERNEL_CMDLINE: FactRecord = FactRecord {
    name: "kernel_cmdline",
    implemented: true,
    arguments: Arguments {
        forms: &[ArgForm::id(
            |word| CMDLINE_PARAMS.contains(&word),
            valid_table_id,
        )],
        takes: "one boot parameter",
        refusal: "the boot parameter is not valid",
        fit: None,
    },
    value: ValueForm {
        unset_words: &["absent"],
        compares: &[Compares::Number],
        ..ValueForm::one_line(valid_text)
    },
    max_output: MAX_OUTPUT,
};

#[cfg(test)]
mod tests {
    use crate::facts::Fact;
    use crate::facts::testing::*;

    #[test]
    fn the_record() {
        shape(
            Fact::KernelCmdline,
            Shape {
                max_output: 65_536,
                unset_words: &["absent"],
                multi_line: false,
                fields: 0,
                arguments: 1,
                unknown_id: Some("the boot parameter is not valid"),
            },
        );
        takes(Fact::KernelCmdline, &["audit"], &["root"]);
        prints(
            Fact::KernelCmdline,
            &["absent", "present", "8192", "a b"],
            &["", "1\n"],
        );
    }
}
