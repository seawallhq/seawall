//! Whether the boot loader asks for a password: `grub_password`.

use super::{Arguments, FactRecord, MAX_OUTPUT, ValueForm};

/// `grub_password`: `set` or `unset`, never the password or its hash.
pub(super) const GRUB_PASSWORD: FactRecord = FactRecord {
    name: "grub_password",
    implemented: true,
    arguments: Arguments::NONE,
    value: ValueForm {
        unset_words: &["unset"],
        ..ValueForm::one_line(|value| matches!(value, "set" | "unset"))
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
            Fact::GrubPassword,
            Shape {
                max_output: 65_536,
                unset_words: &["unset"],
                multi_line: false,
                fields: 0,
                arguments: 0,
                unknown_id: None,
            },
        );
        prints(
            Fact::GrubPassword,
            &["set", "unset"],
            &["", "absent", "set x", "grub.pbkdf2.sha512.10000.AB"],
        );
    }
}
