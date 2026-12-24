//! Whether the nonce of a signed plan is used: `nonce`.

use super::{ArgForm, Arguments, FactRecord, MAX_OUTPUT, ValueForm};
use crate::plan_block::valid_nonce;

/// The values of the fact `nonce`: no nonce file exists, one exists while a run of the helper holds
/// the write lock, and one exists while the lock is free.
pub const NONCE_VALUES: [&str; 3] = ["unused", "held", "used"];

/// `nonce <nonce>`: whether the nonce of a signed plan is used, and whether a run of the helper
/// holds the write lock.
pub(super) const NONCE: FactRecord = FactRecord {
    name: "nonce",
    implemented: true,
    arguments: Arguments {
        forms: &[ArgForm::word(valid_nonce)],
        takes: "one nonce",
        refusal: "the nonce is not valid",
        fit: None,
    },
    value: ValueForm::one_line(|value| NONCE_VALUES.contains(&value)),
    max_output: MAX_OUTPUT,
};

#[cfg(test)]
mod tests {
    use crate::facts::Fact;
    use crate::facts::testing::*;

    #[test]
    fn the_record() {
        shape(
            Fact::Nonce,
            Shape {
                max_output: 65_536,
                unset_words: UNSET,
                multi_line: false,
                fields: 0,
                arguments: 1,
                unknown_id: None,
            },
        );
        takes(
            Fact::Nonce,
            &["0123456789abcdef0123456789abcdef"],
            &["0123456789ABCDEF0123456789ABCDEF"],
        );
        prints(
            Fact::Nonce,
            &["unused", "held", "used"],
            &["", "Used", "none", "used held", "used\nused"],
        );
    }
}
