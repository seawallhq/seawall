//! The checksum of the installed helper: `helper_checksum`.

use super::{Arguments, FactRecord, MAX_OUTPUT, ValueForm};

/// `helper_checksum`: 64 lower-case hexadecimal digits of SHA-256.
pub(super) const HELPER_CHECKSUM: FactRecord = FactRecord {
    name: "helper_checksum",
    implemented: true,
    arguments: Arguments::NONE,
    value: ValueForm::one_line(valid_sha256),
    max_output: MAX_OUTPUT,
};

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use crate::facts::Fact;
    use crate::facts::testing::*;

    #[test]
    fn the_record() {
        shape(
            Fact::HelperChecksum,
            Shape {
                max_output: 65_536,
                unset_words: UNSET,
                multi_line: false,
                fields: 0,
                arguments: 0,
                unknown_id: None,
            },
        );
        let hex = "0123456789abcdef".repeat(4);
        prints(
            Fact::HelperChecksum,
            &[&hex],
            &["", "abc", &hex.to_uppercase(), &hex[..63]],
        );
    }
}
