//! The distribution and its release: `os_release`.

use super::{Arguments, Compares, FactRecord, MAX_OUTPUT, ValueForm};
use crate::args::valid_distribution;

/// `os_release`: `<id> <version>`.
pub(super) const OS_RELEASE: FactRecord = FactRecord {
    name: "os_release",
    implemented: true,
    arguments: Arguments::NONE,
    value: ValueForm {
        compares: &[Compares::Distribution],
        ..ValueForm::one_line(valid_distribution)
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
            Fact::OsRelease,
            Shape {
                max_output: 65_536,
                unset_words: UNSET,
                multi_line: false,
                fields: 0,
                arguments: 0,
                unknown_id: None,
            },
        );
        prints(
            Fact::OsRelease,
            &["debian 13", "ubuntu 24.04"],
            &["", "debian", "Debian 13", "debian  13"],
        );
    }
}
