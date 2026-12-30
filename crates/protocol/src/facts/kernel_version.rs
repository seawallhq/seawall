//! The package version of the running kernel: `kernel_version`.

use super::{Arguments, FactRecord, MAX_OUTPUT, ValueForm};
use crate::debver::valid_debian_version;
use crate::parse::kernel_version::UNKNOWN;

/// `kernel_version`: a Debian version of at most 128 bytes, such as `6.8.0-155.155`, or `unknown`.
pub(super) const KERNEL_VERSION: FactRecord = FactRecord {
    name: "kernel_version",
    implemented: true,
    arguments: Arguments::NONE,
    value: ValueForm {
        unset_words: &[],
        ..ValueForm::one_line(valid_version)
    },
    max_output: MAX_OUTPUT,
};

fn valid_version(value: &str) -> bool {
    value == UNKNOWN || (value.len() <= 128 && valid_debian_version(value))
}

#[cfg(test)]
mod tests {
    use crate::facts::Fact;
    use crate::facts::testing::*;

    #[test]
    fn the_record() {
        shape(
            Fact::KernelVersion,
            Shape {
                max_output: 65_536,
                unset_words: &[],
                multi_line: false,
                fields: 0,
                arguments: 0,
                unknown_id: None,
            },
        );
        prints(
            Fact::KernelVersion,
            &["unknown", "6.12.122-1", "6.8.0-163.163~22.04.1"],
            &["", "Unknown", "#1 SMP", "6.12.122-1 (2026-12-15)"],
        );
    }
}
