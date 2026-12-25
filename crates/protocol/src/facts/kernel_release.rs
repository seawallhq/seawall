//! The release of the running kernel: `kernel_release`.

use super::{Arguments, FactRecord, MAX_OUTPUT, ValueForm};

/// `kernel_release`: `^[A-Za-z0-9.+_~-]{1,64}$`, such as `6.8.0-155-generic`.
pub(super) const KERNEL_RELEASE: FactRecord = FactRecord {
    name: "kernel_release",
    implemented: true,
    arguments: Arguments::NONE,
    value: ValueForm {
        unset_words: &[],
        ..ValueForm::one_line(valid_release)
    },
    max_output: MAX_OUTPUT,
};

fn valid_release(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".+_~-".contains(&c))
}

#[cfg(test)]
mod tests {
    use crate::facts::Fact;
    use crate::facts::testing::*;

    #[test]
    fn the_record() {
        shape(
            Fact::KernelRelease,
            Shape {
                max_output: 65_536,
                unset_words: &[],
                multi_line: false,
                fields: 0,
                arguments: 0,
                unknown_id: None,
            },
        );
        let (longest, over) = ("6".repeat(64), "6".repeat(65));
        prints(
            Fact::KernelRelease,
            &["6.12.121+deb13-cloud-amd64", "5.4.0_a~b", longest.as_str()],
            &["", "6.8 0", "6.8/0", "6.8\n", over.as_str()],
        );
    }
}
