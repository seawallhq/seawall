//! The mount points: `mount` and `mount_persisted`.

use super::{ArgForm, Arguments, Compares, FactRecord, MAX_OUTPUT, ValueForm};
use crate::args::valid_table_id;
use crate::parse::findmnt::{NOT_SEPARATE, valid_options, valid_type};
use crate::tables::mount_point_of;

/// `mount <mount id>`: `not-separate`, or `<file system type> <options>`, the options joined by
/// commas.
pub(super) const MOUNT: FactRecord = FactRecord {
    name: "mount",
    implemented: true,
    arguments: MOUNT_ID,
    value: ValueForm {
        compares: &[Compares::Words],
        ..ValueForm::one_line(|value| {
            value == NOT_SEPARATE
                || value
                    .split_once(' ')
                    .is_some_and(|(kind, options)| valid_type(kind) && valid_options(options))
        })
    },
    max_output: MAX_OUTPUT,
};

/// `mount_persisted <mount id>`: `none`, or the options that the next boot mounts with, joined by
/// commas.
pub(super) const MOUNT_PERSISTED: FactRecord = FactRecord {
    name: "mount_persisted",
    implemented: true,
    arguments: MOUNT_ID,
    value: ValueForm {
        compares: &[Compares::Words],
        ..ValueForm::one_line(|value| value == "none" || valid_options(value))
    },
    max_output: MAX_OUTPUT,
};

const MOUNT_ID: Arguments = Arguments {
    forms: &[ArgForm::id(
        |word| mount_point_of(word).is_some(),
        valid_table_id,
    )],
    takes: "one mount id",
    refusal: "the mount id is not valid",
    fit: None,
};

#[cfg(test)]
mod tests {
    use crate::facts::Fact;
    use crate::facts::testing::*;

    #[test]
    fn the_records() {
        for fact in [Fact::Mount, Fact::MountPersisted] {
            let want = Shape {
                max_output: 65_536,
                unset_words: UNSET,
                multi_line: false,
                fields: 0,
                arguments: 1,
                unknown_id: Some("the mount id is not valid"),
            };
            shape(fact, want);
            takes(
                fact,
                &["dev_shm", "var_log_audit"],
                &["", "/tmp", "Tmp", "boot", "tmp nodev"],
            );
            assert!(fact.is_unknown_id(&["boot_efi"]), "{fact:?}");
            assert!(!fact.is_unknown_id(&["boot-efi"]), "{fact:?}");
        }
    }

    #[test]
    fn the_values() {
        prints(
            Fact::Mount,
            &[
                "not-separate",
                "tmpfs rw,nosuid,nodev",
                "fuse.sshfs rw",
                "<blanked> ro,<blanked>",
            ],
            &[
                "",
                "none",
                "tmpfs",
                "tmpfs ",
                "tmpfs rw,",
                "tmpfs rw,size=1k",
                "tmpfs rw nodev",
                "Tmpfs rw",
                "tmpfs rw\n",
            ],
        );
        prints(
            Fact::MountPersisted,
            &["none", "defaults", "defaults,<blanked>,nodev"],
            &[
                "",
                "not-separate",
                "tmpfs rw",
                "none,nodev",
                "nodev,password=x",
                "nodev,,rw",
            ],
        );
    }
}
