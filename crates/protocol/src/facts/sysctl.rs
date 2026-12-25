//! The value of a kernel setting: `sysctl` and `sysctl_persisted`.

use super::forms::valid_text;
use super::{ArgForm, Arguments, Compares, FactRecord, MAX_OUTPUT, ValueForm};
use crate::args::valid_sysctl_key;

/// `sysctl <key>`: the running value on one line, `empty` for a value with no text, or `absent`
/// when the kernel has no such setting.
pub(super) const SYSCTL: FactRecord = FactRecord {
    name: "sysctl",
    implemented: true,
    arguments: KEY,
    value: ValueForm {
        unset_words: &["absent"],
        ..VALUE
    },
    max_output: MAX_OUTPUT,
};

/// `sysctl_persisted <key>`: the value that `systemd-sysctl` sets at boot, `empty` for a value with
/// no text, or `unset` when no file sets the key.
pub(super) const SYSCTL_PERSISTED: FactRecord = FactRecord {
    name: "sysctl_persisted",
    implemented: true,
    arguments: KEY,
    value: ValueForm {
        unset_words: &["unset"],
        ..VALUE
    },
    max_output: MAX_OUTPUT,
};

const KEY: Arguments = Arguments {
    forms: &[ArgForm::word(valid_sysctl_key)],
    takes: "one kernel setting",
    refusal: "the kernel setting is not valid",
    fit: None,
};

const VALUE: ValueForm = ValueForm {
    compares: &[Compares::Number],
    ..ValueForm::one_line(valid_text)
};

#[cfg(test)]
mod tests {
    use crate::facts::Fact;
    use crate::facts::testing::*;

    #[test]
    fn the_records() {
        shape(
            Fact::Sysctl,
            Shape {
                max_output: 65_536,
                unset_words: &["absent"],
                multi_line: false,
                fields: 0,
                arguments: 1,
                unknown_id: None,
            },
        );
        shape(
            Fact::SysctlPersisted,
            Shape {
                max_output: 65_536,
                unset_words: &["unset"],
                multi_line: false,
                fields: 0,
                arguments: 1,
                unknown_id: None,
            },
        );
        for fact in [Fact::Sysctl, Fact::SysctlPersisted] {
            takes(
                fact,
                &["net.ipv4.ip_forward"],
                &["net.ipv4.tcp_fastopen_key"],
            );
            prints(
                fact,
                &["0", "-1", "4 4 1 7", "empty", "|/usr/bin/a %p"],
                &["", "1\n2", "4\t4"],
            );
        }
    }
}
