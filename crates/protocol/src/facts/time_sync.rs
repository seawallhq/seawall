//! The clock: `time_sync`.

use super::{Arguments, Compares, FactRecord, MAX_OUTPUT, ValueForm};

/// `time_sync`: `ntp=<yes or no> synced=<yes or no> local_rtc=<yes or no>`: whether a time service is
/// on, whether the clock is synchronised, and whether the hardware clock keeps local time.
pub(super) const TIME_SYNC: FactRecord = FactRecord {
    name: "time_sync",
    implemented: true,
    arguments: Arguments::NONE,
    value: ValueForm {
        compares: &[Compares::Words],
        ..ValueForm::one_line(valid_time_sync)
    },
    max_output: MAX_OUTPUT,
};

fn valid_time_sync(value: &str) -> bool {
    let words: Vec<&str> = value.split(' ').collect();
    let names = ["ntp=", "synced=", "local_rtc="];
    words.len() == names.len()
        && names
            .iter()
            .zip(&words)
            .all(|(name, word)| matches!(word.strip_prefix(name), Some("yes" | "no")))
}

#[cfg(test)]
mod tests {
    use crate::facts::Fact;
    use crate::facts::testing::*;

    #[test]
    fn the_record() {
        shape(
            Fact::TimeSync,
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
            Fact::TimeSync,
            &[
                "ntp=yes synced=no local_rtc=no",
                "ntp=no synced=yes local_rtc=yes",
            ],
            &[
                "",
                "ntp=yes synced=yes",
                "synced=yes ntp=yes local_rtc=no",
                "ntp=1 synced=yes local_rtc=no",
                "ntp=yes  synced=yes local_rtc=no",
                "ntp=yes synced=yes local_rtc=no can_ntp=yes",
                "ntp=yes synced=yes local_rtc=no\n",
            ],
        );
    }
}
