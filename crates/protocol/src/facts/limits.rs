//! The hard limit of an item for every user: `limits`.

use super::{ArgForm, Arguments, Compares, FactRecord, MAX_OUTPUT, ValueForm};

/// `limits <item>`: a whole number, `unlimited` or `unset`.
pub(super) const LIMITS: FactRecord = FactRecord {
    name: "limits",
    implemented: true,
    arguments: Arguments {
        forms: &[ArgForm::word(valid_item)],
        takes: "one limit item",
        refusal: "the limit item is not valid",
        fit: None,
    },
    value: ValueForm {
        unset_words: &["unset"],
        compares: &[Compares::Number],
        ..ValueForm::one_line(valid_limit)
    },
    max_output: MAX_OUTPUT,
};

/// An item of `limits.conf`: `^[a-z]{2,16}$`.
fn valid_item(word: &str) -> bool {
    (2..=16).contains(&word.len()) && word.bytes().all(|c| c.is_ascii_lowercase())
}

fn valid_limit(value: &str) -> bool {
    matches!(value, "unset" | "unlimited") || {
        let digits = value.strip_prefix('-').unwrap_or(value);
        (1..=20).contains(&digits.len()) && digits.bytes().all(|c| c.is_ascii_digit())
    }
}

#[cfg(test)]
mod tests {
    use crate::facts::Fact;
    use crate::facts::testing::*;

    #[test]
    fn the_record() {
        shape(
            Fact::Limits,
            Shape {
                max_output: 65_536,
                unset_words: &["unset"],
                multi_line: false,
                fields: 0,
                arguments: 1,
                unknown_id: None,
            },
        );
        takes(Fact::Limits, &["core"], &["Core"]);
        assert!(!Fact::Limits.is_unknown_id(&["Core"]));
        prints(
            Fact::Limits,
            &["unset", "unlimited", "0", "-20", "18446744073709551615"],
            &[
                "",
                "-",
                "10k",
                "Unlimited",
                "1 2",
                "--1",
                "111111111111111111111",
            ],
        );
    }
}
