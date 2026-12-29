//! The parts of Seawall that a target has: `parts`.

use super::forms::split_fields;
use super::{Arguments, FactRecord, FieldForm, MAX_OUTPUT, ValueForm};
use crate::tables::{PART_STATES, PARTS};

/// `parts`: `<part> <installed|partly|absent>` for each part of [`PARTS`], in that order.
pub(super) const PARTS_FACT: FactRecord = FactRecord {
    name: "parts",
    implemented: true,
    arguments: Arguments::NONE,
    value: ValueForm::lines(valid_parts, FIELDS, &[]),
    max_output: MAX_OUTPUT,
};

const FIELDS: &[FieldForm] = &[FieldForm::Word(valid_part), FieldForm::OneOf(&PART_STATES)];

fn valid_part(word: &str) -> bool {
    PARTS.iter().any(|(name, _)| *name == word)
}

fn valid_parts(value: &str) -> bool {
    let lines: Vec<&str> = value.split('\n').collect();
    lines.len() == PARTS.len()
        && PARTS.iter().zip(&lines).all(|((name, _), line)| {
            split_fields(FIELDS, line).is_some_and(|fields| fields[0] == *name)
        })
}

#[cfg(test)]
mod tests {
    use crate::facts::Fact;
    use crate::facts::testing::*;

    #[test]
    fn the_record() {
        shape(
            Fact::Parts,
            Shape {
                max_output: 65_536,
                unset_words: UNSET,
                multi_line: true,
                fields: 2,
                arguments: 0,
                unknown_id: None,
            },
        );
        let good = "checks installed\nread-files partly\nread-firewall absent\n\
                    read-as-root installed\nfix-ssh absent\nfix-account absent\nfix-firewall absent";
        let missing = good.replace("read-files partly\n", "");
        let order = good.replace(
            "read-files partly\nread-firewall absent",
            "read-firewall absent\nread-files partly",
        );
        prints(
            Fact::Parts,
            &[good],
            &[
                "",
                "absent",
                missing.as_str(),
                order.as_str(),
                good.replace("partly", "unknown").as_str(),
                good.replace("checks", "check").as_str(),
                format!("{good}\n").as_str(),
            ],
        );
    }
}
