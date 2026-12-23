//! The plans that wait for a confirmation: `pending`.

use super::{Arguments, Compares, FactRecord, MAX_OUTPUT, ValueForm};
use crate::args::valid_plan_id;

/// `pending`: `none`, or plan ids one per line, sorted and with no repeat.
pub(super) const PENDING: FactRecord = FactRecord {
    name: "pending",
    implemented: true,
    arguments: Arguments::NONE,
    value: ValueForm::lines(valid_plan_ids, &[], &[Compares::NotEmpty]),
    max_output: MAX_OUTPUT,
};

fn valid_plan_ids(value: &str) -> bool {
    value == "none" || {
        let lines: Vec<&str> = value.split('\n').collect();
        lines.iter().all(|l| valid_plan_id(l)) && lines.windows(2).all(|w| w[0] < w[1])
    }
}

#[cfg(test)]
mod tests {
    use crate::facts::Fact;
    use crate::facts::testing::*;

    #[test]
    fn the_record() {
        shape(
            Fact::Pending,
            Shape {
                max_output: 65_536,
                unset_words: UNSET,
                multi_line: true,
                fields: 0,
                arguments: 0,
                unknown_id: None,
            },
        );
        assert!(!Fact::Pending.is_unknown_id(&["nologin"]));
        prints(
            Fact::Pending,
            &["none", "p1", "a\nb", "A_1-b\n_x"],
            &["", "b\na", "a\na", "0p", "-p", "p1\n"],
        );
    }
}
