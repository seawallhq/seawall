//! What a login banner tells of the system: `banner`.

use super::{ArgForm, Arguments, FactRecord, MAX_OUTPUT, ValueForm};
use crate::args::valid_table_id;
use crate::tables::BANNERS;

/// `banner <banner id>`: `absent`, `os-info` or `no-os-info` for a file of [`BANNERS`]. Never its
/// text.
pub(super) const BANNER: FactRecord = FactRecord {
    name: "banner",
    implemented: true,
    arguments: Arguments {
        forms: &[ArgForm::id(
            |word| BANNERS.iter().any(|(id, _)| *id == word),
            valid_table_id,
        )],
        takes: "one banner id",
        refusal: "the banner id is not valid",
        fit: None,
    },
    value: ValueForm {
        unset_words: &["absent"],
        ..ValueForm::one_line(|value| matches!(value, "absent" | "os-info" | "no-os-info"))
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
            Fact::Banner,
            Shape {
                max_output: 65_536,
                unset_words: &["absent"],
                multi_line: false,
                fields: 0,
                arguments: 1,
                unknown_id: Some("the banner id is not valid"),
            },
        );
        takes(Fact::Banner, &["issue_net"], &["/etc/issue"]);
        prints(
            Fact::Banner,
            &["absent", "os-info", "no-os-info"],
            &["", "unset", "Debian GNU/Linux 13"],
        );
    }
}
