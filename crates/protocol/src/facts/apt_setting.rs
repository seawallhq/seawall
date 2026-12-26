//! A setting of APT: `apt_setting`.

use super::forms::valid_text;
use super::{ArgForm, Arguments, FactRecord, MAX_OUTPUT, ValueForm};
use crate::args::valid_apt_key;
use crate::tables::APT_KEYS;

/// `apt_setting <key>`: `true` or `false` for a key of [`APT_KEYS`] that is a yes or a no, a whole
/// number for one that is a number, the text of any other, or `unset`.
pub(super) const APT_SETTING: FactRecord = FactRecord {
    name: "apt_setting",
    implemented: true,
    arguments: Arguments {
        forms: &[ArgForm::id(
            |word| APT_KEYS.iter().any(|(key, _)| *key == word),
            valid_apt_key,
        )],
        takes: "one APT key",
        refusal: "the APT key is not valid",
        fit: None,
    },
    value: ValueForm {
        unset_words: &["unset"],
        ..ValueForm::one_line(valid_text)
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
            Fact::AptSetting,
            Shape {
                max_output: 65_536,
                unset_words: &["unset"],
                multi_line: false,
                fields: 0,
                arguments: 1,
                unknown_id: Some("the APT key is not valid"),
            },
        );
        takes(
            Fact::AptSetting,
            &["APT::Get::AllowUnauthenticated"],
            &["Acquire::http::Proxy"],
        );
        prints(
            Fact::AptSetting,
            &["unset", "true", "false", "1", "always"],
            &["", "1\n2"],
        );
    }
}
