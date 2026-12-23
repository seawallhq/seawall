//! The value of a key of a configuration file: `config_value`.

use super::{ArgForm, Arguments, Compares, FactRecord, MAX_OUTPUT, ValueForm};
use crate::args::{valid_config_key, valid_table_id};
use crate::tables::{CONFIG_FILES, CONFIG_KEYS};

/// The most bytes of a value of `config_value`.
pub const MAX_CONFIG_VALUE: usize = 4096;

/// `config_value <file id> <key>`: the value of the key, or `unset`: one line of 1 to
/// [`MAX_CONFIG_VALUE`] bytes with no control character.
pub(super) const CONFIG_VALUE: FactRecord = FactRecord {
    name: "config_value",
    implemented: true,
    arguments: Arguments {
        forms: &[
            // The id of a file of `CONFIG_FILES`.
            ArgForm::id(
                |word| CONFIG_FILES.iter().any(|f| f.id == word),
                valid_table_id,
            ),
            // A key of `CONFIG_KEYS`, of any file.
            ArgForm::id(
                |word| CONFIG_KEYS.iter().any(|(_, key)| *key == word),
                valid_config_key,
            ),
        ],
        takes: "a file id and a key",
        // One reason for a bad file id and a bad key: the two are checked as a pair.
        refusal: "the file id with its key is not valid",
        fit: Some(|words| CONFIG_KEYS.iter().any(|(id, key)| words == [*id, *key])),
    },
    value: ValueForm {
        unset_words: &["unset"],
        compares: &[
            Compares::Number,
            Compares::List,
            Compares::Words,
            Compares::Mode,
        ],
        ..ValueForm::one_line(valid_value)
    },
    max_output: MAX_OUTPUT,
};

fn valid_value(value: &str) -> bool {
    (1..=MAX_CONFIG_VALUE).contains(&value.len()) && !value.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facts::Fact;
    use crate::facts::testing::*;

    #[test]
    fn the_record() {
        shape(
            Fact::ConfigValue,
            Shape {
                max_output: 65_536,
                unset_words: &["unset"],
                multi_line: false,
                fields: 0,
                arguments: 2,
                unknown_id: Some("the file id with its key is not valid"),
            },
        );
    }

    #[test]
    fn the_values() {
        let long = "x".repeat(MAX_CONFIG_VALUE);
        let longer = "x".repeat(MAX_CONFIG_VALUE + 1);
        prints(
            Fact::ConfigValue,
            &["unset", "none", "0640", "a b", "é", &long],
            &["", "a\nb", "a\n", "a\tb", "\u{7f}", "\u{85}", &longer],
        );
    }

    #[test]
    fn an_unknown_key_has_the_form_of_a_table_id() {
        // The keys of today have the form that a later one has.
        for (id, key) in CONFIG_KEYS {
            assert!(valid_table_id(id) && valid_config_key(key), "{id} {key}");
            assert!(!Fact::ConfigValue.is_unknown_id(&[id, key]), "{id} {key}");
        }
        let long = "a".repeat(64);
        let longer = "a".repeat(65);
        for (id, key, unknown) in [
            ("faillock", "dir", true),
            ("faillock", "minlen", true),
            ("limits", "core", true),
            ("later", "$Key_1.a-b/c", true),
            (&long, &long, true),
            ("Later", "key", false),
            ("later", "", false),
            ("later", "1key", false),
            ("later", "-key", false),
            ("later", "key;id", false),
            ("later", &longer, false),
            (&longer, "key", false),
        ] {
            let got = Fact::ConfigValue.is_unknown_id(&[id, key]);
            assert_eq!(got, unknown, "{id} {key}");
        }
        assert!(!Fact::ConfigValue.is_unknown_id(&["later"]));
        assert!(!Fact::ConfigValue.is_unknown_id(&["later", "key", "key"]));
    }
}
