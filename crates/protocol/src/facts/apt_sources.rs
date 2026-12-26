//! The package sources of apt: `apt_sources` and `apt_sources_unsigned`.

use super::forms::{ESCAPED, MEMBERS, split_fields};
use super::{Arguments, Compares, FactRecord, FieldForm, ItemKey, MAX_OUTPUT, ValueForm};
use crate::parse::apt_sources::{OPTIONS, TYPES, valid_uri, valid_words};

/// `apt_sources`: `none`, or lines `<type> <URI> <suite> <components>`. Field 1 is only the type of
/// the source, so the whole line keys an item: one accepted source would accept every source of its
/// type. A path that the fact hides can be all that differs between two sources, so equal lines are
/// one item.
pub(super) const APT_SOURCES: FactRecord = FactRecord {
    name: "apt_sources",
    implemented: true,
    arguments: Arguments::NONE,
    value: ValueForm {
        item_key: ItemKey::Line,
        ..ValueForm::lines(valid_sources, FIELDS, &[Compares::NotEmpty])
    },
    max_output: MAX_OUTPUT,
};

/// `apt_sources_unsigned`: `none`, or lines `<option> <type> <URI> <suite> <components>`, the last four
/// as in `apt_sources`. The whole line keys an item here too, so an exception covers one printed
/// line. It also covers a later source that prints the same line, as when only a hidden path differs.
pub(super) const APT_SOURCES_UNSIGNED: FactRecord = FactRecord {
    name: "apt_sources_unsigned",
    implemented: true,
    arguments: Arguments::NONE,
    value: ValueForm {
        item_key: ItemKey::Line,
        ..ValueForm::lines(valid_unsigned, UNSIGNED_FIELDS, &[Compares::NotEmpty])
    },
    max_output: MAX_OUTPUT,
};

const FIELDS: &[FieldForm] = &[
    FieldForm::OneOf(&TYPES),
    // The URI, with escapes and with `***@` in place of a user and password.
    FieldForm::Word(valid_uri),
    ESCAPED,
    MEMBERS,
];

const UNSIGNED_FIELDS: &[FieldForm] = &[
    FieldForm::OneOf(&OPTIONS),
    FieldForm::OneOf(&TYPES),
    FieldForm::Word(valid_uri),
    ESCAPED,
    MEMBERS,
];

fn valid_unsigned(value: &str) -> bool {
    value == "none"
        || value.split('\n').all(|line| {
            split_fields(UNSIGNED_FIELDS, line).is_some_and(|f| valid_words(f[2], f[3], f[4]))
        })
}

fn valid_sources(value: &str) -> bool {
    value == "none"
        || value
            .split('\n')
            .all(|line| split_fields(FIELDS, line).is_some_and(|f| valid_words(f[1], f[2], f[3])))
}

#[cfg(test)]
mod tests {
    use crate::facts::Fact;
    use crate::facts::testing::*;

    #[test]
    fn the_record() {
        shape(
            Fact::AptSources,
            Shape {
                max_output: 65_536,
                unset_words: UNSET,
                multi_line: true,
                fields: 4,
                arguments: 0,
                unknown_id: None,
            },
        );
    }

    #[test]
    fn apt_sources_unsigned_value_form() {
        let form = Fact::AptSourcesUnsigned.value_form();
        assert!(form.check("none"));
        field_cases(
            form,
            "trusted deb http://h.example/*** x main",
            &[
                (1, &["allow-insecure"], &["Trusted", "signed-by", "-"]),
                (2, &["deb-src"], &["trusted"]),
                (3, &["file:/srv"], &["http://h.example/d"]),
                (4, &["***"], &["a/b"]),
                (5, &["-"], &["a/b"]),
            ],
        );
        assert!(!form.check("deb http://h.example/*** x main"));
    }

    #[test]
    fn apt_sources_value_form() {
        let form = Fact::AptSources.value_form();
        assert!(form.check("none"));
        field_cases(
            form,
            "deb http://deb.debian.org/debian trixie main,contrib",
            &[
                (1, &["deb-src"], &["Deb", "rpm", "-"]),
                (
                    2,
                    &[
                        "file:",
                        "http://***@h.example/***",
                        "http://***@deb.debian.org/a\\040b",
                        "http://h.example",
                        "http://***",
                        "file:***@h.example/d",
                        "cdrom:[Debian\\040GNU/Linux]/",
                        "http://deb.debian.org:8080/$(ARCH)",
                    ],
                    &[
                        "h.example",
                        ":",
                        ":x",
                        "a:",
                        "http:***@h.example/d",
                        "http:h.example/d",
                        "http://h.example/d",
                        "http://h.example/",
                        "http://***@h.example/d",
                        "http://h.example/***?a",
                        "http://deb.debian.org/debian?a",
                        "http://deb.debian.org/debian#a",
                        "http://a!b",
                        "http://***/***",
                        "a_b://h.example",
                        "http://u:p@h.example/d",
                        "http://u@h.example/d",
                        "http://***@***@h.example/d",
                        "http://***@h.example/a@b",
                        "http://x***@h.example/d",
                        "http:///***@h.example/d",
                        "http://h.example/***@",
                        "http://u:p%40h.example/d",
                        "http://***@h.example/%40",
                        "u@x:***@h.example",
                        "u%40x://h.example",
                    ],
                ),
                (
                    3,
                    &["trixie/updates", "$(ARCH)", "a,b", "-"],
                    &["a\\054b", "/", "./", "x@h", "a%40b"],
                ),
                (
                    4,
                    &["-", "main", "a\\054b,c"],
                    &[",", "a,", ",a", "a,,b", "a@h", "a,b%40h"],
                ),
            ],
        );
    }
}
