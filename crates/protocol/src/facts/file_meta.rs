//! The metadata of the files behind a table id: `file_meta` and `glob_meta`.

use super::forms::{PATH, valid_escaped, valid_mode};
use super::{
    ArgForm, Arguments, FactRecord, FieldForm, ItemKey, MAX_LONG_OUTPUT, MAX_OUTPUT, ValueForm,
};
use crate::args::valid_table_id;
use crate::tables::{GLOB_PATTERNS, PATH_FILES};

/// `file_meta <path id>`: `absent`, or `<type> <mode> <owner> <group>`: a type of [`FILE_TYPES`], the
/// mode in four octal digits, and the owner and group as words with escapes. Field 1 is the type of
/// the file, so the read, the path id, keys an item.
pub(super) const FILE_META: FactRecord = FactRecord {
    name: "file_meta",
    implemented: true,
    arguments: Arguments {
        forms: &[ArgForm::id(
            |word| PATH_FILES.iter().any(|(id, _)| *id == word),
            valid_table_id,
        )],
        takes: "one path id",
        refusal: "the path id is not valid",
        fit: None,
    },
    value: ValueForm {
        fields: &[
            FieldForm::OneOf(&FILE_TYPES),
            FieldForm::ModeOr(&[]),
            FieldForm::NameOrNone,
            FieldForm::NameOrNone,
        ],
        item_key: ItemKey::Read,
        ..ValueForm::one_line(|value| value == "absent" || valid_meta(value))
    },
    max_output: MAX_OUTPUT,
};

/// `glob_meta <glob id>`: `absent`, or lines `<path> <type> <mode> <owner> <group>`, sorted by the
/// path with no path twice: an absolute path with escapes, then the fields of `file_meta`.
pub(super) const GLOB_META: FactRecord = FactRecord {
    name: "glob_meta",
    implemented: true,
    arguments: Arguments {
        forms: &[ArgForm::id(
            |word| GLOB_PATTERNS.iter().any(|(id, _)| *id == word),
            valid_table_id,
        )],
        takes: "one glob id",
        refusal: "the glob id is not valid",
        fit: None,
    },
    value: PATHS_META,
    max_output: MAX_LONG_OUTPUT,
};

/// The value of `glob_meta` and `sshd_host_keys`.
pub(super) const PATHS_META: ValueForm = ValueForm::lines(
    |value| value == "absent" || valid_paths_meta(value),
    &[
        PATH,
        FieldForm::OneOf(&FILE_TYPES),
        FieldForm::ModeOr(&[]),
        FieldForm::NameOrNone,
        FieldForm::NameOrNone,
    ],
    &[],
);

/// The file types that `file_meta`, `glob_meta` and `sshd_host_keys` print.
pub const FILE_TYPES: [&str; 8] = [
    "file",
    "directory",
    "link",
    "fifo",
    "socket",
    "char-device",
    "block-device",
    "unknown",
];

/// The fields `<type> <mode> <owner> <group>`.
fn valid_meta(text: &str) -> bool {
    let fields: Vec<&str> = text.split(' ').collect();
    let [kind, mode, owner, group] = fields[..] else {
        return false;
    };
    FILE_TYPES.contains(&kind) && valid_mode(mode) && valid_escaped(owner) && valid_escaped(group)
}

/// The lines of a value of [`PATHS_META`].
fn valid_paths_meta(value: &str) -> bool {
    let mut last = "";
    for line in value.split('\n') {
        let Some((path, meta)) = line.split_once(' ') else {
            return false;
        };
        // The first path comes after the empty text.
        if !path.starts_with('/') || !valid_escaped(path) || path <= last || !valid_meta(meta) {
            return false;
        }
        last = path;
    }
    true
}

#[cfg(test)]
mod tests {
    use crate::facts::FILE_TYPES;
    use crate::facts::Fact;
    use crate::facts::testing::*;

    #[test]
    fn the_records() {
        shape(
            Fact::FileMeta,
            Shape {
                max_output: 65_536,
                unset_words: UNSET,
                multi_line: false,
                fields: 4,
                arguments: 1,
                unknown_id: Some("the path id is not valid"),
            },
        );
        shape(
            Fact::GlobMeta,
            Shape {
                max_output: 262_144,
                unset_words: UNSET,
                multi_line: true,
                fields: 5,
                arguments: 1,
                unknown_id: Some("the glob id is not valid"),
            },
        );
        takes(
            Fact::FileMeta,
            &["passwd", "hosts_equiv"],
            &["bin_dirs", "/etc/passwd", "", "Passwd"],
        );
        takes(
            Fact::GlobMeta,
            &["bin_dirs", "sudoers_d"],
            &["passwd", "/bin", "", "bin_dirs "],
        );
    }

    #[test]
    fn file_meta_value_form() {
        for kind in FILE_TYPES {
            let value = format!("{kind} 0644 root root");
            assert!(Fact::FileMeta.can_print(&value), "{value:?}");
            let line = format!("/a {value}");
            assert!(Fact::GlobMeta.can_print(&line), "{line:?}");
        }
        for value in [
            "absent",
            "file 7777 1000 4294967295",
            "file 0000 a\\040b x\\134y",
            "link 0777 root DOMAIN\\134group",
            "file 0644 \\357\\277\\275 root",
        ] {
            assert!(Fact::FileMeta.can_print(value), "{value:?}");
        }
        for value in [
            "",
            "absent ",
            "absent\n",
            "File 0644 root root",
            "socket-file 0644 root root",
            "file 644 root root",
            "file 00644 root root",
            "file 0648 root root",
            "file 0644 root",
            "file 0644  root",
            "file 0644 root ",
            "file 0644 root root ",
            " file 0644 root root",
            "file  0644 root root",
            "file 0644 root root extra",
            "file 0644 root root\n",
            "file 0644 root root\nfile 0644 root root",
            "file 0644 root ro\tot",
            "file 0644 caf\u{e9} root",
            // A backslash with no three octal digits after it.
            "file 0644 a\\b root",
            "file 0644 a\\04 root",
            "file 0644 a\\ root",
            "file 0644 a\\048 root",
            "file 0644 a\\400 root",
            // A byte that prints as itself has no escape.
            "file 0644 \\141 root",
        ] {
            assert!(!Fact::FileMeta.can_print(value), "{value:?}");
            // The same text after a path is no line of `glob_meta` either.
            let line = format!("/a {value}");
            assert!(!Fact::GlobMeta.can_print(&line), "{line:?}");
        }
    }

    #[test]
    fn glob_meta_value_form() {
        for value in [
            "absent",
            "/bin link 0777 root root",
            "/a file 0644 root root\n/b file 0644 root root",
            // The order is the one of the bytes, so / comes before a letter and - before /.
            "/a directory 0755 root root\n/a-b file 0644 root root\n/a/b file 0644 root root",
            "/a\\012b file 0644 root root",
        ] {
            assert!(Fact::GlobMeta.can_print(value), "{value:?}");
        }
        for value in [
            "",
            "/a",
            "file 0644 root root",
            "a file 0644 root root",
            "\\057a file 0644 root root",
            "/a\\b file 0644 root root",
            "/a  file 0644 root root",
            "/b file 0644 root root\n/a file 0644 root root",
            "/a file 0644 root root\n/a file 0644 root root",
            "/a file 0644 root root\n",
            "/a file 0644 root root\n\n/b file 0644 root root",
            "absent\n/a file 0644 root root",
            "/a file 0644 root root\nabsent",
            "/a absent",
        ] {
            assert!(!Fact::GlobMeta.can_print(value), "{value:?}");
        }
    }

    #[test]
    fn the_fields() {
        // The fields of `glob_meta` are the path and then those of `file_meta`.
        for (number, value, want) in [
            (0, "file", false),
            (1, "file", true),
            (1, "absent", false),
            (1, "/etc/sudoers", false),
            (2, "0440", true),
            (2, "440", false),
            (2, "0480", false),
            (2, "-", false),
            (3, "root", true),
            (3, "a b", false),
            (4, "root", true),
            (4, "", false),
            (5, "root", false),
        ] {
            let (file, glob) = (Fact::FileMeta.value_form(), Fact::GlobMeta.value_form());
            assert_eq!(file.check_field(number, value), want, "{number} {value:?}");
            if number > 0 {
                let number = number + 1;
                assert_eq!(glob.check_field(number, value), want, "{number} {value:?}");
            }
        }
        for (value, want) in [("/etc/sudoers.d/a", true), ("sudoers", false), ("", false)] {
            assert_eq!(
                Fact::GlobMeta.value_form().check_field(1, value),
                want,
                "{value:?}"
            );
        }
    }

    #[test]
    fn an_unknown_id_has_the_form_of_a_table_id() {
        for fact in [Fact::FileMeta, Fact::GlobMeta] {
            for word in ["nologin", "a", "later_2", &"a".repeat(64)] {
                assert!(fact.is_unknown_id(&[word]), "{fact:?} {word:?}");
            }
            for word in [
                "",
                "Nologin",
                "_x",
                "2x",
                "a-b",
                "a;id",
                "/etc/x",
                &"a".repeat(65),
            ] {
                assert!(!fact.is_unknown_id(&[word]), "{fact:?} {word:?}");
            }
            assert!(!fact.is_unknown_id(&[]));
            assert!(!fact.is_unknown_id(&["nologin", "later"]));
        }
        // A key of the table is known. A key of the other table is not.
        assert!(!Fact::FileMeta.is_unknown_id(&["passwd"]));
        assert!(Fact::GlobMeta.is_unknown_id(&["passwd"]));
    }
}
