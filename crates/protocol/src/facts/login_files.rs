//! The files that a login reads: `root_path`, `shell_settings` and `shells`.

use super::forms::{ESCAPED, MAX_COUNT, PATH, all_lines, split_fields, valid_count};
use super::{Arguments, Compares, FactRecord, FieldForm, MAX_OUTPUT, ValueForm};

/// `root_path`: one line of 5 fields per folder: the folder, `absent`, `relative` or its type after
/// links, mode, owner and group. The last three are `-` for `absent` and `relative`.
pub(super) const ROOT_PATH: FactRecord = FactRecord {
    name: "root_path",
    implemented: true,
    arguments: Arguments::NONE,
    value: ValueForm::lines(valid_root_path, FOLDER_FIELDS, &[]),
    max_output: MAX_OUTPUT,
};

/// `shell_settings`: the three lines `umask_system <umask> -`, `umask_root <umask> -` and
/// `tmout <seconds> <readonly or not-readonly>`. A value is a number, `other` or `unset`.
pub(super) const SHELL_SETTINGS: FactRecord = FactRecord {
    name: "shell_settings",
    implemented: true,
    arguments: Arguments::NONE,
    value: ValueForm::lines(valid_settings, SETTING_FIELDS, &[]),
    max_output: MAX_OUTPUT,
};

/// `shells`: `none`, or the absolute path of one login shell per line.
pub(super) const SHELLS: FactRecord = FactRecord {
    name: "shells",
    implemented: true,
    arguments: Arguments::NONE,
    value: ValueForm::lines(
        |value| value == "none" || all_lines(SHELL_FIELDS, value),
        SHELL_FIELDS,
        &[Compares::NotEmpty],
    ),
    max_output: MAX_OUTPUT,
};

/// The words of `root_path` for a folder: `absent`, `relative`, or its type after links, which is a
/// type of [`FILE_TYPES`](super::FILE_TYPES) other than `link`.
const FOLDER_TYPES: [&str; 9] = [
    "absent",
    "relative",
    "file",
    "directory",
    "fifo",
    "socket",
    "char-device",
    "block-device",
    "unknown",
];

const FOLDER_FIELDS: &[FieldForm] = &[
    ESCAPED,
    FieldForm::OneOf(&FOLDER_TYPES),
    FieldForm::ModeOr(&["-"]),
    FieldForm::NameOrNone,
    FieldForm::NameOrNone,
];

const SETTING_FIELDS: &[FieldForm] = &[
    FieldForm::OneOf(&["umask_system", "umask_root", "tmout"]),
    // The three octal digits of a umask, the seconds of `TMOUT`, `other` or `unset`.
    FieldForm::Number(valid_setting, 0, MAX_COUNT),
    FieldForm::OneOf(&["-", "readonly", "not-readonly"]),
];

const SHELL_FIELDS: &[FieldForm] = &[PATH];

fn valid_setting(word: &str) -> bool {
    matches!(word, "unset" | "other") || valid_umask(word) || valid_count(word)
}

fn valid_root_path(value: &str) -> bool {
    value
        .split('\n')
        .all(|line| split_fields(FOLDER_FIELDS, line).is_some_and(|f| valid_folder(&f)))
}

fn valid_settings(value: &str) -> bool {
    let lines: Option<Vec<Vec<&str>>> = value
        .split('\n')
        .map(|line| split_fields(SETTING_FIELDS, line))
        .collect();
    lines.is_some_and(|lines| valid_shell_settings(&lines))
}

/// The last three octal digits of a umask.
fn valid_umask(word: &str) -> bool {
    word.len() == 3 && word.bytes().all(|c| matches!(c, b'0'..=b'7'))
}

/// The fields of a line of `root_path`, each of its own form: an absolute folder with
/// its metadata, or those of its nearest existing parent for `absent`, or a relative one.
fn valid_folder(fields: &[&str]) -> bool {
    let absolute = fields[0].starts_with('/');
    match fields[1] {
        "relative" => !absolute && fields[2..].iter().all(|f| *f == "-"),
        _ => absolute && !fields[2..].contains(&"-"),
    }
}

/// The lines of a value of `shell_settings`, each field of its own form.
fn valid_shell_settings(lines: &[Vec<&str>]) -> bool {
    let [system, root, tmout] = lines else {
        return false;
    };
    let unknown = |value: &str| matches!(value, "unset" | "other");
    let umask = |line: &[&str], name: &str| {
        line[0] == name && (unknown(line[1]) || valid_umask(line[1])) && line[2] == "-"
    };
    umask(system, "umask_system")
        && umask(root, "umask_root")
        && tmout[0] == "tmout"
        && (unknown(tmout[1]) || valid_count(tmout[1]))
        && tmout[2] != "-"
}

#[cfg(test)]
mod tests {
    use super::FOLDER_TYPES;
    use crate::facts::Fact;
    use crate::facts::testing::*;

    #[test]
    fn the_records() {
        shape(
            Fact::RootPath,
            Shape {
                max_output: 65_536,
                unset_words: UNSET,
                multi_line: true,
                fields: 5,
                arguments: 0,
                unknown_id: None,
            },
        );
        shape(
            Fact::ShellSettings,
            Shape {
                max_output: 65_536,
                unset_words: UNSET,
                multi_line: true,
                fields: 3,
                arguments: 0,
                unknown_id: None,
            },
        );
        shape(
            Fact::Shells,
            Shape {
                max_output: 65_536,
                unset_words: UNSET,
                multi_line: true,
                fields: 1,
                arguments: 0,
                unknown_id: None,
            },
        );
    }

    #[test]
    fn shells_value_form() {
        for value in ["none", "/", "/bin/sh", "/bin/sh\n/bin/bash", "/a\\040b"] {
            assert!(Fact::Shells.can_print(value), "{value:?}");
        }
        for value in [
            "",
            "bin/sh",
            "/bin/sh\n",
            "/bin/sh\nnone",
            "/bin/sh x",
            "/a\\",
            "/\u{e9}",
        ] {
            assert!(!Fact::Shells.can_print(value), "{value:?}");
        }
    }

    #[test]
    fn root_path_value_form() {
        let good = "/usr/bin directory 0755 root root";
        field_cases(
            Fact::RootPath.value_form(),
            good,
            &[
                (1, &["/", "/a\\040b"], &[".", "bin", "-"]),
                (2, &FOLDER_TYPES[2..], &["relative", "link", "-"]),
                (3, &["0000", "7777"], &["755", "0855", "-"]),
                (4, &["1000", "alice"], &["-"]),
                (5, &["1000", "staff"], &["-"]),
            ],
        );
        for value in [
            "/x absent 0755 root root",
            ". relative - - -",
            "bin relative - - -",
        ] {
            assert!(Fact::RootPath.can_print(value), "{value:?}");
        }
        for value in [
            "none",
            "/x relative - - -",
            ". absent 0755 root root",
            "/x absent - - -",
            "/x absent 0755 - -",
            "/x absent - root -",
            "/x absent - - root",
            "/x absent",
        ] {
            assert!(!Fact::RootPath.can_print(value), "{value:?}");
        }
    }

    #[test]
    fn shell_settings_value_form() {
        let value = |system: &str, root: &str, tmout: &str| {
            format!("umask_system {system} -\numask_root {root} -\ntmout {tmout}")
        };
        for (system, root, tmout) in [
            ("unset", "unset", "unset not-readonly"),
            ("027", "000", "900 readonly"),
            ("777", "other", "0 not-readonly"),
            ("other", "077", "other readonly"),
        ] {
            let value = value(system, root, tmout);
            assert!(Fact::ShellSettings.can_print(&value), "{value:?}");
        }
        let good = value("027", "027", "900 readonly");
        let bad = [
            String::new(),
            "none".to_string(),
            format!("{good}\n"),
            good.replace("umask_root", "umask_system"),
            good.replace("umask_system", "umask"),
            good.replace("tmout", "TMOUT"),
            good.rsplit_once('\n').unwrap().0.to_string(),
            good.split_once('\n').unwrap().1.to_string(),
            value("0027", "027", "900 readonly"),
            value("028", "027", "900 readonly"),
            value("", "027", "900 readonly"),
            value("027", "27", "900 readonly"),
            value("027", "027", "0900 readonly"),
            value("027", "027", "-1 readonly"),
            value("027", "027", "900"),
            value("027", "027", "900 -"),
            value("027 x", "027", "900 readonly"),
        ];
        for value in &bad {
            assert!(!Fact::ShellSettings.can_print(value), "{value:?}");
        }
        assert!(!Fact::ShellSettings.can_print("umask_system unset -"));
    }
}
