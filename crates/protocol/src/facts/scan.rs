//! The walk of the local file systems: `scan`.

use super::forms::{COUNT, NAME, PATH, split_fields, valid_count, valid_mode};
use super::{ArgForm, Arguments, FactRecord, FieldForm, MAX_PACKAGES_OUTPUT, ValueForm};
use crate::parse::dpkg_info::valid_listed_package;

/// The most excluded paths that `scan` takes.
pub const MAX_EXCLUDED: usize = 16;

/// The most lines that `scan` prints for a class.
pub const MAX_CLASS_LINES: usize = 2000;

/// The classes of `scan`, in the order in which the helper prints them.
pub const SCAN_CLASSES: [&str; 10] = [
    "setuid",
    "world_writable",
    "sticky_missing",
    "unowned",
    "unresolved",
    "log_file",
    "system_program",
    "system_library",
    "home_file",
    "unread",
];

/// The kinds of a `home_file` line. The last one is a start file of a shell that everyone can write.
pub const HOME_KINDS: [&str; 5] = ["netrc", "rhosts", "shosts", "forward", "dotfile_writable"];

/// Why a scan is not `complete`. The first one that holds is the one that prints.
pub const INCOMPLETE_REASONS: [&str; 3] = ["deadline", "unreadable", "output_limit"];

/// The word for a setuid file that no package has.
pub const NO_PACKAGE: &str = "none";

/// The states of a setuid file against its package. A file that nobody compared is `unknown`.
pub const PACKAGE_STATES: [&str; 3] = ["verified", "modified", "unknown"];

/// `scan [<excluded path>...]`: for each class of [`SCAN_CLASSES`], in that order, at most
/// [`MAX_CLASS_LINES`] lines, then `count <class> <lines>` and `sha256 <class> <hex>` over every line of
/// the class, the ones that do not print too. The last line is `complete` or `incomplete <reason>`.
///
/// The lines of the classes have different fields, so the form names none.
pub(super) const SCAN: FactRecord = FactRecord {
    name: "scan",
    implemented: true,
    arguments: Arguments {
        forms: &[ArgForm::words_at_most(valid_excluded_path, MAX_EXCLUDED)],
        takes: "at most 16 excluded paths",
        refusal: "the excluded path is not valid",
        fit: None,
    },
    value: ValueForm {
        unset_words: &[],
        ..ValueForm::lines(valid_scan, &[], &[])
    },
    max_output: MAX_PACKAGES_OUTPUT,
};

const MODE: FieldForm = FieldForm::Word(valid_mode);
const PACKAGE: FieldForm = FieldForm::Word(valid_owner);
const STATE: FieldForm = FieldForm::OneOf(&PACKAGE_STATES);
const HOME_KIND: FieldForm = FieldForm::OneOf(&HOME_KINDS);

/// The fields of a line of the class, after the class.
fn class_fields(class: &str) -> &'static [FieldForm] {
    match class {
        "setuid" => &[MODE, NAME, NAME, PACKAGE, STATE, PATH],
        "unowned" | "unresolved" => &[COUNT, COUNT, PATH],
        "home_file" => &[HOME_KIND, MODE, NAME, PATH],
        "unread" => &[PATH],
        _ => &[MODE, NAME, NAME, PATH],
    }
}

/// An excluded path: `^/[A-Za-z0-9._/-]{1,200}$` without `..`, with no empty and no `.` part.
fn valid_excluded_path(path: &str) -> bool {
    path.strip_prefix('/').is_some_and(|rest| {
        rest.len() <= 200
            && rest
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._/-".contains(&c))
            && !rest.contains("..")
            && rest.split('/').all(|part| !part.is_empty() && part != ".")
    })
}

fn valid_owner(word: &str) -> bool {
    word == NO_PACKAGE || valid_listed_package(word)
}

fn valid_line(class: &str, rest: &str) -> bool {
    let Some(fields) = split_fields(class_fields(class), rest) else {
        return false;
    };
    // Nobody can compare a file without a package.
    class != "setuid" || fields[3] != NO_PACKAGE || fields[4] == "unknown"
}

fn valid_scan(value: &str) -> bool {
    let mut lines = value.split('\n').peekable();
    for class in SCAN_CLASSES {
        let of_class = |line: &str| line.split_once(' ').is_some_and(|(word, _)| word == class);
        let mut printed = 0;
        while let Some(line) = lines.next_if(|line| of_class(line)) {
            if !valid_line(class, &line[class.len() + 1..]) {
                return false;
            }
            printed += 1;
        }
        let count = lines.next().and_then(|line| after(line, "count", class));
        let sum = lines.next().and_then(|line| after(line, "sha256", class));
        let counted =
            count.is_some_and(|n| valid_count(n) && n.parse::<usize>().is_ok_and(|n| n >= printed));
        if printed > MAX_CLASS_LINES || !counted || !sum.is_some_and(valid_sha256) {
            return false;
        }
    }
    let last = lines.next().is_some_and(|line| {
        line == "complete"
            || line
                .strip_prefix("incomplete ")
                .is_some_and(|reason| INCOMPLETE_REASONS.contains(&reason))
    });
    last && lines.next().is_none()
}

/// The text after `<word> <class> `.
fn after<'a>(line: &'a str, word: &str, class: &str) -> Option<&'a str> {
    line.strip_prefix(word)?
        .strip_prefix(' ')?
        .strip_prefix(class)?
        .strip_prefix(' ')
}

fn valid_sha256(word: &str) -> bool {
    word.len() == 64 && word.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}
