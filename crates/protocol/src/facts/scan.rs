//! The walk of the local file systems: `scan`.

use super::forms::{COUNT, NAME, PATH, split_fields, valid_count, valid_mode, valid_text};
use super::{
    ArgForm, Arguments, Compares, FactRecord, FieldForm, ItemKey, MAX_PACKAGES_OUTPUT, ValueForm,
};
use crate::parse::dpkg_info::valid_listed_package;

/// The most excluded paths that `scan` takes.
pub const MAX_EXCLUDED: usize = 16;

/// The most lines that `scan` prints for a class.
pub const MAX_CLASS_LINES: usize = 2000;

/// The most mounts that `scan` names in its section [`LEFT_OUT`].
pub const MAX_LEFT_OUT: usize = 64;

/// The most bytes of the lines of these mounts, line feeds included.
pub const MAX_LEFT_OUT_BYTES: usize = 8 * 1024;

/// The word of the section with the mounts that the scan left out. It is no class, so no check can read
/// it as one.
pub const LEFT_OUT: &str = "left_out";

/// The classes of `scan`, in the order in which the helper prints them.
pub const SCAN_CLASSES: [&str; 10] = [
    SETUID,
    "world_writable",
    "sticky_missing",
    UNOWNED,
    UNRESOLVED,
    "log_file",
    "system_program",
    "system_library",
    HOME_FILE,
    "unread",
];

/// The class of the setuid and setgid files.
pub const SETUID: &str = "setuid";

/// The field of a [`SETUID`] line, from 1 after the class, that has one of [`PACKAGE_STATES`].
pub const SETUID_STATE_FIELD: usize = 5;

/// The class of the files whose owner or group has no name.
pub const UNOWNED: &str = "unowned";

/// The class of the files whose owner or group got no answer, so nobody knows whether they are
/// [`UNOWNED`].
pub const UNRESOLVED: &str = "unresolved";

/// The class of the files in a home folder that let somebody in, hold a password or run at a login.
pub const HOME_FILE: &str = "home_file";

/// The last line of a scan that read everything.
pub const COMPLETE: &str = "complete";

/// The kinds of a `home_file` line. The last one is a start file of a shell that everyone can write.
pub const HOME_KINDS: [&str; 5] = ["netrc", "rhosts", "shosts", "forward", "dotfile_writable"];

/// Why a scan is not `complete`. The first one that holds is the one that prints.
pub const INCOMPLETE_REASONS: [&str; 3] = ["deadline", "unreadable", OUTPUT_LIMIT];

/// The scan read everything, and a line of a class did not print because of its bytes.
const OUTPUT_LIMIT: &str = "output_limit";

/// The word for a setuid file that no package has.
pub const NO_PACKAGE: &str = "none";

/// The states of a setuid file against its package. A file that nobody compared is `unknown`.
pub const PACKAGE_STATES: [&str; 3] = ["verified", "modified", NOT_COMPARED];

/// The state of a setuid file that nobody compared with its package.
const NOT_COMPARED: &str = "unknown";

/// `scan [<excluded path>...]`: for each class of [`SCAN_CLASSES`], in that order, at most
/// [`MAX_CLASS_LINES`] lines, then `count <class> <lines>` and `sha256 <class> <hex>` over every line of
/// the class, the ones that do not print too. Then come at most [`MAX_LEFT_OUT`] lines
/// `left_out <path>` with at most [`MAX_LEFT_OUT_BYTES`] bytes, and `count left_out <mounts>`: the
/// mounts that the scan did not look into. The last line is `complete` or `incomplete <reason>`.
///
/// The lines of the classes have different fields, so the form names none. [`scan_class_form`] gives
/// those of one class.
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
        SETUID => &[MODE, NAME, NAME, PACKAGE, STATE, PATH],
        UNOWNED | UNRESOLVED => &[COUNT, COUNT, PATH],
        HOME_FILE => &[HOME_KIND, MODE, NAME, PATH],
        "unread" => &[PATH],
        _ => &[MODE, NAME, NAME, PATH],
    }
}

/// The form of the lines of one class, without the class word. The item of a line is its path, the
/// last field. `None` for a word that is no class.
pub fn scan_class_form(class: &str) -> Option<ValueForm> {
    SCAN_CLASSES.contains(&class).then(|| ValueForm {
        unset_words: &[],
        item_key: ItemKey::LastField,
        ..ValueForm::lines(valid_text, class_fields(class), &[Compares::NotEmpty])
    })
}

/// What a value of `scan` says of one class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanClass<'a> {
    /// The lines that the helper printed, without the class word.
    pub lines: Vec<&'a str>,
    /// The number of all lines of the class, also of those that did not print.
    pub count: usize,
    /// [`COMPLETE`], or the one of [`INCOMPLETE_REASONS`] that ended the scan.
    pub end: &'a str,
    /// For [`SETUID`]: the printed lines whose file nobody compared with its package.
    pub not_compared: Option<usize>,
    /// For [`UNOWNED`]: the number of all [`UNRESOLVED`] lines.
    pub unresolved: Option<usize>,
    /// The mounts that the scan left out, for every class the same ones: those that printed.
    pub left_out: Vec<&'a str>,
    /// The number of the other left-out mounts, which did not print.
    pub left_out_more: usize,
}

impl<'a> ScanClass<'a> {
    /// Reads one class of a value. `None` for a value that `scan` cannot print and for a word that is
    /// no class.
    pub fn read(value: &'a str, class: &str) -> Option<Self> {
        if !SCAN_CLASSES.contains(&class) || !valid_scan(value) {
            return None;
        }
        let count_of = |class: &str| {
            let count = value.lines().find_map(|line| after(line, "count", class));
            count?.parse().ok()
        };
        let of = |word: &str| -> Vec<&'a str> {
            let rest = |line: &'a str| line.strip_prefix(word)?.strip_prefix(' ');
            value.lines().filter_map(rest).collect()
        };
        let (lines, left_out) = (of(class), of(LEFT_OUT));
        let state =
            |line: &&&str| line.split(' ').nth(SETUID_STATE_FIELD - 1) == Some(NOT_COMPARED);
        let last = value.lines().next_back()?;
        Some(Self {
            count: count_of(class)?,
            end: last.strip_prefix("incomplete ").unwrap_or(last),
            not_compared: (class == SETUID).then(|| lines.iter().filter(state).count()),
            unresolved: match class == UNOWNED {
                true => Some(count_of(UNRESOLVED)?),
                false => None,
            },
            left_out_more: count_of(LEFT_OUT)?.saturating_sub(left_out.len()),
            left_out,
            lines,
        })
    }

    /// Whether the scan read everything and each line of the class printed. Another class can have run
    /// out of space.
    pub fn is_whole(&self) -> bool {
        [COMPLETE, OUTPUT_LIMIT].contains(&self.end) && self.count == self.lines.len()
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
    class != SETUID || fields[3] != NO_PACKAGE || fields[SETUID_STATE_FIELD - 1] == NOT_COMPARED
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
        let counted = counts(lines.next(), class, printed);
        let sum = lines.next().and_then(|line| after(line, "sha256", class));
        if printed > MAX_CLASS_LINES || !counted || !sum.is_some_and(valid_sha256) {
            return false;
        }
    }
    let (mut printed, mut bytes) = (0, 0);
    let of_section = |line: &&str| {
        line.split_once(' ')
            .is_some_and(|(word, _)| word == LEFT_OUT)
    };
    while let Some(line) = lines.next_if(of_section) {
        if split_fields(&[PATH], &line[LEFT_OUT.len() + 1..]).is_none() {
            return false;
        }
        printed += 1;
        bytes += line.len() + 1;
    }
    let counted = counts(lines.next(), LEFT_OUT, printed);
    if printed > MAX_LEFT_OUT || bytes > MAX_LEFT_OUT_BYTES || !counted {
        return false;
    }
    let last = lines.next().is_some_and(|line| {
        line == COMPLETE
            || line
                .strip_prefix("incomplete ")
                .is_some_and(|reason| INCOMPLETE_REASONS.contains(&reason))
    });
    last && lines.next().is_none()
}

/// Whether the line is `count <class> <n>` with at least the number of the printed lines.
fn counts(line: Option<&str>, class: &str, printed: usize) -> bool {
    let count = line.and_then(|line| after(line, "count", class));
    count.is_some_and(|n| valid_count(n) && n.parse::<usize>().is_ok_and(|n| n >= printed))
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
