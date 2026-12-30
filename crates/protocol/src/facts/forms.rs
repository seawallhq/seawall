//! The vocabulary that the records of the facts share: the form of an argument word
//! ([`ArgForm`]), of a value ([`ValueForm`]) and of one field of a line ([`FieldForm`]), the
//! escapes of a path or a name, and the checks of words that more than one fact prints.
//!
//! A form is data with check functions, so a fact brings its own forms in its own file and no
//! list of forms grows with it.

use crate::args::valid_port;

/// The form of one argument word of a fact.
#[derive(Debug, Clone, Copy)]
pub struct ArgForm {
    check: fn(&str) -> bool,
    /// For a word that a table holds: the form that its ids have now and in a later version.
    later: Option<fn(&str) -> bool>,
    /// For a word that can be left out and repeated: the most words of this form.
    most: Option<usize>,
}

impl ArgForm {
    /// A word of an open form.
    pub(super) const fn word(check: fn(&str) -> bool) -> Self {
        Self {
            check,
            later: None,
            most: None,
        }
    }

    /// The only form of a fact that takes from 0 to `most` words of it.
    pub(super) const fn words_at_most(check: fn(&str) -> bool, most: usize) -> Self {
        Self {
            most: Some(most),
            ..Self::word(check)
        }
    }

    /// An id of a table: `check` says whether the table holds it, and `later` whether it has the
    /// form of the table's ids.
    pub(super) const fn id(check: fn(&str) -> bool, later: fn(&str) -> bool) -> Self {
        Self {
            check,
            later: Some(later),
            most: None,
        }
    }

    /// Whether the word has this form.
    pub fn check(self, word: &str) -> bool {
        (self.check)(word)
    }

    /// The most words of this form, when they can be left out.
    pub(super) fn most(self) -> Option<usize> {
        self.most
    }

    /// Whether a table holds the words of this form.
    pub(super) fn is_id(self) -> bool {
        self.later.is_some()
    }

    /// Whether the word has the form of the ids of the table. False for a word that no table holds.
    pub(super) fn is_later_id(self, word: &str) -> bool {
        self.later.is_some_and(|later| later(word))
    }
}

/// A group of comparisons of a check that read the whole value and that fit only some forms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compares {
    /// The value is a Debian version: `version_below`.
    DebianVersion,
    /// The value is an RPM version. No comparison of a check uses it yet.
    RpmVersion,
    /// The value is a distribution and its release: `support_ended`.
    Distribution,
    /// The value can be a whole number: `int_below` and `int_above`.
    Number,
    /// The value can be a list, split on commas and line feeds: `list_has_any`.
    List,
    /// The value can be words, split on blanks and commas: `word_missing` and `word_present`.
    Words,
    /// The value can be a mode: `mode_exceeds`.
    Mode,
    /// The value is lines, or `none` for no entry: `not_empty`.
    NotEmpty,
    /// Lines can share the value of a field: `duplicate_field`.
    DuplicateField,
}

/// What keys the item of a line that a comparison of lines finds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemKey {
    /// Field 1: it names what the line is about.
    FirstField,
    /// The read: field 1 says nothing about which thing the value belongs to, but the argument does.
    Read,
    /// The first two fields with this character between them: field 1 alone is not one thing.
    FirstTwoFields(char),
    /// The last field, such as the path of a line of `scan`. The other fields are those of the item.
    LastField,
    /// The whole line: no field names it. Lines that are equal are one item.
    Line,
    /// The read, with all the lines that are found as one item.
    AllLines,
}

/// The words that say that the target does not have what a fact reads, for most forms.
pub(super) const UNSET_WORDS: &[&str] = &["unset", "absent", "none", "not-found"];

/// The form of the value that the helper prints for a fact.
#[derive(Debug, Clone, Copy)]
pub struct ValueForm {
    pub(super) check: fn(&str) -> bool,
    pub(super) multi_line: bool,
    pub(super) unset_words: &'static [&'static str],
    pub(super) fields: &'static [FieldForm],
    pub(super) compares: &'static [Compares],
    pub(super) item_key: ItemKey,
}

impl ValueForm {
    /// A value of one line with no fields.
    pub(super) const fn one_line(check: fn(&str) -> bool) -> Self {
        Self {
            check,
            multi_line: false,
            unset_words: UNSET_WORDS,
            fields: &[],
            compares: &[],
            item_key: ItemKey::FirstField,
        }
    }

    /// A value that can have more than one line, each with these fields.
    pub(super) const fn lines(
        check: fn(&str) -> bool,
        fields: &'static [FieldForm],
        compares: &'static [Compares],
    ) -> Self {
        Self {
            multi_line: true,
            fields,
            compares,
            ..Self::one_line(check)
        }
    }

    /// Whether the value has this form.
    pub fn check(&self, value: &str) -> bool {
        (self.check)(value)
    }

    /// Whether a value of this form can have more than one line.
    pub fn multi_line(&self) -> bool {
        self.multi_line
    }

    /// The words that say that the target does not have what the fact reads. Any other value of
    /// the form is a plain value: `none` is a value that `config_value` can read from a file.
    pub fn unset_words(&self) -> &'static [&'static str] {
        self.unset_words
    }

    /// The forms of the fields of a line, which one space separates. Empty for a form whose lines
    /// have no fields to compare. A word that stands for the whole value, such as the `not-found`
    /// of `unit` and the `absent` of `file_meta`, has no fields.
    pub fn fields(&self) -> &'static [FieldForm] {
        self.fields
    }

    /// Whether these comparisons of the whole value fit the form.
    pub fn compares(&self, comparisons: Compares) -> bool {
        self.compares.contains(&comparisons)
    }

    /// What keys the item of a line that `any_line` finds.
    pub fn item_key(&self) -> ItemKey {
        self.item_key
    }

    /// Whether field `number`, counted from 1, of a line of this form can have this value. False
    /// for a form with no fields and for a number past the last field.
    pub fn check_field(&self, number: usize, value: &str) -> bool {
        let field = number.checked_sub(1).and_then(|i| self.fields.get(i));
        field.is_some_and(|f| f.check(value))
    }
}

/// The form of one field of a line, for a [`ValueForm`] whose lines have fields. The variants
/// other than [`Self::Word`] and [`Self::Number`] are the fields that a comparison treats in a
/// way of its own.
#[derive(Debug, Clone, Copy)]
pub enum FieldForm {
    /// One of these words.
    OneOf(&'static [&'static str]),
    /// A mode of four octal digits, or one of these words.
    ModeOr(&'static [&'static str]),
    /// The name of an owner or a group, or `-`.
    NameOrNone,
    /// The module of a PAM rule: any word with no blank and no control character, because a PAM file
    /// can name a module without `.so`. A check that names one must end it in `.so`.
    PamModule,
    /// The arguments of a PAM rule, one word: joined by commas, or `-` for none.
    PamArguments,
    /// The tags of a sudo rule, such as `NOPASSWD`, joined by commas, or `-` for none.
    SudoTags,
    /// The value of a sudo setting: a word with escapes, which can be a number. Which values it can
    /// have depends on the name of the setting, field 1 of the line:
    /// [`valid_setting_value`](crate::parse::sudoers::valid_setting_value).
    SudoValue,
    /// A word that this function accepts.
    Word(fn(&str) -> bool),
    /// A word that this function accepts and that can be a number, with the smallest and the
    /// largest number that the field can have.
    Number(fn(&str) -> bool, i64, i64),
}

impl FieldForm {
    /// Whether the word has this form.
    pub fn check(self, word: &str) -> bool {
        match self {
            Self::OneOf(words) => words.contains(&word),
            Self::ModeOr(words) => valid_mode(word) || words.contains(&word),
            Self::NameOrNone => word == "-" || valid_name(word),
            Self::PamModule | Self::PamArguments => valid_pam_word(word),
            Self::SudoTags => crate::parse::sudoers::valid_tags(word),
            Self::SudoValue => valid_escaped(word),
            Self::Word(check) | Self::Number(check, ..) => check(word),
        }
    }

    /// The smallest and the largest number that the field can have. `None` for a field with no
    /// numbers.
    pub fn numbers(self) -> Option<(i64, i64)> {
        match self {
            Self::Number(_, min, max) => Some((min, max)),
            Self::SudoValue => Some((i64::MIN, i64::MAX)),
            _ => None,
        }
    }
}

/// The largest number of a 32-bit field.
pub(super) const MAX_COUNT: i64 = u32::MAX as i64;

/// `yes` or `no`.
pub(super) const YES_NO: FieldForm = FieldForm::OneOf(&["yes", "no"]);
/// A port: [`valid_port`].
pub(super) const PORT: FieldForm = FieldForm::Number(valid_port, 1, 65_535);
/// A decimal with no leading zero that fits in 32 bits.
pub(super) const COUNT: FieldForm = FieldForm::Number(valid_count, 0, MAX_COUNT);
/// The name of an account or a group: [`valid_name`].
pub(super) const NAME: FieldForm = FieldForm::Word(valid_name);
/// Words with escapes, also for a comma inside a word, joined by commas, or `-` for none.
pub(super) const MEMBERS: FieldForm = FieldForm::Word(valid_members);
/// A word with escapes: [`valid_escaped`].
pub(super) const ESCAPED: FieldForm = FieldForm::Word(valid_escaped);
/// An absolute path with escapes.
pub(super) const PATH: FieldForm = FieldForm::Word(valid_path);

/// The fields of a line, when it has as many as `forms` and each has its form.
pub(super) fn split_fields<'a>(forms: &[FieldForm], line: &'a str) -> Option<Vec<&'a str>> {
    let words: Vec<&str> = line.split(' ').collect();
    let fits = words.len() == forms.len() && forms.iter().zip(&words).all(|(f, w)| f.check(w));
    fits.then_some(words)
}

/// Whether each line has fields of these forms.
pub(super) fn all_lines(forms: &[FieldForm], value: &str) -> bool {
    value
        .split('\n')
        .all(|line| split_fields(forms, line).is_some())
}

/// Whether each line has a key, and the keys rise with no repeat.
pub(super) fn sorted_lines<'a, K: PartialOrd>(
    value: &'a str,
    key: impl Fn(&'a str) -> Option<K>,
) -> bool {
    value
        .split('\n')
        .map(key)
        .collect::<Option<Vec<K>>>()
        .is_some_and(|keys| keys.windows(2).all(|w| w[0] < w[1]))
}

/// A decimal with no leading zero that fits in 32 bits, as `NRestarts` of systemd does.
pub(super) fn valid_count(value: &str) -> bool {
    value.bytes().all(|c| c.is_ascii_digit())
        && (value == "0" || !value.starts_with('0'))
        && value.parse::<u32>().is_ok()
}

/// A value that a file, a program or the kernel gives as free text: one line that is not empty and
/// has no control character.
pub(super) fn valid_text(value: &str) -> bool {
    !value.is_empty() && !value.contains(char::is_control)
}

/// The module or the arguments of a PAM rule: any word with no blank and no control character.
fn valid_pam_word(word: &str) -> bool {
    !word.is_empty() && !word.contains(|c: char| c == ' ' || c.is_control())
}

fn valid_members(word: &str) -> bool {
    word.split(',')
        .all(|member| valid_escaped_with(member, b","))
}

fn valid_path(word: &str) -> bool {
    word.starts_with('/') && valid_escaped(word)
}

/// Whether a byte of a path or a name prints as itself: `!` to `~`, without the backslash.
fn prints_plain(byte: u8) -> bool {
    matches!(byte, b'!'..=b'~') && byte != b'\\'
}

/// A path or a name as one word: each byte that is not `!` to `~`, and the backslash, is a
/// backslash and three octal digits. So a space or a line feed in a file name cannot look like
/// another field or line.
pub fn escape(bytes: &[u8]) -> String {
    escape_with(bytes, b"")
}

/// The word of [`escape`] with an escape for each byte of `extra` too: the characters that the
/// field uses itself, such as the comma of a list.
pub(crate) fn escape_with(bytes: &[u8], extra: &[u8]) -> String {
    let mut word = String::with_capacity(bytes.len());
    for &byte in bytes {
        if prints_plain(byte) && !extra.contains(&byte) {
            word.push(char::from(byte));
        } else {
            word.push_str(&format!("\\{byte:03o}"));
        }
    }
    word
}

/// Whether the word is a path or a name as [`escape`] prints it: not empty, and each byte as itself
/// ([`prints_plain`]), or else as a backslash and three octal digits. A byte has only one of the
/// two forms, so two paths never print alike.
pub(crate) fn valid_escaped(word: &str) -> bool {
    valid_escaped_with(word, b"")
}

/// Whether the word is one that [`escape_with`] prints with the same `extra`.
pub(crate) fn valid_escaped_with(word: &str, extra: &[u8]) -> bool {
    let plain = |byte| prints_plain(byte) && !extra.contains(&byte);
    let mut rest = word.as_bytes();
    while let Some((&first, tail)) = rest.split_first() {
        rest = match (first, tail) {
            (
                b'\\',
                [
                    a @ b'0'..=b'3',
                    b @ b'0'..=b'7',
                    c @ b'0'..=b'7',
                    after @ ..,
                ],
            ) if !plain((a - b'0') * 64 + (b - b'0') * 8 + (c - b'0')) => after,
            (byte, _) if plain(byte) => tail,
            _ => return false,
        };
    }
    !word.is_empty()
}

/// A mode of four octal digits.
pub(super) fn valid_mode(word: &str) -> bool {
    word.len() == 4 && word.bytes().all(|c| matches!(c, b'0'..=b'7'))
}

/// The name of an account or a group: a word with escapes that does not start with `+` or `-`,
/// which mark an NIS entry.
pub(super) fn valid_name(word: &str) -> bool {
    valid_escaped(word) && !word.starts_with(['+', '-'])
}
