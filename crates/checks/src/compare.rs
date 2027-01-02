//! The comparisons of an area file: the closed list of "Check format" in
//! docs/designs/check_library.md.
//!
//! A comparison reads the value that it is given. On its own, that is the whole value of a read.
//! Inside `any_line` and `no_line`, it is one field of a line: a line splits into fields on
//! single spaces, and the table of the comparison names each field by its number, from 1. A field
//! takes one comparison, or a list of comparisons that must all match.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};

use protocol::debver::{compare_debian_versions, valid_debian_version};
use protocol::facts::{Compares, FieldForm, HOME_NOT_MOUNTED, ValueForm};
use protocol::parse::sudoers::{is_tag, valid_setting_value};
use protocol::tables::{PAM_ARGUMENTS, PamArgument};

use crate::format::FormatError;
use crate::library::FindingItem;
use crate::tables::support_ended;

/// Why a comparison gives neither a finding nor clean.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unexpected {
    /// A value that the comparison cannot read: a number comparison on a value that is not a whole
    /// number, a mode that is not four octal digits, a line without the field that a table names,
    /// or a value that is not a Debian version.
    Value,
    /// `support_ended` on a release that the table `supported_releases` does not hold.
    Release,
    /// `support_ended` on a day before the one on which the table was read, or on a text that is
    /// not a day: the clock of the tool's machine is wrong.
    Clock,
    /// `mode_exceeds` on a folder that the target has not mounted, so nobody knows its mode.
    CannotTell,
}

impl Unexpected {
    /// The reason of the `check_failed` state.
    pub fn reason(self) -> &'static str {
        match self {
            Self::Value => "unexpected_value",
            Self::Release => "release_unknown",
            Self::Clock => "clock_too_early",
            Self::CannotTell => "cannot_tell",
        }
    }
}

/// One comparison of `finding_when`. Each variant gives when the value is a finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Comparison {
    /// `equals`: the value is the text.
    Equals(String),
    /// `not_equals`: the value is not the text.
    NotEquals(String),
    /// `in`: the value is one of the list.
    In(Vec<String>),
    /// `not_in`: the value is none of the list.
    NotIn(Vec<String>),
    /// `int_below`: the value is a whole number below the bound.
    IntBelow(i64),
    /// `int_above`: the value is a whole number above the bound.
    IntAbove(i64),
    /// `mode_exceeds`: the mode, four octal digits, has a bit outside the given mode.
    ModeExceeds(u32),
    /// `owner_not`: the owner is not the given one.
    OwnerNot(String),
    /// `group_not_in`: the group is none of the list.
    GroupNotIn(Vec<String>),
    /// `word_missing`: the word is missing from the value split on blanks and commas.
    WordMissing(String),
    /// `word_present`: the word is in the value split on blanks and commas.
    WordPresent(String),
    /// `list_has_any`: the value split on commas and line feeds holds any word of the list.
    ListHasAny(Vec<String>),
    /// `has_line`: a line equals the text.
    HasLine(String),
    /// `lacks_line`: no line equals the text.
    LacksLine(String),
    /// `any_line`: a line matches every field comparison of the table.
    AnyLine(FieldTable),
    /// `no_line`: no line matches every field comparison of the table.
    NoLine(FieldTable),
    /// `not_empty`: the value has a line other than `none`.
    NotEmpty,
    /// `duplicate_field`: two lines share the value of this field.
    DuplicateField(usize),
    /// `version_below`: the installed version is below this Debian version. `not-installed`
    /// is never below it.
    VersionBelow(String),
    /// `support_ended`: the security support of the release has ended, by the table
    /// `supported_releases` and the day of the evaluation.
    SupportEnded,
    /// `word_int_above`: in the value split on blanks and commas, the last word `<name>=<number>` of
    /// this name has a number above the bound. A value without the word is not a finding.
    WordIntAbove(String, i64),
    /// `base_name`: the part of the value after its last `/` is the text. A PAM rule can name its
    /// module by path.
    BaseName(String),
}

/// The comparisons of `any_line` and `no_line` by field number, from 1. Each field has one or more,
/// and a line matches when all of them match.
pub type FieldTable = BTreeMap<usize, Vec<Comparison>>;

/// The names of the comparisons, in the order of the table of "Check format".
pub const COMPARISONS: [&str; 22] = [
    "equals",
    "not_equals",
    "in",
    "not_in",
    "int_below",
    "int_above",
    "mode_exceeds",
    "owner_not",
    "group_not_in",
    "word_missing",
    "word_present",
    "list_has_any",
    "has_line",
    "lacks_line",
    "any_line",
    "no_line",
    "not_empty",
    "duplicate_field",
    "version_below",
    "support_ended",
    "word_int_above",
    "base_name",
];

fn refused(message: String) -> FormatError {
    FormatError::BadComparison(message)
}

fn text(name: &str, value: &toml::Value) -> Result<String, FormatError> {
    value
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| refused(format!("{name} takes a string")))
}

fn list(name: &str, value: &toml::Value) -> Result<Vec<String>, FormatError> {
    let toml::Value::Array(values) = value else {
        return Err(refused(format!("{name} takes a list of strings")));
    };
    if values.is_empty() {
        return Err(refused(format!(
            "{name} takes a list of one or more strings"
        )));
    }
    values.iter().map(|v| text(name, v)).collect()
}

fn integer(name: &str, value: &toml::Value) -> Result<i64, FormatError> {
    value
        .as_integer()
        .ok_or_else(|| refused(format!("{name} takes a whole number")))
}

fn field_number(name: &str, value: &str) -> Result<usize, FormatError> {
    value
        .parse::<usize>()
        .ok()
        .filter(|&n| n >= 1 && !value.starts_with('0') && value.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| refused(format!("{name}: {value:?} is not a field number from 1")))
}

/// A mode of four octal digits, such as `0644`.
fn mode(value: &str) -> Option<u32> {
    if value.len() != 4 || !value.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return None;
    }
    u32::from_str_radix(value, 8).ok()
}

/// The lines that `any_line`, `no_line` and `duplicate_field` read. A value of exactly `none` has
/// no line: a fact prints it when it has nothing to list.
fn field_lines(value: &str) -> impl Iterator<Item = &str> {
    value.split('\n').filter(move |_| value != "none")
}

fn fields(line: &str) -> Vec<&str> {
    line.split(' ').collect()
}

impl Comparison {
    /// Parses the TOML table of one comparison, such as `{ not_equals = "0" }`. It refuses a
    /// value that is not a table of exactly one comparison, an unknown comparison, an argument
    /// of the wrong type, an empty list, for `any_line` and `no_line` a field number of 0 or a
    /// nested `any_line`, `no_line`, `duplicate_field` or `support_ended`, and for
    /// `word_int_above` a bound below -1.
    pub fn parse(value: &toml::Value) -> Result<Comparison, FormatError> {
        Self::parse_at(value, false)
    }

    fn parse_at(value: &toml::Value, in_field: bool) -> Result<Comparison, FormatError> {
        let toml::Value::Table(table) = value else {
            return Err(refused("needs a table of one comparison".to_string()));
        };
        let mut entries = table.iter();
        let (Some((name, argument)), None) = (entries.next(), entries.next()) else {
            return Err(refused(format!(
                "needs exactly one comparison, not {}",
                table.len()
            )));
        };
        let name = name.as_str();
        if in_field
            && matches!(
                name,
                "any_line" | "no_line" | "duplicate_field" | "support_ended"
            )
        {
            return Err(refused(format!("{name} cannot compare one field")));
        }
        Ok(match name {
            "equals" => Self::Equals(text(name, argument)?),
            "not_equals" => Self::NotEquals(text(name, argument)?),
            "in" => Self::In(list(name, argument)?),
            "not_in" => Self::NotIn(list(name, argument)?),
            "int_below" => Self::IntBelow(integer(name, argument)?),
            "int_above" => Self::IntAbove(integer(name, argument)?),
            "mode_exceeds" => {
                let given = text(name, argument)?;
                Self::ModeExceeds(mode(&given).ok_or_else(|| {
                    refused(format!("{name}: {given:?} is not four octal digits"))
                })?)
            }
            "owner_not" => Self::OwnerNot(text(name, argument)?),
            "group_not_in" => Self::GroupNotIn(list(name, argument)?),
            "word_missing" => Self::WordMissing(text(name, argument)?),
            "word_present" => Self::WordPresent(text(name, argument)?),
            "list_has_any" => Self::ListHasAny(list(name, argument)?),
            "has_line" => Self::HasLine(text(name, argument)?),
            "lacks_line" => Self::LacksLine(text(name, argument)?),
            "any_line" | "no_line" => {
                let toml::Value::Table(by_field) = argument else {
                    return Err(refused(format!(
                        "{name} takes a table from field number to comparison"
                    )));
                };
                if by_field.is_empty() {
                    return Err(refused(format!(
                        "{name} takes one or more field comparisons"
                    )));
                }
                let mut table = BTreeMap::new();
                for (field, comparison) in by_field {
                    let number = field_number(name, field)?;
                    let comparisons = Self::parse_field(comparison)
                        .map_err(|e| refused(format!("{name}.{field}: {e}")))?;
                    table.insert(number, comparisons);
                }
                if name == "any_line" {
                    Self::AnyLine(table)
                } else {
                    Self::NoLine(table)
                }
            }
            "not_empty" => match argument.as_bool() {
                Some(true) => Self::NotEmpty,
                _ => return Err(refused(format!("{name} takes true"))),
            },
            "support_ended" => match argument.as_bool() {
                Some(true) => Self::SupportEnded,
                _ => return Err(refused(format!("{name} takes true"))),
            },
            "duplicate_field" => {
                let number = integer(name, argument)?;
                Self::DuplicateField(
                    usize::try_from(number)
                        .ok()
                        .filter(|&n| n >= 1)
                        .ok_or_else(|| {
                            refused(format!("{name}: {number} is not a field number from 1"))
                        })?,
                )
            }
            "version_below" => Self::VersionBelow(text(name, argument)?),
            "word_int_above" => {
                let one = argument.as_table().filter(|table| table.len() == 1);
                let Some((word, bound)) = one.and_then(|table| table.iter().next()) else {
                    return Err(refused(format!(
                        "{name} takes a table from one word to its bound"
                    )));
                };
                let bound = integer(name, bound)?;
                if bound < -1 {
                    return Err(refused(format!("{name}: the bound {bound} is below -1")));
                }
                Self::WordIntAbove(word.clone(), bound)
            }
            "base_name" => Self::BaseName(text(name, argument)?),
            _ => return Err(refused(format!("unknown comparison {name:?}"))),
        })
    }

    /// The comparisons of one field: one table, or a list of one or more tables.
    fn parse_field(value: &toml::Value) -> Result<Vec<Comparison>, FormatError> {
        let toml::Value::Array(values) = value else {
            return Ok(vec![Self::parse_at(value, true)?]);
        };
        if values.is_empty() {
            return Err(refused(
                "needs a list of one or more comparisons".to_string(),
            ));
        }
        values.iter().map(|v| Self::parse_at(v, true)).collect()
    }

    /// Whether a finding on the complete lines of a partial value proves a finding of the whole
    /// value: true for the comparisons whose finding is a line that arrived (`has_line`,
    /// `any_line`, `duplicate_field`, `not_empty`). An absence or a whole-value comparison can
    /// find on a cut value, so a partial value never proves its finding.
    pub fn proves_on_partial(&self) -> bool {
        matches!(
            self,
            Self::HasLine(_) | Self::AnyLine(_) | Self::DuplicateField(_) | Self::NotEmpty
        )
    }

    /// The name of the comparison, as an area file writes it.
    pub fn name(&self) -> &'static str {
        let index = match self {
            Self::Equals(_) => 0,
            Self::NotEquals(_) => 1,
            Self::In(_) => 2,
            Self::NotIn(_) => 3,
            Self::IntBelow(_) => 4,
            Self::IntAbove(_) => 5,
            Self::ModeExceeds(_) => 6,
            Self::OwnerNot(_) => 7,
            Self::GroupNotIn(_) => 8,
            Self::WordMissing(_) => 9,
            Self::WordPresent(_) => 10,
            Self::ListHasAny(_) => 11,
            Self::HasLine(_) => 12,
            Self::LacksLine(_) => 13,
            Self::AnyLine(_) => 14,
            Self::NoLine(_) => 15,
            Self::NotEmpty => 16,
            Self::DuplicateField(_) => 17,
            Self::VersionBelow(_) => 18,
            Self::SupportEnded => 19,
            Self::WordIntAbove(..) => 20,
            Self::BaseName(_) => 21,
        };
        COMPARISONS[index]
    }

    /// Whether the comparison fits a fact of this value form, the check of the loader. The form of
    /// each fact says which comparisons of the whole value fit it ([`Compares`]) and which fields
    /// its lines have, so a new fact changes nothing here.
    ///
    /// `equals`, `not_equals`, `in` and `not_in` need values that the form can print.
    /// `version_below` also needs a Debian version as its text. `has_line` and `lacks_line` need a
    /// form of several lines, and their text must be one line that the form can print, so they do
    /// not fit a form that always has more lines than one. `not_empty` needs a form that prints
    /// `none` for no entry: a form with another word for it, or with at least one line in every
    /// value, does not fit it. Each word of `list_has_any` must be one element of the split: not
    /// empty, with no comma, no line feed and no blank at either end. The word of `word_missing` and
    /// `word_present` must be one word: not empty, with no blank and no comma.
    /// `any_line` and `no_line` need a form whose lines have fields: each field number must exist,
    /// and each comparison must be able to match its field ([`Self::fits_field`]). When field 1 of a
    /// line of `sudo_defaults` must be a setting, its value in field 2 must be one that this setting
    /// can have. `owner_not`, `group_not_in`, `word_int_above` and `base_name` fit no form as a whole.
    /// `duplicate_field` needs a form whose lines can share a value, and a field number that exists.
    pub fn fits(&self, form: &ValueForm) -> bool {
        // A text with a line feed can never equal one line.
        let one_line = |text: &String| !text.contains('\n') && form.check(text);
        match self {
            Self::Equals(v) | Self::NotEquals(v) => form.check(v),
            Self::In(values) | Self::NotIn(values) => values.iter().all(|v| form.check(v)),
            Self::VersionBelow(v) => {
                form.compares(Compares::DebianVersion) && valid_debian_version(v)
            }
            // The text of a line comparison is one line that the form can print, so a typo is
            // refused at load and cannot fix the result.
            Self::HasLine(text) | Self::LacksLine(text) => form.multi_line() && one_line(text),
            Self::NotEmpty => form.compares(Compares::NotEmpty),
            Self::IntBelow(_) | Self::IntAbove(_) => form.compares(Compares::Number),
            Self::SupportEnded => form.compares(Compares::Distribution),
            // Another word can never equal an element, so the check would always be clean.
            Self::ListHasAny(words) => {
                form.compares(Compares::List)
                    && words
                        .iter()
                        .all(|w| one_line(w) && !w.contains(',') && w.trim() == w)
            }
            Self::AnyLine(table) | Self::NoLine(table) => {
                table.iter().all(|(number, comparisons)| {
                    field_form(form, *number)
                        .is_some_and(|f| comparisons.iter().all(|c| c.fits_field(f)))
                }) && values_fit_setting(table, form)
            }
            Self::ModeExceeds(_) => form.compares(Compares::Mode),
            Self::WordMissing(word) | Self::WordPresent(word) => {
                form.compares(Compares::Words) && is_one_word(word)
            }
            Self::DuplicateField(number) => {
                form.compares(Compares::DuplicateField) && field_form(form, *number).is_some()
            }
            Self::OwnerNot(_)
            | Self::GroupNotIn(_)
            | Self::WordIntAbove(..)
            | Self::BaseName(_) => false,
        }
    }

    /// Whether the comparison can match, and can miss, a field of this form. The words of
    /// `equals`, `not_equals`, `in` and `not_in` must be words that the field can print, so a
    /// misspelled word is refused at load and cannot make a check always clean. A number
    /// comparison needs a bound that the field can have, with a number of the field on the side
    /// that it finds. `word_missing` and `word_present` read the arguments of a PAM rule
    /// or the tags of a sudo rule, and there the word must be a tag ([`is_tag`]),
    /// `mode_exceeds` a mode, and `owner_not` and `group_not_in` the name of an owner or a group.
    /// `word_int_above` reads the arguments of a PAM rule, and its word must be one of
    /// [`PAM_ARGUMENTS`] that has a number. `list_has_any` reads them too, and each of its words must
    /// be a flag of that table. `base_name` reads the module of a PAM rule. Each word for a module
    /// must end in `.so`.
    fn fits_field(&self, form: FieldForm) -> bool {
        // The helper prints any module name, because a PAM file can hold one. A name without `.so`
        // in a check is a typing error.
        let word = |v: &String| {
            form.check(v) && (!matches!(form, FieldForm::PamModule) || v.ends_with(".so"))
        };
        match self {
            Self::Equals(v) | Self::NotEquals(v) => word(v),
            Self::In(values) | Self::NotIn(values) => values.iter().all(word),
            Self::IntBelow(bound) => form
                .numbers()
                .is_some_and(|(min, max)| min < *bound && *bound <= max),
            Self::IntAbove(bound) => form
                .numbers()
                .is_some_and(|(min, max)| min <= *bound && *bound < max),
            Self::WordMissing(word) | Self::WordPresent(word) => {
                (matches!(form, FieldForm::PamArguments) && is_one_word(word))
                    || (matches!(form, FieldForm::SudoTags) && is_tag(word))
            }
            Self::WordIntAbove(word, _) => {
                matches!(form, FieldForm::PamArguments)
                    && PAM_ARGUMENTS.contains(&(word.as_str(), PamArgument::Number))
            }
            Self::ListHasAny(words) => {
                matches!(form, FieldForm::PamArguments)
                    && words
                        .iter()
                        .all(|w| PAM_ARGUMENTS.contains(&(w.as_str(), PamArgument::Flag)))
            }
            Self::ModeExceeds(_) => matches!(form, FieldForm::ModeOr(_)),
            Self::OwnerNot(name) => matches!(form, FieldForm::NameOrNone) && form.check(name),
            Self::GroupNotIn(names) => {
                matches!(form, FieldForm::NameOrNone) && names.iter().all(|n| form.check(n))
            }
            Self::BaseName(name) => matches!(form, FieldForm::PamModule) && is_base_name(name),
            _ => false,
        }
    }

    /// Compares the value of a read. `key` is the key of the read: its argument words joined
    /// by one space, or the fact name for a fact without an argument. The result is empty for a
    /// clean value and holds the items of a finding:
    ///
    /// *   `has_line`: one item per matching line, keyed by the line.
    /// *   `any_line`: one item per matching line, keyed by its field 1, with its fields. For a
    ///     value form with another [`ItemKey`](protocol::facts::ItemKey), `finding_items` of
    ///     `library.rs` replaces this key.
    /// *   `duplicate_field`: one item per shared value, keyed by it, with field 1 of each line
    ///     that shares it.
    /// *   `lacks_line` and `no_line`: one item keyed by `key`, with the given text or the
    ///     field numbers of the table.
    /// *   `support_ended`: one item keyed by `key`, with the release, the end of its security
    ///     support and each extended programme with its end.
    /// *   Every other comparison: one item keyed by `key`, with the value.
    ///
    /// `any_line`, `no_line` and `duplicate_field` read a value of exactly `none` as no line.
    ///
    /// `today` is the day of the evaluation, `YYYY-MM-DD`. Only `support_ended` reads it.
    pub fn evaluate(
        &self,
        key: &str,
        value: &str,
        today: &str,
    ) -> Result<Vec<FindingItem>, Unexpected> {
        let one = |field: String| {
            vec![FindingItem {
                key: key.to_string(),
                fields: vec![field],
            }]
        };
        Ok(match self {
            Self::HasLine(given) => value
                .split('\n')
                .filter(|line| line == given)
                .map(|line| FindingItem {
                    key: line.to_string(),
                    fields: Vec::new(),
                })
                .collect(),
            Self::LacksLine(given) => {
                if value.split('\n').any(|line| line == given) {
                    Vec::new()
                } else {
                    one(given.clone())
                }
            }
            Self::AnyLine(table) => {
                let mut items = Vec::new();
                for line in field_lines(value) {
                    if line_matches(table, line)? {
                        let fields = fields(line);
                        items.push(FindingItem {
                            key: fields[0].to_string(),
                            fields: fields.into_iter().map(str::to_string).collect(),
                        });
                    }
                }
                items
            }
            Self::NoLine(table) => {
                let mut any = false;
                for line in field_lines(value) {
                    any |= line_matches(table, line)?;
                }
                if any {
                    Vec::new()
                } else {
                    vec![FindingItem {
                        key: key.to_string(),
                        fields: table.keys().map(usize::to_string).collect(),
                    }]
                }
            }
            Self::DuplicateField(number) => {
                let mut by_value: Vec<(String, Vec<String>)> = Vec::new();
                // The place of each value in the list, because a server can send a long one.
                let mut places: HashMap<&str, usize> = HashMap::new();
                for line in field_lines(value) {
                    let fields = fields(line);
                    let shared = *fields.get(number - 1).ok_or(Unexpected::Value)?;
                    let place = *places.entry(shared).or_insert(by_value.len());
                    if place == by_value.len() {
                        by_value.push((shared.to_string(), Vec::new()));
                    }
                    by_value[place].1.push(fields[0].to_string());
                }
                by_value
                    .into_iter()
                    .filter(|(_, names)| names.len() > 1)
                    .map(|(key, fields)| FindingItem { key, fields })
                    .collect()
            }
            Self::SupportEnded => support_ended(value, today)?
                .into_iter()
                .map(|fields| FindingItem {
                    key: key.to_string(),
                    fields,
                })
                .collect(),
            _ => {
                if self.finds(value)? {
                    one(value.to_string())
                } else {
                    Vec::new()
                }
            }
        })
    }

    /// Whether a comparison that reads one value finds it.
    fn finds(&self, value: &str) -> Result<bool, Unexpected> {
        let words = |separators: &[char]| {
            value
                .split(separators)
                .filter(|w| !w.is_empty())
                .map(str::to_string)
                .collect::<Vec<_>>()
        };
        Ok(match self {
            Self::Equals(given) => value == given,
            Self::NotEquals(given) => value != given,
            Self::In(values) => values.iter().any(|v| v == value),
            Self::NotIn(values) => !values.iter().any(|v| v == value),
            Self::IntBelow(bound) => whole_number(value)? < i128::from(*bound),
            Self::IntAbove(bound) => whole_number(value)? > i128::from(*bound),
            Self::ModeExceeds(_) if value == HOME_NOT_MOUNTED => return Err(Unexpected::CannotTell),
            Self::ModeExceeds(given) => mode(value).ok_or(Unexpected::Value)? & !given != 0,
            Self::OwnerNot(given) => value != given,
            Self::GroupNotIn(values) => !values.iter().any(|v| v == value),
            Self::WordMissing(word) => !words(&[' ', '\t', ',']).contains(word),
            Self::WordPresent(word) => words(&[' ', '\t', ',']).contains(word),
            Self::ListHasAny(given) => {
                let listed: Vec<&str> = value.split([',', '\n']).map(str::trim).collect();
                given.iter().any(|g| listed.contains(&g.as_str()))
            }
            Self::NotEmpty => value
                .split('\n')
                .any(|line| !line.is_empty() && line != "none"),
            Self::VersionBelow(fixed) => {
                if value == "not-installed" {
                    false
                } else if valid_debian_version(value) {
                    compare_debian_versions(value, fixed) == Ordering::Less
                } else {
                    return Err(Unexpected::Value);
                }
            }
            Self::WordIntAbove(name, bound) => {
                // A PAM module keeps the last of a repeated argument.
                let words = words(&[' ', '\t', ',']);
                let numbers = words.iter().filter_map(|w| w.split_once('='));
                match numbers.rev().find(|(n, _)| n == name) {
                    Some((_, number)) => whole_number(number)? > i128::from(*bound),
                    None => false,
                }
            }
            Self::BaseName(name) => base_name(value) == name,
            Self::HasLine(_)
            | Self::LacksLine(_)
            | Self::AnyLine(_)
            | Self::NoLine(_)
            | Self::DuplicateField(_)
            // A field has no day: the loader refuses `support_ended` in a field.
            | Self::SupportEnded => !self.evaluate("", value, "")?.is_empty(),
        })
    }
}

/// The form of field `number`, from 1, of a line of this form. `None` for a number that is not there.
fn field_form(form: &ValueForm, number: usize) -> Option<FieldForm> {
    number
        .checked_sub(1)
        .and_then(|i| form.fields().get(i))
        .copied()
}

/// Whether the comparisons of a line of `sudo_defaults` go together: each value for field 2 must be
/// one that a setting of the first `equals` or `in` on field 1 can have. A list needs only one such
/// setting, because a line has one of the names. True without such a comparison, and for the lines
/// of any other fact.
fn values_fit_setting(table: &FieldTable, form: &ValueForm) -> bool {
    if !matches!(field_form(form, 2), Some(FieldForm::SudoValue)) {
        return true;
    }
    let on_field = |number: usize| table.get(&number).into_iter().flatten();
    let names = on_field(1).find_map(|c| match c {
        Comparison::Equals(name) => Some(std::slice::from_ref(name)),
        Comparison::In(names) => Some(names.as_slice()),
        _ => None,
    });
    let Some(names) = names else {
        return true;
    };
    let possible = |value: &str| names.iter().any(|name| valid_setting_value(name, value));
    on_field(2).all(|c| match c {
        Comparison::Equals(v) | Comparison::NotEquals(v) => possible(v),
        Comparison::In(values) | Comparison::NotIn(values) => values.iter().all(|v| possible(v)),
        Comparison::IntBelow(bound) | Comparison::IntAbove(bound) => possible(&bound.to_string()),
        _ => true,
    })
}

/// The number of the field of a `pam_stack` line that holds the module.
pub(crate) const PAM_MODULE_FIELD: usize = 3;

/// The part of a path after its last `/`, or the whole word when it has none.
pub(crate) fn base_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Whether `base_name` can find the name: one word with no `/` that ends in `.so`, as a PAM module
/// does.
fn is_base_name(name: &str) -> bool {
    is_one_word(name) && !name.contains('/') && name.ends_with(".so")
}

/// Whether `word_missing` and `word_present` can find the word: they split a value on blanks and
/// commas.
fn is_one_word(word: &str) -> bool {
    !word.is_empty() && !word.contains([' ', '\t', '\n', ','])
}

/// A whole number, with an optional leading `-`. `unlimited` is above every bound, so a limit that
/// is not set to a number is too high and never too low. A limit can be over the largest `i64`.
pub(crate) fn whole_number(value: &str) -> Result<i128, Unexpected> {
    if value == "unlimited" {
        return Ok(i128::MAX);
    }
    let digits = value.strip_prefix('-').unwrap_or(value);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Unexpected::Value);
    }
    value.parse().map_err(|_| Unexpected::Value)
}

/// Whether the line matches every field comparison of the table. A line without a field that
/// the table names cannot be read. A comparison that is false settles the line, also when
/// another one cannot read its field, such as a number comparison on the word of another line.
/// With no false comparison, a field that cannot be read is an error. Every field is compared,
/// so the result does not depend on the order of the table.
fn line_matches(table: &FieldTable, line: &str) -> Result<bool, Unexpected> {
    let fields = fields(line);
    let mut matches = Ok(true);
    let mut settled = false;
    for (number, comparisons) in table {
        let field = fields.get(number - 1).ok_or(Unexpected::Value)?;
        for comparison in comparisons {
            match comparison.finds(field) {
                Ok(true) => {}
                Ok(false) => settled = true,
                Err(unexpected) => matches = Err(unexpected),
            }
        }
    }
    if settled { Ok(false) } else { matches }
}
