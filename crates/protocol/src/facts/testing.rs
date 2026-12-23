//! Checks that the unit tests of the facts share. Each fact's file states its own expected values.

use super::{Fact, ValueForm};

/// What a fact's file states about its record.
pub(super) struct Shape<'a> {
    pub max_output: usize,
    pub unset_words: &'a [&'a str],
    pub multi_line: bool,
    /// The number of fields of a line.
    pub fields: usize,
    /// The number of argument words.
    pub arguments: usize,
    /// The reason for an id that the fact's table does not hold.
    pub unknown_id: Option<&'a str>,
}

/// The unset words of most facts.
pub(super) const UNSET: &[&str] = &["unset", "absent", "none", "not-found"];

pub(super) fn shape(fact: Fact, want: Shape<'_>) {
    let form = fact.value_form();
    assert!(fact.is_implemented(), "{fact:?}");
    assert_eq!(fact.max_output(), want.max_output, "{fact:?}");
    assert_eq!(form.unset_words(), want.unset_words, "{fact:?}");
    assert_eq!(form.multi_line(), want.multi_line, "{fact:?}");
    assert_eq!(form.fields().len(), want.fields, "{fact:?}");
    assert_eq!(fact.arguments().len(), want.arguments, "{fact:?}");
    assert_eq!(fact.unknown_id_reason(), want.unknown_id, "{fact:?}");
    // The facts with a reason for an unknown id are those that can have one.
    let unknown = fact.is_unknown_id(&["later"]) || fact.is_unknown_id(&["later", "key"]);
    assert_eq!(unknown, want.unknown_id.is_some(), "{fact:?}");
}

/// The values that a fact can print, and values that it cannot.
pub(super) fn prints(fact: Fact, good: &[&str], bad: &[&str]) {
    for value in good {
        assert!(fact.can_print(value), "{fact:?} {value:?}");
    }
    for value in bad {
        assert!(!fact.can_print(value), "{fact:?} {value:?}");
    }
}

/// The words that a fact with one argument takes, and words that it refuses.
pub(super) fn takes(fact: Fact, good: &[&str], bad: &[&str]) {
    let [form] = fact.arguments() else {
        panic!("{fact:?} does not take one argument");
    };
    assert!(good.iter().all(|w| form.check(w)), "{fact:?}");
    assert!(!bad.iter().any(|w| form.check(w)), "{fact:?}");
}

/// Whether field `number` of a line can have the value, for each case.
pub(super) fn has_fields(fact: Fact, cases: &[(usize, &str, bool)]) {
    for (number, value, want) in cases {
        assert_eq!(
            fact.value_form().check_field(*number, value),
            *want,
            "{fact:?} {number} {value:?}"
        );
    }
}

/// Replaces field `n`, from 1, of a line.
pub(super) fn with(line: &str, n: usize, field: &str) -> String {
    let mut fields: Vec<&str> = line.split(' ').collect();
    fields[n - 1] = field;
    fields.join(" ")
}

/// Checks one form: `good` line with each replacement of a field, good and bad, and the
/// rules that every form of fields has.
pub(super) fn field_cases(form: &ValueForm, good: &str, cases: &[(usize, &[&str], &[&str])]) {
    assert!(form.check(good), "{good:?}");
    assert!(form.check(&format!("{good}\n{good}")), "two lines");
    for bad in [
        String::new(),
        format!("{good}\n"),
        format!("\n{good}"),
        format!("{good} "),
        format!(" {good}"),
        format!("{good} x"),
        format!("{good}\nnone"),
        good.rsplit_once(' ').unwrap().0.to_string(),
        good.replacen(' ', "  ", 1),
        good.replacen(' ', "\t", 1),
    ] {
        assert!(!form.check(&bad), "{bad:?}");
    }
    for (n, accepted, refused) in cases {
        for field in *accepted {
            let line = with(good, *n, field);
            assert!(form.check(&line), "{line:?}");
        }
        for field in refused
            .iter()
            .chain(&["", "\u{e9}", "a\\", "a\\141", "\\400"])
        {
            let line = with(good, *n, field);
            assert!(!form.check(&line), "{line:?}");
        }
    }
}

pub(super) const ID_GOOD: &[&str] = &["0", "1", "4294967295"];
pub(super) const ID_BAD: &[&str] = &[
    "00",
    "01",
    "+1",
    "-1",
    "4294967296",
    "x",
    "99999999999999999999",
];
pub(super) const NAME_GOOD: &[&str] = &["a", "Bob", "a\\040b", "a\\134", "\\303\\251", "~", "!"];
pub(super) const NAME_BAD: &[&str] = &["+", "-", "+nis", "-nis"];
pub(super) const YES_OR_NO: &[&str] = &["yes", "no"];
pub(super) const NOT_YES_NO: &[&str] = &["-", "Yes", "true"];
