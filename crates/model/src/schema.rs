//! The form of an answer: the JSON schema that a request carries, and the strict reading of an
//! answer in that form.
//!
//! The two stand side by side so that they stay equal. The runtime can ignore the schema, so
//! [`read`] checks every rule of it again. docs/designs/models_local_operation.md, "Model drafts",
//! gives the form.

use std::fmt;

use checks::draft::{DISTRIBUTIONS, MAX_PACKAGES, Triple};
use serde::{Deserialize, Serialize};

use crate::{Object, parse_object};

/// The most entries of an answer: 45, for 9 packages on 5 distributions.
///
/// The runtime ends a longer list at this limit, and the cut list looks complete. A draft holds 8
/// packages, which are 40 entries. With a limit of 40, the first 8 of 9 packages can fill the list
/// and give a draft that lacks the ninth. So the limit has room for one package more than a draft,
/// and [`read`] refuses every full list. No draft is lost, because 45 different entries name at
/// least 9 packages.
const MAX_ITEMS: usize = (MAX_PACKAGES + 1) * DISTRIBUTIONS.len();

/// The form as a JSON schema. Its field order is the key order of the request.
#[derive(Serialize)]
pub(crate) struct Form {
    #[serde(rename = "type")]
    kind: &'static str,
    properties: FormKeys,
    required: [&'static str; 1],
    #[serde(rename = "additionalProperties")]
    additional_properties: bool,
}

#[derive(Serialize)]
struct FormKeys {
    packages: List,
}

#[derive(Serialize)]
struct List {
    #[serde(rename = "type")]
    kind: &'static str,
    #[serde(rename = "maxItems")]
    max_items: usize,
    items: Entry,
}

#[derive(Serialize)]
struct Entry {
    #[serde(rename = "type")]
    kind: &'static str,
    properties: EntryKeys,
    required: [&'static str; 3],
    #[serde(rename = "additionalProperties")]
    additional_properties: bool,
}

#[derive(Serialize)]
struct EntryKeys {
    package: Text,
    distribution: Choice,
    fixed_version: Text,
}

#[derive(Serialize)]
struct Text {
    #[serde(rename = "type")]
    kind: &'static str,
}

#[derive(Serialize)]
struct Choice {
    #[serde(rename = "type")]
    kind: &'static str,
    #[serde(rename = "enum")]
    values: &'static [&'static str],
}

/// The form of an answer to `draft_check`.
pub(crate) const FORM: Form = Form {
    kind: "object",
    properties: FormKeys {
        packages: List {
            kind: "array",
            max_items: MAX_ITEMS,
            items: Entry {
                kind: "object",
                properties: EntryKeys {
                    package: Text { kind: "string" },
                    distribution: Choice {
                        kind: "string",
                        values: &DISTRIBUTIONS,
                    },
                    fixed_version: Text { kind: "string" },
                },
                required: ["package", "distribution", "fixed_version"],
                additional_properties: false,
            },
        },
    },
    required: ["packages"],
    additional_properties: false,
};

/// Why an answer gives no packages. It repeats nothing of the answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnswerError {
    /// The answer does not have the form.
    BadOutput,
    /// The list is full, so it can be cut, or it is longer than the form allows.
    TooManyPackages,
}

impl AnswerError {
    /// The word of the record.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BadOutput => "bad_output",
            Self::TooManyPackages => "too_many_packages",
        }
    }
}

impl fmt::Display for AnswerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for AnswerError {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Draft {
    packages: Vec<Object<DraftEntry>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DraftEntry {
    package: String,
    distribution: String,
    fixed_version: String,
}

/// Reads the text of an answer: one JSON object of the form, with nothing but white space around it.
///
/// An empty list is a valid answer: the advisory names no supported package. It never becomes a
/// draft, because [`checks::draft::render`] refuses it with `NoTriple`. The package names and the
/// versions are untrusted text, which `render` checks.
pub fn read(content: &str) -> Result<Vec<Triple>, AnswerError> {
    let draft: Draft = parse_object(content.as_bytes()).ok_or(AnswerError::BadOutput)?;
    let known =
        |Object(entry): &Object<DraftEntry>| DISTRIBUTIONS.contains(&entry.distribution.as_str());
    if !draft.packages.iter().all(known) {
        return Err(AnswerError::BadOutput);
    }
    if draft.packages.len() >= MAX_ITEMS {
        return Err(AnswerError::TooManyPackages);
    }
    Ok(draft
        .packages
        .into_iter()
        .map(|Object(entry)| Triple {
            package: entry.package,
            distribution: entry.distribution,
            fixed_version: entry.fixed_version,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Deserialize)]
    struct Values {
        #[serde(rename = "enum")]
        values: Vec<String>,
    }

    fn answer(distribution: &str) -> String {
        format!(
            r#"{{"packages":[{{"package":"curl","distribution":"{distribution}","fixed_version":"1.2"}}]}}"#
        )
    }

    #[test]
    fn the_form_names_the_distributions_of_a_draft() {
        let choice = serde_json::to_vec(&FORM.properties.packages.items.properties.distribution);
        let Values { values } = parse_object(&choice.expect("JSON")).expect("an object");
        assert_eq!(values, DISTRIBUTIONS);
    }

    #[test]
    fn the_reading_accepts_each_distribution_of_a_draft_and_no_other() {
        for distribution in DISTRIBUTIONS {
            let triples = read(&answer(distribution)).expect(distribution);
            assert_eq!(triples[0].distribution, distribution);
        }
        for distribution in [
            "",
            "debian",
            "debian 11",
            "Debian 13",
            "debian 13 ",
            "trixie",
        ] {
            assert_eq!(
                read(&answer(distribution)),
                Err(AnswerError::BadOutput),
                "{distribution}"
            );
        }
    }
}
