//! The built-in texts: the instructions of `draft_check`, and the advisory of the model test with its
//! expected answer.

use std::sync::OnceLock;

use crate::filter::Filtered;
use crate::sha256_hex;

/// The instructions of `draft_check`. They state the form of the answer too, because the runtime
/// does not show the schema to the model.
pub(crate) const DRAFT_CHECK: &str = include_str!("../templates/draft_check.txt");

/// The answer that a working model gives to [`test_advisory`], in the form of [`crate::schema`].
pub const TEST_ANSWER: &str = include_str!("../fixtures/test_answer.json");

/// The SHA-256 of the instructions.
pub fn template_sha256() -> &'static str {
    static DIGEST: OnceLock<String> = OnceLock::new();
    DIGEST.get_or_init(|| sha256_hex(DRAFT_CHECK.as_bytes()))
}

/// A made-up advisory for a test of the model. It does not go through the filter, because its text
/// is fixed: a target with the name `debian` would otherwise refuse the test.
pub fn test_advisory() -> Filtered<'static> {
    Filtered::built_in(include_str!("../fixtures/test_advisory.txt"))
}

#[cfg(test)]
mod tests {
    use checks::draft::{DISTRIBUTIONS, Map, Presence, marks, render};

    use super::*;
    use crate::filter::{ScopeValues, check};
    use crate::schema::read;

    /// The literal is the output of `shasum -a 256 templates/draft_check.txt`.
    #[test]
    fn the_template_has_its_digest() {
        assert_eq!(
            template_sha256(),
            "43b3fbde2e538fe6abad5c1351827f3bcee3f070e44cbb844ab17208335fae82"
        );
    }

    #[test]
    fn the_template_names_each_distribution_and_no_other() {
        for distribution in DISTRIBUTIONS {
            assert!(DRAFT_CHECK.contains(&format!("\"{distribution}\"")));
        }
        let named =
            DRAFT_CHECK.matches("\"debian ").count() + DRAFT_CHECK.matches("\"ubuntu ").count();
        assert_eq!(named, DISTRIBUTIONS.len());
    }

    #[test]
    fn the_test_advisory_and_its_answer_fit_the_form() {
        let triples = read(TEST_ANSWER).expect("the form");
        assert_eq!(triples.len(), 2);
        render("model-test", &triples, &Map::new()).expect("a draft");
        for mark in marks(test_advisory().as_str(), &triples) {
            assert_eq!(mark.package, Presence::InInput);
            assert_eq!(mark.fixed_version, Presence::InInput);
        }
    }

    #[test]
    fn the_test_advisory_passes_the_filter() {
        let text = test_advisory().as_str();
        assert_eq!(
            check(text, &ScopeValues::default(), ""),
            Ok(test_advisory())
        );
    }
}
