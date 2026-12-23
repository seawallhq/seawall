//! The built-in list of open-weight models. Seawall uses only models whose weights are published
//! under a license that lets the operator run them.
//!
//! The local route does not read the list: its runtime names a model as it likes. The list grows
//! only through a reviewed change.

/// An open-weight model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenModel {
    /// The id, spelled as OpenRouter spells it.
    pub id: &'static str,
    /// The license of the weights, as an SPDX id.
    pub license: &'static str,
    /// The link to the model card.
    pub card: &'static str,
}

/// Every model of the list.
pub const OPEN_MODELS: &[OpenModel] = &[OpenModel {
    id: "openai/gpt-oss-120b",
    license: "Apache-2.0",
    card: "https://huggingface.co/openai/gpt-oss-120b",
}];

/// The model with this id.
pub fn find(id: &str) -> Option<&'static OpenModel> {
    OPEN_MODELS.iter().find(|model| model.id == id)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn every_entry_has_an_id_a_license_and_a_card() {
        let ids: BTreeSet<_> = OPEN_MODELS.iter().map(|model| model.id).collect();
        assert_eq!(ids.len(), OPEN_MODELS.len());
        for model in OPEN_MODELS {
            let (owner, name) = model.id.split_once('/').expect("an owner and a name");
            assert!(!owner.is_empty() && !name.is_empty() && !name.contains('/'));
            assert!(!model.license.is_empty(), "{}", model.id);
            assert!(model.card.starts_with("https://"), "{}", model.id);
        }
    }

    #[test]
    fn find_takes_an_exact_id() {
        let model = find("openai/gpt-oss-120b").expect("the default model");
        assert_eq!(model.license, "Apache-2.0");
        for id in ["", "gpt-oss-120b", "OpenAI/gpt-oss-120b", "example/other"] {
            assert_eq!(find(id), None, "{id}");
        }
    }
}
