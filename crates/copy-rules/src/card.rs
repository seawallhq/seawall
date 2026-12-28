//! The lines of the card: what each rule lets out or trusts, in full.

use crate::rules::{Network, Place, Rule, Rules};
use crate::system::Archive;

impl Rules {
    /// One line for each rule, in the order of the rules.
    pub fn card(&self) -> Vec<String> {
        self.lines().iter().map(|line| line.rule.card()).collect()
    }
}

/// A text of the rules between quotes, so that a space at its end shows.
fn quoted(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

fn at(place: &Place) -> String {
    let Place { file, key } = place;
    format!("{}, key {}", quoted(file.as_str()), quoted(key))
}

impl Rule {
    /// The line for the card. This `match` names every kind and every part of it, so a new one does
    /// not build without its line.
    pub fn card(&self) -> String {
        match self {
            Rule::Folder(folder) => format!(
                "folder {}: program code and settings in it leave",
                quoted(folder.as_str())
            ),
            Rule::HomeFolder(folder) => format!(
                "HOME FOLDER {}: program code and settings in it leave, and root on the server \
                 has to open it too",
                quoted(folder.as_str())
            ),
            Rule::File(file) => format!("file {} leaves", quoted(file.as_str())),
            Rule::HomeFile(file) => format!(
                "FILE IN A HOME FOLDER {} leaves, and root on the server has to open it too",
                quoted(file.as_str())
            ),
            Rule::Kind { folder, kind } => format!(
                "all files of the kind {} in {} leave",
                quoted(kind),
                quoted(folder.as_str())
            ),
            Rule::Own(Network { address, prefix }) => {
                format!("own address {address}/{prefix} stays readable")
            }
            Rule::KeepName(name) => format!("account name {} stays readable", quoted(name)),
            Rule::Keep(place) => format!("value kept as it is: {}", at(place)),
            Rule::SecretAt(place) => format!("place for a secret: {}", at(place)),
            Rule::NotSecret { file, key, value } => {
                let key = key
                    .as_deref()
                    .map_or("no key".to_string(), |key| format!("key {}", quoted(key)));
                let value = if value.is_empty() {
                    "empty".to_string()
                } else {
                    quoted(value)
                };
                let file = quoted(file.as_str());
                format!("NO SECRET, stays readable: {file}, {key}, value {value}")
            }
            Rule::Pair(one, other) => {
                format!("one secret at two places: {} and {}", at(one), at(other))
            }
            Rule::Archive(Archive::Debian {
                url,
                suite,
                components,
                key,
            }) => format!(
                "package archive {}, suite {}, components {}, trusted with the key {key}",
                quoted(url),
                quoted(suite),
                quoted(&components.join(" "))
            ),
        }
    }
}
