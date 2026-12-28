//! The reviewed list: what may appear in the inventory of each service, each entry with a reason.

use std::collections::BTreeMap;

use regex::Regex;
use serde::{Deserialize, Serialize};

/// Everything that an entry can be about. An entry of another kind would be compared with nothing.
pub const KINDS: [&str; 22] = [
    "account", "groups", "rights", "limit", "rwmount", "rw", "rwfiles", "exec", "programs",
    "sockets", "pipes", "names", "ports", "devices", "files", "handles", "signals", "shares",
    "varlib", "settings", "calls", "outside",
];

const EVERY_SERVICE: &str = "every service";
const EVERY_ROLE: &str = "every role";

pub const MAY_CONNECT: &str = " (may connect)";
pub const NO_RIGHT_TO_CONNECT: &str = " (no right to connect)";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    is: String,
    #[serde(default)]
    why: String,
}

/// Service, role, kind, entries.
type Text = BTreeMap<String, BTreeMap<String, BTreeMap<String, Vec<Entry>>>>;

#[derive(Debug, Clone)]
pub struct List(Text);

fn refuse(kind: &str, entry: &Entry) -> Result<(), String> {
    if !KINDS.contains(&kind) {
        return Err("nothing is compared with this kind".to_string());
    }
    let is = &entry.is;
    let right = [r" \(may connect\)", r" \(no right to connect\)"];
    if kind == "sockets" && !right.iter().any(|right| is.ends_with(right)) {
        return Err(format!("{is}: an entry without its right"));
    }
    if entry.why.trim().is_empty() {
        return Err(format!("{is}: an entry without a reason"));
    }
    if kind != "settings" {
        whole(is)?;
    }
    Ok(())
}

/// A pattern that matches only a whole text.
fn whole(pattern: &str) -> Result<Regex, String> {
    Regex::new(&format!("^(?:{pattern})$")).map_err(|e| format!("{pattern}: {e}"))
}

impl List {
    /// The list of this repository.
    pub fn tracked() -> Result<Self, String> {
        Self::parse(include_str!("../../tests/allowed.json"))
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let list: Text = serde_json::from_str(text).map_err(|e| format!("the list: {e}"))?;
        for (service, roles) in &list {
            for (role, kinds) in roles {
                for (kind, entries) in kinds {
                    for entry in entries {
                        refuse(kind, entry)
                            .map_err(|e| format!("the list, {service}, {role}, {kind}: {e}"))?;
                    }
                }
            }
        }
        if !list.contains_key(EVERY_SERVICE) {
            return Err(format!("the list has no part \"{EVERY_SERVICE}\""));
        }
        Ok(Self(list))
    }

    pub fn len(&self) -> usize {
        let roles = self.0.values().flat_map(BTreeMap::values);
        roles.flat_map(BTreeMap::values).map(Vec::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The roles that a service must show.
    pub fn roles(&self, service: &str) -> Result<Vec<&str>, String> {
        let roles = self
            .0
            .get(service)
            .ok_or_else(|| format!("the list has no part \"{service}\""))?;
        Ok(roles
            .keys()
            .map(String::as_str)
            .filter(|r| *r != EVERY_ROLE)
            .collect())
    }

    /// What one role of a service may show.
    pub fn allowed(&self, service: &str, role: &str) -> Result<Allowed, String> {
        let mut allowed = Allowed::default();
        for part in [EVERY_SERVICE, service] {
            for r in [EVERY_ROLE, role] {
                let kinds = self.0.get(part).and_then(|roles| roles.get(r));
                for (kind, entries) in kinds.into_iter().flatten() {
                    for entry in entries {
                        if kind == "settings" {
                            allowed.settings.push(entry.is.clone());
                        } else {
                            let patterns = allowed.patterns.entry(kind.clone()).or_default();
                            patterns.push(whole(&entry.is)?);
                        }
                    }
                }
            }
        }
        Ok(allowed)
    }

    /// A copy that allows these ports only, for the case that adds a port: the reviewed list allows
    /// every port, because a lock does not limit the network.
    pub fn with_ports_only(&self, ports: &[&str]) -> String {
        let mut list = self.0.clone();
        for kinds in list.values_mut().flat_map(BTreeMap::values_mut) {
            kinds.remove("ports");
        }
        let entries = ports.iter().map(|port| Entry {
            is: regex::escape(port),
            why: "In reach before the case.".to_string(),
        });
        let all = list.entry(EVERY_SERVICE.to_string()).or_default();
        let all = all.entry(EVERY_ROLE.to_string()).or_default();
        all.insert("ports".to_string(), entries.collect());
        // A map with text keys always has a JSON form.
        serde_json::to_string(&list).unwrap_or_default()
    }
}

#[derive(Debug, Default)]
pub struct Allowed {
    patterns: BTreeMap<String, Vec<Regex>>,
    /// The entries of the kind `settings`, as `Name=value`.
    pub settings: Vec<String>,
}

impl Allowed {
    pub fn has(&self, kind: &str, text: &str) -> bool {
        let patterns = self.patterns.get(kind).into_iter().flatten();
        patterns.into_iter().any(|p| p.is_match(text))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_with_an_entry_that_judges_nothing_is_refused() {
        let list = |kind: &str, entry: &str| {
            List::parse(&format!(
                r#"{{"every service": {{"every role": {{"{kind}": [{entry}]}}}}}}"#
            ))
            .map(|l| l.len())
        };
        let good = r#"{"is": "/run/a\\.sock \\(may connect\\)", "why": "b"}"#;
        assert_eq!(list("sockets", good), Ok(1));
        for (kind, entry, why) in [
            ("rw", r#"{"is": "/tmp"}"#, "without a reason"),
            ("rw", r#"{"is": "/tmp", "why": " "}"#, "without a reason"),
            (
                "processes",
                r#"{"is": "a", "why": "b"}"#,
                "nothing is compared",
            ),
            (
                "sockets",
                r#"{"is": "/run/a", "why": "b"}"#,
                "without its right",
            ),
            ("rw", r#"{"is": "(", "why": "b"}"#, "unclosed group"),
        ] {
            let error = list(kind, entry).unwrap_err();
            assert!(error.contains(why), "{kind} {entry}: {error}");
        }
    }
}
