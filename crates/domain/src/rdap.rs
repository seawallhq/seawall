//! The owner of an address, from the internet registry that manages it.
//!
//! [`Registries`] finds the registry of an address in the tables of [`crate::data`], and
//! [`parse_answer`] reads the answer of the registry's RDAP service. The caller sends the request.
//! docs/designs/domain_assessment.md, "RDAP and reverse names", gives the rules.

use std::fmt;
use std::net::IpAddr;

use serde::Deserialize;
use serde::de::{Deserializer, IgnoredAny, SeqAccess, Visitor};

use crate::data::{DataError, Family, RDAP_IPV4, RDAP_IPV6, RegistryRange, parse_rdap};
use crate::decision::hides_or_moves_text;
use crate::lookup::{MAX_OWNER_TEXT, Malformed, Network};
use crate::net::Policy;

/// The class of an answer about an address.
const NETWORK_CLASS: &str = "ip network";
const REGISTRANT: &str = "registrant";

/// The address ranges of the registries, and where the RDAP service of each is.
#[derive(Debug, Clone)]
pub struct Registries(Vec<RegistryRange>);

impl Registries {
    pub fn new(ranges: Vec<RegistryRange>) -> Self {
        Registries(ranges)
    }

    /// The built-in tables of both families.
    pub fn built_in() -> Result<Self, DataError> {
        let mut ranges = parse_rdap(RDAP_IPV4, Family::Ipv4)?;
        ranges.extend(parse_rdap(RDAP_IPV6, Family::Ipv6)?);
        Ok(Registries(ranges))
    }

    /// The address of the RDAP service for this address: the one of the longest range that holds
    /// it. A reserved address has none, also when a range of a registry holds it.
    pub fn base(&self, address: IpAddr) -> Option<&str> {
        if !Policy::standard().allows(address) {
            return None;
        }
        let holds = self.0.iter().filter(|entry| entry.range.contains(&address));
        let longest = holds.max_by_key(|entry| entry.range.prefix_len())?;
        Some(&longest.base)
    }
}

/// The address of the question about `address` at the RDAP service `base`.
pub fn url(base: &str, address: IpAddr) -> String {
    format!("{}/ip/{address}", base.trim_end_matches('/'))
}

/// The parts of an answer that count.
#[derive(Deserialize)]
struct Answer {
    #[serde(rename = "objectClassName")]
    class: String,
    name: Option<String>,
    entities: Option<Vec<Entity>>,
}

/// A person or an organisation of the network.
#[derive(Deserialize)]
struct Entity {
    roles: Option<Vec<String>>,
    #[serde(rename = "vcardArray")]
    card: Option<Card>,
}

/// The first full name of a contact card: a list of the word `vcard` and the properties, each a
/// list of its name, its parameters, its type and its value.
struct Card(Option<String>);

impl<'de> Deserialize<'de> for Card {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Parts;
        impl<'de> Visitor<'de> for Parts {
            type Value = Card;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a contact card")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Card, A::Error> {
                seq.next_element::<IgnoredAny>()?;
                let properties: Option<Vec<Property>> = seq.next_element()?;
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                let mut names = properties.into_iter().flatten().filter_map(|part| part.0);
                Ok(Card(names.next()))
            }
        }
        deserializer.deserialize_seq(Parts)
    }
}

/// The value of a property that is a full name (`fn`).
struct Property(Option<String>);

impl<'de> Deserialize<'de> for Property {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Parts;
        impl<'de> Visitor<'de> for Parts {
            type Value = Property;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a property of a contact card")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Property, A::Error> {
                let name: Option<String> = seq.next_element()?;
                seq.next_element::<IgnoredAny>()?;
                seq.next_element::<IgnoredAny>()?;
                let value = match name.as_deref() {
                    Some("fn") => seq.next_element()?,
                    _ => None,
                };
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(Property(value))
            }
        }
        deserializer.deserialize_seq(Parts)
    }
}

/// The text without control characters and without those that [`hides_or_moves_text`], cut to the
/// limit, with no white space at either end. `None` when nothing is left.
fn clean(text: &str) -> Option<String> {
    let kept: String = text
        .chars()
        .filter(|&c| !c.is_control() && !hides_or_moves_text(c))
        .collect();
    let cut: String = kept.trim_start().chars().take(MAX_OWNER_TEXT).collect();
    let text = cut.trim_end();
    (!text.is_empty()).then(|| text.to_owned())
}

/// Reads the answer of a registry: the name of the network, and the owner, which is the name of the
/// first registrant that has one.
pub fn parse_answer(answer: &[u8]) -> Result<Network, Malformed> {
    let answer: Answer = serde_json::from_slice(answer).map_err(|_| Malformed)?;
    if answer.class != NETWORK_CLASS {
        return Err(Malformed);
    }
    let is_registrant = |entity: &Entity| entity.roles.iter().flatten().any(|r| r == REGISTRANT);
    let mut owners = answer
        .entities
        .into_iter()
        .flatten()
        .filter(is_registrant)
        .filter_map(|entity| clean(&entity.card?.0?));
    Ok(Network {
        network: answer.name.as_deref().and_then(clean),
        owner: owners.next(),
    })
}
