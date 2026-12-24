//! The names that the public certificate logs know under a domain.
//!
//! Two services search the logs: crt.sh, with one answer, and Cert Spotter, with pages.
//! [`Names`] reads the answers of both into one set of names, within [`MAX_NAMES`]. It keeps the names
//! while it reads, so an answer never becomes a list of all its strings in memory. The caller
//! sends the requests. docs/designs/domain_assessment.md, "Passive runs (part one)", gives the
//! search.

use std::collections::BTreeMap;
use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, Error, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

use crate::lookup::{Malformed, valid_name};

/// The most names of one search, over both services.
pub const MAX_NAMES: usize = 10_000;
/// The most pages of Cert Spotter in one search.
pub const MAX_PAGES: usize = 10;
/// The most bytes of the id that leads to the next page.
const MAX_ID: usize = 256;
/// The longest text that can be a name: the longest name and its `*.`.
const MAX_LOGGED: usize = 255;

/// A service that searches the certificate logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Source {
    #[serde(rename = "crt.sh")]
    CrtSh,
    #[serde(rename = "certspotter")]
    CertSpotter,
}

/// A name under the domain, as the certificates give it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoggedName {
    /// In lower case, without the `*.` of a wildcard.
    pub name: String,
    /// The services that gave the name, crt.sh first.
    pub sources: Vec<Source>,
    /// Whether a certificate is for `*.<name>`. It covers the names one label below, and not the
    /// name itself: [`crate::lookup::Certificates::wildcard_covers`] says which.
    pub wildcard_below: bool,
}

/// Whether the name is the domain or lies under it.
pub(crate) fn is_under(name: &str, domain: &str) -> bool {
    name.strip_suffix(domain)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

/// The address of the search in crt.sh. `base` is the address of the service, such as
/// `https://crt.sh`.
pub fn crtsh_url(base: &str, domain: &str) -> String {
    let base = base.trim_end_matches('/');
    format!("{base}/?q=%25.{domain}&output=json")
}

/// The address of a page of Cert Spotter: the first, or the one after the id.
pub fn certspotter_url(base: &str, domain: &str, after: Option<&str>) -> String {
    let base = base.trim_end_matches('/');
    let mut url =
        format!("{base}/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names");
    if let Some(id) = after {
        url.push_str("&after=");
        // The id is text of the service, so every other byte is escaped and stays in this value.
        for byte in id.bytes() {
            if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                url.push(char::from(byte));
            } else {
                url.push_str(&format!("%{byte:02X}"));
            }
        }
    }
    url
}

/// What an answer of a service said beside its names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    /// A new name was left out, because the set was full.
    pub cut: bool,
    /// The id that leads to the next page. `None` for crt.sh, and for an empty page, which is the
    /// last one.
    pub next: Option<String>,
}

/// The names of one search, over both services.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Names {
    domain: String,
    names: BTreeMap<String, Found>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Found {
    crtsh: bool,
    certspotter: bool,
    wildcard_below: bool,
}

impl Names {
    /// No name yet. `domain` is in the form of [`valid_name`].
    pub fn new(domain: &str) -> Self {
        Names {
            domain: domain.to_owned(),
            names: BTreeMap::new(),
        }
    }

    /// Adds the names of the answer of crt.sh. A malformed answer adds none.
    pub fn read_crtsh(&mut self, answer: &[u8]) -> Result<Page, Malformed> {
        let (names, entries) = self.read(Source::CrtSh, answer)?;
        *self = names;
        Ok(Page {
            cut: entries.cut,
            next: None,
        })
    }

    /// Adds the names of a page of Cert Spotter, the one after the id `after`. A malformed page
    /// adds none. The id of the next page must differ from `after`, so that the search moves on.
    pub fn read_certspotter(
        &mut self,
        answer: &[u8],
        after: Option<&str>,
    ) -> Result<Page, Malformed> {
        let (names, entries) = self.read(Source::CertSpotter, answer)?;
        let usable = |id: &String| (1..=MAX_ID).contains(&id.len()) && Some(id.as_str()) != after;
        if !entries.last.as_ref().is_none_or(usable) {
            return Err(Malformed);
        }
        *self = names;
        Ok(Page {
            cut: entries.cut,
            next: entries.last,
        })
    }

    /// The set with the names of the answer.
    fn read(&self, source: Source, answer: &[u8]) -> Result<(Names, Entries), Malformed> {
        let mut names = self.clone();
        let mut json = serde_json::Deserializer::from_slice(answer);
        let list = List {
            names: &mut names,
            source,
        };
        let entries = list.deserialize(&mut json).map_err(|_| Malformed)?;
        json.end().map_err(|_| Malformed)?;
        Ok((names, entries))
    }

    /// Adds a text of a certificate when it is a name under the domain. Other text, such as an
    /// e-mail address, is no error. Returns false when the name is new and the set is full.
    fn add(&mut self, source: Source, text: &str) -> bool {
        if text.len() > MAX_LOGGED {
            return true;
        }
        let text = text.to_ascii_lowercase();
        let bare = text.strip_prefix("*.");
        let name = bare.unwrap_or(&text);
        if !valid_name(name) || !is_under(name, &self.domain) {
            return true;
        }
        if self.names.len() == MAX_NAMES && !self.names.contains_key(name) {
            return false;
        }
        let found = self.names.entry(name.to_owned()).or_default();
        match source {
            Source::CrtSh => found.crtsh = true,
            Source::CertSpotter => found.certspotter = true,
        }
        found.wildcard_below |= bare.is_some();
        true
    }

    /// The names, sorted, each once.
    pub fn into_list(self) -> Vec<LoggedName> {
        let logged = |(name, found): (String, Found)| {
            let crtsh = found.crtsh.then_some(Source::CrtSh);
            let certspotter = found.certspotter.then_some(Source::CertSpotter);
            LoggedName {
                name,
                sources: crtsh.into_iter().chain(certspotter).collect(),
                wildcard_below: found.wildcard_below,
            }
        };
        self.names.into_iter().map(logged).collect()
    }
}

/// What the entries of an answer said beside their names.
#[derive(Default)]
struct Entries {
    cut: bool,
    /// The id of the last entry. Only Cert Spotter has one here.
    last: Option<String>,
}

/// Reads the list of entries of an answer.
struct List<'a> {
    names: &'a mut Names,
    source: Source,
}

impl<'de> DeserializeSeed<'de> for List<'_> {
    type Value = Entries;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Entries, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for List<'_> {
    type Value = Entries;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a list of certificates")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Entries, A::Error> {
        let mut entries = Entries::default();
        while seq
            .next_element_seed(Entry {
                names: &mut *self.names,
                source: self.source,
                entries: &mut entries,
            })?
            .is_some()
        {}
        Ok(entries)
    }
}

/// Reads one certificate of an answer.
struct Entry<'a> {
    names: &'a mut Names,
    source: Source,
    entries: &'a mut Entries,
}

impl<'de> DeserializeSeed<'de> for Entry<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for Entry<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a certificate")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let (names_key, has_id) = match self.source {
            Source::CrtSh => ("name_value", false),
            Source::CertSpotter => ("dns_names", true),
        };
        let mut named = false;
        let mut id = None;
        while let Some(key) = map.next_key::<String>()? {
            if key == names_key && !named {
                named = true;
                map.next_value_seed(Texts {
                    names: &mut *self.names,
                    source: self.source,
                    cut: &mut self.entries.cut,
                })?;
            } else if key == "id" && has_id && id.is_none() {
                id = Some(map.next_value::<String>()?);
            } else if key == names_key || (key == "id" && has_id) {
                return Err(A::Error::custom("a key comes twice"));
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        if !named || (has_id && id.is_none()) {
            return Err(A::Error::custom(
                "a certificate without its names or its id",
            ));
        }
        self.entries.last = id;
        Ok(())
    }
}

/// Reads the names of one certificate: one text with a name on each line in crt.sh, and a list of
/// texts in Cert Spotter.
struct Texts<'a> {
    names: &'a mut Names,
    source: Source,
    cut: &'a mut bool,
}

impl<'de> DeserializeSeed<'de> for Texts<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        match self.source {
            Source::CrtSh => deserializer.deserialize_str(self),
            Source::CertSpotter => deserializer.deserialize_seq(self),
        }
    }
}

impl<'de> Visitor<'de> for Texts<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the names of a certificate")
    }

    fn visit_str<E: Error>(self, text: &str) -> Result<(), E> {
        for line in text.split('\n') {
            *self.cut |= !self.names.add(self.source, line);
        }
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while let Some(text) = seq.next_element::<String>()? {
            *self.cut |= !self.names.add(self.source, &text);
        }
        Ok(())
    }
}
