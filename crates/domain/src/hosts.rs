//! The hosts of a domain, folded from the `discovery` lines of the record.
//!
//! [`Host`] is the `outputs` of such a line. The gateway writes them and reads them back with
//! [`Hosts`], and the command line reads them with the same fold. So nothing goes into the record that a
//! reader does not know. docs/designs/domain_assessment.md, "Passive runs (part one)" and "Record",
//! gives the rules.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::classify::Class;
use crate::ct::{Source, is_under};
use crate::lookup::{SourceError, address, valid_name, valid_owner_text};
use crate::reasons::Reason;
use crate::state::BadLine;

/// The `action` of a `discovery` line of a passive run.
pub const DISCOVER: &str = "discover";
/// The `action` of a `check` line of a passive run.
pub const OUTSIDE_CHECK: &str = "outside_check";

/// Where the name of a host comes from, and whether DNS knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum HostSource {
    #[serde(rename = "crt.sh")]
    CrtSh,
    #[serde(rename = "certspotter")]
    CertSpotter,
    /// DNS answered with an address or an alias.
    #[serde(rename = "dns")]
    Dns,
    /// The list of common labels.
    #[serde(rename = "label")]
    Label,
}

impl From<Source> for HostSource {
    fn from(source: Source) -> Self {
        match source {
            Source::CrtSh => HostSource::CrtSh,
            Source::CertSpotter => HostSource::CertSpotter,
        }
    }
}

/// The class of an address without its provider: [`Class`] as a line holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClassName {
    Reserved,
    ThirdParty,
    Declared,
    Unconfirmed,
}

impl From<Class<'_>> for ClassName {
    fn from(class: Class) -> Self {
        match class {
            Class::Reserved => ClassName::Reserved,
            Class::ThirdParty(_) => ClassName::ThirdParty,
            Class::Declared => ClassName::Declared,
            Class::Unconfirmed => ClassName::Unconfirmed,
        }
    }
}

impl ClassName {
    pub fn as_str(self) -> &'static str {
        match self {
            ClassName::Reserved => "reserved",
            ClassName::ThirdParty => "third_party",
            ClassName::Declared => "declared",
            ClassName::Unconfirmed => "unconfirmed",
        }
    }
}

/// One address of a host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostAddress {
    #[serde(deserialize_with = "address")]
    pub address: IpAddr,
    pub class: ClassName,
    /// The provider, for the class `third_party` only.
    #[serde(deserialize_with = "Option::deserialize")]
    pub provider: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub rdap_owner: Option<String>,
    /// Why the registry gave no answer. Null beside a null owner means that it names none.
    #[serde(deserialize_with = "Option::deserialize")]
    pub rdap_reason: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub reverse: Option<String>,
    /// Why the reverse name is not known. Null beside a null name means that the address has none.
    #[serde(deserialize_with = "Option::deserialize")]
    pub reverse_reason: Option<String>,
}

/// A host of a domain, as the `outputs` of a `discovery` line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Host {
    /// The host, then each known name that it is an alias of, link by link.
    pub names: Vec<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub cname: Option<String>,
    /// In order, each address once.
    pub addresses: Vec<HostAddress>,
    pub sources: BTreeSet<HostSource>,
    /// Whether a logged wildcard certificate covers the host.
    pub wildcard_certificate: bool,
    /// Whether the record had no line of the host before.
    pub new: bool,
    /// Whether the host is no host any more.
    pub gone: bool,
}

/// How a host differs from its last line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    New,
    Changed,
    Gone,
}

impl Host {
    /// The line that ends this host. It keeps where the name came from.
    pub fn ended(&self) -> Host {
        Host {
            names: self.names[..1].to_vec(),
            cname: None,
            addresses: Vec::new(),
            sources: self.sources.clone(),
            wildcard_certificate: self.wildcard_certificate,
            new: false,
            gone: true,
        }
    }

    /// What a new line would say against the last line of the host, or `None` when it needs none.
    pub fn change(&self, last: Option<&Host>) -> Option<Change> {
        let Some(last) = last else {
            return Some(Change::New);
        };
        if self.gone {
            return (!last.gone).then_some(Change::Gone);
        }
        let places = |host: &Host| -> Vec<_> {
            let addresses = host.addresses.iter();
            addresses
                .map(|a| (a.address, a.class, a.provider.clone()))
                .collect()
        };
        let changed = last.gone
            || self.cname != last.cname
            || places(self) != places(last)
            // Both keep what the last line says while a source fails, so a fault gives no line.
            || self.sources != last.sources
            || self.wildcard_certificate != last.wildcard_certificate
            // Both have the same addresses here.
            || self.addresses.iter().zip(&last.addresses).any(learnt);
        changed.then_some(Change::Changed)
    }

    fn check(&self, host: &str) -> Result<(), &'static str> {
        if self.names.first().is_none_or(|name| name != host) {
            return Err("the first of the names is not the host");
        }
        if !self.names.iter().chain(&self.cname).all(|n| valid_name(n)) {
            return Err("a name is not a lower-case DNS name");
        }
        if !self.addresses.is_sorted_by(|a, b| a.address < b.address) {
            return Err("the addresses are not in order, or one is there twice");
        }
        if self.gone && *self != self.ended() {
            return Err("a host that is gone has an address, an alias or the mark of a new one");
        }
        self.addresses.iter().try_for_each(HostAddress::check)
    }
}

/// A made-up label of 16 random hexadecimal digits, which no zone has. So an answer for it is wildcard DNS.
pub fn made_up_label() -> String {
    format!("{:016x}", rand::random::<u64>())
}

/// The name of the wildcard record under a domain. No host has it, because `*` is in no name of a host.
pub fn wildcard_name(domain: &str) -> String {
    format!("*.{domain}")
}

/// Whether one of the sources is a certificate search.
pub fn certified(sources: &BTreeSet<HostSource>) -> bool {
    sources.contains(&HostSource::CrtSh) || sources.contains(&HostSource::CertSpotter)
}

/// Whether a later question about an address can have an answer after this reason: nobody answered, or
/// the fault can pass.
pub fn can_pass(reason: &str) -> bool {
    matches!(
        reason,
        "time_limit"
            | "timeout"
            | "lookup_unavailable"
            | "lookup_bad_output"
            | "source_unavailable"
            | "servfail"
            | "http_429"
    ) || reason.starts_with("http_5")
}

/// Whether a question about the same address that failed before has an answer now, or a reason that ends
/// the questions. Without a line, each later run would ask again.
fn learnt((now, last): (&HostAddress, &HostAddress)) -> bool {
    let settled = |now: &Option<String>, last: &Option<String>| match (now, last) {
        (_, None) => false,
        (None, Some(_)) => true,
        (Some(now), Some(last)) => can_pass(last) && !can_pass(now),
    };
    settled(&now.rdap_reason, &last.rdap_reason)
        || settled(&now.reverse_reason, &last.reverse_reason)
}

impl HostAddress {
    fn check(&self) -> Result<(), &'static str> {
        let known = |word: &String| {
            SourceError::try_from(word.clone()).is_ok()
                || Reason::ALL.iter().any(|reason| reason.as_str() == word)
        };
        if self.provider.is_some() != (self.class == ClassName::ThirdParty) {
            return Err("a provider without the class third_party, or the class without one");
        }
        if self.rdap_owner.is_some() && self.rdap_reason.is_some()
            || self.reverse.is_some() && self.reverse_reason.is_some()
        {
            return Err("a value of an address has a reason why it is missing");
        }
        let mut reasons = self.rdap_reason.iter().chain(&self.reverse_reason);
        if !reasons.all(known) {
            return Err("a reason is not one of the list");
        }
        let mut texts = self.provider.iter().chain(&self.rdap_owner);
        if !texts.all(|text| valid_owner_text(text)) {
            return Err("an owner or a provider is not a plain text");
        }
        if !self.reverse.iter().all(|name| valid_name(name)) {
            return Err("a reverse name is not a lower-case DNS name");
        }
        Ok(())
    }
}

/// The last line of each host of one domain, and whether its wildcard record was an alias.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hosts {
    domain: String,
    hosts: BTreeMap<String, Host>,
    wildcard_alias: bool,
}

impl Hosts {
    /// No host yet of this domain.
    pub fn new(domain: &str) -> Self {
        Hosts {
            domain: domain.to_owned(),
            hosts: BTreeMap::new(),
            wildcard_alias: false,
        }
    }

    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// Whether the last check of the wildcard record found an alias or could not tell. A wildcard has no
    /// `discovery` line, so its `check` lines say it.
    pub fn has_wildcard_alias(&self) -> bool {
        self.wildcard_alias
    }

    /// Adds the next line of the record. A line of another kind changes nothing. A `discovery` line in
    /// another form is an error, also one of another domain, because it could be about any host.
    pub fn add(&mut self, line: &Value) -> Result<(), BadLine> {
        self.fold(line).map_err(|problem| BadLine {
            seq: line["seq"].as_u64(),
            problem,
        })
    }

    /// The last line of a host, also of one that is gone.
    pub fn get(&self, host: &str) -> Option<&Host> {
        self.hosts.get(host)
    }

    /// The last line of each host, also of those that are gone, in the order of their names.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Host)> {
        self.hosts.iter().map(|(name, host)| (name.as_str(), host))
    }

    /// The hosts that are not gone.
    pub fn present(&self) -> impl Iterator<Item = (&str, &Host)> {
        self.iter().filter(|(_, host)| !host.gone)
    }

    fn fold_check(&mut self, line: &Value) {
        let target = format!("{}/{}", self.domain, wildcard_name(&self.domain));
        // It is the only check that has the wildcard as its target.
        if line["action"] == OUTSIDE_CHECK && line["target"] == target.as_str() {
            self.wildcard_alias = line["outputs"]["reason"] != Reason::NoCname.as_str();
        }
    }

    fn fold(&mut self, line: &Value) -> Result<(), &'static str> {
        match line["kind"].as_str() {
            Some("discovery") => {}
            Some("check") => {
                self.fold_check(line);
                return Ok(());
            }
            Some(_) => return Ok(()),
            None => return Err("the kind is not a text"),
        }
        if line["action"] != DISCOVER {
            return Err("the action of a discovery line is not known");
        }
        let (domain, name) = line["target"]
            .as_str()
            .and_then(|target| target.split_once('/'))
            .filter(|(domain, name)| {
                valid_name(domain) && valid_name(name) && is_under(name, domain)
            })
            .ok_or("the target is not a domain and a host of it")?;
        let host = Host::deserialize(&line["outputs"])
            .map_err(|_| "the outputs are not those of a host")?;
        host.check(name)?;
        if domain == self.domain {
            self.hosts.insert(name.to_owned(), host);
        }
        Ok(())
    }
}
