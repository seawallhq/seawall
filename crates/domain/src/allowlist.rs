//! The probe allowlist: the file that carries the latest signed state of each domain to the probe.
//!
//! [`Decisions`] renders the file from the signed states of the record, and finds which decisions an
//! installed section lacks. The same decisions always give the same bytes. [`parse`] reads a file one
//! section at a time. A missing `key_id`, `state` or `signature` stays with its domain, and so does a
//! wrong text in one of them, which the callers check. Any other error refuses the whole file.
//! docs/designs/domain_assessment.md, "The probe allowlist", gives the format.
//!
//! The module opens no file and verifies no signature. Whether an enrolled approver signed a state,
//! and whether the state still holds, are checks of the callers.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use protocol::sshsig::{KeyId, SigError};
use protocol::sums::sha256_hex;
use serde::Deserialize;

use crate::decision::{State, valid_domain, verify};

/// The version of the file.
pub const VERSION: u32 = 2;

/// The line that starts the section of a domain.
const HEADER: &str = "[[domain]]";

/// How many lines at the start of a state change with every decision: the form, `domain`, `seq`,
/// `prev`, `action`, `approver` and `signed-at`.
const DECISION_LINES: usize = 7;

/// Why a signed state or a file is refused, as a text for a person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowlistError(String);

impl fmt::Display for AllowlistError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AllowlistError {}

fn refuse<T>(problem: impl Into<String>) -> Result<T, AllowlistError> {
    Err(AllowlistError(problem.into()))
}

/// One state of a domain with the signature over it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    state: State,
    /// The bytes that the approver signed.
    text: String,
    key_id: KeyId,
    signature: String,
}

impl Signed {
    /// The signed state of these texts. The state must have its form, and the signature must be an
    /// `SSHSIG` armor, which gets its final line feed when it has none.
    ///
    /// It does not verify the signature: that needs the enrolled keys, which the caller has.
    pub fn new(state: &str, key_id: KeyId, signature: &str) -> Result<Self, AllowlistError> {
        let parsed = State::parse(state.as_bytes()).map_err(|e| AllowlistError(e.to_string()))?;
        let mut signature = signature.to_owned();
        if !signature.ends_with('\n') {
            signature.push('\n');
        }
        // With no enrolled key, only a well-formed armor gets as far as the search for its key.
        if verify(state.as_bytes(), &signature, &[]) != Err(SigError::KeyUnknown) {
            return refuse("the signature is not an armored SSH signature");
        }
        Ok(Self {
            state: parsed,
            text: state.to_owned(),
            key_id,
            signature,
        })
    }

    pub fn state(&self) -> &State {
        &self.state
    }

    pub fn key_id(&self) -> &KeyId {
        &self.key_id
    }

    /// The armor, with its final line feed.
    pub fn signature(&self) -> &str {
        &self.signature
    }

    /// The section of the file that carries this state.
    ///
    /// No value needs an escape: a state never holds three single quotes in a row, and an armor
    /// holds none.
    pub fn section(&self) -> String {
        format!(
            "{HEADER}\nname = \"{}\"\nkey_id = \"{}\"\nstate = '''\n{}'''\nsignature = '''\n{}'''\n",
            self.state.domain, self.key_id, self.text, self.signature
        )
    }

    /// The SHA-256 of the bytes of [`Signed::section`].
    pub fn section_sha256(&self) -> String {
        sha256_hex(self.section().as_bytes())
    }

    /// The standing decisions of the state, one text each: its lines without those that change with
    /// every decision, and one `host` entry for each address.
    fn entries(&self) -> Vec<String> {
        let lines = self.text.lines().skip(DECISION_LINES);
        let mut entries = Vec::new();
        for line in lines.filter(|line| *line != "end") {
            match line.strip_prefix("host ").and_then(|v| v.split_once(' ')) {
                Some((host, addresses)) => {
                    let addresses = addresses.split(' ');
                    entries.extend(addresses.map(|address| format!("host {host} {address}")));
                }
                None => entries.push(line.to_owned()),
            }
        }
        entries
    }
}

/// The signed states of every domain, in the order of the record.
#[derive(Debug, Clone, Default)]
pub struct Decisions(BTreeMap<String, Vec<Signed>>);

/// What an installed section lacks, compared with the latest state of its domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Review<'a> {
    /// The state of the installed section, or `None` when no state of the record gives it.
    pub installed: Option<&'a Signed>,
    /// The states after the installed one, in order. Every state when none is installed.
    pub not_installed: &'a [Signed],
    /// The entries that only the latest state has, in its order.
    pub added: Vec<String>,
    /// The entries that only the installed state has, in its order.
    pub removed: Vec<String>,
}

impl Decisions {
    /// Adds the next signed state of its domain. The states of one domain must come in the order of
    /// their `seq`, from 1 and without a gap, and each must name the hash of the one before.
    ///
    /// After an error, the domain still has its older state. The caller must not render then,
    /// because the file would carry decisions that are no longer the latest.
    pub fn add(&mut self, signed: Signed) -> Result<(), AllowlistError> {
        let State {
            domain, seq, prev, ..
        } = &signed.state;
        let latest = self.0.get(domain).and_then(|states| states.last());
        // The form of a state ties `seq` 1 to the `prev` of a first state.
        let follows = match latest {
            None => *seq == 1,
            Some(latest) => {
                latest.state.seq.checked_add(1) == Some(*seq)
                    && *prev == sha256_hex(latest.text.as_bytes())
            }
        };
        if !follows {
            return refuse(format!(
                "the state {seq} of {domain} does not follow the state before it"
            ));
        }
        self.0.entry(domain.clone()).or_default().push(signed);
        Ok(())
    }

    /// The latest state of each domain, in the byte order of the names.
    fn latest(&self) -> impl Iterator<Item = &Signed> {
        self.0.values().filter_map(|states| states.last())
    }

    /// The text of the file. A revoked state stays in it.
    ///
    /// The caller must not render after an error of [`Decisions::add`].
    pub fn render(&self) -> String {
        let mut text = format!("version = {VERSION}\n\n");
        text.extend(self.latest().map(Signed::section));
        text
    }

    /// The SHA-256 of each section of [`Decisions::render`], by domain.
    pub fn section_hashes(&self) -> BTreeMap<String, String> {
        self.latest()
            .map(|signed| (signed.state.domain.clone(), signed.section_sha256()))
            .collect()
    }

    /// Compares the latest state of the domain with the installed section, given by its SHA-256.
    /// `None` when the domain has no state.
    pub fn review(&self, domain: &str, installed: Option<&str>) -> Option<Review<'_>> {
        let states = self.0.get(domain)?;
        let latest = states.last()?;
        let at = installed.and_then(|hash| {
            states
                .iter()
                .rposition(|state| state.section_sha256() == hash)
        });
        let installed = at.map(|at| &states[at]);
        let new = latest.entries();
        let old = installed.map(Signed::entries).unwrap_or_default();
        Some(Review {
            installed,
            not_installed: &states[at.map_or(0, |at| at + 1)..],
            added: only_in(&new, &old),
            removed: only_in(&old, &new),
        })
    }
}

/// The entries of the first list that the second one lacks.
fn only_in(list: &[String], other: &[String]) -> Vec<String> {
    let other: BTreeSet<&String> = other.iter().collect();
    let only = list.iter().filter(|entry| !other.contains(entry));
    only.cloned().collect()
}

/// The section of one domain, as a file holds it. The values are not checked: a missing or a wrong
/// one refuses this domain only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    /// The SHA-256 of the bytes from its `[[domain]]` line up to the next one or the end.
    pub sha256: String,
    pub key_id: Option<String>,
    pub state: Option<String>,
    pub signature: Option<String>,
}

/// The part of the file before its first section.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Head {
    version: u32,
}

/// One section of the file. It is a list so that a second table is seen: an array of length 1
/// ignores it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Part {
    domain: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    name: String,
    key_id: Option<String>,
    state: Option<String>,
    signature: Option<String>,
}

/// Reads the bytes of an allowlist: the section of each domain, by its name.
///
/// Each section is parsed alone, from the same bytes that its hash covers. An error refuses the
/// whole file.
pub fn parse(bytes: &[u8]) -> Result<BTreeMap<String, Section>, AllowlistError> {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return refuse("the allowlist is not UTF-8");
    };
    let mut parts = cut(text).into_iter();
    let head: Head = read(parts.next().unwrap_or_default(), "the head")?;
    if head.version != VERSION {
        return refuse(format!(
            "the allowlist has version {}, not {VERSION}",
            head.version
        ));
    }
    let mut sections = BTreeMap::new();
    for (i, part) in parts.enumerate() {
        let place = format!("section {}", i + 1);
        let Part { domain } = read(part, &place)?;
        let [entry] = <[Entry; 1]>::try_from(domain)
            .map_err(|_| AllowlistError(format!("{place} does not hold one domain")))?;
        if !valid_domain(&entry.name) {
            return refuse(format!("the name of {place} is not a domain"));
        }
        let section = Section {
            sha256: sha256_hex(part.as_bytes()),
            key_id: entry.key_id,
            state: entry.state,
            signature: entry.signature,
        };
        if sections.insert(entry.name.clone(), section).is_some() {
            return refuse(format!("the allowlist holds {} twice", entry.name));
        }
    }
    Ok(sections)
}

/// The text up to the first line that is exactly `[[domain]]`, then the text from each such line up
/// to the next one.
fn cut(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut start, mut at) = (0, 0);
    for line in text.split_inclusive('\n') {
        if line.strip_suffix('\n').unwrap_or(line) == HEADER {
            parts.push(&text[start..at]);
            start = at;
        }
        at += line.len();
    }
    parts.push(&text[start..]);
    parts
}

fn read<T: for<'de> Deserialize<'de>>(part: &str, place: &str) -> Result<T, AllowlistError> {
    toml::from_str(part).map_err(|e| AllowlistError(format!("{place}: {}", e.message())))
}
