//! The import of an advisory: "Structured import (OSV)" of docs/designs/models_local_operation.md.
//!
//! [`convert`] reads one record in the Open Source Vulnerability format and gives the fixed versions
//! that it states for Debian and Ubuntu, as the triples of [`draft`](crate::draft). The record is
//! untrusted. A form that is not known is an error, an entry that gives no triple is listed with
//! its reason, and no error message quotes the record.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

use advisories::releases::{Feed, RELEASES, by_os_release};
use protocol::debver::{compare_debian_versions, valid_debian_version};
use serde::de::{Deserialize, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::{Number, Value};

use crate::draft::{DISTRIBUTIONS, Map, Triple, valid_fixed_version, valid_package};

const MAX_BYTES: usize = 1024 * 1024;
const MAX_ENTRIES: usize = 2_000;
const MAX_RANGES: usize = 100;
const MAX_EVENTS: usize = 100;
const MAX_VERSIONS: usize = 10_000;
/// The most characters of the id, an ecosystem and a package name.
const MAX_NAME_LEN: usize = 200;

/// What a record gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Import {
    /// The id of the record.
    pub id: String,
    /// The fixed versions by source package, in the order of the rendering.
    pub triples: Vec<Triple>,
    /// The entries that give no triple, in the order of the record.
    pub skipped: Vec<Skipped>,
}

/// An `affected` entry that gives no triple. Both names are 1 to 200 printable ASCII characters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    /// The source package.
    pub package: String,
    /// The ecosystem, such as `Ubuntu:Pro:18.04:LTS`.
    pub ecosystem: String,
    /// Why.
    pub reason: SkipReason,
}

/// Why an entry gives no triple.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    /// The entry states no fixed version.
    Unfixed,
    /// The map does not name the source package.
    NoMap,
    /// The ecosystem is not a release that the import reads.
    OtherEcosystem,
}

impl SkipReason {
    /// The word for the reason: `unfixed`, `no_map` or `other_ecosystem`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unfixed => "unfixed",
            Self::NoMap => "no_map",
            Self::OtherEcosystem => "other_ecosystem",
        }
    }
}

/// Why a record gives no import.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OsvError {
    /// The text is not a record of a known form, or is over a limit.
    Invalid(String),
    /// The record does not give one version that splits the affected versions of a package, all
    /// below it, from the fixed ones.
    Ambiguous(String),
    /// No entry gives a triple. The skipped entries say why.
    NoFixed(Vec<Skipped>),
}

impl OsvError {
    /// The word for the error: `osv_invalid`, `osv_ambiguous` or `osv_no_fixed`.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Invalid(_) => "osv_invalid",
            Self::Ambiguous(_) => "osv_ambiguous",
            Self::NoFixed(_) => "osv_no_fixed",
        }
    }
}

impl fmt::Display for OsvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(m) | Self::Ambiguous(m) => f.write_str(m),
            Self::NoFixed(_) => f.write_str("no entry gives a fixed version to check"),
        }
    }
}

impl std::error::Error for OsvError {}

fn invalid(at: impl fmt::Display, detail: impl fmt::Display) -> OsvError {
    OsvError::Invalid(format!("{at}: {detail}"))
}

/// Any JSON value without a repeated key. `Value` alone keeps the last of two equal keys, so a
/// reader of the record could see another version than the import.
struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(StrictVisitor).map(Strict)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E: Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E: Error>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: Error>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E: Error>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E: Error>(self, v: f64) -> Result<Value, E> {
        Ok(Number::from_f64(v).map_or(Value::Null, Value::Number))
    }

    fn visit_str<E: Error>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_string()))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(Strict(value)) = seq.next_element()? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut object = Object::new();
        while let Some(key) = map.next_key::<String>()? {
            if object.contains_key(&key) {
                return Err(A::Error::custom("a key is repeated"));
            }
            let Strict(value) = map.next_value()?;
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }
}

type Object = serde_json::Map<String, Value>;

fn object<'a>(value: &'a Value, at: &str) -> Result<&'a Object, OsvError> {
    value
        .as_object()
        .ok_or_else(|| invalid(at, "needs an object"))
}

/// The array under a key, of at most `max` values. A missing key is an empty array.
fn array<'a>(object: &'a Object, key: &str, at: &str, max: usize) -> Result<&'a [Value], OsvError> {
    let values = match object.get(key) {
        None => return Ok(&[]),
        Some(Value::Array(values)) => values,
        Some(_) => return Err(invalid(at, format_args!("{key} needs an array"))),
    };
    if values.len() > max {
        return Err(invalid(
            at,
            format_args!("{key} has more than {max} values"),
        ));
    }
    Ok(values)
}

/// The string under a key: 1 to 200 printable ASCII characters, so that it can go to a terminal.
fn name<'a>(object: &'a Object, key: &str, at: &str) -> Result<&'a str, OsvError> {
    object
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| (1..=MAX_NAME_LEN).contains(&s.len()))
        .filter(|s| s.bytes().all(|c| (b' '..=b'~').contains(&c)))
        .ok_or_else(|| {
            invalid(
                at,
                format_args!("{key} needs 1 to {MAX_NAME_LEN} printable ASCII characters"),
            )
        })
}

#[derive(PartialEq)]
enum RangeType {
    Ecosystem,
    Semver,
    Git,
}

enum Event<'a> {
    Introduced(&'a str),
    Fixed(&'a str),
    LastAffected,
    Limit,
}

struct Range<'a> {
    kind: RangeType,
    events: Vec<Event<'a>>,
}

impl<'a> Range<'a> {
    fn parse(value: &'a Value, at: &str) -> Result<Self, OsvError> {
        let range = object(value, at)?;
        let kind = match range.get("type").and_then(Value::as_str) {
            Some("ECOSYSTEM") => RangeType::Ecosystem,
            Some("SEMVER") => RangeType::Semver,
            Some("GIT") => RangeType::Git,
            _ => return Err(invalid(at, "type is not ECOSYSTEM, SEMVER or GIT")),
        };
        if !range.contains_key("events") {
            return Err(invalid(at, "events is missing"));
        }
        let events = array(range, "events", at, MAX_EVENTS)?
            .iter()
            .enumerate()
            .map(|(i, event)| Event::parse(event, &format!("{at}.events[{i}]")))
            .collect::<Result<_, _>>()?;
        Ok(Range { kind, events })
    }

    fn fixes(&self) -> impl Iterator<Item = &'a str> {
        self.events.iter().filter_map(|event| match event {
            Event::Fixed(version) => Some(*version),
            _ => None,
        })
    }
}

impl<'a> Event<'a> {
    fn parse(value: &'a Value, at: &str) -> Result<Self, OsvError> {
        let event = object(value, at)?;
        let mut known = ["introduced", "fixed", "last_affected", "limit"]
            .into_iter()
            .filter_map(|key| event.get(key).map(|value| (key, value.as_str())));
        match (known.next(), known.next()) {
            (Some(("introduced", Some(version))), None) => Ok(Event::Introduced(version)),
            (Some(("fixed", Some(version))), None) => Ok(Event::Fixed(version)),
            (Some(("last_affected", Some(_))), None) => Ok(Event::LastAffected),
            (Some(("limit", Some(_))), None) => Ok(Event::Limit),
            _ => Err(invalid(
                at,
                "needs exactly one of introduced, fixed, last_affected and limit, with a string",
            )),
        }
    }
}

/// An `affected` entry whose form is known.
struct Entry<'a> {
    index: usize,
    package: &'a str,
    ecosystem: &'a str,
    /// The distribution of the ecosystem, or `None` when the import does not read the entry.
    /// Then the ranges and versions are left out.
    distribution: Option<&'static str>,
    ranges: Vec<Range<'a>>,
    versions: Vec<&'a str>,
}

impl<'a> Entry<'a> {
    fn parse(value: &'a Value, index: usize) -> Result<Self, OsvError> {
        let at = format!("affected[{index}]");
        let entry = object(value, &at)?;
        let package_at = format!("{at}.package");
        let package = object(entry.get("package").unwrap_or(&Value::Null), &package_at)?;
        let ecosystem = name(package, "ecosystem", &package_at)?;
        let package = name(package, "name", &package_at)?;
        let distribution = distribution_of(ecosystem);
        let mut ranges = Vec::new();
        let mut versions = Vec::new();
        if distribution.is_some() {
            for (i, range) in array(entry, "ranges", &at, MAX_RANGES)?.iter().enumerate() {
                ranges.push(Range::parse(range, &format!("{at}.ranges[{i}]"))?);
            }
            for (i, version) in array(entry, "versions", &at, MAX_VERSIONS)?
                .iter()
                .enumerate()
            {
                let version = version
                    .as_str()
                    .ok_or_else(|| invalid(&at, format_args!("versions[{i}] needs a string")))?;
                versions.push(version);
            }
        } else {
            check_counts(entry, &at)?;
        }
        Ok(Entry {
            index,
            package,
            ecosystem,
            distribution,
            ranges,
            versions,
        })
    }

    fn ecosystem_ranges(&self) -> impl Iterator<Item = &Range<'a>> {
        self.ranges
            .iter()
            .filter(|range| range.kind == RangeType::Ecosystem)
    }

    /// The version that fixes the package. Debian states `0` for "never affected", which is no fix.
    fn fix(&self) -> Option<&'a str> {
        self.ecosystem_ranges()
            .flat_map(Range::fixes)
            .find(|version| *version != "0")
    }

    /// Every version that is compared with the fix.
    fn affected_versions(&self) -> impl Iterator<Item = &'a str> {
        let introduced = self
            .ecosystem_ranges()
            .flat_map(|range| &range.events)
            .filter_map(|event| match event {
                Event::Introduced(version) => Some(*version),
                _ => None,
            });
        introduced.chain(self.versions.iter().copied())
    }

    /// Why "every version below the fix is affected, and no other" does not hold for this entry.
    fn contradicts(&self, fix: &str) -> Option<&'static str> {
        if self.ranges.iter().any(|r| r.kind == RangeType::Semver) {
            return Some("a SEMVER range stands next to a fixed version");
        }
        if self.fix().is_none() {
            return Some("states no fix, and another entry of the package and release does");
        }
        for range in self.ecosystem_ranges() {
            if range.fixes().next().is_none() {
                return Some("a range has no fixed version, and another one does");
            }
            if range.fixes().any(|version| version != fix) {
                return Some("the package has two fixed versions for one release");
            }
            if range
                .events
                .iter()
                .any(|e| matches!(e, Event::LastAffected))
            {
                return Some("a last_affected version stands next to a fixed version");
            }
            if range.events.iter().any(|e| matches!(e, Event::Limit)) {
                return Some("a limit stands next to a fixed version");
            }
            // A check has no lower bound, so it would call the versions before the range affected.
            if !range
                .events
                .iter()
                .any(|e| matches!(e, Event::Introduced("0")))
            {
                return Some("a range with a fixed version does not start at 0");
            }
        }
        self.affected_versions()
            .any(|version| compare_debian_versions(version, fix) != Ordering::Less)
            .then_some("a version at or above the fixed version is affected")
    }
}

/// The limits on the lists of an entry that the import does not read. Any other form of these
/// lists is left alone.
fn check_counts(entry: &Object, at: &str) -> Result<(), OsvError> {
    let over = |object: &Object, key: &str, max: usize| {
        let values = object.get(key).and_then(Value::as_array);
        values.is_some_and(|values| values.len() > max)
    };
    let ranges = entry.get("ranges").and_then(Value::as_array);
    if over(entry, "ranges", MAX_RANGES)
        || over(entry, "versions", MAX_VERSIONS)
        || ranges
            .into_iter()
            .flatten()
            .filter_map(Value::as_object)
            .any(|range| over(range, "events", MAX_EVENTS))
    {
        return Err(invalid(at, "has too many ranges, events or versions"));
    }
    Ok(())
}

/// The distribution of an ecosystem: a release of `crates/advisories` that a draft can name.
fn distribution_of(ecosystem: &str) -> Option<&'static str> {
    let release = if let Some(number) = ecosystem.strip_prefix("Debian:") {
        by_os_release(&format!("debian {number}"))
    } else {
        RELEASES.iter().find(|release| match release.feed {
            Feed::UbuntuOsv { free, .. } => {
                ecosystem == free || Some(ecosystem) == free.strip_suffix(":LTS")
            }
            Feed::DebianTracker { .. } | Feed::Rpm => false,
        })
    };
    release
        .map(|release| release.os_release)
        .filter(|distribution| DISTRIBUTIONS.contains(distribution))
}

/// The id of the record and its `affected` list, after the checks of the record's own keys.
fn record(value: &Value) -> Result<(&str, &[Value]), OsvError> {
    let at = "record";
    let record = object(value, at)?;
    let major = match record.get("schema_version") {
        None => Some("1"),
        Some(version) => version.as_str().and_then(|v| v.split('.').next()),
    };
    if major != Some("1") {
        return Err(invalid(at, "schema_version is not a version 1"));
    }
    if record.get("withdrawn").is_some_and(|v| !v.is_null()) {
        return Err(invalid(at, "the record is withdrawn"));
    }
    let id = name(record, "id", at)?;
    let affected = match record.get("affected") {
        Some(Value::Null) => &[],
        _ => array(record, "affected", at, MAX_ENTRIES)?,
    };
    Ok((id, affected))
}

/// The triples of one OSV record. The map only says which source packages to read: the triples
/// keep the source names, and [`render`](crate::draft::render) applies the map.
///
/// Every check of the form of the record comes before the first `osv_ambiguous`, so the reason of
/// an error does not depend on the order of the entries.
pub fn convert(json: &str, map: &Map) -> Result<Import, OsvError> {
    if json.len() > MAX_BYTES {
        return Err(invalid("record", format_args!("is over {MAX_BYTES} bytes")));
    }
    let Strict(value) = serde_json::from_str(json).map_err(|e| invalid("record", e))?;
    let (id, affected) = record(&value)?;
    let entries = affected
        .iter()
        .enumerate()
        .map(|(i, entry)| Entry::parse(entry, i))
        .collect::<Result<Vec<_>, _>>()?;

    // OSV calls a version affected when any entry of the package says so, so the entries of one
    // package and distribution are judged together.
    let mut pairs: BTreeMap<(&str, &str), Vec<&Entry>> = BTreeMap::new();
    for entry in &entries {
        if let Some(distribution) = entry.distribution
            && map.contains_key(entry.package)
        {
            if !valid_package(entry.package) {
                return Err(invalid(
                    format_args!("affected[{}].package", entry.index),
                    "name is not a Debian package name of at most 64 characters",
                ));
            }
            pairs
                .entry((entry.package, distribution))
                .or_default()
                .push(entry);
        }
    }
    let fixed: BTreeMap<(&str, &str), &str> = pairs
        .iter()
        .filter_map(|(pair, entries)| Some((*pair, entries.iter().find_map(|e| e.fix())?)))
        .collect();
    for entry in fixed.keys().flat_map(|pair| &pairs[pair]) {
        let mut fixes = entry.ecosystem_ranges().flat_map(Range::fixes);
        if !fixes.all(|version| version == "0" || valid_fixed_version(version))
            || !entry.affected_versions().all(valid_debian_version)
        {
            return Err(invalid(
                format_args!("affected[{}]", entry.index),
                "a version is not a Debian version that can be compared",
            ));
        }
    }
    for (pair, fix) in &fixed {
        for entry in &pairs[pair] {
            if let Some(why) = entry.contradicts(fix) {
                return Err(OsvError::Ambiguous(format!(
                    "affected[{}]: {why}",
                    entry.index
                )));
            }
        }
    }

    let skipped: Vec<Skipped> = entries
        .iter()
        .filter_map(|entry| {
            let reason = match entry.distribution {
                None => SkipReason::OtherEcosystem,
                Some(_) if entry.fix().is_none() => SkipReason::Unfixed,
                Some(_) if !map.contains_key(entry.package) => SkipReason::NoMap,
                Some(_) => return None,
            };
            Some(Skipped {
                package: entry.package.to_string(),
                ecosystem: entry.ecosystem.to_string(),
                reason,
            })
        })
        .collect();
    if fixed.is_empty() {
        return Err(OsvError::NoFixed(skipped));
    }
    let triples = fixed
        .into_iter()
        .map(|((package, distribution), version)| Triple {
            package: package.to_string(),
            distribution: distribution.to_string(),
            fixed_version: version.to_string(),
        })
        .collect();
    Ok(Import {
        id: id.to_string(),
        triples,
        skipped,
    })
}
