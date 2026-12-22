//! The converter of the Debian Security Tracker's JSON.
//!
//! The feed is one object: source package, then CVE, then `releases`, then the state of each
//! release. It is read as a stream that holds one state at a time.

use std::cell::Cell;
use std::fmt;
use std::io::{BufReader, Read};

use serde::Deserialize;
use serde::de::{DeserializeSeed, Deserializer, Error, IgnoredAny, MapAccess, Visitor};
use serde_json::value::RawValue;

use crate::convert::{
    Collector, Converted, Limited, MAX_FEED_BYTES, ReleaseLimits, collectors, over, present,
};
use crate::form::{Channel, DataError};
use crate::releases::{Feed, Release};

/// The release whose fixes this converter cannot give. Some of them are only in the paid extended
/// support, and the feed does not say which. Without that, a paid fix would read as a free one.
const NO_CHANNEL: &str = "debian-11";

/// The state of a CVE that has a fixed version, or that never affected the release.
const RESOLVED: &str = "resolved";
/// The states without a fixed version.
const UNFIXED: [&str; 2] = ["open", "undetermined"];

/// Converts the feed into the files of the asked releases, in their order.
///
/// An error of the whole feed, such as a cut stream, bad JSON or a feed over a limit, gives no
/// file at all. An error in the data of one release is in that release's [`Converted::file`], and
/// the others convert.
pub fn convert(
    feed: impl Read,
    releases: &[&'static Release],
) -> Result<Vec<Converted>, DataError> {
    convert_with(feed, releases, MAX_FEED_BYTES, ReleaseLimits::FORM)
}

fn convert_with(
    feed: impl Read,
    releases: &[&'static Release],
    max_bytes: u64,
    limits: ReleaseLimits,
) -> Result<Vec<Converted>, DataError> {
    let mut collectors = collectors(releases, |release| {
        let Feed::DebianTracker { key } = release.feed else {
            return None;
        };
        let mut collector = Collector::new(release, vec![key], limits);
        if release.id == NO_CHANNEL {
            collector.refuse(DataError::missing(format_args!(
                "the feed does not say which fixes of {NO_CHANNEL} are free"
            )));
        }
        Some(collector)
    });
    let too_long = Cell::new(false);
    let mut json = serde_json::Deserializer::from_reader(BufReader::new(Limited {
        inner: feed,
        left: max_bytes,
        over: &too_long,
    }));
    let read = json
        .deserialize_map(Packages(&mut collectors))
        .and_then(|()| json.end());
    if too_long.get() {
        return Err(over("the Debian feed", max_bytes));
    }
    read.map_err(|e| DataError::invalid(format_args!("the Debian feed: {e}")))?;
    Ok(collectors.into_iter().map(Collector::finish).collect())
}

/// Reads the feed: source packages by name. A name that comes twice is read twice, so that no
/// value replaces another. The same holds for a CVE and a release below.
struct Packages<'a>(&'a mut [Collector]);

impl<'de> Visitor<'de> for Packages<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object of source packages")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(source) = map.next_key::<String>()? {
            map.next_value_seed(Package {
                source: &source,
                collectors: &mut *self.0,
            })?;
        }
        Ok(())
    }
}

/// Reads one source package: its CVEs by id.
struct Package<'a> {
    source: &'a str,
    collectors: &'a mut [Collector],
}

impl<'de> DeserializeSeed<'de> for Package<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for Package<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object of CVEs")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(id) = map.next_key::<String>()? {
            map.next_value_seed(Cve {
                source: self.source,
                id: &id,
                collectors: &mut *self.collectors,
            })?;
        }
        Ok(())
    }
}

/// Reads one CVE of a source package. Only its key `releases` counts.
struct Cve<'a> {
    source: &'a str,
    id: &'a str,
    collectors: &'a mut [Collector],
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "lowercase")]
enum CveKey {
    Releases,
    #[serde(other)]
    Other,
}

impl<'de> DeserializeSeed<'de> for Cve<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for Cve<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object of one CVE")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut seen = false;
        while let Some(key) = map.next_key()? {
            match key {
                CveKey::Releases if seen => return Err(A::Error::duplicate_field("releases")),
                CveKey::Releases => {
                    seen = true;
                    map.next_value_seed(States {
                        source: self.source,
                        id: self.id,
                        collectors: &mut *self.collectors,
                    })?;
                }
                CveKey::Other => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        if seen {
            Ok(())
        } else {
            Err(A::Error::missing_field("releases"))
        }
    }
}

/// Reads the states of one CVE by release. The state of an asked release is converted as soon as
/// it is read, and every other one is skipped, so a CVE with many releases takes no memory.
struct States<'a> {
    source: &'a str,
    id: &'a str,
    collectors: &'a mut [Collector],
}

impl<'de> DeserializeSeed<'de> for States<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for States<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object of releases")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(key) = map.next_key::<String>()? {
            // A release that is asked twice has its error already, so at most one is found.
            let asked = self
                .collectors
                .iter_mut()
                .find(|c| !c.is_refused() && is_called(c.release(), &key));
            let Some(collector) = asked else {
                map.next_value::<IgnoredAny>()?;
                continue;
            };
            // As JSON text, so that an error in the state belongs to its release.
            let state: Box<RawValue> = map.next_value()?;
            collector.saw(&key);
            collect(collector, self.source, self.id, &state);
        }
        Ok(())
    }
}

fn is_called(release: &Release, name: &str) -> bool {
    matches!(release.feed, Feed::DebianTracker { key } if key == name)
}

#[derive(Deserialize)]
struct State {
    status: String,
    #[serde(default, deserialize_with = "present")]
    fixed_version: Option<String>,
    #[serde(default, deserialize_with = "present")]
    urgency: Option<String>,
}

fn collect(collector: &mut Collector, source: &str, id: &str, state: &RawValue) {
    // serde also reads a struct from an array, and an array can leave out the last keys.
    let state = if state.get().starts_with('{') {
        serde_json::from_str::<State>(state.get()).map_err(|e| e.to_string())
    } else {
        Err("not an object".to_string())
    };
    match state.and_then(fixed_version) {
        Ok(Some(version)) => collector.add(source, &version, Channel::Free, [id]),
        Ok(None) => {}
        Err(why) => collector.refuse(DataError::invalid(format_args!(
            "the state of {source} {id}: {why}"
        ))),
    }
}

/// The version that fixes the CVE, or `None` when the form leaves the state out.
fn fixed_version(state: State) -> Result<Option<String>, String> {
    if UNFIXED.contains(&state.status.as_str()) {
        return match state.fixed_version {
            Some(version) => Err(format!("{} with the fixed version {version}", state.status)),
            None => Ok(None),
        };
    }
    if state.status != RESOLVED {
        return Err(format!("unknown status {}", state.status));
    }
    let version = state
        .fixed_version
        .ok_or("resolved without a fixed version")?;
    // The release was never affected.
    if version == "0" {
        return Ok(None);
    }
    let urgency = state.urgency.ok_or("a fixed version without an urgency")?;
    Ok((urgency != "unimportant").then(|| without_empty_revision(version)))
}

/// Removes the `-` of an empty revision. The feed has such versions, for example
/// `1:0.23.0+dfsg-`. Debian order reads an empty revision as none, so the fix stays the same. With
/// another `-` in the version, the removal changes the revision, so that version stays malformed.
fn without_empty_revision(mut version: String) -> String {
    if version
        .find('-')
        .is_some_and(|dash| dash + 1 == version.len())
    {
        version.pop();
    }
    version
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::releases;

    #[test]
    fn a_byte_of_the_feed_over_the_limit_is_too_large() {
        let feed = br#"{"alpha": {"CVE-2026-1": {"releases": {"trixie":
            {"status": "resolved", "fixed_version": "1.0", "urgency": "low"}}}}}"#;
        let trixie = [releases::by_id("debian-13").unwrap()];
        let convert = |max| convert_with(&feed[..], &trixie, max, ReleaseLimits::FORM);
        let size = feed.len() as u64;
        convert(size).unwrap()[0].file.as_ref().unwrap();
        for max in [size - 1, 1, 0] {
            let error = convert(max).unwrap_err();
            assert!(matches!(error, DataError::TooLarge(_)), "{error:?}");
        }
    }
}
