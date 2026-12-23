//! The converter of Ubuntu's security notices and CVE records in OSV form.
//!
//! The feed is one tar.xz with a JSON record per file. It is read as a stream that holds one record
//! at a time, because the unpacked archive has about 15 GB.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::io::{self, BufReader, ErrorKind, Read};

use lzma_rust2::XzReader;
use protocol::plan_block::parse_utc;
use serde::Deserialize;
use serde_json::value::RawValue;
use tar::Archive;

use crate::convert::{
    Collector, Converted, Limited, MAX_FEED_BYTES, ReleaseLimits, collectors, over,
};
use crate::form::{Channel, DataError};
use crate::releases::{Feed, Release};

/// The folders of the records. Each has fixes that the other lacks, so both are needed.
const RECORDS: [&str; 2] = ["osv/usn/", "osv/cve/"];
/// The folder of the live-patch notices, which add no version of a package.
const LIVE_PATCHES: &str = "osv/lsn/";
/// The ecosystems of the covered releases that give no entry. FIPS-updates has an equal or higher
/// fix for each source of the first two, and the feed does not say in which channel the fixes of
/// the last two are. Any other ecosystem of a covered release must be in its row of
/// [`crate::releases::RELEASES`].
const LEFT_OUT: [&str; 4] = [
    "Ubuntu:Pro:FIPS:20.04:LTS",
    "Ubuntu:Pro:FIPS-preview:22.04:LTS",
    "Ubuntu:Nvidia-BlueField:22.04:LTS",
    "Ubuntu:Nvidia-BlueField:24.04:LTS",
];
/// The block of a tar. Two blocks of zeros end the archive.
const BLOCK: u64 = 512;

/// The limits of the feed. They are values, so that the tests can use small ones.
#[derive(Clone, Copy)]
struct Limits {
    /// The bytes of the feed as downloaded.
    feed: u64,
    /// The bytes of the unpacked archive.
    unpacked: u64,
    /// The members of the archive, the folders among them.
    members: usize,
    /// The bytes of one record.
    record: u64,
    /// The memory of the xz decoder in KiB.
    decoder_kib: u32,
    release: ReleaseLimits,
}

const LIMITS: Limits = Limits {
    feed: MAX_FEED_BYTES,
    unpacked: 64 * 1024 * 1024 * 1024,
    members: 200_000,
    record: 64 * 1024 * 1024,
    decoder_kib: 256 * 1024,
    release: ReleaseLimits::FORM,
};

/// Converts the feed into the files of the asked releases, in their order.
///
/// An error of the whole feed, such as a cut stream, bad JSON, an unexpected archive member or a
/// feed over a limit, gives no file at all. An error in the data of one release is in that
/// release's [`Converted::file`], and the others convert.
pub fn convert(
    feed: impl Read,
    releases: &[&'static Release],
) -> Result<Vec<Converted>, DataError> {
    convert_with(feed, releases, &LIMITS)
}

fn convert_with(
    feed: impl Read,
    releases: &[&'static Release],
    limits: &Limits,
) -> Result<Vec<Converted>, DataError> {
    let mut collectors = collectors(releases, |release| {
        let Feed::UbuntuOsv { free, pro } = release.feed else {
            return None;
        };
        let names = [&[free], pro].concat();
        Some(Collector::new(release, names, limits.release))
    });
    let (feed_over, unpacked_over) = (Cell::new(false), Cell::new(false));
    let feed = BufReader::new(Limited {
        inner: feed,
        left: limits.feed,
        over: &feed_over,
    });
    // The first `true` makes the decoder read the feed to its end and refuse what is no xz stream.
    let unpacked = Limited {
        inner: XzReader::new_mem_limit(feed, true, limits.decoder_kib),
        left: limits.unpacked,
        over: &unpacked_over,
    };
    let read = read_archive(unpacked, limits, &mut collectors);
    if feed_over.get() {
        return Err(over("the Ubuntu feed", limits.feed));
    }
    if unpacked_over.get() {
        return Err(over("the unpacked Ubuntu feed", limits.unpacked));
    }
    read?;
    Ok(collectors.into_iter().map(Collector::finish).collect())
}

fn read_archive(
    unpacked: impl Read,
    limits: &Limits,
    collectors: &mut [Collector],
) -> Result<(), DataError> {
    let mut archive = Archive::new(unpacked);
    let mut live = [false; RECORDS.len()];
    let mut bytes = Vec::new();
    // Raw members: the extensions for long names, attributes and sparse files stay members of
    // their own type, which are refused below.
    let members = archive.entries().map_err(unreadable)?.raw(true);
    for (count, member) in members.enumerate() {
        let mut member = member.map_err(unreadable)?;
        if count >= limits.members {
            return Err(DataError::too_large(format_args!(
                "the Ubuntu feed has more than {} members",
                limits.members
            )));
        }
        let path = String::from_utf8_lossy(&member.path_bytes()).into_owned();
        let kind = member.header().entry_type();
        if kind.is_dir() && member.size() != 0 {
            return Err(DataError::invalid(format_args!(
                "the Ubuntu feed has a folder with data: {path}"
            )));
        }
        if kind.is_dir() || (kind.is_file() && path.starts_with(LIVE_PATCHES)) {
            continue;
        }
        let folder = RECORDS.iter().position(|folder| path.starts_with(folder));
        let Some(folder) = folder.filter(|_| kind.is_file()) else {
            return Err(DataError::invalid(format_args!(
                "the Ubuntu feed has an unexpected member of type {kind:?}: {path}"
            )));
        };
        let size = member.size();
        if size > limits.record {
            return Err(over(path, limits.record));
        }
        bytes.clear();
        // The reader ends at the size of the header, or before it when the archive is cut.
        let read = member.read_to_end(&mut bytes).map_err(unreadable)?;
        if read as u64 != size {
            return Err(DataError::invalid(format_args!(
                "the Ubuntu feed: {path} is cut"
            )));
        }
        let record: Record = serde_json::from_slice(&bytes)
            .map_err(|e| DataError::invalid(format_args!("{path}: {e}")))?;
        if let Some(time) = &record.withdrawn {
            if !valid_time(time) {
                return Err(DataError::invalid(format_args!(
                    "{path}: bad withdrawn time {time}"
                )));
            }
            continue;
        }
        live[folder] = true;
        collect(&record, collectors);
    }
    check_end(archive.into_inner())?;
    match live.iter().position(|live| !live) {
        Some(folder) => Err(DataError::missing(format_args!(
            "the Ubuntu feed has no live record in {}",
            RECORDS[folder]
        ))),
        None => Ok(()),
    }
}

/// Checks the end of the archive. The iterator of `tar` stops without an error at the first block
/// of zeros, and also at the end of a stream that has none. So the second block has to follow, and
/// then only zeros. Reading to the end also makes the decoder check its last checksums.
fn check_end(rest: impl Read) -> Result<(), DataError> {
    let mut zeros = 0;
    for byte in BufReader::new(rest).bytes() {
        if byte.map_err(unreadable)? != 0 {
            return Err(DataError::invalid("the Ubuntu feed has data after its end"));
        }
        zeros += 1;
    }
    if zeros < BLOCK {
        return Err(DataError::invalid("the Ubuntu feed has no end marker"));
    }
    Ok(())
}

/// Whether a text is a UTC time in the form of OSV: `YYYY-MM-DDTHH:MM:SSZ`, with or without a
/// fraction of the second.
fn valid_time(time: &str) -> bool {
    match time.split_once('.') {
        None => parse_utc(time).is_ok(),
        Some((seconds, fraction)) => {
            parse_utc(&format!("{seconds}Z")).is_ok()
                && fraction.strip_suffix('Z').is_some_and(|digits| {
                    !digits.is_empty() && digits.bytes().all(|c| c.is_ascii_digit())
                })
        }
    }
}

fn unreadable(error: io::Error) -> DataError {
    let message = format!("the Ubuntu feed: {error}");
    // The decoder's word for a stream that needs more memory than its limit.
    if error.kind() == ErrorKind::OutOfMemory {
        DataError::too_large(message)
    } else {
        DataError::invalid(message)
    }
}

/// A record in OSV form, with the keys that the converter reads.
#[derive(Deserialize)]
struct Record<'a> {
    id: String,
    /// The time from which the publisher no longer states the record.
    withdrawn: Option<String>,
    /// The ids of the CVEs that a notice fixes.
    #[serde(default)]
    upstream: Vec<String>,
    #[serde(borrow)]
    affected: Vec<Affected<'a>>,
}

#[derive(Deserialize)]
struct Affected<'a> {
    package: Package,
    /// As JSON text. It is read only for an ecosystem of an asked release, so an error in it
    /// belongs to that release.
    #[serde(borrow)]
    ranges: Option<&'a RawValue>,
}

#[derive(Deserialize)]
struct Package {
    name: String,
    ecosystem: String,
}

#[derive(Deserialize)]
struct Range {
    #[serde(rename = "type")]
    kind: String,
    events: Vec<Event>,
}

/// An object with exactly one of the two keys and a string.
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Event {
    /// Always `0` in the feed. Ignoring another value can add a finding and never hide one.
    Introduced(#[expect(dead_code, reason = "only its type is checked")] String),
    Fixed(String),
}

fn collect(record: &Record, collectors: &mut [Collector]) {
    let ids: BTreeSet<&str> = [&record.id]
        .into_iter()
        .chain(&record.upstream)
        .map(|id| id.strip_prefix("UBUNTU-").unwrap_or(id))
        .collect();
    for affected in &record.affected {
        let Package { name, ecosystem } = &affected.package;
        for collector in collectors.iter_mut().filter(|c| !c.is_refused()) {
            let Some(channel) = channel(collector.release(), ecosystem) else {
                continue;
            };
            let fixed = channel.and_then(|channel| {
                let versions = fixed_versions(affected.ranges)
                    .map_err(|why| format!("the ranges of {name}: {why}"))?;
                Ok((channel, versions))
            });
            match fixed {
                Ok((channel, versions)) => {
                    collector.saw(ecosystem);
                    for version in &versions {
                        collector.add(name, version, channel, ids.iter().copied());
                    }
                }
                Err(why) => {
                    collector.refuse(DataError::invalid(format_args!("{}: {why}", record.id)))
                }
            }
        }
    }
}

/// The channel of an ecosystem for a release, or `None` when it adds nothing to the release. An
/// ecosystem that names the version of the release and that Seawall does not know is an error: it
/// can hold fixes that no other ecosystem has.
fn channel(release: &Release, ecosystem: &str) -> Option<Result<Channel, String>> {
    let Feed::UbuntuOsv { free, pro } = release.feed else {
        return None;
    };
    if ecosystem == free {
        return Some(Ok(Channel::Free));
    }
    if pro.contains(&ecosystem) {
        return Some(Ok(Channel::UbuntuPro));
    }
    let version = release.id.strip_prefix("ubuntu-")?;
    let unknown = !LEFT_OUT.contains(&ecosystem) && ecosystem.split(':').any(|p| p == version);
    unknown.then(|| Err(format!("unknown ecosystem {ecosystem}")))
}

fn fixed_versions(ranges: Option<&RawValue>) -> Result<Vec<String>, String> {
    let ranges = ranges.ok_or("none")?;
    let ranges: Vec<Range> = serde_json::from_str(ranges.get()).map_err(|e| e.to_string())?;
    if ranges.is_empty() {
        return Err("none".to_string());
    }
    let mut versions = Vec::new();
    for range in ranges {
        if range.kind != "ECOSYSTEM" {
            return Err(format!("unknown type {}", range.kind));
        }
        if range.events.is_empty() {
            return Err("no event".to_string());
        }
        versions.extend(range.events.into_iter().filter_map(|event| match event {
            Event::Introduced(_) => None,
            Event::Fixed(version) => Some(version),
        }));
    }
    Ok(versions)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use lzma_rust2::{XzOptions, XzWriter};

    use super::*;
    use crate::releases;

    /// A tar of two members, which is all that the converter needs to read to the end.
    fn tar() -> Vec<u8> {
        let mut tar = tar::Builder::new(Vec::new());
        for path in ["osv/cve/a.json", "osv/usn/b.json"] {
            let record = br#"{"id": "USN-1-1", "affected": []}"#;
            let mut header = tar::Header::new_gnu();
            header.set_size(record.len() as u64);
            tar.append_data(&mut header, path, &record[..]).unwrap();
        }
        tar.into_inner().unwrap()
    }

    /// A small archive can hold many repeats of one fix, and each looks up every id of its record.
    /// None of them adds an entry, an id or text.
    #[test]
    fn repeats_of_a_fix_in_one_record_have_a_limit() {
        let fixes = vec![r#"{"fixed": "1.0"}"#; 100].join(",");
        let text = format!(
            r#"{{"id": "USN-1-1", "upstream": ["CVE-1-1"], "affected": [{{
                "package": {{"ecosystem": "Ubuntu:20.04:LTS", "name": "alpha"}},
                "ranges": [{{"type": "ECOSYSTEM", "events": [{fixes}]}}]}}]}}"#
        );
        let record: Record = serde_json::from_str(&text).unwrap();
        let focal = releases::by_id("ubuntu-20.04").unwrap();
        // 5 + 3 + 7 + 7 bytes for each repeat.
        for (added, fits) in [(2200, true), (2199, false)] {
            let limits = ReleaseLimits {
                added,
                ..ReleaseLimits::FORM
            };
            let mut one = [Collector::new(focal, Vec::new(), limits)];
            collect(&record, &mut one);
            let [one] = one;
            match one.finish().file {
                Ok(file) => assert!(fits && file.entries.len() == 1),
                Err(error) => assert!(!fits && matches!(error, DataError::TooLarge(_))),
            }
        }
    }

    #[test]
    fn a_feed_over_a_limit_is_too_large() {
        let tar = tar();
        let mut writer = XzWriter::new(Vec::new(), XzOptions::with_preset(0)).unwrap();
        writer.write_all(&tar).unwrap();
        let feed = writer.finish().unwrap();
        let (feed_bytes, unpacked) = (feed.len() as u64, tar.len() as u64);
        let focal = [releases::by_id("ubuntu-20.04").unwrap()];

        let at_the_limits = Limits {
            feed: feed_bytes,
            unpacked,
            members: 2,
            record: 33,
            ..LIMITS
        };
        convert_with(&feed[..], &focal, &at_the_limits).unwrap();
        for (what, limits) in [
            (
                "the Ubuntu feed has more than",
                Limits {
                    feed: feed_bytes - 1,
                    ..LIMITS
                },
            ),
            (
                "the unpacked Ubuntu feed has more than",
                Limits {
                    unpacked: unpacked - 1,
                    ..LIMITS
                },
            ),
            (
                "more than 1 members",
                Limits {
                    members: 1,
                    ..LIMITS
                },
            ),
            (
                "osv/cve/a.json has more than 32 bytes",
                Limits {
                    record: 32,
                    ..LIMITS
                },
            ),
            (
                "memory",
                Limits {
                    decoder_kib: 16,
                    ..LIMITS
                },
            ),
        ] {
            let error = convert_with(&feed[..], &focal, &limits).unwrap_err();
            assert!(matches!(error, DataError::TooLarge(_)), "{error:?}");
            assert!(error.to_string().contains(what), "{error}");
        }
    }
}
