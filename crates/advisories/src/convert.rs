//! What the converters of both feeds share: the result, the limits, and the collector of the
//! fixes of one release.

use std::cell::Cell;
use std::collections::hash_map::Entry as MapEntry;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::io::{self, ErrorKind, Read, Write};

use protocol::debver::{compare_debian_versions, valid_debian_version};
use serde::{Deserialize, Deserializer};

use crate::form::{
    Channel, DataError, Entry, FORM_VERSION, MAX_ENTRIES, MAX_IDS, MAX_RELEASE_FILE_BYTES,
    ReleaseFile, valid_id,
};
use crate::releases::Release;

/// The most bytes of a feed as the publisher sends it.
pub(crate) const MAX_FEED_BYTES: u64 = 512 * 1024 * 1024;

/// The bytes that a stored fix takes beside its text: its place in the map, the set of its ids and
/// the allocations of its two strings. An estimate from above for a 64-bit system.
const FIX_OVERHEAD: usize = 512;
/// The bytes that a stored id takes beside its text: its place in the set and its allocation.
const ID_OVERHEAD: usize = 80;

/// What a feed gives for one release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Converted {
    pub release: &'static Release,
    /// The checked file of the release, or why the feed has no complete data for it.
    pub file: Result<ReleaseFile, DataError>,
}

/// The limits of one release. They are values, so that the tests can use small ones.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ReleaseLimits {
    pub entries: usize,
    /// The advisory ids of one entry.
    pub ids: usize,
    /// The bytes of memory for the stored fixes and their ids: their text, and a fixed overhead
    /// for each, so that short ids count for what they take.
    pub memory: usize,
    /// The bytes of the sources, versions and ids of every added fix, repeats counted. It bounds
    /// the time: a repeat takes work and adds nothing to the other limits.
    pub added: usize,
    /// The bytes of the finished file as compact JSON.
    pub file: usize,
}

impl ReleaseLimits {
    pub const FORM: Self = Self {
        entries: MAX_ENTRIES,
        ids: MAX_IDS,
        memory: 128 * 1024 * 1024,
        added: 256 * 1024 * 1024,
        file: MAX_RELEASE_FILE_BYTES,
    };
}

/// The fixes of one release while a feed is read. After the first error, the release keeps only
/// that error, so a file never lacks a part of its data in silence.
pub(crate) struct Collector {
    release: &'static Release,
    limits: ReleaseLimits,
    /// The names of the release that the feed has not used yet.
    unseen: Vec<&'static str>,
    fixes: HashMap<Fix, BTreeSet<String>>,
    memory: usize,
    added: usize,
    error: Option<DataError>,
}

/// A fixed version, in the spelling of the feed.
#[derive(PartialEq, Eq, Hash)]
struct Fix {
    source: String,
    version: String,
    channel: Channel,
}

impl Collector {
    /// A collector for a release that the feed calls by every one of `names`.
    pub fn new(release: &'static Release, names: Vec<&'static str>, limits: ReleaseLimits) -> Self {
        Self {
            release,
            limits,
            unseen: names,
            fixes: HashMap::new(),
            memory: 0,
            added: 0,
            error: None,
        }
    }

    pub fn release(&self) -> &'static Release {
        self.release
    }

    /// Notes that the feed uses a name of the release.
    pub fn saw(&mut self, name: &str) {
        self.unseen.retain(|unseen| *unseen != name);
    }

    /// Whether the release has its error. Nothing that follows in the feed changes the answer, so
    /// a converter skips it. An error quotes the feed, and to write one per entry takes too long.
    pub fn is_refused(&self) -> bool {
        self.error.is_some()
    }

    /// Refuses the release. The first error stays.
    pub fn refuse(&mut self, error: DataError) {
        self.error.get_or_insert(error);
        self.fixes = HashMap::new();
    }

    /// Adds a fix. The source is checked in [`Collector::finish`]. The version is checked here,
    /// because only valid versions have an order, and each id before it is stored.
    pub fn add<'a>(
        &mut self,
        source: &str,
        version: &str,
        channel: Channel,
        ids: impl IntoIterator<Item = &'a str>,
    ) {
        if self.is_refused() {
            return;
        }
        if let Err(error) = self.try_add(source, version, channel, ids) {
            self.refuse(error);
        }
    }

    fn try_add<'a>(
        &mut self,
        source: &str,
        version: &str,
        channel: Channel,
        ids: impl IntoIterator<Item = &'a str>,
    ) -> Result<(), DataError> {
        if !valid_debian_version(version) {
            return Err(DataError::invalid(format_args!(
                "bad version of {source}: {version}"
            )));
        }
        let (limits, release) = (self.limits, self.release.id);
        let mut count = |bytes: usize| {
            self.added += bytes;
            if self.added > limits.added {
                return Err(DataError::too_large(format_args!(
                    "the feed adds more than {} bytes to {release}, repeats counted",
                    limits.added
                )));
            }
            Ok(())
        };
        // Called before a fix or an id is stored, so that nothing over the limit is.
        let mut reserve = |bytes: usize| {
            self.memory += bytes;
            if self.memory > limits.memory {
                return Err(DataError::too_large(format_args!(
                    "the fixes of {release} need more than {} bytes of memory",
                    limits.memory
                )));
            }
            Ok(())
        };
        count(source.len() + version.len())?;
        let fix = Fix {
            source: source.to_string(),
            version: version.to_string(),
            channel,
        };
        let stored = self.fixes.len();
        let known = match self.fixes.entry(fix) {
            MapEntry::Occupied(known) => known.into_mut(),
            MapEntry::Vacant(new) => {
                if stored >= limits.entries {
                    return Err(DataError::too_large(format_args!(
                        "{release} has more than {} fixes",
                        limits.entries
                    )));
                }
                reserve(source.len() + version.len() + FIX_OVERHEAD)?;
                new.insert(BTreeSet::new())
            }
        };
        for id in ids {
            count(id.len())?;
            if known.contains(id) {
                continue;
            }
            if !valid_id(id) {
                return Err(DataError::invalid(format_args!(
                    "bad advisory id of {source} {version}: {id}"
                )));
            }
            if known.len() >= limits.ids {
                return Err(DataError::too_large(format_args!(
                    "{source} {version} has more than {} advisory ids",
                    limits.ids
                )));
            }
            reserve(id.len() + ID_OVERHEAD)?;
            known.insert(id.to_string());
        }
        Ok(())
    }

    /// The file of the release, which passes every rule of the form.
    pub fn finish(self) -> Converted {
        let release = self.release;
        Converted {
            release,
            file: self.file(),
        }
    }

    fn file(self) -> Result<ReleaseFile, DataError> {
        if let Some(error) = self.error {
            return Err(error);
        }
        if let Some(name) = self.unseen.first() {
            return Err(DataError::missing(format_args!(
                "the feed has no data of {name} for {}",
                self.release.id
            )));
        }
        let mut fixes: Vec<_> = self.fixes.into_iter().collect();
        // The last two keys put the spelling that stays first: the shortest one.
        fixes.sort_by(|(a, _), (b, _)| {
            a.source
                .cmp(&b.source)
                .then_with(|| compare_debian_versions(&b.version, &a.version))
                .then_with(|| (a.channel as u8).cmp(&(b.channel as u8)))
                .then_with(|| a.version.len().cmp(&b.version.len()))
                .then_with(|| a.version.cmp(&b.version))
        });
        fixes.dedup_by(|(next, next_ids), (first, ids)| {
            let same = next.source == first.source
                && next.channel == first.channel
                && compare_debian_versions(&next.version, &first.version).is_eq();
            if same {
                ids.append(next_ids);
            }
            same
        });
        let file = ReleaseFile {
            form_version: FORM_VERSION,
            release: self.release.id.to_string(),
            entries: fixes
                .into_iter()
                .map(|(fix, ids)| Entry {
                    source: fix.source,
                    version: fix.version,
                    channel: fix.channel,
                    ids: ids.into_iter().collect(),
                })
                .collect(),
        };
        file.check()?;
        let size = Capacity(self.limits.file);
        serde_json::to_writer(size, &file).map_err(|_| {
            DataError::too_large(format_args!(
                "the file of {} has more than {} bytes",
                self.release.id, self.limits.file
            ))
        })?;
        Ok(file)
    }
}

/// One collector for each asked release, in order. A release that `collector` gives none for is of
/// the other distribution. It is refused, and so is a release that is asked again.
pub(crate) fn collectors(
    releases: &[&'static Release],
    collector: impl Fn(&'static Release) -> Option<Collector>,
) -> Vec<Collector> {
    let mut asked = HashSet::new();
    releases
        .iter()
        .map(|&release| {
            let refused = |why: &str| {
                let mut refused = Collector::new(release, Vec::new(), ReleaseLimits::FORM);
                refused.refuse(DataError::invalid(format_args!("{} {why}", release.id)));
                refused
            };
            if !asked.insert(release.id) {
                return refused("is asked twice");
            }
            collector(release).unwrap_or_else(|| refused("is not a release of this feed"))
        })
        .collect()
}

/// A writer that keeps nothing and refuses the byte after its capacity.
struct Capacity(usize);

impl Write for Capacity {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .checked_sub(bytes.len())
            .ok_or_else(|| io::Error::other("over the limit"))?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A reader that fails after `left` bytes and then sets `over`. The libraries between this reader
/// and the converter can wrap or replace its error, and the flag still tells what happened.
///
/// An interrupted read is tried again here, because not every library does that.
pub(crate) struct Limited<'a, R> {
    pub inner: R,
    pub left: u64,
    pub over: &'a Cell<bool>,
}

impl<R: Read> Read for Limited<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = loop {
            match self.inner.read(buffer) {
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                result => break result?,
            }
        };
        match self.left.checked_sub(read as u64) {
            Some(left) => {
                self.left = left;
                Ok(read)
            }
            None => {
                self.over.set(true);
                Err(io::Error::other("over the limit"))
            }
        }
    }
}

/// The error of a feed, or of a part of it, that is over a limit of bytes.
pub(crate) fn over(what: impl fmt::Display, limit: u64) -> DataError {
    DataError::too_large(format_args!("{what} has more than {limit} bytes"))
}

/// Reads the value of a key that can be absent and cannot be `null`. A plain `Option` reads a
/// `null` as an absent key.
pub(crate) fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::releases;

    fn collector(limits: ReleaseLimits) -> Collector {
        Collector::new(releases::by_id("debian-13").unwrap(), Vec::new(), limits)
    }

    #[track_caller]
    fn too_large(collector: Collector) {
        let file = collector.finish().file;
        assert!(matches!(file, Err(DataError::TooLarge(_))), "{file:?}");
    }

    #[test]
    fn a_fix_over_the_limit_is_too_large() {
        let limits = ReleaseLimits {
            entries: 2,
            ..ReleaseLimits::FORM
        };
        let mut two = collector(limits);
        for version in ["1.0", "1.1", "1.0"] {
            two.add("alpha", version, Channel::Free, ["CVE-2026-1"]);
        }
        let mut three = collector(limits);
        for version in ["1.0", "1.1", "1.2"] {
            three.add("alpha", version, Channel::Free, ["CVE-2026-1"]);
        }
        assert_eq!(two.finish().file.unwrap().entries.len(), 2);
        too_large(three);
    }

    #[test]
    fn an_id_over_the_limit_is_too_large() {
        let limits = ReleaseLimits {
            ids: 2,
            ..ReleaseLimits::FORM
        };
        let mut two = collector(limits);
        two.add("alpha", "1.0", Channel::Free, ["CVE-2026-1", "CVE-2026-2"]);
        two.add("alpha", "1.0", Channel::Free, ["CVE-2026-1"]);
        assert_eq!(two.finish().file.unwrap().entries[0].ids.len(), 2);
        let mut three = collector(limits);
        three.add("alpha", "1.0", Channel::Free, ["CVE-2026-1", "CVE-2026-2"]);
        three.add("alpha", "1.0", Channel::Free, ["CVE-2026-3"]);
        too_large(three);
    }

    /// The memory of the fix `alpha 1.0` with the id `CVE-2026-1`.
    const ONE: usize = 5 + 3 + FIX_OVERHEAD + 10 + ID_OVERHEAD;

    #[test]
    fn a_byte_of_memory_over_the_limit_is_too_large() {
        for (memory, fits) in [(ONE, true), (ONE - 1, false)] {
            let mut one = collector(ReleaseLimits {
                memory,
                ..ReleaseLimits::FORM
            });
            one.add("alpha", "1.0", Channel::Free, ["CVE-2026-1"]);
            one.add("alpha", "1.0", Channel::Free, ["CVE-2026-1"]);
            if fits {
                one.finish().file.unwrap();
            } else {
                too_large(one);
            }
        }
    }

    /// Short ids have little text and take much more memory than that.
    #[test]
    fn a_short_id_counts_for_more_than_its_text() {
        let ids: Vec<String> = (0..1000).map(|n| format!("AB-{n}")).collect();
        let mut one = collector(ReleaseLimits {
            memory: 64 * 1024,
            ..ReleaseLimits::FORM
        });
        one.add(
            "alpha",
            "1.0",
            Channel::Free,
            ids.iter().map(String::as_str),
        );
        assert!(ids.iter().map(String::len).sum::<usize>() < 8 * 1024);
        too_large(one);
    }

    #[test]
    fn a_malformed_id_is_refused_before_it_is_stored() {
        // With no room for an id, a stored one gives `TooLarge`.
        let mut one = collector(ReleaseLimits {
            memory: 5 + 3 + FIX_OVERHEAD,
            ..ReleaseLimits::FORM
        });
        one.add("alpha", "1.0", Channel::Free, ["1"]);
        let file = one.finish().file;
        assert!(matches!(file, Err(DataError::Invalid(_))), "{file:?}");
    }

    #[test]
    fn a_repeat_counts_for_the_limit_of_added_bytes() {
        // Two times 5 + 3 + 10 bytes, of which the second 18 take no memory.
        for (added, fits) in [(36, true), (35, false)] {
            let mut one = collector(ReleaseLimits {
                memory: ONE,
                added,
                ..ReleaseLimits::FORM
            });
            one.add("alpha", "1.0", Channel::Free, ["CVE-2026-1"]);
            one.add("alpha", "1.0", Channel::Free, ["CVE-2026-1"]);
            assert_eq!(one.is_refused(), !fits);
            if fits {
                one.finish().file.unwrap();
            } else {
                too_large(one);
            }
        }
    }

    #[test]
    fn a_byte_of_the_file_over_the_limit_is_too_large() {
        let convert = |file: usize| {
            let mut one = collector(ReleaseLimits {
                memory: ONE,
                file,
                ..ReleaseLimits::FORM
            });
            one.add("alpha", "1.0", Channel::Free, ["CVE-2026-1"]);
            one
        };
        let file = convert(MAX_RELEASE_FILE_BYTES).finish().file.unwrap();
        let size = serde_json::to_vec(&file).unwrap().len();
        assert_eq!(convert(size).finish().file, Ok(file));
        too_large(convert(size - 1));
    }

    #[test]
    fn a_reader_stops_at_its_limit() {
        for (left, fits) in [(5, true), (4, false)] {
            let over = Cell::new(false);
            let mut reader = Limited {
                inner: &b"alpha"[..],
                left,
                over: &over,
            };
            let read = reader.read_to_end(&mut Vec::new());
            assert_eq!((read.is_ok(), over.get()), (fits, !fits));
        }
    }
}
