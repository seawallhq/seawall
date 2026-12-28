//! Seawall's own form of a feed: one file per release, and `meta.json` for all of them.
//!
//! A release file has one of two form versions: 1 by source package, for Debian and Ubuntu, and 2
//! by binary RPM package ([`crate::rpm`]). [`AdvisoryFile`] reads both.
//!
//! Another program writes these files, so every rule of the form is checked here, and every
//! refusal is a [`DataError`] with the reason that the record uses.

use std::collections::BTreeMap;
use std::fmt;
use std::net::Ipv6Addr;

use protocol::debver::{compare_debian_versions, valid_debian_version};
use protocol::plan_block::parse_utc;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::releases::{self, Feed, Release};
use crate::rpm::RpmFile;

/// The version of the form of `meta.json` and of a release file by source package.
pub const FORM_VERSION: u32 = 1;
/// The version of the form of a release file by binary RPM package.
pub const RPM_FORM_VERSION: u32 = 2;
/// The most bytes of a release file.
pub const MAX_RELEASE_FILE_BYTES: usize = 64 * 1024 * 1024;
/// The most bytes of `meta.json`.
pub const MAX_META_BYTES: usize = 64 * 1024;
/// The most entries of a release file.
pub const MAX_ENTRIES: usize = 200_000;
/// The most advisory ids of an entry. One kernel upload can fix thousands of CVEs.
pub const MAX_IDS: usize = 10_000;

/// The most bytes of a feed's URL.
const MAX_URL_BYTES: usize = 512;
/// The most characters of an error message.
const MAX_MESSAGE_CHARS: usize = 200;

/// The archive that has a fix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Channel {
    /// The distribution's free archive.
    Free,
    /// Only an archive of Ubuntu Pro.
    UbuntuPro,
    /// Only the paid extended support of Debian (ELTS).
    DebianElts,
}

/// One fixed version of one source package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub source: String,
    pub version: String,
    pub channel: Channel,
    /// The advisories that the version fixes, such as CVE, DSA or USN numbers.
    pub ids: Vec<String>,
}

/// The fixes of one release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseFile {
    pub form_version: u32,
    /// The id of the release.
    pub release: String,
    pub entries: Vec<Entry>,
}

/// A release file of either form version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdvisoryFile {
    Source(ReleaseFile),
    Rpm(RpmFile),
}

/// `meta.json`: where the files of one generation come from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Meta {
    pub form_version: u32,
    /// The name of the generation, its creation time as `YYYYMMDDTHHMMSSZ`.
    pub generation: String,
    /// By release id.
    pub releases: BTreeMap<String, ReleaseMeta>,
}

/// Where the file of one release comes from. Every time is `YYYY-MM-DDTHH:MM:SSZ`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseMeta {
    pub url: String,
    pub fetch_time: String,
    /// The time that the feed states for itself. It can be absent or `null` when the feed states
    /// none, and `data_time` is then `fetch_time`.
    pub feed_time: Option<String>,
    /// The earlier of `fetch_time` and `feed_time`.
    pub data_time: String,
    pub download_sha256: String,
    /// The SHA-256 of the release file. This crate checks its form only: the program that reads
    /// the file compares it.
    pub file_sha256: String,
    /// The number of entries of the release file.
    pub entries: u32,
}

/// Why advisory data cannot answer. The message is one line of at most 200 printable ASCII
/// characters, also when the data holds something else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataError {
    /// There is no data.
    Missing(String),
    /// The data is too old, or dated in the future.
    Stale(String),
    /// The data is over a limit.
    TooLarge(String),
    /// The data has another version of the form.
    UnknownForm(String),
    /// The data, or a version to compare with it, breaks a rule of the form.
    Invalid(String),
}

impl DataError {
    /// The reason in the words of the record.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Missing(_) => "no_advisory_data",
            Self::Stale(_) => "advisory_data_stale",
            Self::TooLarge(_) | Self::UnknownForm(_) | Self::Invalid(_) => "advisory_parse_failed",
        }
    }

    pub(crate) fn missing(message: impl fmt::Display) -> Self {
        Self::Missing(bounded(message))
    }

    pub(crate) fn stale(message: impl fmt::Display) -> Self {
        Self::Stale(bounded(message))
    }

    pub(crate) fn too_large(message: impl fmt::Display) -> Self {
        Self::TooLarge(bounded(message))
    }

    pub(crate) fn unknown_form(message: impl fmt::Display) -> Self {
        Self::UnknownForm(bounded(message))
    }

    pub(crate) fn invalid(message: impl fmt::Display) -> Self {
        Self::Invalid(bounded(message))
    }
}

impl fmt::Display for DataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(message)
            | Self::Stale(message)
            | Self::TooLarge(message)
            | Self::UnknownForm(message)
            | Self::Invalid(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for DataError {}

/// A message as one line of at most [`MAX_MESSAGE_CHARS`] printable ASCII characters. The text
/// can quote the data, such as an unknown key, so it can hold anything of any length.
pub fn bounded(message: impl fmt::Display) -> String {
    let text = message.to_string();
    let mut line = String::new();
    for c in text.chars() {
        let printable = c == ' ' || c.is_ascii_graphic();
        let shown = if printable {
            c.to_string()
        } else {
            c.escape_default().to_string()
        };
        if line.len() + shown.len() > MAX_MESSAGE_CHARS {
            break;
        }
        line.push_str(&shown);
    }
    line
}

impl From<ReleaseFile> for AdvisoryFile {
    fn from(file: ReleaseFile) -> Self {
        Self::Source(file)
    }
}

impl From<RpmFile> for AdvisoryFile {
    fn from(file: RpmFile) -> Self {
        Self::Rpm(file)
    }
}

impl AdvisoryFile {
    /// Reads a release file of either form version and checks every rule of its form.
    pub fn parse(bytes: &[u8]) -> Result<Self, DataError> {
        const NAME: &str = "release file";
        let known = [FORM_VERSION, RPM_FORM_VERSION];
        let file = if read_version(bytes, NAME, MAX_RELEASE_FILE_BYTES, &known)? == FORM_VERSION {
            Self::Source(read_json(bytes, NAME)?)
        } else {
            Self::Rpm(read_json(bytes, NAME)?)
        };
        file.check()?;
        Ok(file)
    }

    /// Checks every rule of the form and gives the release of the file.
    pub(crate) fn check(&self) -> Result<&'static Release, DataError> {
        match self {
            Self::Source(file) => file.check(),
            Self::Rpm(file) => file.check(),
        }
    }

    /// The id of the release.
    pub fn release(&self) -> &str {
        match self {
            Self::Source(file) => &file.release,
            Self::Rpm(file) => &file.release,
        }
    }

    /// The number of entries.
    pub fn entries(&self) -> usize {
        match self {
            Self::Source(file) => file.entries.len(),
            Self::Rpm(file) => file.entries.len(),
        }
    }
}

impl ReleaseFile {
    /// Reads a release file by source package and checks every rule of the form.
    pub fn parse(bytes: &[u8]) -> Result<Self, DataError> {
        let file: Self = read(bytes, "release file", MAX_RELEASE_FILE_BYTES)?;
        file.check()?;
        Ok(file)
    }

    /// Checks every rule of the form and gives the release of the file.
    pub(crate) fn check(&self) -> Result<&'static Release, DataError> {
        check_form_version(self.form_version.into(), &[FORM_VERSION])?;
        let release = release_of_file(&self.release)?;
        // The versions of this form are compared in Debian order.
        if release.feed == Feed::Rpm {
            return Err(DataError::invalid(format_args!(
                "the file of {} is by source package, and its data is by RPM package",
                release.id
            )));
        }
        check_entry_count(release, self.entries.len())?;
        for entry in &self.entries {
            entry.check(release)?;
        }
        // Two spellings of one version, such as `1.0-1` and `0:1.0-1`, are one fix.
        let order = |a: &Entry, b: &Entry| {
            a.source
                .cmp(&b.source)
                .then_with(|| (a.channel as u8).cmp(&(b.channel as u8)))
                .then_with(|| compare_debian_versions(&a.version, &b.version))
        };
        let mut sorted: Vec<&Entry> = self.entries.iter().collect();
        sorted.sort_by(|a, b| order(a, b));
        match sorted.windows(2).find(|w| order(w[0], w[1]).is_eq()) {
            Some(twice) => Err(DataError::invalid(format_args!(
                "{} has the versions {} and {} in one channel, and they are equal",
                twice[0].source, twice[0].version, twice[1].version
            ))),
            None => Ok(release),
        }
    }
}

impl Entry {
    fn check(&self, release: &Release) -> Result<(), DataError> {
        if !valid_source(&self.source) {
            return Err(DataError::invalid(format_args!(
                "bad source name {}",
                self.source
            )));
        }
        if !valid_debian_version(&self.version) {
            return Err(DataError::invalid(format_args!(
                "bad version of {}: {}",
                self.source, self.version
            )));
        }
        let channel_fits = match self.channel {
            Channel::Free => true,
            Channel::UbuntuPro => matches!(release.feed, Feed::UbuntuOsv { .. }),
            Channel::DebianElts => matches!(release.feed, Feed::DebianTracker { .. }),
        };
        if !channel_fits {
            return Err(DataError::invalid(format_args!(
                "{} {} has a channel that {} does not have",
                self.source, self.version, release.id
            )));
        }
        check_ids(&self.source, &self.version, &self.ids)
    }
}

/// The release that a release file names.
pub(crate) fn release_of_file(id: &str) -> Result<&'static Release, DataError> {
    releases::by_id(id).ok_or_else(|| DataError::invalid(format_args!("unknown release {id}")))
}

/// Checks the number of entries of a release file.
pub(crate) fn check_entry_count(release: &Release, entries: usize) -> Result<(), DataError> {
    if entries == 0 {
        return Err(DataError::missing(format_args!(
            "the file of {} has no entry",
            release.id
        )));
    }
    if entries > MAX_ENTRIES {
        return Err(DataError::too_large(format_args!(
            "the file of {} has {entries} entries, more than {MAX_ENTRIES}",
            release.id
        )));
    }
    Ok(())
}

/// Checks the advisory ids of the entry of a package and a version.
pub(crate) fn check_ids(package: &str, version: &str, ids: &[String]) -> Result<(), DataError> {
    if ids.is_empty() {
        return Err(DataError::invalid(format_args!(
            "{package} {version} has no advisory id"
        )));
    }
    if ids.len() > MAX_IDS {
        return Err(DataError::too_large(format_args!(
            "{package} {version} has {} advisory ids, more than {MAX_IDS}",
            ids.len()
        )));
    }
    match ids.iter().find(|id| !valid_id(id)) {
        Some(id) => Err(DataError::invalid(format_args!(
            "bad advisory id of {package} {version}: {id}"
        ))),
        None => Ok(()),
    }
}

impl Meta {
    /// Reads `meta.json` and checks every rule of the form.
    pub fn parse(bytes: &[u8]) -> Result<Self, DataError> {
        let meta: Self = read(bytes, "meta.json", MAX_META_BYTES)?;
        if !valid_generation(&meta.generation) {
            return Err(DataError::invalid(format_args!(
                "bad generation {}",
                meta.generation
            )));
        }
        if meta.releases.is_empty() {
            return Err(DataError::missing("meta.json lists no release"));
        }
        for (id, release) in &meta.releases {
            if releases::by_id(id).is_none() {
                return Err(DataError::invalid(format_args!("unknown release {id}")));
            }
            release.check(id)?;
        }
        Ok(meta)
    }
}

impl ReleaseMeta {
    /// Checks every rule of the form for the release `id`.
    pub(crate) fn check(&self, id: &str) -> Result<(), DataError> {
        check_url(&self.url)
            .map_err(|why| DataError::invalid(format_args!("the url of {id} {why}")))?;
        let fetch_time = time(id, "fetch_time", &self.fetch_time)?;
        let earlier = match &self.feed_time {
            Some(feed_time) => fetch_time.min(time(id, "feed_time", feed_time)?),
            None => fetch_time,
        };
        if self.data_time(id)? != earlier {
            return Err(DataError::invalid(format_args!(
                "the data_time of {id} is not the earlier of its fetch_time and feed_time"
            )));
        }
        for (key, value) in [
            ("download_sha256", &self.download_sha256),
            ("file_sha256", &self.file_sha256),
        ] {
            if !valid_sha256(value) {
                return Err(DataError::invalid(format_args!("bad {key} of {id}")));
            }
        }
        if self.entries as usize > MAX_ENTRIES {
            return Err(DataError::too_large(format_args!(
                "meta.json gives {id} {} entries, more than {MAX_ENTRIES}",
                self.entries
            )));
        }
        Ok(())
    }

    /// The data time of the release `id` in Unix seconds.
    pub(crate) fn data_time(&self, id: &str) -> Result<u64, DataError> {
        time(id, "data_time", &self.data_time)
    }
}

/// Reads one JSON file of form version 1.
fn read<T: DeserializeOwned>(bytes: &[u8], name: &str, max: usize) -> Result<T, DataError> {
    read_version(bytes, name, max, &[FORM_VERSION])?;
    read_json(bytes, name)
}

fn read_json<T: DeserializeOwned>(bytes: &[u8], name: &str) -> Result<T, DataError> {
    serde_json::from_slice(bytes).map_err(|e| DataError::invalid(format_args!("the {name}: {e}")))
}

/// Checks the size of a JSON file and gives its form version, which is one of `known`. It comes
/// before the other keys, so a later form is [`DataError::UnknownForm`] and not an unknown key.
fn read_version(bytes: &[u8], name: &str, max: usize, known: &[u32]) -> Result<u32, DataError> {
    /// The one key that every version of the form has. The other keys are ignored.
    #[derive(Deserialize)]
    struct Version {
        form_version: u64,
    }

    if bytes.is_empty() {
        return Err(DataError::missing(format_args!("the {name} is empty")));
    }
    if bytes.len() > max {
        return Err(DataError::too_large(format_args!(
            "the {name} has {} bytes, more than {max}",
            bytes.len()
        )));
    }
    let version: Version = read_json(bytes, name)?;
    check_form_version(version.form_version, known)
}

/// Gives the version when it is one of `known`.
pub(crate) fn check_form_version(version: u64, known: &[u32]) -> Result<u32, DataError> {
    let found = known.iter().find(|known| u64::from(**known) == version);
    found.copied().ok_or_else(|| {
        let known: Vec<String> = known.iter().map(u32::to_string).collect();
        DataError::unknown_form(format_args!(
            "form version {version}, and this version of Seawall reads {} here",
            known.join(" and ")
        ))
    })
}

fn time(id: &str, key: &str, value: &str) -> Result<u64, DataError> {
    parse_utc(value).map_err(|_| DataError::invalid(format_args!("bad {key} of {id}: {value}")))
}

/// A source package name: `^[a-z0-9][a-z0-9+.-]{0,99}$`.
fn valid_source(s: &str) -> bool {
    let letter_or_digit = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    s.len() <= 100
        && s.bytes().next().is_some_and(letter_or_digit)
        && s.bytes()
            .all(|c| letter_or_digit(c) || matches!(c, b'+' | b'.' | b'-'))
}

/// An advisory id: `^[A-Z]{2,8}-[0-9A-Za-z.:-]{1,40}$`.
pub(crate) fn valid_id(s: &str) -> bool {
    s.split_once('-').is_some_and(|(kind, number)| {
        (2..=8).contains(&kind.len())
            && kind.bytes().all(|c| c.is_ascii_uppercase())
            && (1..=40).contains(&number.len())
            && number
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b':' | b'-'))
    })
}

/// The name of a generation: `^[0-9]{8}T[0-9]{6}Z$`.
pub fn valid_generation(s: &str) -> bool {
    s.len() == 16
        && s.bytes().enumerate().all(|(i, c)| match i {
            8 => c == b'T',
            15 => c == b'Z',
            _ => c.is_ascii_digit(),
        })
}

fn valid_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// Checks the URL of a feed. The error completes a sentence that starts with the key.
pub(crate) fn check_url(url: &str) -> Result<(), String> {
    let Some(rest) = url.strip_prefix("https://") else {
        return Err("does not start with https://".to_string());
    };
    if url.len() > MAX_URL_BYTES {
        return Err(format!("has more than {MAX_URL_BYTES} bytes"));
    }
    if !url.bytes().all(|c| c.is_ascii_graphic()) {
        return Err("has a character that is not visible ASCII".to_string());
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') {
        return Err("has a user name or a password".to_string());
    }
    // A host in brackets is an IPv6 address, which has colons of its own.
    let host_end = if authority.starts_with('[') {
        authority.find(']').map(|end| end + 1)
    } else {
        Some(authority.find(':').unwrap_or(authority.len()))
    };
    let Some(host_end) = host_end else {
        return Err("has a [ without a ]".to_string());
    };
    let (host, port) = authority.split_at(host_end);
    if matches!(host, "" | "[]") {
        return Err("has no host".to_string());
    }
    let address = host.strip_prefix('[').and_then(|h| h.strip_suffix(']'));
    if address.is_some_and(|address| address.parse::<Ipv6Addr>().is_err()) {
        return Err("has a host in [...] that is not an IPv6 address".to_string());
    }
    if address.is_none() && host.contains(['[', ']']) {
        return Err("has a [ or ] in a host that is not an IPv6 address".to_string());
    }
    if !port.is_empty() && !port.strip_prefix(':').is_some_and(valid_port) {
        return Err("has a port that is not 1 to 65535".to_string());
    }
    Ok(())
}

/// A port of 1 to 5 digits with a value of 1 to 65535. `parse` alone accepts a `+`.
fn valid_port(s: &str) -> bool {
    s.len() <= 5
        && s.bytes().all(|c| c.is_ascii_digit())
        && s.parse::<u16>().is_ok_and(|port| port != 0)
}
