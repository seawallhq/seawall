//! Downloads the security feeds, converts them and makes a new generation of the data current.
//!
//! [`run`] is the whole program without its arguments and its messages. A failure belongs to the
//! releases of one feed: they keep the data that they had, with its old data time, and the other
//! releases get new data. When no release has new data, nothing is written.
//! "Fetch and conversion" of docs/designs/check_library_advisories.md gives the rules.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use advisories::config::{AdvisoriesConfig, Format, Source};
use advisories::form::{ReleaseMeta, bounded};
use advisories::releases::Release;
use advisories::{debian, ubuntu};
use protocol::plan_block::format_utc;
use rustls::pki_types::CertificateDer;

mod download;
mod store;
#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod support;

use download::{Client, DownloadError, FeedReader};
use store::{ReleaseData, Store};

/// How far the time of a copied file can be ahead of the clock, in seconds. A reader of the data
/// refuses a data time that is further ahead.
const MAX_AHEAD: u64 = 3600;

/// A feed that the operator copied to this machine, for one release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FromFile {
    pub release: &'static Release,
    pub path: PathBuf,
}

/// What a run did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// The name of the new generation. `None` when nothing was written.
    pub generation: Option<String>,
    /// The releases of the new generation, each with its number of entries.
    pub releases: Vec<(String, u32)>,
    /// One line for each failure.
    pub failures: Vec<String>,
}

/// Why a run stopped, as one line. It made no generation current.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchError {
    reason: String,
    /// One line for each other failure of the run, also for a failed removal after the stop.
    pub failures: Vec<String>,
}

impl FetchError {
    fn new(message: impl fmt::Display) -> Self {
        Self {
            reason: bounded(message),
            failures: Vec::new(),
        }
    }
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.reason)
    }
}

impl std::error::Error for FetchError {}

/// The limits of one feed. They are values, so that the tests can use small ones.
#[derive(Debug, Clone, Copy)]
struct Limits {
    download_bytes: u64,
    /// The whole request, with its redirects and its body.
    download_time: Duration,
    conversion_time: Duration,
}

const LIMITS: Limits = Limits {
    download_bytes: 512 * 1024 * 1024,
    download_time: Duration::from_secs(30 * 60),
    conversion_time: Duration::from_secs(30 * 60),
};

/// Gets the feeds and writes one generation.
///
/// With no `files`, it downloads every source of `config`, and trusts only the authorities of
/// `roots`. With `files`, it converts only those and opens no connection.
pub fn run(
    config: &AdvisoriesConfig,
    files: &[FromFile],
    roots: &[CertificateDer<'static>],
    now: SystemTime,
) -> Result<Outcome, FetchError> {
    let mut failures = Vec::new();
    match generate(config, files, roots, now, &mut failures) {
        Ok(outcome) => Ok(Outcome {
            failures,
            ..outcome
        }),
        Err(mut error) => {
            // What failed first can be the reason why the run came to the error.
            failures.append(&mut error.failures);
            Err(FetchError { failures, ..error })
        }
    }
}

/// The run. The lines of its failures go to `failures`, so that an error does not lose them.
fn generate(
    config: &AdvisoriesConfig,
    files: &[FromFile],
    roots: &[CertificateDer<'static>],
    now: SystemTime,
    failures: &mut Vec<String>,
) -> Result<Outcome, FetchError> {
    let feeds = feeds(&config.sources, files)?;
    let now = unix_seconds(now)
        .filter(|now| format_utc(*now).is_ok())
        .ok_or_else(|| FetchError::new("the clock of this machine is wrong"))?;
    let store = Store::open(&config.feed_dir)?;
    let client = files.is_empty().then(|| Client::new(roots, &LIMITS));

    let mut releases = BTreeMap::new();
    for feed in &feeds {
        let results = match feed.convert(client.as_ref(), &store, now) {
            Ok(results) => results,
            Err(FeedError::Feed(why)) => {
                let failed = feed.sources.iter().map(|s| (s.release, Err(why.clone())));
                failed.collect()
            }
            Err(FeedError::Machine(error)) => return Err(error),
        };
        for (release, result) in results {
            match result {
                Ok(data) => {
                    releases.insert(release.id.to_string(), data);
                }
                Err(why) => failures.push(failure(release, why)),
            }
        }
    }
    let mut outcome = Outcome {
        generation: None,
        releases: Vec::new(),
        failures: Vec::new(),
    };
    if releases.is_empty() {
        return Ok(outcome);
    }

    let carried: Vec<&Release> = config
        .sources
        .iter()
        .map(|source| source.release)
        .filter(|release| !releases.contains_key(release.id))
        .collect();
    // A run that needs nothing of the old data does not read it, so data that cannot be read
    // never keeps new data out.
    if !carried.is_empty() || !files.is_empty() {
        let current = store.current()?;
        for release in carried {
            match current.release(release.id)? {
                Some(Ok(data)) => {
                    releases.insert(release.id.to_string(), data);
                }
                Some(Err(why)) => {
                    let why = format_args!("the current data cannot be kept: {why}");
                    failures.push(failure(release, why));
                }
                None => {}
            }
        }
        // A download always moves the data time, also when the bytes are the same.
        if !files.is_empty() && current.is_same(&releases)? {
            return Ok(outcome);
        }
    }

    let written = store.write(&releases, now)?;
    outcome.generation = Some(written.generation);
    failures.extend(written.failures);
    outcome.releases = releases
        .into_iter()
        .map(|(id, data)| (id, data.meta.entries))
        .collect();
    Ok(outcome)
}

fn failure(release: &Release, why: impl fmt::Display) -> String {
    bounded(format_args!("{}: {why}", release.id))
}

fn unix_seconds(time: SystemTime) -> Option<u64> {
    let since = time.duration_since(SystemTime::UNIX_EPOCH).ok()?;
    Some(since.as_secs())
}

/// Where the bytes of a feed come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Origin<'a> {
    Url(&'a str),
    File(&'a Path),
}

/// One feed, and the releases that it is read for. It is read once for all of them.
#[derive(Debug, PartialEq, Eq)]
struct Feed<'a> {
    origin: Origin<'a>,
    format: Format,
    sources: Vec<&'a Source>,
}

/// Why a feed gives no data.
#[derive(Debug)]
enum FeedError {
    /// The feed failed, with the reason. The run goes on.
    Feed(String),
    /// This machine failed. The run stops.
    Machine(FetchError),
}

/// The feeds of a run: those of the files, or else those of every source.
fn feeds<'a>(sources: &'a [Source], files: &'a [FromFile]) -> Result<Vec<Feed<'a>>, FetchError> {
    let mut asked: Vec<(Origin, &Source)> = Vec::new();
    for file in files {
        let id = file.release.id;
        let source = sources
            .iter()
            .find(|source| source.release.id == id)
            .ok_or_else(|| FetchError::new(format_args!("{id} has no entry in sources")))?;
        if asked.iter().any(|(_, other)| other.release.id == id) {
            return Err(FetchError::new(format_args!("two files for {id}")));
        }
        asked.push((Origin::File(&file.path), source));
    }
    if files.is_empty() {
        asked.extend(
            sources
                .iter()
                .map(|source| (Origin::Url(&source.url), source)),
        );
    }

    let mut feeds: Vec<Feed> = Vec::new();
    for (origin, source) in asked {
        let same = |feed: &&mut Feed| feed.origin == origin && feed.format == source.format;
        match feeds.iter_mut().find(same) {
            Some(feed) => feed.sources.push(source),
            None => feeds.push(Feed {
                origin,
                format: source.format,
                sources: vec![source],
            }),
        }
    }
    Ok(feeds)
}

fn no_converter() -> FeedError {
    FeedError::Feed("no converter reads the format rpm-advisories yet".to_string())
}

type ReleaseResult = (&'static Release, Result<ReleaseData, String>);

impl Feed<'_> {
    /// Gets the feed and converts it. `client` is there when the feeds are downloaded.
    fn convert(
        &self,
        client: Option<&Client>,
        store: &Store,
        now: u64,
    ) -> Result<Vec<ReleaseResult>, FeedError> {
        // Before the download, and before the copied file is opened.
        if self.format == Format::RpmAdvisories {
            return Err(no_converter());
        }
        let (file, fetch_time) = match self.origin {
            Origin::File(path) => open_copy(path, now).map_err(FeedError::Feed)?,
            Origin::Url(url) => {
                let mut file = store.download_file().map_err(FeedError::Machine)?;
                let client = client.expect("a run without files has a client");
                client
                    .download(url, &mut file)
                    .map_err(|error| match error {
                        DownloadError::Feed(why) => FeedError::Feed(why),
                        DownloadError::Machine(error) => FeedError::Machine(error),
                    })?;
                (file, now)
            }
        };
        self.read(file, fetch_time, LIMITS.conversion_time)
    }

    /// Converts the bytes of the feed.
    fn read(
        &self,
        file: File,
        fetch_time: u64,
        conversion_time: Duration,
    ) -> Result<Vec<ReleaseResult>, FeedError> {
        let releases: Vec<&'static Release> = self.sources.iter().map(|s| s.release).collect();
        let mut reader = FeedReader::new(file, Instant::now(), conversion_time);
        let converted = match self.format {
            Format::DebianTracker => debian::convert(&mut reader, &releases),
            Format::UbuntuOsv => ubuntu::convert(&mut reader, &releases),
            Format::RpmAdvisories => return Err(no_converter()),
        }
        .map_err(|error| error.to_string())
        .and_then(|converted| {
            // The checksum is the one of the whole feed, also when a converter stops before
            // its end.
            io::copy(&mut reader, &mut io::sink()).map_err(|error| error.to_string())?;
            Ok(converted)
        });
        // This machine wrote the download, so the feed is not to blame.
        if let (Origin::Url(_), Some(error)) = (self.origin, reader.failed()) {
            let error = FetchError::new(format_args!("{}: {error}", store::DOWNLOAD));
            return Err(FeedError::Machine(error));
        }
        let converted = converted.map_err(FeedError::Feed)?;
        let download_sha256 = reader.sha256();
        let fetch_time =
            format_utc(fetch_time).map_err(|_| FeedError::Feed("a bad fetch time".to_string()))?;

        let results = self
            .sources
            .iter()
            .zip(converted)
            .map(|(source, converted)| {
                let data = converted
                    .file
                    .map_err(|error| error.to_string())
                    .and_then(|file| {
                        let bytes = serde_json::to_vec(&file).map_err(|error| error.to_string())?;
                        let meta = ReleaseMeta {
                            url: source.url.clone(),
                            fetch_time: fetch_time.clone(),
                            // Neither feed states its own time.
                            feed_time: None,
                            data_time: fetch_time.clone(),
                            download_sha256: download_sha256.clone(),
                            file_sha256: store::sha256(&bytes),
                            entries: u32::try_from(file.entries.len())
                                .map_err(|e| e.to_string())?,
                        };
                        Ok(ReleaseData { meta, bytes })
                    });
                (source.release, data)
            });
        Ok(results.collect())
    }
}

/// Opens a copied feed and gives its modification time, which is its fetch time.
fn open_copy(path: &Path, now: u64) -> Result<(File, u64), String> {
    // The path comes last, because a long message loses its end.
    let named = |why: &dyn fmt::Display| format!("{why}: {}", path.display());
    let io_error = |error: io::Error| named(&error);
    // Before the open, which waits for a writer when the path is a named pipe.
    if !fs::metadata(path).map_err(io_error)?.is_file() {
        return Err(named(&"not a regular file"));
    }
    let file = File::open(path).map_err(io_error)?;
    let modified = file
        .metadata()
        .and_then(|m| m.modified())
        .map_err(io_error)?;
    let time =
        unix_seconds(modified).ok_or_else(|| named(&"the modification time is before 1970"))?;
    if time > now.saturating_add(MAX_AHEAD) {
        return Err(named(&"the modification time is in the future"));
    }
    Ok((file, time))
}

#[cfg(test)]
mod tests {
    use super::*;
    use advisories::releases::by_id;

    fn source(id: &str, url: &str) -> Source {
        let release = by_id(id).unwrap();
        let format = if id.starts_with("debian") {
            Format::DebianTracker
        } else {
            Format::UbuntuOsv
        };
        Source {
            release,
            format,
            url: url.to_string(),
        }
    }

    fn copy(id: &str, path: &str) -> FromFile {
        FromFile {
            release: by_id(id).unwrap(),
            path: PathBuf::from(path),
        }
    }

    /// The releases of each feed.
    fn ids(feeds: &[Feed]) -> Vec<Vec<&'static str>> {
        let of = |feed: &Feed| feed.sources.iter().map(|s| s.release.id).collect();
        feeds.iter().map(of).collect()
    }

    #[test]
    fn sources_with_the_same_origin_and_format_are_one_feed() {
        let sources = [
            source("debian-12", "https://a/x"),
            source("ubuntu-22.04", "https://a/x"),
            source("debian-13", "https://a/x"),
            source("ubuntu-24.04", "https://a/y"),
        ];
        assert_eq!(
            ids(&feeds(&sources, &[]).unwrap()),
            [
                vec!["debian-12", "debian-13"],
                vec!["ubuntu-22.04"],
                vec!["ubuntu-24.04"]
            ]
        );
        let files = [
            copy("ubuntu-24.04", "/u"),
            copy("debian-13", "/d"),
            copy("ubuntu-22.04", "/u"),
        ];
        assert_eq!(
            ids(&feeds(&sources, &files).unwrap()),
            [vec!["ubuntu-24.04", "ubuntu-22.04"], vec!["debian-13"]]
        );
    }

    #[test]
    fn a_file_needs_a_source_and_comes_once_for_a_release() {
        let sources = [source("debian-12", "https://a/x")];
        let refused = |files: &[FromFile]| feeds(&sources, files).unwrap_err().to_string();
        assert_eq!(
            refused(&[copy("debian-13", "/d")]),
            "debian-13 has no entry in sources"
        );
        assert_eq!(
            refused(&[copy("debian-12", "/d"), copy("debian-12", "/e")]),
            "two files for debian-12"
        );
    }

    #[test]
    fn a_conversion_past_its_time_is_refused() {
        let path = std::env::temp_dir().join(format!("seawall-fetch-time-{}", std::process::id()));
        fs::write(&path, support::DEBIAN).unwrap();
        let sources = [source("debian-12", "https://a/x")];
        let feeds = feeds(&sources, &[]).unwrap();
        let read = |time| feeds[0].read(File::open(&path).unwrap(), 0, time);
        let in_time = read(Duration::from_secs(600)).unwrap();
        assert!(in_time[0].1.is_ok());
        let FeedError::Feed(late) = read(Duration::ZERO).unwrap_err() else {
            panic!("the time limit is no error of this machine");
        };
        assert!(
            late.contains("the conversion takes more than 0 seconds"),
            "{late}"
        );
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn a_download_that_cannot_be_read_back_is_an_error_of_this_machine() {
        // A folder opens as a file, and each read of it fails.
        let read = |feed: &Feed| {
            let file = File::open(std::env::temp_dir()).unwrap();
            feed.read(file, 0, LIMITS.conversion_time).unwrap_err()
        };
        for id in ["debian-12", "ubuntu-24.04"] {
            let sources = [source(id, "https://a/x")];
            match read(&feeds(&sources, &[]).unwrap()[0]) {
                FeedError::Machine(error) => {
                    assert!(error.to_string().starts_with("download.new: "), "{error}");
                }
                FeedError::Feed(why) => panic!("the feed is blamed: {why}"),
            }
            // The disk of a copied file can be another one, so its releases fail alone.
            let copied = read(&feeds(&sources, &[copy(id, "/d")]).unwrap()[0]);
            assert!(matches!(copied, FeedError::Feed(_)), "{copied:?}");
        }
    }
}
