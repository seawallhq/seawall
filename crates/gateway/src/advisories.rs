//! The security data of the distributions: the import from the folder of `seawall-fetch`, the
//! gateway's own kept copy, and the answers to `advisories_import` and `advisories_status`.
//!
//! Another program writes the folder `feed_dir`, so an import trusts nothing in it. It opens every
//! file as one checked name from the descriptor of its folder and follows no link, so it never
//! reads outside `feed_dir`. It reads at most the limits of `advisories::form`, compares the
//! checksum of each release and parses it. A release that fails a check is refused with one record
//! line, and the data in use stays.
//!
//! [`Store`] holds the data in use as one [`Data`] behind an `Arc`. An import makes a new one and
//! replaces the old one at its end, so a run that keeps its `Arc` uses one set of data to its end.
//! The record line of a release comes before its kept copy and its use, so no data is in use that
//! the record does not name.
//!
//! See docs/designs/check_library_advisories.md, "Import".

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use advisories::config::AdvisoriesConfig;
use advisories::form::{
    AdvisoryFile, FORM_VERSION, MAX_META_BYTES, MAX_RELEASE_FILE_BYTES, Meta, ReleaseMeta, bounded,
    valid_generation,
};
use advisories::index::AdvisoryIndex;
use advisories::releases::RELEASES;
use evidence::Kind;
use nix::errno::Errno;
use nix::fcntl::{OFlag, open, openat, readlinkat};
use nix::sys::stat::Mode;
use serde_json::{Value, json};

use crate::fix_flow::sha256_hex;
use crate::log;

const GENERATIONS: &str = "generations";
const CURRENT: &str = "current";
const META: &str = "meta.json";
/// The `reason` of a refused import, in the record and in the answer.
const REFUSED: &str = "advisory_parse_failed";

/// Where the data of a release was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    /// The folder `feed_dir`.
    Feed,
    /// The gateway's own copy.
    KeptCopy,
}

impl Source {
    fn name(self) -> &'static str {
        match self {
            Source::Feed => "feed",
            Source::KeptCopy => "kept_copy",
        }
    }
}

/// Why data is not accepted.
#[derive(Debug, PartialEq, Eq)]
enum Cause {
    /// The link `current` or a folder on the way to the files is not what it must be.
    BadCurrent,
    /// A file has more bytes than its limit.
    TooLarge,
    /// A release file has another SHA-256 than its `meta.json` gives.
    Checksum,
    /// A file is missing, is no regular file, cannot be read or breaks a rule of the form.
    Form,
}

impl Cause {
    fn name(&self) -> &'static str {
        match self {
            Cause::BadCurrent => "bad_current",
            Cause::TooLarge => "too_large",
            Cause::Checksum => "checksum",
            Cause::Form => "form",
        }
    }
}

/// Data that is not accepted.
#[derive(Debug)]
struct Refusal {
    cause: Cause,
    /// One line of at most 200 printable ASCII characters.
    detail: String,
}

impl Refusal {
    fn new(cause: Cause, detail: impl fmt::Display) -> Refusal {
        Refusal {
            cause,
            detail: bounded(detail),
        }
    }

    /// The record line. `release` is `None` when the whole generation is refused.
    fn line(self, release: Option<&str>, source: Source, generation: Option<&str>) -> Line {
        let mut outputs = json!({
            "reason": REFUSED,
            "cause": self.cause.name(),
            "detail": self.detail,
            "source": source.name(),
        });
        if let Some(generation) = generation {
            outputs["generation"] = json!(generation);
        }
        Line {
            kind: Kind::Refusal,
            release: release.map(str::to_owned),
            outputs,
            generation: None,
        }
    }
}

/// The data time of the data in use when it is newer than the one of `new`. Data that takes its
/// place then is a step back, which the record line and the answer name.
fn newer_data_time<'a>(in_use: Option<&'a ReleaseData>, new: &AdvisoryIndex) -> Option<&'a str> {
    in_use
        .filter(|in_use| in_use.index.data_time() > new.data_time())
        .map(|in_use| in_use.meta.data_time.as_str())
}

/// A record line of an import, which the caller writes with action `import`.
#[derive(Debug, Clone, PartialEq)]
pub struct Line {
    pub kind: Kind,
    /// The `target` of the line.
    pub release: Option<String>,
    pub outputs: Value,
    /// The generation of the data, for the `inputs` of a `data_import` line.
    pub generation: Option<String>,
}

impl Line {
    /// `index` is the one of the data, which knows the form version of its file. `older_than` is
    /// the data time of newer data that this data replaces. Without it, the line has no such field.
    fn data_import(
        id: &str,
        generation: &str,
        meta: &ReleaseMeta,
        index: &AdvisoryIndex,
        older_than: Option<&str>,
    ) -> Line {
        let mut outputs = json!({
            "url": meta.url,
            "sha256": meta.file_sha256,
            "fetch_time": meta.fetch_time,
            "feed_time": meta.feed_time,
            "data_time": meta.data_time,
            "entries": meta.entries,
            "form_version": index.form_version(),
        });
        if let Some(older_than) = older_than {
            outputs["older_than"] = json!(older_than);
        }
        Line {
            kind: Kind::DataImport,
            release: Some(id.to_owned()),
            outputs,
            generation: Some(generation.to_owned()),
        }
    }
}

/// A record line could not be written, so the import stopped and the data in use stays.
#[derive(Debug, PartialEq, Eq)]
pub struct NotWritten;

/// Writes one record line of an import.
pub type WriteLine<'a> = dyn FnMut(Line) -> Result<(), NotWritten> + 'a;

/// The accepted data of one release.
#[derive(Debug, Clone)]
struct ReleaseData {
    /// The release's part of `meta.json`. Its `file_sha256` is the checksum of the data.
    meta: ReleaseMeta,
    index: Arc<AdvisoryIndex>,
    source: Source,
}

/// One set of data, by release id. It never changes.
#[derive(Debug, Default)]
pub struct Data(BTreeMap<String, ReleaseData>);

impl Data {
    /// The SHA-256 of the data of each release, for the end line of a run.
    pub fn checksums(&self) -> Value {
        let sums = self.0.iter();
        Value::Object(
            sums.map(|(id, data)| (id.clone(), json!(data.meta.file_sha256)))
                .collect(),
        )
    }

    fn checksum(&self, id: &str) -> Option<&str> {
        self.0.get(id).map(|data| data.meta.file_sha256.as_str())
    }
}

/// What the record says about the imports so far, by release.
#[derive(Debug, Default)]
pub struct Recorded(BTreeMap<String, RecordedRelease>);

#[derive(Debug, Default)]
struct RecordedRelease {
    /// Every SHA-256 that a `data_import` line names.
    all: BTreeSet<String>,
    last: String,
}

impl Recorded {
    /// Takes the next line of the record.
    pub fn line(&mut self, line: &Value) {
        if line["kind"] != Kind::DataImport.name() {
            return;
        }
        if let (Some(id), Some(sha256)) =
            (line["target"].as_str(), line["outputs"]["sha256"].as_str())
        {
            let release = self.0.entry(id.to_owned()).or_default();
            release.all.insert(sha256.to_owned());
            sha256.clone_into(&mut release.last);
        }
    }
}

/// What an import knows of one release from the imports before it.
#[derive(Debug, Default)]
struct Track {
    /// The SHA-256 of the last `data_import` line.
    recorded: Option<String>,
    /// What the kept copy holds, or `None` when there is none or its last write failed.
    kept: Option<ReleaseMeta>,
}

/// What an import found for one release of the configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Found {
    Good,
    Refused,
    /// The folder has no data of the release. That is no refusal.
    Nothing,
}

/// The data in use and the kept copy.
#[derive(Debug)]
pub struct Store {
    /// The folder of the kept copy.
    kept_dir: PathBuf,
    /// Held for a whole import, so one import goes at a time. An import takes the record's writer
    /// and `current` while it holds this lock, and no holder of those takes this one.
    importing: Mutex<BTreeMap<String, Track>>,
    /// Locked only to clone or replace the `Arc`, so `advisories_status` waits for no import.
    current: Mutex<Arc<Data>>,
}

/// Locks a value that a panic cannot leave half changed.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Store {
    /// A store with no data. The folder of the kept copy can be missing.
    pub fn new(kept_dir: PathBuf) -> Store {
        Store {
            kept_dir,
            importing: Mutex::default(),
            current: Mutex::default(),
        }
    }

    /// The data in use.
    fn current(&self) -> Arc<Data> {
        Arc::clone(&lock(&self.current))
    }

    /// The import at the start of the gateway: the kept copy, then `feed_dir`. Without a
    /// configuration, it reads the kept copy of every release and no feed.
    pub fn start(
        &self,
        recorded: Recorded,
        config: Option<&AdvisoriesConfig>,
        write: &mut WriteLine,
    ) -> Result<(), NotWritten> {
        let ids: Vec<&str> = match config {
            Some(config) => config.sources.iter().map(|s| s.release.id).collect(),
            None => RELEASES.iter().map(|release| release.id).collect(),
        };
        self.load_kept(recorded, &ids, write)?;
        match config {
            Some(config) => self.import(config, write).map(drop),
            None => Ok(()),
        }
    }

    /// Puts the kept copy of these releases into use. A copy that no line of the record names gets
    /// its line first, such as after a move to a new record.
    fn load_kept(
        &self,
        recorded: Recorded,
        ids: &[&str],
        write: &mut WriteLine,
    ) -> Result<(), NotWritten> {
        let mut tracks = lock(&self.importing);
        for (id, release) in &recorded.0 {
            tracks.entry(id.clone()).or_default().recorded = Some(release.last.clone());
        }
        let dir = match open_dir(&self.kept_dir, OFlag::empty()) {
            Ok(dir) => dir,
            Err(Errno::ENOENT) => return Ok(()),
            Err(e) => {
                let detail = format_args!("the folder of the kept copy: {}", e.desc());
                let refusal = Refusal::new(Cause::BadCurrent, detail);
                return write(refusal.line(None, Source::KeptCopy, None));
            }
        };
        let mut data = Data::default();
        for id in ids {
            let mut generation = None;
            match self.read_kept(&dir, id, &mut generation) {
                Ok(None) => {}
                Ok(Some(release)) => {
                    let sha256 = &release.meta.file_sha256;
                    let track = tracks.entry((*id).to_owned()).or_default();
                    let named = recorded.0.get(*id).is_some_and(|r| r.all.contains(sha256));
                    if !named {
                        let generation = generation.unwrap_or_default();
                        let (meta, index) = (&release.meta, &release.index);
                        write(Line::data_import(id, &generation, meta, index, None))?;
                        track.recorded = Some(sha256.clone());
                    }
                    track.kept = Some(release.meta.clone());
                    data.0.insert((*id).to_owned(), release);
                }
                Err(refusal) => {
                    write(refusal.line(Some(id), Source::KeptCopy, generation.as_deref()))?;
                }
            }
        }
        *lock(&self.current) = Arc::new(data);
        Ok(())
    }

    /// Reads the kept copy of one release, and sets `generation` once it is known.
    fn read_kept(
        &self,
        dir: &OwnedFd,
        id: &str,
        generation: &mut Option<String>,
    ) -> Result<Option<ReleaseData>, Refusal> {
        let name = kept_meta_name(id);
        let bytes = match read_file(dir, &name, MAX_META_BYTES) {
            Ok(bytes) => bytes,
            Err(Unread::Missing) if self.has_kept_data(id) => {
                let detail = format_args!("{name} is missing beside the data of {id}");
                return Err(Refusal::new(Cause::Form, detail));
            }
            Err(Unread::Missing) => return Ok(None),
            Err(unread) => return Err(unread.refusal(&name)),
        };
        let meta = parse_meta(&bytes)?;
        *generation = Some(meta.generation.clone());
        let Some(release) = meta.releases.get(id) else {
            let detail = format_args!("{name} does not list {id}");
            return Err(Refusal::new(Cause::Form, detail));
        };
        let name = kept_data_name(id, &release.file_sha256);
        let bytes = read_release(dir, &name, release)?;
        let index = parse_release(&bytes, id, &meta)?;
        Ok(Some(ReleaseData {
            meta: release.clone(),
            index: Arc::new(index),
            source: Source::KeptCopy,
        }))
    }

    /// Whether the folder has a data file of the release. An error reads as none.
    fn has_kept_data(&self, id: &str) -> bool {
        fs::read_dir(&self.kept_dir).is_ok_and(|entries| {
            entries
                .flatten()
                .any(|entry| is_kept_data(id, &entry.file_name().to_string_lossy()))
        })
    }

    /// Imports the current generation of `feed_dir`, and gives the answer to
    /// `advisories_import` and the data that is in use after it. A failed write of a record line
    /// leaves the data in use as it was.
    pub fn import(
        &self,
        config: &AdvisoriesConfig,
        write: &mut WriteLine,
    ) -> Result<(Value, Arc<Data>), NotWritten> {
        let mut tracks = lock(&self.importing);
        let before = self.current();
        let ids: Vec<&str> = config.sources.iter().map(|s| s.release.id).collect();
        // A release that left the configuration leaves the data in use too.
        let mut data = Data::default();
        for id in &ids {
            if let Some(release) = before.0.get(*id) {
                data.0.insert((*id).to_owned(), release.clone());
            }
        }
        let mut found = vec![Found::Nothing; ids.len()];
        let mut name = None;
        let opened = open_generation(&config.feed_dir, &mut name).and_then(|dir| {
            dir.map(|dir| read_meta(&dir, &name).map(|m| (dir, m)))
                .transpose()
        });
        match opened {
            Ok(None) => {}
            Err(refusal) => {
                write(refusal.line(None, Source::Feed, name.as_deref()))?;
                found.fill(Found::Refused);
            }
            Ok(Some((dir, meta))) => {
                for (id, found) in ids.iter().zip(&mut found) {
                    let Some(release) = meta.releases.get(*id).filter(|r| r.entries > 0) else {
                        continue;
                    };
                    let (bytes, index) = match import_release(&dir, id, &meta, before.0.get(*id)) {
                        Ok(good) => good,
                        Err(refusal) => {
                            write(refusal.line(Some(id), Source::Feed, name.as_deref()))?;
                            *found = Found::Refused;
                            continue;
                        }
                    };
                    let track = tracks.entry((*id).to_owned()).or_default();
                    if track.recorded.as_ref() != Some(&release.file_sha256) {
                        let older_than = newer_data_time(before.0.get(*id), &index);
                        let generation = &meta.generation;
                        write(Line::data_import(
                            id, generation, release, &index, older_than,
                        ))?;
                        track.recorded = Some(release.file_sha256.clone());
                    }
                    if track.kept.as_ref() != Some(release) {
                        track.kept = match self.keep(id, &meta.generation, release, &bytes) {
                            Ok(()) => Some(release.clone()),
                            Err(e) => {
                                log::error(format_args!(
                                    "writing the kept copy of {id} to {}: {e}",
                                    self.kept_dir.display()
                                ));
                                None
                            }
                        };
                    }
                    let release = ReleaseData {
                        meta: release.clone(),
                        index,
                        source: Source::Feed,
                    };
                    data.0.insert((*id).to_owned(), release);
                    *found = Found::Good;
                }
            }
        }
        let data = Arc::new(data);
        *lock(&self.current) = Arc::clone(&data);
        let releases = ids.iter().zip(found);
        let releases: Vec<Value> = releases
            .map(|(id, found)| import_entry(id, found, &before, &data))
            .collect();
        Ok((json!({ "ok": true, "releases": releases }), data))
    }

    /// The answer to `advisories_status` at the time `now`, in Unix seconds.
    pub fn status(&self, config: &AdvisoriesConfig, now: u64) -> Value {
        let data = self.current();
        let entry = |id: &str| {
            let release = data.0.get(id);
            let index = release.map(|r| &r.index);
            json!({
                "release": id,
                "source": release.map(|r| r.source.name()),
                "data_time": release.map(|r| &r.meta.data_time),
                "age_hours": index.map(|i| now.saturating_sub(i.data_time()) / 3600),
                "stale": index.map(|i| i.fresh(now, config.max_age_days).is_err()),
                "entries": release.map(|r| r.meta.entries),
                "sha256": release.map(|r| &r.meta.file_sha256),
            })
        };
        let releases: Vec<Value> = config.sources.iter().map(|s| entry(s.release.id)).collect();
        json!({ "ok": true, "releases": releases })
    }

    /// Writes the kept copy of one release: the data file under a name with its checksum, then the
    /// meta file, which is the switch, then the removal of the older data files. A stop at any
    /// point leaves the older copy or the new one complete.
    fn keep(
        &self,
        id: &str,
        generation: &str,
        release: &ReleaseMeta,
        bytes: &[u8],
    ) -> io::Result<()> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.kept_dir)?;
        let data_name = kept_data_name(id, &release.file_sha256);
        self.replace(id, &data_name, bytes)?;
        let meta = Meta {
            form_version: FORM_VERSION,
            generation: generation.to_owned(),
            releases: BTreeMap::from([(id.to_owned(), release.clone())]),
        };
        self.replace(id, &kept_meta_name(id), &serde_json::to_vec(&meta)?)?;
        for entry in fs::read_dir(&self.kept_dir)? {
            let name = entry?.file_name();
            let name = name.to_string_lossy();
            if is_kept_data(id, &name) && name != data_name {
                fs::remove_file(self.kept_dir.join(&*name))?;
            }
        }
        Ok(())
    }

    /// Writes one file of the kept copy through the temporary name `<release>.new`.
    fn replace(&self, id: &str, name: &str, bytes: &[u8]) -> io::Result<()> {
        let new = self.kept_dir.join(format!("{id}.new"));
        // What an interrupted write left.
        match fs::remove_file(&new) {
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&new)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&new, self.kept_dir.join(name))?;
        File::open(&self.kept_dir)?.sync_all()
    }
}

fn kept_meta_name(id: &str) -> String {
    format!("{id}.meta.json")
}

fn kept_data_name(id: &str, sha256: &str) -> String {
    format!("{id}.{sha256}.json")
}

/// Whether `name` is the name of a data file of the release in the kept copy.
fn is_kept_data(id: &str, name: &str) -> bool {
    name.strip_prefix(id)
        .and_then(|rest| rest.strip_prefix('.'))
        .and_then(|rest| rest.strip_suffix(".json"))
        .is_some_and(|sum| sum.len() == 64 && sum.bytes().all(|c| c.is_ascii_hexdigit()))
}

/// The entry of one release in the answer to `advisories_import`. `sha256`, `data_time` and
/// `entries` are those of the data in use after the import. `older_than` is the data time of the
/// data in use before it when that was newer.
fn import_entry(id: &str, found: Found, before: &Data, after: &Data) -> Value {
    let imported = before.checksum(id) != after.checksum(id);
    let reason = match found {
        Found::Good if imported => None,
        Found::Good => Some("unchanged"),
        Found::Refused => Some(REFUSED),
        Found::Nothing => Some("no_advisory_data"),
    };
    let release = after.0.get(id);
    let meta = release.map(|release| &release.meta);
    let older_than = release.and_then(|new| newer_data_time(before.0.get(id), &new.index));
    json!({
        "release": id,
        "imported": imported,
        "reason": reason,
        "sha256": meta.map(|m| &m.file_sha256),
        "data_time": meta.map(|m| &m.data_time),
        "older_than": older_than,
        "entries": meta.map(|m| m.entries),
    })
}

/// Opens a folder by its path. `extra` adds flags.
fn open_dir(path: &Path, extra: OFlag) -> nix::Result<OwnedFd> {
    let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC | extra;
    open(path, flags, Mode::empty())
}

/// Opens the folder of the generation that the link `current` of `feed_dir` names, and sets
/// `name` to its name once that is known. It gives `None` when `feed_dir` or the link is not
/// there. Every step opens one name in an open folder and follows no link.
fn open_generation(feed_dir: &Path, name: &mut Option<String>) -> Result<Option<OwnedFd>, Refusal> {
    let bad = |what: &str, e: Errno| {
        let detail = format_args!("{what} cannot be opened as a folder: {}", e.desc());
        Refusal::new(Cause::BadCurrent, detail)
    };
    // A slash at the end of the path follows a link in spite of O_NOFOLLOW, so it goes.
    let feed_dir: PathBuf = feed_dir.components().collect();
    let feed = match open_dir(&feed_dir, OFlag::O_NOFOLLOW) {
        Ok(feed) => feed,
        Err(Errno::ENOENT) => return Ok(None),
        // A link and a file give the same error here, so the path tells which one it is.
        Err(_) if feed_dir.is_symlink() => {
            let detail = "feed_dir is a link and must be a real folder";
            return Err(Refusal::new(Cause::BadCurrent, detail));
        }
        Err(e) => return Err(bad("feed_dir", e)),
    };
    let target = match readlinkat(&feed, CURRENT) {
        Ok(target) => target,
        Err(Errno::ENOENT) => return Ok(None),
        Err(Errno::EINVAL) => {
            return Err(Refusal::new(Cause::BadCurrent, "current is not a link"));
        }
        Err(e) => {
            let detail = format_args!("current cannot be read: {}", e.desc());
            return Err(Refusal::new(Cause::BadCurrent, detail));
        }
    };
    let generation = target
        .to_str()
        .and_then(|target| target.strip_prefix(GENERATIONS)?.strip_prefix('/'))
        .filter(|generation| valid_generation(generation));
    let Some(generation) = generation else {
        let detail = "the link current does not name a generation";
        return Err(Refusal::new(Cause::BadCurrent, detail));
    };
    *name = Some(generation.to_owned());
    let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let generations =
        openat(&feed, GENERATIONS, flags, Mode::empty()).map_err(|e| bad(GENERATIONS, e))?;
    openat(&generations, generation, flags, Mode::empty())
        .map(Some)
        .map_err(|e| bad("the generation", e))
}

/// Why a file was not read.
#[derive(Debug, PartialEq, Eq)]
enum Unread {
    Missing,
    TooLarge(usize),
    /// Another reason, which completes a sentence that starts with the name of the file.
    Other(String),
}

impl Unread {
    fn refusal(self, name: &str) -> Refusal {
        match self {
            Unread::Missing => Refusal::new(Cause::Form, format_args!("{name} is missing")),
            Unread::TooLarge(max) => {
                let detail = format_args!("{name} has more than {max} bytes");
                Refusal::new(Cause::TooLarge, detail)
            }
            Unread::Other(why) => Refusal::new(Cause::Form, format_args!("{name} {why}")),
        }
    }
}

/// Reads a regular file of at most `max` bytes by its name in an open folder. It follows no link,
/// and a FIFO does not make it wait.
fn read_file(dir: &OwnedFd, name: &str, max: usize) -> Result<Vec<u8>, Unread> {
    let flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC;
    let file = match openat(dir, name, flags, Mode::empty()) {
        Ok(file) => File::from(file),
        Err(Errno::ENOENT) => return Err(Unread::Missing),
        Err(Errno::ELOOP) => return Err(Unread::Other("is a link".into())),
        Err(e) => return Err(Unread::Other(format!("cannot be opened: {}", e.desc()))),
    };
    let failed = |e: io::Error| Unread::Other(format!("cannot be read: {e}"));
    if !file.metadata().map_err(failed)?.is_file() {
        return Err(Unread::Other("is not a regular file".into()));
    }
    let mut bytes = Vec::new();
    file.take(max as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(failed)?;
    if bytes.len() > max {
        return Err(Unread::TooLarge(max));
    }
    Ok(bytes)
}

fn parse_meta(bytes: &[u8]) -> Result<Meta, Refusal> {
    Meta::parse(bytes).map_err(|e| Refusal::new(Cause::Form, e))
}

/// Reads `meta.json` of the generation `name` from its open folder.
fn read_meta(dir: &OwnedFd, name: &Option<String>) -> Result<Meta, Refusal> {
    let bytes = read_file(dir, META, MAX_META_BYTES).map_err(|unread| unread.refusal(META))?;
    let meta = parse_meta(&bytes)?;
    if Some(&meta.generation) != name.as_ref() {
        let detail = format_args!("{META} is of the generation {}", meta.generation);
        return Err(Refusal::new(Cause::Form, detail));
    }
    Ok(meta)
}

/// Reads a release file and compares its checksum.
fn read_release(dir: &OwnedFd, name: &str, release: &ReleaseMeta) -> Result<Vec<u8>, Refusal> {
    let bytes =
        read_file(dir, name, MAX_RELEASE_FILE_BYTES).map_err(|unread| unread.refusal(name))?;
    if sha256_hex(&bytes) != release.file_sha256 {
        let detail = format_args!("{name} has another SHA-256 than its meta file gives");
        return Err(Refusal::new(Cause::Checksum, detail));
    }
    Ok(bytes)
}

/// Parses the bytes of the file of the release `id` and builds its index.
fn parse_release(bytes: &[u8], id: &str, meta: &Meta) -> Result<AdvisoryIndex, Refusal> {
    let form = |e: advisories::form::DataError| Refusal::new(Cause::Form, e);
    let file = AdvisoryFile::parse(bytes).map_err(form)?;
    if file.release() != id {
        let detail = format_args!("the file of {id} is of {}", file.release());
        return Err(Refusal::new(Cause::Form, detail));
    }
    AdvisoryIndex::build(file, meta).map_err(form)
}

/// Reads and checks one release of a generation. The index of the data in use is taken again when
/// neither the bytes nor their part of `meta.json` changed, so an import of the same data does not
/// parse it.
fn import_release(
    dir: &OwnedFd,
    id: &str,
    meta: &Meta,
    in_use: Option<&ReleaseData>,
) -> Result<(Vec<u8>, Arc<AdvisoryIndex>), Refusal> {
    let release = &meta.releases[id];
    let bytes = read_release(dir, &format!("{id}.json"), release)?;
    let index = match in_use.filter(|in_use| in_use.meta == *release) {
        Some(in_use) => Arc::clone(&in_use.index),
        None => Arc::new(parse_release(&bytes, id, meta)?),
    };
    Ok((bytes, index))
}

#[cfg(test)]
#[path = "../tests/support/feed.rs"]
mod feed;

#[cfg(test)]
mod tests {
    use super::feed::{
        DEBIAN, FIRST, LATER, SECOND, TIME, UBUNTU, good_generation, link_current, meta,
        release_file, release_meta, sha256, write_generation,
    };
    use super::*;
    use std::process;

    /// A temporary folder, removed on drop.
    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Dir {
            let dir = std::env::temp_dir().join(format!("gwa-{}-{name}", process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Dir(dir)
        }

        fn feed(&self) -> PathBuf {
            self.0.join("feed")
        }

        fn kept(&self) -> PathBuf {
            self.0.join("kept")
        }

        fn store(&self) -> Store {
            Store::new(self.kept())
        }

        /// The names in the kept folder, sorted.
        fn kept_names(&self) -> Vec<String> {
            let mut names: Vec<String> = fs::read_dir(self.kept())
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// A configuration with these releases and the feed of the folder.
    fn config(dir: &Dir, ids: &[&str]) -> AdvisoriesConfig {
        let mut config = AdvisoriesConfig {
            feed_dir: dir.feed(),
            ..AdvisoriesConfig::default()
        };
        config.sources.retain(|s| ids.contains(&s.release.id));
        assert_eq!(config.sources.len(), ids.len());
        config
    }

    /// The SHA-256 of the test file of Debian 13 with this version.
    fn sum(version: &str) -> String {
        sha256(&release_file(DEBIAN, version))
    }

    /// What the record says after lines with these versions of the Debian 13 data, in order.
    fn recorded(versions: &[&str]) -> Recorded {
        let mut recorded = Recorded::default();
        for version in versions {
            recorded.line(&json!({
                "kind": "data_import",
                "target": DEBIAN,
                "outputs": { "sha256": sum(version) },
            }));
        }
        recorded
    }

    /// Runs the import at start and returns its lines.
    fn start(store: &Store, recorded: Recorded, config: &AdvisoriesConfig) -> Vec<Line> {
        let mut lines = Vec::new();
        let write = &mut |line| {
            lines.push(line);
            Ok(())
        };
        store.start(recorded, Some(config), write).unwrap();
        lines
    }

    /// Runs an import and returns its answer for the first release and its lines.
    fn import(store: &Store, config: &AdvisoriesConfig) -> (Value, Vec<Line>) {
        let mut lines = Vec::new();
        let write = &mut |line| {
            lines.push(line);
            Ok(())
        };
        let (answer, _) = store.import(config, write).unwrap();
        (answer["releases"][0].clone(), lines)
    }

    /// The version and the source of the Debian 13 data in use.
    fn in_use(store: &Store, versions: &[&'static str]) -> Option<(&'static str, Source)> {
        let data = store.current();
        let release = data.0.get(DEBIAN)?;
        let version = versions.iter().find(|v| sum(v) == release.meta.file_sha256);
        Some((version.unwrap(), release.source))
    }

    #[test]
    fn a_file_is_read_up_to_its_limit_and_only_when_it_is_regular() {
        let dir = Dir::new("read");
        fs::write(dir.0.join("four"), b"1234").unwrap();
        fs::create_dir(dir.0.join("folder")).unwrap();
        std::os::unix::fs::symlink("four", dir.0.join("link")).unwrap();
        nix::unistd::mkfifo(&dir.0.join("fifo"), Mode::S_IRUSR | Mode::S_IWUSR).unwrap();
        let open = open_dir(&dir.0, OFlag::empty()).unwrap();
        let read = |name: &str, max: usize| read_file(&open, name, max);
        assert_eq!(read("four", 4), Ok(b"1234".to_vec()));
        assert_eq!(read("four", 3), Err(Unread::TooLarge(3)));
        assert_eq!(read("none", 4), Err(Unread::Missing));
        assert_eq!(read("link", 4), Err(Unread::Other("is a link".into())));
        for name in ["folder", "fifo"] {
            let why = "is not a regular file".to_string();
            assert_eq!(read(name, 4), Err(Unread::Other(why)), "{name}");
        }
    }

    #[test]
    fn a_feed_folder_that_is_a_link_is_refused_also_with_a_slash_at_its_end() {
        let dir = Dir::new("feed-link");
        good_generation(&dir.0.join("other"), FIRST, TIME, &[(DEBIAN, "1.0-1")]);
        std::os::unix::fs::symlink("other", dir.feed()).unwrap();
        for path in [dir.feed(), dir.feed().join("")] {
            let refusal = open_generation(&path, &mut None).unwrap_err();
            assert_eq!(refusal.cause, Cause::BadCurrent, "{path:?}");
            let detail = "feed_dir is a link and must be a real folder";
            assert_eq!(refusal.detail, detail, "{path:?}");
        }
        // A file in its place is no link.
        fs::remove_file(dir.feed()).unwrap();
        fs::write(dir.feed(), "").unwrap();
        let refusal = open_generation(&dir.feed(), &mut None).unwrap_err();
        assert_eq!(refusal.cause, Cause::BadCurrent);
        let detail = "feed_dir cannot be opened as a folder: ";
        assert!(refusal.detail.starts_with(detail), "{}", refusal.detail);
    }

    /// The fetcher can switch `current` and remove the old generation during an import.
    #[test]
    fn an_open_generation_stays_the_one_of_the_import() {
        let dir = Dir::new("switch");
        let old = good_generation(&dir.feed(), FIRST, TIME, &[(DEBIAN, "1.0-1")]);
        let mut name = None;
        let open = open_generation(&dir.feed(), &mut name).unwrap().unwrap();
        good_generation(&dir.feed(), SECOND, TIME, &[(DEBIAN, "2.0-1")]);
        let meta = read_meta(&open, &name).unwrap();
        assert_eq!(meta.generation, FIRST);
        let (bytes, _) = import_release(&open, DEBIAN, &meta, None).unwrap();
        assert_eq!(bytes, release_file(DEBIAN, "1.0-1"));
        fs::remove_dir_all(old).unwrap();
        let refusal = import_release(&open, DEBIAN, &meta, None).unwrap_err();
        assert_eq!(refusal.cause, Cause::Form);
        assert_eq!(refusal.detail, "debian-13.json is missing");
    }

    #[test]
    fn the_record_gives_every_checksum_and_the_last_one() {
        let mut recorded = recorded(&["1.0-1", "2.0-1", "1.0-1"]);
        // Lines of other kinds and lines without the fields say nothing.
        recorded
            .line(&json!({ "kind": "refusal", "target": DEBIAN, "outputs": { "sha256": "x" } }));
        recorded.line(&json!({ "kind": "data_import", "target": null, "outputs": {} }));
        assert_eq!(recorded.0.len(), 1);
        let release = &recorded.0[DEBIAN];
        assert_eq!(release.last, sum("1.0-1"));
        assert_eq!(release.all, BTreeSet::from([sum("1.0-1"), sum("2.0-1")]));
    }

    #[test]
    fn the_first_import_writes_the_line_the_kept_copy_and_the_data() {
        let dir = Dir::new("first");
        let (store, config) = (dir.store(), config(&dir, &[DEBIAN]));
        good_generation(&dir.feed(), FIRST, TIME, &[(DEBIAN, "1.0-1")]);
        let lines = start(&store, Recorded::default(), &config);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].kind, Kind::DataImport);
        assert_eq!(lines[0].generation.as_deref(), Some(FIRST));
        assert_eq!(in_use(&store, &["1.0-1"]), Some(("1.0-1", Source::Feed)));
        let data = kept_data_name(DEBIAN, &sum("1.0-1"));
        assert_eq!(dir.kept_names(), [data, kept_meta_name(DEBIAN)]);
        // The same data does not parse again.
        let before = Arc::clone(&store.current().0[DEBIAN].index);
        let (answer, lines) = import(&store, &config);
        assert_eq!(answer["reason"], "unchanged");
        assert_eq!(answer["imported"], false);
        assert!(lines.is_empty());
        assert!(Arc::ptr_eq(&before, &store.current().0[DEBIAN].index));
    }

    /// The record names the form of the file, and the next start reads the copy of that form.
    #[test]
    fn data_by_rpm_package_is_imported_and_kept() {
        let id = "rocky-9";
        let dir = Dir::new("rpm");
        let bytes = json!({
            "form_version": 2,
            "release": id,
            "complete": false,
            "credits": ["Made-up data"],
            "entries": [{"package": "vim-X11", "version": "2:8.2-1", "ids": ["CVE-2026-0001"]}],
        });
        let files = [(id, bytes.to_string().into_bytes())];
        write_generation(&dir.feed(), FIRST, &meta(FIRST, TIME, &files), &files);
        let sources = format!(
            "feed_dir = {:?}\nsources = [{{ release = {id:?}, format = \"rpm-advisories\", \
             url = \"https://feed.invalid/data\" }}]",
            dir.feed()
        );
        let config = AdvisoriesConfig::from_table(sources.parse().unwrap()).unwrap();
        let first = start(&dir.store(), Recorded::default(), &config);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].kind, Kind::DataImport);
        assert_eq!(first[0].outputs["form_version"], 2);

        fs::remove_dir_all(dir.feed()).unwrap();
        let store = dir.store();
        assert_eq!(start(&store, Recorded::default(), &config), first);
        assert_eq!(store.current().0[id].source, Source::KeptCopy);
    }

    /// A gateway that stopped between the record line and the kept copy has an older kept copy.
    #[test]
    fn an_older_kept_copy_that_the_record_names_writes_no_line() {
        let dir = Dir::new("older");
        let config = config(&dir, &[DEBIAN]);
        good_generation(&dir.feed(), FIRST, TIME, &[(DEBIAN, "1.0-1")]);
        start(&dir.store(), Recorded::default(), &config);

        let no_feed = AdvisoriesConfig {
            feed_dir: dir.0.join("none"),
            ..config.clone()
        };
        let named = ["1.0-1", "2.0-1"];
        let store = dir.store();
        assert!(start(&store, recorded(&named), &no_feed).is_empty());
        assert_eq!(in_use(&store, &named), Some(("1.0-1", Source::KeptCopy)));

        // The feed has the data of the last line: no line, and the copy is written.
        good_generation(&dir.feed(), SECOND, TIME, &[(DEBIAN, "2.0-1")]);
        let store = dir.store();
        assert!(start(&store, recorded(&named), &config).is_empty());
        assert_eq!(in_use(&store, &named), Some(("2.0-1", Source::Feed)));
        let data = kept_data_name(DEBIAN, &sum("2.0-1"));
        assert_eq!(dir.kept_names(), [data, kept_meta_name(DEBIAN)]);
    }

    /// A stop between the line of older data and its kept copy leaves the newer copy. The record
    /// has the line with the step back already, so the next start writes no second one.
    #[test]
    fn a_step_back_that_the_record_names_writes_no_second_line() {
        let dir = Dir::new("step-back");
        let config = config(&dir, &[DEBIAN]);
        good_generation(&dir.feed(), FIRST, LATER, &[(DEBIAN, "2.0-1")]);
        start(&dir.store(), Recorded::default(), &config);
        good_generation(&dir.feed(), SECOND, TIME, &[(DEBIAN, "1.0-1")]);
        let store = dir.store();
        let named = ["2.0-1", "1.0-1"];
        assert!(start(&store, recorded(&named), &config).is_empty());
        assert_eq!(in_use(&store, &named), Some(("1.0-1", Source::Feed)));
    }

    #[test]
    fn a_kept_copy_that_no_line_names_gets_its_line_at_start() {
        let dir = Dir::new("unnamed");
        let config = config(&dir, &[DEBIAN]);
        good_generation(&dir.feed(), FIRST, TIME, &[(DEBIAN, "1.0-1")]);
        let first = start(&dir.store(), Recorded::default(), &config);
        fs::remove_dir_all(dir.feed()).unwrap();
        // The line of the kept copy has the fields of the line of its import.
        assert_eq!(start(&dir.store(), Recorded::default(), &config), first);
        assert_eq!(start(&dir.store(), recorded(&["2.0-1"]), &config), first);
        assert!(start(&dir.store(), recorded(&["1.0-1"]), &config).is_empty());
    }

    #[test]
    fn an_interrupted_write_of_the_kept_copy_leaves_a_complete_one() {
        let dir = Dir::new("interrupted");
        let config = config(&dir, &[DEBIAN]);
        let versions = ["1.0-1", "2.0-1"];
        good_generation(&dir.feed(), FIRST, TIME, &[(DEBIAN, "1.0-1")]);
        start(&dir.store(), Recorded::default(), &config);
        let no_feed = AdvisoriesConfig {
            feed_dir: dir.0.join("none"),
            ..config.clone()
        };
        let read = || {
            let store = dir.store();
            assert!(start(&store, recorded(&versions), &no_feed).is_empty());
            in_use(&store, &versions).unwrap().0
        };
        let new_data = release_file(DEBIAN, "2.0-1");
        // A stop during the write of the data file.
        let temporary = dir.kept().join(format!("{DEBIAN}.new"));
        fs::write(&temporary, &new_data[..10]).unwrap();
        assert_eq!(read(), "1.0-1");
        // A stop before the switch.
        let new_name = kept_data_name(DEBIAN, &sum("2.0-1"));
        fs::write(dir.kept().join(&new_name), &new_data).unwrap();
        assert_eq!(read(), "1.0-1");
        // A stop after the switch, before the removal of the old data.
        let mut meta = json!({ "form_version": 1, "generation": SECOND, "releases": {} });
        meta["releases"][DEBIAN] = release_meta(&new_data, TIME);
        fs::write(dir.kept().join(kept_meta_name(DEBIAN)), meta.to_string()).unwrap();
        assert_eq!(read(), "2.0-1");
        assert_eq!(dir.kept_names().len(), 4);
        // The next good write removes what is left, and no file of another name.
        fs::write(dir.kept().join("notes"), "").unwrap();
        good_generation(&dir.feed(), SECOND, LATER, &[(DEBIAN, "1.0-1")]);
        start(&dir.store(), recorded(&versions), &config);
        let data = kept_data_name(DEBIAN, &sum("1.0-1"));
        assert_eq!(
            dir.kept_names(),
            [data, kept_meta_name(DEBIAN), "notes".into()]
        );
    }

    #[test]
    fn a_line_that_cannot_be_written_puts_no_data_in_use() {
        let dir = Dir::new("not-written");
        let config = config(&dir, &[DEBIAN, UBUNTU]);
        let versions = [(DEBIAN, "1.0-1"), (UBUNTU, "1.0-1")];
        good_generation(&dir.feed(), FIRST, TIME, &versions);
        let store = dir.store();
        let refuse = &mut |_| Err(NotWritten);
        assert_eq!(
            store.start(Recorded::default(), Some(&config), refuse),
            Err(NotWritten)
        );
        assert!(store.current().0.is_empty());
        assert!(!dir.kept().exists());

        // The second line fails: neither release is in use, and a retry writes only that line.
        let mut written = 0;
        let one = &mut |_| {
            written += 1;
            if written == 1 {
                Ok(())
            } else {
                Err(NotWritten)
            }
        };
        assert_eq!(store.import(&config, one).unwrap_err(), NotWritten);
        assert!(store.current().0.is_empty());
        let (answer, lines) = import(&store, &config);
        assert_eq!(answer["imported"], true);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].release.as_deref(), Some(UBUNTU));
        assert_eq!(store.current().0.len(), 2);

        // The same for the line of a kept copy.
        let store = dir.store();
        let refuse = &mut |_| Err(NotWritten);
        assert_eq!(
            store.start(Recorded::default(), Some(&config), refuse),
            Err(NotWritten)
        );
        assert!(store.current().0.is_empty());
    }

    #[test]
    fn a_release_that_leaves_the_configuration_leaves_the_data() {
        let dir = Dir::new("left");
        let store = dir.store();
        let versions = [(DEBIAN, "1.0-1"), (UBUNTU, "1.0-1")];
        good_generation(&dir.feed(), FIRST, TIME, &versions);
        start(
            &store,
            Recorded::default(),
            &config(&dir, &[DEBIAN, UBUNTU]),
        );
        assert_eq!(store.current().0.len(), 2);
        link_current(&dir.feed(), "elsewhere");
        let (answer, lines) = import(&store, &config(&dir, &[DEBIAN]));
        assert_eq!(answer["reason"], REFUSED);
        assert_eq!(answer["sha256"], json!(sum("1.0-1")));
        assert_eq!(lines.len(), 1);
        let keys: Vec<String> = store.current().0.keys().cloned().collect();
        assert_eq!(keys, [DEBIAN]);
    }

    #[test]
    fn the_status_tells_the_age_of_the_data() {
        let dir = Dir::new("age");
        let store = dir.store();
        let config = config(&dir, &[DEBIAN]);
        good_generation(&dir.feed(), FIRST, TIME, &[(DEBIAN, "1.0-1")]);
        start(&store, Recorded::default(), &config);
        let time = protocol::plan_block::parse_utc(TIME).unwrap();
        let day = 86_400;
        for (now, age_hours, stale) in [
            (time, 0, false),
            (time + 2 * day + 3599, 48, false),
            (time + 7 * day, 168, false),
            (time + 7 * day + 1, 168, true),
            // Data dated more than an hour ahead of the clock is stale too.
            (time - 3601, 0, true),
        ] {
            let status = store.status(&config, now);
            let release = &status["releases"][0];
            assert_eq!(release["age_hours"], age_hours, "{now}");
            assert_eq!(release["stale"], stale, "{now}");
        }
    }
}
