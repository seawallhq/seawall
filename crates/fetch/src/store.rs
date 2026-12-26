//! The folder of the generations: the lock, the current generation, and the switch to a new one.
//!
//! A reader follows the link `current` to `generations/<name>`. A generation gets its name only
//! when it is complete, and the link moves in one step, so a run that ends at any point leaves a
//! complete generation current.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, TryLockError};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use advisories::form::{
    FORM_VERSION, MAX_META_BYTES, MAX_RELEASE_FILE_BYTES, Meta, ReleaseFile, ReleaseMeta, bounded,
    valid_generation,
};
use protocol::plan_block::format_utc;
use sha2::{Digest, Sha256};

use crate::FetchError;

const GENERATIONS: &str = "generations";
/// The generation that a run writes. It is not the name of a generation, so no reader sees it.
const NEW: &str = "generations/.new";
const CURRENT: &str = "current";
const NEW_CURRENT: &str = "current.new";
pub(crate) const DOWNLOAD: &str = "download.new";
const LOCK: &str = "lock";
const META: &str = "meta.json";
/// The newest generations that stay.
const KEPT: usize = 3;

/// The file of one release and its part of `meta.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReleaseData {
    pub meta: ReleaseMeta,
    pub bytes: Vec<u8>,
}

/// The folder `feed_dir`, locked for this run. The kernel frees the lock with the process.
pub(crate) struct Store {
    dir: PathBuf,
    lock: File,
}

impl Drop for Store {
    /// Closing the file is not enough while a process that is just starting has a copy of it.
    fn drop(&mut self) {
        let _ = self.lock.unlock();
    }
}

/// A new generation that is current.
pub(crate) struct Written {
    pub generation: String,
    /// What failed after the switch, one line each.
    pub failures: Vec<String>,
}

/// The generation that the link names.
pub(crate) enum Current {
    /// There is no link.
    None,
    /// The link or `meta.json` breaks the form, with the reason. No reader can use the data.
    Bad(String),
    Good {
        folder: PathBuf,
        meta: Meta,
    },
}

/// An error of a file or a folder, by its name in `feed_dir`.
fn named<T>(name: impl fmt::Display, result: io::Result<T>) -> Result<T, FetchError> {
    result.map_err(|error| FetchError::new(format_args!("{name}: {error}")))
}

/// The result of a removal, where a thing that is not there is no error.
fn gone(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

impl Store {
    /// Takes the lock and removes what a killed run left. It never waits for another run.
    pub fn open(dir: &Path) -> Result<Self, FetchError> {
        let lock = named(
            "the lock of feed_dir",
            File::options()
                .write(true)
                .create(true)
                .truncate(false)
                .open(dir.join(LOCK)),
        )?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(FetchError::new("another run holds the lock of feed_dir"));
            }
            Err(TryLockError::Error(error)) => return named("the lock of feed_dir", Err(error)),
        }
        let store = Self {
            dir: dir.to_path_buf(),
            lock,
        };
        store.remove_leftovers()?;
        Ok(store)
    }

    /// Removes what a killed run left. It comes before the downloads, which need the space. Only
    /// the holder of the lock calls it, because a run that works has files of the same names.
    fn remove_leftovers(&self) -> Result<(), FetchError> {
        named(NEW, gone(fs::remove_dir_all(self.dir.join(NEW))))?;
        for name in [NEW_CURRENT, DOWNLOAD] {
            named(name, gone(fs::remove_file(self.dir.join(name))))?;
        }
        Ok(())
    }

    /// An empty file for a download. It has no name any more, so it goes with the process.
    pub fn download_file(&self) -> Result<File, FetchError> {
        let path = self.dir.join(DOWNLOAD);
        let create = || {
            let file = File::options()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)?;
            fs::remove_file(&path)?;
            Ok(file)
        };
        named(DOWNLOAD, create())
    }

    /// Reads the current generation. An error is one of this machine, so the data can be good.
    pub fn current(&self) -> Result<Current, FetchError> {
        let target = match fs::read_link(self.dir.join(CURRENT)) {
            Ok(target) => target,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Current::None),
            Err(error) => return named(CURRENT, Err(error)),
        };
        let Some(name) = generation_of(&target) else {
            let why = "the link current does not name a generation";
            return Ok(Current::Bad(why.to_string()));
        };
        let folder = self.dir.join(GENERATIONS).join(name);
        let Some(bytes) = read_file(&folder, META, MAX_META_BYTES)? else {
            return Ok(Current::Bad(format!("{META} is missing")));
        };
        Ok(match Meta::parse(&bytes) {
            Ok(meta) => Current::Good { folder, meta },
            Err(error) => Current::Bad(error.to_string()),
        })
    }

    /// Writes the releases as a new generation, makes it current and removes old ones.
    pub fn write(
        &self,
        releases: &BTreeMap<String, ReleaseData>,
        now: u64,
    ) -> Result<Written, FetchError> {
        let new = self.dir.join(NEW);
        let new_current = self.dir.join(NEW_CURRENT);
        let generations = self.dir.join(GENERATIONS);
        match fs::create_dir(&generations) {
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            created => named(GENERATIONS, created.and_then(|()| sync(&self.dir)))?,
        }

        let generation = free_name(&generations, now)?;
        named(NEW, fs::create_dir(&new))?;
        for (id, data) in releases {
            write_file(&new, &format!("{id}.json"), &data.bytes)?;
        }
        let meta = Meta {
            form_version: FORM_VERSION,
            generation: generation.clone(),
            releases: releases
                .iter()
                .map(|(id, data)| (id.clone(), data.meta.clone()))
                .collect(),
        };
        let bytes = serde_json::to_vec(&meta).map_err(FetchError::new)?;
        write_file(&new, META, &bytes)?;
        // The switch gives readers this file, so it goes through their checks first.
        let read = read_file(&new, META, MAX_META_BYTES)?.unwrap_or_default();
        Meta::parse(&read).map_err(FetchError::new)?;
        named(NEW, sync(&new))?;
        let name = format!("{GENERATIONS}/{generation}");
        named(&name, fs::rename(&new, self.dir.join(&name)))?;

        // A link that cannot be read names no generation to keep.
        let previous = fs::read_link(self.dir.join(CURRENT)).ok();
        let switch = || {
            named(GENERATIONS, sync(&generations))?;
            named(NEW_CURRENT, symlink(&name, &new_current))?;
            named(CURRENT, fs::rename(&new_current, self.dir.join(CURRENT)))
        };
        if let Err(mut error) = switch() {
            // Without this, a switch that fails on every run fills the disk. The folder loses
            // its name first, so the next run removes what stays.
            let removed = fs::rename(self.dir.join(&name), &new)
                .and_then(|()| fs::remove_dir_all(&new))
                .and(gone(fs::remove_file(&new_current)));
            if let Err(why) = removed {
                let line = format_args!("what the run wrote cannot be removed: {why}");
                error.failures.push(bounded(line));
            }
            return Err(error);
        }

        // The new generation is current from here on, so an error no longer stops the run.
        let mut failures = Vec::new();
        if let Err(error) = sync(&self.dir) {
            failures.push(bounded(format_args!("feed_dir: {error}")));
        }
        let mut kept = vec![generation.as_str()];
        kept.extend(previous.as_deref().and_then(generation_of));
        failures.extend(prune(&generations, &kept));
        Ok(Written {
            generation,
            failures,
        })
    }
}

impl Current {
    /// The data of a release: `None` when the generation has none, and the inner error when no
    /// reader can use it. The outer error is one of this machine.
    pub fn release(&self, id: &str) -> Result<Option<Result<ReleaseData, String>>, FetchError> {
        let (folder, meta) = match self {
            Self::None => return Ok(None),
            Self::Bad(why) => return Ok(Some(Err(why.clone()))),
            Self::Good { folder, meta } => match meta.releases.get(id) {
                Some(meta) => (folder, meta),
                None => return Ok(None),
            },
        };
        let name = format!("{id}.json");
        let Some(bytes) = read_file(folder, &name, MAX_RELEASE_FILE_BYTES)? else {
            return Ok(Some(Err(format!("{name} is missing"))));
        };
        if sha256(&bytes) != meta.file_sha256 {
            return Ok(Some(Err(format!("{name} has another checksum"))));
        }
        Ok(Some(match ReleaseFile::parse(&bytes) {
            Err(error) => Err(error.to_string()),
            Ok(file) if file.release != id => Err(format!("{name} is of another release")),
            Ok(file) if file.entries.len() != meta.entries as usize => {
                Err(format!("{name} has another number of entries"))
            }
            Ok(_) => Ok(ReleaseData {
                meta: meta.clone(),
                bytes,
            }),
        }))
    }

    /// Whether the generation holds exactly these releases, each with an undamaged file.
    pub fn is_same(&self, releases: &BTreeMap<String, ReleaseData>) -> Result<bool, FetchError> {
        let Self::Good { meta, .. } = self else {
            return Ok(false);
        };
        let new = releases.iter().map(|(id, data)| (id, &data.meta));
        if !meta.releases.iter().eq(new) {
            return Ok(false);
        }
        for (id, data) in releases {
            if self.release(id)?.and_then(Result::ok).as_ref() != Some(data) {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// The generation that a target of the link `current` names.
fn generation_of(target: &Path) -> Option<&str> {
    let name = target
        .to_str()?
        .strip_prefix(GENERATIONS)?
        .strip_prefix('/')?;
    valid_generation(name).then_some(name)
}

/// The name of a generation of the time `now`, or of the next second whose name is free.
fn free_name(generations: &Path, now: u64) -> Result<String, FetchError> {
    let mut second = now;
    loop {
        let time = format_utc(second).map_err(|_| FetchError::new("no free name is left"))?;
        let name = time.replace(['-', ':'], "");
        match fs::symlink_metadata(generations.join(&name)) {
            Ok(_) => second += 1,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(name),
            Err(error) => return named(GENERATIONS, Err(error)),
        }
    }
}

/// Removes the generations that are neither among the newest nor `kept`. Gives a line for each
/// one that stays by an error.
fn prune(generations: &Path, kept: &[&str]) -> Vec<String> {
    let line = |name: &str, error: io::Error| {
        bounded(format_args!("an old generation stays: {name}: {error}"))
    };
    let list = || -> io::Result<Vec<String>> {
        let mut names = Vec::new();
        for entry in fs::read_dir(generations)? {
            let entry = entry?;
            let name = entry.file_name().into_string().unwrap_or_default();
            if valid_generation(&name) && entry.file_type()?.is_dir() {
                names.push(name);
            }
        }
        Ok(names)
    };
    let mut names = match list() {
        Ok(names) => names,
        Err(error) => return vec![line(GENERATIONS, error)],
    };
    names.sort_unstable_by(|a, b| b.cmp(a));
    names
        .iter()
        .skip(KEPT)
        .filter(|name| !kept.contains(&name.as_str()))
        .filter_map(|name| {
            let removed = gone(fs::remove_dir_all(generations.join(name)));
            removed.err().map(|error| line(name, error))
        })
        .collect()
}

/// The bytes of a file, and one byte over `max` when it has more, so that the form refuses it.
/// `None` when there is no file.
fn read_file(folder: &Path, name: &str, max: usize) -> Result<Option<Vec<u8>>, FetchError> {
    let read = || -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        File::open(folder.join(name))?
            .take(max as u64 + 1)
            .read_to_end(&mut bytes)?;
        Ok(bytes)
    };
    match read() {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => named(name, Err(error)),
    }
}

fn write_file(folder: &Path, name: &str, bytes: &[u8]) -> Result<(), FetchError> {
    let write = || {
        let mut file = File::create_new(folder.join(name))?;
        file.write_all(bytes)?;
        file.sync_all()
    };
    named(name, write())
}

fn sync(folder: &Path) -> io::Result<()> {
    File::open(folder)?.sync_all()
}

pub(crate) fn sha256(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    /// A new empty folder of one test, removed at its end.
    struct Folder(PathBuf);

    impl Folder {
        fn new() -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            loop {
                let n = NEXT.fetch_add(1, Ordering::Relaxed);
                let name = format!("seawall-fetch-names-{}-{n}", std::process::id());
                let path = std::env::temp_dir().join(name);
                match fs::create_dir(&path) {
                    Ok(()) => return Self(path),
                    // A killed run left it, and this process got the id of that one.
                    Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                    Err(error) => panic!("{}: {error}", path.display()),
                }
            }
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_generation_is_named_by_its_time_or_the_next_free_second() {
        let folder = Folder::new();
        let dir = &folder.0;
        // 2023-11-14T22:13:59Z
        let now = 1_700_000_039;
        assert_eq!(free_name(dir, now).unwrap(), "20231114T221359Z");
        fs::create_dir(dir.join("20231114T221359Z")).unwrap();
        fs::write(dir.join("20231114T221400Z"), "").unwrap();
        assert_eq!(free_name(dir, now).unwrap(), "20231114T221401Z");
    }

    #[test]
    fn the_link_names_a_generation_in_one_form_only() {
        let of = |target: &str| generation_of(Path::new(target)).map(str::to_string);
        assert_eq!(
            of("generations/20231114T221359Z").as_deref(),
            Some("20231114T221359Z")
        );
        for target in [
            "",
            "generations",
            "generations/",
            "generations/.new",
            "generations/20231114T221359Z/",
            "generations20231114T221359Z",
            "/generations/20231114T221359Z",
            "../generations/20231114T221359Z",
            "generations/../20231114T221359Z",
        ] {
            assert_eq!(of(target), None, "{target}");
        }
    }
}
