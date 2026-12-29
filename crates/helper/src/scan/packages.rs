//! The package of a file and whether the file is the one of its package, from the files of dpkg and from
//! `dpkg --verify`.
//!
//! `dpkg --verify` opens the files of a package through their links, and it says nothing about a file with
//! no checksum. So it starts only when the path guard lets each path of the package pass, and a file is
//! `verified` only when a checksum list has it too.

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};
use std::path::Path;
use std::time::Duration;

use protocol::names;
use protocol::parse::dpkg_info::{
    Difference, diversions, list_paths, listed_package, summed_paths, verified,
};
use protocol::tables::Program;

use super::links::{End, Files};
use super::time::{Repeated, Time};
use super::{Cannot, Programs};
use crate::fsops::{self, FsError};

/// The most packages that are compared.
const MAX_COMPARED: usize = 64;
/// The most time of one comparison.
const COMPARE_TIME: Duration = Duration::from_secs(60);
/// The most bytes of the file of the diversions.
const MAX_DIVERSIONS: usize = 1024 * 1024;
/// The most bytes of the file list or of the checksum list of a package that is compared.
const MAX_LIST: usize = 64 * 1024 * 1024;

/// The folders of `/` that a system with a merged `/usr` has as links to those of `/usr`.
const MERGED: [&str; 7] = ["bin", "lib", "lib32", "lib64", "libo32", "libx32", "sbin"];

/// The state of a file against its package.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum State {
    Verified,
    Modified,
    Unknown,
}

impl State {
    pub(super) fn word(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Modified => "modified",
            Self::Unknown => "unknown",
        }
    }
}

/// What `dpkg` said about one package.
struct Compared {
    /// The files with a checksum, as hashes of their mapped paths.
    summed: HashSet<u64>,
    /// The files that differ, with their mapped paths.
    named: Vec<(Difference, Vec<u8>)>,
}

impl Compared {
    /// What `dpkg` said about the file at the mapped path: nothing, or the difference. After the path of a
    /// missing file, a reason can stand in brackets.
    fn difference(&self, path: &[u8]) -> Option<Difference> {
        let names = |difference: Difference, named: &[u8]| match named.strip_prefix(path) {
            Some(b"") => true,
            Some(rest) => difference == Difference::Other && rest.starts_with(b" ("),
            None => false,
        };
        let mut found = self.named.iter().filter(|(d, named)| names(*d, named));
        found.next().map(|(difference, _)| *difference)
    }
}

/// One diversion, with mapped paths.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Diverted {
    from: Vec<u8>,
    to: Vec<u8>,
    by: Option<String>,
}

pub(super) struct Packages<'a> {
    files: &'a Files<'a>,
    /// The folder of the lists, after links.
    folder: Vec<u8>,
    /// The names of [`MERGED`] that are links to their folder in `/usr`.
    merged: Vec<&'static str>,
    /// Every package with a list, sorted.
    names: Vec<String>,
    keys: RandomState,
    /// The hash of each listed path with the index of its package, sorted.
    listed: Vec<(u64, u32)>,
    /// `None` when the diversions cannot be read.
    diverted: Option<Vec<Diverted>>,
    /// The results of `dpkg`, by the index of the package. `None` for one without a result.
    compared: HashMap<u32, Option<Compared>>,
    dpkg: Repeated<'a>,
}

fn unreadable() -> Cannot {
    Cannot("the file lists of dpkg cannot be read".to_string())
}

impl<'a> Packages<'a> {
    /// Reads the lists of every package, at most `max` bytes, and the diversions. When the time of the
    /// scan is over, the rest of the lists stays unread, and the walk does not start.
    pub(super) fn new(
        files: &'a Files<'a>,
        programs: Programs<'a>,
        max: usize,
        time: &Time,
    ) -> Result<Self, Cannot> {
        let End::At(folder) = files.follow(names::DPKG_INFO.debian.as_bytes()) else {
            return Err(unreadable());
        };
        let merged = MERGED.into_iter().filter(|name| {
            let target = match fsops::look_no_links(&files.real(format!("/{name}").as_bytes())) {
                Ok(Some((_, Some(target)))) => target,
                _ => return false,
            };
            let usr = Path::new("usr").join(name);
            target == usr || target == Path::new("/").join(usr)
        });
        let mut packages = Self {
            files,
            folder,
            merged: merged.collect(),
            names: Vec::new(),
            keys: RandomState::new(),
            listed: Vec::new(),
            diverted: None,
            compared: HashMap::new(),
            dpkg: Repeated::new(programs, Program::Dpkg, COMPARE_TIME),
        };
        packages.read_lists(max, time)?;
        packages.diverted = packages.read_diversions();
        Ok(packages)
    }

    fn read_lists(&mut self, max: usize, time: &Time) -> Result<(), Cannot> {
        let names = fsops::list_names(&self.files.real(&self.folder)).map_err(|_| unreadable())?;
        let names = names.iter().filter_map(|name| listed_package(name));
        self.names = names.map(str::to_string).collect();
        self.names.sort_unstable();
        let mut left = max;
        let mut listed = Vec::new();
        for (i, name) in self.names.iter().enumerate() {
            if time.is_over() {
                break;
            }
            let text = match self.read(name, "list", left) {
                Ok(text) => text,
                // dpkg removed the package after the listing.
                Err(e) if e.is_missing() => continue,
                Err(_) => return Err(unreadable()),
            };
            left = left.checked_sub(text.len()).ok_or_else(|| {
                Cannot("the file lists of dpkg are over the limit of the helper".to_string())
            })?;
            let i = u32::try_from(i).map_err(|_| unreadable())?;
            let paths = list_paths(&text)?;
            let hashes = paths.iter().map(|path| (self.hash(&self.mapped(path)), i));
            listed.extend(hashes);
        }
        listed.sort_unstable();
        listed.shrink_to_fit();
        self.listed = listed;
        Ok(())
    }

    /// The bytes of a file of the package in the folder of dpkg, `max` and one more.
    fn read(&self, package: &str, kind: &str, max: usize) -> Result<Vec<u8>, FsError> {
        let name = [
            &self.folder[..],
            b"/",
            package.as_bytes(),
            b".",
            kind.as_bytes(),
        ]
        .concat();
        fsops::read_no_follow_max(&self.files.real(&name), max)
    }

    /// The diversions. No file means that there is none, and `None` that nobody knows them.
    fn read_diversions(&self) -> Option<Vec<Diverted>> {
        let path = names::DPKG_DIVERSIONS.debian.as_bytes();
        let path = match self.files.follow(path) {
            End::At(path) => path,
            End::Missing => return Some(Vec::new()),
            End::Stopped | End::Failed => return None,
        };
        let text = match fsops::read_no_follow_max(&self.files.real(&path), MAX_DIVERSIONS) {
            Ok(text) if text.len() <= MAX_DIVERSIONS => text,
            _ => return None,
        };
        let read = diversions(&text).ok()?;
        let diverted = read.iter().map(|diversion| Diverted {
            from: self.mapped(diversion.from),
            to: self.mapped(diversion.to),
            by: diversion.by.map(str::to_string),
        });
        let mut diverted: Vec<Diverted> = diverted.collect();
        // A package for a merged `/usr` can divert `/bin/x` and `/usr/bin/x`, which are one file there.
        diverted.sort_unstable();
        diverted.dedup();
        Some(diverted)
    }

    /// The path as the walk sees it: a file in `/bin` is in `/usr/bin` on a system with a merged `/usr`.
    fn mapped(&self, path: &[u8]) -> Vec<u8> {
        let rest = path.strip_prefix(b"/").unwrap_or(path);
        let first = rest.split(|&c| c == b'/').next().unwrap_or_default();
        let merged = first.len() < rest.len() && self.merged.iter().any(|m| m.as_bytes() == first);
        let usr: &[u8] = if merged { b"/usr/" } else { b"/" };
        [usr, rest].concat()
    }

    fn hash(&self, path: &[u8]) -> u64 {
        self.keys.hash_one(path)
    }

    /// The packages that list the mapped path, sorted by their names.
    fn that_list(&self, path: &[u8]) -> impl Iterator<Item = u32> {
        let hash = self.hash(path);
        let start = self.listed.partition_point(|(h, _)| *h < hash);
        let same = self.listed[start..].iter();
        same.take_while(move |(h, _)| *h == hash).map(|(_, i)| *i)
    }

    /// Whether the file at `path` has a package.
    pub(super) fn has(&self, path: &[u8]) -> bool {
        self.owner(path).0.is_some()
    }

    /// The package of the file at `path`, and its state. No package gives `None` and an unknown state.
    pub(super) fn package_of(&mut self, path: &[u8], time: &Time) -> (Option<String>, State) {
        let (package, sides) = self.owner(path);
        let Some(package) = package else {
            return (None, State::Unknown);
        };
        let name = self.names[package as usize].clone();
        if self.diverted.is_none() {
            return (Some(name), State::Unknown);
        }
        let hash = self.hash(path);
        let Some(compared) = self.compare(package, time) else {
            return (Some(name), State::Unknown);
        };
        let difference = |path: &Vec<u8>| compared.difference(path);
        let state = match sides {
            // `dpkg` says nothing about a file that another package put aside, so its silence proves
            // nothing.
            Some(sides)
                if sides
                    .iter()
                    .any(|p| difference(p) == Some(Difference::Content)) =>
            {
                State::Modified
            }
            Some(_) => State::Unknown,
            None => match compared.difference(path) {
                Some(Difference::Content) => State::Modified,
                None if compared.summed.contains(&hash) => State::Verified,
                _ => State::Unknown,
            },
        };
        (Some(name), state)
    }

    /// The package of the path, and for a side of a diversion the paths under which `dpkg` can name it.
    fn owner(&self, path: &[u8]) -> (Option<u32>, Option<Vec<Vec<u8>>>) {
        let diverted = self.diverted.as_deref().unwrap_or_default();
        let sides: Vec<&Diverted> = diverted
            .iter()
            .filter(|d| d.from == path || d.to == path)
            .collect();
        let made_it = |package: u32, by: &str| {
            let name = &self.names[package as usize];
            name == by || name.split(':').next() == Some(by)
        };
        match sides[..] {
            [] => (self.that_list(path).next(), None),
            [side] if side.from == path => {
                let by = side.by.as_deref();
                let by = by.and_then(|by| self.that_list(path).find(|p| made_it(*p, by)));
                (by, Some(vec![path.to_vec()]))
            }
            [side] => {
                let by = side.by.as_deref();
                let other = |p: &u32| by.is_none_or(|by| !made_it(*p, by));
                let package = self.that_list(&side.from).find(other);
                (package, Some(vec![path.to_vec(), side.from.clone()]))
            }
            _ => (None, Some(Vec::new())),
        }
    }

    /// The result of `dpkg` for the package. Each package is compared at most once.
    fn compare(&mut self, package: u32, time: &Time) -> Option<&Compared> {
        if !self.compared.contains_key(&package) {
            let compared = if self.compared.len() < MAX_COMPARED {
                self.run_dpkg(package, time)
            } else {
                None
            };
            // A package over the limit is not kept, so the list cannot grow.
            if compared.is_none() && self.compared.len() >= MAX_COMPARED {
                return None;
            }
            self.compared.insert(package, compared);
        }
        self.compared[&package].as_ref()
    }

    fn run_dpkg(&mut self, package: u32, time: &Time) -> Option<Compared> {
        let name = self.names[package as usize].clone();
        if !self.may_look(&name, time) {
            return None;
        }
        let output = self.dpkg.output(&["--verify", &name], time)?;
        if !output.success() {
            return None;
        }
        let named = verified(&output.stdout).ok()?;
        let named = named.iter().map(|(what, path)| (*what, self.mapped(path)));
        let named = named.collect();
        let sums = self.read(&name, "md5sums", MAX_LIST).ok()?;
        if sums.len() > MAX_LIST {
            return None;
        }
        let summed = summed_paths(&sums).ok()?;
        let summed = summed.iter().map(|path| self.hash(&self.mapped(path)));
        Some(Compared {
            summed: summed.collect(),
            named,
        })
    }

    /// Whether `dpkg` can look at each file of the package: the path guard lets each path pass, links
    /// included, and each link has an end. A file that is missing stops nothing.
    fn may_look(&self, package: &str, time: &Time) -> bool {
        let Ok(text) = self.read(package, "list", MAX_LIST) else {
            return false;
        };
        let (Ok(paths), Some(diverted)) = (list_paths(&text), &self.diverted) else {
            return false;
        };
        if text.len() > MAX_LIST {
            return false;
        }
        // Two diversions can have one mapped path.
        let mut moved: HashMap<&[u8], Vec<&Diverted>> = HashMap::new();
        for diversion in diverted {
            moved.entry(&diversion.from).or_default().push(diversion);
        }
        let passes = |path: &[u8]| {
            let end = self.files.follow(path);
            matches!(end, End::At(_) | End::Missing) && !time.is_over()
        };
        paths.iter().all(|path| {
            let mut new_places = moved.get(&self.mapped(path)[..]).into_iter().flatten();
            passes(path) && new_places.all(|diverted| passes(&diverted.to))
        })
    }
}
