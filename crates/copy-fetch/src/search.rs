//! The search for each package in the dated states of the archives, and the downloads.
//!
//! crates/copy-fetch/README.md, "How it finds a package", gives the steps. A name goes into an address
//! only when a signed list has it, and a version only from a signed list or from the archive.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::rc::Rc;
use std::thread;
use std::time::Duration;

use protocol::debver::compare_debian_versions;

use crate::keys::Key;
use crate::lists::{self, Entry, File, Release};
use crate::openpgp::{self, Refused};
use crate::request::{Arch, Archive, Day, Fetch, Item, Moment, Wanted};
use crate::shelf::{Shelf, StoreError};
use crate::web::{self, SMALL, Web, WebError};

/// The most dated states of one request.
const MAX_STATES: usize = 64;
/// The most first days of a month that the search tries.
const MAX_MONTHS: usize = 24;
/// The Debian archive names a new state before it serves all its files, for most of an hour. A suite
/// that the state of the request lacks comes from the state so many hours earlier.
const EARLIER: [u64; 2] = [6, 24];
/// A file that is missing for so many hours after its state is lost.
const SERVED_AFTER: u64 = 24;
/// The tries of each request to an archive that fails.
const TRIES: u32 = 3;
/// The parts of an archive.
const COMPONENTS: [&str; 7] = [
    "main",
    "contrib",
    "non-free",
    "non-free-firmware",
    "restricted",
    "universe",
    "multiverse",
];

/// What the search works with. The tests replace the archives and the keys.
pub struct Tools<'a> {
    pub web: &'a dyn Web,
    pub keys: &'a [Key],
    /// The wait before the second try of a request. The one before the third is twice as long.
    pub pause: Duration,
    /// The time of the clock.
    pub now: Moment,
}

/// A package in a dated state.
#[derive(Clone)]
struct Place {
    archive: Archive,
    moment: Moment,
    entry: Entry,
}

/// What the search knows about one wanted package.
#[derive(Default)]
struct Found {
    exact: Option<Place>,
    /// The smallest higher version in a suite of the release.
    later: Option<Place>,
    /// Whether the archive was asked for the time of its version.
    asked: bool,
    /// The first time of its version, until the search tried it.
    first_seen: Option<Moment>,
}

struct Search<'a> {
    tools: &'a Tools<'a>,
    shelf: &'a Shelf,
    request: &'a Fetch,
    wanted: Vec<&'a Wanted>,
    /// The places in `wanted` by name.
    by_name: BTreeMap<&'a str, Vec<usize>>,
    found: Vec<Found>,
    /// The wanted names that a signed list has.
    known: BTreeSet<&'a str>,
    /// The states whose suites of the release were loaded.
    states: BTreeSet<Moment>,
    /// The new states that lack a suite, which the archive can still get.
    unserved: BTreeSet<Moment>,
    limited: bool,
    /// The lists that were read, by their checksum, each with its path on the shelf.
    lists: HashMap<String, (String, Rc<Vec<Entry>>)>,
    /// The versions that the Debian archive knows, by name.
    versions: HashMap<&'a str, BTreeSet<String>>,
    report: String,
}

/// Puts the packages of a request on the shelf, and gives the report without its first and last lines.
pub fn run(tools: &Tools, shelf: &Shelf, request: &Fetch) -> Result<String, String> {
    let wanted: Vec<&Wanted> = request
        .items
        .iter()
        .filter_map(|item| match item {
            Item::Package(wanted) => Some(wanted),
            Item::Malformed(_) => None,
        })
        .collect();
    let mut by_name: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (at, wanted) in wanted.iter().enumerate() {
        by_name.entry(&wanted.name).or_default().push(at);
    }
    let mut search = Search {
        tools,
        shelf,
        request,
        found: wanted.iter().map(|_| Found::default()).collect(),
        wanted,
        by_name,
        known: BTreeSet::new(),
        states: BTreeSet::new(),
        unserved: BTreeSet::new(),
        limited: false,
        lists: HashMap::new(),
        versions: HashMap::new(),
        report: String::new(),
    };
    search.find()?;
    search.fetch()?;
    Ok(search.report)
}

impl<'a> Search<'a> {
    fn missing(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.wanted.len()).filter(|at| self.found[*at].exact.is_none())
    }

    fn find(&mut self) -> Result<(), String> {
        if self.wanted.is_empty() {
            return Ok(());
        }
        self.own_suites(self.request.time)?;
        if self.request.release.is_debian() {
            self.by_first_seen()?;
            for month in self.request.time.day.months_back().take(MAX_MONTHS) {
                let unknown = |at: usize| !self.known.contains(self.wanted[at].name.as_str());
                if !self.missing().any(unknown) || !self.own_suites(month)? {
                    break;
                }
                // The month can bring a name whose version the archive can then be asked for.
                self.by_first_seen()?;
            }
            return Ok(());
        }

        let day_of_time = self.request.time.day;
        let days = self.wanted.iter().filter_map(|wanted| wanted.day);
        let days: BTreeSet<_> = days.filter(|day| *day <= day_of_time).collect();
        for day in days.iter().rev() {
            // The state of `time` is the last one of its day.
            if *day < day_of_time && self.wants(*day) && !self.own_suites(day.end())? {
                return Ok(());
            }
        }
        let oldest = days.first().copied().unwrap_or(day_of_time);
        for month in oldest.months_back().take(MAX_MONTHS) {
            let without_day = |at: usize| self.wanted[at].day.is_none();
            if !self.missing().any(without_day) {
                break;
            }
            if !self.own_suites(month)? {
                return Ok(());
            }
        }
        // A newer version can take the place of a package later on its install day. This comes last,
        // because a package that no archive has costs a state here too.
        for day in days.iter().rev() {
            if self.wants(*day) && !self.own_suites(day.start())? {
                return Ok(());
            }
        }
        Ok(())
    }

    /// Whether a package that was installed on this day is missing.
    fn wants(&self, day: Day) -> bool {
        self.missing().any(|at| self.wanted[at].day == Some(day))
    }

    /// Asks the Debian archive when it first had the version of each missing package with a known name,
    /// and loads the state of that time. The newest time goes first, because its state often has the
    /// older packages too.
    fn by_first_seen(&mut self) -> Result<(), String> {
        loop {
            let missing: Vec<usize> = self.missing().collect();
            for at in &missing {
                if !self.found[*at].asked && self.known.contains(self.wanted[*at].name.as_str()) {
                    self.found[*at].asked = true;
                    self.found[*at].first_seen = self.ask(self.wanted[*at])?;
                }
            }
            let times = missing.iter().filter_map(|at| self.found[*at].first_seen);
            let Some(moment) = times.max() else {
                return Ok(());
            };
            if !self.own_suites(moment)? {
                return Ok(());
            }
            let codename = self.request.release.codename();
            for suite in [&format!("{codename}-proposed-updates"), "sid"] {
                let of_moment = |at: usize| self.found[at].first_seen == Some(moment);
                if self.missing().any(of_moment) {
                    self.suite(Archive::Debian, suite, moment, false)?;
                }
            }
            let left = self
                .missing()
                .find(|at| self.found[*at].first_seen == Some(moment));
            if let Some(at) = left
                && self.unserved.contains(&moment)
            {
                let name = &self.wanted[at].name;
                return Err(format!(
                    "{name}: a suite of {moment} has it, and the archive does not serve it yet"
                ));
            }
            for found in &mut self.found {
                if found.first_seen == Some(moment) {
                    found.first_seen = None;
                }
            }
        }
    }

    /// When the Debian archive first had the version of a package whose name a signed list has. The
    /// version leaves only when the archive named it before.
    fn ask(&mut self, wanted: &'a Wanted) -> Result<Option<Moment>, String> {
        let Wanted { name, version, .. } = wanted;
        let about = |error: String| format!("the answer about {name}: {error}");
        if !self.versions.contains_key(name.as_str()) {
            let answer = self.small(&format!("/mr/binary/{name}/"));
            let answer = answer.map_err(|error| about(reason(error)))?;
            let versions = lists::versions(&answer).map_err(|error| about(error.to_owned()))?;
            self.versions.insert(name, versions);
        }
        if !self.versions[name.as_str()].contains(version) {
            return Ok(None);
        }
        self.first_seen(name, version, wanted.arch)
    }

    /// When the Debian archive first had a version that it or a signed list has named.
    fn first_seen(&self, name: &str, version: &str, arch: Arch) -> Result<Option<Moment>, String> {
        let about = |error: String| format!("the answer about {name}: {error}");
        let path = format!("/mr/binary/{name}/{version}/binfiles?fileinfo=1");
        let answer = self.small(&path).map_err(|error| about(reason(error)))?;
        lists::first_seen(&answer, arch).map_err(|error| about(error.to_owned()))
    }

    /// Loads the suites of the release in the state of a moment, once. `false` when the request had
    /// all its states.
    fn own_suites(&mut self, moment: Moment) -> Result<bool, String> {
        if self.states.contains(&moment) {
            return Ok(true);
        }
        if self.states.len() == MAX_STATES {
            self.limited = true;
            return Ok(false);
        }
        self.states.insert(moment);
        let codename = self.request.release.codename();
        let (main, security) = if self.request.release.is_debian() {
            (Archive::Debian, Archive::DebianSecurity)
        } else {
            (Archive::Ubuntu, Archive::Ubuntu)
        };
        for (archive, suite) in [
            (main, codename.to_owned()),
            (main, format!("{codename}-updates")),
            (security, format!("{codename}-security")),
        ] {
            self.suite(archive, &suite, moment, true)?;
        }
        Ok(true)
    }

    /// Whether a state is so new that the archive can still get its files.
    fn is_new(&self, moment: Moment) -> bool {
        let limit = self.tools.now.hours_before(SERVED_AFTER);
        limit.is_none_or(|limit| moment > limit)
    }

    /// Loads one suite of a state. When the state of the request lacks it, an earlier state gives it.
    fn suite(
        &mut self,
        archive: Archive,
        suite: &str,
        moment: Moment,
        own: bool,
    ) -> Result<(), String> {
        if self.load(archive, suite, moment, own)? {
            return Ok(());
        }
        if moment != self.request.time {
            return Ok(());
        }
        for hours in EARLIER {
            if let Some(earlier) = moment.hours_before(hours)
                && self.load(archive, suite, earlier, own)?
            {
                return Ok(());
            }
        }
        let archive = archive.name();
        Err(format!(
            "{archive}/{moment}/dists/{suite}: the archive does not have it"
        ))
    }

    /// Loads the lists of one suite, and looks for every missing package in them. `own` says whether
    /// it is a suite of the release, which can give a later version. `false` when the search goes
    /// on without it.
    fn load(
        &mut self,
        archive: Archive,
        suite: &str,
        moment: Moment,
        own: bool,
    ) -> Result<bool, String> {
        let folder = format!("{}/{moment}/dists/{suite}", archive.name());
        let address = format!("{}/{moment}/dists/{suite}", web::root(archive));
        let failed = |why: &str| format!("{folder}: {why}");
        let line = format!("suite {} {moment} {suite}", archive.name());
        let list = match self.small(&format!("{address}/InRelease")) {
            Ok(list) => list,
            Err(WebError::NotFound) => {
                self.not_found(&line, moment);
                return Ok(false);
            }
            Err(WebError::Failed(why)) => return Err(failed(&why)),
        };
        let text = match openpgp::verify(&list, archive, self.tools.keys) {
            Ok(text) => text,
            // An old state can have the keys of an older release.
            Err(Refused::UnknownSigner) if moment != self.request.time => {
                let _ = writeln!(self.report, "{line} skipped unknown_signer");
                return Ok(false);
            }
            Err(Refused::UnknownSigner) => return Err(failed("no built-in key signed it")),
            Err(Refused::Bad(why)) => return Err(failed(why)),
        };
        let release = Release::parse(&text).map_err(failed)?;
        let named = match archive {
            Archive::Ubuntu => &release.suite,
            Archive::Debian | Archive::DebianSecurity => &release.codename,
        };
        if named.as_deref() != Some(suite) {
            return Err(failed("the signed list is of another suite"));
        }

        let mut lists = Vec::new();
        let i386 = self.wanted.iter().any(|wanted| wanted.arch == Arch::I386);
        for arch in [Some(self.request.arch), i386.then_some(Arch::I386)] {
            let Some(arch) = arch else { continue };
            for component in COMPONENTS {
                let part = format!("{component}/binary-{}", arch.name());
                let packed = release.files.get(&format!("{part}/Packages.xz"));
                let unpacked = release.files.get(&format!("{part}/Packages"));
                let (packed, unpacked) = match (packed, unpacked) {
                    (Some(packed), Some(unpacked)) => (packed, unpacked),
                    // Not every suite has every part.
                    (None, None) if component != "main" => continue,
                    _ => return Err(failed("the signed list lacks a list of packages")),
                };
                let path = format!("{folder}/{part}/by-hash/SHA256/{}", packed.sha256);
                let from = format!("{address}/{part}/Packages.xz");
                let Some(entries) = self.list(&path, &from, packed, unpacked.size)? else {
                    self.not_found(&line, moment);
                    return Ok(false);
                };
                lists.push(entries);
            }
        }
        self.shelf.write(&format!("{folder}/InRelease"), &list)?;
        for entries in lists {
            self.look(archive, moment, own, &entries);
        }
        let _ = writeln!(self.report, "{line} used");
        Ok(true)
    }

    /// Skips a suite when the archive does not have it, or one of its lists.
    fn not_found(&mut self, line: &str, moment: Moment) {
        let _ = writeln!(self.report, "{line} skipped not_found");
        if self.is_new(moment) {
            self.unserved.insert(moment);
        }
    }

    /// The wanted names in a list, which is on the shelf at `path` then. A list that another suite or
    /// state had is not loaded again. `None` when the archive does not have the list.
    fn list(
        &mut self,
        path: &str,
        from: &str,
        packed: &File,
        size: u64,
    ) -> Result<Option<Rc<Vec<Entry>>>, String> {
        if let Some((first, entries)) = self.lists.get(&packed.sha256) {
            if first != path {
                self.shelf.link(first, path)?;
            }
            return Ok(Some(entries.clone()));
        }
        match self.file(path, from, packed) {
            Ok(()) => {}
            Err(WebError::NotFound) => return Ok(None),
            Err(WebError::Failed(why)) => return Err(format!("{path}: {why}")),
        }
        let names = self.by_name.keys().copied().collect();
        let entries = lists::packed_packages(self.shelf.open(path)?, size, &names)
            .map_err(|error| format!("{path}: {error}"))?;
        let entries = Rc::new(entries);
        let first = (path.to_owned(), entries.clone());
        self.lists.insert(packed.sha256.clone(), first);
        Ok(Some(entries))
    }

    /// Looks for the missing packages among the entries of a list.
    fn look(&mut self, archive: Archive, moment: Moment, own: bool, entries: &[Entry]) {
        for entry in entries {
            let Some((name, places)) = self.by_name.get_key_value(entry.name.as_str()) else {
                continue;
            };
            self.known.insert(name);
            for at in places {
                let (wanted, found) = (self.wanted[*at], &mut self.found[*at]);
                if found.exact.is_some() || wanted.arch.name() != entry.arch {
                    continue;
                }
                let place = || {
                    Some(Place {
                        archive,
                        moment,
                        entry: entry.clone(),
                    })
                };
                let higher =
                    |than: &str| compare_debian_versions(&entry.version, than) == Ordering::Greater;
                if entry.version == wanted.version {
                    found.exact = place();
                } else if own && higher(&wanted.version) {
                    let first = found.later.as_ref();
                    if first.is_none_or(|first| {
                        compare_debian_versions(&entry.version, &first.entry.version)
                            == Ordering::Less
                    }) {
                        found.later = place();
                    }
                }
            }
        }
    }

    /// Loads the packages, and writes the line of each one and of each malformed line.
    fn fetch(&mut self) -> Result<(), String> {
        let request = self.request;
        let mut at = 0;
        for item in &request.items {
            let line = match item {
                Item::Malformed(number) => format!("line {number} gap malformed"),
                Item::Package(wanted) => {
                    let result = self.package(at)?;
                    at += 1;
                    let Wanted {
                        name,
                        arch,
                        version,
                        ..
                    } = wanted;
                    format!("package {name} {} {version} {result}", arch.name())
                }
            };
            let _ = writeln!(self.report, "{line}");
        }
        Ok(())
    }

    /// Loads one package, and gives the end of its line.
    fn package(&self, at: usize) -> Result<String, String> {
        let found = &self.found[at];
        let (kind, place) = match (&found.exact, &found.later) {
            (Some(place), _) => ("exact".to_owned(), place),
            (None, Some(place)) => (format!("later {}", place.entry.version), place),
            (None, None) => {
                let known = self.known.contains(self.wanted[at].name.as_str());
                return Ok(match (self.limited, known) {
                    (true, _) => "gap search_limit",
                    (false, true) => "gap no_version",
                    (false, false) => "gap unknown_name",
                }
                .to_owned());
            }
        };
        let Place {
            archive,
            moment,
            entry,
        } = place;
        let path = format!("{}/{moment}/{}", archive.name(), entry.path);
        // The name of a file can hold `%3a`, which an address needs as `%253a`.
        let address = entry.path.replace('%', "%25");
        let from = format!("{}/{moment}/{address}", web::root(*archive));
        match self.file(&path, &from, &entry.file) {
            Ok(()) => {
                let File { sha256, size } = &entry.file;
                Ok(format!("{kind} {path} {sha256} {size}"))
            }
            Err(WebError::NotFound) if self.can_still_come(place, self.wanted[at].arch)? => {
                Err(format!("{path}: the archive does not serve it yet"))
            }
            // Lost files stay lost, and one of them must not block the copy for good.
            Err(WebError::NotFound) => Ok("gap not_in_archive".to_owned()),
            Err(WebError::Failed(why)) => Err(format!("{path}: {why}")),
        }
    }

    /// Whether the archive can still get a package that it does not serve. A new state also names
    /// packages that the archive has had for long, so the first time of the package decides.
    fn can_still_come(&self, place: &Place, arch: Arch) -> Result<bool, String> {
        if place.archive == Archive::Ubuntu || !self.is_new(place.moment) {
            return Ok(false);
        }
        let first = self.first_seen(&place.entry.name, &place.entry.version, arch)?;
        Ok(first.is_none_or(|first| self.is_new(first)))
    }

    /// Loads a file with a signed checksum, unless the shelf has it.
    fn file(&self, path: &str, from: &str, signed: &File) -> Result<(), WebError> {
        if self.shelf.has(path, signed).map_err(WebError::Failed)? {
            return Ok(());
        }
        let limits = web::file_limits(signed.size);
        self.tries(|| {
            let stored = self
                .shelf
                .store(path, signed, |out| self.tools.web.get(from, limits, out));
            match stored {
                Ok(()) => Ok(Ok(())),
                Err(StoreError::Source(error)) => Err(error),
                Err(StoreError::Content) => Err(WebError::Failed(
                    "the content is not the signed one".to_owned(),
                )),
                // Another try cannot help.
                Err(StoreError::Shelf(why)) => Ok(Err(WebError::Failed(why))),
            }
        })?
    }

    /// Loads an `InRelease` or an answer about a package.
    fn small(&self, path: &str) -> Result<Vec<u8>, WebError> {
        self.tries(|| {
            let mut answer = Vec::new();
            self.tools.web.get(path, SMALL, &mut answer)?;
            Ok(answer)
        })
    }

    /// Repeats a request that failed. A 404 is an answer, which another try does not change.
    fn tries<T>(&self, mut attempt: impl FnMut() -> Result<T, WebError>) -> Result<T, WebError> {
        for number in 1..TRIES {
            match attempt() {
                Err(WebError::Failed(_)) => thread::sleep(self.tools.pause * number),
                answered => return answered,
            }
        }
        attempt()
    }
}

/// The words for an error that ends the run.
fn reason(error: WebError) -> String {
    match error {
        WebError::NotFound => "the archive does not have it".to_owned(),
        WebError::Failed(why) => why,
    }
}
