//! `scan`: one walk over the local file systems that collects every class of file on the way
//! (docs/designs/check_library.md, "The scan").
//!
//! The walk opens folders only. It never prints the content of a file, the target of a link or an entry
//! outside a class, and it follows no link, except on the way to a home folder and to a file of a package
//! that `dpkg` will open. A name can hold any byte, so a path prints with [`escape`].
//!
//! The parts: `mounts` says what the walk opens and which paths nobody may look up, `links` follows a
//! path behind that guard, `owners` names an id, `packages` compares a setuid file with its package,
//! `answer` holds the lines with their limits, and `time` runs a program within the time of the scan.

use std::collections::{BTreeSet, HashSet};
use std::ffi::OsString;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::time::{Duration, Instant};

use protocol::facts::{Fact, NO_PACKAGE, escape};
use protocol::tables::{Program, patterns_of};

use crate::fsops::{self, Entry, FsError, Kind, Meta};
use crate::inspect::Cannot;
use crate::run::{RunError, Within};

mod answer;
mod links;
mod mounts;
mod owners;
mod packages;
#[cfg(test)]
mod tests;
mod time;

use answer::{Answer, NO_PACKAGE_FILES, USER_FILES, of_kind};
use links::{End, Files};
use mounts::{Mounts, is_within};
use owners::{Database, Name, Owners};
use packages::Packages;
use time::Time;

/// Runs a program with these arguments for at most this time.
pub(crate) type Programs<'a> = &'a dyn Fn(Program, &[&str], Duration) -> Result<Within, RunError>;

/// The limits of a scan. A test has smaller ones.
struct Limits {
    /// The time of the whole scan, its programs included. The caller of the root service waits a little
    /// longer.
    time: Duration,
    /// The bytes of the answer.
    answer: usize,
    /// The bytes of the names of the folders that wait.
    waiting: usize,
    /// The names of a folder that are sorted and read at once.
    part: usize,
    /// The bytes of the file lists of dpkg.
    lists: usize,
    /// The bytes of a path.
    path: usize,
}

impl Limits {
    fn new() -> Self {
        Self {
            time: Duration::from_secs(240),
            answer: Fact::Scan.max_output(),
            waiting: 64 * 1024 * 1024,
            part: 65_536,
            lists: 256 * 1024 * 1024,
            path: 4095,
        }
    }
}

/// The most time of `ionice`.
const PRIORITY_TIME: Duration = Duration::from_secs(10);

/// The most bytes of `/etc/passwd`, `/etc/group` and `/etc/nsswitch.conf`.
const MAX_ACCOUNTS: usize = 32 * 1024 * 1024;

/// The logs that the login tools need with a wider mode.
const LOGIN_LOGS: [&[u8]; 3] = [b"/var/log/wtmp", b"/var/log/btmp", b"/var/log/lastlog"];

/// The files of a home folder that name a host or an address, or hold a password, and their kinds.
const HOME_FILES: [(&[u8], &str); 4] = [
    (b".netrc", "netrc"),
    (b".rhosts", "rhosts"),
    (b".shosts", "shosts"),
    (b".forward", "forward"),
];

/// The files that a shell reads at its start or its end.
const SHELL_FILES: [&[u8]; 15] = [
    b".profile",
    b".bashrc",
    b".bash_profile",
    b".bash_login",
    b".bash_logout",
    b".zshenv",
    b".zprofile",
    b".zshrc",
    b".zlogin",
    b".zlogout",
    b".kshrc",
    b".cshrc",
    b".tcshrc",
    b".login",
    b".logout",
];

/// The folders where systemd keeps the files of a dynamic user. While its service does not run, the id of
/// the user has no name.
const DYNAMIC_FOLDERS: [&[u8]; 3] = [
    b"/var/lib/private",
    b"/var/cache/private",
    b"/var/log/private",
];
/// The ids that systemd gives to dynamic users.
const DYNAMIC_IDS: std::ops::RangeInclusive<u32> = 61_184..=65_519;

/// What a scan needs from the machine.
struct Machine<'a> {
    /// The folder that holds the files of the target: `/` outside the tests.
    root: &'a Path,
    /// Reads the mounts of this process, or gives `None` when they cannot be read.
    own_mounts: &'a dyn Fn() -> Option<Vec<u8>>,
    /// The mounts of process 1, or `None` when they cannot be read.
    target_mounts: Option<&'a [u8]>,
    /// The time since the start.
    clock: &'a dyn Fn() -> Duration,
    programs: Programs<'a>,
    /// The id of root, which a test does not have.
    root_id: u32,
    limits: Limits,
}

/// Walks the file systems of this machine without the excluded paths. `own_id` is the id of this process,
/// whose priority is the lowest already.
pub(crate) fn scan(excluded: &[&str], programs: Programs, own_id: u32) -> Result<String, Cannot> {
    let start = Instant::now();
    // The scan is right with any class of the disk, so a failure changes nothing.
    let _ = programs(
        Program::Ionice,
        &["-c", "3", "-p", &own_id.to_string()],
        PRIORITY_TIME,
    );
    let target_mounts = fsops::mount_list("1").ok();
    let machine = Machine {
        root: Path::new("/"),
        own_mounts: &|| fsops::mount_list("self").ok(),
        target_mounts: target_mounts.as_deref(),
        clock: &|| start.elapsed(),
        programs,
        root_id: 0,
        limits: Limits::new(),
    };
    scan_on(&machine, excluded)
}

fn scan_on(machine: &Machine, excluded: &[&str]) -> Result<String, Cannot> {
    scan_with(machine, excluded, |walk| walk.all())
}

/// Prepares the walk, hands it to `go`, and gives the answer.
fn scan_with(
    machine: &Machine,
    excluded: &[&str],
    go: impl FnOnce(&mut Walk),
) -> Result<String, Cannot> {
    let time = Time {
        clock: machine.clock,
        end: machine.limits.time,
    };
    let excluded: Vec<&[u8]> = excluded.iter().map(|path| path.as_bytes()).collect();
    let own_mounts = (machine.own_mounts)()
        .ok_or_else(|| Cannot("the list of the mounts cannot be read".to_string()))?;
    let mounts = Mounts::new(&own_mounts, machine.target_mounts, &excluded)?;
    let files = Files {
        root: machine.root,
        mounts: &mounts,
    };
    let text = |path: &str| {
        let bytes = fsops::read_config_max(&files.real(path.as_bytes()), MAX_ACCOUNTS).ok();
        let bytes = bytes.filter(|bytes| bytes.len() <= MAX_ACCOUNTS);
        bytes.map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
    };
    let required =
        |path: &str| text(path).ok_or_else(|| Cannot(format!("{path} is missing or unreadable")));
    let owners = Owners::new(
        &required("/etc/passwd")?,
        &required("/etc/group")?,
        text("/etc/nsswitch.conf").as_deref(),
        machine.programs,
    )?;
    let packages = Packages::new(&files, machine.programs, machine.limits.lists, &time)?;
    let mut walk = Walk {
        machine,
        files: &files,
        excluded,
        time,
        owners,
        packages,
        homes: HashSet::new(),
        home_folder: None,
        relied: HashSet::new(),
        answer: Answer::new(machine.limits.answer, &mounts.left_out),
    };
    go(&mut walk);
    let late = walk.time.is_over();
    Ok(walk.answer.text(late))
}

/// The folder of a path and its last name. `/` is in no folder.
fn split(path: &[u8]) -> (&[u8], &[u8]) {
    match path.iter().rposition(|&c| c == b'/') {
        Some(0) => (b"/", &path[1..]),
        Some(at) => (&path[..at], &path[at + 1..]),
        None => (b"", path),
    }
}

fn joined(folder: &[u8], name: &[u8]) -> Vec<u8> {
    let slash: &[u8] = if folder == b"/" { b"" } else { b"/" };
    [folder, slash, name].concat()
}

/// The class of a system file at the path.
fn system_class(path: &[u8]) -> Option<&'static str> {
    let in_folder_of = |id| {
        let folders = patterns_of(id, Some(protocol::release::Family::Debian));
        let mut folders = folders.unwrap_or_default().iter();
        folders.any(|folder| is_within(path, folder.as_bytes()))
    };
    if in_folder_of("bin_dirs") {
        Some("system_program")
    } else if in_folder_of("lib_dirs") {
        Some("system_library")
    } else {
        None
    }
}

struct Walk<'a> {
    machine: &'a Machine<'a>,
    files: &'a Files<'a>,
    excluded: Vec<&'a [u8]>,
    time: Time<'a>,
    owners: Owners<'a>,
    packages: Packages<'a>,
    /// The home folders of the accounts, after links.
    homes: HashSet<Vec<u8>>,
    /// `/home` after links. Each folder in it is a home folder too.
    home_folder: Option<Vec<u8>>,
    /// Where the answer for a file came from another of its paths: the mount point of the path that the walk
    /// met, and that of the other one.
    relied: HashSet<(Vec<u8>, Vec<u8>)>,
    answer: Answer,
}

impl Walk<'_> {
    fn all(&mut self) {
        let mounts = self.files.mounts;
        for path in &mounts.unread {
            self.unread(path);
        }
        self.find_homes();
        for mount in &mounts.walked {
            self.mount(mount);
        }
        self.check_relied();
    }

    /// Makes a mount unread when a line of it, or a line that it does not have, came from another path of a
    /// file, and one of the two mounts is not the same any more.
    fn check_relied(&mut self) {
        let relied = std::mem::take(&mut self.relied);
        if relied.is_empty() {
            return;
        }
        let text = (self.machine.own_mounts)();
        let points = relied.iter().flat_map(|(read, other)| [read, other]);
        let mounts = self.files.mounts;
        let changed = mounts.changed(text.as_deref(), points);
        let is_changed =
            |(read, other): &&(Vec<u8>, Vec<u8>)| changed.contains(read) || changed.contains(other);
        let unread: BTreeSet<&Vec<u8>> = relied
            .iter()
            .filter(is_changed)
            .map(|(read, _)| read)
            .collect();
        for point in unread {
            self.unread(point);
        }
    }

    /// Notes that the answer for the file at `path` came from its path `other`.
    fn rely(&mut self, path: &[u8], other: &[u8]) {
        let mounts = self.files.mounts;
        self.relied
            .insert((mounts.point_of(path), mounts.point_of(other)));
    }

    fn unread(&mut self, path: &[u8]) {
        self.answer.add("unread", &[], &escape(path));
    }

    fn is_excluded(&self, path: &[u8]) -> bool {
        self.excluded.iter().any(|folder| is_within(path, folder))
    }

    /// Finds the home folders. One that is missing, or that the path guard stops, gives no line.
    fn find_homes(&mut self) {
        let homes: Vec<Vec<u8>> = {
            let homes = self.owners.homes().map(str::as_bytes);
            let homes = homes.filter(|home| home.starts_with(b"/") && !self.is_excluded(home));
            homes.map(<[u8]>::to_vec).collect()
        };
        let mut seen = HashSet::new();
        for home in homes {
            if self.time.is_over() || !seen.insert(home.clone()) {
                continue;
            }
            match self.files.follow(&home) {
                End::At(path) if path != b"/" => {
                    self.homes.insert(path);
                }
                End::At(_) | End::Missing | End::Stopped => {}
                End::Failed => self.unread(&home),
            }
        }
        if !self.is_excluded(b"/home") {
            match self.files.follow(b"/home") {
                End::At(path) => self.home_folder = Some(path),
                End::Missing | End::Stopped => {}
                End::Failed => self.unread(b"/home"),
            }
        }
    }

    fn is_home(&self, folder: &[u8]) -> bool {
        self.homes.contains(folder)
            || folder != b"/" && self.home_folder.as_deref() == Some(split(folder).0)
    }

    /// Whether a new look at the mounts of this process shows that the mount is gone.
    fn has_ended(&self, point: &[u8]) -> bool {
        let text = (self.machine.own_mounts)();
        text.is_some_and(|text| self.files.mounts.has_ended(&text, point))
    }

    /// The path that says what package the file at `path` has: the first of its paths that a package lists,
    /// this one before the others. Without one, it is this path.
    fn listed_path(&mut self, path: &[u8]) -> Vec<u8> {
        if !self.packages.has(path) {
            let others = self.files.mounts.other_paths(path).into_iter();
            let others = others.map(|other| other.path);
            let listed = others.filter(|other| self.packages.has(other));
            if let Some(listed) = listed.min() {
                self.rely(path, &listed);
                return listed;
            }
        }
        path.to_vec()
    }

    /// Whether the id can be the one of a dynamic user that does not run, by a path of the file. A path that
    /// shows other owners says nothing about the id.
    fn is_dynamic(&mut self, path: &[u8], id: u32) -> bool {
        let in_folder = |path: &[u8]| DYNAMIC_FOLDERS.iter().any(|f| is_within(path, f));
        if !DYNAMIC_IDS.contains(&id) || in_folder(path) {
            return DYNAMIC_IDS.contains(&id);
        }
        let others = self.files.mounts.other_paths(path);
        let mut others = others
            .iter()
            .filter(|o| o.same_owners && in_folder(&o.path));
        let Some(other) = others.next() else {
            return false;
        };
        self.rely(path, &other.path);
        true
    }

    /// Walks the files of one mount. The folders wait in a list, the next one last, so the walk needs one
    /// open folder beside the root of the mount.
    fn mount(&mut self, point: &[u8]) {
        if self.time.is_over() {
            return;
        }
        let root = match fsops::entry_at_mount(&self.files.real(point)) {
            Ok(Entry::Folder(root, meta)) => {
                self.classify(point, &meta);
                root
            }
            Ok(Entry::Other(meta)) => return self.classify(point, &meta),
            Err(FsError::Io(e))
                if e.kind() == std::io::ErrorKind::NotFound && self.has_ended(point) =>
            {
                return;
            }
            Err(_) => return self.unread(point),
        };
        let mut waiting = Waiting::default();
        self.folder(&root, point, &mut waiting);
        while let Some(path) = waiting.next() {
            if self.time.is_over() {
                return;
            }
            let below = path.strip_prefix(point).unwrap_or(&path);
            let below = below.strip_prefix(b"/").unwrap_or(below);
            let below = Path::new(std::ffi::OsStr::from_bytes(below));
            match fsops::folder_below(&root, below) {
                Ok(Entry::Folder(folder, meta)) => {
                    self.classify(&path, &meta);
                    self.folder(&folder, &path, &mut waiting);
                }
                Err(FsError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
                Ok(Entry::Other(_)) | Err(_) => self.unread(&path),
            }
        }
    }

    /// Classifies the entries of an open folder and puts its folders on the list, so that the next one is
    /// the first by name.
    fn folder(&mut self, folder: &OwnedFd, path: &[u8], waiting: &mut Waiting) {
        let limits = &self.machine.limits;
        let (part, most) = (limits.part, limits.waiting);
        let mut folders = Vec::new();
        let listed = fsops::list_parts(folder, part, |names| {
            for (name, is_folder) in names {
                if self.time.is_over() {
                    return false;
                }
                if let Some(found) = self.entry(folder, path, name, is_folder) {
                    if !waiting.has_room(&found, most) {
                        self.unread(&found);
                        continue;
                    }
                    folders.push(found);
                }
            }
            true
        });
        if listed.is_err() {
            self.unread(path);
        }
        waiting.folders.extend(folders.into_iter().rev());
    }

    /// Classifies one entry of an open folder. The path comes back for a folder, which is classified when
    /// it is open.
    fn entry(
        &mut self,
        folder: &OwnedFd,
        path: &[u8],
        name: OsString,
        is_folder: bool,
    ) -> Option<Vec<u8>> {
        let whole = joined(path, name.as_bytes());
        if self.files.mounts.apart.contains(&whole) || self.excluded.contains(&&whole[..]) {
            return None;
        }
        if whole.len() > self.machine.limits.path {
            self.unread(&whole);
            return None;
        }
        if is_folder {
            return Some(whole);
        }
        match fsops::meta_in(folder, &name) {
            Ok(Some(meta)) if meta.known_kind() == Some(Kind::Folder) => return Some(whole),
            Ok(Some(meta)) => self.classify(&whole, &meta),
            Ok(None) => {}
            Err(_) => self.unread(&whole),
        }
        None
    }

    /// Adds a line to each class that the entry belongs to.
    fn classify(&mut self, path: &[u8], meta: &Meta) {
        self.owner_lines(path, meta);
        let kind = meta.known_kind();
        let all_can_write = meta.mode & 0o002 != 0;
        if kind == Some(Kind::Folder) {
            if all_can_write && meta.mode & 0o1000 == 0 {
                self.owned_line("sticky_missing", path, meta);
            }
            return;
        }
        let is_file = kind == Some(Kind::File);
        self.home_line(path, meta, is_file);
        if !is_file {
            return;
        }
        if meta.mode & 0o6000 != 0 {
            self.setuid_line(path, meta);
        }
        if all_can_write {
            self.owned_line("world_writable", path, meta);
        }
        let is_log = path.starts_with(b"/var/log/") && !LOGIN_LOGS.contains(&path);
        if meta.mode & 0o777 & !0o640 != 0 && is_log {
            self.owned_line("log_file", path, meta);
        }
        if (meta.mode & 0o022 != 0 || meta.uid != self.machine.root_id)
            && let Some(class) = system_class(path)
        {
            self.owned_line(class, path, meta);
        }
    }

    /// The name of an owner or a group, or its number.
    fn name(&mut self, database: Database, id: u32) -> String {
        match self.owners.name(database, id, &self.time) {
            Name::Known(name) => name.clone(),
            Name::Unknown | Name::NoAnswer => id.to_string(),
        }
    }

    /// `<mode> <owner> <group>`.
    fn owned(&mut self, meta: &Meta) -> String {
        let owner = self.name(Database::Passwd, meta.uid);
        let group = self.name(Database::Group, meta.gid);
        format!("{:04o} {owner} {group}", meta.mode)
    }

    fn owned_line(&mut self, class: &str, path: &[u8], meta: &Meta) {
        let owned = self.owned(meta);
        let line = format!("{owned} {}", escape(path));
        self.answer.add(class, &[], &line);
    }

    fn setuid_line(&mut self, path: &[u8], meta: &Meta) {
        let owned = self.owned(meta);
        let listed = self.listed_path(path);
        let (package, state) = self.packages.package_of(&listed, &self.time);
        let parts = match package {
            Some(_) => &[][..],
            None if meta.uid == self.machine.root_id => &[NO_PACKAGE_FILES],
            None => &[NO_PACKAGE_FILES, USER_FILES],
        };
        let package = package.as_deref().unwrap_or(NO_PACKAGE);
        let line = format!("{owned} {package} {} {}", state.word(), escape(path));
        self.answer.add("setuid", parts, &line);
    }

    fn owner_lines(&mut self, path: &[u8], meta: &Meta) {
        let owner_is_dynamic = self.is_dynamic(path, meta.uid);
        let group_is_dynamic = self.is_dynamic(path, meta.gid);
        let mut look = |database, id, is_dynamic| {
            if is_dynamic {
                return (false, false);
            }
            let name = self.owners.name(database, id, &self.time);
            (*name == Name::Unknown, *name == Name::NoAnswer)
        };
        let owner = look(Database::Passwd, meta.uid, owner_is_dynamic);
        let group = look(Database::Group, meta.gid, group_is_dynamic);
        let class = if owner.0 || group.0 {
            "unowned"
        } else if owner.1 || group.1 {
            "unresolved"
        } else {
            return;
        };
        let line = format!("{} {} {}", meta.uid, meta.gid, escape(path));
        self.answer.add(class, &[], &line);
    }

    /// The line of a file that is directly in a home folder.
    fn home_line(&mut self, path: &[u8], meta: &Meta, is_file: bool) {
        let (folder, name) = split(path);
        let trusts = HOME_FILES.iter().find(|(file, _)| *file == name);
        let kind = match trusts {
            Some((_, kind)) => *kind,
            None if is_file && meta.mode & 0o002 != 0 && SHELL_FILES.contains(&name) => {
                "dotfile_writable"
            }
            None => return,
        };
        if !self.is_home(folder) {
            return;
        }
        let owner = self.name(Database::Passwd, meta.uid);
        let line = format!("{kind} {:04o} {owner} {}", meta.mode, escape(path));
        self.answer.add("home_file", &[of_kind(kind)], &line);
    }
}

/// The folders that the walk has found and not opened yet.
#[derive(Default)]
struct Waiting {
    folders: Vec<Vec<u8>>,
    /// The bytes that they take.
    bytes: usize,
}

impl Waiting {
    /// The bytes that a path takes in the list.
    fn size(path: &[u8]) -> usize {
        path.len() + size_of::<Vec<u8>>()
    }

    /// Whether the list has room for the path, which then counts.
    fn has_room(&mut self, path: &[u8], most: usize) -> bool {
        let bytes = self.bytes + Self::size(path);
        let fits = bytes <= most;
        if fits {
            self.bytes = bytes;
        }
        fits
    }

    fn next(&mut self) -> Option<Vec<u8>> {
        let path = self.folders.pop()?;
        self.bytes -= Self::size(&path);
        Some(path)
    }
}
