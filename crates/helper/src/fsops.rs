//! The file access of both sides, read and write: the only place where the helper opens, reads,
//! lists or changes a file. Files are opened, `stat`ed and changed through `rustix`
//! (docs/designs/check_library.md, "The Rust helper", "Code rules"). Reads and writes of an open
//! descriptor go through `std::fs::File`, and the read side lists folders with
//! `std::fs::read_dir`.
//!
//! The write side opens every file and folder that it changes with [`open_no_links`], so a link
//! anywhere on the path is refused, and changes a name only relative to its folder's descriptor
//! (`mkdirat`, `renameat`, `unlinkat`). One read follows a link: `/proc/self/cgroup`, because
//! `/proc/self` is one.
//!
//! [`open_no_links`] uses `openat2` with `RESOLVE_NO_SYMLINKS`. A kernel before Linux 5.6 has no
//! `openat2` and answers `ENOSYS`. Then, and after no other error, the path is opened one part at
//! a time and a link at any part is refused ([`open_by_steps`]).

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::fs::{
    AtFlags, CWD, Dir, FileType, FlockOperation, Gid, Mode, OFlags, ResolveFlags, Timespec,
    Timestamps, Uid,
};

use crate::rpmdb::Stamp;

/// Why a file cannot be read.
#[derive(Debug)]
pub enum FsError {
    /// A system call failed.
    Io(io::Error),
    /// The path is not a regular file.
    NotRegular,
    /// The null device, which is no regular file either. Some programs take a link to it as an empty file.
    NullDevice,
    /// The path goes to an automount that is not mounted here, so nobody looked at it. It is not missing and
    /// not closed: nothing is known about it.
    NotMounted,
    /// The programs can read this pattern in more than one way, so nobody looked for its files.
    Pattern,
}

impl fmt::Display for FsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => e.fmt(f),
            Self::NotRegular | Self::NullDevice => f.write_str("not a regular file"),
            Self::NotMounted => f.write_str("behind an automount that is not mounted"),
            Self::Pattern => f.write_str("a pattern that the helper does not read"),
        }
    }
}

impl std::error::Error for FsError {}

impl FsError {
    /// Whether the path, or a folder on it, does not exist. A link to nothing counts too.
    pub fn is_missing(&self) -> bool {
        matches!(self, Self::Io(e) if matches!(
            e.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
        ))
    }

    /// Whether the account of this process may not look: a closed file or folder.
    pub fn is_denied(&self) -> bool {
        matches!(self, Self::Io(e) if e.kind() == io::ErrorKind::PermissionDenied)
    }
}

impl From<io::Error> for FsError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<rustix::io::Errno> for FsError {
    fn from(e: rustix::io::Errno) -> Self {
        Self::Io(e.into())
    }
}

/// The flags of every open: read only, not inherited, and no wait on a FIFO or a device.
fn read_flags() -> OFlags {
    OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOCTTY | OFlags::NONBLOCK
}

/// The most names that a listing reads, and the most entries that [`remove_tree`] removes. The account
/// of the firewall fix can fill its folders, and a run of root that reads them must end.
const MAX_NAMES: usize = 100_000;
/// The most levels of folders that [`remove_tree`] goes down.
const MAX_LEVELS: usize = 16;
/// The most bytes of a file that [`read_text`] reads.
const MAX_TEXT: usize = 64 * 1024;

/// The error of a listing, a removal or a read that is over its limit.
fn too_much() -> FsError {
    FsError::Io(io::Error::other("it is over the limit of the helper"))
}

/// Opens `path`, relative to `dir` unless it is absolute, and refuses a link anywhere on it. Every
/// open of the helper that must not follow a link goes through here. The kernel is asked first, at
/// each open. Only `ENOSYS`, the answer of a kernel with no `openat2`, leads to
/// [`open_by_steps`]: any other error is the result.
fn open_no_links(
    dir: BorrowedFd<'_>,
    path: &Path,
    flags: OFlags,
    mode: Mode,
    resolve: ResolveFlags,
) -> rustix::io::Result<OwnedFd> {
    match open_by_kernel(dir, path, flags, mode, resolve) {
        Err(rustix::io::Errno::NOSYS) => open_by_steps(dir, path, flags, mode, resolve),
        result => result,
    }
}

/// The first way of [`open_no_links`]: the kernel resolves the whole path.
fn open_by_kernel(
    dir: BorrowedFd<'_>,
    path: &Path,
    flags: OFlags,
    mode: Mode,
    resolve: ResolveFlags,
) -> rustix::io::Result<OwnedFd> {
    #[cfg(test)]
    if let Some(e) = first_way::answer() {
        return Err(e);
    }
    rustix::fs::openat2(dir, path, flags, mode, resolve)
}

/// The flags that [`open_by_steps`] takes: those that the callers of [`open_no_links`] use.
/// `O_PATH` is not one, because with `O_NOFOLLOW` it opens a link and does not refuse it.
const STEP_FLAGS: OFlags = OFlags::WRONLY
    .union(OFlags::RDWR)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOCTTY)
    .union(OFlags::NONBLOCK)
    .union(OFlags::DIRECTORY)
    .union(OFlags::CREATE)
    .union(OFlags::EXCL)
    .union(OFlags::TRUNC)
    .union(OFlags::APPEND);

/// The flags for a folder on the way to the last part. With `O_DIRECTORY`, a link is refused also
/// under `O_PATH`.
const FOLDER_FLAGS: OFlags = OFlags::PATH.union(OFlags::DIRECTORY).union(OFlags::CLOEXEC);

/// The second way of [`open_no_links`], for a kernel with no `openat2`: each part of the path is
/// opened from the descriptor of the part before it, with `O_NOFOLLOW`. An absolute path starts at
/// `/`, a relative one at `dir`. Nothing is resolved by a path of more than one part, so a link
/// that appears during the walk is refused too. The error numbers are those of `openat2`.
///
/// What it cannot give is `EINVAL` before anything is opened: a flag outside [`STEP_FLAGS`],
/// `O_CREAT` with `O_DIRECTORY`, a resolve flag other than `NO_SYMLINKS` and `BENEATH`, a call
/// without `NO_SYMLINKS`, and a `..` part, which no caller passes.
fn open_by_steps(
    dir: BorrowedFd<'_>,
    path: &Path,
    flags: OFlags,
    mode: Mode,
    resolve: ResolveFlags,
) -> rustix::io::Result<OwnedFd> {
    let bytes = path.as_os_str().as_bytes();
    let mut parts: Vec<&OsStr> = bytes
        .split(|b| *b == b'/')
        .filter(|part| !part.is_empty())
        .map(OsStr::from_bytes)
        .collect();
    if !resolve.contains(ResolveFlags::NO_SYMLINKS)
        || !(ResolveFlags::NO_SYMLINKS | ResolveFlags::BENEATH).contains(resolve)
        || !STEP_FLAGS.contains(flags)
        || flags.contains(OFlags::CREATE | OFlags::DIRECTORY)
        || parts.iter().any(|part| *part == "..")
    {
        return Err(rustix::io::Errno::INVAL);
    }
    let absolute = bytes.starts_with(b"/");
    if absolute && resolve.contains(ResolveFlags::BENEATH) {
        return Err(rustix::io::Errno::XDEV);
    }
    // A path that ends in `/` names a folder, as `.` in it does.
    if bytes.ends_with(b"/") {
        parts.push(OsStr::new("."));
    }
    let Some((last, folders)) = parts.split_last() else {
        return Err(rustix::io::Errno::NOENT);
    };
    let mut folder = if absolute {
        Some(rustix::fs::open("/", FOLDER_FLAGS, Mode::empty())?)
    } else {
        None
    };
    for part in folders {
        let at = folder.as_ref().map_or(dir, |fd| fd.as_fd());
        folder = Some(open_part(at, part, FOLDER_FLAGS, Mode::empty())?);
    }
    let at = folder.as_ref().map_or(dir, |fd| fd.as_fd());
    open_part(at, last, flags, mode)
}

/// Opens the one part `name` in the open folder `at`, and refuses a link. With `O_DIRECTORY`, the
/// kernel answers `ENOTDIR` for a link, where `openat2` answers `ELOOP`. The callers tell the two
/// apart, so the name is looked up to choose the number. The open has failed by then.
fn open_part(
    at: BorrowedFd<'_>,
    name: &OsStr,
    flags: OFlags,
    mode: Mode,
) -> rustix::io::Result<OwnedFd> {
    let result = rustix::fs::openat(at, name, flags | OFlags::NOFOLLOW, mode);
    if matches!(result, Err(rustix::io::Errno::NOTDIR))
        && flags.contains(OFlags::DIRECTORY)
        && rustix::fs::statat(at, name, AtFlags::SYMLINK_NOFOLLOW)
            .is_ok_and(|stat| FileType::from_raw_mode(stat.st_mode) == FileType::Symlink)
    {
        return Err(rustix::io::Errno::LOOP);
    }
    result
}

/// Makes the first way of [`open_no_links`] fail in the tests of this crate.
#[cfg(test)]
pub(crate) mod first_way {
    use std::cell::Cell;

    use rustix::io::Errno;

    thread_local! {
        static ANSWER: Cell<Option<Errno>> = const { Cell::new(None) };
    }

    /// The first way works again when this is dropped.
    pub(crate) struct Fails(());

    /// Until the result is dropped, the first way answers `errno` on this thread.
    #[must_use]
    pub(crate) fn fails_with(errno: Errno) -> Fails {
        ANSWER.set(Some(errno));
        Fails(())
    }

    pub(super) fn answer() -> Option<Errno> {
        ANSWER.get()
    }

    impl Drop for Fails {
        fn drop(&mut self) {
            ANSWER.set(None);
        }
    }
}

/// Whether this is the null device. Its number tells, not its name.
fn is_null(stat: &rustix::fs::Stat) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::CharacterDevice
        && stat.st_rdev == rustix::fs::makedev(1, 3)
}

/// Fails unless the open file is a regular file.
fn regular(fd: &OwnedFd) -> Result<(), FsError> {
    let stat = rustix::fs::fstat(fd)?;
    if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile {
        Ok(())
    } else if is_null(&stat) {
        Err(FsError::NullDevice)
    } else {
        Err(FsError::NotRegular)
    }
}

/// The text of a configuration file: `/etc/os-release`, `/etc/ssh/sshd_config` and each file
/// that its `Include` lines reach. Links are followed, as the shell's `[ -f ] && [ -r ]` and
/// `awk` and as `sshd` follow them: `/etc/os-release` is a link to `/usr/lib/os-release`. Anything
/// but a regular file after the links is refused. Each invalid UTF-8 byte becomes U+FFFD.
pub fn read_config(path: &Path) -> Result<String, FsError> {
    let fd = rustix::fs::open(path, read_flags(), Mode::empty())?;
    regular(&fd)?;
    let mut bytes = Vec::new();
    File::from(fd).read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// What `sshd` reads of a file that [`read_config`] read: the null device is an empty file.
pub fn as_sshd(text: Result<String, FsError>) -> Result<String, FsError> {
    match text {
        Err(FsError::NullDevice) => Ok(String::new()),
        text => text,
    }
}

/// The bytes of a configuration file, read as [`read_config`] reads it: at most `max` bytes and one
/// more, so that the caller can tell a longer file.
pub fn read_config_max(path: &Path, max: usize) -> Result<Vec<u8>, FsError> {
    let fd = rustix::fs::open(path, read_flags(), Mode::empty())?;
    regular(&fd)?;
    let mut bytes = Vec::new();
    File::from(fd)
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// The release of the running kernel, from the `uname` system call. Each invalid UTF-8 byte becomes
/// U+FFFD.
pub fn kernel_release() -> String {
    rustix::system::uname()
        .release()
        .to_string_lossy()
        .into_owned()
}

/// Opens a regular file for reading without following any link on its path: [`open_no_links`],
/// then `fstat`. `helper_checksum` hashes the file that this opens.
pub fn open_no_follow(path: &Path) -> Result<OwnedFd, FsError> {
    let fd = open_no_links(
        CWD,
        path,
        read_flags(),
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?;
    regular(&fd)?;
    Ok(fd)
}

/// What changes when the open file is written.
pub fn stamp(fd: &OwnedFd) -> Result<Stamp, FsError> {
    let stat = rustix::fs::fstat(fd)?;
    // The field types differ between targets, so each is converted.
    #[allow(clippy::unnecessary_cast)]
    Ok(Stamp {
        device: stat.st_dev as u64,
        inode: stat.st_ino as u64,
        size: stat.st_size as u64,
        modified: (stat.st_mtime as i64, stat.st_mtime_nsec as i64),
        changed: (stat.st_ctime as i64, stat.st_ctime_nsec as i64),
    })
}

/// The metadata of a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Meta {
    /// The file type.
    pub kind: FileType,
    /// The permission bits with setuid, setgid and sticky: `st_mode & 0o7777`.
    pub mode: u32,
    /// The user id of the owner.
    pub uid: u32,
    /// The group id.
    pub gid: u32,
}

impl Meta {
    fn new(stat: &rustix::fs::Stat) -> Self {
        Self::from_raw(stat.st_mode, stat.st_uid, stat.st_gid)
    }

    /// The metadata of a `st_mode` ([`Meta::raw_mode`]) and its owner and group.
    pub fn from_raw(mode: u32, uid: u32, gid: u32) -> Self {
        Self {
            kind: FileType::from_raw_mode(mode),
            mode: mode & 0o7777,
            uid,
            gid,
        }
    }

    /// The type and the permission bits in one number, as in `st_mode`.
    pub fn raw_mode(&self) -> u32 {
        self.kind.as_raw_mode() | self.mode
    }

    /// What this is, as [`kind`] says it. `None` for a link and for a device, because the metadata
    /// does not say where the link points or which device it is.
    pub fn known_kind(&self) -> Option<Kind> {
        match self.kind {
            FileType::RegularFile => Some(Kind::File),
            FileType::Directory => Some(Kind::Folder),
            FileType::Fifo | FileType::Socket => Some(Kind::Other),
            _ => None,
        }
    }
}

/// Whether the error says that no file has this path.
fn is_absent(e: rustix::io::Errno) -> bool {
    e == rustix::io::Errno::NOENT || e == rustix::io::Errno::NOTDIR
}

/// The metadata of a path, or `None` when no file has it. A link as the last name of the path is
/// not followed: its own metadata comes back. Links in the folders before it are followed.
pub fn lstat_meta(path: &Path) -> Result<Option<Meta>, FsError> {
    meta(rustix::fs::lstat(path))
}

/// The metadata of a path after links, or `None` when the path, or the file that a link names,
/// does not exist. Links are followed, because `/bin` and `/sbin` are links with mode 0777. Any
/// other error is one: the caller never guesses a mode.
pub fn stat_meta(path: &Path) -> Result<Option<Meta>, FsError> {
    meta(rustix::fs::stat(path))
}

/// The target of a link as it is written, or `None` when the path is no link or does not exist.
pub fn read_link(path: &Path) -> Result<Option<PathBuf>, FsError> {
    match rustix::fs::readlink(path, Vec::new()) {
        Ok(target) => Ok(Some(PathBuf::from(OsString::from_vec(target.into_bytes())))),
        Err(e) if is_absent(e) || e == rustix::io::Errno::INVAL => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn meta(stat: rustix::io::Result<rustix::fs::Stat>) -> Result<Option<Meta>, FsError> {
    match stat {
        Ok(stat) => Ok(Some(Meta::new(&stat))),
        Err(e) if is_absent(e) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Whether the path exists, or is a link to nothing: the shell's `[ -e ] || [ -L ]`.
pub fn exists_or_link(path: &Path) -> bool {
    rustix::fs::lstat(path).is_ok()
}

/// What a path is after its links.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A regular file.
    File,
    /// A folder.
    Folder,
    /// The null device: `systemd` reads a link to `/dev/null` as an empty file.
    Null,
    /// Anything else.
    Other,
}

/// What the path is after its links, or `None` when it does not exist, as for a link to nothing.
pub fn kind(path: &Path) -> Result<Option<Kind>, FsError> {
    let stat = match rustix::fs::stat(path) {
        Ok(stat) => stat,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    Ok(Some(match FileType::from_raw_mode(stat.st_mode) {
        FileType::RegularFile => Kind::File,
        FileType::Directory => Kind::Folder,
        _ if is_null(&stat) => Kind::Null,
        _ => Kind::Other,
    }))
}

/// Whether the owner of the file can execute it. Links are followed.
pub fn is_executable(path: &Path) -> Result<bool, FsError> {
    Ok(rustix::fs::stat(path)?.st_mode & 0o100 != 0)
}

/// The names in a folder of configuration files. Links on its path are followed, as the programs
/// that own the files do. An invalid UTF-8 byte of a name becomes U+FFFD, so the read of such a
/// file fails and does not go unnoticed.
pub fn list_config(dir: &Path) -> Result<Vec<String>, FsError> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        names.push(entry?.file_name().to_string_lossy().into_owned());
    }
    Ok(names)
}

/// Whether the path is a directory after links: the shell's `[ -d ]`.
fn is_dir(path: &Path) -> bool {
    rustix::fs::stat(path).is_ok_and(|s| FileType::from_raw_mode(s.st_mode) == FileType::Directory)
}

/// Reads a regular file with no link on its path ([`open_no_follow`]), at most `max` bytes and one
/// more, so that the caller can tell a longer file.
pub fn read_no_follow_max(path: &Path, max: usize) -> Result<Vec<u8>, FsError> {
    let mut bytes = Vec::new();
    File::from(open_no_follow(path)?)
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// [`read_no_follow_max`], with the metadata of the open file.
pub fn read_with_meta(path: &Path, max: usize) -> Result<(Meta, Vec<u8>), FsError> {
    let fd = open_no_follow(path)?;
    let meta = Meta::new(&rustix::fs::fstat(&fd)?);
    let mut bytes = Vec::new();
    File::from(fd)
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok((meta, bytes))
}

/// The metadata of a folder and of each entry in it, with no link on the path of the folder. A link in
/// the folder is not followed. An entry that goes away during the read is left out.
pub fn list_meta(dir: &Path) -> Result<(Meta, Vec<(OsString, Meta)>), FsError> {
    let folder = open_dir(dir)?;
    let mut entries = Vec::new();
    for entry in Dir::read_from(&folder)? {
        let entry = entry?;
        let name = OsStr::from_bytes(entry.file_name().to_bytes());
        if name == "." || name == ".." {
            continue;
        }
        match rustix::fs::statat(&folder, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => entries.push((name.to_os_string(), Meta::new(&stat))),
            Err(rustix::io::Errno::NOENT) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok((Meta::new(&rustix::fs::fstat(&folder)?), entries))
}

// --- The walk of `scan` -------------------------------------------------------------------------

/// What a path of the walk is: a folder with its descriptor, or anything else.
pub enum Entry {
    /// An open folder and its metadata, from the descriptor.
    Folder(OwnedFd, Meta),
    /// Anything but a folder, with its metadata.
    Other(Meta),
}

/// The entry at a mount point, with no link on its path. Its metadata is that of the mount on top. A
/// file can be a mount point too, and it is never opened.
pub fn entry_at_mount(path: &Path) -> Result<Entry, FsError> {
    match open_dir_raw(path) {
        Ok(folder) => folder_entry(folder),
        Err(rustix::io::Errno::NOTDIR) => {
            let (parent, name) = split(path)?;
            let stat = lstat_in(&open_dir(parent)?, name)?;
            Ok(Entry::Other(Meta::new(&stat)))
        }
        Err(e) => Err(e.into()),
    }
}

/// Opens the folder `path` below the open folder `root`, with no link on the path and no mount: the
/// kernel refuses a mount that appeared after the list of the mounts was read. A kernel with no `openat2`
/// cannot refuse one, so there only the list keeps the walk on its mount.
pub fn folder_below(root: &OwnedFd, path: &Path) -> Result<Entry, FsError> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let resolve = ResolveFlags::NO_SYMLINKS | ResolveFlags::BENEATH;
    let (root, mode) = (root.as_fd(), Mode::empty());
    let opened = match open_by_kernel(root, path, flags, mode, resolve | ResolveFlags::NO_XDEV) {
        Err(rustix::io::Errno::NOSYS) => open_by_steps(root, path, flags, mode, resolve),
        opened => opened,
    };
    folder_entry(opened?)
}

fn folder_entry(folder: OwnedFd) -> Result<Entry, FsError> {
    let meta = Meta::new(&rustix::fs::fstat(&folder)?);
    Ok(Entry::Folder(folder, meta))
}

/// The metadata of an entry of an open folder. A link is not followed, and no automount starts.
fn lstat_in(folder: &OwnedFd, name: &OsStr) -> rustix::io::Result<rustix::fs::Stat> {
    let flags = AtFlags::SYMLINK_NOFOLLOW | AtFlags::NO_AUTOMOUNT;
    rustix::fs::statat(folder, name, flags)
}

/// The metadata of an entry of an open folder, or `None` when it is gone. A link is not followed.
pub fn meta_in(folder: &OwnedFd, name: &OsStr) -> Result<Option<Meta>, FsError> {
    meta(lstat_in(folder, name))
}

/// The names in the open folder, without `.` and `..`, in parts of at most `most` names. Each part is
/// sorted and goes to `take` before the next one is read, so a folder of any size takes little memory.
/// With each name goes whether the folder says that it is a folder. The listing ends when `take` gives
/// false.
pub fn list_parts(
    folder: &OwnedFd,
    most: usize,
    mut take: impl FnMut(Vec<(OsString, bool)>) -> bool,
) -> Result<(), FsError> {
    let mut part = Vec::new();
    for entry in Dir::read_from(folder)? {
        let entry = entry?;
        let name = OsStr::from_bytes(entry.file_name().to_bytes());
        if name == "." || name == ".." {
            continue;
        }
        part.push((
            name.to_os_string(),
            entry.file_type() == FileType::Directory,
        ));
        if part.len() >= most {
            part.sort_unstable();
            if !take(std::mem::take(&mut part)) {
                return Ok(());
            }
        }
    }
    part.sort_unstable();
    take(part);
    Ok(())
}

/// The metadata of a path and, for a link, its target. `None` when the path does not exist. No link on
/// the path is followed, the last name included: a link in a folder before it is an error.
pub fn look_no_links(path: &Path) -> Result<Option<(Meta, Option<PathBuf>)>, FsError> {
    let (parent, name) = split(path)?;
    let folder = match open_no_links(
        CWD,
        parent,
        FOLDER_FLAGS,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    ) {
        // The way for a kernel with no `openat2` does not take `O_PATH` for the last part.
        Err(rustix::io::Errno::INVAL) => open_dir_raw(parent),
        folder => folder,
    };
    let folder = match folder {
        Ok(folder) => folder,
        Err(e) if is_absent(e) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let Some(meta) = meta_in(&folder, name)? else {
        return Ok(None);
    };
    if meta.kind != FileType::Symlink {
        return Ok(Some((meta, None)));
    }
    match rustix::fs::readlinkat(&folder, name, Vec::new()) {
        Ok(target) => {
            let target = PathBuf::from(OsString::from_vec(target.into_bytes()));
            Ok(Some((meta, Some(target))))
        }
        Err(e) if is_absent(e) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// The path without links, or `None` when that cannot be told.
pub fn resolve(path: &Path) -> Option<PathBuf> {
    std::fs::canonicalize(path).ok()
}

/// Why [`read_owned_file`] gives no bytes: the file checks of the approvers file.
#[derive(Debug)]
pub enum OwnedFileError {
    /// The path, or a folder on it, does not exist.
    Missing,
    /// The path is a link, has a link on it, or is not a regular file.
    NotRegular,
    /// The file has another owner.
    BadOwner,
    /// The file is writable by its group or by others.
    BadMode,
    /// Another system call failed.
    Io(io::Error),
}

impl fmt::Display for OwnedFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("does not exist"),
            Self::NotRegular => f.write_str("is not a regular file, or has a link on its path"),
            Self::BadOwner => f.write_str("has another owner"),
            Self::BadMode => f.write_str("is writable by its group or by others"),
            Self::Io(e) => write!(f, "cannot be read: {e}"),
        }
    }
}

/// Reads a file that only its owner `owner` may change: opened with no link on its path, a
/// regular file, owned by `owner`, not writable by its group or by others. It reads at most `max`
/// bytes and one more, so that the caller can tell a longer file.
pub fn read_owned_file(path: &Path, owner: u32, max: usize) -> Result<Vec<u8>, OwnedFileError> {
    let fd = match open_no_links(
        CWD,
        path,
        read_flags(),
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Err(OwnedFileError::Missing),
        // A link on the path, or a file where a folder should be.
        Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
            return Err(OwnedFileError::NotRegular);
        }
        Err(e) => return Err(OwnedFileError::Io(e.into())),
    };
    let stat = rustix::fs::fstat(&fd).map_err(|e| OwnedFileError::Io(e.into()))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(OwnedFileError::NotRegular);
    }
    if stat.st_uid != owner {
        return Err(OwnedFileError::BadOwner);
    }
    if stat.st_mode & 0o022 != 0 {
        return Err(OwnedFileError::BadMode);
    }
    let mut bytes = Vec::new();
    File::from(fd)
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(OwnedFileError::Io)?;
    Ok(bytes)
}

// --- The write side ---------------------------------------------------------------------------

/// Sets the file mode mask to 0077, as the shell's `umask 077` of `enter_write_mode`: every file
/// and folder that the write modes create is the owner's only, unless a mode sets its own.
pub fn private_umask() {
    rustix::process::umask(Mode::from_raw_mode(0o077));
}

/// Whether the path exists after links: the shell's `[ -e ]`.
pub fn exists(path: &Path) -> bool {
    rustix::fs::stat(path).is_ok()
}

/// Whether the path is a directory after links: the shell's `[ -d ]`.
pub fn is_directory(path: &Path) -> bool {
    is_dir(path)
}

/// Whether the path is a directory that [`open_dir`] reaches: a directory with no link anywhere
/// on its path. The write side opens every folder this way, so a check before a change uses it.
pub fn is_dir_no_follow(path: &Path) -> bool {
    open_dir(path).is_ok()
}

/// Whether the path is a regular file after links: the shell's `[ -f ]`.
pub fn is_file(path: &Path) -> bool {
    rustix::fs::stat(path)
        .is_ok_and(|s| FileType::from_raw_mode(s.st_mode) == FileType::RegularFile)
}

/// Whether the path itself is a regular file. A link is not followed, because it can lead to a mount
/// that does not answer.
pub fn is_regular(path: &Path) -> bool {
    rustix::fs::lstat(path)
        .is_ok_and(|s| FileType::from_raw_mode(s.st_mode) == FileType::RegularFile)
}

/// Whether the path itself is a symbolic link: the shell's `[ -L ]`.
pub fn is_link(path: &Path) -> bool {
    rustix::fs::lstat(path).is_ok_and(|s| FileType::from_raw_mode(s.st_mode) == FileType::Symlink)
}

/// The folder of a path and the last name in it. A path that ends in `/`, `.` or `..`, or has no
/// folder, is refused.
fn split(path: &Path) -> Result<(&Path, &OsStr), FsError> {
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) if !parent.as_os_str().is_empty() => Ok((parent, name)),
        _ => Err(FsError::Io(io::Error::from(io::ErrorKind::InvalidInput))),
    }
}

/// Opens a folder with no link anywhere on its path.
fn open_dir(path: &Path) -> Result<OwnedFd, FsError> {
    Ok(open_dir_raw(path)?)
}

/// [`open_dir`] with the error number of [`open_no_links`]: `ELOOP` for a link on the path,
/// `ENOTDIR` for a path that is not a folder.
fn open_dir_raw(path: &Path) -> rustix::io::Result<OwnedFd> {
    open_no_links(
        CWD,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )
}

/// Why a folder that only its owner may change is refused.
#[derive(Debug)]
pub enum OwnedDirError {
    /// The folder, or a folder on its path, does not exist.
    Missing,
    /// The path has a link on it, or is not a folder.
    NotDirectory,
    /// The folder has another owner.
    BadOwner,
    /// The folder is writable by its group or by others.
    BadMode,
    /// The folder passes the checks, but it or its parent cannot be written to the disk.
    Sync(io::Error),
    /// Another system call failed.
    Io(io::Error),
}

impl fmt::Display for OwnedDirError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("does not exist"),
            Self::NotDirectory => f.write_str("is not a folder, or has a link on its path"),
            Self::BadOwner => f.write_str("has another owner"),
            Self::BadMode => f.write_str("is writable by its group or by others"),
            Self::Sync(e) => write!(f, "cannot be synced: {e}"),
            Self::Io(e) => write!(f, "cannot be opened: {e}"),
        }
    }
}

impl std::error::Error for OwnedDirError {}

impl From<rustix::io::Errno> for OwnedDirError {
    fn from(e: rustix::io::Errno) -> Self {
        match e {
            rustix::io::Errno::NOENT => Self::Missing,
            rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR => Self::NotDirectory,
            e => Self::Io(e.into()),
        }
    }
}

/// Opens a folder that only its owner `owner` may change: no link on its path, owned by
/// `owner`, not writable by its group or by others.
fn open_owned_dir(path: &Path, owner: u32) -> Result<OwnedFd, OwnedDirError> {
    let dir = open_dir_raw(path)?;
    let stat = rustix::fs::fstat(&dir)?;
    if stat.st_uid != owner {
        return Err(OwnedDirError::BadOwner);
    }
    if stat.st_mode & 0o022 != 0 {
        return Err(OwnedDirError::BadMode);
    }
    Ok(dir)
}

/// The checks of [`ensure_owned_dir`], which only read: the folder passes them, or it is missing
/// and its parent opens with no link on its path.
pub fn check_owned_dir(path: &Path, owner: u32) -> Result<(), OwnedDirError> {
    match open_owned_dir(path, owner) {
        Err(OwnedDirError::Missing) => {
            let parent = path.parent().ok_or(OwnedDirError::Missing)?;
            open_dir_raw(parent)?;
            Ok(())
        }
        other => other.map(|_| ()),
    }
}

/// Makes sure that the folder `path` exists and that only its owner may change it. A missing
/// folder is created with the owner `uid`:`gid` and `mode`, set on its descriptor because the
/// mask of the write modes is 0077. A folder that exists keeps its owner and mode, and is only
/// checked.
///
/// Every call then syncs the folder and its parent, also when the folder exists: the run that
/// created it can have failed or lost power before its own sync, and nothing shows that later.
pub fn ensure_owned_dir(path: &Path, owner: (u32, u32), mode: u32) -> Result<(), OwnedDirError> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(OwnedDirError::NotDirectory);
    };
    let parent = open_dir_raw(parent)?;
    match rustix::fs::mkdirat(&parent, name, Mode::from_raw_mode(0o700)) {
        Ok(()) => {
            let dir = open_dir_raw(path)?;
            rustix::fs::fchown(
                &dir,
                Some(Uid::from_raw(owner.0)),
                Some(Gid::from_raw(owner.1)),
            )?;
            rustix::fs::fchmod(&dir, Mode::from_raw_mode(mode))?;
        }
        Err(rustix::io::Errno::EXIST) => {}
        Err(e) => return Err(e.into()),
    }
    let dir = open_owned_dir(path, owner.0)?;
    sync(&dir)
        .and_then(|()| sync(&parent))
        .map_err(|e| OwnedDirError::Sync(e.into()))
}

/// Makes sure that the folder `path` exists with the owner `uid`:`gid` and exactly `mode`. Unlike
/// [`ensure_owned_dir`], it sets the mode of a folder that `uid` owns already, because a run that was
/// cut off right after it made the folder left it with mode 0700. Another owner, a link on the path
/// and a path that is not a folder are refused.
///
/// It syncs nothing. The caller syncs the folder, its parent and what it puts in it in every run.
pub fn ensure_dir_with_mode(
    path: &Path,
    owner: (u32, u32),
    mode: u32,
) -> Result<(), OwnedDirError> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(OwnedDirError::NotDirectory);
    };
    let parent = open_dir_raw(parent)?;
    let created = match rustix::fs::mkdirat(&parent, name, Mode::from_raw_mode(0o700)) {
        Ok(()) => true,
        Err(rustix::io::Errno::EXIST) => false,
        Err(e) => return Err(e.into()),
    };
    let dir = open_dir_raw(path)?;
    if created {
        rustix::fs::fchown(
            &dir,
            Some(Uid::from_raw(owner.0)),
            Some(Gid::from_raw(owner.1)),
        )?;
    }
    let stat = rustix::fs::fstat(&dir)?;
    if stat.st_uid != owner.0 {
        return Err(OwnedDirError::BadOwner);
    }
    if stat.st_mode & 0o7777 != mode {
        rustix::fs::fchmod(&dir, Mode::from_raw_mode(mode))?;
    }
    Ok(())
}

/// The names in a folder that only its owner may change, as [`list_names`] gives them.
pub fn list_owned_dir(path: &Path, owner: u32) -> Result<Vec<String>, OwnedDirError> {
    names_in(&open_owned_dir(path, owner)?).map_err(|e| match e {
        FsError::Io(e) => OwnedDirError::Io(e),
        _ => OwnedDirError::NotDirectory,
    })
}

/// Writes an open file or folder to the disk. Every sync of the helper goes through here, so that a
/// test can see their order and make one fail.
fn sync(fd: impl AsFd) -> rustix::io::Result<()> {
    #[cfg(test)]
    sync_log::record(&fd)?;
    rustix::fs::fsync(fd)
}

/// What a test sees of the syncs of its thread.
#[cfg(test)]
pub mod sync_log {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::os::fd::AsRawFd;

    thread_local! {
        static SYNCED: RefCell<Vec<(u64, u64)>> = const { RefCell::new(Vec::new()) };
        static PATHS: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
        static FAIL: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
        static FULL: Cell<bool> = const { Cell::new(false) };
        static NO_NEW: Cell<bool> = const { Cell::new(false) };
        static CUT: Cell<Option<usize>> = const { Cell::new(None) };
    }

    /// Forgets the earlier syncs, and makes the syncs with a number in `fail` from now on fail. The
    /// first one has the number 0.
    pub fn start(fail: std::ops::Range<usize>) {
        SYNCED.with(|s| s.borrow_mut().clear());
        PATHS.with(|p| p.borrow_mut().clear());
        FAIL.with(|f| f.set((fail.start, fail.end)));
        CUT.with(|c| c.set(None));
    }

    /// As [`start`] with no failure, but the run ends at the sync with this number, before the sync,
    /// as a kill does. The test catches the panic.
    pub fn start_cut(at: usize) {
        start(0..0);
        CUT.with(|c| c.set(Some(at)));
    }

    /// From now on, whether each [`fill`] fails, as on a full disk.
    pub fn full_disk(full: bool) {
        FULL.with(|f| f.set(full));
    }

    pub(super) fn take_write() -> rustix::io::Result<()> {
        if FULL.with(Cell::get) {
            return Err(rustix::io::Errno::NOSPC);
        }
        Ok(())
    }

    /// From now on, whether each [`create_new`] fails, as on a disk with no free inode.
    pub fn no_new_file(none: bool) {
        NO_NEW.with(|n| n.set(none));
    }

    pub(super) fn take_create() -> rustix::io::Result<()> {
        if NO_NEW.with(Cell::get) {
            return Err(rustix::io::Errno::NOSPC);
        }
        Ok(())
    }

    /// The path of each file and folder at the time of its sync, in order.
    pub fn paths() -> Vec<PathBuf> {
        PATHS.with(|p| p.borrow().clone())
    }

    /// The inode and the size of each file and folder at its sync, in order.
    pub fn synced() -> Vec<(u64, u64)> {
        SYNCED.with(|s| s.borrow().clone())
    }

    pub(super) fn record(fd: &impl AsFd) -> rustix::io::Result<()> {
        let stat = rustix::fs::fstat(fd)?;
        let number = SYNCED.with(|s| {
            s.borrow_mut().push((stat.st_ino, stat.st_size as u64));
            s.borrow().len() - 1
        });
        let link = format!("/proc/self/fd/{}", fd.as_fd().as_raw_fd());
        PATHS.with(|p| p.borrow_mut().push(std::fs::read_link(link).unwrap()));
        if CUT.with(Cell::get) == Some(number) {
            std::panic::resume_unwind(Box::new(()));
        }
        let (from, to) = FAIL.with(Cell::get);
        if (from..to).contains(&number) {
            return Err(rustix::io::Errno::IO);
        }
        Ok(())
    }
}

/// Writes each file of the folder `path` to the disk, then the names of the folder. The folder
/// holds files only: anything else is refused, and no open waits for the other end of a pipe.
pub fn sync_files(path: &Path) -> Result<(), FsError> {
    let folder = open_dir(path)?;
    for name in names_in(&folder)? {
        let file = open_in(&folder, OsStr::new(&name), read_flags(), 0)?;
        regular(&file)?;
        sync(&file)?;
    }
    Ok(sync(&folder)?)
}

/// Writes the file `path` to the disk. Its name needs a [`sync_dir`] of its folder.
pub fn sync_file(path: &Path) -> Result<(), FsError> {
    Ok(sync(open_no_follow(path)?)?)
}

/// Writes the names of a folder to the disk, so that a rename or a removal in it outlasts a
/// power loss.
pub fn sync_dir(path: &Path) -> Result<(), FsError> {
    Ok(sync(open_dir(path)?)?)
}

/// Opens `name` in the open folder `dir` with `flags`, refusing a link.
fn open_in(dir: &OwnedFd, name: &OsStr, flags: OFlags, mode: u32) -> Result<OwnedFd, FsError> {
    Ok(open_no_links(
        dir.as_fd(),
        Path::new(name),
        flags | OFlags::CLOEXEC | OFlags::NOCTTY,
        Mode::from_raw_mode(mode),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::BENEATH,
    )?)
}

/// Creates the folder `path` with mode 0700, as `mkdir -m 0700` does under `umask 077`. A path
/// that exists is an error. The folder gets the owner of the folder around it ([`as_folder`]).
pub fn make_private_dir(path: &Path) -> Result<(), FsError> {
    let (parent, name) = split(path)?;
    let dir = open_dir(parent)?;
    rustix::fs::mkdirat(&dir, name, Mode::from_raw_mode(0o700))?;
    let new = open_in(&dir, name, OFlags::RDONLY | OFlags::DIRECTORY, 0)?;
    as_folder(&dir, &new)
}

/// Gives `new`, a file or folder that this run made in the open folder `dir`, the owner and the group
/// of that folder. A run of root in a folder of the firewall fix needs this: the undo of the fix runs
/// as the account of that folder and must read and remove what root left. The change is on the
/// descriptor. Only an entry of root changes, so one that the account put there stays its own.
fn as_folder(dir: &OwnedFd, new: &OwnedFd) -> Result<(), FsError> {
    let (dir, stat) = (rustix::fs::fstat(dir)?, rustix::fs::fstat(new)?);
    if stat.st_uid == 0 && (dir.st_uid, dir.st_gid) != (stat.st_uid, stat.st_gid) {
        rustix::fs::fchown(
            new,
            Some(Uid::from_raw(dir.st_uid)),
            Some(Gid::from_raw(dir.st_gid)),
        )?;
    }
    Ok(())
}

/// Renames `from` to `to`, two names in the same folder: the shell's `mv` of a saved state.
pub fn rename(from: &Path, to: &Path) -> Result<(), FsError> {
    let (parent, from_name) = split(from)?;
    let (to_parent, to_name) = split(to)?;
    if parent != to_parent {
        return Err(FsError::Io(io::Error::from(io::ErrorKind::InvalidInput)));
    }
    let dir = open_dir(parent)?;
    rustix::fs::renameat(&dir, from_name, &dir, to_name)?;
    Ok(())
}

/// The names in the folder `dir`, opened with no link on its path, without `.` and `..`. A name
/// that is not UTF-8 is skipped. A folder with more than [`MAX_NAMES`] entries is an error.
pub fn list_names(dir: &Path) -> Result<Vec<String>, FsError> {
    names_in(&open_dir(dir)?)
}

/// The names in the open folder, for [`list_names`] and [`list_owned_dir`].
fn names_in(folder: &OwnedFd) -> Result<Vec<String>, FsError> {
    let mut names = Vec::new();
    for (count, entry) in Dir::read_from(folder)?.enumerate() {
        let entry = entry?;
        // Two of the entries are `.` and `..`.
        if count >= MAX_NAMES + 2 {
            return Err(too_much());
        }
        let Ok(name) = std::str::from_utf8(entry.file_name().to_bytes()) else {
            continue;
        };
        if name != "." && name != ".." {
            names.push(name.to_string());
        }
    }
    Ok(names)
}

/// Removes `name` from the open folder `dir`. An absent name counts as removed, as for `rm -f`.
fn unlink_in(dir: &OwnedFd, name: &OsStr) -> Result<(), FsError> {
    match rustix::fs::unlinkat(dir, name, AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Removes a file or a link: the shell's `rm -f`. An absent path counts as removed.
pub fn remove_file(path: &Path) -> Result<(), FsError> {
    let (parent, name) = split(path)?;
    let dir = open_dir(parent)?;
    unlink_in(&dir, name)
}

/// Removes a file that something else reads by its name, and syncs its folder, so that the file
/// does not come back after a power loss. It fails only when the file can still be there: the name
/// exists as anything but a folder and its removal or the sync fails, or the folder cannot be
/// opened. A folder that is missing, that is no folder or that has a link on its path gives
/// [`OwnedDirError::Missing`] or [`OwnedDirError::NotDirectory`], because the file can come back
/// with the real folder. A folder at the name itself is no file. For an absent name, the folder is
/// synced too, because an earlier removal can have failed to sync it. The name is looked up first,
/// because an unlink of an absent name fails too on a read-only file system.
pub fn remove_synced(path: &Path) -> Result<(), OwnedDirError> {
    let io = |e: FsError| match e {
        FsError::Io(e) => OwnedDirError::Io(e),
        e => OwnedDirError::Io(io::Error::other(e.to_string())),
    };
    let (parent, name) = split(path).map_err(io)?;
    let dir = open_dir_raw(parent)?;
    match rustix::fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::Directory => Ok(()),
        Ok(_) => {
            unlink_in(&dir, name).map_err(io)?;
            sync(&dir).map_err(|e| OwnedDirError::Sync(e.into()))
        }
        // An earlier removal can have ended before its sync, or its sync failed.
        Err(rustix::io::Errno::NOENT) => sync(&dir).map_err(|e| OwnedDirError::Sync(e.into())),
        Err(e) => Err(OwnedDirError::Io(e.into())),
    }
}

/// Removes a path and, for a folder, everything in it: the shell's `rm -rf`. An absent path
/// counts as removed. A link is removed, never followed. More than [`MAX_NAMES`] entries, or more than
/// [`MAX_LEVELS`] levels, are an error.
pub fn remove_tree(path: &Path) -> Result<(), FsError> {
    let (parent, name) = split(path)?;
    let dir = open_dir(parent)?;
    let mut left = MAX_NAMES;
    remove_in(&dir, name, MAX_LEVELS, &mut left)
}

/// Removes `name` from the open folder `dir`, a folder with what it holds, down to `levels` levels.
/// `left` is the number of entries that this removal can still read.
fn remove_in(dir: &OwnedFd, name: &OsStr, levels: usize, left: &mut usize) -> Result<(), FsError> {
    let stat = match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => stat,
        Err(rustix::io::Errno::NOENT) => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return unlink_in(dir, name);
    }
    let levels = levels.checked_sub(1).ok_or_else(too_much)?;
    let inner = open_in(dir, name, OFlags::RDONLY | OFlags::DIRECTORY, 0)?;
    let mut names = Vec::new();
    for entry in Dir::read_from(&inner)? {
        let entry = entry?;
        let entry_name = entry.file_name().to_bytes();
        if entry_name != b"." && entry_name != b".." {
            *left = left.checked_sub(1).ok_or_else(too_much)?;
            names.push(OsStr::from_bytes(entry_name).to_os_string());
        }
    }
    for entry_name in names {
        remove_in(&inner, &entry_name, levels, left)?;
    }
    rustix::fs::unlinkat(dir, name, AtFlags::REMOVEDIR)?;
    Ok(())
}

/// Writes `bytes` to the new file `path`, with mode 0600 under `umask 077`, as the shell's
/// `printf ... >"$tmp/<file>"` in a folder that it has just created. A path that exists is an
/// error.
pub fn write_new(path: &Path, bytes: &[u8]) -> Result<(), FsError> {
    fill(&mut create_new(path)?, bytes)
}

/// Creates the empty file of [`write_new`], for a caller that must tell a file that it could not
/// create from one that it could not write. The file gets the owner of its folder ([`as_folder`]).
pub fn create_new(path: &Path) -> Result<File, FsError> {
    #[cfg(test)]
    sync_log::take_create()?;
    let (parent, name) = split(path)?;
    let dir = open_dir(parent)?;
    let fd = open_in(
        &dir,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
        0o666,
    )?;
    as_folder(&dir, &fd)?;
    Ok(File::from(fd))
}

/// Writes `bytes` to a file of [`create_new`].
pub fn fill(file: &mut File, bytes: &[u8]) -> Result<(), FsError> {
    #[cfg(test)]
    sync_log::take_write()?;
    Ok(file.write_all(bytes)?)
}

/// Creates the file `path` empty, with the owner of its folder ([`as_folder`]). An entry that has the
/// name already is enough, whatever it is, and it is not opened: an open of a pipe could wait without
/// end. A link on the path of the folder is refused.
pub fn touch(path: &Path) -> Result<(), FsError> {
    let (parent, name) = split(path)?;
    let dir = open_dir(parent)?;
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL;
    match open_in(&dir, name, flags, 0o666) {
        Ok(new) => as_folder(&dir, &new),
        Err(FsError::Io(e)) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e),
    }
}

/// The text of a small file of a saved state, opened with no link on its path and read to the
/// end: the shell's `$(cat <file>)`, which also cuts every trailing newline. Anything but a regular
/// file is refused, and so is a file of more than [`MAX_TEXT`] bytes. Each invalid UTF-8 byte becomes
/// U+FFFD.
pub fn read_text(path: &Path) -> Result<String, FsError> {
    let bytes = read_no_follow_max(path, MAX_TEXT)?;
    if bytes.len() > MAX_TEXT {
        return Err(too_much());
    }
    let mut text = String::from_utf8_lossy(&bytes).into_owned();
    text.truncate(text.trim_end_matches('\n').len());
    Ok(text)
}

/// The text of `/proc/self/cgroup`, read through the link `/proc/self` as the shell's `cat` reads
/// it.
pub fn read_self_cgroup() -> Result<String, FsError> {
    let bytes = std::fs::read("/proc/self/cgroup")?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Makes `/dev/null` the standard input of this process.
pub fn null_stdin() -> Result<(), FsError> {
    let null = std::fs::File::open("/dev/null")?;
    rustix::stdio::dup2_stdin(&null).map_err(io::Error::from)?;
    Ok(())
}

/// The bytes of `/proc/<whose>/mountinfo`: `self` for the mounts of this process, `1` for those of the
/// target.
pub fn mount_list(whose: &str) -> Result<Vec<u8>, FsError> {
    Ok(std::fs::read(format!("/proc/{whose}/mountinfo"))?)
}

/// The text of `/proc/1/mountinfo`: the mounts of the target. Those of this process can be the ones of
/// its service, where a folder that the service may write is a mount of its own.
pub fn read_target_mounts() -> Result<String, FsError> {
    let bytes = std::fs::read("/proc/1/mountinfo")?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// The text of `/proc/self/mountinfo`: the mounts that this process sees.
pub fn read_self_mounts() -> Result<String, FsError> {
    let bytes = std::fs::read("/proc/self/mountinfo")?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// The temporary name of the file `name`, in the same folder: `.<name>.new`.
pub fn temporary_name(name: &str) -> String {
    format!(".{name}.new")
}

/// Writes the file `name` in the folder `dir` as rule 4 of the helper's rules says: the
/// temporary file of [`temporary_name`] is removed when it is left over, created with `O_CREAT |
/// O_EXCL` in the folder opened with no link on its path, filled with `bytes`, given the owner
/// `uid`:`gid` and `mode`, synced, and renamed to `name`. Then the folder is synced. On a
/// failure, the temporary file is removed, and after a failed sync of the folder the file `name`
/// too.
pub fn write_replace(
    dir: &Path,
    name: &str,
    bytes: &[u8],
    owner: (u32, u32),
    mode: u32,
) -> Result<(), FsError> {
    replace(dir, name, bytes, owner, mode, false)
}

/// [`write_replace`] for a file that a failure must not remove. On a failure, only the temporary
/// file is removed: the file `name` is the old one, or after a failed sync of the folder the new
/// one.
pub fn write_replace_keep(
    dir: &Path,
    name: &str,
    bytes: &[u8],
    owner: (u32, u32),
    mode: u32,
) -> Result<(), FsError> {
    replace(dir, name, bytes, owner, mode, true)
}

/// [`write_replace`], or with `keep` [`write_replace_keep`].
fn replace(
    dir: &Path,
    name: &str,
    bytes: &[u8],
    owner: (u32, u32),
    mode: u32,
    keep: bool,
) -> Result<(), FsError> {
    let folder = open_dir(dir)?;
    let new = temporary_name(name);
    let new = OsStr::new(&new);
    unlink_in(&folder, new)?;
    let result = (|| {
        let fd = open_in(
            &folder,
            new,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
            0o600,
        )?;
        let mut file = File::from(fd);
        file.write_all(bytes)?;
        rustix::fs::fchown(
            &file,
            Some(Uid::from_raw(owner.0)),
            Some(Gid::from_raw(owner.1)),
        )?;
        rustix::fs::fchmod(&file, Mode::from_raw_mode(mode))?;
        sync(&file)?;
        rustix::fs::renameat(&folder, new, &folder, name)?;
        if let Err(e) = sync(&folder) {
            if !keep {
                let _ = unlink_in(&folder, OsStr::new(name));
            }
            return Err(e.into());
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = unlink_in(&folder, new);
    }
    result
}

/// The owner, mode and times that `cp -p` keeps, set on `to` from `from`.
fn keep_attributes(from: &impl AsFd, to: &impl AsFd) -> Result<(), FsError> {
    let stat = rustix::fs::fstat(from)?;
    rustix::fs::fchown(
        to,
        Some(Uid::from_raw(stat.st_uid)),
        Some(Gid::from_raw(stat.st_gid)),
    )?;
    rustix::fs::fchmod(to, Mode::from_raw_mode(stat.st_mode & 0o7777))?;
    // The field types differ between targets, so each is converted.
    #[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
    let times = Timestamps {
        last_access: Timespec {
            tv_sec: stat.st_atime as i64,
            tv_nsec: (stat.st_atime_nsec as i64).try_into().unwrap_or(0),
        },
        last_modification: Timespec {
            tv_sec: stat.st_mtime as i64,
            tv_nsec: (stat.st_mtime_nsec as i64).try_into().unwrap_or(0),
        },
    };
    rustix::fs::futimens(to, &times)?;
    Ok(())
}

/// Copies the regular file `from` to the new file `to` with its owner, mode and times: the
/// shell's `cp -p` into a folder that it has just created. Neither path may hold a link.
pub fn copy_new(from: &Path, to: &Path) -> Result<(), FsError> {
    let source = open_no_follow(from)?;
    let (parent, name) = split(to)?;
    let dir = open_dir(parent)?;
    let fd = open_in(
        &dir,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
        0o600,
    )?;
    let mut bytes = Vec::new();
    File::from(source.try_clone()?).read_to_end(&mut bytes)?;
    let mut file = File::from(fd);
    file.write_all(&bytes)?;
    keep_attributes(&source, &file)?;
    Ok(())
}

/// Puts the saved copy `from` back as the file `name` of the folder `dir`: the shell's `cp -p`
/// and `cmp -s` of `restore_ssh`. The bytes go to the file of [`temporary_name`],
/// created as in [`write_replace`], which gets the owner, mode and times of the copy. The bytes of
/// that file are read back and compared with the copy, and the file is synced, before the rename
/// to `name`. Then the folder is synced. On a failure, the temporary file is removed. After a
/// failed sync of the folder, the file `name` is the copy.
///
/// It gives whether the file and its name are on the disk. A failed sync does not stop it, because
/// the prior file must be back for the service that reads it, also when the disk has a fault.
pub fn restore_copy(from: &Path, dir: &Path, name: &str) -> Result<bool, FsError> {
    let source = open_no_follow(from)?;
    let mut bytes = Vec::new();
    File::from(source.try_clone()?).read_to_end(&mut bytes)?;
    let folder = open_dir(dir)?;
    let new = temporary_name(name);
    let new = OsStr::new(&new);
    unlink_in(&folder, new)?;
    let result = (|| {
        let fd = open_in(
            &folder,
            new,
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL,
            0o600,
        )?;
        let mut file = File::from(fd);
        file.write_all(&bytes)?;
        keep_attributes(&source, &file)?;
        file.rewind()?;
        let mut back = Vec::new();
        file.read_to_end(&mut back)?;
        if back != bytes {
            return Err(FsError::Io(io::Error::other("the copy differs")));
        }
        let file_synced = sync(&file).is_ok();
        rustix::fs::renameat(&folder, new, &folder, name)?;
        Ok(sync(&folder).is_ok() && file_synced)
    })();
    if result.is_err() {
        let _ = unlink_in(&folder, new);
    }
    result
}

/// Opens the lock file `path` for reading, created with mode 0600 when absent, with no link on its
/// path. The install makes it with mode 0640 and the group of the firewall fix, which may lock it.
/// Reading is enough for an exclusive `flock`, so a run that may not write the file can still take the
/// lock. It excludes a run that opened the file for writing too. NFS is the exception: an exclusive
/// lock needs a file that is open for writing there, and [`lock`] fails.
///
/// This open also works on a read-only file system, so a write mode asks [`is_read_only`] about the
/// folder that it changes.
pub fn open_lock(path: &Path) -> Result<OwnedFd, FsError> {
    let (parent, name) = split(path)?;
    let dir = open_dir(parent)?;
    let fd = open_in(
        &dir,
        name,
        OFlags::RDONLY | OFlags::CREATE | OFlags::NONBLOCK,
        0o600,
    )?;
    regular(&fd)?;
    Ok(fd)
}

/// Whether the folder `path` is on a read-only file system or a read-only mount of a writable one. A
/// folder that cannot be asked counts as read-only.
pub fn is_read_only(path: &Path) -> bool {
    #[cfg(test)]
    if read_only::holds(path) {
        return true;
    }
    !open_dir(path).is_ok_and(|dir| {
        rustix::fs::fstatvfs(&dir)
            .is_ok_and(|fs| !fs.f_flag.contains(rustix::fs::StatVfsMountFlags::RDONLY))
    })
}

/// The folders that a test calls read-only, because a unit test cannot mount.
#[cfg(test)]
pub(crate) mod read_only {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    thread_local! {
        static FOLDERS: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
    }

    /// From now on, these folders are read-only on this thread, and no other one.
    pub(crate) fn set(folders: &[&Path]) {
        FOLDERS.with(|f| *f.borrow_mut() = folders.iter().map(|p| p.to_path_buf()).collect());
    }

    pub(super) fn holds(path: &Path) -> bool {
        FOLDERS.with(|f| f.borrow().iter().any(|p| p == path))
    }
}

/// Takes the exclusive lock on `fd`, waiting with no limit: the shell's `flock 9`.
pub fn lock(fd: &OwnedFd) -> Result<(), FsError> {
    Ok(rustix::fs::flock(fd, FlockOperation::LockExclusive)?)
}

/// Tries the exclusive lock on `fd` every 100 ms for `wait`: the shell's `flock -w 60 9`.
/// `Ok(false)` when another descriptor held it the whole time.
pub fn lock_within(fd: &OwnedFd, wait: Duration) -> Result<bool, FsError> {
    lock_when(fd, wait, || true)
}

/// [`lock_within`] for a process that others go before: it gives the lock back at once when it finds the
/// sign of another process ([`put_sign`]), and tries again.
pub fn lock_behind_signs(fd: &OwnedFd, wait: Duration) -> Result<bool, FsError> {
    lock_when(fd, wait, || !has_sign(fd))
}

/// Puts a sign on the open lock file `fd`: this process waits for the lock and goes before those of
/// [`lock_behind_signs`]. The queue of the kernel alone does not give that, because a process that asks
/// at the right moment gets a free lock before the one that the kernel wakes.
///
/// The sign is a shared lock of `fcntl`, which has nothing to do with the lock of `flock`. Many processes
/// can have one, and none waits for it. It goes away with [`take_sign_away`], and also when the process
/// closes any descriptor of the file. A sign that cannot be put is no error: the wait can then be longer.
pub fn put_sign(fd: &OwnedFd) {
    let _ = rustix::fs::fcntl_lock(fd, FlockOperation::NonBlockingLockShared);
}

/// Takes the sign of this process away.
pub fn take_sign_away(fd: &OwnedFd) {
    let _ = rustix::fs::fcntl_lock(fd, FlockOperation::NonBlockingUnlock);
}

/// Whether another process has a sign on the lock file. One that cannot be asked has none.
pub fn has_sign(fd: &OwnedFd) -> bool {
    let whole = rustix::process::Flock::from(rustix::process::FlockType::WriteLock);
    rustix::process::fcntl_getlk(fd, &whole).is_ok_and(|other| other.is_some())
}

/// Tries the exclusive lock on `fd` every 100 ms for `wait`, and gives it back when `may_keep` says so.
fn lock_when(fd: &OwnedFd, wait: Duration, may_keep: impl Fn() -> bool) -> Result<bool, FsError> {
    let start = Instant::now();
    loop {
        match rustix::fs::flock(fd, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) if may_keep() => return Ok(true),
            Ok(()) => rustix::fs::flock(fd, FlockOperation::Unlock)?,
            Err(rustix::io::Errno::WOULDBLOCK | rustix::io::Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
        if start.elapsed() >= wait {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Whether no descriptor holds the exclusive lock on the lock file `path`. It opens the file
/// read-only with no link on its path, tries a shared lock without waiting, and closes the file. A
/// file that does not exist is free, because only a write mode creates it. A path that is not a
/// regular file is an error. A write mode that tries at the same moment tries again.
pub fn lock_is_free(path: &Path) -> Result<bool, FsError> {
    let fd = match open_no_follow(path) {
        Ok(fd) => fd,
        Err(FsError::Io(e)) if e.kind() == io::ErrorKind::NotFound => return Ok(true),
        Err(e) => return Err(e),
    };
    loop {
        match rustix::fs::flock(&fd, FlockOperation::NonBlockingLockShared) {
            Ok(()) => return Ok(true),
            Err(rustix::io::Errno::WOULDBLOCK) => return Ok(false),
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
    }
}

/// What a test sees of the open files of this process.
#[cfg(test)]
pub(crate) mod descriptors {
    use std::path::Path;

    /// How many descriptors have `path` open, or a file below it. The tests are threads of one
    /// process, so each asks for a path of its own.
    pub(crate) fn count(path: &Path) -> usize {
        std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .flatten()
            .filter_map(|entry| std::fs::read_link(entry.path()).ok())
            .filter(|open| open.starts_with(path))
            .count()
    }
}

/// Whether the folder of `path` holds an entry of that name, of any kind, with no link on the path
/// of the folder. A folder that does not exist holds none. Any other error is an error, also a
/// folder that is a file or a link.
pub fn has_entry(path: &Path) -> Result<bool, FsError> {
    let (parent, name) = split(path)?;
    let dir = match open_dir_raw(parent) {
        Ok(dir) => dir,
        Err(rustix::io::Errno::NOENT) => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    match rustix::fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => Ok(true),
        Err(rustix::io::Errno::NOENT) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// The pathname expansion of `for ssh_file in $ssh_pattern` under `LC_ALL=C`. Per path
/// component: `*`, `?` and bracket expressions (`[...]`, `[!...]`, ranges and classes such as
/// `[[:alpha:]]`), a leading `.` matched only by a literal `.`, the matches in byte order. A `[` with no
/// closing `]` matches itself. A pattern that matches nothing gives the pattern itself, as the shell does,
/// and the caller skips a path that does not exist. The callers have fixed patterns. One without
/// [`one_reading`] matches nothing here.
pub fn glob(pattern: &str) -> Vec<PathBuf> {
    if !has_meta(pattern.as_bytes()) {
        return vec![PathBuf::from(pattern)];
    }
    // The shell skips a folder that it cannot read, so the error is dropped.
    let (found, _) = expand_pattern(pattern, Loops::Skip);
    if found.is_empty() {
        return vec![PathBuf::from(pattern)];
    }
    found
}

/// The paths that match the pattern, with the matching rules of [`glob`], in byte order. A
/// pattern that matches nothing gives an empty list, also when it has no metacharacter. A folder
/// or a path that cannot be read is an error, so it never looks like one with no match. A path
/// that does not exist, or goes through a file, has no match. `loops` says what a path is that goes
/// through a link to itself. A pattern without [`one_reading`] is an error.
pub fn glob_existing(pattern: &str, loops: Loops) -> Result<Vec<PathBuf>, FsError> {
    match expand_pattern(pattern, loops) {
        (_, Some(error)) => Err(error),
        (found, None) => Ok(found),
    }
}

/// What [`glob_existing`] makes of a path that goes through a link to itself, when a wildcard found
/// the link. A path with such a link in front of the first wildcard is always an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Loops {
    /// It has no match, as in the C library.
    Skip,
    /// It is an error.
    Error,
}

/// The paths that match the pattern, sorted and with no path twice, and the first error of a
/// folder, a folder entry or a path that cannot be read.
fn expand_pattern(pattern: &str, loops: Loops) -> (Vec<PathBuf>, Option<FsError>) {
    if !one_reading(pattern) {
        return (Vec::new(), Some(FsError::Pattern));
    }
    let bytes = pattern.as_bytes();
    let (start, rest): (Vec<u8>, &[u8]) = match bytes.strip_prefix(b"/") {
        Some(rest) => (b"/".to_vec(), rest),
        None => (Vec::new(), bytes),
    };
    let components: Vec<&[u8]> = rest.split(|&c| c == b'/').collect();
    let mut found = Vec::new();
    let mut error = None;
    expand(start, &components, false, loops, &mut found, &mut error);
    found.sort();
    found.dedup();
    let paths = found
        .into_iter()
        .map(|p| PathBuf::from(OsStr::from_bytes(&p)))
        .collect();
    (paths, error)
}

/// Whether `sshd` and the C library find the same files for the pattern, and this code too. `sshd` has a
/// `glob` of its own, and only for the C library does a `^` at the start of a set turn it around. The two also
/// differ in `[.` and `[=`, in a class with an unknown name or the name `alnum`, in a range to a class, and in
/// a set that does not close where a later `]` is left. A `\` is an escape for both and not here. A U+FFFD
/// stands for a byte that is no UTF-8, so the real name is not known.
pub fn one_reading(pattern: &str) -> bool {
    if pattern.contains(['\\', char::REPLACEMENT_CHARACTER]) {
        return false;
    }
    let mut rest = pattern.as_bytes();
    while let Some(at) = rest.iter().position(|&c| c == b'[') {
        rest = &rest[at + 1..];
        let part = rest.split(|&c| c == b'/').next().unwrap_or_default();
        match bracket(part) {
            Bracket::Set(_, after) => rest = &rest[part.len() - after.len()..],
            Bracket::Literal => {
                // The first character is a member, so a `]` there closes nothing.
                let set = rest.strip_prefix(b"!").unwrap_or(rest);
                if set.iter().skip(1).any(|&c| c == b']') {
                    return false;
                }
            }
            Bracket::Unknown => return false,
        }
    }
    true
}

/// Whether a pattern holds `*`, `?` or `[`.
fn has_meta(p: &[u8]) -> bool {
    p.iter().any(|c| matches!(c, b'*' | b'?' | b'['))
}

/// Whether the error says that a path goes through too many links, such as one to itself.
fn is_loop(e: rustix::io::Errno) -> bool {
    e == rustix::io::Errno::LOOP
}

/// Expands the components after `prefix`, which is empty or ends in `/`, into `found`. `listed` says
/// that a listing gave a part of `prefix`. What cannot be read is left out, and the first such error
/// goes into `error`. With [`Loops::Skip`], a listed entry that is a loop of links is no error.
fn expand(
    mut prefix: Vec<u8>,
    components: &[&[u8]],
    listed: bool,
    loops: Loops,
    found: &mut Vec<Vec<u8>>,
    error: &mut Option<FsError>,
) {
    let skipped = |e| listed && loops == Loops::Skip && is_loop(e);
    // Literal components before the first one with a metacharacter are copied, as in dash.
    let Some(meta) = components.iter().position(|c| has_meta(c)) else {
        // The rest is literal: the path counts when it exists, or is a link (lstat).
        let mut path = prefix;
        path.extend_from_slice(&components.join(&b'/'));
        match lstat_meta(Path::new(OsStr::from_bytes(&path))) {
            Ok(Some(_)) => found.push(path),
            Ok(None) => {}
            Err(FsError::Io(e)) if rustix::io::Errno::from_io_error(&e).is_some_and(skipped) => {}
            Err(e) => {
                error.get_or_insert(e);
            }
        }
        return;
    };
    for literal in &components[..meta] {
        prefix.extend_from_slice(literal);
        prefix.push(b'/');
    }
    let component = components[meta];
    let after = &components[meta + 1..];
    let dir = if prefix.is_empty() {
        PathBuf::from(".")
    } else {
        PathBuf::from(OsStr::from_bytes(&prefix))
    };
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) => {
            let no_match = |e| is_absent(e) || skipped(e);
            if !rustix::io::Errno::from_io_error(&e).is_some_and(no_match) {
                error.get_or_insert(e.into());
            }
            return;
        }
    };
    let mut names: Vec<Vec<u8>> = Vec::new();
    for entry in entries {
        match entry {
            Ok(entry) => names.push(entry.file_name().as_bytes().to_vec()),
            Err(e) => {
                error.get_or_insert(e.into());
            }
        }
    }
    // readdir also gives . and .., which a pattern with a leading literal . can match.
    names.push(b".".to_vec());
    names.push(b"..".to_vec());
    for name in names {
        if !matches_name(OsStr::from_bytes(component), OsStr::from_bytes(&name)) {
            continue;
        }
        let mut path = prefix.clone();
        path.extend_from_slice(&name);
        if after.is_empty() {
            found.push(path);
        } else {
            path.push(b'/');
            expand(path, after, true, loops, found, error);
        }
    }
}

/// Whether the pattern component matches the name of an entry, as in [`glob`].
pub fn matches_name(pattern: &OsStr, name: &OsStr) -> bool {
    let (pattern, name) = (pattern.as_bytes(), name.as_bytes());
    let hidden = name.first() == Some(&b'.') && pattern.first() != Some(&b'.');
    !hidden && matches(pattern, name)
}

/// Whether `name` matches the pattern component `p`, byte by byte.
fn matches(p: &[u8], name: &[u8]) -> bool {
    match p.split_first() {
        None => name.is_empty(),
        Some((b'*', rest)) => (0..=name.len()).any(|i| matches(rest, &name[i..])),
        Some((b'?', rest)) => !name.is_empty() && matches(rest, &name[1..]),
        Some((b'[', rest)) => match bracket(rest) {
            Bracket::Set(set, after) => name
                .split_first()
                .is_some_and(|(&c, tail)| set.contains(c) && matches(after, tail)),
            Bracket::Literal => name.first() == Some(&b'[') && matches(rest, &name[1..]),
            Bracket::Unknown => false,
        },
        Some((&c, rest)) => name.first() == Some(&c) && matches(rest, &name[1..]),
    }
}

/// The set of a bracket expression.
struct Set {
    invert: bool,
    items: Vec<(u8, u8)>,
    classes: Vec<fn(&u8) -> bool>,
}

impl Set {
    fn contains(&self, c: u8) -> bool {
        let found = self.items.iter().any(|&(lo, hi)| lo <= c && c <= hi)
            || self.classes.iter().any(|has| has(&c));
        found != self.invert
    }
}

/// What a `[` starts.
enum Bracket<'a> {
    /// A set, and the pattern after its `]`.
    Set(Set, &'a [u8]),
    /// No `]` closes it, so the `[` matches itself.
    Literal,
    /// Not every program reads it in the same way ([`one_reading`]).
    Unknown,
}

/// The characters of a class, in the C locale. `alnum` is not here, because `sshd` drops the rest of the pattern
/// after it.
fn class(name: &[u8]) -> Option<fn(&u8) -> bool> {
    Some(match name {
        b"alpha" => u8::is_ascii_alphabetic,
        b"blank" => |c| matches!(c, b' ' | b'\t'),
        b"cntrl" => u8::is_ascii_control,
        b"digit" => u8::is_ascii_digit,
        b"graph" => u8::is_ascii_graphic,
        b"lower" => u8::is_ascii_lowercase,
        b"print" => |c| matches!(c, b' '..=b'~'),
        b"punct" => u8::is_ascii_punctuation,
        b"space" => |c| matches!(c, b' ' | b'\t'..=b'\r'),
        b"upper" => u8::is_ascii_uppercase,
        b"xdigit" => u8::is_ascii_hexdigit,
        _ => return None,
    })
}

/// Reads a bracket expression after its `[`. A `]` right after `[` or `[!` is a member.
fn bracket(p: &[u8]) -> Bracket<'_> {
    let start = usize::from(p.first() == Some(&b'!'));
    if p.first() == Some(&b'^') {
        return Bracket::Unknown;
    }
    let mut set = Set {
        invert: start == 1,
        items: Vec::new(),
        classes: Vec::new(),
    };
    let mut i = start;
    while let Some(&c) = p.get(i) {
        if c == b']' && i > start {
            return Bracket::Set(set, &p[i + 1..]);
        }
        let is_range = p.get(i + 1) == Some(&b'-') && p.get(i + 2).is_some_and(|&e| e != b']');
        let last = if is_range { i + 2 } else { i };
        match (p[last], p.get(last + 1)) {
            (b'[', Some(b'.' | b'=')) => return Bracket::Unknown,
            (b'[', Some(b':')) if is_range => return Bracket::Unknown,
            (b'[', Some(b':')) => {
                let name = &p[i + 2..];
                // Without a `:]`, the `[` and the `:` are members.
                if let Some(end) = name.windows(2).position(|two| two == b":]") {
                    let Some(class) = class(&name[..end]) else {
                        return Bracket::Unknown;
                    };
                    set.classes.push(class);
                    i += end + 4;
                    continue;
                }
            }
            _ => {}
        }
        set.items.push((c, p[last]));
        i = last + 1;
    }
    Bracket::Literal
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::skip::skip;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A fresh folder under the system's temporary folder, removed on drop. Its number lets a test
    /// run a second time beside itself, with the second way of [`open_no_links`].
    struct Scratch(PathBuf);

    static SCRATCH: AtomicU32 = AtomicU32::new(0);

    impl Scratch {
        fn new(name: &str) -> Self {
            // A link on the path of the temporary folder would make the helper refuse every
            // file under it, so the folder is resolved first.
            let dir = std::env::temp_dir().canonicalize().unwrap().join(format!(
                "seawall-helper-fsops-{name}-{}-{}",
                std::process::id(),
                SCRATCH.fetch_add(1, Ordering::Relaxed)
            ));
            // The write modes set this mask for the whole process, so every test has it.
            private_umask();
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn file(&self, name: &str, text: &str) -> PathBuf {
            let path = self.0.join(name);
            std::fs::write(&path, text).unwrap();
            path
        }

        fn glob(&self, pattern: &str) -> Vec<String> {
            let base = self.0.to_str().unwrap();
            glob(&format!("{base}/{pattern}"))
                .into_iter()
                .map(|p| {
                    let p = p.to_str().unwrap().to_string();
                    p.strip_prefix(&format!("{base}/"))
                        .map_or(p.clone(), str::to_string)
                })
                .collect()
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn glob_matches_as_the_shell_does() {
        let s = Scratch::new("glob");
        for name in [
            "a.conf",
            "b.conf",
            "B.conf",
            "c.txt",
            ".hidden.conf",
            "[abc",
            "x\\y",
            "_1",
        ] {
            s.file(name, "");
        }
        std::fs::create_dir(s.0.join("d")).unwrap();
        s.file("d/in.conf", "");
        assert_eq!(s.glob("*.conf"), ["B.conf", "a.conf", "b.conf"]);
        assert_eq!(s.glob("?.conf"), ["B.conf", "a.conf", "b.conf"]);
        assert_eq!(s.glob("[ab].conf"), ["a.conf", "b.conf"]);
        assert_eq!(s.glob("[!ab].conf"), ["B.conf"]);
        assert_eq!(s.glob("[a-c].*"), ["a.conf", "b.conf", "c.txt"]);
        assert_eq!(s.glob("[]a].conf"), ["a.conf"]);
        assert_eq!(s.glob(".*.conf"), [".hidden.conf"]);
        assert_eq!(s.glob("*/*.conf"), ["d/in.conf"]);
        assert_eq!(s.glob("d/*"), ["d/in.conf"]);
        assert_eq!(
            s.glob("*"),
            [
                "B.conf", "[abc", "_1", "a.conf", "b.conf", "c.txt", "d", "x\\y"
            ]
        );
        // An unterminated bracket matches itself.
        assert_eq!(s.glob("[abc"), ["[abc"]);
        assert_eq!(s.glob("[ab*"), ["[abc"]);
        // A backslash is an escape in the shell, so the pattern has no match here.
        assert_eq!(s.glob("x\\*"), ["x\\*"]);
        // No match: the pattern itself.
        assert_eq!(s.glob("*.none"), ["*.none"]);
        assert_eq!(s.glob("nodir/*.conf"), ["nodir/*.conf"]);
        // No metacharacter: the pattern itself, whether it exists or not.
        assert_eq!(s.glob("missing.conf"), ["missing.conf"]);
    }

    /// The fault: `sshd` finds a file for a pattern, and the helper finds none or another one. Each row is what
    /// `sshd -T` and `glob` of the C library gave for these names on Debian 12, Debian 13, Ubuntu 22.04 and
    /// Ubuntu 24.04. `None` stands for the patterns where the two differ, and for the escapes.
    #[test]
    fn a_set_has_the_files_of_sshd_or_is_an_error() {
        const NAMES: [&str; 14] = [
            "a", "b", "x", "A", "1", "_", "^", "!", "-", "]", "[", ":", "a]", "[a",
        ];
        let s = Scratch::new("sets");
        for name in NAMES {
            s.file(name, "");
        }
        let base = s.0.to_str().unwrap();
        for (pattern, want) in [
            ("[a^]", Some("a ^")),
            ("[!]a]", Some("b x A 1 _ ^ ! - [ :")),
            ("[!^a]", Some("b x A 1 _ ! - ] [ :")),
            ("[a-b-x]", Some("a b x -")),
            ("[]-a]", Some("] ^ _ a")),
            ("[c-a]", Some("")),
            ("[[:alpha:]]", Some("a b x A")),
            ("[![:alpha:]]", Some("1 _ ^ ! - ] [ :")),
            ("[[:alpha:][:digit:]_]", Some("a b x A 1 _")),
            ("[[:alpha:]-]", Some("a b x A -")),
            ("[[:upper:]]", Some("A")),
            ("[[:lower:]]", Some("a b x")),
            ("[[:xdigit:]]", Some("a b A 1")),
            ("[[:punct:]]", Some("_ ^ ! - ] [ :")),
            ("[[:alpha]", Some("[ : a")),
            ("[[:alpha]]", Some("a]")),
            ("[a", Some("[a")),
            ("[]", Some("")),
            ("[^a]", None),
            ("[^[:alpha:]]", None),
            ("[^]", None),
            ("[[:alpha:]", None),
            ("[[:ALPHA:]]", None),
            ("[[:alnum:]]", None),
            ("[a-[:alpha:]]", None),
            ("[a[:none:]]", None),
            ("[[.a.]]", None),
            ("[[=a=]]", None),
            ("[a-[.b.]]", None),
            ("[a/b]", None),
            ("\\a", None),
            ("[\\]]", None),
            ("a\u{fffd}", None),
        ] {
            let found = glob_existing(&format!("{base}/{pattern}"), Loops::Skip);
            let Some(want) = want else {
                assert!(matches!(found, Err(FsError::Pattern)), "{pattern}");
                continue;
            };
            let mut want: Vec<PathBuf> =
                want.split_whitespace().map(|name| s.0.join(name)).collect();
            want.sort();
            assert_eq!(found.unwrap(), want, "{pattern}");
        }
    }

    #[test]
    fn glob_keeps_a_dangling_link() {
        let s = Scratch::new("dangling");
        symlink(s.0.join("nothing"), s.0.join("z.conf")).unwrap();
        assert_eq!(s.glob("*.conf"), ["z.conf"]);
        assert!(exists_or_link(&s.0.join("z.conf")));
        assert!(!exists_or_link(&s.0.join("nothing")));
        assert!(read_config(&s.0.join("z.conf")).is_err());
    }

    fn set_mode(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn lstat_meta_reads_the_path_itself() {
        let s = Scratch::new("meta");
        let (uid, gid) = (
            rustix::process::getuid().as_raw(),
            rustix::process::getgid().as_raw(),
        );
        let read = |name: &str| {
            lstat_meta(&s.0.join(name))
                .unwrap()
                .map(|m| (m.kind, m.mode))
        };
        let file = s.file("file", "text");
        for mode in [0o644, 0o000, 0o4755, 0o2755, 0o7777] {
            set_mode(&file, mode);
            assert_eq!(read("file"), Some((FileType::RegularFile, mode)));
        }
        let meta = lstat_meta(&file).unwrap().unwrap();
        assert_eq!((meta.uid, meta.gid), (uid, gid));
        let dir = s.0.join("dir");
        std::fs::create_dir(&dir).unwrap();
        set_mode(&dir, 0o1777);
        assert_eq!(read("dir"), Some((FileType::Directory, 0o1777)));
        // A link is not followed, whatever it points at.
        symlink(&dir, s.0.join("link")).unwrap();
        symlink(s.0.join("nothing"), s.0.join("dangling")).unwrap();
        assert_eq!(read("link"), Some((FileType::Symlink, 0o777)));
        assert_eq!(read("dangling"), Some((FileType::Symlink, 0o777)));
        // A link in a folder before the last name is followed.
        s.file("dir/in", "");
        set_mode(&dir.join("in"), 0o600);
        assert_eq!(read("link/in"), Some((FileType::RegularFile, 0o600)));
        rustix::fs::mknodat(
            CWD,
            s.0.join("fifo"),
            FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        assert_eq!(read("fifo"), Some((FileType::Fifo, 0o600)));
        assert_eq!(read("absent"), None);
        assert_eq!(read("absent/x"), None);
        assert_eq!(read("file/x"), None);
    }

    #[test]
    fn glob_existing_gives_only_the_matches() {
        let s = Scratch::new("existing");
        for dir in ["d", "e"] {
            std::fs::create_dir(s.0.join(dir)).unwrap();
        }
        for name in ["b.conf", "a.conf", ".hidden.conf", "d/two", "d/one"] {
            s.file(name, "");
        }
        symlink(s.0.join("nothing"), s.0.join("z.conf")).unwrap();
        let base = s.0.to_str().unwrap();
        let read = |pattern: &str| -> Vec<String> {
            glob_existing(&format!("{base}/{pattern}"), Loops::Error)
                .unwrap()
                .into_iter()
                .map(|p| p.strip_prefix(&s.0).unwrap().to_str().unwrap().to_string())
                .collect()
        };
        assert_eq!(read("*.conf"), ["a.conf", "b.conf", "z.conf"]);
        // `a.conf` is a file, so the pattern has no match below it.
        assert_eq!(read("*/*"), ["d/one", "d/two"]);
        assert_eq!(read("*/one"), ["d/one"]);
        assert_eq!(read("a.conf"), ["a.conf"]);
        for none in ["*.none", "missing", "missing/*", "a.conf/*", "a.conf/x"] {
            assert!(read(none).is_empty(), "{none}");
        }
    }

    /// A link to itself below the wildcard has no match, and the entries next to it count. In front
    /// of the wildcard it is an error, and with `Loops::Error` it is one everywhere.
    #[test]
    fn glob_existing_skips_a_looping_link() {
        let s = Scratch::new("loop");
        std::fs::create_dir_all(s.0.join("ok/in")).unwrap();
        s.file("ok/x.conf", "");
        s.file("ok/in/x.conf", "");
        symlink("loop", s.0.join("loop")).unwrap();
        symlink("in", s.0.join("ok/in/in")).unwrap();
        let glob =
            |pattern: &str, loops| glob_existing(&format!("{}/{pattern}", s.0.display()), loops);
        let read = |pattern: &str| glob(pattern, Loops::Skip);
        for pattern in ["*/x.conf", "*/*.conf", "*/in/*.conf", "ok/*/in/*"] {
            let found = glob(pattern, Loops::Error);
            assert!(matches!(found, Err(FsError::Io(_))), "{pattern}");
        }
        for (pattern, want) in [
            // The literal rest of a pattern, and a folder that a later wildcard opens.
            ("*/x.conf", vec!["ok/x.conf"]),
            ("*/*.conf", vec!["ok/x.conf"]),
            ("*/in/*.conf", vec!["ok/in/x.conf"]),
            ("ok/*/in/*", vec![]),
            // The link itself is a match.
            ("l*", vec!["loop"]),
        ] {
            let want: Vec<PathBuf> = want.iter().map(|p| s.0.join(p)).collect();
            assert_eq!(read(pattern).unwrap(), want, "{pattern}");
        }
        for pattern in ["loop/x.conf", "loop/*"] {
            assert!(matches!(read(pattern), Err(FsError::Io(_))), "{pattern}");
        }
    }

    /// A folder that cannot be read is an error, where `glob` finds no match.
    #[test]
    fn glob_existing_reports_what_it_cannot_read() {
        if rustix::process::getuid().is_root() {
            skip("root reads every folder");
            return;
        }
        let s = Scratch::new("denied");
        let closed = s.0.join("closed");
        std::fs::create_dir(&closed).unwrap();
        s.file("closed/in", "");
        set_mode(&closed, 0o000);
        let base = s.0.to_str().unwrap();
        // The folder of a pattern, a literal pattern and the literal tail of a pattern.
        let patterns = ["closed/*", "closed/in", "*/in"].map(|p| format!("{base}/{p}"));
        let results = patterns.each_ref().map(|p| glob_existing(p, Loops::Skip));
        let shell = patterns.each_ref().map(|p| glob(p));
        let meta = lstat_meta(&closed.join("in"));
        set_mode(&closed, 0o700);
        for (pattern, result) in patterns.iter().zip(results) {
            assert!(matches!(result, Err(FsError::Io(_))), "{pattern}");
        }
        assert!(matches!(meta, Err(FsError::Io(_))));
        for (pattern, paths) in patterns.iter().zip(shell) {
            assert_eq!(paths, [PathBuf::from(pattern)]);
        }
        let open = glob_existing(&patterns[2], Loops::Skip);
        assert_eq!(open.unwrap().len(), 1);
    }

    #[test]
    fn read_config_follows_links_and_wants_a_regular_file() {
        let s = Scratch::new("read");
        let target = s.0.join("target");
        std::fs::write(&target, b"ID=debian\n\xff").unwrap();
        symlink(&target, s.0.join("link")).unwrap();
        assert_eq!(
            read_config(&s.0.join("link")).unwrap(),
            "ID=debian\n\u{FFFD}"
        );
        assert!(matches!(read_config(&s.0), Err(FsError::NotRegular)));
        assert!(matches!(
            read_config(&s.0.join("absent")),
            Err(FsError::Io(_))
        ));
        // A link that switches a file off. Only the number of the device counts, and a pipe does not wait.
        symlink("/dev/null", s.0.join("off")).unwrap();
        symlink("/dev/zero", s.0.join("null")).unwrap();
        rustix::fs::mkfifoat(CWD, s.0.join("fifo"), Mode::from_raw_mode(0o600)).unwrap();
        let read = |name: &str| as_sshd(read_config(&s.0.join(name)));
        assert_eq!(read("off").unwrap(), "");
        for name in ["null", "fifo", ""] {
            assert!(matches!(read(name), Err(FsError::NotRegular)), "{name:?}");
        }
        let off = read_config_max(&s.0.join("off"), 3);
        assert!(matches!(off, Err(FsError::NullDevice)));
    }

    #[test]
    fn read_config_max_follows_links_and_stops() {
        let s = Scratch::new("readmax");
        s.file("a", "12345");
        symlink(s.0.join("a"), s.0.join("link")).unwrap();
        let read = |name: &str, max| read_config_max(&s.0.join(name), max);
        for name in ["a", "link"] {
            assert_eq!(read(name, 3).unwrap(), b"1234", "{name}");
            assert_eq!(read(name, 4).unwrap(), b"12345", "{name}");
            assert_eq!(read(name, 5).unwrap(), b"12345", "{name}");
        }
        rustix::fs::mkfifoat(CWD, s.0.join("fifo"), Mode::from_raw_mode(0o600)).unwrap();
        for name in ["", "fifo"] {
            assert!(
                matches!(read(name, 3), Err(FsError::NotRegular)),
                "{name:?}"
            );
        }
        assert!(read("absent", 3).unwrap_err().is_missing());
    }

    #[test]
    fn kinds_of_paths() {
        let s = Scratch::new("kind");
        let is = |name: &str| kind(&s.0.join(name)).unwrap();
        s.file("file", "");
        symlink("file", s.0.join("link")).unwrap();
        symlink("nothing", s.0.join("dangling")).unwrap();
        symlink("/dev/null", s.0.join("masked")).unwrap();
        symlink("/dev/zero", s.0.join("zero")).unwrap();
        assert_eq!(is("file"), Some(Kind::File));
        assert_eq!(is("link"), Some(Kind::File));
        assert_eq!(is("."), Some(Kind::Folder));
        assert_eq!(is("masked"), Some(Kind::Null));
        assert_eq!(is("zero"), Some(Kind::Other));
        assert_eq!(is("dangling"), None);
        assert_eq!(is("absent"), None);
        assert!(kind(&s.0.join("file/x")).is_err());
    }

    #[test]
    fn only_the_bit_of_the_owner_makes_a_file_executable() {
        use std::os::unix::fs::PermissionsExt;

        let s = Scratch::new("executable");
        s.file("file", "");
        symlink("file", s.0.join("link")).unwrap();
        for (mode, want) in [(0o644, false), (0o611, false), (0o744, true), (0o755, true)] {
            let permissions = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(s.0.join("file"), permissions).unwrap();
            assert_eq!(is_executable(&s.0.join("file")).unwrap(), want, "{mode:o}");
            assert_eq!(is_executable(&s.0.join("link")).unwrap(), want, "{mode:o}");
        }
        assert!(is_executable(&s.0.join("absent")).is_err());
    }

    #[test]
    fn list_config_follows_links_and_gives_errors() {
        let s = Scratch::new("list");
        std::fs::create_dir(s.0.join("d")).unwrap();
        s.file("d/a.conf", "");
        std::fs::write(s.0.join("d").join(OsStr::from_bytes(b"\xff.conf")), "").unwrap();
        symlink("d", s.0.join("link")).unwrap();
        let mut names = list_config(&s.0.join("link")).unwrap();
        names.sort();
        assert_eq!(names, ["a.conf", "\u{FFFD}.conf"]);
        assert!(read_config(&s.0.join("d").join(&names[1])).is_err());
        let error = |name: &str| match list_config(&s.0.join(name)) {
            Err(FsError::Io(e)) => e.kind(),
            other => panic!("{other:?}"),
        };
        assert_eq!(error("absent"), io::ErrorKind::NotFound);
        assert_eq!(error("d/a.conf"), io::ErrorKind::NotADirectory);
    }

    #[test]
    fn stat_follows_links() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let s = Scratch::new("stat");
        let folder = s.0.join("folder");
        std::fs::create_dir(&folder).unwrap();
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o1750)).unwrap();
        let owner = std::fs::metadata(&folder).unwrap();
        let want = Meta {
            kind: FileType::Directory,
            mode: 0o1750,
            uid: owner.uid(),
            gid: owner.gid(),
        };
        assert_eq!(stat_meta(&folder).unwrap(), Some(want));
        symlink(&folder, s.0.join("link")).unwrap();
        assert_eq!(stat_meta(&s.0.join("link")).unwrap(), Some(want));
        let file = s.file("file", "");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
        let meta = stat_meta(&file).unwrap().unwrap();
        assert_eq!((meta.kind, meta.mode), (FileType::RegularFile, 0o640));
        // A missing path, a file where a folder should be, and a link to nothing.
        assert_eq!(stat_meta(&s.0.join("absent")).unwrap(), None);
        assert_eq!(stat_meta(&file.join("x")).unwrap(), None);
        symlink(s.0.join("nothing"), s.0.join("dangling")).unwrap();
        assert_eq!(stat_meta(&s.0.join("dangling")).unwrap(), None);
        // A link loop is an error, not an absent path.
        symlink(s.0.join("loop"), s.0.join("loop")).unwrap();
        assert!(!stat_meta(&s.0.join("loop")).unwrap_err().is_missing());
        assert_eq!(
            stat_meta(Path::new("/dev/null")).unwrap().unwrap().kind,
            FileType::CharacterDevice
        );
    }

    #[test]
    fn read_link_gives_the_target_of_a_link() {
        let s = Scratch::new("readlink");
        let file = s.file("file", "");
        symlink("../else/where", s.0.join("dangling")).unwrap();
        let target = read_link(&s.0.join("dangling")).unwrap();
        assert_eq!(target, Some(PathBuf::from("../else/where")));
        // No link, a missing path, and a file where a folder should be.
        for path in [&s.0, &file, &s.0.join("absent"), &file.join("x")] {
            assert_eq!(read_link(path).unwrap(), None, "{path:?}");
        }
        symlink("loop", s.0.join("loop")).unwrap();
        assert!(read_link(&s.0.join("loop/x")).is_err());
    }

    #[test]
    fn open_no_follow_refuses_a_link_and_a_folder() {
        let s = Scratch::new("nofollow");
        let target = s.file("helper", "bytes");
        symlink(&target, s.0.join("link")).unwrap();
        let mut text = String::new();
        File::from(open_no_follow(&target).unwrap())
            .read_to_string(&mut text)
            .unwrap();
        assert_eq!(text, "bytes");
        assert!(open_no_follow(&s.0.join("link")).is_err());
        assert!(matches!(open_no_follow(&s.0), Err(FsError::NotRegular)));
        // A link on a folder of the path is refused too.
        symlink(&s.0, s.0.join("dirlink")).unwrap();
        assert!(open_no_follow(&s.0.join("dirlink/helper")).is_err());
    }

    #[test]
    fn read_owned_file_checks_the_file() {
        use std::os::unix::fs::PermissionsExt;
        let s = Scratch::new("owned");
        let me = rustix::process::getuid().as_raw();
        let file = s.file("approvers", "line\n");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(read_owned_file(&file, me, 100).unwrap(), b"line\n");
        // At most max bytes and one more.
        assert_eq!(read_owned_file(&file, me, 2).unwrap(), b"lin");
        assert!(matches!(
            read_owned_file(&file, me + 1, 100),
            Err(OwnedFileError::BadOwner)
        ));
        for mode in [0o664, 0o646, 0o666] {
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(matches!(
                read_owned_file(&file, me, 100),
                Err(OwnedFileError::BadMode)
            ));
        }
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_owned_file(&file, me, 100).is_ok());
        assert!(matches!(
            read_owned_file(&s.0.join("absent"), me, 100),
            Err(OwnedFileError::Missing)
        ));
        assert!(matches!(
            read_owned_file(&s.0.join("absent/approvers"), me, 100),
            Err(OwnedFileError::Missing)
        ));
        assert!(matches!(
            read_owned_file(&s.0, me, 100),
            Err(OwnedFileError::NotRegular)
        ));
        symlink(&file, s.0.join("link")).unwrap();
        assert!(matches!(
            read_owned_file(&s.0.join("link"), me, 100),
            Err(OwnedFileError::NotRegular)
        ));
        assert!(matches!(
            read_owned_file(&file.join("x"), me, 100),
            Err(OwnedFileError::NotRegular)
        ));
    }

    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    fn chmod(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn me() -> (u32, u32) {
        (
            rustix::process::getuid().as_raw(),
            rustix::process::getgid().as_raw(),
        )
    }

    #[test]
    fn write_replace_uses_a_temporary_name_of_its_own() {
        assert_eq!(temporary_name("00-seawall.conf"), ".00-seawall.conf.new");
        let s = Scratch::new("replace");
        s.file("a.nft", "old");
        // Left over by a killed run.
        s.file(".a.nft.new", "part");
        write_replace(&s.0, "a.nft", b"new", me(), 0o644).unwrap();
        assert_eq!(std::fs::read(s.0.join("a.nft")).unwrap(), b"new");
        assert_eq!(mode(&s.0.join("a.nft")), 0o644);
        assert_eq!(list_names(&s.0).unwrap(), ["a.nft"]);
        // A folder at the name: the write fails and leaves no temporary file.
        std::fs::create_dir(s.0.join("b.nft")).unwrap();
        assert!(write_replace(&s.0, "b.nft", b"new", me(), 0o644).is_err());
        assert!(!exists_or_link(&s.0.join(".b.nft.new")));
    }

    #[test]
    fn write_replace_keep_leaves_the_old_file_after_a_failure() {
        let s = Scratch::new("replace-keep");
        s.file("a.nft", "old");
        write_replace_keep(&s.0, "a.nft", b"new", me(), 0o644).unwrap();
        assert_eq!(std::fs::read(s.0.join("a.nft")).unwrap(), b"new");
        assert_eq!(list_names(&s.0).unwrap(), ["a.nft"]);
        // A folder at the temporary name fails the write, also for root.
        std::fs::create_dir(s.0.join(".a.nft.new")).unwrap();
        assert!(write_replace_keep(&s.0, "a.nft", b"newer", me(), 0o644).is_err());
        assert_eq!(std::fs::read(s.0.join("a.nft")).unwrap(), b"new");
        std::fs::remove_dir(s.0.join(".a.nft.new")).unwrap();
        // Only the sync of the folder fails, after the rename: the name stays, or goes with
        // write_replace.
        sync_log::start(1..2);
        let kept = write_replace_keep(&s.0, "a.nft", b"newer", me(), 0o644);
        sync_log::start(1..2);
        let removed = write_replace(&s.0, "b.nft", b"b", me(), 0o644);
        sync_log::start(0..0);
        assert!(kept.is_err() && removed.is_err());
        assert_eq!(std::fs::read(s.0.join("a.nft")).unwrap(), b"newer");
        assert_eq!(list_names(&s.0).unwrap(), ["a.nft"]);
    }

    #[test]
    fn ensure_owned_dir_creates_or_checks() {
        let s = Scratch::new("ensure");
        let dir = s.0.join("d");
        // The mask of the write modes, under which mkdir alone gives 0700.
        private_umask();
        check_owned_dir(&dir, me().0).unwrap();
        assert!(!dir.exists(), "the check creates nothing");
        assert!(matches!(
            list_owned_dir(&dir, me().0),
            Err(OwnedDirError::Missing)
        ));
        ensure_owned_dir(&dir, me(), 0o755).unwrap();
        assert_eq!(mode(&dir), 0o755);
        // An existing folder keeps its mode.
        chmod(&dir, 0o700);
        ensure_owned_dir(&dir, me(), 0o755).unwrap();
        assert_eq!(mode(&dir), 0o700);
        std::fs::write(dir.join("a"), "").unwrap();
        assert_eq!(list_owned_dir(&dir, me().0).unwrap(), ["a"]);

        let all = |path: &Path, owner: (u32, u32)| {
            [
                check_owned_dir(path, owner.0).unwrap_err(),
                ensure_owned_dir(path, owner, 0o755).unwrap_err(),
                list_owned_dir(path, owner.0).unwrap_err(),
            ]
        };
        for e in all(&dir, (me().0 + 1, me().1)) {
            assert!(matches!(e, OwnedDirError::BadOwner), "{e}");
        }
        for bad in [0o775, 0o757] {
            chmod(&dir, bad);
            for e in all(&dir, me()) {
                assert!(matches!(e, OwnedDirError::BadMode), "{e}");
            }
            assert_eq!(mode(&dir), bad);
        }
        chmod(&dir, 0o755);
        symlink(&dir, s.0.join("link")).unwrap();
        let file = s.file("file", "");
        for path in [s.0.join("link"), file.clone()] {
            for e in all(&path, me()) {
                assert!(matches!(e, OwnedDirError::NotDirectory), "{e}");
            }
        }
        // A missing folder under a link, under a file and under a missing folder.
        for path in [s.0.join("link/new"), file.join("new")] {
            assert!(matches!(
                check_owned_dir(&path, me().0),
                Err(OwnedDirError::NotDirectory)
            ));
            assert!(ensure_owned_dir(&path, me(), 0o755).is_err());
        }
        assert!(matches!(
            check_owned_dir(&s.0.join("no/new"), me().0),
            Err(OwnedDirError::Missing)
        ));
        assert!(!dir.join("new").exists());
    }

    #[test]
    fn remove_synced_fails_only_when_the_file_can_be_there() {
        let s = Scratch::new("removesync");
        let dir = s.0.join("d");
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("a");
        std::fs::write(&file, "").unwrap();
        remove_synced(&file).unwrap();
        assert!(!file.exists());
        // Absent, and a folder at the name.
        remove_synced(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        remove_synced(&file).unwrap();
        assert!(file.is_dir());
        std::fs::remove_dir(&file).unwrap();
        // A missing folder, a file in the folder's place, and a link on the path: the file can come
        // back with the folder, or it is behind the link.
        std::fs::write(&file, "").unwrap();
        symlink(&dir, s.0.join("link")).unwrap();
        let no_folder = "is not a folder, or has a link on its path";
        for (path, why) in [
            (s.0.join("no/a"), "does not exist"),
            (s.file("plain", "").join("a"), no_folder),
            (s.0.join("link/a"), no_folder),
        ] {
            let result = remove_synced(&path).map_err(|e| e.to_string());
            assert_eq!(result, Err(why.to_string()), "{}", path.display());
        }
        assert!(file.exists());
        // A link at the name is removed, never followed.
        symlink(&file, dir.join("b")).unwrap();
        remove_synced(&dir.join("b")).unwrap();
        assert!(file.exists() && !exists_or_link(&dir.join("b")));
        if rustix::process::getuid().is_root() {
            skip("root removes from a folder with no write permission");
            return;
        }
        chmod(&dir, 0o555);
        assert!(remove_synced(&file).is_err());
        remove_synced(&dir.join("absent")).unwrap();
        chmod(&dir, 0o755);
    }

    #[test]
    fn list_names_and_read_no_follow_max() {
        let s = Scratch::new("names");
        s.file("a", "12345");
        std::fs::create_dir(s.0.join("d")).unwrap();
        let mut names = list_names(&s.0).unwrap();
        names.sort();
        assert_eq!(names, ["a", "d"]);
        assert_eq!(read_no_follow_max(&s.0.join("a"), 3).unwrap(), b"1234");
        assert_eq!(read_no_follow_max(&s.0.join("a"), 9).unwrap(), b"12345");
        symlink(&s.0, s.0.join("dirlink")).unwrap();
        assert!(list_names(&s.0.join("dirlink")).is_err());
    }

    // --- The two ways of open_no_links ----------------------------------------------------------

    const NO_LINKS: ResolveFlags = ResolveFlags::NO_SYMLINKS;

    /// The device and inode of an open, or its error number.
    fn opened(result: rustix::io::Result<OwnedFd>) -> Result<(u64, u64), rustix::io::Errno> {
        result.map(|fd| {
            let stat = rustix::fs::fstat(&fd).unwrap();
            (stat.st_dev, stat.st_ino)
        })
    }

    /// Whether the kernel of this test has no `openat2`, so that there is nothing to compare.
    #[track_caller]
    fn no_openat2() -> bool {
        let result = rustix::fs::openat2(CWD, "/", read_flags(), Mode::empty(), NO_LINKS);
        let missing = matches!(result, Err(rustix::io::Errno::NOSYS));
        if missing {
            skip("this kernel has no openat2 to compare with");
        }
        missing
    }

    /// Files, folders and links of every kind that a path can meet.
    fn tree(name: &str) -> Scratch {
        let s = Scratch::new(name);
        std::fs::create_dir_all(s.0.join("d/e")).unwrap();
        s.file("f", "text");
        s.file("d/g", "text");
        s.file("d/e/h", "text");
        symlink("f", s.0.join("link")).unwrap();
        symlink("d", s.0.join("dirlink")).unwrap();
        symlink(s.0.join("d"), s.0.join("d/back")).unwrap();
        symlink("nothing", s.0.join("dangling")).unwrap();
        symlink("loop", s.0.join("loop")).unwrap();
        let fifo = s.0.join("fifo");
        rustix::fs::mknodat(CWD, &fifo, FileType::Fifo, Mode::from_raw_mode(0o600), 0).unwrap();
        s
    }

    #[test]
    fn both_ways_agree() {
        use rustix::io::Errno;
        if no_openat2() {
            return;
        }
        let s = tree("agree");
        let root = rustix::fs::open(&s.0, FOLDER_FLAGS, Mode::empty()).unwrap();
        let folder = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let compare = |dir: BorrowedFd<'_>, path: &Path, flags: OFlags| {
            let kernel = rustix::fs::openat2(dir, path, flags, Mode::empty(), NO_LINKS);
            let steps = open_by_steps(dir, path, flags, Mode::empty(), NO_LINKS);
            let kernel = opened(kernel);
            assert_eq!(opened(steps), kernel, "{} {flags:?}", path.display());
            kernel
        };
        // The path, and the error of a read of it and of an open of it as a folder.
        let (link, missing, not_folder) =
            (Some(Errno::LOOP), Some(Errno::NOENT), Some(Errno::NOTDIR));
        let cases = [
            ("f", None, not_folder),
            ("d/g", None, not_folder),
            ("d/e/h", None, not_folder),
            ("d", None, None),
            ("d/e", None, None),
            ("fifo", None, not_folder),
            // A link as the last part, in the middle, to nothing and to itself.
            ("link", link, link),
            ("dirlink", link, link),
            ("dirlink/", link, link),
            ("dirlink/g", link, link),
            ("d/back/g", link, link),
            ("d/back/e/h", link, link),
            ("dangling", link, link),
            ("dangling/x", link, link),
            ("loop", link, link),
            ("loop/x", link, link),
            ("absent", missing, missing),
            ("absent/x", missing, missing),
            ("d/absent/x", missing, missing),
            ("", missing, missing),
            // A file where a folder should be.
            ("f/x", not_folder, not_folder),
            ("f/", not_folder, not_folder),
            ("f/.", not_folder, not_folder),
            // Parts that name the same folder.
            (".", None, None),
            ("./d/./g", None, not_folder),
            ("d/", None, None),
            ("d/.", None, None),
            ("d//e///h", None, not_folder),
        ];
        for (path, read, dir) in cases {
            for (flags, want) in [(read_flags(), read), (folder, dir)] {
                let got = compare(root.as_fd(), Path::new(path), flags);
                assert_eq!(got.err(), want, "{path} {flags:?}");
                if path.is_empty() {
                    continue;
                }
                let absolute = format!("{}/{path}", s.0.display());
                let got = compare(CWD, Path::new(&absolute), flags);
                assert_eq!(got.err(), want, "{absolute} {flags:?}");
            }
        }
        for path in ["/", "//", "/.", "/etc", "/etc/passwd", "/proc/self/cgroup"] {
            for flags in [read_flags(), folder] {
                let _ = compare(CWD, Path::new(path), flags);
            }
        }
        let cgroup = compare(CWD, Path::new("/proc/self/cgroup"), read_flags());
        assert_eq!(cgroup, Err(Errno::LOOP));
    }

    /// The flags with which files are created, emptied and appended to, on a tree for each way.
    #[test]
    fn both_ways_agree_on_a_create() {
        use rustix::io::Errno;
        if no_openat2() {
            return;
        }
        let beneath = NO_LINKS | ResolveFlags::BENEATH;
        let create = OFlags::CREATE | OFlags::CLOEXEC | OFlags::NOCTTY;
        let new = [
            OFlags::WRONLY | OFlags::EXCL,
            OFlags::RDWR | OFlags::EXCL,
            OFlags::WRONLY | OFlags::TRUNC,
            OFlags::WRONLY | OFlags::APPEND,
        ];
        let state = |s: &Scratch| {
            let mut files: Vec<_> = list_names(&s.0)
                .unwrap()
                .into_iter()
                .map(|name| {
                    let meta = std::fs::symlink_metadata(s.0.join(&name)).unwrap();
                    let size = if meta.is_file() { meta.len() } else { 0 };
                    (name, meta.file_type(), size)
                })
                .collect();
            files.sort_by(|a, b| a.0.cmp(&b.0));
            files
        };
        for flags in new.map(|flags| flags | create) {
            let trees = [tree("create"), tree("create")];
            let roots = trees
                .each_ref()
                .map(|s| rustix::fs::open(&s.0, FOLDER_FLAGS, Mode::empty()).unwrap());
            let private = Mode::from_raw_mode(0o600);
            for name in ["f", "new", "link", "dangling", "d", "/abs"] {
                let path = Path::new(name);
                let kernel = rustix::fs::openat2(&roots[0], path, flags, private, beneath);
                let steps = open_by_steps(roots[1].as_fd(), path, flags, private, beneath);
                let error = kernel.err();
                assert_eq!(steps.err(), error, "{name} {flags:?}");
                let exclusive = flags.contains(OFlags::EXCL);
                let want = match name {
                    "/abs" => Some(Errno::XDEV),
                    "new" => None,
                    _ if exclusive => Some(Errno::EXIST),
                    "f" => None,
                    "d" => Some(Errno::ISDIR),
                    _ => Some(Errno::LOOP),
                };
                assert_eq!(error, want, "{name} {flags:?}");
            }
            assert_eq!(state(&trees[1]), state(&trees[0]), "{flags:?}");
            for s in &trees {
                assert_eq!(mode(&s.0.join("new")), 0o600);
            }
            assert!(!trees[1].0.join("nothing").exists());
        }
    }

    #[test]
    fn only_enosys_uses_the_second_way() {
        use rustix::io::Errno;
        let s = tree("enosys");
        let open =
            |name: &str| open_no_links(CWD, &s.0.join(name), read_flags(), Mode::empty(), NO_LINKS);
        for errno in [
            Errno::PERM,
            Errno::ACCESS,
            Errno::INVAL,
            Errno::LOOP,
            Errno::NOENT,
            Errno::AGAIN,
        ] {
            let _fails = first_way::fails_with(errno);
            assert_eq!(open("f").err(), Some(errno));
        }
        let _fails = first_way::fails_with(Errno::NOSYS);
        assert!(open("f").is_ok());
        for name in ["link", "dirlink/g", "d/back/g"] {
            assert_eq!(open(name).err(), Some(Errno::LOOP), "{name}");
        }
    }

    #[test]
    fn the_second_way_refuses_what_it_cannot_give() {
        let s = tree("refuse");
        let root = rustix::fs::open(&s.0, FOLDER_FLAGS, Mode::empty()).unwrap();
        let read = read_flags();
        let new = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL;
        let cases = [
            ("link", OFlags::PATH, NO_LINKS),
            ("f", OFlags::PATH | OFlags::CLOEXEC, NO_LINKS),
            ("d", OFlags::WRONLY | OFlags::TMPFILE, NO_LINKS),
            ("f", read | OFlags::SYNC, NO_LINKS),
            ("new", new | OFlags::DIRECTORY, NO_LINKS),
            ("f", read, NO_LINKS | ResolveFlags::NO_XDEV),
            ("f", read, NO_LINKS | ResolveFlags::IN_ROOT),
            ("f", read, ResolveFlags::empty()),
            ("f", read, ResolveFlags::BENEATH),
            ("new", new, ResolveFlags::BENEATH),
            ("..", read, NO_LINKS),
            ("d/../f", read, NO_LINKS),
            ("d/..", read, NO_LINKS | ResolveFlags::BENEATH),
            ("d/../new", new, NO_LINKS),
        ];
        for (path, flags, resolve) in cases {
            let mode = Mode::from_raw_mode(0o600);
            let result = open_by_steps(root.as_fd(), Path::new(path), flags, mode, resolve);
            assert_eq!(
                result.err(),
                Some(rustix::io::Errno::INVAL),
                "{path} {flags:?} {resolve:?}"
            );
        }
        assert!(!s.0.join("new").exists());
    }

    /// Frees the lock of `held` and closes it. The close alone is not enough: a program that another
    /// test starts holds a copy of the descriptor, and so the lock, until its `exec`.
    fn release(held: OwnedFd) {
        rustix::fs::flock(&held, FlockOperation::Unlock).unwrap();
    }

    #[test]
    fn files_are_created_copied_and_removed() {
        use std::os::unix::fs::MetadataExt;
        let s = tree("files");
        let [f, new, link] = ["f", "new", "link"].map(|name| s.0.join(name));
        write_new(&new, b"new").unwrap();
        assert_eq!(read_text(&new).unwrap(), "new");
        for taken in [&new, &link] {
            assert!(write_new(taken, b"x").is_err());
        }
        // What is there is enough, and an open of the pipe would wait for a reader.
        for taken in [&new, &link, &s.0.join("fifo")] {
            touch(taken).unwrap();
        }
        assert_eq!(std::fs::read(&new).unwrap(), b"new");
        touch(&s.0.join("touched")).unwrap();
        assert!(s.0.join("touched").exists());
        std::fs::write(&new, "x".repeat(MAX_TEXT)).unwrap();
        assert!(read_text(&new).is_ok());
        std::fs::write(&new, "x".repeat(MAX_TEXT + 1)).unwrap();
        assert!(read_text(&new).is_err());
        // An open for reading of a pipe waits for a writer.
        let folder = s.0.join("folder");
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(folder.join("step"), "x").unwrap();
        sync_files(&folder).unwrap();
        std::fs::rename(s.0.join("fifo"), folder.join("fifo")).unwrap();
        assert!(matches!(sync_files(&folder), Err(FsError::NotRegular)));
        assert!(touch(&s.0.join("dirlink/touched")).is_err());

        chmod(&f, 0o640);
        let before = std::fs::metadata(&f).unwrap();
        copy_new(&f, &s.0.join("copy")).unwrap();
        assert!(copy_new(&f, &s.0.join("copy")).is_err());
        assert!(copy_new(&link, &s.0.join("copy2")).is_err());
        assert!(!s.0.join("copy2").exists());
        std::fs::write(s.0.join("d/g"), "changed").unwrap();
        // Left over by a killed run.
        std::fs::write(s.0.join("d/.g.new"), "part").unwrap();
        restore_copy(&s.0.join("copy"), &s.0.join("d"), "g").unwrap();
        for copy in ["copy", "d/g"].map(|name| s.0.join(name)) {
            assert_eq!(std::fs::read(&copy).unwrap(), b"text");
            let meta = std::fs::metadata(&copy).unwrap();
            assert_eq!((mode(&copy), meta.mtime()), (0o640, before.mtime()));
            assert_eq!(meta.mtime_nsec(), before.mtime_nsec());
        }
        assert!(!s.0.join("d/.g.new").exists());
        assert!(restore_copy(&s.0.join("copy"), &s.0.join("dirlink"), "g").is_err());

        // The lock file is created once, and a second open of it meets the lock.
        let lock_file = s.0.join(".lock");
        let held = open_lock(&lock_file).unwrap();
        assert!(lock_within(&held, Duration::ZERO).unwrap());
        let other = open_lock(&lock_file).unwrap();
        assert!(!lock_within(&other, Duration::ZERO).unwrap());
        release(held);
        assert!(lock_within(&other, Duration::ZERO).unwrap());
        // Only `other` is left, so `held` was the one descriptor of its lock.
        assert_eq!(descriptors::count(&lock_file), 1);
        assert!(open_lock(&link).is_err());
        assert!(open_lock(&s.0.join("d")).is_err());

        // A link in the tree is removed, and what it names stays.
        let tree = s.0.join("tree");
        make_private_dir(&tree).unwrap();
        make_private_dir(&tree.join("in")).unwrap();
        std::fs::write(tree.join("in/file"), "").unwrap();
        symlink(s.0.join("d"), tree.join("in/link")).unwrap();
        remove_tree(&tree).unwrap();
        assert!(!exists_or_link(&tree));
        assert!(s.0.join("d/g").exists());
        remove_tree(&tree).unwrap();
        assert!(remove_tree(&s.0.join("dirlink/e")).is_err());
        assert!(s.0.join("d/e/h").exists());
        // Too many levels are an error, because each one takes a part of the stack.
        for (levels, is_removed) in [(MAX_LEVELS, true), (MAX_LEVELS + 1, false)] {
            std::fs::create_dir_all(tree.join(vec!["in"; levels - 1].join("/"))).unwrap();
            assert_eq!(remove_tree(&tree).is_ok(), is_removed);
        }
    }

    /// Each call syncs the folder and then its parent, whichever call created the folder, and a
    /// sync that fails fails the call.
    #[test]
    fn ensure_owned_dir_syncs_in_each_call() {
        let s = Scratch::new("ensure-sync");
        let (dir, parent) = (s.0.join("d"), s.0.canonicalize().unwrap());
        for fail in [Some(0), Some(1), Some(0), Some(1), None, None] {
            sync_log::start(fail.map_or(0..0, |at| at..at + 1));
            let result = ensure_owned_dir(&dir, me(), 0o755);
            let synced = sync_log::paths();
            sync_log::start(0..0);
            match fail {
                Some(at) => {
                    let e = result.unwrap_err();
                    assert!(matches!(e, OwnedDirError::Sync(_)), "{e}");
                    assert!(e.to_string().starts_with("cannot be synced: "), "{e}");
                    assert_eq!(synced.len(), at + 1);
                }
                None => {
                    result.unwrap();
                    assert_eq!(synced, [parent.join("d"), parent.clone()]);
                }
            }
            // The failed call leaves a folder that the next one accepts.
            assert_eq!(mode(&dir), 0o755);
        }
        // A folder that fails the checks is not synced.
        chmod(&dir, 0o775);
        sync_log::start(0..0);
        assert!(matches!(
            ensure_owned_dir(&dir, me(), 0o755),
            Err(OwnedDirError::BadMode)
        ));
        assert!(sync_log::paths().is_empty());
    }

    /// The tests of the functions that open with no link, on a kernel with no `openat2`.
    #[test]
    fn the_functions_work_with_the_second_way() {
        let _fails = first_way::fails_with(rustix::io::Errno::NOSYS);
        open_no_follow_refuses_a_link_and_a_folder();
        read_owned_file_checks_the_file();
        write_replace_uses_a_temporary_name_of_its_own();
        write_replace_keep_leaves_the_old_file_after_a_failure();
        ensure_owned_dir_creates_or_checks();
        ensure_owned_dir_syncs_in_each_call();
        ensure_dir_with_mode_repairs_the_mode();
        the_lock_file_is_opened_for_reading();
        remove_synced_fails_only_when_the_file_can_be_there();
        list_names_and_read_no_follow_max();
        files_are_created_copied_and_removed();
    }

    #[test]
    fn the_second_way_leaves_no_descriptor_open() {
        let s = tree("descriptors");
        // Other tests run at the same time, so only the paths of this one count.
        let count = || descriptors::count(&s.0);
        let open = |name: &str| {
            let path = s.0.join(name);
            open_by_steps(CWD, &path, read_flags(), Mode::empty(), NO_LINKS)
        };
        assert_eq!(count(), 0);
        for name in ["d/absent/x", "d/e/absent", "d/back/g", "d/e/h/x"] {
            assert!(open(name).is_err(), "{name}");
            assert_eq!(count(), 0, "{name}");
        }
        let file = open("d/e/h").unwrap();
        assert_eq!(count(), 1);
        drop(file);
        assert_eq!(count(), 0);
    }

    /// The descriptor of the lock is read-only, and it excludes one that is open for writing.
    #[test]
    fn the_lock_file_is_opened_for_reading() {
        let s = Scratch::new("lock-read");
        let path = s.0.join(".lock");
        let held = open_lock(&path).unwrap();
        let flags = rustix::fs::fcntl_getfl(&held).unwrap();
        assert_eq!(flags & OFlags::RWMODE, OFlags::RDONLY);
        assert_eq!(mode(&path), 0o600);
        lock(&held).unwrap();
        let writer = OwnedFd::from(
            std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap(),
        );
        assert!(!lock_within(&writer, Duration::ZERO).unwrap());
        release(held);
        assert!(lock_within(&writer, Duration::ZERO).unwrap());
        assert_eq!(descriptors::count(&path), 1);
        assert!(!lock_within(&open_lock(&path).unwrap(), Duration::ZERO).unwrap());
    }

    /// The mode of a new lock file does not depend on the mask. A mask is of the whole process, so
    /// the test runs itself again as a process of its own.
    #[test]
    fn the_lock_file_is_private_under_any_mask() {
        const CHILD: &str = "SEAWALL_TEST_LOCK_MASK";
        if let Some(path) = std::env::var_os(CHILD) {
            rustix::process::umask(Mode::empty());
            open_lock(Path::new(&path)).unwrap();
            return;
        }
        let s = Scratch::new("lock-mask");
        let path = s.0.join(".lock");
        let name = "fsops::tests::the_lock_file_is_private_under_any_mask";
        let run = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name])
            .env(CHILD, &path)
            .output()
            .unwrap();
        assert!(run.status.success(), "{run:?}");
        assert_eq!(mode(&path), 0o600);
    }

    #[test]
    fn is_read_only_asks_the_folder() {
        let s = Scratch::new("read-only");
        assert!(!is_read_only(&s.0));
        // A folder that cannot be asked.
        assert!(is_read_only(&s.0.join("absent")));
        // The hook gives the other answer. The runs in a container have a real read-only mount.
        read_only::set(&[&s.0]);
        assert!(is_read_only(&s.0));
        read_only::set(&[]);
        assert!(!is_read_only(&s.0));
    }

    #[test]
    fn ensure_dir_with_mode_repairs_the_mode() {
        let s = Scratch::new("ensure-mode");
        let dir = s.0.join("d");
        sync_log::start(0..0);
        ensure_dir_with_mode(&dir, me(), 0o755).unwrap();
        assert_eq!(mode(&dir), 0o755);
        for left in [0o700, 0o777, 0o1755] {
            chmod(&dir, left);
            ensure_dir_with_mode(&dir, me(), 0o755).unwrap();
            assert_eq!(mode(&dir), 0o755, "{left:o}");
        }
        assert!(sync_log::paths().is_empty());
        // Another owner: the folder keeps its mode.
        chmod(&dir, 0o700);
        let other = (me().0 + 1, me().1);
        assert!(matches!(
            ensure_dir_with_mode(&dir, other, 0o755),
            Err(OwnedDirError::BadOwner)
        ));
        assert_eq!(mode(&dir), 0o700);
        let link = s.0.join("link");
        symlink(&dir, &link).unwrap();
        for path in [link, s.file("file", "")] {
            assert!(matches!(
                ensure_dir_with_mode(&path, me(), 0o755),
                Err(OwnedDirError::NotDirectory)
            ));
        }
        assert_eq!(mode(&dir), 0o700);
        assert!(matches!(
            ensure_dir_with_mode(&s.0.join("absent/d"), me(), 0o755),
            Err(OwnedDirError::Missing)
        ));
    }

    #[test]
    fn has_entry_sees_an_entry_of_any_kind() {
        let dir = Scratch::new("entry");
        let folder = dir.0.join("signed");
        let at = |name: &str| has_entry(&folder.join(name));
        assert!(!at("a").unwrap());
        std::fs::create_dir(&folder).unwrap();
        assert!(!at("a").unwrap());
        std::fs::write(folder.join("whole"), "not-after 2025-12-19T10:30:00Z\n").unwrap();
        std::fs::write(folder.join("cut"), "").unwrap();
        std::fs::create_dir(folder.join("folder")).unwrap();
        symlink("/nowhere", folder.join("link")).unwrap();
        for name in ["whole", "cut", "folder", "link"] {
            assert!(at(name).unwrap(), "{name}");
        }
        assert!(!at("a").unwrap());
        // A folder that is a file or a link is an error, never "no entry".
        let file = dir.file("file", "");
        assert!(has_entry(&file.join("a")).is_err());
        let link = dir.0.join("linked");
        symlink(&folder, &link).unwrap();
        assert!(has_entry(&link.join("whole")).is_err());
    }

    #[test]
    fn lock_is_free_tries_the_lock_and_leaves_it_free() {
        let dir = Scratch::new("probe");
        let path = dir.0.join(".lock");
        // No lock file: no run held it yet, and the probe creates none.
        assert!(lock_is_free(&path).unwrap());
        assert!(!exists_or_link(&path));
        let held = open_lock(&path).unwrap();
        assert!(lock_is_free(&path).unwrap());
        lock(&held).unwrap();
        assert!(!lock_is_free(&path).unwrap());
        release(held);
        assert!(lock_is_free(&path).unwrap());
        // The probe holds nothing after it.
        assert_eq!(descriptors::count(&path), 0);
        assert_eq!(std::fs::read(&path).unwrap(), b"");
        let link = dir.0.join("link");
        symlink(&path, &link).unwrap();
        assert!(lock_is_free(&link).is_err());
        assert!(lock_is_free(&dir.0).is_err());
    }
}
