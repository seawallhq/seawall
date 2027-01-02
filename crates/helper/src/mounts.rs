//! The mounts that this process sees, from the text of `/proc/self/mountinfo`. The self-check looks here for
//! what a unit leaves open, and the reads look here for the places of the server that they cannot see. The
//! text needs no open of a folder. So it starts no automount and waits for no server.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use crate::fsops::{self, FsError, Kind, matches_name};

/// The most links on one path, as in the kernel.
const MAX_LINKS: usize = 40;

/// One mount.
#[derive(Debug, PartialEq, Eq)]
struct Mount {
    id: u32,
    parent: u32,
    point: PathBuf,
    read_only: bool,
    /// Whether a mount that somebody makes outside can still arrive below it.
    joined: bool,
    kind: String,
    /// Whether the kernel lets only another account than root into the folder.
    private: bool,
}

/// Every mount of the process.
#[derive(Debug)]
pub struct Mounts(Vec<Mount>);

/// What a path is.
#[derive(Debug, PartialEq, Eq)]
pub enum Place {
    /// The path without links.
    At(PathBuf),
    /// No file has this path.
    Missing,
    /// This process cannot see what the server has there: the path goes through an automount that is not
    /// mounted here, or through a folder that the unit replaces.
    OutOfSight,
}

impl Mounts {
    /// The mounts of this process.
    pub fn of_this_process() -> Result<Self, String> {
        let text = fsops::read_self_mounts().map_err(|e| format!("the mounts: {e}"))?;
        Self::parse(&text)
    }

    /// The mounts in the text. A line that is not in the form of proc_pid_mountinfo(5) is an error, and so
    /// is a text with no mount at `/`.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mounts: Option<Vec<Mount>> = text.lines().map(mount).collect();
        let mounts = Self(mounts.ok_or("a line of the mounts cannot be read")?);
        match mounts.root() {
            Some(_) => Ok(mounts),
            None => Err("the mounts have no root".to_string()),
        }
    }

    /// The first mount: the one at `/` whose parent is not in the list.
    fn root(&self) -> Option<&Mount> {
        let known = |id| self.0.iter().any(|m| m.id == id);
        let mut mounts = self.0.iter();
        mounts.find(|m| m.point == Path::new("/") && (m.parent == m.id || !known(m.parent)))
    }

    /// The mounts that the way to a path without links goes through, from the root to the one that the path
    /// is on. A mount covers what was at its folder before, also the mounts below it, so the walk goes to the
    /// nearest mount on the way each time.
    fn way(&self, path: &Path) -> Vec<&Mount> {
        let mut way: Vec<&Mount> = self.root().into_iter().collect();
        // No mount comes twice.
        while let Some(at) = way.last().filter(|_| way.len() <= self.0.len()) {
            let below = self.0.iter().filter(|m| {
                m.parent == at.id
                    && m.id != at.id
                    && m.point.starts_with(&at.point)
                    && path.starts_with(&m.point)
            });
            match below.min_by_key(|m| m.point.components().count()) {
                Some(next) => way.push(next),
                None => break,
            }
        }
        way
    }

    /// The mount that a path without links is on.
    fn over(&self, path: &Path) -> Option<&Mount> {
        self.way(path).pop()
    }

    /// Whether another mount covers this one.
    fn is_covered(&self, mount: &Mount) -> bool {
        self.over(&mount.point).is_none_or(|top| top.id != mount.id)
    }

    /// Whether the kernel refuses root the way to this mount. Only a mount at the very folder of a private one
    /// is open, because the way to it does not go through the private folder.
    fn is_shut(&self, mount: &Mount) -> bool {
        let way = self.way(&mount.point);
        mount.private
            || way
                .windows(2)
                .any(|two| two[0].private && two[1].point != two[0].point)
    }

    /// The first folder in the order of the names where the process can write, besides those of `own`.
    /// An automount that is not mounted takes no write: only systemd or the automounter makes names there.
    /// Neither does a mount that root cannot get to.
    pub fn writable_besides(&self, own: &[PathBuf]) -> Option<&Path> {
        let open = self.0.iter().filter(|m| {
            !m.read_only
                && m.kind != "autofs"
                && !own.contains(&m.point)
                && !self.is_covered(m)
                && !self.is_shut(m)
        });
        open.map(|m| m.point.as_path()).min()
    }

    /// The first folder in the order of the names where a mount from outside can still arrive.
    pub fn joined(&self) -> Option<&Path> {
        let joined = self.0.iter().filter(|m| m.joined && !self.is_covered(m));
        joined.map(|m| m.point.as_path()).min()
    }

    /// Whether nothing is mounted on the automount that a path without links goes to. The metadata of the
    /// automount itself is that of the automounter, so its own path counts too.
    fn is_idle(&self, path: &Path) -> bool {
        self.over(path).is_some_and(|m| m.kind == "autofs")
    }

    /// The first automount with nothing mounted on it, in the order of the names. One below `/proc` or
    /// `/sys` does not count: a normal server has one there, for `binfmt_misc`.
    pub fn idle_automount(&self) -> Option<&Path> {
        let kernel = |m: &&Mount| ["/proc", "/sys"].iter().any(|top| m.point.starts_with(top));
        let idle = self.0.iter().filter(|m| m.kind == "autofs");
        let idle = idle.filter(|m| !kernel(m) && !self.is_covered(m));
        idle.map(|m| m.point.as_path()).min()
    }

    /// Whether a look at the entry itself, with a link as its last name not followed, goes to an automount
    /// that is not mounted. A `/` or a `/.` at the end follows the link.
    pub fn hides_entry(&self, path: &Path) -> Result<bool, FsError> {
        let bytes = path.as_os_str().as_bytes();
        let follows = bytes.ends_with(b"/") || bytes.ends_with(b"/.");
        let (Some(folder), Some(name), false) = (path.parent(), path.file_name(), follows) else {
            return self.hides(path);
        };
        match self.place(folder, &[])? {
            Place::At(folder) => Ok(self.is_idle(&folder.join(name))),
            Place::Missing => Ok(false),
            // An automounter can have a mount below a folder of its own.
            Place::OutOfSight => self.hides(path),
        }
    }

    /// Whether the path, with its links followed, goes to an automount that is not mounted.
    pub fn hides(&self, path: &Path) -> Result<bool, FsError> {
        Ok(self.place(path, &[])? == Place::OutOfSight)
    }

    /// Whether the path goes to the null device. Every unit has it, also one that replaces `/dev`.
    fn is_null(&self, path: &Path) -> bool {
        match self.place(path, &[]) {
            Ok(Place::At(at)) => matches!(fsops::kind(&at), Ok(Some(Kind::Null))),
            _ => false,
        }
    }

    /// The folders with their links followed, as systemd follows them for a line of a unit. A folder that
    /// cannot be followed keeps its name.
    pub fn real(&self, folders: &[&str]) -> Vec<PathBuf> {
        let real = |folder: &&str| match self.place(Path::new(folder), &[]) {
            Ok(Place::At(path)) => path,
            _ => PathBuf::from(folder),
        };
        folders.iter().map(real).collect()
    }

    /// The first mount in sight below the automount that covers `at`, on the way to the names `left`, which
    /// end at the first `..`. An automounter can keep one folder for many mounts below it.
    fn mounted_below(&self, at: &Path, left: &[OsString]) -> Option<&Path> {
        let names = left.iter().rev().take_while(|name| *name != "..");
        let whole = names.fold(at.to_path_buf(), |path, name| path.join(name));
        let mut on_the_way = self.0.iter().filter(|m| {
            m.kind != "autofs"
                && m.point != at
                && m.point.starts_with(at)
                && whole.starts_with(&m.point)
                && !self.is_covered(m)
        });
        on_the_way.next().map(|m| m.point.as_path())
    }

    /// Follows the links of a path. It looks at no name behind an automount that is not mounted, so it
    /// starts none, and at none below a folder of `hidden`.
    pub fn place(&self, path: &Path, hidden: &[PathBuf]) -> Result<Place, FsError> {
        let mut at = PathBuf::from("/");
        let mut left = parts(path);
        let mut links = 0;
        while let Some(part) = left.pop() {
            if part == ".." {
                at.pop();
                continue;
            }
            let next = at.join(&part);
            let is_hidden = |path: &Path| hidden.iter().any(|folder| path.starts_with(folder));
            if is_hidden(&next) {
                return Ok(Place::OutOfSight);
            }
            if self.is_idle(&next) {
                let point = self.mounted_below(&next, &left);
                let Some(point) = point.filter(|point| !is_hidden(point)) else {
                    return Ok(Place::OutOfSight);
                };
                // The names on the way to a mount are folders of the automounter, so none is a link.
                let known = point.components().count() - next.components().count();
                left.truncate(left.len() - known);
                at = point.to_path_buf();
                continue;
            }
            if fsops::lstat_meta(&next)?.is_none() {
                return Ok(Place::Missing);
            }
            let Some(to) = fsops::read_link(&next)? else {
                at = next;
                continue;
            };
            links += 1;
            if links > MAX_LINKS {
                return Ok(Place::Missing);
            }
            if to.is_absolute() {
                at = PathBuf::from("/");
            }
            left.extend(parts(&to));
        }
        Ok(Place::At(at))
    }
}

/// What a look at a path or at a pattern can reach.
pub struct Sight<'a> {
    pub mounts: &'a Mounts,
    /// The folders that a unit replaces, with their links followed and as they are written.
    pub hidden: Vec<PathBuf>,
    /// The names in a folder.
    pub list: &'a dyn Fn(&Path) -> Result<Vec<String>, FsError>,
}

impl Sight<'_> {
    /// Whether a path or a pattern can go to a place that is out of sight. A folder that cannot be listed
    /// does not end the look at the other names. Its error comes back only when nothing is out of sight.
    pub fn misses(&self, pattern: &str) -> Result<bool, FsError> {
        let parts: Vec<&str> = pattern.split('/').filter(|part| !part.is_empty()).collect();
        self.misses_below(Path::new("/"), &parts)
    }

    /// The same for the names that are left below the folder `at`.
    fn misses_below(&self, at: &Path, parts: &[&str]) -> Result<bool, FsError> {
        let is_pattern = |part: &&str| part.contains(['*', '?', '[', '\\']);
        let known = parts.iter().position(is_pattern);
        let (known, rest) = parts.split_at(known.unwrap_or(parts.len()));
        // All the names at once, because an automounter can have its mount some folders further down.
        let place = at.join(known.join("/"));
        let at = match self.mounts.place(&place, &self.hidden)? {
            Place::OutOfSight => return Ok(!rest.is_empty() || !self.mounts.is_null(&place)),
            Place::Missing => return Ok(false),
            Place::At(path) => path,
        };
        let Some((first, rest)) = rest.split_first() else {
            return Ok(false);
        };
        let mut result = Ok(false);
        for name in self.names(&at, first)? {
            match self.misses_below(&at.join(name), rest) {
                Ok(true) => return Ok(true),
                Ok(false) => {}
                Err(e) => result = result.and(Err(e)),
            }
        }
        result
    }

    /// The names in the folder that a part of a pattern can match. A set or a `\` counts as a match of
    /// every name, so no other reading of it than here can hide a place. As in the C library, only a part
    /// that starts with a dot matches a name with a leading one.
    fn names(&self, at: &Path, part: &str) -> Result<Vec<String>, FsError> {
        let mut names = match (self.list)(at) {
            Ok(names) => names,
            Err(e) if e.is_missing() => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        names.extend([".", ".."].map(str::to_string));
        let every = part.contains(['[', '\\']);
        let dots = part.starts_with(['.', '\\']);
        names.retain(|name| {
            (dots || !name.starts_with('.'))
                && (every || matches_name(OsStr::new(part), OsStr::new(name)))
        });
        Ok(names)
    }
}

/// The names of a path, the last one first.
fn parts(path: &Path) -> Vec<OsString> {
    let names = path.components().rev().filter_map(|part| match part {
        Component::Normal(name) => Some(name),
        Component::ParentDir => Some(OsStr::new("..")),
        _ => None,
    });
    names.map(OsStr::to_os_string).collect()
}

/// The mount of one line, such as
/// `36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw,errors=continue`.
fn mount(line: &str) -> Option<Mount> {
    let (mount, super_block) = line.split_once(" - ")?;
    let mut fields = mount.split(' ');
    let (id, parent) = (fields.next()?.parse().ok()?, fields.next()?.parse().ok()?);
    let (_device, _root) = (fields.next()?, fields.next()?);
    let point = PathBuf::from(unescape(fields.next()?)?);
    let options = fields.next()?;
    let mut joined = false;
    for tag in fields {
        joined |= tag.starts_with("shared:") || tag.starts_with("master:");
    }
    let mut fields = super_block.split(' ');
    let kind = fields.next().filter(|kind| !kind.is_empty())?;
    let (_source, super_options) = (fields.next()?, fields.next()?);
    let read_only = |options: &str| {
        let mut words = options.split(',');
        match words.next()? {
            "ro" => Some(true),
            "rw" => Some(false),
            _ => None,
        }
    };
    let (own, whole) = (read_only(options)?, read_only(super_options)?);
    // The kernel lets only the account of a FUSE mount pass, unless the mount says otherwise.
    let has = |word| super_options.split(',').any(|option| option == word);
    let user = super_options
        .split(',')
        .find_map(|option| option.strip_prefix("user_id="));
    let fuse = kind == "fuse" || kind == "fuseblk" || kind.starts_with("fuse.");
    point.is_absolute().then(|| Mount {
        id,
        parent,
        point,
        read_only: own || whole,
        joined,
        kind: kind.to_string(),
        private: fuse && user.is_some_and(|id| id != "0") && !has("allow_other"),
    })
}

/// The text with each `\` and three octal digits as the character that they stand for.
fn unescape(text: &str) -> Option<String> {
    let mut parts = text.split('\\');
    let mut out = parts.next()?.to_string();
    for part in parts {
        let code = u8::from_str_radix(part.get(..3)?, 8).ok()?;
        out.push(char::from(code));
        out.push_str(&part[3..]);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A line of a mount of its own, with the options of the mount and of its file system.
    fn line(id: u32, parent: u32, point: &str, options: &str, rest: &str) -> String {
        format!("{id} {parent} 0:{id} / {point} {options} {rest}\n")
    }

    const ROOT: &str = "1 0 0:1 / / ro,relatime - ext4 /dev/vda rw\n";

    fn mounts(text: &str) -> Mounts {
        Mounts::parse(&format!("{ROOT}{text}")).unwrap()
    }

    /// The faults: a mount that takes writes goes unnoticed, or a covered one stops the service.
    #[test]
    fn a_mount_that_takes_writes_is_found() {
        let own = [PathBuf::from("/tmp")];
        let open = |text: &str| mounts(text).writable_besides(&own).map(Path::to_path_buf);
        let at = |point: &str| Some(PathBuf::from(point));
        assert_eq!(open(""), None);
        assert_eq!(open(&line(2, 1, "/tmp", "rw", "- tmpfs tmpfs rw")), None);
        for (options, rest, want) in [
            ("rw", "- ext4 /dev/vdb rw", at("/home")),
            ("rw,nosuid", "master:3 - nfs4 nas:/home rw", at("/home")),
            ("ro", "- ext4 /dev/vdb rw", None),
            ("rw", "- ext4 /dev/vdb ro", None),
            // Nobody but the automounter makes a name there.
            ("rw", "- autofs systemd-1 rw", None),
        ] {
            assert_eq!(open(&line(2, 1, "/home", options, rest)), want, "{rest}");
        }
        // A mount below a closed one, a name with a blank, and only the name of an own folder.
        let home = line(2, 1, "/home", "ro", "- ext4 /dev/vdb rw");
        let below = line(3, 2, "/home/a\\040b", "rw", "- tmpfs tmpfs rw");
        assert_eq!(open(&format!("{home}{below}")), at("/home/a b"));
        let near = line(2, 1, "/tmp/x", "rw", "- tmpfs tmpfs rw");
        assert_eq!(open(&near), at("/tmp/x"));
        // A later mount at the same folder, or above it, covers the open one.
        let covered = line(2, 1, "/srv/a", "rw", "- tmpfs tmpfs rw");
        let same = line(3, 2, "/srv/a", "ro", "- tmpfs tmpfs rw");
        let above = line(3, 1, "/srv", "ro", "- tmpfs tmpfs rw");
        assert_eq!(open(&format!("{covered}{same}")), None);
        assert_eq!(open(&format!("{covered}{above}")), None);
        // Only the account of a FUSE folder can pass it, so what is below takes no write of root.
        let fuse = |rest: &str| line(2, 1, "/home/u/f", "rw", &format!("- fuse.sshfs h: {rest}"));
        let in_it = line(3, 2, "/home/u/f/sub", "rw", "- tmpfs tmpfs rw");
        for (rest, want) in [
            ("rw,user_id=1000,group_id=1000", None),
            ("rw,user_id=1000,group_id=1000,allow_other", at("/home/u/f")),
            ("rw,user_id=0,group_id=0", at("/home/u/f")),
            ("rw", at("/home/u/f")),
        ] {
            assert_eq!(open(&format!("{}{in_it}", fuse(rest))), want, "{rest}");
        }
        // The way to a mount at the very folder does not go through it. Another file system has no such rule.
        let private = fuse("rw,user_id=1000,group_id=1000");
        let on_it = line(3, 2, "/home/u/f", "rw", "- tmpfs tmpfs rw");
        assert_eq!(open(&format!("{private}{on_it}")), at("/home/u/f"));
        let other = line(2, 1, "/home/u/f", "rw", "- tmpfs tmpfs rw,user_id=1000");
        assert_eq!(open(&other), at("/home/u/f"));
        // The root of the service.
        let open_root = Mounts::parse(&ROOT.replace("ro,", "rw,")).unwrap();
        assert_eq!(open_root.writable_besides(&own), Some(Path::new("/")));
    }

    /// The fault: a mount that somebody makes on the server arrives in the service.
    #[test]
    fn a_mount_that_others_can_reach_is_found() {
        for (rest, want) in [
            ("- ext4 /dev/vdb rw", None),
            ("unbindable - ext4 /dev/vdb rw", None),
            ("shared:7 - ext4 /dev/vdb rw", Some("/home")),
            ("master:7 - ext4 /dev/vdb rw", Some("/home")),
            ("shared:8 master:7 - ext4 /dev/vdb rw", Some("/home")),
        ] {
            let mounts = mounts(&line(2, 1, "/home", "ro", rest));
            assert_eq!(mounts.joined(), want.map(Path::new), "{rest}");
        }
    }

    /// The fault: a line that nobody can read hides an open mount.
    #[test]
    fn a_line_that_cannot_be_read_is_an_error() {
        let good = "2 1 0:2 / /home rw - ext4 /dev/vdb rw";
        assert!(Mounts::parse(&format!("{ROOT}{good}\n")).is_ok());
        for bad in [
            "",
            "x 1 0:2 / /home rw - ext4 /dev/vdb rw",
            "2 x 0:2 / /home rw - ext4 /dev/vdb rw",
            "2 1 0:2 / /home rw ext4 /dev/vdb rw",
            "2 1 0:2 / home rw - ext4 /dev/vdb rw",
            "2 1 0:2 / /home\\04 rw - ext4 /dev/vdb rw",
            "2 1 0:2 / /home noatime - ext4 /dev/vdb rw",
            "2 1 0:2 / /home rw - ext4 /dev/vdb",
            "2 1 0:2 / /home rw - ext4 /dev/vdb size=1",
            "2 1 0:2 /",
        ] {
            assert!(Mounts::parse(&format!("{ROOT}{bad}\n")).is_err(), "{bad}");
        }
        for text in ["", good] {
            assert!(Mounts::parse(text).is_err(), "{text}");
        }
    }

    /// The fault: a path behind an automount that is not mounted looks like a path with no file.
    #[test]
    fn a_path_behind_an_automount_is_told_from_a_missing_one() {
        let dir = std::env::temp_dir().canonicalize().unwrap();
        let dir = dir.join(format!("seawall-place-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("auto/x")).unwrap();
        std::fs::create_dir_all(dir.join("real/x")).unwrap();
        std::fs::create_dir_all(dir.join("auto/b/c/d")).unwrap();
        for (to, link) in [
            ("auto", "link"),
            ("../auto/x", "real/up"),
            ("loop", "loop"),
            ("real", "good"),
        ] {
            std::os::unix::fs::symlink(to, dir.join(link)).unwrap();
        }
        let auto = dir.join("auto").display().to_string();
        let on = line(2, 1, &auto, "rw", "- autofs systemd-1 rw");
        let mounted = format!("{on}{}", line(3, 2, &auto, "ro", "- tmpfs tmpfs rw"));
        let place = |text: &str, path: &str| mounts(text).place(&dir.join(path), &[]).unwrap();
        for path in ["auto", "auto/none", "link/x", "real/up/y", "real/../auto"] {
            assert_eq!(place(&on, path), Place::OutOfSight, "{path}");
            assert_ne!(place(&mounted, path), Place::OutOfSight, "{path}");
        }
        assert_eq!(place(&on, "good/x"), Place::At(dir.join("real/x")));
        assert_eq!(place(&mounted, "link/x"), Place::At(dir.join("auto/x")));
        for path in ["none", "none/../auto", "loop"] {
            assert_eq!(place(&on, path), Place::Missing, "{path}");
        }
        // An automounter with many mounts below one folder.
        let map = |options: &str| {
            let below = dir.join("auto/b/c").display().to_string();
            format!("{on}{}", line(3, 2, &below, options, "- tmpfs tmpfs rw"))
        };
        let whole = Place::At(dir.join("auto/b/c/d"));
        for path in ["auto/b/c/d", "link/b/c/d", "auto/b/c/../c/d"] {
            assert_eq!(place(&map("ro"), path), whole, "{path}");
        }
        for path in ["auto/x", "auto/b", "auto/b/cc/d", "auto/b/../b/c/d"] {
            assert_eq!(place(&map("ro"), path), Place::OutOfSight, "{path}");
        }
        // The entry itself: the mounted folder is in sight, and the folder of the automounter is not.
        for (path, want) in [("auto/b/c", false), ("auto/b", true)] {
            let hides = mounts(&map("ro")).hides_entry(&dir.join(path));
            assert_eq!(hides.unwrap(), want, "{path}");
        }
        // The folders of a unit, behind a link, and one that is not there.
        let (good, none) = (dir.join("good"), dir.join("none"));
        let names = [good.to_str().unwrap(), none.to_str().unwrap()];
        assert_eq!(mounts("").real(&names), [dir.join("real"), none.clone()]);
        let hidden = mounts("").place(&dir.join("good/x"), &[dir.join("real")]);
        assert_eq!(hidden.unwrap(), Place::OutOfSight);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The fault: a folder that cannot be listed ends the look, and a place that is out of sight behind a later
    /// name stays unseen. Or the error is lost, and the caller takes the look as complete.
    #[test]
    fn a_folder_that_cannot_be_listed_does_not_hide_another() {
        let dir = std::env::temp_dir().canonicalize().unwrap();
        let dir = dir.join(format!("seawall-walk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for name in ["a", "b", "c"] {
            std::fs::create_dir_all(dir.join(name).join("d")).unwrap();
        }
        // The folder that cannot be listed comes first.
        let list = |folder: &Path| match folder.ends_with("a") {
            true => Err(rustix::io::Errno::ACCESS.into()),
            false => fsops::list_config(folder).map(|mut names| {
                names.sort();
                names
            }),
        };
        let misses = |text: &str, pattern: &str| {
            let (mounts, hidden) = (&mounts(text), Vec::new());
            let list = &list;
            Sight {
                mounts,
                hidden,
                list,
            }
            .misses(&format!("{}/{pattern}", dir.display()))
        };
        let auto = |name: &str| {
            line(
                2,
                1,
                dir.join(name).to_str().unwrap(),
                "rw",
                "- autofs x rw",
            )
        };
        for name in ["b", "b/d", "c/d"] {
            assert!(misses(&auto(name), "*/*/x").unwrap(), "{name}");
        }
        // A unit that replaces `/dev` has the null device there, and no other file of the server.
        let hidden = vec![PathBuf::from("/dev")];
        for (to, want) in [("/dev/null", false), ("/dev/zero", true), ("/dev", true)] {
            let link = dir.join("link");
            std::os::unix::fs::symlink(to, &link).unwrap();
            let sight = Sight {
                mounts: &mounts(""),
                hidden: hidden.clone(),
                list: &fsops::list_config,
            };
            for pattern in [link.display().to_string(), format!("{}/li*", dir.display())] {
                assert_eq!(sight.misses(&pattern).unwrap(), want, "{to}");
            }
            std::fs::remove_file(&link).unwrap();
        }
        assert!(misses(&auto("a/d"), "*/*/x").unwrap_err().is_denied());
        assert!(!misses(&auto("a/d"), "[bc]/none/x").unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The fault: a normal server, with its automount for `binfmt_misc`, counts as one with a place that is
    /// out of sight, or a mounted automount does.
    #[test]
    fn only_an_automount_with_nothing_on_it_is_idle() {
        let auto = |id, point: &str| line(id, 1, point, "rw", "- autofs systemd-1 rw");
        let kernel = auto(2, "/proc/sys/fs/binfmt_misc");
        let on_it = line(4, 3, "/srv", "rw", "- tmpfs t rw");
        for (text, want) in [
            (String::new(), None),
            (kernel.clone(), None),
            (format!("{kernel}{}", auto(3, "/srv")), Some("/srv")),
            (format!("{}{on_it}", auto(3, "/srv")), None),
        ] {
            assert_eq!(
                mounts(&text).idle_automount(),
                want.map(Path::new),
                "{text}"
            );
        }
    }
}
