//! The mounts that this process sees, from the text of `/proc/self/mountinfo`. The SSH fix looks here for
//! what its unit leaves open, and for the places of the server that it cannot see. The text needs no open
//! of a folder. So it starts no automount and waits for no server.

use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};

use crate::fsops::{self, FsError};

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
    /// The path goes through an automount that is not mounted here.
    Automount,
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

    /// The mount that a path without links is on. A mount covers what was at its folder before, also the
    /// mounts below it, so the walk goes from the root to the nearest mount on the way each time.
    fn over(&self, path: &Path) -> Option<&Mount> {
        let mut at = self.root()?;
        // No mount comes twice.
        for _ in &self.0 {
            let below = self.0.iter().filter(|m| {
                m.parent == at.id
                    && m.id != at.id
                    && m.point.starts_with(&at.point)
                    && path.starts_with(&m.point)
            });
            match below.min_by_key(|m| m.point.components().count()) {
                Some(next) => at = next,
                None => break,
            }
        }
        Some(at)
    }

    /// The mounts that a path can reach. Another mount covers each of the others.
    fn in_sight(&self) -> impl Iterator<Item = &Mount> {
        self.0
            .iter()
            .filter(|m| self.over(&m.point).is_some_and(|top| top.id == m.id))
    }

    /// The first folder in the order of the names where the process can write, besides those of `own`.
    /// An automount that is not mounted takes no write: only systemd or the automounter makes names there.
    pub fn writable_besides(&self, own: &[&str]) -> Option<&Path> {
        self.in_sight()
            .filter(|m| !m.read_only && m.kind != "autofs")
            .map(|m| m.point.as_path())
            .filter(|point| !own.iter().any(|own| Path::new(own) == *point))
            .min()
    }

    /// The first folder in the order of the names where a mount from outside can still arrive.
    pub fn joined(&self) -> Option<&Path> {
        let joined = self.in_sight().filter(|m| m.joined);
        joined.map(|m| m.point.as_path()).min()
    }

    /// Follows the links of a path. It looks at no name behind an automount that is not mounted, so it
    /// starts none.
    pub fn place(&self, path: &Path) -> Result<Place, FsError> {
        let mut at = PathBuf::from("/");
        let mut left = parts(path);
        let mut links = 0;
        while let Some(part) = left.pop() {
            if part == ".." {
                at.pop();
                continue;
            }
            let next = at.join(&part);
            if self.over(&next).is_some_and(|m| m.kind == "autofs") {
                return Ok(Place::Automount);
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
    point.is_absolute().then(|| Mount {
        id,
        parent,
        point,
        read_only: own || whole,
        joined,
        kind: kind.to_string(),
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
        let own = ["/tmp"];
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
        let place = |text: &str, path: &str| mounts(text).place(&dir.join(path)).unwrap();
        for path in ["auto", "auto/none", "link/x", "real/up/y", "real/../auto"] {
            assert_eq!(place(&on, path), Place::Automount, "{path}");
            assert_ne!(place(&mounted, path), Place::Automount, "{path}");
        }
        assert_eq!(place(&on, "good/x"), Place::At(dir.join("real/x")));
        assert_eq!(place(&mounted, "link/x"), Place::At(dir.join("auto/x")));
        for path in ["none", "none/../auto", "loop"] {
            assert_eq!(place(&on, path), Place::Missing, "{path}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
