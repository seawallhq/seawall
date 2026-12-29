//! Which mounts the walk opens, which it reports as unread, and which paths nobody may look up.
//!
//! The rules read two lists: the mounts of this process, and those of process 1, which are the ones of
//! the target. A path where the two show different files is unread, because the walk would describe files
//! that the target does not have there.

use std::collections::{HashMap, HashSet};

use protocol::parse::ParseError;
use protocol::parse::mountinfo::{Mount, mounts};

/// The local file systems that the walk opens.
const WALKED: [&[u8]; 9] = [
    b"ext2", b"ext3", b"ext4", b"xfs", b"btrfs", b"f2fs", b"zfs", b"tmpfs", b"vfat",
];

/// Other file systems on which a look at a path cannot wait for a server.
const SAFE: [&[u8]; 5] = [b"proc", b"sysfs", b"devtmpfs", b"overlay", b"squashfs"];

/// File systems of a block device that hold an image and no files of the target.
const IMAGES: [&[u8]; 2] = [b"squashfs", b"iso9660"];

/// The path that stands for the mounts of process 1 when they cannot be read.
const TARGET_LIST: &[u8] = b"/proc/1/mountinfo";

/// Whether the path is the folder, or is below it.
pub(super) fn is_within(path: &[u8], folder: &[u8]) -> bool {
    match path.strip_prefix(folder) {
        Some(rest) => rest.is_empty() || rest.starts_with(b"/") || folder == b"/",
        None => false,
    }
}

/// The folders on the way to the path, the path included and `/` left out.
fn steps(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    let ends = path.iter().enumerate().skip(1);
    let ends = ends.filter(|(_, c)| **c == b'/').map(|(i, _)| i);
    ends.chain((path.len() > 1).then_some(path.len()))
        .map(|end| &path[..end])
}

/// Where a file is, whatever the mount that shows it.
#[derive(PartialEq, Eq)]
struct Place {
    device: (u32, u32),
    /// The path in the file system of the device, and nothing for its root folder. The kernel adds
    /// `//deleted` to a folder that is gone.
    path: Vec<u8>,
}

/// The mounts of one process.
struct List {
    /// In the order of the kernel.
    mounts: Vec<Mount>,
    /// The mount that stands on a folder of another one.
    on: HashMap<(u32, Vec<u8>), usize>,
    /// The mount of `/`.
    root: usize,
}

impl List {
    /// A list whose mounts have one root, as the kernel gives it.
    fn new(text: &[u8]) -> Result<Self, ParseError> {
        const ODD: ParseError = ParseError("the list of the mounts has an unexpected form");
        let mounts = mounts(text)?;
        let ids: HashSet<u32> = mounts.iter().map(|m| m.id).collect();
        let mut roots = (0..mounts.len()).filter(|i| !ids.contains(&mounts[*i].parent));
        let (Some(root), None) = (roots.next(), roots.next()) else {
            return Err(ODD);
        };
        let mut on = HashMap::new();
        for (i, mount) in mounts.iter().enumerate() {
            // The kernel puts the second mount of a folder on the first one.
            if on.insert((mount.parent, mount.folder.clone()), i).is_some() {
                return Err(ODD);
            }
        }
        if mounts[root].folder != b"/" || ids.len() != mounts.len() {
            return Err(ODD);
        }
        Ok(Self { mounts, on, root })
    }

    /// The mounts on the way to the path, from `/` to the one that holds the path. A mount that another
    /// one covers is not among them. A mount on `/` itself changes nothing for a process that has its
    /// root below it.
    fn way(&self, path: &[u8]) -> Vec<usize> {
        let mut way = vec![self.root];
        for folder in steps(path) {
            let mut top = way[way.len() - 1];
            let mut found = false;
            while let Some(next) = self.on.get(&(self.mounts[top].id, folder.to_vec())) {
                (top, found) = (*next, true);
            }
            if found {
                way.push(top);
            }
        }
        way
    }

    /// The mount that holds the path.
    fn top(&self, path: &[u8]) -> &Mount {
        let way = self.way(path);
        &self.mounts[way[way.len() - 1]]
    }

    /// The place of the path, which says what the path shows. The ids of the mounts say nothing: a mount
    /// of a path on itself shows the same files.
    fn shown(&self, path: &[u8]) -> Place {
        let top = self.top(path);
        let root = top.root.strip_suffix(b"/").unwrap_or(&top.root);
        let below = path.strip_prefix(&top.folder[..]).unwrap_or(path);
        let below = below.strip_prefix(b"/").unwrap_or(below);
        let slash: &[u8] = if below.is_empty() { b"" } else { b"/" };
        Place {
            device: top.device,
            path: [root, slash, below].concat(),
        }
    }
}

/// What the rules say about a mount, from its type, its device and its folder.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Sort {
    /// The walk opens it.
    Walked,
    /// Nobody reads it, and the scan says so: a local disk with another file system, an automount with
    /// nothing on it, and a FUSE mount, both outside `/proc` and `/sys`. An account that is not root can
    /// put a FUSE mount on a folder of its own, and so hide the files below it.
    Unread,
    /// It is left out: a network, a kernel or an image file system.
    LeftOut,
}

fn sort(mount: &Mount) -> Sort {
    let kind = &mount.kind[..];
    let of_kernel = [&b"/proc"[..], b"/sys"];
    let of_kernel = of_kernel.iter().any(|f| is_within(&mount.folder, f));
    if WALKED.contains(&kind) {
        Sort::Walked
    } else if kind == b"autofs" && !of_kernel
        || (kind == b"fuse" || kind.starts_with(b"fuse.")) && !of_kernel
        || kind == b"bcachefs"
        || mount.device.0 != 0 && !IMAGES.contains(&kind)
    {
        Sort::Unread
    } else {
        Sort::LeftOut
    }
}

/// The mounts of the target, as the walk sees them.
pub(super) struct Mounts {
    own: List,
    /// The mount points that the walk opens, in the order of the list with `/` first.
    pub(super) walked: Vec<Vec<u8>>,
    /// The place of each of them.
    places: Vec<Place>,
    /// The mount points that nobody read, each once.
    pub(super) unread: Vec<Vec<u8>>,
    /// The paths that the walk of the folder above never looks up.
    pub(super) apart: HashSet<Vec<u8>>,
    excluded: Vec<Vec<u8>>,
}

impl Mounts {
    /// Applies the rules to the mounts of this process and of process 1. `None` stands for a list of
    /// process 1 that cannot be read. A mount in an excluded path counts for nothing.
    pub(super) fn new(
        own: &[u8],
        target: Option<&[u8]>,
        excluded: &[&[u8]],
    ) -> Result<Self, ParseError> {
        let own = List::new(own)?;
        let target = target.and_then(|text| List::new(text).ok());
        let mut found = Self {
            own,
            walked: vec![b"/".to_vec()],
            places: Vec::new(),
            unread: Vec::new(),
            apart: HashSet::new(),
            excluded: excluded.iter().map(|path| path.to_vec()).collect(),
        };
        if target.is_none() {
            found.unread.push(TARGET_LIST.to_vec());
        }
        let of_target = target.iter().flat_map(|list| &list.mounts);
        let mut seen: HashSet<Vec<u8>> = HashSet::from([b"/".to_vec()]);
        let points: Vec<Vec<u8>> = found
            .own
            .mounts
            .iter()
            .chain(of_target)
            .map(|mount| mount.folder.clone())
            .filter(|folder| seen.insert(folder.clone()))
            .filter(|folder| !excluded.iter().any(|e| is_within(folder, e)))
            .collect();
        for point in points {
            found.add(point, target.as_ref());
        }
        // The two processes can have another root too.
        if let Some(target) = &target
            && target.shown(b"/") != found.own.shown(b"/")
        {
            found.unread.push(b"/".to_vec());
        }
        let places = found.walked.iter().map(|point| found.own.shown(point));
        found.places = places.collect();
        Ok(found)
    }

    /// Every path under which the walk meets the file at `path`, this one included. A bind mount shows
    /// a folder at two paths, and so does a file system that is mounted twice.
    pub(super) fn paths_of(&self, path: &[u8]) -> Vec<Vec<u8>> {
        let mut paths = vec![path.to_vec()];
        let place = self.own.shown(path);
        // The path of a folder that is gone names no other file.
        if place.path.windows(2).any(|two| two == b"//") {
            return paths;
        }
        for (point, root) in self.walked.iter().zip(&self.places) {
            if root.device != place.device {
                continue;
            }
            let Some(below) = place.path.strip_prefix(&root.path[..]) else {
                continue;
            };
            let other = match (&point[..], below) {
                (_, []) => point.clone(),
                (b"/", [b'/', ..]) => below.to_vec(),
                (_, [b'/', ..]) => [point, below].concat(),
                _ => continue,
            };
            if self.is_met(point, &other) && !paths.contains(&other) {
                paths.push(other);
            }
        }
        paths
    }

    /// Whether the walk of the mount at `point` comes to the path below it. It leaves out what another
    /// mount hides, and the excluded paths.
    fn is_met(&self, point: &[u8], path: &[u8]) -> bool {
        let mut below = steps(path).filter(|step| step.len() > point.len());
        !below.any(|step| self.apart.contains(step))
            && !self.excluded.iter().any(|e| is_within(path, e))
    }

    /// Whether a mount that the walk did not find is gone, by a new list of the mounts, such as the
    /// folder of a user who logged out during the walk. A list of another form says nothing. A mount
    /// that moved to another path is not gone.
    pub(super) fn has_ended(&self, text: &[u8], point: &[u8]) -> bool {
        let old = self.own.top(point);
        let is_old = |new: &Mount| {
            new.folder == point
                || (new.id, new.device, &new.root) == (old.id, old.device, &old.root)
        };
        mounts(text).is_ok_and(|new| !new.iter().any(is_old))
    }

    /// The mounts that the walk opens whose files can show at a second path.
    fn shared(&self) -> impl Iterator<Item = &Vec<u8>> {
        let is_shared = |place: &Place| {
            let same = self.places.iter().filter(|p| p.device == place.device);
            same.count() > 1
        };
        let walked = self.walked.iter().zip(&self.places);
        walked
            .filter(move |(_, place)| is_shared(place))
            .map(|(point, _)| point)
    }

    /// The mounts of [`Self::shared`] that are not the same any more, by a new list of the mounts. The
    /// walk can have left out a line because the file has another path there. `None` stands for a list
    /// that cannot be read.
    pub(super) fn changed(&self, new: impl FnOnce() -> Option<Vec<u8>>) -> Vec<Vec<u8>> {
        if self.shared().next().is_none() {
            return Vec::new();
        }
        let new = new().and_then(|text| List::new(&text).ok());
        let is_same = |point: &[u8]| {
            let old = self.own.top(point);
            new.as_ref().is_some_and(|new| {
                let now = new.top(point);
                (now.id, &now.folder) == (old.id, &old.folder)
                    && new.shown(point) == self.own.shown(point)
            })
        };
        let changed = self.shared().filter(|point| !is_same(point));
        changed.cloned().collect()
    }

    fn add(&mut self, point: Vec<u8>, target: Option<&List>) {
        let shown = self.own.shown(&point);
        if let Some(target) = target
            && target.shown(&point) != shown
        {
            let there = target.top(&point);
            // The walk opens `/` whatever its type.
            if sort(there) != Sort::LeftOut || there.folder == b"/" {
                self.unread.push(point.clone());
            }
            self.apart.insert(point);
            return;
        }
        let top = self.own.top(&point);
        let visible = top.folder == point;
        // The files of a mount below another one, unless both show the same ones. The files of a covered
        // `tmpfs` have no path and end with the next start, so they do not count when the walk reads what
        // the path shows. Debian 13 has a `tmpfs` at `/tmp`, which each later mount there covers.
        let reads = sort(top) == Sort::Walked || top.folder == b"/";
        let covered = self.own.mounts.iter().any(|mount| {
            mount.folder == point
                && mount.id != top.id
                && sort(mount) != Sort::LeftOut
                && mount.kind != b"autofs"
                && !(reads && mount.kind == b"tmpfs")
                && !(visible && (mount.device, &mount.root) == (top.device, &top.root))
        });
        let passes = self.passes(&point);
        match sort(top) {
            Sort::Walked if visible && passes => self.walked.push(point.clone()),
            Sort::Walked | Sort::Unread if visible => self.unread.push(point.clone()),
            _ => {}
        }
        if covered && self.unread.last() != Some(&point) {
            self.unread.push(point.clone());
        }
        if visible {
            self.apart.insert(point);
        }
    }

    /// The path guard: whether a look at the path cannot start an automount or wait for a server. Each
    /// mount on the way must be one that the walk opens or one of [`SAFE`]. The mount of `/` always
    /// passes.
    pub(super) fn passes(&self, path: &[u8]) -> bool {
        self.own.way(path)[1..].iter().all(|i| {
            let kind = &self.own.mounts[*i].kind[..];
            WALKED.contains(&kind) || SAFE.contains(&kind)
        })
    }
}
