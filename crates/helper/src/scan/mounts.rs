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

/// Whether the list has no mount at the path. A list of another form says nothing.
pub(super) fn is_gone(text: &[u8], point: &[u8]) -> bool {
    mounts(text).is_ok_and(|mounts| mounts.iter().all(|mount| mount.folder != point))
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

    /// The device of the path and its folder there, which say what a path shows. The ids of the mounts
    /// say nothing: a mount of a path on itself shows the same files.
    fn shown(&self, path: &[u8]) -> ((u32, u32), Vec<u8>) {
        let top = self.top(path);
        let below = path.strip_prefix(&top.folder[..]).unwrap_or(path);
        let parts = [&top.root[..], b"/", below].concat();
        let parts: Vec<&[u8]> = parts
            .split(|&c| c == b'/')
            .filter(|p| !p.is_empty())
            .collect();
        (top.device, parts.join(&b'/'))
    }
}

/// What the rules say about a mount, from its type, its device and its folder.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Sort {
    /// The walk opens it.
    Walked,
    /// Nobody reads it, and the scan says so: a local disk with another file system, an automount with
    /// nothing on it, and a FUSE mount. An account that is not root can put a FUSE mount on a folder of
    /// its own, and so hide the files below it.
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
        || kind == b"bcachefs"
        || kind == b"fuse"
        || kind.starts_with(b"fuse.")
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
    /// The mount points that nobody read, each once.
    pub(super) unread: Vec<Vec<u8>>,
    /// The paths that the walk of the folder above never looks up.
    pub(super) apart: HashSet<Vec<u8>>,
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
            unread: Vec::new(),
            apart: HashSet::new(),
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
        Ok(found)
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
        // The files of a mount below another one, unless both show the same ones.
        let covered = self.own.mounts.iter().any(|mount| {
            mount.folder == point
                && mount.id != top.id
                && sort(mount) != Sort::LeftOut
                && mount.kind != b"autofs"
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
