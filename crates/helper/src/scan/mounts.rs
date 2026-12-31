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

/// File systems of the kernel. At its usual place, the scan does not name one. At any other place, it can hide
/// an ordinary folder, and the scan names it. A `ramfs` is not here, because it can hold any file.
const KERNEL: [&[u8]; 22] = [
    b"proc",
    b"sysfs",
    b"devtmpfs",
    b"devpts",
    b"mqueue",
    b"hugetlbfs",
    b"cgroup",
    b"cgroup2",
    b"securityfs",
    b"debugfs",
    b"tracefs",
    b"configfs",
    b"fusectl",
    b"pstore",
    b"bpf",
    b"efivarfs",
    b"binfmt_misc",
    b"selinuxfs",
    b"rpc_pipefs",
    b"nfsd",
    b"nsfs",
    b"autofs",
];

/// File systems of which snaps and containers bring many. The scan names them last, so that a network
/// folder is among the first.
const MANY: [&[u8]; 3] = [b"squashfs", b"iso9660", b"overlay"];

/// Where systemd mounts the file systems of [`KERNEL`] on every server. The scan names none of them there or
/// below, unless one stands on a file system that the scan reads, such as the `tmpfs` at `/dev/shm`. Root can put
/// an ordinary file into the `devtmpfs` at `/dev`.
const USUAL: [&[u8]; 3] = [b"/proc", b"/sys", b"/dev"];

/// The usual places of single types on a file system that the scan reads. A `*` at the end is any one name, and a
/// `#` is a number. They are the network namespaces of `ip netns` and of Docker, the mount namespaces of snaps, the
/// pipes of the NFS programs, and the credentials of a service, which older versions of systemd put on a `ramfs`.
/// With the first version of control groups, `/sys/fs/cgroup` is a `tmpfs`.
///
/// In a container, `/dev` is a `tmpfs` too, with the devices and the terminals of the host in it. LXC, LXD and Incus
/// can add `/dev/.lxc`, so that the container can start containers. `systemd-nspawn` makes `/sys` a `tmpfs` when the
/// container has a network of its own.
const USUAL_ON_READ: [(&[u8], &[u8]); 34] = [
    (b"nsfs", b"/run/netns/*"),
    (b"nsfs", b"/run/docker/netns/*"),
    (b"nsfs", b"/run/snapd/ns/*"),
    (b"rpc_pipefs", b"/run/rpc_pipefs"),
    (b"ramfs", b"/run/credentials/*"),
    (b"cgroup2", b"/sys/fs/cgroup"),
    (b"cgroup", b"/sys/fs/cgroup/*"),
    (b"cgroup2", b"/sys/fs/cgroup/*"),
    (b"devpts", b"/dev/pts"),
    (b"devpts", b"/dev/ptmx"),
    (b"devpts", b"/dev/console"),
    (b"devpts", b"/dev/lxc/console"),
    (b"devpts", b"/dev/lxc/tty#"),
    (b"devpts", b"/dev/tty#"),
    (b"mqueue", b"/dev/mqueue"),
    (b"hugetlbfs", b"/dev/hugepages"),
    (b"devtmpfs", b"/dev/full"),
    (b"devtmpfs", b"/dev/null"),
    (b"devtmpfs", b"/dev/random"),
    (b"devtmpfs", b"/dev/tty"),
    (b"devtmpfs", b"/dev/urandom"),
    (b"devtmpfs", b"/dev/zero"),
    (b"devtmpfs", b"/dev/fuse"),
    (b"devtmpfs", b"/dev/net/tun"),
    (b"devtmpfs", b"/dev/zfs"),
    (b"proc", b"/dev/.lxc/proc"),
    (b"sysfs", b"/dev/.lxc/sys"),
    (b"sysfs", b"/sys/block"),
    (b"sysfs", b"/sys/bus"),
    (b"sysfs", b"/sys/class"),
    (b"sysfs", b"/sys/dev"),
    (b"sysfs", b"/sys/devices"),
    (b"sysfs", b"/sys/kernel"),
    (b"selinuxfs", b"/sys/fs/selinux"),
];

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
    /// Whether the mount can show other owners than the file system has.
    idmapped: bool,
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

    /// The mount of the folder that the top mount of the path covers. Mounts of one folder on each other count as
    /// one. For the mount of `/`, it is that mount.
    fn below(&self, path: &[u8]) -> &Mount {
        let way = self.way(path);
        &self.mounts[way[way.len().saturating_sub(2)]]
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
            idmapped: top.idmapped,
        }
    }
}

/// Whether the mount is below a folder that holds only file systems of the kernel.
fn is_of_kernel(mount: &Mount) -> bool {
    let of_kernel = [&b"/proc"[..], b"/sys"];
    of_kernel.iter().any(|f| is_within(&mount.folder, f))
}

/// Whether the mount is one of [`USUAL_ON_READ`].
fn is_usual_on_read(mount: &Mount) -> bool {
    USUAL_ON_READ.iter().any(|(kind, place)| {
        let end = |above: &[u8]| mount.folder.strip_prefix(above);
        let is_there = match place {
            [above @ .., b'*'] => end(above).is_some_and(|name| !name.contains(&b'/')),
            [above @ .., b'#'] => end(above)
                .is_some_and(|name| !name.is_empty() && name.iter().all(u8::is_ascii_digit)),
            _ => mount.folder == *place,
        };
        mount.kind == *kind && is_there
    })
}

/// Whether the mount can hide nothing that the scan reads: it is at one of [`USUAL`], or below one and on another
/// file system that the scan does not read. `on` is the mount of the folder that it covers.
fn is_usual(mount: &Mount, on: &Mount) -> bool {
    let is_read = sort(on) == Sort::Walked || on.folder == b"/";
    (KERNEL.contains(&&mount.kind[..]) || is_of_kernel(mount))
        && USUAL
            .iter()
            .any(|place| mount.folder == *place || is_within(&mount.folder, place) && !is_read)
}

/// Whether the scan names the mount when it leaves it out, because it can hold files of the target or hide a
/// folder of it. A file system that nobody listed here is named. `on` is the mount of the folder that it covers.
fn is_named(mount: &Mount, on: &Mount) -> bool {
    sort(mount) == Sort::LeftOut && !is_usual(mount, on) && !is_usual_on_read(mount)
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
    let of_kernel = is_of_kernel(mount);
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
    /// The mount points that nobody read, each once.
    pub(super) unread: Vec<Vec<u8>>,
    /// The mount points that are left out and that the scan names, each once. One below another is not here.
    pub(super) left_out: Vec<Vec<u8>>,
    /// The paths that the walk of the folder above never looks up.
    pub(super) apart: HashSet<Vec<u8>>,
}

/// Another path of a file.
pub(super) struct Other {
    pub(super) path: Vec<u8>,
    /// Whether the file has the same owner and group there. An idmapped mount shows others.
    pub(super) same_owners: bool,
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
            left_out: Vec::new(),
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
        let mut named: Vec<(bool, Vec<u8>)> = Vec::new();
        for point in points {
            named.extend(found.add(&point, target.as_ref()).map(|many| (many, point)));
        }
        let folders: HashSet<&[u8]> = named.iter().map(|(_, point)| &point[..]).collect();
        let is_below = |point: &[u8]| steps(point).any(|f| f != point && folders.contains(f));
        let mut first: Vec<_> = named.iter().filter(|(_, p)| !is_below(p)).collect();
        first.sort_by_key(|(many, _)| *many);
        found.left_out = first.into_iter().map(|(_, point)| point.clone()).collect();
        // The two processes can have another root too.
        if let Some(target) = &target
            && target.shown(b"/") != found.own.shown(b"/")
        {
            found.unread.push(b"/".to_vec());
        }
        Ok(found)
    }

    /// The other paths of the file at `path`. A bind mount shows a folder at two paths, and so does a file
    /// system that is mounted twice. A path that the walk leaves out counts too. The second name of a file
    /// with two hard links does not, because no list has it.
    pub(super) fn other_paths(&self, path: &[u8]) -> Vec<Other> {
        let place = self.own.shown(path);
        let mut others: Vec<Other> = Vec::new();
        // The path of a folder that is gone names no other file.
        if place.path.windows(2).any(|two| two == b"//") {
            return others;
        }
        for mount in self.own.mounts.iter().filter(|m| m.device == place.device) {
            let root = mount.root.strip_suffix(b"/").unwrap_or(&mount.root);
            let below = match place.path.strip_prefix(root) {
                Some(below) if below.is_empty() || below.starts_with(b"/") => below,
                _ => continue,
            };
            let point = mount.folder.strip_suffix(b"/").unwrap_or(&mount.folder);
            let other = [point, below].concat();
            if other.is_empty() || other == path || others.iter().any(|o| o.path == other) {
                continue;
            }
            // Another mount can hide the file there.
            let there = self.own.shown(&other);
            if (there.device, &there.path) == (place.device, &place.path) {
                others.push(Other {
                    same_owners: !place.idmapped && !there.idmapped,
                    path: other,
                });
            }
        }
        others
    }

    /// The mount point of the mount that holds the path.
    pub(super) fn point_of(&self, path: &[u8]) -> Vec<u8> {
        self.own.top(path).folder.clone()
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

    /// Which of these mount points do not have the same mount any more, by a new list of the mounts. `None`
    /// stands for a list that cannot be read, and then no mount is known to be the same.
    pub(super) fn changed<'p>(
        &self,
        text: Option<&[u8]>,
        points: impl Iterator<Item = &'p Vec<u8>>,
    ) -> HashSet<&'p Vec<u8>> {
        let new = text.and_then(|text| List::new(text).ok());
        let is_same = |point: &[u8]| {
            let old = self.own.top(point);
            new.as_ref().is_some_and(|new| {
                let now = new.top(point);
                (now.id, &now.folder) == (old.id, &old.folder)
                    && new.shown(point) == self.own.shown(point)
            })
        };
        points.filter(|point| !is_same(point)).collect()
    }

    /// Puts the mount point on its list. For one that the scan names as left out, the answer says whether its
    /// file system is one of [`MANY`].
    fn add(&mut self, point: &[u8], target: Option<&List>) -> Option<bool> {
        let named = |list: &List| {
            let mount = list.top(point);
            (mount.folder == point && is_named(mount, list.below(point)))
                .then(|| MANY.contains(&&mount.kind[..]))
        };
        let shown = self.own.shown(point);
        if let Some(target) = target
            && target.shown(point) != shown
        {
            let there = target.top(point);
            // The walk opens `/` whatever its type.
            if sort(there) != Sort::LeftOut || there.folder == b"/" {
                self.unread.push(point.to_vec());
            }
            self.apart.insert(point.to_vec());
            return named(target);
        }
        let top = self.own.top(point);
        let named = named(&self.own);
        let visible = top.folder == point;
        // The files of a mount below another one, unless both show the same ones. The files of a covered
        // `tmpfs` do not count when the walk reads what the path shows: they have no path in the mounts of
        // process 1, and a restart removes them. A container can still have a path to them, and they come
        // back when the mount above ends. Debian 13 has a `tmpfs` at `/tmp`, which a disk there covers.
        let reads = sort(top) == Sort::Walked || top.folder == b"/";
        let is_same = |a: &Mount, b: &Mount| {
            (a.device, &a.root) == (b.device, &b.root) && !a.idmapped && !b.idmapped
        };
        let covered = self.own.mounts.iter().any(|mount| {
            mount.folder == point
                && mount.id != top.id
                && sort(mount) != Sort::LeftOut
                && mount.kind != b"autofs"
                && !(reads && mount.kind == b"tmpfs")
                && !(visible && is_same(mount, top))
        });
        let passes = self.passes(point);
        match sort(top) {
            Sort::Walked if visible && passes => self.walked.push(point.to_vec()),
            Sort::Walked | Sort::Unread if visible => self.unread.push(point.to_vec()),
            _ => {}
        }
        if covered && self.unread.last().is_none_or(|last| last != point) {
            self.unread.push(point.to_vec());
        }
        if visible {
            self.apart.insert(point.to_vec());
        }
        named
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
