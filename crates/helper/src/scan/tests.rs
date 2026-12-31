//! The walk on a temporary tree, with a made-up mount list, clock and programs. The files of the tree
//! belong to the account of the test, which stands for root.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use super::*;
use crate::run::Output;

const ROOT_MOUNT: &str = "1 0 8:1 / / rw - ext4 a rw\n";
const ME: &str = "tester";

/// A folder with the files of a target, and everything that a scan of it gets.
struct Tree {
    root: PathBuf,
    own: String,
    /// The mounts of this process at each look after the first one, when they are others.
    later: Option<String>,
    target: Option<String>,
    /// The answers of the programs by their words. Without one, `getent` knows no id and `dpkg` names no
    /// file.
    programs: HashMap<String, Within>,
    ran: RefCell<Vec<String>>,
    /// The time, and what each look at the clock adds to it.
    clock: Cell<Duration>,
    tick: Duration,
    /// The time that each program takes.
    run_time: Duration,
    limits: Limits,
    uid: u32,
}

fn ended(code: i32, text: &str) -> Within {
    Within::Ended(Output::new(Some(code), text.into()))
}

impl Tree {
    fn new() -> Self {
        static NUMBER: AtomicU32 = AtomicU32::new(0);
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "seawall-helper-scan-{}-{}",
            std::process::id(),
            NUMBER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let meta = fs::metadata(&root).unwrap();
        let (uid, gid) = (meta.uid(), meta.gid());
        let tree = Self {
            root,
            own: ROOT_MOUNT.to_string(),
            later: None,
            target: Some(ROOT_MOUNT.to_string()),
            programs: HashMap::new(),
            ran: RefCell::new(Vec::new()),
            clock: Cell::new(Duration::ZERO),
            tick: Duration::ZERO,
            run_time: Duration::ZERO,
            limits: Limits::new(),
            uid,
        };
        tree.folder("/", 0o755);
        let passwd = format!("{ME}:x:{uid}:{gid}::/home/a:/bin/sh\nb:x:7:7::/srv/b:/bin/sh\n");
        tree.file("/etc/passwd", 0o644, &passwd);
        tree.file("/etc/group", 0o644, &format!("{ME}:x:{gid}:\n"));
        tree.file(
            "/etc/nsswitch.conf",
            0o644,
            "passwd: files systemd\ngroup: files\n",
        );
        tree.folder("/var/lib/dpkg/info", 0o755);
        tree
    }

    fn real(&self, path: impl AsRef<[u8]>) -> PathBuf {
        self.root.join(OsStr::from_bytes(&path.as_ref()[1..]))
    }

    fn folder(&self, path: impl AsRef<[u8]>, mode: u32) {
        let mut at = self.root.clone();
        for part in self.real(path).strip_prefix(&self.root).unwrap() {
            at.push(part);
            if !at.exists() {
                fs::create_dir(&at).unwrap();
                fs::set_permissions(&at, PermissionsExt::from_mode(0o755)).unwrap();
            }
        }
        fs::set_permissions(at, PermissionsExt::from_mode(mode)).unwrap();
    }

    fn file(&self, path: impl AsRef<[u8]>, mode: u32, text: &str) {
        let real = self.real(&path);
        let parent = split(path.as_ref()).0;
        if !real.parent().unwrap().exists() {
            self.folder(parent, 0o755);
        }
        fs::write(&real, text).unwrap();
        fs::set_permissions(real, PermissionsExt::from_mode(mode)).unwrap();
    }

    fn link(&self, path: &str, target: &str) {
        symlink(target, self.real(path)).unwrap();
    }

    /// Adds a mount to both lists: its id, its parent, its device, and the rest up to the type.
    fn mount(&mut self, line: &str) {
        self.own += &format!("{line} x rw\n");
        self.target = Some(self.own.clone());
    }

    /// A package with these files, each with a checksum.
    fn package(&self, name: &str, files: &[&str]) {
        let sum = "0".repeat(32);
        let sums = files.iter().map(|f| format!("{sum}  {}\n", &f[1..]));
        self.package_without_sums(name, files);
        self.file(
            format!("/var/lib/dpkg/info/{name}.md5sums"),
            0o644,
            &sums.collect::<String>(),
        );
    }

    fn package_without_sums(&self, name: &str, files: &[&str]) {
        let list = format!("/.\n{}\n", files.join("\n"));
        self.file(format!("/var/lib/dpkg/info/{name}.list"), 0o644, &list);
    }

    fn with(&self, excluded: &[&str], go: impl FnOnce(&mut Walk)) -> String {
        let value = self.result(excluded, go).unwrap();
        assert!(Fact::Scan.can_print(&value), "{value}");
        assert!(value.len() < self.limits.answer, "{}", value.len());
        value
    }

    fn result(&self, excluded: &[&str], go: impl FnOnce(&mut Walk)) -> Result<String, Cannot> {
        self.clock.set(Duration::ZERO);
        let clock = || {
            self.clock.set(self.clock.get() + self.tick);
            self.clock.get()
        };
        let programs = |program: Program, args: &[&str], most: Duration| {
            self.clock.set(self.clock.get() + self.run_time.min(most));
            let words = format!("{} {}", program.name(), args.join(" "));
            self.ran.borrow_mut().push(words.clone());
            let default = ended(if program == Program::Getent { 2 } else { 0 }, "");
            Ok(self.programs.get(&words).cloned().unwrap_or(default))
        };
        let looks = Cell::new(0);
        let own_mounts = || {
            let first = looks.replace(looks.get() + 1) == 0;
            let later = self.later.as_ref().filter(|_| !first);
            Some(later.unwrap_or(&self.own).clone().into_bytes())
        };
        let limits = Limits { ..self.limits };
        let machine = Machine {
            root: &self.root,
            own_mounts: &own_mounts,
            target_mounts: self.target.as_deref().map(str::as_bytes),
            clock: &clock,
            programs: &programs,
            root_id: self.uid,
            limits,
        };
        scan_with(&machine, excluded, go)
    }

    fn scan(&self, excluded: &[&str]) -> String {
        self.with(excluded, |walk| walk.all())
    }

    /// The lines of the classes, with the name of the test account, and the last line.
    fn lines(&self, excluded: &[&str]) -> Vec<String> {
        lines(&self.scan(excluded))
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// The lines of the classes without the counts and the checksums, and the last line.
fn lines(value: &str) -> Vec<String> {
    let lines = value.lines().map(str::to_string);
    lines
        .filter(|l| {
            !["count ", "sha256 ", "left_out "]
                .iter()
                .any(|w| l.starts_with(w))
        })
        .collect()
}

/// The mounts that the value names as left out, and the number of all of them.
fn left_out(value: &str) -> (Vec<&str>, usize) {
    let of = |start| value.lines().filter_map(move |l| l.strip_prefix(start));
    let count = of("count left_out ").next().unwrap().parse().unwrap();
    (of("left_out ").collect(), count)
}

#[test]
fn each_class_has_its_files_and_no_harmless_one() {
    let mut tree = Tree::new();
    tree.uid = tree.uid.wrapping_add(1);
    let not_root = Tree::new();
    for tree in [&tree, &not_root] {
        for (path, mode) in [
            ("/a/setuid", 0o4755),
            ("/a/setgid", 0o2755),
            ("/a/all", 0o666),
            ("/a/group", 0o664),
            ("/var/log/a/wide", 0o644),
            ("/var/log/a/close", 0o640),
            ("/var/log/a/btmp", 0o644),
            ("/var/log/wtmp", 0o664),
            ("/var/log/btmp", 0o660),
            ("/var/log/lastlog", 0o664),
            ("/var/logs", 0o644),
            ("/usr/bin/wide", 0o775),
            ("/usr/bin/close", 0o755),
            ("/usr/lib/a/wide.so", 0o664),
            ("/usr/lib/a/close.so", 0o644),
            ("/usr/libexec/wide", 0o775),
            ("/home/a/.netrc", 0o600),
            ("/home/a/.bashrc", 0o666),
            ("/home/a/.profile", 0o644),
            ("/home/a/.cache.db", 0o666),
            ("/home/a/deep/.rhosts", 0o600),
            ("/home/c/.shosts", 0o600),
            ("/srv/b/.rhosts", 0o666),
            ("/srv/.netrc", 0o600),
        ] {
            tree.file(path, mode, "");
        }
        tree.link("/home/c/.forward", "/none");
        tree.folder("/home/c/.netrc", 0o755);
        tree.folder("/open", 0o777);
        tree.folder("/sticky", 0o1777);
    }
    let me = ME;
    let want = [
        format!("setuid 2755 {me} {me} none unknown /a/setgid"),
        format!("setuid 4755 {me} {me} none unknown /a/setuid"),
        format!("world_writable 0666 {me} {me} /a/all"),
        format!("world_writable 0666 {me} {me} /home/a/.bashrc"),
        format!("world_writable 0666 {me} {me} /home/a/.cache.db"),
        format!("world_writable 0666 {me} {me} /srv/b/.rhosts"),
        format!("sticky_missing 0777 {me} {me} /open"),
        format!("log_file 0644 {me} {me} /var/log/a/btmp"),
        format!("log_file 0644 {me} {me} /var/log/a/wide"),
        format!("system_program 0775 {me} {me} /usr/bin/wide"),
        format!("system_library 0664 {me} {me} /usr/lib/a/wide.so"),
        format!("home_file dotfile_writable 0666 {me} /home/a/.bashrc"),
        format!("home_file netrc 0600 {me} /home/a/.netrc"),
        format!("home_file forward 0777 {me} /home/c/.forward"),
        format!("home_file shosts 0600 {me} /home/c/.shosts"),
        format!("home_file rhosts 0666 {me} /srv/b/.rhosts"),
        "complete".to_string(),
    ];
    assert_eq!(not_root.lines(&[]), want);
    // A system file of another owner than root, with any mode.
    let lines = tree.lines(&[]);
    for line in [
        format!("system_program 0755 {me} {me} /usr/bin/close"),
        format!("system_library 0644 {me} {me} /usr/lib/a/close.so"),
    ] {
        assert!(lines.contains(&line), "{lines:?}");
    }
}

#[test]
fn the_count_and_the_checksum_cover_each_line() {
    let tree = Tree::new();
    tree.file("/a", 0o666, "");
    tree.file("/b", 0o666, "");
    let value = tree.scan(&[]);
    let line = |path| format!("world_writable 0666 {ME} {ME} {path}\n");
    let sum = <sha2::Sha256 as sha2::Digest>::digest(line("/a") + &line("/b"));
    let sum: String = sum.iter().map(|b| format!("{b:02x}")).collect();
    let end = format!("count world_writable 2\nsha256 world_writable {sum}\n");
    assert!(value.contains(&end), "{value}");
}

/// The fault: a name makes a line of its own, or changes the line of its neighbour.
#[test]
fn an_odd_name_is_one_word() {
    let tree = Tree::new();
    for name in [&b"/a\nunread /x"[..], b"/b c", b"/d\\e", b"/f\xff"] {
        if name.contains(&b'\n') {
            tree.folder(b"/a\nunread ", 0o755);
        }
        tree.file(name, 0o666, "");
    }
    let start = format!("world_writable 0666 {ME} {ME}");
    let want = [
        format!("{start} /b\\040c"),
        format!("{start} /d\\134e"),
        format!("{start} /f\\377"),
        format!("{start} /a\\012unread\\040/x"),
        "complete".to_string(),
    ];
    assert_eq!(tree.lines(&[]), want);
}

#[test]
fn a_link_to_a_folder_is_not_followed() {
    let tree = Tree::new();
    tree.file("/z/a", 0o666, "");
    tree.link("/l", "z");
    tree.link("/up", "/");
    tree.link("/srv", "/z");
    tree.file("/z/b/.rhosts", 0o600, "");
    let want = [
        format!("world_writable 0666 {ME} {ME} /z/a"),
        format!("home_file rhosts 0600 {ME} /z/b/.rhosts"),
        "complete".into(),
    ];
    assert_eq!(tree.lines(&[]), want);
    // A kernel with no `openat2`.
    let _fails = fsops::first_way::fails_with(rustix::io::Errno::NOSYS);
    assert_eq!(tree.lines(&[]), want);
}

/// The fault: a mount that nobody looked into, or that hides files from the helper, gives `complete`, or a
/// harmless mount makes every scan incomplete. Or the scan does not name a mount that it left out, or
/// names one of the kernel.
#[test]
fn a_mount_that_nobody_read_is_unread() {
    let list = |lines: &[&str]| {
        let lines = lines.iter().map(|line| format!("{line} x rw\n"));
        ROOT_MOUNT.to_string() + &lines.collect::<String>()
    };
    let nothing: &[&str] = &[];
    let disk = "2 1 8:2 / /m rw - ext4";
    for (name, own, target, unread, named) in [
        ("listed", vec![disk], None, nothing, nothing),
        (
            "missing",
            vec!["2 1 8:2 / /none rw - xfs"],
            None,
            &["/none"],
            nothing,
        ),
        (
            "covered",
            vec![disk, "3 2 0:9 / /m rw - tmpfs"],
            None,
            &["/m"],
            nothing,
        ),
        // The `tmpfs` of Debian 13 at `/tmp` below a disk.
        (
            "covered tmpfs",
            vec!["2 1 0:9 / /m rw - tmpfs", "3 2 8:2 / /m rw - ext4"],
            None,
            nothing,
            nothing,
        ),
        (
            "tmpfs below a covered folder",
            vec!["2 1 0:9 / /m/n rw - tmpfs", "3 1 8:2 / /m rw - ext4"],
            None,
            nothing,
            nothing,
        ),
        (
            "disk below a covered folder",
            vec!["2 1 8:3 / /m/n rw - ext4", "3 1 8:2 / /m rw - ext4"],
            None,
            &["/m/n"],
            nothing,
        ),
        (
            "tmpfs covered by a server",
            vec!["2 1 0:9 / /m rw - tmpfs", "3 2 0:8 / /m rw - nfs4"],
            None,
            &["/m"],
            &["/m"],
        ),
        (
            "covered by itself",
            vec![disk, "3 2 8:2 / /m rw - ext4"],
            None,
            nothing,
            nothing,
        ),
        (
            "covered by itself with other owners",
            vec![disk, "3 2 8:2 / /m rw,idmapped - ext4"],
            None,
            &["/m"],
            nothing,
        ),
        (
            "other owners",
            vec![disk],
            Some(vec!["2 1 8:2 / /m rw,idmapped - ext4"]),
            &["/m"],
            nothing,
        ),
        (
            "on itself",
            vec!["2 1 8:1 /m /m rw - ext4"],
            Some(vec![]),
            nothing,
            nothing,
        ),
        (
            "only own",
            vec!["2 1 0:9 / /m rw - tmpfs"],
            Some(vec![]),
            &["/m"],
            nothing,
        ),
        ("only target", vec![], Some(vec![disk]), &["/m"], nothing),
        (
            "a server of the target",
            vec![],
            Some(vec!["2 1 0:9 / /m rw - nfs4"]),
            nothing,
            &["/m"],
        ),
        (
            "other device",
            vec![disk],
            Some(vec!["2 1 8:3 / /m rw - ext4"]),
            &["/m"],
            nothing,
        ),
        (
            "server",
            vec!["2 1 0:9 / /m rw - nfs4"],
            None,
            nothing,
            &["/m"],
        ),
        // An account that is not root can put one on a folder of its own.
        (
            "fuse",
            vec!["2 1 0:9 / /m rw - fuse.a"],
            None,
            &["/m"],
            nothing,
        ),
        (
            "no name",
            vec!["2 1 0:9 / /m rw - fuse"],
            None,
            &["/m"],
            nothing,
        ),
        (
            "fuse of a container",
            vec![
                "2 1 0:8 / /proc rw - proc",
                "3 2 0:9 /proc/cpuinfo /proc/cpuinfo rw - fuse.lxcfs",
            ],
            None,
            nothing,
            nothing,
        ),
        // It is no FUSE mount, so nobody but root put it there.
        (
            "fusectl",
            vec!["2 1 0:9 / /m rw - fusectl"],
            None,
            nothing,
            &["/m"],
        ),
        (
            "autofs",
            vec!["2 1 0:9 / /m rw - autofs"],
            None,
            &["/m"],
            nothing,
        ),
        (
            "used autofs",
            vec!["2 1 0:9 / /m rw - autofs", "3 2 8:2 / /m rw - ext4"],
            None,
            nothing,
            nothing,
        ),
        (
            "autofs of the kernel",
            vec![
                "2 1 0:8 / /proc rw - proc",
                "3 2 0:9 / /proc/sys/fs/binfmt_misc rw - autofs",
                "4 3 0:7 / /proc/sys/fs/binfmt_misc rw - binfmt_misc",
            ],
            None,
            nothing,
            nothing,
        ),
        (
            "local disk",
            vec!["2 1 8:2 / /m rw - ntfs3"],
            None,
            &["/m"],
            nothing,
        ),
        (
            "bcachefs",
            vec!["2 1 0:9 / /m rw - bcachefs"],
            None,
            &["/m"],
            nothing,
        ),
        (
            "image",
            vec!["2 1 7:1 / /m rw - squashfs"],
            None,
            nothing,
            &["/m"],
        ),
        (
            "below a server",
            vec!["2 1 0:9 / /m rw - nfs4", "3 2 8:2 / /m/n rw - ext4"],
            None,
            &["/m/n"],
            &["/m"],
        ),
        // A mount below a named one has no name of its own, and a snap comes after a network folder.
        (
            "the order",
            vec![
                "2 1 7:1 / /snap/a rw - squashfs",
                "3 1 0:7 / /c rw - overlay",
                "4 1 0:9 / /m rw - cifs",
                "5 4 0:8 / /m/n rw - nfs4",
            ],
            None,
            nothing,
            &["/m", "/snap/a", "/c"],
        ),
        (
            "unknown",
            vec!["2 1 0:9 / /m rw - newfs"],
            None,
            nothing,
            &["/m"],
        ),
        (
            "new type of the kernel",
            vec!["2 1 0:8 / /proc rw - proc", "3 2 0:9 / /proc/x rw - newfs"],
            None,
            nothing,
            nothing,
        ),
        // Root can hide the files of a folder below one.
        (
            "kernel over an ordinary folder",
            vec![
                "2 1 0:9 / /m rw - proc",
                "3 1 0:8 / /run/x rw - nsfs",
                "4 1 0:7 / /run/netns/x rw - sysfs",
                "5 1 0:8 / /run/netns/a/b rw - nsfs",
            ],
            None,
            nothing,
            &["/m", "/run/x", "/run/netns/x", "/run/netns/a/b"],
        ),
        // The scan reads the `tmpfs`, so a mount in it hides files, also with a second one on it.
        (
            "kernel over a folder that is read below a usual place",
            vec![
                "2 1 0:9 / /dev rw - devtmpfs",
                "3 2 0:8 / /dev/shm rw - tmpfs",
                "4 3 0:7 / /dev/shm/x rw - proc",
                "5 4 0:7 / /dev/shm/x rw - proc",
                "6 1 0:6 / /sys rw - sysfs",
                "7 6 0:5 / /sys/fs/cgroup rw - tmpfs",
                "8 7 0:4 / /sys/fs/cgroup/x rw - nfs4",
            ],
            None,
            nothing,
            &["/dev/shm/x", "/sys/fs/cgroup/x"],
        ),
        (
            "kernel at the usual places",
            vec![
                "2 1 0:9 / /dev rw - devtmpfs",
                "3 2 0:8 / /dev/hugepages rw - hugetlbfs",
                "4 1 0:7 net:[1] /run/netns/x rw - nsfs",
                "5 1 0:7 net:[2] /run/docker/netns/x rw - nsfs",
                "6 1 0:7 mnt:[3] /run/snapd/ns/x.mnt rw - nsfs",
                "7 1 0:6 / /run/rpc_pipefs rw - rpc_pipefs",
                "8 1 0:5 / /sys rw - sysfs",
                "9 8 0:4 / /sys/fs/cgroup rw - tmpfs",
                "10 9 0:3 / /sys/fs/cgroup/pids rw - cgroup",
                "11 9 0:2 / /sys/fs/cgroup/unified rw - cgroup2",
            ],
            None,
            nothing,
            nothing,
        ),
        (
            "kernel at the usual places of a container",
            vec![
                "2 1 0:9 / /dev rw - tmpfs",
                "3 2 0:8 / /dev/pts rw - devpts",
                "4 2 0:8 /0 /dev/console rw - devpts",
                "5 2 0:7 / /dev/mqueue rw - mqueue",
                "6 2 0:6 /null /dev/null rw - devtmpfs",
                "7 2 0:6 /net/tun /dev/net/tun rw - devtmpfs",
                "8 2 0:5 / /dev/.lxc/proc rw - proc",
                "9 2 0:4 / /dev/.lxc/sys rw - sysfs",
                "10 2 0:3 /1 /dev/lxc/tty1 rw - devpts",
                "11 2 0:3 /2 /dev/tty12 rw - devpts",
            ],
            None,
            nothing,
            nothing,
        ),
        // A terminal is `/dev/tty` with a number, or one name in `/dev/lxc`.
        (
            "other names beside the terminals of a container",
            vec![
                "2 1 0:9 / /dev rw - tmpfs",
                "3 2 0:8 /1 /dev/tty rw - devpts",
                "4 2 0:8 /2 /dev/tty1x rw - devpts",
                "5 2 0:8 /3 /dev/lxc/a/tty1 rw - devpts",
            ],
            None,
            nothing,
            &["/dev/tty", "/dev/tty1x", "/dev/lxc/a/tty1"],
        ),
        // The container of `systemd-nspawn` with a network of its own.
        (
            "kernel at the usual places on a tmpfs at /sys",
            vec![
                "2 1 0:9 / /sys rw - tmpfs",
                "3 2 0:8 /block /sys/block rw - sysfs",
                "4 2 0:8 /bus /sys/bus rw - sysfs",
                "5 2 0:8 /class /sys/class rw - sysfs",
                "6 2 0:8 /dev /sys/dev rw - sysfs",
                "7 2 0:8 /devices /sys/devices rw - sysfs",
                "8 2 0:8 /kernel /sys/kernel rw - sysfs",
                "9 2 0:7 / /sys/fs/selinux rw - selinuxfs",
                "10 2 0:6 / /sys/fs/cgroup rw - cgroup2",
            ],
            None,
            nothing,
            nothing,
        ),
        (
            "the first version of control groups on a tmpfs at /sys",
            vec![
                "2 1 0:9 / /sys rw - tmpfs",
                "3 2 0:8 / /sys/fs/cgroup rw - cgroup",
            ],
            None,
            nothing,
            nothing,
        ),
        (
            "credentials",
            vec![
                "2 1 0:9 / /run/credentials/a.service rw - ramfs",
                "3 1 0:8 / /srv/cache rw - ramfs",
            ],
            None,
            nothing,
            &["/srv/cache"],
        ),
    ] {
        let mut tree = Tree::new();
        for folder in ["/m/n", "/dev/shm", "/sys/fs/cgroup"] {
            tree.folder(folder, 0o755);
        }
        tree.own = list(&own);
        tree.target = Some(list(&target.unwrap_or(own)));
        let mut want: Vec<String> = unread.iter().map(|path| format!("unread {path}")).collect();
        want.push(
            if want.is_empty() {
                "complete"
            } else {
                "incomplete unreadable"
            }
            .to_string(),
        );
        let value = tree.scan(&[]);
        assert_eq!(lines(&value), want, "{name}");
        assert_eq!(left_out(&value), (named.to_vec(), named.len()), "{name}");
        // An excluded path has no line and no name.
        let value = tree.scan(&["/m", "/none"]);
        assert_eq!(lines(&value), ["complete"], "{name}");
        assert!(!left_out(&value).0.contains(&"/m"), "{name}");
    }
    for target in [None, Some("x".to_string())] {
        let mut tree = Tree::new();
        tree.target = target;
        let want = ["unread /proc/1/mountinfo", "incomplete unreadable"];
        assert_eq!(tree.lines(&[]), want);
    }
    // This process has another root than process 1.
    let mut tree = Tree::new();
    tree.target = Some(ROOT_MOUNT.replace("8:1", "8:9"));
    assert_eq!(tree.lines(&[]), ["unread /", "incomplete unreadable"]);
}

/// The fault: the names of many mounts pass their limits, or the count hides the others. Or they take no
/// room from the classes, and the answer is too long to be read.
#[test]
fn the_names_of_many_mounts_stay_within_their_limits() {
    // 64 lines, or 8,192 bytes: 18 lines of 443 and the short one.
    for (length, printed) in [(1, 64), (430, 18)] {
        let mut tree = Tree::new();
        for i in 10..90 {
            let name = "a".repeat(length);
            tree.mount(&format!("{i} 1 0:{i} / /{name}{i} rw - nfs4"));
        }
        tree.mount("90 1 0:90 / /b rw - nfs4");
        // Classes that are full. `with` compares the length of the answer with its limit.
        tree.limits.answer = 12_000;
        let value = tree.with(&[], |walk| {
            for i in 0..100 {
                for folder in ["/usr/bin", "/usr/lib", "/var/log"] {
                    let path = format!("{folder}/{i}");
                    walk.classify(path.as_bytes(), &Meta::from_raw(0o100_666, 7, 0));
                }
            }
        });
        assert!(value.ends_with("\nincomplete output_limit"), "{value}");
        let (paths, count) = left_out(&value);
        assert_eq!(count, 81);
        // A short path still prints after a long one that finds no room.
        let short = usize::from(length > 1);
        assert_eq!(paths.len(), printed + short, "{length}");
        assert_eq!(paths.contains(&"/b"), length > 1);
    }
}

/// The fault: a mount that ends during the walk makes the scan incomplete.
#[test]
fn a_mount_that_went_away_is_no_error() {
    let mut tree = Tree::new();
    tree.mount("2 1 0:9 / /gone rw - tmpfs");
    tree.later = Some(ROOT_MOUNT.to_string());
    assert_eq!(tree.lines(&[]), ["complete"]);
    // A folder above it has a new name.
    tree.later = Some(ROOT_MOUNT.to_string() + "2 1 0:9 / /new/gone rw - tmpfs x rw\n");
    assert_eq!(tree.lines(&[]), ["unread /gone", "incomplete unreadable"]);
    // Nobody knows whether it is still there.
    tree.later = Some("x".to_string());
    assert_eq!(tree.lines(&[]), ["unread /gone", "incomplete unreadable"]);
}

/// The fault: a look at a path starts an automount or waits for a server.
#[test]
fn nobody_looks_at_a_path_behind_the_guard() {
    let mut tree = Tree::new();
    tree.folder("/m", 0o777);
    tree.mount("2 1 0:9 / /m rw - nfs4");
    // The home folder of `b` leads into an automount.
    tree.file("/auto/b/.rhosts", 0o600, "");
    tree.link("/srv", "/auto");
    let seen = |tree: &Tree| tree.lines(&[]).join("\n").contains("home_file");
    assert!(seen(&tree), "the home folder is found without the mount");
    tree.mount("3 1 0:8 / /auto rw - autofs");
    assert_eq!(tree.lines(&[]), ["unread /auto", "incomplete unreadable"]);
    tree.with(&[], |walk| {
        walk.find_homes();
        assert!(!walk.homes.contains(&b"/auto/b"[..]), "{:?}", walk.homes);
        assert_eq!(walk.files.follow(b"/srv/b"), End::Stopped);
    });
}

/// A disk at `/mnt/d` with bind mounts of its folders, and a package with the program `su`.
fn with_a_disk() -> Tree {
    let mut tree = Tree::new();
    tree.mount("2 1 8:2 / /mnt/d rw - ext4");
    for (id, folder, points, name, mode) in [
        (10, "tmp", &["/tmp"][..], "a", 0o666),
        (20, "log", &["/var/log"], "a", 0o644),
        (30, "home", &["/home"], "a/.netrc", 0o600),
        (40, "usr", &["/usr", "/u"], "bin/su", 0o4755),
        (50, "lib", &["/usr/lib"], "wide", 0o664),
        (60, "private", &["/var/lib/private"], "a", 0o600),
    ] {
        tree.file(format!("/mnt/d/{folder}/{name}"), mode, "");
        for (i, point) in points.iter().enumerate() {
            let parent = if *point == "/usr/lib" { 40 } else { 1 };
            let id = id + i;
            tree.mount(&format!("{id} {parent} 8:2 /{folder} {point} rw - ext4"));
            tree.file(format!("{point}/{name}"), mode, "");
        }
    }
    tree.folder("/mnt/d/tmp/open", 0o777);
    tree.folder("/tmp/open", 0o777);
    tree.package("su", &["/usr/bin/su"]);
    tree
}

/// The lines of a class.
fn of_class(lines: &[String], class: &str) -> Vec<String> {
    let of_class = lines.iter().filter(|l| l.split(' ').next() == Some(class));
    of_class.cloned().collect()
}

/// The lines of files that the walk meets with these ids of an owner.
fn with_owners(tree: &Tree, excluded: &[&str], files: &[(&str, u32)]) -> Vec<String> {
    lines(&tree.with(excluded, |walk| {
        for (path, id) in files {
            walk.classify(path.as_bytes(), &Meta::from_raw(0o100_600, *id, 0));
        }
        walk.check_relied();
    }))
}

/// The fault: a file has no line under one of its paths, or a program of a package shows under another path
/// as one without a package.
#[test]
fn a_file_has_a_line_under_each_of_its_paths() {
    let mut tree = with_a_disk();
    let me = ME;
    let want = [
        format!("setuid 4755 {me} {me} su verified /mnt/d/usr/bin/su"),
        format!("setuid 4755 {me} {me} su verified /usr/bin/su"),
        format!("setuid 4755 {me} {me} su verified /u/bin/su"),
        format!("world_writable 0666 {me} {me} /mnt/d/tmp/a"),
        format!("world_writable 0666 {me} {me} /tmp/a"),
        format!("sticky_missing 0777 {me} {me} /mnt/d/tmp/open"),
        format!("sticky_missing 0777 {me} {me} /tmp/open"),
        format!("log_file 0644 {me} {me} /var/log/a"),
        format!("system_library 0664 {me} {me} /usr/lib/wide"),
        format!("home_file netrc 0600 {me} /home/a/.netrc"),
        "complete".to_string(),
    ];
    assert_eq!(tree.lines(&[]), want);
    let users = [("/mnt/d/private/a", 61_184), ("/var/lib/private/a", 61_184)];
    assert_eq!(with_owners(&tree, &[], &users), ["complete"]);
    // The scan leaves out the path of the package, and the one of the dynamic users.
    let setuid = of_class(&tree.lines(&["/usr", "/var"]), "setuid");
    assert_eq!(setuid, [&want[0][..], &want[2]]);
    assert_eq!(with_owners(&tree, &["/var"], &users[..1]), ["complete"]);
    // An id that nobody has, and one of a dynamic user in another folder.
    let others = [("/mnt/d/private/a", 9), ("/mnt/d/tmp/a", 61_184)];
    let want = [
        "unowned 9 0 /mnt/d/private/a",
        "unowned 61184 0 /mnt/d/tmp/a",
        "complete",
    ];
    assert_eq!(with_owners(&tree, &[], &others), want);
    // Another mount hides the folder at the path of the package.
    tree.mount("70 40 0:9 / /usr/bin rw - tmpfs");
    let setuid = of_class(&tree.lines(&[]), "setuid");
    assert_eq!(
        setuid,
        [
            format!("setuid 4755 {me} {me} none unknown /mnt/d/usr/bin/su"),
            format!("setuid 4755 {me} {me} none unknown /u/bin/su"),
            format!("setuid 4755 {me} {me} su verified /usr/bin/su"),
        ]
    );
    // The kernel names a folder that is gone.
    tree.mount("71 1 8:1 /var/cache/private//deleted /y rw - ext4");
    let gone = with_owners(&tree, &[], &[("/y/a", 61_184)]);
    assert_eq!(gone, ["unowned 61184 0 /y/a", "complete"]);
}

/// The fault: an idmapped mount shows a file with another owner, and the line of one of the two is missing.
#[test]
fn an_idmapped_mount_shows_other_owners() {
    let mut tree = with_a_disk();
    tree.mount("70 1 8:2 /home /x rw,idmapped - ext4");
    tree.mount("71 1 8:2 /private /y rw,idmapped - ext4");
    let files = [("/mnt/d/home/f", 100_000), ("/x/f", tree.uid)];
    let want = ["unowned 100000 0 /mnt/d/home/f", "complete"];
    assert_eq!(with_owners(&tree, &[], &files), want);
    // The id that a mount shows is not the one of the dynamic user.
    let files = [("/mnt/d/private/a", 61_184), ("/y/a", 61_185)];
    let want = ["unowned 61185 0 /y/a", "complete"];
    assert_eq!(with_owners(&tree, &[], &files), want);
    tree.own = tree.own.replace("private rw -", "private rw,idmapped -");
    let want = ["unowned 61184 0 /mnt/d/private/a", "complete"];
    assert_eq!(with_owners(&tree, &[], &files[..1]), want);
}

/// The fault: a mount that ends during the walk makes a scan incomplete that did not need it, or a line
/// that came from its path stays in a complete one.
#[test]
fn only_a_mount_that_a_line_needed_must_stay() {
    let mut tree = with_a_disk();
    let all = tree.own.clone();
    let without = |point: &str| {
        let point = format!(" {point} ");
        let lines = all.lines().filter(|line| !line.contains(&point));
        lines.map(|line| format!("{line}\n")).collect::<String>()
    };
    let ends = |tree: &Tree, excluded: &[&str]| {
        let lines = tree.lines(excluded);
        let mut end = of_class(&lines, "unread");
        end.extend(lines.last().cloned());
        end
    };
    let both = ["unread /mnt/d", "unread /u", "incomplete unreadable"];
    for (name, later, unread) in [
        ("no line needed it", without("/tmp"), &["complete"][..]),
        ("the path of the package", without("/usr"), &both),
        ("the path that the walk met", without("/u"), &both[1..]),
        ("another mount", all.replace("40 1 8:2", "41 1 8:2"), &both),
        (
            "other owners",
            all.replace("/u rw", "/u rw,idmapped"),
            &both[1..],
        ),
        ("no list", "x".to_string(), &both),
    ] {
        tree.later = Some(later);
        assert_eq!(ends(&tree, &[]), unread, "{name}");
    }
    // An excluded path has no line, but the answer came from it.
    tree.later = Some(without("/usr"));
    assert_eq!(ends(&tree, &["/usr"]), both);
    // No line came from another path.
    tree.later = Some("x".to_string());
    assert_eq!(ends(&tree, &["/mnt/d", "/u"]), ["complete"]);
    // The folder of the dynamic users.
    tree.later = Some(without("/var/lib/private"));
    let lines = with_owners(&tree, &[], &[("/mnt/d/private/a", 61_184)]);
    assert_eq!(lines, ["unread /mnt/d", "incomplete unreadable"]);
}

#[test]
fn a_file_can_be_a_mount() {
    let mut tree = Tree::new();
    tree.file("/m/a", 0o666, "");
    tree.file("/f", 0o666, "");
    tree.mount("2 1 8:1 /x /m rw - ext4");
    tree.mount("3 1 8:1 /y /f rw - ext4");
    let start = format!("world_writable 0666 {ME} {ME}");
    let want = [
        format!("{start} /m/a"),
        format!("{start} /f"),
        "complete".into(),
    ];
    assert_eq!(tree.lines(&[]), want);
}

/// The fault: a walk that was cut says `complete`.
#[test]
fn a_cut_walk_says_so() {
    let mut tree = Tree::new();
    tree.file("/a", 0o666, "");
    tree.limits.time = Duration::from_secs(50);
    tree.tick = Duration::from_secs(1);
    let last = |tree: &Tree| tree.lines(&[]).pop().unwrap();
    for i in 0..40 {
        tree.folder(format!("/d/{i}"), 0o755);
    }
    assert_eq!(last(&tree), "incomplete deadline");
    tree.tick = Duration::ZERO;
    assert_eq!(last(&tree), "complete");

    // The bytes of a class, then its lines.
    tree.limits.answer = 4000;
    for i in 0..9 {
        tree.file(format!("/d/a-long-name-{i}"), 0o666, "");
    }
    assert_eq!(last(&tree), "incomplete output_limit");
    tree.limits.answer = Fact::Scan.max_output();
    for i in 0..2001 {
        tree.file(format!("/e/{i}"), 0o666, "");
    }
    let value = tree.scan(&[]);
    assert!(value.ends_with("\ncomplete"));
    assert!(value.contains("\ncount world_writable 2011\n"));
    let printed = value.lines().filter(|l| l.starts_with("world_writable "));
    assert_eq!(printed.count(), 2000);

    // A path that is too long, and names that take too much memory.
    tree.limits.path = 14;
    assert_eq!(last(&tree), "incomplete unreadable");
    tree.limits.path = 4095;
    tree.limits.waiting = 200;
    let lines = tree.lines(&[]);
    assert!(lines.iter().any(|l| l.starts_with("unread /")), "{lines:?}");
}

#[test]
fn a_folder_that_cannot_be_opened_is_unread() {
    let tree = Tree::new();
    tree.folder("/closed", 0o000);
    let is_root = fs::read_dir(tree.real("/closed")).is_ok();
    let want: &[&str] = if is_root {
        &["complete"]
    } else {
        &["unread /closed", "incomplete unreadable"]
    };
    let lines = tree.lines(&[]);
    // The tree can be removed again.
    tree.folder("/closed", 0o755);
    assert_eq!(lines, want);
}

/// A folder is read in parts, and the walk finds each name once.
#[test]
fn a_folder_in_parts_loses_no_name() {
    let mut tree = Tree::new();
    tree.limits.part = 3;
    for i in 0..10 {
        tree.file(format!("/d/{i}/a"), 0o666, "");
        tree.file(format!("/d/f{i}"), 0o666, "");
    }
    let mut lines = tree.lines(&[]);
    assert_eq!(lines.len(), 21);
    lines.sort();
    lines.dedup();
    assert_eq!(lines.len(), 21);
}

/// The fault: the files of a user push out a file that matters more.
#[test]
fn a_flood_leaves_room_for_the_other_lines() {
    for size in [1, 600] {
        let tree = Tree::new();
        tree.folder("/home/a", 0o755);
        tree.package("su", &["/z/su"]);
        tree.file("/z/su", 0o4755, "");
        let root = tree.uid;
        let value = tree.with(&[], |walk| {
            walk.find_homes();
            let long = "x".repeat(size);
            let meta = |mode: u32, uid| Meta::from_raw(0o100_000 | mode, uid, 0);
            for i in 0..3000 {
                let file = |name: &str| format!("/home/{long}{i}/{name}").into_bytes();
                walk.classify(&file("a"), &meta(0o4755, 7));
                walk.classify(&file(".bashrc"), &meta(0o666, 7));
            }
            walk.classify(b"/z/none", &meta(0o4755, root));
            walk.classify(b"/z/su", &meta(0o4755, root));
            walk.classify(b"/home/a/.rhosts", &meta(0o600, 7));
        });
        let has = |start: &str, end: &str| {
            let mut lines = value.lines();
            lines.any(|l| l.starts_with(start) && l.ends_with(end))
        };
        assert!(has("setuid ", " none unknown /z/none"), "{size}");
        assert!(has("setuid ", " su verified /z/su"), "{size}");
        assert!(has("home_file rhosts ", " /home/a/.rhosts"), "{size}");
        assert!(has("count setuid 3002", ""), "{size}");
    }
}

#[test]
fn an_excluded_path_is_not_opened() {
    let tree = Tree::new();
    for path in ["/srv/a", "/srv/data/a", "/srv/data-2/a"] {
        tree.file(path, 0o666, "");
    }
    tree.folder("/srv/data", 0o000);
    let start = format!("world_writable 0666 {ME} {ME}");
    let want = [
        format!("{start} /srv/a"),
        format!("{start} /srv/data-2/a"),
        "complete".into(),
    ];
    assert_eq!(tree.lines(&["/srv/data"]), want);
    tree.folder("/srv/data", 0o755);
}

/// The state of each setuid file, by its path.
fn states(tree: &Tree) -> Vec<String> {
    let lines = tree.lines(&[]).into_iter();
    let lines = lines.filter_map(|l| l.strip_prefix("setuid ").map(str::to_string));
    lines
        .map(|l| l.splitn(4, ' ').last().unwrap().to_string())
        .collect()
}

fn verify(tree: &mut Tree, package: &str, answer: Within) {
    let words = format!("dpkg --verify {package}");
    tree.programs.insert(words, answer);
}

/// The fault: a file that nobody compared shows as unchanged.
#[test]
fn only_a_compared_file_is_verified() {
    let mut tree = Tree::new();
    tree.link("/bin", "usr/bin");
    let (all, others) = (
        ["same", "changed", "no-sum", "failed", "gone"],
        ["left", "stopped"],
    );
    for name in all.iter().chain(&others) {
        let path = format!("/usr/bin/{name}");
        tree.file(&path, 0o4755, "");
        match *name {
            "no-sum" => tree.package_without_sums(name, &[&path]),
            // An older release lists the file in `/bin`.
            "same" | "changed" => tree.package(name, &[&path[4..]]),
            _ => tree.package(name, &[&path]),
        }
    }
    verify(&mut tree, "changed", ended(0, "??5??????   /bin/changed\n"));
    verify(&mut tree, "failed", ended(1, ""));
    verify(
        &mut tree,
        "gone",
        ended(0, "missing     /usr/bin/gone (No access)\n"),
    );
    verify(&mut tree, "stopped", Within::Stopped);
    let want = [
        "changed modified /usr/bin/changed",
        "failed unknown /usr/bin/failed",
        "gone unknown /usr/bin/gone",
        "left verified /usr/bin/left",
        "no-sum unknown /usr/bin/no-sum",
        "same verified /usr/bin/same",
        "stopped unknown /usr/bin/stopped",
    ];
    assert_eq!(states(&tree), want);
    // A program that did not end is not started again.
    verify(&mut tree, "left", Within::Left);
    tree.ran.borrow_mut().clear();
    let states = states(&tree);
    assert_eq!(states[5], "same unknown /usr/bin/same");
    let ran = tree.ran.borrow();
    assert_eq!(ran.last().unwrap(), "dpkg --verify left", "{ran:?}");
}

#[test]
fn the_package_after_the_last_one_is_unknown() {
    let tree = Tree::new();
    for i in 100..165 {
        let path = format!("/a/{i}");
        tree.file(&path, 0o4755, "");
        tree.package(&format!("p{i}"), &[&path]);
    }
    let states = states(&tree);
    assert_eq!(states[63], "p163 verified /a/163");
    assert_eq!(states[64], "p164 unknown /a/164");
    assert_eq!(tree.ran.borrow().len(), 64);
}

/// The fault: a file list that nobody read makes the files of its package files of no package, or a slow
/// read of the lists takes the time of the caller.
#[test]
fn a_file_list_that_cannot_be_read_ends_the_scan() {
    let mut tree = Tree::new();
    for i in 0..60 {
        tree.package(&format!("p{i}"), &["/a"]);
    }
    let fails = |tree: &Tree| tree.result(&[], |walk| walk.all()).is_err();
    assert!(!fails(&tree));
    let lists = std::mem::replace(&mut tree.limits.lists, 100);
    assert!(fails(&tree));
    tree.limits.lists = lists;
    tree.file("/var/lib/dpkg/info/p9.list", 0o644, "a\n");
    assert!(fails(&tree));
    // The time ends before the last list.
    tree.limits.time = Duration::from_secs(50);
    tree.tick = Duration::from_secs(1);
    assert_eq!(tree.lines(&[]), ["incomplete deadline"]);
}

#[test]
fn a_diverted_file_is_never_verified() {
    let mut tree = Tree::new();
    for path in ["/a/x", "/a/x.real", "/a/y", "/a/y.real", "/a/z"] {
        tree.file(path, 0o4755, "");
    }
    tree.package("old", &["/a/x", "/a/y", "/a/z"]);
    tree.package("new", &["/a/y"]);
    let diversions = "/a/x\n/a/x.real\n:\n/a/y\n/a/y.real\nnew\n";
    tree.file("/var/lib/dpkg/diversions", 0o644, diversions);
    let want = [
        "none unknown /a/x",
        "old unknown /a/x.real",
        "new unknown /a/y",
        "old unknown /a/y.real",
        "old verified /a/z",
    ];
    assert_eq!(states(&tree), want);
    verify(&mut tree, "new", ended(0, "??5??????   /a/y\n"));
    verify(&mut tree, "old", ended(0, "??5??????   /a/y.real\n"));
    let changed = states(&tree);
    assert_eq!(changed[1], want[1]);
    assert_eq!(changed[2], "new modified /a/y");
    assert_eq!(changed[3], "old modified /a/y.real");
    // One diversion under both names of a merged `/usr`.
    tree.link("/bin", "usr/bin");
    tree.file("/usr/bin/w.real", 0o4755, "");
    tree.package("first", &["/bin/w"]);
    let twice = "/bin/w\n/bin/w.real\nnew\n/usr/bin/w\n/usr/bin/w.real\nnew\n";
    tree.file("/var/lib/dpkg/diversions", 0o644, twice);
    let merged = states(&tree);
    assert_eq!(merged[5], "first unknown /usr/bin/w.real");
    // One diversion names the file in `/bin`, and two diversions of one file do not agree.
    tree.file("/usr/bin/v", 0o4755, "");
    tree.file("/usr/bin/v.real", 0o4755, "");
    tree.package("second", &["/bin/v", "/bin/w.real"]);
    tree.package("third", &["/bin/v"]);
    let odd =
        "/bin/v\n/bin/v.real\nsecond\n/bin/q\n/bin/w.real\n:\n/usr/bin/p\n/usr/bin/w.real\n:\n";
    tree.file("/var/lib/dpkg/diversions", 0o644, odd);
    let odd = states(&tree);
    assert_eq!(odd[5], "second unknown /usr/bin/v");
    assert_eq!(odd[6], "third unknown /usr/bin/v.real");
    assert_eq!(odd[7], "none unknown /usr/bin/w.real");
    // Nobody knows the diversions: nothing is compared.
    tree.file("/var/lib/dpkg/diversions", 0o644, "/a/x\n");
    let unknown = states(&tree);
    assert!(
        unknown.iter().all(|s| s.contains(" unknown ")),
        "{unknown:?}"
    );
    assert_eq!(unknown[4], "old unknown /a/z");
}

/// The fault: `dpkg` opens a file behind the path guard for the helper.
#[test]
fn dpkg_does_not_start_for_a_package_behind_the_guard() {
    let mut tree = Tree::new();
    tree.file("/usr/bin/su", 0o4755, "");
    tree.package("su", &["/usr/bin/su", "/usr/share/su/data"]);
    tree.folder("/usr/share", 0o755);
    tree.link("/usr/share/su", "/auto/su");
    assert_eq!(states(&tree), ["su verified /usr/bin/su"]);
    tree.mount("2 1 0:9 / /auto rw - autofs");
    tree.ran.borrow_mut().clear();
    assert_eq!(states(&tree), ["su unknown /usr/bin/su"]);
    assert_eq!(*tree.ran.borrow(), Vec::<String>::new());

    // The new place of a diverted file, and a link with no end.
    let mut tree = Tree::new();
    tree.file("/su", 0o4755, "");
    tree.package("su", &["/su", "/data"]);
    tree.file("/var/lib/dpkg/diversions", 0o644, "/data\n/auto/data\n:\n");
    assert_eq!(states(&tree), ["su verified /su"]);
    tree.mount("2 1 0:9 / /auto rw - autofs");
    assert_eq!(states(&tree), ["su unknown /su"]);
    // Two diversions of one file on a merged `/usr`: the first one leads behind the guard.
    tree.link("/bin", "usr/bin");
    tree.folder("/usr/bin", 0o755);
    tree.package("su", &["/su", "/bin/x"]);
    let twice = "/bin/x\n/auto/x\n:\n/usr/bin/x\n/usr/bin/x.real\n:\n";
    tree.file("/var/lib/dpkg/diversions", 0o644, twice);
    tree.ran.borrow_mut().clear();
    assert_eq!(states(&tree), ["su unknown /su"]);
    assert_eq!(*tree.ran.borrow(), Vec::<String>::new());
    let tree = Tree::new();
    tree.file("/su", 0o4755, "");
    tree.package("su", &["/su", "/data"]);
    tree.link("/data", "data");
    assert_eq!(states(&tree), ["su unknown /su"]);
}

#[test]
fn an_id_is_unowned_only_when_every_source_was_asked() {
    let classify = |tree: &Tree, files: &[(&str, u32, u32)]| {
        let value = tree.with(&[], |walk| {
            for (path, uid, gid) in files {
                walk.classify(path.as_bytes(), &Meta::from_raw(0o100_600, *uid, *gid));
            }
        });
        lines(&value)
    };
    let mut tree = Tree::new();
    tree.programs
        .insert("getent passwd 8".into(), ended(0, "eight:x:8:8::/:/bin/sh"));
    tree.programs
        .insert("getent group 9".into(), Within::Stopped);
    let files = [
        ("/known", 7, 0),
        ("/named", 8, 0),
        ("/unknown", 9, 0),
        ("/silent", 0, 9),
        ("/both", 9, 9),
    ];
    let want = [
        "unowned 9 0 /unknown",
        "unowned 9 9 /both",
        "unresolved 0 9 /silent",
        "complete",
    ];
    assert_eq!(classify(&tree, &files), want);
    // Each id is asked once.
    assert_eq!(tree.ran.borrow().len(), 3);

    for nsswitch in [
        "passwd: files ldap\ngroup: files\n",
        "group: files\n",
        "passwd: files [x\ngroup: files\n",
    ] {
        tree.file("/etc/nsswitch.conf", 0o644, nsswitch);
        let want = ["unresolved 9 0 /a", "complete"];
        assert_eq!(classify(&tree, &[("/a", 9, 0)]), want, "{nsswitch}");
    }
    let compat = "passwd: compat\ngroup: compat\n";
    tree.file("/etc/nsswitch.conf", 0o644, compat);
    assert_eq!(classify(&tree, &[("/a", 9, 0)])[0], "unowned 9 0 /a");
    let passwd = fs::read_to_string(tree.real("/etc/passwd")).unwrap();
    tree.file("/etc/passwd", 0o644, &(passwd + "+::::::\n"));
    assert_eq!(classify(&tree, &[("/a", 9, 0)])[0], "unresolved 9 0 /a");
}

#[test]
fn a_dynamic_user_is_unowned_only_outside_its_folders() {
    let tree = Tree::new();
    let value = tree.with(&[], |walk| {
        for path in ["/var/lib/private/a", "/var/lib/privates", "/a"] {
            for id in [61_183, 61_184, 65_519, 65_520] {
                let path = format!("{path}/{id}");
                walk.classify(path.as_bytes(), &Meta::from_raw(0o100_600, id, 0));
            }
        }
    });
    let lines = lines(&value);
    assert_eq!(lines.len(), 2 + 4 + 4 + 1, "{lines:?}");
    assert_eq!(lines[0], "unowned 61183 0 /var/lib/private/a/61183");
    assert_eq!(lines[1], "unowned 65520 0 /var/lib/private/a/65520");
}

#[test]
fn the_questions_to_getent_have_an_end() {
    let ask = |tree: &Tree, ids: std::ops::Range<u32>| {
        let value = tree.with(&[], |walk| {
            for id in ids {
                walk.classify(b"/a", &Meta::from_raw(0o100_600, id, 0));
            }
        });
        lines(&value)
    };
    let tree = Tree::new();
    let first = 4_000_000_000;
    let lines = ask(&tree, first..first + 257);
    assert_eq!(lines[255], format!("unowned {} 0 /a", first + 255));
    assert_eq!(lines[256], format!("unresolved {} 0 /a", first + 256));
    // Three questions of 10 seconds with no answer, and then no more.
    let mut tree = Tree::new();
    tree.run_time = Duration::from_secs(60);
    for id in first..first + 9 {
        let words = format!("getent passwd {id}");
        tree.programs.insert(words, Within::Stopped);
    }
    assert_eq!(ask(&tree, first..first + 9).len(), 10);
    assert_eq!(tree.ran.borrow().len(), 3);
}
