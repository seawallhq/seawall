//! The readers of `/proc`. An error of a source never becomes an empty answer: it is either the end
//! of the process or a trouble that makes the look not complete.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// `ESRCH`: the process of an open file below `/proc` has ended.
const NO_SUCH_PROCESS: i32 = 3;

/// Whether an error of a source means that its process or thread is gone.
fn gone(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound || error.raw_os_error() == Some(NO_SUCH_PROCESS)
}

/// Why a read gave no answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fail {
    /// The process or the thread has ended.
    Ended,
    /// The source and its error. The look is not complete.
    Trouble(String),
}

/// One thread. The first thread of a process has the number of the process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Task {
    pub pid: u32,
    pub tid: u32,
}

impl Task {
    pub fn first(pid: u32) -> Self {
        Self { pid, tid: pid }
    }

    pub fn is_first(self) -> bool {
        self.pid == self.tid
    }
}

/// The folder `/proc`, or a made-up one in a test.
#[derive(Debug, Clone)]
pub struct Proc {
    root: PathBuf,
}

impl Proc {
    pub fn at(root: &Path) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn path(&self, task: Task) -> PathBuf {
        let process = self.root.join(task.pid.to_string());
        if task.is_first() {
            process
        } else {
            process.join("task").join(task.tid.to_string())
        }
    }

    /// Whether a thread has ended. One that has ended can keep its number until its parent collects
    /// it, and then its files give other errors than those of a missing one. The first thread stands
    /// for its process, which has ended only when no other thread runs.
    pub fn ended(&self, task: Task) -> bool {
        match fs::read(self.path(task).join("status")) {
            Ok(text) => {
                let text = String::from_utf8_lossy(&text);
                let state = field(&text, "State").unwrap_or_default();
                state.starts_with(['Z', 'X']) && !(task.is_first() && self.runs_on(task))
            }
            Err(e) => gone(&e),
        }
    }

    /// Whether a process has a thread besides its first one. The kernel takes each other thread off
    /// this list when it ends. A list that cannot be read counts as one with such a thread.
    fn runs_on(&self, first: Task) -> bool {
        let own = first.tid.to_string();
        match fs::read_dir(self.path(first).join("task")) {
            Ok(mut threads) => threads.any(|thread| match thread {
                Ok(thread) => thread.file_name() != own.as_str(),
                Err(e) => !gone(&e),
            }),
            Err(e) => !gone(&e),
        }
    }

    /// What an error of a source of this thread means.
    pub fn fail(&self, task: Task, source: &str, error: &io::Error) -> Fail {
        if self.ended(task) {
            Fail::Ended
        } else {
            Fail::Trouble(format!(
                "{}: {error}",
                self.path(task).join(source).display()
            ))
        }
    }

    pub fn read(&self, task: Task, source: &str) -> Result<String, Fail> {
        match fs::read(self.path(task).join(source)) {
            Ok(bytes) => Ok(String::from_utf8_lossy(&bytes).into_owned()),
            Err(e) => Err(self.fail(task, source, &e)),
        }
    }

    pub fn link(&self, task: Task, source: &str) -> Result<String, Fail> {
        match fs::read_link(self.path(task).join(source)) {
            Ok(goal) => Ok(goal.to_string_lossy().into_owned()),
            Err(e) => Err(self.fail(task, source, &e)),
        }
    }

    /// The names in a folder of this thread.
    pub fn names(&self, task: Task, source: &str) -> Result<Vec<String>, Fail> {
        let names = || -> io::Result<Vec<String>> {
            fs::read_dir(self.path(task).join(source))?
                .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
                .collect()
        };
        names().map_err(|e| self.fail(task, source, &e))
    }

    /// Reads a source with its reader. A text that the reader does not know is a trouble.
    pub fn parsed<T>(
        &self,
        task: Task,
        source: &str,
        reader: impl Fn(&str) -> Result<T, String>,
    ) -> Result<T, Fail> {
        let text = self.read(task, source)?;
        reader(&text).map_err(|e| {
            // A process that ends during the read can leave a short text.
            self.fail(task, source, &io::Error::other(e))
        })
    }

    /// The status of a thread that runs. When only the first thread of a process has ended, its
    /// files no longer show what the other threads have, so the look is not complete.
    pub fn status(&self, task: Task) -> Result<Status, Fail> {
        let status = self.parsed(task, "status", status)?;
        if status.ended {
            let error = "the first thread has ended, and another one still runs";
            return Err(self.fail(task, "status", &io::Error::other(error)));
        }
        Ok(status)
    }

    /// The control group of a process, as one path for each hierarchy.
    pub fn groups(&self, task: Task) -> Result<Vec<String>, Fail> {
        self.parsed(task, "cgroup", |text| {
            text.lines()
                .map(|line| match line.splitn(3, ':').nth(2) {
                    Some(path) => Ok(path.to_string()),
                    None => Err(format!("unknown line {line:?}")),
                })
                .collect()
        })
    }

    /// The tables of sockets in the network of a process, by name. A kernel can lack some of them.
    pub fn tables(&self, task: Task) -> Result<BTreeMap<&'static str, String>, Fail> {
        let mut tables = BTreeMap::new();
        for (name, _) in TABLES {
            let source = format!("net/{name}");
            match fs::read(self.path(task).join(&source)) {
                Ok(bytes) => {
                    tables.insert(name, String::from_utf8_lossy(&bytes).into_owned());
                }
                Err(e) => match self.fail(task, &source, &e) {
                    Fail::Trouble(_)
                        if e.kind() == io::ErrorKind::NotFound && !ALWAYS.contains(&name) => {}
                    fail => return Err(fail),
                },
            }
        }
        Ok(tables)
    }
}

/// Each table below `/proc/<pid>/net` with the column of the socket's number.
const TABLES: [(&str, usize); 13] = [
    ("unix", 6),
    ("tcp", 9),
    ("tcp6", 9),
    ("udp", 9),
    ("udp6", 9),
    ("udplite", 9),
    ("udplite6", 9),
    ("raw", 9),
    ("raw6", 9),
    ("icmp", 9),
    ("icmp6", 9),
    ("packet", 8),
    ("netlink", 9),
];

/// The tables that every kernel has.
const ALWAYS: [&str; 4] = ["unix", "tcp", "udp", "netlink"];

/// Whether a kind of socket has a table, so that a list can name it.
pub fn known_socket(kind: &str) -> bool {
    TABLES.iter().any(|(name, _)| *name == kind)
}

/// The value of a line `Name:<blanks>value`.
fn field<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let mut lines = text.lines();
    lines.find_map(|l| Some(l.strip_prefix(name)?.strip_prefix(':')?.trim()))
}

/// The accounts and rights of a thread.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Status {
    pub name: String,
    pub parent: u32,
    /// Real, effective, saved and file system account.
    pub uids: [u32; 4],
    pub gids: [u32; 4],
    pub groups: Vec<u32>,
    pub permitted: u64,
    pub limit: u64,
    /// `1` when the thread may not gain rights.
    pub no_gain: String,
    /// `2` when the thread has a filter of calls.
    pub filter: String,
    /// Whether the thread has memory of its own. A thread of the kernel has none.
    pub memory: bool,
    pub ended: bool,
}

impl Status {
    pub fn uid(&self) -> u32 {
        self.uids[0]
    }

    pub fn gid(&self) -> u32 {
        self.gids[0]
    }

    pub fn has(&self, right: &str) -> bool {
        rights(self.permitted).iter().any(|r| r == right)
    }

    /// Whether the kernel lets a process with this status send a signal to the other one.
    pub fn may_signal(&self, other: &Self) -> bool {
        let [real, effective, ..] = self.uids;
        let [its_real, _, its_saved, _] = other.uids;
        self.has("kill")
            || [real, effective]
                .iter()
                .any(|u| [its_real, its_saved].contains(u))
    }
}

pub fn status(text: &str) -> Result<Status, String> {
    let get = |name: &str| field(text, name).ok_or_else(|| format!("no line {name}"));
    let four = |name: &str| -> Result<[u32; 4], String> {
        let numbers: Result<Vec<u32>, _> = get(name)?.split_whitespace().map(str::parse).collect();
        numbers
            .ok()
            .and_then(|n| n.try_into().ok())
            .ok_or_else(|| format!("unknown line {name}"))
    };
    let mask = |name: &str| {
        u64::from_str_radix(get(name)?, 16).map_err(|e| format!("unknown line {name}: {e}"))
    };
    let groups: Result<Vec<u32>, _> = get("Groups")?.split_whitespace().map(str::parse).collect();
    Ok(Status {
        name: get("Name")?.to_string(),
        parent: get("PPid")?.parse().map_err(|e| format!("PPid: {e}"))?,
        uids: four("Uid")?,
        gids: four("Gid")?,
        groups: groups.map_err(|e| format!("Groups: {e}"))?,
        permitted: mask("CapPrm")?,
        limit: mask("CapBnd")?,
        no_gain: field(text, "NoNewPrivs").unwrap_or_default().to_string(),
        filter: field(text, "Seccomp").unwrap_or_default().to_string(),
        memory: field(text, "VmSize").is_some(),
        ended: get("State")?.starts_with(['Z', 'X']),
    })
}

/// The names of the rights of Linux, in the order of their numbers.
const RIGHTS: [&str; 41] = [
    "chown",
    "dac_override",
    "dac_read_search",
    "fowner",
    "fsetid",
    "kill",
    "setgid",
    "setuid",
    "setpcap",
    "linux_immutable",
    "net_bind_service",
    "net_broadcast",
    "net_admin",
    "net_raw",
    "ipc_lock",
    "ipc_owner",
    "sys_module",
    "sys_rawio",
    "sys_chroot",
    "sys_ptrace",
    "sys_pacct",
    "sys_admin",
    "sys_boot",
    "sys_nice",
    "sys_resource",
    "sys_time",
    "sys_tty_config",
    "mknod",
    "lease",
    "audit_write",
    "audit_control",
    "setfcap",
    "mac_override",
    "mac_admin",
    "syslog",
    "wake_alarm",
    "block_suspend",
    "audit_read",
    "perfmon",
    "bpf",
    "checkpoint_restore",
];

/// The names of the rights in a mask. A right that this program does not know has its number.
pub fn rights(mask: u64) -> Vec<String> {
    (0..64)
        .filter(|i| mask >> i & 1 == 1)
        .map(|i| match RIGHTS.get(i) {
            Some(name) => (*name).to_string(),
            None => format!("right {i}"),
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mount {
    pub id: u64,
    /// As the process sees it, from its own root folder.
    pub point: String,
    pub kind: String,
    pub writable: bool,
    pub programs: bool,
    /// Whether a program there may change its account.
    pub suid: bool,
    pub devices: bool,
}

/// Puts back the bytes that the kernel writes as `\` and three octal digits.
fn unescape(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let octal = bytes.get(at + 1..at + 4).filter(|_| bytes[at] == b'\\');
        let byte = octal
            .and_then(|o| std::str::from_utf8(o).ok())
            .and_then(|o| u8::from_str_radix(o, 8).ok());
        if let Some(byte) = byte {
            out.push(byte);
            at += 4;
        } else {
            out.push(bytes[at]);
            at += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Reads `/proc/<pid>/mountinfo`.
pub fn mounts(text: &str) -> Result<Vec<Mount>, String> {
    let line = |line: &str| -> Option<Mount> {
        let (left, right) = line.split_once(" - ")?;
        let left: Vec<&str> = left.split(' ').collect();
        let right: Vec<&str> = right.split(' ').collect();
        let point = left.get(4).filter(|p| p.starts_with('/'))?;
        let own: Vec<&str> = left.get(5)?.split(',').collect();
        let disk: Vec<&str> = right.get(2)?.split(',').collect();
        Some(Mount {
            id: left.first()?.parse().ok()?,
            point: unescape(point),
            kind: (*right.first()?).to_string(),
            writable: own.contains(&"rw") && disk.contains(&"rw"),
            programs: !own.contains(&"noexec"),
            suid: !own.contains(&"nosuid"),
            devices: !own.contains(&"nodev"),
        })
    };
    let mounts: Result<Vec<_>, _> = text
        .lines()
        .map(|l| line(l).ok_or_else(|| format!("unknown line {l:?}")))
        .collect();
    mounts.and_then(|m| {
        if m.is_empty() {
            Err("no mount".to_string())
        } else {
            Ok(m)
        }
    })
}

/// Of two mounts on one folder, only the last one is in view.
pub fn in_view(mounts: &[Mount]) -> Vec<Mount> {
    let last: BTreeMap<&str, &Mount> = mounts.iter().map(|m| (m.point.as_str(), m)).collect();
    last.into_values().cloned().collect()
}

fn columns(line: &str, least: usize) -> Result<Vec<&str>, String> {
    let columns: Vec<&str> = line.split_whitespace().collect();
    if columns.len() < least {
        return Err(format!("unknown line {line:?}"));
    }
    Ok(columns)
}

/// The kind of each socket, by its number.
pub fn sockets(tables: &BTreeMap<&str, String>) -> Result<BTreeMap<String, String>, String> {
    let mut kinds = BTreeMap::new();
    for (name, column) in TABLES {
        let text = tables.get(name).map(String::as_str).unwrap_or_default();
        for line in text.lines().skip(1) {
            let columns = columns(line, column + 1).map_err(|e| format!("net/{name}: {e}"))?;
            kinds.insert(columns[column].to_string(), name.to_string());
        }
    }
    Ok(kinds)
}

/// The open ports, such as `tcp 80`, of every process in this network.
pub fn ports(tables: &BTreeMap<&str, String>) -> Result<BTreeSet<String>, String> {
    let mut ports = BTreeSet::new();
    for name in [
        "tcp", "tcp6", "udp", "udp6", "udplite", "udplite6", "raw", "raw6",
    ] {
        let text = tables.get(name).map(String::as_str).unwrap_or_default();
        for line in text.lines().skip(1) {
            let unknown = || format!("net/{name}: unknown line {line:?}");
            let columns = columns(line, 4).map_err(|_| unknown())?;
            // 0A: a listening TCP socket. 07: any other socket without a connection.
            let open = columns[3] == "0A" || (columns[3] == "07" && !name.starts_with("tcp"));
            let port = columns[1].rsplit_once(':').ok_or_else(unknown)?.1;
            let port = u16::from_str_radix(port, 16).map_err(|_| unknown())?;
            if open {
                ports.insert(format!("{} {port}", name.trim_end_matches('6')));
            }
        }
    }
    Ok(ports)
}

/// The names of sockets that have no path, and how many ends of connections have such a name.
/// Nobody can connect to those.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Names {
    pub reachable: BTreeSet<String>,
    pub connections: usize,
}

/// A socket that waits for connections: `__SO_ACCEPTCON`.
const LISTENS: u32 = 0x10000;

pub fn names(unix: &str) -> Result<Names, String> {
    let mut names = Names::default();
    for line in unix.lines().skip(1) {
        let unknown = || format!("net/unix: unknown line {line:?}");
        let columns = columns(line, 7).map_err(|_| unknown())?;
        let flags = u32::from_str_radix(columns[3], 16).map_err(|_| unknown())?;
        // The name can hold blanks, so it is the rest of the line after the number of the socket.
        let mut name = line;
        for _ in 0..7 {
            name = name.trim_start();
            name = name
                .split_once(char::is_whitespace)
                .map_or("", |(_, rest)| rest);
        }
        if !name.starts_with('@') {
            continue;
        }
        if columns[4] == "0002" {
            names.reachable.insert(format!("{name} (datagram)"));
        } else if flags & LISTENS != 0 {
            names.reachable.insert(format!("{name} (listening)"));
        } else {
            names.connections += 1;
        }
    }
    Ok(names)
}

/// One line of `/proc/<pid>/maps`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapping {
    pub start: u64,
    pub end: u64,
    pub writable: bool,
    pub shared: bool,
    /// Major and minor number of the device.
    pub device: (u32, u32),
    /// Empty for memory without a name.
    pub name: String,
}

pub fn maps(text: &str) -> Result<Vec<Mapping>, String> {
    let line = |line: &str| -> Option<Mapping> {
        let mut parts = line.splitn(6, ' ');
        let (start, end) = parts.next()?.split_once('-')?;
        let marks = parts.next().filter(|m| m.len() == 4)?.as_bytes();
        let _offset = parts.next()?;
        let (major, minor) = parts.next()?.split_once(':')?;
        let _number: u64 = parts.next()?.parse().ok()?;
        Some(Mapping {
            start: u64::from_str_radix(start, 16).ok()?,
            end: u64::from_str_radix(end, 16).ok()?,
            writable: marks[1] == b'w',
            shared: marks[3] == b's',
            device: (
                u32::from_str_radix(major, 16).ok()?,
                u32::from_str_radix(minor, 16).ok()?,
            ),
            name: parts.next().unwrap_or_default().trim_start().to_string(),
        })
    };
    text.lines()
        .map(|l| line(l).ok_or_else(|| format!("unknown line {l:?}")))
        .collect()
}

/// How a file is open, from `/proc/<pid>/fdinfo/<n>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    pub read: bool,
    pub write: bool,
    /// The number of the mount. Empty when the line is missing.
    pub mount: Option<u64>,
}

pub fn fdinfo(text: &str) -> Result<Opened, String> {
    let flags = field(text, "flags").ok_or("no line flags")?;
    let flags = u32::from_str_radix(flags, 8).map_err(|e| format!("flags: {e}"))?;
    let (read, write) = match flags & 3 {
        0 => (true, false),
        1 => (false, true),
        _ => (true, true),
    };
    let mount = field(text, "mnt_id").map(str::parse).transpose();
    Ok(Opened {
        read,
        write,
        mount: mount.map_err(|e| format!("mnt_id: {e}"))?,
    })
}

/// The names of `/etc/passwd` or `/etc/group`, by number.
pub fn accounts(text: &str) -> BTreeMap<u32, String> {
    let line = |line: &str| {
        let mut parts = line.split(':');
        let name = parts.next()?.to_string();
        Some((parts.nth(1)?.parse().ok()?, name))
    };
    // The first line of a number counts, as in the C library.
    let mut names = BTreeMap::new();
    for (number, name) in text.lines().filter_map(line) {
        names.entry(number).or_insert(name);
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::testing::{Tree, status_text};

    fn trouble<T: std::fmt::Debug>(result: Result<T, Fail>, source: &str) {
        match result {
            Err(Fail::Trouble(e)) => assert!(e.contains(source), "{e}"),
            other => panic!("{source}: {other:?}"),
        }
    }

    #[test]
    fn an_unreadable_source_is_never_an_empty_one() {
        let tree = Tree::new("sources");
        let task = Task::first(7);
        tree.write("7/status", &status_text("a", 0, 0));
        for table in ALWAYS {
            tree.write(&format!("7/net/{table}"), "head\n");
        }
        let proc = tree.proc();
        // This kernel lacks the other tables, such as `udplite`.
        assert_eq!(proc.tables(task).unwrap().len(), ALWAYS.len());
        tree.unreadable("7/net/udplite");
        trouble(proc.tables(task), "7/net/udplite");
        fs::remove_dir(tree.path("7/net/udplite")).unwrap();
        tree.unreadable("7/net/unix");
        trouble(proc.tables(task), "7/net/unix");
        // Missing, although the process runs.
        fs::remove_dir(tree.path("7/net/unix")).unwrap();
        trouble(proc.tables(task), "7/net/unix");
        tree.unreadable("7/mountinfo");
        trouble(proc.parsed(task, "mountinfo", mounts), "7/mountinfo");
        tree.write("7/maps", "no line of this file\n");
        trouble(proc.parsed(task, "maps", maps), "7/maps");
        // A process that has ended keeps its number until its parent collects it.
        let ended = status_text("a", 0, 0).replace("S (sleeping)", "Z (zombie)");
        tree.write("7/status", &ended);
        assert_eq!(proc.tables(task), Err(Fail::Ended));
        assert_eq!(proc.read(Task::first(8), "status"), Err(Fail::Ended));
    }

    #[test]
    fn a_line_keeps_its_blanks_and_escaped_bytes() {
        let text = "40 1 0:5 / /a\\040b\\134c rw,noexec - tmpfs none rw\n\
                    41 1 0:6 / /d rw,nosuid shared:1 - ext4 /dev/x ro\n\
                    42 1 0:7 / /d ro,nodev - ext4 /dev/y rw\n";
        let all = mounts(text).unwrap();
        assert_eq!(all[0].point, "/a b\\c");
        assert_eq!((all[0].writable, all[0].programs), (true, false));
        // The disk is read-only.
        assert_eq!((all[1].writable, all[1].programs), (false, true));
        assert_eq!(
            in_view(&all).iter().map(|m| m.id).collect::<Vec<_>>(),
            [40, 42]
        );

        let unix = "Num RefCount Protocol Flags Type St Inode Path\n\
                    0: 00000002 00000000 00010000 0001 01 11 @a  b\n\
                    0: 00000002 00000000 00000000 0002 01 12 @c\n\
                    0: 00000003 00000000 00000000 0001 03 13 @d\n\
                    0: 00000003 00000000 00000000 0001 03 14\n\
                    0: 00000002 00000000 00010000 0001 01 15 /run/e\n";
        let names = names(unix).unwrap();
        let reachable: Vec<_> = names.reachable.into_iter().collect();
        assert_eq!(reachable, ["@a  b (listening)", "@c (datagram)"]);
        assert_eq!(names.connections, 1);

        let line = "aaaa0000-aaaa1000 rw-s 00001000 08:1f 55     /a b (deleted)\n";
        let mapping = &maps(line).unwrap()[0];
        assert_eq!(mapping.name, "/a b (deleted)");
        assert_eq!(mapping.device, (8, 31));
        assert!(mapping.shared && mapping.writable);
    }

    #[test]
    fn only_open_ports_are_in_reach() {
        let line = |port: &str, state: &str| {
            format!("0: 0100007F:{port} 00000000:0000 {state} 0:0 0:0 0 0 0 9\n")
        };
        let tcp = format!("head\n{}{}", line("0050", "0A"), line("0051", "01"));
        let udp6 = format!("head\n{}{}", line("0035", "07"), line("0036", "01"));
        let tables = BTreeMap::from([("tcp", tcp), ("udp6", udp6)]);
        let open: Vec<_> = ports(&tables).unwrap().into_iter().collect();
        assert_eq!(open, ["tcp 80", "udp 53"]);
        assert_eq!(sockets(&tables).unwrap()["9"], "udp6");
    }

    #[test]
    fn a_signal_needs_the_right_or_an_equal_account() {
        let with = |uids: [u32; 4], rights: u64| Status {
            uids,
            permitted: rights,
            ..Status::default()
        };
        let other = with([1, 2, 3, 4], 0);
        // The real and the effective account count against the real and the saved one of the other.
        for (who, may) in [
            (with([9; 4], 1 << 5), true),
            (with([1, 9, 9, 9], 0), true),
            (with([9, 1, 9, 9], 0), true),
            (with([3, 9, 9, 9], 0), true),
            (with([9, 3, 9, 9], 0), true),
            (with([2, 4, 1, 3], 1 << 6), false),
        ] {
            assert_eq!(who.may_signal(&other), may, "{who:?}");
        }
    }
}
