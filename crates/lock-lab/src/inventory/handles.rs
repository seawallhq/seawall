//! Open files and mapped files, and the question whether an account could open the same file, in the
//! same way, by itself. If it could, the open file gives nothing new.

use std::collections::BTreeMap;
use std::io;
use std::os::unix::fs::MetadataExt;

use serde::{Deserialize, Serialize};

use super::proc::{self, Fail, Proc, Status, Task};
use super::sys;

/// The end of the name of a file that has been deleted.
const DELETED: &str = " (deleted)";

const TYPE: u32 = 0o170_000;
const FOLDER: u32 = 0o040_000;
const REGULAR: u32 = 0o100_000;

/// One open or mapped file. Two open files that differ in nothing here count once.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct OpenFile {
    pub path: String,
    pub read: bool,
    pub write: bool,
    pub device: u64,
    pub number: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// Whether it was opened through a mount that the main process of the service has. Path, device
    /// and number can be equal while an open folder leads past the lock.
    pub own_mount: bool,
    pub mapped: bool,
}

impl OpenFile {
    /// The text that the reviewed list compares.
    pub fn text(&self) -> String {
        let how = match (self.read, self.write) {
            (true, false) => "read",
            (false, true) => "write",
            _ => "read and write",
        };
        format!("{} (open to {how})", self.path)
    }
}

/// Where an open file was seen, to look again whether it is still open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Holder {
    File(Task, String),
    Mapping(Task, String),
}

#[derive(Debug, Default)]
pub struct Handles {
    pub files: BTreeMap<OpenFile, Vec<Holder>>,
    /// Those without a path, by type and count.
    pub other: BTreeMap<String, usize>,
    /// Shared memory without a file, which is printed only.
    pub memory: BTreeMap<String, usize>,
}

/// What an error means while an open file is read: only "no such file" means that it was closed.
fn closed(proc: &Proc, task: Task, source: &str, error: &io::Error) -> Result<(), Fail> {
    if error.kind() == io::ErrorKind::NotFound {
        return Ok(());
    }
    Err(proc.fail(task, source, error))
}

/// `pipe:[123]` is a `pipe`. The number says nothing.
fn without_number(goal: &str) -> &str {
    let inner = goal.strip_suffix(']').unwrap_or(goal);
    let name = inner.trim_end_matches(|c: char| c.is_ascii_digit());
    if name.len() == inner.len() {
        return goal;
    }
    let name = name.strip_suffix('[').unwrap_or(name);
    name.strip_suffix(':').unwrap_or(name)
}

/// What became of an open file whose holders of before no longer have it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Found {
    /// Open in the same way, at another number or in another process.
    Same,
    /// Open in another way or under another name, so the answers of the look may not fit it.
    Changed,
    Closed,
}

impl Handles {
    /// Looks for a file of an earlier read in this one.
    pub fn find(&self, file: &OpenFile) -> Found {
        let same = |f: &OpenFile| (f.device, f.number) == (file.device, file.number);
        if self.files.contains_key(file) {
            Found::Same
        } else if self.files.keys().any(same) {
            Found::Changed
        } else {
            Found::Closed
        }
    }

    fn file(&mut self, file: OpenFile, holder: Holder) {
        self.files.entry(file).or_default().push(holder);
    }

    /// Adds the open files of one thread. `mounts` are the numbers of the mounts of the main process.
    pub fn read_files(&mut self, proc: &Proc, task: Task, mounts: &[u64]) -> Result<(), Fail> {
        let mut open = Vec::new();
        for number in proc.names(task, "fd")? {
            let source = format!("fd/{number}");
            match std::fs::read_link(proc.path(task).join(&source)) {
                Ok(goal) => open.push((number, source, goal.to_string_lossy().into_owned())),
                Err(e) => closed(proc, task, &source, &e)?,
            }
        }
        // Read after the list of the open files, so that each socket that is still open is in it.
        let mut kinds = BTreeMap::new();
        if open.iter().any(|(_, _, goal)| goal.starts_with("socket:")) {
            kinds = proc::sockets(&proc.tables(task)?)
                .map_err(|e| proc.fail(task, "net", &io::Error::other(e)))?;
        }
        for (number, source, goal) in open {
            if goal.starts_with('/') {
                if let Some(file) = open_file(proc, task, &number, goal, mounts)? {
                    self.file(file, Holder::File(task, number));
                }
                continue;
            }
            let name = match goal.strip_prefix("socket:[") {
                Some(socket) => {
                    let socket = socket.trim_end_matches(']');
                    match kinds.get(socket) {
                        Some(kind) => format!("socket {kind}"),
                        None => match lone_socket(proc, task, &source, &goal)? {
                            Some(kind) => format!("socket {kind}"),
                            None => continue,
                        },
                    }
                }
                None => without_number(&goal).to_string(),
            };
            *self.other.entry(name).or_default() += 1;
        }
        Ok(())
    }

    /// Adds the shared, writable mappings of a process. `memory` is the kernel's own device for
    /// shared memory without a file.
    pub fn read_mappings(
        &mut self,
        proc: &Proc,
        task: Task,
        mounts: &[u64],
        memory: (u32, u32),
    ) -> Result<(), Fail> {
        for mapping in proc.parsed(task, "maps", proc::maps)? {
            if !(mapping.shared && mapping.writable) {
                continue;
            }
            match kind_of(&mapping, memory) {
                Mapped::Memory => {
                    *self.memory.entry(mapping.name.clone()).or_default() += 1;
                }
                Mapped::Handle => {
                    let name = without_number(&mapping.name).to_string();
                    *self.other.entry(name).or_default() += 1;
                }
                Mapped::File => {
                    let range = format!("{:x}-{:x}", mapping.start, mapping.end);
                    let source = format!("map_files/{range}");
                    let path = proc.path(task).join(&source);
                    // The link has the plain name. The line of `maps` changes some of its bytes.
                    let name = match std::fs::read_link(&path) {
                        Ok(goal) => goal.to_string_lossy().into_owned(),
                        Err(e) => {
                            closed(proc, task, &source, &e)?;
                            continue;
                        }
                    };
                    let (file, info) = match sys::without_opening(&path) {
                        Ok(both) => both,
                        Err(e) => {
                            closed(proc, task, &source, &e)?;
                            continue;
                        }
                    };
                    let info = proc::fdinfo(&info)
                        .map_err(|e| proc.fail(task, &source, &io::Error::other(e)))?;
                    let file = OpenFile {
                        path: name,
                        read: true,
                        write: true,
                        device: file.dev(),
                        number: file.ino(),
                        mode: file.mode(),
                        uid: file.uid(),
                        gid: file.gid(),
                        own_mount: info.mount.is_some_and(|m| mounts.contains(&m)),
                        mapped: true,
                    };
                    self.file(file, Holder::Mapping(task, range));
                }
            }
        }
        Ok(())
    }
}

/// What a shared, writable mapping is.
#[derive(Debug, PartialEq, Eq)]
enum Mapped {
    /// Shared memory without a file.
    Memory,
    /// Something without a path, such as the queues of `io_uring`.
    Handle,
    File,
}

fn kind_of(mapping: &proc::Mapping, memory: (u32, u32)) -> Mapped {
    let name = mapping.name.as_str();
    let number = name
        .strip_prefix("/SYSV")
        .and_then(|n| n.strip_suffix(DELETED))
        .is_some_and(|n| n.len() == 8 && n.bytes().all(|b| b.is_ascii_hexdigit()));
    // A real file can have such a name, but not on this device.
    if (name == "/dev/zero (deleted)" || number) && mapping.device == memory {
        Mapped::Memory
    } else if name.starts_with('/') {
        Mapped::File
    } else {
        Mapped::Handle
    }
}

/// Reads one open file with a path. Empty when it was closed meanwhile.
fn open_file(
    proc: &Proc,
    task: Task,
    number: &str,
    path: String,
    mounts: &[u64],
) -> Result<Option<OpenFile>, Fail> {
    let source = format!("fdinfo/{number}");
    let info = match std::fs::read_to_string(proc.path(task).join(&source)) {
        Ok(text) => {
            proc::fdinfo(&text).map_err(|e| proc.fail(task, &source, &io::Error::other(e)))?
        }
        Err(e) => return closed(proc, task, &source, &e).map(|()| None),
    };
    let source = format!("fd/{number}");
    match std::fs::metadata(proc.path(task).join(&source)) {
        Ok(file) => Ok(Some(OpenFile {
            path,
            read: info.read,
            write: info.write,
            device: file.dev(),
            number: file.ino(),
            mode: file.mode(),
            uid: file.uid(),
            gid: file.gid(),
            own_mount: info.mount.is_some_and(|m| mounts.contains(&m)),
            mapped: false,
        })),
        Err(e) => closed(proc, task, &source, &e).map(|()| None),
    }
}

/// The kind of a socket that is in no table: one without a connection yet, or whose other end has
/// just gone. The kernel tells its type. Empty when it was closed meanwhile.
fn lone_socket(proc: &Proc, task: Task, source: &str, goal: &str) -> Result<Option<String>, Fail> {
    let path = proc.path(task).join(source);
    match std::fs::read_link(&path) {
        Ok(now) if now.to_string_lossy() == goal => {}
        Ok(_) => return Ok(None),
        Err(e) => return closed(proc, task, source, &e).map(|()| None),
    }
    let kind = match sys::socket_protocol(&path) {
        Ok(name) => match name.as_str() {
            "UNIX-STREAM" => "unix".to_string(),
            "PING" => "icmp".to_string(),
            "PINGv6" => "icmp6".to_string(),
            name => name.to_lowercase().replace("v6", "6"),
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => String::new(),
    };
    // One that nobody knows stays an entry.
    Ok(Some(if proc::known_socket(&kind) {
        kind
    } else {
        "of an unknown kind".to_string()
    }))
}

/// Whether one of the holders still has the file open. Only "no such file" and the end of the
/// process mean that it has not.
pub fn still_open(proc: &Proc, file: &OpenFile, holders: &[Holder]) -> bool {
    holders.iter().any(|holder| {
        let (task, source) = match holder {
            Holder::File(task, number) => (*task, format!("fd/{number}")),
            Holder::Mapping(task, range) => (*task, format!("map_files/{range}")),
        };
        let path = proc.path(task).join(&source);
        let now = match holder {
            Holder::File(..) => std::fs::metadata(path),
            Holder::Mapping(..) => sys::without_opening(&path).map(|(file, _)| file),
        };
        match now {
            Ok(now) => (now.dev(), now.ino()) == (file.device, file.number),
            Err(e) => matches!(closed(proc, task, &source, &e), Err(Fail::Trouble(_))),
        }
    })
}

/// The questions about a name, asked as the account and inside the view. A refusal is an answer, and
/// any other error is not.
pub trait Ask {
    /// Device and number of a file. Empty when the account does not reach it.
    fn file(&self, path: &str) -> Result<Option<(u64, u64)>, String>;
    fn may(&self, path: &str, want: Want) -> Result<bool, String>;
    /// Whether the place is on a mount or a disk that is read-only.
    fn read_only(&self, path: &str) -> Result<bool, String>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Want {
    pub read: bool,
    pub write: bool,
    /// To enter a folder or to start a program.
    pub enter: bool,
}

/// Whether the account could open this file, in this way, by itself.
pub fn own_right(
    ask: &impl Ask,
    who: &Status,
    root: &str,
    file: &OpenFile,
) -> Result<bool, String> {
    // A device or a pipe is never "only its own right".
    if !file.own_mount || ![FOLDER, REGULAR].contains(&(file.mode & TYPE)) {
        return Ok(false);
    }
    let path = match root {
        "/" => file.path.as_str(),
        root => match file.path.strip_prefix(root) {
            Some(path) if path.starts_with('/') => path,
            _ => return Ok(false),
        },
    };
    let Some(gone) = path.strip_suffix(DELETED) else {
        let want = Want {
            read: file.read,
            write: file.write,
            enter: false,
        };
        return Ok(ask.file(path)? == Some((file.device, file.number)) && ask.may(path, want)?);
    };
    // The name is gone (a finished upload, a page that was replaced): the file's own permission
    // decides, in a folder that the account may enter now, on the same file system.
    let folder = match gone.rsplit_once('/') {
        Some(("", _)) | None => "/",
        Some((folder, _)) => folder,
    };
    let enter = Want {
        enter: true,
        ..Want::default()
    };
    let here = ask
        .file(folder)?
        .is_some_and(|(device, _)| device == file.device);
    if !here || !ask.may(folder, enter)? || (file.write && ask.read_only(folder)?) {
        return Ok(false);
    }
    if who.has("dac_override") {
        return Ok(true);
    }
    let bits = if file.uid == who.uid() {
        file.mode >> 6
    } else if file.gid == who.gid() || who.groups.contains(&file.gid) {
        file.mode >> 3
    } else {
        file.mode
    };
    Ok((!file.read || bits & 4 != 0) && (!file.write || bits & 2 != 0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::testing::{Tree, status_text};

    /// A view with one file and its folder.
    struct View {
        file: Option<(u64, u64)>,
        may: bool,
        folder: (u64, u64),
        read_only: bool,
    }

    impl Ask for View {
        fn file(&self, path: &str) -> Result<Option<(u64, u64)>, String> {
            Ok(if path == "/data" {
                Some(self.folder)
            } else {
                self.file
            })
        }

        fn may(&self, path: &str, _: Want) -> Result<bool, String> {
            Ok(path == "/data" || self.may)
        }

        fn read_only(&self, _: &str) -> Result<bool, String> {
            Ok(self.read_only)
        }
    }

    #[test]
    fn an_open_file_gives_nothing_new_only_when_the_account_could_open_it() {
        let who = proc::status(&status_text("worker", 33, 0)).unwrap();
        let view = || View {
            file: Some((1, 7)),
            may: true,
            folder: (1, 2),
            read_only: false,
        };
        let file = |path: &str| OpenFile {
            path: path.to_string(),
            read: true,
            write: true,
            device: 1,
            number: 7,
            mode: 0o100_600,
            uid: 33,
            gid: 33,
            own_mount: true,
            mapped: false,
        };
        let (named, deleted) = (file("/data/a"), file("/data/a (deleted)"));
        let rows: [(&str, View, OpenFile, bool); 12] = [
            ("own right", view(), named.clone(), true),
            ("deleted, own permission", view(), deleted.clone(), true),
            (
                "opened through a mount that the main process does not have",
                view(),
                OpenFile {
                    own_mount: false,
                    ..named.clone()
                },
                false,
            ),
            (
                "deleted, opened through such a mount",
                view(),
                OpenFile {
                    own_mount: false,
                    ..deleted.clone()
                },
                false,
            ),
            (
                "the name leads to another file",
                View {
                    file: Some((1, 8)),
                    ..view()
                },
                named.clone(),
                false,
            ),
            (
                "not in view",
                View {
                    file: None,
                    ..view()
                },
                named.clone(),
                false,
            ),
            (
                "no right",
                View {
                    may: false,
                    ..view()
                },
                named.clone(),
                false,
            ),
            (
                "deleted, the permission is of another account",
                view(),
                OpenFile {
                    uid: 0,
                    gid: 0,
                    ..deleted.clone()
                },
                false,
            ),
            (
                "deleted, the folder is on another file system",
                View {
                    folder: (9, 2),
                    ..view()
                },
                deleted.clone(),
                false,
            ),
            (
                "deleted, the place is read-only",
                View {
                    read_only: true,
                    ..view()
                },
                deleted,
                false,
            ),
            (
                "a device",
                view(),
                OpenFile {
                    mode: 0o020_666,
                    ..named.clone()
                },
                false,
            ),
            (
                "a pipe",
                view(),
                OpenFile {
                    mode: 0o010_666,
                    ..named
                },
                false,
            ),
        ];
        for (name, view, file, own) in rows {
            assert_eq!(own_right(&view, &who, "/", &file), Ok(own), "{name}");
        }
        // The root folder of the process is not the one of the system.
        let inside = file("/jail/data/a");
        assert_eq!(own_right(&view(), &who, "/jail", &inside), Ok(true));
        assert_eq!(own_right(&view(), &who, "/jai", &inside), Ok(false));
    }

    #[test]
    fn only_no_such_file_means_closed() {
        let tree = Tree::new("closed");
        let task = Task::first(7);
        tree.write("7/status", &status_text("a", 0, 0));
        let proc = tree.proc();
        // ENOENT, EACCES, EIO and ESRCH of a process that still runs.
        for (error, is_closed) in [(2, true), (13, false), (5, false), (3, false)] {
            let error = io::Error::from_raw_os_error(error);
            let result = closed(&proc, task, "fd/3", &error);
            match result {
                Ok(()) => assert!(is_closed, "{error}"),
                Err(Fail::Trouble(text)) => {
                    assert!(!is_closed && text.contains("7/fd/3"), "{text}");
                }
                Err(Fail::Ended) => panic!("{error}: the process runs"),
            }
        }
    }

    #[test]
    fn an_open_file_without_its_mount_is_no_own_right() {
        let tree = Tree::new("mount");
        tree.write("7/status", &status_text("a", 0, 0));
        tree.write("page", "text");
        tree.link("7/fd/3", &tree.path("page"));
        let read = |info: &str| {
            tree.write("7/fdinfo/3", info);
            let mut handles = Handles::default();
            handles
                .read_files(&tree.proc(), Task::first(7), &[40])
                .unwrap();
            handles.files.into_keys().next().unwrap()
        };
        let known = read("pos:\t0\nflags:\t0100001\nmnt_id:\t40\n");
        assert!(known.own_mount && known.write && !known.read);
        assert!(!read("pos:\t0\nflags:\t0100001\nmnt_id:\t41\n").own_mount);
        assert!(!read("pos:\t0\nflags:\t0100001\n").own_mount);
    }

    #[test]
    fn shared_memory_is_known_by_its_device() {
        let memory = (0, 1);
        for (name, device, kind) in [
            ("/dev/zero (deleted)", memory, Mapped::Memory),
            ("/SYSV0000a1b2 (deleted)", memory, Mapped::Memory),
            // A real file with that name.
            ("/dev/zero (deleted)", (8, 1), Mapped::File),
            ("/SYSV0000a1b2x (deleted)", memory, Mapped::File),
            ("/memfd:cache (deleted)", memory, Mapped::File),
            ("/var/lib/data", (8, 1), Mapped::File),
            ("anon_inode:[io_uring]", (0, 15), Mapped::Handle),
        ] {
            let line = format!(
                "7f0000000000-7f0000001000 rw-s 00000000 {:02x}:{:02x} 7                  {name}",
                device.0, device.1
            );
            let mapping = proc::maps(&line).unwrap().remove(0);
            assert_eq!(kind_of(&mapping, memory), kind, "{name} {device:?}");
        }
    }

    #[test]
    fn a_handle_loses_its_number_only() {
        for (goal, name) in [
            ("pipe:[123]", "pipe"),
            ("anon_inode:[eventpoll]", "anon_inode:[eventpoll]"),
            ("anon_inode:inotify", "anon_inode:inotify"),
            ("net:[4026531840]", "net"),
        ] {
            assert_eq!(without_number(goal), name);
        }
    }
}
