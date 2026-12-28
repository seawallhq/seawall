//! The look from inside the lock. It runs in a process of its own, which enters the view of the
//! service, lists every name as root, takes the account of the service and asks for each name what
//! this account may do with it. It asks status questions only.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, ErrorKind};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::handles::{Ask, OpenFile, Want, own_right};
use super::judge::{NAMED_FOLDERS, View};
use super::list::{MAY_CONNECT, NO_RIGHT_TO_CONNECT};
use super::proc::{Mount, Status, Task};
use super::sys;

/// What the inventory asks one look.
#[derive(Debug, Serialize, Deserialize)]
pub struct Question {
    pub task: Task,
    pub who: Status,
    pub files: Vec<OpenFile>,
    /// The root folder of the process, as the system sees it.
    pub root: String,
    pub mounts: Vec<Mount>,
    /// The processes that do not belong to the service.
    pub others: Vec<u32>,
    /// Device and number of the system's own folders for temporary files.
    pub system: BTreeMap<String, (u64, u64)>,
}

struct Name {
    folder: PathBuf,
    path: PathBuf,
    mode: u32,
}

#[derive(Default)]
struct Names {
    found: Vec<Name>,
    unlisted: Vec<String>,
    gone: usize,
}

fn text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// Lists every name below a folder, but not those below `leave`.
fn list(top: &Path, leave: &[PathBuf]) -> Names {
    let mut names = Names::default();
    let mut open = vec![top.to_path_buf()];
    while let Some(folder) = open.pop() {
        if leave.contains(&folder) {
            continue;
        }
        let mut failed = |path: &Path, e: &io::Error| {
            if e.kind() == ErrorKind::NotFound {
                names.gone += 1;
            } else {
                names.unlisted.push(format!("{}: {e}", path.display()));
            }
        };
        let entries = match fs::read_dir(&folder) {
            Ok(entries) => entries,
            Err(e) => {
                failed(&folder, &e);
                continue;
            }
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) => {
                    failed(&folder, &e);
                    // The folder gives the same error again and again.
                    break;
                }
            };
            let path = entry.path();
            match entry.metadata() {
                Ok(facts) => {
                    if facts.is_dir() {
                        open.push(path.clone());
                    }
                    names.found.push(Name {
                        folder: folder.clone(),
                        path,
                        mode: facts.mode(),
                    });
                }
                Err(e) => failed(&path, &e),
            }
        }
    }
    names
}

/// The questions to the kernel, with the account of this process.
struct Kernel;

/// The answers that are a refusal, and not an error.
fn refused(e: &io::Error) -> bool {
    [libc::EACCES, libc::EPERM, libc::EROFS, libc::ENOENT]
        .iter()
        .any(|code| e.raw_os_error() == Some(*code))
}

impl Ask for Kernel {
    fn file(&self, path: &str) -> Result<Option<(u64, u64)>, String> {
        match fs::metadata(path) {
            Ok(facts) => Ok(Some((facts.dev(), facts.ino()))),
            Err(e) if refused(&e) => Ok(None),
            Err(e) => Err(format!("{path}: {e}")),
        }
    }

    fn may(&self, path: &str, want: Want) -> Result<bool, String> {
        may(Path::new(path), want)
    }

    fn read_only(&self, path: &str) -> Result<bool, String> {
        sys::read_only(Path::new(path)).map_err(|e| format!("{path}: {e}"))
    }
}

fn may(path: &Path, want: Want) -> Result<bool, String> {
    match sys::may(path, want) {
        Ok(()) => Ok(true),
        Err(e) if refused(&e) => Ok(false),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

const WRITE: Want = Want {
    read: false,
    write: true,
    enter: false,
};
const READ: Want = Want {
    read: true,
    write: false,
    enter: false,
};
const START: Want = Want {
    read: false,
    write: false,
    enter: true,
};
/// To make a name in a folder needs both.
const CHANGE: Want = Want {
    read: false,
    write: true,
    enter: true,
};

/// Asks for each name what the account may do with it, and sorts the names by the answer.
fn sort(
    names: &Names,
    mounts: &[Mount],
    may: &dyn Fn(&Path, Want) -> Result<bool, String>,
) -> View {
    let mut view = View {
        unlisted: names.unlisted.clone(),
        gone: names.gone,
        ..View::default()
    };
    let mut troubles = Vec::new();
    let mut ask = |path: &Path, want: Want| {
        may(path, want).unwrap_or_else(|e| {
            troubles.push(e);
            false
        })
    };
    // The folders come before their names, so each folder has its answer already.
    let top = Path::new("/");
    let writable = ask(top, CHANGE);
    let mut folders = BTreeMap::from([(top, writable)]);
    if writable {
        view.writable_folders.push(text(top));
    }
    for name in &names.found {
        let path = name.path.as_path();
        let shown = text(path);
        let inside = folders.get(name.folder.as_path()).copied() == Some(true);
        let kind = name.mode & libc::S_IFMT;
        // The empty file that systemd mounts over a hidden socket or pipe.
        let stand_in = name.mode & 0o7777 == 0 && mounts.iter().any(|m| m.point == shown);
        match kind {
            libc::S_IFDIR => {
                let writable = ask(path, CHANGE);
                folders.insert(path, writable);
                if writable && !inside {
                    view.writable_folders.push(shown);
                }
            }
            // Judged at its goal.
            libc::S_IFLNK => {}
            libc::S_IFSOCK | libc::S_IFIFO if stand_in => view.stand_ins.push(shown),
            libc::S_IFSOCK => {
                let right = if ask(path, WRITE) {
                    MAY_CONNECT
                } else {
                    NO_RIGHT_TO_CONNECT
                };
                view.sockets.push(shown + right);
            }
            libc::S_IFIFO => {
                let right = if ask(path, WRITE) {
                    " (may write)"
                } else if ask(path, READ) {
                    " (may read)"
                } else {
                    " (no right)"
                };
                view.pipes.push(shown + right);
            }
            libc::S_IFREG => {
                if ask(path, START) {
                    let file = path.file_name().unwrap_or_default();
                    let programs = view.programs.entry(text(&name.folder)).or_default();
                    programs.push(file.to_string_lossy().into_owned());
                }
                if !inside && ask(path, WRITE) {
                    view.writable_files.push(shown);
                }
            }
            libc::S_IFBLK | libc::S_IFCHR => view.devices.push(shown),
            // Never pass over a type that this program does not know.
            kind => view.unknown.push(format!("{shown} (type {kind:o})")),
        }
    }
    for folder in NAMED_FOLDERS {
        let there = names.found.iter().any(|n| n.path == Path::new(folder));
        let mut inside: Vec<String> = names
            .found
            .iter()
            .filter(|n| n.folder == Path::new(folder))
            .filter_map(|n| n.path.file_name().map(|f| f.to_string_lossy().into_owned()))
            .collect();
        inside.sort();
        view.names
            .insert(folder.to_string(), there.then_some(inside));
    }
    for things in [
        &mut view.writable_folders,
        &mut view.writable_files,
        &mut view.sockets,
        &mut view.pipes,
        &mut view.stand_ins,
        &mut view.devices,
        &mut view.unknown,
    ] {
        things.sort();
    }
    view.programs.values_mut().for_each(|names| names.sort());
    view.troubles = troubles;
    view
}

/// The mounts of `proc` and `sysfs` in view, whatever their place is. The table also has the mounts
/// that lie below another one, and nobody reaches those.
fn kernel_folders(
    mounts: &[Mount],
    in_view: &dyn Fn(&Path) -> io::Result<bool>,
) -> Result<Vec<PathBuf>, String> {
    let mut folders = Vec::new();
    for mount in mounts {
        let path = Path::new(&mount.point);
        if ["proc", "sysfs"].contains(&mount.kind.as_str())
            && in_view(path).map_err(|e| format!("{}: {e}", mount.point))?
        {
            folders.push(path.to_path_buf());
        }
    }
    Ok(folders)
}

/// Looks for the other processes of the system in each kernel folder: which are in view, and whose
/// root folder can be read.
fn processes(kernel: &[PathBuf], others: &[u32], view: &mut View) -> Result<(), String> {
    for folder in kernel {
        let shown = folder.display();
        let names = match fs::read_dir(folder) {
            Ok(names) => names,
            // Hidden from this account, or one file of the kernel in place of a folder.
            Err(e) if refused(&e) || e.kind() == ErrorKind::NotADirectory => continue,
            Err(e) => return Err(format!("{shown}: {e}")),
        };
        for name in names {
            let name = name.map_err(|e| format!("{shown}: {e}"))?.file_name();
            let number = name.to_str().and_then(|n| n.parse::<u32>().ok());
            let Some(number) = number.filter(|n| others.contains(n)) else {
                continue;
            };
            view.processes.push(number);
            let root = folder.join(number.to_string()).join("root");
            match fs::read_link(&root) {
                Ok(_) => view.readable_roots.push(number),
                Err(e) if refused(&e) => {}
                Err(e) => view.troubles.push(format!("{}: {e}", root.display())),
            }
        }
    }
    // Two folders can show the same process.
    for numbers in [&mut view.processes, &mut view.readable_roots] {
        numbers.sort_unstable();
        numbers.dedup();
    }
    Ok(())
}

/// Enters the view of a process, looks around and gives the answers. The program that calls this
/// must have one thread, and it stays in the view.
pub fn look(question: &Question) -> Result<View, String> {
    let place = |e: io::Error, what: &str| format!("{what} of {:?}: {e}", question.task);
    let task = if question.task.is_first() {
        PathBuf::from(format!("/proc/{}", question.task.pid))
    } else {
        PathBuf::from(format!(
            "/proc/{}/task/{}",
            question.task.pid, question.task.tid
        ))
    };
    sys::end_with_parent().map_err(|e| place(e, "the end signal"))?;
    let root = sys::handle(&task.join("root")).map_err(|e| place(e, "the root folder"))?;
    let mounts = fs::File::open(task.join("ns/mnt")).map_err(|e| place(e, "the mounts"))?;
    let network = fs::File::open(task.join("ns/net")).map_err(|e| place(e, "the network"))?;
    for space in [&network, &mounts] {
        sys::enter(space).map_err(|e| place(e, "the name space"))?;
    }
    sys::change_root(&root).map_err(|e| place(e, "the root folder"))?;

    // As root: every name, so that a folder that the account may enter but not list hides nothing.
    let kernel = kernel_folders(&question.mounts, &sys::of_the_kernel)?;
    let names = list(Path::new("/"), &kernel);

    // As the account.
    let who = &question.who;
    sys::become_account(who.uid(), who.gid(), &who.groups, who.permitted)
        .map_err(|e| place(e, "the account"))?;
    sys::no_new_rights().map_err(|e| place(e, "the rights"))?;
    // The change of the account has taken the signal away.
    sys::end_with_parent().map_err(|e| place(e, "the end signal"))?;
    let mut view = sort(&names, &question.mounts, &may);
    view.kernel_folders = kernel.iter().map(|folder| text(folder)).collect();
    for (i, file) in question.files.iter().enumerate() {
        match own_right(&Kernel, who, &question.root, file) {
            Ok(true) => view.own.push(i),
            Ok(false) => {}
            Err(e) => view.troubles.push(e),
        }
    }
    for (folder, file) in &question.system {
        match Kernel.file(folder) {
            Ok(Some(here)) if here == *file => view.same_folders.push(folder.clone()),
            Ok(_) => {}
            Err(e) => view.troubles.push(e),
        }
    }
    processes(&kernel, &question.others, &mut view)?;
    Ok(view)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unknown_file_type_is_an_entry() {
        let names = Names {
            found: vec![Name {
                folder: PathBuf::from("/"),
                path: PathBuf::from("/odd"),
                mode: 0o150_644,
            }],
            ..Names::default()
        };
        let view = sort(&names, &[], &|_, _| Ok(false));
        assert_eq!(view.unknown, ["/odd (type 150000)"]);
    }

    #[test]
    fn a_folder_that_cannot_be_listed_is_named() {
        // A file in place of the folder gives an error to root too.
        let names = list(Path::new("/proc/self/status"), &[]);
        assert_eq!(names.unlisted.len(), 1, "{:?}", names.unlisted);
        assert!(names.unlisted[0].starts_with("/proc/self/status: "));
        // A folder that has gone is no error.
        let names = list(Path::new("/proc/self/none"), &[]);
        assert_eq!((names.unlisted.len(), names.gone), (0, 1));
    }

    #[test]
    fn a_kernel_folder_is_named_at_each_path() {
        let mount = |point: &str, kind: &str| Mount {
            id: 1,
            point: point.to_string(),
            kind: kind.to_string(),
            writable: false,
            programs: false,
            suid: false,
            devices: false,
        };
        let mounts = [
            mount("/proc", "proc"),
            mount("/run/a", "proc"),
            mount("/run/b", "sysfs"),
            mount("/run/c", "tmpfs"),
            // Below a folder that the lock has replaced.
            mount("/sys/hidden", "sysfs"),
        ];
        let in_view = |path: &Path| Ok(path != Path::new("/sys/hidden"));
        let folders = kernel_folders(&mounts, &in_view).unwrap();
        assert_eq!(folders, ["/proc", "/run/a", "/run/b"].map(PathBuf::from));
        let error = |_: &Path| Err(io::Error::from_raw_os_error(libc::EIO));
        assert!(kernel_folders(&mounts, &error).is_err());
    }

    #[test]
    fn an_error_of_a_question_is_no_refusal() {
        let names = list(Path::new("/proc/self/ns"), &[]);
        let view = sort(&names, &[], &|_, _| Err("no answer".to_string()));
        assert!(!view.troubles.is_empty());
    }
}
