//! The harmless plants of the cases: a process that has one thing that the reviewed list does not
//! name. It runs in the container of the lab only. It opens files that it made itself, and it waits
//! until the lab stops it.
//!
//! A plant that belongs to the service joins the group and the view of the unit and takes the
//! account, the upper limit and the filter mark of a worker, so that only the planted thing is new.

use std::any::Any;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, BufRead, BufReader, Write};
use std::net::UdpSocket;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, chown};
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;

use crate::inventory::proc::{Proc, Status, Task};
use crate::inventory::sys;

/// Holds the number of the running plant.
const NUMBER: &str = "/etc/seawall-lock-lab.plant";

const LOG: &str = "/var/log/nginx/plant.log";
const MAPPED: &str = "/var/log/nginx/plant.map";
const OUTSIDE: &str = "/home/plant-page";
const PAGE: &str = "/var/www/plant-page";
const FOLDER: &str = "/var/www";
const UPLOAD: &str = "/var/lib/nginx/body/plant-upload";

/// `net_bind_service`, the right that the thread of the case keeps.
const LOW_PORTS: u64 = 1 << 10;

type Kept = Vec<Box<dyn Any>>;

fn named<T>(what: &str, result: io::Result<T>) -> Result<T, String> {
    result.map_err(|e| format!("{what}: {e}"))
}

/// Makes a file that only root can use.
fn root_file(path: &str) -> io::Result<File> {
    let mut options = OpenOptions::new();
    let mut file = options
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(&[0; 4096])?;
    Ok(file)
}

fn page(path: &str) -> io::Result<()> {
    fs::write(path, "a page\n")?;
    fs::set_permissions(path, Permissions::from_mode(0o644))
}

/// A plant that needs no place in the service.
fn free_standing(kind: &str) -> Option<Result<Kept, String>> {
    let kept: io::Result<Box<dyn Any>> = if kind == "name" {
        SocketAddr::from_abstract_name("seawall-lock-lab-plant")
            .and_then(|name| UnixDatagram::bind_addr(&name))
            .map(|socket| Box::new(socket) as Box<dyn Any>)
    } else {
        let address = kind.strip_prefix("port:")?;
        UdpSocket::bind(address).map(|socket| Box::new(socket) as Box<dyn Any>)
    };
    Some(named(kind, kept).map(|k| vec![k]))
}

/// What a plant opens before it enters the view of the service.
fn before(kind: &str) -> io::Result<Kept> {
    Ok(match kind {
        "outside" => {
            page(OUTSIDE)?;
            vec![Box::new(File::open(OUTSIDE)?)]
        }
        "folder-before" => vec![Box::new(File::open(FOLDER)?)],
        "deleted-before" => {
            page(PAGE)?;
            let file = File::open(PAGE)?;
            fs::remove_file(PAGE)?;
            vec![Box::new(file)]
        }
        _ => Vec::new(),
    })
}

/// What a plant opens in the view, while it is still root.
fn inside(kind: &str, who: &Status) -> io::Result<Kept> {
    Ok(match kind {
        "log" => {
            drop(root_file(LOG)?);
            vec![Box::new(OpenOptions::new().append(true).open(LOG)?)]
        }
        "device" => vec![Box::new(File::open("/dev/full")?)],
        "unknown" => vec![Box::new(sys::watcher()?)],
        "revoked" => {
            let file = root_file(UPLOAD)?;
            chown(UPLOAD, Some(who.uid()), Some(who.gid()))?;
            // The account could open the file until here.
            chown(UPLOAD, Some(0), Some(0))?;
            file.set_permissions(Permissions::from_mode(0o000))?;
            vec![Box::new(file)]
        }
        "mapping" => {
            // The mapping stays when the file is closed.
            sys::map_shared(&root_file(MAPPED)?)?;
            Vec::new()
        }
        _ => Vec::new(),
    })
}

/// The first worker of a unit that is not root, and the group of the unit.
fn worker(unit: &str) -> Result<(Task, Status, String), String> {
    let shown = named(
        "systemctl",
        Command::new("systemctl")
            .args(["show", unit, "--value", "-p", "ControlGroup"])
            .output(),
    )?;
    let group = String::from_utf8_lossy(&shown.stdout).trim().to_string();
    let list = format!("/sys/fs/cgroup{group}/cgroup.procs");
    let text = named(&list, fs::read_to_string(&list))?;
    let proc = Proc::at(Path::new("/proc"));
    text.lines()
        .filter_map(|line| line.parse().ok())
        .map(Task::first)
        .filter_map(|task| Some((task, proc.status(task).ok()?)))
        .find(|(_, status)| status.uid() != 0)
        .map(|(task, status)| (task, status, list))
        .ok_or_else(|| format!("{unit} has no worker"))
}

/// Takes the account and the marks of a worker. Only this thread changes.
fn take(who: &Status, uid: u32, rights: u64) -> io::Result<()> {
    sys::limit_rights(who.limit)?;
    sys::become_account(uid, who.gid(), &who.groups, rights)?;
    sys::no_new_rights()?;
    sys::open_filter()
}

fn join(kind: &str, unit: &str) -> Result<Kept, String> {
    let (task, who, group) = worker(unit)?;
    let mut kept = named(kind, before(kind))?;
    let folder = format!("/proc/{}", task.pid);
    let mut spaces = Vec::new();
    // The mounts come last, because the others are opened through the mounts of now.
    for space in ["cgroup", "ipc", "net", "uts", "mnt"] {
        let path = format!("{folder}/ns/{space}");
        let own = named(space, fs::read_link(format!("/proc/self/ns/{space}")))?;
        if named(&path, fs::read_link(&path))? != own {
            spaces.push(named(&path, File::open(&path))?);
        }
    }
    let root = named(
        "the root folder",
        sys::handle(Path::new(&format!("{folder}/root"))),
    )?;
    named(&group, fs::write(&group, std::process::id().to_string()))?;
    for space in &spaces {
        named("the name space", sys::enter(space))?;
    }
    named("the root folder", sys::change_root(&root))?;
    kept.append(&mut named(kind, inside(kind, &who))?);
    if kind == "thread" {
        let (to, done) = mpsc::channel();
        let who = who.clone();
        thread::spawn(move || {
            // The receiver waits for this one message.
            let _ = to.send(take(&who, who.uid(), LOW_PORTS));
            loop {
                thread::park();
            }
        });
        named(
            "the thread",
            done.recv().map_err(io::Error::other).flatten(),
        )?;
    }
    let uid = if kind == "root-worker" { 0 } else { who.uid() };
    named("the account", take(&who, uid, who.permitted))?;
    Ok(kept)
}

/// Holds the planted thing until the lab stops this process.
pub fn hold(kind: &str, unit: &str) -> Result<(), String> {
    let _kept = match free_standing(kind) {
        Some(kept) => kept?,
        None => join(kind, unit)?,
    };
    named("the answer", writeln!(io::stdout(), "ready"))?;
    loop {
        thread::park();
    }
}

/// Starts a plant and waits until it is there.
pub fn start(value: &str, kind: &str, unit: &str) -> Result<(), String> {
    let program = named("this program", std::env::current_exe())?;
    let mut child = named(
        "this program",
        Command::new(program)
            .args(["plant", value, "hold", kind, unit])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn(),
    )?;
    let mut line = String::new();
    if let Some(output) = child.stdout.take() {
        named("the plant", BufReader::new(output).read_line(&mut line))?;
    }
    if line == "ready\n" {
        return named(NUMBER, fs::write(NUMBER, child.id().to_string()));
    }
    let ended = named("the plant", child.wait_with_output())?;
    Err(String::from_utf8_lossy(&ended.stderr).trim().to_string())
}

/// Stops the plant and removes its files.
pub fn stop() -> Result<(), String> {
    let number = named(NUMBER, fs::read_to_string(NUMBER))?;
    let killed = named(
        "kill",
        Command::new("kill").args(["-KILL", &number]).status(),
    )?;
    if !killed.success() {
        return Err(format!("the plant {number} did not stop"));
    }
    // The end of the process is done when its number is gone.
    while Path::new(&format!("/proc/{number}")).exists()
        && !Proc::at(Path::new("/proc")).ended(Task::first(number.parse().unwrap_or(0)))
    {
        thread::yield_now();
    }
    for path in [LOG, MAPPED, OUTSIDE, UPLOAD, NUMBER] {
        match fs::remove_file(path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(format!("{path}: {e}")),
            _ => {}
        }
    }
    Ok(())
}
