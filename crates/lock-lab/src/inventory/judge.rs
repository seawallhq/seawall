//! The comparison of an inventory with the reviewed list. It reads nothing by itself: its input is
//! the list, the calls of the lock text and what the look has seen.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::list::{Allowed, List, MAY_CONNECT, NO_RIGHT_TO_CONNECT};
use super::proc::{Mount, Status, rights};

/// Calls worth a reason of their own, beside the comparison with the complete list.
const WATCH: [&str; 34] = [
    "ptrace",
    "process_vm_readv",
    "process_vm_writev",
    "pidfd_getfd",
    "kcmp",
    "process_madvise",
    "mount",
    "umount2",
    "move_mount",
    "open_tree",
    "fsopen",
    "fsmount",
    "mount_setattr",
    "pivot_root",
    "chroot",
    "setns",
    "unshare",
    "open_by_handle_at",
    "bpf",
    "perf_event_open",
    "init_module",
    "finit_module",
    "kexec_load",
    "userfaultfd",
    "io_uring_setup",
    "keyctl",
    "add_key",
    "request_key",
    "swapon",
    "reboot",
    "settimeofday",
    "clock_settime",
    "sethostname",
    "syslog",
];

/// The settings that leave no mark in the view, or only half a mark.
pub const SETTINGS: [&str; 20] = [
    "NoNewPrivileges",
    "PrivateIPC",
    "PrivateDevices",
    "ProtectProc",
    "ProcSubset",
    "ProtectKernelTunables",
    "ProtectKernelModules",
    "ProtectKernelLogs",
    "ProtectControlGroups",
    "ProtectClock",
    "ProtectHostname",
    "RestrictNamespaces",
    "RestrictRealtime",
    "RestrictSUIDSGID",
    "LockPersonality",
    "MemoryDenyWriteExecute",
    "RemoveIPC",
    "UMask",
    "SystemCallArchitectures",
    "RestrictAddressFamilies",
];

pub const MAIN: &str = "main";
pub const WORKER: &str = "worker";
/// The start, reload and stop commands of root. They live shortly, so they are looked at with the
/// account of root and the upper limit of the unit.
pub const START: &str = "start";

/// The folders whose names the inventory prints. Only the first three and `/var/lib` are compared.
pub const NAMED_FOLDERS: [&str; 10] = [
    "/home",
    "/root",
    "/run/user",
    "/var/lib",
    "/srv",
    "/opt",
    "/var/backups",
    "/var/spool",
    "/var/cache",
    "/boot",
];

/// What systemd says about the unit.
#[derive(Debug, Clone, Default)]
pub struct UnitFacts {
    /// The value of `SystemCallFilter`, one word for each call.
    pub filter: Vec<String>,
    pub settings: BTreeMap<String, String>,
    /// The commands that run outside the lock, such as one with `+`.
    pub outside: Vec<String>,
}

impl UnitFacts {
    fn takes_away(&self) -> bool {
        self.filter
            .first()
            .is_some_and(|word| word.starts_with('~'))
    }

    fn calls(&self) -> BTreeSet<&str> {
        let words = self.filter.iter().map(|w| w.trim_start_matches('~'));
        words.map(|w| w.split(':').next().unwrap_or(w)).collect()
    }

    /// The calls of [`WATCH`] that the service may make.
    pub fn watched(&self) -> Vec<&'static str> {
        let named = self.calls();
        let own_spaces = self.settings.get("RestrictNamespaces").map(String::as_str) == Some("yes");
        let mut calls = WATCH.to_vec();
        calls.retain(|call| {
            let allowed = self.filter.is_empty() || named.contains(call) != self.takes_away();
            // Allowed as a call, and refused for each kind of name space.
            allowed && !(own_spaces && ["setns", "unshare"].contains(call))
        });
        calls
    }
}

/// What a look from inside the lock has seen.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct View {
    /// The open files that the account could open by itself, by their place in the question.
    pub own: Vec<usize>,
    /// The folders for temporary files that are those of the system.
    pub same_folders: Vec<String>,
    /// The other processes in view, and those whose root folder can be read.
    pub processes: Vec<u32>,
    pub readable_roots: Vec<u32>,
    pub unlisted: Vec<String>,
    pub gone: usize,
    pub writable_folders: Vec<String>,
    pub writable_files: Vec<String>,
    pub sockets: Vec<String>,
    pub pipes: Vec<String>,
    pub stand_ins: Vec<String>,
    pub devices: Vec<String>,
    pub unknown: Vec<String>,
    /// The programs that may start, by folder.
    pub programs: BTreeMap<String, Vec<String>>,
    pub kernel_folders: Vec<String>,
    /// The names in each of [`NAMED_FOLDERS`]. Empty for a folder that is not there.
    pub names: BTreeMap<String, Option<Vec<String>>>,
    /// Questions that got an error for an answer.
    pub troubles: Vec<String>,
}

/// Everything that is known about one kind of process.
#[derive(Debug, Clone, Default)]
pub struct RoleFacts {
    pub role: &'static str,
    pub status: Status,
    /// The names of all accounts and of all groups of the process.
    pub accounts: Vec<String>,
    pub groups: Vec<String>,
    /// The root folder of the process, as the system sees it.
    pub root: String,
    pub mounts: Vec<Mount>,
    pub ports: BTreeSet<String>,
    pub names: BTreeSet<String>,
    /// The name spaces of the system that the process shares.
    pub spaces: Vec<String>,
    pub signals: BTreeSet<String>,
    pub processes: BTreeSet<String>,
    /// The open files that give more than the account has, with how they are open.
    pub files: Vec<String>,
    pub mapped: Vec<String>,
    pub handles: Vec<String>,
    pub view: View,
}

impl RoleFacts {
    pub fn title(&self) -> String {
        let account = self.accounts.first().map_or("?", String::as_str);
        format!("{} {}({account})", self.role, self.status.name)
    }

    /// A folder of the process as the system sees it.
    fn outside(&self, path: &str) -> String {
        if self.root == "/" {
            return path.to_string();
        }
        format!("{}{path}", self.root)
            .trim_end_matches('/')
            .to_string()
    }

    /// The places where the account may write and where a program may start too.
    pub fn startable(&self) -> Vec<&String> {
        let below = |path: &str, point: &str| {
            path == point || path.starts_with(&format!("{}/", point.trim_end_matches('/')))
        };
        let places = self
            .view
            .writable_folders
            .iter()
            .chain(&self.view.writable_files);
        places
            .filter(|place| {
                let mounts = self.mounts.iter().filter(|m| below(place, &m.point));
                mounts
                    .max_by_key(|m| m.point.len())
                    .is_none_or(|m| m.programs)
            })
            .collect()
    }
}

/// Compares what systemd says about the unit. `want` is the complete list of calls of the lock.
fn judge_unit(allowed: &Allowed, want: &BTreeSet<String>, unit: &UnitFacts) -> Vec<String> {
    let mut verdict = Vec::new();
    if unit.filter.is_empty() || unit.takes_away() {
        verdict.push("no list of calls".to_string());
    } else {
        let calls = unit.calls().into_iter().filter(|c| !want.contains(*c));
        verdict.extend(calls.map(|c| format!("call {c}")));
    }
    for call in unit.watched() {
        if !allowed.has("calls", call) {
            verdict.push(format!("call to watch without a reason {call}"));
        }
    }
    for command in &unit.outside {
        if !allowed.has("outside", command) {
            verdict.push(format!("outside the lock {command}"));
        }
    }
    let mut named = BTreeSet::new();
    for entry in &allowed.settings {
        let (name, wanted) = entry.split_once('=').unwrap_or((entry, ""));
        named.insert(name);
        let have = unit.settings.get(name).map_or("", String::as_str);
        if !tight_enough(name, wanted, have) {
            let have = if have.is_empty() { "empty" } else { have };
            verdict.push(format!("setting {name} is {have}, the list says {wanted}"));
        }
    }
    let missing = SETTINGS.iter().filter(|name| !named.contains(*name));
    verdict.extend(missing.map(|name| format!("setting {name} has no entry")));
    verdict
}

fn tight_enough(name: &str, wanted: &str, have: &str) -> bool {
    match name {
        // Every right that the list takes away is taken away.
        "UMask" => match (u32::from_str_radix(wanted, 8), u32::from_str_radix(have, 8)) {
            (Ok(wanted), Ok(have)) => wanted & !have == 0,
            _ => false,
        },
        "SystemCallArchitectures" | "RestrictAddressFamilies" => {
            let wanted: BTreeSet<&str> = wanted.split_whitespace().collect();
            !have.is_empty() && have.split_whitespace().all(|word| wanted.contains(word))
        }
        _ => wanted.split('|').any(|value| value == have),
    }
}

fn judge_role(allowed: &Allowed, facts: &RoleFacts) -> Vec<String> {
    let mut verdict = Vec::new();
    let title = facts.title();
    let mut name = |word: &str, thing: &str| verdict.push(format!("{title}: {word} {thing}"));
    let mut compare = |word: &str, kind: &str, things: &mut dyn Iterator<Item = String>| {
        for thing in things.filter(|thing| !allowed.has(kind, thing)) {
            name(word, &thing);
        }
    };
    let view = &facts.view;
    let status = &facts.status;
    let mounts = |wanted: fn(&Mount) -> bool| {
        let mounts = facts.mounts.iter().filter(move |m| wanted(m));
        mounts.map(|m| facts.outside(&m.point))
    };
    compare("account", "account", &mut facts.accounts.iter().cloned());
    compare("group", "groups", &mut facts.groups.iter().cloned());
    compare("right", "rights", &mut rights(status.permitted).into_iter());
    compare(
        "upper limit",
        "limit",
        &mut rights(status.limit).into_iter(),
    );
    compare("rw mount", "rwmount", &mut mounts(|m| m.writable));
    compare("program mount", "exec", &mut mounts(|m| m.programs));
    let programs = view.programs.iter().flat_map(|(folder, names)| {
        let folder = folder.trim_end_matches('/');
        names.iter().map(move |name| format!("{folder}/{name}"))
    });
    compare("program", "programs", &mut programs.into_iter());
    compare(
        "writable folder",
        "rw",
        &mut view.writable_folders.iter().cloned(),
    );
    compare(
        "writable file",
        "rwfiles",
        &mut view.writable_files.iter().cloned(),
    );
    // Less than the list allows is clean.
    let sockets = view.sockets.iter().filter(|socket| {
        let more = socket.replace(NO_RIGHT_TO_CONNECT, MAY_CONNECT);
        !allowed.has("sockets", &more)
    });
    compare("socket", "sockets", &mut sockets.cloned());
    compare("pipe", "pipes", &mut view.pipes.iter().cloned());
    compare("socket name", "names", &mut facts.names.iter().cloned());
    compare("port", "ports", &mut facts.ports.iter().cloned());
    compare("device", "devices", &mut view.devices.iter().cloned());
    compare("open file", "files", &mut facts.files.iter().cloned());
    compare("mapped file", "files", &mut facts.mapped.iter().cloned());
    compare(
        "open without a path",
        "handles",
        &mut facts.handles.iter().cloned(),
    );
    compare("may signal", "signals", &mut facts.signals.iter().cloned());
    let shared = view.same_folders.iter().chain(&facts.spaces);
    compare("shares with the system", "shares", &mut shared.cloned());
    let names = |folder: &str| {
        view.names
            .get(folder)
            .cloned()
            .flatten()
            .unwrap_or_default()
    };
    compare(
        "in view /var/lib/",
        "varlib",
        &mut names("/var/lib").into_iter(),
    );

    // No list can allow these.
    if facts.role == WORKER && status.uids.contains(&0) {
        name("a worker as root", "");
    }
    if status.no_gain != "1" || status.filter != "2" {
        name("no filter or may gain rights", "");
    }
    for (word, things) in [
        ("writable and startable", facts.startable()),
        ("unknown type", view.unknown.iter().collect()),
        ("process in view", facts.processes.iter().collect()),
        (
            "kernel folder in view",
            view.kernel_folders.iter().collect(),
        ),
    ] {
        for thing in things {
            name(word, thing);
        }
    }
    for folder in ["/home", "/root", "/run/user"] {
        if !names(folder).is_empty() {
            name("in view", folder);
        }
    }
    verdict.iter().map(|v| v.trim_end().to_string()).collect()
}

/// Everything that is not on the list.
pub fn judge(
    list: &List,
    service: &str,
    want: &BTreeSet<String>,
    unit: &UnitFacts,
    roles: &[RoleFacts],
) -> Result<Vec<String>, String> {
    let mut verdict = judge_unit(&list.allowed(service, MAIN)?, want, unit);
    for facts in roles {
        verdict.extend(judge_role(&list.allowed(service, facts.role)?, facts));
    }
    Ok(verdict)
}

/// The roles of the list that nobody has looked at. When the main process is root, the start
/// commands have no more than it, so they need no look.
pub fn unseen(
    list: &List,
    service: &str,
    roles: &[RoleFacts],
    root_main: bool,
) -> Result<Vec<String>, String> {
    let seen: BTreeSet<&str> = roles.iter().map(|r| r.role).collect();
    let mut wanted = list.roles(service)?;
    wanted.retain(|role| !seen.contains(role) && !(*role == START && root_main));
    Ok(wanted
        .iter()
        .map(|role| format!("role {role} was not seen"))
        .collect())
}
