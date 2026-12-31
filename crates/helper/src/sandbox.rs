//! The self-check of a service that must run with few rights. An old systemd ignores a directive that
//! it does not know, and a person can change a unit. So the check service and its three readers look at
//! their own rights before they read a request, and stop with `sandbox_missing: <what>` when one is not
//! as the unit of `helper/` gives it. So do the services of the SSH fix and the firewall fix and those of
//! their undo timers, before a request or a change. The firewall reader needs this most: without its right, `nft` of
//! Ubuntu 20.04 prints no rules and exits 0.
//!
//! Each of them also refuses to run when a mount that the server makes later can still arrive. The limits
//! of a unit cover only the mounts that are there at the start.

use std::path::{Path, PathBuf};

use protocol::tables::{
    CHECK_ACCOUNT, FILES_ACCOUNT, FIX_FIREWALL_ACCOUNT, READ_FIREWALL_ACCOUNT, READ_SSH_ACCOUNT,
};

use crate::fsops;
use crate::kind::Kind;
use crate::mounts::Mounts;
use crate::way_in::Service;

/// The one capability of the file reader and of the SSH reader, `CAP_DAC_READ_SEARCH`, as the kernel
/// prints a set.
const READ_SEARCH: u64 = 1 << 2;

/// The one capability of the firewall reader and of the firewall fix, `CAP_NET_ADMIN`.
const NET_ADMIN: u64 = 1 << 12;

/// The one capability of the SSH fix, `CAP_BLOCK_SUSPEND`. It is a mark and gives nothing that the fix
/// uses: a service of root without it cannot look into the process of this fix.
const BLOCK_SUSPEND: u64 = 1 << 36;

/// The account of the SSH fix, whose files belong to root.
const ROOT: &str = "root";

/// The capability sets of `/proc/self/status`.
const SETS: [&str; 5] = ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"];

/// Folders that show what a unit binds, and every name that each of them can have there.
type Bound = [(&'static str, &'static [&'static str])];

/// The folders of the SSH fix. The rest of its tree is the real one, which it cannot write.
const SSH_FOLDERS: &Bound = &[
    ("/proc", &["self"]),
    ("/run", &["seawall-target", "sshd", "systemd"]),
    ("/run/seawall-target", &["guard-ssh.sock"]),
    ("/run/sshd", &[]),
    ("/run/systemd", &["incoming", "resolve"]),
    ("/run/systemd/resolve", &["resolv.conf", "stub-resolv.conf"]),
    ("/var/lib/seawall-target", &[".lock", "ssh"]),
];

/// The folders that the SSH fix can write. Its user id owns nearly every other one too, so only the mounts of
/// the unit keep those closed.
const SSH_WRITES: [&str; 5] = [
    "/etc/ssh/sshd_config.d",
    "/tmp",
    "/var/lib/seawall-pending/ssh",
    "/var/lib/seawall-target/ssh",
    "/var/tmp",
];

/// The folders that the unit of the SSH fix replaces, so a file of the server there is out of sight.
pub const SSH_HIDDEN: [&str; 6] = [
    "/dev",
    "/proc",
    "/run",
    "/tmp",
    "/var/lib/seawall-target",
    "/var/tmp",
];

/// The folders of the firewall fix, and every name that each of them can have there. `lib64` is a name of
/// amd64, and `host` one of systemd 255 and later. Any other name is a
/// file, a socket or a process that the unit does not give.
const FIREWALL_FOLDERS: &Bound = &[
    (
        "/",
        &[
            "bin", "dev", "etc", "lib", "lib64", "proc", "root", "run", "sbin", "sys", "tmp",
            "usr", "var",
        ],
    ),
    ("/proc", &["1", "self"]),
    ("/proc/1", &["mountinfo"]),
    ("/run", &["host", "seawall-target", "systemd"]),
    ("/run/host", &["os-release"]),
    ("/run/seawall-target", &["guard-firewall.sock"]),
    ("/run/systemd", &["incoming"]),
];

/// Checks the rights of this process against those of the service. A service that runs as root with no
/// other limit has nothing to check.
pub fn check(service: Service) -> Result<(), String> {
    closed(open_mount(service)?)
}

/// [`check`] for the undo of a fix, which has the rights of that fix. A mount that takes writes does not
/// stop it: systemd starts a service also when it cannot close a mount, and nothing starts an undo again. The
/// line that comes back names that mount, for the journal.
pub fn check_undo(kind: Kind) -> Result<Option<String>, String> {
    Ok(open_mount(Service::Fix(kind))?.map(note))
}

fn closed(open: Option<PathBuf>) -> Result<(), String> {
    match open {
        Some(folder) => Err(format!(
            "sandbox_missing: {} is not read-only",
            folder.display()
        )),
        None => Ok(()),
    }
}

fn note(open: PathBuf) -> String {
    format!("{} is not read-only. The undo goes on", open.display())
}

/// The rights of this process, and the first mount that takes writes and must not. Every other right that is
/// not as the unit gives it is an error, and so is a mount of the server that can still arrive.
fn open_mount(service: Service) -> Result<Option<PathBuf>, String> {
    let (account, capabilities) = match service {
        Service::Check => (CHECK_ACCOUNT, 0),
        Service::Files => (FILES_ACCOUNT, READ_SEARCH),
        Service::ReadSsh => (READ_SSH_ACCOUNT, READ_SEARCH),
        Service::ReadFirewall => (READ_FIREWALL_ACCOUNT, NET_ADMIN),
        Service::Fix(Kind::Ssh) => (ROOT, BLOCK_SUSPEND),
        Service::Fix(Kind::Firewall) => (FIX_FIREWALL_ACCOUNT, NET_ADMIN),
        Service::CheckRoot
        | Service::Fix(Kind::Account)
        | Service::GuardSsh
        | Service::GuardFirewall => return Ok(None),
    };
    let (status, passwd) = (read("/proc/self/status"), read("/etc/passwd"));
    rights_of(&status, &passwd, account, capabilities)
        .and_then(|()| places_of(service, &Mounts::of_this_process()?))
        .map_err(|what| format!("sandbox_missing: {what}"))
}

/// The part of [`open_mount`] about the mounts and the folders of the service.
fn places_of(service: Service, mounts: &Mounts) -> Result<Option<PathBuf>, String> {
    stays_as_it_is(mounts)?;
    match service {
        Service::Files | Service::ReadFirewall => only_incoming(Path::new("/run")).map(|()| None),
        Service::Fix(Kind::Ssh) => {
            only_bound(Path::new("/"), SSH_FOLDERS).map(|()| other_writes(mounts, &SSH_WRITES))
        }
        Service::Fix(_) => only_bound(Path::new("/"), FIREWALL_FOLDERS).map(|()| None),
        _ => Ok(None),
    }
}

/// The text of a file. One that cannot be read gives an empty text, which has no line that a check needs.
fn read(path: &str) -> String {
    fsops::read_config(Path::new(path)).unwrap_or_default()
}

/// The user id and the group id of the account of the firewall fix, which owns the files of that fix.
/// Root when `/etc/passwd` has no such account, two of them, or one with the user id of root. A file
/// of an unknown user id is then refused.
pub fn firewall_owner() -> (u32, u32) {
    ids_of(&read("/etc/passwd"), FIX_FIREWALL_ACCOUNT)
        .and_then(|(uid, gid)| Some((uid.parse().ok()?, gid.parse().ok()?)))
        .filter(|(uid, _)| *uid != 0)
        .unwrap_or((0, 0))
}

/// What is wrong with the rights in the text of `/proc/self/status`: each service has an account of its
/// own, or [`ROOT`], and these capabilities. A line that is missing is wrong too.
fn rights_of(status: &str, passwd: &str, account: &str, capabilities: u64) -> Result<(), String> {
    let ids = if account == ROOT {
        Some(("0", "0"))
    } else {
        ids_of(passwd, account).filter(|(uid, _)| *uid != "0")
    };
    let (uid, gid) = ids.ok_or_else(|| format!("the account {account}"))?;
    let values = |name: &str| -> Vec<&str> {
        let mut lines = status.lines();
        let line = lines.find_map(|line| line.strip_prefix(name)?.strip_prefix(':'));
        line.unwrap_or_default().split_ascii_whitespace().collect()
    };
    if values("Uid") != [uid; 4] {
        return Err(format!("the user id is not that of {account}"));
    }
    // Another group, such as `shadow`, opens files that the account must not read.
    // A unit of root keeps the list of process 1: systemd sets none for the group id 0, also with `User=root`.
    // Process 1 of a machine has no other group, so the list is empty, and in a container it can have root's.
    let groups = values("Groups");
    let none = account == ROOT && groups.is_empty() && status.contains("\nGroups:");
    if values("Gid") != [gid; 4] || !(none || groups == [gid]) {
        return Err(format!("the groups are not those of {account}"));
    }
    for set in SETS {
        let is = match values(set)[..] {
            [set] => u64::from_str_radix(set, 16).ok(),
            _ => None,
        };
        if is != Some(capabilities) {
            return Err(set.to_string());
        }
    }
    // Mode 2 is a filter of system calls.
    for (name, want) in [("NoNewPrivs", "1"), ("Seccomp", "2")] {
        if values(name) != [want] {
            return Err(name.to_string());
        }
    }
    Ok(())
}

/// The user id and the group id of the one line of the account.
fn ids_of<'a>(passwd: &'a str, account: &str) -> Option<(&'a str, &'a str)> {
    let mut ids = passwd.lines().filter_map(|line| {
        let mut fields = line.split(':');
        (fields.next() == Some(account)).then(|| fields.nth(1).zip(fields.next()))
    });
    match (ids.next(), ids.next()) {
        (Some(ids), None) => ids.filter(|(uid, gid)| !uid.is_empty() && !gid.is_empty()),
        _ => None,
    }
}

/// Whether `folder`, which is `/run` outside the tests, holds nothing but `systemd` with nothing but
/// `incoming` in it, which some versions of systemd leave in the empty `/run` of a service.
fn only_incoming(folder: &Path) -> Result<(), String> {
    let holds_only = |folder: &Path, name: &str| {
        let names = fsops::list_config(folder).ok();
        let names = names.ok_or_else(|| "/run cannot be listed".to_string())?;
        if names.iter().all(|found| found == name) {
            return Ok(!names.is_empty());
        }
        Err("/run is not empty".to_string())
    };
    if holds_only(folder, "systemd")? {
        holds_only(&folder.join("systemd"), "incoming")?;
    }
    Ok(())
}

/// Whether each of the folders below `root`, which is `/` outside the tests, holds only its names. A folder
/// that is not there holds none.
fn only_bound(root: &Path, folders: &Bound) -> Result<(), String> {
    for (folder, names) in folders {
        let path = root.join(folder.trim_start_matches('/'));
        if !fsops::exists_or_link(&path) {
            continue;
        }
        let found = fsops::list_config(&path).map_err(|_| format!("{folder} cannot be listed"))?;
        if !found.iter().all(|name| names.contains(&name.as_str())) {
            return Err(format!("{folder} has another name than the unit gives it"));
        }
    }
    Ok(())
}

/// Whether no mount that the server makes later can arrive. The limits of a unit cover only the mounts that
/// are there at the start of the service, so a later one would be open to it.
fn stays_as_it_is(mounts: &Mounts) -> Result<(), String> {
    match mounts.joined() {
        Some(folder) => Err(format!(
            "a new mount of the server can arrive in {}",
            folder.display()
        )),
        None => Ok(()),
    }
}

/// The first mount that takes writes besides the folders `writes`, whose links systemd follows. The other
/// services do not ask this: `ProtectSystem=strict` leaves `/root`, `/dev` and `/run/user` open to them.
fn other_writes(mounts: &Mounts, writes: &[&str]) -> Option<PathBuf> {
    let open = mounts.writable_besides(&mounts.real(writes));
    open.map(Path::to_path_buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWD: &str = "root:x:0:0::/root:/bin/sh\nseawall-check:x:994:894::/:/x\n\
                          seawall-files:x:993:893::/:/x\n\
                          seawall-read-ssh:x:992:892::/:/x\n\
                          seawall-read-firewall:x:991:891::/:/x\n\
                          seawall-fix-firewall:x:990:890::/:/x\n";

    /// The text of a process whose group is the one of the account with the id at the start of `uid`.
    fn status(uid: &str, sets: [&str; 5], privileges: &str, filter: &str) -> String {
        let sets: String = SETS
            .iter()
            .zip(sets)
            .map(|(name, set)| format!("{name}:\t{set:0>16}\n"))
            .collect();
        let gid = match uid.get(..3) {
            Some("994") => "894",
            Some("992") => "892",
            Some("991") => "891",
            Some("990") => "890",
            Some("0\t0") => "0",
            _ => "893",
        };
        format!(
            "Name:\tx\nUid:\t{uid}\nGid:\t{gid}\t{gid}\t{gid}\t{gid}\nGroups:\t{gid} \n\
             {sets}NoNewPrivs:\t{privileges}\n\
             Seccomp:\t{filter}\nSeccomp_filters:\t2\n"
        )
    }

    /// The fault: a limit of the unit is missing, and the service reads a request all the same.
    #[test]
    fn a_right_too_many_or_too_few_stops_the_service() {
        let own = "993\t993\t993\t993";
        let good = status(own, ["4"; 5], "1", "2");
        let files = |status: &str| rights_of(status, PASSWD, FILES_ACCOUNT, READ_SEARCH);
        assert_eq!(files(&good), Ok(()));
        let none = status("994\t994\t994\t994", ["0"; 5], "1", "2");
        assert_eq!(rights_of(&none, PASSWD, CHECK_ACCOUNT, 0), Ok(()));
        for (i, set) in SETS.iter().enumerate() {
            for other in ["6", "0", "1ffffffffff"] {
                let mut sets = ["4"; 5];
                sets[i] = other;
                let status = status(own, sets, "1", "2");
                assert_eq!(files(&status), Err(set.to_string()), "{other}");
            }
        }
        for (uid, account, set, right, others) in [
            (
                "992",
                READ_SSH_ACCOUNT,
                "4",
                READ_SEARCH,
                ["0", "1000", "1004"],
            ),
            (
                "991",
                READ_FIREWALL_ACCOUNT,
                "1000",
                NET_ADMIN,
                ["0", "4", "3000"],
            ),
            (
                "990",
                FIX_FIREWALL_ACCOUNT,
                "1000",
                NET_ADMIN,
                ["0", "1020", "1ffffffffff"],
            ),
            // The SSH fix without its mark, with one capability more, and as root with no limit.
            (
                "0",
                ROOT,
                "1000000000",
                BLOCK_SUSPEND,
                ["0", "1000000001", "1ffffffffff"],
            ),
        ] {
            let read = |set| {
                rights_of(
                    &status(&[uid; 4].join("\t"), [set; 5], "1", "2"),
                    PASSWD,
                    account,
                    right,
                )
            };
            assert_eq!(read(set), Ok(()), "{account}");
            for other in others {
                assert_eq!(read(other), Err("CapInh".to_string()), "{account} {other}");
            }
            assert!(
                rights_of(&good, PASSWD, account, right).is_err(),
                "{account}"
            );
        }
        // A unit of root keeps the groups of process 1: none on a machine, and the one of root in a container.
        for (groups, right) in [("", true), ("0 ", true), ("0 42 ", false), ("42 ", false)] {
            let status = status("0\t0\t0\t0", ["1000000000"; 5], "1", "2")
                .replace("Groups:\t0 ", &format!("Groups:\t{groups}"));
            let result = rights_of(&status, PASSWD, ROOT, BLOCK_SUSPEND);
            assert_eq!(result.is_ok(), right, "{groups:?}");
        }
        // Each other limit of the SSH fix.
        let mark = |uid: &str, privileges, filter| {
            let status = status(uid, ["1000000000"; 5], privileges, filter);
            rights_of(&status, "", ROOT, BLOCK_SUSPEND)
        };
        let root = "0\t0\t0\t0";
        assert_eq!(mark(root, "1", "2"), Ok(()));
        assert_eq!(mark(root, "0", "2"), Err("NoNewPrivs".to_string()));
        assert_eq!(mark(root, "1", "0"), Err("Seccomp".to_string()));
        assert!(mark("990\t0\t0\t0", "1", "2").is_err());
        let uid = "the user id is not that of seawall-files";
        for other in [
            "0\t0\t0\t0",
            "994\t994\t994\t994",
            "993\t0\t993\t993",
            "993\t993\t0\t993",
            "993\t993\t993",
        ] {
            let status = status(other, ["4"; 5], "1", "2");
            assert_eq!(files(&status), Err(uid.to_string()), "{other}");
        }
        // The group of another account, as the first one or as one more, such as `shadow`.
        let gid = "the groups are not those of seawall-files";
        for (line, other) in [
            ("Gid:\t893\t893\t893\t893", "Gid:\t893\t42\t893\t893"),
            ("Groups:\t893 ", "Groups:\t42 893 "),
            ("Groups:\t893 ", "Groups:\t"),
        ] {
            assert!(good.contains(line));
            let status = good.replace(line, other);
            assert_eq!(files(&status), Err(gid.to_string()), "{other}");
        }
        for (privileges, filter, what) in [("0", "2", "NoNewPrivs"), ("1", "0", "Seccomp")] {
            let status = status(own, ["4"; 5], privileges, filter);
            assert_eq!(files(&status), Err(what.to_string()));
        }
        // Each line that is missing.
        for name in ["Uid", "Gid", "Groups", "NoNewPrivs", "Seccomp"]
            .iter()
            .chain(&SETS)
        {
            let kept: Vec<&str> = good
                .lines()
                .filter(|line| !line.starts_with(&format!("{name}:")))
                .collect();
            assert!(files(&kept.join("\n")).is_err(), "{name}");
        }
        assert!(files("").is_err());
        let root = status("0\t0\t0\t0", ["1000000000"; 5], "1", "2").replace("Groups:\t0 \n", "");
        assert!(rights_of(&root, PASSWD, ROOT, BLOCK_SUSPEND).is_err());
        // The account is missing, has two lines, or is root.
        for passwd in [
            "",
            "seawall-files:x:993:893:\nseawall-files:x:993:893:\n",
            "seawall-files:x:0:893:\n",
        ] {
            assert!(rights_of(&good, passwd, FILES_ACCOUNT, READ_SEARCH).is_err());
        }
    }

    /// The fault: a service goes on although a mount that the server makes later can arrive in it.
    #[test]
    fn a_later_mount_stops_every_service_with_limits() {
        let mounts = |tag: &str| {
            let text = format!("1 0 0:1 / / ro {tag}- ext4 /dev/vda rw\n");
            Mounts::parse(&text).unwrap()
        };
        let why = "a new mount of the server can arrive in /";
        for service in [
            Service::Check,
            Service::Files,
            Service::ReadSsh,
            Service::ReadFirewall,
            Service::Fix(Kind::Ssh),
            Service::Fix(Kind::Firewall),
        ] {
            for tag in ["shared:1 ", "master:1 "] {
                let refused = places_of(service, &mounts(tag));
                assert_eq!(refused, Err(why.to_string()), "{}", service.name());
            }
        }
        assert_eq!(places_of(Service::Check, &mounts("")), Ok(None));
    }

    /// The fault: a folder that the unit of the SSH fix must close takes writes, also one that `/home` is a
    /// link to.
    #[test]
    fn a_folder_that_takes_writes_stops_the_ssh_fix() {
        let line = |id: usize, folder: &str, options: &str| {
            format!("{id} 1 0:{id} / {folder} {options} - ext4 /dev/vda rw\n")
        };
        let mut good = "1 0 0:1 / / ro - ext4 /dev/vda rw\n".to_string();
        for (i, folder) in SSH_WRITES.iter().enumerate() {
            good += &line(i + 2, folder, "rw");
        }
        let judged = |text: &str| other_writes(&Mounts::parse(text).unwrap(), &SSH_WRITES);
        assert_eq!(judged(&good), None);
        // The unit closes the folder that a link names, so a changed unit has a mount there.
        for folder in [
            "/etc",
            "/etc/ssh",
            "/home",
            "/home/a",
            "/root",
            "/srv/home",
            "/usr",
        ] {
            let with = |options| judged(&format!("{good}{}", line(9, folder, options)));
            let open = with("rw");
            assert_eq!(open, Some(PathBuf::from(folder)));
            // The fix stops there, and its undo only says so.
            let why = format!("sandbox_missing: {folder} is not read-only");
            assert_eq!(closed(open.clone()), Err(why));
            let line = format!("{folder} is not read-only. The undo goes on");
            assert_eq!(open.map(note), Some(line));
            assert_eq!(with("ro"), None);
        }
        let open_root = good.replace("/ / ro", "/ / rw");
        assert_eq!(judged(&open_root), Some(PathBuf::from("/")));
        assert_eq!(closed(None), Ok(()));
        // systemd puts the folder of the service at the target of a link.
        let dir = std::env::temp_dir().canonicalize().unwrap();
        let dir = dir.join(format!("seawall-writes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("data")).unwrap();
        std::os::unix::fs::symlink("data", dir.join("tmp")).unwrap();
        let (link, data) = (dir.join("tmp"), dir.join("data"));
        let mount = line(2, data.to_str().unwrap(), "rw");
        let mounts = Mounts::parse(&format!("1 0 0:1 / / ro - ext4 /dev/vda rw\n{mount}")).unwrap();
        assert_eq!(other_writes(&mounts, &[link.to_str().unwrap()]), None);
        assert_eq!(other_writes(&mounts, &["/tmp"]), Some(data));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The fault: a fix sees a file, a socket or a process that its unit does not give it.
    #[test]
    fn one_more_name_stops_a_fix() {
        for (folders, given, others) in [
            (
                SSH_FOLDERS,
                &[
                    "etc/ssh",
                    "proc/self",
                    "run/sshd",
                    "run/seawall-target/guard-ssh.sock",
                    "run/systemd/incoming",
                    "run/systemd/resolve/resolv.conf",
                    "run/systemd/resolve/stub-resolv.conf",
                    "var/lib/seawall-target/.lock",
                    "var/lib/seawall-target/ssh",
                ][..],
                &[
                    "proc/1",
                    "run/dbus",
                    "run/seawall-target/guard-firewall.sock",
                    "run/sshd/x",
                    "run/systemd/private",
                    "run/systemd/resolve/io.systemd.Resolve",
                    "var/lib/seawall-target/account",
                ][..],
            ),
            (
                FIREWALL_FOLDERS,
                &[
                    "lib64",
                    "proc/self",
                    "proc/1/mountinfo",
                    "run/host/os-release",
                    "run/systemd/incoming",
                    "run/seawall-target/guard-firewall.sock",
                ],
                &[
                    "srv",
                    "proc/2",
                    "proc/1/root",
                    "run/dbus",
                    "run/host/x",
                    "run/systemd/private",
                    "run/seawall-target/fix-ssh.sock",
                ],
            ),
        ] {
            sees_only(folders, given, others);
        }
    }

    fn sees_only(folders: &Bound, given: &[&str], others: &[&str]) {
        let root = std::env::temp_dir().join(format!("seawall-root-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let make = |name: &str| std::fs::create_dir_all(root.join(name)).unwrap();
        for name in given {
            make(name);
        }
        assert_eq!(only_bound(&root, folders), Ok(()));
        for name in others {
            make(name);
            assert!(only_bound(&root, folders).is_err(), "{name}");
            std::fs::remove_dir(root.join(name)).unwrap();
        }
        assert_eq!(only_bound(&root, folders), Ok(()));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn one_more_name_in_run_stops_the_reader() {
        let run = std::env::temp_dir().join(format!("seawall-run-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&run);
        let has = |name: &str| std::fs::create_dir_all(run.join(name)).unwrap();
        assert!(only_incoming(&run).is_err());
        has("");
        assert_eq!(only_incoming(&run), Ok(()));
        has("systemd/incoming");
        assert_eq!(only_incoming(&run), Ok(()));
        has("systemd/private");
        assert!(only_incoming(&run).is_err());
        std::fs::remove_dir(run.join("systemd/private")).unwrap();
        has("dbus");
        assert!(only_incoming(&run).is_err());
        std::fs::remove_dir_all(&run).unwrap();
    }
}
