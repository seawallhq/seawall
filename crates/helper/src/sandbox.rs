//! The self-check of a service that must run with few rights. An old systemd ignores a directive that
//! it does not know, and a person can change a unit. So the check service and its three readers look at
//! their own rights before they read a request, and stop with `sandbox_missing: <what>` when one is not
//! as the unit of `helper/` gives it. So do the service of the firewall fix and the one of its undo timer,
//! before a request or a change. The firewall reader needs this most: without its right, `nft` of
//! Ubuntu 20.04 prints no rules and exits 0.

use std::path::Path;

use protocol::tables::{CHECK_ACCOUNT, FILES_ACCOUNT, READ_FIREWALL_ACCOUNT, READ_SSH_ACCOUNT};

use crate::fsops;
use crate::kind::Kind;
use crate::way_in::Service;

/// The one capability of the file reader and of the SSH reader, `CAP_DAC_READ_SEARCH`, as the kernel
/// prints a set.
const READ_SEARCH: u64 = 1 << 2;

/// The one capability of the firewall reader and of the firewall fix, `CAP_NET_ADMIN`.
const NET_ADMIN: u64 = 1 << 12;

/// The capability sets of `/proc/self/status`.
const SETS: [&str; 5] = ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"];

/// The folders of the firewall fix that show what the unit binds, and every name that each of them can
/// have there. `lib64` is a name of amd64, and `host` one of systemd 255 and later. Any other name is a
/// file, a socket or a process that the unit does not give.
const FIX_FOLDERS: [(&str, &[&str]); 7] = [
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

/// The rights that a service must have.
struct Rights<'a> {
    /// The account, for the reason.
    account: &'a str,
    uid: &'a str,
    gid: &'a str,
    /// Each list of further groups that the process can have.
    groups: &'a [&'a [&'a str]],
    /// The value of each of [`SETS`].
    sets: [u64; 5],
}

/// Checks the rights of this process against those of the service. A service that runs as root with no
/// other limit has nothing to check. The undo of the firewall fix has the rights of that fix.
pub fn check(service: Service) -> Result<(), String> {
    let (account, capabilities) = match service {
        Service::Check => (CHECK_ACCOUNT, 0),
        Service::Files => (FILES_ACCOUNT, READ_SEARCH),
        Service::ReadSsh => (READ_SSH_ACCOUNT, READ_SEARCH),
        Service::ReadFirewall => (READ_FIREWALL_ACCOUNT, NET_ADMIN),
        Service::Fix(Kind::Firewall) => {
            return fix().map_err(|what| format!("sandbox_missing: {what}"));
        }
        Service::CheckRoot | Service::Fix(_) | Service::GuardFirewall => return Ok(()),
    };
    let (status, passwd) = (read("/proc/self/status"), read("/etc/passwd"));
    rights_of(&status, &passwd, account, capabilities)
        .and_then(|()| match service {
            Service::Files | Service::ReadFirewall => only_incoming(Path::new("/run")),
            _ => Ok(()),
        })
        .map_err(|what| format!("sandbox_missing: {what}"))
}

/// The text of a file. One that cannot be read gives an empty text, which has no line that a check needs.
fn read(path: &str) -> String {
    fsops::read_config(Path::new(path)).unwrap_or_default()
}

/// The check of the firewall fix and of its undo.
fn fix() -> Result<(), String> {
    rights(&read("/proc/self/status"), &FIX_RIGHTS)?;
    only_bound(Path::new("/"))
}

/// The firewall fix: root with one capability, which no program of it can add to.
const FIX_RIGHTS: Rights<'static> = Rights {
    account: "root",
    uid: "0",
    gid: "0",
    groups: &[&[], &["0"]],
    sets: [0, NET_ADMIN, NET_ADMIN, NET_ADMIN, 0],
};

/// What is wrong with the rights of a service that runs as an account of its own.
fn rights_of(status: &str, passwd: &str, account: &str, capabilities: u64) -> Result<(), String> {
    let (uid, gid) = ids_of(passwd, account).ok_or_else(|| format!("the account {account}"))?;
    if uid == "0" {
        return Err(format!("the user id is not that of {account}"));
    }
    let want = Rights {
        account,
        uid,
        gid,
        // Another group, such as `shadow`, opens files that the account must not read.
        groups: &[&[gid]],
        sets: [capabilities; 5],
    };
    rights(status, &want)
}

/// What is wrong with the rights in the text of `/proc/self/status`. A line that is missing is wrong
/// too.
fn rights(status: &str, want: &Rights<'_>) -> Result<(), String> {
    let values = |name: &str| -> Vec<&str> {
        let mut lines = status.lines();
        let line = lines.find_map(|line| line.strip_prefix(name)?.strip_prefix(':'));
        line.unwrap_or_default().split_ascii_whitespace().collect()
    };
    let account = want.account;
    if values("Uid") != [want.uid; 4] {
        return Err(format!("the user id is not that of {account}"));
    }
    let has_groups = status.lines().any(|line| line.starts_with("Groups:"));
    let groups = values("Groups");
    if values("Gid") != [want.gid; 4] || !has_groups || !want.groups.iter().any(|w| groups == *w) {
        return Err(format!("the groups are not those of {account}"));
    }
    for (set, capabilities) in SETS.into_iter().zip(want.sets) {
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

/// Whether `folder`, which is `/run` outside the tests, holds nothing but `systemd` with nothing but `incoming` in it, which some
/// versions of systemd leave in the empty `/run` of a service.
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

/// Whether each folder of [`FIX_FOLDERS`] below `root`, which is `/` outside the tests, holds only its
/// names. A folder that is not there holds none.
fn only_bound(root: &Path) -> Result<(), String> {
    for (folder, names) in FIX_FOLDERS {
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

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWD: &str = "root:x:0:0::/root:/bin/sh\nseawall-check:x:994:894::/:/x\n\
                          seawall-files:x:993:893::/:/x\n\
                          seawall-read-ssh:x:992:892::/:/x\n\
                          seawall-read-firewall:x:991:891::/:/x\n";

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
        // The account is missing, has two lines, or is root.
        for passwd in [
            "",
            "seawall-files:x:993:893:\nseawall-files:x:993:893:\n",
            "seawall-files:x:0:893:\n",
        ] {
            assert!(rights_of(&good, passwd, FILES_ACCOUNT, READ_SEARCH).is_err());
        }
    }

    /// The fault: the firewall fix runs as root with a capability more or less than its one.
    #[test]
    fn another_right_stops_the_firewall_fix() {
        let own = ["0", "1000", "1000", "1000", "0"];
        let of = |sets, groups: &str| {
            let text = status("0\t0\t0\t0", sets, "1", "2");
            text.replace("Gid:\t893\t893\t893\t893", "Gid:\t0\t0\t0\t0")
                .replace("Groups:\t893 ", groups)
        };
        for groups in ["Groups:\t ", "Groups:\t0 "] {
            assert_eq!(rights(&of(own, groups), &FIX_RIGHTS), Ok(()), "{groups}");
        }
        let cannot = |text: &str| rights(text, &FIX_RIGHTS).unwrap_err();
        for groups in ["Groups:\t0 42 ", "Groups:\t42 ", ""] {
            assert!(cannot(&of(own, groups)).contains("groups"), "{groups}");
        }
        for (i, set) in SETS.iter().enumerate() {
            // `CAP_DAC_READ_SEARCH` as well, every right, and the other value of the set.
            for other in [
                "1004",
                "1ffffffffff",
                if own[i] == "0" { "1000" } else { "0" },
            ] {
                let mut sets = own;
                sets[i] = other;
                assert_eq!(cannot(&of(sets, "Groups:\t0 ")), *set, "{other}");
            }
        }
        let good = of(own, "Groups:\t0 ");
        for (line, other) in [
            ("NoNewPrivs:\t1", "NoNewPrivs:\t0"),
            ("Seccomp:\t2", "Seccomp:\t0"),
            ("Uid:\t0", "Uid:\t993"),
        ] {
            cannot(&good.replace(line, other));
        }
    }

    /// The fault: the firewall fix sees a file, a socket or a process that its unit does not give it.
    #[test]
    fn one_more_name_stops_the_firewall_fix() {
        let root = std::env::temp_dir().join(format!("seawall-root-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let make = |name: &str| std::fs::create_dir_all(root.join(name)).unwrap();
        for name in [
            "lib64",
            "proc/self",
            "proc/1/mountinfo",
            "run/host/os-release",
            "run/systemd/incoming",
            "run/seawall-target/guard-firewall.sock",
        ] {
            make(name);
        }
        assert_eq!(only_bound(&root), Ok(()));
        for name in [
            "srv",
            "proc/2",
            "proc/1/root",
            "run/dbus",
            "run/host/x",
            "run/systemd/private",
            "run/seawall-target/fix-ssh.sock",
        ] {
            make(name);
            assert!(only_bound(&root).is_err(), "{name}");
            std::fs::remove_dir(root.join(name)).unwrap();
        }
        assert_eq!(only_bound(&root), Ok(()));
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
