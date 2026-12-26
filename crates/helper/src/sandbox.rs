//! The self-check of a service that must run with few rights. An old systemd ignores a directive that
//! it does not know, and a person can change a unit. So the check service and its three readers look at
//! their own rights before they read a request, and stop with `sandbox_missing: <what>` when one is not
//! as the unit of `helper/` gives it. The firewall reader needs this most: without its right, `nft` of
//! Ubuntu 20.04 prints no rules and exits 0.

use std::path::Path;

use protocol::tables::{CHECK_ACCOUNT, FILES_ACCOUNT, READ_FIREWALL_ACCOUNT, READ_SSH_ACCOUNT};

use crate::fsops;
use crate::way_in::Service;

/// The one capability of the file reader and of the SSH reader, `CAP_DAC_READ_SEARCH`, as the kernel
/// prints a set.
const READ_SEARCH: u64 = 1 << 2;

/// The one capability of the firewall reader, `CAP_NET_ADMIN`.
const NET_ADMIN: u64 = 1 << 12;

/// The capability sets of `/proc/self/status`.
const SETS: [&str; 5] = ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"];

/// Checks the rights of this process against those of the service. A service that runs as root with no
/// other limit has nothing to check.
pub fn check(service: Service) -> Result<(), String> {
    let (account, capabilities) = match service {
        Service::Check => (CHECK_ACCOUNT, 0),
        Service::Files => (FILES_ACCOUNT, READ_SEARCH),
        Service::ReadSsh => (READ_SSH_ACCOUNT, READ_SEARCH),
        Service::ReadFirewall => (READ_FIREWALL_ACCOUNT, NET_ADMIN),
        Service::CheckRoot | Service::Fix(_) => return Ok(()),
    };
    // A file that cannot be read gives an empty text, which has no line that the check needs.
    let read = |path: &str| fsops::read_config(Path::new(path)).unwrap_or_default();
    let (status, passwd) = (read("/proc/self/status"), read("/etc/passwd"));
    rights(&status, &passwd, account, capabilities)
        .and_then(|()| match service {
            Service::Files | Service::ReadFirewall => only_incoming(Path::new("/run")),
            _ => Ok(()),
        })
        .map_err(|what| format!("sandbox_missing: {what}"))
}

/// What is wrong with the rights in the text of `/proc/self/status`. A line that is missing is wrong
/// too.
fn rights(status: &str, passwd: &str, account: &str, capabilities: u64) -> Result<(), String> {
    let values = |name: &str| -> Vec<&str> {
        let mut lines = status.lines();
        let line = lines.find_map(|line| line.strip_prefix(name)?.strip_prefix(':'));
        line.unwrap_or_default().split_ascii_whitespace().collect()
    };
    let (uid, gid) = ids_of(passwd, account).ok_or_else(|| format!("the account {account}"))?;
    let uids = values("Uid");
    if uid == "0" || uids.len() != 4 || uids.iter().any(|id| *id != uid) {
        return Err(format!("the user id is not that of {account}"));
    }
    // Another group, such as `shadow`, opens files that the account must not read.
    let gids = values("Gid");
    if gids.len() != 4 || gids.iter().any(|id| *id != gid) || values("Groups") != [gid] {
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
        let files = |status: &str| rights(status, PASSWD, FILES_ACCOUNT, READ_SEARCH);
        assert_eq!(files(&good), Ok(()));
        let none = status("994\t994\t994\t994", ["0"; 5], "1", "2");
        assert_eq!(rights(&none, PASSWD, CHECK_ACCOUNT, 0), Ok(()));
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
                rights(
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
            assert!(rights(&good, PASSWD, account, right).is_err(), "{account}");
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
            assert!(rights(&good, passwd, FILES_ACCOUNT, READ_SEARCH).is_err());
        }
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
