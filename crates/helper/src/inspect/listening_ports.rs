//! The read of `listening_ports`: the sockets, the unit of each and the ruleset.

use std::collections::{BTreeMap, BTreeSet};

use protocol::parse::{cgroup, nft_input, ss};
use protocol::tables::Program;

use super::{Cannot, Host, ruleset, run_ok};

/// One line for each distinct listening socket, sorted, or `none`.
pub(super) fn listening_ports(host: &dyn Host) -> Result<String, Cannot> {
    let sockets = ss::sockets(&run_ok(host, Program::Ss, &["-Hlntup"], "ss failed")?)?;
    if sockets.is_empty() {
        return Ok("none".to_string());
    }
    // Each process is read once, right after `ss` named it.
    let mut units: BTreeMap<u32, Option<String>> = BTreeMap::new();
    for pid in sockets.iter().flat_map(|s| &s.pids) {
        units.entry(*pid).or_insert_with(|| {
            let text = host.cgroup(*pid).ok()?;
            cgroup::unit(&text).map(str::to_string)
        });
    }
    let ruled = nft_input::RuledPorts::read(&ruleset(host)?)?;
    let lines: BTreeSet<(&str, u16, &str, &str, &str)> = sockets
        .iter()
        .map(|s| {
            (
                s.protocol,
                s.port,
                if s.local { "local" } else { "non-local" },
                owner(&s.pids, &units).unwrap_or("-"),
                if ruled.has(s) { "yes" } else { "no" },
            )
        })
        .collect();
    Ok(lines
        .into_iter()
        .map(|(protocol, port, scope, unit, ruled)| {
            format!("{protocol} {port} {scope} {unit} {ruled}")
        })
        .collect::<Vec<_>>()
        .join("\n"))
}

/// The one unit of the processes that hold a socket. systemd, pid 1, also holds the socket of a
/// service that it starts on the first connection, so it counts only when it is alone.
fn owner<'a>(pids: &[u32], units: &'a BTreeMap<u32, Option<String>>) -> Option<&'a str> {
    let mut found = None;
    for pid in pids.iter().filter(|pid| **pid != 1 || pids.len() == 1) {
        let unit = units.get(pid)?.as_deref()?;
        if found.is_some_and(|f| f != unit) {
            return None;
        }
        found = Some(unit);
    }
    found
}

#[cfg(test)]
mod tests {
    use protocol::facts::Fact;

    use crate::inspect::testing::*;

    fn unit_line(unit: &str) -> String {
        format!("0::/system.slice/{unit}\n")
    }

    #[test]
    fn listening_ports_reads_the_range_recordings() {
        // The processes of the recordings, and the units that the images run them in.
        type Machine<'a> = (&'a str, &'a [(u32, &'a str)], &'a str);
        let machines: [Machine<'_>; 2] = [
            (
                "debian-clean",
                &[
                    (365, "systemd-resolved.service"),
                    (649, "systemd-networkd.service"),
                    (771, "ssh.service"),
                ],
                "tcp 22 non-local ssh.service no\n\
                 tcp 53 local systemd-resolved.service no\n\
                 tcp 5355 non-local systemd-resolved.service no\n\
                 udp 53 local systemd-resolved.service no\n\
                 udp 68 non-local systemd-networkd.service no\n\
                 udp 5355 non-local systemd-resolved.service no",
            ),
            (
                "ubuntu-clean",
                &[
                    (494, "systemd-resolved.service"),
                    (666, "systemd-networkd.service"),
                    (995, "ssh.service"),
                ],
                "tcp 22 non-local ssh.service no\n\
                 tcp 53 local systemd-resolved.service no\n\
                 udp 53 local systemd-resolved.service no\n\
                 udp 68 non-local systemd-networkd.service no",
            ),
        ];
        for (machine, processes, want) in machines {
            let mut fake = Fake::new()
                .program(
                    "ss -Hlntup",
                    0,
                    &fixture("ss", &format!("{machine}.ss-Hlntup")),
                )
                .program(RULESET, 0, &fixture("nft", &format!("{machine}.nft")));
            for (pid, unit) in processes {
                fake.cgroups.insert(*pid, unit_line(unit));
            }
            fake.cgroups.insert(1, "0::/init.scope\n".to_string());
            assert_eq!(fake.read(Fact::ListeningPorts, None).unwrap(), want);
            // One read for each process, not for each socket.
            let mut read = fake.cgroups_read.borrow().clone();
            read.sort_unstable();
            let mut pids: Vec<u32> = processes.iter().map(|(pid, _)| *pid).collect();
            if machine.starts_with("ubuntu") {
                pids.insert(0, 1);
            }
            assert_eq!(read, pids, "{machine}");
            assert_eq!(*fake.ran.borrow(), ["ss -Hlntup", RULESET]);
            // A second read is a new read of the state at that time.
            fake.cgroups.clear();
            let gone = fake.read(Fact::ListeningPorts, None).unwrap();
            assert!(gone.lines().all(|l| l.ends_with(" - no")), "{gone}");
        }
    }

    #[test]
    fn listening_ports_owners() {
        let read = |users: &str, cgroups: &[(u32, &str)]| {
            let mut fake = Fake::new()
                .program(
                    "ss -Hlntup",
                    0,
                    &format!("tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* {users}\n"),
                )
                .program(RULESET, 0, &fixture("nft", "ufw-allow.nft"));
            for (pid, unit) in cgroups {
                fake.cgroups.insert(*pid, unit_line(unit));
            }
            fake.read(Fact::ListeningPorts, None).unwrap()
        };
        let two = "users:((\"a\",pid=7,fd=3),(\"b\",pid=8,fd=3))";
        let with_systemd = "users:((\"a\",pid=7,fd=3),(\"systemd\",pid=1,fd=9))";
        let systemd = "users:((\"systemd\",pid=1,fd=9))";
        for (users, cgroups, owner) in [
            (two, &[(7, "x.service"), (8, "x.service")][..], "x.service"),
            (two, &[(7, "x.service"), (8, "y.service")], "-"),
            (two, &[(7, "x.service")], "-"),
            (
                with_systemd,
                &[(1, "init.scope"), (7, "x.service")],
                "x.service",
            ),
            (with_systemd, &[(1, "init.scope")], "-"),
            (systemd, &[(1, "init.scope")], "init.scope"),
            ("", &[(1, "init.scope")], "-"),
        ] {
            assert_eq!(
                read(users, cgroups),
                format!("tcp 22 non-local {owner} yes"),
                "{users} {cgroups:?}"
            );
        }
    }

    /// A rule for IPv4 only leaves the port of an IPv6 or a dual-family socket without a rule.
    #[test]
    fn listening_ports_ruled_for_each_family() {
        let rules = "table ip filter {\n\tchain input {\n\t\ttype filter hook input priority 0; policy drop;\n\t\ttcp dport 8080 accept\n\t}\n}\n";
        for (addresses, want) in [
            (&["0.0.0.0"][..], "tcp 8080 non-local - yes"),
            (&["[2001:db8::1]"], "tcp 8080 non-local - no"),
            (&["[::]"], "tcp 8080 non-local - no"),
            (&["*"], "tcp 8080 non-local - no"),
            (
                &["0.0.0.0", "[::]"],
                "tcp 8080 non-local - no\ntcp 8080 non-local - yes",
            ),
        ] {
            let sockets: String = addresses
                .iter()
                .map(|a| format!("tcp LISTEN 0 128 {a}:8080 *:*\n"))
                .collect();
            let fake = Fake::new()
                .program("ss -Hlntup", 0, &sockets)
                .program(RULESET, 0, rules);
            assert_eq!(
                fake.read(Fact::ListeningPorts, None).unwrap(),
                want,
                "{addresses:?}"
            );
        }
    }

    #[test]
    fn listening_ports_without_a_socket_and_over_the_limit() {
        let none = Fake::new().program("ss -Hlntup", 0, "");
        assert_eq!(none.read(Fact::ListeningPorts, None).unwrap(), "none");
        let many = |n: u32| {
            let sockets: String = (0..n)
                .flat_map(|i| ["tcp LISTEN", "udp UNCONN"].map(|s| (s, i)))
                .map(|(s, i)| format!("{s} 0 0 10.0.0.1:{} 0.0.0.0:*\n", 10_000 + i))
                .collect();
            Fake::new()
                .program("ss -Hlntup", 0, &sockets)
                .program(RULESET, 0, "")
                .read(Fact::ListeningPorts, None)
        };
        // `tcp 10000 non-local - no` and its line feed have 25 bytes.
        let most = 262_144 / 25 / 2;
        let value = many(most).unwrap();
        assert!(value.len() > 65_536 && value.len() < 262_144);
        assert_eq!(
            many(most + 1).unwrap_err(),
            "the value has an unexpected form"
        );
    }

    #[test]
    fn listening_ports_reasons() {
        let ss = "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n";
        let read = |fake: Fake| fake.read(Fact::ListeningPorts, None).unwrap_err();
        for fake in [
            Fake::new(),
            Fake::new().program("ss -Hlntup", 1, ss),
            Fake::new().signal("ss -Hlntup"),
        ] {
            assert_eq!(read(fake), "ss failed");
        }
        assert_eq!(
            read(Fake::new().program("ss -Hlntup", 0, "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n")),
            "ss printed a socket of an unexpected form"
        );
        for fake in [
            Fake::new(),
            Fake::new().program(RULESET, 1, ""),
            Fake::new().signal(RULESET),
        ] {
            assert_eq!(
                read(fake.program("ss -Hlntup", 0, ss)),
                "nft list ruleset failed"
            );
        }
        assert_eq!(
            read(
                Fake::new()
                    .program("ss -Hlntup", 0, ss)
                    .program(RULESET, 0, "table inet f {\n")
            ),
            "nft printed a ruleset of an unexpected form"
        );
    }
}
