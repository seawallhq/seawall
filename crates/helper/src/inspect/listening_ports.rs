//! The read of `listening_ports`: the sockets, the unit of each and the ruleset.

use std::collections::{BTreeMap, BTreeSet};

use protocol::parse::{
    nft_input,
    ss::{self, Owner, Socket},
};
use protocol::tables::Program;

use super::{Cannot, Host, ruleset, run_ok};

const SS_FAILED: &str = "ss failed";

/// The most runs of `ss --cgroup` for one read. `ss` can miss the name of a control group while another one
/// goes away, and then a new run finds it.
const RUNS: u32 = 3;

/// One line for each distinct listening socket, sorted, or `none`.
pub(super) fn listening_ports(host: &dyn Host) -> Result<String, Cannot> {
    let sockets = sockets(host)?;
    if sockets.is_empty() {
        return Ok("none".to_string());
    }
    let ruled = nft_input::RuledPorts::read(&ruleset(host)?)?;
    let lines: BTreeSet<(&str, u16, &str, &str, &str)> = sockets
        .iter()
        .map(|s| {
            (
                s.protocol,
                s.port,
                if s.local { "local" } else { "non-local" },
                match &s.owner {
                    Owner::Unit(unit) => unit,
                    Owner::Unknown | Owner::Unreachable => "-",
                },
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

/// The sockets of the last run with the unit of each. `ss` needs no right for that. A name that every run
/// misses is unknown, such as the one of a socket of the kernel whose unit has ended.
fn sockets(host: &dyn Host) -> Result<Vec<Socket>, Cannot> {
    let mut tries = 1;
    let mut earlier = Vec::new();
    loop {
        let (output, stderr) = host
            .run_with_stderr(Program::Ss, &["-Hlntu", "--cgroup"])
            .map_err(|_| Cannot::new(SS_FAILED))?;
        if !output.success() {
            if !lacks_the_option(&stderr) {
                return Err(Cannot::new(SS_FAILED));
            }
            return Ok(ss::sockets(&run_ok(
                host,
                Program::Ss,
                &["-Hlntu"],
                SS_FAILED,
            )?)?);
        }
        let mut sockets = ss::sockets(&output.text())?;
        keep_names(&mut sockets, earlier);
        if tries == RUNS || sockets.iter().all(|s| s.owner != Owner::Unreachable) {
            return Ok(sockets);
        }
        earlier = sockets;
        tries += 1;
    }
}

/// Gives a socket that this run could not name the unit that an earlier run found. `ss` gives a socket no
/// number, so sockets with the same port and reach are alike. A unit that this run found for one of them is
/// not given to another one, which stays unknown.
fn keep_names(sockets: &mut [Socket], earlier: Vec<Socket>) {
    let alike = |s: &Socket| (s.protocol, s.port, s.local, s.v4, s.v6);
    let mut names: BTreeMap<_, Vec<Owner>> = BTreeMap::new();
    for socket in earlier {
        if matches!(socket.owner, Owner::Unit(_)) {
            let owners = names.entry(alike(&socket)).or_default();
            owners.push(socket.owner);
        }
    }
    for socket in &*sockets {
        if let Some(owners) = names.get_mut(&alike(socket))
            && let Some(at) = owners.iter().position(|owner| *owner == socket.owner)
        {
            owners.swap_remove(at);
        }
    }
    for socket in sockets {
        if socket.owner == Owner::Unreachable
            && let Some(owner) = names.get_mut(&alike(socket)).and_then(Vec::pop)
        {
            socket.owner = owner;
        }
    }
}

/// Whether `ss` is one without `--cgroup`, as that of Ubuntu 20.04. Then every unit is unknown.
fn lacks_the_option(stderr: &[u8]) -> bool {
    String::from_utf8_lossy(stderr).contains("unrecognized option '--cgroup'")
}

#[cfg(test)]
mod tests {
    use protocol::facts::Fact;

    use crate::inspect::testing::*;

    const SS: &str = "ss -Hlntu --cgroup";
    const PLAIN_SS: &str = "ss -Hlntu";

    #[test]
    fn listening_ports_reads_the_recordings() {
        for (recording, rules, want) in [
            (
                "debian-13",
                "debian-clean.nft",
                "tcp 22 non-local ssh.service no\n\
                 tcp 53 local systemd-resolved.service no\n\
                 tcp 5355 non-local systemd-resolved.service no\n\
                 udp 53 local systemd-resolved.service no\n\
                 udp 5355 non-local systemd-resolved.service no",
            ),
            (
                "ubuntu-24.04",
                "ubuntu-clean.nft",
                "tcp 22 non-local ssh.socket no\n\
                 tcp 53 local systemd-resolved.service no\n\
                 udp 53 local systemd-resolved.service no",
            ),
        ] {
            let sockets = fixture("ss", &format!("{recording}.ss-Hlntu--cgroup"));
            let fake =
                Fake::new()
                    .program(SS, 0, &sockets)
                    .program(RULESET, 0, &fixture("nft", rules));
            assert_eq!(fake.read(Fact::ListeningPorts, None).unwrap(), want);
            assert_eq!(*fake.ran.borrow(), [SS, RULESET]);
        }
    }

    /// The fault: the `ss` of Ubuntu 20.04, which has no `--cgroup`, makes the whole fact fail, or another
    /// failure of `ss` is hidden behind a value with no unit.
    #[test]
    fn listening_ports_without_the_option() {
        let read = |stderr: &str| {
            let fake = Fake::new()
                .answers(SS, vec![Answer::failed(255, stderr.as_bytes())])
                .program(PLAIN_SS, 0, &fixture("ss", "ubuntu-20.04.ss-Hlntu"))
                .program(RULESET, 0, "");
            fake.read(Fact::ListeningPorts, None)
        };
        // The first lines that this `ss` prints.
        let old = "/bin/ss: unrecognized option '--cgroup'\nUsage: ss [ OPTIONS ]\n";
        assert_eq!(
            read(old).unwrap(),
            "tcp 22 non-local - no\ntcp 53 local - no\nudp 53 local - no"
        );
        for other in ["", "Cannot open netlink socket: Permission denied\n"] {
            assert_eq!(read(other).unwrap_err(), "ss failed");
        }
    }

    /// The fault: a name that one run of `ss` misses stays lost, or the new runs never end.
    #[test]
    fn listening_ports_asks_again_for_a_missing_name() {
        let line = |cgroup: &str| format!("tcp LISTEN 0 1 0.0.0.0:22 0.0.0.0:* cgroup:{cgroup}\n");
        let missing = || Answer::exit(0, &line("unreachable:e94"));
        let found = || Answer::exit(0, &line("/system.slice/ssh.service"));
        for (answers, unit, runs) in [
            (vec![found(), missing()], "ssh.service", 1),
            (vec![missing(), found()], "ssh.service", 2),
            (vec![missing(), missing(), missing(), found()], "-", 3),
        ] {
            let fake = Fake::new().answers(SS, answers).program(RULESET, 0, "");
            let value = fake.read(Fact::ListeningPorts, None).unwrap();
            assert_eq!(value, format!("tcp 22 non-local {unit} no"));
            assert_eq!(fake.ran.borrow().len(), runs + 1);
        }
    }

    /// The fault: a socket that no run can name makes the last run count, so the name that an earlier run
    /// found for another socket is lost. Or it gets the name of another socket on its port.
    #[test]
    fn listening_ports_keeps_the_names_of_earlier_runs() {
        let a = "/system.slice/a.service";
        let b = "/system.slice/b.service";
        let gone = "unreachable:e94";
        for (runs, want) in [
            // The last run misses the name of the first port.
            ([[a, gone], [a, gone], [gone, gone]], ["a.service", "-"]),
            // Each run misses another name, so the second one ends the search.
            (
                [[a, gone], [gone, b], [gone, gone]],
                ["a.service", "b.service"],
            ),
            // The name of the other socket is found every time.
            ([[a, gone], [a, gone], [a, gone]], ["a.service", "-"]),
        ] {
            // Two sockets of one port, and two ports.
            for (ports, second) in [([80, 80], 80), ([80, 443], 443)] {
                let answers = runs.map(|names| {
                    let line = |(port, name)| {
                        format!("tcp LISTEN 0 1 0.0.0.0:{port} 0.0.0.0:* cgroup:{name}\n")
                    };
                    Answer::exit(
                        0,
                        &ports.into_iter().zip(names).map(line).collect::<String>(),
                    )
                });
                let fake = Fake::new()
                    .answers(SS, answers.to_vec())
                    .program(RULESET, 0, "");
                let mut lines = vec![(80, want[0].to_string()), (second, want[1].to_string())];
                lines.sort();
                let lines: Vec<String> = lines
                    .iter()
                    .map(|(port, unit)| format!("tcp {port} non-local {unit} no"))
                    .collect();
                assert_eq!(
                    fake.read(Fact::ListeningPorts, None).unwrap(),
                    lines.join("\n"),
                    "{runs:?}"
                );
            }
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
                .program(SS, 0, &sockets)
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
        let none = Fake::new().program(SS, 0, "");
        assert_eq!(none.read(Fact::ListeningPorts, None).unwrap(), "none");
        let many = |n: u32| {
            let sockets: String = (0..n)
                .flat_map(|i| ["tcp LISTEN", "udp UNCONN"].map(|s| (s, i)))
                .map(|(s, i)| format!("{s} 0 0 10.0.0.1:{} 0.0.0.0:*\n", 10_000 + i))
                .collect();
            Fake::new()
                .program(SS, 0, &sockets)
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
            Fake::new().program(SS, 1, ss),
            Fake::new().signal(SS),
        ] {
            assert_eq!(read(fake), "ss failed");
        }
        assert_eq!(
            read(Fake::new().program(SS, 0, "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n")),
            "ss printed a socket of an unexpected form"
        );
        assert_eq!(
            read(Fake::new().program(SS, 0, ss).program(RULESET, 1, "")),
            "nft list ruleset failed: exit 1 (10 tries, the rules may have changed during each of them)"
        );
        assert_eq!(
            read(
                Fake::new()
                    .program(SS, 0, ss)
                    .program(RULESET, 0, "table inet f {\n")
            ),
            "nft printed a ruleset of an unexpected form"
        );
    }
}
