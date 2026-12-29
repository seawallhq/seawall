//! The comparisons of the health checks `ports_unchanged` and `units_unchanged`: the values of
//! `listening_ports` and `active_units` from before a step against those from after it.
//!
//! They are pure functions of the values, so `health.rs` keeps the reads, the connections and the
//! time limits. Some ports and units end in normal use, and a fix must not be reversed for them. The
//! closed list of these is [`ends_with_its_user`], [`undo_service`], [`stops_when_unused`] and
//! [`client_socket`]. See "Health types" of docs/designs/check_library.md.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::ops::RangeInclusive;

use protocol::args::valid_plan_id;
use protocol::names::SshNames;

/// The first port or unit that the step cost the target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lost {
    /// The port as `tcp/5432`, or the name of the unit.
    pub item: String,
    /// What was compared, with the line of the fact from before the step and the one from after it.
    /// The record keeps only the head of a long value, so the two lines stand here.
    pub detail: String,
}

/// The ports of a target that get a TCP connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reachable {
    /// The ports, lowest first.
    pub ports: Vec<u16>,
    /// The number of ports over the limit, which get no connection.
    pub over: usize,
}

/// The units that tell nothing about the program of a port. `-` is a socket whose unit nobody knows.
/// `init.scope` is systemd itself: it opens the port of a socket unit there when the kernel refuses it a
/// BPF program, such as in some containers.
const NO_PROGRAM: [&str; 2] = ["-", "init.scope"];

/// The default range of the ports that Linux gives to client sockets. A target can have another one
/// (`net.ipv4.ip_local_port_range`), which no fact gives.
const CLIENT_PORTS: RangeInclusive<u16> = 32768..=60999;

/// The usual port of WireGuard, the one known port of a server in [`CLIENT_PORTS`].
const WIREGUARD_PORT: u16 = 51820;

/// The types of the services that stay for as long as they run. `oneshot` is a job that ends, and
/// `idle` is a console login.
const LONG_RUNNING: [&str; 6] = [
    "simple",
    "exec",
    "forking",
    "notify",
    "dbus",
    "notify-reload",
];

/// Whether the unit ends with a person's login or with one connection:
///
/// *   `user@<uid>.service` and `session-<id>.scope` end when the person logs out.
/// *   An instance of a socket with `Accept=yes`, such as `ssh@0-<address>:22-<address>:50000`, ends
///     with its connection, which can be the gateway's own.
fn ends_with_its_user(unit: &str) -> bool {
    if let Some(name) = unit.strip_suffix(".scope") {
        return name.starts_with("session-");
    }
    let Some((prefix, instance)) = unit
        .strip_suffix(".service")
        .and_then(|name| name.split_once('@'))
    else {
        return false;
    };
    (prefix == "user" && is_number(instance)) || is_connection(instance)
}

/// Whether this is the instance name that systemd gives a connection over IPv4 or IPv6:
/// `<n>-<address>:<port>-<address>:<port>`, with the cookie of the socket after `<n>` in newer
/// versions. The name for an `AF_UNIX` socket, `<n>-<pid>-<uid>`, is only numbers, as in
/// `backup@2026-01-02.service`, so it does not count here and such a unit is compared.
fn is_connection(instance: &str) -> bool {
    let parts: Vec<&str> = instance.split('-').collect();
    let (numbers, ends) = match parts[..] {
        [n, here, peer] => ([n, n], [here, peer]),
        [n, cookie, here, peer] => ([n, cookie], [here, peer]),
        _ => return false,
    };
    numbers.into_iter().all(is_number)
        && ends.into_iter().all(|end| {
            end.rsplit_once(':').is_some_and(|(address, port)| {
                address.parse::<IpAddr>().is_ok() && port.parse::<u16>().is_ok()
            })
        })
}

fn is_number(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
}

/// The start of the name of Seawall's own undo services, as `protocol::recipe::UndoTimer` writes them. A
/// plan id and `.service` follow it.
const UNDO_SERVICES: [&str; 3] = [
    "seawall-reverse-",
    "seawall-undo-ssh@",
    "seawall-undo-firewall@",
];

/// Whether this is the service that undoes a plan. It ends when that undo ends, and it can belong to
/// another plan: one server can have a plan under a second name of the scope file, or from a second
/// gateway. Its result says nothing about this step, so it is left out in every state.
fn undo_service(unit: &str) -> bool {
    unit.strip_suffix(".service").is_some_and(|name| {
        UNDO_SERVICES
            .iter()
            .any(|start| name.strip_prefix(start).is_some_and(valid_plan_id))
    })
}

/// Whether the service stops by itself when nothing uses it. systemd's four services start on
/// request and end when they are idle, and PackageKit and fwupd end after 5 idle minutes. Only a
/// clean stop is left out: a failure of one still counts.
fn stops_when_unused(unit: &str) -> bool {
    matches!(
        unit,
        "systemd-hostnamed.service"
            | "systemd-localed.service"
            | "systemd-timedated.service"
            | "systemd-machined.service"
            | "packagekit.service"
            | "fwupd.service"
    )
}

/// Whether a line can be the socket of a client, which ends with its answer: a UDP port of the
/// client range. WireGuard's usual port is compared for every unit, because the kernel's socket has the
/// unit that made it, such as `networking.service`, or `-` after that unit has ended. So a client socket
/// that gets this port by chance counts as a lost port when it ends.
fn client_socket(port: &Port<'_>) -> bool {
    port.protocol == "udp" && CLIENT_PORTS.contains(&port.number) && !wireguard(port)
}

/// Whether the line is on the usual port of WireGuard. Its socket stays when the login session that made
/// it ends, so [`ends_with_its_user`] does not count for it.
fn wireguard(port: &Port<'_>) -> bool {
    port.protocol == "udp" && port.number == WIREGUARD_PORT
}

/// The end of the detail of a [`Lost`]: the compared line from before the step and the one from
/// after it.
fn lines(before: &str, after: Option<&str>) -> String {
    let after = after.map_or("none".to_string(), |line| format!("\"{line}\""));
    format!("line before: \"{before}\", line after: {after}")
}

/// A line of `listening_ports`.
#[derive(Debug, Clone, Copy)]
struct Port<'a> {
    /// The whole line.
    line: &'a str,
    protocol: &'a str,
    number: u16,
    non_local: bool,
    owner: &'a str,
}

/// The lines of a value of `listening_ports`. The reader has checked the form of the value, and
/// `none` gives no line.
fn ports(value: &str) -> impl Iterator<Item = Port<'_>> {
    value.lines().filter_map(|line| {
        let mut fields = line.split(' ');
        Some(Port {
            line,
            protocol: fields.next()?,
            number: fields.next()?.parse().ok()?,
            non_local: fields.next()? == "non-local",
            owner: fields.next()?,
        })
    })
}

/// The lines that the check compares: all but the ports that the step closes and those that end in
/// normal use.
fn compared<'a>(value: &'a str, expected_closed: &[u16]) -> impl Iterator<Item = Port<'a>> {
    ports(value).filter(|port| {
        !expected_closed.contains(&port.number)
            && (wireguard(port) || !ends_with_its_user(port.owner))
            && !client_socket(port)
    })
}

/// The ports to connect to before the step: the compared TCP ports that listen on a non-local
/// address, lowest first and at most `limit`. The ports of the SSH server get no connection, because
/// `ssh_reconnect` tests the login and `ufw limit` counts the connections there: `target_port`, the
/// port of the scope file, and each port of a unit of `ssh`, which differs behind a port forward. `ssh`
/// has the names of the target's family.
/// When no TCP port has one of these units, each TCP port with a unit of [`NO_PROGRAM`] can be the SSH
/// port and gets no connection. [`lost_port`] still compares it.
pub fn reachable(
    value: &str,
    ssh: &SshNames,
    target_port: u16,
    expected_closed: &[u16],
    limit: usize,
) -> Reachable {
    let tcp = || ports(value).filter(|p| p.protocol == "tcp");
    let known = tcp().any(|p| ssh.has(p.owner));
    let skipped: BTreeSet<u16> = tcp()
        .filter(|p| ssh.has(p.owner) || (!known && NO_PROGRAM.contains(&p.owner)))
        .map(|p| p.number)
        .chain([target_port])
        .collect();
    let mut ports: Vec<u16> = compared(value, expected_closed)
        .filter(|p| p.protocol == "tcp" && p.non_local && !skipped.contains(&p.number))
        .map(|p| p.number)
        .collect::<BTreeSet<u16>>()
        .into_iter()
        .collect();
    let over = ports.len().saturating_sub(limit);
    ports.truncate(limit);
    Reachable { ports, over }
}

/// The first port of `before` that does not listen in `after`, or that is in `refused`: the ports
/// that accepted a connection before the step and accept none now. A port that listened on a
/// non-local address must still do so. One that listened on a local address can listen on either.
pub fn lost_port(
    before: &str,
    after: &str,
    expected_closed: &[u16],
    refused: &[u16],
) -> Option<Lost> {
    let now: Vec<Port<'_>> = ports(after).collect();
    compared(before, expected_closed).find_map(|port| {
        let same = |p: &&Port<'_>| p.protocol == port.protocol && p.number == port.number;
        let is = now.iter().filter(same).max_by_key(|p| p.non_local);
        let detail = match is.map(|p| p.non_local) {
            None => "listened before the step and does not listen now",
            Some(false) if port.non_local => {
                "listened on a non-local address before the step and only on a local one now"
            }
            Some(_) if port.protocol == "tcp" && refused.contains(&port.number) => {
                "accepted a connection before the step and accepts none now"
            }
            Some(_) => return None,
        };
        let item = format!("{}/{}", port.protocol, port.number);
        Some(Lost {
            detail: format!("{item} {detail}; {}", lines(port.line, is.map(|p| p.line))),
            item,
        })
    })
}

/// A line of `active_units`.
#[derive(Debug, Clone, Copy)]
struct Service<'a> {
    /// The whole line.
    line: &'a str,
    kind: &'a str,
    active: &'a str,
    sub: &'a str,
    restarts: u32,
}

/// The services of a value of `active_units`, by name. The reader has checked the form of the value.
fn services(value: &str) -> BTreeMap<&str, Service<'_>> {
    value
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(' ');
            let name = fields.next()?;
            let service = Service {
                line,
                kind: fields.next()?,
                active: fields.next()?,
                sub: fields.next()?,
                restarts: fields.next()?.parse().ok()?,
            };
            Some((name, service))
        })
        .collect()
}

/// The first service that ran in `before` and is lost in `after`: it failed, it restarts, its start
/// has not ended, or it is a long-running service that is gone. The units that the step stops, the
/// jobs of type `oneshot`, the undo services and the units that end in normal use are left out.
pub fn lost_unit(before: &str, after: &str, expected_stopped: &[String]) -> Option<Lost> {
    let now = services(after);
    services(before).into_iter().find_map(|(name, was)| {
        if !matches!(was.active, "active" | "reloading" | "refreshing")
            || was.kind == "oneshot"
            || ends_with_its_user(name)
            || undo_service(name)
            || expected_stopped.iter().any(|unit| unit == name)
        {
            return None;
        }
        let is = now.get(name);
        let what = match is {
            None if LONG_RUNNING.contains(&was.kind) && !stops_when_unused(name) => {
                "does not run now".to_string()
            }
            None => return None,
            Some(is) if is.active == "failed" => "is failed now".to_string(),
            // systemd names two states of a restart, `auto-restart` and `auto-restart-queued`.
            Some(is) if is.sub.starts_with("auto-restart") => {
                format!("waits for a restart now ({})", is.sub)
            }
            // It ran before the step, so it started again and can hang in that start.
            Some(is) if is.active == "activating" => format!("still starts now ({})", is.sub),
            // The count goes up at an automatic restart, and a start by hand sets it to 0. So any
            // count but 0 and the old one means automatic restarts since the read before the step.
            Some(is) if is.restarts > 0 && is.restarts != was.restarts => format!(
                "restarted by itself: its NRestarts was {} and is {} now",
                was.restarts, is.restarts
            ),
            Some(_) => return None,
        };
        Some(Lost {
            item: name.to_string(),
            detail: format!(
                "{name} was {} before the step and {what}; {}",
                was.active,
                lines(was.line, is.map(|s| s.line))
            ),
        })
    })
}

#[cfg(test)]
mod tests {
    use protocol::facts::Fact;
    use protocol::names;
    use protocol::parse::systemd_show::active_units;
    use protocol::recipe::{Guard, PlanId, UndoTimer};
    use protocol::release::Family;

    use super::*;

    /// The detail ends with a line of each value that starts with `start`, or with `none`.
    fn assert_lines(lost: &Lost, before: &str, after: &str, start: &str) {
        let of = |value: &str| -> Vec<String> {
            let lines = value
                .lines()
                .filter(|l| l.starts_with(&format!("{start} ")));
            lines.map(|l| format!("\"{l}\"")).collect()
        };
        let (_, shown) = lost.detail.split_once("; line before: ").unwrap();
        let (was, is) = shown.split_once(", line after: ").unwrap();
        assert!(of(before).iter().any(|l| l == was), "{lost:?}");
        let now = of(after);
        assert!(
            now.iter().any(|l| l == is) || (now.is_empty() && is == "none"),
            "{lost:?}"
        );
    }

    /// The item that `lost_port` gives for these lines.
    fn port(before: &str, after: &str, closed: &[u16], refused: &[u16]) -> Option<String> {
        for value in [before, after] {
            assert!(Fact::ListeningPorts.can_print(value), "{value:?}");
        }
        lost_port(before, after, closed, refused).map(|lost| {
            assert!(lost.detail.starts_with(&format!("{} ", lost.item)));
            assert_lines(&lost, before, after, &lost.item.replace('/', " "));
            lost.item
        })
    }

    /// The item that `lost_unit` gives for these lines.
    fn unit(before: &str, after: &str, stopped: &[&str]) -> Option<String> {
        for value in [before, after] {
            assert!(Fact::ActiveUnits.can_print(value), "{value:?}");
        }
        let stopped: Vec<String> = stopped.iter().map(ToString::to_string).collect();
        lost_unit(before, after, &stopped).map(|lost| {
            assert!(lost.detail.starts_with(&format!("{} was ", lost.item)));
            assert_lines(&lost, before, after, &lost.item);
            lost.item
        })
    }

    const PORTS: &str = "tcp 22 non-local ssh.service yes\n\
                         tcp 80 non-local nginx.service yes\n\
                         tcp 5432 local postgresql@16-main.service no\n\
                         udp 53 non-local named.service yes";

    #[test]
    fn ports_that_still_listen_pass() {
        assert_eq!(port(PORTS, PORTS, &[], &[]), None);
        assert_eq!(port("none", "none", &[], &[]), None);
        assert_eq!(port("none", PORTS, &[], &[]), None);
        // A new owner and a new firewall answer are no loss.
        let owner = PORTS.replace("nginx.service yes", "apache2.service no");
        assert_eq!(port(PORTS, &owner, &[], &[]), None);
    }

    #[test]
    fn a_port_that_no_longer_listens_is_lost() {
        let without = |line: &str| -> String {
            let left: Vec<&str> = PORTS.lines().filter(|l| !l.starts_with(line)).collect();
            left.join("\n")
        };
        assert_eq!(port(PORTS, &without("tcp 80"), &[], &[]).unwrap(), "tcp/80");
        assert_eq!(port(PORTS, &without("udp 53"), &[], &[]).unwrap(), "udp/53");
        assert_eq!(
            port(PORTS, &without("tcp 5432"), &[], &[]).unwrap(),
            "tcp/5432"
        );
        // The first in the order of the fact.
        assert_eq!(port(PORTS, "none", &[], &[]).unwrap(), "tcp/22");
        // The same number of the other protocol does not stand in.
        assert_eq!(
            port(
                "udp 53 non-local a.service no",
                "tcp 53 non-local a.service no",
                &[],
                &[]
            )
            .unwrap(),
            "udp/53"
        );
        // The ports that the step closes are left out, for both protocols.
        assert_eq!(port(PORTS, &without("tcp 80"), &[80], &[]), None);
        assert_eq!(port(PORTS, &without("udp 53"), &[53], &[]), None);
    }

    #[test]
    fn a_non_local_port_must_stay_non_local() {
        let local = "tcp 80 local nginx.service no";
        let non_local = "tcp 80 non-local nginx.service no";
        let both = "tcp 80 local nginx.service no\ntcp 80 non-local nginx.service no";
        assert_eq!(port(non_local, local, &[], &[]).unwrap(), "tcp/80");
        assert_eq!(port(both, local, &[], &[]).unwrap(), "tcp/80");
        assert_eq!(port(local, non_local, &[], &[]), None);
        assert_eq!(port(both, non_local, &[], &[]), None);
    }

    #[test]
    fn an_accepted_port_that_no_longer_opens_is_lost() {
        assert_eq!(port(PORTS, PORTS, &[], &[80]).unwrap(), "tcp/80");
        // `refused` holds TCP ports.
        assert_eq!(port(PORTS, PORTS, &[], &[53]), None);
        // The order is that of the fact, whatever the reason of each port is.
        let gone = PORTS.replace("\nudp 53 non-local named.service yes", "");
        assert_eq!(port(PORTS, &gone, &[], &[80]).unwrap(), "tcp/80");
        assert_eq!(port(PORTS, PORTS, &[80], &[80]), None);
    }

    #[test]
    fn ports_that_end_in_normal_use_are_left_out() {
        for line in [
            "tcp 6010 local session-12.scope no",
            "tcp 6010 local session-c1.scope no",
            "tcp 8000 non-local user@1000.service yes",
            "tcp 9000 non-local ssh@3-10.0.0.1:22-10.0.0.2:50000.service yes",
            "udp 32768 non-local named.service no",
            "udp 60999 local systemd-timesyncd.service no",
            // The unit ended while `ss` read its name.
            "udp 45123 non-local - no",
        ] {
            assert_eq!(port(line, "none", &[], &[]), None, "{line}");
        }
        for (line, item) in [
            // The kernel owns the socket of WireGuard, and the unit is the one that made it.
            ("udp 51820 non-local - yes", "udp/51820"),
            ("udp 51820 non-local networking.service no", "udp/51820"),
            ("udp 51820 non-local session-3.scope no", "udp/51820"),
            ("udp 4789 non-local - no", "udp/4789"),
            ("udp 32767 non-local a.service no", "udp/32767"),
            ("udp 61000 non-local a.service no", "udp/61000"),
            ("tcp 40000 non-local a.service no", "tcp/40000"),
            ("tcp 80 non-local docker-1.scope no", "tcp/80"),
            ("tcp 80 non-local user@web.service no", "tcp/80"),
        ] {
            assert_eq!(port(line, "none", &[], &[]).unwrap(), item, "{line}");
        }
    }

    #[test]
    fn the_ports_that_get_a_connection() {
        let of = |family, value: &str, target: u16, closed: &[u16], limit: usize| {
            assert!(Fact::ListeningPorts.can_print(value), "{value:?}");
            let r = reachable(value, &names::ssh(family), target, closed, limit);
            (r.ports, r.over)
        };
        let ports = |value: &str, target: u16, closed: &[u16], limit: usize| {
            of(Family::Debian, value, target, closed, limit)
        };
        // Neither the SSH port, nor a local port, nor a UDP port.
        assert_eq!(ports(PORTS, 22, &[], 64), (vec![80], 0));
        // Behind a port forward, the scope file has another port than the SSH server.
        assert_eq!(ports(PORTS, 2201, &[], 64), (vec![80], 0));
        let socket = "tcp 22 non-local ssh.socket yes\ntcp 80 non-local - no";
        assert_eq!(ports(socket, 2201, &[], 64), (vec![80], 0));
        // The Red Hat family has other names for the units of SSH.
        for unit in ["sshd.service", "sshd.socket"] {
            let value = format!("tcp 22 non-local {unit} yes\ntcp 80 non-local - no");
            assert_eq!(of(Family::RedHat, &value, 2201, &[], 64), (vec![80], 0));
        }
        // The name of the SSH port is missing, so each port without a name can be the SSH port.
        let missed = "tcp 22 non-local - yes\ntcp 80 non-local nginx.service no";
        assert_eq!(ports(missed, 2201, &[], 64), (vec![80], 0));
        // systemd opened the SSH port in its own control group.
        let own = "tcp 22 non-local init.scope yes\ntcp 80 non-local nginx.service no";
        assert_eq!(ports(own, 2201, &[], 64), (vec![80], 0));
        assert_eq!(ports(PORTS, 80, &[], 64), (vec![], 0));
        assert_eq!(ports(PORTS, 22, &[80], 64), (vec![], 0));
        assert_eq!(ports("none", 22, &[], 64), (vec![], 0));
        let user = "tcp 8000 non-local user@1000.service yes";
        assert_eq!(ports(user, 22, &[], 64), (vec![], 0));
        // Two owners of a port are one connection, and the lowest ports come first.
        let many = "tcp 80 non-local a.service no\ntcp 80 non-local b.service no\n\
                    tcp 90 non-local a.service no\ntcp 100 non-local a.service no";
        assert_eq!(ports(many, 22, &[], 2), (vec![80, 90], 1));
        assert_eq!(ports(many, 22, &[], 3), (vec![80, 90, 100], 0));
    }

    #[test]
    fn units_that_still_run_pass() {
        for name in [
            "debian-clean.active-services",
            "ubuntu-clean.active-services",
        ] {
            let path = format!(
                "{}/../protocol/tests/fixtures/systemd_show/{name}",
                env!("CARGO_MANIFEST_DIR")
            );
            let value = active_units(&std::fs::read_to_string(path).unwrap()).unwrap();
            assert_eq!(unit(&value, &value, &[]), None, "{name}");
        }
        // A service that reloads or refreshes with no restart is not lost.
        let before = "a.service notify active running 0";
        for after in [
            "a.service notify reloading reload 0",
            "a.service notify refreshing refresh 0",
        ] {
            assert_eq!(unit(before, after, &[]), None, "{after}");
        }
    }

    /// A value of `active_units` always has a line, so a unit that is gone leaves this one.
    const OTHER: &str = "z.service simple active running 0";

    #[test]
    fn a_long_running_unit_that_is_gone_is_lost() {
        for kind in LONG_RUNNING {
            for state in ["active running", "reloading reload", "refreshing refresh"] {
                let before = format!("a.service {kind} {state} 0");
                assert_eq!(unit(&before, OTHER, &[]).unwrap(), "a.service", "{before}");
                assert_eq!(unit(&before, OTHER, &["a.service"]), None);
                assert!(unit(&before, OTHER, &["b.service"]).is_some());
            }
        }
        // A one-time job, a console login and a service with no unit file can end.
        for kind in ["oneshot", "idle", "-"] {
            let before = format!("a.service {kind} active exited 0");
            assert_eq!(unit(&before, OTHER, &[]), None, "{kind}");
        }
        // A service that did not run before the step.
        for state in ["activating start", "failed failed"] {
            let before = format!("a.service simple {state} 0");
            assert_eq!(unit(&before, OTHER, &[]), None, "{state}");
            assert_eq!(unit(&before, "a.service simple failed failed 3", &[]), None);
        }
    }

    #[test]
    fn a_unit_that_failed_or_restarts_is_lost() {
        let before = "a.service simple active running 0";
        for after in [
            "a.service simple failed failed 0",
            "a.service simple activating auto-restart 0",
            "a.service simple activating auto-restart-queued 0",
            "a.service simple active running 1",
            // It started again and hangs in that start.
            "a.service simple activating start 0",
            "a.service simple activating start-pre 0",
        ] {
            assert_eq!(unit(before, after, &[]).unwrap(), "a.service", "{after}");
            assert_eq!(unit(before, after, &["a.service"]), None);
        }
        let idle = "getty@tty1.service idle active running 0";
        let failed = "getty@tty1.service idle failed failed 0";
        assert_eq!(unit(idle, failed, &[]).unwrap(), "getty@tty1.service");
        // The first in the order of the names.
        let two = "a.service simple active running 0\nb.service simple active running 0";
        assert_eq!(unit(two, OTHER, &[]).unwrap(), "a.service");
        assert_eq!(unit(two, before, &[]).unwrap(), "b.service");
        // A one-time job that fails is left out too.
        let job = "a.service oneshot active exited 0";
        assert_eq!(unit(job, "a.service oneshot failed failed 0", &[]), None);
    }

    #[test]
    fn only_automatic_restarts_since_the_first_read_count() {
        let with = |n: u32| format!("a.service simple active running {n}");
        for (before, after, lost) in [
            (0, 0, false),
            (0, 1, true),
            (5, 6, true),
            // The same count, and a start by hand, which sets it to 0.
            (5, 5, false),
            (5, 0, false),
            // A start by hand and then two automatic restarts.
            (5, 2, true),
        ] {
            let found = unit(&with(before), &with(after), &[]);
            assert_eq!(found.is_some(), lost, "{before} to {after}");
        }
    }

    #[test]
    fn units_that_end_in_normal_use_are_left_out() {
        let plan = PlanId::new("p1").unwrap();
        let reverse = UndoTimer::Transient(plan.clone()).unit(Guard::Service);
        let ssh = UndoTimer::Ssh(plan.clone()).unit(Guard::Service);
        let firewall = UndoTimer::Firewall(plan).unit(Guard::Service);
        for name in [
            reverse.as_str(),
            ssh.as_str(),
            firewall.as_str(),
            "user@1000.service",
            "ssh@0-10.0.0.1:22-10.0.0.2:50000.service",
            "ssh@12-2001:db8::1:22-2001:db8::2:50000.service",
            "ssh@12-4711-10.0.0.1:22-10.0.0.2:50000.service",
            "ssh@12-4711-2001:db8::1:22-fe80::2:50000.service",
        ] {
            let before = format!("{name} simple active running 0");
            assert_eq!(unit(&before, OTHER, &[]), None, "{name}");
            let failed = format!("{name} simple failed failed 0");
            assert_eq!(unit(&before, &failed, &[]), None, "{name}");
        }
        // The end of an undo service does not hide the loss of another service.
        let both =
            format!("{reverse} simple active running 0\nweb.service simple active running 0");
        assert_eq!(unit(&both, OTHER, &[]).unwrap(), "web.service");
        for name in [
            "systemd-hostnamed.service",
            "systemd-localed.service",
            "systemd-timedated.service",
            "systemd-machined.service",
            "packagekit.service",
            "fwupd.service",
        ] {
            let before = format!("{name} dbus active running 0");
            assert_eq!(unit(&before, OTHER, &[]), None, "{name}");
            for after in [
                "failed failed 0",
                "activating auto-restart 0",
                "active running 1",
            ] {
                let after = format!("{name} dbus {after}");
                assert_eq!(unit(&before, &after, &[]).unwrap(), name, "{after}");
            }
        }
    }

    #[test]
    fn a_unit_with_a_like_name_is_compared() {
        for name in [
            "postgresql@16-main.service",
            "backup@2026-01-02.service",
            // The instance of an AF_UNIX socket.
            "varlink@3-1234-0.service",
            "user@web.service",
            "user.service",
            "ssh@.service",
            "a@1-10.0.0.1-10.0.0.2.service",
            "a@x-10.0.0.1:22-10.0.0.2:50000.service",
            "a@1-2-3-10.0.0.1:22-10.0.0.2:50000.service",
            "a@1-10.0.0.1:22-10.0.0.2:99999.service",
            // No plan id, a unit that is no undo service, and the name inside a longer one.
            "seawall-reverse-1.service",
            "seawall-undo-firewall-p1.service",
            "a-seawall-reverse-p1.service",
        ] {
            let before = format!("{name} simple active running 0");
            assert_eq!(unit(&before, OTHER, &[]).unwrap(), name);
        }
    }
}
