//! The argument of `listening_ports`, and the parsers of the facts on
//! recorded outputs and on inline cases.

use crate::common;

use protocol::facts::Fact;
use protocol::parse::ParseError;
use protocol::parse::cgroup::unit;
use protocol::parse::nft_input::RuledPorts;
use protocol::parse::ss::{Owner, sockets};

use common::{
    Serves, V4, V6, fixture, holds_no_secret, input, open_chain, ruled, socket, takes_no_argument,
};

#[test]
fn arguments() {
    takes_no_argument(Fact::ListeningPorts);
}

const SOCKET_FORM: ParseError = ParseError("ss printed a socket of an unexpected form");

const BOTH: Serves = (true, true);

fn unit_of(name: &str) -> Owner {
    Owner::Unit(name.to_string())
}

/// The recordings are from systemd containers of the three releases, with the check service's account and
/// unit. `ss` of Ubuntu 20.04 has no `--cgroup`.
#[test]
fn fixtures_sockets() {
    let read = |name| {
        let mut s = sockets(&fixture("ss", name)).unwrap();
        s.sort_by_key(|s| (s.protocol, s.port, s.local, s.v6));
        s.dedup();
        s
    };
    let (ssh, resolved) = (
        || unit_of("ssh.service"),
        || unit_of("systemd-resolved.service"),
    );
    assert_eq!(
        read("debian-13.ss-Hlntu--cgroup"),
        [
            socket("tcp", 22, false, V4, ssh()),
            socket("tcp", 22, false, BOTH, ssh()),
            socket("tcp", 53, true, V4, resolved()),
            socket("tcp", 5355, false, V4, resolved()),
            socket("tcp", 5355, false, BOTH, resolved()),
            socket("udp", 53, true, V4, resolved()),
            socket("udp", 5355, false, V4, resolved()),
            socket("udp", 5355, false, BOTH, resolved()),
        ]
    );
    let ssh = || unit_of("ssh.socket");
    assert_eq!(
        read("ubuntu-24.04.ss-Hlntu--cgroup"),
        [
            socket("tcp", 22, false, V4, ssh()),
            socket("tcp", 22, false, BOTH, ssh()),
            socket("tcp", 53, true, V4, resolved()),
            socket("udp", 53, true, V4, resolved()),
        ]
    );
    assert_eq!(
        read("ubuntu-20.04.ss-Hlntu"),
        [
            socket("tcp", 22, false, V4, Owner::Unknown),
            socket("tcp", 22, false, BOTH, Owner::Unknown),
            socket("tcp", 53, true, V4, Owner::Unknown),
            socket("udp", 53, true, V4, Owner::Unknown),
        ]
    );
}

/// The fault: a control group whose name an account chose names another unit, or a socket with no
/// control group fails the whole fact or asks for a new run.
#[test]
fn sockets_owner() {
    let one = |rest: &str| {
        let text = format!(
            "tcp   LISTEN 0      128   0.0.0.0:22 0.0.0.0:* {rest}\nudp UNCONN 0 0 [::1]:53 [::]:*\n"
        );
        let s = sockets(&text).unwrap_or_else(|e| panic!("{rest:?}: {e}"));
        assert_eq!(s.len(), 2, "{rest:?}");
        assert_eq!(
            s[1],
            socket("udp", 53, true, V6, Owner::Unknown),
            "{rest:?}"
        );
        s[0].owner.clone()
    };
    for (rest, want) in [
        ("cgroup:/system.slice/ssh.service  ", unit_of("ssh.service")),
        // As `ss` prints the groups that an account made below a unit of its own.
        (
            "cgroup:/system.slice/evil.service/a b cgroup:/system.slice/ssh.service",
            unit_of("evil.service"),
        ),
        (
            "cgroup:/user.slice/user-7.slice/user@7.service/unreachable:1/ssh.socket",
            unit_of("user@7.service"),
        ),
        ("cgroup:/", Owner::Unknown),
        ("cgroup:unreachable:e94", Owner::Unreachable),
        ("", Owner::Unknown),
        ("cgroup:", Owner::Unknown),
        ("cgroup:ssh.service", Owner::Unknown),
        ("ino:5 cgroup:/system.slice/ssh.service", Owner::Unknown),
    ] {
        assert_eq!(one(rest), want, "{rest:?}");
    }
}

#[test]
fn sockets_addresses() {
    for (local, port, want, serves) in [
        ("0.0.0.0:22", 22, false, V4),
        ("10.0.2.15%eth0:68", 68, false, V4),
        ("127.0.0.53%lo:53", 53, true, V4),
        ("*:80", 80, false, BOTH),
        ("[::]:80", 80, false, BOTH),
        ("[::1]:80", 80, true, V6),
        ("[::ffff:127.0.0.1]:80", 80, true, BOTH),
        ("[::ffff:10.0.0.1]:80", 80, false, BOTH),
        ("[2001:db8::1]:80", 80, false, V6),
        ("[fe80::1]%eth0:546", 546, false, V6),
        ("[fe80::1%eth0]:546", 546, false, V6),
        ("0.0.0.0:65535", 65_535, false, V4),
    ] {
        let text = format!("tcp LISTEN 0 128 {local} *:*\n");
        assert_eq!(
            sockets(&text),
            Ok(vec![socket("tcp", port, want, serves, Owner::Unknown)]),
            "{local}"
        );
    }
    assert_eq!(sockets(""), Ok(Vec::new()));
    assert_eq!(sockets("\n"), Ok(Vec::new()));
}

#[test]
fn sockets_refuses() {
    for text in [
        "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n",
        "tcp ESTAB 0 128 0.0.0.0:22 0.0.0.0:*\n",
        "udp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n",
        "tcp LISTEN 0 x 0.0.0.0:22 0.0.0.0:*\n",
        "tcp LISTEN 0 128\n",
        "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* cgroup:/a\nb.service\n",
        // Cut off after the local address.
        "tcp LISTEN 0 128 0.0.0.0:22\n",
        "tcp LISTEN 0 128 0.0.0.0:0 0.0.0.0:*\n",
        "tcp LISTEN 0 128 0.0.0.0:65536 0.0.0.0:*\n",
    ] {
        assert_eq!(sockets(text), Err(SOCKET_FORM), "{text:?}");
    }
    for local in ["0.0.0.0:http", "0.0.0.0", "host:22", "[::1:22", ":22"] {
        assert_eq!(
            sockets(&format!("tcp LISTEN 0 128 {local} 0.0.0.0:*\n")),
            Err(ParseError(
                "ss printed a local address of an unexpected form"
            )),
            "{local}"
        );
    }
}

#[test]
fn cgroup_units() {
    let long = format!("/{}.service", "a".repeat(248));
    for (path, want) in [
        ("/system.slice/ssh.service", Some("ssh.service")),
        ("/system.slice/ssh.socket", Some("ssh.socket")),
        ("/init.scope", Some("init.scope")),
        (
            "/system.slice/system-getty.slice/getty@tty1.service",
            Some("getty@tty1.service"),
        ),
        (
            "/user.slice/user-1000.slice/user@1000.service/app.slice/x.service",
            Some("user@1000.service"),
        ),
        (
            "/user.slice/user-1000.slice/session-3.scope",
            Some("session-3.scope"),
        ),
        // A service that names an inner folder after another unit.
        (
            "/system.slice/evil.service/ssh.service",
            Some("evil.service"),
        ),
        (
            "/system.slice/evil.service/ssh.socket",
            Some("evil.service"),
        ),
        ("/a\\x2db.service", Some("a\\x2db.service")),
        // A bad outer name is not passed over for an inner one.
        ("/a b.service/ssh.service", None),
        ("/.service", None),
        ("/", None),
        ("/user.slice", None),
        ("/docker/ssh.service.d", None),
        ("", None),
        (long.as_str(), None),
    ] {
        assert_eq!(unit(path), want, "{path:?}");
    }
}

#[test]
fn ruled_ports() {
    let r = |rule: &str, protocol: &'static str| {
        ruled(&open_chain(rule), protocol, &[22, 80, 443, 9000])
    };
    for (rule, tcp, udp) in [
        ("tcp dport 22 accept", &[22][..], &[][..]),
        ("udp dport 22 accept", &[], &[22]),
        ("tcp dport { 22, 400-500 } accept", &[22, 443], &[]),
        ("tcp dport @tcp_ports accept", &[22, 80, 443], &[]),
        (
            "tcp dport vmap { 22 : accept, 80 : drop, 443 : jump open }",
            &[22, 443],
            &[],
        ),
        ("meta l4proto { tcp, udp } th dport 80 accept", &[80], &[80]),
        ("meta l4proto udp th dport 80 accept", &[], &[80]),
        ("tcp dport 22 jump open", &[22], &[]),
        ("tcp dport 22 goto open", &[22], &[]),
        ("ip saddr 10.0.0.0/8 tcp dport 22 accept", &[22], &[]),
        ("iifname \"eth0\" tcp dport 22 accept", &[22], &[]),
        ("tcp dport { 22, 80 } tcp dport != 80 accept", &[22], &[]),
        ("accept", &[], &[]),
        ("tcp dport != 1 accept", &[], &[]),
        ("tcp dport { 0-21, 23-65535 } accept", &[], &[]),
        ("tcp dport > 21 accept", &[], &[]),
        ("tcp dport @absent accept", &[], &[]),
        ("tcp sport 22 accept", &[], &[]),
        ("tcp dport 22 drop", &[], &[]),
        ("tcp dport 22 reject", &[], &[]),
        ("tcp dport 22 jump absent", &[], &[]),
        ("iif \"lo\" tcp dport 22 accept", &[], &[]),
        ("ct state established tcp dport 22 accept", &[], &[]),
        // nft 1.0.2 prints a match as a comment, and the matches behind it are left out.
        (
            "tcp dport 22 # STRING match  \"a\" ALGO name bm TO 65535 ct state established counter packets 0 bytes 0 accept",
            &[],
            &[],
        ),
        (
            "tcp dport 22 # STRING match  \"a\" ALGO name bm TO 65535 ct state related,new,untracked counter packets 0 bytes 0 accept",
            &[22],
            &[],
        ),
        (
            "tcp dport 22 # STRING match  \"a\" ALGO name bm TO 65535 tcp dport != 22 counter packets 0 bytes 0 accept",
            &[],
            &[],
        ),
        (
            "tcp dport 22 # STRING match  \"a\" ALGO name bm TO 65535 ct state untracked counter packets 0 bytes 0 accept",
            &[22],
            &[],
        ),
        (
            "tcp dport 22 # STRING match  \"a\" ALGO name bm TO 65535 ct state != invalid counter packets 0 bytes 0 accept",
            &[22],
            &[],
        ),
        (
            "tcp dport 22 # STRING match  \"a\" ALGO name bm TO 65535 iifname \"lo\" counter packets 0 bytes 0 accept",
            &[],
            &[],
        ),
        (
            "tcp dport 22 # PHYSDEV match --physdev-in state new ct state established counter packets 0 bytes 0 accept",
            &[],
            &[],
        ),
    ] {
        assert_eq!(r(rule, "tcp"), tcp, "{rule}: tcp");
        assert_eq!(r(rule, "udp"), udp, "{rule}: udp");
    }
    let rule = open_chain("tcp dport 22 accept");
    for other in [
        rule.replace("hook input", "hook output"),
        rule.replace("filter {\n\tset", "filter {\n\tflags dormant\n\tset"),
        rule.replace("table inet", "table bridge"),
    ] {
        assert_eq!(ruled(&other, "tcp", &[22]), [0u16; 0], "{other}");
    }
}

/// A rule of one family does not rule the port for a socket that serves the other family too.
#[test]
fn ruled_ports_of_each_family() {
    let v4 = input("tcp dport 8080 accept").replace("table inet", "table ip");
    let v6 = v4.replace("table ip", "table ip6");
    let no_v6 = fixture("nft", "ufw-ipv6-no.nft");
    // The value for an IPv4, an IPv6 and a dual-family socket.
    for (ruleset, port, want) in [
        (v4.clone(), 8080, [true, false, false]),
        (v6.clone(), 8080, [false, true, false]),
        (format!("{v4}{v6}"), 8080, [true, true, true]),
        (input("tcp dport 8080 accept"), 8080, [true, true, true]),
        (
            input("ip saddr 10.0.0.0/8 tcp dport 8080 accept"),
            8080,
            [true, false, false],
        ),
        (
            input("meta nfproto ipv6 tcp dport 8080 accept"),
            8080,
            [false, true, false],
        ),
        (no_v6, 22, [true, false, false]),
        (String::new(), 8080, [false, false, false]),
    ] {
        let r = RuledPorts::read(&ruleset).unwrap();
        for local in [false, true] {
            let got = [V4, V6, BOTH].map(|f| r.has(&socket("tcp", port, local, f, Owner::Unknown)));
            assert_eq!(got, want, "{ruleset}");
        }
        let none = socket("tcp", port, false, (false, false), Owner::Unknown);
        assert!(!r.has(&none));
    }
}

#[test]
fn no_secret_in_any_output() {
    holds_no_secret(|text| {
        vec![
            format!("{:?}", sockets(text)),
            format!("{:?}", unit(text)),
            format!(
                "{:?}",
                RuledPorts::read(text).map(|r| r.has(&socket(
                    "tcp",
                    22,
                    false,
                    V4,
                    Owner::Unknown
                )))
            ),
        ]
    });
}
