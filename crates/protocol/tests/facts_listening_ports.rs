//! The argument of `listening_ports`, and the parsers of the facts on
//! recorded outputs and on inline cases.

mod common;

use protocol::facts::Fact;
use protocol::parse::ParseError;
use protocol::parse::cgroup::unit;
use protocol::parse::nft_input::RuledPorts;
use protocol::parse::ss::sockets;

use common::{
    Serves, V4, V6, fixture, holds_no_secret, input, open_chain, ruled, socket, takes_no_argument,
};

#[test]
fn arguments() {
    takes_no_argument(Fact::ListeningPorts);
}

const SOCKET_FORM: ParseError = ParseError("ss printed a socket of an unexpected form");

const BOTH: Serves = (true, true);

#[test]
fn fixtures_sockets() {
    let read = |name| {
        let mut s = sockets(&fixture("ss", name)).unwrap();
        s.sort_by_key(|s| (s.protocol, s.port, s.local, s.v6));
        s.dedup();
        s
    };
    assert_eq!(
        read("debian-clean.ss-Hlntup"),
        [
            socket("tcp", 22, false, V4, &[771]),
            socket("tcp", 22, false, BOTH, &[771]),
            socket("tcp", 53, true, V4, &[365]),
            socket("tcp", 5355, false, V4, &[365]),
            socket("tcp", 5355, false, BOTH, &[365]),
            socket("udp", 53, true, V4, &[365]),
            socket("udp", 68, false, V4, &[649]),
            socket("udp", 5355, false, V4, &[365]),
            socket("udp", 5355, false, BOTH, &[365]),
        ]
    );
    assert_eq!(
        read("ubuntu-clean.ss-Hlntup"),
        [
            socket("tcp", 22, false, V4, &[1, 995]),
            socket("tcp", 22, false, BOTH, &[1, 995]),
            socket("tcp", 53, true, V4, &[494]),
            socket("udp", 53, true, V4, &[494]),
            socket("udp", 68, false, V4, &[666]),
        ]
    );
}

#[test]
fn sockets_owners() {
    let one = |users: &str| {
        let text = format!(
            "tcp   LISTEN 0      128   0.0.0.0:22 0.0.0.0:* {users}\nudp UNCONN 0 0 [::1]:53 [::]:*\n"
        );
        let s = sockets(&text).unwrap_or_else(|e| panic!("{users:?}: {e}"));
        assert_eq!(s.len(), 2, "{users:?}");
        assert_eq!(s[1], socket("udp", 53, true, V6, &[]), "{users:?}");
        assert!(!s[0].local);
        s[0].pids.clone()
    };
    for (users, want) in [
        ("users:((\"sshd\",pid=7,fd=3))", &[7][..]),
        ("users:((\"sshd\",pid=7,fd=3))  ", &[7]),
        ("users:((\"a b\",pid=7,fd=3))", &[7]),
        ("users:((\"a),(b\",pid=7,fd=3))", &[7]),
        (
            "users:((\"b\",pid=9,fd=3),(\"a\",pid=7,fd=3),(\"a\",pid=7,fd=4))",
            &[7, 9],
        ),
        ("", &[]),
        // The process name `",pid=1,fd=3`, as `ss` prints it.
        ("users:((\"\",pid=1,fd=3\",pid=560,fd=3))", &[]),
        ("users:((\"a\",pid=1,fd=3),\",pid=560,fd=3))", &[]),
        ("users:((\"a\"b\",pid=7,fd=3))", &[]),
        ("users:((\"a\",pid=7,fd=3)", &[]),
        ("users:((\"a\",pid=7", &[]),
        ("users:((\"a\",pid=,fd=3))", &[]),
        ("users:((\"a\",pid=99999999999,fd=3))", &[]),
        ("users:((\"a\",pid=7,fd=3)) x", &[]),
        ("ino:5", &[]),
        // A line feed in a name. The rest of the name looks like the start of a line of `ss`.
        ("users:((\"x\ny\",pid=7,fd=3))", &[]),
        ("users:((\"\ntcp LISTEN\",pid=7,fd=3))", &[]),
        ("users:((\"\ntcp LISTEN 0 0\",pid=7,fd=3))", &[]),
        ("users:((\"\n\n\",pid=7,fd=3))", &[]),
    ] {
        assert_eq!(one(users), want, "{users:?}");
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
            Ok(vec![socket("tcp", port, want, serves, &[])]),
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
    let long = format!("0::/{}.service\n", "a".repeat(248));
    for (text, want) in [
        ("0::/system.slice/ssh.service\n", Some("ssh.service")),
        ("0::/init.scope\n", Some("init.scope")),
        (
            "0::/system.slice/system-getty.slice/getty@tty1.service",
            Some("getty@tty1.service"),
        ),
        (
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.service\n",
            Some("user@1000.service"),
        ),
        (
            "0::/user.slice/user-1000.slice/session-3.scope\n",
            Some("session-3.scope"),
        ),
        // A service that names an inner folder after another service.
        (
            "0::/system.slice/evil.service/ssh.service\n",
            Some("evil.service"),
        ),
        (
            "1:name=systemd:/system.slice/a.service\n0::/system.slice/b.service\n",
            Some("b.service"),
        ),
        ("0::/a\\x2db.service\n", Some("a\\x2db.service")),
        // A bad outer name is not passed over for an inner one.
        ("0::/a b.service/ssh.service\n", None),
        ("0::/.service\n", None),
        ("0::/\n", None),
        ("0::/user.slice\n", None),
        ("0::/docker/ssh.service.d\n", None),
        ("12:pids:/system.slice/ssh.service\n", None),
        ("", None),
        (long.as_str(), None),
    ] {
        assert_eq!(unit(text), want, "{text:?}");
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
            let got = [V4, V6, BOTH].map(|f| r.has(&socket("tcp", port, local, f, &[])));
            assert_eq!(got, want, "{ruleset}");
        }
        let none = socket("tcp", port, false, (false, false), &[]);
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
                RuledPorts::read(text).map(|r| r.has(&socket("tcp", 22, false, V4, &[])))
            ),
        ]
    });
}
