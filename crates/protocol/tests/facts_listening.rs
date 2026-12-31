//! The argument of `listening`, and the parsers of the facts on
//! recorded outputs and on inline cases.

use crate::common;

use protocol::facts::Fact;
use protocol::parse::ParseError;
use protocol::parse::nft::{Firewall, firewall};
use protocol::parse::ss::{Listening, listening};

use common::{MACHINES, fixture, fw, holds_no_secret, input, planted, takes_one_argument};

#[test]
fn arguments() {
    takes_one_argument(Fact::Listening, "22", "022");
}

#[test]
fn fixtures_listening() {
    for machine in MACHINES {
        let ss = fixture("ss", &format!("{machine}.ss"));
        let ruleset = fixture("nft", &format!("{machine}.nft"));
        assert_eq!(
            listening(&ss, 22).unwrap(),
            Listening::NonLocal { v4: true, v6: true },
            "{machine}"
        );
        assert_eq!(
            listening(&ss, 53).unwrap(),
            Listening::LocalOnly,
            "{machine}"
        );
        let www = listening(&ss, 8080).unwrap();
        if planted(machine) {
            assert_eq!(
                www,
                Listening::NonLocal {
                    v4: true,
                    v6: false
                },
                "{machine}"
            );
        } else {
            assert_eq!(www, Listening::NotListening, "{machine}");
        }
        for (port, v4, v6) in [(22, true, true), (8080, true, false)] {
            let fw = firewall(&ruleset, port, v4, v6).unwrap();
            assert_eq!(fw, Firewall::Allowed, "{machine}");
            let value = format!("non-local firewall={}", fw.name());
            assert!(Fact::Listening.can_print(&value));
        }
    }
}

fn ss_line(local: &str) -> String {
    format!("LISTEN 0      128   {local} 0.0.0.0:*\n")
}

#[test]
fn ss_addresses() {
    let both = Listening::NonLocal { v4: true, v6: true };
    let v4 = Listening::NonLocal {
        v4: true,
        v6: false,
    };
    let v6 = Listening::NonLocal {
        v4: false,
        v6: true,
    };
    for (local, want) in [
        ("0.0.0.0:22", v4),
        ("10.1.2.3:22", v4),
        ("127.0.0.1:22", Listening::LocalOnly),
        ("127.0.0.53%lo:22", Listening::LocalOnly),
        ("*:22", both),
        ("[::]:22", both),
        ("[::1]:22", Listening::LocalOnly),
        ("[::ffff:127.0.0.1]:22", Listening::LocalOnly),
        ("[::ffff:10.0.0.1]:22", both),
        ("[FE80::1]:22", v6),
        ("[fe80::1]%eth0:22", v6),
        ("[fe80::1%eth0]:22", v6),
        ("0.0.0.0:0022", v4),
        (&format!("0.0.0.0:{}22", "0".repeat(28)), v4),
        ("0.0.0.0:65558", Listening::NotListening),
        ("0.0.0.0:99999999999999999999999", Listening::NotListening),
        ("0.0.0.0:2222", Listening::NotListening),
    ] {
        assert_eq!(listening(&ss_line(local), 22), Ok(want), "{local}");
    }
    assert_eq!(
        listening("", 22),
        Err(ParseError(
            "ss printed a local address of an unexpected form"
        ))
    );
    assert_eq!(
        listening("\n\n", 22),
        Err(ParseError(
            "ss printed a local address of an unexpected form"
        ))
    );
    let mixed = format!("{}{}", ss_line("127.0.0.1:22"), ss_line("[::]:22"));
    assert_eq!(listening(&mixed, 22), Ok(both));
    let other = format!("{}{}", ss_line("x:443"), ss_line("127.0.0.1:22"));
    assert_eq!(listening(&other, 22), Ok(Listening::LocalOnly));
}

#[test]
fn ss_refuses() {
    let form = Err(ParseError(
        "ss printed a local address of an unexpected form",
    ));
    for text in [
        "LISTEN 0 128 0.0.0.0:22\n".to_string(),
        ss_line("22"),
        ss_line(":22"),
        ss_line("0.0.0.0:2x"),
        ss_line("0.0.0.0:"),
        ss_line("host:22"),
        ss_line("1.2.3:22"),
        ss_line("[::1:22"),
        ss_line("[]:22"),
        ss_line("[g::1]:22"),
        ss_line("[1.2.3.4]:22"),
        // A bad port field refuses the whole output, also after a line of the port. An address of
        // the wrong form on another port is not read, as in the shell.
        format!(
            "{}LISTEN 0 128 0.0.0.0:http 0.0.0.0:*\n",
            ss_line("0.0.0.0:22")
        ),
    ] {
        assert_eq!(listening(&text, 22), form, "{text:?}");
    }
}

#[test]
fn nft_verdicts() {
    use Firewall::{Allowed, Blocked};
    for (rules, port, want) in [
        ("", 22, Blocked),
        ("tcp dport 22 accept", 22, Allowed),
        ("tcp dport 22 accept", 8080, Blocked),
        ("tcp dport == 22 accept", 22, Allowed),
        ("tcp dport { 22, 80 } accept", 80, Allowed),
        ("tcp dport { 22, 80 } accept", 81, Blocked),
        ("tcp dport 22,80 accept", 80, Allowed),
        ("tcp dport 1000-2000 accept", 1500, Allowed),
        ("tcp dport 1000-2000 accept", 999, Blocked),
        ("tcp dport ssh accept", 8080, Allowed),
        ("tcp dport != 22 accept", 22, Blocked),
        ("tcp dport @ports accept", 22, Allowed),
        ("iif \"lo\" accept", 22, Blocked),
        ("iifname \"lo\" accept", 22, Blocked),
        ("iifname { \"lo\" } accept", 22, Blocked),
        ("iifname \"eth0\" accept", 22, Allowed),
        ("iifname \"eth 0\" accept", 22, Allowed),
        ("ct state established,related accept", 22, Blocked),
        ("ct state { established, related } accept", 22, Blocked),
        ("ct state new accept", 22, Allowed),
        (
            "ct state vmap { invalid : drop, established : accept, related : accept }",
            22,
            Blocked,
        ),
        (
            "ct state vmap { established : accept, new : accept }",
            22,
            Allowed,
        ),
        ("ct state vmap { established : jump x }", 22, Blocked),
        ("ct state vmap @m", 22, Allowed),
        ("tcp dport vmap { 22 : accept }", 8080, Blocked),
        ("meta l4proto udp accept", 22, Blocked),
        ("meta l4proto { udp, icmp } accept", 22, Blocked),
        ("meta l4proto tcp accept", 22, Allowed),
        ("meta l4proto 6 accept", 22, Allowed),
        ("meta l4proto 17 accept", 22, Blocked),
        ("meta l4proto 1-10 accept", 22, Allowed),
        ("meta l4proto 7-10 accept", 22, Blocked),
        ("udp dport 53 accept", 53, Blocked),
        ("icmp type echo-request accept", 22, Blocked),
        ("sctp dport 22 accept", 22, Blocked),
        // A packet of any protocol has no SCTP chunk, so only a match that needs one implies SCTP.
        ("sctp chunk data missing accept", 22, Allowed),
        ("sctp chunk data != exists accept", 22, Allowed),
        // nftables 1.0.6 and 1.0.9 print `missing` and `exists` in a set as numbers.
        ("sctp chunk data { 0, 1 } accept", 22, Allowed),
        ("sctp chunk data vmap { missing : accept }", 22, Allowed),
        (
            "sctp chunk data . tcp dport { missing . 22 } accept",
            22,
            Allowed,
        ),
        (
            "ct mark set sctp chunk data map { missing : 0x00000001 } accept",
            22,
            Allowed,
        ),
        ("ct mark set sctp chunk data accept", 22, Allowed),
        ("sctp chunk data exists accept", 22, Blocked),
        ("sctp chunk data != missing accept", 22, Blocked),
        ("sctp chunk data flags != 5 accept", 22, Blocked),
        ("ip saddr 10.0.0.0/8 ip6 saddr ::1 accept", 22, Blocked),
        ("tcp dport 22 counter accept comment \"a { b\"", 22, Allowed),
        // The name of a set that nftables 1.0.2 prints can have one quote.
        (
            "meta l4proto tcp # match-set a\"b src counter packets 0 bytes 0 accept comment \"drop\"",
            22,
            Allowed,
        ),
        // nft prints a quote inside a comment as it is. The prefix ends in no word `comment`.
        (
            "tcp dport 22 log prefix \"ssh-comment \" accept comment \"x\"y\"",
            22,
            Allowed,
        ),
        ("tcp dport 22 drop", 22, Blocked),
        ("tcp dport 22 jump missing", 22, Allowed),
        ("tcp dport {\n22,\n80\n} accept", 80, Allowed),
        ("tcp dport {\n22,\n80\n} accept", 81, Blocked),
    ] {
        assert_eq!(fw(&input(rules), port), Ok(want), "{rules:?} port {port}");
    }
}

#[test]
fn nft_source_and_families() {
    use Firewall::{Allowed, Blocked, Restricted};
    let r =
        input("ip saddr 10.0.0.0/8 tcp dport 22 accept\nip6 saddr fd00::/8 tcp dport 22 accept");
    assert_eq!(fw(&r, 22), Ok(Restricted));
    let r = input("ip saddr 0.0.0.0/0 accept");
    assert_eq!(firewall(&r, 22, true, false), Ok(Allowed));
    // The ip saddr rule is IPv4 only: IPv6 is blocked, IPv4 restricted, so the result is restricted.
    let r = input("ip saddr 10.0.0.0/8 accept");
    assert_eq!(firewall(&r, 22, true, false), Ok(Restricted));
    assert_eq!(firewall(&r, 22, false, true), Ok(Blocked));
    assert_eq!(fw(&r, 22), Ok(Restricted));
    // An ip6 nexthdr match limits the rule to IPv6.
    let r = input("ip6 nexthdr udp accept\nip protocol tcp accept");
    assert_eq!(firewall(&r, 22, false, true), Ok(Blocked));
    assert_eq!(firewall(&r, 22, true, false), Ok(Allowed));
    assert_eq!(fw(&r, 22), Ok(Allowed));
    // A table of family ip filters IPv4 only.
    let r = "table ip filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t}\n}\n";
    assert_eq!(firewall(r, 22, true, false), Ok(Blocked));
    assert_eq!(firewall(r, 22, false, true), Ok(Allowed));
    assert_eq!(fw(r, 22), Ok(Allowed));
    assert_eq!(
        firewall(r, 22, false, false),
        Err(ParseError("nft printed a ruleset of an unexpected form"))
    );
}

/// Which sources a rule lets in. The kernel gives the same answer for each rule.
#[test]
fn nft_sources() {
    use Firewall::{Allowed, Blocked, Restricted};
    let options = "timeout 1h expires 59m59s988ms";
    let blocks = format!(
        "table inet filter {{
\tset s {{
\t\ttype ipv4_addr . inet_service
\t\tflags timeout
\t\tcounter
\t\telements = {{ 10.1.1.1 . 22 counter packets 0 bytes 0 {options} comment \"a . b, c\" }}
\t}}
\tset turned {{
\t\ttype ipv4_addr . ipv4_addr
\t\tflags interval
\t\telements = {{ 0.0.0.0/0 . 10.9.0.2 }}
\t}}
\tset ports {{
\t\ttype ipv4_addr . inet_service
\t\tflags interval
\t\telements = {{ 0.0.0.0/0 . 22, 10.1.1.1 . 80 }}
\t}}
\tmap drops {{
\t\ttype ipv4_addr . inet_service : verdict
\t\tflags interval,timeout
\t\telements = {{ 10.1.1.0/24 . 22 counter packets 0 bytes 0 {options} comment \"a, b : drop }}\" : accept,
\t\t\t     * counter packets 0 bytes 0 : drop }}
\t}}
\tmap accepts {{
\t\ttype ipv4_addr . inet_service : verdict
\t\tflags interval
\t\telements = {{ 10.1.1.0/24 . 22 counter packets 0 bytes 0 : jump ok,
\t\t\t     * counter packets 0 bytes 0 : accept }}
\t}}
\tchain ok {{
\t\taccept
\t}}
"
    );
    let (v4, v6) = (false, true);
    for (rules, port, family, want) in [
        // An element of a verdict map that continues goes on to the rest of the rule.
        (
            "ip saddr . tcp dport vmap { 0.0.0.0/0 . 22 : continue } accept",
            22,
            v4,
            Allowed,
        ),
        // An element that drops lets no source in.
        (
            "ip saddr . tcp dport vmap { 10.1.1.0/24 . 22 : accept, * : drop }",
            22,
            v4,
            Restricted,
        ),
        (
            "ip saddr . tcp dport vmap { 10.1.1.0/24 . 22 : accept, * : drop }",
            80,
            v4,
            Restricted,
        ),
        // The verdict of an element of a named map stands behind its options.
        ("ip saddr . tcp dport vmap @drops", 22, v4, Restricted),
        ("ip saddr . tcp dport vmap @accepts", 22, v4, Allowed),
        // What stands after a map does not limit the elements of the map.
        (
            "ct state vmap { new : accept, established : continue } ip saddr 10.1.1.1 accept",
            22,
            v6,
            Allowed,
        ),
        // Without an element that continues, nothing reaches the rest of the rule.
        (
            "ct state vmap { established : accept, related : accept } tcp dport 22 accept",
            22,
            v4,
            Blocked,
        ),
        // Only the elements that can take the packet count.
        (
            "tcp dport . ip saddr { 22 . 0.0.0.0/0, 80 . 10.1.1.1 } accept",
            22,
            v4,
            Allowed,
        ),
        (
            "tcp dport . ip saddr { 22 . 0.0.0.0/0, 80 . 10.1.1.1 } accept",
            80,
            v4,
            Restricted,
        ),
        (
            "iifname . ip saddr { \"lo\" . 0.0.0.0/0, \"s0\" . 10.1.1.1 } accept",
            22,
            v4,
            Restricted,
        ),
        (
            "ct state . ip saddr { established . 0.0.0.0/0, new . 10.1.1.1 } accept",
            22,
            v4,
            Restricted,
        ),
        (
            "meta l4proto . ip saddr { udp . 0.0.0.0/0, tcp . 10.1.1.1 } accept",
            22,
            v4,
            Restricted,
        ),
        ("ip saddr { 10.1.1.1, * } accept", 22, v4, Allowed),
        // The sources of all accepts count together.
        (
            "ip saddr 0.0.0.0/1 accept\nip saddr 128.0.0.0/1 accept",
            22,
            v4,
            Allowed,
        ),
        (
            "ip saddr 0.0.0.0/1 accept\nip saddr 128.0.0.1-255.255.255.255 accept",
            22,
            v4,
            Restricted,
        ),
        // A match on a part of the source holds a number of addresses.
        ("ip saddr & 0.0.0.1 == 0.0.0.1 accept", 22, v4, Restricted),
        (
            "ip saddr & 0.0.0.1 == 0.0.0.1 accept\nip saddr & 0.0.0.1 == 0.0.0.0 accept",
            22,
            v4,
            Allowed,
        ),
        (
            "ip saddr & 0.0.0.1 . tcp dport { 0.0.0.0 . 22, 0.0.0.1 . 22 } accept",
            22,
            v4,
            Allowed,
        ),
        (
            "ip saddr & 0.0.0.1 vmap { 0.0.0.0 : accept, 0.0.0.1 : accept }",
            22,
            v4,
            Allowed,
        ),
        ("ip saddr & 0.0.0.1 != 0.0.0.1 accept", 22, v4, Restricted),
        (
            "ip6 saddr & ::1 == ::1 accept\nip6 saddr & ::1 == :: accept",
            22,
            v6,
            Allowed,
        ),
        // A mask of zero gives only the number zero.
        ("ip6 saddr & :: == ::1 accept", 22, v6, Restricted),
        // A value under a mask is not the port.
        (
            "tcp dport & 65520 . ip saddr { 16 . 0.0.0.0/0 } accept",
            22,
            v4,
            Allowed,
        ),
        // The fields of a concatenation need their headers, and the other matches still count.
        (
            "iifname . udp dport { \"eth0\" . 53 } accept",
            22,
            v4,
            Blocked,
        ),
        (
            "iifname . udp dport vmap { \"eth0\" . 53 : accept }",
            22,
            v4,
            Blocked,
        ),
        (
            "tcp dport 443 iifname . ip daddr { \"eth0\" . 10.9.0.2 } accept",
            22,
            v4,
            Blocked,
        ),
        (
            "ip saddr . udp dport { 0.0.0.0/0 . 53 } accept",
            22,
            v4,
            Blocked,
        ),
        // The options of an element are no values.
        ("ip saddr . tcp dport @s accept", 22, v4, Restricted),
        // Another rule can use the same set for other fields.
        (
            "ip daddr . ip saddr @turned drop\nip saddr . ip daddr @turned accept",
            22,
            v4,
            Allowed,
        ),
        (
            "ip daddr . tcp sport @ports drop\nip saddr . tcp dport @ports accept",
            22,
            v4,
            Allowed,
        ),
        // nft prints a comparison of flags with zero as `!`.
        ("ct state ! established,related accept", 22, v4, Allowed),
        // The next header of a TCP packet can be an extension header.
        ("ip6 nexthdr != tcp accept", 22, v6, Allowed),
        ("ip6 nexthdr ipv6-opts accept", 22, v6, Allowed),
        ("ip6 nexthdr 40-50 accept", 22, v6, Allowed),
        ("ip6 nexthdr ip accept", 22, v6, Allowed),
        ("ip6 nexthdr hopopt accept", 22, v6, Allowed),
        ("ip6 nexthdr ipv6-route accept", 22, v6, Allowed),
        ("ip6 nexthdr ipv6-frag accept", 22, v6, Allowed),
        ("ip6 nexthdr 0-1 accept", 22, v6, Allowed),
        ("ip6 nexthdr 42-43 accept", 22, v6, Allowed),
        ("ip6 nexthdr 44-45 accept", 22, v6, Allowed),
        ("ip6 nexthdr 60-61 accept", 22, v6, Allowed),
        (
            "ip6 nexthdr . ip6 saddr { ipv6-opts . ::/0 } accept",
            22,
            v6,
            Allowed,
        ),
        (
            "ip6 nexthdr . ip6 saddr { udp . ::/0 } accept",
            22,
            v6,
            Restricted,
        ),
        // The mask gives only some of the numbers.
        (
            "ip saddr & 255.255.255.0 . tcp dport { 10.0.0.0/8 . 22 } accept",
            22,
            v4,
            Restricted,
        ),
        // The source of the reply direction is the server.
        ("ct reply ip saddr 10.9.0.2 accept", 22, v4, Allowed),
        // The value of a statement is no match. The keys of a map in it are one.
        ("meta mark set ip saddr accept", 22, v4, Allowed),
        (
            "meta mark set ip saddr map { 10.1.1.1 : 0x00000001 } accept",
            22,
            v4,
            Restricted,
        ),
        // The text of a log prefix is no comment.
        (
            "tcp dport 22 log prefix \"ssh comment \" accept comment \"x\"",
            22,
            v4,
            Allowed,
        ),
        // nft can print the values after a `0` wrong.
        (
            "meta length . ip saddr { 0 . 0.0.0.60 } accept",
            22,
            v4,
            Allowed,
        ),
        // The dots of an expression divide no fields.
        (
            "fib daddr . iif type local ip saddr . tcp dport { 10.1.1.1 . 22 } accept",
            22,
            v4,
            Restricted,
        ),
        (
            "fib daddr . iif type local ip saddr . tcp dport { 0.0.0.0/0 . 22 } accept",
            22,
            v4,
            Allowed,
        ),
    ] {
        let text = input(rules).replace("table inet filter {\n", &blocks);
        let got = firewall(&text, port, family == v4, family == v6);
        assert_eq!(got, Ok(want), "{rules:?} port {port}");
    }
    // The table of `firewall_restrict_port` for a list that holds every address.
    let table = fixture("nft", "restrict-port.nft");
    let list = "ip saddr 10.0.0.1";
    assert!(table.contains(list));
    let every = table.replace(list, "ip saddr { 0.0.0.0/1, 128.0.0.0/1 }");
    assert_eq!(firewall(&every, 22, true, false), Ok(Allowed));
}

#[test]
fn nft_chains() {
    use Firewall::{Allowed, Blocked, Restricted};
    let jump = |verb: &str, from: &str, rules: &str| {
        format!(
            "table inet filter {{\n\tchain input {{\n\t\ttype filter hook input priority filter; policy drop;\n\t\t{from} {verb} allow\n\t}}\n\n\tchain allow {{\n{rules}\n\t}}\n}}\n"
        )
    };
    assert_eq!(
        fw(
            &jump(
                "jump",
                "tcp dport 22",
                "ip saddr 192.168.1.0/24 accept\nip6 saddr fd00::/8 accept"
            ),
            22
        ),
        Ok(Restricted)
    );
    assert_eq!(fw(&jump("goto", "tcp dport 22", "accept"), 22), Ok(Allowed));
    assert_eq!(fw(&jump("jump", "tcp dport 22", "accept"), 80), Ok(Blocked));
    // The source match of the jump path carries into the chain.
    assert_eq!(
        firewall(
            &jump("jump", "ip saddr 10.0.0.0/8", "accept"),
            22,
            true,
            false
        ),
        Ok(Restricted)
    );
    assert_eq!(
        fw(&jump("jump", "iifname \"lo\"", "accept"), 22),
        Ok(Blocked)
    );
    // A chain that jumps to itself is cut at depth 16 and counts as an open accept.
    let looped = "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\tjump a\n\t}\n\tchain a {\n\t\tjump a\n\t}\n}\n";
    assert_eq!(fw(looped, 22), Ok(Allowed));
    // A jump target in another table does not count as found.
    let other = "table inet a {\n\tchain allow {\n\t\taccept\n\t}\n}\ntable inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\tjump allow\n\t}\n}\n";
    assert_eq!(fw(other, 22), Ok(Allowed));
    // A dormant table filters nothing.
    let dormant = "table inet filter {\n\tflags dormant\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t}\n}\n";
    assert_eq!(fw(dormant, 22), Ok(Allowed));
    // Only base chains with hook input and policy drop count.
    let accept_policy = input("").replace("policy drop;", "policy accept;");
    assert_eq!(fw(&accept_policy, 22), Ok(Allowed));
    let forward = input("").replace("hook input", "hook forward");
    assert_eq!(fw(&forward, 22), Ok(Allowed));
    // Two input chains: one blocked chain blocks the family.
    let two = format!(
        "{}{}",
        input("accept"),
        input("").replace("table inet filter", "table inet other")
    );
    assert_eq!(fw(&two, 22), Ok(Blocked));
    // Sets, comments and devices lines are skipped.
    let set = "table inet filter {\n\tset ok {\n\t\ttype ipv4_addr\n\t\telements = { 10.0.0.1 }\n\t}\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\tcomment \"in { put\"\n\t\ttcp dport 22 accept\n\t}\n}\n";
    assert_eq!(fw(set, 22), Ok(Allowed));
    assert_eq!(fw(set, 23), Ok(Blocked));
    assert_eq!(fw("", 22), Ok(Allowed));
    assert_eq!(fw("# a comment\n\n", 22), Ok(Allowed));
}

#[test]
fn nft_refuses() {
    let form = Err(ParseError("nft printed a ruleset of an unexpected form"));
    for text in [
        "tcp dport 22 accept\n".to_string(),
        "table inet filter\n".to_string(),
        "}\n".to_string(),
        "table inet filter {\n".to_string(),
        "table inet filter {\n\tchain input\n}\n".to_string(),
        "table inet filter {\n\tchain input x {\n\t}\n}\n".to_string(),
        "table inet filter {\n\tset s {\n}\n".to_string(),
        "table inet filter {\n\tx }\n}\n".to_string(),
        input("tcp dport { 22 accept"),
        input("tcp dport 22 } accept"),
        "table \"a b\" filter {\n}\n".to_string(),
        "table inet filter { x\n}\n".to_string(),
        "table inet filter x { # progname a\n}\n".to_string(),
    ] {
        assert_eq!(fw(&text, 22), form, "{text:?}");
    }
}

/// nftables 1.1.3 writes the program that owns a table after the brace of its line.
#[test]
fn nft_reads_the_comment_of_a_table_line() {
    let ruleset = fixture("nft", "debian-firewalld.nft");
    assert!(ruleset.starts_with("table inet firewalld { # progname firewalld\n"));
    assert_eq!(fw(&ruleset, 22), Ok(Firewall::Allowed));
    let text = input("").replace("filter {\n\tchain", "filter { # { x\n\tchain");
    assert_eq!(fw(&text, 22), Ok(Firewall::Blocked));
}

#[test]
fn no_secret_in_any_output() {
    holds_no_secret(|text| {
        vec![
            format!("{:?}", listening(text, 22)),
            format!("{:?}", firewall(text, 22, true, true)),
        ]
    });
}
