//! The arguments of `firewall_input` and `seawall_tables`, and the parsers of the facts on
//! recorded outputs and on inline cases.

use crate::common;

use std::collections::BTreeSet;

use protocol::facts::Fact;
use protocol::parse::ParseError;
use protocol::parse::nft::{Firewall, firewall};
use protocol::parse::nft_clear::is_clear;
use protocol::parse::nft_input::{RuledPorts, firewall_input, seawall_tables};

use common::{
    each_file_has_a_secret, fixture, fixture_names, fw, holds_no_secret, input, open_chain, ruled,
    takes_no_argument,
};

#[test]
fn arguments() {
    takes_no_argument(Fact::FirewallInput);
    takes_no_argument(Fact::SeawallTables);
}

fn tables(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| n.to_string()).collect()
}

/// The value of `firewall_input`, which must have its form.
fn fi(ruleset: &str) -> String {
    let value = firewall_input(ruleset).unwrap_or_else(|e| panic!("{e}: {ruleset}"));
    assert!(Fact::FirewallInput.can_print(&value), "{value:?}");
    value
}

/// One field of the value of `firewall_input`, from 1.
fn field(ruleset: &str, number: usize) -> String {
    fi(ruleset).split(' ').nth(number - 1).unwrap().to_string()
}

#[test]
fn fixtures_firewall_input() {
    let ports = [
        21, 22, 25, 26, 53, 68, 80, 443, 5353, 5432, 8005, 8011, 8080, 9005,
    ];
    let cases: [(&str, &str, &[u16], &[u16]); 23] = [
        ("debian-clean", "none accept no no", &[], &[]),
        ("debian-planted", "none accept no no", &[], &[]),
        ("ubuntu-clean", "none accept no no", &[], &[]),
        ("ubuntu-planted", "none accept no no", &[], &[]),
        (
            "ufw-allow",
            "ufw drop no no",
            &[22, 80, 443, 5432],
            &[22, 68, 5353],
        ),
        // 80 and 443 are open before the rule that drops loopback sources.
        (
            "ufw-limit",
            "ufw drop no yes",
            &[22, 80, 443, 5432],
            &[68, 5353],
        ),
        // nftables 1.0.2 prints the match `recent` as a comment.
        (
            "ufw-allow-ubuntu-22.04",
            "ufw drop no no",
            &[22],
            &[68, 5353],
        ),
        (
            "ufw-limit-ubuntu-22.04",
            "ufw drop no yes",
            &[22],
            &[68, 5353],
        ),
        ("ufw-guard", "ufw drop yes yes", &[22, 80, 443], &[68, 5353]),
        ("ufw-ipv6-no", "ufw drop no yes", &[22], &[68, 5353]),
        ("ufw-limit-interface", "ufw drop no no", &[22], &[68, 5353]),
        ("ufw-limit-source", "ufw drop no no", &[22], &[68, 5353]),
        ("ufw-deny-narrow", "ufw drop no no", &[22], &[68, 5353]),
        (
            "ufw-allow-interface",
            "ufw accept no no",
            &[22],
            &[68, 5353],
        ),
        ("ufw-disabled", "none accept no no", &[], &[]),
        (
            "debian-firewalld",
            "firewalld accept no no",
            &[22, 8080],
            &[],
        ),
        (
            "ubuntu-firewalld",
            "firewalld accept no no",
            &[22, 8080],
            &[],
        ),
        // The table of firewall_restrict_port accepts every port but one from everywhere.
        ("restrict-port", "nftables accept no no", &[22], &[]),
        ("restrict-port-flushed", "nftables drop yes no", &[], &[]),
        // A program can let a queued packet in. Port 443 is queued for one IPv4 network only.
        ("queue", "nftables drop no no", &[22, 80, 443], &[]),
        (
            "native",
            "nftables drop yes no",
            &[22, 25, 443, 5353, 8005, 9005],
            &[53, 68, 5353],
        ),
        // The maps let every IPv4 address in to 80 and 443, and the port of a concatenation is
        // not read.
        ("sources", "nftables accept no no", &[22, 443, 8080], &[53]),
        // The accept of port 8080 is in a chain of the type `nat`, which opens nothing.
        ("nat-input", "nftables drop no no", &[22], &[53]),
    ];
    let mut names: Vec<String> = cases.iter().map(|c| format!("{}.nft", c.0)).collect();
    names.sort();
    assert_eq!(names, fixture_names("nft", ""));
    for (name, want, tcp, udp) in cases {
        let ruleset = fixture("nft", &format!("{name}.nft"));
        assert_eq!(fi(&ruleset), want, "{name}");
        assert_eq!(ruled(&ruleset, "tcp", &ports), tcp, "{name}: tcp");
        assert_eq!(ruled(&ruleset, "udp", &ports), udp, "{name}: udp");
    }
}

/// The kernel lets a new connection past an input chain of the type `nat` in each of these
/// rulesets. The one exception is port 80 beside the `ct` match: there the chain drops, and
/// `allowed` is the unsure answer.
#[test]
fn a_nat_chain_closes_nothing() {
    let nat = |family: &str, rules: &str| {
        format!(
            "table {family} t {{\n\tchain i {{\n\t\ttype nat hook input priority 0; policy drop;\n{rules}\n\t}}\n}}\n"
        )
    };
    let tracked =
        input("ct state new counter packets 4 bytes 178").replace("policy drop", "policy accept");
    for text in [
        nat("ip", ""),
        nat("inet", ""),
        // Its drops of the loopback sources are no guard.
        nat(
            "inet",
            "ip saddr 127.0.0.0/8 drop\nip6 saddr ::1 drop\ncounter packets 0 bytes 0 drop",
        ),
        format!("{}{tracked}", nat("inet", "tcp dport 22 accept")),
        nat("inet", "counter packets 4 bytes 240 snat ip to 192.0.2.77"),
    ] {
        for port in [22, 80] {
            let got = firewall(&text, port, true, false);
            assert_eq!(got, Ok(Firewall::Allowed), "port {port}: {text}");
        }
        assert_eq!(fi(&text), "none accept no no", "{text}");
    }
    // The filter chain beside it still counts.
    let text = fixture("nft", "nat-input.nft");
    for (port, want) in [(22, Firewall::Allowed), (80, Firewall::Blocked)] {
        assert_eq!(firewall(&text, port, true, false), Ok(want), "port {port}");
    }
}

/// The chain of the user's rules, with one line moved to its start.
fn moved_first(ruleset: &str, chain: &str, line: &str) -> String {
    let start = format!("\tchain {chain} {{\n");
    let rule = format!("\t\t{line}\n");
    assert!(ruleset.contains(&start) && ruleset.contains(&rule));
    ruleset
        .replace(&rule, "")
        .replace(&start, &format!("{start}{rule}"))
}

#[test]
fn firewall_input_of_ufw() {
    let no_v6 = fixture("nft", "ufw-ipv6-no.nft");
    let deny = "ip saddr 127.0.0.0/8 counter packets 0 bytes 0 drop";
    let first = moved_first(&no_v6, "ufw-user-input", deny);
    assert_eq!(fi(&first), "ufw drop yes yes");

    // An accept before the limit rule. One for a source is an exemption, one for another port or
    // for established connections does not matter.
    let guard = fixture("nft", "ufw-guard.nft");
    let start = "\tchain ufw-user-input {\n";
    for (rule, want) in [
        ("tcp dport 22 accept", "no"),
        ("tcp dport { 20-30 } accept", "no"),
        ("iifname \"eth0\" accept", "no"),
        ("ct state new accept", "no"),
        ("ip saddr 0.0.0.0/0 tcp dport 22 accept", "no"),
        ("ip saddr 10.0.0.0/8 tcp dport 22 accept", "yes"),
        ("tcp dport 23 accept", "yes"),
        ("udp dport 22 accept", "yes"),
        ("ct state established accept", "yes"),
        // It can take the packet past the limit rule.
        ("tcp dport 22 return", "no"),
        ("tcp dport 23 return", "yes"),
    ] {
        let text = guard.replace(start, &format!("{start}\t\t{rule}\n"));
        assert_eq!(field(&text, 4), want, "{rule}");
    }
    // An accept after the limit rule does not matter. A second rule of the same family does.
    let limit = "tcp dport 22 ct state new xt match \"recent\" counter packets 0 bytes 0 jump ufw-user-limit\n";
    for (extra, want) in [
        ("ip saddr 10.0.0.0/8 ", "no"),
        ("ip daddr 10.0.0.1 ", "no"),
        ("iifname \"eth1\" ", "no"),
        ("limit rate 1/second ", "no"),
        ("meta l4proto tcp ", "yes"),
    ] {
        let text = guard.replace(limit, &format!("{extra}{limit}"));
        assert_ne!(text, guard);
        assert_eq!(field(&text, 4), want, "{extra}");
    }
    // One family without a limit rule, and SSH let in there.
    let v6_only = guard.replace(limit, "");
    assert_eq!(field(&v6_only, 4), "no");

    // ufw beside another manager.
    let with_table = format!("{guard}{}", fixture("nft", "restrict-port.nft"));
    assert_eq!(field(&with_table, 1), "mixed");
    let with_drop = format!(
        "{guard}table inet f2b {{\n\tchain input {{\n\t\ttype filter hook input priority filter - 1; policy accept;\n\t\ttcp dport 22 ip saddr @banned reject with icmp port-unreachable\n\t\tip saddr 10.9.9.9 drop\n\t}}\n}}\n"
    );
    assert_eq!(fi(&with_drop), "ufw drop yes yes");
}

/// The comment that nftables 1.0.2 prints for the match `recent`.
#[test]
fn firewall_input_of_a_recent_comment() {
    let guard = fixture("nft", "ufw-guard.nft");
    let printed = "xt match \"recent\" counter packets 0 bytes 0 jump ufw-user-limit\n";
    assert!(guard.contains(printed));
    let with = |text: &str| guard.replace(printed, &format!("{text} jump ufw-user-limit\n"));
    for (text, want) in [
        (
            "# recent: UPDATE seconds: 30 hit_count: 6 name: DEFAULT side: source mask: 255.255.255.255 counter packets 0 bytes 0",
            "yes",
        ),
        // Parameters of another form are a match that is not known.
        (
            "# recent: UPDATE seconds: 30 name: DEFAULT counter packets 0 bytes 0",
            "no",
        ),
        (
            "# recent: UPDATE burst: 3 name: DEFAULT side: source counter packets 0 bytes 0",
            "no",
        ),
        (
            "# recent: UPDATE name: DEFAULT side: both counter packets 0 bytes 0",
            "no",
        ),
        (
            "# ! recent: UPDATE name: DEFAULT side: source counter packets 0 bytes 0",
            "no",
        ),
        // Any other comment is a match that is not known.
        ("# #conn src/32 > 3 counter packets 0 bytes 0", "no"),
        ("# recent counter packets 0 bytes 0", "no"),
    ] {
        assert_eq!(field(&with(text), 4), want, "{text}");
    }
    // The name of the list is no verdict.
    let named = "# recent: SET name: accept side: source counter packets 0 bytes 0";
    let tcp = "tcp dport 22 ct state new";
    assert_eq!(
        fi(&input(&format!("{tcp} {named}"))),
        "nftables drop yes no"
    );
    assert_eq!(ruled(&input(&format!("{tcp} {named}")), "tcp", &[22]), []);
    assert_eq!(
        ruled(&input(&format!("{tcp} {named} accept")), "tcp", &[22]),
        [22]
    );
    // The match does not make an accept narrow. A rule with no match before the comment starts
    // with it, and still counts.
    for rule in [
        format!("{named} accept"),
        "# #conn src/32 <= 5 counter packets 0 bytes 0 accept".to_string(),
    ] {
        assert_eq!(field(&open_chain(&rule), 2), "accept", "{rule}");
        assert_eq!(fw(&input(&rule), 22), Ok(Firewall::Allowed), "{rule}");
    }
}

/// Other matches can follow the parameters of `recent`. Each form reads as `xt match "recent"`.
#[test]
fn firewall_input_of_matches_after_a_recent_comment() {
    let xt = "xt match \"recent\"";
    let forms = [
        "# recent: SET name: DEFAULT side: source mask: 255.255.255.255",
        "# recent: CHECK name: counter side: source mask: 255.255.255.255",
        "# recent: REMOVE name: accept side: dest mask: 255.255.255.255",
        "# recent: UPDATE seconds: 5 reap hit_count: 3 TTL-Match name: DEFAULT side: source mask: 255.255.255.0",
        "# recent: CHECK name: side: side: source mask: 255.255.255.255",
        "# recent: CHECK name: a drop side: source mask: ffff::",
        "# recent: SET name: DEFAULT side: source",
        "# recent: SET name: DEFAULT side: source # recent: UPDATE seconds: 3 name: DEFAULT side: source",
    ];
    for form in forms {
        for (rule, want) in [
            (
                "meta l4proto tcp R tcp dport 8443 counter packets 0 bytes 0 accept",
                "nftables drop no no",
            ),
            (
                "R ct state established counter packets 0 bytes 0 accept",
                "nftables drop yes no",
            ),
            (
                "R ip saddr 10.0.0.1-10.0.0.9 counter packets 0 bytes 0 accept",
                "nftables drop yes no",
            ),
            (
                "R counter packets 0 bytes 0 accept",
                "nftables accept no no",
            ),
        ] {
            let [old, new] = [form, xt].map(|m| input(&rule.replace('R', m)));
            assert_eq!(fi(&old), want, "{form}: {rule}");
            assert_eq!(fi(&new), want, "{rule}");
            assert_eq!(
                ruled(&old, "tcp", &[22, 8443]),
                ruled(&new, "tcp", &[22, 8443]),
                "{form}: {rule}"
            );
        }
        let ports = input(&format!("meta l4proto tcp {form} tcp dport 8443 accept"));
        assert_eq!(ruled(&ports, "tcp", &[22, 8443]), [8443], "{form}");

        // A limit rule for some sources only does not limit SSH.
        let guard = fixture("nft", "ufw-guard.nft");
        let limit = "xt match \"recent\" counter packets 0 bytes 0 jump ufw-user-limit\n";
        for (extra, want) in [("", "yes"), ("ip saddr 10.0.0.1-10.0.0.9 ", "no")] {
            let text = guard.replace(
                limit,
                &format!("{form} {extra}counter packets 0 bytes 0 jump ufw-user-limit\n"),
            );
            assert_ne!(text, guard);
            assert_eq!(field(&text, 4), want, "{form} {extra}");
        }
    }
    // The name of the list of a negated match is no verdict, so the accept still counts.
    let negated = "# ! recent: CHECK name: reject side: source mask: 255.255.255.255 counter packets 0 bytes 0 accept";
    assert_eq!(field(&input(negated), 2), "accept");
}

/// The words of a comment match are no part of the rule. nftables 1.0.2 printed each of these lines
/// for a rule of iptables 1.8.7, whose verdict is the word at the end.
#[test]
fn the_words_of_a_comment_match_are_not_read() {
    let counter = "counter packets 0 bytes 0";
    let mask = "side: source mask: 255.255.255.255";
    let mut comments = vec![
        "# STRING match  \"x reject y\" ALGO name bm TO 65535".to_string(),
        "# PHYSDEV match --physdev-in reject".to_string(),
        "# OS fingerprint match reject".to_string(),
        "# u32 \"0x0=0x1\"".to_string(),
        "# socket --transparent".to_string(),
        "# tos match0x10/0xff".to_string(),
        "# #conn src/32 <= 5".to_string(),
        "# match-set ports src,dst".to_string(),
        "# match-set reject src return-nomatch packets-gt 5".to_string(),
        format!("# match-set reject src # recent: SET name: accept {mask}"),
        // Names with a blank, a brace, a counter or the text of a comment.
        "# match-set a { src".to_string(),
        "# match-set } src".to_string(),
        "# match-set counter packets 0 bytes 0 x src".to_string(),
        "# match-set x src # reject src".to_string(),
        format!("# recent: CHECK name: {{ {mask}"),
    ];
    for name in [
        "accept",
        "jump",
        "goto",
        "reject",
        "drop",
        "counter",
        "queue",
        "a reject",
        "x src reject",
    ] {
        for not in ["", "! "] {
            comments.push(format!("# {not}match-set {name} src"));
            comments.push(format!("# {not}recent: CHECK name: {name} {mask}"));
        }
    }
    for comment in &comments {
        // The verdict after the comment counts.
        for (verdict, state, policy, ports) in [
            ("accept", Firewall::Allowed, "accept", vec![]),
            ("jump missing", Firewall::Allowed, "accept", vec![]),
            ("drop", Firewall::Blocked, "drop", vec![]),
            ("reject", Firewall::Blocked, "drop", vec![]),
            ("", Firewall::Blocked, "drop", vec![]),
        ] {
            let text = input(&format!("{comment} {counter} {verdict}"));
            assert_eq!(fw(&text, 22), Ok(state), "{comment} {verdict}");
            assert_eq!(field(&text, 2), policy, "{comment} {verdict}");
            assert_eq!(ruled(&text, "tcp", &[22]), ports, "{comment} {verdict}");
        }
        // The matches before it count, and so do the rules after it.
        let text = input(&format!(
            "meta l4proto tcp tcp dport 22 {comment} {counter} accept\ntcp dport 80 accept"
        ));
        assert_eq!(fw(&text, 22), Ok(Firewall::Allowed), "{comment}");
        assert_eq!(fw(&text, 80), Ok(Firewall::Allowed), "{comment}");
        assert_eq!(fw(&text, 81), Ok(Firewall::Blocked), "{comment}");
        assert_eq!(field(&text, 2), "drop", "{comment}");
        assert_eq!(ruled(&text, "tcp", &[22, 80, 81]), [22, 80], "{comment}");
        // The output without the values of the counters.
        let text = input(&format!("{comment} counter accept"));
        assert_eq!(fw(&text, 22), Ok(Firewall::Allowed), "{comment}");
        assert_eq!(field(&text, 2), "accept", "{comment}");
    }
    // A target that is printed as a comment has no verdict.
    for target in [
        "# add-set accept src",
        "# add-set jump src",
        "# timeout:5 label:accept",
        "# name accept interval 250.0ms ewmalog 500.0ms",
    ] {
        let text = input(&format!("tcp dport 22 {counter} {target}"));
        assert_eq!(fw(&text, 22), Ok(Firewall::Blocked), "{target}");
        assert_eq!(field(&text, 2), "drop", "{target}");
        assert_eq!(ruled(&text, "tcp", &[22]), [], "{target}");
    }
}

/// The matches after a comment match count only when its end is clear.
#[test]
fn matches_after_a_comment_match() {
    let after = "tcp dport 22 counter packets 0 bytes 0 accept";
    let mask = "side: source mask: 255.255.255.255";
    for comment in [
        "# match-set jump src".to_string(),
        "# ! match-set reject src,dst".to_string(),
        "# #conn src/32 > 5".to_string(),
        "# match-set accept src # match-set reject dst".to_string(),
        format!("# match-set accept src # recent: SET name: drop {mask}"),
        format!("# recent: SET name: a reject {mask}"),
    ] {
        let text = input(&format!("meta l4proto tcp {comment} {after}"));
        assert_eq!(field(&text, 2), "drop", "{comment}");
        assert_eq!(ruled(&text, "tcp", &[22, 80]), [22], "{comment}");
        assert_eq!(fw(&text, 22), Ok(Firewall::Allowed), "{comment}");
        assert_eq!(fw(&text, 80), Ok(Firewall::Blocked), "{comment}");
    }
    // The port can be a part of the name, so the accept is for every port.
    for comment in [
        "# match-set a tcp dport 22 src".to_string(),
        "# match-set a src tcp dport 22 dst".to_string(),
        "# match-set a src th dport 22 # b src".to_string(),
        "# PHYSDEV match --physdev-in x tcp dport 22".to_string(),
        format!("# recent: SET name: a side: source tcp dport 22 {mask}"),
        format!("# recent: SET name: a side: source tcp dport 22 # b {mask}"),
    ] {
        let text = input(&format!("{comment} counter packets 0 bytes 0 accept"));
        assert_eq!(field(&text, 2), "accept", "{comment}");
        assert_eq!(ruled(&text, "tcp", &[22]), [], "{comment}");
        assert_eq!(fw(&text, 80), Ok(Firewall::Allowed), "{comment}");
    }
}

#[test]
fn firewall_input_narrowing_matches() {
    // Each kind of the closed list keeps the policy `drop`.
    for rule in [
        "iif \"lo\" accept",
        "iifname \"lo\" accept",
        "iifname { \"lo\" } accept",
        "ip saddr 10.0.0.0/8 accept",
        "ip6 saddr fe80::/10 accept",
        "ip saddr @office accept",
        "ip daddr 224.0.0.251 accept",
        "ip daddr 255.255.255.255 accept",
        "ip6 daddr ff02::fb accept",
        "fib daddr type multicast accept",
        "fib daddr type { broadcast, multicast } accept",
        "tcp dport 22 accept",
        "tcp dport { 22, 80-90 } accept",
        "tcp dport 0-32767 accept",
        "tcp dport @tcp_ports accept",
        "tcp dport vmap { 22 : accept, 23 : drop }",
        "ip protocol icmp accept",
        "meta l4proto { icmp, 58 } accept",
        "icmp type echo-request accept",
        "ct state established,related accept",
        "ct state vmap { established : accept, invalid : drop }",
        "tcp dport 22 counter packets 1 bytes 2 log prefix \"a, { accept\" level warn accept",
        "tcp dport 22 goto open",
        "ip saddr . tcp dport { 10.0.0.1 . 22 } accept",
    ] {
        let text = open_chain(rule);
        assert_eq!(field(&text, 2), "drop", "{rule}");
    }
    // No other match narrows an accept.
    for rule in [
        "accept",
        "counter packets 0 bytes 0 accept",
        "ct state new accept",
        "ct state established,new accept",
        "ct state untracked accept",
        "ct state != invalid accept",
        "iifname \"eth0\" accept",
        "iifname \"wg0\" accept",
        "iifname { \"lo\", \"eth0\" } accept",
        "iifname != \"lo\" accept",
        "udp sport 53 accept",
        "tcp sport 1024-65535 accept",
        "limit rate 10/second accept",
        "xt match \"recent\" accept",
        "ip daddr 10.0.0.1 accept",
        "ip daddr 224.0.0.0/3 accept",
        "ip daddr { 224.0.0.1, 250.0.0.1, 255.255.255.255 } accept",
        "fib daddr type local accept",
        "ip saddr 0.0.0.0/0 accept",
        "ip saddr { 0.0.0.0/1, 128.0.0.0/1 } accept",
        "ip saddr != 10.0.0.1 accept",
        "ip saddr & 255.0.0.0 == 10.0.0.0 accept",
        "tcp dport != 22 accept",
        "tcp dport > 1024 accept",
        "tcp dport 0-32768 accept",
        "tcp dport { 0-21, 23-65535 } accept",
        "tcp dport @absent accept",
        "tcp dport 9-1 accept",
        "meta l4proto tcp accept",
        "meta l4proto { tcp, udp } accept",
        "meta l4proto != tcp accept",
        "sctp chunk data missing accept",
        "meta mark 0x1 accept",
        "ip saddr { 10.1.1.1, * } accept",
        "ct protocol tcp accept",
        "ct reply ip saddr 10.9.0.2 accept",
        "meta mark set tcp dport accept",
        "ct state vmap { new : accept }",
        "ct state vmap { new : accept } tcp dport 22 accept",
        "ct state vmap @states",
        "queue to 1",
        "jump open",
        "goto open",
        "jump absent",
        "jump loop",
    ] {
        assert_eq!(field(&open_chain(rule), 2), "accept", "{rule}");
    }
}

#[test]
fn firewall_input_policy_and_manager() {
    let drop = input("iif \"lo\" accept\ntcp dport 22 accept");
    assert_eq!(fi(&drop), "nftables drop no no");
    let set = |ports: &str| {
        format!("\tset s {{\n\t\ttype inet_service\n\t\telements = {{ {ports} }}\n\t}}\n")
    };
    for (text, want) in [
        // One family only.
        (drop.replace("table inet", "table ip"), "nftables accept"),
        (drop.replace("table inet", "table ip6"), "nftables accept"),
        // Two tables, one for each family.
        (
            format!(
                "{}{}",
                drop.replace("table inet", "table ip"),
                drop.replace("table inet", "table ip6")
            ),
            "nftables drop",
        ),
        // Tables that filter no IP packet of this host's input.
        (drop.replace("table inet", "table bridge"), "none accept"),
        (drop.replace("table inet", "table netdev"), "none accept"),
        (drop.replace("hook input", "hook forward"), "none accept"),
        (
            drop.replace("filter {\n\tchain", "filter {\n\tflags dormant\n\tchain"),
            "none accept",
        ),
        (
            drop.replace("policy drop", "policy accept"),
            "nftables accept",
        ),
        // A chain that only drops or rejects is no manager.
        (
            input("ip saddr 10.0.0.1 drop\ntcp dport 23 reject with tcp reset")
                .replace("policy drop", "policy accept"),
            "none accept",
        ),
        (
            input("").replace("policy drop", "policy accept"),
            "none accept",
        ),
        (input(""), "nftables drop"),
        // Sets of the same name in other tables, before and after the one of the rule.
        (
            format!(
                "table inet before {{\n{0}}}\n{1}table inet after {{\n{0}}}\n",
                set("0-65535"),
                input("tcp dport @s accept")
                    .replace("filter {\n", &format!("filter {{\n{}", set("22"))),
            ),
            "nftables drop",
        ),
        // One chain that drops is enough, whatever another chain accepts.
        (
            format!(
                "{}{}",
                input("accept").replace("inet filter", "inet other"),
                input("")
            ),
            "nftables drop",
        ),
        (
            format!(
                "{}{}",
                input("").replace("inet filter", "inet firewalld"),
                input("")
            ),
            "mixed drop",
        ),
        (String::new(), "none accept"),
    ] {
        let value = fi(&text);
        assert!(value.starts_with(&format!("{want} ")), "{value}: {text}");
    }
    // Deep and long walks end, and count as an accept.
    let mut deep = String::from("table inet filter {\n");
    for i in 0..20 {
        deep.push_str(&format!("\tchain c{i} {{\n\t\tjump c{}\n\t}}\n", i + 1));
    }
    deep.push_str("\tchain c20 {\n\t}\n\tchain input {\n\t\ttype filter hook input priority 0; policy drop;\n\t\tjump c0\n\t}\n}\n");
    assert_eq!(fi(&deep), "nftables accept no no");
    let mut wide = String::from("table inet filter {\n");
    for i in 0..10 {
        let jumps = format!("\t\tjump c{}\n", i + 1).repeat(10);
        wide.push_str(&format!("\tchain c{i} {{\n{jumps}\t}}\n"));
    }
    wide.push_str("\tchain c10 {\n\t}\n\tchain input {\n\t\ttype filter hook input priority 0; policy drop;\n\t\tjump c0\n\t}\n}\n");
    assert_eq!(fi(&wide), "nftables accept no no");
}

#[test]
fn firewall_input_loopback_guard() {
    let v6 = "ip6 saddr ::1 drop";
    let v4 = "ip saddr 127.0.0.0/8 drop";
    let guard = |before: &str, v4: &str, v6: &str| {
        field(
            &input(&format!(
                "iif \"lo\" accept\n{before}\n{v4}\n{v6}\ntcp dport 22 accept"
            )),
            3,
        )
    };
    assert_eq!(guard("", v4, v6), "yes");
    assert_eq!(guard("", v4, ""), "no");
    assert_eq!(guard("", "", v6), "no");
    // Accepts before the drops.
    for (accept, want) in [
        ("ct state established,related accept", "yes"),
        ("ip protocol icmp accept", "yes"),
        ("icmpv6 type nd-router-advert accept", "yes"),
        ("ip saddr 10.0.0.0/8 accept", "yes"),
        (
            "ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept",
            "yes",
        ),
        ("ip saddr != 127.0.0.0/8 accept", "yes"),
        ("udp sport 67 udp dport 68 accept", "yes"),
        ("ip daddr 224.0.0.251 udp dport 5353 accept", "yes"),
        ("ip6 daddr ff02::fb udp dport 5353 accept", "yes"),
        // A match on a field of an option lets in TCP alone, so none of these takes a UDP packet.
        ("tcp option maxseg size 5 udp dport 22 accept", "yes"),
        ("tcp option @34,8,8 5 udp dport 22 accept", "yes"),
        ("tcp dport 23 drop", "yes"),
        ("udp dport 5353 accept", "no"),
        ("udp dport 68 accept", "no"),
        ("tcp sport 67 tcp dport 68 accept", "no"),
        ("tcp dport 80 accept", "no"),
        ("ip saddr 0.0.0.0/0 accept", "no"),
        ("ip saddr 126.0.0.0/7 accept", "no"),
        ("ip saddr != 10.0.0.0/8 accept", "no"),
        ("ip6 saddr ::/64 accept", "no"),
        ("iifname \"eth0\" accept", "no"),
        ("ct state new accept", "no"),
        ("jump absent", "no"),
        // A packet of any protocol has no such option.
        ("tcp option md5sig missing udp dport 22 accept", "no"),
        ("tcp option maxseg != exists udp dport 22 accept", "no"),
        // It can take the packet past the drops, to the accept after them.
        ("tcp dport 22 return", "no"),
        ("ct state established return", "yes"),
    ] {
        assert_eq!(guard(accept, v4, v6), want, "{accept}");
    }
    // The drops that count.
    for (drop, want) in [
        ("iif != \"lo\" ip saddr 127.0.0.0/8 drop", "yes"),
        (
            "iifname != \"lo\" ip saddr 127.0.0.0/8 counter packets 0 bytes 0 drop",
            "yes",
        ),
        ("ip saddr { 127.0.0.0/8, 10.0.0.0/8 } drop", "yes"),
        ("ip saddr 127.0.0.1 drop", "no"),
        ("ip saddr 127.0.0.0/9 drop", "no"),
        ("ip saddr 127.0.0.0/8 tcp dport 80 drop", "no"),
        ("ip saddr 127.0.0.0/8 iifname \"eth0\" drop", "no"),
        ("ip saddr 127.0.0.0/8 ip protocol tcp drop", "no"),
        ("ip saddr 127.0.0.0/8 ct state new drop", "no"),
        ("ip saddr 127.0.0.0/8 limit rate 1/second drop", "no"),
        ("ip saddr 127.0.0.0/8 xt match \"recent\" drop", "no"),
        ("ip saddr 127.0.0.0/8 log prefix \"x\"", "no"),
        ("ip saddr . iifname { 127.0.0.0/8 . \"eth0\" } drop", "no"),
        // A packet that is not tracked passes it.
        (
            "iifname != \"lo\" ct original ip saddr 127.0.0.0/8 drop",
            "no",
        ),
    ] {
        assert_eq!(guard("", drop, v6), want, "{drop}");
    }
    // A chain that lets in no loopback source needs no drop rule.
    let closed = input("iif \"lo\" accept\nip saddr 10.0.0.0/8 tcp dport 22 accept");
    assert_eq!(field(&closed, 3), "yes");
    let open = closed.replace("policy drop", "policy accept");
    assert_eq!(field(&open, 3), "no");
}

/// Accepts that are each narrow, and what they let in together.
#[test]
fn firewall_input_accepts_together() {
    let low = "tcp dport 0-32767";
    let high = "tcp dport 32768-65535";
    let (first, second) = ("ip saddr 0.0.0.0/1", "ip saddr 128.0.0.0/1");
    for (rules, want) in [
        (format!("{low} accept\n{high} accept"), "accept"),
        // One port more than half.
        (format!("{low} accept\ntcp dport 40000 accept"), "accept"),
        (format!("{low} accept\ntcp dport 22 accept"), "drop"),
        // Another match that does not narrow changes nothing.
        (
            format!("iifname \"eth0\" {low} accept\nct state new {high} jump open"),
            "accept",
        ),
        // Each protocol on its own.
        (
            format!("{low} accept\nudp dport 32768-65535 accept"),
            "drop",
        ),
        (
            format!("{low} accept\nmeta l4proto {{ tcp, udp }} th dport 32768-65535 accept"),
            "accept",
        ),
        (format!("{first} accept\n{second} accept"), "accept"),
        (format!("{first} accept\n{first} accept"), "drop"),
        (
            "ip6 saddr ::/1 accept\nip6 saddr 8000::/1 accept".to_string(),
            "accept",
        ),
        // One family each.
        (format!("{first} accept\nip6 saddr 8000::/1 accept"), "drop"),
        // Every source, for more than half of the ports and for fewer.
        (
            format!("{first} {low} accept\n{second} {low} accept\n{high} accept"),
            "accept",
        ),
        (
            format!("{first} accept\n{second} tcp dport 0-40000 accept"),
            "accept",
        ),
        (
            format!("{first} accept\n{second} tcp dport 0-1000 accept"),
            "drop",
        ),
        (
            format!("{first} {low} accept\n{second} {high} accept"),
            "drop",
        ),
        // The matches of the jump count too.
        (format!("{first} jump half\n{second} accept"), "drop"),
        // A match that narrows in another way cannot be made up for.
        (format!("iif \"lo\" {low} accept\n{high} accept"), "drop"),
        (
            format!("ct state established {first} accept\n{second} accept"),
            "drop",
        ),
        (format!("ip saddr @absent accept\n{second} accept"), "drop"),
    ] {
        let text = open_chain(&rules).replace(
            "\tchain open {\n",
            "\tchain half {\n\t\tip saddr 0.0.0.0/2 accept\n\t}\n\tchain open {\n",
        );
        assert_eq!(field(&text, 2), want, "{rules}");
    }
}

#[test]
fn seawall_tables_of_a_ruleset() {
    let loaded = fixture("nft", "restrict-port.nft");
    let flushed = fixture("nft", "restrict-port-flushed.nft");
    let read = |ruleset: &str, names: &[&str]| {
        let value = seawall_tables(ruleset, &tables(names)).unwrap();
        assert!(Fact::SeawallTables.can_print(&value), "{value:?}");
        value
    };
    assert_eq!(read(&loaded, &["seawall-p1"]), "seawall-p1 loaded");
    assert_eq!(read(&flushed, &["seawall-p1"]), "seawall-p1 missing");
    assert_eq!(
        read(&loaded, &["seawall-p2", "seawall-p1", "seawall-a"]),
        "seawall-a missing\nseawall-p1 loaded\nseawall-p2 missing"
    );
    assert_eq!(read(&loaded, &[]), "none");
    assert_eq!(read("", &["seawall-p1"]), "seawall-p1 missing");
    for other in [
        loaded.replace("table inet", "table ip"),
        loaded.replace("hook input", "hook output"),
        loaded.replace("seawall-p1 {\n", "seawall-p1 {\n\tflags dormant\n"),
    ] {
        assert_eq!(read(&other, &["seawall-p1"]), "seawall-p1 missing");
    }
}

/// A program outside the kernel decides about a queued packet. With `bypass`, the kernel accepts it
/// when no program listens.
#[test]
fn a_queue_can_let_a_packet_in() {
    use Firewall::{Allowed, Blocked, Restricted};
    let ruleset = fixture("nft", "queue.nft");
    assert_eq!(fw(&ruleset, 22), Ok(Allowed));
    assert_eq!(fw(&ruleset, 80), Ok(Allowed));
    assert_eq!(firewall(&ruleset, 443, true, false), Ok(Restricted));
    assert_eq!(fw(&ruleset, 443), Ok(Restricted));
    assert_eq!(fw(&ruleset, 25), Ok(Blocked));
    for queue in [
        "queue to 0",
        "queue flags bypass to numgen inc mod 2",
        // The words of a number that nft computes are no matches of the rule.
        "queue flags bypass to jhash ip protocol mod 4",
        "queue flags bypass to jhash meta l4proto mod 4",
        "queue flags bypass to jhash ip saddr mod 4",
        "queue flags bypass to jhash ip saddr . ip daddr mod 4",
        "queue flags bypass to jhash ip saddr . ip protocol mod 4",
        "counter packets 0 bytes 0 queue num 5 bypass",
        // nftables 1.0.2 prints the match `recent` as a comment.
        "# recent: SET name: x side: source mask: 255.255.255.255 counter packets 0 bytes 0 queue num 2 bypass",
        "# an unknown match queue num 2",
        // nftables 1.0.9 and 1.1.3 without the extension files of iptables.
        "counter packets 0 bytes 0 xt target \"NFQUEUE\"",
        "xt match \"recent\" counter packets 0 bytes 0 xt target \"NFQUEUE\"",
    ] {
        let one = input(&format!("tcp dport 22 {queue}"));
        assert_eq!(fw(&one, 22), Ok(Allowed), "{queue}");
        assert_eq!(fw(&one, 23), Ok(Blocked), "{queue}");
        assert_eq!(field(&input(queue), 2), "accept", "{queue}");
        assert_eq!(field(&input(queue), 3), "no", "{queue}");
        // A source match before the queue still counts.
        let one = input(&format!("ip saddr 10.0.0.0/8 tcp dport 22 {queue}"));
        assert_eq!(firewall(&one, 22, true, false), Ok(Restricted), "{queue}");
    }
    // The end of this comment is not clear, so its matches are left out up to the queue.
    for (target, state) in [
        ("queue to 0", Allowed),
        ("xt target \"NFQUEUE\"", Allowed),
        ("xt target \"LOG\"", Blocked),
    ] {
        let text = input(&format!("# match-set a b dst tcp dport 22 {target}"));
        assert_eq!(fw(&text, 22), Ok(state), "{target}");
    }
    // The name of a set in a comment match is no queue either, with and without a queue after it.
    for set in [
        "tcp dport 22 # match-set queue src",
        "# match-set queue src",
    ] {
        let text = input(set);
        assert_eq!(fw(&text, 22), Ok(Blocked), "{set}");
        assert_eq!(field(&text, 2), "drop", "{set}");
        for queue in [
            "queue",
            "queue to 0",
            "queue num 2 bypass",
            "xt target \"NFQUEUE\"",
        ] {
            let text = input(&format!("{set} {queue}"));
            assert_eq!(fw(&text, 22), Ok(Allowed), "{set} {queue}");
        }
    }
    // Another target, a prefix of a log line and a chain with the name `queue` are no queue.
    for rule in [
        "tcp dport 22 xt target \"LOG\"",
        "tcp dport 22 log prefix \"queue\" queue-threshold 5",
        "tcp dport 22 jump queue",
        "tcp dport 22 goto queue",
    ] {
        let text = input(rule).replace(
            "table inet filter {\n",
            "table inet filter {\n\tchain queue {\n\t\tdrop\n\t}\n",
        );
        assert_eq!(fw(&text, 22), Ok(Blocked), "{rule}");
        assert_eq!(field(&text, 2), "drop", "{rule}");
    }
}

/// The JSON of `input(rule)` with these objects in front of the rule.
fn json_of(objects: &str, rule: &str) -> String {
    format!(
        r#"{{"nftables": [{{"metainfo": {{"version": "1.1.3", "release_name": "Commodore Bullmoose #4"}}}}, {{"table": {{"family": "inet", "name": "filter"}}}}, {{"chain": {{"family": "inet", "table": "filter", "name": "input", "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}}}}, {objects}{{"rule": {{"family": "inet", "table": "filter", "chain": "input", {rule}}}}}]}}"#
    )
}

/// `input(rule)` with other blocks in front of the chain.
fn beside(blocks: &str, rule: &str) -> String {
    let start = "table inet filter {\n";
    input(rule).replacen(start, &format!("{start}{blocks}"), 1)
}

/// nft prints a name or a text without an escape, so it can look like another rule. Each row has a
/// name that made the readers see an open port as closed, and the place of the name is a `N` in the
/// text and in the JSON. With an ordinary name there, the text is clear.
#[test]
fn a_text_with_two_readings_is_not_clear() {
    let set = |name: &str, port: &str| {
        format!("\tset {name} {{\n\t\ttype inet_service\n\t\telements = {{ {port} }}\n\t}}\n")
    };
    let chain = |name: &str, line: &str| format!("\tchain {name} {{\n\t\t{line}\n\t}}\n");
    let two_sets = r#"{"set": {"family": "inet", "name": "a", "table": "filter", "elem": [80]}}, {"set": {"family": "inet", "name": "N", "table": "filter", "elem": [22]}}, "#;
    let two_chains = r#"{"chain": {"family": "inet", "table": "filter", "name": "c"}}, {"chain": {"family": "inet", "table": "filter", "name": "N"}}, {"rule": {"family": "inet", "table": "filter", "chain": "c", "expr": [{"drop": null}]}}, {"rule": {"family": "inet", "table": "filter", "chain": "N", "expr": [{"accept": null}]}}, "#;
    let forward = r#"{"chain": {"family": "inet", "table": "filter", "name": "N", "type": "filter", "hook": "forward", "prio": 0, "policy": "accept"}}, "#;
    let counters = r#""expr": [{"counter": {"packets": 0, "bytes": 0}}, {"xt": {"type": "target", "name": "LOG"}}]"#;
    let rows = [
        // A comma in the name of a set, and a brace that joins rules.
        (
            set("a", "80") + &set("N", "22"),
            two_sets,
            "tcp dport @N accept",
            r#""expr": [{"match": {"right": "@N"}}, {"accept": null}]"#,
            &["a,b", "a{", "a drop"][..],
        ),
        // The name of a chain, which the reader takes to its comma or to its blank.
        (
            chain("c", "drop") + &chain("N", "accept"),
            two_chains,
            "tcp dport 22 jump N",
            r#""expr": [{"jump": {"target": "N"}}]"#,
            &["c,d", "c d", "\"c\""],
        ),
        (
            chain(
                "N",
                "type filter hook forward priority filter; policy accept;",
            ),
            forward,
            "tcp dport 22 drop",
            r#""expr": [{"drop": null}]"#,
            &["input ", "\"input\""],
        ),
        // Texts with a quote: they hide a match, an element or a verdict.
        (
            String::new(),
            "",
            "tcp dport 22 log prefix \"N\" accept",
            r#""expr": [{"log": {"prefix": "N"}}, {"accept": null}]"#,
            &["a\" iifname \"lo", "a\"b", "a\"{"],
        ),
        (
            String::new(),
            "",
            "iifname != \"N\" accept",
            r#""expr": [{"match": {"right": "N"}}, {"accept": null}]"#,
            &["a\" iif \"lo"],
        ),
        (
            String::new(),
            "",
            "tcp dport vmap { 22 comment \"N\" : drop }",
            r#""expr": [{"vmap": {"data": {"set": [[{"elem": {"val": 22, "comment": "N"}}, {"drop": null}]]}}}]"#,
            &["a\" : drop, 23 comment \"c\" : accept, 24 comment \"d"],
        ),
        (
            String::new(),
            "",
            "tcp dport 22 counter name tcp dport map { 22 : \"N\" } accept",
            r#""expr": [{"counter": {"map": {"data": {"set": [[22, "N"]]}}}}, {"accept": null}]"#,
            &["a\" } iifname { \"lo"],
        ),
        // The JSON does not have the texts of iptables.
        (
            String::new(),
            "",
            "tcp dport 22 counter packets 0 bytes 0 log prefix \"N\"",
            counters,
            &["a\"b { ", "a\" accept comment \"b"],
        ),
        (
            String::new(),
            "",
            "# match-set N src counter packets 0 bytes 0 accept",
            r#""expr": [{"xt": null}, {"counter": {"packets": 0, "bytes": 0}}, {"accept": null}]"#,
            &["x\"", "x \"y\"", "x\ncomment", "x src # #conn a b 3 iif lo"],
        ),
        (
            String::new(),
            "",
            "tcp dport 22 # recent: SET name: N side: source mask: 255.255.255.255 counter packets 0 bytes 0 accept\n\t\ttcp dport 22 accept",
            r#""expr": [{"xt": null}, {"counter": {"packets": 0, "bytes": 0}}, {"accept": null}]}}, {"rule": {"family": "inet", "table": "filter", "chain": "input", "expr": [{"accept": null}]"#,
            &[
                "x side: source # #conn a b 3 iif lo",
                "x side: source\ntcp dport 22 drop\n}\nz {",
                "x side: source\ntcp dport 22 drop\n}\ncounter z {\n",
                "x side: source\ntcp dport 22 drop\n}\ncomment z {",
            ],
        ),
        (
            String::new(),
            "",
            "meter N { ip saddr timeout 60s limit rate 5/minute } counter packets 0 bytes 0 accept",
            r#""expr": [{"xt": null}, {"counter": {"packets": 0, "bytes": 0}}, {"accept": null}]"#,
            &["x reject", "x{", "reject { # match-set y"],
        ),
    ];
    for (blocks, objects, rule, rule_json, names) in rows {
        let clear = |name: &str| {
            let escaped = name.replace('"', "\\\"").replace('\n', "\\n");
            let text = beside(&blocks, rule).replace('N', name);
            let json = json_of(objects, rule_json).replace("\"N\"", &format!("\"{escaped}\""));
            is_clear(&text, json.replace("@N", &format!("@{escaped}")).as_bytes())
        };
        assert!(clear("x"), "{rule}");
        for name in names {
            assert!(!clear(name), "{name:?} in {rule}");
        }
    }
}

/// What nft leaves out of its JSON without an error, and forms that no reader knows.
#[test]
fn a_json_that_does_not_fit_is_no_proof() {
    let text = input("\t\ttcp dport 22 log prefix \"x\" accept");
    let rule = r#""expr": [{"log": {"prefix": "x"}}, {"accept": null}]"#;
    let json = json_of("", rule);
    let clear = |text: &str, json: &str| is_clear(text, json.as_bytes());
    assert!(clear(&text, &json));
    // A dormant table before nft 1.1.3 can end the output at the value of its flags.
    let cut = json.split_once("\"filter\"}").unwrap().0;
    assert!(!clear(&text, &format!("{cut}\"filter\", \"flags\": \n")));
    // nft 1.0.2 leaves out the comments of chains, and this one prints the set a second time.
    let twice = beside(
        "\tset s {\n\t\ttype inet_service\n\t\telements = { 22 }\n\t}\n\tchain c {\n\t\tcomment \"a\"\n}\nset s {\nelements = { 80 }\n}\nchain c {\ncomment \"\"\n\t}\n",
        "\t\ttcp dport @s accept",
    );
    let objects = r#"{"set": {"family": "inet", "name": "s", "table": "filter", "elem": [22]}}, {"chain": {"family": "inet", "table": "filter", "name": "c"}}, "#;
    let port = r#""expr": [{"match": {"right": "@s"}}, {"accept": null}]"#;
    assert_eq!(fw(&twice, 22), Ok(Firewall::Blocked));
    assert!(!clear(&twice, &json_of(objects, port)));
    // A comment that nft 1.0.6 leaves out opens a rule that takes the accept behind it. A line with a
    // `#` in the chain with no name, which the reader skips, repeats what that rule takes in.
    let skipped = beside(
        "\tchain c {\n\t\tcomment \"\"\nx\niif lo jump {\nlog prefix \"\" #\"\"\n\t\ttcp dport 22 accept\n\t\tjump {\n\t\t\tlog prefix \"\"\n#\"\" tcp dport 22 accept jump { log prefix \"\"\n} \"\"\n\t\t\tdrop\n\t\t}\n\t}\n",
        "\t\tjump c",
    );
    let objects = r##"{"chain": {"family": "inet", "table": "filter", "name": "c"}}, {"rule": {"family": "inet", "table": "filter", "chain": "c", "expr": [{"accept": null}]}}, {"rule": {"family": "inet", "table": "filter", "chain": "c", "expr": ["jump {\n\t\t\tlog prefix \"\"\n#\"\" tcp dport 22 accept jump { log prefix \"\"\n} \"\"\n\t\t\tdrop\n\t\t}"]}}, "##;
    let jump = r#""expr": [{"jump": {"target": "c"}}]"#;
    assert_eq!(fw(&skipped, 22), Ok(Firewall::Blocked));
    assert!(!clear(&skipped, &json_of(objects, jump)));
    // The comment of a table or the name of the program that owns it prints a flag, so the reader leaves
    // the table out.
    let accept = json_of("", r#""expr": [{"accept": null}]"#);
    for (flags, hidden) in [
        ("", "\tcomment \"\"\nflags dormant\ncomment \"\"\n"),
        ("flags dormant\n", "\tflags owner\n"),
    ] {
        let dormant = beside(&format!("{flags}{hidden}"), "\t\ttcp dport 22 accept");
        assert!(!clear(&dormant, &accept), "{dormant}");
    }
    // A log prefix of iptables opens a rule that takes the accept behind it, and another one ends it.
    let taken = input(
        "\t\ttcp dport 8 counter packets 0 bytes 0 log prefix \"a\"\nz {\"\"\n\t\ttcp dport 22 accept\n\t\ttcp dport 7 counter packets 0 bytes 0 log prefix \"a\" } \"\"\nlog prefix \"\"",
    );
    let rules = r#"{"rule": {"family": "inet", "table": "filter", "chain": "input", "expr": [{"counter": {"packets": 0, "bytes": 0}}, {"xt": null}]}}, {"rule": {"family": "inet", "table": "filter", "chain": "input", "expr": [{"accept": null}]}}, "#;
    assert_eq!(fw(&taken, 22), Ok(Firewall::Blocked));
    assert!(!clear(
        &taken,
        &json_of(
            rules,
            r#""expr": [{"counter": {"packets": 0, "bytes": 0}}, {"xt": null}]"#
        )
    ));
    // nft 1.0.2 prints the names of lists, sets, rate limits and some interfaces without quotes. Two texts
    // or names with a quote each hide the end of the first one, and a name with a counter ends the matches in a rule that has no counter. A rule with a target
    // before its verdict has the form of no iptables, and the reader leaves out that verdict.
    let accept = r#"{"accept": null}"#;
    let counted = format!(r#"{{"counter": {{"packets": 0, "bytes": 0}}}}, {accept}"#);
    let target = counted.replace(accept, r#"{"xt": null}, {"accept": null}"#);
    for (matches, end) in [
        (
            "counter packets 0 bytes 0 # add-set plain src",
            target.as_str(),
        ),
        (
            "ct helper != \"a\" iif lo xt match \"b\" counter packets 0 bytes 0",
            counted.as_str(),
        ),
        // An empty string in the name of the list, which stays a word for the reader.
        (
            "# recent: SET name: log prefix \"\"# side: source mask: 255.255.255.255 # match-set x src # #conn a b 3 iif lo src counter packets 0 bytes 0",
            counted.as_str(),
        ),
        // The name of the list holds the other comment and the match, or the name of the set does.
        (
            "# match-set x src # recent: SET name: y side: source iif lo src counter packets 0 bytes 0",
            counted.as_str(),
        ),
        (
            "# recent: SET name: x side: source # match-set y src iif lo side: source mask: 255.255.255.255 counter packets 0 bytes 0",
            counted.as_str(),
        ),
        // The name of an interface group, of a realm or of a connection label.
        (
            "iifgroup != iifname\" ct helper != \" iif lo xt match \"b\" counter packets 0 bytes 0",
            counted.as_str(),
        ),
        (
            "oifgroup != reject counter packets 0 bytes 0",
            counted.as_str(),
        ),
        (
            "rtclassid and ct state established counter packets 0 bytes 0",
            counted.as_str(),
        ),
        (
            "ct label a iif lo counter packets 0 bytes 0",
            counted.as_str(),
        ),
        // A log prefix before the counter.
        (
            "log prefix \"a\" iif lo xt match \"b\" counter packets 0 bytes 0",
            counted.as_str(),
        ),
        (
            "ct helper != \"a\" xt match \" # PHYSDEV match ! --physdev-in b\" iif lo counter packets 0 bytes 0",
            counted.as_str(),
        ),
        (
            "ct helper != \"a\" xt match \" meter b\" iif lo { ip saddr timeout 60s limit rate 5/minute } counter packets 0 bytes 0",
            counted.as_str(),
        ),
        (
            "# recent: SET name: x side: source iif lo log prefix \" side: source mask: 255.255.255.255 # ! match-set \" src counter packets 0 bytes 0",
            counted.as_str(),
        ),
        (
            "# recent: SET name: x side: source iif lo iifname \" side: source mask: 255.255.255.255 ct helper != \"iifname\"\" counter packets 0 bytes 0",
            counted.as_str(),
        ),
        (
            "meter x { iifname \" { ip saddr timeout 60s limit rate 5/minute } ct helper != \"5/ } iif lo iifname\"\" counter packets 0 bytes 0",
            counted.as_str(),
        ),
        (
            "# recent: SET name: x side: source counter packets 0 bytes 0 iif lo side: source mask: 255.255.255.255",
            accept,
        ),
    ] {
        let text = input(&format!("\t\ttcp dport 22 {matches} accept"));
        let json = json_of("", &format!(r#""expr": [{{"xt": null}}, {end}]"#));
        assert_eq!(fw(&text, 22), Ok(Firewall::Blocked), "{text}");
        assert!(!clear(&text, &json), "{text}");
    }
    // nft prints nothing for a comment of iptables. The name of a helper splits the rule behind that
    // empty line in two, so the numbers of rules are the same.
    let empty = input(
        "\t\t\n\t\ttcp dport 22 ct helper != \"a\"\niif lo iifname \"b\" counter packets 0 bytes 0 accept",
    );
    let nothing = r#"{"rule": {"family": "inet", "table": "filter", "chain": "input", "expr": [{"xt": null}]}}, "#;
    let json = json_of(nothing, &format!(r#""expr": [{{"xt": null}}, {counted}]"#));
    assert_eq!(fw(&empty, 22), Ok(Firewall::Blocked));
    assert!(!clear(&empty, &json));
    // Two names of a helper hide that the accept takes no new packet, so its port looks ruled.
    let hidden = input(
        "\t\ttcp dport 22 ct helper \"a\" xt match \" ct state established ct helper \" xt match \"b\" counter packets 0 bytes 0 accept",
    );
    let json = json_of("", &format!(r#""expr": [{{"xt": null}}, {counted}]"#));
    assert!(!clear(&hidden, &json));
    // A rule that only logs, whose texts print a verdict, and one that looks as if it only logs.
    let logs = |target: &str| {
        format!(
            r#""expr": [{{"xt": {{"type": "match", "name": "helper"}}}}, {{"counter": {{"packets": 0, "bytes": 0}}}}, {target}]}}}}, {{"rule": {{"family": "inet", "table": "filter", "chain": "input", "expr": [{accept}]"#
        )
    };
    let log = r#"{"xt": {"type": "target", "name": "LOG"}}"#;
    let tee = r#"{"xt": {"type": "target", "name": "TEE"}}"#;
    for (words, target, reads) in [
        (
            "iif lo ct helper \"a\" ct state new counter packets 0 bytes 0 log prefix \"x\"",
            log,
            true,
        ),
        (
            "iif lo ct helper \"a\" ct state new counter packets 0 bytes 0 log prefix \"x\"",
            accept,
            false,
        ),
        (
            "iif lo ct helper \"a\" ct state new counter packets 0 bytes 0 log prefix \"x\"",
            r#"{"xt": null}"#,
            false,
        ),
        (
            "iif lo ct helper \"a\" ct state new counter packets 0 bytes 0 log prefix \"x\"",
            r#"{"xt": {"type": "target", "name": "REJECT"}}"#,
            false,
        ),
        (
            "iif lo ct helper \"a\" drop comment \"b\" counter packets 0 bytes 0 log prefix \"x\"",
            log,
            false,
        ),
        (
            "iif lo ct helper \"a\" xt target \"NFQUEUE\" counter packets 0 bytes 0 log prefix \"x\"",
            log,
            false,
        ),
        (
            "counter packets 0 bytes 0 # add-set accept src",
            r#"{"xt": null}"#,
            true,
        ),
        // The name of the interface stands in the target without quotes.
        (
            "counter packets 0 bytes 0 dup to 10.0.0.9 device eth1",
            tee,
            true,
        ),
        (
            "counter packets 0 bytes 0 dup to 10.0.0.9 device x accept",
            tee,
            false,
        ),
        // The name of the list holds a counter and a target, and the string between the two names hides the
        // real ones.
        (
            "# recent: SET name: x side: source counter packets 0 bytes 0 accept iifname \" side: source mask: 255.255.255.255 counter packets 0 bytes 0 dup to 10.0.0.9 device y\"",
            tee,
            false,
        ),
    ] {
        let text = input(&format!(
            "\t\ttcp dport 22 {words}\n\t\ttcp dport 22 accept"
        ));
        assert_eq!(clear(&text, &json_of("", &logs(target))), reads, "{text}");
    }
    // A chain with no name beside a free text: a comment that nft 1.0.6 leaves out of the JSON, a
    // comment or a log prefix in the JSON, and a match of iptables, whose text is not in either.
    let jump = r#""jump {\n\t\t\taccept\n\t\t}""#;
    let unnamed = "\t\ttcp dport 22 jump {\n\t\t\taccept\n\t\t}";
    let xt = r#"{"rule": {"family": "inet", "table": "filter", "chain": "input", "expr": [{"xt": null}]}}, "#;
    for (blocks, rules, objects) in [
        ("\tcomment \"x\"\n", "", ""),
        ("", "\t\txt match \"recent\"\n", xt),
        ("", "", ""),
    ] {
        let text = beside(blocks, &format!("{rules}{unnamed}"));
        let plain = blocks.is_empty() && rules.is_empty();
        assert_eq!(
            clear(&text, &json_of(objects, &format!(r#""expr": [{jump}]"#))),
            plain,
            "{text}"
        );
    }
    // The chain with no name changed between the two.
    let other = jump.replace("accept", "drop");
    assert!(!clear(
        &input(unnamed),
        &json_of("", &format!(r#""expr": [{other}]"#))
    ));
    // A rule with a comment and no statement looks like the comment of its chain.
    let empty = input("\t\tcomment \"x\"\n\t\ttcp dport 22 accept");
    assert!(!clear(&empty, &json_of("", r#""comment": "x""#)));
    // A text that is no UTF-8.
    let no_prefix = json.replace(r#"{"prefix": "x"}"#, "null");
    assert!(!clear(&text.replace('x', "\u{FFFD}"), &no_prefix));
    // The rules changed between the two.
    let other = json.replace("\"hook\": \"input\"", "\"hook\": \"output\"");
    let more = json_of(
        r#"{"rule": {"family": "inet", "table": "filter", "chain": "input", "expr": []}}, "#,
        rule,
    );
    for json in [
        other,
        more,
        json.replace("\"rule\"", "\"new\""),
        String::new(),
    ] {
        assert!(!clear(&text, &json), "{json}");
    }
}

/// Real forms that look odd and have one reading.
#[test]
fn an_ordinary_text_is_clear() {
    let real = fixture("nft_json", "restrict-port.json");
    assert!(is_clear(
        &fixture("nft", "restrict-port.nft"),
        real.as_bytes()
    ));
    let accept = r#""expr": [{"accept": null}]"#;
    let rows = [
        // The tunnel object of nft 1.1.6.
        (
            "\ttunnel geneve-t {\n\t\tid 10\n\t\tip saddr 192.0.2.1\n\t\tgeneve {\n\t\t\tclass 0x1 opt-type 0x1 data \"0x12345678\"\n\t\t}\n\t}\n",
            r#"{"tunnel": {"family": "inet", "name": "geneve-t", "table": "filter", "id": 10, "type": "geneve", "tunnel": [{"class": 1, "opt-type": 1, "data": "0x12345678"}]}}, "#,
            "tcp dport 22 accept",
            accept,
        ),
        // The numbers of a match of iptables, as nft 1.0.2 prints them.
        (
            "",
            "",
            "tcp dport 22 # u32 \"0x6&0xff=0x1\" counter packets 0 bytes 0 accept",
            r#""expr": [{"xt": null}, {"counter": {"packets": 0, "bytes": 0}}, {"accept": null}]"#,
        ),
        // A chain with no name and an interface in quotes.
        (
            "",
            "",
            "tcp dport 22 jump {\n\t\t\tiifname \"eth0\" accept\n\t\t\taccept\n\t\t}",
            r#""expr": ["jump {\n\t\t\tiifname \"eth0\" accept\n\t\t\taccept\n\t\t}"]"#,
        ),
        // A rate limit of iptables, as nft 1.0.2 prints it.
        (
            "",
            "",
            "tcp dport 22 meter x { tcp dport . ip saddr timeout 60s limit rate 5/minute burst 7 packets} counter packets 0 bytes 0 accept",
            r#""expr": [{"xt": null}, {"counter": {"packets": 0, "bytes": 0}}, {"accept": null}]"#,
        ),
        // Quoted words of nft behind a rate limit: a time, and a match of a newer nft.
        (
            "",
            "",
            "tcp dport 22 meter ssh { ip saddr timeout 60s limit rate 5/minute } meta hour \"08:00:00\"-\"17:00:00\" meta time \"2027-01-01 00:00:00\" xt match \"set\" counter packets 0 bytes 0 accept",
            r#""expr": [{"xt": null}, {"counter": {"packets": 0, "bytes": 0}}, {"accept": null}]"#,
        ),
        // A text of iptables with a match that only its name shows behind it, and one in a rule that logs.
        (
            "",
            "",
            "tcp dport 22 ct helper \"ftp\" xt match \"set\" counter packets 0 bytes 0 accept",
            r#""expr": [{"xt": {"type": "match", "name": "helper"}}, {"xt": {"type": "match", "name": "set"}}, {"counter": {"packets": 0, "bytes": 0}}, {"accept": null}]"#,
        ),
        // Behind the counter: a program is asked, a transparent proxy, whose accept nft prints itself, a chain with
        // the name of a verdict, and an ipset with such a name.
        (
            "",
            "",
            "tcp dport 22 counter packets 0 bytes 0 queue num 0 bypass",
            r#""expr": [{"counter": {"packets": 0, "bytes": 0}}, {"xt": null}]"#,
        ),
        (
            "",
            "",
            "tcp dport 22 counter packets 0 bytes 0 tproxy to :80 meta mark set 0x1 accept",
            r#""expr": [{"counter": {"packets": 0, "bytes": 0}}, {"xt": {"type": "target", "name": "TPROXY"}}]"#,
        ),
        (
            "\tchain drop {\n\t\taccept\n\t}\n",
            r#"{"chain": {"family": "inet", "table": "filter", "name": "drop"}}, {"rule": {"family": "inet", "table": "filter", "chain": "drop", "expr": [{"accept": null}]}}, "#,
            "tcp dport 22 # match-set a src counter packets 0 bytes 0 jump drop",
            r#""expr": [{"xt": null}, {"counter": {"packets": 0, "bytes": 0}}, {"jump": {"target": "drop"}}]"#,
        ),
        // A group and a realm by number, and the names that the system itself gives.
        (
            "",
            "",
            "tcp dport 22 iifgroup default rtclassid != cosmos oifgroup != 0x4d rtclassid and 0xff != 0x5 counter packets 0 bytes 0 accept",
            r#""expr": [{"xt": null}, {"counter": {"packets": 0, "bytes": 0}}, {"accept": null}]"#,
        ),
        // Two names without quotes before another match.
        (
            "",
            "",
            "tcp dport 22 # match-set a dst # recent: SET name: b side: source mask: 255.255.255.255 ct state new counter packets 0 bytes 0 accept",
            r#""expr": [{"xt": null}, {"counter": {"packets": 0, "bytes": 0}}, {"accept": null}]"#,
        ),
        // The first text of a rule, with words that stand before a name without quotes.
        (
            "",
            "",
            "tcp dport 22 # STRING match  \"a # b\" ALGO name bm TO 65535 counter packets 0 bytes 0 accept",
            r#""expr": [{"xt": null}, {"counter": {"packets": 0, "bytes": 0}}, {"accept": null}]"#,
        ),
        // Texts with a blank, and each form of the end of a `STRING match`.
        (
            "",
            "",
            "tcp dport 22 # match-set plain src # STRING match  \"GET /a\" ALGO name bm TO 65535 ICASE # STRING match  \"GET /b\" ALGO name kmp FROM 40 TO 60 ct helper \"ftp\" counter packets 0 bytes 0 accept",
            r#""expr": [{"xt": null}, {"counter": {"packets": 0, "bytes": 0}}, {"accept": null}]"#,
        ),
        (
            "",
            "",
            "tcp dport 22 ct helper \"ftp\" counter packets 0 bytes 0 xt target \"MARK\"\n\t\ttcp dport 22 accept",
            r#""expr": [{"xt": {"type": "match", "name": "helper"}}, {"counter": {"packets": 0, "bytes": 0}}, {"xt": {"type": "target", "name": "MARK"}}]}}, {"rule": {"family": "inet", "table": "filter", "chain": "input", "expr": [{"accept": null}]"#,
        ),
        (
            "",
            "",
            "tcp dport 22 # STRING match  \"a_b\" ALGO name bm TO 65535 counter packets 0 bytes 0 log prefix \"hi\"\n\t\ttcp dport 22 accept",
            r#""expr": [{"xt": null}, {"counter": {"packets": 0, "bytes": 0}}, {"xt": null}]}}, {"rule": {"family": "inet", "table": "filter", "chain": "input", "expr": [{"accept": null}]"#,
        ),
        (
            "",
            "",
            "tcp dport 22 ct helper \"ftp\" ct state new counter packets 0 bytes 0 log prefix \"hi\"\n\t\ttcp dport 22 accept",
            r#""expr": [{"xt": {"type": "match", "name": "helper"}}, {"counter": {"packets": 0, "bytes": 0}}, {"xt": {"type": "target", "name": "LOG"}}]}}, {"rule": {"family": "inet", "table": "filter", "chain": "input", "expr": [{"accept": null}]"#,
        ),
        // A meter with the name of a statement.
        (
            "",
            "",
            "tcp dport 22 meter reject size 65535 { ip saddr limit rate 10/second } accept",
            r#""expr": [{"meter": {"name": "reject"}}, {"accept": null}]"#,
        ),
        // Texts with a comma, a blank, a brace and words of a rule.
        (
            "",
            "",
            "tcp dport 22 log prefix \"a, { drop comment \" accept comment \"drop, }\"",
            r#""comment": "drop, }", "expr": [{"log": {"prefix": "a, { drop comment "}}, {"accept": null}]"#,
        ),
    ];
    for (blocks, objects, rule, rule_json) in rows {
        let text = beside(blocks, rule);
        assert!(
            is_clear(&text, json_of(objects, rule_json).as_bytes()),
            "{text}"
        );
        assert_eq!(fw(&text, 22), Ok(Firewall::Allowed), "{text}");
        assert_eq!(fw(&text, 80), Ok(Firewall::Blocked), "{text}");
    }
}

/// A ruleset that is cut off, or that has another structure, gives no value.
#[test]
fn nft_input_refuses() {
    let whole = fixture("nft", "ufw-limit.nft");
    let cut = &whole[..whole.len() / 2];
    for text in [cut, "table inet filter {\n", "x\n", "table inet filter\n"] {
        let form = ParseError("nft printed a ruleset of an unexpected form");
        assert_eq!(firewall_input(text), Err(form));
        assert_eq!(RuledPorts::read(text), Err(form));
        assert_eq!(seawall_tables(text, &tables(&["seawall-p1"])), Err(form));
    }
}

#[test]
fn no_secret_in_any_output() {
    each_file_has_a_secret("nft");
    holds_no_secret(|text| {
        vec![
            format!("{:?}", firewall_input(text)),
            format!("{:?}", seawall_tables(text, &tables(&["seawall-p1"]))),
        ]
    });
}
