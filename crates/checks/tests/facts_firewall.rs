//! The checks that read the firewall and the listening ports, on values of their facts.

use crate::common;

use std::collections::BTreeMap;

use checks::{Covers, Fact, ReadOutcome, State, counts_as_accepted, library};
use protocol::release::Family;

use common::{built_in, complete, cover, evaluate, get, item, key, line, partial, state_of_value};

#[test]
fn firewall_input_checks() {
    // Each value, and the checks that find it. The key of the item is the manager.
    let ids = [
        "firewall-default-drop",
        "firewall-loopback-only-local",
        "firewall-one-manager",
        "firewall-ufw-rate-limit",
    ];
    let cases: [(&str, &[&str]); 8] = [
        ("none accept no no", &ids[..2]),
        ("nftables drop yes no", &[]),
        ("ufw drop yes yes", &[]),
        ("ufw drop no no", &[ids[1], ids[3]]),
        ("firewalld accept no no", &ids[..2]),
        // A second manager beside ufw, such as a table of firewall_restrict_port, does not close
        // the finding of the rate limit.
        ("mixed drop no no", &ids[1..]),
        ("mixed drop yes no", &ids[2..]),
        ("mixed accept no yes", &ids[..3]),
    ];
    for (value, finds) in cases {
        for id in ids {
            let want = if finds.contains(&id) {
                let manager = value.split(' ').next().unwrap();
                (State::Finding, vec![manager.to_string()])
            } else {
                (State::Clean, vec![])
            };
            assert_eq!(
                state_of_value(id, Fact::FirewallInput, value),
                want,
                "{id} {value}"
            );
        }
    }
}

#[test]
fn listening_ports_checks() {
    let open =
        |value: &str| state_of_value("firewall-open-ports-ruled", Fact::ListeningPorts, value);
    let unexpected =
        |value: &str| state_of_value("firewall-unexpected-listener", Fact::ListeningPorts, value);
    let clean = (State::Clean, vec![]);
    let finding = |keys: &[&str]| {
        let keys: Vec<String> = keys.iter().map(|k| k.to_string()).collect();
        (State::Finding, keys)
    };
    assert_eq!(open("none"), clean);
    assert_eq!(open("tcp 8081 non-local a.service yes"), clean);
    assert_eq!(open("tcp 8081 local a.service no"), clean);
    assert_eq!(
        open("tcp 8081 non-local a.service no\nudp 5355 non-local systemd-resolved.service no"),
        finding(&["tcp/8081", "udp/5355"])
    );

    assert_eq!(unexpected("none"), clean);
    for unit in checks::tables::expected_listeners(Family::Debian) {
        for protocol in ["tcp", "udp"] {
            let value = format!("{protocol} 1000 non-local {unit} no");
            assert_eq!(unexpected(&value), clean, "{value}");
        }
    }
    // The ports of a DHCP client count for no unit, and only for UDP.
    for port in ["68", "546"] {
        for unit in ["ifup@eth0.service", "-"] {
            let value = format!("udp {port} non-local {unit} no");
            assert_eq!(unexpected(&value), clean, "{value}");
            let value = format!("tcp {port} non-local {unit} no");
            assert_eq!(unexpected(&value), finding(&[&format!("tcp/{port}")]));
        }
    }
    assert_eq!(unexpected("tcp 9999 local a.service yes"), clean);
    // A rule for the port does not make the service expected, and an unknown unit is a finding.
    assert_eq!(
        unexpected(
            "tcp 22 non-local ssh.service no\ntcp 9999 non-local - yes\nudp 53 non-local a.service yes"
        ),
        finding(&["tcp/9999", "udp/53"])
    );
}

#[test]
fn seawall_tables_check() {
    let state =
        |value: &str| state_of_value("firewall-seawall-tables-loaded", Fact::SeawallTables, value);
    assert_eq!(state("none"), (State::Clean, vec![]));
    assert_eq!(state("seawall-default loaded"), (State::Clean, vec![]));
    assert_eq!(
        state("seawall-default loaded\nseawall-p1 missing"),
        (State::Finding, vec!["seawall-p1".to_string()])
    );
}

/// The items of sockets: the key names the protocol and the port, also for a partial value, and two
/// units on one port stay two items with one key.
/// The three findings of ufw need one set of commands, in an order that never closes SSH: the rules
/// that allow SSH come before the steps that close every other port.
#[test]
fn the_ufw_advices_give_one_set_of_commands_that_keeps_ssh_open() {
    let library = built_in();
    let commands = |id: &str| {
        let advice = get(&library, id).advice().to_string();
        let start = advice.find("ufw prepend allow").expect(id);
        let last = "ufw enable";
        let end = advice.find(last).expect(id) + last.len();
        advice[start..end].to_string()
    };
    let set = commands("firewall-default-drop");
    assert_eq!(commands("firewall-loopback-only-local"), set);
    assert_eq!(commands("firewall-ufw-rate-limit"), set);
    let order = [
        "ufw prepend allow from <address of the Seawall machine> to any port <SSH port> proto tcp",
        "ufw limit <SSH port>/tcp (not if rules open SSH to chosen networks only)",
        // A second rule for a port that a rule names would open it to every address.
        "ufw allow <port>/<tcp or udp> for each port clients need and no rule names",
        "ufw prepend deny from 127.0.0.0/8",
        "ufw prepend deny from ::1",
        "ufw default deny incoming",
        "ufw enable",
    ];
    assert_eq!(set, order.join(", "));
    assert!(!set.contains("<port>/tcp"), "{set}");
    // A server can have SSH on another port, so no command names a port of its own.
    assert!(!set.contains("22"), "{set}");
}

/// A restart loads a reversed rule again when the reverse could not remove the table file. So the
/// advice allows it on both signs of a fix that is still wanted, and names the reverse for the rest.
/// The look at the table comes first: a loaded table is `missing` too when the ruleset is over the
/// limit of the helper, and a reverse would remove its rule. A table with no mark comes next: no
/// restart loads it, and the advice names the section with the way on.
#[test]
fn the_advice_of_a_missing_table_restarts_only_a_fix_that_was_not_reversed() {
    let advice = get(&built_in(), "firewall-seawall-tables-loaded")
        .advice()
        .to_string();
    let section = "A table with a file that is not loaded";
    let order = [
        "nft list table inet seawall-<plan id>",
        "If /etc/seawall-target/nftables has no seawall-<plan id>.mark, ",
        "a restart loads nothing",
        section,
        "helper/install.md",
        "Only if ",
        "action apply and state applied",
        "/var/lib/seawall-target/firewall/<plan id> has no file ",
        "reverse-failed",
        "systemctl restart seawall-firewall.service",
        "Else run ",
        "seawall fix reverse <plan id>.",
    ];
    let mut rest = advice.as_str();
    for part in order {
        let at = rest
            .find(part)
            .unwrap_or_else(|| panic!("{part}: {advice}"));
        rest = &rest[at + part.len()..];
    }
    assert_eq!(rest, "", "{advice}");
    let install = include_str!("../../../helper/install.md");
    assert!(install.contains(&format!("\n### {section}\n")));
}

#[test]
fn socket_items() {
    let check = get(&built_in(), "firewall-open-ports-ruled");
    let run = |outcome: ReadOutcome| {
        let reads = [(key(Fact::ListeningPorts, &[]), outcome)];
        evaluate(&check, Some("debian 13"), &reads, &[])
    };
    let one = "tcp 8081 non-local a.service no\ntcp 8081 non-local b.service no";
    let items = [
        item("tcp/8081", &["tcp", "8081", "non-local", "a.service", "no"]),
        item("tcp/8081", &["tcp", "8081", "non-local", "b.service", "no"]),
    ];
    let e = run(complete(one));
    assert_eq!(e.state, library::State::Finding);
    assert_eq!(e.items, items);
    // The last line of a partial value can be cut, so it proves nothing.
    let e = run(partial(&format!("{one}\nudp 5355 non-lo")));
    assert_eq!(e.state, library::State::Finding);
    assert_eq!(e.items, items);

    // An exception for one port covers both units on it, and no other port.
    let accepted = |keys: &[&str], covered: &[&str]| {
        let mut covers = Covers::default();
        covers.insert(check.id(), cover(false, covered));
        let line = line(check.id(), library::State::Finding, None, keys, None);
        counts_as_accepted(&line, &BTreeMap::new(), &covers)
    };
    assert!(accepted(&["tcp/8081", "tcp/8081"], &["tcp/8081"]));
    assert!(!accepted(&["tcp/8081", "udp/5355"], &["tcp/8081"]));
}
