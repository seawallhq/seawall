//! The registry of an address, and the owner in the registry's answer.

use std::net::IpAddr;

use domain::data::{Family, parse_rdap};
use domain::lookup::{MAX_OWNER_TEXT, Malformed, Network};
use domain::rdap::{Registries, parse_answer, url};
use serde_json::{Value, json};

fn address(text: &str) -> IpAddr {
    text.parse().expect("address")
}

#[test]
fn the_longest_range_gives_the_registry() {
    let table = r#"{"version": "1.0", "publication": "2026-01-01T00:00:00Z", "description": "", "services": [
        [["3.0.0.0/8"], ["https://a.example/"]],
        [["3.4.0.0/16"], ["https://b.example/"]],
        [["2.0.0.0/7", "126.0.0.0/7"], ["https://c.example/"]]
    ]}"#;
    let registries = Registries::new(parse_rdap(table, Family::Ipv4).expect("a table"));
    for (text, base) in [
        ("3.4.5.6", Some("https://b.example/")),
        ("3.5.5.6", Some("https://a.example/")),
        ("2.4.5.6", Some("https://c.example/")),
        ("9.9.9.9", None),
        ("2600::1", None),
        // A reserved address inside a range of a registry.
        ("127.0.0.1", None),
    ] {
        assert_eq!(registries.base(address(text)), base, "{text}");
    }
}

#[test]
fn the_built_in_tables_hold_both_families() {
    let registries = Registries::built_in().expect("the tables");
    let base = |text| registries.base(address(text)).expect("a registry");
    assert_eq!(
        url(base("8.8.8.8"), address("8.8.8.8")),
        "https://rdap.arin.net/registry/ip/8.8.8.8"
    );
    let ipv6 = address("2001:67c:2e8::1");
    let expected = "https://rdap.db.ripe.net/ip/2001:67c:2e8::1";
    assert_eq!(url(base("2001:67c:2e8::1"), ipv6), expected);
}

fn entity(roles: &[&str], card: &Value) -> Value {
    json!({"objectClassName": "entity", "roles": roles, "vcardArray": ["vcard", card]})
}

fn full_name(name: &str) -> Value {
    json!([
        ["version", {}, "text", "4.0"],
        ["adr", {}, "text", ["", ["a"]]],
        ["fn", {}, "text", name]
    ])
}

#[test]
fn the_first_registrant_with_a_name_is_the_owner() {
    let owner = |entities: Value| {
        let answer = json!({"objectClassName": "ip network", "name": "NET", "entities": entities});
        let network = parse_answer(answer.to_string().as_bytes()).expect("an answer");
        assert_eq!(network.network.as_deref(), Some("NET"));
        network.owner
    };
    let long = "é".repeat(MAX_OWNER_TEXT + 1);
    let one = entity(&["registrant"], &full_name("One"));
    let two = entity(&["abuse", "registrant"], &full_name("Two"));
    for (entities, expected) in [
        (json!([one, two]), Some("One")),
        (json!([two, one]), Some("Two")),
        (
            json!([entity(&["technical"], &full_name("No")), one]),
            Some("One"),
        ),
        (
            json!([entity(&["registrant"], &json!([])), two]),
            Some("Two"),
        ),
        (json!([{"roles": ["registrant"]}, two]), Some("Two")),
        (
            json!([entity(&["registrant"], &full_name("\u{1b}\n")), two]),
            Some("Two"),
        ),
        (
            json!([entity(&["registrant"], &full_name("A\u{1b}[1m\nB\u{85}"))]),
            Some("A[1mB"),
        ),
        (
            json!([entity(&["registrant"], &full_name("A\u{202e}B\u{2066}"))]),
            Some("AB"),
        ),
        (
            json!([entity(&["registrant"], &full_name("\u{200b}")), two]),
            Some("Two"),
        ),
        (
            json!([entity(&["registrant"], &full_name(" ")), two]),
            Some("Two"),
        ),
        (
            json!([entity(&["registrant"], &full_name("\u{200b} Owner"))]),
            Some("Owner"),
        ),
        // The cut ends at the space.
        (
            json!([entity(
                &["registrant"],
                &full_name(&format!("{} b", &long[4..]))
            )]),
            Some(&long[4..]),
        ),
        (
            json!([entity(&["registrant"], &full_name(&long))]),
            Some(&long[2..]),
        ),
        (json!([entity(&["technical"], &full_name("No"))]), None),
        (json!([]), None),
        (json!(null), None),
    ] {
        assert_eq!(owner(entities.clone()).as_deref(), expected, "{entities}");
    }
}

#[test]
fn an_answer_without_a_name_or_of_another_form() {
    let nothing = Network {
        network: None,
        owner: None,
    };
    for (answer, expected) in [
        (
            json!({"objectClassName": "ip network"}),
            Ok(nothing.clone()),
        ),
        (
            json!({"objectClassName": "ip network", "name": "\n"}),
            Ok(nothing),
        ),
        (
            json!({"objectClassName": "autnum", "name": "NET"}),
            Err(Malformed),
        ),
        (json!({"name": "NET"}), Err(Malformed)),
        (
            json!({"objectClassName": "ip network", "name": 1}),
            Err(Malformed),
        ),
        (
            json!({"objectClassName": "ip network", "entities": [1]}),
            Err(Malformed),
        ),
        (
            json!({"objectClassName": "ip network", "entities": [entity(&[], &json!("x"))]}),
            Err(Malformed),
        ),
        (json!([]), Err(Malformed)),
    ] {
        let got = parse_answer(answer.to_string().as_bytes());
        assert_eq!(got, expected, "{answer}");
    }
    assert_eq!(parse_answer(b"text"), Err(Malformed));
}
