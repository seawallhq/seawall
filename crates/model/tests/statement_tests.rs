//! The egress statement: its whole text for each claim, the reading of `systemctl show`, and the
//! rule that picks the claim.
//!
//! The files in `fixtures/systemctl/` are the output of `systemctl show`, each named by its release:
//! systemd 257.13 of Debian 13, 252.39 of Debian 12, 255.4 of Ubuntu 24.04 and 249.11 of
//! Ubuntu 22.04.

use std::fs;
use std::path::Path;

use model::config::{self, Config};
use model::statement::{MAX_SHOW_BYTES, Statement, Unit};
use serde_json::Value;

const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const PLANNED: [&str; 4] = [
    "debian-13_planned",
    "debian-12_planned",
    "ubuntu-24.04_planned",
    "ubuntu-22.04_planned",
];
const STRONG: &str = "and its unit denies every other address.";
const WEAK: &str = "Its unit's address settings were not read or allow more.";

fn fixture(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn shown(name: &str) -> String {
    fixture(&format!("systemctl/{name}.txt"))
}

fn unit(text: &str) -> Unit {
    Unit::parse(text.as_bytes()).unwrap_or_else(|| panic!("{text}"))
}

/// The configuration that a file with `text` gives. The name keeps the tests apart.
fn load(name: &str, text: &str) -> Config {
    let path = std::env::temp_dir().join(format!("statement-{}-{name}", std::process::id()));
    fs::write(&path, text).unwrap();
    let config = config::load(&path).unwrap();
    fs::remove_file(&path).unwrap();
    config
}

fn local(name: &str) -> Config {
    load(
        name,
        &format!(
            "mode = 'local'\n\n[local]\nurl = 'http://127.0.0.1:8080/v1'\nmodel = 'gpt-oss-120b'\n\
             model_sha256 = '{DIGEST}'\n"
        ),
    )
}

/// The statement for a settings file at the default path.
fn statement(config: Config, unit: Option<Unit>) -> Statement {
    Statement::new(Path::new("/etc/seawall/model.toml"), config, unit)
}

fn missing() -> Config {
    config::load(Path::new("/nonexistent/model.toml")).unwrap()
}

fn text(statement: &Statement) -> String {
    statement
        .lines()
        .iter()
        .map(|line| format!("{line}\n"))
        .collect()
}

fn field(statement: &Statement, name: &str) -> Value {
    let mut fields = statement.fields().into_iter();
    fields.find(|(key, _)| *key == name).expect(name).1
}

/// The first claim of mode local for a unit with these values.
fn claim(load_state: &str, deny: &str, allow: &str) -> String {
    let unit = unit(&format!(
        "LoadState={load_state}\nActiveState=active\nUser=\nIPAddressDeny={deny}\n\
         IPAddressAllow={allow}\n"
    ));
    let config = local(&format!("claim-{:?}", std::thread::current().id()));
    let claims = field(&statement(config, Some(unit)), "claims");
    claims[0].as_str().unwrap().to_string()
}

#[test]
fn the_whole_text_for_each_claim() {
    let active = |name: &str| {
        let text = shown(name)
            .replace("ActiveState=inactive", "ActiveState=active")
            .replace("User=\n", "User=seawall-model\n");
        Some(unit(&text))
    };
    let expected = |name: &str| fixture(&format!("statement/{name}.txt"));
    let off = statement(missing(), Some(unit(&shown("debian-13_not_found"))));
    assert_eq!(text(&off), expected("off"));
    for name in PLANNED {
        let ok = statement(local("ok"), active(name));
        assert_eq!(text(&ok), expected("local_unit_ok"), "{name}");
    }
    let wider = statement(local("wider"), active("debian-13_wider"));
    assert_eq!(text(&wider), expected("local_unit_wider"));
    let unread = statement(local("unread"), None);
    assert_eq!(text(&unread), expected("local_unit_unread"));
}

#[test]
fn mode_off_names_no_route_also_with_a_local_table() {
    let config = load(
        "off-table",
        &format!(
            "mode = 'off'\n[local]\nurl = 'http://127.0.0.1:8080/v1'\nmodel = 'm'\n\
             model_sha256 = '{DIGEST}'\n"
        ),
    );
    let sha256 = config.sha256.clone().unwrap();
    let statement = statement(config, None);
    let text = text(&statement);
    assert!(
        text.starts_with(
            "settings file: found at \"/etc/seawall/model.toml\"\nmode: off\n\
             default route: none\nunit: "
        ),
        "{text}"
    );
    assert!(text.contains("claim: Seawall makes no model call.\n"));
    assert!(text.ends_with(&format!("config_sha256: {sha256}\n")));
    for name in ["default_route", "local", "hosted", "service"] {
        assert_eq!(field(&statement, name), Value::Null, "{name}");
    }
}

#[test]
fn the_unit_is_read_in_any_order() {
    for name in PLANNED {
        let text = shown(name);
        let parsed = unit(&text);
        assert_eq!(parsed.load_state, "loaded", "{name}");
        assert_eq!(parsed.active_state, "inactive", "{name}");
        assert_eq!(parsed.user.as_deref(), Some("seawall-model"), "{name}");
        assert_eq!(parsed.ip_address_deny, ["0.0.0.0/0", "::/0"], "{name}");
        assert_eq!(
            parsed.ip_address_allow,
            ["127.0.0.0/8", "::1/128"],
            "{name}"
        );
        // The lines backwards, and the entries of each list backwards.
        let backwards: String = text
            .lines()
            .rev()
            .map(|line| {
                let (key, value) = line.split_once('=').unwrap();
                let entries: Vec<&str> = value.split(' ').rev().collect();
                format!("{key}={}\n", entries.join(" "))
            })
            .collect();
        assert_ne!(backwards, text);
        assert_eq!(unit(&backwards), parsed, "{name}");
    }
}

#[test]
fn an_empty_value_and_a_missing_unit_are_read() {
    let missing = unit(&shown("debian-13_not_found"));
    assert_eq!(missing.load_state, "not-found");
    assert_eq!(missing.user, None);
    assert!(missing.ip_address_deny.is_empty() && missing.ip_address_allow.is_empty());

    let emptied = unit(&shown("debian-13_deny_emptied"));
    let text = text(&statement(local("emptied"), Some(emptied)));
    assert!(text.contains("unit: seawall-modeld.service state=inactive user=root\n"));
    assert!(text.contains("unit denies: none\nunit allows: 127.0.0.0/8 ::1/128\n"));
    assert!(text.contains(WEAK));

    let one = unit(&shown("debian-13_one_address"));
    assert_eq!(one.ip_address_allow, ["127.0.0.1/32"]);
}

#[test]
fn an_answer_that_is_not_whole_is_not_read() {
    let whole = shown("debian-13_planned");
    for line in whole.lines() {
        let without = whole.replace(&format!("{line}\n"), "");
        assert_eq!(Unit::parse(without.as_bytes()), None, "without {line}");
        let twice = format!("{whole}{line}\n");
        assert_eq!(Unit::parse(twice.as_bytes()), None, "twice {line}");
    }
    let mut not_utf8 = whole.clone().into_bytes();
    not_utf8.extend(b"Id=\xff\n");
    let bad: [&[u8]; 5] = [
        b"",
        b"\n",
        &not_utf8,
        &whole.replace("seawall-model", "a\u{1b}[2K").into_bytes(),
        &whole.replace('\n', "\r\n").into_bytes(),
    ];
    for output in bad {
        assert_eq!(Unit::parse(output), None, "{output:?}");
    }
    let padded = |len: usize| format!("{whole}Id={}\n", "a".repeat(len - whole.len() - 4));
    assert!(Unit::parse(padded(MAX_SHOW_BYTES).as_bytes()).is_some());
    assert_eq!(Unit::parse(padded(MAX_SHOW_BYTES + 1).as_bytes()), None);
}

#[test]
fn the_strong_claim_needs_a_unit_that_allows_loopback_only() {
    let any = "0.0.0.0/0 ::/0";
    for (deny, allow) in [
        (any, "127.0.0.0/8 ::1/128"),
        ("::/0 0.0.0.0/0", "::1/128 127.0.0.0/8"),
        ("::/0 192.0.2.0/24 0.0.0.0/0", "127.0.0.0/8"),
        (any, "127.0.0.1/32"),
        (any, ""),
    ] {
        let claim = claim("loaded", deny, allow);
        assert!(claim.ends_with(STRONG), "{deny} | {allow}: {claim}");
    }
    for (state, deny, allow) in [
        ("loaded", any, "127.0.0.0/8 192.0.2.0/24 ::1/128"),
        ("loaded", "", "127.0.0.0/8 ::1/128"),
        ("loaded", "0.0.0.0/0", "127.0.0.0/8 ::1/128"),
        ("loaded", "::/0", "127.0.0.0/8 ::1/128"),
        ("loaded", "0.0.0.0/1 ::/0", "127.0.0.0/8"),
        ("loaded", any, "::/0"),
        ("loaded", any, "0.0.0.0/0"),
        ("loaded", any, "127.0.0.0/7"),
        ("loaded", any, "::1/127"),
        ("loaded", any, "::ffff:127.0.0.1/128"),
        ("loaded", any, "localhost"),
        ("loaded", any, "127.0.0.1"),
        ("loaded", any, "127.0.0.1/33"),
        ("not-found", any, "127.0.0.0/8 ::1/128"),
        ("masked", any, "127.0.0.0/8 ::1/128"),
    ] {
        let claim = claim(state, deny, allow);
        assert!(claim.ends_with(WEAK), "{state} {deny} | {allow}: {claim}");
    }
}
