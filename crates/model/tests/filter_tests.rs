//! The filter of an advisory. The tests join every key-shaped string from parts when they run, so
//! the repository holds none.

use model::filter::{Refusal, ScopeValues, check};

const ADVISORY: &str = "Package: example-parser\n\
    A crafted file makes the parser write outside its buffer.\n\
    Debian 13 (trixie): fixed in 2.4.1-3+deb13u2.\n\
    See https://security.example.net/notice?id=7&lang=en for more.\n";

/// The base64 part of a public key line: the length of the key type, the type and the key.
const KEY_DATA: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIEXAMPLEexampleEXAMPLEexampleEXAMPLEexample12";

fn installation() -> String {
    ["3f0c9a52", "7d1e", "4b86", "9c2f", "a1b2c3d4e5f6"].join("-")
}

fn begin(label: &str) -> String {
    ["-----BEGIN ", label, "-----"].concat()
}

fn key(prefix: &str, length: usize) -> String {
    let characters = if prefix == "AKIA" { "Z7" } else { "aZ7_-" };
    prefix
        .chars()
        .chain(characters.chars().cycle().take(length))
        .collect()
}

fn refusal(text: &str, scope: &ScopeValues) -> Option<Refusal> {
    match check(text, scope, &installation()) {
        Ok(filtered) => {
            assert_eq!(filtered.as_str(), text);
            None
        }
        Err(refusal) => Some(refusal),
    }
}

/// The refusal of a text for its form alone.
fn form(text: &str) -> Option<Refusal> {
    refusal(text, &ScopeValues::default())
}

fn list(value: &str) -> Vec<String> {
    vec![value.to_string()]
}

fn target(name: &str) -> ScopeValues {
    ScopeValues {
        names: list(name),
        ..ScopeValues::default()
    }
}

fn host(host: &str) -> ScopeValues {
    ScopeValues {
        hosts: list(host),
        ..ScopeValues::default()
    }
}

fn host_key(line: &str) -> ScopeValues {
    ScopeValues {
        host_keys: list(line),
        ..ScopeValues::default()
    }
}

fn domain(name: &str) -> ScopeValues {
    ScopeValues {
        domains: list(name),
        ..ScopeValues::default()
    }
}

fn range(range: &str) -> ScopeValues {
    ScopeValues {
        ranges: list(range),
        ..ScopeValues::default()
    }
}

#[test]
fn a_private_key_is_refused_from_its_first_line() {
    for label in ["", "RSA ", "OPENSSH ", "ENCRYPTED "] {
        let first = begin(&[label, "PRIVATE", " KEY"].concat());
        for text in [
            first.clone(),
            format!("log: {first}\nAAAA\n"),
            format!("{ADVISORY}{first}"),
            format!("{}\n{first}", begin("CERTIFICATE")),
        ] {
            assert_eq!(form(&text), Some(Refusal::PrivateKey), "{text}");
        }
    }
}

#[test]
fn a_private_key_of_another_form_is_refused() {
    let ssh2 = |label: &str| ["---- BEGIN SSH2 ", label, " KEY ----"].concat();
    let putty = |rest: &str| ["PuTTY-User", "-Key-File-", rest].concat();
    let age = |rest: &str, length: usize| {
        let data = "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L".chars().take(length);
        ["AGE", "-", rest]
            .concat()
            .chars()
            .chain(data)
            .collect::<String>()
    };
    let dnssec = |rest: &str| ["Private-key", "-format:", rest].concat();
    let named = |option: &str, length: usize| {
        let data = "aZ7+/".chars().cycle().take(length);
        option.chars().chain(data).chain(['=']).collect::<String>()
    };
    let mut missed = Vec::new();
    for first in [
        ssh2("ENCRYPTED PRIVATE"),
        ssh2("PRIVATE"),
        putty("2: ssh-rsa"),
        putty("3: ssh-ed25519"),
        age("SECRET-KEY-1", 20),
        // The other characters of a key.
        age("SECRET-KEY-1", 0) + "54KHCE6MUA7L54KHCE6M",
        // Upper case gives the key back.
        age("SECRET-KEY-1", 20).to_ascii_lowercase(),
        age("SECRET-KEY-PQ-1", 20),
        // The name of the plugin holds a `-1` itself, and each sign that a name can have.
        age("PLUGIN-X+._-1A-1", 20),
        dnssec(" v1.3"),
        named("PrivateKey = ", 43),
        named("privatekey=", 43),
        named("PrivateKey\t=\n", 43),
        // The last `=` holds nothing of the key, so a copy without it is a whole key too.
        named("PrivateKey = ", 43).trim_end_matches('=').into(),
        // The other two lengths of a DNSSEC key.
        named("PrivateKey: ", 64),
        named("PrivateKey: ", 76),
        // NetworkManager, OpenWrt, then JSON.
        named("private-key=", 43),
        named("option private_key '", 43),
        named("\"privateKey\": \"", 43),
    ] {
        for text in [
            first.clone(),
            format!("log: {first}\nComment: x\n"),
            format!("{ADVISORY}{first}"),
        ] {
            if form(&text) != Some(Refusal::PrivateKey) {
                missed.push(text);
            }
        }
    }
    assert!(missed.is_empty(), "not refused: {missed:#?}");
    // A public key, a value that is no key, and an advisory that only names the form.
    for text in [
        ssh2("PUBLIC"),
        putty("3 files are affected"),
        putty(": x"),
        putty(""),
        // One character too few, then a letter that no key holds.
        format!("{}B", age("SECRET-KEY-1", 19)),
        format!(
            "The identity starts with {} here.",
            age("PLUGIN-YUBIKEY-1", 0)
        ),
        dnssec(" version 1 is affected"),
        "The option PrivateKey of WireGuard is shown in a log.".to_string(),
        // A character that is not base64, then a value that is longer than a key.
        named("PrivateKey = <", 42),
        named("PrivateKey = ", 44),
        // A path after the name, with white space only between the two.
        named("wg set wg0 private-key /", 42),
        named("PublicKey = ", 43),
    ] {
        assert_eq!(form(&text), None, "{text}");
    }
}

#[test]
fn a_public_block_passes() {
    for label in ["CERTIFICATE", "PUBLIC KEY"] {
        assert_eq!(form(&format!("{}\nMIIB\n", begin(label))), None);
    }
    // The words after the label's line do not belong to it.
    let text = format!("-----BEGIN \nThe {} KEY", "PRIVATE");
    assert_eq!(form(&text), None);
}

#[test]
fn a_value_of_the_scope_file_is_refused() {
    let line = |comment: &str| format!("ssh-ed25519 {KEY_DATA}{comment}");
    for (scope, text) in [
        (target("db-1"), "Restart db-1 now.".to_string()),
        (host("db.example.org"), "ssh db.example.org".into()),
        (host("db.example.org"), "ssh DB.Example.org.".into()),
        (host("db.example.org."), "ssh db.example.org now".into()),
        (host("192.0.2.1"), "ssh root@192.0.2.1:22".into()),
        (host("2001:db8::1"), "(2001:DB8::1)".into()),
        (host("2001:0db8:0:0:0:0:0:1"), "ping 2001:db8::1".into()),
        (
            host("2001:0db8:0:0:0:0:0:1"),
            "ping 2001:0db8:0:0:0:0:0:1".into(),
        ),
        (host_key(&line(" root@db")), line(" other")),
        (host_key(&line("")), format!("key={KEY_DATA}")),
        (host_key(KEY_DATA), line("")),
        (host_key(&format!("{KEY_DATA} root@db")), line("")),
        (host_key(" ssh-other data "), "a ssh-other data line".into()),
        (domain("example.org"), "mail for example.org".into()),
        (domain("example.org"), "https://www.example.org/".into()),
        (range("192.0.2.0/24"), "from 192.0.2.0/24.".into()),
    ] {
        assert_eq!(
            refusal(&text, &scope),
            Some(Refusal::ScopeValue),
            "{text} {scope:?}"
        );
        assert_eq!(form(&text), None, "{text}");
    }
}

#[test]
fn every_value_of_a_list_counts() {
    let scope = ScopeValues {
        names: ["web", "db"].map(String::from).to_vec(),
        ..ScopeValues::default()
    };
    assert_eq!(refusal("the db", &scope), Some(Refusal::ScopeValue));
}

#[test]
fn a_target_name_is_refused_as_a_whole_word_only() {
    let scope = target("web");
    for text in [
        "web",
        "the web server",
        "Web",
        "on web.",
        "web-server",
        "webserver web",
        r"a log line\nweb",
        r"a log line\u000aweb",
        r"a log line\x0aweb",
        r"a log line\x0Aweb",
        "/q?a=%20web",
        "raw=20web",
        "web%20",
    ] {
        assert_eq!(refusal(text, &scope), Some(Refusal::ScopeValue), "{text}");
    }
    for text in [
        "webserver",
        "a cobweb",
        "web2",
        "éweb",
        "webé",
        "a=webserver",
        "a=cobweb",
    ] {
        assert_eq!(refusal(text, &scope), None, "{text}");
    }
    assert_eq!(refusal("192.0.2.10", &host("192.0.2.1")), None);
}

/// Colour codes right before a value. The escape character is the byte, one of its written forms, or
/// left out.
const COLOR_CODES: [&str; 22] = [
    "\u{1b}[31m",
    "\u{1b}[1;31m",
    "\u{1b}[38:2:255:0:0m",
    "\u{1b}[m",
    "\u{1b}[K",
    "\u{1b}[?25h",
    "\u{9b}31m",
    r"\x1b[31m",
    r"\x1B[0m",
    r"\u001b[31m",
    r"\u{1b}[31m",
    r"\033[1;31m",
    r"\e[31m",
    "^[[31m",
    "#033[31m",
    "[31m",
    r"\x9b31m",
    r"\u009B31m",
    r"\x1b\x5b31m",
    "%1B%5B31m",
    "%1b%5b1%3b31m",
    "=1B=5B1=3B31m",
];

#[test]
fn a_color_code_before_a_value_does_not_hide_it() {
    let key = key(&["s", "k-"].concat(), 20);
    for code in COLOR_CODES {
        for text in [format!("{code}web"), format!("up: {code}web\u{1b}[0m")] {
            assert_eq!(
                refusal(&text, &target("web")),
                Some(Refusal::ScopeValue),
                "{text}"
            );
        }
        let text = format!("{code}{key}");
        assert_eq!(form(&text), Some(Refusal::KeyLike), "{text}");
        assert_eq!(refusal(&format!("{code}webserver"), &target("web")), None);
    }
    // A letter after a bracket or a number is no code of its own.
    for text in ["[cobweb](x)", "[aweb](x)", "31mweb", "(31mweb", "é31mweb"] {
        assert_eq!(refusal(text, &target("web")), None, "{text}");
    }
}

#[test]
fn the_installation_identifier_is_refused_anywhere() {
    let id = installation();
    for text in [
        id.clone(),
        format!("x{id}y"),
        format!("id {}", id.to_uppercase()),
    ] {
        assert_eq!(form(&text), Some(Refusal::InstallationId), "{text}");
    }
}

#[test]
fn a_string_of_the_form_of_a_provider_key_is_refused() {
    let sk = ["s", "k-"].concat();
    let ant = format!("{sk}ant-");
    let or = format!("{sk}or-");
    for (prefix, length) in [(&sk, 20), (&ant, 20), (&or, 20), (&"AKIA".to_string(), 16)] {
        let key = key(prefix, length);
        for before in [
            "",
            "key ",
            r"token:\n",
            r"token\u003d",
            r"token\x3d",
            "token%3D",
            "token=3D",
        ] {
            let text = format!("{before}{key}");
            assert_eq!(form(&text), Some(Refusal::KeyLike), "{text}");
        }
        if *prefix != sk {
            assert_eq!(form(&format!("id{key}")), Some(Refusal::KeyLike), "{key}");
        }
    }
    // A known false refusal: the prefix counts inside a word too.
    let slug = "https://example.net/disk-or-partition-table-corruption";
    assert_eq!(form(slug), Some(Refusal::KeyLike));
    let word = format!("ri{}", key(&sk, 20));
    let text = format!("{word} {}", key(&sk, 20));
    assert_eq!(form(&word), None);
    assert_eq!(form(&text), Some(Refusal::KeyLike));
}

#[test]
fn a_text_that_only_looks_like_a_key_passes() {
    let sk = ["s", "k-"].concat();
    for text in [
        ADVISORY.to_string(),
        key(&sk, 19),
        key("AKIA", 15),
        format!("{} ", key("AKIA", 15)).to_lowercase(),
        "task-with-a-very-long-hyphenated-tail".to_string(),
        "risk-with-a-very-long-hyphenated-tail".to_string(),
        "disk-with-a-very-long-hyphenated-tail".to_string(),
    ] {
        assert_eq!(form(&text), None, "{text}");
    }
}

#[test]
fn an_empty_value_refuses_nothing() {
    let empty = || ["", " ", "."].map(String::from).to_vec();
    let scope = ScopeValues {
        names: list(""),
        hosts: empty(),
        host_keys: list(" "),
        domains: list(""),
        ranges: list(""),
    };
    for installation in ["", " "] {
        let filtered = check(ADVISORY, &scope, installation).expect("a clean text");
        assert_eq!(filtered.as_str(), ADVISORY);
    }
}

#[test]
fn the_first_reason_is_the_answer_and_repeats_nothing_of_the_text() {
    let found = [
        (begin(&["PRIVATE", " KEY"].concat()), "private_key"),
        ("zebra".to_string(), "scope_value"),
        (installation(), "installation_id"),
        (key("AKIA", 16), "key_like"),
    ];
    for first in 0..found.len() {
        // The last reason stands first, so that the place in the text does not decide.
        let text: Vec<&str> = found[first..]
            .iter()
            .rev()
            .map(|(value, _)| value.as_str())
            .collect();
        let refusal = refusal(&text.join(" "), &target("zebra")).expect("a refusal");
        assert_eq!(refusal.as_str(), found[first].1);
        assert_eq!(refusal.to_string(), found[first].1);
        for shown in [refusal.to_string(), format!("{refusal:?}")] {
            assert!(!found.iter().any(|(value, _)| shown.contains(value)));
        }
    }
}
