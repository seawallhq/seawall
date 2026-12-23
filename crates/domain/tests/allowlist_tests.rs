//! The probe allowlist: its exact bytes, the hash of each section, damaged files, and the search for
//! the decisions that an installed section lacks.
//!
//! The committed signature serves as the armor of every state here, because the allowlist verifies
//! none.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use domain::allowlist::{Decisions, Section, Signed, VERSION, parse};
use domain::decision::{Decision, Proof, Signing, State, Terms, decide, verify};
use protocol::parse::approvers;
use protocol::plan_block::parse_utc;
use protocol::sshsig::KeyId;
use protocol::sums::sha256_hex;

const DOMAIN: &str = "range.test";
const REASON: &str = "The policy of the provider allows it";

fn fixture(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/decision")
        .join(name);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn armor() -> String {
    fixture("range.test.1.state.sig")
}

fn key(id: &str) -> KeyId {
    KeyId::new(id).expect("a key id")
}

fn terms() -> Terms {
    Terms {
        proof: Proof::Dns {
            token: "1b".repeat(32),
        },
        document_sha256: "2c".repeat(32),
        expires: "2027-06-30".to_owned(),
        countries: vec!["PT".to_owned(), "DE".to_owned()],
        signed_by: "Jane Doe, CTO of Example Lda".to_owned(),
        probe_v4: Some("203.0.113.5".parse().unwrap()),
        probe_v6: None,
        ranges: BTreeSet::from(["192.0.2.0/28".parse().unwrap()]),
    }
}

fn signing() -> Signing {
    Signing {
        approver: "alice".to_owned(),
        signed_at: parse_utc("2027-01-15T10:02:11Z").unwrap(),
        probe_host_key: None,
    }
}

fn confirm(host: &str, addresses: &[&str]) -> Decision {
    let addresses = addresses.iter().map(|text| text.parse().unwrap()).collect();
    Decision::ConfirmHosts(BTreeMap::from([(host.to_owned(), addresses)]))
}

fn text(state: &State) -> String {
    String::from_utf8(state.to_bytes().unwrap()).unwrap()
}

fn signed(state: &State) -> Signed {
    Signed::new(&text(state), key("alice"), &armor()).unwrap()
}

/// The states of the domain after an authorisation and then each decision.
fn chain(domain: &str, decisions: impl IntoIterator<Item = Decision>) -> Vec<Signed> {
    let mut states = vec![decide(domain, None, Decision::Authorise(terms()), signing()).unwrap()];
    for decision in decisions {
        states.push(decide(domain, states.last(), decision, signing()).unwrap());
    }
    states.iter().map(signed).collect()
}

fn decisions(states: impl IntoIterator<Item = Signed>) -> Decisions {
    let mut decisions = Decisions::default();
    for state in states {
        decisions.add(state).unwrap();
    }
    decisions
}

/// The section of the domain, cut from the file by the rule of the design.
fn section_of(file: &str, domain: &str) -> String {
    let start = file
        .find(&format!("[[domain]]\nname = \"{domain}\"\n"))
        .expect("the section");
    let rest = &file[start..];
    let end = rest.find("\n[[domain]]\n").map_or(rest.len(), |at| at + 1);
    rest[..end].to_owned()
}

#[test]
fn the_exact_text_of_a_file() {
    assert_eq!(VERSION, 2);
    assert_eq!(Decisions::default().render(), "version = 2\n\n");
    assert_eq!(parse(b"version = 2\n\n"), Ok(BTreeMap::new()));

    let first = fixture("range.test.1.state");
    let other = first.replace("domain range.test\n", "domain other.test\n");
    let revoked = other
        .replace("seq 1\n", "seq 2\n")
        .replace(&"0".repeat(64), &sha256_hex(other.as_bytes()))
        .replace("action authorise\n", "action revoke\n")
        .replace("revoked no\n", "revoked yes\n");
    let sig = armor();
    let expected = format!(
        "version = 2

[[domain]]
name = \"other.test\"
key_id = \"bob\"
state = '''
{revoked}'''
signature = '''
{sig}'''
[[domain]]
name = \"range.test\"
key_id = \"alice\"
state = '''
{first}'''
signature = '''
{sig}'''
"
    );
    let range = Signed::new(&first, key("alice"), &sig).unwrap();
    let one = Signed::new(&other, key("alice"), &sig).unwrap();
    let two = Signed::new(&revoked, key("bob"), &sig).unwrap();
    let orders = [
        [range.clone(), one.clone(), two.clone()],
        [one.clone(), range.clone(), two.clone()],
        [one, two, range.clone()],
    ];
    for order in orders {
        assert_eq!(decisions(order).render(), expected);
    }

    let cut = Signed::new(&first, key("alice"), sig.trim_end()).unwrap();
    assert_eq!(cut, range);
    assert_eq!(cut.signature(), sig);
    assert_eq!(cut.key_id().as_str(), "alice");
    assert_eq!(text(cut.state()), first);
}

#[test]
fn a_change_in_one_domain_changes_only_its_hash() {
    // In the byte order of the names: "-" comes before ".".
    let names = ["b-a.test", "b.test", "c.test"];
    let all = |skip: Option<&str>, more: Option<&str>| {
        let kept = names.into_iter().filter(|name| Some(*name) != skip);
        decisions(kept.flat_map(|name| {
            let next = (Some(name) == more).then(|| confirm(name, &["192.0.2.1"]));
            chain(name, next)
        }))
    };
    let before = all(None, None).section_hashes();
    assert_eq!(before.keys().collect::<Vec<_>>(), names);
    for name in names {
        let after = all(None, Some(name));
        let hashes = after.section_hashes();
        for other in names {
            assert_eq!(hashes[other] == before[other], other != name, "{other}");
        }
        let file = after.render();
        for (domain, hash) in &hashes {
            assert_eq!(*hash, sha256_hex(section_of(&file, domain).as_bytes()));
            assert_eq!(*hash, parse(file.as_bytes()).unwrap()[domain].sha256);
        }

        // The domain comes to a file that holds the other two.
        let mut without = all(Some(name), None).section_hashes();
        assert_eq!(without.len(), 2);
        without.insert(name.to_owned(), before[name].clone());
        assert_eq!(without, before);
    }
}

#[test]
fn a_file_gives_its_values_back() {
    let first = fixture("range.test.1.state");
    let sig = armor();
    let other = chain("other.test", [Decision::Revoke]);
    let states = [Signed::new(&first, key("alice"), &sig).unwrap()];
    let file = decisions(states.into_iter().chain(other.clone()));
    let sections = parse(file.render().as_bytes()).unwrap();
    assert_eq!(sections.len(), 2);
    for (domain, section) in &sections {
        assert_eq!(section.sha256, file.section_hashes()[domain]);
    }
    let section = &sections[DOMAIN];
    assert_eq!(section.key_id.as_deref(), Some("alice"));
    assert_eq!(section.state.as_deref(), Some(first.as_str()));
    assert_eq!(section.signature.as_deref(), Some(sig.as_str()));
    assert_eq!(
        sections["other.test"].state.as_deref(),
        Some(text(other[1].state()).as_str())
    );

    let line = format!("alice {}", fixture("approver.pub"));
    let enrolled = approvers::parse(line.as_bytes()).unwrap().keys;
    let state = section.state.as_deref().unwrap();
    let signature = section.signature.as_deref().unwrap();
    let id = verify(state.as_bytes(), signature, &enrolled).unwrap();
    assert_eq!(id.as_str(), "alice");
}

/// A file with the domains `a.test` and `range.test`.
fn two() -> String {
    decisions(chain("a.test", []).into_iter().chain(chain(DOMAIN, []))).render()
}

#[test]
fn a_missing_key_leaves_the_other_domain_usable() {
    let file = two();
    let whole = parse(file.as_bytes()).unwrap();
    let start = file.find("[[domain]]\nname = \"range.test\"").unwrap();
    let (before, last) = file.split_at(start);
    let state = last.find("state = '''").unwrap();
    let signature = last.find("signature = '''").unwrap();
    let full = &whole[DOMAIN];
    let check = |last: &str, expected: Section| {
        let sections = parse(format!("{before}{last}").as_bytes()).unwrap();
        assert_eq!(sections.len(), 2);
        assert_eq!(sections["a.test"], whole["a.test"]);
        assert_eq!(sections[DOMAIN], expected);
        assert_ne!(expected.sha256, full.sha256);
    };
    let of = |last: &str| Section {
        sha256: sha256_hex(last.as_bytes()),
        ..full.clone()
    };

    let no_key = last.replace("key_id = \"alice\"\n", "");
    let key_id = None;
    check(
        &no_key,
        Section {
            key_id,
            ..of(&no_key)
        },
    );
    let no_state = [&last[..state], &last[signature..]].concat();
    let none = None;
    check(
        &no_state,
        Section {
            state: none,
            ..of(&no_state)
        },
    );
    // Also a file that was cut after the state of its last section.
    let cut = &last[..signature];
    let signature = None;
    check(
        cut,
        Section {
            signature,
            ..of(cut)
        },
    );

    // A file that was cut between two sections lacks the last domain.
    let sections = parse(before.as_bytes()).unwrap();
    assert_eq!(
        sections,
        BTreeMap::from([("a.test".to_owned(), whole["a.test"].clone())])
    );
}

#[test]
fn a_damaged_file_is_refused() {
    let file = two();
    let section = section_of(&file, DOMAIN);
    let (before_last, _) = file.split_once(&section).unwrap();
    let with = |from: &str, to: &str| {
        assert!(section.contains(from), "{from}");
        format!("{before_last}{}", section.replacen(from, to, 1))
    };
    let head = |head: &str| file.replacen("version = 2\n", head, 1);
    let cases = [
        ("empty", String::new()),
        ("no version", head("")),
        ("version 1", head("version = 1\n")),
        ("version 3", head("version = 3\n")),
        ("a text as version", head("version = \"2\"\n")),
        ("two versions", head("version = 2\nversion = 2\n")),
        ("a key in the head", head("version = 2\nx = 1\n")),
        ("a table in the head", head("version = 2\n[x]\n")),
        (
            "cut in the state",
            with("\nrevoked no", "\0")
                .split('\0')
                .next()
                .unwrap()
                .to_owned(),
        ),
        (
            "cut in the signature",
            with("\n-----END", "\0")
                .split('\0')
                .next()
                .unwrap()
                .to_owned(),
        ),
        (
            "cut in a line",
            with("\"alice\"\n", "\"ali\0")
                .split('\0')
                .next()
                .unwrap()
                .to_owned(),
        ),
        ("cut after a header", format!("{file}[[domain]]")),
        ("an unknown key", with("key_id", "x = 1\nkey_id")),
        ("a repeated key", with("key_id", "key_id = \"bob\"\nkey_id")),
        (
            "a number as state",
            with("state = '''", "state = 5\nx = '''"),
        ),
        (
            "only a number as state",
            format!("{before_last}[[domain]]\nname = \"b.test\"\nstate = 5\n"),
        ),
        ("no name", with("name = \"range.test\"\n", "")),
        (
            "an upper-case name",
            with("\"range.test\"", "\"Range.test\""),
        ),
        ("a name of one label", with("\"range.test\"", "\"range\"")),
        (
            "an address as name",
            with("\"range.test\"", "\"192.0.2.1\""),
        ),
        ("a domain twice", format!("{file}{section}")),
        ("another table", format!("{file}[other]\n")),
        ("a table in the section", format!("{file}[domain.other]\n")),
        ("a header with spaces", with("[[domain]]", "[[ domain ]]")),
        (
            "a header with a space after it",
            with("[[domain]]", "[[domain]] "),
        ),
        (
            "a header with a comment",
            with("[[domain]]", "[[domain]] # x"),
        ),
        ("a header with CR", with("[[domain]]\n", "[[domain]]\r\n")),
        ("CR LF", file.replace('\n', "\r\n")),
        (
            "a header in the state",
            with("revoked no\n", "[[domain]]\nrevoked no\n"),
        ),
        (
            "two tables in one part",
            format!("{file}[[ domain ]]\nname = \"b.test\"\n"),
        ),
        ("a NUL", format!("{file}\0")),
    ];
    for (case, damaged) in cases {
        let error = parse(damaged.as_bytes()).expect_err(case);
        assert!(!error.to_string().is_empty(), "{case}");
    }
    let mut not_utf8 = file.clone().into_bytes();
    let at = file.find("Jane").unwrap();
    not_utf8[at] = 0xff;
    assert!(parse(&not_utf8).is_err());

    // Another spelling is read. Its hash differs, so the gateway sees it as another section.
    let comment = with("key_id", "# a note\nkey_id");
    let sections = parse(comment.as_bytes()).unwrap();
    assert_eq!(sections[DOMAIN].key_id.as_deref(), Some("alice"));
    let whole = parse(file.as_bytes()).unwrap();
    assert_ne!(sections[DOMAIN].sha256, whole[DOMAIN].sha256);
}

#[test]
fn a_text_that_could_break_the_form_comes_back() {
    let odd = "[[domain]] ''two'' \\ \\u0041 \"quotes\" # café [[domain]] ''";
    let signer = Terms {
        signed_by: odd.to_owned(),
        ..terms()
    };
    let except = Decision::Except {
        host: DOMAIN.to_owned(),
        port: 443,
        reason: odd.to_owned(),
    };
    let states = chain(DOMAIN, [Decision::Authorise(signer), except]);
    let expected = text(states[2].state());
    assert_eq!(expected.matches(odd).count(), 2);
    let file = decisions(states).render();
    let sections = parse(file.as_bytes()).unwrap();
    assert_eq!(sections.len(), 1);
    assert_eq!(sections[DOMAIN].state.as_deref(), Some(expected.as_str()));

    let new = |state: &str, signature: &str| Signed::new(state, key("alice"), signature);
    let first = fixture("range.test.1.state");
    let sig = armor();
    assert!(new(&first, &sig).is_ok());
    for state in [
        first.replace("Jane Doe", "Jane ''' Doe"),
        first.replace("Jane Doe", "Jane\n[[domain]]\nDoe"),
        first.replace('\n', "\r\n"),
        first.trim_end().to_owned(),
        String::new(),
    ] {
        assert!(new(&state, &sig).is_err(), "{state}");
    }
    let (start, end) = sig.split_at(sig.find("\nU1NI").unwrap() + 1);
    for signature in [
        String::new(),
        "\n".to_owned(),
        "'''".to_owned(),
        format!("{start}'''\n{end}"),
        format!("{sig}'''\n"),
        format!("{sig}\n"),
        sig.replace('\n', "\r\n"),
    ] {
        assert!(new(&first, &signature).is_err(), "{signature}");
    }

    // The limit counts the final line feed, also when the caller left it out.
    let largest = armor_of(8192);
    assert_eq!(largest.len(), 8192);
    assert!(new(&first, &largest).is_ok());
    assert!(new(&first, &largest[..8191]).is_ok());
    let larger = armor_of(8193);
    assert_eq!(larger.len(), 8193);
    assert!(new(&first, &larger).is_err());
    assert!(new(&first, &larger[..8192]).is_err());
}

/// An armor of `size` bytes with its final line feed, around a well-formed blob.
fn armor_of(size: usize) -> String {
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let (begin, end) = (
        "-----BEGIN SSH SIGNATURE-----\n",
        "\n-----END SSH SIGNATURE-----\n",
    );
    let body = size - begin.len() - end.len();
    let mut blob = b"SSHSIG\0\0\0\x01".to_vec();
    // The public key, the namespace, the hash and the signature are empty, and the reserved field
    // fills the blob.
    let reserved = body / 4 * 3 - blob.len() - 5 * 4;
    for length in [0, 0, reserved, 0, 0] {
        blob.extend(u32::try_from(length).unwrap().to_be_bytes());
        blob.resize(blob.len() + length, 0);
    }
    let mut text = String::new();
    for bytes in blob.chunks(3) {
        let bits = bytes
            .iter()
            .fold(0, |bits, byte| bits << 8 | usize::from(*byte));
        for shift in [18, 12, 6, 0] {
            text.push(char::from(LETTERS[bits >> shift & 63]));
        }
    }
    // Line feeds between the letters make up the rest.
    for at in 1..=body % 4 {
        text.insert(at * 8, '\n');
    }
    format!("{begin}{text}{end}")
}

#[test]
fn a_state_out_of_order_is_refused() {
    let host = |name: &str| confirm(name, &["192.0.2.1"]);
    let states = chain(DOMAIN, [host("a.range.test"), host("b.range.test")]);
    let fork = chain(DOMAIN, [host("c.range.test"), host("d.range.test")]);

    let mut decisions = Decisions::default();
    assert!(decisions.add(states[1].clone()).is_err());
    assert_eq!(decisions.render(), "version = 2\n\n");
    decisions.add(states[0].clone()).unwrap();
    let before = decisions.render();
    // The same state again, and a gap.
    for state in [&states[0], &states[2]] {
        assert!(decisions.add(state.clone()).is_err());
        assert_eq!(decisions.render(), before);
    }
    decisions.add(states[1].clone()).unwrap();
    let before = decisions.render();
    // The next `seq` after another state, an older state and a repeated one.
    for state in [&fork[2], &states[0], &states[1]] {
        assert!(decisions.add(state.clone()).is_err());
        assert_eq!(decisions.render(), before);
    }
    decisions.add(states[2].clone()).unwrap();
    // Another domain starts its own chain.
    decisions.add(chain("a.test", [])[0].clone()).unwrap();
    assert_eq!(decisions.section_hashes().len(), 2);
}

#[test]
fn the_review_finds_what_an_installed_section_lacks() {
    let www = "www.range.test";
    let over = Decision::Override {
        host: "shop.range.test".to_owned(),
        address: "198.51.100.7".parse().unwrap(),
        provider: "examplecloud".to_owned(),
        reason: REASON.to_owned(),
    };
    let except = Decision::Except {
        host: www.to_owned(),
        port: 443,
        reason: REASON.to_owned(),
    };
    let mut longer = terms();
    longer.expires = "2027-07-31".to_owned();
    longer.ranges.insert("198.51.100.0/24".parse().unwrap());
    let over_line = format!("override shop.range.test 198.51.100.7 examplecloud {REASON}");
    let except_line = format!("except www.range.test 443 {REASON}");
    let document = "2c".repeat(32);
    let old_terms = format!("authorisation {document} 2027-06-30 PT,DE");
    let new_terms = format!("authorisation {document} 2027-07-31 PT,DE");

    // Each decision with the entries that it adds and removes.
    let steps: Vec<(Decision, Vec<&str>, Vec<&str>)> = vec![
        (
            confirm(www, &["192.0.2.9", "192.0.2.10"]),
            vec![
                "host www.range.test 192.0.2.9",
                "host www.range.test 192.0.2.10",
            ],
            vec![],
        ),
        (
            confirm(www, &["192.0.2.10", "2001:db8::10"]),
            vec!["host www.range.test 2001:db8::10"],
            vec!["host www.range.test 192.0.2.9"],
        ),
        (
            Decision::ConfirmRange("192.0.2.0/28".parse().unwrap()),
            vec!["confirmed-range 192.0.2.0/28"],
            vec![],
        ),
        (over, vec![&over_line], vec![]),
        (except, vec![&except_line], vec![]),
        (Decision::Revoke, vec!["revoked yes"], vec!["revoked no"]),
        (
            Decision::Authorise(longer),
            vec![
                &new_terms,
                "not-after 2027-07-31T23:59:59Z",
                "revoked no",
                "range 198.51.100.0/24",
            ],
            vec![&old_terms, "not-after 2027-06-30T23:59:59Z", "revoked yes"],
        ),
        (Decision::Sign, vec![], vec![]),
    ];
    let states = chain(DOMAIN, steps.iter().map(|step| step.0.clone()));
    for (i, (_, added, removed)) in steps.iter().enumerate() {
        let decisions = decisions(states[..i + 2].to_vec());
        let review = decisions
            .review(DOMAIN, Some(&states[i].section_sha256()))
            .unwrap();
        assert_eq!(review.installed, Some(&states[i]));
        assert_eq!(review.not_installed, &states[i + 1..i + 2]);
        assert_eq!(review.added, *added, "step {i}");
        assert_eq!(review.removed, *removed, "step {i}");
    }

    let all = decisions(states.clone());
    let hash = |i: usize| states[i].section_sha256();
    // An older section: the second state, with the first form of the host.
    let review = all.review(DOMAIN, Some(&hash(1))).unwrap();
    assert_eq!(review.installed, Some(&states[1]));
    assert_eq!(review.not_installed, &states[2..]);
    assert_eq!(
        review.added,
        [
            new_terms.as_str(),
            "not-after 2027-07-31T23:59:59Z",
            "range 198.51.100.0/24",
            "confirmed-range 192.0.2.0/28",
            "host www.range.test 2001:db8::10",
            &over_line,
            &except_line,
        ]
    );
    assert_eq!(
        review.removed,
        [
            old_terms.as_str(),
            "not-after 2027-06-30T23:59:59Z",
            "host www.range.test 192.0.2.9",
        ]
    );

    let review = all.review(DOMAIN, Some(&hash(states.len() - 1))).unwrap();
    assert_eq!(review.installed, states.last());
    assert!(review.not_installed.is_empty());
    assert!(review.added.is_empty() && review.removed.is_empty());

    for unknown in [None, Some("0".repeat(64))] {
        let review = all.review(DOMAIN, unknown.as_deref()).unwrap();
        assert_eq!(review.installed, None);
        assert_eq!(review.not_installed, states);
        assert_eq!(
            review.added,
            [
                "probe-host-key -",
                &format!("proof dns {} -", "1b".repeat(32)),
                &new_terms,
                "signed-by Jane Doe, CTO of Example Lda",
                "probe-addresses 203.0.113.5",
                "not-after 2027-07-31T23:59:59Z",
                "revoked no",
                "range 192.0.2.0/28",
                "range 198.51.100.0/24",
                "confirmed-range 192.0.2.0/28",
                "host www.range.test 192.0.2.10",
                "host www.range.test 2001:db8::10",
                &over_line,
                &except_line,
            ]
        );
        assert!(review.removed.is_empty());
    }
    assert_eq!(all.review("other.test", None), None);
    assert_eq!(all.review("other.test", Some(&hash(0))), None);
}

#[test]
fn decisions_that_cancel_out_are_still_not_installed() {
    let gone = Decision::UnconfirmHosts(BTreeSet::from([DOMAIN.to_owned()]));
    let states = chain(DOMAIN, [confirm(DOMAIN, &["192.0.2.1"]), gone]);
    let decisions = decisions(states.clone());
    let review = decisions
        .review(DOMAIN, Some(&states[0].section_sha256()))
        .unwrap();
    assert_eq!(review.not_installed, &states[1..]);
    assert!(review.added.is_empty() && review.removed.is_empty());
}
