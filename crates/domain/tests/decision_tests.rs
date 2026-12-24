//! The signed state of a domain: the signatures that `ssh-keygen -Y sign` made, the exact form, and
//! what each decision changes.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::IpAddr;
use std::path::Path;

use domain::decision::{
    Action, Decision, DecisionError, MAX_GROWN, MAX_STATE, Proof, Signing, State, StateError,
    Terms, decide, verify,
};
use domain::net::ipnet::IpNet;
use domain::reasons::Reason;
use protocol::parse::approvers::{self, Approver};
use protocol::plan_block::parse_utc;
use protocol::sshsig::SigError;
use protocol::sums::sha256_hex;

const DOMAIN: &str = "range.test";
const REASON: &str = "The policy of the provider allows it";

/// A state that holds every kind of line, more than one of each optional kind.
const FULL: &str = "\
seawall-domain 1
domain range.test
seq 7
prev 3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d
action except
approver alice
signed-at 2027-01-15T10:02:11Z
probe-host-key -
proof file 1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b www.range.test
authorisation 2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c 2027-06-30 PT,DE
signed-by Jane Doe, CTO of Example Lda
probe-addresses 203.0.113.5
not-after 2027-06-30T23:59:59Z
revoked no
range 192.0.2.0/24
range 192.0.2.0/28
range 192.0.2.16/28
range 2001:db8::/48
confirmed-range 192.0.2.0/28
confirmed-range 2001:db8::/48
host range.test 192.0.2.9 192.0.2.10 2001:db8::10
host www.range.test 192.0.2.10
override shop.range.test 198.51.100.7 examplecloud The policy of the provider allows it
override shop.range.test 2001:db8:1::7 examplecloud It's fine: ''two'' quotes, café
except www.range.test 443 The  public web server of the shop
except www.range.test 8080 The staging copy of the web server
end
";

fn fixture(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/decision")
        .join(name);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The committed state: the first one of the domain.
fn first_text() -> String {
    fixture("range.test.1.state")
}

fn enrolled(id: &str, public: &str) -> Approver {
    let line = format!("{id} {}", fixture(&format!("{public}.pub")));
    approvers::parse(line.as_bytes()).unwrap().keys.remove(0)
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn net(text: &str) -> IpNet {
    text.parse().unwrap()
}

fn nets(list: &[&str]) -> BTreeSet<IpNet> {
    list.iter().map(|text| net(text)).collect()
}

fn hosts(list: &[(&str, &[&str])]) -> BTreeMap<String, BTreeSet<IpAddr>> {
    let entry = |(host, addresses): &(&str, &[&str])| {
        let addresses = addresses.iter().map(|text| ip(text)).collect();
        (host.to_string(), addresses)
    };
    list.iter().map(entry).collect()
}

fn names(list: &[&str]) -> BTreeSet<String> {
    list.iter().map(|host| host.to_string()).collect()
}

fn signing() -> Signing {
    Signing {
        approver: "alice".to_owned(),
        signed_at: parse_utc("2027-01-15T10:02:11Z").unwrap(),
        probe_host_key: Some(format!("SHA256:{}", "A".repeat(43))),
    }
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
        probe_v6: Some("2001:db8:5::5".parse().unwrap()),
        ranges: nets(&["2001:db8::/48", "198.51.100.0/24", "192.0.2.0/28"]),
    }
}

fn over(host: &str, address: &str) -> Decision {
    Decision::Override {
        host: host.to_owned(),
        address: ip(address),
        provider: "examplecloud".to_owned(),
        reason: REASON.to_owned(),
    }
}

fn except(host: &str, port: u16) -> Decision {
    Decision::Except {
        host: host.to_owned(),
        port,
        reason: REASON.to_owned(),
    }
}

fn unexcept(host: &str, port: u16) -> Decision {
    Decision::Unexcept {
        host: host.to_owned(),
        port,
    }
}

fn next(latest: &State, decision: Decision) -> Result<State, DecisionError> {
    decide(DOMAIN, Some(latest), decision, signing())
}

fn authorise(terms: Terms) -> Result<State, DecisionError> {
    decide(DOMAIN, None, Decision::Authorise(terms), signing())
}

/// The state after the decisions, each accepted.
fn after(decisions: impl IntoIterator<Item = Decision>) -> State {
    let first = authorise(terms()).unwrap();
    let step = |state: State, decision| next(&state, decision).unwrap();
    decisions.into_iter().fold(first, step)
}

fn refused(result: Result<State, DecisionError>, reason: Reason) {
    assert_eq!(result, Err(DecisionError::Refused(reason)));
}

fn text(state: &State) -> String {
    String::from_utf8(state.to_bytes().unwrap()).unwrap()
}

/// The lines after `revoked` and before `end`.
fn entries(state: &State) -> Vec<String> {
    let text = text(state);
    let lines = text.lines().skip(14).filter(|line| *line != "end");
    lines.map(str::to_owned).collect()
}

/// The entries that are no `range` line.
fn decided(state: &State) -> Vec<String> {
    let mut lines = entries(state);
    lines.retain(|line| !line.starts_with("range "));
    lines
}

fn accepts(text: &str) {
    let state = State::parse(text.as_bytes()).unwrap_or_else(|e| panic!("{e}: {text}"));
    assert_eq!(state.to_bytes().unwrap(), text.as_bytes());
}

fn refuses(text: &str) {
    assert_eq!(State::parse(text.as_bytes()), Err(StateError), "{text}");
}

/// The text with its one `from` replaced.
fn replaced(text: &str, from: &str, to: &str) -> String {
    assert_eq!(text.matches(from).count(), 1, "{from:?}");
    text.replace(from, to)
}

#[test]
fn a_state_signed_by_ssh_keygen_verifies() {
    let state = first_text();
    let sig = fixture("range.test.1.state.sig");
    let both = [enrolled("bob", "second"), enrolled("alice", "approver")];
    assert_eq!(
        verify(state.as_bytes(), &sig, &both).unwrap().as_str(),
        "alice"
    );
}

#[test]
fn a_state_with_one_changed_byte_does_not_verify() {
    let state = first_text().into_bytes();
    let sig = fixture("range.test.1.state.sig");
    let list = [enrolled("alice", "approver")];
    for i in 0..state.len() {
        let mut changed = state.clone();
        changed[i] ^= 1;
        assert_eq!(
            verify(&changed, &sig, &list),
            Err(SigError::SignatureInvalid),
            "byte {i}"
        );
    }
}

#[test]
fn another_namespace_another_key_or_a_cut_signature_does_not_verify() {
    let state = first_text().into_bytes();
    let alice = [enrolled("alice", "approver")];
    assert_eq!(
        verify(&state, &fixture("other-namespace.sig"), &alice),
        Err(SigError::SignatureInvalid)
    );
    let second = fixture("second.sig");
    assert_eq!(verify(&state, &second, &alice), Err(SigError::KeyUnknown));
    let both = [enrolled("alice", "approver"), enrolled("bob", "second")];
    assert_eq!(verify(&state, &second, &both).unwrap().as_str(), "bob");
    let sig = fixture("range.test.1.state.sig");
    let (cut, _) = sig.trim_end().rsplit_once('\n').unwrap();
    assert_eq!(verify(&state, cut, &alice), Err(SigError::SignatureInvalid));
}

/// The form cannot show that an optional line went. The signature does.
#[test]
fn a_removed_range_line_parses_and_does_not_verify() {
    let cut = replaced(&first_text(), "range 198.51.100.0/24\n", "");
    accepts(&cut);
    assert_eq!(
        verify(
            cut.as_bytes(),
            &fixture("range.test.1.state.sig"),
            &[enrolled("alice", "approver")]
        ),
        Err(SigError::SignatureInvalid)
    );
}

#[test]
fn the_first_authorisation_gives_the_signed_bytes() {
    assert_eq!(text(&authorise(terms()).unwrap()), first_text());
}

/// The whole text of the state after each decision, through every action.
#[test]
fn a_chain_of_decisions_gives_these_states() {
    let www = "host www.range.test 192.0.2.9 192.0.2.10 2001:db8::10";
    let range = "confirmed-range 192.0.2.0/28";
    let shop = format!("override shop.range.test 198.51.100.7 examplecloud {REASON}");
    let port = format!("except www.range.test 8443 {REASON}");
    let confirm = hosts(&[(
        "www.range.test",
        &["2001:db8::10", "192.0.2.10", "192.0.2.9"],
    )]);
    let (shop, port) = (shop.as_str(), port.as_str());
    let steps: Vec<(Decision, &str, &str, Vec<&str>)> = vec![
        (Decision::ConfirmHosts(confirm), "confirm", "no", vec![www]),
        (
            Decision::ConfirmRange(net("192.0.2.0/28")),
            "confirm",
            "no",
            vec![range, www],
        ),
        (
            over("shop.range.test", "198.51.100.7"),
            "override",
            "no",
            vec![range, www, shop],
        ),
        (
            except("www.range.test", 8443),
            "except",
            "no",
            vec![range, www, shop, port],
        ),
        (
            Decision::Revoke,
            "revoke",
            "yes",
            vec![range, www, shop, port],
        ),
        (Decision::Sign, "sign", "yes", vec![range, www, shop, port]),
        (
            Decision::Authorise(terms()),
            "authorise",
            "no",
            vec![range, www, shop, port],
        ),
        (
            unexcept("www.range.test", 8443),
            "unexcept",
            "no",
            vec![range, www, shop],
        ),
        (
            Decision::UnconfirmHosts(names(&["shop.range.test"])),
            "unconfirm",
            "no",
            vec![range, www],
        ),
        (
            Decision::UnconfirmRange(net("192.0.2.0/28")),
            "unconfirm",
            "no",
            vec![www],
        ),
    ];
    let mut actions = BTreeSet::new();
    let mut latest = State::parse(first_text().as_bytes()).unwrap();
    for (i, (decision, action, revoked, lines)) in steps.into_iter().enumerate() {
        let before = latest.clone();
        let state = next(&latest, decision).unwrap();
        assert_eq!(latest, before);
        let mut expected = first_text();
        for (from, to) in [
            ("seq 1\n", format!("seq {}\n", i + 2)),
            (
                "prev 0000000000000000000000000000000000000000000000000000000000000000\n",
                format!("prev {}\n", sha256_hex(&latest.to_bytes().unwrap())),
            ),
            ("action authorise\n", format!("action {action}\n")),
            ("revoked no\n", format!("revoked {revoked}\n")),
            (
                "end\n",
                lines
                    .iter()
                    .map(|line| format!("{line}\n"))
                    .collect::<String>()
                    + "end\n",
            ),
        ] {
            expected = replaced(&expected, from, &to);
        }
        assert_eq!(text(&state), expected);
        accepts(&expected);
        assert_eq!(State::parse(expected.as_bytes()).unwrap(), state);
        actions.insert(action);
        latest = state;
    }
    let every: BTreeSet<&str> = Action::ALL.into_iter().map(Action::as_str).collect();
    assert_eq!(actions, every);
}

/// The approver, the time and the probe are those of the last signature.
#[test]
fn sign_takes_the_new_signing_fields() {
    let latest = after([except("range.test", 443)]);
    let signing = Signing {
        approver: "bob".to_owned(),
        signed_at: parse_utc("2027-02-01T00:00:00Z").unwrap(),
        probe_host_key: None,
    };
    let state = decide(DOMAIN, Some(&latest), Decision::Sign, signing.clone()).unwrap();
    assert_eq!(state.signing, signing);
    assert!(text(&state).contains("\nprobe-host-key -\n"));
    assert_eq!(entries(&state), entries(&latest));
}

#[test]
fn the_lines_are_sorted_by_value() {
    let mut wide = terms();
    wide.ranges = nets(&[
        "2001:db8::/48",
        "192.0.2.16/28",
        "192.0.2.0/28",
        "192.0.2.0/24",
    ]);
    let state = after([
        Decision::Authorise(wide),
        Decision::ConfirmHosts(hosts(&[
            ("www.range.test", &["192.0.2.10"]),
            ("a.range.test", &["2001:db8::1", "192.0.2.10", "192.0.2.9"]),
        ])),
        over("a.range.test", "2001:db8:1::7"),
        over("a.range.test", "198.51.100.10"),
        over("a.range.test", "198.51.100.9"),
        except("a.range.test", 8080),
        except("a.range.test", 443),
    ]);
    let expected = [
        "range 192.0.2.0/24".to_owned(),
        "range 192.0.2.0/28".to_owned(),
        "range 192.0.2.16/28".to_owned(),
        "range 2001:db8::/48".to_owned(),
        "host a.range.test 192.0.2.9 192.0.2.10 2001:db8::1".to_owned(),
        "host www.range.test 192.0.2.10".to_owned(),
        format!("override a.range.test 198.51.100.9 examplecloud {REASON}"),
        format!("override a.range.test 198.51.100.10 examplecloud {REASON}"),
        format!("override a.range.test 2001:db8:1::7 examplecloud {REASON}"),
        format!("except a.range.test 443 {REASON}"),
        format!("except a.range.test 8080 {REASON}"),
    ];
    assert_eq!(entries(&state), expected);
}

#[test]
fn a_missing_a_repeated_or_a_moved_line_is_refused() {
    accepts(FULL);
    let lines: Vec<&str> = FULL.lines().collect();
    let joined = |lines: &[&str]| lines.join("\n") + "\n";
    for (i, line) in lines.iter().enumerate() {
        let mut twice = lines.clone();
        twice.insert(i, line);
        refuses(&joined(&twice));
        if i + 1 < lines.len() {
            let mut swapped = lines.clone();
            swapped.swap(i, i + 1);
            refuses(&joined(&swapped));
        }
        let needed = i < 14 || *line == "end" || *line == "range 192.0.2.0/28";
        if needed {
            let mut removed = lines.clone();
            removed.remove(i);
            refuses(&joined(&removed));
        }
        refuses(
            &replaced(
                &format!("\n{FULL}"),
                &format!("\n{line}\n"),
                &format!("\n{line} \n"),
            )[1..],
        );
    }
}

#[test]
fn bytes_around_or_inside_the_lines_are_refused() {
    let bytes = FULL.as_bytes();
    for cut in 0..bytes.len() {
        assert!(State::parse(&bytes[..cut]).is_err(), "cut at {cut}");
    }
    refuses(&FULL.replace('\n', "\r\n"));
    for after in ["\n", " ", "x", "end\n", "\0"] {
        refuses(&format!("{FULL}{after}"));
    }
    refuses(&format!("\n{FULL}"));
    refuses(&format!("\u{feff}{FULL}"));
    let at = FULL.find("Jane").unwrap();
    let mut not_utf8 = bytes.to_vec();
    not_utf8[at] = 0xff;
    assert_eq!(State::parse(&not_utf8), Err(StateError));
}

/// Each value of a line just outside its form.
#[test]
fn a_value_in_another_form_is_refused() {
    let x = |n: usize| "x".repeat(n);
    let countries = |n: u8| {
        let code = |i| format!("A{}", char::from(b'A' + i % 26));
        let other = |i| format!("B{}", char::from(b'A' + i % 26));
        let list = (0..n).map(|i| if i < 26 { code(i) } else { other(i) });
        format!(" {}\n", list.collect::<Vec<_>>().join(","))
    };
    let expires = |day: &str| {
        FULL.replace("2027-06-30 ", &format!("{day} "))
            .replace("2027-06-30T", &format!("{day}T"))
    };
    // The largest values pass.
    for (from, to) in [
        ("approver alice", format!("approver {}", x(32))),
        ("approver alice", "approver A.b_c-9".to_owned()),
        (" PT,DE\n", countries(50)),
        ("Jane Doe, CTO of Example Lda", "é".repeat(256)),
        ("Jane Doe, CTO of Example Lda", "J".to_owned()),
        ("7 examplecloud The", format!("7 {} The", x(32))),
        (" 8080 ", " 65535 ".to_owned()),
        ("seq 7", format!("seq {}", u64::MAX)),
        ("2027-01-15T10:02:11Z", "9999-12-31T23:59:59Z".to_owned()),
    ] {
        accepts(&replaced(FULL, from, &to));
    }
    accepts(&expires("2028-02-29"));
    for day in ["2027-02-29", "2027-13-01", "2027-6-30", "1969-12-31"] {
        refuses(&expires(day));
    }
    let max_seq = format!("seq {}", u128::from(u64::MAX) + 1);
    for (from, to) in [
        ("seawall-domain 1", "seawall-domain 2"),
        ("seawall-domain 1", "seawall-plan 1"),
        ("seawall-domain 1", "seawall-domain  1"),
        ("domain range.test\n", "domain  range.test\n"),
        ("domain range.test\n", "Domain range.test\n"),
        ("domain range.test\n", "domain other.test\n"),
        ("seq 7", "seq 0"),
        ("seq 7", "seq 07"),
        ("seq 7", "seq +7"),
        ("seq 7", "seq -7"),
        ("seq 7", max_seq.as_str()),
        ("prev 3d", "prev 3D"),
        ("prev 3d", "prev "),
        ("prev 3d", "prev 3d3"),
        ("action except", "action Except"),
        ("action except", "action port_exception"),
        ("approver alice", "approver -alice"),
        ("approver alice", "approver al ice"),
        ("approver alice", "approver alíce"),
        ("approver alice", "approver "),
        ("approver alice", &format!("approver {}", x(33))),
        ("2027-01-15T10:02:11Z", "2027-02-29T10:02:11Z"),
        ("2027-01-15T10:02:11Z", "2027-01-15T10:02:11+00:00"),
        ("2027-01-15T10:02:11Z", "2027-01-15 10:02:11Z"),
        ("probe-host-key -", "probe-host-key SHA256:AAAA"),
        ("probe-host-key -", "probe-host-key none"),
        ("proof file 1b", "proof http 1b"),
        ("proof file 1b", "proof file 1B"),
        ("proof file 1b", "proof file "),
        ("1b www.range.test", "1b www.other.test"),
        ("1b www.range.test", "1b www.range.test x"),
        ("authorisation 2c", "authorisation 2C"),
        ("authorisation 2c", "authorisation 2"),
        (" PT,DE\n", " PT,PT\n"),
        (" PT,DE\n", " PT,de\n"),
        (" PT,DE\n", " PT,DEU\n"),
        (" PT,DE\n", " PT,\n"),
        (" PT,DE\n", " PT, DE\n"),
        (" PT,DE\n", " -\n"),
        (" PT,DE\n", "\n"),
        (" PT,DE\n", countries(51).as_str()),
        ("signed-by Jane", "signed-by  Jane"),
        ("signed-by Jane", "signed-by \u{a0}Jane"),
        ("Jane Doe", "Jane\tDoe"),
        ("Jane Doe", "Jane\u{85}Doe"),
        ("Jane Doe", "Jane '''Doe"),
        ("Jane Doe, CTO of Example Lda", ""),
        ("Jane Doe, CTO of Example Lda", " "),
        ("Jane Doe, CTO of Example Lda", &"é".repeat(257)),
        ("addresses 203.0.113.5", "addresses 203.0.113.5,203.0.113.6"),
        ("addresses 203.0.113.5", "addresses 2001:db8::5,203.0.113.5"),
        ("addresses 203.0.113.5", "addresses 203.0.113.5,-"),
        ("addresses 203.0.113.5", "addresses 203.0.113.05"),
        ("addresses 203.0.113.5", "addresses 203.0.113.5,"),
        ("addresses 203.0.113.5", "addresses 2001:DB8::5"),
        ("addresses 203.0.113.5", "addresses "),
        ("2027-06-30T23:59:59Z", "2027-06-29T23:59:59Z"),
        ("2027-06-30T23:59:59Z", "2027-06-30T23:59:58Z"),
        ("revoked no", "revoked No"),
        ("revoked no", "revoked "),
        ("range 192.0.2.16/28", "range 192.0.2.17/28"),
        ("range 192.0.2.16/28", "range 192.0.2.16"),
        ("range 192.0.2.16/28", "range 192.0.2.16/33"),
        ("range 192.0.2.16/28", "range 192.0.2.16/028"),
        ("host www.range.test 192.0.2.10", "host www.range.test"),
        ("host www.range.test 192.0.2.10", "host www.range.test "),
        ("host www.range.test 192.0.2.10", "host www.range.test x"),
        ("host www.range.test", "host wwwrange.test"),
        ("host www.range.test", "host WWW.range.test"),
        ("host www.range.test", "host www..range.test"),
        ("192.0.2.9 192.0.2.10", "192.0.2.10 192.0.2.9"),
        ("192.0.2.9 192.0.2.10", "192.0.2.9 192.0.2.9 192.0.2.10"),
        ("192.0.2.9 192.0.2.10", "192.0.2.9  192.0.2.10"),
        ("192.0.2.10 2001:db8::10", "192.0.2.10 2001:db8:0::10"),
        ("198.51.100.7 examplecloud", "198.51.100.7  examplecloud"),
        ("198.51.100.7 examplecloud", "198.51.100.7 ExampleCloud"),
        ("198.51.100.7 examplecloud", "198.51.100.7 example_cloud"),
        (
            "198.51.100.7 examplecloud",
            &format!("198.51.100.7 {}", x(33)),
        ),
        ("override shop.range.test 198", "override shop.test 198"),
        ("examplecloud The policy", "examplecloud  The policy"),
        (" The policy of the provider allows it", ""),
        ("''two''", "'''two''"),
        ("except www.range.test 443", "except www.test 443"),
        (" 443 ", " 0 "),
        (" 443 ", " 0443 "),
        (" 8080 ", " 65536 "),
        ("The staging copy of the web server", "Nineteen characters"),
        ("The staging copy of the web server", &x(1001)),
    ] {
        refuses(&replaced(FULL, from, to));
    }
}

#[test]
fn a_domain_has_the_form_of_the_scope_file() {
    // The name of the proof record has 15 characters more, and a DNS name at most 253.
    let long = |n: usize| {
        let labels = format!("{}.", "a".repeat(59)).repeat(3);
        format!("{labels}{}", "b".repeat(n - labels.len()))
    };
    let with = |domain: &str| replaced(&first_text(), "range.test", domain);
    for good in ["a.test", "xn--caf-dma.test", &long(238)] {
        accepts(&with(good));
    }
    for bad in [
        "test",
        "192.0.2.1",
        "a_b.test",
        "Range.test",
        "range.test.",
        "-a.test",
        "",
        "-",
        &long(239),
    ] {
        refuses(&with(bad));
        let result = decide(bad, None, Decision::Authorise(terms()), signing());
        assert_eq!(result, Err(DecisionError::Form(StateError)), "{bad}");
    }
}

/// The lines that must agree with each other, in the text and in a state built by hand.
#[test]
fn a_broken_link_between_lines_is_refused() {
    let first = first_text();
    let zeros = "0".repeat(64);
    let threes = "3d".repeat(32);
    refuses(&replaced(FULL, "seq 7", "seq 1"));
    refuses(&replaced(FULL, &threes, &zeros));
    refuses(&replaced(&first, "seq 1\n", "seq 2\n"));
    refuses(&replaced(&first, &zeros, &threes));
    refuses(&replaced(&first, "action authorise", "action sign"));
    refuses(&replaced(&first, "revoked no", "revoked yes"));
    refuses(&replaced(FULL, "action except", "action revoke"));
    refuses(&replaced(FULL, "range 192.0.2.0/28\nrange", "range"));
    refuses(&replaced(FULL, "proof file", "proof dns"));
    refuses(&replaced(FULL, "1b www.range.test", "1b -"));

    type Change = fn(&mut State);
    let changes: [(&str, Change); 18] = [
        ("seq 0", |s| s.seq = 0),
        ("seq 1 with a prev", |s| s.seq = 1),
        ("a prev of zeros", |s| s.prev = "0".repeat(64)),
        ("revoked authorise", |s| {
            s.action = Action::Authorise;
            s.revoked = true;
        }),
        ("revoke without revoked", |s| s.action = Action::Revoke),
        ("a range that is not declared", |s| {
            s.confirmed_ranges.insert(net("203.0.113.0/24"));
        }),
        ("a file proof with no host", |s| {
            s.terms.proof = Proof::File {
                token: "1b".repeat(32),
                host: "-".to_owned(),
            }
        }),
        ("a line feed in the signer text", |s| {
            s.terms.signed_by = "Jane\nrevoked no".to_owned()
        }),
        ("a line feed in a reason", |s| {
            s.exceptions
                .insert(("a.range.test".to_owned(), 1), format!("{REASON}\nend"));
        }),
        ("a space in the user", |s| {
            s.signing.approver = "a b".to_owned()
        }),
        ("a time past 9999", |s| s.signing.signed_at = u64::MAX),
        ("a host key", |s| {
            s.signing.probe_host_key = Some("-".to_owned())
        }),
        ("no country", |s| s.terms.countries.clear()),
        ("two countries in one", |s| {
            s.terms.countries = vec!["PT,DE".to_owned()]
        }),
        ("a range with host bits", |s| {
            s.terms.ranges.insert(net("198.51.100.1/24"));
        }),
        ("a host with no address", |s| {
            s.hosts.insert("a.range.test".to_owned(), BTreeSet::new());
        }),
        ("a host of another domain", |s| {
            s.hosts.extend(hosts(&[("a.other.test", &["192.0.2.1"])]))
        }),
        ("port 0", |s| {
            s.exceptions
                .insert(("a.range.test".to_owned(), 0), REASON.to_owned());
        }),
    ];
    let good = State::parse(FULL.as_bytes()).unwrap();
    for (name, change) in changes {
        let mut state = good.clone();
        change(&mut state);
        assert_eq!(state.to_bytes(), Err(StateError), "{name}");
        // Nor does a decision follow such a state.
        assert_eq!(
            next(&state, Decision::Sign),
            Err(DecisionError::Form(StateError)),
            "{name}"
        );
    }
}

#[test]
fn the_reasons_and_the_signer_text_have_their_form() {
    let latest = after([]);
    let with_reason = |reason: &str| {
        let except = Decision::Except {
            host: "www.range.test".to_owned(),
            port: 8443,
            reason: reason.to_owned(),
        };
        let over = Decision::Override {
            host: "www.range.test".to_owned(),
            address: ip("198.51.100.7"),
            provider: "examplecloud".to_owned(),
            reason: reason.to_owned(),
        };
        [next(&latest, except), next(&latest, over)]
    };
    let with_signer = |text: &str| {
        let mut terms = terms();
        terms.signed_by = text.to_owned();
        authorise(terms)
    };
    let long = |n: usize| "é".repeat(n);
    for good in [
        long(20),
        long(1000),
        "It''s two quotes in a row".to_owned(),
        "Two  spaces  inside the text".to_owned(),
    ] {
        for result in with_reason(&good) {
            accepts(&text(&result.unwrap()));
        }
    }
    for good in [long(1), long(256), "It''s  Jane".to_owned()] {
        accepts(&text(&with_signer(&good).unwrap()));
    }
    for bad in [
        format!("'''{REASON}"),
        format!(" {REASON}"),
        format!("{REASON} "),
        format!("{REASON}\n"),
        format!("{REASON}\u{7f}{REASON}"),
        " ".repeat(30),
        String::new(),
    ] {
        for result in with_reason(&bad) {
            refused(result, Reason::BadReason);
        }
        refused(with_signer(&bad), Reason::BadTerms);
    }
    for bad in [long(19), long(1001)] {
        for result in with_reason(&bad) {
            refused(result, Reason::BadReason);
        }
    }
    refused(with_signer(&long(257)), Reason::BadTerms);
}

/// The first and the last character of each block of characters that a text cannot hold: they show
/// nothing, change the order of the text or break its line, so a printed line can look different from
/// the signed bytes.
#[test]
fn a_character_that_hides_or_moves_text_is_refused() {
    let latest = after([]);
    let results = |c: char| {
        let reason = format!("{REASON}{c}{REASON}");
        let except = Decision::Except {
            host: "www.range.test".to_owned(),
            port: 8443,
            reason: reason.clone(),
        };
        let over = Decision::Override {
            host: "www.range.test".to_owned(),
            address: ip("198.51.100.7"),
            provider: "examplecloud".to_owned(),
            reason,
        };
        let mut terms = terms();
        terms.signed_by = format!("Jane{c}Doe");
        (next(&latest, except), next(&latest, over), authorise(terms))
    };
    let lines = |c: char| {
        [
            replaced(FULL, "Jane Doe", &format!("Jane{c}Doe")),
            replaced(FULL, "The staging", &format!("The{c}staging")),
            replaced(FULL, "It's fine", &format!("It's{c}fine")),
        ]
    };
    for (first, last) in [
        ('\u{ad}', '\u{ad}'),
        ('\u{34f}', '\u{34f}'),
        ('\u{600}', '\u{605}'),
        ('\u{61c}', '\u{61c}'),
        ('\u{6dd}', '\u{6dd}'),
        ('\u{70f}', '\u{70f}'),
        ('\u{890}', '\u{891}'),
        ('\u{8e2}', '\u{8e2}'),
        ('\u{115f}', '\u{1160}'),
        ('\u{17b4}', '\u{17b5}'),
        ('\u{180b}', '\u{180f}'),
        ('\u{200b}', '\u{200f}'),
        ('\u{2028}', '\u{202e}'),
        ('\u{2060}', '\u{206f}'),
        ('\u{3164}', '\u{3164}'),
        ('\u{fe00}', '\u{fe0f}'),
        ('\u{feff}', '\u{feff}'),
        ('\u{ffa0}', '\u{ffa0}'),
        ('\u{fff0}', '\u{fffb}'),
        ('\u{110bd}', '\u{110bd}'),
        ('\u{110cd}', '\u{110cd}'),
        ('\u{13430}', '\u{1343f}'),
        ('\u{1bca0}', '\u{1bca3}'),
        ('\u{1d173}', '\u{1d17a}'),
        ('\u{e0000}', '\u{e0fff}'),
    ] {
        for c in [first, last] {
            let (except, over, authorised) = results(c);
            refused(except, Reason::BadReason);
            refused(over, Reason::BadReason);
            refused(authorised, Reason::BadTerms);
            for text in lines(c) {
                refuses(&text);
            }
        }
    }
    // The characters beside some of the blocks pass.
    for c in [
        '\u{ac}', '\u{ae}', '\u{606}', '\u{61b}', '\u{6de}', '\u{2010}', '\u{2070}', '\u{fffc}',
    ] {
        let (except, over, authorised) = results(c);
        for result in [except, over, authorised] {
            accepts(&text(&result.unwrap()));
        }
        for text in lines(c) {
            accepts(&text);
        }
    }
}

#[test]
fn a_term_out_of_its_form_is_bad_terms() {
    type Change = fn(&mut Terms);
    let changes: [Change; 10] = [
        |t| t.document_sha256 = "2C".repeat(32),
        |t| t.document_sha256.clear(),
        |t| {
            t.proof = Proof::Dns {
                token: "1b".repeat(31),
            }
        },
        |t| {
            t.proof = Proof::File {
                token: "1b".repeat(32),
                host: "www.other.test".to_owned(),
            }
        },
        |t| t.countries.clear(),
        |t| t.countries = vec!["PT".to_owned(); 2],
        |t| t.countries = vec!["pt".to_owned()],
        |t| t.expires = "2027-02-29".to_owned(),
        |t| t.expires = "2027-6-30".to_owned(),
        |t| t.ranges = nets(&["192.0.2.1/28"]),
    ];
    let latest = after([]);
    for change in changes {
        let mut terms = terms();
        change(&mut terms);
        refused(authorise(terms.clone()), Reason::BadTerms);
        refused(next(&latest, Decision::Authorise(terms)), Reason::BadTerms);
    }
}

#[test]
fn an_authorisation_ends_within_366_days() {
    let ends = |signed_at: &str, expires: &str| {
        let mut terms = terms();
        terms.expires = expires.to_owned();
        let mut signing = signing();
        signing.signed_at = parse_utc(signed_at).unwrap();
        decide(DOMAIN, None, Decision::Authorise(terms), signing)
    };
    for time in ["2027-01-15T00:00:00Z", "2027-01-15T23:59:59Z"] {
        for day in ["2027-01-15", "2028-01-16"] {
            assert!(ends(time, day).is_ok(), "{time} {day}");
        }
        for day in ["2027-01-14", "2028-01-17"] {
            refused(ends(time, day), Reason::BadTerms);
        }
    }
    assert!(ends("2027-06-01T00:00:00Z", "2028-02-29").is_ok());
    refused(ends("2026-06-01T00:00:00Z", "2027-02-29"), Reason::BadTerms);
    // Only a new authorisation has the limit: an old one can still be revoked or signed again.
    let mut late = signing();
    late.signed_at = parse_utc("2030-01-01T00:00:00Z").unwrap();
    assert!(decide(DOMAIN, Some(&after([])), Decision::Sign, late).is_ok());
}

#[test]
fn a_new_authorisation_keeps_what_its_ranges_still_hold() {
    let latest = after([
        Decision::ConfirmHosts(hosts(&[("www.range.test", &["192.0.2.10"])])),
        Decision::ConfirmRange(net("192.0.2.0/28")),
        Decision::ConfirmRange(net("198.51.100.0/24")),
        over("shop.range.test", "203.0.113.7"),
        except("www.range.test", 8443),
        except("shop.range.test", 8443),
        except("other.range.test", 8443),
        Decision::Revoke,
    ]);
    // With the same ranges, everything stays.
    let same = next(&latest, Decision::Authorise(terms())).unwrap();
    assert_eq!(entries(&same), entries(&latest));
    assert!(!same.revoked);
    // A range that is no longer declared takes the exceptions of hosts that only a range confirmed.
    let mut fewer = terms();
    fewer.ranges = nets(&["192.0.2.0/28"]);
    let state = next(&latest, Decision::Authorise(fewer)).unwrap();
    let expected = [
        "range 192.0.2.0/28".to_owned(),
        "confirmed-range 192.0.2.0/28".to_owned(),
        "host www.range.test 192.0.2.10".to_owned(),
        format!("override shop.range.test 203.0.113.7 examplecloud {REASON}"),
        format!("except shop.range.test 8443 {REASON}"),
        format!("except www.range.test 8443 {REASON}"),
    ];
    assert_eq!(entries(&state), expected);
}

#[test]
fn an_unconfirmed_range_ends_the_exceptions_that_only_a_range_holds() {
    let latest = after([
        Decision::ConfirmHosts(hosts(&[("www.range.test", &["192.0.2.10"])])),
        Decision::ConfirmRange(net("192.0.2.0/28")),
        Decision::ConfirmRange(net("198.51.100.0/24")),
        except("www.range.test", 8443),
        except("other.range.test", 8443),
    ]);
    let state = next(&latest, Decision::UnconfirmRange(net("192.0.2.0/28"))).unwrap();
    let expected = [
        "confirmed-range 198.51.100.0/24".to_owned(),
        "host www.range.test 192.0.2.10".to_owned(),
        format!("except www.range.test 8443 {REASON}"),
    ];
    assert_eq!(decided(&state), expected);
}

#[test]
fn a_host_confirmed_again_has_only_its_new_addresses() {
    let first = hosts(&[
        ("www.range.test", &["192.0.2.9", "192.0.2.10"]),
        ("a.range.test", &["192.0.2.1"]),
    ]);
    let state = after([
        Decision::ConfirmHosts(first),
        except("www.range.test", 8443),
        Decision::ConfirmHosts(hosts(&[("www.range.test", &["192.0.2.11"])])),
    ]);
    let expected = [
        "host a.range.test 192.0.2.1".to_owned(),
        "host www.range.test 192.0.2.11".to_owned(),
        format!("except www.range.test 8443 {REASON}"),
    ];
    assert_eq!(decided(&state), expected);
}

#[test]
fn unconfirm_ends_every_entry_of_the_host() {
    let www = || Decision::ConfirmHosts(hosts(&[("www.range.test", &["192.0.2.10"])]));
    let latest = after([
        www(),
        over("www.range.test", "198.51.100.7"),
        over("www.range.test", "198.51.100.8"),
        except("www.range.test", 443),
        except("www.range.test", 8443),
        except("a.www.range.test", 8443),
    ]);
    let gone = next(
        &latest,
        Decision::UnconfirmHosts(names(&["www.range.test"])),
    )
    .unwrap();
    let other = format!("except a.www.range.test 8443 {REASON}");
    assert_eq!(decided(&gone), [other.as_str()]);
    // A later confirmation brings nothing back.
    let again = next(&gone, www()).unwrap();
    assert_eq!(
        decided(&again),
        ["host www.range.test 192.0.2.10", other.as_str()]
    );
    // An override alone is enough to unconfirm the host.
    let only = after([over("shop.range.test", "198.51.100.7")]);
    let gone = next(&only, Decision::UnconfirmHosts(names(&["shop.range.test"]))).unwrap();
    assert!(decided(&gone).is_empty());
}

#[test]
fn an_entry_recorded_again_is_replaced() {
    let reason = "A newer reason of the approver";
    let state = after([
        except("www.range.test", 8443),
        Decision::Except {
            host: "www.range.test".to_owned(),
            port: 8443,
            reason: reason.to_owned(),
        },
        over("shop.range.test", "198.51.100.7"),
        Decision::Override {
            host: "shop.range.test".to_owned(),
            address: ip("198.51.100.7"),
            provider: "othercloud".to_owned(),
            reason: reason.to_owned(),
        },
    ]);
    let expected = [
        format!("override shop.range.test 198.51.100.7 othercloud {reason}"),
        format!("except www.range.test 8443 {reason}"),
    ];
    assert_eq!(decided(&state), expected);
}

#[test]
fn a_decision_that_does_not_fit_the_state_is_refused() {
    for decision in [
        Decision::Revoke,
        Decision::Sign,
        Decision::ConfirmHosts(hosts(&[("www.range.test", &["192.0.2.10"])])),
        Decision::ConfirmRange(net("192.0.2.0/28")),
        Decision::UnconfirmHosts(names(&["www.range.test"])),
        Decision::UnconfirmRange(net("192.0.2.0/28")),
        over("www.range.test", "198.51.100.7"),
        except("www.range.test", 8443),
        unexcept("www.range.test", 8443),
    ] {
        let result = decide(DOMAIN, None, decision, signing());
        refused(result, Reason::NoAuthorisation);
    }
    let latest = after([
        Decision::ConfirmHosts(hosts(&[("www.range.test", &["192.0.2.10"])])),
        except("www.range.test", 8443),
        except("other.range.test", 8443),
    ]);
    let no_address = hosts(&[("a.range.test", &["192.0.2.1"]), ("www.range.test", &[])]);
    for (decision, reason) in [
        (Decision::ConfirmHosts(no_address), Reason::NoAddress),
        (
            // Inside a declared range, and not one of them.
            Decision::ConfirmRange(net("192.0.2.0/29")),
            Reason::NotDeclared,
        ),
        (
            Decision::UnconfirmHosts(names(&["www.range.test", "a.range.test"])),
            Reason::NotConfirmed,
        ),
        (
            // An exception alone confirms nothing.
            Decision::UnconfirmHosts(names(&["other.range.test"])),
            Reason::NotConfirmed,
        ),
        (
            Decision::UnconfirmRange(net("192.0.2.0/28")),
            Reason::NotConfirmed,
        ),
        (unexcept("www.range.test", 443), Reason::NoException),
        (unexcept("a.range.test", 8443), Reason::NoException),
    ] {
        refused(next(&latest, decision), reason);
    }
}

#[test]
fn a_value_that_the_caller_checks_first_is_a_form_error() {
    let latest = after([]);
    let form = Err(DecisionError::Form(StateError));
    let provider = Decision::Override {
        host: "www.range.test".to_owned(),
        address: ip("198.51.100.7"),
        provider: "Example Cloud".to_owned(),
        reason: REASON.to_owned(),
    };
    for decision in [
        Decision::ConfirmHosts(BTreeMap::new()),
        Decision::UnconfirmHosts(BTreeSet::new()),
        Decision::ConfirmHosts(hosts(&[("www.other.test", &["192.0.2.10"])])),
        Decision::UnconfirmHosts(names(&["www.other.test"])),
        over("WWW.range.test", "198.51.100.7"),
        provider,
        except("www.other.test", 8443),
        except("www.range.test", 0),
        unexcept("www.range.test", 0),
    ] {
        assert_eq!(next(&latest, decision.clone()), form, "{decision:?}");
    }
    let other = decide("other.test", Some(&latest), Decision::Sign, signing());
    assert_eq!(other, form);
    let mut user = signing();
    user.approver = "al ice".to_owned();
    assert_eq!(decide(DOMAIN, Some(&latest), Decision::Sign, user), form);
    let mut time = signing();
    time.signed_at = u64::MAX;
    let result = decide(DOMAIN, None, Decision::Authorise(terms()), time);
    assert_eq!(result, form);
    let mut last = State::parse(FULL.as_bytes()).unwrap();
    last.seq = u64::MAX;
    assert_eq!(next(&last, Decision::Sign), form);
}

/// The caller accepts one of them, since both follow the same state.
#[test]
fn two_decisions_on_one_state_have_the_same_place() {
    let latest = after([]);
    let one = next(&latest, except("www.range.test", 443)).unwrap();
    let two = next(&latest, except("www.range.test", 8443)).unwrap();
    assert_eq!((one.seq, &one.prev), (two.seq, &two.prev));
    assert_ne!(one.to_bytes(), two.to_bytes());
}

/// A decision that can add entries leaves room below the limit, so that a revocation always fits.
#[test]
fn a_full_state_can_still_be_revoked() {
    // One `except` line of this host with a port of five digits has 25 bytes beside its reason.
    let key = |port| ("range.test".to_owned(), port);
    let line = |reason: usize| 25 + reason;
    let short = || Signing {
        approver: "a".to_owned(),
        probe_host_key: None,
        ..signing()
    };
    let mut latest = after([
        Decision::ConfirmHosts(hosts(&[("www.range.test", &["192.0.2.10"])])),
        Decision::ConfirmRange(net("192.0.2.0/28")),
        except("range.test", 10_000),
    ]);
    latest.signing = short();
    let mut port = 10_001;
    let mut room = MAX_GROWN - latest.to_bytes().unwrap().len();
    while room > 3 * line(1000) {
        latest.exceptions.insert(key(port), "x".repeat(1000));
        port += 1;
        room -= line(1000);
    }
    while room > line(1000) {
        latest.exceptions.insert(key(port), "x".repeat(500));
        port += 1;
        room -= line(500);
    }
    let last = |reason: usize| Decision::Except {
        host: "range.test".to_owned(),
        port,
        reason: "x".repeat(reason),
    };
    let fits = room - line(0);
    let mut full = decide(DOMAIN, Some(&latest), last(fits), short()).unwrap();
    assert_eq!(full.to_bytes().unwrap().len(), MAX_GROWN);
    let form = Err(DecisionError::Form(StateError));
    assert_eq!(decide(DOMAIN, Some(&latest), last(fits + 1), short()), form);
    for decision in [
        Decision::Authorise(terms()),
        Decision::ConfirmHosts(hosts(&[("a.range.test", &["192.0.2.1"])])),
        Decision::ConfirmRange(net("198.51.100.0/24")),
        over("a.range.test", "198.51.100.7"),
        except("a.range.test", 443),
    ] {
        assert_eq!(decide(DOMAIN, Some(&full), decision, short()), form);
    }
    // The other decisions fit, also with the longest values of the lines that they change.
    full.seq = u64::MAX - 1;
    for decision in [
        Decision::Revoke,
        Decision::Sign,
        Decision::UnconfirmHosts(names(&["www.range.test"])),
        Decision::UnconfirmRange(net("192.0.2.0/28")),
        unexcept("range.test", 10_000),
    ] {
        let mut long = signing();
        long.approver = "x".repeat(32);
        assert!(
            decide(DOMAIN, Some(&full), decision.clone(), long).is_ok(),
            "{decision:?}"
        );
    }
}

#[test]
fn a_state_holds_at_most_one_mebibyte() {
    let mut state = State::parse(FULL.as_bytes()).unwrap();
    let mut port = 10_000;
    let mut add = |state: &mut State, reason: usize| {
        let key = ("range.test".to_owned(), port);
        state.exceptions.insert(key, "x".repeat(reason));
        port += 1;
    };
    // One of these `except` lines has 25 bytes beside its reason.
    let mut room = MAX_STATE - FULL.len();
    while room > 3 * 1025 {
        add(&mut state, 1000);
        room -= 1025;
    }
    while room > 1025 {
        add(&mut state, 500);
        room -= 525;
    }
    add(&mut state, room - 25);
    let bytes = state.to_bytes().unwrap();
    assert_eq!(bytes.len(), MAX_STATE);
    assert_eq!(State::parse(&bytes).unwrap(), state);
    let over = String::from_utf8(bytes).unwrap();
    let over = replaced(&over, "signed-by Jane", "signed-by JJane");
    assert_eq!(over.len(), MAX_STATE + 1);
    assert_eq!(State::parse(over.as_bytes()), Err(StateError));
    state.terms.signed_by.insert(0, 'J');
    assert_eq!(state.to_bytes(), Err(StateError));
}

#[test]
fn the_probe_addresses_are_in_family_order_or_absent() {
    let (v4, v6) = (terms().probe_v4, terms().probe_v6);
    for (probe_v4, probe_v6, line) in [
        (None, None, "-"),
        (v4, None, "203.0.113.5"),
        (None, v6, "2001:db8:5::5"),
        (v4, v6, "203.0.113.5,2001:db8:5::5"),
    ] {
        let state = authorise(Terms {
            probe_v4,
            probe_v6,
            ..terms()
        });
        let text = text(&state.unwrap());
        assert!(
            text.contains(&format!("\nprobe-addresses {line}\n")),
            "{text}"
        );
        accepts(&text);
    }
}
