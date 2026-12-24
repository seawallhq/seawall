//! The readers of signed states, the probe allowlist, the messages of the lookup service and of the
//! probe, the answers of the certificate services and of the registries, root hints, and the mail
//! records of a domain on generated input.
//! CONTRIBUTING.md, "Add a reader", says how to add one and how to run more inputs.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use base64ct::{Base64, Encoding};
use domain::allowlist;
use domain::ct::{MAX_NAMES, Names, Source};
use domain::data::{ROOT_HINTS, parse_root_hints};
use domain::decision::{Action, Override, State};
use domain::line::{Line, read_line};
use domain::lookup::{
    Answers, Caa, MAX_ENTRIES, MAX_OWNER_TEXT, MAX_TEXT, Mx, Rcode, RecordType, Request, Resolved,
    Response, parse_request, parse_response, valid_name,
};
use domain::mail::{
    Judged, Outcome, Reply, caa_record, dkim_keys, dmarc_policy, dmarc_record, mta_sts_record,
    spf_all, spf_lookups, spf_names_needed, spf_record, spoofing_level,
};
use domain::protocol as probe;
use domain::rdap;
use generated_input::proptest::collection::{btree_map, vec};
use generated_input::proptest::prelude::*;
use generated_input::proptest::sample::select;
use generated_input::{Limits, check, edited, read, read_within};
use tokio::io::BufReader;

/// The inputs of each property. Not below 256, so that a rare form still comes up.
const CASES: u32 = 256;

/// The most hosts, overrides and exceptions of a built state. Each has a line of its own.
const LINES: usize = 4;

const FIRST_STATE: &str = include_str!("fixtures/decision/range.test.1.state");

// --- States -----------------------------------------------------------------------------------

/// A later state of the domain of the fixture.
fn states() -> impl Strategy<Value = State> {
    let host = || "[a-z][a-z0-9]{0,5}\\.range\\.test";
    let address = || any::<u32>().prop_map(|a| IpAddr::V4(Ipv4Addr::from(a)));
    let reason = || "[A-Za-z0-9][A-Za-z0-9 ,.]{18,30}[a-z]";
    let hosts = btree_map(host(), vec(address(), 1..3), 0..LINES);
    let overrides = btree_map((host(), address()), ("[a-z]{1,8}", reason()), 0..LINES);
    let exceptions = btree_map((host(), 1..=u16::MAX), reason(), 0..LINES);
    let head = (2..u64::MAX, "[1-9a-f]{64}", any::<bool>(), 0..4_usize);
    (head, hosts, overrides, exceptions).prop_map(|(head, hosts, overrides, exceptions)| {
        let (seq, prev, revoked, confirmed) = head;
        let first = State::parse(FIRST_STATE.as_bytes()).expect("the fixture");
        let ranges = first.terms.ranges.iter().take(confirmed);
        let entry = |(at, (provider, reason))| (at, Override { provider, reason });
        State {
            seq,
            prev,
            action: Action::Sign,
            revoked,
            confirmed_ranges: ranges.copied().collect(),
            hosts: hosts
                .into_iter()
                .map(|(host, addresses)| (host, addresses.into_iter().collect()))
                .collect(),
            overrides: overrides.into_iter().map(entry).collect(),
            exceptions,
            ..first
        }
    })
}

fn state(text: &[u8]) -> Option<State> {
    let input = String::from_utf8_lossy(text);
    let state = read("State::parse", &input, || State::parse(text)).ok()?;
    // An approver signs the bytes, so no two texts may stand for one state.
    let written = state.to_bytes().expect("a state that was read");
    assert!(written == text, "{input}");
    Some(state)
}

#[test]
fn edited_state() {
    let texts = vec![FIRST_STATE.to_string()];
    check(CASES, edited(texts), |text| {
        state(text.as_bytes());
        Ok(())
    });
}

#[test]
fn a_state_reads_back_and_a_changed_byte_does_not() {
    let change = (any::<prop::sample::Index>(), 1..=255_u8);
    check(CASES, (states(), change), |(built, (at, bits))| {
        let mut bytes = match built.to_bytes() {
            Ok(bytes) => bytes,
            Err(e) => return Err(TestCaseError::fail(format!("{e:?} {built:?}"))),
        };
        prop_assert_eq!(state(&bytes), Some(built.clone()));
        *at.get_mut(&mut bytes) ^= bits;
        prop_assert_ne!(state(&bytes), Some(built));
        Ok(())
    });
}

// --- Messages ---------------------------------------------------------------------------------

const TYPES: [RecordType; 4] = [
    RecordType::A,
    RecordType::Cname,
    RecordType::Mx,
    RecordType::Txt,
];

fn resolve(name: &str) -> Request {
    Request::Resolve {
        run: Some("r0123456789abcdef".to_string()),
        name: name.to_string(),
        types: TYPES.to_vec(),
    }
}

/// A line of each kind of message, and the request that a response answers.
fn messages() -> Vec<(Request, String)> {
    let token = "1b".repeat(32);
    let proof = Request::ProofDns {
        run: None,
        domain: "example.org".to_string(),
        token,
    };
    let end = Request::EndRun {
        run: "r0123456789abcdef".to_string(),
    };
    let ct = Request::Ct {
        run: None,
        domain: "example.org".to_string(),
    };
    let rdap = Request::Rdap {
        run: None,
        address: "192.0.2.1".parse().expect("an address"),
    };
    [
        (
            resolve("example.org"),
            r#"{"ok": true, "name": "example.org", "rcode": "noerror", "error": null, "answers": {"A": ["192.0.2.1", "192.0.2.2"], "CNAME": null, "MX": [{"preference": 10, "exchange": "mx.example.org"}], "TXT": ["v=spf1 -all"]}}"#,
        ),
        (
            proof,
            r#"{"ok": true, "domain": "example.org", "error": null, "servers": [{"name": "ns1.example.org", "address": "192.0.2.53", "answer": "token"}, {"name": "ns2.example.org", "address": "2001:db8::53", "answer": "cname"}], "cname": {"name": "proof.example.net", "servers": [{"name": "ns.example.net", "address": null, "answer": "no_answer"}]}}"#,
        ),
        (
            ct,
            r#"{"ok": true, "sources": {"crt.sh": {"state": "failed", "reason": "http_503", "truncated": null}, "certspotter": {"state": "ok", "reason": null, "truncated": "pages"}}, "names": [{"name": "example.org", "sources": ["crt.sh", "certspotter"], "wildcard_below": true}, {"name": "www.example.org", "sources": ["certspotter"], "wildcard_below": false}]}"#,
        ),
        (
            rdap.clone(),
            r#"{"ok": true, "network": "NET-1", "owner": "An Owner", "reason": null}"#,
        ),
        (
            rdap,
            r#"{"ok": true, "network": null, "owner": null, "reason": "http_404"}"#,
        ),
        (
            end.clone(),
            r#"{"ok": false, "error": "busy", "detail": "try again"}"#,
        ),
        (end, r#"{"ok": true}"#),
    ]
    .map(|(request, line)| (request, line.to_string()))
    .to_vec()
}

fn response(request: &Request, line: &str) -> Option<Response> {
    let result = read("parse_response", line, || {
        parse_response(request, line.as_bytes())
    });
    result.ok()
}

#[test]
fn edited_messages() {
    for (request, line) in messages() {
        assert!(response(&request, &line).is_some(), "{line}");
        check(CASES, edited(vec![line]), |line| {
            if let Some(got) = response(&request, &line) {
                let again = got.to_line().expect("a line");
                prop_assert_eq!(response(&request, &again), Some(got), "{}", line);
            }
            Ok(())
        });
        let line = request.to_line().expect("a line");
        check(CASES, edited(vec![line]), |line| {
            let parse =
                |line: &str| read("parse_request", line, || parse_request(line.as_bytes())).ok();
            if let Some(got) = parse(&line) {
                let again = got.to_line().expect("a line");
                prop_assert_eq!(parse(&again), Some(got), "{}", line);
            }
            Ok(())
        });
    }
}

#[test]
fn a_written_response_reads_back() {
    let name = || "[a-z0-9_]{1,8}(\\.[a-z]{1,5}){0,2}";
    let answers = (
        vec(any::<u32>().prop_map(Ipv4Addr::from), 0..=MAX_ENTRIES + 1),
        prop::option::of(name()),
        vec(
            (any::<u16>(), prop_oneof![name(), Just(".".to_string())]),
            0..4,
        ),
        vec(any::<String>(), 0..4),
    );
    let strategy = (name(), name(), answers, "[a-z]{1,8}");
    check(
        CASES,
        strategy,
        |(name, other, (a, cname, mx, txt), key)| {
            let too_many = a.len() > MAX_ENTRIES;
            let mx = mx.into_iter().map(|(preference, exchange)| Mx {
                preference,
                exchange,
            });
            let built = Response::Resolved(Resolved {
                name: name.clone(),
                rcode: Rcode::Noerror,
                error: None,
                answers: Answers {
                    a: Some(a),
                    cname: Some(cname),
                    mx: Some(mx.collect()),
                    txt: Some(txt),
                    ..Answers::default()
                },
            });
            let line = built.to_line().expect("a line");
            prop_assert!(!line.contains('\n'));
            if too_many {
                prop_assert_eq!(response(&resolve(&name), &line), None, "{}", line);
                return Ok(());
            }
            if other != name {
                prop_assert_eq!(response(&resolve(&other), &line), None, "{}", line);
            }
            let known = ["ok", "name", "rcode", "error", "answers"].contains(&key.as_str());
            if !known {
                let line = line.replacen('{', &format!("{{\"{key}\":1,"), 1);
                prop_assert_eq!(response(&resolve(&name), &line), None, "{}", line);
            }
            prop_assert_eq!(response(&resolve(&name), &line), Some(built));
            Ok(())
        },
    );
}

// --- Certificate services and registries --------------------------------------------------------

const CRTSH: &str = include_str!("../../../range/domain/fixtures/crtsh/range.test.json");
const CERTSPOTTER: &str =
    include_str!("../../../range/domain/fixtures/certspotter/range.test.json");
const RDAP: &str = include_str!("../../../range/domain/fixtures/rdap/range-net-ipv4.json");

/// The names in an answer of the service, or `None` for a malformed one.
fn logged(source: Source, domain: &str, answer: &str) -> Option<Names> {
    read("Names", answer, || {
        let mut names = Names::new(domain);
        let page = match source {
            Source::CrtSh => names.read_crtsh(answer.as_bytes()),
            Source::CertSpotter => names.read_certspotter(answer.as_bytes(), None),
        };
        page.ok().map(|_| names)
    })
}

#[test]
fn edited_certificate_answers() {
    for (source, text) in [(Source::CrtSh, CRTSH), (Source::CertSpotter, CERTSPOTTER)] {
        assert!(logged(source, "range.test", text).is_some());
        check(CASES, edited(vec![text.to_string()]), |text| {
            for found in logged(source, "range.test", &text)
                .into_iter()
                .flat_map(Names::into_list)
            {
                let under = found.name == "range.test" || found.name.ends_with(".range.test");
                prop_assert!(under && valid_name(&found.name), "{:?}", found);
            }
            Ok(())
        });
    }
}

#[test]
fn every_logged_name_is_in_the_list() {
    let label = || "(\\*\\.)?[a-zA-Z0-9]{1,3}";
    let certificates = vec(vec(label(), 1..4), 0..6);
    check(CASES, certificates, |certificates| {
        let full = |labels: &Vec<String>| -> Vec<String> {
            labels.iter().map(|l| format!("{l}.example.org")).collect()
        };
        let crtsh: serde_json::Value = certificates
            .iter()
            .map(|c| serde_json::json!({"name_value": full(c).join("\n")}))
            .collect();
        let certspotter: serde_json::Value = certificates
            .iter()
            .map(|c| serde_json::json!({"id": "1", "dns_names": full(c)}))
            .collect();
        let mut want = std::collections::BTreeMap::new();
        for name in certificates.iter().flat_map(full) {
            let name = name.to_lowercase();
            let bare = name.strip_prefix("*.");
            *want
                .entry(bare.unwrap_or(&name).to_string())
                .or_insert(false) |= bare.is_some();
        }
        for (source, text) in [
            (Source::CrtSh, crtsh.to_string()),
            (Source::CertSpotter, certspotter.to_string()),
        ] {
            let names = logged(source, "example.org", &text).expect("an answer");
            let got = names.into_list().into_iter();
            let got = got.map(|found| (found.name, found.wildcard_below));
            prop_assert_eq!(
                got.collect::<std::collections::BTreeMap<_, _>>(),
                want.clone()
            );
        }
        Ok(())
    });
}

/// A hostile answer is up to 16 MiB. The reader keeps none of its texts beside the names.
#[test]
fn an_answer_full_of_texts_takes_little_memory() {
    let texts = vec!["\"\""; 1_000_000].join(",");
    let names: Vec<String> = (0..MAX_NAMES)
        .map(|n| format!("\"{n}.example.org\""))
        .collect();
    let answer = format!(
        r#"[{{"id": "1", "dns_names": [{texts},{}]}}]"#,
        names.join(",")
    );
    let limits = Limits {
        memory: 8 << 20,
        ..Limits::default()
    };
    let list = read_within(limits, "Names", "a million empty texts", || {
        let mut names = Names::new("example.org");
        let page = names.read_certspotter(answer.as_bytes(), None);
        page.map(|_| names)
    });
    assert_eq!(list.expect("a page").into_list().len(), MAX_NAMES);
}

#[test]
fn edited_registry_answers() {
    let parse = |text: &str| {
        read("rdap::parse_answer", text, || {
            rdap::parse_answer(text.as_bytes())
        })
    };
    assert!(parse(RDAP).expect("the fixture").owner.is_some());
    check(CASES, edited(vec![RDAP.to_string()]), |text| {
        if let Ok(network) = parse(&text) {
            for text in [network.network, network.owner].into_iter().flatten() {
                let length = text.chars().count();
                prop_assert!((1..=MAX_OWNER_TEXT).contains(&length), "{}", text);
                prop_assert!(!text.chars().any(char::is_control), "{:?}", text);
            }
        }
        Ok(())
    });
}

/// The text of a probe allowlist with two domains. The second has no signature.
const ALLOWLIST: &str = "version = 2\n\n[[domain]]\nname = \"example.org\"\nkey_id = \"alice\"\nstate = \"\"\"\none\ntwo\n\"\"\"\nsignature = \"three\"\n\n[[domain]]\nname = \"example.net\"\nkey_id = \"alice\"\nstate = \"one\"\n";

#[test]
fn edited_allowlist() {
    let parse = |text: &str| {
        read("allowlist::parse", text, || {
            allowlist::parse(text.as_bytes())
        })
    };
    assert_eq!(parse(ALLOWLIST).expect("the text").len(), 2);
    check(CASES, edited(vec![ALLOWLIST.to_string()]), |text| {
        if let Ok(sections) = parse(&text) {
            // A header that is no line of its own is an error, and never hides a section.
            let headers = text.lines().filter(|line| *line == "[[domain]]").count();
            prop_assert_eq!(sections.len(), headers, "{}", text);
        }
        Ok(())
    });
}

/// A line of each kind of message of the probe, and the request that it answers.
fn probe_messages() -> Vec<(&'static str, String)> {
    let hello = r#"{"op":"hello"}"#;
    let host = r#"{"op":"host","run":"r0123456789abcdef","domain":"example.org","host":"www.example.org","part":"1/1","addresses":["192.0.2.10","2001:db8::10"],"checks":["port-exposed","tls-old-protocol"],"swept":[{"address":"192.0.2.10","open":[443,22],"host":"example.org"}]}"#;
    let limits = r#"{"connections_per_second":5,"open_connections":2,"http_requests_per_second":2,"dns_queries_per_second":10,"sweep_timeout_seconds":1,"connect_timeout_seconds":3,"io_timeout_seconds":5,"address_seconds":80,"parallel_hosts":10,"total_per_second":50}"#;
    let egress = r#"{"address":"203.0.113.5","checked":"2027-01-15T10:02:11Z"}"#;
    let hash = "0a".repeat(32);
    vec![
        (
            hello,
            format!(
                r#"{{"type":"hello","protocol":1,"data_sha256":"{hash}","allowlist_sha256":"{hash}","allowlist_domains":{{"example.org":"{hash}"}},"allowlist_refused":{{}},"allowlist_error":null,"limits":{limits},"limits_error":null,"egress":{egress},"egress_error":null,"port25":"open","provider_list_date":"2026-12-18","stopped":false,"test_ranges":false,"nuclei_isolation":null}}"#
            ),
        ),
        (
            host,
            format!(
                r#"{{"type":"accepted","limits":{limits},"egress":{egress},"port25":"blocked"}}"#
            ),
        ),
        (
            host,
            r#"{"type":"check","check":"tls-old-protocol","state":"finding","reason":null,"results":[{"address":"192.0.2.10","port":443,"value":"old_accepted","state":"finding","reason":null,"evidence":{"accepted":["tls1.0","tls1.2"]}}]}"#.to_string(),
        ),
    ]
}

#[test]
fn edited_probe_messages() {
    let request = |line: &str| {
        let parse = || probe::parse_request(line.as_bytes());
        read("probe parse_request", line, parse).ok()
    };
    for (asked, line) in probe_messages() {
        let asked_for = request(asked).expect(asked);
        let reply = |line: &str| {
            let parse = || probe::parse_reply(&asked_for, line.as_bytes());
            read("probe parse_reply", line, parse).ok()
        };
        assert!(reply(&line).is_some(), "{line}");
        check(CASES, edited(vec![line]), |line| {
            if let Some(got) = reply(&line) {
                let again = got.to_line().expect("a line");
                prop_assert_eq!(reply(&again), Some(got), "{}", line);
            }
            Ok(())
        });
        check(CASES, edited(vec![asked.to_string()]), |line| {
            if let Some(got) = request(&line) {
                let again = got.to_line().expect("a line");
                prop_assert_eq!(request(&again), Some(got), "{}", line);
            }
            Ok(())
        });
    }
}

// --- Root hints and lines ---------------------------------------------------------------------

#[test]
fn edited_root_hints() {
    check(CASES, edited(vec![ROOT_HINTS.to_string()]), |text| {
        if let Ok(hints) = read("parse_root_hints", &text, || parse_root_hints(&text)) {
            let line = |hint: &domain::data::RootHint| format!("{} {}\n", hint.name, hint.address);
            let again: String = hints.iter().map(line).collect();
            prop_assert_eq!(again, text);
        }
        Ok(())
    });
}

/// The reader gets the bytes in pieces of any size, and never keeps more than the limit.
#[test]
fn a_line_is_whole_or_is_refused() {
    let input = vec(select(&b"ab\n\r\0{"[..]), 0..40);
    check(
        CASES,
        (input, 0..12_usize, 1..8_usize),
        |(input, limit, piece)| {
            let shown = format!("{input:?}, limit {limit}, pieces of {piece}");
            let lines = read("read_line", &shown, || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .build()
                    .expect("a runtime");
                runtime.block_on(async {
                    let mut reader = BufReader::with_capacity(piece, &input[..]);
                    let mut lines = Vec::new();
                    loop {
                        let line = read_line(&mut reader, limit).await.expect("a read");
                        let more = matches!(line, Line::Whole(_));
                        lines.push(line);
                        if !more {
                            return lines;
                        }
                    }
                })
            });
            let mut want = Vec::new();
            for part in input.split_inclusive(|byte| *byte == b'\n') {
                let line = part.strip_suffix(b"\n");
                let length = line.unwrap_or(part).len();
                want.push(match line {
                    _ if length > limit => Line::TooLong,
                    Some(line) => Line::Whole(line.to_vec()),
                    None => Line::Cut,
                });
                if !matches!(want.last(), Some(Line::Whole(_))) {
                    break;
                }
            }
            if want.iter().all(|line| matches!(line, Line::Whole(_))) {
                want.push(Line::End);
            }
            prop_assert_eq!(lines, want, "{}", shown);
            Ok(())
        },
    );
}

// --- Mail records -----------------------------------------------------------------------------

const MAIL_DOMAIN: &str = "example.test";

fn txt(name: &str, records: &[&str]) -> Reply {
    let records = records.iter().map(|text| (*text).to_string()).collect();
    Ok(Resolved {
        name: name.to_string(),
        rcode: Rcode::Noerror,
        error: None,
        answers: Answers {
            txt: Some(records),
            ..Answers::default()
        },
    })
}

/// The replies for the domain with this record and for these other names.
fn zone(own: &str, others: &[(&str, &str)]) -> BTreeMap<String, Reply> {
    [(MAIL_DOMAIN, own)]
        .iter()
        .chain(others)
        .map(|(name, record)| (name.to_string(), txt(name, &[record])))
        .collect()
}

/// The reply of a domain that takes mail, with a CAA record of this value.
fn apex(caa: &str) -> Reply {
    let mut reply = txt(MAIL_DOMAIN, &[]);
    if let Ok(resolved) = &mut reply {
        resolved.answers.mx = Some(vec![Mx {
            preference: 10,
            exchange: "mail.example.test".to_string(),
        }]);
        resolved.answers.caa = Some(vec![Caa {
            flags: 0,
            tag: "issue".to_string(),
            value: caa.to_string(),
        }]);
    }
    reply
}

/// Every rule on one text in every place.
fn judge_all(text: &str) -> Vec<Outcome> {
    let own = zone(text, &[]);
    let to_text = "v=spf1 include:a.test redirect=a.test";
    let behind = zone(to_text, &[("a.test", text)]);
    let reply = txt("a.test", &[text]);
    let reject = txt("a.test", &["v=DMARC1; p=reject"]);
    let mut outcomes = vec![
        dmarc_record(&reply),
        dmarc_policy(&reply),
        dkim_keys(&[("s1".to_string(), reply.clone())]),
        mta_sts_record(&apex(text), &reply),
        caa_record(&apex(text)),
    ];
    for replies in [&own, &behind] {
        spf_names_needed(MAIL_DOMAIN, replies);
        outcomes.extend([
            spf_record(MAIL_DOMAIN, replies),
            spf_all(MAIL_DOMAIN, replies),
            spf_lookups(MAIL_DOMAIN, replies),
            spoofing_level(MAIL_DOMAIN, replies, &reply),
            spoofing_level(MAIL_DOMAIN, replies, &reject),
        ]);
    }
    outcomes
}

/// A record comes from anyone, and its text goes to a terminal.
#[test]
fn edited_mail_records() {
    let spki = include_str!("fixtures/mail/rsa-1024.spki.txt").trim();
    let pkcs1 = include_str!("fixtures/mail/rsa-1024.pkcs1.txt").trim();
    let ed25519 = include_str!("fixtures/mail/ed25519.txt").trim();
    let texts = vec![
        "v=spf1 a:a.test/24//64 -include:b.test ip4:192.0.2.0/24 exists:%{i2r/}.%%.c.test redirect=%{d}.d.test ~all".to_string(),
        "v=DMARC1; p=reject; sp=none; np=none; t=y; pct=50; rua=mailto:a@example.test".to_string(),
        "v=STSv1; id=20260101T000000;".to_string(),
        format!("v=DKIM1; k=rsa; p={spki}"),
        format!("v=DKIM1; k=rsa; p={pkcs1}"),
        format!("v=DKIM1; k=ed25519; p={ed25519}"),
    ];
    check(CASES * 16, edited(texts), |text| {
        for outcome in read("the mail rules", &text, || judge_all(&text)) {
            let size: usize = outcome.evidence.iter().map(String::len).sum();
            prop_assert!(size <= MAX_TEXT, "{:?}", text);
            let hidden = |c: char| c.is_control() || matches!(c, '\u{2028}' | '\u{feff}');
            let shown = outcome.evidence.iter().any(|entry| entry.contains(hidden));
            prop_assert!(!shown, "{:?}", text);
        }
        Ok(())
    });
}

/// Upper case or not.
fn in_case(text: &str, upper: bool) -> String {
    if upper {
        text.to_ascii_uppercase()
    } else {
        text.to_string()
    }
}

/// What a term of a built SPF record does.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Term {
    Free,
    Lookup,
    /// Every server matches it.
    Everyone,
    /// Every server matches the record that it includes.
    IncludesEveryone,
}

const TERMS: &[(&str, Term)] = &[
    ("ip4:192.0.2.0/24", Term::Free),
    ("ip6:2001:db8::/32", Term::Free),
    ("a", Term::Lookup),
    ("mx/24//64", Term::Lookup),
    ("a:b.test", Term::Lookup),
    ("ptr", Term::Lookup),
    ("exists:%{i}.b.test", Term::Lookup),
    ("include:closed.test", Term::Lookup),
    ("include:open.test", Term::IncludesEveryone),
    ("ip4:0.0.0.0/0", Term::Everyone),
    ("ip6:::/0", Term::Everyone),
];

const QUALIFIERS: &[(&str, &str)] = &[
    ("", "pass"),
    ("+", "pass"),
    ("-", "fail"),
    ("~", "softfail"),
    ("?", "neutral"),
];

/// No term is lost, wherever it stands and whatever stands beside it.
#[test]
fn spf_every_term_counts() {
    let term = (select(QUALIFIERS), select(TERMS), any::<bool>(), 1..3_usize);
    // The place of `all`, which can be behind the last term. Without it, a redirect can decide.
    let end = prop::option::of((0..=12_usize, select(QUALIFIERS)));
    let redirect = prop::option::of(select(&["closed.test", "open.test"][..]));
    let inputs = (vec(term, 0..=12), end, redirect);
    check(CASES * 4, inputs, |(terms, end, redirect)| {
        let mut words = Vec::new();
        let (mut lookups, mut everyone, mut included) = (0, false, false);
        let all_at = end.map_or(usize::MAX, |(at, _)| at.min(terms.len()));
        for (at, ((sign, value), (text, does), upper, spaces)) in terms.iter().enumerate() {
            words.push(format!(
                "{}{sign}{}",
                " ".repeat(*spaces),
                in_case(text, *upper)
            ));
            if at < all_at {
                let passes = *value == "pass";
                lookups += usize::from(matches!(does, Term::Lookup | Term::IncludesEveryone));
                everyone |= passes && *does == Term::Everyone;
                included |= passes && *does == Term::IncludesEveryone;
            }
        }
        if let Some((_, (sign, _))) = end {
            words.insert(all_at, format!(" {sign}all"));
        }
        if let Some(name) = redirect {
            words.push(format!(" redirect={name}"));
            lookups += usize::from(end.is_none());
        }
        let record = format!("v=spf1{}", words.concat());
        let others = [("closed.test", "v=spf1 -all"), ("open.test", "v=spf1 +all")];
        let replies = zone(&record, &others);

        let over = lookups > 10;
        let count = if over { "over_limit" } else { "within_limit" };
        let got = read("spf_lookups", &record, || {
            spf_lookups(MAIL_DOMAIN, &replies)
        });
        prop_assert_eq!(got.result, Judged::Value(count), "{}", record);

        let last = match (end, redirect) {
            (Some((_, (_, value))), _) => value,
            (None, Some("open.test")) => "pass",
            (None, Some(_)) => "fail",
            (None, None) => "no_all",
        };
        // Over the limit, no included record is read.
        let open = everyone || (included && !over);
        let want = if open { "pass" } else { last };
        let got = read("spf_all", &record, || spf_all(MAIL_DOMAIN, &replies));
        prop_assert_eq!(got.result, Judged::Value(want), "{}", record);
        Ok(())
    });
}

/// No tag is lost, wherever it stands, and a repeated one leaves no policy.
#[test]
fn dmarc_every_tag_counts() {
    let policy = || select(&["none", "quarantine", "reject"][..]);
    let tags = (
        policy(),
        prop::option::of(policy()),
        prop::option::of(policy()),
        prop::option::of(select(&["y", "n"][..])),
        prop::option::of(0..=100_u8),
    );
    let inputs = tags.prop_flat_map(|(p, sp, np, t, pct)| {
        let optional = [
            ("p", Some(p.to_string())),
            ("sp", sp.map(str::to_string)),
            ("np", np.map(str::to_string)),
            ("t", t.map(str::to_string)),
            ("pct", pct.map(|pct| pct.to_string())),
            ("rua", Some("mailto:a@example.test".to_string())),
            ("x", Some(String::new())),
        ];
        let written: Vec<(&str, String)> = optional
            .into_iter()
            .filter_map(|(name, value)| Some((name, value?)))
            .collect();
        let count = written.len();
        (
            Just((p, sp, np, t, pct)),
            Just(written).prop_shuffle(),
            vec((any::<bool>(), "[ \t]{0,2}"), count),
            (0..count, 0..=count),
        )
    });
    check(
        CASES * 4,
        inputs,
        |((p, sp, np, t, pct), tags, forms, twice)| {
            let mut parts: Vec<String> = tags
                .iter()
                .zip(&forms)
                .map(|((name, value), (upper, space))| {
                    format!(
                        ";{space}{name}{space}={space}{}{space}",
                        in_case(value, *upper)
                    )
                })
                .collect();
            let judge = |parts: &[String]| {
                let record = format!("v=DMARC1{}", parts.concat());
                let reply = txt("_dmarc.example.test", &[&record]);
                let spf = zone("v=spf1 -all", &[]);
                let outcomes = read("the DMARC rules", &record, || {
                    let level = spoofing_level(MAIL_DOMAIN, &spf, &reply);
                    (dmarc_policy(&reply).result, level.result)
                });
                (outcomes, record)
            };
            let testing = t == Some("y");
            let partial = testing || pct.is_some_and(|pct| pct < 100);
            let policy = match (p, partial) {
                ("reject", true) => "reject_partial",
                ("quarantine", true) => "quarantine_partial",
                _ => p,
            };
            let open = p == "none" || (p == "quarantine" && testing);
            let whole = policy == "reject" && sp != Some("none") && np != Some("none");
            let level = match (open, whole) {
                (true, _) => "high",
                (false, true) => "low",
                (false, false) => "medium",
            };
            let (got, record) = judge(&parts);
            prop_assert_eq!(
                got,
                (Judged::Value(policy), Judged::Value(level)),
                "{}",
                record
            );

            let (from, to) = twice;
            parts.insert(to, parts[from].clone());
            let (got, record) = judge(&parts);
            prop_assert_eq!(
                got,
                (Judged::Value("none"), Judged::Value("high")),
                "{}",
                record
            );
            Ok(())
        },
    );
}

/// A DER value with its tag and its length.
fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let length = content.len() as u16;
    let [high, low] = length.to_be_bytes();
    let head = match length {
        0..0x80 => vec![tag, low],
        0x80..0x100 => vec![tag, 0x81, low],
        _ => vec![tag, 0x82, high, low],
    };
    [&head, content].concat()
}

/// The text of an RSA key whose modulus has this many bits, in one of the two encodings.
fn rsa_key(bits: usize, info: bool) -> String {
    let mut modulus = vec![0xff; bits.div_ceil(8)];
    modulus[0] = 0xff >> ((8 - bits % 8) % 8);
    if modulus[0] & 0x80 != 0 {
        // A leading zero keeps the number positive.
        modulus.insert(0, 0);
    }
    let numbers = [der(2, &modulus), der(2, &[1, 0, 1])].concat();
    let mut key = der(0x30, &numbers);
    if info {
        // The object identifier of `rsaEncryption`, with NULL as its parameters.
        let oid = der(6, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1]);
        let algorithm = der(0x30, &[oid, der(5, &[])].concat());
        key.insert(0, 0);
        key = der(0x30, &[algorithm, der(3, &key)].concat());
    }
    Base64::encode_string(&key)
}

/// No weak key is lost, whatever its size and wherever it stands.
#[test]
fn dkim_every_weak_key_is_named() {
    let bits = prop_oneof![256..=4096_usize, 2040..=2056_usize];
    let key = (bits, any::<bool>(), any::<prop::sample::Index>());
    let selectors = vec(vec(key, 0..3), 1..5);
    check(CASES, selectors, |selectors| {
        let (mut weak, mut strong, mut none) = (Vec::new(), Vec::new(), Vec::new());
        let mut replies = Vec::new();
        for (n, keys) in selectors.iter().enumerate() {
            let name = format!("s{n}");
            let mut records = Vec::new();
            for (bits, info, cut) in keys {
                let mut key = rsa_key(*bits, *info);
                key.insert(cut.index(key.len()), ' ');
                records.push(format!("v=DKIM1; p={key}"));
                let list = if *bits < 2048 { &mut weak } else { &mut strong };
                list.push(format!("{name}: RSA key of {bits} bits"));
            }
            if keys.is_empty() {
                none.push(format!("{name}: no TXT record"));
            }
            let records: Vec<&str> = records.iter().map(String::as_str).collect();
            replies.push((name.clone(), txt(&name, &records)));
        }
        let got = read("dkim_keys", &format!("{replies:?}"), || dkim_keys(&replies));
        let clean = Judged::Value("strong");
        if weak.is_empty() {
            prop_assert_eq!(got.result == clean, !strong.is_empty(), "{:?}", replies);
            weak = [strong, none].concat();
        } else {
            prop_assert_eq!(got.result, Judged::Value("weak_rsa"), "{:?}", replies);
        }
        prop_assert_eq!(got.evidence, weak, "{:?}", replies);
        Ok(())
    });
}

/// A record in the form of RFC 8461 is present, whatever its fields are, and a second `id` ends that.
#[test]
fn mta_sts_every_field_is_read() {
    let name = "[A-Za-z0-9][A-Za-z0-9_.-]{0,31}".prop_filter("no id", |name| name != "id");
    let field = (name, "[!-:<>-~]{1,12}").prop_map(|(name, value)| format!("{name}={value}"));
    let between = "[ \t]{0,2};[ \t]{0,2}";
    let inputs = (
        "[A-Za-z0-9]{1,32}",
        vec((between, field), 0..5),
        (between, any::<prop::sample::Index>()),
        prop_oneof![Just(String::new()), between],
    );
    check(CASES, inputs, |(id, fields, (space, at), end)| {
        let mut parts: Vec<String> = fields.iter().map(|(b, f)| format!("{b}{f}")).collect();
        let id = format!("{space}id={id}");
        for want in ["present", "missing"] {
            parts.insert(at.index(parts.len() + 1), id.clone());
            let record = format!("v=STSv1{}{end}", parts.concat());
            let reply = txt("_mta-sts.example.test", &[&record]);
            let got = read("mta_sts_record", &record, || {
                mta_sts_record(&apex(""), &reply)
            });
            prop_assert_eq!(got.result, Judged::Value(want), "{:?}", record);
        }
        Ok(())
    });
}
