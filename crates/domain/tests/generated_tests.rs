//! The readers of signed states, the probe allowlist, the messages of the lookup service and of the
//! probe, and root hints on generated input.
//! CONTRIBUTING.md, "Add a reader", says how to add one and how to run more inputs.

use std::net::{IpAddr, Ipv4Addr};

use domain::allowlist;
use domain::data::{ROOT_HINTS, parse_root_hints};
use domain::decision::{Action, Override, State};
use domain::line::{Line, read_line};
use domain::lookup::{
    Answers, MAX_ENTRIES, Mx, Rcode, RecordType, Request, Resolved, Response, parse_request,
    parse_response,
};
use domain::protocol as probe;
use generated_input::proptest::collection::{btree_map, vec};
use generated_input::proptest::prelude::*;
use generated_input::proptest::sample::select;
use generated_input::{check, edited, read};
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
