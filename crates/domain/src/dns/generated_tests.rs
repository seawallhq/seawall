//! The readers of DNS messages on generated input. They are private, so their tests are here.
//! CONTRIBUTING.md, "Add a reader", says how to add a reader and how to run more inputs.

use generated_input::proptest::collection::vec;
use generated_input::proptest::prelude::*;
use generated_input::proptest::sample::{Index, select};
use generated_input::{check, read};
use proto::rr::rdata::{A, CNAME, MX, NS, SOA, TXT};

use super::*;

/// The inputs of each property. Not below 256, so that a rare form still comes up.
const CASES: u32 = 256;

/// The most records of each section of a built reply.
const RECORDS: usize = 6;

const ID: u16 = 0x1234;
/// The zone of the server that replies.
const ZONE: &str = "z.test.";
const ASKED: &str = "www.sub.z.test.";
const INSIDE: &[&str] = &[ZONE, ASKED, "sub.z.test.", "a.z.test.", "ns.sub.z.test."];
const OUTSIDE: &[&str] = &["test.", "other.test.", "ns.other.test.", "xz.test.", "."];
const TYPES: &[RrType] = &[
    RrType::A,
    RrType::CNAME,
    RrType::MX,
    RrType::NS,
    RrType::TXT,
];

fn name(text: &str) -> Name {
    Name::from_ascii(text).expect("a name")
}

/// Records with names inside and outside the zone. The number of a record is in its data.
fn records() -> impl Strategy<Value = Vec<Record>> {
    let owner = prop_oneof![select(INSIDE), select(OUTSIDE)];
    let target = prop_oneof![select(INSIDE), select(OUTSIDE)];
    let record = (owner, target, 0..6_u8, any::<u8>()).prop_map(|(owner, target, kind, n)| {
        let data = match kind {
            0 => RData::A(A(Ipv4Addr::new(192, 0, 2, n))),
            1 => RData::NS(NS(name(target))),
            2 => RData::CNAME(CNAME(name(target))),
            3 => RData::MX(MX::new(n.into(), name(target))),
            4 => RData::TXT(TXT::try_new([&[n, b'x'][..]].into_iter()).expect("a text")),
            _ => RData::SOA(SOA::new(name("ns.test."), name("m.test."), 1, 1, 1, 1, 1)),
        };
        Record::from_rdata(name(owner), 300, data)
    });
    vec(record, 0..RECORDS)
}

fn replies() -> impl Strategy<Value = (Message, RrType)> {
    let codes = &[
        ResponseCode::NoError,
        ResponseCode::NXDomain,
        ResponseCode::Refused,
    ][..];
    let head = (any::<bool>(), select(codes), select(TYPES));
    (head, records(), records(), records()).prop_map(
        |((authoritative, code, rr_type), answers, authorities, additionals)| {
            let mut message = Message::new(ID, MessageType::Response, OpCode::Query);
            message.metadata.authoritative = authoritative;
            message.metadata.response_code = code;
            message.add_query(Query::query(name(ASKED), rr_type));
            message.answers = answers;
            message.authorities = authorities;
            message.additionals = additionals;
            (message, rr_type)
        },
    )
}

/// What came of a message, in a form that can be compared.
#[derive(Debug, Clone, PartialEq)]
enum Outcome {
    NoReply,
    Unusable,
    Values(Vec<Value>),
    Referral(Name, Vec<SocketAddr>),
    Other,
}

fn outcome(bytes: &[u8], rr_type: RrType) -> Outcome {
    let query = Query::query(name(ASKED), rr_type);
    read("read_message", &format!("{bytes:?}"), || {
        let Received::Reply(reply) = read_message(bytes, ID, &query) else {
            return Outcome::NoReply;
        };
        match read_reply(&reply, &name(ZONE), &[name(ASKED)], rr_type) {
            Err(_) => Outcome::Unusable,
            Ok(Step::Referral(zone)) => Outcome::Referral(zone.name, zone.servers),
            Ok(Step::Answer {
                end: Some(End::Records(values)),
                ..
            }) => Outcome::Values(values),
            Ok(Step::Answer { .. }) => Outcome::Other,
        }
    })
}

#[test]
fn edited_dns_messages() {
    let edit = (any::<Index>(), any::<u8>(), 0..4_u8);
    check(
        CASES,
        (replies(), vec(edit, 0..8)),
        |((message, rr_type), edits)| {
            let mut bytes = message.to_vec().expect("a message");
            for (at, byte, kind) in edits {
                if bytes.is_empty() {
                    break;
                }
                let at = at.index(bytes.len());
                match kind {
                    0 => bytes[at] = byte,
                    1 => bytes.insert(at, byte),
                    2 => drop(bytes.remove(at)),
                    _ => bytes.truncate(at),
                }
            }
            outcome(&bytes, rr_type);
            Ok(())
        },
    );
}

/// A server speaks for its own zone only.
#[test]
fn a_record_outside_the_zone_does_not_count() {
    check(CASES * 4, replies(), |(message, rr_type)| {
        let zone = name(ZONE);
        let bytes = message.to_vec().expect("a message");
        match outcome(&bytes, rr_type) {
            Outcome::Values(values) => {
                let own = message.answers.iter().filter(|r| zone.zone_of(&r.name));
                let own: Vec<Value> = own.filter_map(|r| read_value(&r.data)).collect();
                for value in values {
                    prop_assert!(own.contains(&value), "{:?} {:?}", value, message);
                }
            }
            Outcome::Referral(cut, servers) => {
                prop_assert!(zone.zone_of(&cut) && cut != zone, "{} {:?}", cut, message);
                prop_assert!(cut.zone_of(&name(ASKED)), "{} {:?}", cut, message);
                let glue = message.additionals.iter().filter(|r| zone.zone_of(&r.name));
                let glue: Vec<SocketAddr> = glue
                    .filter_map(|r| match &r.data {
                        RData::A(address) => Some(dns_socket(address.0.into())),
                        _ => None,
                    })
                    .collect();
                prop_assert!(servers.iter().all(|s| glue.contains(s)), "{:?}", message);
            }
            _ => {}
        }
        Ok(())
    });
}

#[test]
fn a_message_with_another_id_or_question_is_no_reply() {
    let other = (
        any::<u16>(),
        prop_oneof![select(INSIDE), select(OUTSIDE)],
        select(TYPES),
    );
    check(
        CASES,
        (replies(), other),
        |((mut message, rr_type), other)| {
            let (id, asked, other_type) = other;
            let question = Query::query(name(asked), other_type);
            let same = id == ID && asked == ASKED && other_type == rr_type;
            message.metadata.id = id;
            message.queries = vec![question];
            let bytes = message.to_vec().expect("a message");
            prop_assert_eq!(outcome(&bytes, rr_type) == Outcome::NoReply, !same);
            message.metadata.id = ID;
            message.queries.clear();
            let bytes = message.to_vec().expect("a message");
            prop_assert_eq!(outcome(&bytes, rr_type), Outcome::NoReply);
            Ok(())
        },
    );
}
