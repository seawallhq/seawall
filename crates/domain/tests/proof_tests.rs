//! The two requests that ask every authoritative server, the ownership proof and `resolve_agreed`,
//! against scripted DNS servers on 127.0.0.1 and ::1.
//!
//! Each server stands for an address of a documentation block, through the address map of the
//! feature `test-ranges`. No test sends a packet off the machine.
#![cfg(feature = "test-ranges")]

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use domain::dns::proto::op::{Message, MessageType, OpCode, ResponseCode};
use domain::dns::proto::rr::rdata::{A, AAAA, CNAME, NS, TXT};
use domain::dns::proto::rr::{Name, RData, Record, RecordType as RrType};
use domain::dns::{Resolver, ResolverConfig};
use domain::lookup::{
    Answer, CnameProof, DnsProof, MAX_PROOF_SERVERS, ProofError, Rcode, RecordType, Request,
    ResolveError, Response, ServerAnswer, parse_response,
};
use domain::net::Policy;
use domain::proof::{
    new_token, prove, proved, record_name, record_value, valid_token, without_token,
};
use domain::servers::resolve_agreed;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

const TOKEN: &str = "abababababababababababababababababababababababababababababababab";
const ROOT: &str = "198.51.100.1";
/// The servers of `z.test`.
const Z1: &str = "198.51.100.11";
const Z2: &str = "198.51.100.12";
const Z3: &str = "198.51.100.13";
const Z6: &str = "2001:db8::11";
/// The servers of `other.test`.
const O1: &str = "198.51.100.21";
const O2: &str = "198.51.100.22";

// ---------------------------------------------------------------------------------------------
// The scripted servers.

/// A query as a server got it.
#[derive(Debug, Clone)]
struct Asked {
    name: String,
    rr_type: RrType,
    tcp: bool,
}

/// What a server does with a query.
#[derive(Clone)]
enum Act {
    /// Sends the message, with the id and the question of the query. One that is too long for UDP
    /// is truncated there.
    Send(Message),
    /// Sends the id of the query and one more byte.
    Broken,
    /// Sends nothing, and keeps a TCP connection open.
    Silent,
    /// Over TCP, closes the connection inside the message.
    CutOff,
}

type Handler = Box<dyn FnMut(&Asked) -> Act + Send>;

fn name(text: &str) -> Name {
    if text == "." {
        return Name::root();
    }
    Name::from_labels(text.split('.').map(str::as_bytes)).expect("name")
}

/// A record from `<name> <type> <value>`. A `|` parts the strings of a TXT record.
fn record(text: &str) -> Record {
    let mut words = text.splitn(3, ' ');
    let owner = name(words.next().expect("name"));
    let rr_type = words.next().expect("type");
    let value = words.next().expect("value");
    let data = match rr_type {
        "A" => RData::A(A(value.parse().expect("address"))),
        "AAAA" => RData::AAAA(AAAA(value.parse().expect("address"))),
        "NS" => RData::NS(NS(name(value))),
        "CNAME" => RData::CNAME(CNAME(name(value))),
        "TXT" => {
            let strings = value.split('|').map(str::as_bytes);
            RData::TXT(TXT::try_new(strings).expect("strings"))
        }
        other => panic!("no record type {other}"),
    };
    Record::from_rdata(owner, 300, data)
}

/// An authoritative reply with these answers.
fn answer<S: AsRef<str>>(records: &[S]) -> Message {
    let mut message = Message::new(0, MessageType::Response, OpCode::Query);
    message.metadata.authoritative = true;
    message.answers = records.iter().map(|text| record(text.as_ref())).collect();
    message
}

fn code(code: ResponseCode) -> Message {
    let mut message = answer::<&str>(&[]);
    message.metadata.response_code = code;
    message
}

fn refused() -> Act {
    Act::Send(code(ResponseCode::Refused))
}

fn truncated() -> Act {
    let mut message = answer::<&str>(&[]);
    message.metadata.truncation = true;
    Act::Send(message)
}

fn referral<S: AsRef<str>>(ns: &[S], glue: &[S]) -> Act {
    let mut message = answer::<&str>(&[]);
    message.metadata.authoritative = false;
    message.authorities = ns.iter().map(|text| record(text.as_ref())).collect();
    message.additionals = glue.iter().map(|text| record(text.as_ref())).collect();
    Act::Send(message)
}

fn is_under(name: &str, zone: &str) -> bool {
    name == zone || name.ends_with(&format!(".{zone}"))
}

/// A server that delegates each zone, `(<zone>, <NS names>, <glue>)`. Any other name does not exist.
fn delegate(zones: &[(&str, &[&str], &[&str])]) -> Handler {
    let own = |list: &[&str]| -> Vec<String> { list.iter().map(|text| text.to_string()).collect() };
    let zones: Vec<_> = zones
        .iter()
        .map(|(zone, ns, glue)| {
            let ns: Vec<String> = ns.iter().map(|ns| format!("{zone} NS {ns}")).collect();
            (zone.to_string(), ns, own(glue))
        })
        .collect();
    Box::new(
        move |asked| match zones.iter().find(|(zone, ..)| is_under(&asked.name, zone)) {
            Some((_, ns, glue)) => referral(ns, glue),
            None => Act::Send(code(ResponseCode::NXDomain)),
        },
    )
}

/// An authoritative server with these records.
fn serves<S: AsRef<str>>(records: &[S]) -> Handler {
    serves_but(records, |_| None)
}

/// The same, with other replies to some queries.
fn serves_but<S, F>(records: &[S], mut other: F) -> Handler
where
    S: AsRef<str>,
    F: FnMut(&Asked) -> Option<Act> + Send + 'static,
{
    let records: Vec<(String, Record)> = records
        .iter()
        .map(|text| {
            let owner = text.as_ref().split(' ').next().expect("name");
            (owner.to_lowercase(), record(text.as_ref()))
        })
        .collect();
    Box::new(move |asked| {
        if let Some(act) = other(asked) {
            return act;
        }
        let of_type = |rr_type| -> Vec<Record> {
            let own = records
                .iter()
                .filter(|(owner, record)| *owner == asked.name && record.record_type() == rr_type);
            own.map(|(_, record)| record.clone()).collect()
        };
        let mut message = answer::<&str>(&[]);
        message.answers = of_type(asked.rr_type);
        if message.answers.is_empty() {
            message.answers = of_type(RrType::CNAME);
        }
        if !records
            .iter()
            .any(|(owner, _)| is_under(owner, &asked.name))
        {
            message.metadata.response_code = ResponseCode::NXDomain;
        }
        Act::Send(message)
    })
}

/// Other replies to the queries of one type.
fn on(rr_type: RrType, act: Act) -> impl FnMut(&Asked) -> Option<Act> + Send + 'static {
    move |asked| (asked.rr_type == rr_type).then(|| act.clone())
}

fn silent() -> Handler {
    Box::new(|_| Act::Silent)
}

/// The servers of one test.
struct World {
    config: ResolverConfig,
    /// The sockets of the closed ports.
    closed: Vec<UdpSocket>,
    log: Arc<Mutex<Vec<(String, Asked)>>>,
}

impl World {
    /// A world whose root server delegates these zones.
    async fn new(zones: &[(&str, &[&str], &[&str])]) -> Self {
        let root: IpAddr = ROOT.parse().expect("address");
        let mut world = World {
            config: ResolverConfig::new([root], Policy::loopback_for_tests())
                .with_times(Duration::from_secs(5), Duration::from_secs(40)),
            closed: Vec::new(),
            log: Arc::default(),
        };
        world.server(ROOT, delegate(zones)).await;
        world
    }

    fn times(&mut self, query_ms: u64, request_ms: u64) {
        let query = Duration::from_millis(query_ms);
        let request = Duration::from_millis(request_ms);
        self.config = self.config.clone().with_times(query, request);
    }

    fn map(&mut self, address: &str, socket: SocketAddr) {
        let address = address.parse().expect("address");
        self.config = self.config.clone().with_server(address, socket);
    }

    /// A server that stands for the address, over UDP and TCP on one port.
    async fn server(&mut self, address: &str, handler: Handler) -> SocketAddr {
        self.start(address, handler, true).await
    }

    /// A server whose TCP port is closed.
    async fn udp_server(&mut self, address: &str, handler: Handler) {
        self.start(address, handler, false).await;
    }

    async fn start(&mut self, address: &str, handler: Handler, with_tcp: bool) -> SocketAddr {
        let (udp, tcp) = bind_both(address).await;
        let socket = udp.local_addr().expect("address");
        self.map(address, socket);
        let tcp = with_tcp.then_some(tcp);
        let (log, address) = (self.log.clone(), address.to_owned());
        tokio::spawn(serve(udp, tcp, handler, move |asked| {
            log.lock().expect("log").push((address.clone(), asked));
        }));
        socket
    }

    /// An address with a closed port behind it.
    async fn closed(&mut self, address: &str) {
        let sockets = closed_socket(host_of(address)).await;
        self.map(address, sockets[0].local_addr().expect("address"));
        self.closed.extend(sockets);
    }

    fn resolver(&self) -> Resolver {
        Resolver::new(self.config.clone())
    }

    /// The queries that the server of the address got over UDP, as `<name> <type>`.
    fn questions(&self, address: &str) -> Vec<String> {
        let log = self.log.lock().expect("log");
        log.iter()
            .filter(|(server, asked)| server == address && !asked.tcp)
            .map(|(_, asked)| format!("{} {}", asked.name, asked.rr_type))
            .collect()
    }

    /// How many queries of this type the server got over UDP.
    fn count(&self, address: &str, rr_type: RrType) -> usize {
        let end = format!(" {rr_type}");
        let questions = self.questions(address);
        questions.iter().filter(|text| text.ends_with(&end)).count()
    }

    fn total(&self) -> usize {
        self.log.lock().expect("log").len()
    }

    /// One proof with a new resolver.
    async fn prove(&self, domain: &str) -> DnsProof {
        check(&self.resolver(), domain).await
    }
}

/// One proof. Each result must also pass the second parse of the gateway.
async fn check(resolver: &Resolver, domain: &str) -> DnsProof {
    let proof = prove(resolver, domain, TOKEN).await;
    let request = Request::ProofDns {
        run: None,
        domain: domain.to_owned(),
        token: TOKEN.to_owned(),
    };
    let response = Response::Proof(proof.clone());
    let line = response.to_line().expect("line");
    assert_eq!(parse_response(&request, line.as_bytes()), Ok(response));
    proof
}

/// The outcome of a `resolve_agreed` for the TXT records of a name, with a new resolver: the rcode,
/// the error and the texts. It must also pass the second parse of the gateway.
async fn agreed(world: &World, name: &str) -> (Rcode, Option<ResolveError>, Vec<String>) {
    let resolved = resolve_agreed(&world.resolver(), name, RecordType::Txt).await;
    let request = Request::ResolveAgreed {
        run: None,
        name: name.to_owned(),
        record_type: RecordType::Txt,
    };
    let response = Response::Resolved(resolved.clone());
    let line = response.to_line().expect("line");
    assert_eq!(parse_response(&request, line.as_bytes()), Ok(response));
    let texts = resolved.answers.txt.unwrap_or_default();
    (resolved.rcode, resolved.error, texts)
}

/// The outcome with these texts.
fn texts(texts: &[&str]) -> (Rcode, Option<ResolveError>, Vec<String>) {
    let texts = texts.iter().map(|text| text.to_string()).collect();
    (Rcode::Noerror, None, texts)
}

/// The outcome of a failed request.
fn no_texts(error: Option<ResolveError>) -> (Rcode, Option<ResolveError>, Vec<String>) {
    (Rcode::Servfail, error, Vec::new())
}

/// The local address for a server that stands for this one.
fn host_of(address: &str) -> &'static str {
    if address.contains(':') {
        "::1"
    } else {
        "127.0.0.1"
    }
}

/// A UDP socket whose port refuses the datagrams of every other sender, and that no other socket can
/// take. It is connected to a peer that sends nothing. A socket that is only closed leaves its port to
/// other tests.
async fn closed_socket(host: &str) -> [UdpSocket; 2] {
    let closed = UdpSocket::bind((host, 0)).await.expect("bind");
    let peer = UdpSocket::bind((host, 0)).await.expect("bind");
    let address = peer.local_addr().expect("address");
    closed.connect(address).await.expect("connect");
    [closed, peer]
}

async fn bind_both(address: &str) -> (UdpSocket, TcpListener) {
    let host = host_of(address);
    loop {
        let udp = UdpSocket::bind((host, 0)).await.expect("bind");
        let port = udp.local_addr().expect("address").port();
        // The port can be taken for TCP.
        if let Ok(tcp) = TcpListener::bind((host, port)).await {
            return (udp, tcp);
        }
    }
}

async fn serve(
    udp: UdpSocket,
    tcp: Option<TcpListener>,
    mut handler: Handler,
    log: impl Fn(Asked) + Send + 'static,
) {
    let mut buffer = vec![0; 65_535];
    let mut held = Vec::new();
    let accept = async || match &tcp {
        Some(tcp) => tcp.accept().await.expect("accept").0,
        None => std::future::pending().await,
    };
    loop {
        tokio::select! {
            got = udp.recv_from(&mut buffer) => {
                let (length, from) = got.expect("receive");
                let (query, asked) = read_query(&buffer[..length], false);
                log(asked.clone());
                let bytes = match handler(&asked) {
                    Act::Send(message) => {
                        let bytes = reply(message, &query);
                        if bytes.len() > 1232 {
                            let Act::Send(message) = truncated() else { unreachable!() };
                            reply(message, &query)
                        } else {
                            bytes
                        }
                    }
                    Act::Broken => broken(&query),
                    Act::Silent | Act::CutOff => continue,
                };
                // The resolver can be gone already.
                let _ = udp.send_to(&bytes, from).await;
            }
            mut stream = accept() => {
                let Ok(length) = stream.read_u16().await else { continue };
                let mut bytes = vec![0; length.into()];
                if stream.read_exact(&mut bytes).await.is_err() {
                    continue;
                }
                let (query, asked) = read_query(&bytes, true);
                log(asked.clone());
                let (bytes, length) = match handler(&asked) {
                    Act::Send(message) => {
                        let bytes = reply(message, &query);
                        let length = bytes.len();
                        (bytes, length)
                    }
                    Act::Broken => (broken(&query), 3),
                    Act::CutOff => (broken(&query), 100),
                    Act::Silent => {
                        held.push(stream);
                        continue;
                    }
                };
                let length = u16::try_from(length).expect("length");
                let _ = stream.write_all(&length.to_be_bytes()).await;
                let _ = stream.write_all(&bytes).await;
            }
        }
    }
}

fn reply(mut message: Message, query: &Message) -> Vec<u8> {
    message.metadata.id = query.metadata.id;
    message.queries = query.queries.clone();
    message.to_vec().expect("encode")
}

fn broken(query: &Message) -> Vec<u8> {
    [&query.metadata.id.to_be_bytes()[..], &[0x84]].concat()
}

fn read_query(bytes: &[u8], tcp: bool) -> (Message, Asked) {
    let query = Message::from_vec(bytes).expect("a query");
    let question = &query.queries[0];
    let labels = question.name.iter();
    let labels: Vec<_> = labels.map(String::from_utf8_lossy).collect();
    let asked = Asked {
        name: labels.join(".").to_lowercase(),
        rr_type: question.query_type,
        tcp,
    };
    (query, asked)
}

// ---------------------------------------------------------------------------------------------
// The common zones.

const Z_NS: [&str; 2] = ["ns1.z.test", "ns2.z.test"];
const Z_GLUE: [&str; 2] = ["ns1.z.test A 198.51.100.11", "ns2.z.test A 198.51.100.12"];
const O_NS: [&str; 2] = ["ns1.other.test", "ns2.other.test"];
const O_GLUE: [&str; 2] = [
    "ns1.other.test A 198.51.100.21",
    "ns2.other.test A 198.51.100.22",
];

/// The records of `z.test` on its two servers, and more.
fn z(more: &[&str]) -> Vec<String> {
    let own = ["z.test NS ns1.z.test", "z.test NS ns2.z.test"];
    let all = own.iter().chain(&Z_GLUE).chain(more);
    all.map(|text| text.to_string()).collect()
}

/// The records of `other.test` on its two servers, and more.
fn other(more: &[&str]) -> Vec<String> {
    let own = [
        "other.test NS ns1.other.test",
        "other.test NS ns2.other.test",
    ];
    let all = own.iter().chain(&O_GLUE).chain(more);
    all.map(|text| text.to_string()).collect()
}

/// The proof record at a name.
fn token_at(name: &str) -> String {
    format!("{name} TXT {}", record_value(TOKEN))
}

/// The proof record of `z.test`.
fn z_token() -> String {
    token_at("_seawall-proof.z.test")
}

/// A world with `z.test` and `other.test`, each on two servers. The test adds the servers.
async fn two_zones() -> World {
    World::new(&[("z.test", &Z_NS, &Z_GLUE), ("other.test", &O_NS, &O_GLUE)]).await
}

/// The entries as `<name> <address or -> <answer>`.
fn list(entries: &[ServerAnswer]) -> Vec<String> {
    let text = |entry: &ServerAnswer| {
        let address = entry.address.map_or("-".to_owned(), |ip| ip.to_string());
        let answer = serde_json::to_value(entry.answer).expect("answer");
        let answer = answer.as_str().expect("text");
        format!("{} {address} {answer}", entry.name)
    };
    entries.iter().map(text).collect()
}

/// The entries of the CNAME target.
fn target(proof: &DnsProof) -> (&str, Vec<String>) {
    let cname = proof.cname.as_ref().expect("a target");
    (&cname.name, list(&cname.servers))
}

/// The two servers of `z.test` with these answers.
fn both(first: &str, second: &str) -> [String; 2] {
    [
        format!("ns1.z.test {Z1} {first}"),
        format!("ns2.z.test {Z2} {second}"),
    ]
}

#[track_caller]
fn assert_proved(proof: &DnsProof) {
    assert_eq!(proof.error, None, "{proof:?}");
    assert_eq!(without_token(proof), [""; 0]);
    assert!(proved(proof), "{proof:?}");
}

/// Asserts a complete search whose proof fails by these servers.
#[track_caller]
fn assert_failed_by(proof: &DnsProof, names: &[&str]) {
    assert_eq!(proof.error, None, "{proof:?}");
    assert_eq!(without_token(proof), names, "{proof:?}");
    assert!(!proved(proof), "{proof:?}");
}

/// Asserts a proof with an error and these entries.
#[track_caller]
fn assert_error<S: AsRef<str>>(proof: &DnsProof, error: ProofError, servers: &[S]) {
    let servers: Vec<&str> = servers.iter().map(AsRef::as_ref).collect();
    assert_eq!(proof.error, Some(error), "{proof:?}");
    assert_eq!(list(&proof.servers), servers);
    assert!(!proved(proof));
}

// ---------------------------------------------------------------------------------------------
// The answers of the servers.

#[tokio::test]
async fn every_server_holds_the_token() {
    let mut world = two_zones().await;
    // Only the first server has an IPv6 address.
    let ipv6 = format!("ns1.z.test AAAA {Z6}");
    let records = z(&[&ipv6, &z_token()]);
    for address in [Z1, Z2, Z6] {
        world.server(address, serves(&records)).await;
    }
    let resolver = world.resolver();
    for round in 1..=2 {
        let proof = check(&resolver, "z.test").await;
        assert_eq!(
            list(&proof.servers),
            [
                format!("ns1.z.test {Z1} token"),
                format!("ns1.z.test {Z6} token"),
                format!("ns2.z.test {Z2} token"),
            ]
        );
        assert_eq!(proof.cname, None);
        assert_proved(&proof);
        // No answer is kept.
        for address in [Z1, Z2, Z6] {
            assert_eq!(world.count(address, RrType::TXT), round);
        }
    }
}

#[tokio::test]
async fn one_server_without_the_token_fails_the_proof() {
    let other_token = format!(
        "_seawall-proof.z.test TXT {}",
        record_value(&"0".repeat(64))
    );
    for (records, expected) in [
        // Another type at the name, another token, and no such name.
        (z(&["_seawall-proof.z.test A 192.0.2.1"]), "none"),
        (z(&[&other_token]), "other"),
        (z(&[]), "none"),
    ] {
        let mut world = two_zones().await;
        world.server(Z1, serves(&z(&[&z_token()]))).await;
        world.server(Z2, serves(&records)).await;
        let proof = world.prove("z.test").await;
        assert_eq!(list(&proof.servers), both("token", expected));
        assert_failed_by(&proof, &["ns2.z.test"]);
    }
}

#[tokio::test]
async fn a_server_without_a_reply_fails_the_proof() {
    for case in ["silent", "closed"] {
        let mut world = two_zones().await;
        world.times(500, 20_000);
        world.server(Z1, serves(&z(&[&z_token()]))).await;
        match case {
            "silent" => {
                world.server(Z2, silent()).await;
            }
            _ => world.closed(Z2).await,
        }
        let proof = world.prove("z.test").await;
        assert_eq!(list(&proof.servers), both("token", "no_answer"), "{case}");
        assert_failed_by(&proof, &["ns2.z.test"]);
    }
}

#[tokio::test]
async fn a_reserved_address_and_a_name_without_an_address_fail_the_proof() {
    const RESERVED: &str = "100.64.0.1";
    let mut world = World::new(&[("z.test", &["ns1.z.test"], &Z_GLUE[..1])]).await;
    let token = z_token();
    let records = [
        "z.test NS ns1.z.test",
        "z.test NS ns2.z.test",
        "z.test NS ns3.z.test",
        Z_GLUE[0],
        "ns2.z.test A 100.64.0.1",
        &token,
    ];
    world.server(Z1, serves(&records)).await;
    world.server(RESERVED, serves(&records)).await;
    let proof = world.prove("z.test").await;
    assert_eq!(
        list(&proof.servers),
        [
            format!("ns1.z.test {Z1} token"),
            format!("ns2.z.test {RESERVED} no_answer"),
            "ns3.z.test - no_answer".to_owned(),
        ]
    );
    assert_failed_by(&proof, &["ns2.z.test", "ns3.z.test"]);
    assert_eq!(world.questions(RESERVED), [""; 0]);
}

#[tokio::test]
async fn a_silent_address_does_not_fail_a_server_with_a_good_one() {
    for (act, expected) in [(Act::Silent, "no_answer"), (refused(), "none")] {
        let mut world = World::new(&[("z.test", &["ns1.z.test"], &Z_GLUE[..1])]).await;
        world.times(500, 20_000);
        let (ipv6, token) = (format!("ns1.z.test AAAA {Z6}"), z_token());
        let records = ["z.test NS ns1.z.test", Z_GLUE[0], &ipv6, &token];
        world.server(Z1, serves(&records)).await;
        world.server(Z6, Box::new(move |_| act.clone())).await;
        let proof = world.prove("z.test").await;
        assert_eq!(
            list(&proof.servers),
            [
                format!("ns1.z.test {Z1} token"),
                format!("ns1.z.test {Z6} {expected}"),
            ]
        );
        match expected {
            "no_answer" => assert_proved(&proof),
            _ => assert_failed_by(&proof, &["ns1.z.test"]),
        }
    }
}

/// A world with `z.test` on `ns.other.test`, whose addresses the server O1 gives, except those of
/// one family. The glue leads to the server of `z.test` without them.
async fn failed_family(family: RrType, act: Act) -> World {
    let (known, glue) = if family == RrType::A {
        (Z6, format!("ns.other.test AAAA {Z6}"))
    } else {
        (Z1, format!("ns.other.test A {Z1}"))
    };
    let mut world = World::new(&[
        ("z.test", &["ns.other.test"], &[&glue]),
        ("other.test", &["ns1.other.test"], &O_GLUE[..1]),
    ])
    .await;
    world.times(500, 20_000);
    let records = ["z.test NS ns.other.test", &z_token()];
    world.server(known, serves(&records)).await;
    let (ipv4, ipv6) = (
        format!("ns.other.test A {Z1}"),
        format!("ns.other.test AAAA {Z6}"),
    );
    let records = ["other.test NS ns1.other.test", O_GLUE[0], &ipv4, &ipv6];
    world
        .server(O1, serves_but(&records, on(family, act)))
        .await;
    world
}

#[tokio::test]
async fn a_failed_address_lookup_fails_the_server() {
    let servfail = || Act::Send(code(ResponseCode::ServFail));
    for (family, act, known) in [
        (RrType::AAAA, servfail(), Z1),
        (RrType::AAAA, Act::Broken, Z1),
        (RrType::AAAA, Act::Silent, Z1),
        (RrType::A, servfail(), Z6),
        (RrType::A, Act::Broken, Z6),
    ] {
        let world = failed_family(family, act).await;
        let proof = world.prove("z.test").await;
        assert_eq!(
            list(&proof.servers),
            [
                format!("ns.other.test {known} token"),
                "ns.other.test - none".to_owned(),
            ]
        );
        assert_failed_by(&proof, &["ns.other.test"]);
    }

    // A server that gave no reply is not asked for the second family.
    let world = failed_family(RrType::A, Act::Silent).await;
    let proof = world.prove("z.test").await;
    assert_eq!(list(&proof.servers), ["ns.other.test - none"]);
    assert_failed_by(&proof, &["ns.other.test"]);
    assert_eq!(world.count(O1, RrType::AAAA), 0);
}

#[tokio::test]
async fn a_reply_that_cannot_be_trusted_is_no_token() {
    let mut not_authoritative = answer(&[z_token()]);
    not_authoritative.metadata.authoritative = false;
    let mut no_name = answer(&[z_token()]);
    no_name.metadata.response_code = ResponseCode::NXDomain;
    for act in [
        Act::Send(code(ResponseCode::ServFail)),
        refused(),
        Act::Send(no_name),
        Act::Send(not_authoritative),
        referral(
            &["_seawall-proof.z.test NS ns1.z.test"],
            &["ns1.z.test A 198.51.100.11"],
        ),
        Act::Broken,
        Act::Send(answer(&[token_at("_seawall-proof.w.test")])),
        Act::Send(answer(&[token_at("w.z.test")])),
        truncated(),
    ] {
        let mut world = two_zones().await;
        world.server(Z1, serves(&z(&[&z_token()]))).await;
        let handler = serves_but(&z(&[&z_token()]), on(RrType::TXT, act));
        world.server(Z2, handler).await;
        let proof = world.prove("z.test").await;
        assert_eq!(list(&proof.servers), both("token", "none"));
        assert_failed_by(&proof, &["ns2.z.test"]);
    }
}

/// A server whose reply to the TXT question is truncated over UDP, and `act` over TCP.
fn over_tcp<S: AsRef<str>>(records: &[S], act: Act) -> Handler {
    serves_but(records, move |asked| {
        let act = if asked.tcp { act.clone() } else { truncated() };
        (asked.rr_type == RrType::TXT).then_some(act)
    })
}

#[tokio::test]
async fn a_truncated_reply_counts_only_when_it_is_whole_over_tcp() {
    let mut world = two_zones().await;
    for address in [Z1, Z2] {
        let whole = Act::Send(answer(&[z_token()]));
        world.server(address, over_tcp(&z(&[]), whole)).await;
    }
    assert_proved(&world.prove("z.test").await);

    for case in ["closed", "silent", "cut off"] {
        // The good second address does not hide the first one.
        let glue = [Z_GLUE[0], "ns1.z.test A 198.51.100.13"];
        let mut world = World::new(&[("z.test", &["ns1.z.test"], &glue)]).await;
        world.times(500, 20_000);
        let token = z_token();
        let records = ["z.test NS ns1.z.test", glue[0], glue[1], &token];
        world.server(Z3, serves(&records)).await;
        match case {
            "closed" => world.udp_server(Z1, over_tcp(&records, Act::Silent)).await,
            "silent" => {
                world.server(Z1, over_tcp(&records, Act::Silent)).await;
            }
            _ => {
                world.server(Z1, over_tcp(&records, Act::CutOff)).await;
            }
        }
        let proof = world.prove("z.test").await;
        let expected = [
            format!("ns1.z.test {Z1} none"),
            format!("ns1.z.test {Z3} token"),
        ];
        assert_eq!(list(&proof.servers), expected, "{case}");
        assert_failed_by(&proof, &["ns1.z.test"]);
        let timeout = no_texts(Some(ResolveError::Timeout));
        let outcome = agreed(&world, "_seawall-proof.z.test").await;
        assert_eq!(outcome, timeout, "{case}");

        // For `resolve`, the same server gives no reply.
        let mut world = World::new(&[("z.test", &["ns1.z.test"], &Z_GLUE[..1])]).await;
        world.times(500, 20_000);
        let act = match case {
            "cut off" => Act::CutOff,
            _ => Act::Silent,
        };
        let handler = over_tcp(&records, act);
        match case {
            "closed" => world.udp_server(Z1, handler).await,
            _ => {
                world.server(Z1, handler).await;
            }
        }
        let resolver = world.resolver();
        let resolved = resolver
            .resolve("_seawall-proof.z.test", &[RecordType::Txt])
            .await;
        assert_eq!(
            (resolved.rcode, resolved.error),
            (Rcode::Servfail, Some(ResolveError::Timeout)),
            "{case}"
        );
    }
}

#[tokio::test]
async fn only_the_whole_value_counts() {
    let value = record_value(TOKEN);
    let (front, back) = value.split_at(20);
    let long = format!("{value}{}", "|x".repeat(4096));
    for (values, expected) in [
        (vec!["v=spf1 -all".to_owned(), value.clone()], "token"),
        (vec![format!("{front}|{back}")], "token"),
        (vec![value.to_uppercase()], "other"),
        (vec![format!("x{value}")], "other"),
        (vec![format!("{value}x")], "other"),
        (vec![format!("{value} ")], "other"),
        (vec![format!(" {value}")], "other"),
        (vec![TOKEN.to_owned()], "other"),
        (vec![long], "other"),
    ] {
        let mut world = two_zones().await;
        let txt = |value: &String| format!("_seawall-proof.z.test TXT {value}");
        let mut records = z(&[]);
        records.extend(values.iter().map(txt));
        for address in [Z1, Z2] {
            world.server(address, serves(&records)).await;
        }
        let proof = world.prove("z.test").await;
        assert_eq!(list(&proof.servers), both(expected, expected));
        assert_eq!(proved(&proof), expected == "token");
    }
}

// ---------------------------------------------------------------------------------------------
// The CNAME step.

const LINK: &str = "_seawall-proof.z.test CNAME t.other.test";

/// A world where both servers of `z.test` have the first records, and those of `other.test` the
/// second and the third.
async fn linked(own: &[&str], first: &[&str], second: &[&str]) -> World {
    let mut world = two_zones().await;
    for address in [Z1, Z2] {
        world.server(address, serves(&z(own))).await;
    }
    world.server(O1, serves(&other(first))).await;
    world.server(O2, serves(&other(second))).await;
    world
}

#[tokio::test]
async fn a_cname_is_followed_once() {
    let token = token_at("t.other.test");
    let world = linked(&[LINK], &[&token], &[&token]).await;
    let proof = world.prove("z.test").await;
    assert_eq!(list(&proof.servers), both("cname", "cname"));
    let expected = [
        format!("ns1.other.test {O1} token"),
        format!("ns2.other.test {O2} token"),
    ];
    assert_eq!(target(&proof), ("t.other.test", expected.to_vec()));
    assert_proved(&proof);

    // The code of a reply with a CNAME speaks of the target, so NXDOMAIN does not undo the link.
    let mut world = linked(&[LINK], &[&token], &[&token]).await;
    let mut no_name = answer(&[LINK]);
    no_name.metadata.response_code = ResponseCode::NXDomain;
    let handler = serves_but(&z(&[]), on(RrType::TXT, Act::Send(no_name)));
    world.server(Z2, handler).await;
    let proof = world.prove("z.test").await;
    assert_eq!(list(&proof.servers), both("cname", "cname"));
    assert_eq!(target(&proof), ("t.other.test", expected.to_vec()));
    assert_proved(&proof);

    // One server of the target without the token.
    let world = linked(&[LINK], &[&token], &[]).await;
    let proof = world.prove("z.test").await;
    assert_eq!(list(&proof.servers), both("cname", "cname"));
    assert_failed_by(&proof, &["ns2.other.test"]);
}

#[tokio::test]
async fn the_target_can_lie_in_the_same_zone() {
    let token = token_at("t.z.test");
    let link = "_seawall-proof.z.test CNAME t.z.test";
    let world = linked(&[link, &token], &[], &[]).await;
    let proof = world.prove("z.test").await;
    assert_eq!(list(&proof.servers), both("cname", "cname"));
    assert_eq!(target(&proof).1, both("token", "token"));
    assert_proved(&proof);
    // The addresses of the servers were looked up once.
    let lookups = [world.questions(Z1), world.questions(Z2)].concat();
    let own = lookups.iter().filter(|text| *text == "ns1.z.test A");
    assert_eq!(own.count(), 1);

    // The first server adds the record of the target to its reply. That is no answer of the second.
    let mut world = two_zones().await;
    let whole = answer(&[link, &token]);
    let handler = serves_but(&z(&[&token]), move |asked| {
        (asked.name == "_seawall-proof.z.test").then(|| Act::Send(whole.clone()))
    });
    world.server(Z1, handler).await;
    world.server(Z2, serves(&z(&[link]))).await;
    let proof = world.prove("z.test").await;
    assert_eq!(list(&proof.servers), both("cname", "cname"));
    assert_eq!(target(&proof).1, both("token", "none"));
    assert_failed_by(&proof, &["ns2.z.test"]);
}

#[tokio::test]
async fn a_second_cname_and_a_loop_are_refused() {
    let next = "t.other.test CNAME u.other.test";
    let token = token_at("u.other.test");
    let back = "t.other.test CNAME _seawall-proof.z.test";
    for records in [&[next, &token][..], &[back]] {
        let world = linked(&[LINK], records, records).await;
        let proof = world.prove("z.test").await;
        let expected = [
            format!("ns1.other.test {O1} none"),
            format!("ns2.other.test {O2} none"),
        ];
        assert_eq!(target(&proof).1, expected);
        assert_failed_by(&proof, &["ns1.other.test", "ns2.other.test"]);
    }

    let link = "_seawall-proof.z.test CNAME _seawall-proof.z.test";
    let world = linked(&[link], &[], &[]).await;
    let proof = world.prove("z.test").await;
    assert_eq!(list(&proof.servers), both("none", "none"));
    assert_eq!(proof.cname, None);
    assert_failed_by(&proof, &Z_NS);
}

#[tokio::test]
async fn a_target_that_leads_nowhere_is_no_proof() {
    // Two servers with two targets: the first one counts.
    let token = token_at("t.other.test");
    let mut world = linked(&[LINK], &[&token], &[&token]).await;
    let second = "_seawall-proof.z.test CNAME u.other.test";
    world.server(Z2, serves(&z(&[second]))).await;
    let proof = world.prove("z.test").await;
    assert_eq!(list(&proof.servers), both("cname", "other"));
    assert_failed_by(&proof, &["ns2.z.test"]);

    // No zone holds the target.
    let world = linked(&["_seawall-proof.z.test CNAME t.nope"], &[], &[]).await;
    let proof = world.prove("z.test").await;
    assert_eq!(target(&proof), ("t.nope", Vec::new()));
    assert_failed_by(&proof, &[]);

    // The messages have no form for the target.
    for name in [".", "t!.other.test"] {
        let link = format!("_seawall-proof.z.test CNAME {name}");
        let world = linked(&[&link], &[], &[]).await;
        let proof = world.prove("z.test").await;
        assert_eq!(list(&proof.servers), both("none", "none"));
        assert_eq!(proof.cname, None);
        assert_failed_by(&proof, &Z_NS);
    }
}

#[tokio::test]
async fn a_record_and_a_cname_beside_each_other_count() {
    let token = token_at("t.other.test");
    let mut world = linked(&[LINK], &[&token], &[&token]).await;
    world.server(Z1, serves(&z(&[&z_token()]))).await;
    let proof = world.prove("z.test").await;
    assert_eq!(list(&proof.servers), both("token", "cname"));
    assert_proved(&proof);
}

// ---------------------------------------------------------------------------------------------
// The records on which all servers agree.

#[tokio::test]
async fn the_servers_must_agree() {
    /// A reply with these TXT records of `z.test`.
    fn has(texts: &[&str]) -> Act {
        let records: Vec<String> = texts.iter().map(|t| format!("z.test TXT {t}")).collect();
        Act::Send(answer(&records))
    }
    let many: Vec<String> = (0..64).map(|n| format!("t{n}")).collect();
    let many_and = |last| {
        let mut texts: Vec<&str> = many.iter().map(String::as_str).collect();
        texts.push(last);
        has(&texts)
    };
    let no_name = || Act::Send(code(ResponseCode::NXDomain));
    let beside_another = || Act::Send(answer(&["other.z.test TXT a", "z.test TXT a"]));
    let disagree = || no_texts(Some(ResolveError::Disagree));
    // What the servers reply to the TXT question. Z1 and Z6 are the addresses of the first one.
    let cases = [
        (
            "another record",
            vec![(Z1, has(&["a", "b"])), (Z2, has(&["a", "c"]))],
            disagree(),
        ),
        (
            "another order, and a repeat",
            vec![(Z1, has(&["a", "b", "a"])), (Z2, has(&["b", "a"]))],
            texts(&["a", "b"]),
        ),
        (
            "two records with one text in other strings",
            vec![(Z1, has(&["ab", "a|b"])), (Z2, has(&["a|b", "ab"]))],
            texts(&["ab", "ab"]),
        ),
        (
            "only one of two records with one text",
            vec![(Z1, has(&["ab", "a|b"])), (Z2, has(&["ab"]))],
            disagree(),
        ),
        (
            "one record in other strings",
            vec![(Z1, has(&["ab"])), (Z2, has(&["a|b"]))],
            texts(&["ab"]),
        ),
        (
            "no record",
            vec![(Z1, has(&["a"])), (Z2, has(&[]))],
            disagree(),
        ),
        (
            "no record and no name",
            vec![(Z1, has(&[])), (Z2, no_name())],
            disagree(),
        ),
        (
            "no name on both",
            vec![(Z1, no_name()), (Z2, no_name())],
            (Rcode::Nxdomain, None, Vec::new()),
        ),
        (
            "the text of another name first",
            vec![(Z1, beside_another()), (Z2, beside_another())],
            texts(&["a"]),
        ),
        (
            "another record after the 64th",
            vec![(Z1, many_and("x")), (Z2, many_and("y"))],
            disagree(),
        ),
        (
            "refused",
            vec![(Z1, has(&["a"])), (Z2, refused())],
            no_texts(None),
        ),
        (
            "silent",
            vec![(Z1, has(&["a"])), (Z2, Act::Silent)],
            no_texts(Some(ResolveError::Timeout)),
        ),
        (
            "broken",
            vec![(Z1, has(&["a"])), (Z2, Act::Broken)],
            no_texts(Some(ResolveError::Malformed)),
        ),
        (
            "another record on the second address",
            vec![(Z1, has(&["a"])), (Z6, has(&["b"]))],
            disagree(),
        ),
        (
            "a silent second address",
            vec![(Z1, has(&["a"])), (Z6, Act::Silent)],
            texts(&["a"]),
        ),
        (
            "another record, and a third server that refuses",
            vec![(Z1, has(&["a"])), (Z2, has(&["b"])), (Z3, refused())],
            disagree(),
        ),
    ];
    for (case, servers, expected) in cases {
        let mut world = World::new(&[("z.test", &["ns1.z.test"], &Z_GLUE[..1])]).await;
        world.times(500, 20_000);
        let records: Vec<String> = servers
            .iter()
            .flat_map(|(address, _)| {
                let (ns, family) = match *address {
                    Z1 => ("ns1.z.test", "A"),
                    Z6 => ("ns1.z.test", "AAAA"),
                    Z2 => ("ns2.z.test", "A"),
                    _ => ("ns3.z.test", "A"),
                };
                [
                    format!("z.test NS {ns}"),
                    format!("{ns} {family} {address}"),
                ]
            })
            .collect();
        for (address, act) in servers {
            let handler = serves_but(&records, on(RrType::TXT, act));
            world.server(address, handler).await;
        }
        assert_eq!(agreed(&world, "z.test").await, expected, "{case}");
    }

    // The servers agree, but the zone names none of its own, so it can have more.
    let mut world = two_zones().await;
    for address in [Z1, Z2] {
        let records = [Z_GLUE[0], Z_GLUE[1], "z.test TXT a"];
        world.server(address, serves(&records)).await;
    }
    assert_eq!(agreed(&world, "z.test").await, no_texts(None));

    // The one known address replies, and the server can have another one.
    let servfail = Act::Send(code(ResponseCode::ServFail));
    let world = failed_family(RrType::AAAA, servfail).await;
    assert_eq!(agreed(&world, "z.test").await, no_texts(None));
}

#[tokio::test]
async fn an_alias_needs_all_servers_of_its_target() {
    let link = "www.z.test CNAME t.other.test";
    let disagree = || no_texts(Some(ResolveError::Disagree));
    for (second, expected) in [
        ("t.other.test TXT a", texts(&["a"])),
        ("t.other.test TXT b", disagree()),
    ] {
        let world = linked(&[link], &["t.other.test TXT a"], &[second]).await;
        assert_eq!(agreed(&world, "www.z.test").await, expected, "{second}");
    }

    // An alias on one server, and the record of its target on the other.
    let target = ["t.other.test TXT a"];
    let mut world = linked(&[link], &target, &target).await;
    world.server(Z2, serves(&z(&["www.z.test TXT a"]))).await;
    assert_eq!(agreed(&world, "www.z.test").await, disagree());

    // Nine links in one zone, one in each reply. The limit of 8 counts over all steps.
    let mut world = World::new(&[("z.test", &["ns1.z.test"], &Z_GLUE[..1])]).await;
    let links = (0..9).map(|n| format!("l{n}.z.test CNAME l{}.z.test", n + 1));
    let mut records: Vec<String> = links.collect();
    records.extend(["z.test NS ns1.z.test", Z_GLUE[0], "l9.z.test TXT a"].map(str::to_owned));
    world.server(Z1, serves(&records)).await;
    let limit = no_texts(Some(ResolveError::Limit));
    assert_eq!(agreed(&world, "l0.z.test").await, limit);
}

// ---------------------------------------------------------------------------------------------
// Which servers are asked.

#[tokio::test]
async fn a_name_inside_a_zone_has_the_servers_of_the_zone() {
    let mut world = two_zones().await;
    let token = token_at("_seawall-proof.a.sub.z.test");
    let records = z(&[&token, "alias.z.test CNAME www.other.test"]);
    for address in [Z1, Z2] {
        world.server(address, serves(&records)).await;
    }
    let proof = world.prove("a.sub.z.test").await;
    assert_eq!(list(&proof.servers), both("token", "token"));
    assert_proved(&proof);

    // An alias and a missing name are in the zone too.
    for domain in ["alias.z.test", "missing.z.test"] {
        let proof = world.prove(domain).await;
        assert_eq!(list(&proof.servers), both("none", "none"), "{domain}");
        assert_failed_by(&proof, &Z_NS);
    }

    // No zone below the root holds this name.
    let proof = world.prove("x.nope").await;
    assert_eq!(list(&proof.servers), [""; 0]);
    assert_failed_by(&proof, &[]);
}

#[tokio::test]
async fn a_child_zone_on_the_servers_of_its_parent_is_found() {
    let mut world = two_zones().await;
    let token = token_at("_seawall-proof.c.z.test");
    let child = [
        "c.z.test NS ns1.z.test",
        "c.z.test NS ns3.z.test",
        "ns3.z.test A 198.51.100.13",
    ];
    for address in [Z1, Z2] {
        let records = z(&[&child[..], &[token.as_str()]].concat());
        world.server(address, serves(&records)).await;
    }
    world.server(Z3, serves(&child)).await;
    let proof = world.prove("c.z.test").await;
    assert_eq!(
        list(&proof.servers),
        [
            format!("ns1.z.test {Z1} token"),
            format!("ns3.z.test {Z3} none"),
        ]
    );
    assert_failed_by(&proof, &["ns3.z.test"]);
    assert_eq!(world.count(Z2, RrType::TXT), 0);
}

#[tokio::test]
async fn servers_of_the_zone_and_of_the_delegation_both_count() {
    // The delegation names 1 and 3, and the zone names 1 and 2. Names repeat, also in another case.
    let ns = ["ns1.z.test", "NS1.z.test", "ns3.z.test"];
    let glue = [Z_GLUE[0], "ns3.z.test A 198.51.100.13"];
    let mut world = World::new(&[("z.test", &ns, &glue)]).await;
    let token = z_token();
    let more = [
        "z.test NS Ns1.Z.test",
        "ns1.z.test A 198.51.100.11",
        glue[1],
        &token,
    ];
    for address in [Z1, Z2, Z3] {
        world.server(address, serves(&z(&more))).await;
    }
    let proof = world.prove("z.test").await;
    let mut expected = both("token", "token").to_vec();
    expected.push(format!("ns3.z.test {Z3} token"));
    assert_eq!(list(&proof.servers), expected);
    assert_proved(&proof);
}

/// A world with `z.test` and `t.test` on the servers of `other.test`: `z.test` on the first and
/// `t.test` on the second. The NS question for a zone gets the reply of its list.
async fn failed_question(own: Option<(&'static str, Act)>, of_target: Option<Act>) -> World {
    let mut world = World::new(&[
        ("z.test", &["ns1.other.test"], &O_GLUE[..1]),
        ("t.test", &["ns2.other.test"], &O_GLUE[1..]),
        (
            "other.test",
            &["a.other.test"],
            &["a.other.test A 198.51.100.13"],
        ),
    ])
    .await;
    world.times(500, 20_000);
    world
        .server(Z3, serves(&other(&["a.other.test A 198.51.100.13"])))
        .await;
    let link = "_seawall-proof.link.z.test CNAME t.test";
    let sub = token_at("_seawall-proof.sub.z.test");
    let records = ["z.test NS ns1.other.test", &z_token(), link, &sub];
    let handler = serves_but(&records, move |asked| {
        let (zone, act) = own.as_ref()?;
        (asked.rr_type == RrType::NS && asked.name == *zone).then(|| act.clone())
    });
    world.server(O1, handler).await;
    let records = ["t.test NS ns2.other.test", &token_at("t.test")];
    let handler = serves_but(&records, move |asked| {
        let act = of_target.as_ref()?;
        (asked.rr_type == RrType::NS).then(|| act.clone())
    });
    world.server(O2, handler).await;
    world
}

#[tokio::test]
async fn a_failed_question_for_the_servers_is_never_a_proof() {
    let own = [format!("ns1.other.test {O1} token")];
    let link = [format!("ns1.other.test {O1} cname")];
    let of_target = vec![format!("ns2.other.test {O2} token")];
    for (act, error) in [
        (Act::Silent, ProofError::Timeout),
        (Act::Broken, ProofError::Malformed),
        (refused(), ProofError::Servfail),
    ] {
        // Every listed server gives the token, but the zone can have more servers.
        let world = failed_question(Some(("z.test", act.clone())), None).await;
        let proof = world.prove("z.test").await;
        assert_error(&proof, error, &own);
        assert_eq!(without_token(&proof), [""; 0]);

        // The question for the parent name: the zone of the name is unknown.
        let proof = world.prove("sub.z.test").await;
        assert_error(&proof, error, &[""; 0]);

        let world = failed_question(None, Some(act)).await;
        let proof = world.prove("link.z.test").await;
        assert_error(&proof, error, &link);
        assert_eq!(target(&proof), ("t.test", of_target.clone()));
        assert_eq!(without_token(&proof), [""; 0]);
    }
    let world = failed_question(None, None).await;
    assert_proved(&world.prove("z.test").await);
    assert_proved(&world.prove("sub.z.test").await);
    assert_proved(&world.prove("link.z.test").await);
}

#[tokio::test]
async fn a_zone_that_lists_no_servers_of_its_own_is_never_a_proof() {
    // Its servers give the token, and an empty answer to the NS question.
    let (own, sub) = (z_token(), token_at("_seawall-proof.sub.z.test"));
    let link = "_seawall-proof.link.z.test CNAME t.other.test";
    let without_ns = [Z_GLUE[0], Z_GLUE[1], &own, &sub];
    let mut world = two_zones().await;
    for address in [Z1, Z2] {
        world.server(address, serves(&without_ns)).await;
    }
    for domain in ["z.test", "sub.z.test"] {
        let proof = world.prove(domain).await;
        // The servers of the delegation are asked all the same.
        assert_error(&proof, ProofError::Servfail, &both("token", "token"));
        assert_eq!(without_token(&proof), [""; 0]);
    }

    // The same for the zone of the CNAME target.
    let mut world = two_zones().await;
    for address in [Z1, Z2] {
        world.server(address, serves(&z(&[link]))).await;
    }
    let of_target = [O_GLUE[0], O_GLUE[1], &token_at("t.other.test")];
    for address in [O1, O2] {
        world.server(address, serves(&of_target)).await;
    }
    let proof = world.prove("link.z.test").await;
    assert_error(&proof, ProofError::Servfail, &both("cname", "cname"));
    let expected = [
        format!("ns1.other.test {O1} token"),
        format!("ns2.other.test {O2} token"),
    ];
    assert_eq!(target(&proof), ("t.other.test", expected.to_vec()));
}

#[tokio::test]
async fn the_first_error_stays() {
    let mut world = World::new(&[
        ("z.test", &["ns1.other.test"], &O_GLUE[..1]),
        ("t.test", &["ns2.other.test"], &O_GLUE[1..]),
        (
            "other.test",
            &["a.other.test"],
            &["a.other.test A 198.51.100.13"],
        ),
    ])
    .await;
    world
        .server(Z3, serves(&other(&["a.other.test A 198.51.100.13"])))
        .await;
    let records = ["_seawall-proof.z.test CNAME p.t.test"];
    let handler = serves_but(&records, on(RrType::NS, refused()));
    world.server(O1, handler).await;
    let records = [token_at("p.t.test")];
    let handler = serves_but(&records, on(RrType::NS, Act::Broken));
    world.server(O2, handler).await;
    let proof = world.prove("z.test").await;
    let own = [format!("ns1.other.test {O1} cname")];
    assert_error(&proof, ProofError::Servfail, &own);
    // The name of the target is below the zone cut, so its zone stays unknown.
    assert_eq!(target(&proof), ("p.t.test", Vec::new()));
}

#[tokio::test]
async fn a_name_of_another_form_is_malformed() {
    let world = World::new(&[]).await;
    let resolver = world.resolver();
    let long = [
        "a".repeat(63),
        "a".repeat(63),
        "a".repeat(63),
        "a".repeat(47),
    ]
    .join(".");
    assert_eq!(long.len(), 239);
    for (domain, token) in [
        ("Z.test", TOKEN),
        ("z.test.", TOKEN),
        ("", TOKEN),
        (long.as_str(), TOKEN),
        ("z.test", "ab"),
    ] {
        let proof = prove(&resolver, domain, token).await;
        assert_error(&proof, ProofError::Malformed, &[""; 0]);
    }
    assert_eq!(world.total(), 0);

    // The delegation names a server that the messages have no form for. The others are asked.
    let ns = ["ns1.z.test", "ns!.z.test"];
    let mut world = World::new(&[("z.test", &ns, &Z_GLUE[..1])]).await;
    let token = z_token();
    let records = ["z.test NS ns1.z.test", Z_GLUE[0], &token];
    world.server(Z1, serves(&records)).await;
    let proof = world.prove("z.test").await;
    let own = [format!("ns1.z.test {Z1} token")];
    assert_error(&proof, ProofError::Malformed, &own);
}

// ---------------------------------------------------------------------------------------------
// Limits and time.

/// The records of a zone with one server name of `count` addresses, `203.0.<net>.<n>`.
fn addresses(zone: &str, net: u8, count: usize) -> Vec<String> {
    let mut records = vec![format!("{zone} NS ns1.{zone}")];
    records.extend((1..=count).map(|n| format!("ns1.{zone} A 203.0.{net}.{n}")));
    records
}

/// Starts one server with the records for all their A records.
async fn at_all(world: &mut World, records: &[String], handler: Handler) {
    let mut addresses = records
        .iter()
        .filter_map(|text| text.split_once(" A ").map(|(_, address)| address));
    let first = addresses.next().expect("an address");
    let socket = world.server(first, handler).await;
    for address in addresses {
        world.map(address, socket);
    }
}

#[tokio::test]
async fn at_most_32_addresses_are_asked() {
    for (own, more, passes) in [
        (32, 0, true),
        (33, 0, false),
        (20, 12, true),
        (20, 13, false),
    ] {
        let glue = ["ns1.z.test A 203.0.113.1", "ns1.t.test A 203.0.113.101"];
        let mut world = World::new(&[
            ("z.test", &["ns1.z.test"], &glue[..1]),
            ("t.test", &["ns1.t.test"], &glue[1..]),
        ])
        .await;
        let mut records = addresses("z.test", 113, own);
        records.push(if more == 0 {
            z_token()
        } else {
            "_seawall-proof.z.test CNAME p.t.test".to_owned()
        });
        let handler = serves(&records);
        at_all(&mut world, &records, handler).await;
        let mut records = vec!["t.test NS ns1.t.test".to_owned(), token_at("p.t.test")];
        records.extend((101..101 + more.max(1)).map(|n| format!("ns1.t.test A 203.0.113.{n}")));
        let handler = serves(&records);
        at_all(&mut world, &records, handler).await;

        let proof = world.prove("z.test").await;
        let of_target = proof.cname.as_ref().map(|cname| cname.servers.len());
        let agreed = agreed(&world, "_seawall-proof.z.test").await;
        if passes {
            assert_eq!(agreed, texts(&[&record_value(TOKEN)]));
            assert_proved(&proof);
            assert_eq!(proof.servers.len(), own);
            assert_eq!(of_target, (more > 0).then_some(more));
        } else {
            assert_eq!(agreed, no_texts(Some(ResolveError::Limit)));
            assert_eq!(proof.error, Some(ProofError::Limit));
            assert!(!proved(&proof));
            let first = if more > 0 { own } else { 0 };
            assert_eq!(proof.servers.len(), first);
            assert_eq!(of_target, (more > 0).then_some(0));
        }
    }
}

/// The records of a zone with `count` server names of one address each.
fn many_names(zone: &str, address: &str, count: usize) -> Vec<String> {
    let name = |n| {
        let ns = format!("ns{n}.{zone}");
        [format!("{zone} NS {ns}"), format!("{ns} A {address}")]
    };
    (0..count).flat_map(name).collect()
}

#[tokio::test]
async fn the_search_sends_64_queries_at_most() {
    // One query to the root server, one for the NS records and two for each name.
    for (count, passes) in [(31, true), (32, false)] {
        let glue = ["ns0.z.test A 198.51.100.11"];
        let mut world = World::new(&[("z.test", &["ns0.z.test"], &glue)]).await;
        let mut records = many_names("z.test", Z1, count);
        records.push(z_token());
        world.server(Z1, serves(&records)).await;
        let proof = world.prove("z.test").await;
        if passes {
            assert_proved(&proof);
            assert_eq!(proof.servers.len(), count);
        } else {
            assert_error(&proof, ProofError::Limit, &[""; 0]);
            assert_eq!((proof.cname, world.total()), (None, 64));
        }
    }

    // The queries run out in the search for the servers of the target. An earlier error gives way.
    let mut world = World::new(&[
        ("z.test", &["ns1.other.test"], &O_GLUE[..1]),
        (
            "other.test",
            &["a.other.test"],
            &["a.other.test A 198.51.100.13"],
        ),
        ("t.test", &["ns0.t.test"], &["ns0.t.test A 198.51.100.12"]),
    ])
    .await;
    world
        .server(Z3, serves(&other(&["a.other.test A 198.51.100.13"])))
        .await;
    let link = "_seawall-proof.z.test CNAME p.t.test";
    let handler = serves_but(&[link], on(RrType::NS, refused()));
    world.server(O1, handler).await;
    let mut records = many_names("t.test", Z2, 31);
    records.push(token_at("p.t.test"));
    world.server(Z2, serves(&records)).await;
    let proof = world.prove("z.test").await;
    let own = [format!("ns1.other.test {O1} cname")];
    assert_error(&proof, ProofError::Limit, &own);
    assert_eq!(target(&proof), ("p.t.test", Vec::new()));

    // The same for `resolve_agreed`, which follows the alias only when its zone has no error.
    let records = ["z.test NS ns1.other.test", link];
    world.server(O1, serves(&records)).await;
    let limit = no_texts(Some(ResolveError::Limit));
    assert_eq!(agreed(&world, "_seawall-proof.z.test").await, limit);
}

/// The last `count` labels of a name.
fn suffix(name: &str, count: usize) -> String {
    let labels: Vec<&str> = name.split('.').collect();
    labels[labels.len() - count..].join(".")
}

/// A referral to the zone of the last `count` labels, on one server with glue.
fn step(asked: &Asked, count: usize, address: &str) -> Act {
    let zone = suffix(&asked.name, count);
    let ns = format!("{zone} NS s.{zone}");
    referral(&[ns], &[format!("s.{zone} A {address}")])
}

#[tokio::test]
async fn each_name_has_16_referrals() {
    // Each reply leads one label deeper, and the name has 20 labels.
    let mut world = World::new(&[]).await;
    let socket = {
        let mut depth = 0;
        let handler = move |asked: &Asked| {
            depth += 1;
            step(asked, depth, Z1)
        };
        world.server(ROOT, Box::new(handler)).await
    };
    world.map(Z1, socket);
    let proof = world.prove(&["a"; 20].join(".")).await;
    assert_error(&proof, ProofError::Limit, &[""; 0]);
    assert_eq!(world.total(), 17);

    // Five server names with four referrals each are 20 together.
    let names: Vec<String> = (0..5).map(|n| format!("ns.d.c.b.a{n}")).collect();
    let ns: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut world = World::new(&[]).await;
    let servers = [ROOT, "203.0.113.1", "203.0.113.2", "203.0.113.3"];
    let next = ["203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4"];
    for (level, (server, next)) in servers.into_iter().zip(next).enumerate() {
        let mut to_domain = delegate(&[("z.test", &ns, &["ns.d.c.b.a0 A 198.51.100.11"])]);
        let handler = move |asked: &Asked| {
            if is_under(&asked.name, "z.test") {
                to_domain(asked)
            } else {
                step(asked, level + 1, next)
            }
        };
        world.server(server, Box::new(handler)).await;
    }
    let hosts: Vec<String> = ns.iter().map(|ns| format!("{ns} A {Z1}")).collect();
    world.server("203.0.113.4", serves(&hosts)).await;
    let mut records: Vec<String> = ns.iter().map(|ns| format!("z.test NS {ns}")).collect();
    records.push(z_token());
    world.server(Z1, serves(&records)).await;
    let proof = world.prove("z.test").await;
    assert_proved(&proof);
    assert_eq!(proof.servers.len(), 5);
}

#[tokio::test]
async fn silent_servers_cost_one_wait_together() {
    let glue = ["ns1.z.test A 203.0.113.1"];
    let mut world = World::new(&[("z.test", &["ns1.z.test"], &glue)]).await;
    world.times(1000, 40_000);
    let records = addresses("z.test", 113, MAX_PROOF_SERVERS);
    let handler = serves_but(&records, on(RrType::TXT, Act::Silent));
    at_all(&mut world, &records, handler).await;
    let start = Instant::now();
    let proof = world.prove("z.test").await;
    let elapsed = start.elapsed();
    assert_eq!(proof.servers.len(), MAX_PROOF_SERVERS);
    assert!(
        proof
            .servers
            .iter()
            .all(|entry| entry.answer == Answer::NoAnswer)
    );
    assert_failed_by(&proof, &["ns1.z.test"]);
    // One after the other, they would take 32 seconds.
    assert!(elapsed < Duration::from_secs(8), "{elapsed:?}");
}

#[tokio::test]
async fn the_deadline_leaves_no_entries() {
    // The TXT replies of the target's servers are late.
    let token = token_at("t.other.test");
    let mut world = linked(&[LINK], &[&token], &[&token]).await;
    let handler = serves_but(&other(&[]), on(RrType::TXT, Act::Silent));
    world.server(O2, handler).await;
    world.times(20_000, 1500);
    let proof = world.prove("z.test").await;
    assert_error(&proof, ProofError::Timeout, &[""; 0]);
    assert_eq!(proof.cname, None);
    // Without the deadline, it ends after the 20 seconds of the query.
    let late = agreed(&world, "_seawall-proof.z.test");
    let late = tokio::time::timeout(Duration::from_secs(10), late).await;
    let timeout = no_texts(Some(ResolveError::Timeout));
    assert_eq!(late.expect("the deadline"), timeout);

    let mut world = World::new(&[]).await;
    world.server(ROOT, silent()).await;
    world.times(500, 20_000);
    let proof = world.prove("z.test").await;
    assert_error(&proof, ProofError::Timeout, &[""; 0]);
}

#[tokio::test]
async fn dead_servers_are_listed_and_cost_no_second_wait() {
    let ns = ["ns1.z.test", "ns2.z.test", "ns1.other.test"];
    let glue = [Z_GLUE[0], Z_GLUE[1]];
    let mut world = World::new(&[
        ("z.test", &ns, &glue),
        (
            "other.test",
            &["a.other.test"],
            &["a.other.test A 198.51.100.13"],
        ),
    ])
    .await;
    world.times(500, 20_000);
    world
        .server(Z3, serves(&other(&["a.other.test A 198.51.100.13"])))
        .await;
    for address in [Z1, Z2, O1] {
        world.server(address, silent()).await;
    }
    let proof = world.prove("z.test").await;
    let expected = [
        "ns1.z.test - none".to_owned(),
        "ns2.z.test - none".to_owned(),
        format!("ns1.other.test {O1} no_answer"),
    ];
    assert_error(&proof, ProofError::Timeout, &expected);
    assert_eq!(without_token(&proof), ns);
    // The servers inside the dead zone got the NS question only, with its repeats.
    for address in [Z1, Z2] {
        let mut questions = world.questions(address);
        questions.dedup();
        assert_eq!(questions, ["z.test NS"]);
    }
}

#[tokio::test]
async fn a_dropped_proof_ends_its_queries() {
    let mut world = two_zones().await;
    let quiet = Arc::new(AtomicBool::new(true));
    for address in [Z1, Z2] {
        let quiet = quiet.clone();
        let handler = serves_but(&z(&[&z_token()]), move |asked| {
            let hold = asked.rr_type == RrType::TXT && quiet.load(Ordering::SeqCst);
            hold.then_some(Act::Silent)
        });
        world.server(address, handler).await;
    }
    world.times(2000, 20_000);
    let resolver = world.resolver();
    let mut proof = Box::pin(prove(&resolver, "z.test", TOKEN));
    let asked = async {
        while world.count(Z1, RrType::TXT) == 0 || world.count(Z2, RrType::TXT) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::select! {
        _ = &mut proof => panic!("a proof without a reply"),
        _ = asked => {}
    }
    drop(proof);
    let total = world.total();
    // Both repeats of the queries would come in this time.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(world.total(), total);
    quiet.store(false, Ordering::SeqCst);
    assert_proved(&check(&resolver, "z.test").await);
}

#[test]
fn a_proof_can_move_between_threads() {
    fn is_send(_: impl Send) {}
    let config = ResolverConfig::new([], Policy::standard());
    let resolver = Resolver::new(config);
    is_send(prove(&resolver, "z.test", TOKEN));
}

// ---------------------------------------------------------------------------------------------
// The verdict and the token.

fn entry(name: &str, address: Option<&str>, answer: Answer) -> ServerAnswer {
    ServerAnswer {
        name: name.to_owned(),
        address: address.map(|text| text.parse().expect("address")),
        answer,
    }
}

#[test]
fn the_verdict_needs_every_server() {
    let make = |error, servers: &[ServerAnswer], cname: Option<&[ServerAnswer]>| DnsProof {
        domain: "z.test".to_owned(),
        error,
        servers: servers.to_vec(),
        cname: cname.map(|servers| CnameProof {
            name: "t.test".to_owned(),
            servers: servers.to_vec(),
        }),
    };
    let one = |answer| entry("a", Some(Z1), answer);
    let second = |answer| entry("a", Some(Z2), answer);
    let other = |answer| entry("b", Some(Z3), answer);
    let null = |answer| entry("a", None, answer);
    use Answer::{Cname, NoAnswer, None as Nothing, Other, Token};

    for error in [
        ProofError::Timeout,
        ProofError::Malformed,
        ProofError::Limit,
        ProofError::Servfail,
    ] {
        let proof = make(Some(error), &[one(Token)], None);
        assert!(!proved(&proof));
        assert_eq!(without_token(&proof), [""; 0]);
    }
    let good = [one(Token)];
    type Case<'a> = (
        &'a [ServerAnswer],
        Option<&'a [ServerAnswer]>,
        bool,
        &'a [&'a str],
    );
    let cases: [Case; 16] = [
        (&good, None, true, &[]),
        (&[], None, false, &[]),
        (&[one(Token), second(NoAnswer)], None, true, &[]),
        (&[one(NoAnswer), second(Token)], None, true, &[]),
        (&[one(NoAnswer), second(NoAnswer)], None, false, &["a"]),
        (&[one(Token), null(Nothing)], None, false, &["a"]),
        (&[one(Token), second(Nothing)], None, false, &["a"]),
        (&[one(Token), second(Other)], None, false, &["a"]),
        (&[one(Token), other(Other)], None, false, &["b"]),
        (&[one(Nothing), other(Other)], None, false, &["a", "b"]),
        (&[null(NoAnswer)], None, false, &["a"]),
        (&[one(Cname)], None, false, &[]),
        (&[one(Cname)], Some(&[]), false, &[]),
        (&[one(Cname)], Some(&good), true, &[]),
        (
            &[one(Cname)],
            Some(&[one(Token), other(NoAnswer)]),
            false,
            &["b"],
        ),
        // The same name serves both, and fails for the target only.
        (
            &[one(Cname), other(Token)],
            Some(&[one(Cname)]),
            false,
            &["a"],
        ),
    ];
    for (servers, cname, expected, failed) in cases {
        let proof = make(None, servers, cname);
        assert_eq!(proved(&proof), expected, "{proof:?}");
        assert_eq!(without_token(&proof), failed, "{proof:?}");
    }
}

#[test]
fn tokens_and_the_record() {
    let (one, two) = (new_token(), new_token());
    assert!(valid_token(&one) && valid_token(&two), "{one} {two}");
    assert_ne!(one, two);
    let short = "a".repeat(63);
    for text in [
        "",
        &short,
        &format!("{short}aa"),
        &format!("{short}A"),
        &format!("{short}g"),
        &format!("{short}\n"),
    ] {
        assert!(!valid_token(text), "{text:?}");
    }
    assert_eq!(record_name("example.org"), "_seawall-proof.example.org");
    assert_eq!(record_value(TOKEN), format!("seawall-proof={TOKEN}"));
}
