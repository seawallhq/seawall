//! The resolver against scripted DNS servers on 127.0.0.1 and ::1.
//!
//! Each server stands for an address of a documentation block, through the address map of the
//! feature `test-ranges`. No test sends a packet off the machine.
#![cfg(feature = "test-ranges")]

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use domain::dns::proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use domain::dns::proto::rr::rdata::{A, AAAA, CAA, CNAME, MX, NS, PTR, SOA, TXT};
use domain::dns::proto::rr::{Name, RData, Record, RecordType as RrType};
use domain::dns::{Resolver, ResolverConfig};
use domain::lookup::{
    Answers, MAX_ENTRIES, MAX_TEXT, Rcode, RecordType, Request, ResolveError, Resolved, Response,
    parse_response,
};
use domain::net::Policy;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::Instant;

#[path = "../../gateway/tests/support/clock.rs"]
mod clock;

const ROOT: &str = "198.51.100.1";
/// The server of the zone `z.test`, where a test has only one.
const ZONE: &str = "198.51.100.2";
const OTHER: &str = "198.51.100.3";
const THIRD: &str = "198.51.100.4";

const LIMIT: Option<ResolveError> = Some(ResolveError::Limit);
const TIMEOUT: Option<ResolveError> = Some(ResolveError::Timeout);
const MALFORMED: Option<ResolveError> = Some(ResolveError::Malformed);

// ---------------------------------------------------------------------------------------------
// The scripted servers.

/// A query as a server got it.
#[derive(Debug, Clone)]
struct Asked {
    name: String,
    rr_type: RrType,
    tcp: bool,
    from: SocketAddr,
    bytes: Vec<u8>,
}

/// What a server does with a query.
#[derive(Clone)]
enum Act {
    /// Sends the message, with the id and the question of the query.
    Send(Reply),
    /// Sends these bytes after the id of the query.
    Bytes(Vec<u8>),
    /// Sends the message from another port.
    Elsewhere(Reply),
    /// Sends the message after this time.
    Late(Duration, Reply),
}

/// A reply without the id and, unless it is set here, the question.
#[derive(Clone)]
struct Reply {
    message: Message,
    wrong_id: bool,
    question: Option<Query>,
}

impl Reply {
    fn authority(mut self, records: &[&str]) -> Self {
        self.message
            .authorities
            .extend(records.iter().map(|text| record(text)));
        self
    }

    fn additional(mut self, records: &[&str]) -> Self {
        self.message
            .additionals
            .extend(records.iter().map(|text| record(text)));
        self
    }

    fn code(mut self, code: ResponseCode) -> Self {
        self.message.metadata.response_code = code;
        self
    }

    fn not_authoritative(mut self) -> Self {
        self.message.metadata.authoritative = false;
        self
    }

    fn truncated(mut self) -> Self {
        self.message.metadata.truncation = true;
        self
    }

    fn ttl(mut self, ttl: u32) -> Self {
        let message = &mut self.message;
        let records = message.answers.iter_mut().chain(&mut message.authorities);
        for record in records.chain(&mut message.additionals) {
            record.ttl = ttl;
        }
        self
    }

    fn act(self) -> Vec<Act> {
        vec![Act::Send(self)]
    }

    fn bytes(&self, query: &Message) -> Vec<u8> {
        let mut message = self.message.clone();
        message.metadata.id = query.metadata.id ^ u16::from(self.wrong_id);
        message.queries = match &self.question {
            Some(question) => vec![question.clone()],
            None => query.queries.clone(),
        };
        message.to_vec().expect("encode")
    }
}

/// An authoritative reply with these answers.
fn answer(records: &[&str]) -> Reply {
    let mut message = Message::new(0, MessageType::Response, OpCode::Query);
    message.metadata.authoritative = true;
    message.answers = records.iter().map(|text| record(text)).collect();
    Reply {
        message,
        wrong_id: false,
        question: None,
    }
}

/// A referral: NS records and glue.
fn referral(ns: &[&str], glue: &[&str]) -> Reply {
    answer(&[])
        .not_authoritative()
        .authority(ns)
        .additional(glue)
}

fn refused() -> Reply {
    answer(&[]).not_authoritative().code(ResponseCode::Refused)
}

fn no_name() -> Reply {
    answer(&[]).code(ResponseCode::NXDomain)
}

fn name(text: &str) -> Name {
    if text == "." {
        return Name::root();
    }
    // Any byte can be in a label, such as the slash of classless reverse delegation.
    Name::from_labels(text.split('.').map(str::as_bytes)).expect("name")
}

/// The data of a TXT record with these strings, of any bytes.
fn txt(strings: &[&[u8]]) -> TXT {
    TXT::try_new(strings.iter().copied()).expect("strings")
}

/// A record from `<name> <type> <value>`.
fn record(text: &str) -> Record {
    let mut words = text.splitn(3, ' ');
    let owner = name(words.next().expect("name"));
    let rr_type = words.next().expect("type");
    let value = words.next().unwrap_or_default();
    let data = match rr_type {
        "A" => RData::A(A(value.parse().expect("address"))),
        "AAAA" => RData::AAAA(AAAA(value.parse().expect("address"))),
        "NS" => RData::NS(NS(name(value))),
        "CNAME" => RData::CNAME(CNAME(name(value))),
        "PTR" => RData::PTR(PTR(name(value))),
        "MX" => {
            let (preference, exchange) = value.split_once(' ').expect("preference");
            RData::MX(MX::new(preference.parse().expect("number"), name(exchange)))
        }
        "TXT" => RData::TXT(txt(&[value.as_bytes()])),
        "SOA" => RData::SOA(SOA::new(name("ns.test"), name("mail.test"), 1, 1, 1, 1, 1)),
        other => panic!("no record type {other}"),
    };
    Record::from_rdata(owner, 300, data)
}

type Handler = Box<dyn FnMut(&Asked) -> Vec<Act> + Send>;

/// The servers of one test.
struct World {
    config: ResolverConfig,
    sockets: BTreeMap<String, SocketAddr>,
    /// The sockets of the closed ports.
    closed: Vec<UdpSocket>,
    log: Arc<Mutex<Vec<(String, Asked)>>>,
}

impl World {
    fn new() -> Self {
        let root: IpAddr = ROOT.parse().expect("address");
        World {
            config: ResolverConfig::new([root], Policy::loopback_for_tests())
                .with_times(Duration::from_secs(5), Duration::from_secs(40)),
            sockets: BTreeMap::new(),
            closed: Vec::new(),
            log: Arc::default(),
        }
    }

    /// A world whose root server delegates each zone to one server with glue.
    async fn with_zones(zones: &[(&str, &str)]) -> Self {
        let mut world = World::new();
        world.server(ROOT, delegate(zones)).await;
        world
    }

    fn times(&mut self, query_ms: u64, request_ms: u64) {
        let query = Duration::from_millis(query_ms);
        let request = Duration::from_millis(request_ms);
        self.config = self.config.clone().with_times(query, request);
    }

    fn map(&mut self, address: &str, socket: SocketAddr) {
        self.sockets.insert(address.to_owned(), socket);
        let address = address.parse().expect("address");
        self.config = self.config.clone().with_server(address, socket);
    }

    /// A server that stands for the address, over UDP and TCP on one port.
    async fn server<F>(&mut self, address: &str, handler: F)
    where
        F: FnMut(&Asked) -> Vec<Act> + Send + 'static,
    {
        let host = if address.contains(':') {
            "::1"
        } else {
            "127.0.0.1"
        };
        let (udp, tcp) = bind_both(host).await;
        self.map(address, udp.local_addr().expect("address"));
        let elsewhere = UdpSocket::bind((host, 0)).await.expect("bind");
        let (log, address) = (self.log.clone(), address.to_owned());
        tokio::spawn(serve(
            udp,
            tcp,
            elsewhere,
            Box::new(handler),
            move |asked| {
                log.lock().expect("log").push((address.clone(), asked));
            },
        ));
    }

    /// An address with a closed port behind it.
    async fn closed(&mut self, address: &str) {
        let host = if address.contains(':') {
            "::1"
        } else {
            "127.0.0.1"
        };
        let sockets = closed_socket(host).await;
        self.map(address, sockets[0].local_addr().expect("address"));
        self.closed.extend(sockets);
    }

    fn resolver(&self) -> Resolver {
        Resolver::new(self.config.clone())
    }

    /// The queries that the server of the address got.
    fn asked(&self, address: &str) -> Vec<Asked> {
        let log = self.log.lock().expect("log");
        let own = log.iter().filter(|(server, _)| server == address);
        own.map(|(_, asked)| asked.clone()).collect()
    }

    /// The names that the server of the address was asked for, each with its type.
    fn questions(&self, address: &str) -> Vec<String> {
        let text = |asked: &Asked| format!("{} {}", asked.name, asked.rr_type);
        self.asked(address).iter().map(text).collect()
    }

    /// The addresses of the servers in the order in which they were asked.
    fn order(&self) -> Vec<String> {
        let log = self.log.lock().expect("log");
        log.iter().map(|(server, _)| server.clone()).collect()
    }

    fn total(&self) -> usize {
        self.log.lock().expect("log").len()
    }

    /// One request to a new resolver.
    async fn resolve(&self, name: &str, types: &[RecordType]) -> Resolved {
        resolve(&self.resolver(), name, types).await
    }

    /// Waits until the server of the address got this many queries.
    async fn wait_asked(&self, address: &str, count: usize) {
        let missing = format!("query {count} to {address} did not come");
        clock::wait_until(&missing, || self.asked(address).len() >= count).await;
    }

    /// Passes the first steps of [`RESENDS`] for a query to a server that got none before. The
    /// server must get the query before each step, and again after the last one, when that is not
    /// the end of the query.
    async fn pass_resends(&self, address: &str, steps: usize) {
        for (n, step) in RESENDS.iter().enumerate().take(steps) {
            self.wait_asked(address, n + 1).await;
            clock::pass(*step).await;
        }
        if steps < RESENDS.len() {
            self.wait_asked(address, steps + 1).await;
        }
    }
}

/// The time of one query, and of one request, in a test that moves the clock. No test runs this long,
/// so no limit ends by itself.
const QUERY_MS: u64 = 500_000;
const REQUEST_MS: u64 = 10 * QUERY_MS;
/// The steps to the two resends and to the end of a query of [`QUERY_MS`]: the resends come after one
/// and three fifths of its time.
const RESENDS: [Duration; 3] = [
    Duration::from_secs(100),
    Duration::from_secs(200),
    Duration::from_secs(200),
];

/// One request. Each result must also pass the second parse of the gateway.
async fn resolve(resolver: &Resolver, name: &str, types: &[RecordType]) -> Resolved {
    let resolved = resolver.resolve(name, types).await;
    let request = Request::Resolve {
        run: None,
        name: name.to_owned(),
        types: types.to_vec(),
    };
    let response = Response::Resolved(resolved.clone());
    let line = response.to_line().expect("line");
    assert_eq!(parse_response(&request, line.as_bytes()), Ok(response));
    resolved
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

async fn bind_both(host: &str) -> (UdpSocket, TcpListener) {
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
    tcp: TcpListener,
    elsewhere: UdpSocket,
    mut handler: Handler,
    log: impl Fn(Asked),
) {
    let mut buffer = vec![0; 65_535];
    loop {
        tokio::select! {
            got = udp.recv_from(&mut buffer) => {
                let (length, from) = got.expect("receive");
                let (query, asked) = read_query(&buffer[..length], from, false);
                log(asked.clone());
                for act in handler(&asked) {
                    let (socket, bytes) = match act {
                        Act::Send(reply) => (&udp, reply.bytes(&query)),
                        Act::Elsewhere(reply) => (&elsewhere, reply.bytes(&query)),
                        Act::Bytes(bytes) => (&udp, with_id(&query, &bytes)),
                        Act::Late(time, reply) => {
                            tokio::time::sleep(time).await;
                            (&udp, reply.bytes(&query))
                        }
                    };
                    // The resolver can be gone already.
                    let _ = socket.send_to(&bytes, from).await;
                }
            }
            got = tcp.accept() => {
                let (mut stream, from) = got.expect("accept");
                let Some(bytes) = read_frame(&mut stream).await else {
                    continue;
                };
                let (query, asked) = read_query(&bytes, from, true);
                log(asked.clone());
                for act in handler(&asked) {
                    let bytes = match act {
                        Act::Send(reply) | Act::Elsewhere(reply) => reply.bytes(&query),
                        Act::Bytes(bytes) => with_id(&query, &bytes),
                        Act::Late(time, reply) => {
                            tokio::time::sleep(time).await;
                            reply.bytes(&query)
                        }
                    };
                    let length = u16::try_from(bytes.len()).expect("length");
                    let _ = stream.write_all(&length.to_be_bytes()).await;
                    let _ = stream.write_all(&bytes).await;
                }
            }
        }
    }
}

async fn read_frame(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let length = stream.read_u16().await.ok()?;
    let mut bytes = vec![0; length.into()];
    stream.read_exact(&mut bytes).await.ok()?;
    Some(bytes)
}

fn with_id(query: &Message, bytes: &[u8]) -> Vec<u8> {
    [&query.metadata.id.to_be_bytes(), bytes].concat()
}

fn read_query(bytes: &[u8], from: SocketAddr, tcp: bool) -> (Message, Asked) {
    let query = Message::from_vec(bytes).expect("a query");
    let question = &query.queries[0];
    let labels: Vec<String> = question
        .name
        .iter()
        .map(|label| String::from_utf8_lossy(label).to_lowercase())
        .collect();
    let asked = Asked {
        name: labels.join("."),
        rr_type: question.query_type,
        tcp,
        from,
        bytes: bytes.to_vec(),
    };
    (query, asked)
}

fn is_under(name: &str, zone: &str) -> bool {
    name == zone || name.ends_with(&format!(".{zone}"))
}

/// A server that delegates each zone to one server: `(<zone>, <address>)` with the NS name
/// `ns.<zone>` and glue, or `(<zone>, <NS name>)` without glue. Any other name does not exist.
fn delegate(zones: &[(&str, &str)]) -> impl FnMut(&Asked) -> Vec<Act> + Send + 'static {
    let own = |(zone, server): &(&str, &str)| (zone.to_string(), server.to_string());
    let zones: Vec<(String, String)> = zones.iter().map(own).collect();
    move |asked| {
        let found = zones.iter().find(|(zone, _)| is_under(&asked.name, zone));
        let Some((zone, server)) = found else {
            return no_name().authority(&[". SOA"]).act();
        };
        match server.parse::<IpAddr>() {
            Ok(address) => {
                let family = if address.is_ipv4() { "A" } else { "AAAA" };
                referral(
                    &[&format!("{zone} NS ns.{zone}")],
                    &[&format!("ns.{zone} {family} {address}")],
                )
            }
            Err(_) => referral(&[&format!("{zone} NS {server}")], &[]),
        }
        .act()
    }
}

/// A server that always gives the same reply.
fn always(reply: Reply) -> impl FnMut(&Asked) -> Vec<Act> + Send + 'static {
    move |_| reply.clone().act()
}

/// A server that never replies.
fn silent() -> impl FnMut(&Asked) -> Vec<Act> + Send + 'static {
    |_| Vec::new()
}

/// A world with the zone `z.test` on one server.
async fn one_zone<F>(handler: F) -> World
where
    F: FnMut(&Asked) -> Vec<Act> + Send + 'static,
{
    let mut world = World::with_zones(&[("z.test", ZONE)]).await;
    world.server(ZONE, handler).await;
    world
}

/// A world with the zone `z.test` on several servers, asked in this order.
async fn servers_of_zone(addresses: &[&str]) -> World {
    let mut world = World::new();
    let ns: Vec<String> = (0..addresses.len())
        .map(|n| format!("z.test NS ns{n}.z.test"))
        .collect();
    let glue = |(n, address): (usize, &&str)| {
        let family = if address.contains(':') { "AAAA" } else { "A" };
        format!("ns{n}.z.test {family} {address}")
    };
    let glue: Vec<String> = addresses.iter().enumerate().map(glue).collect();
    let ns: Vec<&str> = ns.iter().map(String::as_str).collect();
    let glue: Vec<&str> = glue.iter().map(String::as_str).collect();
    world.server(ROOT, always(referral(&ns, &glue))).await;
    world
}

fn a(addresses: &[&str]) -> Answers {
    Answers {
        a: Some(
            addresses
                .iter()
                .map(|text| text.parse().expect("address"))
                .collect(),
        ),
        ..Answers::default()
    }
}

/// Asserts `noerror` without an error, and gives the answers.
#[track_caller]
fn good(resolved: Resolved) -> Answers {
    assert_eq!(
        (resolved.rcode, resolved.error),
        (Rcode::Noerror, None),
        "{resolved:?}"
    );
    resolved.answers
}

#[track_caller]
fn assert_failed(resolved: &Resolved, error: Option<ResolveError>) {
    assert_eq!((resolved.rcode, resolved.error), (Rcode::Servfail, error));
    assert_eq!(resolved.answers, Answers::default());
}

#[track_caller]
fn assert_no_name(resolved: &Resolved, answers: Answers) {
    assert_eq!(
        (resolved.rcode, resolved.error),
        (Rcode::Nxdomain, None),
        "{resolved:?}"
    );
    assert_eq!(resolved.answers, answers);
}

// ---------------------------------------------------------------------------------------------
// Queries and what counts as a reply.

#[tokio::test]
async fn a_query_is_not_recursive_and_announces_1232_bytes() {
    let world = one_zone(always(answer(&["www.z.test A 192.0.2.1"]))).await;
    let answers = good(world.resolve("www.z.test", &[RecordType::A]).await);
    assert_eq!(answers, a(&["192.0.2.1"]));
    let asked = &world.asked(ZONE)[0];
    // Flags without RD, one question, and the OPT record with its size.
    assert_eq!(asked.bytes[2..12], [0, 0, 0, 1, 0, 0, 0, 0, 0, 1]);
    assert_eq!(
        asked.bytes[12..28],
        *b"\x03www\x01z\x04test\x00\x00\x01\x00\x01"
    );
    let opt = &asked.bytes[asked.bytes.len() - 11..];
    assert_eq!(opt, [0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
}

#[tokio::test]
async fn ids_and_source_ports_change() {
    let world = one_zone(always(answer(&["www.z.test A 192.0.2.1"]))).await;
    for _ in 0..4 {
        good(world.resolve("www.z.test", &[RecordType::A]).await);
    }
    let asked = world.asked(ZONE);
    let mut ids: Vec<&[u8]> = asked.iter().map(|asked| &asked.bytes[..2]).collect();
    let mut ports: Vec<u16> = asked.iter().map(|asked| asked.from.port()).collect();
    ids.dedup();
    ports.dedup();
    assert!(ids.len() > 1 && ports.len() > 1, "{ids:?} {ports:?}");
}

#[tokio::test]
async fn a_referral_chain_leads_to_the_answer() {
    let mut world = World::with_zones(&[("test", ZONE)]).await;
    world.server(ZONE, delegate(&[("z.test", OTHER)])).await;
    world
        .server(OTHER, always(answer(&["www.z.test A 192.0.2.1"])))
        .await;
    let answers = good(world.resolve("www.z.test", &[RecordType::A]).await);
    assert_eq!(answers, a(&["192.0.2.1"]));
    assert_eq!(world.order(), [ROOT, ZONE, OTHER]);
}

#[tokio::test]
async fn datagrams_that_are_no_reply_to_the_query_are_dropped() {
    let forged = || answer(&["www.z.test A 192.0.2.66"]);
    let world = one_zone(move |_| {
        let mut wrong_id = forged();
        wrong_id.wrong_id = true;
        let mut wrong_name = forged();
        wrong_name.question = Some(Query::query(name("w.z.test"), RrType::A));
        let mut wrong_type = forged();
        wrong_type.question = Some(Query::query(name("www.z.test"), RrType::AAAA));
        let mut no_response = forged();
        no_response.message.metadata.message_type = MessageType::Query;
        vec![
            Act::Elsewhere(forged()),
            Act::Send(wrong_id),
            Act::Send(wrong_name),
            Act::Send(wrong_type),
            Act::Send(no_response),
            Act::Late(
                Duration::from_millis(100),
                answer(&["www.z.test A 192.0.2.1"]),
            ),
        ]
    })
    .await;
    let answers = good(world.resolve("www.z.test", &[RecordType::A]).await);
    assert_eq!(answers, a(&["192.0.2.1"]));
}

#[tokio::test]
async fn the_question_is_compared_without_case() {
    let world = one_zone(|_| {
        let mut reply = answer(&["wWw.Z.test A 192.0.2.1"]);
        reply.question = Some(Query::query(name("WWW.z.TEST"), RrType::A));
        reply.act()
    })
    .await;
    let answers = good(world.resolve("www.z.test", &[RecordType::A]).await);
    assert_eq!(answers, a(&["192.0.2.1"]));
}

#[tokio::test]
async fn a_truncated_reply_is_asked_again_over_tcp() {
    let world = one_zone(|asked| {
        if asked.tcp {
            answer(&["www.z.test A 192.0.2.1"]).act()
        } else {
            answer(&["www.z.test A 192.0.2.66"]).truncated().act()
        }
    })
    .await;
    let answers = good(world.resolve("www.z.test", &[RecordType::A]).await);
    assert_eq!(answers, a(&["192.0.2.1"]));
    let asked = world.asked(ZONE);
    assert_eq!(
        asked.iter().map(|asked| asked.tcp).collect::<Vec<_>>(),
        [false, true]
    );
    assert_eq!(asked[0].bytes, asked[1].bytes);
}

#[tokio::test]
async fn a_truncated_reply_can_end_inside_a_record() {
    let world = one_zone(|asked| {
        if asked.tcp {
            return answer(&["www.z.test A 192.0.2.1"]).act();
        }
        // A response with TC set, one question and one answer that is cut.
        let head = [0x86, 0, 0, 1, 0, 1, 0, 0, 0, 0];
        Act::Bytes([&head[..], &asked.bytes[12..28], &[0xc0]].concat()).into_vec()
    })
    .await;
    good(world.resolve("www.z.test", &[RecordType::A]).await);
    assert_eq!(world.asked(ZONE).len(), 2);
}

#[tokio::test]
async fn a_truncated_reply_over_tcp_is_malformed() {
    let world = one_zone(always(answer(&["www.z.test A 192.0.2.1"]).truncated())).await;
    assert_failed(
        &world.resolve("www.z.test", &[RecordType::A]).await,
        MALFORMED,
    );
}

#[tokio::test]
async fn an_oversized_udp_reply_is_malformed() {
    // 1232 bytes count, one more does not. The filler is a TXT record in the additional section.
    for (size, error) in [(1232, None), (1233, MALFORMED)] {
        let world = one_zone(move |asked| {
            let reply = |filler: usize| {
                let mut reply = answer(&["www.z.test A 192.0.2.1"]);
                let (long, short) = ([b'x'; 250], vec![b'x'; filler]);
                let strings: [&[u8]; 5] = [&long, &long, &long, &long, &short];
                let data = RData::TXT(txt(&strings));
                let filler = Record::from_rdata(name("x.test"), 300, data);
                reply.message.additionals.push(filler);
                reply
            };
            let query = Message::from_vec(&asked.bytes).expect("query");
            let short = reply(0).bytes(&query).len();
            let reply = reply(size - short);
            assert_eq!(reply.bytes(&query).len(), size);
            reply.act()
        })
        .await;
        let resolved = world.resolve("www.z.test", &[RecordType::A]).await;
        match error {
            None => assert_eq!(good(resolved), a(&["192.0.2.1"])),
            Some(_) => assert_failed(&resolved, error),
        }
        assert!(world.asked(ZONE).iter().all(|asked| !asked.tcp));
    }
}

#[tokio::test]
async fn a_malformed_reply_passes_the_server_over() {
    let broken = |asked: &Asked| {
        // One question and one answer that is not there.
        let head = [0x84, 0, 0, 1, 0, 1, 0, 0, 0, 0];
        Act::Bytes([&head[..], &asked.bytes[12..28]].concat()).into_vec()
    };
    let mut world = servers_of_zone(&[ZONE, OTHER, THIRD]).await;
    world.server(ZONE, broken).await;
    // Too short for a header.
    world
        .server(OTHER, |_| Act::Bytes(vec![0x84]).into_vec())
        .await;
    world
        .server(THIRD, always(answer(&["www.z.test A 192.0.2.1"])))
        .await;
    good(world.resolve("www.z.test", &[RecordType::A]).await);
    assert_eq!(world.order(), [ROOT, ZONE, OTHER, THIRD]);

    let world = one_zone(broken).await;
    assert_failed(
        &world.resolve("www.z.test", &[RecordType::A]).await,
        MALFORMED,
    );
}

impl Act {
    fn into_vec(self) -> Vec<Act> {
        vec![self]
    }
}

// ---------------------------------------------------------------------------------------------
// Passing servers over.

#[tokio::test]
async fn error_codes_and_lame_servers_are_passed_over() {
    let lame = || answer(&["www.z.test A 192.0.2.66"]).not_authoritative();
    for reply in [
        answer(&[]).code(ResponseCode::ServFail),
        refused(),
        answer(&[]).code(ResponseCode::NotImp),
        lame(),
        no_name().not_authoritative(),
        // An upward referral, and one that makes no progress.
        referral(&[". NS a.root.test"], &["a.root.test A 198.51.100.9"]),
        referral(&["z.test NS ns.z.test"], &["ns.z.test A 198.51.100.9"]),
        // A referral for another name.
        referral(&["w.z.test NS ns.z.test"], &["ns.z.test A 198.51.100.9"]),
    ] {
        let mut world = servers_of_zone(&[ZONE, OTHER]).await;
        world.server(ZONE, always(reply.clone())).await;
        world
            .server(OTHER, always(answer(&["www.z.test A 192.0.2.1"])))
            .await;
        let answers = good(world.resolve("www.z.test", &[RecordType::A]).await);
        assert_eq!(answers, a(&["192.0.2.1"]));
        assert_eq!(world.order(), [ROOT, ZONE, OTHER]);

        let world = one_zone(always(reply)).await;
        assert_failed(&world.resolve("www.z.test", &[RecordType::A]).await, None);
    }
}

#[tokio::test]
async fn a_silent_server_costs_the_time_of_one_query() {
    let mut world = servers_of_zone(&[ZONE, OTHER]).await;
    world.times(500, 20_000);
    world.server(ZONE, silent()).await;
    world
        .server(OTHER, always(answer(&["www.z.test A 192.0.2.1"])))
        .await;
    let start = Instant::now();
    good(world.resolve("www.z.test", &[RecordType::A]).await);
    assert!(start.elapsed() >= Duration::from_millis(500));

    let mut world = one_zone(silent()).await;
    world.times(500, 20_000);
    assert_failed(
        &world.resolve("www.z.test", &[RecordType::A]).await,
        TIMEOUT,
    );
}

#[tokio::test]
async fn a_lost_datagram_is_sent_again() {
    for lost in [1, 2] {
        let mut asked_before = 0;
        let mut world = one_zone(move |_| {
            asked_before += 1;
            if asked_before <= lost {
                Vec::new()
            } else {
                answer(&["www.z.test A 192.0.2.1"]).act()
            }
        })
        .await;
        world.times(QUERY_MS, REQUEST_MS);
        let call = world.resolve("www.z.test", &[RecordType::A]);
        good(clock::beside(call, world.pass_resends(ZONE, lost)).await);
        let asked = world.asked(ZONE);
        assert_eq!(asked.len(), lost + 1);
        // The same bytes, with the id, from the same port.
        for again in &asked[1..] {
            assert_eq!((&again.bytes, again.from), (&asked[0].bytes, asked[0].from));
        }
    }

    // A query is sent three times at most.
    let mut world = one_zone(silent()).await;
    world.times(QUERY_MS, REQUEST_MS);
    let call = world.resolve("www.z.test", &[RecordType::A]);
    let resolved = clock::beside(call, world.pass_resends(ZONE, 3)).await;
    assert_failed(&resolved, TIMEOUT);
    assert_eq!(world.asked(ZONE).len(), 3);
}

#[tokio::test]
async fn repeats_count_as_one_query() {
    // 1 query to the root server, 62 refusals and the answer are 64 queries. The first of the 63
    // to the zone is sent twice.
    let mut world = World::new();
    let mut asked_before = 0;
    let handler = move |_: &Asked| {
        asked_before += 1;
        match asked_before {
            1 => Vec::new(),
            2..=63 => refused().act(),
            _ => answer(&["www.z.test A 192.0.2.1"]).act(),
        }
    };
    many_servers(&mut world, 64, Box::new(handler)).await;
    world.times(QUERY_MS, REQUEST_MS);
    let call = world.resolve("www.z.test", &[RecordType::A]);
    good(clock::beside(call, world.pass_resends(ZONE, 1)).await);
    assert_eq!(world.total(), 65);
}

#[tokio::test]
async fn a_silent_server_is_asked_last_for_the_other_types() {
    const HEALTHY: &str = "2001:db8::2";
    let types = [
        RecordType::A,
        RecordType::Aaaa,
        RecordType::Cname,
        RecordType::Mx,
        RecordType::Ns,
        RecordType::Txt,
        RecordType::Caa,
    ];
    let mut world = servers_of_zone(&[ZONE, OTHER, THIRD, HEALTHY]).await;
    // The silent servers cost the time of 3 queries once. For each type, that would be 21, and a
    // request has the time of 10.
    world.times(QUERY_MS, REQUEST_MS);
    for address in [ZONE, OTHER, THIRD] {
        world.server(address, silent()).await;
    }
    world.server(HEALTHY, always(answer(&[]))).await;
    let steps = async {
        for address in [ZONE, OTHER, THIRD] {
            world.pass_resends(address, 3).await;
        }
    };
    good(clock::beside(world.resolve("www.z.test", &types), steps).await);
    for address in [ZONE, OTHER, THIRD] {
        let mut questions = world.questions(address);
        questions.dedup();
        assert_eq!(questions, ["www.z.test A"]);
    }

    // It is still asked when the others do not help.
    let mut world = servers_of_zone(&[ZONE, OTHER]).await;
    world.times(QUERY_MS, REQUEST_MS);
    world
        .server(ZONE, |asked| match asked.rr_type {
            RrType::A => Vec::new(),
            _ => answer(&[]).act(),
        })
        .await;
    world
        .server(OTHER, |asked| match asked.rr_type {
            RrType::A => answer(&["www.z.test A 192.0.2.1"]).act(),
            _ => refused().act(),
        })
        .await;
    let both = [RecordType::A, RecordType::Txt];
    let call = world.resolve("www.z.test", &both);
    good(clock::beside(call, world.pass_resends(ZONE, 3)).await);
    assert_eq!(world.questions(OTHER), ["www.z.test A", "www.z.test TXT"]);
    assert_eq!(world.order().last().map(String::as_str), Some(ZONE));
}

#[tokio::test]
async fn a_closed_port_is_passed_over_at_once() {
    let mut world = servers_of_zone(&[ZONE, OTHER]).await;
    world.times(10_000, 60_000);
    world.closed(ZONE).await;
    world
        .server(OTHER, always(answer(&["www.z.test A 192.0.2.1"])))
        .await;
    let start = Instant::now();
    good(world.resolve("www.z.test", &[RecordType::A]).await);
    assert!(start.elapsed() < Duration::from_secs(8));

    let mut world = servers_of_zone(&[ZONE, OTHER, "2001:db8::2"]).await;
    world.times(10_000, 60_000);
    for address in [ZONE, OTHER, "2001:db8::2"] {
        world.closed(address).await;
    }
    let start = Instant::now();
    assert_failed(
        &world.resolve("www.z.test", &[RecordType::A]).await,
        TIMEOUT,
    );
    assert!(start.elapsed() < Duration::from_secs(8));
}

#[tokio::test]
async fn ipv4_addresses_are_asked_before_ipv6_ones() {
    const FIRST: &str = "2001:db8::1";
    const LAST: &str = "2001:db8::2";
    let mut world = servers_of_zone(&[FIRST, ZONE, LAST, OTHER]).await;
    for address in [FIRST, ZONE, OTHER] {
        world.server(address, always(refused())).await;
    }
    world
        .server(LAST, always(answer(&["www.z.test A 192.0.2.1"])))
        .await;
    good(world.resolve("www.z.test", &[RecordType::A]).await);
    assert_eq!(world.order(), [ROOT, ZONE, OTHER, FIRST, LAST]);
}

// ---------------------------------------------------------------------------------------------
// Referrals, glue and the names of the servers.

#[tokio::test]
async fn a_name_without_glue_is_resolved_from_the_root() {
    let mut world = World::with_zones(&[("z.test", "ns.other.test"), ("other.test", OTHER)]).await;
    world
        .server(OTHER, always(answer(&["ns.other.test A 198.51.100.2"])))
        .await;
    world
        .server(ZONE, always(answer(&["www.z.test A 192.0.2.1"])))
        .await;
    good(world.resolve("www.z.test", &[RecordType::A]).await);
    assert_eq!(world.order(), [ROOT, ROOT, OTHER, ZONE]);
    assert_eq!(world.questions(OTHER), ["ns.other.test A"]);
}

#[tokio::test]
async fn glue_in_the_zone_of_the_answering_server_breaks_a_circle() {
    // `one` and `two` have the same servers under `two`, as `com` and `net` have. The servers
    // answer for no name of their own, so without the glue no lookup would end.
    let mut world = World::new();
    world
        .server(ROOT, |asked| {
            let zone = if is_under(&asked.name, "one") {
                "one"
            } else {
                "two"
            };
            referral(
                &[&format!("{zone} NS a.servers.two")],
                &["a.servers.two A 198.51.100.2"],
            )
            .act()
        })
        .await;
    world
        .server(ZONE, |asked| {
            if is_under(&asked.name, "z.one") {
                referral(&["z.one NS ns.z.one"], &["ns.z.one A 198.51.100.3"]).act()
            } else {
                referral(&["servers.two NS ns.hosts.one"], &[]).act()
            }
        })
        .await;
    world
        .server(OTHER, always(answer(&["www.z.one A 192.0.2.1"])))
        .await;
    good(world.resolve("www.z.one", &[RecordType::A]).await);
    assert_eq!(world.order(), [ROOT, ZONE, OTHER]);
}

#[tokio::test]
async fn other_glue_is_not_used() {
    // The server of `test` gives an address for a name outside `test`, and one for a name that is
    // no server of the zone.
    let mut world = World::with_zones(&[("test", ZONE), ("example", OTHER)]).await;
    world
        .server(
            ZONE,
            always(referral(
                &["z.test NS ns.example"],
                &["ns.example A 198.51.100.66", "ns.z.test A 198.51.100.66"],
            )),
        )
        .await;
    world
        .server(
            "198.51.100.66",
            always(answer(&["www.z.test A 192.0.2.66"])),
        )
        .await;
    world
        .server(OTHER, always(answer(&["ns.example A 198.51.100.4"])))
        .await;
    world
        .server(THIRD, always(answer(&["www.z.test A 192.0.2.1"])))
        .await;
    let answers = good(world.resolve("www.z.test", &[RecordType::A]).await);
    assert_eq!(answers, a(&["192.0.2.1"]));
    assert_eq!(world.asked("198.51.100.66").len(), 0);
}

#[tokio::test]
async fn a_referral_outside_the_zone_of_the_server_is_not_followed() {
    let mut world = World::with_zones(&[("z.test", ZONE)]).await;
    world
        .server(
            ZONE,
            always(referral(&["test NS ns.test"], &["ns.test A 198.51.100.3"])),
        )
        .await;
    world
        .server(OTHER, always(answer(&["www.z.test A 192.0.2.66"])))
        .await;
    assert_failed(&world.resolve("www.z.test", &[RecordType::A]).await, None);
    assert_eq!(world.asked(OTHER).len(), 0);
}

#[tokio::test]
async fn an_ns_name_is_looked_up_only_when_no_address_is_left() {
    let zone = referral(
        &["z.test NS ns1.other.test", "z.test NS ns2.z.test"],
        &["ns2.z.test A 198.51.100.2"],
    );
    let root = |asked: &Asked| {
        if is_under(&asked.name, "other.test") {
            referral(
                &["other.test NS ns.other.test"],
                &["ns.other.test A 198.51.100.3"],
            )
        } else {
            referral(
                &["z.test NS ns1.other.test", "z.test NS ns2.z.test"],
                &["ns2.z.test A 198.51.100.2"],
            )
        }
        .act()
    };
    let mut world = World::new();
    world.server(ROOT, always(zone)).await;
    world
        .server(ZONE, always(answer(&["www.z.test A 192.0.2.1"])))
        .await;
    good(world.resolve("www.z.test", &[RecordType::A]).await);
    assert_eq!(world.order(), [ROOT, ZONE]);

    // The A records come first, and the AAAA records only when no IPv4 address answered.
    for ipv4_answers in [true, false] {
        let mut world = World::new();
        world.server(ROOT, root).await;
        world.server(ZONE, always(refused())).await;
        world
            .server(OTHER, |asked| match asked.rr_type {
                RrType::A => answer(&["ns1.other.test A 198.51.100.4"]).act(),
                _ => answer(&["ns1.other.test AAAA 2001:db8::4"]).act(),
            })
            .await;
        let found = answer(&["www.z.test A 192.0.2.1"]);
        let ipv4 = if ipv4_answers {
            found.clone()
        } else {
            refused()
        };
        world.server(THIRD, always(ipv4)).await;
        world.server("2001:db8::4", always(found)).await;
        good(world.resolve("www.z.test", &[RecordType::A]).await);
        let expected: &[&str] = if ipv4_answers {
            &["ns1.other.test A"]
        } else {
            &["ns1.other.test A", "ns1.other.test AAAA"]
        };
        assert_eq!(world.questions(OTHER), expected);
        assert_eq!(world.asked("2001:db8::4").len(), usize::from(!ipv4_answers));
    }
}

#[tokio::test]
async fn an_ns_name_with_a_bad_known_address_is_looked_up() {
    // The parent zone gives an old address. The zone of the server's name has the right ones, and
    // the old one too.
    let root = |asked: &Asked| {
        if is_under(&asked.name, "other.test") {
            let glue = ["ns.other.test A 198.51.100.3"];
            referral(&["other.test NS ns.other.test"], &glue).act()
        } else {
            let glue = ["ns1.other.test A 198.51.100.66"];
            referral(&["z.test NS ns1.other.test"], &glue).act()
        }
    };
    for old_is_silent in [true, false] {
        let mut world = World::new();
        world.times(1000, 20_000);
        world.server(ROOT, root).await;
        if old_is_silent {
            world.server("198.51.100.66", silent()).await;
        } else {
            world.server("198.51.100.66", always(refused())).await;
        }
        let right = [
            "ns1.other.test A 198.51.100.66",
            "ns1.other.test A 198.51.100.2",
        ];
        world.server(OTHER, always(answer(&right))).await;
        world
            .server(ZONE, always(answer(&["www.z.test A 192.0.2.1"])))
            .await;
        good(world.resolve("www.z.test", &[RecordType::A]).await);
        assert_eq!(world.questions(OTHER), ["ns1.other.test A"]);
        // The old address gets the question once, with its repeats.
        let old = world.asked("198.51.100.66");
        assert!(old.iter().all(|asked| asked.bytes == old[0].bytes));
    }
}

#[tokio::test]
async fn the_other_addresses_of_a_cached_server_name_are_found() {
    // The IPv4 address answers for the first type only.
    let mut world = World::with_zones(&[("z.test", "ns.other.test"), ("other.test", OTHER)]).await;
    world
        .server(OTHER, |asked| match asked.rr_type {
            RrType::A => answer(&["ns.other.test A 198.51.100.2"]).act(),
            _ => answer(&["ns.other.test AAAA 2001:db8::2"]).act(),
        })
        .await;
    world
        .server(ZONE, |asked| match asked.rr_type {
            RrType::A => answer(&["www.z.test A 192.0.2.1"]).act(),
            _ => refused().act(),
        })
        .await;
    world
        .server("2001:db8::2", always(answer(&["www.z.test TXT text"])))
        .await;
    let types = [RecordType::A, RecordType::Txt];
    let answers = good(world.resolve("www.z.test", &types).await);
    assert_eq!(answers.txt, Some(vec!["text".to_owned()]));
    assert_eq!(world.questions(ZONE), ["www.z.test A", "www.z.test TXT"]);
}

#[tokio::test]
async fn a_server_that_fails_for_one_question_gives_the_address_of_another() {
    // The first server has no answer for the question, and knows the other server of its zone.
    let mut world = World::new();
    let ns = ["z.test NS ns1.z.test", "z.test NS ns2.z.test"];
    let glue = ["ns1.z.test A 198.51.100.2"];
    world.server(ROOT, always(referral(&ns, &glue))).await;
    world
        .server(ZONE, |asked| match (asked.name.as_str(), asked.rr_type) {
            ("ns2.z.test", RrType::A) => answer(&["ns2.z.test A 198.51.100.3"]).act(),
            ("www.z.test", _) => answer(&[]).code(ResponseCode::ServFail).act(),
            _ => answer(&[]).act(),
        })
        .await;
    world
        .server(OTHER, always(answer(&["www.z.test TXT text"])))
        .await;
    let answers = good(world.resolve("www.z.test", &[RecordType::Txt]).await);
    assert_eq!(answers.txt, Some(vec!["text".to_owned()]));
    assert_eq!(
        world.questions(ZONE),
        [
            "www.z.test TXT",
            "ns1.z.test A",
            "ns1.z.test AAAA",
            "ns2.z.test A"
        ]
    );
}

#[tokio::test]
async fn a_server_that_fails_for_one_question_gives_its_own_other_address() {
    let mut world = one_zone(|asked| match (asked.name.as_str(), asked.rr_type) {
        ("ns.z.test", RrType::A) => answer(&["ns.z.test A 198.51.100.2"]).act(),
        ("ns.z.test", _) => answer(&["ns.z.test AAAA 2001:db8::2"]).act(),
        _ => answer(&[]).code(ResponseCode::ServFail).act(),
    })
    .await;
    world
        .server("2001:db8::2", always(answer(&["www.z.test TXT text"])))
        .await;
    let answers = good(world.resolve("www.z.test", &[RecordType::Txt]).await);
    assert_eq!(answers.txt, Some(vec!["text".to_owned()]));
    assert_eq!(
        world.questions(ZONE),
        ["www.z.test TXT", "ns.z.test A", "ns.z.test AAAA"]
    );
}

#[tokio::test]
async fn a_silent_server_is_asked_before_the_lookups_of_the_names() {
    // Each of the 17 server names lies in a zone of its own, so their lookups would take more than
    // the 16 referrals of a request.
    let mut world = World::new();
    world.times(1000, 20_000);
    world
        .server(ROOT, |asked| {
            if !is_under(&asked.name, "z.test") {
                let zone = asked.name.trim_start_matches("ns.");
                return referral(
                    &[&format!("{zone} NS ns.{zone}")],
                    &[&format!("ns.{zone} A {THIRD}")],
                )
                .act();
            }
            let ns: Vec<String> = (0..17).map(|n| format!("z.test NS ns.s{n}.test")).collect();
            let ns: Vec<&str> = ns.iter().map(String::as_str).collect();
            let glue = ["ns.s0.test A 198.51.100.2", "ns.s1.test A 198.51.100.3"];
            referral(&ns, &glue).act()
        })
        .await;
    world
        .server(ZONE, |asked| match asked.rr_type {
            RrType::A => Vec::new(),
            _ => answer(&["www.z.test TXT text"]).act(),
        })
        .await;
    world
        .server(OTHER, |asked| match asked.rr_type {
            RrType::A => answer(&["www.z.test A 192.0.2.1"]).act(),
            _ => refused().act(),
        })
        .await;
    world.server(THIRD, always(answer(&[]))).await;
    let both = [RecordType::A, RecordType::Txt];
    let answers = good(world.resolve("www.z.test", &both).await);
    assert_eq!(answers.txt, Some(vec!["text".to_owned()]));
    assert_eq!(world.asked(ROOT).len(), 1);
    assert_eq!(world.asked(THIRD).len(), 0);
}

#[tokio::test]
async fn a_silent_server_that_only_a_lookup_finds_is_asked_after_the_lookups() {
    // The address of the server's name has a TTL of 0, so each type looks the name up again.
    let mut world = World::with_zones(&[("z.test", "ns.other.test"), ("other.test", OTHER)]).await;
    world.times(1000, 20_000);
    world
        .server(OTHER, |asked| match asked.rr_type {
            RrType::A => {
                let both = [
                    "ns.other.test A 198.51.100.2",
                    "ns.other.test A 198.51.100.4",
                ];
                answer(&both).ttl(0).act()
            }
            _ => answer(&[]).act(),
        })
        .await;
    world
        .server(ZONE, |asked| match asked.rr_type {
            RrType::A => Vec::new(),
            _ => answer(&["www.z.test TXT text"]).act(),
        })
        .await;
    world
        .server(THIRD, |asked| match asked.rr_type {
            RrType::A => answer(&["www.z.test A 192.0.2.1"]).act(),
            _ => refused().act(),
        })
        .await;
    let both = [RecordType::A, RecordType::Txt];
    let answers = good(world.resolve("www.z.test", &both).await);
    assert_eq!(answers.txt, Some(vec!["text".to_owned()]));
    let order = world.order();
    // The refusal, the lookup of the AAAA records, then the silent server.
    assert_eq!(order[order.len() - 3..], [THIRD, OTHER, ZONE]);
}

#[tokio::test]
async fn the_name_of_a_server_inside_its_dead_zone_costs_no_more_queries() {
    let mut world = servers_of_zone(&[ZONE, OTHER]).await;
    world.times(500, 20_000);
    for address in [ZONE, OTHER] {
        world.server(address, silent()).await;
    }
    assert_failed(
        &world.resolve("www.z.test", &[RecordType::A]).await,
        TIMEOUT,
    );
    for address in [ZONE, OTHER] {
        let mut questions = world.questions(address);
        questions.dedup();
        assert_eq!(questions, ["www.z.test A"]);
    }

    // The same for a dead server of the zone that the name lies in: no second wait for AAAA.
    let mut world = World::with_zones(&[("z.test", "ns.other.test"), ("other.test", OTHER)]).await;
    world.times(500, 20_000);
    world.server(OTHER, silent()).await;
    assert_failed(
        &world.resolve("www.z.test", &[RecordType::A]).await,
        TIMEOUT,
    );
    let mut questions = world.questions(OTHER);
    questions.dedup();
    assert_eq!(questions, ["ns.other.test A"]);
}

#[tokio::test]
async fn a_zone_whose_server_names_do_not_exist_fails_without_a_timeout() {
    let world = World::with_zones(&[("z.test", "ns.missing")]).await;
    assert_failed(&world.resolve("www.z.test", &[RecordType::A]).await, None);
}

#[tokio::test]
async fn servers_that_name_each_other_end_at_a_limit() {
    // Each zone names 40 servers in the other one, and none has an address. Each name is looked up
    // once at each depth, so the request does not go through all 40^4 ways.
    let mut world = World::new();
    world
        .server(ROOT, |asked| {
            let (zone, other) = if is_under(&asked.name, "one") {
                ("one", "two")
            } else {
                ("two", "one")
            };
            let ns: Vec<String> = (0..40)
                .map(|n| format!("{zone} NS ns{n}.{other}"))
                .collect();
            let ns: Vec<&str> = ns.iter().map(String::as_str).collect();
            referral(&ns, &[]).act()
        })
        .await;
    assert_failed(&world.resolve("www.one", &[RecordType::A]).await, LIMIT);
    // Both zones come from the cache after the first referrals.
    assert_eq!(world.total(), 2);
}

#[tokio::test]
async fn a_reserved_server_address_gets_no_packet() {
    // The listener is on a loopback address that the policy allows. The address that it stands for
    // is a reserved one.
    let mut world = World::with_zones(&[("z.test", "169.254.0.1")]).await;
    world
        .server("169.254.0.1", always(answer(&["www.z.test A 192.0.2.1"])))
        .await;
    assert_failed(&world.resolve("www.z.test", &[RecordType::A]).await, LIMIT);
    assert_eq!(world.order(), [ROOT]);

    // The same for an address that a lookup of the server's name gives.
    let mut world = World::with_zones(&[("z.test", "ns.other.test"), ("other.test", OTHER)]).await;
    world
        .server("169.254.0.1", always(answer(&["www.z.test A 192.0.2.1"])))
        .await;
    world
        .server(OTHER, |asked| match asked.rr_type {
            RrType::A => answer(&["ns.other.test A 169.254.0.1"]).act(),
            _ => answer(&[]).act(),
        })
        .await;
    assert_failed(&world.resolve("www.z.test", &[RecordType::A]).await, LIMIT);
    assert_eq!(world.asked("169.254.0.1").len(), 0);

    // The policy also checks the socket behind a mapped address.
    let mut world = one_zone(always(answer(&["www.z.test A 192.0.2.1"]))).await;
    let mapped: SocketAddr = "127.0.0.2:53".parse().expect("socket");
    world.map(ZONE, mapped);
    assert_failed(&world.resolve("www.z.test", &[RecordType::A]).await, LIMIT);

    // Another server of the zone still answers.
    let mut world = servers_of_zone(&["169.254.0.1", ZONE]).await;
    world
        .server("169.254.0.1", always(answer(&["www.z.test A 192.0.2.66"])))
        .await;
    world
        .server(ZONE, always(answer(&["www.z.test A 192.0.2.1"])))
        .await;
    let answers = good(world.resolve("www.z.test", &[RecordType::A]).await);
    assert_eq!(answers, a(&["192.0.2.1"]));
}

#[tokio::test]
async fn root_servers_can_have_a_port() {
    let world = one_zone(always(answer(&["www.z.test A 192.0.2.1"]))).await;
    let (udp, tcp) = bind_both("127.0.0.1").await;
    let elsewhere = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let root = udp.local_addr().expect("address");
    let handler = Box::new(delegate(&[("z.test", ZONE)]));
    tokio::spawn(serve(udp, tcp, elsewhere, handler, |_| {}));
    let config = world.config.clone().with_root_sockets([root]);
    good(resolve(&Resolver::new(config), "www.z.test", &[RecordType::A]).await);
    assert_eq!(world.order(), [ZONE]);
}

// ---------------------------------------------------------------------------------------------
// Answers and CNAME chains.

#[tokio::test]
async fn records_of_other_names_are_dropped() {
    let world = one_zone(always(
        answer(&[
            "w.z.test A 192.0.2.66",
            "www.z.test A 192.0.2.1",
            "www.z.test TXT text",
        ])
        .additional(&["www.z.test A 192.0.2.67"]),
    ))
    .await;
    let answers = good(world.resolve("www.z.test", &[RecordType::A]).await);
    assert_eq!(answers, a(&["192.0.2.1"]));
}

#[tokio::test]
async fn a_chain_inside_the_zone_is_followed_in_the_reply() {
    let world = one_zone(always(answer(&[
        "www.z.test CNAME web.z.test",
        "web.z.test A 192.0.2.1",
    ])))
    .await;
    // `CNAME` is no key when it was not asked.
    let answers = good(world.resolve("www.z.test", &[RecordType::A]).await);
    assert_eq!(answers, a(&["192.0.2.1"]));
    assert_eq!(world.asked(ZONE).len(), 1);
    let both = [RecordType::A, RecordType::Cname];
    let answers = good(world.resolve("www.z.test", &both).await);
    assert_eq!(answers.cname, Some(Some("web.z.test".into())));
    assert_eq!(answers.a, a(&["192.0.2.1"]).a);
}

#[tokio::test]
async fn a_chain_out_of_the_zone_is_asked_again() {
    // The address that the first server adds for a name of another zone does not count.
    let mut world = World::with_zones(&[("z.test", ZONE), ("other.test", OTHER)]).await;
    world
        .server(
            ZONE,
            always(answer(&[
                "www.z.test CNAME web.other.test",
                "web.other.test A 192.0.2.66",
            ])),
        )
        .await;
    world
        .server(OTHER, always(answer(&["web.other.test A 192.0.2.1"])))
        .await;
    let answers = good(world.resolve("www.z.test", &[RecordType::A]).await);
    assert_eq!(answers, a(&["192.0.2.1"]));
    assert_eq!(world.order(), [ROOT, ZONE, ROOT, OTHER]);
}

#[tokio::test]
async fn a_chain_into_a_delegated_child_zone_is_asked_again() {
    for with_ns in [true, false] {
        let mut world = one_zone(move |asked| {
            if is_under(&asked.name, "child.z.test") {
                return referral(
                    &["child.z.test NS ns.z.test"],
                    &["ns.z.test A 198.51.100.3"],
                )
                .act();
            }
            let reply = answer(&["www.z.test CNAME web.child.z.test"]);
            if with_ns {
                reply.authority(&["child.z.test NS ns.z.test"]).act()
            } else {
                reply.act()
            }
        })
        .await;
        world
            .server(OTHER, always(answer(&["web.child.z.test A 192.0.2.1"])))
            .await;
        let answers = good(world.resolve("www.z.test", &[RecordType::A]).await);
        assert_eq!(answers, a(&["192.0.2.1"]));
        // The second query goes to the closest zone in the cache, not to the root.
        assert_eq!(world.order(), [ROOT, ZONE, ZONE, OTHER]);
    }
}

#[tokio::test]
async fn a_chain_without_a_proof_of_its_end_is_asked_again() {
    // The target is in the same zone, and the reply holds only the link. The code NXDOMAIN and an
    // SOA record of a name that is no parent of the target prove nothing.
    let link = || answer(&["www.z.test CNAME web.z.test"]);
    for reply in [
        link(),
        link().code(ResponseCode::NXDomain),
        link().authority(&["w.z.test SOA"]),
        link().authority(&["test SOA"]),
    ] {
        let world = one_zone(move |asked| match asked.name.as_str() {
            "www.z.test" => reply.clone().act(),
            _ => answer(&["web.z.test A 192.0.2.1"]).act(),
        })
        .await;
        let answers = good(world.resolve("www.z.test", &[RecordType::A]).await);
        assert_eq!(answers, a(&["192.0.2.1"]));
        assert_eq!(world.questions(ZONE), ["www.z.test A", "web.z.test A"]);
    }
}

#[tokio::test]
async fn a_proved_end_of_a_chain_needs_no_further_query() {
    let both = [RecordType::Cname, RecordType::A];
    let link = || answer(&["www.z.test CNAME web.z.test"]).authority(&["z.test SOA"]);
    let mut chain = a(&[]);
    chain.cname = Some(Some("web.z.test".into()));

    let world = one_zone(always(link())).await;
    assert_eq!(good(world.resolve("www.z.test", &both).await), chain);
    assert_eq!(world.asked(ZONE).len(), 2);

    let world = one_zone(always(link().code(ResponseCode::NXDomain))).await;
    assert_no_name(&world.resolve("www.z.test", &both).await, chain);
    assert_eq!(world.asked(ZONE).len(), 2);
    assert_no_name(&world.resolve("www.z.test", &[RecordType::A]).await, a(&[]));
}

#[tokio::test]
async fn a_reply_without_a_link_needs_no_proof() {
    for soa in [true, false] {
        let end = |reply: Reply| {
            if soa {
                reply.authority(&["z.test SOA"])
            } else {
                reply
            }
        };
        let world = one_zone(always(end(answer(&[])))).await;
        assert_eq!(
            good(world.resolve("www.z.test", &[RecordType::A]).await),
            a(&[])
        );
        assert_eq!(world.asked(ZONE).len(), 1);

        let world = one_zone(always(end(no_name()))).await;
        assert_no_name(&world.resolve("www.z.test", &[RecordType::A]).await, a(&[]));
        assert_eq!(world.asked(ZONE).len(), 1);
    }
}

#[tokio::test]
async fn an_authoritative_reply_can_be_a_referral() {
    let child = || {
        answer(&[])
            .authority(&["www.z.test NS ns.z.test"])
            .additional(&["ns.z.test A 198.51.100.3"])
    };
    let mut world = one_zone(always(child())).await;
    world
        .server(OTHER, always(answer(&["www.z.test A 192.0.2.1"])))
        .await;
    let answers = good(world.resolve("www.z.test", &[RecordType::A]).await);
    assert_eq!(answers, a(&["192.0.2.1"]));

    // With an SOA record, or with NXDOMAIN, it is an answer.
    let world = one_zone(always(child().authority(&["z.test SOA"]))).await;
    assert_eq!(
        good(world.resolve("www.z.test", &[RecordType::A]).await),
        a(&[])
    );
    let world = one_zone(always(child().code(ResponseCode::NXDomain))).await;
    assert_no_name(&world.resolve("www.z.test", &[RecordType::A]).await, a(&[]));
}

#[tokio::test]
async fn cname_asks_for_the_first_link_only() {
    let world = one_zone(always(answer(&[
        "www.z.test CNAME web.other.test",
        "web.other.test CNAME end.other.test",
    ])))
    .await;
    let answers = good(world.resolve("www.z.test", &[RecordType::Cname]).await);
    assert_eq!(answers.cname, Some(Some("web.other.test".into())));
    assert_eq!(world.total(), 2);

    let world = one_zone(always(answer(&[]))).await;
    let answers = good(world.resolve("www.z.test", &[RecordType::Cname]).await);
    assert_eq!(answers.cname, Some(None));
}

#[tokio::test]
async fn a_pointer_follows_classless_reverse_delegation() {
    let mut world = World::with_zones(&[("2.0.192.in-addr.arpa", ZONE), ("z.test", OTHER)]).await;
    world
        .server(ZONE, |asked| match asked.name.as_str() {
            "5.2.0.192.in-addr.arpa" => {
                answer(&["5.2.0.192.in-addr.arpa CNAME 5.0/25.2.0.192.in-addr.arpa"]).act()
            }
            _ => referral(
                &["0/25.2.0.192.in-addr.arpa NS ns.2.0.192.in-addr.arpa"],
                &["ns.2.0.192.in-addr.arpa A 198.51.100.3"],
            )
            .act(),
        })
        .await;
    world
        .server(
            OTHER,
            always(answer(&["5.0/25.2.0.192.in-addr.arpa PTR Mail.z.test"])),
        )
        .await;
    let answers = good(
        world
            .resolve("5.2.0.192.in-addr.arpa", &[RecordType::Ptr])
            .await,
    );
    assert_eq!(answers.ptr, Some(vec!["mail.z.test".into()]));

    // As the value of `CNAME`, a name of that form has no place in the response.
    let resolved = world
        .resolve("5.2.0.192.in-addr.arpa", &[RecordType::Cname])
        .await;
    assert_failed(&resolved, MALFORMED);
}

// ---------------------------------------------------------------------------------------------
// Values.

#[tokio::test]
async fn every_type_has_its_values() {
    let world = one_zone(|asked| {
        match asked.rr_type {
            RrType::A => answer(&["z.test A 192.0.2.1", "z.test A 192.0.2.2"]),
            RrType::AAAA => answer(&["z.test AAAA 2001:db8:0::1"]),
            RrType::MX => answer(&["z.test MX 10 Mail.z.test", "z.test MX 0 ."]),
            RrType::NS => answer(&["z.test NS NS.z.test"]),
            RrType::TXT => {
                let mut reply = answer(&[]);
                let data = RData::TXT(txt(&[b"v=spf1 ", b"-all\xff"]));
                reply
                    .message
                    .answers
                    .push(Record::from_rdata(name("z.test"), 300, data));
                reply
            }
            RrType::CAA => {
                let mut reply = answer(&[]);
                let mut caa = CAA::new_issue(true, None, Vec::new());
                caa.reserved_flags = 1;
                caa.value = b"ca.test\xff".to_vec();
                let data = RData::CAA(caa);
                reply
                    .message
                    .answers
                    .push(Record::from_rdata(name("z.test"), 300, data));
                reply
            }
            _ => answer(&[]),
        }
        .act()
    })
    .await;
    let types = [
        RecordType::A,
        RecordType::Aaaa,
        RecordType::Cname,
        RecordType::Mx,
        RecordType::Ns,
        RecordType::Txt,
        RecordType::Caa,
        RecordType::Ptr,
    ];
    let resolved = world.resolve("z.test", &types).await;
    let line = Response::Resolved(resolved).to_line().expect("line");
    assert_eq!(
        line,
        concat!(
            r#"{"ok":true,"name":"z.test","rcode":"noerror","error":null,"answers":{"#,
            r#""A":["192.0.2.1","192.0.2.2"],"AAAA":["2001:db8::1"],"CNAME":null,"#,
            r#""MX":[{"preference":10,"exchange":"mail.z.test"},{"preference":0,"exchange":"."}],"#,
            r#""NS":["ns.z.test"],"TXT":["v=spf1 -all\u{fffd}"],"#,
            r#""CAA":[{"flags":129,"tag":"issue","value":"ca.test\u{fffd}"}],"PTR":[]}}"#
        )
        .replace("\\u{fffd}", "\u{fffd}")
    );
}

#[tokio::test]
async fn long_texts_are_cut_between_characters() {
    // 4095 bytes, then a character of two bytes across the limit.
    let long = format!("{}é", "x".repeat(MAX_TEXT - 1));
    let world = one_zone(move |asked| {
        if !asked.tcp {
            return answer(&[]).truncated().act();
        }
        let data = if asked.rr_type == RrType::TXT {
            let strings: Vec<&[u8]> = long.as_bytes().chunks(255).collect();
            RData::TXT(txt(&strings))
        } else {
            let mut caa = CAA::new_issue(false, None, Vec::new());
            caa.value = long.clone().into_bytes();
            RData::CAA(caa)
        };
        let mut reply = answer(&[]);
        reply
            .message
            .answers
            .push(Record::from_rdata(name("z.test"), 300, data));
        reply.act()
    })
    .await;
    let answers = good(
        world
            .resolve("z.test", &[RecordType::Txt, RecordType::Caa])
            .await,
    );
    let cut = "x".repeat(MAX_TEXT - 1);
    assert_eq!(answers.txt, Some(vec![cut.clone()]));
    assert_eq!(answers.caa.expect("caa")[0].value, cut);
}

#[tokio::test]
async fn a_name_of_another_form_in_the_response_is_malformed() {
    for (record_type, text) in [
        (RecordType::Ns, "z.test NS a/b.z.test"),
        (RecordType::Ns, "z.test NS ."),
        (RecordType::Mx, "z.test MX 1 -a.z.test"),
        (RecordType::Ptr, "z.test PTR a b.z.test"),
    ] {
        let world = one_zone(always(answer(&[text]))).await;
        assert_failed(&world.resolve("z.test", &[record_type]).await, MALFORMED);
    }
    // A dot inside a label is not a dot between two.
    let world = one_zone(|_| {
        let target = Name::from_labels([&b"a.b"[..], b"test"]).expect("name");
        let mut reply = answer(&[]);
        let data = RData::NS(NS(target));
        reply
            .message
            .answers
            .push(Record::from_rdata(name("z.test"), 300, data));
        reply.act()
    })
    .await;
    assert_failed(&world.resolve("z.test", &[RecordType::Ns]).await, MALFORMED);
}

#[tokio::test]
async fn a_name_of_another_form_in_the_request_sends_nothing() {
    let world = World::with_zones(&[]).await;
    for name in ["", ".", "www.z.test.", "WWW.z.test", "a/b.test"] {
        let resolved = world.resolver().resolve(name, &[RecordType::A]).await;
        assert_failed(&resolved, MALFORMED);
    }
    assert_eq!(world.total(), 0);
}

// ---------------------------------------------------------------------------------------------
// Limits.

/// A chain of links `<from>.z.test` to `<to>.z.test`.
fn links(from: usize, to: usize) -> Vec<String> {
    (from..to)
        .map(|n| format!("c{n}.z.test CNAME c{}.z.test", n + 1))
        .collect()
}

fn answer_all(records: &[String]) -> Reply {
    answer(&records.iter().map(String::as_str).collect::<Vec<_>>())
}

#[tokio::test]
async fn a_chain_has_eight_links_at_most() {
    for (count, fits) in [(8, true), (9, false)] {
        // In one reply, and over two replies.
        for split in [count, 5] {
            let world = one_zone(move |asked| {
                let from = if asked.name == "c0.z.test" { 0 } else { split };
                let to = if from == 0 { split } else { count };
                let mut records = links(from, to);
                if to == count {
                    records.push(format!("c{count}.z.test A 192.0.2.1"));
                }
                answer_all(&records).act()
            })
            .await;
            let resolved = world.resolve("c0.z.test", &[RecordType::A]).await;
            if fits {
                assert_eq!(good(resolved), a(&["192.0.2.1"]));
                // The count starts again with the next type.
                let twice = [RecordType::A, RecordType::A];
                let resolved = world.resolver().resolve("c0.z.test", &twice).await;
                assert_eq!(resolved.rcode, Rcode::Noerror);
            } else {
                assert_failed(&resolved, LIMIT);
            }
        }
    }
}

#[tokio::test]
async fn a_chain_that_loops_is_a_limit() {
    // In one reply, over two replies, and to the name itself.
    let world = one_zone(always(answer(&[
        "a.z.test CNAME b.z.test",
        "b.z.test CNAME a.z.test",
    ])))
    .await;
    assert_failed(&world.resolve("a.z.test", &[RecordType::A]).await, LIMIT);
    assert_eq!(world.asked(ZONE).len(), 1);

    let world = one_zone(|asked| match asked.name.as_str() {
        "a.z.test" => answer(&["a.z.test CNAME b.z.test"]).act(),
        _ => answer(&["b.z.test CNAME A.z.test"]).act(),
    })
    .await;
    assert_failed(&world.resolve("a.z.test", &[RecordType::A]).await, LIMIT);
    assert_eq!(world.asked(ZONE).len(), 2);

    let world = one_zone(always(answer(&["a.z.test CNAME a.z.test"]))).await;
    assert_failed(&world.resolve("a.z.test", &[RecordType::A]).await, LIMIT);
}

#[tokio::test]
async fn a_request_follows_16_referrals_at_most() {
    for (count, fits) in [(16, true), (17, false)] {
        // Every zone has the same server, which refers one label further down each time.
        let deep = vec!["a"; 20].join(".");
        let full = format!("{deep}.test");
        let name = full.clone();
        let mut world = World::new();
        let mut asked_before = 0;
        world
            .server(ROOT, move |_| {
                asked_before += 1;
                if asked_before > count {
                    return answer(&[&format!("{name} A 192.0.2.1")]).act();
                }
                let labels: Vec<&str> = name.split('.').collect();
                let zone = labels[labels.len() - asked_before..].join(".");
                referral(
                    &[&format!("{zone} NS ns.{zone}")],
                    &[&format!("ns.{zone} A {ROOT}")],
                )
                .act()
            })
            .await;
        let resolved = world.resolve(&full, &[RecordType::A]).await;
        assert_eq!(world.total(), 17);
        if fits {
            assert_eq!(good(resolved), a(&["192.0.2.1"]));
        } else {
            assert_failed(&resolved, LIMIT);
        }
    }
}

/// A root server that refers to `z.test` with this many addresses, all of one server.
async fn many_servers(world: &mut World, count: usize, handler: Handler) {
    let glue: Vec<String> = (0..count)
        .map(|n| format!("ns.z.test A 192.0.2.{}", n + 1))
        .collect();
    let glue: Vec<&str> = glue.iter().map(String::as_str).collect();
    world
        .server(ROOT, always(referral(&["z.test NS ns.z.test"], &glue)))
        .await;
    world.server(ZONE, handler).await;
    let socket = world.sockets[ZONE];
    for n in 0..count {
        world.map(&format!("192.0.2.{}", n + 1), socket);
    }
}

#[tokio::test]
async fn a_request_sends_64_queries_at_most() {
    for (refusals, fits) in [(62, true), (63, false)] {
        let mut world = World::new();
        let mut asked_before = 0;
        let handler = move |_: &Asked| {
            asked_before += 1;
            if asked_before <= refusals {
                refused().act()
            } else {
                answer(&["www.z.test A 192.0.2.1"]).act()
            }
        };
        many_servers(&mut world, 64, Box::new(handler)).await;
        let resolved = world.resolve("www.z.test", &[RecordType::A]).await;
        assert_eq!(world.total(), 64);
        if fits {
            assert_eq!(good(resolved), a(&["192.0.2.1"]));
        } else {
            assert_failed(&resolved, LIMIT);
        }
    }
}

#[tokio::test]
async fn the_queries_count_over_all_types() {
    // The first two types take 1 + 30 and 30 queries, and the third finds 3 left.
    let mut world = World::new();
    let mut asked_before = 0;
    let handler = move |asked: &Asked| {
        asked_before += 1;
        if asked_before % 30 != 0 {
            return refused().act();
        }
        match asked.rr_type {
            RrType::A => answer(&["www.z.test A 192.0.2.1"]).act(),
            _ => answer(&[]).act(),
        }
    };
    many_servers(&mut world, 30, Box::new(handler)).await;
    let types = [RecordType::A, RecordType::Aaaa, RecordType::Txt];
    assert_eq!(
        good(world.resolve("www.z.test", &types[..2]).await).a,
        a(&["192.0.2.1"]).a
    );
    let before = world.total();
    assert_eq!(before, 61);
    assert_failed(&world.resolve("www.z.test", &types).await, LIMIT);
    assert_eq!(world.total() - before, 64);
}

#[tokio::test]
async fn server_names_lead_four_levels_deep_at_most() {
    for (levels, fits) in [(4, true), (5, false)] {
        // The server of each zone has its name in the next zone. Only the last has glue.
        let mut zones: Vec<(String, String)> = (0..levels)
            .map(|n| (format!("z{n}.test"), format!("ns.z{}.test", n + 1)))
            .collect();
        zones.push((format!("z{levels}.test"), ZONE.to_owned()));
        let zones: Vec<(&str, &str)> = zones
            .iter()
            .map(|(a, b)| (a.as_str(), b.as_str()))
            .collect();
        let mut world = World::with_zones(&zones).await;
        world
            .server(ZONE, |asked| {
                let address = if asked.name.starts_with("ns.") {
                    ZONE
                } else {
                    "192.0.2.1"
                };
                answer(&[&format!("{} A {address}", asked.name)]).act()
            })
            .await;
        let resolved = world.resolve("www.z0.test", &[RecordType::A]).await;
        if fits {
            assert_eq!(good(resolved), a(&["192.0.2.1"]));
        } else {
            assert_failed(&resolved, LIMIT);
        }
    }
}

#[tokio::test]
async fn a_list_is_cut_to_64_entries() {
    for (count, error) in [(MAX_ENTRIES, None), (MAX_ENTRIES + 1, LIMIT)] {
        let world = one_zone(move |_| {
            let records: Vec<String> = (0..count)
                .map(|n| format!("z.test A 192.0.2.{n}"))
                .collect();
            answer_all(&records).act()
        })
        .await;
        let resolved = world.resolve("z.test", &[RecordType::A]).await;
        assert_eq!((resolved.rcode, resolved.error), (Rcode::Noerror, error));
        let expected: Vec<String> = (0..MAX_ENTRIES).map(|n| format!("192.0.2.{n}")).collect();
        let expected: Vec<&str> = expected.iter().map(String::as_str).collect();
        assert_eq!(resolved.answers, a(&expected));
    }
}

#[tokio::test]
async fn a_request_ends_at_its_deadline() {
    // Four silent servers would take 8 seconds. The second type starts after the first succeeded.
    let handler = |asked: &Asked| match asked.rr_type {
        RrType::A => answer(&["www.z.test A 192.0.2.1"]).act(),
        _ => Vec::new(),
    };
    let mut world = World::new();
    many_servers(&mut world, 4, Box::new(handler)).await;
    world.times(2000, 1000);
    let start = Instant::now();
    let both = [RecordType::A, RecordType::Aaaa];
    assert_failed(&world.resolve("www.z.test", &both).await, TIMEOUT);
    let elapsed = start.elapsed();
    assert!(elapsed >= Duration::from_millis(1000), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(6), "{elapsed:?}");

    // A late reply before the deadline counts.
    let mut world = one_zone(|_| {
        let reply = answer(&["www.z.test A 192.0.2.1"]);
        vec![Act::Late(Duration::from_millis(500), reply)]
    })
    .await;
    world.times(10_000, 10_000);
    good(world.resolve("www.z.test", &[RecordType::A]).await);
}

// ---------------------------------------------------------------------------------------------
// The result over several types.

#[tokio::test]
async fn a_failed_type_ends_the_request() {
    let world = one_zone(|asked| match asked.rr_type {
        RrType::A => answer(&["www.z.test A 192.0.2.1"]).act(),
        _ => refused().act(),
    })
    .await;
    let types = [RecordType::A, RecordType::Aaaa, RecordType::Txt];
    assert_failed(&world.resolve("www.z.test", &types).await, None);
    // No type after the failed one is asked. The server's name is, for another address.
    assert_eq!(
        world.questions(ZONE),
        [
            "www.z.test A",
            "www.z.test AAAA",
            "ns.z.test A",
            "ns.z.test AAAA"
        ]
    );
}

#[tokio::test]
async fn servers_that_contradict_each_other_fail() {
    for (no_name_for, types) in [
        (RrType::AAAA, [RecordType::A, RecordType::Aaaa]),
        (RrType::A, [RecordType::A, RecordType::Aaaa]),
        (RrType::CNAME, [RecordType::Cname, RecordType::A]),
    ] {
        let world = one_zone(move |asked| {
            if asked.rr_type == no_name_for {
                no_name().act()
            } else {
                answer(&[]).act()
            }
        })
        .await;
        assert_failed(&world.resolve("www.z.test", &types).await, None);
    }
}

#[tokio::test]
async fn no_name_without_a_chain() {
    let world = one_zone(always(no_name().authority(&["z.test SOA"]))).await;
    let types = [RecordType::A, RecordType::Cname, RecordType::Txt];
    let expected = Answers {
        a: Some(Vec::new()),
        cname: Some(None),
        txt: Some(Vec::new()),
        ..Answers::default()
    };
    assert_no_name(&world.resolve("www.z.test", &types).await, expected);
}

// ---------------------------------------------------------------------------------------------
// The cache.

#[tokio::test]
async fn zone_cuts_stay_until_clear_and_answers_never() {
    let world = one_zone(always(answer(&["www.z.test A 192.0.2.1"]))).await;
    let resolver = world.resolver();
    good(resolve(&resolver, "www.z.test", &[RecordType::A]).await);
    good(resolve(&resolver, "www.z.test", &[RecordType::A]).await);
    assert_eq!(world.order(), [ROOT, ZONE, ZONE]);
    resolver.clear();
    good(resolve(&resolver, "www.z.test", &[RecordType::A]).await);
    assert_eq!(world.order(), [ROOT, ZONE, ZONE, ROOT, ZONE]);
}

#[tokio::test]
async fn the_address_of_a_looked_up_server_stays_with_its_zone() {
    let mut world = World::with_zones(&[("z.test", "ns.other.test"), ("other.test", OTHER)]).await;
    world
        .server(OTHER, always(answer(&["ns.other.test A 198.51.100.2"])))
        .await;
    world
        .server(ZONE, always(answer(&["www.z.test A 192.0.2.1"])))
        .await;
    let resolver = world.resolver();
    for _ in 0..2 {
        good(resolve(&resolver, "www.z.test", &[RecordType::A]).await);
    }
    assert_eq!(world.order(), [ROOT, ROOT, OTHER, ZONE, ZONE]);
}

#[tokio::test]
async fn the_address_that_helped_stays_first_and_the_others_stay_too() {
    const OLD: &str = "198.51.100.66";
    let mut world = World::with_zones(&[("z.test", "ns.other.test"), ("other.test", OTHER)]).await;
    let both = [
        "ns.other.test A 198.51.100.66",
        "ns.other.test A 198.51.100.2",
    ];
    world.server(OTHER, always(answer(&both))).await;
    // Each address answers for one type only.
    world
        .server(OLD, |asked| match asked.rr_type {
            RrType::A => refused().act(),
            _ => answer(&["www.z.test TXT text"]).act(),
        })
        .await;
    world
        .server(ZONE, |asked| match asked.rr_type {
            RrType::A => answer(&["www.z.test A 192.0.2.1"]).act(),
            _ => refused().act(),
        })
        .await;
    let resolver = world.resolver();
    for record_type in [RecordType::A, RecordType::A, RecordType::Txt] {
        good(resolve(&resolver, "www.z.test", &[record_type]).await);
    }
    // The second request goes to the address that helped. The third finds the old one without a
    // new lookup.
    assert_eq!(
        world.order(),
        [ROOT, ROOT, OTHER, OLD, ZONE, ZONE, ZONE, OLD]
    );
}

#[tokio::test]
async fn a_zone_cut_ends_with_its_smallest_ttl() {
    // TTL 0 is for the request alone.
    let mut world = World::new();
    let cut = referral(&["z.test NS ns.z.test"], &["ns.z.test A 198.51.100.2"]);
    world.server(ROOT, always(cut.ttl(0))).await;
    world
        .server(ZONE, always(answer(&["www.z.test A 192.0.2.1"])))
        .await;
    let resolver = world.resolver();
    for _ in 0..2 {
        good(resolve(&resolver, "www.z.test", &[RecordType::A]).await);
    }
    assert_eq!(world.order(), [ROOT, ZONE, ROOT, ZONE]);
}

#[tokio::test]
async fn a_dropped_request_leaves_the_resolver_usable() {
    let mut first = true;
    let world = one_zone(move |_| {
        if std::mem::take(&mut first) {
            Vec::new()
        } else {
            answer(&["www.z.test A 192.0.2.1"]).act()
        }
    })
    .await;
    let resolver = world.resolver();
    let dropped = resolver.resolve("www.z.test", &[RecordType::A]);
    let wait = Duration::from_millis(500);
    assert!(tokio::time::timeout(wait, dropped).await.is_err());
    good(resolve(&resolver, "www.z.test", &[RecordType::A]).await);
}

#[tokio::test]
async fn resolvers_of_one_configuration_share_the_pace() {
    const GAP: Duration = Duration::from_millis(100);
    let mut world = one_zone(always(answer(&["www.z.test A 192.0.2.1"]))).await;
    world.config = world.config.clone().with_pace(GAP);
    let start = Instant::now();
    let (one, two) = tokio::join!(
        world.resolve("www.z.test", &[RecordType::A]),
        world.resolve("www.z.test", &[RecordType::A])
    );
    good(one);
    good(two);
    assert_eq!(world.total(), 4);
    assert!(start.elapsed() >= 3 * GAP);
}

#[tokio::test]
async fn a_request_dropped_during_its_wait_takes_no_turn() {
    // No test runs this long, so a turn comes only when the clock moves.
    const GAP_MS: u64 = 1_000_000;
    const GAP: Duration = Duration::from_millis(GAP_MS);
    let mut world = one_zone(always(answer(&["www.z.test A 192.0.2.1"]))).await;
    // The reply to a query can still be on its way when the clock moves by a gap. The first resend
    // comes after two gaps, so the move does not pass it.
    world.times(10 * GAP_MS, 100 * GAP_MS);
    world.config = world.config.clone().with_pace(GAP);
    let start = Instant::now();
    // Each of these waits for a turn after the first query, and is dropped before it. The first one
    // is dropped only after its query to the root server.
    for _ in 0..5 {
        let resolver = world.resolver();
        let dropped = resolver.resolve("www.z.test", &[RecordType::A]);
        let wait = async {
            world.wait_asked(ROOT, 1).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        tokio::select! {
            biased;
            resolved = dropped => panic!("no wait for a turn: {resolved:?}"),
            () = wait => {}
        }
    }
    assert_eq!(world.order(), [ROOT]);
    // One gap for each of its two queries.
    let steps = async {
        clock::pass(GAP).await;
        world.wait_asked(ROOT, 2).await;
        clock::pass(GAP).await;
    };
    good(clock::beside(world.resolve("www.z.test", &[RecordType::A]), steps).await);
    assert_eq!(world.order(), [ROOT, ROOT, ZONE]);
    // The turns of the dropped requests would add 4 gaps.
    assert!(start.elapsed() < 5 * GAP);
}

/// The lookup service can run a request on any thread.
#[test]
fn a_request_can_move_between_threads() {
    fn is_send<T: Send>(_: T) {}
    let resolver = World::new().resolver();
    is_send(resolver.resolve("www.z.test", &[RecordType::A]));
}
