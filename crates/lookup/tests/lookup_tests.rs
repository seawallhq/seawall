//! The service with scripted DNS servers on 127.0.0.1. No test sends a packet off the machine.
//!
//! The root server and the server of the zone `test` stand for two addresses of a documentation
//! block, through the address map of the feature `test-ranges`.
#![cfg(feature = "test-ranges")]

use crate::common;

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{Folder, PATIENCE};
use domain::dns::ResolverConfig;
use domain::dns::proto::op::{Message, MessageType, OpCode};
use domain::dns::proto::rr::rdata::{A, AAAA, NS, TXT};
use domain::dns::proto::rr::{Name, RData, Record, RecordType as RrType};
use domain::line::{Line, read_line};
use domain::lookup::{
    Answer, DnsProof, MAX_RESPONSE, ProofError, Rcode, RecordType, Refusal, Request, ResolveError,
    Resolved, Response, ServerAnswer, parse_response,
};
use domain::net::Policy;
use domain::proof::{proved, record_value};
use lookup::{LINE_TIME, MAX_CONNECTIONS, QUERY_GAP, Service};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UdpSocket, UnixStream};
use tokio::sync::Semaphore;
use tokio::time::{Instant, sleep, timeout};

const ROOT: &str = "198.51.100.1";
const ZONE: &str = "198.51.100.2";
const RUN_A: Option<&str> = Some("r000000000000000a");
const RUN_B: Option<&str> = Some("r000000000000000b");

const TOKEN: &str = "abababababababababababababababababababababababababababababababab";

/// The size of the TXT records of `big.test`. Each byte is six in JSON.
const BIG: usize = 15 * 16 * 255;

// ---------------------------------------------------------------------------------------------
// The DNS servers and the service.

/// The service and its DNS servers.
struct World {
    folder: Folder,
    /// The queries, as `<server> <name>`, without the TCP ones.
    log: Arc<Mutex<Vec<String>>>,
    /// Lets one query for `slow.test`, or for a name below `late.test`, have its reply.
    release: Arc<Semaphore>,
}

impl World {
    async fn new() -> Self {
        World::with(|config| config, Policy::loopback_for_tests()).await
    }

    /// A world where a query without a reply holds its run for longer than `PATIENCE`.
    async fn patient() -> Self {
        let times = |config: ResolverConfig| config.with_times(3 * PATIENCE, 4 * PATIENCE);
        World::with(times, Policy::loopback_for_tests()).await
    }

    async fn with(change: impl Fn(ResolverConfig) -> ResolverConfig, policy: Policy) -> Self {
        let world = World {
            folder: Folder::new(),
            log: Arc::default(),
            release: Arc::new(Semaphore::new(0)),
        };
        let root: IpAddr = ROOT.parse().expect("address");
        let mut config = ResolverConfig::new([root], policy);
        for server in [ROOT, ZONE] {
            let socket = world.server(server).await;
            config = config.with_server(server.parse().expect("address"), socket);
        }
        let listener = lookup::bind(&world.folder.socket()).await.expect("bind");
        tokio::spawn(lookup::serve(listener, Service::new(change(config))));
        world
    }

    /// A server that stands for the address, over UDP and TCP on one port.
    async fn server(&self, address: &'static str) -> SocketAddr {
        let (udp, tcp) = loop {
            let udp = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
            // The port can be taken for TCP.
            if let Ok(tcp) = TcpListener::bind(udp.local_addr().expect("address")).await {
                break (Arc::new(udp), tcp);
            }
        };
        let socket = udp.local_addr().expect("address");
        let (log, release) = (self.log.clone(), self.release.clone());
        tokio::spawn(async move {
            let mut buffer = [0; 1500];
            loop {
                let (length, from) = udp.recv_from(&mut buffer).await.expect("receive");
                let query = Message::from_vec(&buffer[..length]).expect("a query");
                let name = name_of(&query);
                log.lock().expect("log").push(format!("{address} {name}"));
                let (udp, release) = (udp.clone(), release.clone());
                tokio::spawn(async move {
                    if (name == "slow.test" || name.ends_with(".late.test")) && address == ZONE {
                        release.acquire().await.expect("release").forget();
                    }
                    if let Some(bytes) = reply(address, &query, &name, false) {
                        udp.send_to(&bytes, from).await.expect("send");
                    }
                });
            }
        });
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = tcp.accept().await.expect("accept");
                let mut bytes = vec![0; stream.read_u16().await.expect("length").into()];
                stream.read_exact(&mut bytes).await.expect("query");
                let query = Message::from_vec(&bytes).expect("a query");
                let bytes = reply(address, &query, &name_of(&query), true).expect("reply");
                let length = u16::try_from(bytes.len()).expect("length");
                stream.write_all(&length.to_be_bytes()).await.expect("send");
                stream.write_all(&bytes).await.expect("send");
            }
        });
        socket
    }

    /// How many queries for the name the server of the address got. A repeat counts too.
    fn asked(&self, address: &str, name: &str) -> usize {
        let entry = format!("{address} {name}");
        let log = self.log.lock().expect("log");
        log.iter().filter(|asked| **asked == entry).count()
    }

    /// How many queries the root server got.
    fn root_asked(&self) -> usize {
        let log = self.log.lock().expect("log");
        log.iter().filter(|asked| asked.starts_with(ROOT)).count()
    }

    /// Waits until the server of the zone has a query for the name.
    async fn wait_for(&self, name: &str) {
        let asked = async {
            while self.asked(ZONE, name) == 0 {
                sleep(Duration::from_millis(5)).await;
            }
        };
        timeout(PATIENCE, asked).await.expect("a query");
    }

    async fn connect(&self) -> Caller {
        let stream = UnixStream::connect(self.folder.socket()).await;
        Caller(BufReader::new(stream.expect("connect")))
    }

    /// Sends a request and leaves its response for later.
    async fn send(&self, request: &Request) -> Caller {
        let mut caller = self.connect().await;
        let line = request.to_line().expect("line") + "\n";
        caller.write(line.as_bytes()).await;
        caller
    }

    async fn ask(&self, request: &Request) -> Response {
        self.send(request).await.response(request).await
    }

    /// The outcome of a `resolve` for the A records of the name.
    async fn resolve(&self, run: Option<&str>, name: &str) -> Response {
        self.ask(&resolve(run, name, &[RecordType::A])).await
    }

    /// The same `resolve` until it is not `busy`, for at most `time`. It must be shorter than what
    /// would free the service without the behavior under test.
    async fn resolve_when_free(&self, run: Option<&str>, name: &str, time: Duration) -> Response {
        let free = async {
            loop {
                let response = self.resolve(run, name).await;
                if !is_busy(&response) {
                    return response;
                }
                sleep(Duration::from_millis(10)).await;
            }
        };
        timeout(time, free).await.expect("free")
    }

    async fn end_run(&self, run: Option<&str>) {
        let run = run.expect("a run").to_owned();
        assert_eq!(self.ask(&Request::EndRun { run }).await, Response::Ended);
    }
}

struct Caller(BufReader<UnixStream>);

impl Caller {
    async fn write(&mut self, bytes: &[u8]) {
        self.0.get_mut().write_all(bytes).await.expect("send");
    }

    async fn line(&mut self) -> Line {
        let line = read_line(&mut self.0, MAX_RESPONSE);
        timeout(PATIENCE, line)
            .await
            .expect("in time")
            .expect("read")
    }

    /// The response, which must be the only line.
    async fn response(mut self, request: &Request) -> Response {
        let Line::Whole(line) = self.line().await else {
            panic!("no response");
        };
        assert_eq!(self.line().await, Line::End);
        parse_response(request, &line).expect("a valid response")
    }
}

fn resolve(run: Option<&str>, name: &str, types: &[RecordType]) -> Request {
    Request::Resolve {
        run: run.map(str::to_owned),
        name: name.to_owned(),
        types: types.to_vec(),
    }
}

fn resolve_agreed(run: Option<&str>, name: &str) -> Request {
    Request::ResolveAgreed {
        run: run.map(str::to_owned),
        name: name.to_owned(),
        record_type: RecordType::A,
    }
}

fn prove(run: Option<&str>, domain: &str) -> Request {
    Request::ProofDns {
        run: run.map(str::to_owned),
        domain: domain.to_owned(),
        token: TOKEN.to_owned(),
    }
}

fn proof(response: Response) -> DnsProof {
    match response {
        Response::Proof(proof) => proof,
        other => panic!("{other:?}"),
    }
}

fn is_busy(response: &Response) -> bool {
    matches!(response, Response::Refused(refused) if refused.error == Refusal::Busy)
}

fn resolved(response: Response) -> Resolved {
    match response {
        Response::Resolved(resolved) => resolved,
        other => panic!("{other:?}"),
    }
}

/// Checks that the response holds the A record of the names here.
fn assert_answered(response: Response) {
    let resolved = resolved(response);
    assert_eq!((resolved.rcode, resolved.error), (Rcode::Noerror, None));
    assert_eq!(resolved.answers.a, Some(vec![[192, 0, 2, 1].into()]));
}

fn name_of(query: &Message) -> String {
    let labels = query.queries[0].name.iter();
    let labels: Vec<_> = labels.map(String::from_utf8_lossy).collect();
    labels.join(".").to_lowercase()
}

/// The reply of a server: the root server refers to the one of `test`, which answers by name.
fn reply(address: &str, query: &Message, name: &str, tcp: bool) -> Option<Vec<u8>> {
    let mut reply = Message::new(query.metadata.id, MessageType::Response, OpCode::Query);
    reply.queries = query.queries.clone();
    let record = |owner: &str, data| {
        let labels = owner.split('.').map(str::as_bytes);
        Record::from_rdata(Name::from_labels(labels).expect("name"), 300, data)
    };
    if address == ROOT {
        let ns = Name::from_labels(["ns", "test"].map(str::as_bytes)).expect("name");
        reply.authorities.push(record("test", RData::NS(NS(ns))));
        let glue = A(ZONE.parse().expect("address"));
        reply.additionals.push(record("ns.test", RData::A(glue)));
        return Some(reply.to_vec().expect("encode"));
    }
    reply.metadata.authoritative = true;
    match (name, query.queries[0].query_type) {
        ("silent.test", _) => return None,
        // The id, and then no header.
        ("broken.test", _) => {
            return Some([&query.metadata.id.to_be_bytes()[..], &[0x84]].concat());
        }
        ("big.test", _) if !tcp => reply.metadata.truncation = true,
        ("big.test", _) => {
            for _ in 0..15 {
                let strings = [&[1; 255][..]; 16];
                let data = TXT::try_new(strings.into_iter()).expect("strings");
                reply.answers.push(record(name, RData::TXT(data)));
            }
        }
        ("test", RrType::NS) => {
            let ns = Name::from_labels(["ns", "test"].map(str::as_bytes)).expect("name");
            reply.answers.push(record(name, RData::NS(NS(ns))));
        }
        // The address that the root server gives as glue.
        ("ns.test", RrType::A) => {
            let data = RData::A(A(ZONE.parse().expect("address")));
            reply.answers.push(record(name, data));
        }
        ("ns.test", RrType::AAAA) => {}
        (_, RrType::TXT) if name.starts_with("_seawall-proof.") => {
            let data = TXT::try_new([record_value(TOKEN).as_bytes()].into_iter()).expect("strings");
            reply.answers.push(record(name, RData::TXT(data)));
        }
        (_, RrType::A) => {
            let data = RData::A(A([192, 0, 2, 1].into()));
            reply.answers.push(record(name, data));
        }
        (_, RrType::AAAA) => {
            let data = RData::AAAA(AAAA("2001:db8::1".parse().expect("address")));
            reply.answers.push(record(name, data));
        }
        _ => {}
    }
    Some(reply.to_vec().expect("encode"))
}

// ---------------------------------------------------------------------------------------------
// Requests and runs.

#[tokio::test]
async fn a_name_resolves_through_a_referral() {
    let world = World::new().await;
    let request = resolve(None, "www.test", &[RecordType::A, RecordType::Aaaa]);
    let resolved = resolved(world.ask(&request).await);
    assert_eq!((resolved.rcode, resolved.error), (Rcode::Noerror, None));
    let ipv6 = "2001:db8::1".parse().expect("address");
    assert_eq!(resolved.answers.a, Some(vec![[192, 0, 2, 1].into()]));
    assert_eq!(resolved.answers.aaaa, Some(vec![ipv6]));
    assert_eq!(world.root_asked(), 1);
}

#[tokio::test]
async fn a_run_keeps_its_cache_until_it_ends() {
    let world = World::new().await;
    for (run, root_asked) in [(RUN_A, 1), (RUN_A, 1), (None, 2), (None, 3), (RUN_A, 3)] {
        assert_answered(world.resolve(run, "www.test").await);
        assert_eq!(world.root_asked(), root_asked);
    }
    // The end of a run that is not the current one changes nothing.
    world.end_run(RUN_B).await;
    assert_answered(world.resolve(RUN_A, "www.test").await);
    assert_eq!(world.root_asked(), 3);
    world.end_run(RUN_A).await;
    assert_answered(world.resolve(RUN_A, "www.test").await);
    assert_eq!(world.root_asked(), 4);
    // Another run takes over without an `end_run`, and gets no cache.
    assert_answered(world.resolve(RUN_B, "www.test").await);
    assert_eq!(world.root_asked(), 5);
}

#[tokio::test]
async fn a_second_run_is_busy_while_the_first_has_an_open_request() {
    let world = World::patient().await;
    let request = resolve(RUN_A, "slow.test", &[RecordType::A]);
    let first = world.send(&request).await;
    world.wait_for("slow.test").await;

    assert!(is_busy(&world.resolve(RUN_B, "www.test").await));
    world.end_run(RUN_B).await;
    assert!(is_busy(&world.resolve(RUN_B, "www.test").await));
    assert_eq!(world.root_asked(), 1);
    assert_answered(world.resolve(None, "www.test").await);
    assert_eq!(world.root_asked(), 2);

    world.release.add_permits(1);
    assert_answered(first.response(&request).await);
    // The request ended before its response came, so there is nothing to wait for.
    assert_answered(world.resolve(RUN_B, "www.test").await);
    assert_eq!(world.root_asked(), 3);
}

#[tokio::test]
async fn end_run_during_an_open_request_drops_the_cache_and_not_the_request() {
    let world = World::patient().await;
    let request = resolve(RUN_A, "slow.test", &[RecordType::A]);
    let first = world.send(&request).await;
    world.wait_for("slow.test").await;

    world.end_run(RUN_A).await;
    assert!(is_busy(&world.resolve(RUN_B, "www.test").await));
    assert_eq!(world.root_asked(), 1);
    assert_answered(world.resolve(RUN_A, "www.test").await);
    assert_eq!(world.root_asked(), 2);
    assert!(is_busy(&world.resolve(RUN_B, "www.test").await));

    world.release.add_permits(1);
    assert_answered(first.response(&request).await);
    assert_answered(world.resolve(RUN_B, "www.test").await);
}

#[tokio::test]
async fn a_caller_that_closes_or_sends_more_ends_its_request() {
    for more in [None, Some(&b"\n"[..])] {
        let world = World::patient().await;
        let request = resolve(RUN_A, "silent.test", &[RecordType::A]);
        let mut first = world.send(&request).await;
        world.wait_for("silent.test").await;
        assert!(is_busy(&world.resolve(RUN_B, "www.test").await));
        match more {
            None => drop(first),
            Some(bytes) => {
                first.write(bytes).await;
                assert_eq!(first.line().await, Line::End);
            }
        }
        assert_answered(world.resolve_when_free(RUN_B, "www.test", PATIENCE).await);
    }
}

#[tokio::test]
async fn two_requests_of_one_run_both_get_their_answer() {
    let world = World::new().await;
    let (one, two) = tokio::join!(
        world.resolve(RUN_A, "one.test"),
        world.resolve(RUN_A, "two.test")
    );
    assert_answered(one);
    assert_answered(two);
    // At most each of them asked the root, and the zone cut stays for the next one.
    let root_asked = world.root_asked();
    assert!(root_asked <= 2, "{root_asked}");
    assert_answered(world.resolve(RUN_A, "three.test").await);
    assert_eq!(world.root_asked(), root_asked);
}

/// The caller gives up after 90 seconds, so a request cannot wait for the 80 seconds of another.
#[tokio::test]
async fn a_request_does_not_wait_for_a_slow_one_of_its_run() {
    let world = World::patient().await;
    let request = resolve(RUN_A, "slow.test", &[RecordType::A]);
    let slow = world.send(&request).await;
    world.wait_for("slow.test").await;
    for name in ["one.test", "two.test"] {
        assert_answered(world.resolve(RUN_A, name).await);
    }
    // They used the zone cut that the open request found.
    assert_eq!(world.root_asked(), 1);
    // The run still has its open request.
    assert!(is_busy(&world.resolve(RUN_B, "www.test").await));
    world.release.add_permits(1);
    assert_answered(slow.response(&request).await);
}

/// The query rate sets the pace of a run, not the round trip of its queries.
#[tokio::test]
async fn requests_of_one_run_have_queries_in_flight_together() {
    const NAMES: u32 = 10;
    let long = |config: ResolverConfig| config.with_times(PATIENCE, 2 * PATIENCE);
    let world = World::with(long, Policy::loopback_for_tests()).await;
    assert_answered(world.resolve(RUN_A, "www.test").await);
    let start = Instant::now();
    let mut open = Vec::new();
    for n in 0..NAMES {
        let request = resolve(RUN_A, &format!("n{n}.late.test"), &[RecordType::A]);
        open.push((world.send(&request).await, request));
    }
    // Every query is out before the first reply.
    for n in 0..NAMES {
        world.wait_for(&format!("n{n}.late.test")).await;
    }
    assert!(start.elapsed() >= (NAMES - 1) * QUERY_GAP);
    world.release.add_permits(Semaphore::MAX_PERMITS);
    for (caller, request) in open {
        assert_answered(caller.response(&request).await);
    }
}

#[tokio::test]
async fn a_failed_lookup_is_a_response() {
    // Only the silent server costs the whole time of a query.
    for (name, time, error) in [
        ("broken.test", PATIENCE, ResolveError::Malformed),
        (
            "silent.test",
            Duration::from_millis(300),
            ResolveError::Timeout,
        ),
    ] {
        let times = |config: ResolverConfig| config.with_times(time, 2 * PATIENCE);
        let world = World::with(times, Policy::loopback_for_tests()).await;
        let resolved = resolved(world.resolve(RUN_A, name).await);
        assert_eq!(
            (resolved.rcode, resolved.error),
            (Rcode::Servfail, Some(error))
        );
    }
}

#[tokio::test]
async fn the_standard_policy_asks_no_loopback_server() {
    let world = World::with(|config| config, Policy::standard()).await;
    let resolved = resolved(world.resolve(RUN_A, "www.test").await);
    assert_eq!(
        (resolved.rcode, resolved.error),
        (Rcode::Servfail, Some(ResolveError::Limit))
    );
    assert!(world.log.lock().expect("log").is_empty());
}

#[tokio::test]
async fn all_requests_together_keep_the_query_rate() {
    let world = World::new().await;
    let agreed = resolve_agreed(None, "www.test");
    let start = Instant::now();
    tokio::join!(
        world.resolve(RUN_A, "www.test"),
        world.resolve(None, "www.test"),
        world.resolve(None, "www.test"),
        world.ask(&agreed)
    );
    // Two for each `resolve`. The other request also asks for the servers and their addresses.
    assert_eq!(world.log.lock().expect("log").len(), 12);
    assert!(start.elapsed() >= 11 * QUERY_GAP);
}

// ---------------------------------------------------------------------------------------------
// The ownership proof.

#[tokio::test]
async fn a_proof_gives_the_answer_of_each_server() {
    let world = World::new().await;
    let proof = proof(world.ask(&prove(RUN_A, "www.test")).await);
    let server = ServerAnswer {
        name: "ns.test".to_owned(),
        address: Some(ZONE.parse().expect("address")),
        answer: Answer::Token,
    };
    assert_eq!((&proof.servers, proof.error), (&vec![server], None));
    assert!(proved(&proof));
}

#[tokio::test]
async fn a_run_keeps_the_zone_cuts_and_no_proof() {
    let world = World::new().await;
    for (n, (run, root_asked)) in [(RUN_A, 1), (RUN_A, 1), (None, 2), (None, 3), (RUN_A, 3)]
        .into_iter()
        .enumerate()
    {
        assert!(proved(&proof(world.ask(&prove(run, "www.test")).await)));
        assert_eq!(world.root_asked(), root_asked);
        assert_eq!(world.asked(ZONE, "_seawall-proof.www.test"), n + 1);
    }
}

#[tokio::test]
async fn an_open_request_of_each_kind_holds_the_run() {
    let open = [
        prove(RUN_A, "slow.test"),
        resolve(RUN_A, "slow.test", &[RecordType::A]),
        resolve_agreed(RUN_A, "slow.test"),
    ];
    for request in open {
        let world = World::patient().await;
        let first = world.send(&request).await;
        world.wait_for("slow.test").await;
        assert!(is_busy(&world.resolve(RUN_B, "www.test").await));
        assert!(is_busy(&world.ask(&prove(RUN_B, "www.test")).await));
        assert!(proved(&proof(world.ask(&prove(None, "www.test")).await)));
        // `resolve_agreed` asks for the servers of the name, and then for its records.
        world.release.add_permits(2);
        assert!(!is_busy(&first.response(&request).await));
        assert!(proved(&proof(world.ask(&prove(RUN_B, "www.test")).await)));
    }
}

#[tokio::test]
async fn a_caller_that_closes_ends_its_proof() {
    let world = World::patient().await;
    let first = world.send(&prove(RUN_A, "silent.test")).await;
    world.wait_for("silent.test").await;
    assert!(is_busy(&world.resolve(RUN_B, "www.test").await));
    drop(first);
    assert_answered(world.resolve_when_free(RUN_B, "www.test", PATIENCE).await);
}

#[tokio::test]
async fn a_proof_with_the_standard_policy_asks_no_loopback_server() {
    let world = World::with(|config| config, Policy::standard()).await;
    let proof = proof(world.ask(&prove(RUN_A, "www.test")).await);
    assert_eq!(proof.error, Some(ProofError::Limit));
    assert_eq!(proof.servers, []);
    assert!(world.log.lock().expect("log").is_empty());
}

#[tokio::test]
async fn a_proof_request_of_another_form_is_refused() {
    let world = World::new().await;
    let bad_token = Request::ProofDns {
        run: None,
        domain: "www.test".to_owned(),
        token: "ab".to_owned(),
    };
    for request in [prove(None, "www.test."), bad_token] {
        let Response::Refused(refused) = world.ask(&request).await else {
            panic!("no refusal");
        };
        assert_eq!(refused.error, Refusal::BadRequest);
    }
    assert!(world.log.lock().expect("log").is_empty());
}

// ---------------------------------------------------------------------------------------------
// Connections.

#[tokio::test]
async fn a_caller_over_the_limit_waits_for_a_free_place() {
    let world = World::new().await;
    let mut silent = Vec::new();
    for _ in 0..MAX_CONNECTIONS {
        silent.push(world.connect().await);
    }
    let run = RUN_A.expect("a run").to_owned();
    let request = Request::EndRun { run };
    let mut caller = world.send(&request).await;
    let early = timeout(Duration::from_millis(300), caller.0.read_u8()).await;
    assert!(early.is_err(), "served over the limit");
    silent.pop();
    assert_eq!(caller.response(&request).await, Response::Ended);
}

/// With the clock of tokio paused, a wait of the service costs no real time.
#[tokio::test]
async fn a_caller_that_sends_no_whole_line_loses_its_place() {
    let world = World::new().await;
    let mut callers = Vec::new();
    for _ in 0..MAX_CONNECTIONS {
        let mut caller = world.connect().await;
        caller.write(b"{").await;
        callers.push(caller);
    }
    tokio::time::pause();
    let start = Instant::now();
    world.end_run(RUN_A).await;
    // Some of the time can have passed before the clock stopped.
    assert!(start.elapsed() > LINE_TIME / 2);
    sleep(LINE_TIME).await;
    for mut caller in callers {
        assert_eq!(caller.line().await, Line::End);
    }
}

#[tokio::test]
async fn a_caller_that_does_not_read_its_response_loses_its_place() {
    let world = World::new().await;
    let request = resolve(RUN_A, "big.test", &[RecordType::Txt]);
    let mut callers = Vec::new();
    for _ in 0..MAX_CONNECTIONS {
        let mut caller = world.send(&request).await;
        // The response has begun, and is larger than what the connection holds.
        assert_eq!(caller.0.get_mut().read_u8().await.expect("read"), b'{');
        callers.push(caller);
    }
    tokio::time::pause();
    let start = Instant::now();
    world.end_run(RUN_A).await;
    assert!(start.elapsed() > LINE_TIME / 2);
    sleep(LINE_TIME).await;
    for mut caller in callers {
        assert_eq!(caller.line().await, Line::Cut);
    }
}

#[tokio::test]
async fn a_response_that_waits_for_its_caller_does_not_hold_the_run() {
    let world = World::new().await;
    let request = resolve(RUN_A, "big.test", &[RecordType::Txt]);
    let mut slow = world.send(&request).await;
    world.wait_for("big.test").await;
    // The service gives up the write after `LINE_TIME`.
    let time = LINE_TIME * 4 / 5;
    assert_answered(world.resolve_when_free(RUN_B, "www.test", time).await);
    let Line::Whole(line) = slow.line().await else {
        panic!("no response");
    };
    assert!(line.len() > 6 * BIG);
    let answers = resolved(parse_response(&request, &line).expect("valid")).answers;
    let texts = answers.txt.expect("texts");
    assert_eq!(texts.iter().map(String::len).sum::<usize>(), BIG);
}
