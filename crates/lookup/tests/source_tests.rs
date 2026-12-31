//! `ct` and `rdap` against local HTTPS servers and a scripted DNS server on 127.0.0.1. No test sends a
//! packet off the machine.
//!
//! The time limits come from `Sources::with_times`, because the HTTPS client measures real time.
#![cfg(feature = "test-ranges")]

use crate::common;
#[path = "../../fetch/tests/support/server.rs"]
mod server;

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{Folder, PATIENCE};
use domain::ct::{LoggedName, MAX_NAMES, MAX_PAGES, Source};
use domain::dns::ResolverConfig;
use domain::dns::proto::op::{Message, MessageType, OpCode};
use domain::dns::proto::rr::rdata::A;
use domain::dns::proto::rr::{RData, Record, RecordType as RrType};
use domain::line::{Line, read_line};
use domain::lookup::{
    Certificates, Cut, MAX_RESPONSE, Network, Rcode, RecordType, Refusal, Request, Response,
    SourceError, SourceState, parse_response,
};
use domain::net::Policy;
use lookup::{Service, Sources, Times, Urls};
use serde_json::json;
use server::{Reply, Server, cut_chunked, ok, redirect, status, with_length};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::{UdpSocket, UnixStream};
use tokio::time::{Instant, sleep, timeout};

const DOMAIN: &str = "example.org";
const CRTSH: &str = "crtsh.test";
const CERTSPOTTER: &str = "certspotter.test";
const REGISTRY: &str = "registry.test";
const ROOT: &str = "198.51.100.1";
const RUN_A: Option<&str> = Some("r000000000000000a");
const RUN_B: Option<&str> = Some("r000000000000000b");
const TOO_LARGE: u64 = 16 * 1024 * 1024 + 1;

const DONE: SourceState = SourceState::Ok { truncated: None };

fn failed(reason: SourceError) -> SourceState {
    SourceState::Failed(reason)
}

fn cut(limit: Cut) -> SourceState {
    SourceState::Ok {
        truncated: Some(limit),
    }
}

// ---------------------------------------------------------------------------------------------
// The servers and the service.

/// A DNS server that gives 127.0.0.1 for every name, as the root server does for its own zone.
#[derive(Clone, Default)]
struct Dns {
    /// The names of the A queries.
    log: Arc<Mutex<Vec<String>>>,
    /// The names that get no reply.
    silent: Arc<Mutex<HashSet<String>>>,
    /// The names that have no address.
    empty: Arc<Mutex<HashSet<String>>>,
}

impl Dns {
    async fn start(&self) -> std::net::SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let address = socket.local_addr().expect("address");
        let dns = self.clone();
        tokio::spawn(async move {
            let mut buffer = [0; 1500];
            loop {
                let (length, from) = socket.recv_from(&mut buffer).await.expect("receive");
                let query = Message::from_vec(&buffer[..length]).expect("a query");
                if let Some(bytes) = dns.reply(&query) {
                    socket.send_to(&bytes, from).await.expect("send");
                }
            }
        });
        address
    }

    fn reply(&self, query: &Message) -> Option<Vec<u8>> {
        let question = &query.queries[0];
        let name = question.name.to_string().trim_end_matches('.').to_owned();
        let is_a = question.query_type == RrType::A;
        if is_a {
            self.log.lock().expect("log").push(name.clone());
        }
        if self.silent.lock().expect("names").contains(&name) {
            return None;
        }
        let mut reply = Message::new(query.metadata.id, MessageType::Response, OpCode::Query);
        reply.queries = query.queries.clone();
        reply.metadata.authoritative = true;
        if is_a && !self.empty.lock().expect("names").contains(&name) {
            let data = RData::A(A([127, 0, 0, 1].into()));
            let record = Record::from_rdata(question.name.clone(), 300, data);
            reply.answers.push(record);
        }
        Some(reply.to_vec().expect("encode"))
    }

    /// How often the address of the name was asked for.
    fn asked(&self, name: &str) -> usize {
        let log = self.log.lock().expect("log");
        log.iter().filter(|asked| *asked == name).count()
    }

    fn silence(&self, name: &str) {
        self.silent.lock().expect("names").insert(name.to_owned());
    }
}

/// Waits for something that must happen.
async fn until(done: impl Fn() -> bool) {
    let done = async {
        while !done() {
            sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(PATIENCE, done).await.expect("it did not happen");
}

fn crtsh_path(domain: &str) -> String {
    format!("/?q=%25.{domain}&output=json")
}

fn page_path(domain: &str, after: &str) -> String {
    let path = format!("/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names");
    match after {
        "" => path,
        id => format!("{path}&after={id}"),
    }
}

fn page(id: &str, names: &[String]) -> Reply {
    let page = json!([{"id": id, "dns_names": names}]);
    ok(page.to_string().as_bytes())
}

fn names(range: std::ops::Range<usize>) -> Vec<String> {
    range.map(|n| format!("n{n}.{DOMAIN}")).collect()
}

/// Limits with which a crt.sh that stalls holds its search for longer than `PATIENCE`.
fn patient() -> Times {
    Times {
        budget: 4 * PATIENCE,
        crtsh: 3 * PATIENCE,
        ..Times::default()
    }
}

struct World {
    folder: Folder,
    dns: Dns,
    crtsh: Server,
    certspotter: Server,
    registry: Server,
}

impl World {
    async fn new() -> Self {
        World::with_times(Times::default()).await
    }

    async fn with_times(times: Times) -> Self {
        World::with_setting(times, true).await
    }

    /// crt.sh knows `one.<domain>`, and Cert Spotter `two.<domain>` on its one page.
    async fn with_setting(times: Times, certspotter_on: bool) -> Self {
        let world = World {
            folder: Folder::new(),
            dns: Dns::default(),
            crtsh: Server::with_name(CRTSH, []),
            certspotter: Server::with_name(CERTSPOTTER, []),
            registry: Server::with_name(REGISTRY, []),
        };
        world.serve(DOMAIN);
        let url = |host: &str, server: &Server| format!("https://{host}:{}", server.port());
        let urls = Urls {
            crtsh: url(CRTSH, &world.crtsh),
            certspotter: url(CERTSPOTTER, &world.certspotter),
            rdap: Some(url(REGISTRY, &world.registry)),
        };
        world.start(Some((urls, times)), certspotter_on).await;
        world
    }

    async fn start(&self, sources: Option<(Urls, Times)>, certspotter_on: bool) {
        let root = ROOT.parse().expect("address");
        let policy = Policy::loopback_for_tests();
        let config = ResolverConfig::new([root], policy);
        let config = config.with_server(root, self.dns.start().await);
        let mut service = Service::new(config);
        if certspotter_on {
            service = service.with_certspotter();
        }
        if let Some((urls, times)) = sources {
            let servers = [&self.crtsh, &self.certspotter, &self.registry];
            let roots = servers.map(Server::roots).concat();
            let sources = Sources::new(&roots, policy, urls).expect("the tables");
            service = service.with_sources(sources.with_times(times));
        }
        let listener = lookup::bind(&self.folder.socket()).await.expect("bind");
        tokio::spawn(lookup::serve(listener, service));
    }

    fn serve(&self, domain: &str) {
        let one = json!([{"id": 1, "name_value": format!("one.{domain}")}]);
        let one = ok(one.to_string().as_bytes());
        self.crtsh.set(&crtsh_path(domain), one);
        let two = page("1", &[format!("two.{domain}")]);
        self.certspotter.set(&page_path(domain, ""), two);
        self.certspotter.set(&page_path(domain, "1"), ok(b"[]"));
    }

    /// Sends a request and leaves its response for later.
    async fn send(&self, request: &Request) -> BufReader<UnixStream> {
        let stream = UnixStream::connect(self.folder.socket()).await;
        let mut stream = stream.expect("connect");
        let line = request.to_line().expect("line") + "\n";
        stream.write_all(line.as_bytes()).await.expect("send");
        BufReader::new(stream)
    }

    async fn ask(&self, request: &Request) -> Response {
        response(self.send(request).await, request).await
    }

    async fn search(&self, run: Option<&str>) -> Certificates {
        certificates(self.ask(&ct(run, DOMAIN)).await)
    }

    async fn network(&self, address: &str) -> Result<Network, SourceError> {
        network(self.ask(&rdap(None, address)).await)
    }

    async fn end_run(&self, run: Option<&str>) {
        let run = run.expect("a run").to_owned();
        assert_eq!(self.ask(&Request::EndRun { run }).await, Response::Ended);
    }
}

/// The response, which the client of the gateway accepts too.
async fn response(mut caller: BufReader<UnixStream>, request: &Request) -> Response {
    let line = read_line(&mut caller, MAX_RESPONSE);
    let line = timeout(PATIENCE, line).await.expect("in time");
    let Line::Whole(line) = line.expect("read") else {
        panic!("no response");
    };
    parse_response(request, &line).expect("a valid response")
}

fn ct(run: Option<&str>, domain: &str) -> Request {
    Request::Ct {
        run: run.map(str::to_owned),
        domain: domain.to_owned(),
    }
}

fn rdap(run: Option<&str>, address: &str) -> Request {
    Request::Rdap {
        run: run.map(str::to_owned),
        address: address.parse().expect("address"),
    }
}

fn certificates(response: Response) -> Certificates {
    match response {
        Response::Ct(found) => found,
        other => panic!("{other:?}"),
    }
}

fn network(response: Response) -> Result<Network, SourceError> {
    match response {
        Response::Rdap(found) => found,
        other => panic!("{other:?}"),
    }
}

fn listed(found: &Certificates) -> Vec<&str> {
    found.names.iter().map(|l| l.name.as_str()).collect()
}

// ---------------------------------------------------------------------------------------------
// The certificate logs.

#[tokio::test]
async fn both_services_give_their_names() {
    let world = World::new().await;
    let found = world.search(None).await;
    let states = (found.sources.crtsh, found.sources.certspotter);
    assert_eq!(states, (DONE, DONE));
    let logged = |name: &str, source| LoggedName {
        name: name.to_owned(),
        sources: vec![source],
        wildcard_below: false,
    };
    let expected = [
        logged("one.example.org", Source::CrtSh),
        logged("two.example.org", Source::CertSpotter),
    ];
    assert_eq!(found.names, expected);
}

/// With these limits, crt.sh gets no time when it must still leave some to Cert Spotter.
#[tokio::test]
async fn without_its_setting_cert_spotter_is_not_asked_and_crtsh_gets_its_time() {
    let times = Times {
        crtsh: Duration::ZERO,
        certspotter: Times::default().budget,
        ..Times::default()
    };
    let world = World::with_setting(times, false).await;
    let found = world.search(None).await;
    let states = (found.sources.crtsh, found.sources.certspotter);
    assert_eq!(states, (DONE, SourceState::Off));
    assert_eq!(listed(&found), ["one.example.org"]);
    assert!(world.certspotter.requests().is_empty());
    assert_eq!(world.dns.asked(CERTSPOTTER), 0);
}

#[tokio::test]
async fn a_failed_crtsh_leaves_the_names_of_the_other_service() {
    let short = Times {
        crtsh: Duration::from_millis(500),
        ..Times::default()
    };
    let unavailable = status("503 Service Unavailable");
    let malformed = ok(br#"[{"name_value": "one.example.org"}, 1]"#);
    let stall = Reply::Stall(Vec::new());
    for (reply, silent, times, reason) in [
        (unavailable, false, Times::default(), SourceError::Http(503)),
        (malformed, false, Times::default(), SourceError::Malformed),
        (
            with_length(TOO_LARGE, b""),
            false,
            Times::default(),
            SourceError::TooLarge,
        ),
        (
            cut_chunked(b"[]"),
            false,
            Times::default(),
            SourceError::Unavailable,
        ),
        (stall, false, short, SourceError::Timeout),
        // The lookup of the host is part of its share.
        (ok(b"[]"), true, short, SourceError::Timeout),
    ] {
        let world = World::with_times(times).await;
        world.crtsh.set(&crtsh_path(DOMAIN), reply);
        if silent {
            world.dns.silence(CRTSH);
        }
        let found = world.search(None).await;
        assert_eq!(found.sources.crtsh, failed(reason));
        assert_eq!(found.sources.certspotter, DONE, "{reason}");
        assert_eq!(listed(&found), ["two.example.org"], "{reason}");
    }
}

#[tokio::test]
async fn a_service_without_an_address_gets_no_request() {
    let world = World::new().await;
    world
        .dns
        .empty
        .lock()
        .expect("names")
        .insert(CRTSH.to_owned());
    let found = world.search(None).await;
    assert_eq!(found.sources.crtsh, failed(SourceError::Unavailable));
    assert_eq!(listed(&found), ["two.example.org"]);
    assert!(world.crtsh.requests().is_empty());
}

#[tokio::test]
async fn a_search_ends_at_its_last_page_or_at_a_limit() {
    let world = World::new().await;
    let pages = &world.certspotter;
    let at = |after: &str| page_path(DOMAIN, after);
    let kept = ["one.example.org", "two.example.org"];

    // A failure on the second page keeps the names of the first one.
    pages.set(&at("1"), status("429 Too Many Requests"));
    let found = world.search(None).await;
    assert_eq!(found.sources.certspotter, failed(SourceError::Http(429)));
    assert_eq!(listed(&found), kept);

    // So does a second page that is too large, and it is a cut.
    pages.set(&at("1"), with_length(TOO_LARGE, b""));
    let found = world.search(None).await;
    assert_eq!(found.sources.certspotter, cut(Cut::Bytes));
    assert_eq!(listed(&found), kept);

    // The first page too large is a failure.
    pages.set(&at(""), with_length(TOO_LARGE, b""));
    let found = world.search(None).await;
    assert_eq!(found.sources.certspotter, failed(SourceError::TooLarge));
    assert_eq!(listed(&found), kept[..1]);

    // One page more than the search takes. The last one that it takes is not empty.
    pages.set(&at(""), page("1", &names(0..1)));
    for n in 1..=MAX_PAGES {
        pages.set(
            &at(&n.to_string()),
            page(&(n + 1).to_string(), &names(n..n + 1)),
        );
    }
    let before = pages.requests().len();
    let found = world.search(None).await;
    assert_eq!(found.sources.certspotter, cut(Cut::Pages));
    assert_eq!(found.names.len(), 1 + MAX_PAGES);
    assert_eq!(pages.requests().len(), before + MAX_PAGES);
}

#[tokio::test]
async fn the_limit_of_names_does_not_end_the_pages() {
    let world = World::new().await;
    let pages = &world.certspotter;
    // One name of crt.sh is there already.
    pages.set(&page_path(DOMAIN, ""), page("1", &names(0..MAX_NAMES)));
    let known = page("2", &["one.example.org".to_owned()]);
    pages.set(&page_path(DOMAIN, "1"), known);
    pages.set(&page_path(DOMAIN, "2"), ok(b"[]"));
    let found = world.search(None).await;
    assert_eq!(found.sources.certspotter, cut(Cut::Names));
    assert_eq!(found.names.len(), MAX_NAMES);
    let one = found.names.iter().find(|l| l.name == "one.example.org");
    let both = [Source::CrtSh, Source::CertSpotter];
    assert_eq!(one.expect("the name").sources, both);

    // The first limit stays, and a failure wins over it.
    pages.set(&page_path(DOMAIN, "2"), with_length(TOO_LARGE, b""));
    let found = world.search(None).await;
    assert_eq!(found.sources.certspotter, cut(Cut::Names));
    pages.set(&page_path(DOMAIN, "2"), status("500 Error"));
    let found = world.search(None).await;
    assert_eq!(found.sources.certspotter, failed(SourceError::Http(500)));
    assert_eq!(found.names.len(), MAX_NAMES);
}

#[tokio::test]
async fn the_names_found_so_far_come_back_when_the_time_runs_out() {
    let times = Times {
        budget: Duration::from_secs(4),
        certspotter: Duration::from_secs(2),
        ..Times::default()
    };
    let world = World::with_times(times).await;
    let second = page_path(DOMAIN, "1");
    world.certspotter.set(&second, Reply::Stall(Vec::new()));
    let found = world.search(None).await;
    assert_eq!(found.sources.crtsh, DONE);
    assert_eq!(found.sources.certspotter, failed(SourceError::Timeout));
    assert_eq!(listed(&found), ["one.example.org", "two.example.org"]);
}

/// The second search waits for the first one, and its wait uses up its time. So it never reaches
/// crt.sh, which it does without the turn, and also when the wait does not count.
#[tokio::test]
async fn one_search_runs_at_a_time_and_the_wait_counts() {
    let times = Times {
        budget: Duration::from_secs(2),
        certspotter: Duration::from_secs(1),
        ..Times::default()
    };
    let world = World::with_times(times).await;
    let stall = || Reply::Stall(Vec::new());
    world.crtsh.set(&crtsh_path(DOMAIN), stall());
    world.certspotter.set(&page_path(DOMAIN, ""), stall());
    let (one, two) = tokio::join!(world.search(None), world.search(None));
    for found in [one, two] {
        assert_eq!(found.sources.crtsh, failed(SourceError::Timeout));
        assert_eq!(found.sources.certspotter, failed(SourceError::Timeout));
        assert!(found.names.is_empty());
    }
    assert_eq!(world.crtsh.requests().len(), 1);
}

#[tokio::test]
async fn a_caller_that_closes_ends_its_search() {
    let world = World::with_times(patient()).await;
    let stall = Reply::Stall(Vec::new());
    world.crtsh.set(&crtsh_path(DOMAIN), stall);
    for domain in ["waits.example", "last.example"] {
        world.serve(domain);
    }
    let first = world.send(&ct(None, DOMAIN)).await;
    until(|| world.crtsh.requests().len() == 1).await;
    // It gets time to join the queue.
    let waits = world.send(&ct(None, "waits.example")).await;
    sleep(Duration::from_millis(100)).await;
    drop(waits);
    drop(first);
    until(|| world.crtsh.open() == 0).await;

    let last = ct(None, "last.example");
    let found = certificates(world.ask(&last).await);
    assert_eq!(listed(&found), ["one.last.example", "two.last.example"]);
    // The dropped searches sent nothing more.
    assert_eq!(world.crtsh.requests().len(), 2);
    assert_eq!(world.certspotter.requests().len(), 2);
}

// ---------------------------------------------------------------------------------------------
// The addresses of the services in a run.

#[tokio::test]
async fn a_run_looks_a_service_up_once() {
    let world = World::new().await;
    let path = crtsh_path(DOMAIN);
    let asked = || (world.dns.asked(CRTSH), world.dns.asked(CERTSPOTTER));
    // A failed request can be the fault of an old address.
    world.crtsh.set(&path, status("503 Service Unavailable"));
    world.search(RUN_A).await;
    assert_eq!(asked(), (1, 1));
    for _ in 0..2 {
        world.search(RUN_A).await;
    }
    assert_eq!(asked(), (3, 1));
    world.serve(DOMAIN);
    for _ in 0..2 {
        world.search(RUN_A).await;
    }
    assert_eq!(asked(), (4, 1));
    world.end_run(RUN_A).await;
    world.search(RUN_A).await;
    assert_eq!(asked(), (5, 2));
    // A request without a run keeps nothing.
    world.search(None).await;
    world.search(None).await;
    assert_eq!(asked(), (7, 4));
}

#[tokio::test]
async fn an_open_search_holds_its_run_and_end_run_drops_the_addresses() {
    let times = Times {
        registry_gap: Duration::ZERO,
        ..patient()
    };
    let world = World::with_times(times).await;
    let of_run = rdap(RUN_A, "192.0.2.1");
    world.registry.set("/ip/192.0.2.1", ok(OWNER));
    network(world.ask(&of_run).await).expect("an owner");
    world
        .crtsh
        .set(&crtsh_path(DOMAIN), Reply::Stall(Vec::new()));
    let _open = world.send(&ct(RUN_A, DOMAIN)).await;
    until(|| world.crtsh.requests().len() == 1).await;
    for request in [ct(RUN_B, DOMAIN), rdap(RUN_B, "192.0.2.1")] {
        let Response::Refused(refused) = world.ask(&request).await else {
            panic!("{request:?} is not refused");
        };
        assert_eq!(refused.error, Refusal::Busy);
    }
    world.end_run(RUN_A).await;
    network(world.ask(&of_run).await).expect("an owner");
    assert_eq!(world.dns.asked(REGISTRY), 2);
}

#[tokio::test]
async fn a_dropped_lookup_leaves_no_address() {
    let world = World::new().await;
    world.dns.silence(CRTSH);
    let first = world.send(&ct(RUN_A, DOMAIN)).await;
    until(|| world.dns.asked(CRTSH) > 0).await;
    drop(first);
    world.dns.silent.lock().expect("names").clear();
    // The dropped request can still repeat its query until the service sees the close.
    let before = world.dns.asked(CRTSH);
    let found = world.search(RUN_A).await;
    assert_eq!(found.sources.crtsh, DONE);
    assert!(world.dns.asked(CRTSH) > before);
}

// ---------------------------------------------------------------------------------------------
// The registries.

const OWNER: &[u8] = br#"{"objectClassName": "ip network", "name": "NET-1", "entities": [
    {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "An Owner"]]]}]}"#;

#[tokio::test]
async fn a_registry_gives_the_owner_or_the_reason() {
    let times = Times {
        registry: Duration::from_millis(500),
        registry_gap: Duration::ZERO,
        ..Times::default()
    };
    let world = World::with_times(times).await;
    let owner = Network {
        network: Some("NET-1".to_owned()),
        owner: Some("An Owner".to_owned()),
    };
    let too_large = with_length(1024 * 1024 + 1, b"");
    let elsewhere = redirect("https://registry.test/ip/192.0.2.1");
    let stall = Reply::Stall(Vec::new());
    for (reply, expected) in [
        (too_large, Err(SourceError::TooLarge)),
        (elsewhere, Err(SourceError::Http(302))),
        (ok(b"{}"), Err(SourceError::Malformed)),
        (stall, Err(SourceError::Timeout)),
    ] {
        world.registry.set("/ip/192.0.2.1", reply);
        assert_eq!(world.network("192.0.2.1").await, expected);
    }
    // With time for the answer, also on a busy machine.
    let world = World::new().await;
    world.registry.set("/ip/2001:db8::1", ok(OWNER));
    assert_eq!(world.network("2001:db8::1").await, Ok(owner));
}

#[tokio::test]
async fn a_reserved_address_goes_to_no_registry() {
    let world = World {
        folder: Folder::new(),
        dns: Dns::default(),
        crtsh: Server::with_name(CRTSH, []),
        certspotter: Server::with_name(CERTSPOTTER, []),
        registry: Server::with_name(REGISTRY, []),
    };
    world
        .start(Some((Urls::default(), Times::default())), true)
        .await;
    let found = world.network("127.0.0.1").await;
    assert_eq!(found, Err(SourceError::NoRegistry));
    assert!(world.dns.log.lock().expect("log").is_empty());
}

/// Two requests at once. The second starts after the gap, and after the end of the first.
#[tokio::test]
async fn the_registries_get_one_request_at_a_time_with_a_gap() {
    const WAIT: Duration = Duration::from_millis(800);
    for (first, registry, registry_gap) in [
        (ok(OWNER), Times::default().registry, WAIT),
        (Reply::Stall(Vec::new()), WAIT, Duration::ZERO),
    ] {
        let times = Times {
            registry,
            registry_gap,
            ..Times::default()
        };
        let world = World::with_times(times).await;
        world.registry.set("/ip/192.0.2.1", first);
        world.registry.set("/ip/192.0.2.2", ok(OWNER));
        let start = Instant::now();
        let request = rdap(None, "192.0.2.1");
        let first = world.send(&request).await;
        until(|| world.registry.requests().len() == 1).await;
        world.network("192.0.2.2").await.expect("an owner");
        assert!(start.elapsed() >= WAIT, "{:?}", start.elapsed());
        response(first, &request).await;
    }
}

// ---------------------------------------------------------------------------------------------

/// The program starts without a certificate store, and then only these requests fail.
#[tokio::test]
async fn without_the_services_dns_still_works() {
    let world = World {
        folder: Folder::new(),
        dns: Dns::default(),
        crtsh: Server::with_name(CRTSH, []),
        certspotter: Server::with_name(CERTSPOTTER, []),
        registry: Server::with_name(REGISTRY, []),
    };
    world.start(None, true).await;
    let found = world.search(None).await;
    let unavailable = failed(SourceError::Unavailable);
    assert_eq!(found.sources.crtsh, unavailable);
    assert_eq!(found.sources.certspotter, unavailable);
    let found = world.network("192.0.2.1").await;
    assert_eq!(found, Err(SourceError::Unavailable));
    let resolve = Request::Resolve {
        run: None,
        name: "www.test".to_owned(),
        types: vec![RecordType::A],
    };
    let Response::Resolved(resolved) = world.ask(&resolve).await else {
        panic!("not an answer");
    };
    assert_eq!(resolved.rcode, Rcode::Noerror);
}
