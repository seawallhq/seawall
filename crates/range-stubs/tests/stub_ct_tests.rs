//! The stub of the certificate-transparency services and the address registries over TLS, with a
//! certificate that `openssl` makes.

use std::collections::BTreeSet;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use range_stubs::{
    Fixtures, HUGE_CT, HUGE_RDAP, Kind, MAX_CONNECTIONS, MAX_HEAD, PAGE, SLOW_TIME, Stub, provider,
    serve, tls_config,
};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

/// How long a test waits for something that must happen.
const PATIENCE: Duration = Duration::from_secs(20);

/// A folder that is removed at the end of the test.
struct Folder(PathBuf);

impl Folder {
    fn new() -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!("range-stubs-{}-{n}", std::process::id()));
        fs::create_dir(&path).expect("a new folder");
        Folder(path)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn openssl(folder: &Path, args: &[&str]) {
    let out = Command::new("openssl")
        .args(args)
        .current_dir(folder)
        .output()
        .expect("the program openssl is needed for this test: install it");
    let error = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "openssl {args:?}: {error}");
}

/// The PEM texts of a test CA, a server certificate for 127.0.0.1 and its key.
struct Certificates {
    ca: Vec<u8>,
    cert: Vec<u8>,
    key: Vec<u8>,
}

fn certificates() -> &'static Certificates {
    static MADE: OnceLock<Certificates> = OnceLock::new();
    MADE.get_or_init(|| {
        let folder = Folder::new();
        let dir = folder.0.as_path();
        let ca = "[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=v3\n[dn]\nCN=test CA\n\
            [v3]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n";
        let server = "[req]\nprompt=no\ndistinguished_name=dn\n[dn]\nCN=stub\n\
            [v3]\nbasicConstraints=CA:FALSE\nsubjectAltName=IP:127.0.0.1\n";
        fs::write(dir.join("ca.cnf"), ca).expect("write");
        fs::write(dir.join("server.cnf"), server).expect("write");
        for name in ["ca.key", "server.key"] {
            openssl(
                dir,
                &[
                    "ecparam",
                    "-name",
                    "prime256v1",
                    "-genkey",
                    "-noout",
                    "-out",
                    name,
                ],
            );
        }
        openssl(
            dir,
            &[
                "req", "-x509", "-new", "-key", "ca.key", "-sha256", "-days", "2", "-config",
                "ca.cnf", "-out", "ca.crt",
            ],
        );
        openssl(
            dir,
            &[
                "req",
                "-new",
                "-key",
                "server.key",
                "-config",
                "server.cnf",
                "-out",
                "server.csr",
            ],
        );
        openssl(
            dir,
            &[
                "x509",
                "-req",
                "-in",
                "server.csr",
                "-CA",
                "ca.crt",
                "-CAkey",
                "ca.key",
                "-set_serial",
                "2",
                "-sha256",
                "-days",
                "2",
                "-extfile",
                "server.cnf",
                "-extensions",
                "v3",
                "-out",
                "server.crt",
            ],
        );
        let read = |name: &str| fs::read(dir.join(name)).expect("read");
        Certificates {
            ca: read("ca.crt"),
            cert: read("server.crt"),
            key: read("server.key"),
        }
    })
}

fn range_fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../range/domain/fixtures")
}

/// The domain that gets the made-up names.
const MANY: &str = "lookups.test";

/// Starts one service with the fixtures of the range on a free port.
async fn start(kind: Kind, time: Duration) -> SocketAddr {
    start_with(kind, time, None).await
}

/// The same with a folder of switch files.
async fn start_with(kind: Kind, time: Duration, switches: Option<&Path>) -> SocketAddr {
    let made = certificates();
    let folder = Folder::new();
    let (cert, key) = (folder.0.join("cert"), folder.0.join("key"));
    fs::write(&cert, &made.cert).expect("write");
    fs::write(&key, &made.key).expect("write");
    let tls = tls_config(&cert, &key).expect("the certificate");
    let mut fixtures = Fixtures::load(&range_fixtures()).expect("the fixtures of the range");
    fixtures.add_many(MANY).expect("the names");
    let mut stub = Stub::new(fixtures, tls).with_time(time);
    if let Some(folder) = switches {
        stub = stub.with_switches(folder.to_owned()).expect("the folder");
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(serve(listener, kind, stub));
    address
}

async fn connect(address: SocketAddr) -> TlsStream<TcpStream> {
    let mut roots = RootCertStore::empty();
    let ca = CertificateDer::from_pem_slice(&certificates().ca).expect("the CA");
    roots.add(ca).expect("the CA");
    let config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let stream = TcpStream::connect(address).await.expect("connect");
    let name = ServerName::try_from("127.0.0.1").expect("name");
    let connect = TlsConnector::from(Arc::new(config)).connect(name, stream);
    timeout(PATIENCE, connect)
        .await
        .expect("a handshake in time")
        .expect("the handshake")
}

struct Reply {
    status: u16,
    head: String,
    body: String,
}

impl Reply {
    fn json(&self) -> Vec<Value> {
        serde_json::from_str(&self.body).expect("a JSON array")
    }
}

/// Sends the text and reads the reply until the stub closes.
async fn send(address: SocketAddr, text: &str) -> Reply {
    let mut stream = connect(address).await;
    stream.write_all(text.as_bytes()).await.expect("write");
    let mut reply = String::new();
    timeout(PATIENCE, stream.read_to_string(&mut reply))
        .await
        .expect("a reply in time")
        .expect("read");
    let (head, body) = reply.split_once("\r\n\r\n").expect("a head");
    assert!(head.contains(&format!("content-length: {}\r\n", body.len())));
    Reply {
        status: head[9..12].parse().expect("a status"),
        head: head.to_owned(),
        body: body.to_owned(),
    }
}

async fn get(address: SocketAddr, target: &str) -> Reply {
    send(
        address,
        &format!("GET {target} HTTP/1.1\r\nHost: stub:1\r\n\r\n"),
    )
    .await
}

#[tokio::test]
async fn crtsh_answers_for_a_domain_and_the_same_each_time() {
    let address = start(Kind::Crtsh, PATIENCE).await;
    let first = get(address, "/?q=%25.range.test&output=json").await;
    assert_eq!(first.status, 200);
    let entries = first.json();
    assert!(!entries.is_empty());
    for entry in &entries {
        let names = entry["name_value"].as_str().expect("name_value");
        for name in names.split('\n') {
            assert!(
                name == "range.test" || name.ends_with(".range.test"),
                "{name}"
            );
        }
    }
    let again = get(address, "/?q=%25.range.test&output=json").await;
    assert_eq!(again.body, first.body);
    assert_ne!(
        get(address, "/?q=%25.clean.test&output=json").await.body,
        "[]"
    );
}

#[tokio::test]
async fn a_domain_without_a_fixture_has_no_entry() {
    let address = start(Kind::Crtsh, PATIENCE).await;
    let reply = get(address, "/?q=%25.other.test&output=json").await;
    assert_eq!((reply.status, reply.body.as_str()), (200, "[]"));
    let address = start(Kind::Certspotter, PATIENCE).await;
    let reply = get(address, "/v1/issuances?domain=other.test").await;
    assert_eq!((reply.status, reply.body.as_str()), (200, "[]"));
    assert!(!reply.head.contains("link:"));
}

#[tokio::test]
async fn certspotter_pages_with_after() {
    let address = start(Kind::Certspotter, PATIENCE).await;
    let query = "/v1/issuances?domain=range.test&include_subdomains=true&expand=dns_names";
    let all = get(address, query).await;
    assert_eq!(all.status, 200);
    let entries = all.json();
    assert!(entries.len() >= 2);
    let id = |entry: &Value| entry["id"].as_str().expect("an id").to_owned();
    let last = id(entries.last().expect("an entry"));
    let link = format!("link: <https://stub:1/issuances?after={last}&domain=range.test&");
    assert!(all.head.contains(&link), "{}", all.head);
    assert!(all.head.contains("rel=\"next\"; results=\"false\""));

    let rest = get(address, &format!("{query}&after={}", id(&entries[0]))).await;
    assert_eq!(rest.json(), entries[1..]);
    let none = get(address, &format!("{query}&after={last}")).await;
    assert_eq!(none.body, "[]");
    assert!(none.head.contains(&link), "{}", none.head);
    assert_eq!(get(address, &format!("{query}&after=x")).await.status, 400);

    // The header can be followed as it stands.
    let first = id(&entries[0]);
    let next = format!("/issuances?after={first}&domain=range.test&expand=dns_names");
    assert_eq!(get(address, &next).await.json(), entries[1..]);
}

#[tokio::test]
async fn other_requests_are_refused() {
    let crtsh = start(Kind::Crtsh, PATIENCE).await;
    let certspotter = start(Kind::Certspotter, PATIENCE).await;
    for (address, target, status) in [
        (crtsh, "/v1/issuances?domain=range.test", 404),
        (crtsh, "/issuances?domain=range.test", 404),
        (certspotter, "/v1/x?domain=range.test", 404),
        (crtsh, "/x?q=%25.range.test&output=json", 404),
        (crtsh, "/", 400),
        (crtsh, "/?q=range.test&output=json", 400),
        (crtsh, "/?q=%25.range.test", 400),
        (crtsh, "/?q=%25...%2Fcrtsh%2Frange.test&output=json", 400),
        (crtsh, "/?q=%25.a/range.test&output=json", 400),
        (certspotter, "/?q=%25.range.test&output=json", 404),
        (certspotter, "/v1/issuances", 400),
        (certspotter, "/v1/issuances?domain=../crtsh/range.test", 400),
        (certspotter, "/v1/issuances?domain=a%2Frange.test", 400),
    ] {
        assert_eq!(get(address, target).await.status, status, "{target}");
    }
    let post = "POST /?q=%25.range.test&output=json HTTP/1.1\r\nHost: a\r\n\r\n";
    assert_eq!(send(crtsh, post).await.status, 405);
    let long = format!(
        "GET / HTTP/1.1\r\nHost: a\r\nx: {}\r\n\r\n",
        "y".repeat(MAX_HEAD)
    );
    assert_eq!(send(crtsh, &long).await.status, 431);
}

#[tokio::test]
async fn a_silent_client_is_closed_at_the_limit() {
    const LIMIT: Duration = Duration::from_secs(60 * 60);
    let address = start(Kind::Crtsh, LIMIT).await;
    // One that never starts the handshake, and one that stops after it.
    let mut silent = TcpStream::connect(address).await.expect("connect");
    let mut stream = connect(address).await;
    // The stub took both connections, the silent one first. Now their time is over.
    tokio::time::pause();
    tokio::time::advance(LIMIT).await;
    tokio::time::resume();
    let read = timeout(PATIENCE, silent.read(&mut [0; 1])).await;
    assert_eq!(read.expect("closed in time").unwrap_or(0), 0);
    let read = timeout(PATIENCE, stream.read(&mut [0; 1])).await;
    assert_eq!(read.expect("closed in time").unwrap_or(0), 0);
}

#[tokio::test]
async fn a_client_that_closes_early_or_speaks_no_tls_ends_only_its_connection() {
    let address = start(Kind::Crtsh, PATIENCE).await;
    drop(TcpStream::connect(address).await.expect("connect"));
    let mut plain = TcpStream::connect(address).await.expect("connect");
    plain
        .write_all(b"GET / HTTP/1.1\r\n\r\n")
        .await
        .expect("write");
    let mut cut = connect(address).await;
    cut.write_all(b"GET / HT").await.expect("write");
    drop(cut);
    assert_eq!(
        get(address, "/?q=%25.range.test&output=json").await.status,
        200
    );
}

#[tokio::test]
async fn a_caller_over_the_limit_waits_for_a_free_place() {
    let address = start(Kind::Crtsh, PATIENCE).await;
    let mut held = Vec::new();
    for _ in 0..MAX_CONNECTIONS {
        held.push(connect(address).await);
    }
    let mut waiting = Box::pin(get(address, "/?q=%25.range.test&output=json"));
    let early = timeout(Duration::from_millis(300), &mut waiting).await;
    assert!(early.is_err(), "a caller over the limit was served");
    held.pop();
    assert_eq!(waiting.await.status, 200);
}

/// Each service with the name of its switch file and a request that it answers with content.
const SERVICES: [(Kind, &str, &str); 3] = [
    (Kind::Crtsh, "crtsh", "/?q=%25.range.test&output=json"),
    (
        Kind::Certspotter,
        "certspotter",
        "/v1/issuances?domain=range.test",
    ),
    (Kind::Rdap, "rdap", "/ip/10.89.0.24"),
];

fn switch(folder: &Folder, service: &str, word: &str) {
    fs::write(folder.0.join(format!("{service}.mode")), word).expect("write");
}

fn value(reply: &Reply) -> Value {
    serde_json::from_str(&reply.body).expect("JSON")
}

#[tokio::test]
async fn rdap_gives_the_narrowest_network() {
    let address = start(Kind::Rdap, PATIENCE).await;
    for (target, name) in [
        ("/ip/10.89.0.24", "RANGE-CDN-IPV4"),
        ("/ip/10.89.0.20", "RANGE-NET-IPV4"),
        ("/ip/2001:db8:89::24", "RANGE-CDN-IPV6"),
        ("/ip/2001:db8:89::20", "RANGE-NET-IPV6"),
        ("/ip/2001%3Adb8%3A89%3A%3A24", "RANGE-CDN-IPV6"),
        ("/ip/2001%3adb8%3a89%3a%3a20", "RANGE-NET-IPV6"),
    ] {
        let reply = get(address, target).await;
        assert_eq!(reply.status, 200, "{target}");
        let head = &reply.head;
        assert!(
            head.contains("content-type: application/rdap+json\r\n"),
            "{head}"
        );
        let network = value(&reply);
        assert_eq!(network["name"], name, "{target}");
        assert_eq!(network["objectClassName"], "ip network");
        let entities = network["entities"].as_array().expect("entities");
        assert_eq!(entities.len(), 1);
        assert_eq!(entities[0]["roles"], serde_json::json!(["registrant"]));
        let owner = entities[0]["vcardArray"][1][1][3].as_str();
        assert!(owner.is_some_and(|owner| owner.starts_with("Range Test ")));
    }
    for (target, status) in [
        ("/ip/192.0.2.1", 404),
        ("/ip/2001:db8:90::1", 404),
        ("/x", 404),
        ("/ip/x", 400),
        ("/ip/", 400),
        ("/ip/10.89.0.0/24", 400),
        ("/ip/%zz", 400),
    ] {
        assert_eq!(get(address, target).await.status, status, "{target}");
    }
    let post = "POST /ip/10.89.0.24 HTTP/1.1\r\nHost: a\r\n\r\n";
    assert_eq!(send(address, post).await.status, 405);
}

#[tokio::test]
async fn a_switch_is_read_at_each_request() {
    for (kind, service, target) in SERVICES {
        let folder = Folder::new();
        let address = start_with(kind, PATIENCE, Some(&folder.0)).await;
        let normal = get(start(kind, PATIENCE).await, target).await;
        assert_eq!(normal.status, 200);
        // No file, then each word on the same running stub.
        assert_eq!(get(address, target).await.body, normal.body);
        for ok in ["ok", "ok\n"] {
            switch(&folder, service, "fail\n");
            let failed = get(address, target).await;
            assert_eq!((failed.status, failed.body.as_str()), (503, "{}"));
            assert_eq!(get(address, "/x").await.status, 503);
            switch(&folder, service, ok);
            let again = get(address, target).await;
            assert_eq!((again.status, &again.body), (200, &normal.body));
        }
        // The switch of another service changes nothing.
        for (_, other, _) in SERVICES.iter().filter(|(_, other, _)| *other != service) {
            switch(&folder, other, "fail");
        }
        assert_eq!(get(address, target).await.body, normal.body);
    }
}

#[tokio::test]
async fn a_wrong_switch_gives_500_until_it_is_repaired() {
    for (kind, service, target) in SERVICES {
        let folder = Folder::new();
        let address = start_with(kind, PATIENCE, Some(&folder.0)).await;
        let long = format!("ok{}", " ".repeat(63));
        let mut wrong = vec![
            "", "\n", "o", "OK", "ok ", "ok\n\n", "ok\r\n", "\u{e9}", &long,
        ];
        if kind != Kind::Certspotter {
            wrong.push("paged");
        }
        for word in wrong {
            switch(&folder, service, word);
            assert_eq!(get(address, target).await.status, 500, "{service} {word:?}");
            switch(&folder, service, "ok");
            assert_eq!(get(address, target).await.status, 200, "{service} {word:?}");
        }
        // One that cannot be read.
        let file = folder.0.join(format!("{service}.mode"));
        fs::remove_file(&file).expect("remove");
        fs::create_dir(&file).expect("folder");
        assert_eq!(get(address, target).await.status, 500, "{service}");
        fs::remove_dir(&file).expect("remove");
        assert_eq!(get(address, target).await.status, 200, "{service}");
    }
}

/// Moves the clock of tokio, which the stub shares with the test.
async fn pass(time: Duration) {
    tokio::time::pause();
    tokio::time::advance(time).await;
    tokio::time::resume();
}

#[tokio::test]
async fn a_slow_answer_comes_after_its_wait() {
    // The limit of a connection is shorter than the wait, which does not count toward it.
    const LIMIT: Duration = Duration::from_secs(60);
    for (kind, service, target) in SERVICES {
        let folder = Folder::new();
        switch(&folder, service, "slow");
        let address = start_with(kind, LIMIT, Some(&folder.0)).await;
        let normal = get(start(kind, PATIENCE).await, target).await;
        let mut stream = connect(address).await;
        let request = format!("GET {target} HTTP/1.1\r\nHost: stub:1\r\n\r\n");
        let asked = tokio::time::Instant::now();
        stream.write_all(request.as_bytes()).await.expect("write");
        let mut first = [0; 1];
        // The clock moves in steps, so it does not matter when the stub begins to wait.
        let started = Instant::now();
        while timeout(Duration::from_millis(20), stream.read_exact(&mut first))
            .await
            .is_err()
        {
            assert!(started.elapsed() < PATIENCE, "{service}: no answer");
            pass(Duration::from_secs(2)).await;
        }
        assert!(asked.elapsed() >= SLOW_TIME, "{service}: too early");
        let mut rest = String::new();
        let read = timeout(PATIENCE, stream.read_to_string(&mut rest)).await;
        read.expect("in time").expect("read");
        assert!(rest.starts_with("TTP/1.1 200 "), "{service}");
        let body = rest.split_once("\r\n\r\n").expect("a head").1;
        assert_eq!(body, normal.body, "{service}");
    }
}

#[tokio::test]
async fn a_caller_that_closes_ends_the_slow_wait() {
    let (kind, service, target) = SERVICES[0];
    let folder = Folder::new();
    switch(&folder, service, "slow");
    let address = start_with(kind, PATIENCE, Some(&folder.0)).await;
    let mut held = Vec::new();
    for _ in 0..MAX_CONNECTIONS {
        let mut stream = connect(address).await;
        let request = format!("GET {target} HTTP/1.1\r\nHost: a\r\n\r\n");
        stream.write_all(request.as_bytes()).await.expect("write");
        held.push(stream);
    }
    let mut waiting = Box::pin(get(address, target));
    let early = timeout(Duration::from_millis(300), &mut waiting).await;
    assert!(early.is_err(), "a caller over the limit was served");
    switch(&folder, service, "ok");
    held.clear();
    assert_eq!(waiting.await.status, 200);
}

#[tokio::test]
async fn a_huge_answer_is_over_the_limit_and_keeps_its_content() {
    for (kind, service, target) in SERVICES {
        let folder = Folder::new();
        let address = start_with(kind, PATIENCE, Some(&folder.0)).await;
        let normal = get(address, target).await;
        switch(&folder, service, "huge");
        // `send` compares the length with the header.
        let huge = get(address, target).await;
        let (size, limit) = match kind {
            Kind::Rdap => (HUGE_RDAP, 1024 * 1024),
            _ => (HUGE_CT, 16 * 1024 * 1024),
        };
        assert_eq!((huge.status, huge.body.len()), (200, size), "{service}");
        assert!(size > limit);
        assert_eq!(value(&huge), value(&normal), "{service}");
        let missing = get(address, "/x").await;
        assert_eq!((missing.status, missing.body.as_str()), (404, "{}"));

        let mut cut = connect(address).await;
        let request = format!("GET {target} HTTP/1.1\r\nHost: a\r\n\r\n");
        cut.write_all(request.as_bytes()).await.expect("write");
        cut.read_exact(&mut [0; 1000]).await.expect("read");
        drop(cut);
        assert_eq!(get(address, target).await.body.len(), size, "{service}");
    }
}

/// The path of the `Link` header, as the caller follows it.
fn next(reply: &Reply) -> String {
    let link = reply
        .head
        .split_once("link: <https://stub:1")
        .expect("link");
    link.1.split_once('>').expect("link").0.to_owned()
}

fn dns_names(entries: &[Value]) -> Vec<String> {
    let names = entries
        .iter()
        .flat_map(|entry| entry["dns_names"].as_array().expect("names"));
    names
        .map(|name| name.as_str().expect("a name").to_owned())
        .collect()
}

#[tokio::test]
async fn paged_answers_are_followed_to_an_empty_one() {
    let folder = Folder::new();
    switch(&folder, "certspotter", "paged");
    let address = start_with(Kind::Certspotter, PATIENCE, Some(&folder.0)).await;
    for (domain, pages) in [(MANY, vec![PAGE; 8]), ("range.test", vec![6])] {
        let mut names = Vec::new();
        let mut reply = get(address, &format!("/v1/issuances?domain={domain}")).await;
        for entries in pages {
            let page = reply.json();
            assert_eq!(page.len(), entries, "{domain}");
            names.extend(dns_names(&page));
            reply = get(address, &next(&reply)).await;
        }
        assert_eq!((reply.status, reply.body.as_str()), (200, "[]"));
        if domain == MANY {
            assert_eq!(names.len(), 10_000);
            assert_eq!(names.iter().collect::<BTreeSet<_>>().len(), 10_000);
        }
    }
}

#[tokio::test]
async fn the_made_up_names_are_one_over_the_cap_and_the_same_each_time() {
    let targets = [
        (Kind::Crtsh, "/?q=%25.lookups.test&output=json"),
        (Kind::Certspotter, "/v1/issuances?domain=lookups.test"),
    ];
    let mut bodies = Vec::new();
    for (kind, target) in targets {
        let reply = get(start(kind, PATIENCE).await, target).await;
        assert!(reply.body.len() < 16 * 1024 * 1024);
        assert_eq!(
            get(start(kind, PATIENCE).await, target).await.body,
            reply.body
        );
        bodies.push(reply.json());
    }
    let wanted =
        |count: u32| -> Vec<String> { (1..=count).map(|n| format!("h{n:05}.{MANY}")).collect() };
    assert_eq!(dns_names(&bodies[1]), wanted(10_000));
    let crtsh: Vec<Vec<&str>> = bodies[0]
        .iter()
        .map(|entry| entry["name_value"].as_str().expect("names"))
        .map(|names| names.split('\n').collect())
        .collect();
    assert_eq!(crtsh.concat(), wanted(10_001));
    assert_eq!(crtsh.last(), Some(&vec!["h10001.lookups.test"]));
    // A name of a label can never be taken for one of a certificate.
    let labels = include_str!("../../../checks-library/outside/labels.txt");
    for name in crtsh.concat() {
        let label = name.split('.').next();
        assert!(!labels.lines().any(|line| Some(line) == label), "{name}");
    }
}

#[test]
fn names_are_made_only_for_a_new_valid_domain() {
    let mut fixtures = Fixtures::load(&range_fixtures()).expect("the fixtures of the range");
    let long = ["a"; 125].join(".");
    for bad in ["range.test", "Lookups.test", "", "a b", &long] {
        assert!(fixtures.add_many(bad).is_err(), "{bad:?}");
    }
    assert!(fixtures.add_many(MANY).is_ok());
    assert!(fixtures.add_many(MANY).is_err(), "twice");
}

/// Runs the program until it ends by itself, which each start error must make it do.
fn program(folder: &Path, crtsh: &str, more: &[&str]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_seawall-stub-ct"))
        .arg("--fixtures")
        .arg(folder.join("fixtures"))
        .arg("--cert")
        .arg(folder.join("cert"))
        .arg("--key")
        .arg(folder.join("key"))
        .args(["--crtsh", crtsh, "--certspotter", "127.0.0.1:0"])
        .args(more)
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("the program");
    let start = Instant::now();
    while child.try_wait().expect("wait").is_none() {
        if start.elapsed() > PATIENCE {
            let _ = child.kill();
            panic!("the program did not end");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output().expect("output")
}

#[test]
fn a_start_error_ends_the_program_with_exit_1() {
    let folder = Folder::new();
    let dir = folder.0.as_path();
    for service in ["crtsh", "certspotter", "rdap"] {
        fs::create_dir_all(dir.join("fixtures").join(service)).expect("folder");
    }
    let refused_with = |crtsh: &str, more: &[&str], message: &str| {
        let out = program(dir, crtsh, more);
        let error = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{error}");
        assert!(error.contains(message), "{message:?} is not in {error:?}");
    };
    let refused =
        |crtsh: &str, message: &str| refused_with(crtsh, &["--rdap", "127.0.0.1:0"], message);
    refused("127.0.0.1:0", "cert");
    fs::write(dir.join("cert"), &certificates().cert).expect("write");
    refused("127.0.0.1:0", "key");
    fs::write(dir.join("key"), &certificates().key).expect("write");
    let used = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let used = used.local_addr().expect("address").to_string();
    refused(&used, "listening on");
    let free = "127.0.0.1:0";
    refused_with(free, &["--rdap", &used], "listening on");
    let more = ["--rdap", free, "--switches", "/missing/switch"];
    refused_with(free, &more, "/missing/switch");

    let file = dir.join("fixtures/certspotter/a.test.json");
    for (text, message) in [
        ("[", "the fixture of a.test"),
        ("{}", "not a JSON array"),
        (r#"[{"id":1}]"#, "no number as its id"),
        (r#"[{"id":"2"},{"id":"1"}]"#, "not sorted"),
    ] {
        fs::write(&file, text).expect("write");
        refused("127.0.0.1:0", message);
    }
    fs::remove_file(&file).expect("remove");

    fs::write(&file, "[]").expect("write");
    let more = ["--rdap", free, "--many", "a.test"];
    refused_with(free, &more, "the fixture of a.test: it is there");
    let more = ["--rdap", free, "--many", "A.test"];
    refused_with(free, &more, "not a valid domain");

    let file = dir.join("fixtures/rdap/net.json");
    let network =
        |start: &str, end: &str| format!(r#"{{"startAddress":"{start}","endAddress":"{end}"}}"#);
    for (text, message) in [
        ("{", "the fixture of net"),
        ("[]", "not a JSON object"),
        ("{}", "startAddress is no address"),
        (r#"{"startAddress":"10.0.0.1"}"#, "endAddress is no address"),
        (&network("10.0.0.1", "2001:db8::1"), "two families"),
        (&network("10.0.0.2", "10.0.0.1"), "after endAddress"),
    ] {
        fs::write(&file, text).expect("write");
        refused(free, message);
    }
    fs::remove_file(&file).expect("remove");
    fs::write(dir.join("fixtures/crtsh/A B.json"), "[]").expect("write");
    refused("127.0.0.1:0", "not <domain>.json");
}
