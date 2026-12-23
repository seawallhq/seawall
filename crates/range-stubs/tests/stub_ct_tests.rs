//! The certificate-transparency stub over TLS, with a certificate that `openssl` makes.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use range_stubs::{Fixtures, Kind, MAX_CONNECTIONS, MAX_HEAD, Stub, provider, serve, tls_config};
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

/// Starts one service with the fixtures of the range on a free port.
async fn start(kind: Kind, time: Duration) -> SocketAddr {
    let made = certificates();
    let folder = Folder::new();
    let (cert, key) = (folder.0.join("cert"), folder.0.join("key"));
    fs::write(&cert, &made.cert).expect("write");
    fs::write(&key, &made.key).expect("write");
    let tls = tls_config(&cert, &key).expect("the certificate");
    let fixtures = Fixtures::load(&range_fixtures()).expect("the fixtures of the range");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(serve(
        listener,
        kind,
        Stub::new(fixtures, tls).with_time(time),
    ));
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

/// Runs the program until it ends by itself, which each start error must make it do.
fn program(folder: &Path, crtsh: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_seawall-stub-ct"))
        .arg("--fixtures")
        .arg(folder.join("fixtures"))
        .arg("--cert")
        .arg(folder.join("cert"))
        .arg("--key")
        .arg(folder.join("key"))
        .args(["--crtsh", crtsh, "--certspotter", "127.0.0.1:0"])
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
    for service in ["crtsh", "certspotter"] {
        fs::create_dir_all(dir.join("fixtures").join(service)).expect("folder");
    }
    let refused = |crtsh: &str, message: &str| {
        let out = program(dir, crtsh);
        let error = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{error}");
        assert!(error.contains(message), "{message:?} is not in {error:?}");
    };
    refused("127.0.0.1:0", "cert");
    fs::write(dir.join("cert"), &certificates().cert).expect("write");
    refused("127.0.0.1:0", "key");
    fs::write(dir.join("key"), &certificates().key).expect("write");
    let used = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let used = used.local_addr().expect("address").to_string();
    refused(&used, "listening on");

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
    fs::write(dir.join("fixtures/crtsh/A B.json"), "[]").expect("write");
    refused("127.0.0.1:0", "not <domain>.json");
}
