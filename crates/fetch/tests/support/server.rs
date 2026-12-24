//! A local HTTPS server with an authority of its own.
//!
//! The tests of crates/fetch, crates/https and crates/lookup share this file, and none uses all of it.

#![allow(dead_code)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

/// What the server sends for a path, head and body, after which it closes the connection.
#[derive(Clone)]
pub enum Reply {
    Send(Vec<u8>),
    /// Sends the bytes, then keeps the connection open until the client leaves.
    Stall(Vec<u8>),
}

fn reply(head: &str, body: &[u8]) -> Reply {
    let mut bytes = format!("HTTP/1.1 {head}\r\nconnection: close\r\n\r\n").into_bytes();
    bytes.extend_from_slice(body);
    Reply::Send(bytes)
}

pub fn ok(body: &[u8]) -> Reply {
    reply(&format!("200 OK\r\ncontent-length: {}", body.len()), body)
}

/// A body that says it has `length` bytes.
pub fn with_length(length: u64, body: &[u8]) -> Reply {
    reply(&format!("200 OK\r\ncontent-length: {length}"), body)
}

/// A body whose end is the end of the connection.
pub fn without_length(body: &[u8]) -> Reply {
    reply("200 OK", body)
}

fn chunks(body: &[u8], end: &str) -> Reply {
    let mut bytes = format!("{:x}\r\n", body.len()).into_bytes();
    bytes.extend_from_slice(body);
    bytes.extend_from_slice(b"\r\n");
    bytes.extend_from_slice(end.as_bytes());
    reply("200 OK\r\ntransfer-encoding: chunked", &bytes)
}

pub fn chunked(body: &[u8]) -> Reply {
    chunks(body, "0\r\n\r\n")
}

/// A chunked body without its last chunk.
pub fn cut_chunked(body: &[u8]) -> Reply {
    chunks(body, "")
}

/// An answer with no body, such as `404 Not Found`.
pub fn status(line: &str) -> Reply {
    reply(&format!("{line}\r\ncontent-length: 0"), b"")
}

pub fn redirect(to: &str) -> Reply {
    reply(
        &format!("302 Found\r\ncontent-length: 0\r\nlocation: {to}"),
        b"",
    )
}

#[expect(
    deprecated,
    reason = "rustls marks ring for its missing post-quantum key exchange, which a test does not need"
)]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

type Replies = Arc<Mutex<HashMap<String, Reply>>>;

/// A server on 127.0.0.1. Its thread ends with the test program.
pub struct Server {
    port: u16,
    authority: CertificateDer<'static>,
    replies: Replies,
    requests: Arc<Mutex<Vec<String>>>,
    open: Arc<AtomicUsize>,
}

/// An open connection with a request. It counts until it is dropped.
struct Open(Arc<AtomicUsize>);

impl Open {
    fn new(count: &Arc<AtomicUsize>) -> Self {
        count.fetch_add(1, Ordering::SeqCst);
        Open(count.clone())
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Server {
    pub fn start<const N: usize>(replies: [(&str, Reply); N]) -> Self {
        Self::with_name("127.0.0.1", replies)
    }

    /// A server whose certificate is for `name`.
    pub fn with_name<const N: usize>(name: &str, replies: [(&str, Reply); N]) -> Self {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let authority = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new([name.to_string()])
            .unwrap()
            .signed_by(&key, &authority)
            .unwrap();
        let key = PrivatePkcs8KeyDer::from(key.serialize_der());
        let tls = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key.into())
            .unwrap();
        let tls = Arc::new(tls);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = Self {
            port: listener.local_addr().unwrap().port(),
            authority: authority.der().clone(),
            replies: Arc::default(),
            requests: Arc::default(),
            open: Arc::default(),
        };
        for (path, reply) in replies {
            server.set(path, reply);
        }
        let (replies, requests) = (server.replies.clone(), server.requests.clone());
        let open = server.open.clone();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (tls, replies, requests) = (tls.clone(), replies.clone(), requests.clone());
                let open = open.clone();
                // A client that refuses the certificate ends the connection with an error.
                thread::spawn(move || {
                    let _ = serve(stream, tls, &replies, &requests, &open);
                });
            }
        });
        server
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn url(&self, path: &str) -> String {
        format!("https://127.0.0.1:{}{path}", self.port)
    }

    pub fn set(&self, path: &str, reply: Reply) {
        self.replies.lock().unwrap().insert(path.to_string(), reply);
    }

    /// The certificate of the server's authority.
    pub fn roots(&self) -> Vec<CertificateDer<'static>> {
        vec![self.authority.clone()]
    }

    /// The head of each request so far.
    pub fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }

    /// Waits until the server has this number of requests.
    pub fn wait_for_requests(&self, number: usize) {
        self.wait(|server| server.requests().len() >= number);
    }

    /// How many requests have a client that has not closed its connection yet.
    pub fn open(&self) -> usize {
        self.open.load(Ordering::SeqCst)
    }

    /// Waits until the client of each request has closed its connection.
    pub fn wait_until_closed(&self) {
        self.wait(|server| server.open() == 0);
    }

    fn wait(&self, done: impl Fn(&Self) -> bool) {
        let start = Instant::now();
        while !done(self) {
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "it did not happen"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }
}

fn serve(
    stream: TcpStream,
    tls: Arc<ServerConfig>,
    replies: &Replies,
    requests: &Mutex<Vec<String>>,
    open: &Arc<AtomicUsize>,
) -> std::io::Result<()> {
    let connection = ServerConnection::new(tls).map_err(std::io::Error::other)?;
    let mut stream = BufReader::new(StreamOwned::new(connection, stream));
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        if stream.read_line(&mut head)? == 0 {
            return Ok(());
        }
    }
    let path = head.split(' ').nth(1).unwrap_or_default().to_string();
    let _open = Open::new(open);
    requests.lock().unwrap().push(head);
    let reply = replies.lock().unwrap().get(&path).cloned();
    let (bytes, stall) = match reply.unwrap_or_else(|| status("404 Not Found")) {
        Reply::Send(bytes) => (bytes, false),
        Reply::Stall(bytes) => (bytes, true),
    };
    let tls = stream.get_mut();
    tls.write_all(&bytes)?;
    tls.flush()?;
    if !stall {
        tls.conn.send_close_notify();
        tls.flush()?;
        tls.sock.shutdown(std::net::Shutdown::Write)?;
    }
    // Until the client leaves, so that it can read everything before the connection goes.
    stream.read_to_end(&mut Vec::new())?;
    Ok(())
}
