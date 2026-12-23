//! A local HTTPS server with an authority of its own, and the feeds that it serves.
//!
//! The tests of tests/ and the unit tests of src/ share this file, and none uses all of it.

#![allow(dead_code)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

use lzma_rust2::{XzOptions, XzWriter};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use tar::{Builder, EntryType, Header};

/// The excerpt of the Debian feed.
pub const DEBIAN: &str = include_str!("../../../advisories/tests/fixtures/debian-tracker.json");

macro_rules! records {
    ($($path:literal),* $(,)?) => {
        [$(($path, include_str!(concat!("../../../advisories/tests/fixtures/", $path)))),*]
    };
}

const UBUNTU: [(&str, &str); 18] = records![
    "osv/cve/2020/UBUNTU-CVE-2020-8131.json",
    "osv/cve/2021/UBUNTU-CVE-2021-3449.json",
    "osv/cve/2022/UBUNTU-CVE-2022-3078.json",
    "osv/cve/2023/UBUNTU-CVE-2023-0881.json",
    "osv/cve/2023/UBUNTU-CVE-2023-1255.json",
    "osv/cve/2024/UBUNTU-CVE-2024-24199.json",
    "osv/cve/2024/UBUNTU-CVE-2024-26979.json",
    "osv/cve/2025/UBUNTU-CVE-2025-31164.json",
    "osv/cve/2025/UBUNTU-CVE-2025-32907.json",
    "osv/cve/2025/UBUNTU-CVE-2025-37818.json",
    "osv/cve/2026/UBUNTU-CVE-2026-102560.json",
    "osv/cve/2026/UBUNTU-CVE-2026-139015.json",
    "osv/cve/2026/UBUNTU-CVE-2026-41990.json",
    "osv/lsn/LSN-0071-1.json",
    "osv/usn/USN-4891-1.json",
    "osv/usn/USN-7604-2.json",
    "osv/usn/USN-8092-1.json",
    "osv/usn/USN-8659-1.json",
];

/// The excerpt of the Ubuntu feed, packed as the feed is.
pub fn ubuntu() -> Vec<u8> {
    let mut tar = Builder::new(Vec::new());
    for (path, text) in UBUNTU {
        let mut header = Header::new_gnu();
        header.set_entry_type(EntryType::Regular);
        header.set_size(text.len() as u64);
        header.set_mode(0o644);
        tar.append_data(&mut header, path, text.as_bytes()).unwrap();
    }
    let mut xz = XzWriter::new(Vec::new(), XzOptions::with_preset(0)).unwrap();
    xz.write_all(&tar.into_inner().unwrap()).unwrap();
    xz.finish().unwrap()
}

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
        };
        for (path, reply) in replies {
            server.set(path, reply);
        }
        let (replies, requests) = (server.replies.clone(), server.requests.clone());
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (tls, replies, requests) = (tls.clone(), replies.clone(), requests.clone());
                // A client that refuses the certificate ends the connection with an error.
                thread::spawn(move || {
                    let _ = serve(stream, tls, &replies, &requests);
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
}

fn serve(
    stream: TcpStream,
    tls: Arc<ServerConfig>,
    replies: &Replies,
    requests: &Mutex<Vec<String>>,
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
