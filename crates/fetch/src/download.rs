//! The HTTPS client, and the reader between a feed and its converter.

use std::fmt;
use std::fs::File;
use std::io::{self, ErrorKind, Read, Seek, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::crypto::CryptoProvider;
use rustls::pki_types::CertificateDer;
use sha2::{Digest, Sha256};
use ureq::Agent;
use ureq::tls::{Certificate, RootCerts, TlsConfig};

use crate::store::{DOWNLOAD, hex};
use crate::{FetchError, Limits};

const RESOLVE_TIME: Duration = Duration::from_secs(30);
/// The connection, with its TLS handshake.
const CONNECT_TIME: Duration = Duration::from_secs(30);
const RESPONSE_HEAD_TIME: Duration = Duration::from_secs(60);

pub(crate) struct Client {
    agent: Agent,
    max_bytes: u64,
}

pub(crate) enum DownloadError {
    /// The server or the connection failed, with the reason.
    Feed(String),
    /// The file on this machine failed.
    Machine(FetchError),
}

/// The cryptography of the TLS connections: `ring`, the provider that the workspace uses.
#[expect(
    deprecated,
    reason = "rustls marks ring for its missing post-quantum key exchange, and the feeds are public"
)]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

impl Client {
    /// A client that trusts only the authorities of `roots`.
    pub fn new(roots: &[CertificateDer<'static>], limits: &Limits) -> Self {
        let roots: RootCerts = roots
            .iter()
            .map(|root| Certificate::from_der(root).to_owned())
            .into();
        let tls = TlsConfig::builder()
            .root_certs(roots)
            .unversioned_rustls_crypto_provider(provider())
            .build();
        let config = Agent::config_builder()
            // It covers each redirect too.
            .https_only(true)
            // The default takes a proxy from the environment.
            .proxy(None)
            .tls_config(tls)
            .timeout_global(Some(limits.download_time))
            .timeout_resolve(Some(RESOLVE_TIME))
            .timeout_connect(Some(CONNECT_TIME))
            .timeout_recv_response(Some(RESPONSE_HEAD_TIME))
            .build();
        Self {
            agent: config.new_agent(),
            max_bytes: limits.download_bytes,
        }
    }

    /// Writes the body of `url` to `file`, and sets the file back to its start.
    pub fn download(&self, url: &str, file: &mut File) -> Result<(), DownloadError> {
        let feed =
            |why: &dyn fmt::Display| DownloadError::Feed(format!("the download failed: {why}"));
        let machine = |error: io::Error| {
            DownloadError::Machine(FetchError::new(format_args!("{DOWNLOAD}: {error}")))
        };
        let too_large = || feed(&format_args!("it has more than {} bytes", self.max_bytes));

        let response = self.agent.get(url).call().map_err(|error| feed(&error))?;
        // The client makes an error of 4xx and 5xx only.
        if response.status() != 200 {
            return Err(feed(&format_args!("status {}", response.status().as_u16())));
        }
        let body = response.into_body();
        if body
            .content_length()
            .is_some_and(|len| len > self.max_bytes)
        {
            return Err(too_large());
        }
        let mut body = body.into_with_config().limit(self.max_bytes).reader();
        let mut buffer = vec![0; 64 * 1024];
        loop {
            let n = match body.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => n,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => {
                    return Err(match ureq::Error::from(error) {
                        ureq::Error::BodyExceedsLimit(_) => too_large(),
                        error => feed(&error),
                    });
                }
            };
            file.write_all(&buffer[..n]).map_err(machine)?;
        }
        file.rewind().map_err(machine)
    }
}

/// The bytes of a feed on their way to the converter. It takes their checksum, and it stops a
/// conversion that takes too long, because the converters have no limit of time. It remembers the
/// first error of the feed below it, because a converter reports it like an error of the bytes.
pub(crate) struct FeedReader<R> {
    feed: R,
    digest: Sha256,
    start: Instant,
    time: Duration,
    failed: Option<String>,
}

impl<R: Read> FeedReader<R> {
    pub fn new(feed: R, start: Instant, time: Duration) -> Self {
        Self {
            feed,
            digest: Sha256::new(),
            start,
            time,
            failed: None,
        }
    }

    /// The first error of a read of the feed. The limit of time is none.
    pub fn failed(&self) -> Option<&str> {
        self.failed.as_deref()
    }

    /// The SHA-256 of the bytes that were read.
    pub fn sha256(self) -> String {
        hex(&self.digest.finalize())
    }
}

impl<R: Read> Read for FeedReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.start.elapsed() >= self.time {
            // Not `Interrupted`, which a reader tries again.
            return Err(io::Error::new(
                ErrorKind::TimedOut,
                format!(
                    "the conversion takes more than {} seconds",
                    self.time.as_secs()
                ),
            ));
        }
        let n = self.feed.read(buffer).inspect_err(|error| {
            if error.kind() != ErrorKind::Interrupted && self.failed.is_none() {
                self.failed = Some(error.to_string());
            }
        })?;
        self.digest.update(&buffer[..n]);
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::LIMITS;
    use crate::support::{Reply, Server, chunked, ok};

    /// Downloads `/feed` with the given limits.
    fn download(reply: Reply, limits: Limits) -> Result<Vec<u8>, String> {
        let server = Server::start([("/feed", reply)]);
        let path = std::env::temp_dir().join(format!(
            "seawall-fetch-download-{}-{}",
            std::process::id(),
            server.port()
        ));
        let mut file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        fs::remove_file(&path).unwrap();
        let client = Client::new(&server.roots(), &limits);
        match client.download(&server.url("/feed"), &mut file) {
            Ok(()) => {
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes).unwrap();
                Ok(bytes)
            }
            Err(DownloadError::Feed(why)) => Err(why),
            Err(DownloadError::Machine(error)) => panic!("{error}"),
        }
    }

    #[test]
    fn the_limit_of_bytes_holds_with_and_without_a_length() {
        let limits = Limits {
            download_bytes: 8,
            ..LIMITS
        };
        let too_large = Err("the download failed: it has more than 8 bytes".to_string());
        assert_eq!(download(ok(b"12345678"), limits), Ok(b"12345678".to_vec()));
        assert_eq!(download(ok(b"123456789"), limits), too_large);
        assert_eq!(
            download(chunked(b"12345678"), limits),
            Ok(b"12345678".to_vec())
        );
        assert_eq!(download(chunked(b"123456789"), limits), too_large);
    }

    #[test]
    fn a_server_that_stalls_ends_at_the_limit_of_time() {
        let limits = Limits {
            download_time: Duration::from_secs(1),
            ..LIMITS
        };
        let head = b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\n1234";
        for reply in [Reply::Stall(Vec::new()), Reply::Stall(head.to_vec())] {
            let start = Instant::now();
            let why = download(reply, limits).unwrap_err();
            assert!(why.contains("timeout"), "{why}");
            assert!(start.elapsed() < Duration::from_secs(20));
        }
    }

    #[test]
    fn the_checksum_is_the_one_of_every_byte() {
        let bytes = vec![7; 200_000];
        let mut reader = FeedReader::new(&bytes[..], Instant::now(), LIMITS.conversion_time);
        reader.read_exact(&mut [0; 1000]).unwrap();
        io::copy(&mut reader, &mut io::sink()).unwrap();
        assert_eq!(reader.sha256(), crate::store::sha256(&bytes));
    }
}
