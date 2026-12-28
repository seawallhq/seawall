//! The HTTPS client for public services.
//!
//! It connects only to an address that Seawall's own resolver found and that the address policy
//! allows: a [`Checked`] holds them, and [`Client::get`] needs one. It follows no redirect and
//! takes no proxy from the environment. crates/https/README.md says why it is built on `ureq`.
//!
//! A [`Session`] is for many large bodies of one host. It keeps its connection, writes each body to
//! a writer, and follows one redirect, to the same host only.
//!
//! [`Client::get`] blocks, so an async caller runs it on a blocking thread. A caller that can lose
//! interest makes a [`Request`] with [`Client::request`] in its place, and keeps its [`Aborter`].

#![forbid(unsafe_code)]

use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use domain::dns::Resolver;
use domain::lookup::{Rcode, RecordType, ResolveError, Resolved};
use domain::net::Policy;
use rustls::crypto::CryptoProvider;
pub use rustls::pki_types::CertificateDer;
use ureq::config::Config;
use ureq::http::{Response, Uri, Version, header};
use ureq::tls::{Certificate, RootCerts, TlsConfig};
use ureq::unversioned::resolver::{self, ResolvedSocketAddrs};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};
use ureq::{Agent, Body};

/// The most addresses of one host. The client library takes no more.
const MAX_ADDRESSES: usize = 16;
/// The connection, over all addresses, with its TLS handshake.
const CONNECT_TIME: Duration = Duration::from_secs(30);
/// They replace the certificate store of the system, and with it the authorities that count.
const STORE_VARIABLES: [&str; 2] = ["SSL_CERT_FILE", "SSL_CERT_DIR"];

/// Why a request gave no body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpsError {
    /// The host has no checked address, so nothing was sent.
    NoAddress,
    /// The server answered with another status than 200. A redirect is one.
    Status(u16),
    /// The body has more bytes than the limit.
    TooLarge,
    /// The request took longer than its limit.
    Timeout,
    /// Anything else, such as a refused certificate, a cut body or a body whose cut would not
    /// show, with the reason.
    Failed(String),
}

impl fmt::Display for HttpsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HttpsError::NoAddress => f.write_str("no allowed address was found for the host"),
            HttpsError::Status(status) => write!(f, "status {status}"),
            HttpsError::TooLarge => f.write_str("the answer is too large"),
            HttpsError::Timeout => f.write_str("the request took too long"),
            HttpsError::Failed(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for HttpsError {}

impl From<ureq::Error> for HttpsError {
    fn from(error: ureq::Error) -> Self {
        match error {
            ureq::Error::HostNotFound => HttpsError::NoAddress,
            ureq::Error::BodyExceedsLimit(_) => HttpsError::TooLarge,
            ureq::Error::Timeout(_) => HttpsError::Timeout,
            error => HttpsError::Failed(error.to_string()),
        }
    }
}

/// A host name with the addresses that a request to it can use: 1 to 16, IPv4 first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    host: String,
    addresses: Vec<IpAddr>,
}

impl Checked {
    /// Asks Seawall's resolver for the addresses of the host, and keeps those that the policy
    /// allows. A failed lookup and a host without an allowed address are
    /// [`HttpsError::NoAddress`].
    pub async fn resolve(
        resolver: &Resolver,
        policy: Policy,
        host: &str,
    ) -> Result<Self, HttpsError> {
        let types = [RecordType::A, RecordType::Aaaa];
        Self::from_answer(resolver.resolve(host, &types).await, policy)
    }

    fn from_answer(resolved: Resolved, policy: Policy) -> Result<Self, HttpsError> {
        // With `Noerror`, a limit only cut a list, and the addresses in it are good.
        let usable = matches!(
            (resolved.rcode, resolved.error),
            (Rcode::Noerror, None | Some(ResolveError::Limit))
        );
        if !usable {
            return Err(HttpsError::NoAddress);
        }
        let ipv4 = resolved.answers.a.into_iter().flatten().map(IpAddr::V4);
        let ipv6 = resolved.answers.aaaa.into_iter().flatten().map(IpAddr::V6);
        let addresses: Vec<IpAddr> = ipv4
            .chain(ipv6)
            .filter(|address| policy.allows(*address))
            .take(MAX_ADDRESSES)
            .collect();
        if addresses.is_empty() {
            return Err(HttpsError::NoAddress);
        }
        Ok(Checked {
            host: resolved.name,
            addresses,
        })
    }

    /// These addresses for the host, without a lookup and without the policy.
    #[cfg(feature = "test-ranges")]
    pub fn for_tests(host: &str, addresses: impl IntoIterator<Item = IpAddr>) -> Self {
        Checked {
            host: host.to_owned(),
            addresses: addresses.into_iter().take(MAX_ADDRESSES).collect(),
        }
    }
}

/// The client library asks it for the addresses of every connection. It knows one host.
impl resolver::Resolver for Checked {
    fn resolve(
        &self,
        uri: &Uri,
        _config: &Config,
        _timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let host = uri.host().unwrap_or_default();
        let port = uri.port_u16().unwrap_or(443);
        let mut sockets = self.empty();
        // An IP address is no name, so no lookup checked it.
        if host.eq_ignore_ascii_case(&self.host) && host.parse::<IpAddr>().is_err() {
            for address in &self.addresses {
                sockets.push(SocketAddr::new(*address, port));
            }
        }
        if sockets.is_empty() {
            return Err(ureq::Error::HostNotFound);
        }
        Ok(sockets)
    }
}

/// The limits of one request.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// The most bytes of a body.
    pub bytes: u64,
    /// The longest time of the whole request. The wait for the head of the answer has no other limit.
    pub time: Duration,
}

/// The client. Only a [`Session`] keeps a connection between two requests.
#[derive(Debug)]
pub struct Client {
    config: Config,
    limits: Limits,
}

/// A request that is ready to be sent, on an agent of its own.
#[derive(Debug)]
pub struct Request {
    agent: Agent,
    url: String,
    limits: Limits,
}

/// Requests to one host, over one connection as long as the server keeps it open.
#[derive(Debug)]
pub struct Session {
    agent: Agent,
}

/// Ends its [`Request`] when it is dropped, from any thread. A request that was not sent yet then
/// sends nothing, and one that waits for its server fails at once. Only a TCP connect in progress
/// goes on, for at most 30 seconds, and nothing is sent over its connection.
#[derive(Debug)]
pub struct Aborter(Agent);

impl Drop for Aborter {
    fn drop(&mut self) {
        // The agent has no other request, so a finished one loses nothing.
        self.0.clone().shutdown();
    }
}

/// The cryptography of the TLS connections: `ring`, the provider that the workspace uses.
#[expect(
    deprecated,
    reason = "rustls marks ring for its missing post-quantum key exchange, and the services are public"
)]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Whether the answer says where its body ends, by a length or by chunks. Without either, the
/// client library takes the end of the connection as the end of the body, also after a reset.
fn shows_its_end(response: &Response<Body>) -> bool {
    // The client library ignores chunks in HTTP/1.0.
    let chunked = response.version() != Version::HTTP_10
        && response
            .headers()
            .get_all(header::TRANSFER_ENCODING)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .any(|coding| coding.trim().eq_ignore_ascii_case("chunked"));
    chunked || response.body().content_length().is_some()
}

impl Client {
    /// A client that trusts only the authorities of `roots`, such as those of [`system_roots`].
    pub fn new(roots: &[CertificateDer<'static>], limits: Limits) -> Self {
        let roots: RootCerts = roots
            .iter()
            .map(|root| Certificate::from_der(root).to_owned())
            .into();
        let tls = TlsConfig::builder()
            .root_certs(roots)
            .unversioned_rustls_crypto_provider(provider())
            .build();
        let config = Agent::config_builder()
            .https_only(true)
            // The default takes a proxy from the environment.
            .proxy(None)
            // A redirect is then an answer like any other.
            .max_redirects(0)
            .http_status_as_error(false)
            .tls_config(tls)
            .timeout_connect(Some(CONNECT_TIME))
            .build();
        Self { config, limits }
    }

    /// The body of `url`, an `https` address whose host is the one of `checked`. Only status 200
    /// is a success, and only with a content length or chunks, so that a cut body is an error. It
    /// blocks until the answer is there.
    pub fn get(&self, url: &str, checked: &Checked) -> Result<Vec<u8>, HttpsError> {
        self.request(url, checked, self.limits).send()
    }

    /// A request as [`Client::get`] sends it, with limits of its own.
    pub fn request(&self, url: &str, checked: &Checked, limits: Limits) -> Request {
        let connector = DefaultConnector::default();
        Request {
            agent: Agent::with_parts(self.config.clone(), connector, checked.clone()),
            url: url.to_owned(),
            limits,
        }
    }

    /// Many requests to the host of `checked`.
    pub fn session(&self, checked: &Checked) -> Session {
        let connector = DefaultConnector::default();
        Session {
            agent: Agent::with_parts(self.config.clone(), connector, checked.clone()),
        }
    }
}

/// The body of an answer by the rules of [`Client::get`], which has at most `bytes`.
fn checked_body(response: Response<Body>, bytes: u64) -> Result<Body, HttpsError> {
    if response.status() != 200 {
        return Err(HttpsError::Status(response.status().as_u16()));
    }
    if !shows_its_end(&response) {
        return Err(HttpsError::Failed(
            "the answer has neither a content length nor chunks, so a cut would not show"
                .to_owned(),
        ));
    }
    let body = response.into_body();
    if body.content_length().is_some_and(|length| length > bytes) {
        return Err(HttpsError::TooLarge);
    }
    Ok(body)
}

impl Session {
    /// Writes the body of `url` to `out`, by the rules of [`Client::get`], and gives its length.
    /// It follows one redirect. The agent finds an address only for the host of the session, so a
    /// redirect to another host is [`HttpsError::NoAddress`] and sends nothing. After an error,
    /// `out` can hold a part of the body.
    pub fn get(&self, url: &str, limits: Limits, out: &mut dyn Write) -> Result<u64, HttpsError> {
        let response = self
            .agent
            .get(url)
            .config()
            .max_redirects(1)
            // A second redirect is then an answer like any other.
            .max_redirects_will_error(false)
            .timeout_global(Some(limits.time))
            .build()
            .call()?;
        let body = checked_body(response, limits.bytes)?;
        let mut body = body.into_with_config().limit(limits.bytes).reader();
        let mut buffer = vec![0; 64 * 1024];
        let mut length = 0;
        loop {
            let n = match body.read(&mut buffer) {
                Ok(0) => return Ok(length),
                Ok(n) => n,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => return Err(ureq::Error::from(error).into()),
            };
            out.write_all(&buffer[..n]).map_err(|error| {
                HttpsError::Failed(format!("the body was not written: {error}"))
            })?;
            length += n as u64;
        }
    }
}

impl Request {
    /// What ends the request when the caller drops it.
    pub fn aborter(&self) -> Aborter {
        Aborter(self.agent.clone())
    }

    /// Sends the request and gives the body, by the rules of [`Client::get`]. The time starts here.
    /// It blocks until the answer is there or the request is aborted.
    pub fn send(self) -> Result<Vec<u8>, HttpsError> {
        let response = self
            .agent
            .get(&self.url)
            .config()
            .timeout_global(Some(self.limits.time))
            .build()
            .call()?;
        let body = checked_body(response, self.limits.bytes)?;
        Ok(body
            .into_with_config()
            .limit(self.limits.bytes)
            .read_to_vec()?)
    }
}

/// The authorities of the system's certificate store. An environment variable that would replace
/// the store is an error.
pub fn system_roots() -> Result<Vec<CertificateDer<'static>>, HttpsError> {
    let set = |name: &&str| std::env::var_os(name).is_some();
    if let Some(name) = STORE_VARIABLES.into_iter().find(set) {
        return Err(HttpsError::Failed(format!(
            "{name} is set, and only the certificate store of the system counts"
        )));
    }
    let loaded = rustls_native_certs::load_native_certs();
    if loaded.certs.is_empty() {
        return Err(HttpsError::Failed(match loaded.errors.first() {
            Some(error) => format!("the system has no certificate: {error}"),
            None => "the system has no certificate".to_owned(),
        }));
    }
    Ok(loaded.certs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use domain::lookup::{Answers, MAX_ENTRIES};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::Mutex;
    use ureq::unversioned::transport::{
        Buffers, ConnectionDetails, Connector, LazyBuffers, Transport,
    };

    /// A connection to a server that never answers. It notes how long the client would wait.
    #[derive(Debug, Clone, Default)]
    struct Silent(Arc<Mutex<Option<Duration>>>);

    #[derive(Debug)]
    struct SilentTransport(Silent, LazyBuffers);

    impl Connector for Silent {
        type Out = SilentTransport;

        fn connect(
            &self,
            _: &ConnectionDetails,
            _: Option<()>,
        ) -> Result<Option<Self::Out>, ureq::Error> {
            let buffers = LazyBuffers::new(1024, 1024);
            Ok(Some(SilentTransport(self.clone(), buffers)))
        }
    }

    impl Transport for SilentTransport {
        fn buffers(&mut self) -> &mut dyn Buffers {
            &mut self.1
        }

        fn transmit_output(&mut self, _: usize, _: NextTimeout) -> Result<(), ureq::Error> {
            Ok(())
        }

        fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
            *self.0.0.lock().unwrap() = Some(*timeout.after);
            Err(ureq::Error::Timeout(timeout.reason))
        }

        fn is_open(&mut self) -> bool {
            true
        }

        // The client refuses to send over a connection without TLS.
        fn is_tls(&self) -> bool {
            true
        }
    }

    fn answer(a: &[&str], aaaa: &[&str]) -> Resolved {
        Resolved {
            name: "host.example".to_owned(),
            rcode: Rcode::Noerror,
            error: None,
            answers: Answers {
                a: Some(a.iter().map(|text| text.parse().unwrap()).collect()),
                aaaa: Some(aaaa.iter().map(|text| text.parse().unwrap()).collect()),
                ..Answers::default()
            },
        }
    }

    fn checked(resolved: Resolved) -> Result<Checked, HttpsError> {
        Checked::from_answer(resolved, Policy::standard())
    }

    #[test]
    fn an_answer_without_an_allowed_address_gives_none() {
        let good = answer(&["8.8.8.8"], &[]);
        let failed = [
            answer(&["127.0.0.1", "169.254.169.254"], &["::1", "fe80::1"]),
            answer(&[], &[]),
            Resolved {
                answers: Answers::default(),
                ..good.clone()
            },
            Resolved {
                rcode: Rcode::Nxdomain,
                ..good.clone()
            },
            Resolved {
                rcode: Rcode::Servfail,
                ..good.clone()
            },
            Resolved {
                error: Some(ResolveError::Timeout),
                ..good.clone()
            },
            Resolved {
                rcode: Rcode::Servfail,
                error: Some(ResolveError::Limit),
                ..good.clone()
            },
            Resolved {
                error: Some(ResolveError::Limit),
                ..answer(&["127.0.0.1"; MAX_ENTRIES], &[])
            },
        ];
        assert!(checked(good).is_ok());
        for resolved in failed {
            assert_eq!(checked(resolved), Err(HttpsError::NoAddress));
        }
    }

    #[test]
    fn a_mixed_answer_keeps_the_allowed_addresses_with_ipv4_first() {
        let mixed = answer(
            &["127.0.0.1", "8.8.8.8", "169.254.1.1", "8.8.4.4"],
            &["fe80::1", "2001:4860::1"],
        );
        let kept = checked(mixed).unwrap();
        assert_eq!(kept.host, "host.example");
        let expected = ["8.8.8.8", "8.8.4.4", "2001:4860::1"];
        let expected = expected.map(|text| text.parse::<IpAddr>().unwrap());
        assert_eq!(kept.addresses, expected);
    }

    #[test]
    fn a_list_that_the_resolver_cut_keeps_its_allowed_addresses() {
        let mut cut = answer(&["127.0.0.1"; MAX_ENTRIES], &["2001:4860::1"]);
        cut.error = Some(ResolveError::Limit);
        let last = Ipv4Addr::new(8, 8, 8, 8);
        cut.answers.a.as_mut().unwrap()[MAX_ENTRIES - 1] = last;
        let expected = ["8.8.8.8", "2001:4860::1"];
        let expected = expected.map(|text| text.parse::<IpAddr>().unwrap());
        assert_eq!(checked(cut).unwrap().addresses, expected);
    }

    #[test]
    fn only_the_time_of_the_request_limits_the_wait_for_an_answer() {
        let limits = Limits {
            bytes: 1,
            time: Duration::from_secs(3600),
        };
        let checked = checked(answer(&["8.8.8.8"], &[])).unwrap();
        let config = Client::new(&[], limits).config;
        let server = Silent::default();
        let request = Request {
            agent: Agent::with_parts(config, server.clone(), checked),
            url: "https://host.example/".to_owned(),
            limits,
        };
        assert_eq!(request.send(), Err(HttpsError::Timeout));
        let wait = server.0.lock().unwrap().expect("a wait for the answer");
        assert!(wait > limits.time / 2, "{wait:?}");
    }

    #[test]
    fn at_most_16_addresses_stay() {
        let mut many = answer(&[], &[]);
        many.answers.a = Some((1..=10).map(|n| Ipv4Addr::new(8, 8, 8, n)).collect());
        let ipv6 = |n| Ipv6Addr::new(0x2001, 0x4860, 0, 0, 0, 0, 0, n);
        many.answers.aaaa = Some((1..=10).map(ipv6).collect());
        let kept = checked(many).unwrap().addresses;
        assert_eq!(kept.len(), 16);
        assert_eq!(kept.iter().filter(|address| address.is_ipv4()).count(), 10);
    }
}
