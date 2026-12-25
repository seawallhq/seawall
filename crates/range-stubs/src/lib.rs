//! The stub servers of the domain range.
//!
//! [`Fixtures`] holds the answers of two certificate-transparency services, crt.sh and Cert
//! Spotter, for the test domains, and those of the address registries (RDAP) for the test networks.
//! [`serve`] gives them out over HTTPS, one request a connection, in the form of the real services.
//! A switch file for each service makes it fail, answer slowly or send too much.
//! docs/designs/domain_assessment.md, "Test range for domain assessment", describes the range.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, ErrorKind, Read};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use domain::line::{Line, read_line};
use domain::lookup::valid_name;
use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;

/// The most bytes of a request head: the request line and the header lines.
pub const MAX_HEAD: usize = 8 * 1024;
/// The most connections that are served at once. More callers wait in the backlog.
pub const MAX_CONNECTIONS: usize = 32;
/// The longest time from the accept to the end of the request, and again from the start of the
/// answer to the close.
pub const CONNECTION_TIME: Duration = Duration::from_secs(10);
/// The wait of `slow` before the answer. It is longer than any limit of the lookup service for one
/// answer: 60 seconds for crt.sh with `--certspotter` and up to 80 without it, and 10 for RDAP.
pub const SLOW_TIME: Duration = Duration::from_secs(90);
/// The bytes of a `huge` answer of a certificate service. The lookup service takes 16 MiB.
pub const HUGE_CT: usize = 17 * 1024 * 1024;
/// The bytes of a `huge` answer of RDAP. The lookup service takes 1 MiB.
pub const HUGE_RDAP: usize = 2 * 1024 * 1024;
/// The most entries of one answer of Cert Spotter with `paged`.
pub const PAGE: usize = 125;
/// The certificates that [`Fixtures::add_many`] makes for both certificate services, and the names of
/// each.
const MANY_CERTIFICATES: u64 = 1000;
const MANY_NAMES: u64 = 10;
/// The most bytes of a switch file.
const MAX_SWITCH: u64 = 64;
/// The most bytes that a caller can still send after its answer, before the connection closes.
const MAX_REST: u64 = 64 * 1024;
/// The wait after a failed accept, such as one without a free file descriptor.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

/// The service that a port stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Crtsh,
    Certspotter,
    Rdap,
}

impl Kind {
    /// The name in the log and of the switch file.
    fn name(self) -> &'static str {
        match self {
            Kind::Crtsh => "crtsh",
            Kind::Certspotter => "certspotter",
            Kind::Rdap => "rdap",
        }
    }

    fn content_type(self) -> &'static str {
        match self {
            Kind::Crtsh | Kind::Certspotter => "application/json",
            Kind::Rdap => "application/rdap+json",
        }
    }

    /// The bytes of a `huge` answer.
    fn huge(self) -> usize {
        match self {
            Kind::Crtsh | Kind::Certspotter => HUGE_CT,
            Kind::Rdap => HUGE_RDAP,
        }
    }
}

/// What a switch file makes of an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Ok,
    /// 503 to every request.
    Fail,
    /// The normal answer after [`SLOW_TIME`].
    Slow,
    /// The normal answer, filled with spaces to [`Kind::huge`].
    Huge,
    /// At most [`PAGE`] entries in an answer. Only Cert Spotter has pages.
    Paged,
}

/// Reads `<service>.mode` of the folder. No folder or no file is `ok`. Everything else that is not one
/// of the words is an error, so that a typing error never looks like `ok`.
fn read_mode(folder: Option<&Path>, kind: Kind) -> Result<Mode, String> {
    let Some(folder) = folder else {
        return Ok(Mode::Ok);
    };
    let file = match fs::File::open(folder.join(format!("{}.mode", kind.name()))) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Mode::Ok),
        Err(error) => return Err(error.to_string()),
    };
    let mut bytes = Vec::new();
    file.take(MAX_SWITCH + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    match bytes.strip_suffix(b"\n").unwrap_or(&bytes) {
        b"ok" => Ok(Mode::Ok),
        b"fail" => Ok(Mode::Fail),
        b"slow" => Ok(Mode::Slow),
        b"huge" => Ok(Mode::Huge),
        b"paged" if kind == Kind::Certspotter => Ok(Mode::Paged),
        other => Err(format!(
            "{:?} is no word of this service",
            String::from_utf8_lossy(other)
        )),
    }
}

/// One saved network of the address registries.
#[derive(Debug)]
struct Network {
    start: IpAddr,
    end: IpAddr,
    text: String,
}

impl Network {
    fn parse(name: &str, text: String) -> io::Result<Self> {
        let value: Value =
            serde_json::from_str(&text).map_err(|error| invalid(name, &error.to_string()))?;
        if !value.is_object() {
            return Err(invalid(name, "not a JSON object"));
        }
        let address = |key: &str| -> io::Result<IpAddr> {
            let address = value[key].as_str().and_then(|text| text.parse().ok());
            address.ok_or_else(|| invalid(name, &format!("{key} is no address")))
        };
        let (start, end) = (address("startAddress")?, address("endAddress")?);
        if start.is_ipv4() != end.is_ipv4() {
            return Err(invalid(name, "the addresses are of two families"));
        }
        if start > end {
            return Err(invalid(name, "startAddress is after endAddress"));
        }
        Ok(Network { start, end, text })
    }

    fn holds(&self, address: IpAddr) -> bool {
        self.start.is_ipv4() == address.is_ipv4() && self.start <= address && address <= self.end
    }

    /// The number of its addresses, less one.
    fn width(&self) -> u128 {
        let number = |address: IpAddr| match address {
            IpAddr::V4(address) => u128::from(address.to_bits()),
            IpAddr::V6(address) => address.to_bits(),
        };
        number(self.end) - number(self.start)
    }
}

/// The answers of the services: by domain, and by network for RDAP.
#[derive(Debug, Default)]
pub struct Fixtures {
    crtsh: BTreeMap<String, String>,
    /// The entries of each domain with their ids, in the order of the ids.
    certspotter: BTreeMap<String, Vec<(u64, Value)>>,
    rdap: Vec<Network>,
}

impl Fixtures {
    /// Reads `crtsh/<domain>.json`, `certspotter/<domain>.json` and `rdap/<name>.json` of the
    /// folder. A file with another name, or one that is not in the form of its service, is an error.
    pub fn load(folder: &Path) -> io::Result<Self> {
        let mut fixtures = Fixtures::default();
        for (domain, text) in read_folder(&folder.join("crtsh"))? {
            entries(&domain, &text)?;
            fixtures.crtsh.insert(domain, text);
        }
        for (domain, text) in read_folder(&folder.join("certspotter"))? {
            let mut list = Vec::new();
            for entry in entries(&domain, &text)? {
                let id = entry["id"].as_str().and_then(|id| id.parse().ok());
                let id = id.ok_or_else(|| invalid(&domain, "an entry has no number as its id"))?;
                if list.last().is_some_and(|(last, _)| *last >= id) {
                    return Err(invalid(&domain, "the entries are not sorted by id"));
                }
                list.push((id, entry));
            }
            fixtures.certspotter.insert(domain, list);
        }
        for (name, text) in read_folder(&folder.join("rdap"))? {
            fixtures.rdap.push(Network::parse(&name, text)?);
        }
        Ok(fixtures)
    }

    /// Adds made-up certificates for a domain without a fixture, the same each time: 1,000 with 10
    /// names each for both certificate services, `h00001` to `h10000` under the domain. crt.sh gets
    /// one more, its last, with the name `h10001`. So the two services together have one name more
    /// than the 10,000 that the lookup service keeps.
    pub fn add_many(&mut self, domain: &str) -> io::Result<()> {
        let name = |number: u64| format!("h{number:05}.{domain}");
        if !valid_name(domain) || !valid_name(&name(1)) {
            let problem = format!("cannot make names under {domain:?}: not a valid domain");
            return Err(io::Error::new(ErrorKind::InvalidInput, problem));
        }
        if self.crtsh.contains_key(domain) || self.certspotter.contains_key(domain) {
            return Err(invalid(domain, "it is there, so no names can be made"));
        }
        let (mut crtsh, mut certspotter) = (Vec::new(), Vec::new());
        for certificate in 0..=MANY_CERTIFICATES {
            let first = certificate * MANY_NAMES + 1;
            let last = certificate == MANY_CERTIFICATES;
            let count = if last { 1 } else { MANY_NAMES };
            let names: Vec<String> = (first..first + count).map(name).collect();
            // The newest comes first, as in the answers of the real service.
            crtsh.push(json!({
                "issuer_ca_id": 900_001,
                "issuer_name": "C=XX, O=Seawall Range, CN=Range Test CA 1",
                "common_name": names[0],
                "name_value": names.join("\n"),
                "id": 9_100_000_000 + MANY_CERTIFICATES - certificate,
                "not_before": "2026-01-01T00:00:00",
                "not_after": "2026-04-01T00:00:00",
                "serial_number": format!("{:032x}", certificate + 1),
                "result_count": count + 1,
            }));
            if last {
                break;
            }
            let id = 8_100_000_000 + certificate;
            let hash = |kind: u8| format!("{kind:02x}{id:062x}");
            let entry = json!({
                "id": id.to_string(),
                "tbs_sha256": hash(1),
                "cert_sha256": hash(2),
                "dns_names": names,
                "pubkey_sha256": hash(3),
                "not_before": "2026-01-01T00:00:00Z",
                "not_after": "2026-04-01T00:00:00Z",
                "ca": false,
                "server_auth": true,
                "revoked": false,
            });
            certspotter.push((id, entry));
        }
        let text = Value::Array(crtsh).to_string();
        self.crtsh.insert(domain.to_owned(), text);
        self.certspotter.insert(domain.to_owned(), certspotter);
        Ok(())
    }
}

fn invalid(domain: &str, problem: &str) -> io::Error {
    io::Error::new(
        ErrorKind::InvalidData,
        format!("the fixture of {domain}: {problem}"),
    )
}

/// The domain and the text of each file of a folder.
fn read_folder(folder: &Path) -> io::Result<Vec<(String, String)>> {
    let named = |path: &Path, error: io::Error| {
        io::Error::new(error.kind(), format!("{}: {error}", path.display()))
    };
    let mut files = Vec::new();
    for entry in fs::read_dir(folder).map_err(|error| named(folder, error))? {
        let path = entry?.path();
        let domain = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_suffix(".json"))
            .filter(|domain| valid_name(domain))
            .ok_or_else(|| {
                let error = io::Error::new(ErrorKind::InvalidData, "not <domain>.json");
                named(&path, error)
            })?
            .to_owned();
        let text = fs::read_to_string(&path).map_err(|error| named(&path, error))?;
        files.push((domain, text));
    }
    Ok(files)
}

fn entries(domain: &str, text: &str) -> io::Result<Vec<Value>> {
    match serde_json::from_str(text) {
        Ok(Value::Array(entries)) => Ok(entries),
        Ok(_) => Err(invalid(domain, "not a JSON array")),
        Err(error) => Err(invalid(domain, &error.to_string())),
    }
}

/// The cryptography of the TLS connections: `ring`, the provider that the workspace uses.
#[expect(
    deprecated,
    reason = "rustls marks ring for its missing post-quantum key exchange, which a test range does not need"
)]
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Reads the certificate chain and the private key, both PEM files.
pub fn tls_config(cert: &Path, key: &Path) -> io::Result<Arc<ServerConfig>> {
    let named = |path: &Path, error: &dyn std::fmt::Display| {
        io::Error::new(
            ErrorKind::InvalidData,
            format!("{}: {error}", path.display()),
        )
    };
    let chain = CertificateDer::pem_file_iter(cert)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|error| named(cert, &error))?;
    let private = PrivateKeyDer::from_pem_file(key).map_err(|error| named(key, &error))?;
    let config = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_no_client_auth()
        .with_single_cert(chain, private)
        .map_err(|error| named(cert, &error))?;
    Ok(Arc::new(config))
}

/// What the stubs of one program share.
#[derive(Clone)]
pub struct Stub {
    fixtures: Arc<Fixtures>,
    acceptor: TlsAcceptor,
    permits: Arc<Semaphore>,
    time: Duration,
    switches: Option<Arc<PathBuf>>,
}

impl Stub {
    pub fn new(fixtures: Fixtures, tls: Arc<ServerConfig>) -> Self {
        Stub {
            fixtures: Arc::new(fixtures),
            acceptor: TlsAcceptor::from(tls),
            permits: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            time: CONNECTION_TIME,
            switches: None,
        }
    }

    /// Reads the switch files of the folder at each request. A folder that is not there is an error,
    /// because a missing switch file is `ok`.
    pub fn with_switches(mut self, folder: PathBuf) -> io::Result<Self> {
        if let Err(error) = fs::read_dir(&folder) {
            let shown = folder.display();
            return Err(io::Error::new(error.kind(), format!("{shown}: {error}")));
        }
        self.switches = Some(Arc::new(folder));
        Ok(self)
    }

    /// Another limit than [`CONNECTION_TIME`], for the tests.
    pub fn with_time(mut self, time: Duration) -> Self {
        self.time = time;
        self
    }
}

/// Accepts connections and serves each in a task of its own. It never returns.
pub async fn serve(listener: TcpListener, kind: Kind, stub: Stub) {
    loop {
        // The permit comes first, so a caller over the limit stays in the backlog.
        let permit = stub.permits.clone().acquire_owned().await;
        match listener.accept().await {
            Ok((stream, peer)) => {
                let stub = stub.clone();
                tokio::spawn(async move {
                    let name = kind.name();
                    match connection(stream, kind, &stub).await {
                        Ok(line) => eprintln!("seawall-stub-ct: {peer}: {name} {line}"),
                        Err(error) => eprintln!("seawall-stub-ct: {peer}: {name}: {error}"),
                    }
                    drop(permit);
                });
            }
            Err(error) => {
                eprintln!("seawall-stub-ct: accepting a connection: {error}");
                sleep(ACCEPT_PAUSE).await;
            }
        }
    }
}

/// Serves one request. The result is the line for the log.
async fn connection(stream: TcpStream, kind: Kind, stub: &Stub) -> io::Result<String> {
    let request = async {
        let mut stream = BufReader::new(stub.acceptor.accept(stream).await?);
        let head = read_head(&mut stream).await?;
        Ok((stream, head))
    };
    let (mut stream, head) = within(stub.time, request).await?;
    let mut mode = Mode::Ok;
    let answer = match head {
        Head::Request(request) => {
            match read_mode(stub.switches.as_deref().map(PathBuf::as_path), kind) {
                Ok(word) => {
                    mode = word;
                    answer(kind, mode, &request, &stub.fixtures)
                }
                Err(problem) => {
                    eprintln!("seawall-stub-ct: the switch of {}: {problem}", kind.name());
                    Answer::refused(500)
                }
            }
        }
        Head::TooLong => Answer::refused(431),
        Head::Bad => Answer::refused(400),
        Head::Closed => return Ok("closed before a whole request".to_owned()),
    };
    // The wait ends early when the caller closes, so its place is free again.
    if mode == Mode::Slow && timeout(SLOW_TIME, closed(&mut stream)).await.is_ok() {
        return Ok("closed before the slow answer".to_owned());
    }
    let size = if mode == Mode::Huge && answer.status == 200 {
        kind.huge()
    } else {
        0
    };
    let send = async {
        answer.write(&mut stream, kind, size).await?;
        stream.shutdown().await?;
        // A close with unread bytes resets the connection, and the caller can then lose the answer.
        let _ = tokio::io::copy(&mut stream.take(MAX_REST), &mut tokio::io::sink()).await;
        Ok(())
    };
    within(stub.time, send).await?;
    Ok(answer.status.to_string())
}

/// Runs one part of a connection within the limit.
async fn within<T>(time: Duration, part: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    timeout(time, part)
        .await
        .unwrap_or_else(|_| Err(io::Error::new(ErrorKind::TimedOut, "over the time limit")))
}

/// Reads until the caller closes. What it still sends does not count.
async fn closed<R: AsyncRead + Unpin>(reader: &mut R) {
    let mut rest = [0; 1024];
    while reader.read(&mut rest).await.is_ok_and(|count| count > 0) {}
}

/// The parts of a request that the stub reads.
#[derive(Debug, PartialEq, Eq)]
struct Request {
    method: String,
    target: String,
    host: String,
}

#[derive(Debug, PartialEq, Eq)]
enum Head {
    Request(Request),
    TooLong,
    Bad,
    Closed,
}

/// Reads the request line and the header lines, at most [`MAX_HEAD`] bytes with their line ends.
async fn read_head<R: AsyncBufRead + Unpin>(reader: &mut R) -> io::Result<Head> {
    let mut left = MAX_HEAD;
    let mut lines = Vec::new();
    loop {
        let line = match read_line(reader, left.saturating_sub(1)).await? {
            Line::Whole(line) => line,
            Line::TooLong => return Ok(Head::TooLong),
            Line::End | Line::Cut => return Ok(Head::Closed),
        };
        if left == 0 {
            return Ok(Head::TooLong);
        }
        left -= line.len() + 1;
        let Ok(line) = String::from_utf8(line) else {
            return Ok(Head::Bad);
        };
        let line = line.strip_suffix('\r').unwrap_or(&line).to_owned();
        if line.is_empty() {
            return Ok(parse_head(&lines).map_or(Head::Bad, Head::Request));
        }
        lines.push(line);
    }
}

fn parse_head(lines: &[String]) -> Option<Request> {
    let (first, headers) = lines.split_first()?;
    let mut words = first.split(' ');
    let (method, target, version) = (words.next()?, words.next()?, words.next()?);
    if words.next().is_some() || !version.starts_with("HTTP/1.") {
        return None;
    }
    let host = headers.iter().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("host").then(|| value.trim())
    })?;
    // The host goes back to the caller in the Link header.
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b".:-[]".contains(&byte);
    if host.is_empty() || !host.bytes().all(plain) {
        return None;
    }
    Some(Request {
        method: method.to_owned(),
        target: target.to_owned(),
        host: host.to_owned(),
    })
}

struct Answer {
    status: u16,
    link: Option<String>,
    /// Never empty.
    body: String,
}

impl Answer {
    fn json(body: String) -> Self {
        Answer {
            status: 200,
            link: None,
            body,
        }
    }

    fn refused(status: u16) -> Self {
        Answer {
            status,
            link: None,
            body: "{}".to_owned(),
        }
    }

    /// Writes the answer. A body with fewer bytes than `size` gets spaces before its last byte, so the
    /// JSON stays valid. The spaces go out in pieces, so that no caller costs the memory of them all.
    async fn write<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
        kind: Kind,
        size: usize,
    ) -> io::Result<()> {
        let reason = match self.status {
            200 => "OK",
            400 => "Bad Request",
            404 => "Not Found",
            405 => "Method Not Allowed",
            431 => "Request Header Fields Too Large",
            500 => "Internal Server Error",
            _ => "Service Unavailable",
        };
        let link = self
            .link
            .as_ref()
            .map(|link| format!("link: {link}\r\n"))
            .unwrap_or_default();
        let length = self.body.len().max(size);
        let head = format!(
            "HTTP/1.1 {} {reason}\r\ncontent-type: {}\r\ncontent-length: {length}\r\n{link}connection: close\r\n\r\n",
            self.status,
            kind.content_type(),
        );
        let (start, last) = self.body.as_bytes().split_at(self.body.len() - 1);
        writer.write_all(&[head.as_bytes(), start].concat()).await?;
        let mut left = length - self.body.len();
        let spaces = [b' '; 16 * 1024];
        while left > 0 {
            let piece = left.min(spaces.len());
            writer.write_all(&spaces[..piece]).await?;
            left -= piece;
        }
        writer.write_all(last).await
    }
}

fn answer(kind: Kind, mode: Mode, request: &Request, fixtures: &Fixtures) -> Answer {
    if mode == Mode::Fail {
        return Answer::refused(503);
    }
    if request.method != "GET" {
        return Answer::refused(405);
    }
    let (path, query) = request
        .target
        .split_once('?')
        .unwrap_or((&request.target, ""));
    let right_path = match kind {
        Kind::Crtsh => path == "/",
        // The second path is the one of the Link header.
        Kind::Certspotter => matches!(path, "/v1/issuances" | "/issuances"),
        Kind::Rdap => return rdap(path, fixtures),
    };
    if !right_path {
        return Answer::refused(404);
    }
    let Some(query) = parse_query(query) else {
        return Answer::refused(400);
    };
    let answer = if kind == Kind::Crtsh {
        crtsh(&query, fixtures)
    } else {
        let most = if mode == Mode::Paged {
            PAGE
        } else {
            usize::MAX
        };
        certspotter(&query, &request.host, most, fixtures)
    };
    answer.unwrap_or_else(|| Answer::refused(400))
}

/// `/ip/<address>`: the narrowest saved network that holds the address.
fn rdap(path: &str, fixtures: &Fixtures) -> Answer {
    let Some(path) = decode(path) else {
        return Answer::refused(400);
    };
    let Some(address) = path.strip_prefix("/ip/") else {
        return Answer::refused(404);
    };
    let Ok(address) = address.parse() else {
        return Answer::refused(400);
    };
    let networks = fixtures
        .rdap
        .iter()
        .filter(|network| network.holds(address));
    match networks.min_by_key(|network| network.width()) {
        Some(network) => Answer::json(network.text.clone()),
        None => Answer::refused(404),
    }
}

/// `q=%25.<domain>&output=json`: every certificate for a name under the domain.
fn crtsh(query: &BTreeMap<String, String>, fixtures: &Fixtures) -> Option<Answer> {
    let domain = query.get("q")?.strip_prefix("%.")?;
    if !valid_name(domain) || query.get("output")? != "json" {
        return None;
    }
    let body = fixtures.crtsh.get(domain).map_or("[]", String::as_str);
    Some(Answer::json(body.to_owned()))
}

/// `domain=<domain>&after=<id>`: the entries after the id, or all of them, and at most `most`. The
/// `Link` header names the next page, also after the last entry and without `/v1`, as the real
/// service does.
fn certspotter(
    query: &BTreeMap<String, String>,
    host: &str,
    most: usize,
    fixtures: &Fixtures,
) -> Option<Answer> {
    let domain = query.get("domain").filter(|domain| valid_name(domain))?;
    let after: Option<u64> = match query.get("after") {
        Some(id) => Some(id.parse().ok()?),
        None => None,
    };
    let all = fixtures.certspotter.get(domain);
    let page: Vec<&(u64, Value)> = all
        .into_iter()
        .flatten()
        .filter(|(id, _)| after.is_none_or(|after| *id > after))
        .take(most)
        .collect();
    let list: Vec<&Value> = page.iter().map(|(_, entry)| entry).collect();
    let mut answer = Answer::json(serde_json::to_string(&list).ok()?);
    if let Some(last) = page.last().map(|(id, _)| *id).or(after) {
        answer.link = Some(format!(
            "<https://{host}/issuances?after={last}&domain={domain}&expand=dns_names&include_subdomains=true>; rel=\"next\"; results=\"false\""
        ));
    }
    Some(answer)
}

/// The keys and values of a query, decoded. A key that comes twice, or a bad escape, is `None`.
fn parse_query(query: &str) -> Option<BTreeMap<String, String>> {
    let mut pairs = BTreeMap::new();
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if pairs.insert(decode(key)?, decode(value)?).is_some() {
            return None;
        }
    }
    Some(pairs)
}

fn decode(text: &str) -> Option<String> {
    let mut bytes = text.bytes();
    let mut out = Vec::new();
    while let Some(byte) = bytes.next() {
        out.push(match byte {
            b'%' => {
                let mut digit = || char::from(bytes.next()?).to_digit(16);
                let (high, low) = (digit()?, digit()?);
                u8::try_from(high * 16 + low).ok()?
            }
            byte => byte,
        });
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_query_is_decoded_once() {
        let query = parse_query("q=%25.range.test&output=json").expect("query");
        assert_eq!(query["q"], "%.range.test");
        assert_eq!(query["output"], "json");
        for bad in ["q=%", "q=%2", "q=%zz", "q=%ff", "q=1&q=2"] {
            assert_eq!(parse_query(bad), None, "{bad}");
        }
    }

    #[tokio::test]
    async fn the_head_limit_counts_every_line_end() {
        let head = |filler: usize| {
            format!(
                "GET / HTTP/1.1\r\nhost: a\r\nx: {}\r\n\r\n",
                "y".repeat(filler)
            )
        };
        let fixed = head(0).len();
        let exact = head(MAX_HEAD - fixed);
        assert_eq!(exact.len(), MAX_HEAD);
        let read = read_head(&mut exact.as_bytes()).await.expect("read");
        assert!(matches!(read, Head::Request(_)), "{read:?}");
        for over in [1, 2, 3, 5000] {
            let text = head(MAX_HEAD - fixed + over);
            let read = read_head(&mut text.as_bytes()).await.expect("read");
            assert_eq!(read, Head::TooLong, "{over}");
        }
    }

    #[tokio::test]
    async fn other_heads_are_bad_or_closed() {
        for (text, head) in [
            ("", Head::Closed),
            ("GET / HTTP/1.1\r\nhost: a\r\n", Head::Closed),
            ("\r\n", Head::Bad),
            ("GET /\r\nhost: a\r\n\r\n", Head::Bad),
            ("GET / HTTP/1.1\r\n\r\n", Head::Bad),
            ("GET / HTTP/1.1\r\nhost: a>b\r\n\r\n", Head::Bad),
            ("GET / x HTTP/1.1\r\nhost: a\r\n\r\n", Head::Bad),
        ] {
            let read = read_head(&mut text.as_bytes()).await.expect("read");
            assert_eq!(read, head, "{text:?}");
        }
    }
}
