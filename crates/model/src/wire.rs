//! The messages between the gateway and the model service.
//!
//! A message is a header, one JSON object on one line of at most 4096 bytes, and for a call the raw
//! bytes of the body after it. One connection carries one request and one response. Every key of a
//! header is required: a value that is not there is null. Each side refuses everything outside the
//! types and the limits here. docs/designs/models_local_operation.md, "Wire protocol between the
//! gateway and the model service", gives the format.
//!
//! The functions block and set no time limit, so the caller must hold a deadline for the whole
//! message. A timeout of the socket covers one read or one write, and a message can take many.
//! A caller can hold the deadline with a reader and a writer that lower the timeout of the socket
//! before each call.

use std::fmt;
use std::io::{self, BufRead, ErrorKind, Read, Write};
use std::ops::RangeInclusive;
use std::os::unix::net::UnixStream;

use serde::{Deserialize, Serialize};

use crate::config::{MAX_OUTPUT_TOKENS, TIMEOUT_SECONDS, valid_local_url, valid_model};
use crate::{Object, Reason, Route, parse_object, valid_sha256, word, word_or_null};

/// The most bytes of a header, its line feed included.
pub const MAX_HEADER: usize = 4096;
/// The most bytes of the body of a request: a prompt.
pub const MAX_PROMPT: u64 = 64 * 1024;
/// The most bytes of the body of a response: an answer.
pub const MAX_ANSWER: u64 = 256 * 1024;
/// The most characters of the `detail` of a refusal.
pub const MAX_DETAIL: usize = 256;
/// The range of an HTTP status.
const HTTP_STATUS: RangeInclusive<u16> = 100..=599;

/// A request to the model service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// Ask for the settings and the state of the routes.
    Status,
    /// Send the body to a route.
    Call {
        route: Route,
        /// The digest of the settings file that the caller read.
        config_sha256: String,
        /// The length of the body, from 1. It can be over [`MAX_PROMPT`]: [`read_body`] refuses
        /// that, after the service has checked its settings.
        body_bytes: u64,
    },
}

/// The response to a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    /// The answer to `status` when models are off. The digest is `None` without a settings file.
    Off { config_sha256: Option<String> },
    /// The answer to `status` when models are on.
    Status(Status),
    /// The route answered a call, also when it answered with an HTTP error.
    Called(Called),
    /// The model service refused the request, or the call failed.
    Refused(Refused),
}

/// The settings and the state of the local route, the only route that is built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub config_sha256: String,
    pub local: LocalStatus,
}

/// The local route in a `status` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalStatus {
    pub url: String,
    pub model: String,
    pub model_sha256: String,
    /// `None` while no check result holds: the check runs, or it failed.
    #[serde(deserialize_with = "word_or_null")]
    pub model_file: Option<ModelFile>,
    pub max_output_tokens: u32,
    pub timeout_seconds: u32,
    /// Whether a call runs.
    pub busy: bool,
}

/// What the model service knows about the model file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelFile {
    /// The file has the digest of the settings.
    Matched,
    /// The settings name no file to check.
    NotChecked,
}

/// The header of the answer to a call. The body of the route's reply follows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Called {
    /// From 100 to 599.
    pub http_status: u16,
    pub elapsed_ms: u64,
    /// The length of the body, at most [`MAX_ANSWER`].
    pub body_bytes: u64,
    /// Whether the service cut the body.
    pub truncated: bool,
    pub model_file: ModelFile,
}

/// Why there is no answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub reason: Reason,
    /// More about the reason, such as the key of an invalid setting. At most [`MAX_DETAIL`]
    /// characters.
    pub detail: Option<String>,
}

impl Response {
    /// A refusal, its `detail` cut to the limit.
    pub fn refused(reason: Reason, detail: Option<&str>) -> Self {
        Response::Refused(Refused {
            reason,
            detail: detail.map(|text| text.chars().take(MAX_DETAIL).collect()),
        })
    }
}

/// The first look at a request: every other key waits for the operation.
#[derive(Deserialize)]
struct RequestHead {
    op: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusRequestLine {
    op: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CallLine {
    op: String,
    #[serde(deserialize_with = "word")]
    route: Route,
    config_sha256: String,
    body_bytes: u64,
}

/// Parses the header of a request, on the side of the model service. The error is the reason of the
/// refusal.
pub fn parse_request(line: &[u8]) -> Result<Request, Reason> {
    // The limit counts the line feed, which `line` does not have.
    if line.len() >= MAX_HEADER {
        return Err(Reason::LineTooLong);
    }
    let head: RequestHead = parse_object(line).ok_or(Reason::MalformedRequest)?;
    match head.op.as_str() {
        "status" => {
            let _: StatusRequestLine = parse_object(line).ok_or(Reason::MalformedRequest)?;
            Ok(Request::Status)
        }
        "call" => {
            let line: CallLine = parse_object(line).ok_or(Reason::MalformedRequest)?;
            if !valid_sha256(&line.config_sha256) || line.body_bytes == 0 {
                return Err(Reason::MalformedRequest);
            }
            Ok(Request::Call {
                route: line.route,
                config_sha256: line.config_sha256,
                body_bytes: line.body_bytes,
            })
        }
        _ => Err(Reason::UnknownOperation),
    }
}

/// The first look at a response.
#[derive(Deserialize)]
struct ResponseHead {
    ok: bool,
}

/// The second look at the response to `status`.
#[derive(Deserialize)]
struct ModeHead {
    mode: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OffLine {
    ok: bool,
    mode: String,
    #[serde(deserialize_with = "Option::deserialize")]
    config_sha256: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusLine {
    ok: bool,
    mode: String,
    #[serde(deserialize_with = "word")]
    default_route: Route,
    config_sha256: String,
    local: Object<LocalStatus>,
    /// Always null: the hosted route is not built yet.
    hosted: (),
}

/// Where the cost of a call comes from. The local route has none.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CostSource {
    None,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CalledLine {
    ok: bool,
    http_status: u16,
    elapsed_ms: u64,
    body_bytes: u64,
    truncated: bool,
    #[serde(deserialize_with = "word")]
    model_file: ModelFile,
    cost_microusd: u64,
    #[serde(deserialize_with = "word")]
    cost_source: CostSource,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RefusedLine {
    ok: bool,
    #[serde(deserialize_with = "word")]
    error: Reason,
    #[serde(deserialize_with = "Option::deserialize")]
    detail: Option<String>,
}

/// A response that breaks the format, with what is wrong. It repeats nothing of the response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadMessage(&'static str);

impl fmt::Display for BadMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for BadMessage {}

const BAD_FORM: BadMessage = BadMessage("the response does not have a known form");

fn require(holds: bool, problem: &'static str) -> Result<(), BadMessage> {
    if holds {
        Ok(())
    } else {
        Err(BadMessage(problem))
    }
}

/// Parses the header of the response to `request`, on the side of the gateway.
pub fn parse_response(line: &[u8], request: &Request) -> Result<Response, BadMessage> {
    require(line.len() < MAX_HEADER, "the response is over 4096 bytes")?;
    let head: ResponseHead = parse_object(line).ok_or(BAD_FORM)?;
    if !head.ok {
        let line: RefusedLine = parse_object(line).ok_or(BAD_FORM)?;
        let length = line.detail.as_ref().map_or(0, |text| text.chars().count());
        require(length <= MAX_DETAIL, "`detail` is over 256 characters")?;
        return Ok(Response::Refused(Refused {
            reason: line.error,
            detail: line.detail,
        }));
    }
    match request {
        Request::Status => parse_status(line),
        Request::Call { .. } => parse_called(line),
    }
}

fn parse_status(line: &[u8]) -> Result<Response, BadMessage> {
    let head: ModeHead = parse_object(line).ok_or(BAD_FORM)?;
    match head.mode.as_str() {
        "off" => {
            let OffLine { config_sha256, .. } = parse_object(line).ok_or(BAD_FORM)?;
            require(
                config_sha256.as_deref().is_none_or(valid_sha256),
                "`config_sha256` is not a digest",
            )?;
            Ok(Response::Off { config_sha256 })
        }
        "local" => {
            let line: StatusLine = parse_object(line).ok_or(BAD_FORM)?;
            let Object(local) = line.local;
            require(
                line.default_route == Route::Local,
                "`default_route` is not local",
            )?;
            require(
                valid_sha256(&line.config_sha256),
                "`config_sha256` is not a digest",
            )?;
            require(
                valid_local_url(&local.url),
                "`local.url` is not an address of the local route",
            )?;
            require(
                valid_model(&local.model),
                "`local.model` is not a model name",
            )?;
            require(
                valid_sha256(&local.model_sha256),
                "`local.model_sha256` is not a digest",
            )?;
            require(
                MAX_OUTPUT_TOKENS.contains(&local.max_output_tokens),
                "`local.max_output_tokens` is out of its range",
            )?;
            require(
                TIMEOUT_SECONDS.contains(&local.timeout_seconds),
                "`local.timeout_seconds` is out of its range",
            )?;
            Ok(Response::Status(Status {
                config_sha256: line.config_sha256,
                local,
            }))
        }
        _ => Err(BAD_FORM),
    }
}

fn parse_called(line: &[u8]) -> Result<Response, BadMessage> {
    let line: CalledLine = parse_object(line).ok_or(BAD_FORM)?;
    require(
        HTTP_STATUS.contains(&line.http_status),
        "`http_status` is not an HTTP status",
    )?;
    require(line.body_bytes <= MAX_ANSWER, "`body_bytes` is over 262144")?;
    require(
        line.cost_microusd == 0,
        "`cost_microusd` is not 0 with no cost source",
    )?;
    Ok(Response::Called(Called {
        http_status: line.http_status,
        elapsed_ms: line.elapsed_ms,
        body_bytes: line.body_bytes,
        truncated: line.truncated,
        model_file: line.model_file,
    }))
}

/// The user id of the process at the other end of the socket. The model service checks it before it
/// reads a byte.
#[cfg(target_os = "linux")]
pub fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
    Ok(getsockopt(stream, PeerCredentials)?.uid())
}

/// The user id of the process at the other end of the socket. The model service checks it before it
/// reads a byte.
#[cfg(not(target_os = "linux"))]
pub fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    Ok(nix::unistd::getpeereid(stream)?.0.as_raw())
}

/// Why a header or a body was not read.
#[derive(Debug)]
pub enum ReadError {
    /// The other side closed the connection before the first byte.
    Closed,
    /// The other side closed the connection inside the header or the body.
    Cut,
    /// The header is over [`MAX_HEADER`].
    TooLong,
    /// The body is over the limit of the caller.
    TooLarge,
    /// The read failed, for example because the time limit of the socket ran out.
    Io(io::Error),
}

impl ReadError {
    /// The reason to refuse the request with. `None` when the connection is no longer usable.
    pub fn reason(&self) -> Option<Reason> {
        match self {
            ReadError::Cut => Some(Reason::MalformedRequest),
            ReadError::TooLong => Some(Reason::LineTooLong),
            ReadError::TooLarge => Some(Reason::BodyTooLarge),
            ReadError::Closed | ReadError::Io(_) => None,
        }
    }
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReadError::Closed => f.write_str("the connection closed before a message"),
            ReadError::Cut => f.write_str("the message is cut short"),
            ReadError::TooLong => f.write_str("the header is over 4096 bytes"),
            ReadError::TooLarge => f.write_str("the body is over its limit"),
            ReadError::Io(error) => write!(f, "reading a message: {error}"),
        }
    }
}

impl std::error::Error for ReadError {}

/// Reads the header of a message and gives it without its line feed. The bytes after the line feed
/// stay in the reader.
pub fn read_header(reader: &mut impl BufRead) -> Result<Vec<u8>, ReadError> {
    let mut line = Vec::new();
    reader
        .take(MAX_HEADER as u64)
        .read_until(b'\n', &mut line)
        .map_err(ReadError::Io)?;
    if line.last() == Some(&b'\n') {
        line.pop();
        return Ok(line);
    }
    Err(match line.len() {
        0 => ReadError::Closed,
        MAX_HEADER => ReadError::TooLong,
        _ => ReadError::Cut,
    })
}

/// Reads a body of exactly `bytes` bytes. A body over `limit` is refused before the first read.
/// Memory grows with the bytes that arrive, not with the length that the header claims.
pub fn read_body(reader: &mut impl Read, bytes: u64, limit: u64) -> Result<Vec<u8>, ReadError> {
    if bytes > limit {
        return Err(ReadError::TooLarge);
    }
    let mut body = Vec::new();
    reader
        .take(bytes)
        .read_to_end(&mut body)
        .map_err(ReadError::Io)?;
    if (body.len() as u64) < bytes {
        return Err(ReadError::Cut);
    }
    Ok(body)
}

/// Writes a request and its body. The body of `status` is empty.
///
/// A message that breaks a size limit is `InvalidInput`, and nothing is written. So is a call with
/// an empty body or with a `config_sha256` that is not a digest, because the service refuses both.
///
/// After `BrokenPipe` or `ConnectionReset` the caller must still read the response. The service can
/// refuse a call from its header and close the connection before the body arrives, and the refusal
/// then waits in the socket. When that read gives no response, the error of the write stands.
pub fn write_request(writer: &mut impl Write, request: &Request, body: &[u8]) -> io::Result<()> {
    let (header, body_bytes) = match request {
        Request::Status => {
            let line = StatusRequestLine {
                op: "status".to_string(),
            };
            (serde_json::to_vec(&line)?, 0)
        }
        Request::Call {
            route,
            config_sha256,
            body_bytes,
        } => {
            if !valid_sha256(config_sha256) {
                return Err(invalid("`config_sha256` is not a digest"));
            }
            if *body_bytes == 0 {
                return Err(invalid("the body of a call is empty"));
            }
            let line = CallLine {
                op: "call".to_string(),
                route: *route,
                config_sha256: config_sha256.clone(),
                body_bytes: *body_bytes,
            };
            (serde_json::to_vec(&line)?, *body_bytes)
        }
    };
    write_message(writer, header, body, body_bytes, MAX_PROMPT)
}

/// Writes a response and its body. Only [`Response::Called`] has a body.
///
/// A message that breaks a size limit is `InvalidInput`, and nothing is written. So is an HTTP status
/// outside 100 to 599, because the gateway refuses it. The service answers [`Reason::BadResponse`]
/// for a reply with such a status.
pub fn write_response(writer: &mut impl Write, response: &Response, body: &[u8]) -> io::Result<()> {
    let (header, body_bytes) = match response {
        Response::Off { config_sha256 } => {
            let line = OffLine {
                ok: true,
                mode: "off".to_string(),
                config_sha256: config_sha256.clone(),
            };
            (serde_json::to_vec(&line)?, 0)
        }
        Response::Status(status) => {
            let line = StatusLine {
                ok: true,
                mode: "local".to_string(),
                default_route: Route::Local,
                config_sha256: status.config_sha256.clone(),
                local: Object(status.local.clone()),
                hosted: (),
            };
            (serde_json::to_vec(&line)?, 0)
        }
        Response::Called(called) => {
            if !HTTP_STATUS.contains(&called.http_status) {
                return Err(invalid("`http_status` is not an HTTP status"));
            }
            let line = CalledLine {
                ok: true,
                http_status: called.http_status,
                elapsed_ms: called.elapsed_ms,
                body_bytes: called.body_bytes,
                truncated: called.truncated,
                model_file: called.model_file,
                cost_microusd: 0,
                cost_source: CostSource::None,
            };
            (serde_json::to_vec(&line)?, called.body_bytes)
        }
        Response::Refused(refused) => {
            let length = refused
                .detail
                .as_ref()
                .map_or(0, |text| text.chars().count());
            if length > MAX_DETAIL {
                return Err(invalid("`detail` is over 256 characters"));
            }
            let line = RefusedLine {
                ok: false,
                error: refused.reason,
                detail: refused.detail.clone(),
            };
            (serde_json::to_vec(&line)?, 0)
        }
    };
    write_message(writer, header, body, body_bytes, MAX_ANSWER)
}

fn invalid(problem: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidInput, problem)
}

fn write_message(
    writer: &mut impl Write,
    mut header: Vec<u8>,
    body: &[u8],
    body_bytes: u64,
    limit: u64,
) -> io::Result<()> {
    header.push(b'\n');
    if header.len() > MAX_HEADER {
        return Err(invalid("the header is over 4096 bytes"));
    }
    if body.len() as u64 != body_bytes {
        return Err(invalid("the body does not have the length of the header"));
    }
    if body_bytes > limit {
        return Err(invalid("the body is over its limit"));
    }
    writer.write_all(&header)?;
    writer.write_all(body)?;
    writer.flush()
}
