//! The client of the lookup service `seawall-lookupd`.
//!
//! One request takes one connection to the service's socket: a request line, then a response line.
//! The client parses the response again, against the request that it sent, so a wrong or
//! taken-over service cannot pass on a value outside the limits of [`domain::lookup`].
//! docs/designs/domain_assessment.md, "The lookup service", gives the rules.
//!
//! The client never sends a request again by itself.

use std::fmt::Display;
use std::path::PathBuf;
use std::time::Duration;

use domain::line::{Line, read_line, write_line};
use domain::lookup::{MAX_DETAIL, MAX_REQUEST, MAX_RESPONSE, Request, Response, parse_response};
use domain::reasons::Reason;
use tokio::io::BufReader;
use tokio::net::UnixStream;
use tokio::sync::Semaphore;
use tokio::time::timeout;

/// The most connections that the client has open at once: as many as the service serves at once.
pub const MAX_CONNECTIONS: usize = 16;
/// The longest time of a request, from the call to the parsed response. The wait for a free
/// connection counts too.
pub const ANSWER_TIME: Duration = Duration::from_secs(90);

/// Why a request has no response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LookupError {
    /// `lookup_unavailable` or `lookup_bad_output`.
    pub reason: Reason,
    /// A text of at most 256 characters. It can repeat text that the service sent.
    pub detail: String,
}

impl LookupError {
    fn new(reason: Reason, detail: impl Display) -> Self {
        LookupError {
            reason,
            detail: detail.to_string().chars().take(MAX_DETAIL).collect(),
        }
    }

    /// `lookup_unavailable` with this detail, cut to the limit.
    pub fn unavailable(detail: impl Display) -> Self {
        LookupError::new(Reason::LookupUnavailable, detail)
    }

    fn bad_output(detail: impl Display) -> Self {
        LookupError::new(Reason::LookupBadOutput, detail)
    }
}

/// Asks the lookup service over its socket. All requests of one client share its connection limit.
#[derive(Debug)]
pub struct LookupClient {
    socket: PathBuf,
    connections: Semaphore,
}

impl LookupClient {
    /// A client of the service at this socket. It connects at each request, so the service can
    /// start later, or start again.
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        LookupClient {
            socket: socket.into(),
            connections: Semaphore::new(MAX_CONNECTIONS),
        }
    }

    /// Sends a request and gives its response. A refusal of the service, such as `busy`, is a
    /// response and not an error. When the caller drops the call, the connection closes, and the
    /// service then drops the request.
    pub async fn ask(&self, request: &Request) -> Result<Response, LookupError> {
        timeout(ANSWER_TIME, self.exchange(request))
            .await
            .unwrap_or_else(|_| {
                Err(LookupError::unavailable(format_args!(
                    "no response within {} seconds",
                    ANSWER_TIME.as_secs()
                )))
            })
    }

    async fn exchange(&self, request: &Request) -> Result<Response, LookupError> {
        let _connection = self
            .connections
            .acquire()
            .await
            .map_err(LookupError::unavailable)?;
        let line = request.to_line().map_err(LookupError::unavailable)?;
        // A full backlog is an error at once, and not a wait.
        let mut stream = UnixStream::connect(&self.socket).await.map_err(|error| {
            LookupError::unavailable(format_args!(
                "connecting to {}: {error}",
                self.socket.display()
            ))
        })?;
        // Both halves live until the response is there: the service drops the request of a caller
        // that closes its side.
        let (read, mut write) = stream.split();
        write_line(&mut write, line.as_bytes(), MAX_REQUEST)
            .await
            .map_err(|error| {
                LookupError::unavailable(format_args!("sending the request: {error}"))
            })?;
        match read_line(&mut BufReader::new(read), MAX_RESPONSE).await {
            Ok(Line::Whole(line)) => {
                parse_response(request, &line).map_err(LookupError::bad_output)
            }
            Ok(Line::TooLong) => Err(LookupError::bad_output("the response is over 4 MiB")),
            Ok(Line::End) => Err(LookupError::unavailable(
                "the service closed the connection without a response",
            )),
            Ok(Line::Cut) => Err(LookupError::unavailable(
                "the service closed the connection inside the response",
            )),
            Err(error) => Err(LookupError::unavailable(format_args!(
                "reading the response: {error}"
            ))),
        }
    }
}
