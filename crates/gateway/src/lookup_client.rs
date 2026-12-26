//! The client of the lookup service `seawall-lookupd`.
//!
//! One request takes one connection to the service's socket: a request line, then a response line.
//! The client parses the response again, against the request that it sent, so a wrong or
//! taken-over service cannot pass on a value outside the limits of [`domain::lookup`].
//! docs/designs/domain_assessment.md, "The lookup service", gives the rules.
//!
//! The client never sends a request again by itself.
//!
//! At most 56 requests wait at once: one for each of the 48 ordinary places of the connections of
//! operators and approvers, and the 8 that a domain run has open. For at most 5 seconds, a run that
//! has ended adds the request that says so.

use std::fmt::Display;
use std::path::PathBuf;
use std::time::Duration;

use domain::decision::hides_or_moves_text;
use domain::line::{Line, read_line, write_line};
use domain::lookup::{MAX_DETAIL, MAX_REQUEST, MAX_RESPONSE, Request, Response, parse_response};
use domain::reasons::Reason;
use tokio::io::BufReader;
use tokio::net::UnixStream;
use tokio::sync::Semaphore;
use tokio::time::{Instant, timeout_at};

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
    /// A text of at most 256 characters. It can repeat text that the service sent, so a control
    /// character, and one that hides or moves text, is written as its escape, such as `\u{1b}`.
    pub detail: String,
}

impl LookupError {
    fn new(reason: Reason, detail: impl Display) -> Self {
        let mut text = String::new();
        for c in detail.to_string().chars().take(MAX_DETAIL) {
            if c.is_control() || hides_or_moves_text(c) {
                text.extend(c.escape_default());
            } else {
                text.push(c);
            }
        }
        LookupError {
            reason,
            detail: text.chars().take(MAX_DETAIL).collect(),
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
        let end = Instant::now() + ANSWER_TIME;
        let permit = timeout_at(end, self.connections.acquire()).await;
        let _connection = match permit {
            // The requests that hold the permits can end at the same instant as this wait. A permit
            // that comes then is too late.
            Ok(Ok(permit)) if Instant::now() < end => permit,
            Ok(Err(closed)) => return Err(LookupError::unavailable(closed)),
            _ => {
                return Err(LookupError::unavailable(format_args!(
                    "no free connection to the lookup service within {} seconds: \
                     {MAX_CONNECTIONS} requests are open",
                    ANSWER_TIME.as_secs()
                )));
            }
        };
        timeout_at(end, self.exchange(request))
            .await
            .unwrap_or_else(|_| {
                Err(LookupError::unavailable(format_args!(
                    "no response within {} seconds",
                    ANSWER_TIME.as_secs()
                )))
            })
    }

    async fn exchange(&self, request: &Request) -> Result<Response, LookupError> {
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
