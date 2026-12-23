//! The call to the runtime: its key, its request and the reasons of its failures.

use std::io::{ErrorKind, Read};
use std::path::Path;
use std::time::Duration;

use model::Reason;
use model::config::{ConfigError, LocalRoute, open_regular};
use model::wire::MAX_ANSWER;
use ureq::http::{HeaderValue, Response, Version, header};
use ureq::{Agent, Body, Error, Timeout};

/// The most bytes of a key file.
const MAX_KEY_FILE: usize = 4096;
/// The most bytes of the body of a reply that is not a 2xx.
const MAX_ERROR_BODY: u64 = 4096;
const CONNECT_TIME: Duration = Duration::from_secs(5);

/// Reads the key of the runtime, as the value of the `Authorization` header. No error repeats the
/// text of the file.
pub(crate) fn read_key(path: &Path) -> Result<HeaderValue, ConfigError> {
    let invalid = |text: String| ConfigError {
        key: Some("local.api_key_file".to_string()),
        text,
    };
    let mut bytes = Vec::new();
    open_regular(path)
        .and_then(|(file, _)| {
            // One byte over the limit is enough to refuse the file.
            file.take(MAX_KEY_FILE as u64 + 1).read_to_end(&mut bytes)
        })
        .map_err(|error| invalid(format!("the file cannot be read: {error}")))?;
    key_header(&bytes).ok_or_else(|| {
        invalid(format!(
            "the file is not one line of visible ASCII characters, of at most {MAX_KEY_FILE} bytes"
        ))
    })
}

fn key_header(file: &[u8]) -> Option<HeaderValue> {
    let key = file
        .strip_suffix(b"\r\n")
        .or_else(|| file.strip_suffix(b"\n"))
        .unwrap_or(file);
    if file.len() > MAX_KEY_FILE || key.is_empty() || !key.iter().all(u8::is_ascii_graphic) {
        return None;
    }
    let mut header = HeaderValue::from_bytes(&[b"Bearer ", key].concat()).ok()?;
    header.set_sensitive(true);
    Some(header)
}

/// What the runtime answered.
pub(crate) struct Reply {
    /// From 100 to 599.
    pub status: u16,
    pub body: Vec<u8>,
    /// Whether the body was longer.
    pub truncated: bool,
}

/// Sends the body to the runtime, once and unchanged.
pub(crate) fn send(
    local: &LocalRoute,
    key: Option<HeaderValue>,
    body: &[u8],
) -> Result<Reply, Reason> {
    let agent: Agent = Agent::config_builder()
        // The default takes a proxy from the environment.
        .proxy(None)
        // A redirect would send the prompt to an address that the settings do not name.
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_connect(Some(CONNECT_TIME))
        .timeout_global(Some(Duration::from_secs(local.timeout_seconds.into())))
        .max_idle_connections(0)
        .build()
        .into();
    let mut request = agent
        .post(format!("{}/chat/completions", local.url))
        .header("Content-Type", "application/json");
    if let Some(key) = key {
        request = request.header("Authorization", key);
    }
    let mut response = request.send(body).map_err(|error| before_head(&error))?;
    let status = response.status().as_u16();
    if !(100..=599).contains(&status) {
        return Err(Reason::BadResponse);
    }
    if !shows_its_end(&response) {
        return Err(Reason::BadResponse);
    }
    let most = if response.status().is_success() {
        MAX_ANSWER
    } else {
        MAX_ERROR_BODY
    };
    let mut body = Vec::new();
    // One byte over the limit shows that the body is longer.
    response
        .body_mut()
        .as_reader()
        .take(most + 1)
        .read_to_end(&mut body)
        // The reader wraps an error of the client in an I/O error, and this takes it out again.
        .map_err(|error| after_head(&Error::from(error)))?;
    let truncated = body.len() as u64 > most;
    if truncated {
        body.pop();
    }
    Ok(Reply {
        status,
        body,
        truncated,
    })
}

/// Whether the reply says where its body ends: by a length, by chunks, or by a status that never has
/// a body. Without any of these, `ureq` takes the end of the connection as the end of the body, also
/// after a reset, so a cut reply looks whole. `shows_its_end` in crates/https/src/lib.rs has the same
/// rule for a length and for chunks. This crate does not use that one, because it brings TLS, a DNS
/// resolver and `tokio`.
fn shows_its_end(response: &Response<Body>) -> bool {
    // `ureq` ignores chunks in HTTP/1.0.
    let chunked = response.version() != Version::HTTP_10
        && response
            .headers()
            .get_all(header::TRANSFER_ENCODING)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .any(|coding| coding.trim().eq_ignore_ascii_case("chunked"));
    let no_body = matches!(response.status().as_u16(), 100..=199 | 204 | 304);
    // `ureq` refuses a length that is not a number. It shows no `content_length` for a length of 0.
    chunked || no_body || response.headers().contains_key(header::CONTENT_LENGTH)
}

/// The reason of an error before the whole head of the reply.
fn before_head(error: &Error) -> Reason {
    match error {
        Error::Timeout(Timeout::Connect) => Reason::Unreachable,
        Error::Timeout(_) => Reason::Timeout,
        Error::Protocol(_) | Error::LargeResponseHeader(..) => Reason::BadResponse,
        // The runtime closed the connection after the connect.
        Error::Io(error)
            if matches!(
                error.kind(),
                ErrorKind::UnexpectedEof
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::BrokenPipe
                    | ErrorKind::NotConnected
                    | ErrorKind::InvalidInput
            ) =>
        {
            Reason::BadResponse
        }
        _ => Reason::Unreachable,
    }
}

/// The reason of an error inside the body of the reply.
fn after_head(error: &Error) -> Reason {
    match error {
        Error::Timeout(_) => Reason::Timeout,
        _ => Reason::BadResponse,
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;

    #[test]
    fn a_key_file_is_one_line_of_visible_ascii() {
        let longest = "k".repeat(MAX_KEY_FILE);
        for (file, key) in [
            ("k", "k"),
            ("k-1~!\n", "k-1~!"),
            ("k\r\n", "k"),
            (longest.as_str(), longest.as_str()),
        ] {
            let header = key_header(file.as_bytes()).expect(file);
            assert_eq!(header.as_bytes(), format!("Bearer {key}").as_bytes());
            assert!(!format!("{header:?}").contains(key));
        }
        let too_long = format!("{longest}\n");
        for file in [
            "",
            "\n",
            "\r\n",
            "a\nb",
            "a\n\n",
            "a\r",
            "a b",
            "a\t",
            "a\0",
            "k\u{e9}",
            too_long.as_str(),
        ] {
            assert!(key_header(file.as_bytes()).is_none(), "{file:?}");
        }
    }

    #[test]
    fn each_error_has_its_reason() {
        let io = |kind: ErrorKind| Error::Io(kind.into());
        for (error, before, after) in [
            // No test can make a connect hang, so only this case covers its limit.
            (
                Error::Timeout(Timeout::Connect),
                Reason::Unreachable,
                Reason::Timeout,
            ),
            (
                Error::Timeout(Timeout::Global),
                Reason::Timeout,
                Reason::Timeout,
            ),
            (
                Error::LargeResponseHeader(2, 1),
                Reason::BadResponse,
                Reason::BadResponse,
            ),
            (
                io(ErrorKind::ConnectionRefused),
                Reason::Unreachable,
                Reason::BadResponse,
            ),
            (
                io(ErrorKind::NetworkUnreachable),
                Reason::Unreachable,
                Reason::BadResponse,
            ),
        ] {
            assert_eq!(before_head(&error), before, "{error}");
            assert_eq!(after_head(&error), after, "{error}");
        }
        for kind in [
            ErrorKind::UnexpectedEof,
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::BrokenPipe,
            ErrorKind::NotConnected,
            ErrorKind::InvalidInput,
        ] {
            assert_eq!(before_head(&io(kind)), Reason::BadResponse, "{kind}");
            assert_eq!(after_head(&io(kind)), Reason::BadResponse, "{kind}");
        }
    }

    #[test]
    fn an_error_of_the_client_comes_out_of_an_io_error() {
        let wrapped: io::Error = Error::Timeout(Timeout::Global).into_io();
        assert_eq!(after_head(&Error::from(wrapped)), Reason::Timeout);
    }
}
