//! The socket client of the gateway: the request line, the limits and timeouts of each request,
//! the exchange on the socket with its `gateway_unreachable` failure, and the parsing of the
//! response that every command of the gateway shares.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use serde_json::{Map, Value};

use crate::output::Outcome;

/// The write timeout of a request to the gateway.
const WRITE_TIMEOUT: Duration = Duration::from_secs(60);

/// What a command waits for and takes from the gateway.
pub(crate) struct Limits {
    /// The read timeout of the response.
    pub(crate) read_timeout: Duration,
    /// The longest response line, line feed included.
    pub(crate) max_response: u64,
    /// What the gateway can still be doing after a timeout, and where to look, for the text of
    /// `gateway_unreachable`.
    pub(crate) timeout_hint: &'static str,
}

/// Sends the request and turns the response line into an outcome with `outcome`.
pub(crate) fn ask(
    socket: &Path,
    request: Map<String, Value>,
    limits: &Limits,
    outcome: impl FnOnce(&[u8]) -> Outcome,
) -> Outcome {
    match exchange(socket, &Value::Object(request).to_string(), limits) {
        Ok(Response::Line(line)) => outcome(&line),
        Ok(Response::TooLong) => Outcome::failure(
            "bad_response",
            format!("the response is longer than {} bytes", limits.max_response),
            None,
        ),
        Err(e) => Outcome::failure("gateway_unreachable", e, None),
    }
}

/// Sends the request and parses the response line with [`parse_gateway`]. The error is the
/// outcome of a failed exchange (`gateway_unreachable`) or of a response that is too long or
/// not in the form of every response (`bad_response`).
pub(crate) fn ask_map(
    socket: &Path,
    request: Map<String, Value>,
    limits: &Limits,
) -> Result<Map<String, Value>, Outcome> {
    match exchange(socket, &Value::Object(request).to_string(), limits) {
        Ok(Response::Line(line)) => {
            parse_gateway(&line).map_err(|detail| Outcome::failure("bad_response", detail, None))
        }
        Ok(Response::TooLong) => Err(Outcome::failure(
            "bad_response",
            format!("the response is longer than {} bytes", limits.max_response),
            None,
        )),
        Err(e) => Err(Outcome::failure("gateway_unreachable", e, None)),
    }
}

enum Response {
    /// The response line without its line feed.
    Line(Vec<u8>),
    /// A response over the size limit.
    TooLong,
}

/// Sends one request line and reads one response line. An error is the text for
/// `gateway_unreachable`.
fn exchange(socket: &Path, request: &str, limits: &Limits) -> Result<Response, String> {
    let stream = UnixStream::connect(socket)
        .map_err(|e| format!("cannot connect to {}: {e}", socket.display()))?;
    let io_err = |e: io::Error| match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
            format!("no answer in time: {e}. {}", limits.timeout_hint)
        }
        _ => format!("the connection failed: {e}"),
    };
    stream
        .set_write_timeout(Some(WRITE_TIMEOUT))
        .map_err(io_err)?;
    stream
        .set_read_timeout(Some(limits.read_timeout))
        .map_err(io_err)?;
    (&stream)
        .write_all(format!("{request}\n").as_bytes())
        .map_err(io_err)?;
    let mut reader = BufReader::new((&stream).take(limits.max_response));
    let mut line = Vec::new();
    reader.read_until(b'\n', &mut line).map_err(io_err)?;
    if line.pop() == Some(b'\n') {
        Ok(Response::Line(line))
    } else if line.len() as u64 + 1 >= limits.max_response {
        Ok(Response::TooLong)
    } else {
        Err("the gateway closed the connection before it answered".into())
    }
}

/// The outcome of a refusal of the gateway, or `None` when `ok` is true.
pub(crate) fn refusal(response: &Map<String, Value>, command: &str) -> Option<Outcome> {
    if response.get("ok") != Some(&Value::Bool(false)) {
        return None;
    }
    let error = str_of(response.get("error"));
    Some(Outcome {
        json: response.clone(),
        lines: Vec::new(),
        error_text: Some(format!("{command} refused: {error}")),
        fingerprint: response_fingerprint(response),
        code: 1,
    })
}

/// The outcome of an accepted response: the response is the JSON, and the exit code is 0 only
/// when every entry is `clean`.
pub(crate) fn gateway_outcome(
    response: Map<String, Value>,
    lines: Vec<String>,
    all_clean: bool,
) -> Outcome {
    let fingerprint = response_fingerprint(&response);
    Outcome {
        json: response,
        lines,
        error_text: None,
        fingerprint,
        code: if all_clean { 0 } else { 1 },
    }
}

pub(crate) fn response_fingerprint(response: &Map<String, Value>) -> Option<String> {
    response
        .get("fingerprint")
        .and_then(Value::as_str)
        .map(str::to_string)
}

/// The entries of the array `list` of a response.
pub(crate) fn entries<'a>(
    response: &'a Map<String, Value>,
    list: &str,
) -> impl Iterator<Item = &'a Value> {
    response
        .get(list)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

/// The value as a string, or "" when it is missing or not a string.
pub(crate) fn str_of(value: Option<&Value>) -> &str {
    value.and_then(Value::as_str).unwrap_or_default()
}

/// The text line, with ` <reason>` added when the entry has a string reason.
pub(crate) fn with_reason(text: String, item: &Value) -> String {
    match item.get("reason").and_then(Value::as_str) {
        Some(reason) => format!("{text} {reason}"),
        None => text,
    }
}

/// Parses a gateway response and checks its form: the form of `parse_gateway`, and in an accepted
/// response an array `list` whose entries pass `check_item`. An error is the text for
/// `bad_response`.
pub(crate) fn parse_response(
    line: &[u8],
    list: &str,
    check_item: fn(&Value) -> Result<(), String>,
) -> Result<Map<String, Value>, String> {
    let map = parse_gateway(line)?;
    if map.get("ok") == Some(&Value::Bool(false)) {
        return Ok(map);
    }
    check_list(&map, list, check_item)?;
    Ok(map)
}

/// Checks that `list` is an array whose entries pass `check_item`.
pub(crate) fn check_list(
    map: &Map<String, Value>,
    list: &str,
    check_item: fn(&Value) -> Result<(), String>,
) -> Result<(), String> {
    let Some(items) = map.get(list).and_then(Value::as_array) else {
        return Err(format!("the response has no {list} array"));
    };
    items.iter().try_for_each(check_item)
}

/// Parses a gateway response and checks the form of every response: a bool `ok`, a
/// `fingerprint` of 64 lower-case hex when there is one, a string `error` in a refusal, and a
/// `fingerprint` in an accepted response. An error is the text for `bad_response`.
pub(crate) fn parse_gateway(line: &[u8]) -> Result<Map<String, Value>, String> {
    let value: Value =
        serde_json::from_slice(line).map_err(|e| format!("the response is not JSON: {e}"))?;
    let Value::Object(map) = value else {
        return Err("the response is not a JSON object".into());
    };
    let Some(ok) = map.get("ok").and_then(Value::as_bool) else {
        return Err("the response has no bool ok".into());
    };
    if let Some(fp) = map.get("fingerprint")
        && !is_fingerprint(fp)
    {
        return Err("the response's fingerprint is not 64 lower-case hex".into());
    }
    if !ok {
        if !map.get("error").is_some_and(Value::is_string) {
            return Err("a refusal has no string error".into());
        }
        return Ok(map);
    }
    if !map.contains_key("fingerprint") {
        return Err("the response has no fingerprint".into());
    }
    Ok(map)
}

/// True when the field `key` is missing, a string or null.
pub(crate) fn string_or_null(item: &Map<String, Value>, key: &str) -> bool {
    item.get(key).is_none_or(|v| v.is_string() || v.is_null())
}

pub(crate) fn is_fingerprint(value: &Value) -> bool {
    value.as_str().is_some_and(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

pub(crate) fn request(op: &str, fields: Vec<(&str, Value)>) -> Map<String, Value> {
    let mut request = Map::new();
    request.insert("op".into(), Value::from(op));
    for (key, value) in fields {
        request.insert(key.into(), value);
    }
    request
}
