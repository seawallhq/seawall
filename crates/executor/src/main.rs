//! `seawall-executord`: the executor service of Seawall.
//!
//! It holds the write key and does one thing: it runs `seawall-helper apply`, `apply cancel`,
//! `confirm` or `reverse` over SSH as `seawall-write` on the target that a request names. It
//! listens on a Unix socket that only the gateway's user may use, and answers one JSON object per
//! line.
//!
//! A request names the target by its name in the scope file, which the executor reads at each
//! request, so the host, the port and the pinned host key come from the operator's file and not
//! from the caller. Before each mode it runs the gate of the gateway on the same SSH session: the
//! host key must equal the pin and `seawall-helper inspect helper_checksum` must equal a current
//! line of `helper/SHA256SUMS`, the helper that ships with the tool. A line of
//! `helper/SHA256SUMS.previous` does not pass. A gate that fails runs no mode. The executor
//! writes no record: the gateway is the only writer of the record.
//!
//! The target can refuse, reset or close the connection before it shows its host key, as sshd does
//! while it reloads. For `confirm` and `reverse`, the executor then connects again, until the gate's
//! time limit ends. For `apply` it connects once, so a change that the operator stopped does not
//! reach the target on a later attempt. For `cancel` it connects once too, because that request
//! has a limit of its own in the gateway. It sends no command before the connection is open,
//! and it sends each command once.
//!
//! An `apply` request carries the plan block and the approver's armored signature over it. The
//! executor writes both to the helper's standard input, which checks them before any change
//! ("Approver-signed plans" of docs/designs/check_library.md). A `cancel` request carries the same
//! fields and runs `seawall-helper apply cancel`, which uses up the block and changes nothing else.
//! `confirm` and `reverse` send no input. Their requests name the kind of the fix, which goes to the
//! target as a word and back to the gateway in the `ok` answer. The helper sends the call only to the
//! service of this kind. A request without a kind, from a gateway of an earlier version, is refused
//! with `kind_missing` before any connection.
//!
//! On the target, the forced command of the key passes the words to a service behind a socket. When its
//! answer was cut, the helper exits 4 (`protocol::EXIT_UNKNOWN`), and the result is `no_result`, as
//! for a lost connection: the change can be there or not.

use std::fs;
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use gateway::read::{self, Attempts, Output, ReadError, RunError};
use gateway::scope::{self, Target};
use nix::unistd::User;
use protocol::args::valid_plan_id;
use protocol::kind::Kind;
use protocol::steps::StepType;
use protocol::sums::{HelperSums, SumMatch};
use russh::keys::PrivateKey;
use serde_json::{Map, Value, json};

/// The longest request line, without its line feed.
const MAX_LINE: usize = 64 * 1024;
/// How long a request line may take to arrive whole, counted from the connect or from the
/// previous response.
const LINE_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a response may wait for a peer that does not read before the executor closes it.
const WRITE_TIMEOUT: Duration = Duration::from_secs(60);
/// How long the refusal of another user may wait before the executor closes its connection.
const REFUSAL_TIMEOUT: Duration = Duration::from_secs(1);
/// The most connections served at once. A connection over the limit gets `busy` and closes.
const MAX_CONNECTIONS: usize = 8;
/// The pause after a failed accept, so an error such as EMFILE does not spin the loop.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);
/// The user that runs the helper's modes on a target.
const WRITE_USER: &str = "seawall-write";
/// How long a mode command may take once it is sent: the helper waits up to 60 seconds for its
/// lock, plus the 30 seconds of a call.
const MODE_TIMEOUT: Duration = Duration::from_secs(90);
/// How long the SSH session of a mode may stay silent. It covers the whole mode command, because
/// the helper prints nothing while it waits for its lock.
const SESSION_INACTIVITY: Duration = MODE_TIMEOUT;
/// The most bytes of the standard input of `apply` and `cancel`, the block and the signature
/// together: the helper reads no more.
const MAX_INPUT: usize = 8192;

/// The `detail` of `kind_missing`. The change of the plan can still be on the target.
const KIND_MISSING: &str = "the request names no kind of fix: update the gateway and the executor to \
                            one version, then reverse the plan";

/// The executor operations of the design.
const OPERATIONS: [&str; 4] = ["apply", "cancel", "confirm", "reverse"];

const USAGE: &str = "usage: seawall-executord --socket <path> --write-key <file> --scope <file> \
                     --gateway-user <name>";

/// The arguments of the service.
#[derive(Debug, PartialEq)]
struct Config {
    socket: PathBuf,
    /// The private key of `seawall-write`, read at each request.
    write_key: PathBuf,
    /// The scope file, read at each request.
    scope: PathBuf,
    /// The only user that may connect.
    gateway_user: String,
}

/// Parses the arguments after the program name. An unknown, repeated or missing argument is an
/// error.
fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Config, String> {
    let mut socket = None;
    let mut write_key = None;
    let mut scope = None;
    let mut gateway_user = None;
    let mut args = args.into_iter();
    while let Some(name) = args.next() {
        let slot = match name.as_str() {
            "--socket" => &mut socket,
            "--write-key" => &mut write_key,
            "--scope" => &mut scope,
            "--gateway-user" => &mut gateway_user,
            _ => return Err(format!("unknown argument {name}")),
        };
        let value = args.next().ok_or_else(|| format!("{name} needs a value"))?;
        if slot.replace(value).is_some() {
            return Err(format!("{name} given twice"));
        }
    }
    Ok(Config {
        socket: socket.ok_or("--socket is required")?.into(),
        write_key: write_key.ok_or("--write-key is required")?.into(),
        scope: scope.ok_or("--scope is required")?.into(),
        gateway_user: gateway_user.ok_or("--gateway-user is required")?,
    })
}

/// The user id of the process at the other end of the socket.
#[cfg(target_os = "linux")]
fn peer_uid(stream: &UnixStream) -> nix::Result<u32> {
    use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
    Ok(getsockopt(stream, PeerCredentials)?.uid())
}

/// The user id of the process at the other end of the socket.
#[cfg(not(target_os = "linux"))]
fn peer_uid(stream: &UnixStream) -> nix::Result<u32> {
    Ok(nix::unistd::getpeereid(stream)?.0.as_raw())
}

/// One request line read from a connection.
#[derive(Debug, PartialEq)]
enum Line {
    /// A line of at most `MAX_LINE` bytes, without its line feed.
    Complete(Vec<u8>),
    /// A line longer than `MAX_LINE`.
    TooLong,
}

/// Reads the next line. It returns `None` at the end of the stream before any byte of a line.
/// A last line without a line feed counts as a line.
fn read_line(reader: &mut impl BufRead) -> io::Result<Option<Line>> {
    let mut line = Vec::new();
    loop {
        let buf = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if buf.is_empty() {
            return Ok((!line.is_empty()).then_some(Line::Complete(line)));
        }
        let room = MAX_LINE + 1 - line.len();
        match buf.iter().take(room).position(|&b| b == b'\n') {
            Some(i) => {
                line.extend_from_slice(&buf[..i]);
                reader.consume(i + 1);
                return Ok(Some(Line::Complete(line)));
            }
            None => {
                let n = buf.len().min(room);
                line.extend_from_slice(&buf[..n]);
                reader.consume(n);
                if line.len() > MAX_LINE {
                    return Ok(Some(Line::TooLong));
                }
            }
        }
    }
}

/// Reads a connection until a deadline, which the executor sets again for each request line.
struct LineReader<'a> {
    stream: &'a UnixStream,
    deadline: Instant,
}

impl Read for LineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(
                ErrorKind::TimedOut,
                "the request line did not arrive in time",
            ));
        }
        self.stream.set_read_timeout(Some(left))?;
        self.stream.read(buf)
    }
}

/// A request whose fields are all of the right form.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Request {
    op: &'static str,
    target: String,
    plan_id: String,
    /// For `confirm` and `reverse`: the kind of the fix.
    kind: Option<Kind>,
    /// For `apply` and `cancel`: the step type and its words.
    step: Option<(StepType, Vec<String>)>,
    /// For `apply` and `cancel`: the guard delay in seconds.
    guard_delay: Option<u64>,
    /// For `apply` and `cancel`: the standard input of the helper, the block's bytes and then the
    /// armored signature, which ends in one line feed.
    input: Option<Vec<u8>>,
}

impl Request {
    /// Whether the request carries a signed plan block with the words of its step.
    fn carries_block(&self) -> bool {
        matches!(self.op, "apply" | "cancel")
    }

    /// The helper's words for this request.
    fn command(&self) -> String {
        let mut words = match self.op {
            "cancel" => vec!["apply".to_string(), "cancel".to_string()],
            op => vec![op.to_string()],
        };
        words.extend(self.kind.map(|kind| kind.name().to_string()));
        if let Some((step, params)) = &self.step {
            words.push(step.name().to_string());
            words.extend(params.iter().cloned());
        }
        words.push(self.plan_id.clone());
        if let Some(delay) = self.guard_delay {
            words.push(delay.to_string());
        }
        words.join(" ")
    }
}

/// A string field of the request.
fn string<'a>(object: &'a Map<String, Value>, name: &str) -> Result<&'a str, &'static str> {
    object
        .get(name)
        .and_then(Value::as_str)
        .ok_or("malformed_request")
}

/// Checks one request line. The reasons come in this order: `line_too_long`,
/// `malformed_request` (not a JSON object, or `op` not a string), `unknown_operation`, then
/// `malformed_request` for a missing field or a field of the wrong form. A `confirm` and a `reverse`
/// without the field `kind` get `kind_missing`, after the checks of `target` and `plan_id`. An `apply` and
/// a `cancel` need `block` and `signature`, strings that are not empty and hold at most
/// [`MAX_INPUT`] bytes together, with the line feed that ends the signature.
fn parse_request(line: &Line) -> Result<Request, &'static str> {
    let Line::Complete(bytes) = line else {
        return Err("line_too_long");
    };
    let value = std::str::from_utf8(bytes)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .ok_or("malformed_request")?;
    let object = value.as_object().ok_or("malformed_request")?;
    let op = string(object, "op")?;
    let op = *OPERATIONS
        .iter()
        .find(|&&known| known == op)
        .ok_or("unknown_operation")?;
    let target = string(object, "target")?.to_string();
    let plan_id = string(object, "plan_id")?;
    if !valid_plan_id(plan_id) {
        return Err("malformed_request");
    }
    let mut request = Request {
        op,
        target,
        plan_id: plan_id.to_string(),
        kind: None,
        step: None,
        guard_delay: None,
        input: None,
    };
    if !request.carries_block() {
        let kind = object.get("kind").ok_or("kind_missing")?;
        let kind = kind.as_str().and_then(Kind::from_name);
        request.kind = Some(kind.ok_or("malformed_request")?);
        return Ok(request);
    }
    let step = string(object, "step")?;
    let step = StepType::implemented(step).ok_or("malformed_request")?;
    let params = object
        .get("params")
        .and_then(Value::as_array)
        .ok_or("malformed_request")?;
    let words = params
        .iter()
        .map(Value::as_str)
        .collect::<Option<Vec<&str>>>()
        .ok_or("malformed_request")?;
    step.check_words(&words).map_err(|_| "malformed_request")?;
    let words = words.into_iter().map(str::to_string).collect();
    request.guard_delay = match object.get("guard_delay") {
        Some(Value::Null) => None,
        // A float such as 30.0 and a negative number have no u64 value.
        Some(delay) => match delay.as_u64() {
            Some(seconds) if protocol::GUARD_DELAY_SECONDS.contains(&seconds) => Some(seconds),
            _ => return Err("malformed_request"),
        },
        None => return Err("malformed_request"),
    };
    request.step = Some((step, words));
    request.input = Some(apply_input(object)?);
    Ok(request)
}

/// The helper's standard input of an `apply` or a `cancel`: the block's bytes, then the armored
/// signature with one line feed at its end. The helper checks both, so here only their presence and
/// their size.
fn apply_input(object: &Map<String, Value>) -> Result<Vec<u8>, &'static str> {
    let block = string(object, "block")?;
    let signature = string(object, "signature")?;
    let signature = signature.strip_suffix('\n').unwrap_or(signature);
    if block.is_empty() || signature.is_empty() {
        return Err("malformed_request");
    }
    let mut input = Vec::with_capacity(block.len() + signature.len() + 1);
    input.extend_from_slice(block.as_bytes());
    input.extend_from_slice(signature.as_bytes());
    input.push(b'\n');
    if input.len() > MAX_INPUT {
        return Err("malformed_request");
    }
    Ok(input)
}

/// Why a request failed, with what the gate learned before it stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Failure {
    reason: &'static str,
    detail: Option<String>,
    host_key: Option<String>,
    helper_checksum: Option<String>,
}

impl Failure {
    fn new(reason: &'static str, detail: Option<String>) -> Failure {
        Failure {
            reason,
            detail,
            host_key: None,
            helper_checksum: None,
        }
    }

    fn response(&self) -> Value {
        let mut response = json!({ "ok": false, "error": self.reason, "detail": self.detail });
        if let Some(key) = &self.host_key {
            response["host_key"] = json!(key);
        }
        if let Some(sum) = &self.helper_checksum {
            response["helper_checksum"] = json!(sum);
        }
        response
    }
}

/// The first line of the helper's stderr, or a text that says it printed none.
fn first_line(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    match text.lines().next() {
        Some(line) if !line.is_empty() => line.to_string(),
        _ => "the helper printed no reason".to_string(),
    }
}

/// The result of a mode command from the helper's exit codes. A command that did not start is
/// `unreachable`. Once it started, every result that is not one of the helper's exit codes is
/// `no_result`, because the target can have changed.
fn mode_outcome(result: Result<Output, RunError>) -> Result<(), (&'static str, String)> {
    let output = match result {
        Ok(output) => output,
        Err(RunError::NotStarted(detail)) => return Err(("unreachable", detail)),
        Err(RunError::OutputTooLong) => {
            return Err((
                "no_result",
                format!("the output is over {} bytes", read::MAX_OUTPUT),
            ));
        }
        Err(RunError::TimedOut(timeout)) => {
            return Err((
                "no_result",
                format!("no result within {} seconds", timeout.as_secs()),
            ));
        }
    };
    match output.exit {
        Some(0) => Ok(()),
        Some(1) => Err(("mode_failed", first_line(&output.stderr))),
        Some(2) => Err(("mode_failed_changed", first_line(&output.stderr))),
        // Only an `apply` of a step exits 3: another run of the helper holds the plan id or its
        // nonce.
        Some(3) => Err(("plan_in_use", first_line(&output.stderr))),
        Some(64) => Err(("helper_refused", first_line(&output.stderr))),
        Some(n) => Err(("no_result", format!("the helper exited {n}"))),
        None => Err(("no_result", "no exit status".into())),
    }
}

/// The gate's failure from the error of its read. The pin passed when the helper answered.
fn gate_failure(error: ReadError, target: &Target) -> Failure {
    let reason = match error {
        ReadError::ReadKeyInvalid(_) => "write_key_invalid",
        _ => error.reason(),
    };
    let mut failure = Failure::new(reason, Some(error.detail()));
    if matches!(
        error,
        ReadError::CannotRead(_)
            | ReadError::CannotTell(_)
            | ReadError::HelperRefused(_)
            | ReadError::HelperTooOld(_)
            | ReadError::HelperFailed(_)
    ) {
        failure.host_key = Some(scope::fingerprint(&target.host_key));
    }
    failure
}

/// Runs the gate and then the mode command of `request` on one SSH session. The gate has
/// `gate_limit`, the attempts to connect included. It returns the installed helper checksum. The
/// detail of a failure says how many attempts to connect there were when there was more than one.
async fn execute(
    target: &Target,
    key: Arc<PrivateKey>,
    request: &Request,
    gate_limit: Duration,
) -> Result<String, Failure> {
    let mut attempts = Attempts::default();
    let result = gate_and_mode(target, key, request, gate_limit, &mut attempts).await;
    result.map_err(|mut failure| {
        failure.detail = failure.detail.map(|detail| attempts.describe(detail));
        failure
    })
}

/// The gate and the mode command of `execute`. Only the connect is tried again, so each command is
/// sent at most once. The connect of an `apply` is not tried again: the gateway reads its stop flag
/// before it sends the request, and the executor does not know the flag. Nor is that of a `cancel`,
/// which has a limit of its own in the gateway. `confirm` and `reverse` end a change that is
/// already on the target.
async fn gate_and_mode(
    target: &Target,
    key: Arc<PrivateKey>,
    request: &Request,
    gate_limit: Duration,
    attempts: &mut Attempts,
) -> Result<String, Failure> {
    let gate = async {
        let mut connection = if request.carries_block() {
            read::connect(target, WRITE_USER, key, SESSION_INACTIVITY).await?
        } else {
            read::connect_again(target, WRITE_USER, key, SESSION_INACTIVITY, attempts).await?
        };
        match read::gate_checksum(&mut connection).await {
            Ok(installed) => Ok((connection, installed)),
            Err(e) => {
                connection.disconnect().await;
                Err(e)
            }
        }
    };
    let (mut connection, installed) = match tokio::time::timeout(gate_limit, gate).await {
        Ok(Ok(gate)) => gate,
        Ok(Err(e)) => return Err(gate_failure(e, target)),
        Err(_) => {
            return Err(Failure::new(
                "unreachable",
                Some(format!("no result within {} seconds", gate_limit.as_secs())),
            ));
        }
    };
    let host_key = scope::fingerprint(&target.host_key);
    if let Err(detail) = helper_gate(scope::expected_helper_checksums(), &installed) {
        connection.disconnect().await;
        return Err(Failure {
            reason: "helper_checksum_mismatch",
            detail: Some(detail),
            host_key: Some(host_key),
            helper_checksum: Some(installed),
        });
    }
    let command = request.command();
    let input = request.input.as_deref();
    let result = read::run_command(&mut connection, &command, input, MODE_TIMEOUT).await;
    connection.disconnect().await;
    mode_outcome(result).map_err(|(reason, detail)| Failure {
        reason,
        detail: Some(detail),
        host_key: Some(host_key),
        helper_checksum: Some(installed.clone()),
    })?;
    Ok(installed)
}

/// The executor's gate on the installed checksum: only a current line of `helper/SHA256SUMS`
/// passes. A line of the previous helper and any other checksum are refused, with a detail that
/// names the installed checksum and both current lines.
fn helper_gate(sums: &HelperSums, installed: &str) -> Result<(), String> {
    match sums.matches(installed) {
        SumMatch::Current(_) => Ok(()),
        SumMatch::Previous(_) | SumMatch::Unknown => Err(format!(
            "the target has {installed}, the tool ships {}",
            scope::current_checksums_text(sums)
        )),
    }
}

/// Runs one checked request against the scope file and the write key, and returns its
/// response.
fn run(config: &Config, request: &Request) -> Result<Value, Failure> {
    let scope = scope::load(&config.scope)
        .map_err(|detail| Failure::new("scope_file_invalid", Some(detail)))?;
    let target = scope
        .get(&request.target)
        .ok_or_else(|| Failure::new("not_in_scope", None))?;
    let key = read::load_key(&config.write_key).map_err(|e| gate_failure(e, target))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|e| {
            Failure::new(
                "unreachable",
                Some(format!("starting the SSH runtime: {e}")),
            )
        })?;
    let result = runtime.block_on(execute(target, key, request, read::CALL_TIMEOUT));
    // A DNS lookup can still run in a blocking task after a timeout, so the runtime ends
    // without waiting for it.
    runtime.shutdown_background();
    let installed = result?;
    let mut response = json!({
        "ok": true,
        "error": null,
        "detail": null,
        "op": request.op,
        "target": target.name,
        "plan_id": request.plan_id,
        "host_key": scope::fingerprint(&target.host_key),
        "helper_checksum": installed,
    });
    if let Some(kind) = request.kind {
        response["kind"] = json!(kind.name());
    }
    Ok(response)
}

/// Answers one request line and logs one line for it, with no key material.
fn answer(config: &Config, line: &Line) -> Value {
    let request = match parse_request(line) {
        Ok(request) => request,
        Err(reason) => {
            eprintln!("seawall-executord: request refused: {reason}");
            let detail = (reason == "kind_missing").then(|| KIND_MISSING.to_string());
            return Failure::new(reason, detail).response();
        }
    };
    let result = run(config, &request);
    let outcome = match &result {
        Ok(_) => "ok".to_string(),
        Err(failure) => match &failure.detail {
            Some(detail) => format!("{}: {detail}", failure.reason),
            None => failure.reason.to_string(),
        },
    };
    let kind = request.kind.map_or("", Kind::name);
    let blank = if kind.is_empty() { "" } else { " " };
    eprintln!(
        "seawall-executord: {}{blank}{kind} target {:?} plan {}: {outcome}",
        request.op, request.target, request.plan_id
    );
    result.unwrap_or_else(|failure| failure.response())
}

/// Serves one connection of the gateway's user until its end, a read error, a request line
/// that does not arrive whole in time, a response that the peer does not take in time or a
/// line that is too long.
fn serve(config: &Config, stream: UnixStream) {
    if let Err(e) = stream.set_write_timeout(Some(WRITE_TIMEOUT)) {
        eprintln!("seawall-executord: setting the write timeout: {e}");
        return;
    }
    let mut out = &stream;
    let mut reader = BufReader::new(LineReader {
        stream: &stream,
        deadline: Instant::now() + LINE_TIMEOUT,
    });
    loop {
        reader.get_mut().deadline = Instant::now() + LINE_TIMEOUT;
        let Ok(Some(line)) = read_line(&mut reader) else {
            break;
        };
        let mut text = answer(config, &line).to_string();
        text.push('\n');
        if out.write_all(text.as_bytes()).is_err() || line == Line::TooLong {
            break;
        }
    }
}

/// Answers a connection of another user with `not_allowed` and closes it, before any request is
/// read.
fn refuse_caller(mut stream: UnixStream, uid: u32) {
    eprintln!("seawall-executord: refused a connection of uid {uid}");
    let refusal = Failure::new("not_allowed", None).response();
    let _ = stream.set_write_timeout(Some(REFUSAL_TIMEOUT));
    let _ = stream.write_all(format!("{refusal}\n").as_bytes());
}

/// Answers a connection over the limit with `busy` and closes it, before any request is read.
/// The answer tells the gateway that the target is as before.
fn refuse_busy(mut stream: UnixStream) {
    eprintln!("seawall-executord: refused a connection over the limit of {MAX_CONNECTIONS}");
    let refusal = Failure::new("busy", None).response();
    let _ = stream.set_write_timeout(Some(REFUSAL_TIMEOUT));
    let _ = stream.write_all(format!("{refusal}\n").as_bytes());
}

/// The number of connections served now.
#[derive(Clone, Default)]
struct Slots(Arc<Mutex<usize>>);

impl Slots {
    /// Takes a slot, or returns `None` when all are taken.
    fn take(&self) -> Option<Slot> {
        let mut count = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if *count >= MAX_CONNECTIONS {
            return None;
        }
        *count += 1;
        Some(Slot(self.clone()))
    }
}

/// One counted connection. Dropping it, also in a panic, gives the slot back.
struct Slot(Slots);

impl Drop for Slot {
    fn drop(&mut self) {
        *self.0.0.lock().unwrap_or_else(PoisonError::into_inner) -= 1;
    }
}

/// Prints the error and exits with code 1.
fn fail(message: impl std::fmt::Display) -> ! {
    eprintln!("seawall-executord: {message}");
    process::exit(1);
}

/// Connects to the socket and closes the connection. It never waits: tokio connects without
/// blocking, so a full backlog of a process that accepts nothing is `WouldBlock` at once. A connect
/// of the standard library waits there with no limit.
fn probe(socket: &Path) -> io::Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()?
        .block_on(tokio::net::UnixStream::connect(socket))
        .map(drop)
}

/// Binds the socket. A socket at the path that another process listens on stops the start, and
/// one that refuses connections is stale and removed. Any other file at the path stops the start.
fn bind(socket: &Path) -> UnixListener {
    match fs::symlink_metadata(socket) {
        Ok(meta) if meta.file_type().is_socket() => match probe(socket) {
            Ok(()) => fail("socket in use"),
            // The backlog of the other process is full.
            Err(e) if e.kind() == ErrorKind::WouldBlock => fail("socket in use"),
            Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                if let Err(e) = fs::remove_file(socket) {
                    fail(format_args!(
                        "removing the stale socket {}: {e}",
                        socket.display()
                    ));
                }
            }
            Err(e) => fail(format_args!("connecting to {}: {e}", socket.display())),
        },
        Ok(_) => fail(format_args!(
            "{} exists and is not a socket",
            socket.display()
        )),
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => fail(format_args!("reading {}: {e}", socket.display())),
    }
    let listener = UnixListener::bind(socket)
        .unwrap_or_else(|e| fail(format_args!("binding {}: {e}", socket.display())));
    // The executor's user cannot give the socket to the gateway's group, so every local user may
    // connect, and the uid check of each connection is the gate.
    if let Err(e) = fs::set_permissions(socket, fs::Permissions::from_mode(0o666)) {
        fail(format_args!(
            "setting the mode of {}: {e}",
            socket.display()
        ));
    }
    listener
}

fn main() {
    let config = match parse_args(std::env::args().skip(1)) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("seawall-executord: {e}\n{USAGE}");
            process::exit(2);
        }
    };
    let gateway_uid = match User::from_name(&config.gateway_user) {
        Ok(Some(user)) => user.uid.as_raw(),
        Ok(None) => fail(format_args!("unknown user {}", config.gateway_user)),
        Err(e) => fail(format_args!("looking up user {}: {e}", config.gateway_user)),
    };
    let listener = bind(&config.socket);
    let config = Arc::new(config);
    let slots = Slots::default();
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(stream) => stream,
            Err(e) => {
                eprintln!("seawall-executord: accepting a connection: {e}");
                thread::sleep(ACCEPT_PAUSE);
                continue;
            }
        };
        let uid = match peer_uid(&stream) {
            Ok(uid) => uid,
            Err(e) => {
                eprintln!("seawall-executord: reading the caller's user from the socket: {e}");
                continue;
            }
        };
        // The caller comes before the limit, so another user never takes a slot.
        if uid != gateway_uid {
            refuse_caller(stream, uid);
            continue;
        }
        let Some(slot) = slots.take() else {
            refuse_busy(stream);
            continue;
        };
        let config = Arc::clone(&config);
        let spawned = thread::Builder::new().spawn(move || {
            let _slot = slot;
            serve(&config, stream);
        });
        // On an error the closure is dropped, with the stream and the slot, so the connection
        // closes and the count goes down.
        if let Err(e) = spawned {
            eprintln!("seawall-executord: starting a connection thread: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_gate_accepts_only_a_current_line() {
        let x86 = "1".repeat(64);
        let arm = "2".repeat(64);
        let previous = "3".repeat(64);
        let sums = HelperSums::parse(
            &format!("{x86}  seawall-helper-x86_64\n{arm}  seawall-helper-aarch64\n"),
            &format!(
                "{previous}  seawall-helper-x86_64\n{}  seawall-helper-aarch64\n",
                "4".repeat(64)
            ),
        )
        .unwrap();
        assert_eq!(helper_gate(&sums, &x86), Ok(()));
        assert_eq!(helper_gate(&sums, &arm), Ok(()));
        let ships = format!("the tool ships x86_64 {x86}, aarch64 {arm}");
        for installed in [previous.clone(), "5".repeat(64), "not hex".into()] {
            let detail = helper_gate(&sums, &installed).unwrap_err();
            assert_eq!(detail, format!("the target has {installed}, {ships}"));
        }
    }

    /// The gateway waits longer for an answer than a request can take here. The 30 seconds cover the
    /// close of the channel and of the session, 1 second each, and a busy machine. A `cancel` has the
    /// same limit, so the gateway never gives up one that still holds a connection here.
    #[test]
    fn the_gateway_waits_longer_than_a_request_takes() {
        let limit = Duration::from_secs(gateway::limits::EXECUTOR_SECONDS);
        assert!(limit >= read::CALL_TIMEOUT + MODE_TIMEOUT + Duration::from_secs(30));
    }

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    const FULL: [&str; 8] = [
        "--socket",
        "/run/x.sock",
        "--write-key",
        "/k",
        "--scope",
        "/s.toml",
        "--gateway-user",
        "seawall-gw",
    ];

    #[test]
    fn arguments() {
        let config = parse_args(args(&FULL)).unwrap();
        assert_eq!(
            config,
            Config {
                socket: "/run/x.sock".into(),
                write_key: "/k".into(),
                scope: "/s.toml".into(),
                gateway_user: "seawall-gw".into(),
            }
        );
        for i in (0..FULL.len()).step_by(2) {
            let mut missing = FULL.to_vec();
            missing.drain(i..i + 2);
            assert!(parse_args(args(&missing)).is_err(), "{missing:?}");
        }
        let mut twice = FULL.to_vec();
        twice.extend(["--scope", "/t.toml"]);
        assert!(parse_args(args(&twice)).is_err());
        let mut unknown = FULL.to_vec();
        unknown.extend(["--read-key", "/r"]);
        assert!(parse_args(args(&unknown)).is_err());
        assert!(parse_args(args(&FULL[..7])).is_err());
    }

    fn parse(text: &str) -> Result<Request, &'static str> {
        parse_request(&Line::Complete(text.as_bytes().to_vec()))
    }

    /// The block and the signature fields of the `apply` requests of the tests. The executor
    /// does not check their content, which the helper does.
    const SIGNED: &str = r#""block":"seawall-plan 1\n","signature":"-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n""#;

    fn apply(step: &str, params: &str, delay: &str) -> Result<Request, &'static str> {
        parse(&format!(
            r#"{{"op":"apply","target":"web-1","plan_id":"p1","step":"{step}","params":{params},"guard_delay":{delay},{SIGNED}}}"#
        ))
    }

    #[test]
    fn apply_takes_the_block_and_the_signature_as_input() {
        let request = apply("ssh_disable_password_login", "[]", "300").unwrap();
        assert_eq!(
            request.input.as_deref(),
            Some(
                b"seawall-plan 1\n-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n"
                    .as_slice()
            )
        );
        // A signature without its last line feed gets one, and confirm and reverse take none.
        let without = parse(
            r#"{"op":"apply","target":"w","plan_id":"p1","step":"ssh_disable_password_login","params":[],"guard_delay":null,"block":"b\n","signature":"s"}"#,
        )
        .unwrap();
        assert_eq!(without.input.as_deref(), Some(b"b\ns\n".as_slice()));
        assert_eq!(
            parse(
                r#"{"op":"confirm","target":"w","plan_id":"p1","kind":"ssh","block":"b","signature":"s"}"#
            )
            .unwrap()
            .input,
            None
        );
        let base = r#""op":"apply","target":"w","plan_id":"p1","step":"ssh_disable_password_login","params":[],"guard_delay":null"#;
        for fields in [
            String::new(),
            r#","block":"b\n""#.to_string(),
            r#","signature":"s""#.to_string(),
            r#","block":"","signature":"s""#.to_string(),
            r#","block":"b\n","signature":"""#.to_string(),
            r#","block":"b\n","signature":"\n""#.to_string(),
            r#","block":1,"signature":"s""#.to_string(),
            r#","block":"b\n","signature":null"#.to_string(),
        ] {
            assert_eq!(
                parse(&format!("{{{base}{fields}}}")),
                Err("malformed_request"),
                "{fields}"
            );
        }
        // At most 8192 bytes in all, the line feed after the signature included.
        let fits = |block: usize| {
            let block = "b".repeat(block);
            parse(&format!(r#"{{{base},"block":"{block}","signature":"s"}}"#))
        };
        assert_eq!(fits(MAX_INPUT - 2).unwrap().input.unwrap().len(), MAX_INPUT);
        assert_eq!(fits(MAX_INPUT - 1), Err("malformed_request"));
    }

    #[test]
    fn each_operation_and_its_command() {
        let confirm =
            parse(r#"{"op":"confirm","target":"web-1","plan_id":"p1","kind":"ssh"}"#).unwrap();
        assert_eq!(confirm.command(), "confirm ssh p1");
        assert_eq!(confirm.target, "web-1");
        let reverse =
            parse(r#"{"op":"reverse","target":"web-1","plan_id":"p1","kind":"firewall"}"#).unwrap();
        assert_eq!(reverse.command(), "reverse firewall p1");
        let cases = [
            (
                "ssh_disable_password_login",
                "[]",
                "null",
                "apply ssh_disable_password_login p1",
            ),
            (
                "ssh_disable_password_login",
                "[]",
                "300",
                "apply ssh_disable_password_login p1 300",
            ),
            (
                "account_lock",
                r#"["guest"]"#,
                "null",
                "apply account_lock guest p1",
            ),
            (
                "account_lock",
                r#"["guest"]"#,
                "30",
                "apply account_lock guest p1 30",
            ),
            (
                "firewall_restrict_port",
                r#"["5432","10.0.0.0/8,fd00::/8"]"#,
                "3600",
                "apply firewall_restrict_port 5432 10.0.0.0/8,fd00::/8 p1 3600",
            ),
        ];
        for (step, params, delay, command) in cases {
            assert_eq!(apply(step, params, delay).unwrap().command(), command);
            // A `cancel` has the fields of its `apply` and is another command.
            let request = format!(
                r#"{{"op":"cancel","target":"a","plan_id":"p1","step":"{step}","params":{params},"guard_delay":{delay},"block":"b","signature":"s"}}"#
            );
            let cancel = parse(&request).unwrap();
            let words = command.strip_prefix("apply ").unwrap();
            assert_eq!(cancel.command(), format!("apply cancel {words}"));
            assert_eq!(cancel.input.as_deref(), Some(&b"bs\n"[..]));
        }
    }

    #[test]
    fn refusals_in_their_order() {
        assert_eq!(parse_request(&Line::TooLong), Err("line_too_long"));
        assert_eq!(parse("not json"), Err("malformed_request"));
        assert_eq!(parse("[1]"), Err("malformed_request"));
        assert_eq!(parse(r#"{"target":"a"}"#), Err("malformed_request"));
        assert_eq!(parse(r#"{"op":1}"#), Err("malformed_request"));
        assert_eq!(parse(r#"{"op":"inspect"}"#), Err("unknown_operation"));
        assert_eq!(
            parse(r#"{"op":"fly","target":1}"#),
            Err("unknown_operation")
        );
        assert_eq!(
            parse(r#"{"op":"confirm","plan_id":"p1"}"#),
            Err("malformed_request")
        );
        assert_eq!(
            parse(r#"{"op":"confirm","target":"a"}"#),
            Err("malformed_request")
        );
        assert_eq!(
            parse(r#"{"op":"confirm","target":1,"plan_id":"p1"}"#),
            Err("malformed_request")
        );
        // A gateway of an earlier version names no kind.
        for (kind, reason) in [
            ("", "kind_missing"),
            (r#","kind":"disk""#, "malformed_request"),
            (r#","kind":1"#, "malformed_request"),
        ] {
            for op in ["confirm", "reverse"] {
                let request = format!(r#"{{"op":"{op}","target":"a","plan_id":"p1"{kind}}}"#);
                assert_eq!(parse(&request), Err(reason), "{request}");
            }
        }
        assert_eq!(
            parse_request(&Line::Complete(vec![0xff, b'{'])),
            Err("malformed_request")
        );
    }

    #[test]
    fn wrong_steps_and_word_counts() {
        let bad = [
            ("fly", "[]"),
            // Declared, and not performed by the helper.
            ("sshd_set", r#"["permitrootlogin-no"]"#),
            ("firewall_default_drop", r#"["22","-"]"#),
            ("ssh_disable_password_login", r#"["x"]"#),
            ("account_lock", "[]"),
            ("account_lock", r#"["a","b"]"#),
            ("firewall_restrict_port", r#"["22"]"#),
            ("firewall_restrict_port", r#"["22","10.0.0.1","x"]"#),
            ("account_lock", "[1]"),
            ("account_lock", r#""guest""#),
            ("account_lock", r#"["olduser"]"#),
            ("account_lock", r#"["root"]"#),
            ("firewall_restrict_port", r#"["5432","10.0.0.1/8"]"#),
        ];
        for (step, params) in bad {
            assert_eq!(
                apply(step, params, "null"),
                Err("malformed_request"),
                "{step} {params}"
            );
        }
        assert_eq!(
            parse(r#"{"op":"apply","target":"a","plan_id":"p1","params":[],"guard_delay":null}"#),
            Err("malformed_request")
        );
        assert_eq!(
            parse(
                r#"{"op":"apply","target":"a","plan_id":"p1","step":"ssh_disable_password_login","guard_delay":null}"#
            ),
            Err("malformed_request")
        );
        assert_eq!(
            parse(
                r#"{"op":"apply","target":"a","plan_id":"p1","step":"ssh_disable_password_login","params":[]}"#
            ),
            Err("malformed_request")
        );
    }

    #[test]
    fn guard_delay_at_its_edges() {
        let delay = |d: &str| apply("ssh_disable_password_login", "[]", d);
        assert_eq!(delay("29"), Err("malformed_request"));
        assert_eq!(delay("30").unwrap().guard_delay, Some(30));
        assert_eq!(delay("3600").unwrap().guard_delay, Some(3600));
        assert_eq!(delay("3601"), Err("malformed_request"));
        assert_eq!(delay("30.0"), Err("malformed_request"));
        assert_eq!(delay(r#""30""#), Err("malformed_request"));
        assert_eq!(delay("-30"), Err("malformed_request"));
        assert_eq!(delay("null").unwrap().guard_delay, None);
    }

    #[test]
    fn word_forms_at_their_edges() {
        let plan = |p: &str| {
            parse(&format!(
                r#"{{"op":"confirm","target":"a","plan_id":"{p}","kind":"ssh"}}"#
            ))
            .is_ok()
        };
        assert!(plan("a"));
        assert!(plan("_"));
        assert!(plan(&format!("A{}", "-".repeat(63))));
        assert!(!plan(&format!("A{}", "b".repeat(64))));
        assert!(!plan(""));
        assert!(!plan("1abc"));
        assert!(!plan("-abc"));
        assert!(!plan("a b"));
        assert!(!plan("a;b"));

        let account = |a: &str| apply("account_lock", &format!(r#"["{a}"]"#), "null").is_ok();
        for listed in ["admin", "debian", "guest", "pi", "test", "ubuntu", "user"] {
            assert!(account(listed), "{listed}");
        }
        assert!(!account(&format!("a{}", "b".repeat(31))));
        assert!(!account(&format!("a{}", "b".repeat(32))));
        assert!(!account("_svc-1"));
        assert!(!account("olduser"));
        assert!(!account("root"));
        assert!(!account("seawall-read"));
        assert!(!account("seawall-write"));
        assert!(!account("1abc"));
        assert!(!account("Root"));
        assert!(!account("a b"));
        assert!(!account(""));

        let port = |p: &str| {
            apply(
                "firewall_restrict_port",
                &format!(r#"["{p}","10.0.0.1"]"#),
                "null",
            )
            .is_ok()
        };
        assert!(!port("0"));
        assert!(port("1"));
        assert!(port("65535"));
        assert!(!port("65536"));
        assert!(!port("022"));
        assert!(!port(""));
        assert!(!port("+1"));

        let allowed = |a: &str| {
            apply(
                "firewall_restrict_port",
                &format!(r#"["22","{a}"]"#),
                "null",
            )
            .is_ok()
        };
        assert!(allowed("10.0.0.0/8,fd00::/8"));
        assert!(allowed("10.0.0.1"));
        assert!(!allowed(&"1".repeat(800)));
        assert!(!allowed(&"1".repeat(801)));
        assert!(!allowed("10.0.0.1/8"));
        assert!(!allowed("10.0.0.0/8,fd00::1/8"));
        assert!(!allowed(""));
        assert!(!allowed("10.0.0.1 10.0.0.2"));
        assert!(!allowed("FD00::1"));
        assert!(!allowed("10.0.0.1;reboot"));
    }

    fn output(exit: Option<u32>) -> Result<Output, RunError> {
        Ok(Output {
            exit,
            stdout: Vec::new(),
            stderr: b"seawall-helper: why\nmore\n".to_vec(),
        })
    }

    #[test]
    fn mode_exit_mapping() {
        assert_eq!(mode_outcome(output(Some(0))), Ok(()));
        assert_eq!(
            mode_outcome(output(Some(1))),
            Err(("mode_failed", "seawall-helper: why".to_string()))
        );
        let reason = |result| mode_outcome(result).unwrap_err().0;
        assert_eq!(reason(output(Some(2))), "mode_failed_changed");
        assert_eq!(reason(output(Some(64))), "helper_refused");
        assert_eq!(
            mode_outcome(output(Some(3))),
            Err(("plan_in_use", "seawall-helper: why".to_string()))
        );
        // The front of the helper got no whole answer, so the change can be there or not.
        let cut = output(Some(protocol::EXIT_UNKNOWN as u32));
        assert_eq!(
            mode_outcome(cut),
            Err(("no_result", "the helper exited 4".to_string()))
        );
        assert_eq!(reason(output(None)), "no_result");
        assert_eq!(reason(Err(RunError::OutputTooLong)), "no_result");
        assert_eq!(reason(Err(RunError::TimedOut(MODE_TIMEOUT))), "no_result");
        assert_eq!(reason(Err(RunError::NotStarted("x".into()))), "unreachable");
    }

    #[test]
    fn the_session_outlives_the_mode() {
        let config = read::session_config(SESSION_INACTIVITY);
        let timeout = config.inactivity_timeout.unwrap();
        assert!(timeout >= MODE_TIMEOUT);
        assert!(MODE_TIMEOUT >= read::CALL_TIMEOUT + Duration::from_secs(60));
    }

    fn target(host: &str, port: u16) -> Target {
        Target {
            name: "a".into(),
            host: host.into(),
            port,
            host_key: russh::keys::PublicKey::from_openssh(
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJJMxwkNMB5ymiGms7byjP5enLOf1/+LHWnDXBMI/E8S",
            )
            .unwrap(),
            profile: "baseline".into(),
            scan_exclude: Vec::new(),
        }
    }

    #[test]
    fn a_target_that_closes_every_connection_is_unreachable_at_the_limit() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let target = target("127.0.0.1", listener.local_addr().unwrap().port());
        // Closes each connection as soon as it opens, so no command can run.
        thread::spawn(move || listener.incoming().for_each(drop));
        let key = PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
        let request =
            parse(r#"{"op":"confirm","target":"a","plan_id":"p1","kind":"ssh"}"#).unwrap();
        let limit = Duration::from_secs(1);
        let start = Instant::now();
        let failure = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap()
            .block_on(execute(&target, Arc::new(key), &request, limit))
            .unwrap_err();
        assert!(start.elapsed() >= limit);
        assert_eq!(failure.reason, "unreachable");
        let detail = failure.detail.unwrap();
        assert!(
            detail.starts_with("no result within 1 seconds, last failure: connecting: "),
            "{detail}"
        );
        assert!(detail.ends_with(" attempts to connect"), "{detail}");
        assert_eq!(failure.host_key, None);
        assert_eq!(failure.helper_checksum, None);
    }

    #[test]
    fn a_missing_write_key_is_write_key_invalid() {
        let error = read::load_key(Path::new("/nonexistent/seawall-write-key")).unwrap_err();
        let failure = gate_failure(error, &target("h", 22));
        assert_eq!(failure.reason, "write_key_invalid");
        assert_eq!(failure.host_key, None);
    }

    #[test]
    fn responses() {
        let failure = Failure::new("not_allowed", None).response();
        assert_eq!(
            failure,
            json!({ "ok": false, "error": "not_allowed", "detail": null })
        );
        let failure = Failure {
            reason: "mode_failed",
            detail: Some("x".into()),
            host_key: Some("SHA256:k".into()),
            helper_checksum: Some("s".into()),
        };
        assert_eq!(failure.response()["host_key"], "SHA256:k");
        assert_eq!(failure.response()["helper_checksum"], "s");
    }

    #[test]
    fn lines_over_the_limit() {
        let mut long = vec![b'a'; MAX_LINE + 10];
        long.push(b'\n');
        let mut reader = &long[..];
        assert_eq!(read_line(&mut reader).unwrap(), Some(Line::TooLong));
        let mut exact = vec![b'a'; MAX_LINE];
        exact.extend_from_slice(b"\nb");
        let mut reader = &exact[..];
        assert_eq!(
            read_line(&mut reader).unwrap(),
            Some(Line::Complete(vec![b'a'; MAX_LINE]))
        );
        assert_eq!(
            read_line(&mut reader).unwrap(),
            Some(Line::Complete(b"b".to_vec()))
        );
        assert_eq!(read_line(&mut reader).unwrap(), None);
    }
}
