//! The model service: the only part of Seawall that talks to a model.
//!
//! It answers `status` and `call` on a Unix socket, for the gateway's user only. It checks a call
//! against the settings file and passes the body unchanged to the runtime on the same machine.
//! docs/designs/models_local_operation.md, "Wire protocol between the gateway and the model
//! service", gives the messages and the order of the refusals.
//!
//! No text of a key, a request or a reply goes to standard error. A log line holds a fixed text with
//! an I/O error, a path of the arguments or a key name of the settings.

#![forbid(unsafe_code)]

mod digest;
mod forward;

use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, BufReader, ErrorKind, Read, Write};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use model::chat::check_request_fields;
use model::config::{self, Config, ConfigError, Mode};
use model::wire::{
    Called, LocalStatus, MAX_PROMPT, Request, Response, Status, parse_request, peer_uid, read_body,
    read_header, write_response,
};
use model::{Reason, Route};
use ureq::http::HeaderValue;

use crate::digest::{FileCheck, FileState};

/// How long the start waits for another process that listens on the socket.
const PROBE_TIME: Duration = Duration::from_secs(5);
/// How long the refusal of another user can take. The accept loop waits for it.
const NOT_GATEWAY_TIME: Duration = Duration::from_secs(1);
/// The pause after a failed accept, so an error such as EMFILE does not spin the loop.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

/// The limits of the connections.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// The most connections of the gateway at once. The service closes a further one.
    pub connections: usize,
    /// The time for a whole request, from the accept.
    pub request_time: Duration,
    /// The time for a whole response, from the moment it is ready.
    pub response_time: Duration,
}

/// The limits of the program.
pub const LIMITS: Limits = Limits {
    connections: 4,
    request_time: Duration::from_secs(60),
    response_time: Duration::from_secs(60),
};

fn log(message: impl std::fmt::Display) {
    eprintln!("seawall-modeld: {message}");
}

/// Binds the socket, open to every local user: the check of the caller is the one gate.
///
/// A socket at the path that refuses connections is stale, and it is replaced. Anything else at the
/// path stops the start and stays.
pub fn bind(socket: &Path) -> Result<UnixListener, String> {
    let shown = socket.display();
    match fs::symlink_metadata(socket) {
        Ok(meta) if meta.file_type().is_socket() => match probe(socket) {
            Ok(()) => return Err(format!("the socket {shown} is in use")),
            Err(error) if error.kind() == ErrorKind::ConnectionRefused => {
                fs::remove_file(socket)
                    .map_err(|error| format!("removing the stale socket {shown}: {error}"))?
            }
            Err(error) => return Err(format!("connecting to {shown}: {error}")),
        },
        Ok(_) => return Err(format!("{shown} exists and is not a socket")),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(format!("reading {shown}: {error}")),
    }
    let listener =
        UnixListener::bind(socket).map_err(|error| format!("binding {shown}: {error}"))?;
    fs::set_permissions(socket, fs::Permissions::from_mode(0o666))
        .map_err(|error| format!("setting the mode of {shown}: {error}"))?;
    Ok(listener)
}

/// Connects to the socket. No answer within [`PROBE_TIME`] counts as a connect: a process with a
/// full backlog holds the socket. The connect runs in its own thread, because it waits there with no
/// limit.
fn probe(socket: &Path) -> io::Result<()> {
    let (sender, receiver) = mpsc::channel();
    let path = socket.to_path_buf();
    thread::Builder::new().spawn(move || {
        // The receiver is gone after the limit.
        let _ = sender.send(UnixStream::connect(path).map(drop));
    })?;
    receiver.recv_timeout(PROBE_TIME).unwrap_or(Ok(()))
}

/// Opens a regular file. A FIFO at the path does not block the open.
fn open_regular(path: &Path) -> io::Result<(File, Metadata)> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "it is not a regular file",
        ));
    }
    Ok((file, meta))
}

/// A stream with a deadline for a whole message. It lowers the timeout of the socket before each
/// read and write, so a slow drip does not extend the time.
struct Timed<'a> {
    stream: &'a UnixStream,
    deadline: Instant,
}

impl Timed<'_> {
    fn left(&self) -> io::Result<Duration> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        Ok(left)
    }
}

impl Read for Timed<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.left()?))?;
        self.stream.read(buffer)
    }
}

impl Write for Timed<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.left()?))?;
        self.stream.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// A connection that counts toward the limit. Dropping it, also in a panic, gives its place back.
struct Slot(Arc<AtomicUsize>);

impl Slot {
    fn take(open: &Arc<AtomicUsize>, most: usize) -> Option<Self> {
        open.try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
            (count < most).then_some(count + 1)
        })
        .ok()
        .map(|_| Slot(Arc::clone(open)))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// The call that runs on the local route. Dropping it, also in a panic, frees the route.
struct RunningCall<'a>(&'a AtomicBool);

impl<'a> RunningCall<'a> {
    fn start(busy: &'a AtomicBool) -> Option<Self> {
        if busy.swap(true, Ordering::AcqRel) {
            // No value here: its drop would end the call that runs.
            return None;
        }
        Some(RunningCall(busy))
    }
}

impl Drop for RunningCall<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// The settings of one request, with the key of the runtime.
struct Loaded {
    config: Config,
    key: Option<HeaderValue>,
}

/// A response with its body.
type Answer = (Response, Vec<u8>);

/// The service, without its socket. Clones share the state.
#[derive(Clone)]
pub struct Service(Arc<Inner>);

struct Inner {
    config: PathBuf,
    gateway_uid: u32,
    limits: Limits,
    /// Whether a call runs on the local route.
    busy: AtomicBool,
    file_check: FileCheck,
}

impl Service {
    /// A service that reads its settings from `config` and answers only the user `gateway_uid`.
    pub fn new(config: PathBuf, gateway_uid: u32, limits: Limits) -> Self {
        Service(Arc::new(Inner {
            config,
            gateway_uid,
            limits,
            busy: AtomicBool::new(false),
            file_check: FileCheck::default(),
        }))
    }
}

/// Starts the check of the model file, then serves the connections of the socket without end.
pub fn serve(listener: &UnixListener, service: &Service) {
    service.0.check_at_start();
    let open = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let accepted = Instant::now();
        let stream = match stream {
            Ok(stream) => stream,
            Err(error) => {
                log(format_args!("accepting a connection: {error}"));
                thread::sleep(ACCEPT_PAUSE);
                continue;
            }
        };
        // The caller comes before the limit, so another user never takes a place of the gateway.
        match peer_uid(&stream) {
            Ok(uid) if uid == service.0.gateway_uid => {}
            Ok(_) => {
                let refusal = Response::refused(Reason::NotGateway, None);
                respond(&stream, &refusal, &[], NOT_GATEWAY_TIME);
                continue;
            }
            Err(error) => {
                log(format_args!("reading the user of a caller: {error}"));
                continue;
            }
        }
        let Some(slot) = Slot::take(&open, service.0.limits.connections) else {
            continue;
        };
        let inner = Arc::clone(&service.0);
        let started = thread::Builder::new().spawn(move || {
            let _slot = slot;
            inner.serve_connection(&stream, accepted);
        });
        // On an error the closure is dropped, with the stream and the slot.
        if let Err(error) = started {
            log(format_args!("starting a thread for a connection: {error}"));
        }
    }
}

/// Writes a response within `time`. A caller that does not take it loses it.
fn respond(stream: &UnixStream, response: &Response, body: &[u8], time: Duration) {
    let mut writer = Timed {
        stream,
        deadline: Instant::now() + time,
    };
    let _ = write_response(&mut writer, response, body);
}

fn refuse(reason: Reason) -> Response {
    Response::refused(reason, None)
}

fn config_invalid(error: &ConfigError) -> Response {
    Response::refused(Reason::ConfigInvalid, error.key.as_deref())
}

impl Inner {
    /// Reads the settings, and in mode local the key that they name.
    fn load(&self) -> Result<Loaded, ConfigError> {
        let config = config::load(&self.config)?;
        let key = match (config.settings.mode, &config.settings.local) {
            (Mode::Local, Some(local)) => local
                .api_key_file
                .as_deref()
                .map(forward::read_key)
                .transpose()?,
            _ => None,
        };
        Ok(Loaded { config, key })
    }

    /// Checks the model file before the first request asks for it. Bad settings do not stop the
    /// service, because each request reads them again.
    fn check_at_start(&self) {
        match self.load() {
            Ok(Loaded { config, .. }) => {
                if let (Mode::Local, Some(local)) = (config.settings.mode, &config.settings.local) {
                    self.file_check.state(local);
                }
            }
            Err(error) => log(format_args!("the settings are invalid: {error}")),
        }
    }

    fn serve_connection(&self, stream: &UnixStream, accepted: Instant) {
        let mut reader = BufReader::new(Timed {
            stream,
            deadline: accepted + self.limits.request_time,
        });
        if let Some((response, body)) = self.answer(&mut reader) {
            respond(stream, &response, &body, self.limits.response_time);
        }
    }

    /// Reads one request and answers it. `None` when the connection is no longer usable.
    fn answer(&self, reader: &mut BufReader<Timed>) -> Option<Answer> {
        let line = match read_header(reader) {
            Ok(line) => line,
            Err(error) => return Some((refuse(error.reason()?), Vec::new())),
        };
        match parse_request(&line) {
            Err(reason) => Some((refuse(reason), Vec::new())),
            Ok(Request::Status) => Some((self.status(), Vec::new())),
            Ok(Request::Call {
                route,
                config_sha256,
                body_bytes,
            }) => self.call(reader, route, &config_sha256, body_bytes),
        }
    }

    fn status(&self) -> Response {
        let Config { settings, sha256 } = match self.load() {
            Ok(loaded) => loaded.config,
            Err(error) => return config_invalid(&error),
        };
        // Mode local always has a file and a table.
        let (Mode::Local, Some(local), Some(config_sha256)) =
            (settings.mode, settings.local, &sha256)
        else {
            return Response::Off {
                config_sha256: sha256,
            };
        };
        let model_file = match self.file_check.state(&local) {
            FileState::Known(model_file) => Some(model_file),
            FileState::Checking | FileState::Mismatch => None,
        };
        Response::Status(Status {
            config_sha256: config_sha256.clone(),
            local: LocalStatus {
                url: local.url,
                model: local.model,
                model_sha256: local.model_sha256,
                model_file,
                max_output_tokens: local.max_output_tokens,
                timeout_seconds: local.timeout_seconds,
                busy: self.busy.load(Ordering::Acquire),
            },
        })
    }

    /// Checks a call in the order of the design, then sends it. The first reason that holds is the
    /// answer, and the body is read only after the checks of the settings.
    fn call(
        &self,
        reader: &mut impl Read,
        route: Route,
        config_sha256: &str,
        body_bytes: u64,
    ) -> Option<Answer> {
        let refused = |reason| Some((refuse(reason), Vec::new()));
        let Loaded { config, key } = match self.load() {
            Ok(loaded) => loaded,
            Err(error) => return Some((config_invalid(&error), Vec::new())),
        };
        if config.settings.mode == Mode::Off {
            return refused(Reason::ModelOff);
        }
        let (Route::Local, Some(local)) = (route, &config.settings.local) else {
            return refused(Reason::RouteOff);
        };
        if config.sha256.as_deref() != Some(config_sha256) {
            return refused(Reason::ConfigChanged);
        }
        let body = match read_body(reader, body_bytes, MAX_PROMPT) {
            Ok(body) => body,
            Err(error) => return refused(error.reason()?),
        };
        if let Err(reason) = check_request_fields(&body, local) {
            return refused(reason);
        }
        // The route is free again when this function returns, before the response is written.
        let Some(_running) = RunningCall::start(&self.busy) else {
            return refused(Reason::Busy);
        };
        let model_file = match self.file_check.state(local) {
            FileState::Known(model_file) => model_file,
            FileState::Checking => return refused(Reason::Busy),
            FileState::Mismatch => return refused(Reason::ModelDigestMismatch),
        };
        let start = Instant::now();
        let reply = match forward::send(local, key, &body) {
            Ok(reply) => reply,
            Err(reason) => return refused(reason),
        };
        let called = Called {
            http_status: reply.status,
            elapsed_ms: start.elapsed().as_millis().try_into().unwrap_or(u64::MAX),
            body_bytes: reply.body.len() as u64,
            truncated: reply.truncated,
            model_file,
        };
        Some((Response::Called(called), reply.body))
    }
}
