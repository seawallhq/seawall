//! The lookup service of domain assessment: it asks the internet and hands parsed answers to the
//! gateway over a Unix socket.
//!
//! One connection carries one request line and one response line, in the messages of
//! [`domain::lookup`]. The resolver of [`domain::dns`] does the work of `resolve`, and
//! [`domain::proof`] that of `proof_dns`, which is no verdict: the caller judges it. The service
//! keeps the delegation cache of one run, in memory only. It holds no key, opens no file and logs
//! no name and no answer. docs/designs/domain_assessment.md, "The lookup service", gives its rules.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{self, ErrorKind};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use domain::dns::{Resolver, ResolverConfig};
use domain::line::{Line, read_line, write_line};
use domain::lookup::{MAX_REQUEST, MAX_RESPONSE, Refusal, Request, Response, parse_request};
use domain::proof;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};

/// The most connections that are served at once. More callers wait in the backlog of the socket.
pub const MAX_CONNECTIONS: usize = 16;
/// The longest wait for the whole request line, and for the caller to take the response.
pub const LINE_TIME: Duration = Duration::from_secs(10);
/// The least time between the starts of two DNS queries: 20 queries a second.
pub const QUERY_GAP: Duration = Duration::from_millis(50);
/// The wait after a failed accept, such as one without a free file descriptor.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

/// Binds the socket and sets its mode to 0660, so its group can connect. It must run inside a
/// tokio runtime.
///
/// A socket at the path that another process listens on is an error. One that refuses connections
/// is stale and is removed. Any other file at the path is an error and stays.
///
/// The connect to an existing socket never waits: tokio connects without blocking, so a full
/// backlog of a process that accepts nothing is `WouldBlock` at once.
pub async fn bind(socket: &Path) -> io::Result<UnixListener> {
    let shown = socket.display();
    let fail = |doing: String| {
        move |error: io::Error| io::Error::new(error.kind(), format!("{doing}: {error}"))
    };
    match fs::symlink_metadata(socket) {
        Ok(meta) if meta.file_type().is_socket() => {
            let in_use = || {
                io::Error::new(
                    ErrorKind::AddrInUse,
                    format!("{shown} is in use by another process"),
                )
            };
            match UnixStream::connect(socket).await {
                Ok(_) => return Err(in_use()),
                Err(error) if error.kind() == ErrorKind::WouldBlock => return Err(in_use()),
                Err(error) if error.kind() == ErrorKind::ConnectionRefused => {
                    fs::remove_file(socket)
                        .map_err(fail(format!("removing the stale socket {shown}")))?;
                }
                Err(error) => return Err(fail(format!("connecting to {shown}"))(error)),
            }
        }
        Ok(_) => {
            return Err(io::Error::new(
                ErrorKind::AlreadyExists,
                format!("{shown} exists and is not a socket"),
            ));
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(fail(format!("reading {shown}"))(error)),
    }
    let listener = UnixListener::bind(socket).map_err(fail(format!("binding {shown}")))?;
    fs::set_permissions(socket, fs::Permissions::from_mode(0o660))
        .map_err(fail(format!("setting the mode of {shown}")))?;
    Ok(listener)
}

/// The run that the service works for, and the resolver configuration. Clones share both.
#[derive(Debug, Clone)]
pub struct Service {
    config: ResolverConfig,
    current: Arc<Mutex<Option<Run>>>,
}

/// The current run.
#[derive(Debug)]
struct Run {
    id: String,
    resolver: Arc<Resolver>,
    /// The open requests of the run. While there is one, no other run takes over.
    open: usize,
}

/// An open request of the current run. It counts until it is dropped, also by a dropped future.
struct Open(Service);

impl Drop for Open {
    fn drop(&mut self) {
        // The run of an open request is never replaced or forgotten, so this is still its count.
        if let Some(run) = self.0.current().as_mut() {
            run.open -= 1;
        }
    }
}

impl Service {
    /// A service with no run. All its queries, of every run and of none, keep [`QUERY_GAP`].
    pub fn new(config: ResolverConfig) -> Self {
        Service {
            config: config.with_pace(QUERY_GAP),
            current: Arc::default(),
        }
    }

    /// The current run. No holder of the lock waits for anything or leaves a half-made change, so
    /// the state stays good after a panic too.
    fn current(&self) -> MutexGuard<'_, Option<Run>> {
        self.current.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn resolver(&self) -> Arc<Resolver> {
        Arc::new(Resolver::new(self.config.clone()))
    }

    /// The resolver for a request. The request of a run is open until the caller drops the second
    /// value. The requests of one run share its cache and do not wait for each other. Another run
    /// than the current one takes over with an empty cache, or gets `None` while the current one has
    /// an open request. A request without a run keeps no cache.
    fn open(&self, run: Option<&str>) -> Option<(Arc<Resolver>, Option<Open>)> {
        let Some(id) = run else {
            return Some((self.resolver(), None));
        };
        let mut current = self.current();
        if current
            .as_ref()
            .is_some_and(|run| run.id != id && run.open > 0)
        {
            return None;
        }
        let run = match current.take() {
            Some(run) if run.id == id => run,
            _ => Run {
                id: id.to_owned(),
                resolver: self.resolver(),
                open: 0,
            },
        };
        let run = current.insert(run);
        run.open += 1;
        Some((run.resolver.clone(), Some(Open(self.clone()))))
    }

    /// Drops the cache of the run when it is the current one. Its open requests finish, and the run
    /// stays the current one until they end. They keep the zone cuts that they still find.
    fn end_run(&self, id: &str) {
        let mut current = self.current();
        match current.as_ref() {
            Some(run) if run.id == id && run.open > 0 => run.resolver.clear(),
            Some(run) if run.id == id => *current = None,
            _ => {}
        }
    }

    /// Runs a request. The request is no longer open when this returns.
    async fn answer(&self, request: Request) -> Response {
        let busy = || Response::refused(Refusal::Busy, Some("another run has an open request"));
        match request {
            Request::Resolve { run, name, types } => {
                let Some((resolver, _open)) = self.open(run.as_deref()) else {
                    return busy();
                };
                Response::Resolved(resolver.resolve(&name, &types).await)
            }
            Request::ProofDns { run, domain, token } => {
                let Some((resolver, _open)) = self.open(run.as_deref()) else {
                    return busy();
                };
                Response::Proof(proof::prove(&resolver, &domain, &token).await)
            }
            Request::EndRun { run } => {
                self.end_run(&run);
                Response::Ended
            }
        }
    }
}

/// Accepts connections and serves each in a task of its own. It never returns.
pub async fn serve(listener: UnixListener, service: Service) {
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        // The permit comes first, so a caller over the limit stays in the backlog.
        let permit = permits.clone().acquire_owned().await;
        match listener.accept().await {
            Ok((stream, _)) => {
                let service = service.clone();
                tokio::spawn(async move {
                    match connection(stream, &service).await {
                        // A caller that is gone is no trouble of the service.
                        Err(error)
                            if !matches!(
                                error.kind(),
                                ErrorKind::BrokenPipe | ErrorKind::ConnectionReset
                            ) =>
                        {
                            eprintln!("seawall-lookupd: serving a connection: {error}");
                        }
                        _ => {}
                    }
                    drop(permit);
                });
            }
            Err(error) => {
                eprintln!("seawall-lookupd: accepting a connection: {error}");
                sleep(ACCEPT_PAUSE).await;
            }
        }
    }
}

/// Reads one request, runs it and writes its response. A caller that closes, or sends more than its
/// line, before the response is ready ends the request and its queries.
async fn connection(mut stream: UnixStream, service: &Service) -> io::Result<()> {
    let (read, mut write) = stream.split();
    let mut reader = BufReader::new(read);
    let request = match timeout(LINE_TIME, read_line(&mut reader, MAX_REQUEST)).await {
        Ok(Ok(Line::Whole(line))) => parse_request(&line).map_err(|error| error.to_string()),
        Ok(Ok(Line::TooLong)) => Err("the request is over 64 KiB".to_owned()),
        Ok(Ok(Line::End | Line::Cut)) | Err(_) => return Ok(()),
        Ok(Err(error)) => return Err(error),
    };
    let response = match request {
        Ok(request) => tokio::select! {
            // First, so an `end_run` holds also when its caller closed at once.
            biased;
            response = service.answer(request) => response,
            _ = reader.fill_buf() => return Ok(()),
        },
        Err(detail) => Response::refused(Refusal::BadRequest, Some(&detail)),
    };
    let line = response
        .to_line()
        .or_else(|_| Response::refused(Refusal::Internal, None).to_line())
        .map_err(io::Error::other)?;
    let written = write_line(&mut write, line.as_bytes(), MAX_RESPONSE);
    timeout(LINE_TIME, written).await.unwrap_or(Ok(()))
}
