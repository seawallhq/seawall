//! The one SSH client of the gateway and the executor. It connects with a pinned host key and a
//! user from the caller, and runs commands on the session.
//!
//! `read` uses it for every call to a target. [`SshConnection::exec`] runs a command and returns
//! its output whole. [`SshConnection::exec_lines`] hands the output over line by line while the
//! command runs and keeps the input open, for a server that streams its results. No program uses
//! it yet.
//!
//! [`connect`] makes one attempt. [`SshError::Unreachable`] says whether the server closed the
//! connection before it showed a host key, so that a caller can decide to try again. It also says
//! whether nothing at all came back from the server.

use std::borrow::Cow;
use std::io::{self, ErrorKind};
use std::net::{IpAddr, SocketAddr};
use std::ops::ControlFlow;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use russh::client::{self, Handle};
use russh::keys::{PrivateKey, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate};
use russh::{ChannelMsg, ChannelReadHalf, ChannelWriteHalf, Disconnect, Preferred, kex};
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::Instant;

use crate::scope;

/// How long the closing of a channel after a run ended early, or the end of a session, may take,
/// so that a server that stops reading cannot hold a run whose output has arrived.
pub(crate) const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

/// The most messages that a run of [`SshConnection::exec`] or [`SshConnection::exec_lines`] still
/// takes from its channel when its time has passed. It is more than the 100 that the channel
/// buffers, and it ends the run when the server never stops sending.
const MAX_WAITING: usize = 128;

/// How long a run of [`SshConnection::exec_lines`] still takes those messages. On a runtime with
/// one thread, the session cannot read the socket while `on_line` runs, so it needs this time to
/// hand over what came in meanwhile.
const LATE_RESULT: Duration = Duration::from_millis(250);

/// The longest idle and total time of a run, about 30 years. An `Instant` cannot hold the end of a
/// time such as `Duration::MAX`.
const MAX_TIME: Duration = Duration::from_secs(30 * 365 * 24 * 60 * 60);

/// Where and how to connect.
pub struct SshConfig {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub key: Arc<PrivateKey>,
    /// The only host key that the client accepts.
    pub pinned: PublicKey,
    /// How long the name lookup, the TCP connect and the SSH handshake may take together. The
    /// sign-in is not part of it.
    pub connect_timeout: Duration,
    /// A session with no bytes for this long ends. It is also the only bound on a write that the
    /// server does not take.
    pub inactivity: Duration,
    /// The time between two keepalives, and how many may stay unanswered. A server that answers
    /// nothing is found after the interval times the number plus one. A number of 0 turns this
    /// detection off: the client then sends keepalives and never ends the session for a missing
    /// answer. With `None`, the client sends no keepalive. The answers count as bytes for
    /// `inactivity`.
    pub keepalive: Option<(Duration, usize)>,
}

/// The limits of one [`SshConnection::exec_lines`].
#[derive(Debug, Clone, Copy)]
pub struct LineLimits {
    /// The most bytes of a line, its line feed not counted.
    pub max_line: usize,
    /// The most bytes of stdout and stderr together, line feeds included.
    pub max_total: usize,
    /// How long the command may send no byte of output. `Duration::MAX` sets no limit.
    pub idle: Duration,
    /// How long the whole run may take, the opening of the channel included. `Duration::MAX` sets
    /// no limit.
    pub total: Duration,
}

/// Why a connection or a run of [`SshConnection::exec_lines`] failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshError {
    /// No connection within the timeout, a refused or lost connection, or a sign-in that broke
    /// off. `closed_early` is true when the server refused, reset or closed the connection before
    /// it showed a host key, as sshd does while it reloads. `no_answer` is true only with a proof
    /// that nothing came back from the server ([`no_answer`]).
    Unreachable {
        detail: String,
        closed_early: bool,
        no_answer: bool,
    },
    /// The server offered another host key than the pinned one. The client did not sign in.
    HostKeyMismatch { offered: String },
    /// The server refused the user or the key.
    AuthRefused,
    /// The idle or the total time of a run passed.
    Timeout,
    /// The output of a run went over `max_total`.
    OutputTooLarge,
    /// A line of a run went over `max_line`.
    LineTooLong,
    /// The session or the channel ended with no exit status.
    Closed,
    /// The server refused the channel or the command, or the output ended inside a line.
    Protocol(String),
}

impl SshError {
    /// The reason in one word.
    pub fn reason(&self) -> &'static str {
        match self {
            SshError::Unreachable { .. } => "unreachable",
            SshError::HostKeyMismatch { .. } => "host_key_mismatch",
            SshError::AuthRefused => "auth_refused",
            SshError::Timeout => "timeout",
            SshError::OutputTooLarge => "output_too_large",
            SshError::LineTooLong => "line_too_long",
            SshError::Closed => "closed",
            SshError::Protocol(_) => "protocol",
        }
    }
}

/// The key exchanges that the client offers, best first. They are those that russh offers by
/// default, with the three NIST ECDH exchanges after Curve25519: a server whose list holds only
/// FIPS-approved key exchanges, which the check `ssh-kex-fips` asks for, has no Curve25519. The
/// default of russh leaves the three out, also with its feature `kex-ecdh`. The last four names
/// stand for protocol extensions, the strict key exchange among them, and must stay.
const KEX_ORDER: &[kex::Name] = &[
    kex::CURVE25519,
    kex::CURVE25519_PRE_RFC_8731,
    kex::ECDH_SHA2_NISTP256,
    kex::ECDH_SHA2_NISTP384,
    kex::ECDH_SHA2_NISTP521,
    kex::EXTENSION_SUPPORT_AS_CLIENT,
    kex::EXTENSION_SUPPORT_AS_SERVER,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
];

/// The algorithms that the gateway and the executor offer a target.
fn preferred() -> Preferred {
    Preferred {
        kex: Cow::Borrowed(KEX_ORDER),
        ..Preferred::DEFAULT
    }
}

/// The session config of every SSH client of the gateway and the executor. A session with no
/// bytes for `inactivity` ends. `keepalive` is the field of [`SshConfig`]. `nodelay` sets
/// TCP_NODELAY: a call sends several small messages, and without the option the system holds each
/// one until the server confirms the one before.
pub(crate) fn session_config(
    inactivity: Duration,
    keepalive: Option<(Duration, usize)>,
) -> Arc<client::Config> {
    let mut config = client::Config {
        preferred: preferred(),
        inactivity_timeout: Some(inactivity),
        nodelay: true,
        ..Default::default()
    };
    if let Some((interval, max)) = keepalive {
        config.keepalive_interval = Some(interval);
        config.keepalive_max = max;
    }
    Arc::new(config)
}

/// The SSH client handler: it accepts only the pinned host key, and keeps the fingerprint of
/// any other key that the server offers.
pub(crate) struct Pin {
    pinned: PublicKey,
    offered: Arc<Mutex<Option<String>>>,
    /// Whether the server showed a host key, the pinned one included.
    seen: Arc<AtomicBool>,
}

impl client::Handler for Pin {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        self.seen.store(true, Ordering::SeqCst);
        let fingerprint = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                if scope::same_key(&self.pinned, key) {
                    return Ok(true);
                }
                scope::fingerprint(key)
            }
            // The client sends no certificate types, so this arm fails closed and never runs.
            PublicKeyOrCertificate::Certificate(cert) => cert
                .public_key()
                .fingerprint(russh::keys::HashAlg::Sha256)
                .to_string(),
        };
        *self.offered.lock().unwrap_or_else(PoisonError::into_inner) = Some(fingerprint);
        Ok(false)
    }
}

/// Waits for the end of a close, for at most `CLOSE_TIMEOUT`, and drops its result. An error of a
/// close does not matter.
async fn close_in_time<F: Future>(close: F) {
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, close).await;
}

/// The exit status and the output of one command.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Output {
    /// `None` when the channel closed with no exit status.
    pub exit: Option<u32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// What [`SshConnection::exec`] gives: the exit status and the output, whether the end
/// instant came before the channel closed, and whether the channel opened. A run that timed out
/// holds the stdout and the stderr that arrived before its end. A run whose channel never opened
/// sent no command.
pub struct Ran {
    pub output: Output,
    pub timed_out: bool,
    pub opened: bool,
}

/// Why [`SshConnection::exec`] gave no [`Ran`].
pub enum RunFail {
    /// Opening the channel or sending the command failed, or the server refused the command, so
    /// the command did not start.
    NotStarted(String),
    /// The command started, and its stdout or its stderr went over this limit.
    TooLong(usize),
}

/// Whether a failed connect can be tried again: the server refused, reset or closed the
/// connection before it showed a host key, as sshd does while it reloads.
fn closed_early(error: &russh::Error, key_seen: bool) -> bool {
    let closed = match error {
        russh::Error::Disconnect => true,
        russh::Error::IO(e) => matches!(
            e.kind(),
            ErrorKind::ConnectionRefused
                | ErrorKind::ConnectionReset
                | ErrorKind::ConnectionAborted
                | ErrorKind::BrokenPipe
                | ErrorKind::UnexpectedEof
        ),
        _ => false,
    };
    closed && !key_seen
}

/// A connect that ran out of time proves that the server is silent only when it had this much time. It
/// is enough for a second try of the system and a slow answer. A slow name lookup or a name with many
/// addresses can leave less.
const SILENT_AFTER: Duration = Duration::from_secs(3);

/// An ICMP or ICMPv6 message that ended a connect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Icmp {
    kind: u8,
    code: u8,
    sender: IpAddr,
}

/// What the connect to one address of a server gave, when it did not open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tried {
    /// The connect used up its share of the time, which was this long.
    TimedOut(Duration),
    /// The system ended it with this error. The message is the one that the system kept for it.
    Failed(ErrorKind, Option<Icmp>),
}

/// Whether nothing at all came back from the server: every address was tried, and each connect timed
/// out after [`SILENT_AFTER`] or more, or ended with the message "host unreachable" of another machine.
/// That message is the failed neighbour lookup of this machine or the answer of a router. The error
/// `HostUnreachable` alone is no proof, because a firewall on a server that is on gives the same error.
fn no_answer(addresses: &[SocketAddr], tried: &[Tried]) -> bool {
    let silent = |(address, tried): (&SocketAddr, &Tried)| match tried {
        Tried::TimedOut(share) => *share >= SILENT_AFTER,
        Tried::Failed(ErrorKind::TimedOut, _) => true,
        Tried::Failed(ErrorKind::HostUnreachable, Some(icmp)) => {
            // "Host unreachable" of ICMP, and "address unreachable" of ICMPv6.
            let wanted = if address.is_ipv4() { (3, 1) } else { (1, 3) };
            (icmp.kind, icmp.code) == wanted && icmp.sender != address.ip()
        }
        Tried::Failed(..) => false,
    };
    !addresses.is_empty()
        && tried.len() == addresses.len()
        && addresses.iter().zip(tried).all(silent)
}

/// Why no address of a server opened. `error` is the one of the last address, or `None` when the time
/// ran out.
struct NotOpen {
    error: Option<io::Error>,
    no_answer: bool,
}

/// Connects to the first address that opens, until `end`. Each address gets the same share of the time
/// that is left, so an address that stays silent leaves time for the next one.
async fn first_open<S>(
    addresses: &[SocketAddr],
    end: Instant,
    connect: impl AsyncFn(SocketAddr) -> Result<S, (io::Error, Option<Icmp>)>,
) -> Result<S, NotOpen> {
    let mut tried = Vec::with_capacity(addresses.len());
    let mut last = None;
    for (address, waiting) in addresses.iter().zip((1..=addresses.len() as u32).rev()) {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            last = None;
            break;
        }
        let share = left / waiting;
        match tokio::time::timeout(share, connect(*address)).await {
            Ok(Ok(opened)) => return Ok(opened),
            Ok(Err((error, icmp))) => {
                tried.push(Tried::Failed(error.kind(), icmp));
                last = Some(error);
            }
            Err(_) => {
                tried.push(Tried::TimedOut(share));
                last = None;
            }
        }
    }
    Err(NotOpen {
        error: last,
        no_answer: no_answer(addresses, &tried),
    })
}

/// The ICMP messages that the system keeps for a socket. Only Linux has this queue, so on another
/// system there is never a message, and [`no_answer`] then takes only a timeout as a proof.
#[cfg(target_os = "linux")]
mod icmp {
    use std::io::IoSliceMut;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::os::fd::{AsFd, AsRawFd, OwnedFd};

    use nix::sys::socket::sockopt::{Ipv4RecvErr, Ipv6RecvErr};
    use nix::sys::socket::{ControlMessageOwned, MsgFlags, recvmsg, setsockopt};

    use super::Icmp;

    /// Turns the queue of a socket to this address on or off.
    fn set(socket: &impl AsFd, address: SocketAddr, on: bool) -> nix::Result<()> {
        if address.is_ipv4() {
            setsockopt(socket, Ipv4RecvErr, &on)
        } else {
            setsockopt(socket, Ipv6RecvErr, &on)
        }
    }

    /// The queue of one socket. It has a descriptor of its own, because a connect that failed has
    /// closed the one of the socket.
    pub struct Queue(OwnedFd);

    impl Queue {
        /// The queue of a socket that is not connected yet. Without one, the connect goes on and only
        /// lacks the proof.
        pub fn of(socket: &impl AsFd, address: SocketAddr) -> Option<Queue> {
            let queue = Queue(socket.as_fd().try_clone_to_owned().ok()?);
            set(&queue.0, address, true).ok()?;
            Some(queue)
        }

        /// Turns the queue off. With it, a passing ICMP message would end an open session.
        pub fn close(self, address: SocketAddr) {
            let _ = set(&self.0, address, false);
        }

        /// The first message, when there is one. It does not wait.
        pub fn message(&self) -> Option<Icmp> {
            let mut data = [0; 1];
            let mut data = [IoSliceMut::new(&mut data)];
            // More than the error and the longest address of its sender.
            let mut control = nix::cmsg_space!([u8; 128]);
            let flags = MsgFlags::MSG_ERRQUEUE | MsgFlags::MSG_DONTWAIT;
            let got =
                recvmsg::<()>(self.0.as_raw_fd(), &mut data, Some(&mut control), flags).ok()?;
            got.cmsgs().ok()?.find_map(|message| match message {
                ControlMessageOwned::Ipv4RecvErr(error, Some(sender)) => Some(Icmp {
                    kind: error.ee_type,
                    code: error.ee_code,
                    sender: IpAddr::V4(Ipv4Addr::from(u32::from_be(sender.sin_addr.s_addr))),
                }),
                ControlMessageOwned::Ipv6RecvErr(error, Some(sender)) => Some(Icmp {
                    kind: error.ee_type,
                    code: error.ee_code,
                    sender: IpAddr::V6(Ipv6Addr::from(sender.sin6_addr.s6_addr)),
                }),
                _ => None,
            })
        }
    }
}

/// The TCP connect to one address, with the options of russh's own connect.
async fn connect_tcp(address: SocketAddr) -> Result<TcpStream, (io::Error, Option<Icmp>)> {
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()
    } else {
        TcpSocket::new_v6()
    }
    .map_err(|e| (e, None))?;
    #[cfg(target_os = "linux")]
    let queue = icmp::Queue::of(&socket, address);
    let connected = socket.connect(address).await;
    #[cfg(target_os = "linux")]
    let message = match (&connected, queue) {
        (Ok(_), Some(queue)) => {
            queue.close(address);
            None
        }
        (Err(e), Some(queue)) if e.kind() == ErrorKind::HostUnreachable => queue.message(),
        _ => None,
    };
    #[cfg(not(target_os = "linux"))]
    let message = None;
    let stream = connected.map_err(|e| (e, message))?;
    // Without the option, the session is only slower.
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// The name lookup and the TCP connect of [`open`], until `end`.
async fn open_tcp(cfg: &SshConfig, end: Instant) -> Result<TcpStream, NotOpen> {
    let lookup = tokio::net::lookup_host((cfg.host.as_str(), cfg.port));
    let not_found = |error| NotOpen {
        error,
        no_answer: false,
    };
    let addresses: Vec<SocketAddr> = match tokio::time::timeout_at(end, lookup).await {
        Ok(Ok(found)) => found.collect(),
        Ok(Err(e)) => return Err(not_found(Some(e))),
        Err(_) => return Err(not_found(None)),
    };
    if addresses.is_empty() {
        let none = io::Error::other("the name has no address");
        return Err(not_found(Some(none)));
    }
    first_open(&addresses, end, connect_tcp).await
}

/// Connects, accepts only the pinned host key and signs in. It makes one attempt.
///
/// `connect_timeout` does not cover the sign-in. A server that stays silent then is only cut off
/// by `inactivity`, so a caller that needs a shorter bound runs this under its own limit.
pub async fn connect(cfg: &SshConfig) -> Result<SshConnection, SshError> {
    let handle = open(cfg).await?;
    sign_in(cfg, handle).await
}

/// The first step of [`connect`]: the TCP connect and the SSH handshake, with the check of the host
/// key. Only this step gives an error with `closed_early` or `no_answer` true. A server whose port
/// opened has answered, so a handshake that fails never gives `no_answer`.
pub(crate) async fn open(cfg: &SshConfig) -> Result<Handle<Pin>, SshError> {
    let timed_out = |no_answer| SshError::Unreachable {
        detail: format!(
            "no connection within {} seconds",
            cfg.connect_timeout.as_secs()
        ),
        closed_early: false,
        no_answer,
    };
    let failed = |error: russh::Error, key_seen, no_answer| SshError::Unreachable {
        closed_early: closed_early(&error, key_seen),
        detail: format!("connecting: {error}"),
        no_answer,
    };
    let end = end_of(cfg.connect_timeout);
    let stream = match open_tcp(cfg, end).await {
        Ok(stream) => stream,
        Err(NotOpen { error, no_answer }) => {
            return Err(match error {
                Some(e) => failed(russh::Error::IO(e), false, no_answer),
                None => timed_out(no_answer),
            });
        }
    };
    let offered = Arc::new(Mutex::new(None));
    let seen = Arc::new(AtomicBool::new(false));
    let handler = Pin {
        pinned: cfg.pinned.clone(),
        offered: Arc::clone(&offered),
        seen: Arc::clone(&seen),
    };
    let config = session_config(cfg.inactivity, cfg.keepalive);
    let handshake = client::connect_stream(config, stream, handler);
    let connected = tokio::time::timeout_at(end, handshake).await;
    let mismatch = offered
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    if let Some(offered) = mismatch {
        return Err(SshError::HostKeyMismatch { offered });
    }
    match connected {
        Ok(Ok(handle)) => Ok(handle),
        Ok(Err(e)) => Err(failed(e, seen.load(Ordering::SeqCst), false)),
        Err(_) => Err(timed_out(false)),
    }
}

/// The second step of [`connect`]: the sign-in. When it fails, the session is closed.
pub(crate) async fn sign_in(
    cfg: &SshConfig,
    mut handle: Handle<Pin>,
) -> Result<SshConnection, SshError> {
    let key = PrivateKeyWithHashAlg::new(Arc::clone(&cfg.key), None);
    let signed_in = match handle.authenticate_publickey(cfg.user.as_str(), key).await {
        Ok(auth) if auth.success() => Ok(()),
        Ok(_) => Err(SshError::AuthRefused),
        Err(e) => Err(SshError::Unreachable {
            detail: format!("signing in as {}: {e}", cfg.user),
            closed_early: false,
            no_answer: false,
        }),
    };
    let connection = SshConnection { handle };
    match signed_in {
        Ok(()) => Ok(connection),
        Err(e) => {
            connection.close().await;
            Err(e)
        }
    }
}

/// A signed-in SSH session, whose host key matched the pin.
pub struct SshConnection {
    handle: Handle<Pin>,
}

impl SshConnection {
    /// Runs one command, with a limit on the bytes of stdout and of stderr, until `end`. The bytes
    /// of `stdin` go to the command's standard input, and the end of input follows them. With
    /// `None`, the end of input follows the command at once. The input is written while the output
    /// is read, so a command can answer before it has read all of its input. The end instant bounds
    /// the whole run, the opening of the channel and the start of the command included. On the end
    /// instant, the run closes the channel and returns the output received so far, marked as timed
    /// out, unless the exit status has arrived already. A channel that closes with no exit status
    /// after the end instant has passed is timed out too. Each close of the channel after an early
    /// end takes at most `CLOSE_TIMEOUT`. A channel open that gets no answer before `end` is timed
    /// out and not opened.
    pub async fn exec(
        &mut self,
        command: &str,
        stdin: Option<&[u8]>,
        stdout_limit: usize,
        stderr_limit: usize,
        end: Instant,
    ) -> Result<Ran, RunFail> {
        let (result, channel) = self
            .run(command, stdin, stdout_limit, stderr_limit, end)
            .await;
        if let Some((reader, writer)) = channel {
            end_channel(reader, &writer).await;
        }
        result
    }

    /// Runs the last command of a session, as [`SshConnection::exec`] does with no `stdin`, but
    /// without its own close of the channel after an early end. The caller ends the session next,
    /// which closes the channel too. A server that sends the exit status and leaves the channel
    /// open still holds the result, until `end` at the latest.
    pub(crate) async fn exec_last(
        &mut self,
        command: &str,
        stdout_limit: usize,
        stderr_limit: usize,
        end: Instant,
    ) -> Result<Ran, RunFail> {
        // The channel is dropped here: a full buffer that nobody reads would hold the session.
        self.run(command, None, stdout_limit, stderr_limit, end)
            .await
            .0
    }

    /// The run of [`SshConnection::exec`] without the close of its channel, and the channel when it
    /// opened.
    async fn run(
        &mut self,
        command: &str,
        stdin: Option<&[u8]>,
        stdout_limit: usize,
        stderr_limit: usize,
        end: Instant,
    ) -> (Result<Ran, RunFail>, Option<SplitChannel>) {
        // A target that never confirms the channel or the command would hold the run until the
        // session ends, so the end instant bounds both.
        let opening = tokio::time::timeout_at(end, self.handle.channel_open_session()).await;
        let channel = match opening {
            Ok(Ok(channel)) => channel,
            Ok(Err(e)) => {
                let failed = RunFail::NotStarted(format!("opening a channel: {e}"));
                return (Err(failed), None);
            }
            Err(_) => {
                let ran = Ran {
                    output: Output::default(),
                    timed_out: true,
                    opened: false,
                };
                return (Ok(ran), None);
            }
        };
        let (mut reader, writer) = channel.split();
        let result = async {
            match tokio::time::timeout_at(end, writer.exec(true, command)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    return Err(RunFail::NotStarted(format!("starting the command: {e}")));
                }
                Err(_) => {
                    return Ok(Ran {
                        output: Output::default(),
                        timed_out: true,
                        opened: true,
                    });
                }
            }
            read_output(&mut reader, &writer, stdin, stdout_limit, stderr_limit, end).await
        }
        .await;
        (result, Some((reader, writer)))
    }

    /// Runs one command and hands each line of its stdout to `on_line` when it arrives, without
    /// its line feed. It returns the exit status, or `None` when `on_line` ended the run with
    /// `Break`.
    ///
    /// The bytes of `stdin` go to the command while its output is read, and the input then stays
    /// open: the command sees its end only when the channel or the session ends. The bytes of
    /// stderr count toward `max_total` and are dropped. The idle time starts when the command is
    /// sent, and again after each output and the calls of `on_line` for it. An exit status that
    /// arrived before a time ran out is the result, also when the server keeps the channel open.
    /// That holds too when `on_line` was still busy at that moment: for at most `LATE_RESULT` more,
    /// the run then takes the output, the exit status and the end of the channel that came in
    /// meanwhile, up to `MAX_WAITING` messages. When they hold no result, their lines are not
    /// handed over.
    ///
    /// Every early end of a command closes the channel, within `CLOSE_TIMEOUT`, and the session
    /// stays usable. When `total` passes before the server confirms the channel, no command runs
    /// and nothing closes the channel: a late confirmation leaves it open at the server until the
    /// session ends, so the caller then ends the session. A dropped call sends nothing, so the
    /// command goes on until the caller ends the session with [`SshConnection::close`] or drops
    /// the connection.
    ///
    /// A session that waits in a blocked write to the socket does not read either. A server that
    /// does the same at that moment can stall the run. The idle or the total time then ends the
    /// run, but the close can be lost, so the caller then ends the session too.
    pub async fn exec_lines(
        &mut self,
        command: &str,
        stdin: &[u8],
        limits: LineLimits,
        on_line: impl FnMut(&[u8]) -> ControlFlow<()>,
    ) -> Result<Option<u32>, SshError> {
        let end = end_of(limits.total);
        let opening = tokio::time::timeout_at(end, self.handle.channel_open_session()).await;
        let channel = opening
            .map_err(|_| SshError::Timeout)?
            .map_err(|e| lost_or_refused("opening a channel", &e))?;
        let (mut reader, writer) = channel.split();
        let result = async {
            tokio::time::timeout_at(end, writer.exec(true, command))
                .await
                .map_err(|_| SshError::Timeout)?
                .map_err(|e| lost_or_refused("starting the command", &e))?;
            read_lines(&mut reader, &writer, stdin, limits, end, on_line).await
        }
        .await;
        end_channel(reader, &writer).await;
        result
    }

    /// Ends the session, within `CLOSE_TIMEOUT`: a server that stops reading can block the
    /// message. An error does not matter here, so it is dropped, and dropping the handle ends the
    /// session too.
    pub async fn close(self) {
        close_in_time(self.handle.disconnect(Disconnect::ByApplication, "", "en")).await;
    }
}

/// The two halves of an open channel.
type SplitChannel = (ChannelReadHalf, ChannelWriteHalf<client::Msg>);

/// The error of a channel open or a command that was not sent: `Closed` for a session that had
/// ended, else `Protocol`.
fn lost_or_refused(step: &str, error: &russh::Error) -> SshError {
    match error {
        russh::Error::SendError | russh::Error::Disconnect => SshError::Closed,
        e => SshError::Protocol(format!("{step}: {e}")),
    }
}

/// The end of a time that starts now.
fn end_of(time: Duration) -> Instant {
    Instant::now() + time.min(MAX_TIME)
}

/// Closes the channel of a run that is over, within `CLOSE_TIMEOUT`. It does nothing when the
/// server has closed the channel already.
///
/// The session waits while the buffer of an unread channel is full, and then it does not take the
/// close either. Without a reader, it drops the rest of the output. The write of the input must
/// have ended before, because the close waits behind it.
async fn end_channel(reader: ChannelReadHalf, writer: &ChannelWriteHalf<client::Msg>) {
    drop(reader);
    close_in_time(writer.close()).await;
}

/// The next message of the channel, or `None` at its end. The input is written meanwhile, because a
/// server can wait for the client to read before it takes more input. `writing` says whether the
/// input still has bytes to write.
async fn next_message(
    reader: &mut ChannelReadHalf,
    input: &mut (impl Future<Output = ()> + Unpin),
    writing: &mut bool,
) -> Option<ChannelMsg> {
    loop {
        tokio::select! {
            msg = reader.wait() => return msg,
            () = &mut *input, if *writing => *writing = false,
        }
    }
}

/// The run of [`SshConnection::exec`] after its command was sent, until `end`. After `end`, it still
/// takes the messages that wait already, at most `MAX_WAITING`, because an exit status that arrived
/// in time can be behind them.
async fn read_output(
    reader: &mut ChannelReadHalf,
    writer: &ChannelWriteHalf<client::Msg>,
    stdin: Option<&[u8]>,
    stdout_limit: usize,
    stderr_limit: usize,
    end: Instant,
) -> Result<Ran, RunFail> {
    // A command that ended at once can have closed the channel already, and then the input and the
    // end of input have no reader. The messages of the channel tell what happened.
    let mut input = pin!(async {
        if let Some(stdin) = stdin {
            let _ = writer.data(stdin).await;
        }
        let _ = writer.eof().await;
    });
    let mut writing = true;
    let mut output = Output::default();
    let mut late = 0;
    loop {
        // Messages that never stop are always ready, so the timeout alone may not end the run.
        if Instant::now() >= end {
            if late == MAX_WAITING {
                break;
            }
            late += 1;
        }
        let next = next_message(reader, &mut input, &mut writing);
        // The channel ends, or the end instant comes.
        let Ok(Some(msg)) = tokio::time::timeout_at(end, next).await else {
            break;
        };
        let (buf, data, limit) = match msg {
            ChannelMsg::Data { ref data } => (&mut output.stdout, data, stdout_limit),
            ChannelMsg::ExtendedData { ref data, ext: 1 } => {
                (&mut output.stderr, data, stderr_limit)
            }
            ChannelMsg::ExitStatus { exit_status } => {
                output.exit = Some(exit_status);
                continue;
            }
            ChannelMsg::Failure => {
                return Err(RunFail::NotStarted(
                    "starting the command: the server refused it".into(),
                ));
            }
            _ => continue,
        };
        if buf.len() + data.len() > limit {
            return Err(RunFail::TooLong(limit));
        }
        buf.extend_from_slice(data);
    }
    // An exit status that arrived before the end instant is the command's result.
    let timed_out = output.exit.is_none() && Instant::now() >= end;
    Ok(Ran {
        output,
        timed_out,
        opened: true,
    })
}

/// The run of [`SshConnection::exec_lines`] after its command was sent, until `end`.
async fn read_lines(
    reader: &mut ChannelReadHalf,
    writer: &ChannelWriteHalf<client::Msg>,
    stdin: &[u8],
    limits: LineLimits,
    end: Instant,
    mut on_line: impl FnMut(&[u8]) -> ControlFlow<()>,
) -> Result<Option<u32>, SshError> {
    // An error of the write alone does not end the run: the channel then ends and gives the result.
    let mut input = pin!(async {
        let _ = writer.data(stdin).await;
    });
    let mut writing = true;
    let mut lines = Lines::new(limits);
    let mut idle_end = end_of(limits.idle);
    loop {
        // Output that never stops is always ready, so the timeout alone would not end the run.
        if Instant::now() >= end {
            return lines.late_result(reader, &mut on_line).await;
        }
        let next = next_message(reader, &mut input, &mut writing);
        let msg = match tokio::time::timeout_at(idle_end.min(end), next).await {
            Err(_) => return lines.late_result(reader, &mut on_line).await,
            Ok(None) => return lines.result(SshError::Closed),
            Ok(Some(msg)) => msg,
        };
        match lines.message(msg, &mut on_line)? {
            Taken::Break => return Ok(None),
            Taken::Output => idle_end = end_of(limits.idle),
            Taken::Other => {}
        }
    }
}

/// The messages that the channel gives within `LATE_RESULT`, at most `MAX_WAITING`, and whether
/// the channel ended after them.
async fn waiting(reader: &mut ChannelReadHalf) -> (Vec<ChannelMsg>, bool) {
    let end = Instant::now() + LATE_RESULT;
    let mut messages = Vec::new();
    while messages.len() < MAX_WAITING {
        match tokio::time::timeout_at(end, reader.wait()).await {
            Ok(Some(msg)) => messages.push(msg),
            Ok(None) => return (messages, true),
            Err(_) => break,
        }
    }
    (messages, false)
}

/// What a message of the channel was.
enum Taken {
    /// Output, and `on_line` ended the run.
    Break,
    /// At least one byte of output.
    Output,
    Other,
}

/// The lines of a run, the count of its output and its exit status.
struct Lines {
    limits: LineLimits,
    /// The start of the line whose line feed has not come yet.
    line: Vec<u8>,
    /// The bytes of stdout and stderr so far.
    total: usize,
    exit: Option<u32>,
}

impl Lines {
    fn new(limits: LineLimits) -> Lines {
        Lines {
            limits,
            line: Vec::new(),
            total: 0,
            exit: None,
        }
    }

    /// Takes one message of the channel.
    fn message(
        &mut self,
        msg: ChannelMsg,
        on_line: &mut impl FnMut(&[u8]) -> ControlFlow<()>,
    ) -> Result<Taken, SshError> {
        let bytes = match msg {
            ChannelMsg::Failure => {
                return Err(SshError::Protocol("the server refused the command".into()));
            }
            ChannelMsg::ExitStatus { exit_status } => {
                self.exit = Some(exit_status);
                0
            }
            ChannelMsg::Data { data } => {
                if self.stdout(&data, on_line)?.is_break() {
                    return Ok(Taken::Break);
                }
                data.len()
            }
            ChannelMsg::ExtendedData { data, .. } => {
                self.count(data.len())?;
                data.len()
            }
            _ => 0,
        };
        Ok(if bytes > 0 {
            Taken::Output
        } else {
            Taken::Other
        })
    }

    /// The result of a run whose time has passed. `on_line` can have used up the time while the
    /// end of the run came in, so the messages that wait are read first. Without an end among
    /// them, they are dropped, so that no more lines hold the caller.
    async fn late_result(
        &mut self,
        reader: &mut ChannelReadHalf,
        on_line: &mut impl FnMut(&[u8]) -> ControlFlow<()>,
    ) -> Result<Option<u32>, SshError> {
        let (messages, ended) = waiting(reader).await;
        let decides =
            |msg: &ChannelMsg| matches!(msg, ChannelMsg::ExitStatus { .. } | ChannelMsg::Failure);
        if self.exit.is_none() && !ended && !messages.iter().any(decides) {
            return Err(SshError::Timeout);
        }
        for msg in messages {
            if let Taken::Break = self.message(msg, on_line)? {
                return Ok(None);
            }
        }
        self.result(SshError::Closed)
    }

    /// Counts bytes of output. Over `max_total`, it is an error.
    fn count(&mut self, bytes: usize) -> Result<(), SshError> {
        if bytes > self.limits.max_total - self.total {
            return Err(SshError::OutputTooLarge);
        }
        self.total += bytes;
        Ok(())
    }

    /// Takes bytes of stdout and hands over each line that they end. The bytes up to `max_total`
    /// go first, so the result does not depend on how the server cuts its packets.
    fn stdout(
        &mut self,
        data: &[u8],
        on_line: &mut impl FnMut(&[u8]) -> ControlFlow<()>,
    ) -> Result<ControlFlow<()>, SshError> {
        let left = self.limits.max_total - self.total;
        let mut rest = &data[..data.len().min(left)];
        while !rest.is_empty() {
            let feed = rest.iter().position(|&byte| byte == b'\n');
            let part = &rest[..feed.unwrap_or(rest.len())];
            if part.len() > self.limits.max_line - self.line.len() {
                return Err(SshError::LineTooLong);
            }
            self.line.extend_from_slice(part);
            let Some(feed) = feed else { break };
            let flow = on_line(&self.line);
            self.line.clear();
            if flow.is_break() {
                return Ok(ControlFlow::Break(()));
            }
            rest = &rest[feed + 1..];
        }
        self.count(data.len())?;
        Ok(ControlFlow::Continue(()))
    }

    /// The result of a run whose output is over: the exit status, or `missing` when none arrived.
    /// An exit status after a line that was cut is an error.
    fn result(&self, missing: SshError) -> Result<Option<u32>, SshError> {
        match self.exit {
            None => Err(missing),
            Some(_) if !self.line.is_empty() => {
                Err(SshError::Protocol("the output ended inside a line".into()))
            }
            Some(status) => Ok(Some(status)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_connection_that_closes_before_the_host_key_is_tried_again() {
        let io = |kind: ErrorKind| russh::Error::IO(kind.into());
        for error in [
            io(ErrorKind::ConnectionRefused),
            io(ErrorKind::ConnectionReset),
            io(ErrorKind::ConnectionAborted),
            io(ErrorKind::BrokenPipe),
            io(ErrorKind::UnexpectedEof),
            russh::Error::Disconnect,
        ] {
            assert!(closed_early(&error, false), "{error:?}");
            assert!(!closed_early(&error, true), "{error:?}");
        }
        // A failed name lookup has the kind `Uncategorized`, which has no public name.
        let lookup = std::net::ToSocketAddrs::to_socket_addrs(&("", 22)).unwrap_err();
        for error in [
            io(ErrorKind::TimedOut),
            russh::Error::IO(lookup),
            russh::Error::PacketSize(1),
            russh::Error::UnknownKey,
        ] {
            assert!(!closed_early(&error, false), "{error:?}");
        }
    }

    #[test]
    fn only_a_server_that_sent_nothing_back_gave_no_answer() {
        use ErrorKind::{ConnectionRefused, HostUnreachable, NetworkUnreachable, PermissionDenied};
        let server: SocketAddr = "192.0.2.7:22".parse().unwrap();
        let server6: SocketAddr = "[2001:db8::7]:22".parse().unwrap();
        let from = |kind, code, sender: &str| {
            let sender = sender.parse().unwrap();
            Tried::Failed(HostUnreachable, Some(Icmp { kind, code, sender }))
        };
        let failed = |kind| Tried::Failed(kind, None);
        let silent = Tried::TimedOut(SILENT_AFTER);
        let rows: &[(&[SocketAddr], &[Tried], bool)] = &[
            (&[server], &[silent], true),
            (&[server], &[failed(ErrorKind::TimedOut)], true),
            // This machine or a router found no such host.
            (&[server], &[from(3, 1, "192.0.2.1")], true),
            (&[server6], &[from(1, 3, "2001:db8::1")], true),
            // The firewall of the server rejects with the same code, or with another one.
            (&[server], &[from(3, 1, "192.0.2.7")], false),
            (&[server6], &[from(1, 3, "2001:db8::7")], false),
            (&[server], &[from(3, 10, "192.0.2.1")], false),
            (&[server], &[from(3, 13, "192.0.2.1")], false),
            // The codes of the other protocol mean something else.
            (&[server], &[from(1, 3, "192.0.2.1")], false),
            (&[server], &[failed(HostUnreachable)], false),
            (&[server], &[failed(ConnectionRefused)], false),
            (&[server], &[failed(NetworkUnreachable)], false),
            (&[server], &[failed(PermissionDenied)], false),
            // Each address must be tried, and each must be silent.
            (&[server, server6], &[silent, silent], true),
            (
                &[server, server6],
                &[silent, failed(ConnectionRefused)],
                false,
            ),
            (&[server, server6], &[silent], false),
            (&[], &[], false),
        ];
        for (addresses, tried, expected) in rows {
            assert_eq!(no_answer(addresses, tried), *expected, "{tried:?}");
        }
    }

    #[test]
    fn a_silent_address_leaves_time_for_the_next_one() {
        let addresses: Vec<SocketAddr> = ["192.0.2.7:22", "192.0.2.8:22"]
            .map(|a| a.parse().unwrap())
            .into();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        let limit = Duration::from_secs(10);
        // No socket is involved, so the paused clock of tokio jumps to each limit by itself.
        runtime.block_on(async {
            let second = async |address| {
                if address == addresses[0] {
                    std::future::pending::<()>().await;
                }
                Ok(address)
            };
            let opened = first_open(&addresses, end_of(limit), second).await;
            assert_eq!(opened.ok(), Some(addresses[1]));
            let start = Instant::now();
            let silent = async |_| std::future::pending::<Result<(), _>>().await;
            let failed = first_open(&addresses, end_of(limit), silent).await;
            let failed = failed.err().unwrap();
            assert!(failed.no_answer && failed.error.is_none());
            assert_eq!(start.elapsed(), limit);
            // A slow name lookup left only a moment, in which a server that is on cannot answer.
            let failed = first_open(&addresses[..1], end_of(limit / 200), silent).await;
            assert!(!failed.err().unwrap().no_answer);
            // The time was enough for one address, but not for two.
            let failed = first_open(&addresses, end_of(limit / 2), silent).await;
            assert!(!failed.err().unwrap().no_answer);
        });
    }

    /// Fault: a passing ICMP message ends an open session, because the option stays on after the connect.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_open_connection_keeps_no_icmp_messages() {
        use nix::sys::socket::{getsockopt, sockopt};
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let opened = connect_tcp(listener.local_addr().unwrap()).await;
            let stream = opened.map_err(|(error, _)| error).unwrap();
            assert_eq!(getsockopt(&stream, sockopt::Ipv4RecvErr), Ok(false));
        });
    }

    /// A russh update that changes its default list fails here, so that the change is seen.
    #[test]
    fn the_key_exchanges_are_the_default_and_the_nist_curves() {
        let mut expected = Preferred::DEFAULT.kex.to_vec();
        let after = expected
            .iter()
            .position(|k| *k == kex::CURVE25519_PRE_RFC_8731)
            .unwrap();
        expected.splice(
            after + 1..after + 1,
            [
                kex::ECDH_SHA2_NISTP256,
                kex::ECDH_SHA2_NISTP384,
                kex::ECDH_SHA2_NISTP521,
            ],
        );
        assert_eq!(preferred().kex.to_vec(), expected);
        assert_eq!(expected[0], kex::CURVE25519);
    }

    #[test]
    fn every_session_sends_small_messages_at_once() {
        let inactivity = Duration::from_secs(7);
        let config = session_config(inactivity, None);
        assert!(config.nodelay);
        assert_eq!(config.inactivity_timeout, Some(inactivity));
        assert_eq!(config.preferred.kex, preferred().kex);
    }

    #[test]
    fn a_close_that_never_ends_is_dropped_after_its_timeout() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        // No socket is involved, so the paused clock of tokio jumps to the limit by itself.
        let took = runtime.block_on(async {
            let start = Instant::now();
            // The outer limit is only for a close that does not end.
            let close = close_in_time(std::future::pending::<()>());
            let ended = tokio::time::timeout(CLOSE_TIMEOUT * 5, close).await;
            assert!(ended.is_ok(), "the close ran past its timeout");
            start.elapsed()
        });
        assert_eq!(took, CLOSE_TIMEOUT);
    }

    #[test]
    fn only_a_config_with_a_keepalive_sends_one() {
        let inactivity = Duration::from_secs(7);
        assert_eq!(session_config(inactivity, None).keepalive_interval, None);
        let interval = Duration::from_secs(5);
        let config = session_config(inactivity, Some((interval, 4)));
        assert_eq!(config.keepalive_interval, Some(interval));
        assert_eq!(config.keepalive_max, 4);
        assert_eq!(config.inactivity_timeout, Some(inactivity));
    }
}
