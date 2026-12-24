//! The one SSH client of the gateway and the executor. It connects with a pinned host key and a
//! user from the caller, and runs commands on the session.
//!
//! `read` uses it for every call to a target. [`SshConnection::exec`] runs a command and returns
//! its output whole. [`SshConnection::exec_lines`] hands the output over line by line while the
//! command runs and keeps the input open, for a server that streams its results. No program uses
//! it yet.
//!
//! [`connect`] makes one attempt. [`SshError::Unreachable`] says whether the server closed the
//! connection before it showed a host key, so that a caller can decide to try again.

use std::borrow::Cow;
use std::io::ErrorKind;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use russh::client::{self, Handle};
use russh::keys::{PrivateKey, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate};
use russh::{ChannelMsg, ChannelReadHalf, ChannelWriteHalf, Disconnect, Preferred, kex};
use tokio::time::Instant;

use crate::scope;

/// How long the closing of a channel after a run ended early, or the end of a session, may take,
/// so that a server that stops reading cannot hold a run whose output has arrived.
pub(crate) const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

/// Where and how to connect.
pub struct SshConfig {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub key: Arc<PrivateKey>,
    /// The only host key that the client accepts.
    pub pinned: PublicKey,
    /// How long the TCP connect and the SSH handshake may take. The sign-in is not part of it.
    pub connect_timeout: Duration,
    /// A session with no bytes for this long ends. It is also the only bound on a write that the
    /// server does not take.
    pub inactivity: Duration,
    /// The time between two keepalives, and how many may stay unanswered. A server that answers
    /// nothing is found after the interval times the number plus one. With `None`, the client
    /// sends no keepalive. The answers count as bytes for `inactivity`.
    pub keepalive: Option<(Duration, usize)>,
}

/// The limits of one [`SshConnection::exec_lines`].
#[derive(Debug, Clone, Copy)]
pub struct LineLimits {
    /// The most bytes of a line, its line feed not counted.
    pub max_line: usize,
    /// The most bytes of stdout and stderr together, line feeds included.
    pub max_total: usize,
    /// How long the command may send no byte of output.
    pub idle: Duration,
    /// How long the whole run may take, the opening of the channel included.
    pub total: Duration,
}

/// Why a connection or a run of [`SshConnection::exec_lines`] failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshError {
    /// No connection within the timeout, a refused or lost connection, or a sign-in that broke
    /// off. `closed_early` is true when the server refused, reset or closed the connection before
    /// it showed a host key, as sshd does while it reloads.
    Unreachable { detail: String, closed_early: bool },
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
struct Pin {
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
#[derive(Debug, Clone, PartialEq, Eq)]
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
    /// Opening the channel or sending the command failed, so the command did not start.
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

/// Connects, accepts only the pinned host key and signs in. It makes one attempt.
///
/// `connect_timeout` does not cover the sign-in. A server that stays silent then is only cut off
/// by `inactivity`, so a caller that needs a shorter bound runs this under its own limit.
pub async fn connect(cfg: &SshConfig) -> Result<SshConnection, SshError> {
    let offered = Arc::new(Mutex::new(None));
    let seen = Arc::new(AtomicBool::new(false));
    let handler = Pin {
        pinned: cfg.pinned.clone(),
        offered: Arc::clone(&offered),
        seen: Arc::clone(&seen),
    };
    let config = session_config(cfg.inactivity, cfg.keepalive);
    let connect = client::connect(config, (cfg.host.as_str(), cfg.port), handler);
    let connected = tokio::time::timeout(cfg.connect_timeout, connect).await;
    let mismatch = offered
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    if let Some(offered) = mismatch {
        return Err(SshError::HostKeyMismatch { offered });
    }
    let mut handle = match connected {
        Ok(Ok(handle)) => handle,
        Ok(Err(e)) => {
            return Err(SshError::Unreachable {
                closed_early: closed_early(&e, seen.load(Ordering::SeqCst)),
                detail: format!("connecting: {e}"),
            });
        }
        Err(_) => {
            return Err(SshError::Unreachable {
                detail: format!(
                    "no connection within {} seconds",
                    cfg.connect_timeout.as_secs()
                ),
                closed_early: false,
            });
        }
    };
    let key = PrivateKeyWithHashAlg::new(Arc::clone(&cfg.key), None);
    let signed_in = match handle.authenticate_publickey(cfg.user.as_str(), key).await {
        Ok(auth) if auth.success() => Ok(()),
        Ok(_) => Err(SshError::AuthRefused),
        Err(e) => Err(SshError::Unreachable {
            detail: format!("signing in as {}: {e}", cfg.user),
            closed_early: false,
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
    /// `None`, the end of input follows the command at once. The end instant bounds the whole run,
    /// the opening of the channel and the start of the command included. On the end instant, the
    /// run closes the channel and returns the output received so far, marked as timed out, unless
    /// the exit status has arrived already. A channel that closes with no exit status after the end
    /// instant has passed is timed out too. Each close of the channel after an early end takes at
    /// most `CLOSE_TIMEOUT`. A channel open that gets no answer before `end` is timed out and not
    /// opened.
    pub async fn exec(
        &mut self,
        command: &str,
        stdin: Option<&[u8]>,
        stdout_limit: usize,
        stderr_limit: usize,
        end: Instant,
    ) -> Result<Ran, RunFail> {
        let mut output = Output {
            exit: None,
            stdout: Vec::new(),
            stderr: Vec::new(),
        };
        // A target that never confirms the channel or the command would hold the run until the
        // session ends, so the end instant bounds both.
        let opening = tokio::time::timeout_at(end, self.handle.channel_open_session()).await;
        let Ok(opened) = opening else {
            return Ok(Ran {
                output,
                timed_out: true,
                opened: false,
            });
        };
        let mut channel =
            opened.map_err(|e| RunFail::NotStarted(format!("opening a channel: {e}")))?;
        match tokio::time::timeout_at(end, channel.exec(true, command)).await {
            Ok(started) => {
                started.map_err(|e| RunFail::NotStarted(format!("starting the command: {e}")))?
            }
            Err(_) => {
                close_in_time(channel.close()).await;
                return Ok(Ran {
                    output,
                    timed_out: true,
                    opened: true,
                });
            }
        }
        // A command that ended at once can have closed the channel already, and then the input and
        // the end of input have no reader. The result below tells what happened.
        let sent = async {
            if let Some(input) = stdin {
                let _ = channel.data(input).await;
            }
            let _ = channel.eof().await;
        };
        if tokio::time::timeout_at(end, sent).await.is_err() {
            close_in_time(channel.close()).await;
            return Ok(Ran {
                output,
                timed_out: true,
                opened: true,
            });
        }
        loop {
            let msg = match tokio::time::timeout_at(end, channel.wait()).await {
                Ok(Some(msg)) => msg,
                Ok(None) => break,
                Err(_) => {
                    close_in_time(channel.close()).await;
                    // An exit status that arrived before the end instant is the command's result.
                    let timed_out = output.exit.is_none();
                    return Ok(Ran {
                        output,
                        timed_out,
                        opened: true,
                    });
                }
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
                _ => continue,
            };
            if buf.len() + data.len() > limit {
                close_in_time(channel.close()).await;
                return Err(RunFail::TooLong(limit));
            }
            buf.extend_from_slice(data);
        }
        let timed_out = output.exit.is_none() && Instant::now() >= end;
        Ok(Ran {
            output,
            timed_out,
            opened: true,
        })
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
        let end = Instant::now() + limits.total;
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
        // The session waits while the buffer of an unread channel is full, and then it does not
        // take the close either. Without a reader, it drops the rest of the output. The write of
        // the input has ended with the run.
        drop(reader);
        close_in_time(writer.close()).await;
        result
    }

    /// Ends the session, within `CLOSE_TIMEOUT`: a server that stops reading can block the
    /// message. An error does not matter here, so it is dropped, and dropping the handle ends the
    /// session too.
    pub async fn close(self) {
        close_in_time(self.handle.disconnect(Disconnect::ByApplication, "", "en")).await;
    }
}

/// The error of a channel open or a command that was not sent: `Closed` for a session that had
/// ended, else `Protocol`.
fn lost_or_refused(step: &str, error: &russh::Error) -> SshError {
    match error {
        russh::Error::SendError | russh::Error::Disconnect => SshError::Closed,
        e => SshError::Protocol(format!("{step}: {e}")),
    }
}

/// The run of [`SshConnection::exec_lines`] after its command was sent, until `end`.
///
/// The input is written while the output is read: a server can wait for the client to read before
/// it takes more input.
async fn read_lines(
    reader: &mut ChannelReadHalf,
    writer: &ChannelWriteHalf<client::Msg>,
    stdin: &[u8],
    limits: LineLimits,
    end: Instant,
    mut on_line: impl FnMut(&[u8]) -> ControlFlow<()>,
) -> Result<Option<u32>, SshError> {
    let input = writer.data(stdin);
    tokio::pin!(input);
    let mut writing = true;
    let mut lines = Lines::new(limits);
    let mut exit = None;
    let mut idle_end = Instant::now() + limits.idle;
    loop {
        // Output that never stops is always ready, so the timeout alone would not end the run.
        if Instant::now() >= end {
            return lines.result(exit, SshError::Timeout);
        }
        let next = async {
            loop {
                tokio::select! {
                    msg = reader.wait() => return msg,
                    // An error of the write alone does not end the run: the channel then ends
                    // and gives the result.
                    _ = &mut input, if writing => writing = false,
                }
            }
        };
        let output = match tokio::time::timeout_at(idle_end.min(end), next).await {
            Err(_) => return lines.result(exit, SshError::Timeout),
            Ok(None) => return lines.result(exit, SshError::Closed),
            Ok(Some(ChannelMsg::Failure)) => {
                return Err(SshError::Protocol("the server refused the command".into()));
            }
            Ok(Some(ChannelMsg::ExitStatus { exit_status })) => {
                exit = Some(exit_status);
                false
            }
            Ok(Some(ChannelMsg::Data { data })) => {
                if lines.stdout(&data, &mut on_line)?.is_break() {
                    return Ok(None);
                }
                !data.is_empty()
            }
            Ok(Some(ChannelMsg::ExtendedData { data, .. })) => {
                lines.count(data.len())?;
                !data.is_empty()
            }
            Ok(Some(_)) => false,
        };
        if output {
            idle_end = Instant::now() + limits.idle;
        }
    }
}

/// The lines of a run and the count of its output.
struct Lines {
    limits: LineLimits,
    /// The start of the line whose line feed has not come yet.
    line: Vec<u8>,
    /// The bytes of stdout and stderr so far.
    total: usize,
}

impl Lines {
    fn new(limits: LineLimits) -> Lines {
        Lines {
            limits,
            line: Vec::new(),
            total: 0,
        }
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
    fn result(&self, exit: Option<u32>, missing: SshError) -> Result<Option<u32>, SshError> {
        match exit {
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
            .build()
            .unwrap();
        let start = std::time::Instant::now();
        runtime.block_on(close_in_time(std::future::pending::<()>()));
        let took = start.elapsed();
        assert!(took >= CLOSE_TIMEOUT, "{took:?}");
        assert!(took < CLOSE_TIMEOUT * 5, "{took:?}");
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

    #[test]
    fn each_error_has_its_reason() {
        let unreachable = SshError::Unreachable {
            detail: "x".into(),
            closed_early: true,
        };
        let mismatch = SshError::HostKeyMismatch {
            offered: "x".into(),
        };
        for (error, reason) in [
            (unreachable, "unreachable"),
            (mismatch, "host_key_mismatch"),
            (SshError::AuthRefused, "auth_refused"),
            (SshError::Timeout, "timeout"),
            (SshError::OutputTooLarge, "output_too_large"),
            (SshError::LineTooLong, "line_too_long"),
            (SshError::Closed, "closed"),
            (SshError::Protocol("x".into()), "protocol"),
        ] {
            assert_eq!(error.reason(), reason);
        }
    }
}
