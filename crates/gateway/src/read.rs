//! Runs `seawall-helper` on a target over SSH, with the pinned host key. The connection and the run
//! of a command are in `ssh`. This module adds what holds for a target: the words of the helper, the
//! limits and the reasons.
//!
//! The gateway runs `inspect` as `seawall-read` with the read key. The executor connects as
//! `seawall-write` with the write key, runs the gate's `inspect helper_checksum` and then one
//! mode on the same session, through `connect`, `gate_checksum` and `run_command`. Only the mode
//! `apply` gets bytes on its standard input: the signed plan block.
//!
//! The gateway can also read a list of facts with one connection and one `inspect batch` call,
//! through `inspect_batch`. The input holds one `<fact> [<words>]` line per read, and the output
//! holds one framed entry per read, as "Batched reads" of docs/designs/check_library.md says.
//! The batch has an output limit from the facts' limits, a channel timeout of 120 seconds, or 420
//! with a `scan`, and the caller's deadline. A read that the deadline cut off is
//! `ReadError::Deadline`. The entries that arrived whole before the batch ended, or before its
//! channel closed with no exit status, keep their results. A helper from before `inspect batch`
//! refuses the call, and the gateway then reads each fact with its own `inspect` on the same
//! connection, within the same channel timeout and deadline.
//!
//! The health check `ssh_reconnect`, and the executor for `confirm` and `reverse`, connect through
//! `connect_again`. sshd closes its listening socket for a moment when it reloads, and a connection
//! in that moment fails before the target shows its host key. `connect_again` tries only such a
//! connection again, until the caller's limit ends it. No failure after the host key is tried
//! again, so no command is sent twice. `inspect` and `inspect_batch` make one attempt.
//!
//! On a target, the `authorized_keys` line of each account forces
//! `/usr/local/sbin/seawall-helper ask $SSH_ORIGINAL_COMMAND`, so the command that this module sends
//! holds only the helper's words, such as `inspect helper_checksum`. `ask` passes them to a socket
//! that the account may open. It exits 4 (`protocol::EXIT_UNKNOWN`) when the answer was cut, which is
//! `helper_failed` here: a part of an answer is never a value. In a batch, the entries that came
//! through whole keep their results, as after a timeout.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use checks::ReadKey;
use protocol::EXIT_UNKNOWN;
use protocol::batch::{self, EntryStatus};
use protocol::facts::Fact;
use russh::client;
use russh::keys::PrivateKey;
use tokio::time::Instant;

use crate::scope::{self, Target};
pub use crate::ssh::Output;
use crate::ssh::{self, CLOSE_TIMEOUT, Ran, RunFail, SshConfig, SshConnection, SshError};

/// The user that reads facts on a target.
pub const READ_USER: &str = "seawall-read";
/// How long the TCP connect and the SSH handshake may take.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long one whole call may take, connect included.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a single read of `scan` may take, connect included. The helper ends the scan after 240
/// seconds.
pub const SCAN_CALL_TIMEOUT: Duration = Duration::from_secs(270);
/// How long `connect_again` waits before it tries a failed connection again.
pub const RETRY_PAUSE: Duration = Duration::from_millis(250);
/// The most bytes of stdout, and of stderr, that a call takes. It comes from crates/protocol.
pub use protocol::facts::MAX_OUTPUT;
/// The channel timeout of a batch with no `scan`: the time that a full `strict` run may take. It
/// does not grow with `check_deadline_seconds`, so a target that hangs holds a run this long at
/// most.
pub const BATCH_TIMEOUT: Duration = Duration::from_secs(120);
/// The channel timeout of a batch with a `scan`. The helper ends such a batch after 400 seconds, and
/// systemd ends its service after 440.
pub const SCAN_BATCH_TIMEOUT: Duration = Duration::from_secs(420);
/// The most bytes of stdout that a batch takes, whatever its reads.
pub const MAX_BATCH_OUTPUT: usize = 24 * 1024 * 1024;
/// The bytes of stdout that a batch allows for the header line of each entry. The longest header
/// of a batch today, `#seawall 512 skipped 4194304\n`, has 29.
const BATCH_HEADER_BYTES: usize = 32;
/// The time that the session of a batch waits beyond the channel timeout before it ends, so the
/// channel always ends first.
const BATCH_SESSION_MARGIN: Duration = Duration::from_secs(10);
/// The time after the deadline that a batch has to end before it fails whole. It is longer than
/// `CLOSE_TIMEOUT`, so a run that closes its channel after its end returns its output first.
pub(crate) const BATCH_CLOSE_GRACE: Duration = Duration::from_secs(2);
const _: () = assert!(CLOSE_TIMEOUT.as_millis() < BATCH_CLOSE_GRACE.as_millis());

/// Why a call gave no value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadError {
    /// The fact or its argument is not on the closed list. No connection was made.
    InvalidFact(String),
    /// The read key is missing, unreadable or invalid. No connection was made.
    ReadKeyInvalid(String),
    /// A refused or lost connection, a timeout after the server answered, a sign-in that broke off,
    /// or a read with no result.
    Unreachable(String),
    /// Nothing at all came back from the server when the gateway connected. It has the reason of
    /// `Unreachable`, and only this one lets the page say that the server gives no answer.
    NoAnswer(String),
    /// The server refused the user or the key.
    AuthRefused(String),
    /// The target offered another host key than the pinned one. No command ran.
    HostKeyMismatch { pinned: String, offered: String },
    /// The helper exited 1: it could not read the fact.
    CannotRead(String),
    /// The helper exited 1: it cannot tell what a line of a file does. The line names the place.
    CannotTell(String),
    /// The helper exited 64: it refused the request.
    HelperRefused(String),
    /// The helper is from before the fact or the id in its argument: it refused the read as an unknown
    /// fact or an id that is not valid.
    HelperTooOld(String),
    /// Any other exit, no exit status, output over the output limit of the call or the batch,
    /// or output of the wrong form.
    HelperFailed(String),
    /// The caller's deadline passed before the read arrived, or the helper's batch deadline
    /// passed before the read started.
    Deadline(String),
}

impl ReadError {
    /// The reason that the record and the response carry.
    pub fn reason(&self) -> &'static str {
        match self {
            ReadError::InvalidFact(_) => "invalid_fact",
            ReadError::ReadKeyInvalid(_) => "read_key_invalid",
            ReadError::Unreachable(_) | ReadError::NoAnswer(_) => "unreachable",
            ReadError::AuthRefused(_) => "auth_refused",
            ReadError::HostKeyMismatch { .. } => "host_key_mismatch",
            ReadError::CannotRead(_) => "cannot_read",
            ReadError::CannotTell(_) => "cannot_tell",
            ReadError::HelperRefused(_) => "helper_refused",
            ReadError::HelperTooOld(_) => "helper_too_old",
            ReadError::HelperFailed(_) => "helper_failed",
            ReadError::Deadline(_) => "deadline",
        }
    }

    /// The text that the record keeps.
    pub fn detail(&self) -> String {
        match self {
            ReadError::InvalidFact(d)
            | ReadError::ReadKeyInvalid(d)
            | ReadError::Unreachable(d)
            | ReadError::NoAnswer(d)
            | ReadError::AuthRefused(d)
            | ReadError::CannotRead(d)
            | ReadError::CannotTell(d)
            | ReadError::HelperRefused(d)
            | ReadError::HelperTooOld(d)
            | ReadError::HelperFailed(d)
            | ReadError::Deadline(d) => d.clone(),
            ReadError::HostKeyMismatch { pinned, offered } => {
                format!("the target offered {offered}, the pin is {pinned}")
            }
        }
    }
}

/// The helper's words for a fact and its argument, checked with the forms of the helper in
/// crates/protocol. An argument of two words, as of `config_value`, has one space between them.
pub fn command(fact: &str, argument: Option<&str>) -> Result<String, ReadError> {
    let Some(known) = Fact::from_name(fact) else {
        return Err(ReadError::InvalidFact(format!("unknown fact {fact:?}")));
    };
    let words: Vec<&str> = argument
        .into_iter()
        .flat_map(|words| words.split(' '))
        .collect();
    known
        .check_arguments(&words)
        .map_err(|e| ReadError::InvalidFact(format!("{fact}: {e}")))?;
    Ok(match argument {
        None => format!("inspect {fact}"),
        Some(arg) => format!("inspect {fact} {arg}"),
    })
}

/// The most bytes of the helper's text in the `detail` of a failed read. A helper's reason is far
/// shorter. The cut bounds the lines of the record and the answers for a helper that is broken or
/// hostile.
pub const MAX_DETAIL: usize = 4 * 1024;

/// The first line of the helper's stderr, cut to `MAX_DETAIL` bytes at a character boundary, or a
/// text that says it printed none.
fn first_line(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    match text.lines().next() {
        Some(line) if !line.is_empty() => line[..line.floor_char_boundary(MAX_DETAIL)].to_string(),
        _ => "the helper printed no reason".to_string(),
    }
}

/// The error of a read that ended with exit 1 and this line. The text after
/// [`CANNOT_TELL`](protocol::CANNOT_TELL) is shown to a person, so it must be short and printable.
fn cannot(fact: &str, line: String) -> ReadError {
    let place = line
        .strip_prefix(HELPER_PREFIX)
        .and_then(|rest| rest.strip_prefix("cannot read "))
        .and_then(|rest| rest.strip_prefix(fact))
        .and_then(|rest| rest.strip_prefix(": "))
        .and_then(protocol::cannot_tell_place);
    if place.is_some() {
        ReadError::CannotTell(line)
    } else {
        ReadError::CannotRead(line)
    }
}

/// The error of a read that the helper refused with this line. A helper that does not know the fact
/// is from before it, so the read is `HelperTooOld`. The same holds for a helper whose table does
/// not hold the id, because the gateway checks the words against its own table before it sends them.
/// Every helper knows `helper_checksum`, so a line that says that it is unknown is a plain refusal.
fn refusal(fact: &str, line: String) -> ReadError {
    let unknown_fact = line == UNKNOWN_FACT_LINE && fact != Fact::HelperChecksum.name();
    let unknown_id = Fact::from_name(fact)
        .and_then(Fact::unknown_id_reason)
        .is_some_and(|reason| line.strip_prefix(HELPER_PREFIX) == Some(reason));
    if unknown_fact || unknown_id {
        ReadError::HelperTooOld(line)
    } else {
        ReadError::HelperRefused(line)
    }
}

/// Whether the value of the fact can have more than one line: [`multi_line`](protocol::facts::ValueForm::multi_line).
fn multi_line(fact: &str) -> bool {
    Fact::from_name(fact).is_some_and(|f| f.value_form().multi_line())
}

/// The value of a finished call from the exit status and the output of the helper. Only the
/// values of the multi-line forms of crates/protocol can have more than one line.
pub fn outcome(
    fact: &str,
    exit: Option<u32>,
    stdout: &[u8],
    stderr: &[u8],
) -> Result<String, ReadError> {
    match exit {
        Some(0) => {}
        Some(1) => return Err(cannot(fact, first_line(stderr))),
        Some(64) => return Err(refusal(fact, first_line(stderr))),
        Some(n) => return Err(ReadError::HelperFailed(format!("the helper exited {n}"))),
        None => return Err(ReadError::HelperFailed("no exit status".into())),
    }
    let text = std::str::from_utf8(stdout)
        .map_err(|_| ReadError::HelperFailed("the output is not UTF-8".into()))?;
    let value = text.strip_suffix('\n').unwrap_or(text);
    if value.is_empty() {
        return Err(ReadError::HelperFailed(
            "the helper printed no value".into(),
        ));
    }
    if !multi_line(fact) && value.contains('\n') {
        return Err(ReadError::HelperFailed(
            "the helper printed more than one line".into(),
        ));
    }
    Ok(value.to_string())
}

/// Loads the read key from an OpenSSH private key file with no passphrase.
pub fn load_key(path: &Path) -> Result<Arc<PrivateKey>, ReadError> {
    russh::keys::load_secret_key(path, None)
        .map(Arc::new)
        .map_err(|e| ReadError::ReadKeyInvalid(format!("{}: {e}", path.display())))
}

/// The session config of every SSH client of the gateway and the executor for a target: the config
/// of [`ssh`] with no keepalive. A session with no bytes for `inactivity` ends.
pub fn session_config(inactivity: Duration) -> Arc<client::Config> {
    ssh::session_config(inactivity, None)
}

/// A signed-in SSH session to one target, whose host key matched the pin.
pub struct Connection {
    ssh: SshConnection,
}

impl Connection {
    /// Ends the session, as [`SshConnection::close`] does.
    pub async fn disconnect(self) {
        self.ssh.close().await;
    }
}

/// Why a command gave no `Output`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunError {
    /// Opening the channel or sending the command failed, the target refused the command, or the
    /// channel open got no answer within the timeout, so the command did not start.
    NotStarted(String),
    /// The command started, and its stdout or its stderr went over `MAX_OUTPUT`.
    OutputTooLong,
    /// The command started and did not end within its timeout.
    TimedOut(Duration),
}

/// The attempts of one `connect_again`. The caller keeps them outside its time limit, so it can
/// name them also when the limit ended the call.
#[derive(Debug, Default)]
pub struct Attempts {
    count: u32,
    /// The last connection that failed and is tried again. A connection that opens and a failure
    /// that is not tried again clear it.
    last_failure: Option<String>,
}

impl Attempts {
    /// `detail` with the last failed connection, when the caller's limit ended the attempts, and
    /// with the number of attempts, when there was more than one. The text says that they were
    /// attempts to connect, because `detail` can be the failure of a command that was sent once.
    pub fn describe(&self, mut detail: String) -> String {
        if let Some(failure) = &self.last_failure {
            detail.push_str(&format!(", last failure: {failure}"));
        }
        if self.count > 1 {
            detail.push_str(&format!(", after {} attempts to connect", self.count));
        }
        detail
    }
}

/// The config of a session to the target as `user`. It has `CONNECT_TIMEOUT` and no keepalive.
fn ssh_config(
    target: &Target,
    user: &str,
    key: Arc<PrivateKey>,
    inactivity: Duration,
) -> SshConfig {
    SshConfig {
        host: target.host.clone(),
        port: target.port,
        user: user.to_string(),
        key,
        pinned: target.host_key.clone(),
        connect_timeout: CONNECT_TIMEOUT,
        inactivity,
        keepalive: None,
    }
}

/// The `ReadError` of a connect with this config that failed.
fn connect_failed(config: &SshConfig, error: SshError) -> ReadError {
    match error {
        SshError::HostKeyMismatch { offered } => ReadError::HostKeyMismatch {
            pinned: scope::fingerprint(&config.pinned),
            offered,
        },
        SshError::Unreachable {
            detail,
            no_answer: true,
            ..
        } => ReadError::NoAnswer(detail),
        SshError::Unreachable { detail, .. } => ReadError::Unreachable(detail),
        SshError::AuthRefused => {
            ReadError::AuthRefused(format!("the target refused the sign-in as {}", config.user))
        }
        // The errors of a run, which a connect does not give.
        SshError::Timeout
        | SshError::OutputTooLarge
        | SshError::LineTooLong
        | SshError::Closed
        | SshError::Protocol(_) => ReadError::Unreachable(error.reason().into()),
    }
}

/// Connects to the target, accepts only the pinned host key and signs in as `user` with
/// `key`. The TCP connect and the SSH handshake have `CONNECT_TIMEOUT`. A host key that
/// differs from the pin is `HostKeyMismatch`, a refused sign-in is `AuthRefused`, a server that sent
/// nothing back is `NoAnswer`, and every other failure is `Unreachable`. It makes one attempt. The
/// session has the config of `session_config` with `inactivity`.
pub async fn connect(
    target: &Target,
    user: &str,
    key: Arc<PrivateKey>,
    inactivity: Duration,
) -> Result<Connection, ReadError> {
    let config = ssh_config(target, user, key, inactivity);
    match ssh::connect(&config).await {
        Ok(ssh) => Ok(Connection { ssh }),
        Err(error) => Err(connect_failed(&config, error)),
    }
}

/// Connects as `connect` does, and tries again after `RETRY_PAUSE` while the target refuses,
/// resets or closes the connection before it shows a host key. Every other failure ends it at
/// once. It has no limit of its own, so the caller must run it under one.
pub async fn connect_again(
    target: &Target,
    user: &str,
    key: Arc<PrivateKey>,
    inactivity: Duration,
    attempts: &mut Attempts,
) -> Result<Connection, ReadError> {
    let config = ssh_config(target, user, key, inactivity);
    loop {
        attempts.count += 1;
        match ssh::open(&config).await {
            Err(SshError::Unreachable {
                detail,
                closed_early: true,
                ..
            }) => attempts.last_failure = Some(detail),
            opened => {
                // The caller's limit can end the sign-in, so the field is cleared before it.
                attempts.last_failure = None;
                let signed_in = match opened {
                    Ok(handle) => ssh::sign_in(&config, handle).await,
                    Err(error) => Err(error),
                };
                return match signed_in {
                    Ok(ssh) => Ok(Connection { ssh }),
                    Err(error) => Err(connect_failed(&config, error)),
                };
            }
        }
        tokio::time::sleep(RETRY_PAUSE).await;
    }
}

/// Runs one command on a connected session and returns its exit status and output, for the
/// caller to map. The command has `timeout` from the call, which covers opening the channel,
/// starting the command and writing `stdin`, and at most `MAX_OUTPUT` bytes of stdout and of
/// stderr. A channel open that gets no answer within `timeout` sent no command, so it ends as
/// `RunError::NotStarted`, and so does a command that the target refuses. A command start that
/// gets no answer within `timeout` ends as `RunError::TimedOut`, because the target can have
/// started the command. The bytes of `stdin` go to the command's standard input, and the end of
/// input follows them. With `None`, the end of input follows the command at once, so a helper mode
/// that reads its standard input reads nothing. The executor's `apply` sends the plan block and
/// its signature this way, and every other caller passes `None`.
pub async fn run_command(
    connection: &mut Connection,
    command: &str,
    stdin: Option<&[u8]>,
    timeout: Duration,
) -> Result<Output, RunError> {
    let end = Instant::now() + timeout;
    match connection
        .ssh
        .exec(command, stdin, MAX_OUTPUT, MAX_OUTPUT, end)
        .await
    {
        Ok(Ran { opened: false, .. }) => Err(RunError::NotStarted(format!(
            "no answer to the channel open within {} seconds",
            timeout.as_secs()
        ))),
        Ok(Ran {
            timed_out: true, ..
        }) => Err(RunError::TimedOut(timeout)),
        Ok(Ran { output, .. }) => Ok(output),
        Err(RunFail::NotStarted(detail)) => Err(RunError::NotStarted(detail)),
        Err(RunFail::TooLong(_)) => Err(RunError::OutputTooLong),
    }
}

/// The `ReadError` of a read whose command gave no output.
fn run_failed(error: RunFail) -> ReadError {
    match error {
        RunFail::NotStarted(detail) => ReadError::Unreachable(detail),
        RunFail::TooLong(limit) => {
            ReadError::HelperFailed(format!("the output is over {limit} bytes"))
        }
    }
}

/// The `Unreachable` of a read that gave no result within `timeout`.
fn no_result(timeout: Duration) -> ReadError {
    ReadError::Unreachable(format!("no result within {} seconds", timeout.as_secs()))
}

/// The value of a fact from the run of its command, which had to end within `limit`.
fn fact_value(fact: Fact, ran: Result<Ran, RunFail>, limit: Duration) -> Result<String, ReadError> {
    let ran = ran.map_err(run_failed)?;
    if ran.timed_out {
        return Err(no_result(limit));
    }
    let output = ran.output;
    outcome(fact.name(), output.exit, &output.stdout, &output.stderr)
}

/// The gate's read on a connected session: `inspect helper_checksum`, with the call timeout,
/// the output limit and the exit-status mapping of `inspect`. It returns the installed
/// checksum for the caller to compare with `scope::expected_helper_checksums`.
pub async fn gate_checksum(connection: &mut Connection) -> Result<String, ReadError> {
    let command = command("helper_checksum", None)?;
    let fact = Fact::HelperChecksum;
    let end = Instant::now() + CALL_TIMEOUT;
    let ran = connection
        .ssh
        .exec(&command, None, fact.max_output(), MAX_OUTPUT, end)
        .await;
    fact_value(fact, ran, CALL_TIMEOUT)
}

/// Runs the three steps of one call, which ends after `limit`: the connect, the read until the
/// instant that it gets, and the close. No timeout stands around the read, because one could drop a
/// value that has arrived. The end of the close changes nothing.
async fn in_call<C>(
    limit: Duration,
    connect: impl Future<Output = Result<C, ReadError>>,
    read: impl AsyncFnOnce(&mut C, Instant) -> Result<String, ReadError>,
    close: impl AsyncFnOnce(C),
) -> Result<String, ReadError> {
    let end = Instant::now() + limit;
    let connected = tokio::time::timeout_at(end, connect).await;
    let mut connection = connected.unwrap_or_else(|_| Err(no_result(limit)))?;
    let result = read(&mut connection, end).await;
    let _ = tokio::time::timeout_at(end, close(connection)).await;
    result
}

/// How long a single read of this fact may take: `SCAN_CALL_TIMEOUT` for `scan`, else `CALL_TIMEOUT`.
pub fn call_timeout(fact: &str) -> Duration {
    if fact == Fact::Scan.name() {
        SCAN_CALL_TIMEOUT
    } else {
        CALL_TIMEOUT
    }
}

/// Runs `seawall-helper inspect <fact> [<argument>]` on the target as `seawall-read` and
/// returns the value. The whole call ends after `limit`, connect included. A value whose exit
/// status arrived before that is the result, also when the limit cuts off the close of the
/// connection. The fact and its argument are checked before any connection.
pub async fn inspect(
    target: &Target,
    key: Arc<PrivateKey>,
    fact: &str,
    argument: Option<&str>,
    limit: Duration,
) -> Result<String, ReadError> {
    let command = command(fact, argument)?;
    // `command` refuses a fact that is not on the closed list.
    let known = Fact::from_name(fact).ok_or_else(|| ReadError::InvalidFact(fact.into()))?;
    let read = async |connection: &mut Connection, end| {
        let ran = connection
            .ssh
            .exec_last(&command, known.max_output(), MAX_OUTPUT, end)
            .await;
        fact_value(known, ran, limit)
    };
    // The session waits as long as the call, so a slow read ends with its own limit.
    let connect = connect(target, READ_USER, key, limit.max(CALL_TIMEOUT));
    in_call(limit, connect, read, Connection::disconnect).await
}

/// The stderr line of a helper that does not know the fact it is asked. A helper from before
/// `inspect batch` prints it for a batch too, because it reads `batch` as a fact.
const UNKNOWN_FACT_LINE: &str = "seawall-helper: unknown fact";

/// The start of each reason that the helper prints.
const HELPER_PREFIX: &str = "seawall-helper: ";

/// The channel timeout of a batch of these facts: `SCAN_BATCH_TIMEOUT` when one is `scan`, else
/// `BATCH_TIMEOUT`.
pub fn channel_timeout<'a>(facts: impl IntoIterator<Item = &'a str>) -> Duration {
    if facts.into_iter().any(|fact| fact == Fact::Scan.name()) {
        SCAN_BATCH_TIMEOUT
    } else {
        BATCH_TIMEOUT
    }
}

/// The most bytes of stdout that a batch of these reads takes: each fact's `max_output` plus
/// the header bytes of its entry, at most `MAX_BATCH_OUTPUT`.
pub fn batch_output_limit(reads: &[ReadKey]) -> usize {
    reads
        .iter()
        .map(|read| read.fact.max_output() + BATCH_HEADER_BYTES)
        .fold(0usize, usize::saturating_add)
        .min(MAX_BATCH_OUTPUT)
}

/// The error of a read that did not arrive before the batch ended: `Deadline` when the caller's
/// deadline passed, else `Unreachable` for the channel timeout.
pub fn missing_read(deadline_passed: bool, channel_timeout: Duration) -> ReadError {
    if deadline_passed {
        ReadError::Deadline("the check deadline passed before the read arrived".into())
    } else {
        no_result(channel_timeout)
    }
}

/// The line of a read in a batch: the fact's name and its words, separated by one space.
fn read_line(read: &ReadKey) -> String {
    std::iter::once(read.fact.name())
        .chain(read.words.iter().map(String::as_str))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The input of a batch: one line per read, each with its line feed. Each read's words pass the
/// fact's argument checks, and the whole input the checks of `protocol::batch::split_lines`.
fn batch_input(reads: &[ReadKey]) -> Result<String, ReadError> {
    let mut input = String::new();
    for read in reads {
        let words: Vec<&str> = read.words.iter().map(String::as_str).collect();
        read.fact
            .check_arguments(&words)
            .map_err(|e| ReadError::InvalidFact(format!("{}: {e}", read.fact.name())))?;
        input.push_str(&read_line(read));
        input.push('\n');
    }
    batch::split_lines(input.as_bytes()).map_err(|e| ReadError::InvalidFact(e.reason()))?;
    Ok(input)
}

/// The result of one entry of a batch, mapped as a single `inspect` of its fact.
fn entry_value(fact: Fact, entry: &batch::Entry<'_>) -> Result<String, ReadError> {
    match entry.status {
        EntryStatus::Ok => {
            let limit = fact.max_output();
            if entry.bytes.len() + 1 > limit {
                return Err(ReadError::HelperFailed(format!(
                    "the output is over {limit} bytes"
                )));
            }
            let mut stdout = entry.bytes.to_vec();
            stdout.push(b'\n');
            outcome(fact.name(), Some(0), &stdout, b"")
        }
        EntryStatus::Cannot => Err(cannot(fact.name(), first_line(entry.bytes))),
        EntryStatus::Refused => Err(refusal(fact.name(), first_line(entry.bytes))),
        EntryStatus::Skipped => Err(ReadError::Deadline(
            "the helper's batch deadline passed before the read started".into(),
        )),
    }
}

/// The number of bytes at the start of a batch's stdout that hold whole entries. The walk reads
/// the length word of each header line and stops before a header line or an entry that is cut.
/// A whole header line with no length to read ends the walk at the end of the stdout, so that
/// `parse_output` refuses its framing.
fn whole_entries(stdout: &[u8]) -> usize {
    let mut end = 0;
    loop {
        let rest = &stdout[end..];
        let Some(line_end) = rest.iter().position(|&b| b == b'\n') else {
            return end;
        };
        let length = std::str::from_utf8(&rest[..line_end])
            .ok()
            .and_then(|line| line.rsplit(' ').next())
            .and_then(|word| word.parse::<usize>().ok());
        let Some(length) = length else {
            return stdout.len();
        };
        match end
            .checked_add(line_end + 2)
            .and_then(|n| n.checked_add(length))
        {
            Some(next) if next <= stdout.len() => end = next,
            _ => return end,
        }
    }
}

/// The results of a batch whose stdout holds these entries: one per read, in order. An entry
/// count other than the number of reads is a failed batch, unless `missing` is given. Then the
/// reads past the last entry get it.
fn batch_results(
    reads: &[ReadKey],
    stdout: &[u8],
    missing: Option<ReadError>,
) -> Result<Vec<Result<String, ReadError>>, ReadError> {
    let entries =
        batch::parse_output(stdout).map_err(|e| ReadError::HelperFailed(e.to_string()))?;
    let short = entries.len() < reads.len() && missing.is_some();
    if entries.len() != reads.len() && !short {
        return Err(ReadError::HelperFailed(format!(
            "the batch gave {} entries for {} reads",
            entries.len(),
            reads.len()
        )));
    }
    let mut results: Vec<_> = reads
        .iter()
        .zip(&entries)
        .map(|(read, entry)| entry_value(read.fact, entry))
        .collect();
    if let Some(missing) = missing {
        results.resize(reads.len(), Err(missing));
    }
    Ok(results)
}

/// Reads each fact with its own `inspect` on the connection, in order, for a helper from before
/// `inspect batch`. Each read has `CALL_TIMEOUT` and ends at the earlier of `deadline` and
/// `channel_end`, the end of the batch's channel timeout, at the latest. After an unreachable
/// read, the later reads are not tried. When `deadline` or `channel_end` passes, the read it
/// cut and every later read get `missing_read`: `Deadline` for the deadline, else
/// `Unreachable` for the channel timeout.
async fn read_each(
    connection: &mut Connection,
    reads: &[ReadKey],
    deadline: Instant,
    channel_end: Instant,
    channel_timeout: Duration,
) -> Vec<Result<String, ReadError>> {
    // The error of every read once the batch has ended, or `None` before its end.
    let ended = || {
        let now = Instant::now();
        (now >= deadline || now >= channel_end)
            .then(|| missing_read(now >= deadline, channel_timeout))
    };
    let mut results = Vec::with_capacity(reads.len());
    let mut cut: Option<ReadError> = None;
    for read in reads {
        if cut.is_none() {
            cut = ended();
        }
        if let Some(cut) = &cut {
            results.push(Err(cut.clone()));
            continue;
        }
        let end = (Instant::now() + CALL_TIMEOUT)
            .min(deadline)
            .min(channel_end);
        let command = format!("inspect {}", read_line(read));
        let limit = read.fact.max_output();
        let result = match connection
            .ssh
            .exec(&command, None, limit, MAX_OUTPUT, end)
            .await
        {
            Ok(Ran {
                timed_out: true, ..
            }) => match ended() {
                Some(error) => {
                    cut = Some(error.clone());
                    Err(error)
                }
                None => Err(no_result(CALL_TIMEOUT)),
            },
            Ok(Ran { output, .. }) => outcome(
                read.fact.name(),
                output.exit,
                &output.stdout,
                &output.stderr,
            ),
            Err(fail) => Err(run_failed(fail)),
        };
        if cut.is_none() && matches!(result, Err(ReadError::Unreachable(_))) {
            cut = Some(ReadError::Unreachable(
                "not tried after an unreachable read".into(),
            ));
        }
        results.push(result);
    }
    results
}

/// Runs `inspect batch` with the input on a connected session and maps its output to one
/// result per read. A channel that closes with no exit status before the batch's end, such as
/// after a lost session, keeps the entries that arrived whole, and each other read is
/// `Unreachable`. A helper that exits 4, because the service behind it ended, keeps them too, and each
/// other read is `HelperFailed`.
async fn batch_on(
    connection: &mut Connection,
    reads: &[ReadKey],
    input: &str,
    deadline: Instant,
    channel_timeout: Duration,
) -> Result<Vec<Result<String, ReadError>>, ReadError> {
    let channel_end = Instant::now() + channel_timeout;
    let end = channel_end.min(deadline);
    let limit = batch_output_limit(reads);
    let command = format!("inspect {}", batch::BATCH);
    let ran = connection
        .ssh
        .exec(&command, Some(input.as_bytes()), limit, MAX_OUTPUT, end)
        .await
        .map_err(run_failed)?;
    let Output {
        exit,
        stdout,
        stderr,
    } = ran.output;
    if ran.timed_out {
        let missing = missing_read(Instant::now() >= deadline, channel_timeout);
        return batch_results(reads, &stdout[..whole_entries(&stdout)], Some(missing));
    }
    match exit {
        Some(0) => batch_results(reads, &stdout, None),
        Some(64) => {
            let line = first_line(&stderr);
            if stdout.is_empty() && line == UNKNOWN_FACT_LINE {
                Ok(read_each(connection, reads, deadline, channel_end, channel_timeout).await)
            } else {
                Err(ReadError::HelperRefused(line))
            }
        }
        Some(n) => {
            let failed =
                ReadError::HelperFailed(format!("the helper exited {n}: {}", first_line(&stderr)));
            // The service ended before its last frame, so each entry that came through is whole.
            if n == EXIT_UNKNOWN.unsigned_abs() {
                batch_results(reads, &stdout[..whole_entries(&stdout)], Some(failed))
            } else {
                Err(failed)
            }
        }
        None => {
            let missing =
                ReadError::Unreachable("the channel closed before the read arrived".into());
            batch_results(reads, &stdout[..whole_entries(&stdout)], Some(missing))
        }
    }
}

/// Reads a list of facts on the target as `seawall-read` with one connection and one
/// `seawall-helper inspect batch` call. The outer `Err` is a failure of the whole batch. `Ok`
/// holds one result per read, in the order of `reads`.
///
/// The reads are checked before any connection. A refused argument, no read or more than the
/// lines and bytes of a batch is `InvalidFact`. The batch ends at the earlier of its channel
/// timeout (`channel_timeout`) and `deadline`, also when the gateway falls back to one `inspect`
/// per fact for a helper from before `inspect batch`. Then the entries that arrived whole keep
/// their results, and each other read is `Deadline` when `deadline` passed, or `Unreachable`
/// for the channel timeout. A channel that closes with no exit status before that end keeps the
/// entries that arrived whole too, and each other read is `Unreachable`. So does a helper that exits 4,
/// and each other read is `HelperFailed`. A `deadline` that
/// passes before the sign-in fails the whole batch with `Deadline`.
pub async fn inspect_batch(
    target: &Target,
    key: Arc<PrivateKey>,
    reads: &[ReadKey],
    deadline: std::time::Instant,
) -> Result<Vec<Result<String, ReadError>>, ReadError> {
    let timeout = channel_timeout(reads.iter().map(|read| read.fact.name()));
    inspect_batch_within(target, key, reads, deadline, timeout).await
}

/// `inspect_batch` with the channel timeout given, so that a test can pass a short one.
#[doc(hidden)]
pub async fn inspect_batch_within(
    target: &Target,
    key: Arc<PrivateKey>,
    reads: &[ReadKey],
    deadline: std::time::Instant,
    channel_timeout: Duration,
) -> Result<Vec<Result<String, ReadError>>, ReadError> {
    let input = batch_input(reads)?;
    let deadline = Instant::from_std(deadline);
    let inactivity = channel_timeout + BATCH_SESSION_MARGIN;
    let connecting = connect(target, READ_USER, key, inactivity);
    let connecting = tokio::time::timeout_at(deadline, connecting);
    let Ok(connected) = connecting.await else {
        return Err(ReadError::Deadline(
            "the check deadline passed before the sign-in".into(),
        ));
    };
    let mut connection = connected?;
    // Each step of the batch ends at `deadline` at the latest. This bound is a backstop for
    // the closing of a channel after that.
    let running = batch_on(&mut connection, reads, &input, deadline, channel_timeout);
    let result = match tokio::time::timeout_at(deadline + BATCH_CLOSE_GRACE, running).await {
        Ok(result) => result,
        Err(_) => Err(ReadError::Deadline(
            "the check deadline passed before the batch ended".into(),
        )),
    };
    connection.disconnect().await;
    result
}

#[cfg(test)]
#[path = "../tests/support/ssh_server.rs"]
mod ssh_server;

#[cfg(test)]
mod tests {
    use russh::keys::PublicKey;

    use super::ssh_server::{Reply, SshServer, Step, helper_checksum, random_key};
    use super::*;

    fn target(port: u16, pin: &PublicKey) -> Target {
        Target {
            name: "web-1".into(),
            host: "127.0.0.1".into(),
            port,
            host_key: pin.clone(),
            profile: "baseline".into(),
            scan_exclude: Vec::new(),
        }
    }

    #[test]
    fn connect_makes_one_attempt() {
        let key = random_key();
        let server = SshServer::start(&key, Reply::checksum(&helper_checksum()));
        server.reset_always();
        let target = target(server.port, &server.host_key);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let result = runtime.block_on(connect(&target, READ_USER, Arc::new(key), CALL_TIMEOUT));
        let Err(error) = result else {
            panic!("the connection opened");
        };
        assert_eq!(error.reason(), "unreachable");
        assert_eq!(server.connections(), 1);
    }

    /// The failure of an earlier attempt is not the cause once a connection has opened.
    #[test]
    fn a_sign_in_that_hangs_names_no_earlier_failure() {
        let key = random_key();
        let server = SshServer::start(&key, Reply::checksum(&helper_checksum()));
        server.reset_next(1);
        server.hold_sign_ins();
        let target = target(server.port, &server.host_key);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let mut attempts = Attempts::default();
        runtime.block_on(async {
            let key = Arc::new(key);
            let connecting = connect_again(&target, READ_USER, key, CALL_TIMEOUT, &mut attempts);
            let held = async {
                while server.sign_ins_held() == 0 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            tokio::select! {
                _ = connecting => panic!("the sign-in ended"),
                held = tokio::time::timeout(CALL_TIMEOUT, held) => held.expect("a sign-in"),
            }
        });
        assert_eq!(
            attempts.describe("x".into()),
            "x, after 2 attempts to connect"
        );
    }

    /// The clock of the test goes on by itself while every task waits.
    #[tokio::test(start_paused = true)]
    async fn the_limit_of_a_call_covers_each_step_and_keeps_a_value_that_arrived() {
        let limit = CALL_TIMEOUT;
        // The timer of tokio counts whole milliseconds.
        let ends = limit..limit + Duration::from_millis(10);
        // The value comes shortly before the limit, and the close never ends.
        let start = Instant::now();
        let read = async |_: &mut (), _| {
            tokio::time::sleep(limit - Duration::from_millis(5)).await;
            Ok("value".to_string())
        };
        let close = async |()| std::future::pending().await;
        let result = in_call(limit, async { Ok(()) }, read, close).await;
        assert_eq!(result, Ok("value".into()));
        assert!(ends.contains(&start.elapsed()), "{:?}", start.elapsed());
        // The connect never ends.
        let start = Instant::now();
        let connect = std::future::pending::<Result<(), ReadError>>();
        let read = async |_: &mut (), _| panic!("a read without a connection");
        let result = in_call(limit, connect, read, async |()| ()).await;
        assert_eq!(result, Err(no_result(limit)));
        assert!(ends.contains(&start.elapsed()), "{:?}", start.elapsed());
    }

    #[test]
    fn a_value_counts_when_the_server_leaves_the_channel_open() {
        let key = random_key();
        let server = SshServer::start(&key, Reply::checksum(&helper_checksum()));
        let steps = vec![Step::Out(b"value\n".to_vec()), Step::Exit(0)];
        server.script_command("inspect helper_checksum", steps);
        let target = target(server.port, &server.host_key);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let limit = Duration::from_secs(3);
        let start = Instant::now();
        let call = inspect(&target, Arc::new(key), "helper_checksum", None, limit);
        assert_eq!(runtime.block_on(call), Ok("value".into()));
        assert!(start.elapsed() < CALL_TIMEOUT, "{:?}", start.elapsed());
    }

    #[test]
    fn the_detail_names_the_attempts_and_the_last_failure() {
        let describe = |count, last: Option<&str>| {
            Attempts {
                count,
                last_failure: last.map(str::to_string),
            }
            .describe("x".into())
        };
        assert_eq!(describe(1, None), "x");
        assert_eq!(describe(3, None), "x, after 3 attempts to connect");
        assert_eq!(describe(1, Some("y")), "x, last failure: y");
        assert_eq!(
            describe(2, Some("y")),
            "x, last failure: y, after 2 attempts to connect"
        );
    }

    #[test]
    fn each_fact_with_and_without_its_argument() {
        for fact in [
            "ssh_password_login",
            "helper_checksum",
            "pending",
            "os_release",
            "approver_keys",
            "sshd_host_keys",
            "sshd_match_keywords",
            "active_units",
            "accounts",
            "groups",
            "shells",
            "root_path",
            "shell_settings",
            "sudo_defaults",
            "sudo_rules",
            "package_versions",
            "apt_sources",
            "apt_sources_unsigned",
            "kernel_release",
            "grub_password",
            "apparmor",
        ] {
            assert_eq!(command(fact, None).unwrap(), format!("inspect {fact}"));
            assert!(command(fact, Some("x")).is_err(), "{fact}");
        }
        for (fact, arg) in [
            ("account_state", "root"),
            ("listening", "22"),
            ("package_version", "openssh-server"),
            ("sshd_option", "permitrootlogin"),
            ("unit", "ssh.service"),
            ("file_meta", "passwd"),
            ("glob_meta", "bin_dirs"),
            ("config_value", "faillock deny"),
            ("config_value", "rsyslog $FileCreateMode"),
            ("pam_stack", "common-auth"),
            ("limits", "core"),
            ("nonce", "0123456789abcdef0123456789abcdef"),
            ("sysctl", "net.ipv4.ip_forward"),
            ("sysctl_persisted", "net.ipv4.ip_forward"),
            ("kernel_cmdline", "audit"),
            ("kmod", "usb-storage"),
            ("banner", "issue_net"),
            ("apt_setting", "APT::Periodic::Unattended-Upgrade"),
        ] {
            assert_eq!(
                command(fact, Some(arg)).unwrap(),
                format!("inspect {fact} {arg}")
            );
            assert!(command(fact, None).is_err(), "{fact}");
        }
        assert_eq!(command("fly", None).unwrap_err().reason(), "invalid_fact");
        for fact in Fact::implemented() {
            let alone = command(fact.name(), None).is_ok();
            assert_eq!(alone, fact.reads_alone(), "{fact:?}");
            assert!(alone || !fact.arguments().is_empty(), "{fact:?}");
        }
    }

    /// The helper does not read a declared fact, so the gateway refuses it as an unknown one.
    #[test]
    fn a_declared_fact_is_refused() {
        for fact in Fact::ALL.iter().filter(|f| !f.is_implemented()) {
            for argument in [None, Some("x")] {
                let refused = command(fact.name(), argument).unwrap_err();
                assert_eq!(refused.reason(), "invalid_fact", "{fact:?}");
                let unknown = format!("unknown fact {:?}", fact.name());
                assert_eq!(refused.detail(), unknown);
            }
        }
    }

    #[test]
    fn argument_forms_at_their_edges() {
        let port = |p: &str| command("listening", Some(p)).is_ok();
        assert!(!port("0"));
        assert!(port("1"));
        assert!(port("65535"));
        assert!(!port("65536"));
        assert!(!port("022"));
        assert!(!port(""));
        assert!(!port("+1"));
        assert!(!port("100000"));

        let account = |a: &str| command("account_state", Some(a)).is_ok();
        assert!(account(&format!("a{}", "b".repeat(31))));
        assert!(!account(&format!("a{}", "b".repeat(32))));
        assert!(account("_svc-1"));
        assert!(!account("1abc"));
        assert!(!account("Root"));
        assert!(!account("a b"));

        let package = |p: &str| command("package_version", Some(p)).is_ok();
        assert!(package("libc6"));
        assert!(package("g++"));
        assert!(!package("a"));
        assert!(!package("openssh;rm"));
        assert!(!package(".a"));

        let unit = |u: &str| command("unit", Some(u)).is_ok();
        assert!(unit(&format!("{}.service", "a".repeat(128))));
        assert!(!unit(&format!("{}.service", "a".repeat(129))));
        assert!(unit("-.mount"));
        assert!(!unit("ssh"));
        assert!(!unit("*.service"));

        // A key of the fact's own table, never a path or a key of the other table.
        assert!(command("file_meta", Some("/etc/passwd")).is_err());
        assert!(command("file_meta", Some("bin_dirs")).is_err());
        assert!(command("glob_meta", Some("/bin")).is_err());
        assert!(command("glob_meta", Some("passwd")).is_err());
    }

    /// A helper that prints a long reason gives a `detail` of at most `MAX_DETAIL` bytes, also in a
    /// batch, where a failed entry can be longer than the limit of its fact.
    #[test]
    fn the_text_of_a_failed_read_is_cut() {
        let reads = [
            ReadKey {
                fact: Fact::OsRelease,
                words: Vec::new(),
            },
            ReadKey {
                fact: Fact::Pending,
                words: Vec::new(),
            },
        ];
        let long = "\u{1}".repeat(Fact::OsRelease.max_output() + 1);
        let entry = |index: usize, status: EntryStatus| {
            format!("{}{long}\n", batch::header(index, status, long.len()))
        };
        let out = entry(1, EntryStatus::Cannot) + &entry(2, EntryStatus::Refused);
        let results = batch_results(&reads, out.as_bytes(), None).unwrap();
        let cut = "\u{1}".repeat(MAX_DETAIL);
        assert_eq!(
            results,
            [
                Err(ReadError::CannotRead(cut.clone())),
                Err(ReadError::HelperRefused(cut))
            ]
        );
        // A character that the cut would split goes whole, and one that ends there stays.
        let head = "a".repeat(MAX_DETAIL - 1);
        assert_eq!(first_line(format!("{head}é").as_bytes()), head);
        let head = "a".repeat(MAX_DETAIL - 2);
        assert_eq!(
            first_line(format!("{head}éb").as_bytes()),
            format!("{head}é")
        );
    }

    const TWO_FILES: &str = "/bin link 0777 root root\n/sbin link 0777 root root";

    #[test]
    fn only_glob_meta_of_the_file_facts_has_several_lines() {
        let out = format!("{TWO_FILES}\n");
        assert_eq!(
            outcome("glob_meta", Some(0), out.as_bytes(), b""),
            Ok(TWO_FILES.to_string())
        );
        let two = b"file 0644 root root\nfile 0644 root root\n";
        assert_eq!(
            outcome("file_meta", Some(0), two, b""),
            Err(ReadError::HelperFailed(
                "the helper printed more than one line".into()
            ))
        );
        assert_eq!(
            outcome("file_meta", Some(0), &two[..20], b""),
            Ok("file 0644 root root".to_string())
        );
    }

    /// In a batch, the value of `glob_meta` keeps its lines and has its own limit.
    #[test]
    fn a_batch_reads_the_file_facts() {
        let word = |fact, word: &str| ReadKey {
            fact,
            words: vec![word.to_string()],
        };
        let reads = [
            word(Fact::GlobMeta, "bin_dirs"),
            word(Fact::FileMeta, "passwd"),
        ];
        assert_eq!(batch_output_limit(&reads), 262_144 + 65_536 + 2 * 32);
        let entry = |index: usize, bytes: &str| {
            let header = batch::header(index, EntryStatus::Ok, bytes.len());
            format!("{header}{bytes}\n")
        };
        let out = entry(1, TWO_FILES) + &entry(2, "absent");
        assert_eq!(
            batch_results(&reads, out.as_bytes(), None).unwrap(),
            [Ok(TWO_FILES.to_string()), Ok("absent".to_string())]
        );
        // An entry of 100 KiB fits `glob_meta` and is over the limit of `file_meta`.
        let long = "a".repeat(100 * 1024);
        let out = entry(1, &long) + &entry(2, &long);
        let results = batch_results(&reads, out.as_bytes(), None).unwrap();
        assert_eq!(results[0], Ok(long));
        assert_eq!(
            results[1],
            Err(ReadError::HelperFailed(
                "the output is over 65536 bytes".into()
            ))
        );
    }

    #[test]
    fn the_two_words_of_config_value() {
        let config = |a: &str| command("config_value", Some(a)).is_ok();
        assert!(config("coredump Storage"));
        for bad in [
            "coredump",
            "coredump  Storage",
            " coredump Storage",
            "coredump Storage ",
            "coredump\tStorage",
            "coredump Storage x",
            "coredump minlen",
            "",
        ] {
            assert!(!config(bad), "{bad:?}");
        }
    }

    /// Refusal lines of a helper for a fact, and whether each is one of a table from before the id.
    const UNKNOWN_IDS: [(&str, &str, bool); 16] = [
        (
            "file_meta",
            "seawall-helper: the path id is not valid",
            true,
        ),
        (
            "glob_meta",
            "seawall-helper: the glob id is not valid",
            true,
        ),
        (
            "config_value",
            "seawall-helper: the file id with its key is not valid",
            true,
        ),
        (
            "pam_stack",
            "seawall-helper: the PAM service is not valid",
            true,
        ),
        (
            "kernel_cmdline",
            "seawall-helper: the boot parameter is not valid",
            true,
        ),
        ("banner", "seawall-helper: the banner id is not valid", true),
        (
            "apt_setting",
            "seawall-helper: the APT key is not valid",
            true,
        ),
        // The line of another fact, and one with other text before, after or in it.
        (
            "file_meta",
            "seawall-helper: the glob id is not valid",
            false,
        ),
        (
            "account_state",
            "seawall-helper: the path id is not valid",
            false,
        ),
        (
            "file_meta",
            "seawall-helper: the path id is not valid x",
            false,
        ),
        ("file_meta", "the path id is not valid", false),
        (
            "file_meta",
            "seawall-helper: file_meta takes one path id",
            false,
        ),
        // No table holds the argument of these facts.
        (
            "limits",
            "seawall-helper: the limit item is not valid",
            false,
        ),
        (
            "account_state",
            "seawall-helper: the account name is not valid",
            false,
        ),
        ("unit", "seawall-helper: the unit name is not valid", false),
        ("unit", "seawall-helper: ", false),
    ];

    #[test]
    fn exit_statuses_map_to_reasons() {
        let sum = "4bbdfbbcc1893d63c31102b7e3146271b3b492d71f30bc0612dad6782990378e";
        assert_eq!(
            outcome(
                "helper_checksum",
                Some(0),
                format!("{sum}\n").as_bytes(),
                b""
            ),
            Ok(sum.to_string())
        );
        assert_eq!(
            outcome(
                "helper_checksum",
                Some(1),
                b"",
                b"seawall-helper: cannot read x\nmore\n"
            ),
            Err(ReadError::CannotRead(
                "seawall-helper: cannot read x".into()
            ))
        );
        let long = format!("/{} line 1", "a".repeat(protocol::MAX_PLACE));
        for (place, tells) in [
            ("/root/.bashrc line 12", true),
            ("", false),
            ("/etc/a\u{1b}[2J line 1", false),
            (&long, false),
        ] {
            let line = format!("seawall-helper: cannot read shell_settings: cannot tell: {place}");
            let error = if tells {
                ReadError::CannotTell(line.clone())
            } else {
                ReadError::CannotRead(line.clone())
            };
            assert_eq!(
                outcome("shell_settings", Some(1), b"", line.as_bytes()),
                Err(error),
                "{place:?}"
            );
        }
        assert_eq!(
            outcome(
                "helper_checksum",
                Some(64),
                b"",
                b"seawall-helper: unknown fact\n"
            )
            .unwrap_err()
            .reason(),
            "helper_refused"
        );
        // Another fact that the helper does not know is newer than the helper.
        assert_eq!(
            outcome(
                "sshd_option",
                Some(64),
                b"",
                b"seawall-helper: unknown fact\n"
            ),
            Err(ReadError::HelperTooOld(
                "seawall-helper: unknown fact".into()
            ))
        );
        for line in ["seawall-helper: unknown fact x", "seawall-helper: refused"] {
            let error = outcome("sshd_option", Some(64), b"", line.as_bytes()).unwrap_err();
            assert_eq!(error, ReadError::HelperRefused(line.into()));
        }
        for (fact, line, too_old) in UNKNOWN_IDS {
            let error = outcome(fact, Some(64), b"", format!("{line}\n").as_bytes()).unwrap_err();
            let want = if too_old {
                ReadError::HelperTooOld(line.into())
            } else {
                ReadError::HelperRefused(line.into())
            };
            assert_eq!(error, want, "{fact}");
        }
        assert_eq!(
            outcome("helper_checksum", Some(2), b"x\n", b"")
                .unwrap_err()
                .reason(),
            "helper_failed"
        );
        // A cut answer is never a value, also when a part of it arrived.
        assert_eq!(
            outcome(
                "sshd_option",
                Some(protocol::EXIT_UNKNOWN as u32),
                b"yes\n",
                b""
            )
            .unwrap_err(),
            ReadError::HelperFailed("the helper exited 4".into())
        );
        assert_eq!(
            outcome("helper_checksum", None, b"x\n", b"")
                .unwrap_err()
                .reason(),
            "helper_failed"
        );
        assert_eq!(
            outcome("helper_checksum", Some(0), b"", b"")
                .unwrap_err()
                .reason(),
            "helper_failed"
        );
        assert_eq!(
            outcome("helper_checksum", Some(0), b"\n", b"")
                .unwrap_err()
                .reason(),
            "helper_failed"
        );
        assert_eq!(
            outcome("helper_checksum", Some(0), b"a\nb\n", b"")
                .unwrap_err()
                .reason(),
            "helper_failed"
        );
        assert_eq!(
            outcome("pending", Some(0), b"a\nb\n", b""),
            Ok("a\nb".to_string())
        );
        assert_eq!(
            outcome("approver_keys", Some(0), b"a x\nb y\n", b""),
            Ok("a x\nb y".to_string())
        );
        assert_eq!(
            outcome("sshd_option", Some(0), b"22\n2222\n", b""),
            Ok("22\n2222".to_string())
        );
        assert_eq!(
            outcome("sshd_match_keywords", Some(0), b"banner\nport\n", b""),
            Ok("banner\nport".to_string())
        );
        for fact in ["listening_ports", "seawall_tables"] {
            assert_eq!(
                outcome(fact, Some(0), b"a x\nb y\n", b""),
                Ok("a x\nb y".to_string()),
                "{fact}"
            );
        }
        assert_eq!(
            outcome("firewall_input", Some(0), b"a x\nb y\n", b"")
                .unwrap_err()
                .reason(),
            "helper_failed"
        );
        let units = "a.service simple active running 0\nb.service - failed failed 0";
        assert_eq!(
            outcome(
                "active_units",
                Some(0),
                format!("{units}\n").as_bytes(),
                b""
            ),
            Ok(units.to_string())
        );
        for (fact, value) in [
            ("sudo_defaults", "env_reset - all\nuse_pty - all"),
            (
                "sudo_rules",
                "/etc/sudoers root ALL:ALL - ALL\n/etc/sudoers %sudo ALL:ALL - ALL",
            ),
            (
                "package_versions",
                "a all 1 a 1 installed\nb all 1 b 1 unpacked",
            ),
            (
                "apt_sources",
                "deb http://h.example/d x main\ndeb http://h.example/d ./ -",
            ),
        ] {
            assert_eq!(
                outcome(fact, Some(0), format!("{value}\n").as_bytes(), b""),
                Ok(value.to_string())
            );
        }
        assert_eq!(
            outcome("unit", Some(0), b"enabled active\nenabled active\n", b"")
                .unwrap_err()
                .reason(),
            "helper_failed"
        );
    }

    #[test]
    fn several_lines_only_for_the_facts_that_have_them() {
        for fact in Fact::implemented() {
            let value = outcome(fact.name(), Some(0), b"a\nb\n", b"");
            if fact.value_form().multi_line() {
                assert_eq!(value, Ok("a\nb".to_string()), "{fact:?}");
            } else {
                assert_eq!(value.unwrap_err().reason(), "helper_failed", "{fact:?}");
            }
        }
    }

    /// A test SSH server on `127.0.0.1` that accepts only `seawall-write` with `key`. It
    /// answers no command: the test only signs in.
    #[derive(Clone)]
    struct WriteOnly {
        key: russh::keys::PublicKey,
    }

    impl russh::server::Handler for WriteOnly {
        type Error = russh::Error;

        async fn auth_publickey(
            &mut self,
            user: &str,
            key: russh::server::VerifiedPublicKey<'_>,
        ) -> Result<russh::server::Auth, Self::Error> {
            if user == "seawall-write" && key.public_key.key_data() == self.key.key_data() {
                Ok(russh::server::Auth::Accept)
            } else {
                Ok(russh::server::Auth::reject())
            }
        }
    }

    #[test]
    fn connect_signs_in_as_the_user_it_is_given() {
        use russh::keys::{Algorithm, PrivateKey};
        let random = || PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let host = random();
        let client_key = Arc::new(random());
        let target = Target {
            name: "t".into(),
            host: "127.0.0.1".into(),
            port: 0,
            host_key: host.public_key().clone(),
            profile: "baseline".into(),
            scan_exclude: Vec::new(),
        };
        let config = Arc::new(russh::server::Config {
            keys: vec![host],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::ZERO),
            ..Default::default()
        });
        let handler = WriteOnly {
            key: client_key.public_key().clone(),
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = Target {
                port: listener.local_addr().unwrap().port(),
                ..target
            };
            tokio::spawn(async move {
                while let Ok((socket, _)) = listener.accept().await {
                    // `run_stream` does not set it, and a client that is gone is no error.
                    let _ = socket.set_nodelay(true);
                    let (config, handler) = (Arc::clone(&config), handler.clone());
                    tokio::spawn(async move {
                        if let Ok(session) =
                            russh::server::run_stream(config, socket, handler).await
                        {
                            let _ = session.await;
                        }
                    });
                }
            });
            let write = connect(
                &target,
                "seawall-write",
                Arc::clone(&client_key),
                CALL_TIMEOUT,
            )
            .await
            .unwrap_or_else(|e| panic!("{e:?}"));
            write.disconnect().await;
            let Err(error) = connect(&target, READ_USER, client_key, CALL_TIMEOUT).await else {
                panic!("the sign-in as {READ_USER} was accepted");
            };
            assert_eq!(error.reason(), "auth_refused");
            assert!(error.detail().contains(READ_USER), "{}", error.detail());
        });
    }

    #[test]
    fn only_a_connect_without_an_answer_says_so() {
        let host = random_key();
        let target = target(22, host.public_key());
        let config = ssh_config(&target, READ_USER, Arc::new(random_key()), CALL_TIMEOUT);
        let detail = String::from("no connection");
        for (no_answer, expected) in [
            (true, ReadError::NoAnswer(detail.clone())),
            (false, ReadError::Unreachable(detail.clone())),
        ] {
            let error = SshError::Unreachable {
                detail: detail.clone(),
                closed_early: false,
                no_answer,
            };
            assert_eq!(connect_failed(&config, error), expected);
        }
    }

    fn read(fact: Fact) -> ReadKey {
        ReadKey {
            fact,
            words: Vec::new(),
        }
    }

    #[test]
    fn the_channel_timeout_of_a_batch() {
        assert_eq!(
            channel_timeout(["helper_checksum", "pending"]),
            BATCH_TIMEOUT
        );
        assert_eq!(BATCH_TIMEOUT, Duration::from_secs(120));
        assert_eq!(
            channel_timeout(["helper_checksum", "scan"]),
            SCAN_BATCH_TIMEOUT
        );
        assert_eq!(SCAN_BATCH_TIMEOUT, Duration::from_secs(420));
        assert_eq!(channel_timeout([]), BATCH_TIMEOUT);
    }

    #[test]
    fn the_output_limit_of_a_batch() {
        assert_eq!(batch_output_limit(&[read(Fact::Pending)]), 65_568);
        assert_eq!(
            batch_output_limit(&[read(Fact::ListeningPorts), read(Fact::Pending)]),
            262_176 + 65_568
        );
        assert_eq!(batch_output_limit(&[read(Fact::ActiveUnits)]), 262_176);
        assert_eq!(batch_output_limit(&[read(Fact::PamStack)]), 262_176);
        assert_eq!(
            batch_output_limit(&[read(Fact::Accounts), read(Fact::Shells)]),
            262_176 + 65_568
        );
        let full = vec![read(Fact::Pending); batch::MAX_LINES];
        assert_eq!(batch_output_limit(&full), MAX_BATCH_OUTPUT);
        assert_eq!(MAX_BATCH_OUTPUT, 24 * 1024 * 1024);
        let longest = batch::header(batch::MAX_LINES, EntryStatus::Skipped, 4_194_304);
        assert_eq!(longest.len(), 29);
        assert!(longest.len() <= BATCH_HEADER_BYTES);
    }

    #[test]
    fn a_missing_read_after_the_deadline_or_the_channel_timeout() {
        let deadline = missing_read(true, BATCH_TIMEOUT);
        assert_eq!(deadline.reason(), "deadline");
        let timeout = missing_read(false, Duration::from_secs(60));
        assert_eq!(timeout.reason(), "unreachable");
        assert_eq!(timeout.detail(), "no result within 60 seconds");
    }

    #[test]
    fn the_walk_keeps_only_whole_entries() {
        let one = format!("{}yes\n", batch::header(1, EntryStatus::Ok, 3));
        let two = format!("{one}{}none\n", batch::header(2, EntryStatus::Ok, 4));
        assert_eq!(whole_entries(two.as_bytes()), two.len());
        // Cut between two entries.
        assert_eq!(whole_entries(one.as_bytes()), one.len());
        // Cut inside a header line.
        let in_header = format!("{one}#seawall 2 0");
        assert_eq!(whole_entries(in_header.as_bytes()), one.len());
        // Cut inside the bytes of an entry, and before its closing line feed.
        let in_bytes = format!("{one}{}no", batch::header(2, EntryStatus::Ok, 4));
        assert_eq!(whole_entries(in_bytes.as_bytes()), one.len());
        let no_feed = format!("{one}{}none", batch::header(2, EntryStatus::Ok, 4));
        assert_eq!(whole_entries(no_feed.as_bytes()), one.len());
        assert_eq!(whole_entries(b""), 0);
        // A whole header line with no length is left to the framing check.
        let bad = format!("{one}#seawall 2 0 x\n");
        assert_eq!(whole_entries(bad.as_bytes()), bad.len());
        // A length that would wrap the offset ends the walk after the last whole entry.
        let wraps = format!("{one}#seawall 2 0 {}\n", usize::MAX - 40);
        assert_eq!(whole_entries(wraps.as_bytes()), one.len());
        let huge = format!("{one}#seawall 2 0 {}\n", usize::MAX);
        assert_eq!(whole_entries(huge.as_bytes()), one.len());
        let reads = [read(Fact::SshPasswordLogin), read(Fact::Pending)];
        let missing = missing_read(true, BATCH_TIMEOUT);
        assert_eq!(
            batch_results(&reads, bad.as_bytes(), Some(missing.clone()))
                .unwrap_err()
                .reason(),
            "helper_failed"
        );
        let cut = &in_bytes.as_bytes()[..whole_entries(in_bytes.as_bytes())];
        assert_eq!(
            batch_results(&reads, cut, Some(missing.clone())).unwrap(),
            vec![Ok("yes".to_string()), Err(missing)]
        );
        assert_eq!(
            batch_results(&reads, cut, None).unwrap_err().reason(),
            "helper_failed"
        );
    }

    #[test]
    fn each_entry_maps_as_a_single_inspect() {
        let entry = |status, bytes: &'static [u8]| batch::Entry {
            index: 1,
            status,
            bytes,
        };
        let at_limit: &'static [u8] = Box::leak(vec![b'a'; MAX_OUTPUT - 1].into_boxed_slice());
        let over: &'static [u8] = Box::leak(vec![b'a'; MAX_OUTPUT].into_boxed_slice());
        let value = entry_value(Fact::Pending, &entry(EntryStatus::Ok, at_limit)).unwrap();
        assert_eq!(value.len(), MAX_OUTPUT - 1);
        let error = entry_value(Fact::Pending, &entry(EntryStatus::Ok, over)).unwrap_err();
        assert_eq!(error.reason(), "helper_failed");
        assert_eq!(
            error.detail(),
            format!("the output is over {MAX_OUTPUT} bytes")
        );
        // The limit is the fact's own.
        let long: &'static [u8] = Box::leak(vec![b'a'; 262_144].into_boxed_slice());
        for fact in [
            Fact::ListeningPorts,
            Fact::ActiveUnits,
            Fact::Accounts,
            Fact::Groups,
        ] {
            let read = |bytes| entry_value(fact, &entry(EntryStatus::Ok, bytes));
            assert_eq!(read(&long[..262_143]).unwrap().len(), 262_143);
            let error = read(long).unwrap_err();
            assert_eq!(error.reason(), "helper_failed");
            assert_eq!(error.detail(), "the output is over 262144 bytes");
        }
        assert_eq!(
            entry_value(Fact::SshPasswordLogin, &entry(EntryStatus::Ok, b"yes\nno"))
                .unwrap_err()
                .reason(),
            "helper_failed"
        );
        assert_eq!(
            entry_value(Fact::Pending, &entry(EntryStatus::Ok, b"a\nb")),
            Ok("a\nb".to_string())
        );
        assert_eq!(
            entry_value(
                Fact::Pending,
                &entry(EntryStatus::Cannot, b"seawall-helper: x")
            ),
            Err(ReadError::CannotRead("seawall-helper: x".into()))
        );
        assert_eq!(
            entry_value(
                Fact::Pending,
                &entry(EntryStatus::Refused, b"seawall-helper: y")
            ),
            Err(ReadError::HelperRefused("seawall-helper: y".into()))
        );
        let unknown = |fact| {
            entry_value(
                fact,
                &entry(EntryStatus::Refused, b"seawall-helper: unknown fact"),
            )
            .unwrap_err()
        };
        assert_eq!(unknown(Fact::Pending).reason(), "helper_too_old");
        assert_eq!(
            unknown(Fact::Pending).detail(),
            "seawall-helper: unknown fact"
        );
        assert_eq!(unknown(Fact::HelperChecksum).reason(), "helper_refused");
        for (fact, line, too_old) in UNKNOWN_IDS {
            let error = entry_value(
                Fact::from_name(fact).unwrap(),
                &entry(EntryStatus::Refused, line.as_bytes()),
            )
            .unwrap_err();
            let want = if too_old {
                "helper_too_old"
            } else {
                "helper_refused"
            };
            assert_eq!(error.reason(), want, "{fact}: {line}");
            assert_eq!(error.detail(), line);
        }
        let skipped = entry_value(Fact::Pending, &entry(EntryStatus::Skipped, b"")).unwrap_err();
        assert_eq!(skipped.reason(), "deadline");
        assert_eq!(
            skipped.detail(),
            "the helper's batch deadline passed before the read started"
        );
    }

    #[test]
    fn the_input_of_a_batch() {
        let reads = [
            read(Fact::HelperChecksum),
            ReadKey {
                fact: Fact::AccountState,
                words: vec!["root".into()],
            },
        ];
        assert_eq!(
            batch_input(&reads).unwrap(),
            "helper_checksum\naccount_state root\n"
        );
        let two_words = ReadKey {
            fact: Fact::ConfigValue,
            words: vec!["coredump".into(), "Storage".into()],
        };
        assert_eq!(
            batch_input(&[two_words]).unwrap(),
            "config_value coredump Storage\n"
        );
        let refused = ReadKey {
            fact: Fact::AccountState,
            words: vec!["Root".into()],
        };
        assert_eq!(
            batch_input(&[refused]).unwrap_err().reason(),
            "invalid_fact"
        );
        assert_eq!(batch_input(&[]).unwrap_err().reason(), "invalid_fact");
        let too_many = vec![read(Fact::Pending); batch::MAX_LINES + 1];
        assert_eq!(batch_input(&too_many).unwrap_err().reason(), "invalid_fact");
    }

    #[test]
    fn a_missing_read_key_is_read_key_invalid() {
        let error = load_key(Path::new("/nonexistent/seawall-read-key")).unwrap_err();
        assert_eq!(error.reason(), "read_key_invalid");
    }
}
