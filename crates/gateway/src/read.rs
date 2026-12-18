//! Runs `seawall-helper` on a target over SSH, with the pinned host key.
//!
//! The gateway runs `inspect` as `seawall-read` with the read key. The executor connects as
//! `seawall-write` with the write key, runs the gate's `inspect helper_checksum` and then one
//! mode on the same session, through `connect`, `gate_checksum` and `run_command`.
//!
//! On a target, the `authorized_keys` line of each account forces
//! `sudo -n /usr/local/sbin/seawall-helper $SSH_ORIGINAL_COMMAND`, so the command that this
//! module sends holds only the helper's words, such as `inspect helper_checksum`.

use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use russh::client::{self, Handle};
use russh::keys::{PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, Disconnect};

use crate::scope::{self, Target};

/// The user that reads facts on a target.
pub const READ_USER: &str = "seawall-read";
/// How long the TCP connect and the SSH handshake may take.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long one whole call may take, connect included.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(30);
/// The most bytes of stdout, and of stderr, that a call takes.
pub const MAX_OUTPUT: usize = 64 * 1024;

/// The facts of the closed list, as the helper names them.
pub const FACTS: [&str; 7] = [
    "ssh_password_login",
    "account_state",
    "listening",
    "package_version",
    "helper_checksum",
    "pending",
    "os_release",
];

/// Why a call gave no value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadError {
    /// The fact or its argument is not on the closed list. No connection was made.
    InvalidFact(String),
    /// The read key is missing, unreadable or invalid. No connection was made.
    ReadKeyInvalid(String),
    /// A timeout, a refused connection or a failed sign-in.
    Unreachable(String),
    /// The target offered another host key than the pinned one. No command ran.
    HostKeyMismatch { pinned: String, offered: String },
    /// The helper exited 1: it could not read the fact.
    CannotRead(String),
    /// The helper exited 64: it refused the request.
    HelperRefused(String),
    /// Any other exit, no exit status, output over 64 KiB or output of the wrong form.
    HelperFailed(String),
}

impl ReadError {
    /// The reason that the record and the response carry.
    pub fn reason(&self) -> &'static str {
        match self {
            ReadError::InvalidFact(_) => "invalid_fact",
            ReadError::ReadKeyInvalid(_) => "read_key_invalid",
            ReadError::Unreachable(_) => "unreachable",
            ReadError::HostKeyMismatch { .. } => "host_key_mismatch",
            ReadError::CannotRead(_) => "cannot_read",
            ReadError::HelperRefused(_) => "helper_refused",
            ReadError::HelperFailed(_) => "helper_failed",
        }
    }

    /// The text that the record keeps.
    pub fn detail(&self) -> String {
        match self {
            ReadError::InvalidFact(d)
            | ReadError::ReadKeyInvalid(d)
            | ReadError::Unreachable(d)
            | ReadError::CannotRead(d)
            | ReadError::HelperRefused(d)
            | ReadError::HelperFailed(d) => d.clone(),
            ReadError::HostKeyMismatch { pinned, offered } => {
                format!("the target offered {offered}, the pin is {pinned}")
            }
        }
    }
}

/// An account name: `^[a-z_][a-z0-9_-]{0,31}$`.
fn valid_account_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && (b[0].is_ascii_lowercase() || b[0] == b'_')
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-')
}

/// A port: a decimal from 1 to 65535 with no leading zero.
fn valid_port(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 5
        && !s.starts_with('0')
        && s.bytes().all(|c| c.is_ascii_digit())
        && s.parse::<u32>().is_ok_and(|p| p <= 65_535)
}

/// A package name: `^[a-z0-9][a-z0-9+.-]+$`.
fn valid_package_name(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|&c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'+' || c == b'.' || c == b'-'
        })
}

/// The helper's words for a fact and its argument, checked with the forms of the helper.
pub fn command(fact: &str, argument: Option<&str>) -> Result<String, ReadError> {
    if !FACTS.contains(&fact) {
        return Err(ReadError::InvalidFact(format!("unknown fact {fact:?}")));
    }
    let check: Option<fn(&str) -> bool> = match fact {
        "ssh_password_login" | "helper_checksum" | "pending" | "os_release" => None,
        "account_state" => Some(valid_account_name),
        "listening" => Some(valid_port),
        "package_version" => Some(valid_package_name),
        _ => return Err(ReadError::InvalidFact(format!("unknown fact {fact:?}"))),
    };
    match (check, argument) {
        (None, None) => Ok(format!("inspect {fact}")),
        (None, Some(_)) => Err(ReadError::InvalidFact(format!("{fact} takes no argument"))),
        (Some(_), None) => Err(ReadError::InvalidFact(format!("{fact} needs an argument"))),
        (Some(valid), Some(arg)) if valid(arg) => Ok(format!("inspect {fact} {arg}")),
        (Some(_), Some(arg)) => Err(ReadError::InvalidFact(format!(
            "the argument {arg:?} of {fact} is not valid"
        ))),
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

/// The value of a finished call from the exit status and the output of the helper.
pub fn outcome(
    fact: &str,
    exit: Option<u32>,
    stdout: &[u8],
    stderr: &[u8],
) -> Result<String, ReadError> {
    match exit {
        Some(0) => {}
        Some(1) => return Err(ReadError::CannotRead(first_line(stderr))),
        Some(64) => return Err(ReadError::HelperRefused(first_line(stderr))),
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
    if fact != "pending" && value.contains('\n') {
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

/// The session config of a call: the inactivity timeout of the whole call.
pub fn call_config() -> Arc<client::Config> {
    Arc::new(client::Config {
        inactivity_timeout: Some(CALL_TIMEOUT),
        ..Default::default()
    })
}

/// The SSH client handler: it accepts only the pinned host key, and keeps the fingerprint of
/// any other key that the target offers.
struct Pin {
    target: Target,
    offered: Arc<Mutex<Option<String>>>,
}

impl client::Handler for Pin {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let fingerprint = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                if scope::same_key(&self.target.host_key, key) {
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

/// A signed-in SSH session to one target, whose host key matched the pin.
pub struct Connection {
    handle: Handle<Pin>,
}

impl Connection {
    /// Ends the session. An error does not matter here, so it is dropped.
    pub async fn disconnect(self) {
        let _ = self
            .handle
            .disconnect(Disconnect::ByApplication, "", "en")
            .await;
    }
}

/// The exit status and the output of one command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    /// `None` when the channel closed with no exit status.
    pub exit: Option<u32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Why a command gave no `Output`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunError {
    /// Opening the channel or sending the command failed, so the command did not start.
    NotStarted(String),
    /// The command started, and its stdout or its stderr went over `MAX_OUTPUT`.
    OutputTooLong,
    /// The command started and did not end within its timeout.
    TimedOut(Duration),
}

/// Connects to the target, accepts only the pinned host key and signs in as `user` with
/// `key`. The TCP connect and the SSH handshake have `CONNECT_TIMEOUT`. A host key that
/// differs from the pin is `HostKeyMismatch`, and every other failure is `Unreachable`.
pub async fn connect(
    target: &Target,
    user: &str,
    key: Arc<PrivateKey>,
    config: Arc<client::Config>,
) -> Result<Connection, ReadError> {
    let offered = Arc::new(Mutex::new(None));
    let handler = Pin {
        target: target.clone(),
        offered: Arc::clone(&offered),
    };
    let connect = client::connect(config, (target.host.as_str(), target.port), handler);
    let connected = tokio::time::timeout(CONNECT_TIMEOUT, connect).await;
    let mismatch = offered
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    if let Some(offered) = mismatch {
        return Err(ReadError::HostKeyMismatch {
            pinned: scope::fingerprint(&target.host_key),
            offered,
        });
    }
    let mut handle = match connected {
        Ok(Ok(handle)) => handle,
        Ok(Err(e)) => return Err(ReadError::Unreachable(format!("connecting: {e}"))),
        Err(_) => {
            return Err(ReadError::Unreachable(format!(
                "no connection within {} seconds",
                CONNECT_TIMEOUT.as_secs()
            )));
        }
    };
    let signed_in = match handle
        .authenticate_publickey(user, PrivateKeyWithHashAlg::new(key, None))
        .await
    {
        Ok(auth) if auth.success() => Ok(()),
        Ok(_) => Err(ReadError::Unreachable(format!(
            "the target refused the sign-in as {user}"
        ))),
        Err(e) => Err(ReadError::Unreachable(format!("signing in as {user}: {e}"))),
    };
    let connection = Connection { handle };
    match signed_in {
        Ok(()) => Ok(connection),
        Err(e) => {
            connection.disconnect().await;
            Err(e)
        }
    }
}

/// Runs one command on a connected session and returns its exit status and output, for the
/// caller to map. The command has `timeout` from the moment it is sent.
pub async fn run_command(
    connection: &mut Connection,
    command: &str,
    timeout: Duration,
) -> Result<Output, RunError> {
    let mut channel = connection
        .handle
        .channel_open_session()
        .await
        .map_err(|e| RunError::NotStarted(format!("opening a channel: {e}")))?;
    channel
        .exec(true, command)
        .await
        .map_err(|e| RunError::NotStarted(format!("starting the command: {e}")))?;
    let read = async {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit = None;
        while let Some(msg) = channel.wait().await {
            let (buf, data) = match msg {
                ChannelMsg::Data { ref data } => (&mut stdout, data),
                ChannelMsg::ExtendedData { ref data, ext: 1 } => (&mut stderr, data),
                ChannelMsg::ExitStatus { exit_status } => {
                    exit = Some(exit_status);
                    continue;
                }
                _ => continue,
            };
            if buf.len() + data.len() > MAX_OUTPUT {
                return Err(RunError::OutputTooLong);
            }
            buf.extend_from_slice(data);
        }
        Ok(Output {
            exit,
            stdout,
            stderr,
        })
    };
    tokio::time::timeout(timeout, read)
        .await
        .unwrap_or(Err(RunError::TimedOut(timeout)))
}

/// The `ReadError` of a read whose command gave no output.
fn read_failed(error: RunError) -> ReadError {
    match error {
        RunError::NotStarted(detail) => ReadError::Unreachable(detail),
        RunError::OutputTooLong => {
            ReadError::HelperFailed(format!("the output is over {MAX_OUTPUT} bytes"))
        }
        RunError::TimedOut(timeout) => {
            ReadError::Unreachable(format!("no result within {} seconds", timeout.as_secs()))
        }
    }
}

/// Runs the checked command of a fact on a connected session and maps its result as `inspect`
/// does.
async fn read_fact(
    connection: &mut Connection,
    fact: &str,
    command: &str,
) -> Result<String, ReadError> {
    let output = run_command(connection, command, CALL_TIMEOUT)
        .await
        .map_err(read_failed)?;
    outcome(fact, output.exit, &output.stdout, &output.stderr)
}

/// The gate's read on a connected session: `inspect helper_checksum`, with the call timeout,
/// the output limit and the exit-status mapping of `inspect`. It returns the installed
/// checksum for the caller to compare with `scope::expected_helper_checksum`.
pub async fn gate_checksum(connection: &mut Connection) -> Result<String, ReadError> {
    let command = command("helper_checksum", None)?;
    read_fact(connection, "helper_checksum", &command).await
}

/// Runs `seawall-helper inspect <fact> [<argument>]` on the target as `seawall-read` and
/// returns the value. The fact and its argument are checked before any connection.
pub async fn inspect(
    target: &Target,
    key: Arc<PrivateKey>,
    fact: &str,
    argument: Option<&str>,
) -> Result<String, ReadError> {
    let command = command(fact, argument)?;
    let call = async {
        let mut connection = connect(target, READ_USER, key, call_config()).await?;
        let result = read_fact(&mut connection, fact, &command).await;
        connection.disconnect().await;
        result
    };
    match tokio::time::timeout(CALL_TIMEOUT, call).await {
        Ok(result) => result,
        Err(_) => Err(ReadError::Unreachable(format!(
            "no result within {} seconds",
            CALL_TIMEOUT.as_secs()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_fact_with_and_without_its_argument() {
        for fact in [
            "ssh_password_login",
            "helper_checksum",
            "pending",
            "os_release",
        ] {
            assert_eq!(command(fact, None).unwrap(), format!("inspect {fact}"));
            assert!(command(fact, Some("x")).is_err(), "{fact}");
        }
        for (fact, arg) in [
            ("account_state", "root"),
            ("listening", "22"),
            ("package_version", "openssh-server"),
        ] {
            assert_eq!(
                command(fact, Some(arg)).unwrap(),
                format!("inspect {fact} {arg}")
            );
            assert!(command(fact, None).is_err(), "{fact}");
        }
        assert_eq!(command("fly", None).unwrap_err().reason(), "invalid_fact");
        assert_eq!(FACTS.len(), 7);
        for fact in FACTS {
            let ok = ["root", "22", "libc6"]
                .iter()
                .any(|arg| command(fact, Some(arg)).is_ok())
                || command(fact, None).is_ok();
            assert!(ok, "{fact}");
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
    }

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
        assert_eq!(
            outcome("helper_checksum", Some(2), b"x\n", b"")
                .unwrap_err()
                .reason(),
            "helper_failed"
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
                call_config(),
            )
            .await
            .unwrap_or_else(|e| panic!("{e:?}"));
            write.disconnect().await;
            let Err(error) = connect(&target, READ_USER, client_key, call_config()).await else {
                panic!("the sign-in as {READ_USER} was accepted");
            };
            assert_eq!(error.reason(), "unreachable");
            assert!(error.detail().contains(READ_USER), "{}", error.detail());
        });
    }

    #[test]
    fn a_missing_read_key_is_read_key_invalid() {
        let error = load_key(Path::new("/nonexistent/seawall-read-key")).unwrap_err();
        assert_eq!(error.reason(), "read_key_invalid");
    }
}
