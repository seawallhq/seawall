//! The health checks of a plan: `ssh_reconnect` and `tcp_connect`. The step type of the fix
//! gives them (`StepType::health` in crates/protocol). The fix flow runs them from the tool's
//! machine after it applies a step, and writes the `Outcome` to the `outputs` of the step's
//! record line.
//!
//! Each check runs under a time limit that the caller gives and ends in a pass or a fail with a
//! reason. `ssh_reconnect` tries again, inside its limit, while the target refuses, resets or closes
//! the connection before it shows its host key, because the step before it can reload sshd. Neither
//! check holds a lock or writes the record. See docs/designs/seawall.md, "Closed lists"
//! (the Health types), "Check files" (the health checks of each step), "Processes on the tool's
//! machine" (the gateway service) and "Detailed Implementation Plan", "5. `crates/gateway/`".

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use protocol::sums::{HelperSums, SumMatch};
use russh::keys::PrivateKey;
use serde_json::{Value, json};
use tokio::net::TcpStream;

use crate::read::{self, Attempts};
use crate::scope::{self, Target};

/// The production limit of `ssh_reconnect`. It is below `read::CALL_TIMEOUT`, so this limit
/// ends first and a stalled call gives `timeout`.
pub const SSH_RECONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// The production limit of `tcp_connect`.
pub const TCP_CONNECT_TIMEOUT: Duration = read::CONNECT_TIMEOUT;

/// The result of one health check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// Whether the check passed.
    pub passed: bool,
    /// Why the check failed. A pass has none.
    pub reason: Option<&'static str>,
    /// What the check saw: fingerprints, checksums and addresses, never key material.
    pub detail: String,
}

impl Outcome {
    fn pass(detail: String) -> Outcome {
        Outcome {
            passed: true,
            reason: None,
            detail,
        }
    }

    fn fail(reason: &'static str, detail: String) -> Outcome {
        Outcome {
            passed: false,
            reason: Some(reason),
            detail,
        }
    }

    fn timeout(limit: Duration) -> Outcome {
        let limit = if limit.subsec_nanos() == 0 {
            format!("{} seconds", limit.as_secs())
        } else {
            format!("{} milliseconds", limit.as_millis())
        };
        Outcome::fail("timeout", format!("no result within {limit}"))
    }

    /// The `outputs` of a record line for this outcome of `health` with its argument.
    pub fn outputs(&self, health: &str, argument: Option<&str>) -> Value {
        json!({
            "health": health,
            "argument": argument,
            "passed": self.passed,
            "reason": self.reason,
            "detail": self.detail,
        })
    }
}

/// Makes a new SSH connection to the target as `seawall-read`, accepts only the pinned host key
/// and reads the checksum of the installed helper, as `scope_check` does. It passes only when the
/// checksum is a current line of `helper/SHA256SUMS`, the helper that ships with the tool. A
/// helper of `helper/SHA256SUMS.previous` fails: the executor refuses it, and a fix flow needs a
/// target that the executor accepts.
///
/// A connection that fails before the host key is seen is tried again until `limit` ends, as
/// `read::connect_again` says, and the check then fails with `timeout`. Every other failure ends the
/// check at once. The detail says how many attempts there were when there was more than one.
pub async fn ssh_reconnect(target: &Target, key: Arc<PrivateKey>, limit: Duration) -> Outcome {
    reconnect_with(target, key, limit, scope::expected_helper_checksums()).await
}

/// `ssh_reconnect` against the checksums `sums`, so the tests can give a previous helper.
async fn reconnect_with(
    target: &Target,
    key: Arc<PrivateKey>,
    limit: Duration,
    sums: &HelperSums,
) -> Outcome {
    let mut attempts = Attempts::default();
    let read = async {
        let inactivity = read::CALL_TIMEOUT;
        let mut connection =
            read::connect_again(target, read::READ_USER, key, inactivity, &mut attempts).await?;
        let result = read::gate_checksum(&mut connection).await;
        connection.disconnect().await;
        result
    };
    let result = tokio::time::timeout(limit, read).await;
    let mut outcome = match result {
        Err(_) => Outcome::timeout(limit),
        Ok(Err(e)) => Outcome::fail(e.reason(), e.detail()),
        Ok(Ok(installed)) => {
            let expected = format!(
                "expected helper checksum {}, installed {installed}",
                scope::current_checksums_text(sums)
            );
            match sums.matches(&installed) {
                SumMatch::Current(_) => Outcome::pass(format!(
                    "host key {}, helper checksum {installed}",
                    scope::fingerprint(&target.host_key)
                )),
                SumMatch::Previous(_) => Outcome::fail(
                    "helper_checksum_mismatch",
                    format!("{expected}, {PREVIOUS_HELPER}"),
                ),
                SumMatch::Unknown => Outcome::fail("helper_checksum_mismatch", expected),
            }
        }
    };
    outcome.detail = attempts.describe(outcome.detail);
    outcome
}

/// The end of the fail detail of `ssh_reconnect` for a helper of `helper/SHA256SUMS.previous`.
const PREVIOUS_HELPER: &str = "the installed checksum is the previous release's helper";

/// Makes one TCP connection from the tool's machine to `port` on the target and closes it at
/// once, with nothing sent. The name lookup of the host runs inside the limit.
pub async fn tcp_connect(target: &Target, port: u16, limit: Duration) -> Outcome {
    let connect = TcpStream::connect((target.host.as_str(), port));
    connect_outcome(&target.host, port, connect, limit).await
}

/// The outcome of a TCP connect to `host` on `port` that must end within `limit`.
async fn connect_outcome(
    host: &str,
    port: u16,
    connect: impl Future<Output = io::Result<TcpStream>>,
    limit: Duration,
) -> Outcome {
    match tokio::time::timeout(limit, connect).await {
        Err(_) => Outcome::timeout(limit),
        Ok(Err(e)) => Outcome::fail(
            "connect_failed",
            format!("connecting to {host} port {port}: {e}"),
        ),
        Ok(Ok(stream)) => {
            let address = |a: io::Result<SocketAddr>| match a {
                Ok(a) => a.to_string(),
                Err(e) => format!("an unknown address ({e})"),
            };
            let local = address(stream.local_addr());
            let peer = address(stream.peer_addr());
            drop(stream);
            Outcome::pass(format!("connected from {local} to {peer}"))
        }
    }
}

#[cfg(test)]
#[path = "../tests/support/ssh_server.rs"]
mod ssh_server;

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::thread;
    use std::time::Instant;

    #[cfg(target_os = "linux")]
    use nix::sys::socket::{Backlog, listen};
    use russh::keys::PublicKey;

    use super::ssh_server::{Reply, SshServer, helper_checksum, helper_checksum_of, random_key};
    use super::*;

    /// A limit that the pass and fail cases never reach.
    const LONG: Duration = Duration::from_secs(10);
    /// The limit of the timeout cases.
    const SHORT: Duration = Duration::from_millis(300);

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap()
            .block_on(future)
    }

    fn target(port: u16, pin: &PublicKey) -> Target {
        Target {
            name: "web-1".into(),
            host: "127.0.0.1".into(),
            port,
            host_key: pin.clone(),
            profile: "baseline".into(),
        }
    }

    #[test]
    fn ssh_reconnect_passes_with_the_shipped_helper() {
        let key = random_key();
        let server = SshServer::start(&key, Reply::checksum(&helper_checksum()));
        let target = target(server.port, &server.host_key);
        let outcome = block_on(ssh_reconnect(&target, Arc::new(key), LONG));
        assert!(outcome.passed, "{outcome:?}");
        assert_eq!(outcome.reason, None);
        assert!(outcome.detail.contains(&helper_checksum()), "{outcome:?}");
        assert!(
            outcome
                .detail
                .contains(&scope::fingerprint(&server.host_key)),
            "{outcome:?}"
        );
        assert_eq!(server.commands(), ["inspect helper_checksum"]);
        assert_eq!(server.connections(), 1);
    }

    #[test]
    fn ssh_reconnect_passes_on_the_aarch64_line() {
        let key = random_key();
        let arm = helper_checksum_of(protocol::sums::Arch::Aarch64);
        let server = SshServer::start(&key, Reply::checksum(&arm));
        let target = target(server.port, &server.host_key);
        let outcome = block_on(ssh_reconnect(&target, Arc::new(key), LONG));
        assert!(outcome.passed, "{outcome:?}");
        assert!(outcome.detail.contains(&arm), "{outcome:?}");
    }

    #[test]
    fn ssh_reconnect_fails_on_another_helper_checksum() {
        let key = random_key();
        let wrong = "0".repeat(64);
        let server = SshServer::start(&key, Reply::checksum(&wrong));
        let target = target(server.port, &server.host_key);
        let outcome = block_on(ssh_reconnect(&target, Arc::new(key), LONG));
        assert!(!outcome.passed);
        assert_eq!(outcome.reason, Some("helper_checksum_mismatch"));
        assert!(outcome.detail.contains(&helper_checksum()), "{outcome:?}");
        assert!(outcome.detail.contains(&wrong), "{outcome:?}");
        assert!(!outcome.detail.contains(PREVIOUS_HELPER), "{outcome:?}");
        assert!(!outcome.detail.contains("attempts"), "{outcome:?}");
        assert_eq!(server.connections(), 1);
    }

    /// The previous `x86_64` line of `previous_sums`.
    const PREV_X86: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    /// The previous `aarch64` line of `previous_sums`.
    const PREV_ARM: &str = "2222222222222222222222222222222222222222222222222222222222222222";

    /// The shipped current lines, with a previous helper of two fixed lines.
    fn previous_sums() -> HelperSums {
        HelperSums::parse(
            include_str!("../../../helper/SHA256SUMS"),
            &format!("{PREV_X86}  seawall-helper-x86_64\n{PREV_ARM}  seawall-helper-aarch64\n"),
        )
        .unwrap()
    }

    #[test]
    fn ssh_reconnect_fails_on_the_previous_helper_after_an_apply() {
        let sums = previous_sums();
        assert!(matches!(sums.matches(PREV_X86), SumMatch::Previous(_)));
        let key = random_key();
        let server = SshServer::start(&key, Reply::checksum(PREV_X86));
        let target = target(server.port, &server.host_key);
        let outcome = block_on(reconnect_with(&target, Arc::new(key), LONG, &sums));
        assert!(!outcome.passed, "{outcome:?}");
        assert_eq!(outcome.reason, Some("helper_checksum_mismatch"));
        assert!(outcome.detail.contains(PREV_X86), "{outcome:?}");
        assert!(outcome.detail.contains(&helper_checksum()), "{outcome:?}");
        assert!(outcome.detail.contains(PREVIOUS_HELPER), "{outcome:?}");
    }

    #[test]
    fn ssh_reconnect_passes_on_the_current_helper_with_a_previous_one() {
        let sums = previous_sums();
        let key = random_key();
        let server = SshServer::start(&key, Reply::checksum(&helper_checksum()));
        let target = target(server.port, &server.host_key);
        let outcome = block_on(reconnect_with(&target, Arc::new(key), LONG, &sums));
        assert!(outcome.passed, "{outcome:?}");
        assert_eq!(outcome.reason, None);
    }

    #[test]
    fn ssh_reconnect_fails_on_another_host_key() {
        let key = random_key();
        let server = SshServer::start(&key, Reply::checksum(&helper_checksum()));
        let other = random_key();
        let target = target(server.port, other.public_key());
        let outcome = block_on(ssh_reconnect(&target, Arc::new(key), LONG));
        assert!(!outcome.passed);
        assert_eq!(outcome.reason, Some("host_key_mismatch"));
        assert!(
            outcome
                .detail
                .contains(&scope::fingerprint(&server.host_key)),
            "{outcome:?}"
        );
        assert!(server.commands().is_empty());
    }

    #[test]
    fn ssh_reconnect_fails_when_the_helper_cannot_read() {
        let key = random_key();
        let reply = Reply {
            exit: 1,
            stdout: String::new(),
            stderr: "seawall-helper: cannot read the helper\n".into(),
        };
        let server = SshServer::start(&key, reply);
        let target = target(server.port, &server.host_key);
        let outcome = block_on(ssh_reconnect(&target, Arc::new(key), LONG));
        assert!(!outcome.passed);
        assert_eq!(outcome.reason, Some("cannot_read"));
        assert_eq!(outcome.detail, "seawall-helper: cannot read the helper");
        assert_eq!(server.connections(), 1);
    }

    #[test]
    fn ssh_reconnect_passes_after_two_resets() {
        let key = random_key();
        let server = SshServer::start(&key, Reply::checksum(&helper_checksum()));
        server.reset_next(2);
        let target = target(server.port, &server.host_key);
        let outcome = block_on(ssh_reconnect(&target, Arc::new(key), LONG));
        assert!(outcome.passed, "{outcome:?}");
        assert!(
            outcome.detail.ends_with(&format!(
                "{}, after 3 attempts to connect",
                helper_checksum()
            )),
            "{outcome:?}"
        );
        assert_eq!(server.connections(), 3);
        assert_eq!(server.commands(), ["inspect helper_checksum"]);
    }

    #[test]
    fn ssh_reconnect_times_out_when_every_connection_is_reset() {
        let key = random_key();
        let server = SshServer::start(&key, Reply::checksum(&helper_checksum()));
        server.reset_always();
        let target = target(server.port, &server.host_key);
        let limit = Duration::from_secs(1);
        let start = Instant::now();
        let outcome = block_on(ssh_reconnect(&target, Arc::new(key), limit));
        let elapsed = start.elapsed();
        assert!(!outcome.passed);
        assert_eq!(outcome.reason, Some("timeout"), "{outcome:?}");
        assert!(
            elapsed >= limit && elapsed < Duration::from_secs(5),
            "{elapsed:?}"
        );
        assert!(
            outcome
                .detail
                .starts_with("no result within 1 seconds, last failure: connecting: "),
            "{outcome:?}"
        );
        assert!(
            outcome.detail.ends_with(" attempts to connect"),
            "{outcome:?}"
        );
        assert!(server.connections() > 1);
        assert!(server.commands().is_empty());
    }

    #[test]
    fn ssh_reconnect_fails_at_once_on_another_host_key_after_a_reset() {
        let key = random_key();
        let server = SshServer::start(&key, Reply::checksum(&helper_checksum()));
        server.reset_next(1);
        let target = target(server.port, random_key().public_key());
        let outcome = block_on(ssh_reconnect(&target, Arc::new(key), LONG));
        assert_eq!(outcome.reason, Some("host_key_mismatch"), "{outcome:?}");
        assert!(
            outcome.detail.ends_with(", after 2 attempts to connect"),
            "{outcome:?}"
        );
        assert!(!outcome.detail.contains("last failure"), "{outcome:?}");
        assert_eq!(server.connections(), 2);
        assert!(server.commands().is_empty());
    }

    #[test]
    fn ssh_reconnect_tries_a_refused_sign_in_once() {
        let server = SshServer::start(&random_key(), Reply::checksum(&helper_checksum()));
        let target = target(server.port, &server.host_key);
        let outcome = block_on(ssh_reconnect(&target, Arc::new(random_key()), LONG));
        assert_eq!(outcome.reason, Some("unreachable"), "{outcome:?}");
        assert_eq!(
            outcome.detail,
            "the target refused the sign-in as seawall-read"
        );
        assert_eq!(server.connections(), 1);
    }

    #[test]
    fn ssh_reconnect_times_out_on_a_closed_port() {
        // The port of the client's own socket: nothing listens on it, and the open connection keeps
        // it from the servers of the other tests.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let port = client.local_addr().unwrap().port();
        let target = target(port, random_key().public_key());
        let limit = Duration::from_secs(1);
        let outcome = block_on(ssh_reconnect(&target, Arc::new(random_key()), limit));
        drop(client);
        assert_eq!(outcome.reason, Some("timeout"), "{outcome:?}");
        assert!(
            outcome.detail.ends_with(" attempts to connect"),
            "{outcome:?}"
        );
    }

    #[test]
    fn ssh_reconnect_times_out_without_a_banner() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        // The accepted stream stays open until the join below: a dropped stream would give the
        // client an EOF and `unreachable`.
        let accepted = thread::spawn(move || listener.accept().unwrap().0);
        let target = target(port, random_key().public_key());
        let start = Instant::now();
        let outcome = block_on(ssh_reconnect(&target, Arc::new(random_key()), SHORT));
        let elapsed = start.elapsed();
        let stream = accepted.join().unwrap();
        drop(stream);
        assert_eq!(outcome.reason, Some("timeout"), "{outcome:?}");
        assert_eq!(outcome.detail, "no result within 300 milliseconds");
        assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
    }

    #[test]
    fn tcp_connect_passes_on_a_listening_port() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let target = target(1, random_key().public_key());
        let outcome = block_on(tcp_connect(&target, port, LONG));
        assert!(outcome.passed, "{outcome:?}");
        assert_eq!(outcome.reason, None);
        assert!(
            outcome.detail.ends_with(&format!(" to 127.0.0.1:{port}")),
            "{outcome:?}"
        );
        assert!(
            outcome.detail.starts_with("connected from 127.0.0.1:"),
            "{outcome:?}"
        );
    }

    #[test]
    fn tcp_connect_fails_on_a_closed_port() {
        let port = {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let target = target(1, random_key().public_key());
        let outcome = block_on(tcp_connect(&target, port, LONG));
        assert!(!outcome.passed);
        assert_eq!(outcome.reason, Some("connect_failed"), "{outcome:?}");
        assert!(
            outcome
                .detail
                .starts_with(&format!("connecting to 127.0.0.1 port {port}: ")),
            "{outcome:?}"
        );
    }

    /// A listener on `127.0.0.1` that never accepts, with a backlog of 0. A second `listen`
    /// call sets the backlog of a listening socket on Linux.
    #[cfg(target_os = "linux")]
    fn full_listener() -> (TcpListener, SocketAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listen(&listener, Backlog::new(0).unwrap()).unwrap();
        let address = listener.local_addr().unwrap();
        (listener, address)
    }

    /// Linux holds a connect to a full accept queue: it drops the SYN, and the client sends it
    /// again until its time runs out. macOS resets the connection instead, so this test runs on
    /// Linux only, and `tcp_connect_times_out_on_a_held_connect` covers the limit on both.
    #[cfg(target_os = "linux")]
    #[test]
    fn tcp_connect_times_out_on_a_full_accept_queue() {
        let (_listener, address) = full_listener();
        // Connects until one connect hangs: then the queue is full.
        let mut fillers = Vec::new();
        loop {
            match std::net::TcpStream::connect_timeout(&address, Duration::from_millis(200)) {
                Ok(stream) => fillers.push(stream),
                Err(e) if e.kind() == io::ErrorKind::TimedOut => break,
                Err(e) => panic!("a connect to a full queue failed: {e}"),
            }
            assert!(fillers.len() < 16, "the accept queue never filled");
        }
        let target = target(1, random_key().public_key());
        let start = Instant::now();
        let outcome = block_on(tcp_connect(&target, address.port(), SHORT));
        assert_eq!(outcome.reason, Some("timeout"), "{outcome:?}");
        assert_eq!(outcome.detail, "no result within 300 milliseconds");
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    /// A connect that never ends, on every platform: the limit gives `timeout`.
    #[test]
    fn tcp_connect_times_out_on_a_held_connect() {
        let start = Instant::now();
        let held = std::future::pending::<io::Result<TcpStream>>();
        let outcome = block_on(connect_outcome("127.0.0.1", 22, held, SHORT));
        assert_eq!(outcome.reason, Some("timeout"), "{outcome:?}");
        assert_eq!(outcome.detail, "no result within 300 milliseconds");
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn outputs_keys_in_order() {
        let pass = Outcome::pass("connected".into()).outputs("tcp_connect", Some("22"));
        assert_eq!(
            pass.to_string(),
            r#"{"argument":"22","detail":"connected","health":"tcp_connect","passed":true,"reason":null}"#
        );
        let fail = Outcome::timeout(SSH_RECONNECT_TIMEOUT).outputs("ssh_reconnect", None);
        assert_eq!(
            fail.to_string(),
            r#"{"argument":null,"detail":"no result within 20 seconds","health":"ssh_reconnect","passed":false,"reason":"timeout"}"#
        );
        assert!(SSH_RECONNECT_TIMEOUT < read::CALL_TIMEOUT);
    }
}
