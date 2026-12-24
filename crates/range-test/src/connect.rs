//! The SSH connection of the range test: the pinned host key, the sign-in and the second try.
//!
//! It follows `connect_again` of `crates/gateway/src/read.rs` without linking the gateway, which the
//! cases test. sshd closes its listening socket for a moment when it reloads, and a fix, its reverse
//! or a guard timer on a machine reloads it. A connection in that moment is refused, reset or closed
//! before the machine shows its host key. Only such a connection is tried again, and no try starts
//! later than `RETRY_LIMIT` after the first one began, so a machine that stays unreachable fails the
//! case. The connection sends no command, so a helper call is never sent twice.

use std::io::ErrorKind;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use russh::Preferred;
use russh::client::{self, Handle};
use russh::keys::{HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate};
use tokio::time::Instant;

use super::{KEX_ORDER, Target};

/// How long the TCP connect, the SSH handshake and the sign-in of one try may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long after the start of the first try another one may start.
pub(crate) const RETRY_LIMIT: Duration = Duration::from_secs(20);
/// The pause before a failed connection is tried again.
const RETRY_PAUSE: Duration = Duration::from_millis(250);

/// Accepts only the pinned host key, and keeps the fingerprint of any other key offered.
pub(crate) struct Pin {
    host_key: PublicKey,
    offered: Arc<Mutex<Option<String>>>,
    /// Whether the machine showed a host key, the pinned one included.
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
                if key.key_data() == self.host_key.key_data() {
                    return Ok(true);
                }
                key.fingerprint(HashAlg::Sha256).to_string()
            }
            // The client sends no certificate types, so this arm fails closed.
            PublicKeyOrCertificate::Certificate(cert) => {
                cert.public_key().fingerprint(HashAlg::Sha256).to_string()
            }
        };
        *self.offered.lock().unwrap_or_else(PoisonError::into_inner) = Some(fingerprint);
        Ok(false)
    }
}

/// Whether a failed connect can be tried again: the machine refused, reset or closed the
/// connection before it showed a host key.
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

/// Why one try failed, and whether another one can follow.
struct Fail {
    error: String,
    again: bool,
}

/// The session config of every SSH client of the range test. A session with no bytes for
/// `inactivity` ends. `nodelay` sets TCP_NODELAY, as `session_config` of
/// `crates/gateway/src/ssh.rs` does, so that no small message waits for the one before.
fn session_config(inactivity: Duration) -> Arc<client::Config> {
    Arc::new(client::Config {
        preferred: Preferred {
            kex: KEX_ORDER.into(),
            ..Preferred::DEFAULT
        },
        inactivity_timeout: Some(inactivity),
        nodelay: true,
        ..Default::default()
    })
}

/// Connects to the machine, accepts only its pinned host key and signs in as `user`. It returns
/// the session and the number of tries. An error names the number of tries when there was more
/// than one. The session has the config of `session_config` with `inactivity`.
pub(crate) async fn connect(
    target: &Target,
    user: &str,
    key: Arc<PrivateKey>,
    inactivity: Duration,
    retry_limit: Duration,
) -> Result<(Handle<Pin>, u32), String> {
    let first = Instant::now();
    let mut attempts = 0;
    let error = loop {
        attempts += 1;
        match connect_once(target, user, Arc::clone(&key), inactivity).await {
            Ok(handle) => return Ok((handle, attempts)),
            Err(fail) if fail.again => {
                tokio::time::sleep(RETRY_PAUSE).await;
                if first.elapsed() > retry_limit {
                    break fail.error;
                }
            }
            Err(fail) => break fail.error,
        }
    };
    Err(match attempts {
        1 => error,
        n => format!("{error}, after {n} attempts"),
    })
}

/// One try of `connect`.
async fn connect_once(
    target: &Target,
    user: &str,
    key: Arc<PrivateKey>,
    inactivity: Duration,
) -> Result<Handle<Pin>, Fail> {
    let offered = Arc::new(Mutex::new(None));
    let seen = Arc::new(AtomicBool::new(false));
    let handler = Pin {
        host_key: target.host_key.clone(),
        offered: Arc::clone(&offered),
        seen: Arc::clone(&seen),
    };
    let last = |error: String| Fail {
        error,
        again: false,
    };
    let sign_in = async {
        let address = (target.host.as_str(), target.port);
        let mut handle = client::connect(session_config(inactivity), address, handler)
            .await
            .map_err(|e| Fail {
                error: format!("connecting: {e}"),
                again: closed_early(&e, seen.load(Ordering::SeqCst)),
            })?;
        let auth = handle
            .authenticate_publickey(user, PrivateKeyWithHashAlg::new(key, None))
            .await
            .map_err(|e| last(format!("signing in: {e}")))?;
        if !auth.success() {
            return Err(last("the machine refused the sign-in".to_string()));
        }
        Ok(handle)
    };
    let result = tokio::time::timeout(CONNECT_TIMEOUT, sign_in).await;
    if let Some(offered) = offered
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
    {
        return Err(last(format!(
            "the machine offered the host key {offered}, not the host_key of scope.toml"
        )));
    }
    result.unwrap_or_else(|_| {
        Err(last(format!(
            "no session within {} seconds",
            CONNECT_TIMEOUT.as_secs()
        )))
    })
}

#[cfg(test)]
#[path = "../../gateway/tests/support/clock.rs"]
mod clock;

#[cfg(test)]
#[path = "../../gateway/tests/support/ssh_server.rs"]
mod ssh_server;

#[cfg(test)]
mod tests {
    use super::ssh_server::{Reply, SshServer, random_key};
    use super::*;

    const USER: &str = "seawall-read";
    /// The inactivity timeout of the test sessions.
    const INACTIVITY: Duration = Duration::from_secs(60);

    /// Connects to the server with this pin, and returns the number of tries or the error.
    fn try_connect(
        server: &SshServer,
        pin: &PublicKey,
        key: PrivateKey,
        limit: Duration,
    ) -> Result<u32, String> {
        block_on(connect(
            &target(server, pin),
            USER,
            Arc::new(key),
            INACTIVITY,
            limit,
        ))
        .map(|(_, attempts)| attempts)
    }

    fn target(server: &SshServer, pin: &PublicKey) -> Target {
        Target {
            name: "debian-planted".into(),
            host: "127.0.0.1".into(),
            port: server.port,
            host_key: pin.clone(),
        }
    }

    fn block_on<F: Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap()
            .block_on(future)
    }

    #[test]
    fn every_session_sends_small_messages_at_once() {
        let config = session_config(INACTIVITY);
        assert!(config.nodelay);
        assert_eq!(config.inactivity_timeout, Some(INACTIVITY));
        assert_eq!(config.preferred.kex, KEX_ORDER);
    }

    #[test]
    fn a_connection_reset_before_the_host_key_is_tried_again() {
        let key = random_key();
        let server = SshServer::start(&key, Reply::value("none"));
        server.reset_next(2);
        let result = try_connect(&server, &server.host_key, key, RETRY_LIMIT);
        assert_eq!(result, Ok(3));
        assert_eq!(server.connections(), 3);
    }

    #[test]
    fn a_machine_that_stays_unreachable_fails_at_the_limit() {
        let key = random_key();
        let server = SshServer::start(&key, Reply::value("none"));
        server.reset_always();
        let limit = Duration::from_secs(20);
        let target = target(&server, &server.host_key);
        let (result, elapsed) = block_on(async {
            let start = Instant::now();
            let call = connect(&target, USER, Arc::new(key), INACTIVITY, limit);
            let steps = clock::pass_with_attempts(limit, || server.connections());
            (clock::beside(call, steps).await, start.elapsed())
        });
        let Err(error) = result else {
            panic!("the connection opened");
        };
        assert!(elapsed >= limit, "{elapsed:?}");
        let n = server.connections();
        assert!(n > 1);
        assert!(error.starts_with("connecting: "), "{error}");
        assert!(error.ends_with(&format!(", after {n} attempts")), "{error}");
    }

    #[test]
    fn another_host_key_after_a_reset_fails_at_once() {
        let key = random_key();
        let server = SshServer::start(&key, Reply::value("none"));
        server.reset_next(1);
        let error = try_connect(&server, random_key().public_key(), key, RETRY_LIMIT).unwrap_err();
        assert!(
            error.starts_with("the machine offered the host key SHA256:"),
            "{error}"
        );
        assert!(error.ends_with(", after 2 attempts"), "{error}");
        assert_eq!(server.connections(), 2);
    }

    #[test]
    fn a_refused_sign_in_is_tried_once() {
        let server = SshServer::start(&random_key(), Reply::value("none"));
        let error = try_connect(&server, &server.host_key, random_key(), RETRY_LIMIT).unwrap_err();
        assert_eq!(error, "the machine refused the sign-in");
        assert_eq!(server.connections(), 1);
    }
}
