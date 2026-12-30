//! The health checks of a plan. The step type of the fix gives them (`StepType::health` in
//! crates/protocol). The fix flow runs them from the tool's machine after it applies a step, and
//! writes the `Outcome` to the `outputs` of the step's record line.
//!
//! `ports_unchanged`, `units_unchanged` and `fact_value` compare the target after the step with the
//! target before it. `read_before` gives the state from before the step, which the plan keeps, and
//! `Comparison` reads the state after it, once for all of a plan's checks. `unchanged.rs` compares
//! the ports and the units.
//!
//! Each check runs under a time limit that the caller gives and ends in a pass or a fail with a
//! reason. `ssh_reconnect` tries again, inside its limit, while the target refuses, resets or closes
//! the connection before it shows its host key, because the step before it can reload sshd. No check
//! holds a lock or writes the record. See docs/designs/seawall.md, "Closed lists"
//! (the Health types), "Check files" (the health checks of each step), "Processes on the tool's
//! machine" (the gateway service) and "Detailed Implementation Plan", "5. `crates/gateway/`", and
//! docs/designs/check_library.md, "Health types".

use std::collections::BTreeSet;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use checks::{Fact, HealthSpec, ReadKey};
use gateway::limits;
use protocol::names;
use protocol::release::Family;
use protocol::steps::accepts;
use protocol::sums::{HelperSums, SumMatch};
use russh::keys::PrivateKey;
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio::task::JoinSet;

use crate::read::{self, Attempts, ReadError};
use crate::scope::{self, Target};
use crate::unchanged::{self, Lost};

/// The production limit of `ssh_reconnect`. It is below `read::CALL_TIMEOUT`, so this limit
/// ends first and a stalled call gives `timeout`.
pub const SSH_RECONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// The production limit of `tcp_connect`.
pub const TCP_CONNECT_TIMEOUT: Duration = read::CONNECT_TIMEOUT;
// The command line waits for the sum of these limits.
const _: () = assert!(
    SSH_RECONNECT_TIMEOUT.as_secs() <= limits::SSH_RECONNECT_SECONDS
        && TCP_CONNECT_TIMEOUT.as_secs() <= limits::TCP_CONNECT_SECONDS
);

/// The times of the checks that compare the target before and after the step.
#[derive(Debug, Clone, Copy)]
pub struct Times {
    /// The wait before the reads after the step.
    pub wait: Duration,
    /// The deadline of one batch of reads, from its start.
    pub read: Duration,
    /// The limit of one TCP connection to a port.
    pub connect: Duration,
}

/// The production times.
pub const TIMES: Times = Times {
    wait: Duration::from_secs(limits::HEALTH_WAIT_SECONDS),
    read: Duration::from_secs(limits::HEALTH_READ_DEADLINE_SECONDS),
    connect: Duration::from_secs(limits::PORT_CONNECT_SECONDS),
};

/// The result of one health check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// Whether the check passed.
    pub passed: bool,
    /// Why the check failed. A pass has none.
    pub reason: Option<&'static str>,
    /// What the check saw: fingerprints, checksums and addresses, never key material.
    pub detail: String,
    /// What a comparing check failed on: the port as `tcp/5432`, the unit, the value that was read,
    /// or the name of a fact that could not be read. A pass has none.
    pub item: Option<String>,
    /// What a comparing check read after the step, in the form of [`Before::json`].
    pub after: Option<Value>,
}

impl Outcome {
    fn pass(detail: String) -> Outcome {
        Outcome {
            passed: true,
            reason: None,
            detail,
            item: None,
            after: None,
        }
    }

    pub fn fail(reason: &'static str, detail: String) -> Outcome {
        Outcome {
            passed: false,
            reason: Some(reason),
            detail,
            item: None,
            after: None,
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

    /// The `outputs` of a record line for this outcome of `health` with its argument. Only a check
    /// that compares the target before and after the step has `after`.
    pub fn outputs(&self, health: &str, argument: Option<&str>) -> Value {
        let mut outputs = json!({
            "health": health,
            "argument": argument,
            "passed": self.passed,
            "reason": self.reason,
            "item": self.item,
            "detail": self.detail,
        });
        if let Some(after) = &self.after {
            outputs["after"] = after.clone();
        }
        outputs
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

/// The ports of a target that took part in `ports_unchanged`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OpenPorts {
    /// The ports that accepted a connection, lowest first.
    accepted: Vec<u16>,
    /// The number of ports that got no connection, because the target has too many.
    unconnected: usize,
}

/// One read of a fact and its result.
type ReadResult = (ReadKey, Result<String, ReadError>);

/// The state of a target before a step: what the comparing checks of its plan need.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Before {
    values: Vec<(ReadKey, String)>,
    /// `None` for a plan without `ports_unchanged`.
    ports: Option<OpenPorts>,
}

impl Before {
    /// The state as the record keeps it: `reads`, each in the form of a `read` line, and for
    /// `ports_unchanged` the ports that accepted a connection and the number of ports that got none.
    pub fn json(&self) -> Value {
        let reads = self.values.iter();
        let reads = reads.map(|(key, value)| crate::read_outputs(key, Ok(value)));
        state_json(reads.collect(), self.ports.as_ref())
    }

    /// The value of this read. `read_before` fails without it, so a plan's own reads have one.
    fn value(&self, key: &ReadKey) -> Option<&str> {
        let mut values = self.values.iter();
        values.find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }
}

#[cfg(test)]
impl Before {
    /// A state for the tests of the modules that only pass it on.
    pub fn of(values: &[(ReadKey, &str)], accepted: &[u16]) -> Before {
        let values = values.iter();
        Before {
            values: values.map(|(k, v)| (k.clone(), v.to_string())).collect(),
            ports: Some(OpenPorts {
                accepted: accepted.to_vec(),
                unconnected: 0,
            }),
        }
    }
}

/// The form of a state in the record, before and after the step.
fn state_json(reads: Vec<Value>, ports: Option<&OpenPorts>) -> Value {
    json!({
        "reads": reads,
        "accepted_ports": ports.map(|p| &p.accepted),
        "unconnected_ports": ports.map(|p| p.unconnected),
    })
}

/// The read that a check compares, or `None` for a check that compares nothing.
fn compared_read(check: &HealthSpec) -> Option<ReadKey> {
    let whole = |fact| ReadKey {
        fact,
        words: Vec::new(),
    };
    match check {
        HealthSpec::SshReconnect | HealthSpec::TcpConnect { .. } => None,
        HealthSpec::PortsUnchanged { .. } => Some(whole(Fact::ListeningPorts)),
        HealthSpec::UnitsUnchanged { .. } => Some(whole(Fact::ActiveUnits)),
        HealthSpec::FactValue { read, .. } => Some(read.clone()),
    }
}

/// Whether one of the checks compares the target before and after the step, so that the plan needs
/// the state from before it.
pub fn compares(checks: &[HealthSpec]) -> bool {
    checks.iter().any(|check| compared_read(check).is_some())
}

/// Reads what the checks compare, with one connection and one batch that ends `limit` after its
/// start, apart from its closing. A read that gave no value has the error.
async fn read_compared(
    target: &Target,
    key: Arc<PrivateKey>,
    checks: &[HealthSpec],
    limit: Duration,
) -> Vec<ReadResult> {
    let mut keys: Vec<ReadKey> = Vec::new();
    for read in checks.iter().filter_map(compared_read) {
        if !keys.contains(&read) {
            keys.push(read);
        }
    }
    let deadline = std::time::Instant::now() + limit;
    let results = match read::inspect_batch(target, key, &keys, deadline).await {
        Ok(results) => results,
        Err(e) => vec![Err(e); keys.len()],
    };
    let checked = |key: ReadKey, result: Result<String, ReadError>| {
        let result = result.and_then(|value| {
            if key.fact.can_print(&value) {
                Ok(value)
            } else {
                let detail = "the value does not have the form of its fact";
                Err(ReadError::HelperFailed(detail.into()))
            }
        });
        (key, result)
    };
    let pairs = keys.into_iter().zip(results);
    pairs.map(|(key, result)| checked(key, result)).collect()
}

/// Opens one TCP connection to each port, at most `limits::PORT_CONNECTS_AT_ONCE` at once and each
/// within `limit`, and closes it at once with nothing sent. It gives the ports that opened, lowest
/// first. `connect` makes the connection, so the tests can count and hold them.
async fn open_ports<T, F>(ports: &[u16], connect: impl Fn(u16) -> F, limit: Duration) -> Vec<u16>
where
    F: Future<Output = io::Result<T>> + Send + 'static,
{
    let mut waiting = ports.iter();
    let mut running = JoinSet::new();
    let mut open = BTreeSet::new();
    loop {
        while running.len() < limits::PORT_CONNECTS_AT_ONCE
            && let Some(&port) = waiting.next()
        {
            let connection = connect(port);
            running.spawn(async move {
                let result = tokio::time::timeout(limit, connection).await;
                matches!(result, Ok(Ok(_))).then_some(port)
            });
        }
        match running.join_next().await {
            None => return open.into_iter().collect(),
            Some(result) => open.extend(result.ok().flatten()),
        }
    }
}

/// `open_ports` on the target.
async fn open_target_ports(target: &Target, ports: &[u16], limit: Duration) -> Vec<u16> {
    let connect = |port| TcpStream::connect((target.host.clone(), port));
    open_ports(ports, connect, limit).await
}

/// Reads the state of the target that the comparing checks of a plan need, immediately before its
/// step: one batch of their facts, then for `ports_unchanged` one TCP connection to each port of
/// `unchanged::reachable`. A port that does not open is a result. A fact that cannot be read is an
/// error, whose text names the fact, the reason and the cause. `family` is the one of the plan, and it
/// says which units the SSH server has.
pub async fn read_before(
    target: &Target,
    family: Family,
    key: Arc<PrivateKey>,
    checks: &[HealthSpec],
    times: &Times,
) -> Result<Before, String> {
    let mut before = Before {
        values: Vec::new(),
        ports: None,
    };
    for (key, result) in read_compared(target, key, checks, times.read).await {
        let value = result.map_err(|e| {
            let words: Vec<&str> = std::iter::once(key.fact.name())
                .chain(key.words.iter().map(String::as_str))
                .collect();
            format!("{}: {}: {}", words.join(" "), e.reason(), e.detail())
        })?;
        before.values.push((key, value));
    }
    for check in checks {
        if let HealthSpec::PortsUnchanged { expected_closed } = check
            && let Some(value) = compared_read(check).and_then(|key| before.value(&key))
        {
            let limit = limits::MAX_PORT_CONNECTS;
            let ssh = names::ssh(family);
            let reachable = unchanged::reachable(value, &ssh, target.port, expected_closed, limit);
            before.ports = Some(OpenPorts {
                accepted: open_target_ports(target, &reachable.ports, times.connect).await,
                unconnected: reachable.over,
            });
        }
    }
    Ok(before)
}

/// The comparing checks of one run of a plan. The first of them waits and then reads the facts of
/// all of them in one batch, so the state after the step costs one SSH connection. That matters on
/// a target whose firewall limits the connections to the SSH port.
pub struct Comparison {
    checks: Vec<HealthSpec>,
    before: Before,
    times: Times,
    /// The reads after the step, once a check made them.
    after: Option<Vec<ReadResult>>,
}

impl Comparison {
    /// The comparing checks among `checks`, against the state `before` that `read_before` gave for
    /// them.
    pub fn new(checks: Vec<HealthSpec>, before: Before, times: Times) -> Comparison {
        Comparison {
            checks,
            before,
            times,
            after: None,
        }
    }

    /// Runs one check. A read that failed fails the check that needs it and no other.
    pub async fn run(
        &mut self,
        target: &Target,
        key: Arc<PrivateKey>,
        check: &HealthSpec,
    ) -> Outcome {
        let after = match &mut self.after {
            Some(after) => after,
            none => {
                tokio::time::sleep(self.times.wait).await;
                let reads = read_compared(target, key, &self.checks, self.times.read).await;
                none.insert(reads)
            }
        };
        let read = compared_read(check).and_then(|key| {
            let before = self.before.value(&key)?;
            let (key, result) = after.iter().find(|(k, _)| *k == key)?;
            Some((key, before, result))
        });
        let Some((key, before, result)) = read else {
            // The plan reads the state of each of its checks before the step.
            return Outcome::fail("read_failed", "the check has no state to compare".into());
        };
        let reads = vec![crate::read_outputs(key, result.as_deref())];
        let now = match result {
            Ok(now) => now,
            Err(e) => {
                let reason = match e {
                    ReadError::Deadline(_) => "timeout",
                    e => e.reason(),
                };
                return Outcome {
                    item: Some(key.fact.name().to_string()),
                    after: Some(state_json(reads, None)),
                    ..Outcome::fail(reason, e.detail())
                };
            }
        };
        let mut ports = None;
        let (reason, lost, same) = match check {
            HealthSpec::PortsUnchanged { expected_closed } => {
                let was = self.before.ports.as_ref();
                let accepted = was.map_or(&[][..], |p| &p.accepted);
                let open = open_target_ports(target, accepted, self.times.connect).await;
                let gone = accepted.iter().copied().filter(|p| !open.contains(p));
                let refused: Vec<u16> = gone.collect();
                let lost = unchanged::lost_port(before, now, expected_closed, &refused);
                let same = format!(
                    "the ports of before the step still listen, and {} still accept a connection",
                    open.len()
                );
                ports = Some(OpenPorts {
                    accepted: open,
                    unconnected: was.map_or(0, |p| p.unconnected),
                });
                ("port_lost", lost, same)
            }
            HealthSpec::UnitsUnchanged { expected_stopped } => {
                let lost = unchanged::lost_unit(before, now, expected_stopped);
                let same = "the services of before the step still run".to_string();
                ("unit_lost", lost, same)
            }
            HealthSpec::FactValue { expected, .. } => {
                let accepted = match expected {
                    Some(values) => values.clone(),
                    None => kept_values(before),
                };
                let taken = accepted.iter().any(|a| accepts(a, now));
                let lost = (!taken).then(|| Lost {
                    item: now.clone(),
                    detail: format!("the value is {now:?}, expected {}", quoted(&accepted)),
                });
                ("value_differs", lost, format!("the value is {now:?}"))
            }
            HealthSpec::SshReconnect | HealthSpec::TcpConnect { .. } => {
                unreachable!("a check that compares nothing has no read")
            }
        };
        let outcome = match lost {
            None => Outcome::pass(same),
            Some(lost) => Outcome {
                item: Some(lost.item),
                ..Outcome::fail(reason, lost.detail)
            },
        };
        Outcome {
            after: Some(state_json(reads, ports.as_ref())),
            ..outcome
        }
    }
}

/// The values that `fact_value` takes when the step gives none: the value of the unit from before the
/// step, or `active` with the same unit file state. The step can start a unit that was stopped or
/// failed, and that is no harm.
fn kept_values(before: &str) -> Vec<String> {
    let mut values = vec![before.to_string()];
    if let Some((file, state)) = before.split_once(' ')
        && state != "active"
    {
        values.push(format!("{file} active"));
    }
    values
}

/// The values in double quotes, with "or" between them.
fn quoted(values: &[String]) -> String {
    let quoted: Vec<String> = values.iter().map(|v| format!("{v:?}")).collect();
    quoted.join(" or ")
}

#[cfg(test)]
#[path = "../tests/support/clock.rs"]
pub(crate) mod clock;

#[cfg(test)]
#[path = "../tests/support/closed_port.rs"]
mod closed_port;

#[cfg(test)]
#[path = "../tests/support/ssh_server.rs"]
pub(crate) mod ssh_server;

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::thread;

    #[cfg(target_os = "linux")]
    use nix::sys::socket::{Backlog, listen};
    use russh::keys::PublicKey;

    use super::closed_port::ClosedPort;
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

    /// Runs a future that uses no socket. The clock of tokio is paused, so it jumps to each time that
    /// the future waits for.
    fn block_on_paused<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap()
            .block_on(future)
    }

    /// The call, which must end by its own limit. The outer limit is only for a call that does not.
    /// A machine that is slow lets both limits pass, and then the result of the call counts.
    async fn within_reason<F: std::future::Future>(call: F) -> F::Output {
        tokio::time::timeout(Duration::from_secs(60), call)
            .await
            .expect("the call ran past its limit")
    }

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
        // Longer than a step of the clock waits, so a client that stops trying fails the test there
        // and does not reach this limit in real time.
        let limit = Duration::from_secs(90);
        let (outcome, elapsed) = block_on(async {
            let start = tokio::time::Instant::now();
            let call = ssh_reconnect(&target, Arc::new(key), limit);
            let steps = clock::pass_with_attempts(limit, || server.connections());
            (clock::beside(call, steps).await, start.elapsed())
        });
        assert!(!outcome.passed);
        assert_eq!(outcome.reason, Some("timeout"), "{outcome:?}");
        assert!(elapsed >= limit, "{elapsed:?}");
        assert!(
            outcome
                .detail
                .starts_with("no result within 90 seconds, last failure: connecting: "),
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
        assert_eq!(outcome.reason, Some("auth_refused"), "{outcome:?}");
        assert_eq!(
            outcome.detail,
            "the target refused the sign-in as seawall-read"
        );
        assert_eq!(server.connections(), 1);
    }

    #[test]
    fn ssh_reconnect_times_out_on_a_closed_port() {
        let closed = ClosedPort::new();
        let target = target(closed.port(), random_key().public_key());
        let limit = Duration::from_secs(1);
        let outcome = block_on(ssh_reconnect(&target, Arc::new(random_key()), limit));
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
        let outcome = block_on(within_reason(ssh_reconnect(
            &target,
            Arc::new(random_key()),
            SHORT,
        )));
        let stream = accepted.join().unwrap();
        drop(stream);
        assert_eq!(outcome.reason, Some("timeout"), "{outcome:?}");
        assert_eq!(outcome.detail, "no result within 300 milliseconds");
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
        let closed = ClosedPort::new();
        let port = closed.port();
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
        let outcome = block_on(within_reason(tcp_connect(&target, address.port(), SHORT)));
        assert_eq!(outcome.reason, Some("timeout"), "{outcome:?}");
        assert_eq!(outcome.detail, "no result within 300 milliseconds");
    }

    /// A connect that never ends, on every platform: the limit gives `timeout`.
    #[test]
    fn tcp_connect_times_out_on_a_held_connect() {
        let (outcome, elapsed) = block_on_paused(async {
            let start = tokio::time::Instant::now();
            let held = std::future::pending::<io::Result<TcpStream>>();
            let outcome = within_reason(connect_outcome("127.0.0.1", 22, held, SHORT)).await;
            (outcome, start.elapsed())
        });
        assert_eq!(outcome.reason, Some("timeout"), "{outcome:?}");
        assert_eq!(outcome.detail, "no result within 300 milliseconds");
        assert_eq!(elapsed, SHORT);
    }

    const PORTS_CHECK: HealthSpec = HealthSpec::PortsUnchanged {
        expected_closed: Vec::new(),
    };
    const UNITS_CHECK: HealthSpec = HealthSpec::UnitsUnchanged {
        expected_stopped: Vec::new(),
    };
    /// Times of the tests that expect no timeout.
    const QUICK: Times = Times {
        wait: Duration::from_millis(1),
        read: LONG,
        connect: LONG,
    };
    /// Times of the tests with a read that stalls. [`Machine::past_the_deadline`] passes the limit
    /// of the read by moving the clock. It is over the time that a connection may take, and under
    /// each other limit of a batch.
    const STALLED: Times = Times {
        read: Duration::from_secs(20),
        ..QUICK
    };
    const SSH_PORT: &str = "tcp 22 non-local ssh.service yes";
    const UNITS: &str =
        "cron.service simple active running 0\nrsyslog.service notify active running 0";

    /// The check `fact_value` of `service_enable` for this entry.
    fn enable_check(entry: &str) -> HealthSpec {
        let step = checks::StepType::ServiceEnable;
        let specs = HealthSpec::of_step(step, &[entry], &[], &[]).unwrap();
        specs.into_iter().nth(1).unwrap()
    }

    /// The check `fact_value` that compares the value of cron.service with the one before the step.
    fn same_value_check() -> HealthSpec {
        let HealthSpec::FactValue { read, .. } = enable_check("cron") else {
            panic!("not a fact_value check");
        };
        HealthSpec::FactValue {
            read,
            expected: None,
        }
    }

    /// A target whose facts a test sets, and its read key.
    struct Machine {
        server: SshServer,
        target: Target,
        key: Arc<PrivateKey>,
    }

    impl Machine {
        fn new(facts: &[(&str, &str)]) -> Machine {
            let key = random_key();
            let unknown = Reply {
                exit: 64,
                stdout: String::new(),
                stderr: "seawall-helper: the fact is not in the test\n".into(),
            };
            let server = SshServer::start(&key, unknown);
            let target = target(server.port, &server.host_key);
            let machine = Machine {
                server,
                target,
                key: Arc::new(key),
            };
            for (fact, value) in facts {
                machine.set(fact, value);
            }
            machine
        }

        fn set(&self, fact: &str, value: &str) {
            let command = format!("inspect {fact}");
            self.server.set_reply(&command, Reply::value(value));
        }

        fn before(&self, checks: &[HealthSpec], times: &Times) -> Result<Before, String> {
            block_on(read_before(
                &self.target,
                Family::Debian,
                Arc::clone(&self.key),
                checks,
                times,
            ))
        }

        /// The state before the step, then `step`, then the outcome of each check after it.
        fn compare(
            &self,
            checks: &[HealthSpec],
            step: impl FnOnce(),
            times: Times,
        ) -> Vec<Outcome> {
            let before = self.before(checks, &QUICK).unwrap();
            step();
            block_on(self.outcomes(checks, before, times))
        }

        async fn outcomes(
            &self,
            checks: &[HealthSpec],
            before: Before,
            times: Times,
        ) -> Vec<Outcome> {
            let mut comparison = Comparison::new(checks.to_vec(), before, times);
            let mut outcomes = Vec::new();
            for check in checks {
                let key = Arc::clone(&self.key);
                outcomes.push(comparison.run(&self.target, key, check).await);
            }
            outcomes
        }

        /// As `compare`, with a batch after the step that stalls after `arrived` entries.
        fn compare_stalled(&self, checks: &[HealthSpec], arrived: usize) -> Vec<Outcome> {
            let before = self.before(checks, &QUICK).unwrap();
            self.server.stall_batch_after(arrived);
            block_on(self.past_the_deadline(self.outcomes(checks, before, STALLED)))
        }

        /// Runs a call with the times [`STALLED`] whose first batch stalls. Once the client has the
        /// entries before the stall, the clock moves to the deadline of the batch, however long the
        /// entries took.
        async fn past_the_deadline<T>(&self, call: impl Future<Output = T>) -> T {
            let start = tokio::time::Instant::now();
            // The batch starts a little later than the call. When the clock stops short of its
            // deadline, the rest passes in real time.
            let deadline = start + STALLED.read + Duration::from_millis(100);
            let steps = async {
                let arrived = || self.server.batches_arrived() == 1;
                clock::wait_until("the entries before the stall did not come", arrived).await;
                clock::pass(deadline - tokio::time::Instant::now()).await;
            };
            let result = clock::beside(call, steps).await;
            assert!(start.elapsed() >= STALLED.read, "{:?}", start.elapsed());
            result
        }
    }

    /// The reason and the item of a failed check, or `None` for a pass.
    fn failure(outcome: &Outcome) -> Option<(&str, &str)> {
        assert_eq!(outcome.passed, outcome.reason.is_none(), "{outcome:?}");
        assert_eq!(outcome.passed, outcome.item.is_none(), "{outcome:?}");
        assert!(outcome.after.is_some(), "{outcome:?}");
        Some((outcome.reason?, outcome.item.as_deref()?))
    }

    #[test]
    fn the_comparing_checks_pass_on_one_connection_and_one_batch() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let ports = format!("tcp {port} non-local nginx.service yes");
        let machine = Machine::new(&[
            ("listening_ports", &ports),
            ("active_units", UNITS),
            ("unit cron.service", "enabled active"),
        ]);
        let checks = [
            HealthSpec::SshReconnect,
            PORTS_CHECK,
            UNITS_CHECK,
            enable_check("cron"),
        ];
        assert!(compares(&checks) && !compares(&checks[..1]));
        let outcomes = machine.compare(&checks[1..], || (), QUICK);
        for outcome in &outcomes {
            assert_eq!(failure(outcome), None, "{outcome:?}");
        }
        // One batch before the step and one after it.
        assert_eq!(machine.server.connections(), 2);
        assert_eq!(machine.server.commands(), ["inspect batch"; 2]);
        let reads = "listening_ports\nactive_units\nunit cron.service\n";
        assert_eq!(machine.server.inputs(), [reads; 2]);
        assert_eq!(
            outcomes[0].after,
            Some(json!({
                "reads": [{
                    "fact": "listening_ports",
                    "argument": null,
                    "status": "complete",
                    "value": ports,
                }],
                "accepted_ports": [port],
                "unconnected_ports": 0,
            }))
        );
        assert_eq!(
            outcomes[2].after,
            Some(json!({
                "reads": [{
                    "fact": "unit",
                    "argument": "cron.service",
                    "status": "complete",
                    "value": "enabled active",
                }],
                "accepted_ports": null,
                "unconnected_ports": null,
            }))
        );
        let before = machine.before(&checks, &QUICK).unwrap().json();
        assert_eq!(before["reads"].as_array().unwrap().len(), 3);
        assert_eq!(before["reads"][1]["value"], UNITS);
        assert_eq!(before["accepted_ports"], json!([port]));
        assert_eq!(before["unconnected_ports"], 0);
    }

    #[test]
    fn a_lost_port_fails_with_the_port() {
        let machine = Machine::new(&[(
            "listening_ports",
            &format!("{SSH_PORT}\ntcp 5432 local postgresql.service no"),
        )]);
        let gone = || machine.set("listening_ports", SSH_PORT);
        let outcomes = machine.compare(&[PORTS_CHECK], gone, QUICK);
        assert_eq!(failure(&outcomes[0]), Some(("port_lost", "tcp/5432")));
        assert!(outcomes[0].detail.starts_with("tcp/5432 listened"));
    }

    #[test]
    fn a_port_that_stops_accepting_fails_with_the_port() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        // Nothing listens on this port, so it was not accepted before.
        let closed = ClosedPort::new();
        let mut lines = [port, closed.port()];
        lines.sort_unstable();
        let ports = lines.map(|p| format!("tcp {p} non-local a.service yes"));
        let machine = Machine::new(&[("listening_ports", &ports.join("\n"))]);
        let mut stopped = None;
        let stop = || stopped = Some(ClosedPort::close(listener));
        let outcomes = machine.compare(&[PORTS_CHECK], stop, QUICK);
        let item = format!("tcp/{port}");
        assert_eq!(failure(&outcomes[0]), Some(("port_lost", item.as_str())));
        assert!(outcomes[0].detail.contains("accepts none now"));
        let after = outcomes[0].after.as_ref().unwrap();
        assert_eq!(after["accepted_ports"], json!([]));
    }

    /// A port whose connect hangs after the step fails after the limit. Only Linux holds a connect to
    /// a full accept queue: see `tcp_connect_times_out_on_a_full_accept_queue`.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_port_that_hangs_fails_with_the_port() {
        let (_listener, address) = full_listener();
        let port = address.port();
        let ports = format!("tcp {port} non-local a.service yes");
        let machine = Machine::new(&[("listening_ports", &ports)]);
        let mut fillers = Vec::new();
        let fill = || {
            while let Ok(stream) =
                std::net::TcpStream::connect_timeout(&address, Duration::from_millis(200))
            {
                fillers.push(stream);
                assert!(fillers.len() < 16, "the accept queue never filled");
            }
        };
        let times = Times {
            connect: SHORT,
            ..QUICK
        };
        let outcomes = machine.compare(&[PORTS_CHECK], fill, times);
        let item = format!("tcp/{port}");
        assert_eq!(failure(&outcomes[0]), Some(("port_lost", item.as_str())));
    }

    #[test]
    fn a_lost_unit_fails_with_the_unit() {
        let machine = Machine::new(&[("active_units", UNITS)]);
        let restarted = UNITS.replace(
            "rsyslog.service notify active running 0",
            "rsyslog.service notify active running 2",
        );
        let restart = || machine.set("active_units", &restarted);
        let outcomes = machine.compare(&[UNITS_CHECK], restart, QUICK);
        assert_eq!(
            failure(&outcomes[0]),
            Some(("unit_lost", "rsyslog.service"))
        );
        assert!(outcomes[0].detail.contains("NRestarts was 0 and is 2 now"));
        let after = outcomes[0].after.as_ref().unwrap();
        assert_eq!(after["reads"][0]["value"], restarted);
    }

    #[test]
    fn a_value_is_compared_with_the_values_of_the_step() {
        for (entry, unit, value, passes) in [
            ("rsyslog", "rsyslog.service", "static active", true),
            ("cron", "cron.service", "static active", false),
            ("cron", "cron.service", "enabled active", true),
            ("cron", "cron.service", "not-found", false),
            (
                "logrotate-timer",
                "logrotate.timer",
                "disabled active",
                true,
            ),
            (
                "logrotate-timer",
                "logrotate.timer",
                "enabled inactive",
                false,
            ),
        ] {
            let fact = format!("unit {unit}");
            let machine = Machine::new(&[(&fact, "disabled inactive")]);
            let enable = || machine.set(&fact, value);
            let outcomes = machine.compare(&[enable_check(entry)], enable, QUICK);
            let expected = (!passes).then_some(("value_differs", value));
            assert_eq!(failure(&outcomes[0]), expected, "{entry} {value}");
        }
    }

    #[test]
    fn a_value_without_a_value_of_the_step_is_compared_with_the_one_before() {
        for (before, after, passes) in [
            ("static active", "static active", true),
            ("static active", "static failed", false),
            // The step started a unit that did not run.
            ("enabled inactive", "enabled active", true),
            ("enabled failed", "enabled active", true),
            ("enabled inactive", "enabled inactive", true),
            ("enabled inactive", "enabled failed", false),
            ("enabled inactive", "disabled active", false),
            ("not-found", "enabled active", false),
        ] {
            let machine = Machine::new(&[("unit cron.service", before)]);
            let step = || machine.set("unit cron.service", after);
            let outcomes = machine.compare(&[same_value_check()], step, QUICK);
            let expected = (!passes).then_some(("value_differs", after));
            assert_eq!(failure(&outcomes[0]), expected, "{before} to {after}");
        }
    }

    #[test]
    fn a_batch_that_stalls_fails_only_the_checks_without_their_read() {
        let facts = [
            ("active_units", UNITS),
            ("unit cron.service", "enabled active"),
        ];
        let checks = [UNITS_CHECK, enable_check("cron")];
        for (arrived, expected) in [
            (
                0,
                [Some(("timeout", "active_units")), Some(("timeout", "unit"))],
            ),
            (1, [None, Some(("timeout", "unit"))]),
        ] {
            let machine = Machine::new(&facts);
            let outcomes = machine.compare_stalled(&checks, arrived);
            assert_eq!([0, 1].map(|n| failure(&outcomes[n])), expected);
            let after = outcomes[1].after.as_ref().unwrap();
            assert_eq!(after["reads"][0]["status"], "deadline");
        }
        // The same stall fails `ports_unchanged`, which then makes no connection.
        let machine = Machine::new(&[("listening_ports", SSH_PORT)]);
        let outcomes = machine.compare_stalled(&[PORTS_CHECK], 0);
        assert_eq!(failure(&outcomes[0]), Some(("timeout", "listening_ports")));
        let after = outcomes[0].after.as_ref().unwrap();
        assert_eq!(after["accepted_ports"], Value::Null);
    }

    #[test]
    fn a_batch_that_stalls_before_the_step_gives_no_state() {
        let facts = [
            ("active_units", UNITS),
            ("unit cron.service", "enabled active"),
        ];
        let machine = Machine::new(&facts);
        let checks = [UNITS_CHECK, enable_check("cron")];
        machine.server.stall_batch_after(1);
        let key = Arc::clone(&machine.key);
        let read = read_before(&machine.target, Family::Debian, key, &checks, &STALLED);
        let error = block_on(machine.past_the_deadline(read)).unwrap_err();
        assert!(
            error.starts_with("unit cron.service: deadline: "),
            "{error}"
        );
    }

    #[test]
    fn a_read_that_the_target_refuses_has_its_reason() {
        // The helper does not know the fact.
        let machine = Machine::new(&[("unit cron.service", "enabled active")]);
        let error = machine.before(&[UNITS_CHECK], &QUICK).unwrap_err();
        assert_eq!(
            error,
            "active_units: helper_refused: seawall-helper: the fact is not in the test"
        );
        let refuse = || {
            let refused = Reply {
                exit: 1,
                stdout: String::new(),
                stderr: "seawall-helper: cannot read the unit\n".into(),
            };
            let command = "inspect unit cron.service";
            machine.server.set_reply(command, refused);
        };
        let outcomes = machine.compare(&[enable_check("cron")], refuse, QUICK);
        assert_eq!(failure(&outcomes[0]), Some(("cannot_read", "unit")));
        assert_eq!(outcomes[0].detail, "seawall-helper: cannot read the unit");
        // A value that the fact cannot print is no value.
        machine.set("unit cron.service", "enabled perhaps");
        let error = machine.before(&[enable_check("cron")], &QUICK).unwrap_err();
        assert!(error.contains("helper_failed: the value does not have the form"));
        // A target that is not reachable fails each read with the same reason.
        machine.server.reset_always();
        let error = machine.before(&[UNITS_CHECK], &QUICK).unwrap_err();
        assert!(error.starts_with("active_units: unreachable: "), "{error}");
    }

    #[test]
    fn a_helper_without_the_batch_is_read_fact_by_fact() {
        let machine = Machine::new(&[
            ("active_units", UNITS),
            ("unit cron.service", "enabled active"),
        ]);
        let unknown = Reply {
            exit: 64,
            stdout: String::new(),
            stderr: "seawall-helper: unknown fact\n".into(),
        };
        machine.server.set_reply("inspect batch", unknown);
        let checks = [UNITS_CHECK, enable_check("cron")];
        let outcomes = machine.compare(&checks, || (), QUICK);
        assert_eq!([0, 1].map(|n| failure(&outcomes[n])), [None, None]);
        assert_eq!(machine.server.connections(), 2);
        let commands = [
            "inspect batch",
            "inspect active_units",
            "inspect unit cron.service",
        ];
        assert_eq!(machine.server.commands(), commands.repeat(2));
    }

    #[test]
    fn the_reads_after_the_step_wait_once() {
        let machine = Machine::new(&[
            ("active_units", UNITS),
            ("unit cron.service", "enabled active"),
        ]);
        let checks = [UNITS_CHECK, enable_check("cron")];
        let before = machine.before(&checks, &QUICK).unwrap();
        let wait = Duration::from_millis(1500);
        let mut comparison = Comparison::new(checks.to_vec(), before, Times { wait, ..QUICK });
        let mut run = async |check: &HealthSpec| {
            let start = tokio::time::Instant::now();
            let key = Arc::clone(&machine.key);
            let outcome = comparison.run(&machine.target, key, check).await;
            assert!(outcome.passed, "{outcome:?}");
            start.elapsed()
        };
        assert!(block_on(run(&checks[0])) >= wait);
        // The paused clock moves only when the call waits, however slow the machine is.
        assert_eq!(block_on_paused(run(&checks[1])), Duration::ZERO);
        assert_eq!(TIMES.wait, Duration::from_secs(10));
    }

    #[test]
    fn ports_that_never_answer_end_within_eight_limits() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        /// Counts a connection that is open, also when its limit drops it.
        struct Open(Arc<AtomicUsize>);
        impl Drop for Open {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        let (now, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let connect = |_port: u16| {
            let (now, most) = (Arc::clone(&now), Arc::clone(&most));
            async move {
                let count = now.fetch_add(1, Ordering::SeqCst) + 1;
                let _open = Open(now);
                most.fetch_max(count, Ordering::SeqCst);
                std::future::pending::<io::Result<()>>().await
            }
        };
        let ports: Vec<u16> = (1..=limits::MAX_PORT_CONNECTS as u16).collect();
        let limit = Duration::from_millis(200);
        let (open, elapsed) = block_on_paused(async {
            let start = tokio::time::Instant::now();
            let open = open_ports(&ports, connect, limit).await;
            (open, start.elapsed())
        });
        assert!(open.is_empty());
        assert_eq!(elapsed, limit * 8);
        assert_eq!(most.load(Ordering::SeqCst), limits::PORT_CONNECTS_AT_ONCE);
        assert_eq!(now.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn open_ports_gives_the_ports_that_opened_in_order() {
        let connect = |port: u16| async move {
            // The later ports answer first.
            tokio::time::sleep(Duration::from_millis(u64::from(40 - port))).await;
            if port.is_multiple_of(3) {
                Err(io::Error::from(io::ErrorKind::ConnectionRefused))
            } else {
                Ok(())
            }
        };
        let ports: Vec<u16> = (1..=20).collect();
        let open = block_on(open_ports(&ports, connect, LONG));
        let expected: Vec<u16> = (1..=20).filter(|p| p % 3 != 0).collect();
        assert_eq!(open, expected);
        assert!(block_on(open_ports(&[], connect, LONG)).is_empty());
    }

    #[test]
    fn a_target_with_too_many_ports_records_those_without_a_connection() {
        let line = |port: u16| format!("tcp {port} non-local a.service yes");
        // Behind a port forward, the SSH server has another port than the scope file.
        let mut lines = vec![SSH_PORT.to_string()];
        lines.extend((1001..=1065).map(line));
        let machine = Machine::new(&[("listening_ports", &lines.join("\n"))]);
        let before = machine.before(&[PORTS_CHECK], &QUICK).unwrap().json();
        assert_eq!(before["unconnected_ports"], 1);

        // The two SSH ports get no connection and are not counted, and are still compared.
        let own = machine.target.port;
        let ports = format!("{SSH_PORT}\ntcp {own} non-local a.service yes");
        machine.set("listening_ports", &ports);
        let before = machine.before(&[PORTS_CHECK], &QUICK).unwrap();
        assert_eq!(machine.server.connections(), 2);
        assert_eq!(before.json()["accepted_ports"], json!([]));
        assert_eq!(before.json()["unconnected_ports"], 0);
        let gone = || machine.set("listening_ports", SSH_PORT);
        let outcomes = machine.compare(&[PORTS_CHECK], gone, QUICK);
        let item = format!("tcp/{own}");
        assert_eq!(failure(&outcomes[0]), Some(("port_lost", item.as_str())));
    }

    #[test]
    fn outputs_keys_in_order() {
        let pass = Outcome::pass("connected".into()).outputs("tcp_connect", Some("22"));
        assert_eq!(
            pass.to_string(),
            r#"{"argument":"22","detail":"connected","health":"tcp_connect","item":null,"passed":true,"reason":null}"#
        );
        let fail = Outcome::timeout(SSH_RECONNECT_TIMEOUT).outputs("ssh_reconnect", None);
        assert_eq!(
            fail.to_string(),
            r#"{"argument":null,"detail":"no result within 20 seconds","health":"ssh_reconnect","item":null,"passed":false,"reason":"timeout"}"#
        );
        assert!(SSH_RECONNECT_TIMEOUT < read::CALL_TIMEOUT);
    }
}
