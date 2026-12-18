//! `seawall-gatewayd`: the gateway service of Seawall.
//!
//! It listens on a Unix socket and answers one JSON object per line. It reads the caller's user
//! from the socket and maps it to the role operator or approver by group. It is the only writer
//! of the record, and every request writes one or more record lines through the `evidence` crate.
//!
//! Two operations are built so far. `scope_check` reads the scope file, connects to each target
//! over SSH as `seawall-read` with the read key, accepts only the pinned host key and compares
//! the checksum of the installed helper with the helper that ships with the tool. `check` runs
//! the same gate on each target, then runs the built-in check files on each target that passed
//! it (`check_flow.rs`) and writes one record line for each check file and target. The gateway
//! refuses every other operation with a reason, records the refusal and answers with the
//! fingerprint of the new record line.

mod check_flow;
// The fix flow of M2 calls the health checks. The binary has no caller yet.
#[allow(dead_code)]
mod health;

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use checks::CheckFile;
use evidence::{Event, Kind, State, Writer};
use gateway::read::{self, ReadError};
use gateway::scope;
use nix::errno::Errno;
use nix::fcntl::{Flock, FlockArg};
use nix::unistd::{Group, Uid, User};
use russh::keys::PrivateKey;
use serde_json::{Value, json};
use tokio::runtime::Runtime;

/// The longest request line, without its line feed.
const MAX_LINE: usize = 64 * 1024;
/// The size at which the record starts a new file.
const RECORD_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// How long a request line may take to arrive whole, counted from the connect or from the
/// previous response. A peer that sends a line one byte at a time cannot keep its connection
/// longer than this.
const LINE_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a response may wait for a peer that does not read before the gateway closes it.
const WRITE_TIMEOUT: Duration = Duration::from_secs(60);
/// The most connections served at once. The gateway closes a connection over the limit at once,
/// so local users cannot use up its threads or file descriptors.
const MAX_CONNECTIONS: usize = 64;
/// The most connections served at once for one user, so one user cannot take the slots of
/// another.
const MAX_CONNECTIONS_PER_USER: usize = 4;
/// The pause after a failed accept, so an error such as EMFILE does not spin the loop.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

const USAGE: &str = "usage: seawall-gatewayd --socket <path> --record <dir> --installation <id> \
                     --scope <file> --read-key <file> \
                     [--operators-group <name>] [--approvers-group <name>]";

/// The gateway operations of the design, in its order.
const OPERATIONS: [&str; 10] = [
    "scope_check",
    "check",
    "status",
    "fix_plan",
    "fix_approve",
    "fix_reverse",
    "retest",
    "stop",
    "resume",
    "evidence_export",
];

/// The operations that only an approver can run.
const APPROVER_ONLY: [&str; 3] = ["fix_approve", "fix_reverse", "resume"];

/// The arguments of the service.
#[derive(Debug, PartialEq)]
struct Config {
    socket: PathBuf,
    record: PathBuf,
    installation: String,
    /// The scope file, read at each `scope_check` and `check` request.
    scope: PathBuf,
    /// The private key of `seawall-read`, read at each `scope_check` and `check` request.
    read_key: PathBuf,
    operators_group: String,
    approvers_group: String,
}

/// Parses the arguments after the program name. An unknown, repeated or missing argument is an
/// error.
fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Config, String> {
    let mut socket = None;
    let mut record = None;
    let mut installation = None;
    let mut scope = None;
    let mut read_key = None;
    let mut operators_group = None;
    let mut approvers_group = None;
    let mut args = args.into_iter();
    while let Some(name) = args.next() {
        let slot = match name.as_str() {
            "--socket" => &mut socket,
            "--record" => &mut record,
            "--installation" => &mut installation,
            "--scope" => &mut scope,
            "--read-key" => &mut read_key,
            "--operators-group" => &mut operators_group,
            "--approvers-group" => &mut approvers_group,
            _ => return Err(format!("unknown argument {name}")),
        };
        let value = args.next().ok_or_else(|| format!("{name} needs a value"))?;
        if slot.replace(value).is_some() {
            return Err(format!("{name} given twice"));
        }
    }
    Ok(Config {
        socket: socket.ok_or("--socket is required")?.into(),
        record: record.ok_or("--record is required")?.into(),
        installation: installation.ok_or("--installation is required")?,
        scope: scope.ok_or("--scope is required")?.into(),
        read_key: read_key.ok_or("--read-key is required")?.into(),
        operators_group: operators_group.unwrap_or_else(|| "seawall-operators".into()),
        approvers_group: approvers_group.unwrap_or_else(|| "seawall-approvers".into()),
    })
}

/// The role of a caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Operator,
    Approver,
}

impl Role {
    fn name(self) -> &'static str {
        match self {
            Role::Operator => "operator",
            Role::Approver => "approver",
        }
    }

    /// Whether this role may run the known operation `op`.
    fn allows(self, op: &str) -> bool {
        match self {
            Role::Approver => true,
            Role::Operator => !APPROVER_ONLY.contains(&op),
        }
    }
}

/// The role from the group memberships: a member of the approvers group is an approver, also
/// when it is in the operators group too.
fn role_for(in_operators: bool, in_approvers: bool) -> Option<Role> {
    if in_approvers {
        Some(Role::Approver)
    } else if in_operators {
        Some(Role::Operator)
    } else {
        None
    }
}

/// The caller of one connection, as the record shows it.
#[derive(Debug, Clone)]
struct Caller {
    uid: u32,
    user: Option<String>,
    role: Option<Role>,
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

/// Whether `user` is in the group `group`: the group is the user's primary group, or the user
/// name is in the group's member list. A group that does not exist has no members.
fn in_group(user: &User, group: &str) -> bool {
    match Group::from_name(group) {
        Ok(Some(g)) => g.gid == user.gid || g.mem.contains(&user.name),
        Ok(None) => false,
        Err(e) => {
            eprintln!("seawall-gatewayd: looking up group {group}: {e}");
            false
        }
    }
}

/// Looks up the user of `uid` and its role. An unknown user has no role.
fn identify(uid: u32, config: &Config) -> Caller {
    let user = match User::from_uid(Uid::from_raw(uid)) {
        Ok(user) => user,
        Err(e) => {
            eprintln!("seawall-gatewayd: looking up uid {uid}: {e}");
            None
        }
    };
    let role = user.as_ref().and_then(|u| {
        role_for(
            in_group(u, &config.operators_group),
            in_group(u, &config.approvers_group),
        )
    });
    Caller {
        uid,
        user: user.map(|u| u.name),
        role,
    }
}

/// One request line read from a connection.
#[derive(Debug, PartialEq)]
enum Line {
    /// A line of at most `MAX_LINE` bytes, without its line feed.
    Complete(Vec<u8>),
    /// A line longer than `MAX_LINE`: the first `MAX_LINE + 1` bytes of it.
    TooLong(Vec<u8>),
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
                    return Ok(Some(Line::TooLong(line)));
                }
            }
        }
    }
}

/// What the gateway does with one request.
#[derive(Debug, PartialEq)]
enum Verdict {
    /// Refuse it with this reason.
    Refuse(&'static str),
    /// Run `scope_check` for one named target, or for every target when `None`.
    ScopeCheck(Option<String>),
    /// Run `check` for one named target, or for every target when `None`.
    Check(Option<String>),
}

/// What the gateway decided about one request.
#[derive(Debug, PartialEq)]
struct Decision {
    verdict: Verdict,
    /// The `op` string of the request, when it has one.
    action: Option<String>,
    /// The request as the record keeps it.
    request: Value,
}

/// The line as a lossy UTF-8 string, cut to `MAX_LINE` bytes at a character boundary.
fn lossy(bytes: &[u8]) -> Value {
    let mut s = String::from_utf8_lossy(bytes).into_owned();
    if s.len() > MAX_LINE {
        let mut end = MAX_LINE;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    Value::from(s)
}

/// Checks one request. The reasons come in this order: `line_too_long`, `no_role`,
/// `malformed_request`, `unknown_operation`, `not_allowed` and `not_available`. A
/// `scope_check` or `check` whose `target` is there but not a string is `malformed_request`.
/// Every other operation is not built yet, so it is refused as `not_available`.
fn decide(line: &Line, role: Option<Role>) -> Decision {
    let bytes = match line {
        Line::TooLong(bytes) => {
            return Decision {
                verdict: Verdict::Refuse("line_too_long"),
                action: None,
                request: lossy(bytes),
            };
        }
        Line::Complete(bytes) => bytes,
    };
    // Not UTF-8 or not JSON: the record keeps the line as a string.
    let parsed = std::str::from_utf8(bytes)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(s).ok());
    let action = parsed
        .as_ref()
        .and_then(Value::as_object)
        .and_then(|o| o.get("op"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let verdict = match (role, &action) {
        (None, _) => Verdict::Refuse("no_role"),
        (_, None) => Verdict::Refuse("malformed_request"),
        (Some(_), Some(op)) if !OPERATIONS.contains(&op.as_str()) => {
            Verdict::Refuse("unknown_operation")
        }
        (Some(role), Some(op)) if !role.allows(op) => Verdict::Refuse("not_allowed"),
        (Some(_), Some(op)) if op == "scope_check" || op == "check" => {
            let target = match parsed.as_ref().and_then(|v| v.get("target")) {
                None => Ok(None),
                Some(Value::String(name)) => Ok(Some(name.clone())),
                Some(_) => Err(()),
            };
            match target {
                Err(()) => Verdict::Refuse("malformed_request"),
                Ok(name) if op == "check" => Verdict::Check(name),
                Ok(name) => Verdict::ScopeCheck(name),
            }
        }
        _ => Verdict::Refuse("not_available"),
    };
    Decision {
        verdict,
        action,
        request: parsed.unwrap_or_else(|| lossy(bytes)),
    }
}

/// Seconds since 1970-01-01T00:00:00Z as RFC 3339 in UTC with whole seconds.
fn rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Civil date from days since the epoch (Howard Hinnant's `civil_from_days`).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        rem / 60 % 60,
        rem % 60
    )
}

/// The current time as RFC 3339 in UTC.
fn now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    rfc3339(secs)
}

/// Reads a connection until a deadline, which the gateway sets again for each request line.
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

/// One record line of a request, apart from the caller and the request.
struct Entry {
    kind: Kind,
    target: Option<String>,
    outputs: Value,
    state: Option<State>,
}

/// The response when a record line could not be written.
fn record_failed() -> Value {
    json!({ "ok": false, "error": "record_failed" })
}

/// The read key and the SSH runtime of one request, or why there are none.
type Ssh = Result<(Arc<PrivateKey>, Runtime), ReadError>;

/// Runs `f` with one key and one runtime that serve every target of the request. No runtime
/// lives beyond the request, and none starts when the key cannot be read.
fn with_ssh<T>(read_key: &Path, f: impl FnOnce(&Ssh) -> T) -> T {
    let ssh = read::load_key(read_key).and_then(|key| {
        tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .map(|runtime| (key, runtime))
            .map_err(|e| ReadError::Unreachable(format!("starting the SSH runtime: {e}")))
    });
    let result = f(&ssh);
    // A DNS lookup can still run in a blocking task after a timeout, so the runtime ends
    // without waiting for it.
    if let Ok((_, runtime)) = ssh {
        runtime.shutdown_background();
    }
    result
}

/// What the gate of one target gave.
enum Gate {
    /// The host key and the helper checksum match. The line is the one `scope_check` writes.
    Passed(Entry),
    /// The target is refused or its read failed: the line to write, and the state and reason
    /// of the response.
    Stopped {
        entry: Entry,
        state: &'static str,
        reason: &'static str,
    },
}

/// The gate of one target: it reads `helper_checksum` with the pinned host key and compares it
/// with the helper that ships with the tool. `scope_check` and `check` both use it, so the two
/// never differ.
fn gate(target: &scope::Target, ssh: &Ssh) -> Gate {
    let expected = scope::expected_helper_checksum();
    let result = match ssh {
        Err(e) => Err(e.clone()),
        Ok((key, runtime)) => runtime.block_on(read::inspect(
            target,
            Arc::clone(key),
            "helper_checksum",
            None,
        )),
    };
    let stopped = |kind, outputs, state, reason| Gate::Stopped {
        entry: Entry {
            kind,
            target: Some(target.name.clone()),
            outputs,
            state: match kind {
                Kind::Refusal => None,
                _ => Some(State::CheckFailed),
            },
        },
        state,
        reason,
    };
    match result {
        Ok(installed) if installed == expected => Gate::Passed(Entry {
            kind: Kind::Check,
            target: Some(target.name.clone()),
            outputs: json!({
                "host_key": scope::fingerprint(&target.host_key),
                "helper_checksum": installed,
            }),
            state: Some(State::Clean),
        }),
        Ok(installed) => stopped(
            Kind::Refusal,
            json!({
                "reason": "helper_checksum_mismatch",
                "expected": expected,
                "installed": installed,
            }),
            "refused",
            "helper_checksum_mismatch",
        ),
        Err(ReadError::HostKeyMismatch { pinned, offered }) => stopped(
            Kind::Refusal,
            json!({
                "reason": "host_key_mismatch",
                "pinned": pinned,
                "offered": offered,
            }),
            "refused",
            "host_key_mismatch",
        ),
        Err(e) => stopped(
            Kind::Check,
            json!({ "reason": e.reason(), "detail": e.detail() }),
            "check_failed",
            e.reason(),
        ),
    }
}

/// The state that all connections share.
struct Gateway {
    config: Config,
    /// The built-in check files, parsed once at start.
    checks: Vec<CheckFile>,
    /// The record writer. `None` after a failed append or a poisoned lock: the next request
    /// opens the record again, which removes a torn tail and reads the chain state from disk.
    record: Mutex<Option<Writer>>,
}

impl Gateway {
    /// Runs one request, writes its record lines and returns the response.
    fn answer(&self, caller: &Caller, decision: Decision) -> Value {
        let Decision {
            verdict,
            action,
            request,
        } = decision;
        match verdict {
            Verdict::Refuse(reason) => self.refuse(
                caller,
                action.as_deref(),
                &request,
                None,
                reason,
                json!({ "reason": reason }),
            ),
            Verdict::ScopeCheck(name) => self.scope_check(caller, &request, name),
            Verdict::Check(name) => self.check(caller, &request, name),
        }
    }

    /// Writes one record line of a request. It returns the fingerprint of the line, or `None`
    /// when the write failed.
    fn write(
        &self,
        caller: &Caller,
        action: Option<&str>,
        request: &Value,
        entry: Entry,
    ) -> Option<String> {
        let mut event = Event {
            installation: self.config.installation.clone(),
            time: String::new(),
            corr: None,
            kind: entry.kind,
            component: Some("gateway".into()),
            target: entry.target,
            action: action.map(str::to_owned),
            inputs: json!({
                "caller": {
                    "uid": caller.uid,
                    "user": caller.user,
                    "role": caller.role.map(Role::name),
                },
                "request": request,
            }),
            outputs: entry.outputs,
            state: entry.state,
        };
        let written = {
            let mut record = self.record.lock().unwrap_or_else(|poisoned| {
                // A panic with the lock held may have left the writer in an unknown state, so
                // the writer is dropped and the record is opened again.
                self.record.clear_poison();
                let mut record = poisoned.into_inner();
                *record = None;
                record
            });
            self.append(&mut record, &mut event)
        };
        match written {
            Ok(fingerprint) => Some(fingerprint),
            Err(e) => {
                eprintln!("seawall-gatewayd: writing the record: {e}");
                None
            }
        }
    }

    /// Refuses the whole request: it writes one `refusal` line and answers with the reason.
    fn refuse(
        &self,
        caller: &Caller,
        action: Option<&str>,
        request: &Value,
        target: Option<String>,
        reason: &str,
        outputs: Value,
    ) -> Value {
        let entry = Entry {
            kind: Kind::Refusal,
            target,
            outputs,
            state: None,
        };
        match self.write(caller, action, request, entry) {
            Some(fingerprint) => {
                json!({ "ok": false, "error": reason, "fingerprint": fingerprint })
            }
            None => record_failed(),
        }
    }

    /// The targets of a request: the named target, or every target of the scope file in file
    /// order. The scope file is read again for each request. A scope file that does not load
    /// and a name that it does not hold each give the refusal response.
    fn targets(
        &self,
        caller: &Caller,
        action: Option<&str>,
        request: &Value,
        name: Option<String>,
    ) -> Result<Vec<scope::Target>, Value> {
        let scope = match scope::load(&self.config.scope) {
            Ok(scope) => scope,
            Err(detail) => {
                let reason = "scope_file_invalid";
                let outputs = json!({ "reason": reason, "detail": detail });
                return Err(self.refuse(caller, action, request, None, reason, outputs));
            }
        };
        match name {
            Some(name) => match scope.get(&name) {
                Some(target) => Ok(vec![target.clone()]),
                None => {
                    let reason = "not_in_scope";
                    let outputs = json!({ "reason": reason });
                    Err(self.refuse(caller, action, request, Some(name), reason, outputs))
                }
            },
            None => Ok(scope.targets),
        }
    }

    /// Writes the one line of a scope file with no target, and answers with an empty list under
    /// `list`.
    fn no_target(
        &self,
        caller: &Caller,
        action: Option<&str>,
        request: &Value,
        list: &str,
    ) -> Value {
        let entry = Entry {
            kind: Kind::Check,
            target: None,
            outputs: json!({ "targets": 0 }),
            state: Some(State::Clean),
        };
        match self.write(caller, action, request, entry) {
            Some(fingerprint) => json!({ "ok": true, list: [], "fingerprint": fingerprint }),
            None => record_failed(),
        }
    }

    /// Runs `scope_check` for the named target, or for every target of the scope file in file
    /// order.
    fn scope_check(&self, caller: &Caller, request: &Value, name: Option<String>) -> Value {
        let action = Some("scope_check");
        let targets = match self.targets(caller, action, request, name) {
            Ok(targets) => targets,
            Err(response) => return response,
        };
        if targets.is_empty() {
            return self.no_target(caller, action, request, "targets");
        }
        with_ssh(&self.config.read_key, |ssh| {
            self.check_targets(caller, request, &targets, ssh)
        })
    }

    /// Checks the host key and the helper of each target, one after the other, and writes one
    /// record line for each. A failed record write ends the request.
    fn check_targets(
        &self,
        caller: &Caller,
        request: &Value,
        targets: &[scope::Target],
        ssh: &Ssh,
    ) -> Value {
        let mut results = Vec::with_capacity(targets.len());
        let mut last = None;
        for target in targets {
            let (entry, state, reason) = match gate(target, ssh) {
                Gate::Passed(entry) => (entry, "clean", None),
                Gate::Stopped {
                    entry,
                    state,
                    reason,
                } => (entry, state, Some(reason)),
            };
            let Some(fingerprint) = self.write(caller, Some("scope_check"), request, entry) else {
                return record_failed();
            };
            results.push(json!({
                "target": target.name,
                "state": state,
                "reason": reason,
                "fingerprint": fingerprint,
            }));
            last = Some(fingerprint);
        }
        json!({ "ok": true, "targets": results, "fingerprint": last })
    }

    /// Runs `check` for the named target, or for every target of the scope file in file order.
    fn check(&self, caller: &Caller, request: &Value, name: Option<String>) -> Value {
        let action = Some("check");
        let targets = match self.targets(caller, action, request, name) {
            Ok(targets) => targets,
            Err(response) => return response,
        };
        if targets.is_empty() {
            return self.no_target(caller, action, request, "lines");
        }
        with_ssh(&self.config.read_key, |ssh| {
            self.check_files(caller, request, &targets, ssh)
        })
    }

    /// Runs the gate of each target, one after the other, and the check files on each target
    /// that passed it. It writes a line for a target stopped at the gate, and one line for each
    /// check file on a target that passed. A failed record write ends the request before any
    /// further read.
    fn check_files(
        &self,
        caller: &Caller,
        request: &Value,
        targets: &[scope::Target],
        ssh: &Ssh,
    ) -> Value {
        let action = Some("check");
        let mut lines = Vec::new();
        let mut last = None;
        for target in targets {
            if let Gate::Stopped {
                entry,
                state,
                reason,
            } = gate(target, ssh)
            {
                let Some(fingerprint) = self.write(caller, action, request, entry) else {
                    return record_failed();
                };
                lines.push(json!({
                    "target": target.name,
                    "check": null,
                    "state": state,
                    "reason": reason,
                    "results": [],
                    "fingerprint": fingerprint,
                }));
                last = Some(fingerprint);
                continue;
            }
            // A gate that passed read the target, so the key and the runtime are there.
            let Ok((key, runtime)) = ssh else {
                continue;
            };
            let read = |fact: &str, argument: Option<&str>| {
                runtime.block_on(read::inspect(target, Arc::clone(key), fact, argument))
            };
            let mut run = check_flow::Run::new(&self.checks, read);
            for file in &self.checks {
                let line = run.check(file);
                let state = match line.state {
                    "finding" => State::Finding,
                    "check_failed" => State::CheckFailed,
                    _ => State::Clean,
                };
                let results = line.outputs["results"].clone();
                let entry = Entry {
                    kind: Kind::Check,
                    target: Some(target.name.clone()),
                    outputs: line.outputs,
                    state: Some(state),
                };
                let Some(fingerprint) = self.write(caller, action, request, entry) else {
                    return record_failed();
                };
                lines.push(json!({
                    "target": target.name,
                    "check": file.id,
                    "state": line.state,
                    "reason": line.reason,
                    "results": results,
                    "fingerprint": fingerprint,
                }));
                last = Some(fingerprint);
            }
        }
        json!({ "ok": true, "lines": lines, "fingerprint": last })
    }

    /// Appends the event with the writer lock held. It opens the record again when there is no
    /// writer, and drops the writer after a failed append, so a writer that could not roll back
    /// never blocks later requests. It does not create a record folder that has gone, so a
    /// removed record never restarts its chain unseen.
    fn append(&self, record: &mut Option<Writer>, event: &mut Event) -> Result<String, String> {
        let writer = match record.take() {
            Some(writer) => writer,
            None => {
                if !self.config.record.is_dir() {
                    return Err("the record folder is missing".into());
                }
                Writer::open(&self.config.record, RECORD_FILE_BYTES)
                    .map_err(|e| format!("opening the record again: {e}"))?
            }
        };
        let writer = record.insert(writer);
        // The time is read with the lock held, so it never goes back as `seq` goes up.
        event.time = now();
        match writer.append(event) {
            Ok(fingerprint) => Ok(fingerprint),
            Err(e) => {
                *record = None;
                Err(e.to_string())
            }
        }
    }

    /// Serves one connection of the user `uid` until its end, a read error, a request line that
    /// does not arrive whole in time, a response that the peer does not take in time or a line
    /// that is too long.
    fn serve(&self, stream: UnixStream, uid: u32) {
        if let Err(e) = stream.set_write_timeout(Some(WRITE_TIMEOUT)) {
            eprintln!("seawall-gatewayd: setting the write timeout: {e}");
            return;
        }
        let caller = identify(uid, &self.config);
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
            let too_long = matches!(line, Line::TooLong(_));
            let response = self.answer(&caller, decide(&line, caller.role));
            let mut text = response.to_string();
            text.push('\n');
            if out.write_all(text.as_bytes()).is_err() || too_long {
                break;
            }
        }
    }
}

/// The connections open now, in total and for each user.
#[derive(Default)]
struct Counts {
    total: usize,
    by_uid: HashMap<u32, usize>,
}

/// The connection slots that all connections share.
#[derive(Clone, Default)]
struct Slots(Arc<Mutex<Counts>>);

impl Slots {
    /// Takes a slot for a connection of the user `uid`, or returns `None` when the total or
    /// the user is at the limit.
    fn take(&self, uid: u32) -> Option<Slot> {
        let mut counts = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let mine = counts.by_uid.get(&uid).copied().unwrap_or(0);
        if counts.total >= MAX_CONNECTIONS || mine >= MAX_CONNECTIONS_PER_USER {
            return None;
        }
        counts.total += 1;
        *counts.by_uid.entry(uid).or_default() += 1;
        Some(Slot {
            slots: self.clone(),
            uid,
        })
    }
}

/// One counted connection. Dropping it, also in a panic, gives the slot back.
struct Slot {
    slots: Slots,
    uid: u32,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut counts = self.slots.0.lock().unwrap_or_else(PoisonError::into_inner);
        counts.total -= 1;
        if let Some(n) = counts.by_uid.get_mut(&self.uid) {
            *n -= 1;
            if *n == 0 {
                counts.by_uid.remove(&self.uid);
            }
        }
    }
}

/// Prints the error and exits with code 1.
fn fail(message: impl std::fmt::Display) -> ! {
    eprintln!("seawall-gatewayd: {message}");
    process::exit(1);
}

/// Takes the exclusive lock on the record folder, so only one gateway writes it. The lock lasts
/// as long as the returned value.
fn lock_record(record: &Path) -> Flock<File> {
    if let Err(e) = create_dirs(record) {
        fail(format_args!("creating {}: {e}", record.display()));
    }
    let path = record.join("gateway.lock");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&path)
        .unwrap_or_else(|e| fail(format_args!("opening {}: {e}", path.display())));
    match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
        Ok(lock) => lock,
        Err((_, Errno::EWOULDBLOCK)) => fail("record in use"),
        Err((_, e)) => fail(format_args!("locking {}: {e}", path.display())),
    }
}

/// Creates `dir` and its missing parents, and syncs the parent of each directory it creates, so
/// every new directory entry is on disk before the record writer relies on it.
fn create_dirs(dir: &Path) -> io::Result<()> {
    let mut missing = Vec::new();
    let mut cur = dir;
    while !cur.exists() {
        missing.push(cur);
        match cur.parent() {
            Some(p) if !p.as_os_str().is_empty() => cur = p,
            _ => break,
        }
    }
    fs::create_dir_all(dir)?;
    for d in missing.iter().rev() {
        let parent = match d.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

/// Binds the socket. A socket at the path that another process listens on stops the start, and
/// one that refuses connections is stale and removed. Any other file at the path stops the start.
fn bind(socket: &Path) -> UnixListener {
    match fs::symlink_metadata(socket) {
        Ok(meta) if meta.file_type().is_socket() => match UnixStream::connect(socket) {
            Ok(_) => fail("socket in use"),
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
    // Every local user may connect: the group check in the gateway is the one gate.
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
            eprintln!("seawall-gatewayd: {e}\n{USAGE}");
            process::exit(2);
        }
    };
    // The lock comes before the open, so a second gateway never truncates a line that the first
    // one is writing, and the record opens before the socket binds.
    let _lock = lock_record(&config.record);
    let writer = Writer::open(&config.record, RECORD_FILE_BYTES)
        .unwrap_or_else(|e| fail(format_args!("opening the record: {e}")));
    let checks = check_flow::built_in().unwrap_or_else(|e| fail(e));
    let listener = bind(&config.socket);
    let gateway = Arc::new(Gateway {
        config,
        checks,
        record: Mutex::new(Some(writer)),
    });
    let slots = Slots::default();
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(stream) => stream,
            Err(e) => {
                eprintln!("seawall-gatewayd: accepting a connection: {e}");
                thread::sleep(ACCEPT_PAUSE);
                continue;
            }
        };
        // The user comes before the limits, so one user's connections never take the slots of
        // another user.
        let uid = match peer_uid(&stream) {
            Ok(uid) => uid,
            Err(e) => {
                eprintln!("seawall-gatewayd: reading the caller's user from the socket: {e}");
                continue;
            }
        };
        let Some(slot) = slots.take(uid) else {
            drop(stream);
            continue;
        };
        let gateway = Arc::clone(&gateway);
        let spawned = thread::Builder::new().spawn(move || {
            let _slot = slot;
            gateway.serve(stream, uid);
        });
        // On an error the closure is dropped, with the stream and the slot, so the connection
        // closes and the count goes down.
        if let Err(e) = spawned {
            eprintln!("seawall-gatewayd: starting a connection thread: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_map_covers_each_pair_of_memberships() {
        assert_eq!(role_for(false, false), None);
        assert_eq!(role_for(true, false), Some(Role::Operator));
        assert_eq!(role_for(false, true), Some(Role::Approver));
        assert_eq!(role_for(true, true), Some(Role::Approver));
    }

    #[test]
    fn roles_allow_their_operations() {
        for op in OPERATIONS {
            assert!(Role::Approver.allows(op), "{op}");
            let approver_only = matches!(op, "fix_approve" | "fix_reverse" | "resume");
            assert_eq!(Role::Operator.allows(op), !approver_only, "{op}");
        }
    }

    fn complete(s: &str) -> Line {
        Line::Complete(s.as_bytes().to_vec())
    }

    #[test]
    fn refusal_reasons_come_in_order() {
        let long = Line::TooLong(vec![b'{'; MAX_LINE + 1]);
        let op = Some(Role::Operator);
        let ap = Some(Role::Approver);
        let cases = [
            (&long, ap, "line_too_long"),
            (&complete("not json"), None, "no_role"),
            (&complete(r#"{"op":"status"}"#), None, "no_role"),
            (&complete("not json"), op, "malformed_request"),
            (&complete("[1]"), op, "malformed_request"),
            (&complete(r#"{"op":1}"#), op, "malformed_request"),
            (&complete(""), op, "malformed_request"),
            (&Line::Complete(vec![0xff, b'{']), op, "malformed_request"),
            (&complete(r#"{"op":"fly"}"#), op, "unknown_operation"),
            (&complete(r#"{"op":"fly"}"#), ap, "unknown_operation"),
            (&complete(r#"{"op":"fix_approve"}"#), op, "not_allowed"),
            (&complete(r#"{"op":"fix_reverse"}"#), op, "not_allowed"),
            (&complete(r#"{"op":"resume"}"#), op, "not_allowed"),
            (&complete(r#"{"op":"retest"}"#), op, "not_available"),
            (&complete(r#"{"op":"fix_approve"}"#), ap, "not_available"),
            (&complete(r#"{"op":"scope_check"}"#), None, "no_role"),
            (
                &complete(r#"{"op":"scope_check","target":5}"#),
                op,
                "malformed_request",
            ),
            (
                &complete(r#"{"op":"scope_check","target":null}"#),
                ap,
                "malformed_request",
            ),
            (&complete(r#"{"op":"check"}"#), None, "no_role"),
            (
                &complete(r#"{"op":"check","target":5}"#),
                op,
                "malformed_request",
            ),
            (
                &complete(r#"{"op":"check","target":null}"#),
                ap,
                "malformed_request",
            ),
        ];
        for (line, role, reason) in cases {
            assert_eq!(
                decide(line, role).verdict,
                Verdict::Refuse(reason),
                "{line:?} {role:?}"
            );
        }
    }

    #[test]
    fn scope_check_runs_for_both_roles() {
        for role in [Role::Operator, Role::Approver] {
            assert_eq!(
                decide(&complete(r#"{"op":"scope_check"}"#), Some(role)).verdict,
                Verdict::ScopeCheck(None)
            );
            assert_eq!(
                decide(
                    &complete(r#"{"op":"scope_check","target":"web-1"}"#),
                    Some(role)
                )
                .verdict,
                Verdict::ScopeCheck(Some("web-1".into()))
            );
        }
    }

    #[test]
    fn check_runs_for_both_roles() {
        for role in [Role::Operator, Role::Approver] {
            assert_eq!(
                decide(&complete(r#"{"op":"check"}"#), Some(role)).verdict,
                Verdict::Check(None)
            );
            assert_eq!(
                decide(&complete(r#"{"op":"check","target":"web-1"}"#), Some(role)).verdict,
                Verdict::Check(Some("web-1".into()))
            );
        }
    }

    #[test]
    fn decision_keeps_the_request() {
        let d = decide(&complete(r#"{"op":"status","x":1.5}"#), None);
        assert_eq!(d.action.as_deref(), Some("status"));
        assert_eq!(d.request, json!({"op": "status", "x": 1.5}));
        let d = decide(&complete("not json"), None);
        assert_eq!(d.action, None);
        assert_eq!(d.request, json!("not json"));
        let d = decide(&Line::TooLong(vec![b'a'; MAX_LINE + 1]), None);
        assert_eq!(d.request.as_str().map(str::len), Some(MAX_LINE));
    }

    #[test]
    fn read_line_frames_requests() {
        let mut input = io::Cursor::new(b"a\n\nb".to_vec());
        assert_eq!(read_line(&mut input).unwrap(), Some(complete("a")));
        assert_eq!(read_line(&mut input).unwrap(), Some(complete("")));
        assert_eq!(read_line(&mut input).unwrap(), Some(complete("b")));
        assert_eq!(read_line(&mut input).unwrap(), None);

        let mut exact = vec![b'a'; MAX_LINE];
        exact.push(b'\n');
        let mut input = BufReader::with_capacity(1000, io::Cursor::new(exact));
        assert!(
            matches!(read_line(&mut input).unwrap(), Some(Line::Complete(l)) if l.len() == MAX_LINE)
        );

        let mut input = BufReader::with_capacity(1000, io::Cursor::new(vec![b'a'; MAX_LINE + 5]));
        assert!(
            matches!(read_line(&mut input).unwrap(), Some(Line::TooLong(l)) if l.len() == MAX_LINE + 1)
        );
    }

    #[test]
    fn time_is_rfc3339_utc() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_868_799), "2000-02-29T23:59:59Z");
        assert_eq!(rfc3339(1_797_508_800), "2026-12-17T12:00:00Z");
    }

    #[test]
    fn arguments_parse() {
        let args = |s: &str| s.split(' ').map(String::from).collect::<Vec<_>>();
        let base = "--socket s --record r --installation i --scope c --read-key k";
        let config = parse_args(args(base)).unwrap();
        assert_eq!(config.operators_group, "seawall-operators");
        assert_eq!(config.approvers_group, "seawall-approvers");
        assert_eq!(config.scope, PathBuf::from("c"));
        assert_eq!(config.read_key, PathBuf::from("k"));
        assert!(parse_args(args("--socket s --record r")).is_err());
        assert!(parse_args(args("--socket s --record r --installation i --read-key k")).is_err());
        assert!(parse_args(args("--socket s --record r --installation i --scope c")).is_err());
        assert!(parse_args(args(&format!("{base} --scope d"))).is_err());
        assert!(parse_args(args(&format!("{base} --read-key"))).is_err());
        assert!(parse_args(args(&format!("{base} --x y"))).is_err());
        assert!(parse_args(args("--socket s --record r --installation")).is_err());
        assert!(parse_args(args(&format!("--socket t {base}"))).is_err());
    }
    #[test]
    fn slots_cap_each_user_and_the_total() {
        let slots = Slots::default();
        let mine: Vec<Slot> = (0..MAX_CONNECTIONS_PER_USER)
            .map(|_| slots.take(1).unwrap())
            .collect();
        assert!(slots.take(1).is_none(), "a fifth slot for one user");
        // One user at its limit does not stop another user.
        let other = slots.take(2).unwrap();
        drop(mine);
        assert!(slots.take(1).is_some(), "a freed slot is not given back");
        drop(other);
        assert_eq!(slots.0.lock().unwrap().total, 0);
        assert!(slots.0.lock().unwrap().by_uid.is_empty());

        let all: Vec<Slot> = (0..MAX_CONNECTIONS)
            .map(|i| slots.take(u32::try_from(i).unwrap()).unwrap())
            .collect();
        assert!(slots.take(1_000).is_none(), "a slot over the total");
        drop(all);
        assert!(slots.take(1_000).is_some());
    }

    #[test]
    fn a_slow_line_ends_at_its_deadline() {
        let (client, server) = UnixStream::pair().unwrap();
        // One byte every 50 ms never completes a line, so each read alone would not time out.
        let sender = thread::spawn(move || {
            let mut client = &client;
            for _ in 0..60 {
                if client.write_all(b"{").is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
        });
        let start = Instant::now();
        let mut reader = BufReader::new(LineReader {
            stream: &server,
            deadline: start + Duration::from_millis(300),
        });
        assert!(read_line(&mut reader).is_err());
        let took = start.elapsed();
        assert!(took >= Duration::from_millis(300), "{took:?}");
        assert!(took < Duration::from_secs(2), "{took:?}");
        drop(reader);
        server.shutdown(std::net::Shutdown::Both).unwrap();
        sender.join().unwrap();
    }

    #[test]
    fn a_line_inside_its_deadline_is_read() {
        let (client, server) = UnixStream::pair().unwrap();
        (&client).write_all(b"{\"op\":\"status\"}\nnext").unwrap();
        let mut reader = BufReader::new(LineReader {
            stream: &server,
            deadline: Instant::now() + Duration::from_secs(5),
        });
        assert_eq!(
            read_line(&mut reader).unwrap(),
            Some(complete(r#"{"op":"status"}"#))
        );
    }

    /// A gateway with a record in a new temporary folder, which the caller removes.
    fn test_gateway(name: &str) -> (Gateway, PathBuf) {
        let dir = std::env::temp_dir().join(format!("gwu-{}-{name}", process::id()));
        let _ = fs::remove_dir_all(&dir);
        let record = dir.join("record");
        let writer = Writer::open(&record, RECORD_FILE_BYTES).unwrap();
        let gateway = Gateway {
            config: Config {
                socket: dir.join("s.sock"),
                record,
                installation: "test-install".into(),
                scope: dir.join("scope.toml"),
                read_key: dir.join("read-key"),
                operators_group: "seawall-operators".into(),
                approvers_group: "seawall-approvers".into(),
            },
            checks: check_flow::built_in().unwrap(),
            record: Mutex::new(Some(writer)),
        };
        (gateway, dir)
    }

    fn status(gateway: &Gateway) -> Value {
        let caller = Caller {
            uid: 0,
            user: None,
            role: Some(Role::Approver),
        };
        gateway.answer(
            &caller,
            decide(&complete(r#"{"op":"status"}"#), caller.role),
        )
    }

    #[test]
    fn a_poisoned_writer_lock_opens_the_record_again() {
        let (gateway, dir) = test_gateway("poison");
        assert!(status(&gateway)["fingerprint"].is_string());
        thread::scope(|s| {
            let poisoner = s.spawn(|| {
                let _held = gateway.record.lock().unwrap();
                panic!("poison the writer lock for the test");
            });
            assert!(poisoner.join().is_err());
        });
        assert!(gateway.record.is_poisoned());
        let response = status(&gateway);
        let fingerprint = response["fingerprint"].as_str().unwrap_or_else(|| {
            panic!("no fingerprint in {response}");
        });
        assert!(!gateway.record.is_poisoned());
        let lines = evidence::read_all(&gateway.config.record).unwrap();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[1]["seq"], 2);
        assert_eq!(
            evidence::verify_chain(&gateway.config.record).unwrap(),
            fingerprint
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_failed_append_drops_the_writer_and_the_next_request_opens_it_again() {
        let (gateway, dir) = test_gateway("reopen");
        let record = gateway.config.record.clone();
        assert!(status(&gateway)["fingerprint"].is_string());
        // The `failed` flag of `Writer` is out of reach here, so the test breaks the append
        // with a record path that is not a folder: every failed append drops the writer.
        let saved = dir.join("saved");
        fs::rename(&record, &saved).unwrap();
        fs::write(&record, b"not a folder").unwrap();
        assert_eq!(status(&gateway)["error"], "record_failed");
        assert!(gateway.record.lock().unwrap().is_none());
        // While the record folder is missing, the gateway does not start a new record.
        fs::remove_file(&record).unwrap();
        assert_eq!(status(&gateway)["error"], "record_failed");
        assert!(!record.exists());
        fs::rename(&saved, &record).unwrap();
        let response = status(&gateway);
        let fingerprint = response["fingerprint"].as_str().unwrap_or_else(|| {
            panic!("no fingerprint in {response}");
        });
        let lines = evidence::read_all(&record).unwrap();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[1]["seq"], 2);
        assert_eq!(evidence::verify_chain(&record).unwrap(), fingerprint);
        fs::remove_dir_all(dir).unwrap();
    }
}
