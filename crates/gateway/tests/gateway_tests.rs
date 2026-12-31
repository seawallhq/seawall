//! Starts `seawall-gatewayd` with a socket and a record in a temporary folder, and talks to it.
//! The `scope_check`, `check` and fix cases use a test SSH server on `127.0.0.1` and keys made for
//! the test, never a real server or a key of the user. So do the batch cases, which call the batch
//! read of `gateway::read` directly. The fix cases answer the gateway from a
//! fake executor on a Unix socket in the same folder, never the real executor.

#[path = "support/backlog.rs"]
mod backlog;
#[path = "support/clock.rs"]
mod clock;
#[path = "support/closed_port.rs"]
mod closed_port;
#[path = "support/feed.rs"]
mod feed;
#[path = "support/full_pipe.rs"]
mod full_pipe;
#[path = "support/signing.rs"]
mod signing;
#[path = "../../cli/tests/support/skip.rs"]
mod skip;
#[path = "support/ssh_server.rs"]
mod ssh_server;

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// The accounts of `default-account-unlocked`, in read order: the helper's account list.
use checks::ReadKey;
use closed_port::ClosedPort;
use gateway::read::{self, ReadError};
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use protocol::facts::Fact;
use protocol::plan_block::{Finding, PlanBlock, format_utc, parse_utc};
use protocol::recipe::checksum_of;
use protocol::release::Family;
use protocol::steps::StepType;
use protocol::sums::Arch;
use protocol::tables::ACCOUNTS;
use russh::keys::ssh_key::LineEnding;
use russh::keys::{HashAlg, PrivateKey};
use russh::{Preferred, kex};
use serde_json::{Value, json};
use ssh_server::{
    Replies, Reply, SshServer, helper_checksum, helper_checksum_of, random_key, target_table,
};

const BIN: &str = env!("CARGO_BIN_EXE_seawall-gatewayd");
const TIMEOUT: Duration = Duration::from_secs(10);
/// The longest time without a change in the `status` of a run. A target writes the line of every
/// read, each synced to the disk, before its first change shows.
const PROGRESS_TIMEOUT: Duration = Duration::from_secs(60);
/// The longest wait for a gateway that starts or answers. It only stops a test whose gateway hangs.
/// A gateway reads its whole record at its start and for each page of results, which takes long on a
/// busy machine.
const HANG_TIMEOUT: Duration = Duration::from_secs(60);
/// A group that no test machine has.
const NO_GROUP: &str = "seawall-test-no-such-group";

/// A temporary folder, removed on drop. Its name is short, so the socket path stays under the
/// 104-byte limit of macOS.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> TempDir {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("gw-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The name of the primary group of the test user.
fn primary_group() -> String {
    let out = Command::new("id").arg("-gn").output().unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn spawn(socket: &Path, record: &Path, operators: &str, approvers: &str) -> Child {
    command(socket, record, operators, approvers)
        .spawn()
        .unwrap()
}

/// The command that starts a gateway, with every argument in the folder of the socket.
fn command(socket: &Path, record: &Path, operators: &str, approvers: &str) -> Command {
    let dir = socket.parent().unwrap();
    let mut command = Command::new(BIN);
    command
        .arg("--socket")
        .arg(socket)
        .arg("--record")
        .arg(record)
        .args(["--installation", "test-install"])
        .arg("--scope")
        .arg(dir.join("scope.toml"))
        .arg("--approvers")
        .arg(dir.join("approvers"))
        .arg("--approvers-revoked")
        .arg(dir.join("approvers-revoked"))
        .arg("--read-key")
        .arg(dir.join("read-key"))
        .arg("--config")
        .arg(dir.join("config.toml"))
        .arg("--executor-socket")
        .arg(dir.join("x.sock"))
        .arg("--advisories-dir")
        .arg(dir.join("kept"))
        .arg("--content")
        .arg(dir.join("content"))
        .args(["--operators-group", operators])
        .args(["--approvers-group", approvers])
        .stdin(Stdio::null());
    command
}

/// Waits for the process to exit, at most `TIMEOUT`.
fn wait_exit(child: &mut Child) -> ExitStatus {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if start.elapsed() > TIMEOUT {
            let _ = child.kill();
            panic!("the gateway did not exit");
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// A running gateway, killed on drop. Its folder holds the socket `s.sock` and the record
/// `record`.
struct Gateway {
    child: Child,
    socket: PathBuf,
    record: PathBuf,
    // Dropped after the process is killed.
    dir: TempDir,
}

impl Gateway {
    fn start(operators: &str, approvers: &str) -> Gateway {
        Gateway::start_with(operators, approvers, Some(""), None)
    }

    /// Starts a gateway whose folder holds the scope file `scope.toml` when `scope` is given,
    /// and the read key `read-key` with mode 0600 when `key` is given.
    fn start_with(
        operators: &str,
        approvers: &str,
        scope: Option<&str>,
        key: Option<&PrivateKey>,
    ) -> Gateway {
        Gateway::start_in(prepare(scope, key), operators, approvers)
    }

    /// Starts a gateway in a folder that `prepare` made, and waits until its socket answers. The
    /// gateway and `release_state` use the real day, so a test does not start right before a day on
    /// which the state of a release changes.
    fn start_in(dir: TempDir, operators: &str, approvers: &str) -> Gateway {
        Gateway::start_printing_to(Stdio::inherit(), dir, operators, approvers)
    }

    /// The same with this standard error.
    fn start_printing_to(stderr: Stdio, dir: TempDir, operators: &str, approvers: &str) -> Gateway {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        thread::sleep(wait_for_release_day(now.as_secs()));
        let socket = dir.path("s.sock");
        let record = dir.path("record");
        let child = command(&socket, &record, operators, approvers)
            .stderr(stderr)
            .spawn()
            .unwrap();
        Gateway {
            child: wait_listening(child, &socket, HANG_TIMEOUT),
            socket,
            record,
            dir,
        }
    }

    /// Starts a gateway for an approver in a folder that `prepare` made, with this value of
    /// `SEAWALL_TEST_NOW`, and waits until its socket answers.
    fn start_at(dir: TempDir, time: &str) -> Gateway {
        let socket = dir.path("s.sock");
        let record = dir.path("record");
        let child = command(&socket, &record, NO_GROUP, &primary_group())
            .env("SEAWALL_TEST_NOW", time)
            .spawn()
            .unwrap();
        Gateway {
            // A start without an executor waits 10 seconds for it before the socket answers.
            child: wait_listening(child, &socket, Duration::from_secs(40)),
            socket,
            record,
            dir,
        }
    }

    /// Stops the gateway and starts it again on the same folder and record, with these groups.
    fn restart(&mut self, operators: &str, approvers: &str) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.child = launch(&self.socket, &self.record, operators, approvers);
    }

    fn connect(&self) -> Client {
        Client::new(&self.socket)
    }

    fn records(&self) -> Vec<Value> {
        evidence::read_all(&self.record).unwrap()
    }
}

/// The seed of the test approver's key, which the approvers file of `prepare` enrolls for the
/// test user as `test-approver`.
const APPROVER: u8 = 7;

/// The name of the test user.
fn user_name() -> String {
    let out = Command::new("id").arg("-un").output().unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

/// A new folder with the configuration file `config.toml`, the approvers file `approvers` that
/// enrolls the key of [`APPROVER`] for the test user, an empty `approvers-revoked`, the scope
/// file `scope.toml` when `scope` is given, and the read key `read-key` with mode 0600 when
/// `key` is given.
fn prepare(scope: Option<&str>, key: Option<&PrivateKey>) -> TempDir {
    let dir = TempDir::new();
    fs::write(dir.path("config.toml"), config(&dir, 30, 3600)).unwrap();
    let approvers = signing::approvers_line("test-approver", &user_name(), APPROVER);
    fs::write(dir.path("approvers"), format!("# test\n{approvers}")).unwrap();
    fs::write(dir.path("approvers-revoked"), "# none\n").unwrap();
    if let Some(scope) = scope {
        fs::write(dir.path("scope.toml"), scope).unwrap();
    }
    if let Some(key) = key {
        let text = key.to_openssh(LineEnding::LF).unwrap();
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.path("read-key"))
            .unwrap()
            .write_all(text.as_bytes())
            .unwrap();
    }
    dir
}

/// Starts a gateway and waits until its socket answers.
fn launch(socket: &Path, record: &Path, operators: &str, approvers: &str) -> Child {
    let child = spawn(socket, record, operators, approvers);
    wait_listening(child, socket, HANG_TIMEOUT)
}

/// Waits until the socket of the started gateway answers, at most `limit`.
fn wait_listening(mut child: Child, socket: &Path, limit: Duration) -> Child {
    let start = Instant::now();
    while UnixStream::connect(socket).is_err() {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("the gateway exited at start: {status}");
        }
        if start.elapsed() > limit {
            let _ = child.kill();
            panic!("the gateway did not listen");
        }
        thread::sleep(Duration::from_millis(20));
    }
    child
}

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Client {
    stream: UnixStream,
    reader: BufReader<UnixStream>,
}

impl Client {
    fn new(socket: &Path) -> Client {
        let stream = UnixStream::connect(socket).unwrap();
        // macOS refuses the option with `InvalidInput` when the gateway has already closed the
        // connection. A read then returns what was sent before and the end, without a wait, so
        // it needs no timeout. A zero timeout gives the same error, and `HANG_TIMEOUT` is not
        // zero.
        if let Err(e) = stream.set_read_timeout(Some(HANG_TIMEOUT)) {
            assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e}");
        }
        let reader = BufReader::new(stream.try_clone().unwrap());
        Client { stream, reader }
    }

    fn read_response(&mut self) -> Value {
        let mut line = String::new();
        self.reader.read_line(&mut line).unwrap();
        assert!(line.ends_with('\n'), "response {line:?}");
        let value: Value = serde_json::from_str(&line).unwrap();
        assert!(value.is_object(), "{value}");
        value
    }

    /// Sends one line and returns the response.
    fn send(&mut self, line: &str) -> Value {
        self.stream
            .write_all(format!("{line}\n").as_bytes())
            .unwrap();
        self.read_response()
    }
}

/// Asserts a refusal with a fingerprint and returns the fingerprint.
fn refused(response: &Value, reason: &str) -> String {
    assert_eq!(response["ok"], false, "{response}");
    assert_eq!(response["error"], reason, "{response}");
    response["fingerprint"]
        .as_str()
        .unwrap_or_else(|| panic!("no fingerprint in {response}"))
        .to_string()
}

fn uid() -> u64 {
    let out = Command::new("id").arg("-u").output().unwrap();
    String::from_utf8(out.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

#[test]
fn one_connection_carries_two_requests() {
    let gw = Gateway::start(NO_GROUP, &primary_group());
    let mut client = gw.connect();
    // Both requests go out before either response is read.
    client
        .stream
        .write_all(b"{\"op\":\"status\"}\n{\"op\":\"evidence_export\"}\n")
        .unwrap();
    let first = client.read_response();
    let second = client.read_response();
    refused(&first, "not_available");
    let last = refused(&second, "not_available");

    let lines = gw.records();
    assert_eq!(lines.len(), 2);
    for line in &lines {
        assert_eq!(line["kind"], "refusal");
    }
    assert_eq!(evidence::verify_chain(&gw.record).unwrap(), last);
}

#[test]
fn approver_status_is_not_available() {
    let gw = Gateway::start(NO_GROUP, &primary_group());
    let response = gw.connect().send(r#"{"op":"status"}"#);
    let fp = refused(&response, "not_available");
    let lines = gw.records();
    let line = &lines[0];
    assert_eq!(evidence::verify_chain(&gw.record).unwrap(), fp);
    assert_eq!(line["installation"], "test-install");
    assert_eq!(line["component"], "gateway");
    assert_eq!(line["action"], "status");
    assert_eq!(line["target"], Value::Null);
    assert_eq!(line["corr"], Value::Null);
    assert_eq!(line["state"], Value::Null);
    assert_eq!(line["inputs"]["caller"]["role"], "approver");
    assert_eq!(line["inputs"]["caller"]["uid"], uid());
    assert!(line["inputs"]["caller"]["user"].is_string());
    assert_eq!(line["inputs"]["request"]["op"], "status");
    assert_eq!(line["outputs"]["reason"], "not_available");
    let time = line["time"].as_str().unwrap();
    assert_eq!(time.len(), 20, "{time}");
    assert!(time.ends_with('Z'), "{time}");
}

#[test]
fn no_role_is_refused_and_recorded() {
    let gw = Gateway::start(NO_GROUP, NO_GROUP);
    let request = r#"{"op":"status"}"#;
    refused(&gw.connect().send(request), "no_role");
    let lines = gw.records();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["action"], Value::Null);
    let caller = json!({ "uid": uid(), "user": user_name(), "role": null });
    assert_eq!(
        lines[0]["inputs"],
        json!({ "caller": caller, "request": null, "unread": unread(request.as_bytes()) })
    );
    assert_eq!(lines[0]["outputs"], json!({ "reason": "no_role" }));
}

/// Asserts the answer to a request without a role that the gateway only counts.
fn only_counted(response: &Value) {
    assert_eq!(*response, json!({ "ok": false, "error": "no_role" }));
}

/// A gateway whose callers have no role. It takes SIGINT also when the test process ignores it, as a
/// background job of a shell does: a child inherits that, so Python sets the default action first.
fn stoppable_gateway(stderr: Stdio) -> Gateway {
    const DEFAULT_SIGINT: &str = "import os, signal, sys\n\
        signal.signal(signal.SIGINT, signal.SIG_DFL)\n\
        os.execv(sys.argv[1], sys.argv[1:])";
    let dir = prepare(Some(""), None);
    let (socket, record) = (dir.path("s.sock"), dir.path("record"));
    let gateway = command(&socket, &record, NO_GROUP, NO_GROUP);
    let child = Command::new("python3")
        .args(["-c", DEFAULT_SIGINT, BIN])
        .args(gateway.get_args())
        .stdin(Stdio::null())
        .stderr(stderr)
        .spawn()
        .unwrap();
    Gateway {
        child: wait_listening(child, &socket, HANG_TIMEOUT),
        socket,
        record,
        dir,
    }
}

/// Sends the signal to the gateway, and asserts that it ends with code 0.
fn stop_with(gw: &mut Gateway, signal: Signal) {
    let pid = Pid::from_raw(gw.child.id().try_into().unwrap());
    kill(pid, signal).unwrap();
    assert_eq!(wait_exit(&mut gw.child).code(), Some(0), "{signal}");
}

#[test]
fn a_stop_writes_the_counts() {
    for signal in [Signal::SIGTERM, Signal::SIGINT] {
        let mut gw = stoppable_gateway(Stdio::inherit());
        let mut client = gw.connect();
        refused(&client.send("{}"), "no_role");
        for _ in 1..50 {
            only_counted(&client.send("{}"));
        }
        stop_with(&mut gw, signal);
        let lines = gw.records();
        assert_eq!(lines.len(), 2, "{signal}");
        assert_eq!(
            lines[1]["outputs"],
            json!({ "reason": "no_role", "counted": 49 })
        );
        evidence::verify_chain(&gw.record).unwrap();

        // The record opens again, and the counts start at none.
        gw.restart(NO_GROUP, NO_GROUP);
        refused(&gw.connect().send("{}"), "no_role");
        assert_eq!(gw.records().len(), 3);
        evidence::verify_chain(&gw.record).unwrap();
    }
}

#[test]
fn a_stop_with_no_counts_writes_nothing() {
    let mut gw = stoppable_gateway(Stdio::inherit());
    refused(&gw.connect().send("{}"), "no_role");
    stop_with(&mut gw, Signal::SIGTERM);
    assert_eq!(gw.records().len(), 1);
}

#[test]
fn a_stop_ends_with_a_broken_standard_error() {
    let (reader, stderr) = std::io::pipe().unwrap();
    drop(reader);
    a_stop_ends_with(stderr);
}

/// The reader is open and does not read, so a write to standard error blocks.
#[test]
fn a_stop_ends_with_a_full_standard_error() {
    let (_reader, stderr) = full_pipe::full_pipe();
    a_stop_ends_with(stderr);
}

/// Stops a gateway whose count cannot be written, and whose message about it cannot be printed.
fn a_stop_ends_with(stderr: std::io::PipeWriter) {
    let mut gw = stoppable_gateway(stderr.into());
    let mut client = gw.connect();
    refused(&client.send("{}"), "no_role");
    only_counted(&client.send("{}"));
    fs::remove_dir_all(&gw.record).unwrap();
    fs::write(&gw.record, b"not a folder").unwrap();
    stop_with(&mut gw, Signal::SIGTERM);
}

/// What the record keeps of a line that is not a JSON object.
fn unread(bytes: &[u8]) -> Value {
    use sha2::{Digest, Sha256};
    let sum: [u8; 32] = Sha256::digest(bytes).into();
    json!({ "bytes": bytes.len(), "sha256": gateway::scope::sum_hex(&sum) })
}

#[test]
fn malformed_and_unknown_requests() {
    let gw = Gateway::start(NO_GROUP, &primary_group());
    let mut client = gw.connect();
    refused(&client.send("not json"), "malformed_request");
    refused(&client.send("[1,2]"), "malformed_request");
    refused(&client.send(r#"{"opx":"status"}"#), "malformed_request");
    refused(&client.send(r#"{"op":"fly"}"#), "unknown_operation");
    let lines = gw.records();
    assert_eq!(lines.len(), 4);
    for (line, sent) in lines.iter().zip(["not json", "[1,2]"]) {
        assert_eq!(line["inputs"]["request"], Value::Null);
        assert_eq!(line["inputs"]["unread"], unread(sent.as_bytes()));
    }
    assert_eq!(lines[2]["inputs"].get("unread"), None);
    assert_eq!(lines[0]["action"], Value::Null);
    assert_eq!(lines[3]["action"], "fly");
    evidence::verify_chain(&gw.record).unwrap();
}

#[test]
fn line_too_long_closes_the_connection() {
    let gw = Gateway::start(NO_GROUP, &primary_group());
    let mut client = gw.connect();
    let mut writer = client.stream.try_clone().unwrap();
    // The gateway stops reading after 64 KiB + 1 bytes, so the write can block or fail.
    let sender = thread::spawn(move || {
        let mut line = vec![b'a'; 64 * 1024 + 100];
        line.push(b'\n');
        let _ = writer.write_all(&line);
    });
    refused(&client.read_response(), "line_too_long");
    let mut rest = Vec::new();
    match client.reader.read_to_end(&mut rest) {
        Ok(_) => assert!(rest.is_empty(), "more data after the response"),
        // Linux resets the connection when the gateway closes it with unread data.
        Err(e) => assert_eq!(e.kind(), ErrorKind::ConnectionReset),
    }
    client.stream.shutdown(std::net::Shutdown::Both).ok();
    sender.join().unwrap();
    let lines = gw.records();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["outputs"]["reason"], "line_too_long");
    // One byte over the limit was read.
    let read = unread(&vec![b'a'; 64 * 1024 + 1]);
    assert_eq!(lines[0]["inputs"]["unread"], read);
    assert_eq!(lines[0]["inputs"]["request"], Value::Null);
}

#[test]
fn a_peer_that_does_not_read_does_not_stop_others() {
    let gw = Gateway::start(NO_GROUP, &primary_group());
    let silent = gw.connect();
    // Many requests and no reads fill the socket buffer, so the gateway blocks on its write.
    let mut writer = silent.stream.try_clone().unwrap();
    writer.set_write_timeout(Some(Duration::from_secs(2))).ok();
    let sender = thread::spawn(move || {
        let request = "{\"op\":\"status\"}\n".repeat(1000);
        for _ in 0..50 {
            if writer.write_all(request.as_bytes()).is_err() {
                break;
            }
        }
    });
    sender.join().unwrap();
    refused(&gw.connect().send(r#"{"op":"status"}"#), "not_available");
    silent.stream.shutdown(std::net::Shutdown::Both).ok();
}

#[test]
fn record_write_failure_answers_record_failed() {
    let gw = Gateway::start(NO_GROUP, &primary_group());
    let mut client = gw.connect();
    refused(&client.send(r#"{"op":"status"}"#), "not_available");
    fs::remove_dir_all(&gw.record).unwrap();
    fs::write(&gw.record, b"not a folder").unwrap();
    for _ in 0..2 {
        let response = client.send(r#"{"op":"status"}"#);
        assert_eq!(response["ok"], false, "{response}");
        assert_eq!(response["error"], "record_failed", "{response}");
        assert!(response.get("fingerprint").is_none(), "{response}");
    }
}

fn try_status(socket: &Path) -> Option<(Client, Value)> {
    try_send(socket, r#"{"op":"status"}"#)
}

/// Connects and sends one request. It returns `None` when the gateway closes the connection without
/// an answer.
fn try_send(socket: &Path, request: &str) -> Option<(Client, Value)> {
    let mut client = Client::new(socket);
    let _ = client.stream.write_all(format!("{request}\n").as_bytes());
    let mut line = String::new();
    match client.reader.read_line(&mut line) {
        Ok(n) if n > 0 => Some((client, serde_json::from_str(&line).unwrap())),
        _ => None,
    }
}

/// A connection that got an answer. A slot of an earlier connection can take a moment to come
/// back, so it tries again until `TIMEOUT`.
fn answered(socket: &Path) -> (Client, Value) {
    let start = Instant::now();
    loop {
        if let Some(answer) = try_status(socket) {
            return answer;
        }
        assert!(start.elapsed() < TIMEOUT, "no slot came back");
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn one_user_has_at_most_four_connections() {
    let gw = Gateway::start(NO_GROUP, &primary_group());
    let mut open: Vec<Client> = (0..4)
        .map(|_| {
            let (client, response) = answered(&gw.socket);
            refused(&response, "not_available");
            client
        })
        .collect();
    // The fifth connection of the same user gets no answer to `status`.
    assert!(try_status(&gw.socket).is_none());
    assert_eq!(gw.records().len(), 4);
    // It gets one to `stop`, once the place of the connection before it is back.
    let start = Instant::now();
    let answer = loop {
        if let Some((_, answer)) = try_send(&gw.socket, r#"{"op":"stop"}"#) {
            break answer;
        }
        assert!(start.elapsed() < TIMEOUT, "no answer to stop");
        thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(answer["stopped"], true, "{answer}");
    assert_eq!(gw.records().len(), 5);
    // Closing one connection gives its slot back.
    open.pop();
    let (_client, response) = answered(&gw.socket);
    refused(&response, "not_available");
    assert_eq!(gw.records().len(), 6);
}

#[test]
fn start_fails_when_the_socket_path_is_a_file() {
    let dir = TempDir::new();
    let socket = dir.path("s.sock");
    fs::write(&socket, b"").unwrap();
    let mut child = spawn(&socket, &dir.path("record"), NO_GROUP, NO_GROUP);
    assert_eq!(wait_exit(&mut child).code(), Some(1));
    assert!(fs::metadata(&socket).unwrap().is_file());
}

#[test]
fn second_gateway_on_the_same_socket_exits() {
    let gw = Gateway::start(NO_GROUP, &primary_group());
    let dir = TempDir::new();
    let mut second = spawn(&gw.socket, &dir.path("record"), NO_GROUP, NO_GROUP);
    assert_eq!(wait_exit(&mut second).code(), Some(1));
    refused(&gw.connect().send(r#"{"op":"status"}"#), "not_available");
}

/// A socket whose process accepts nothing and whose backlog is full is in use. The start neither
/// waits nor removes it.
#[cfg(target_os = "linux")]
#[test]
fn a_socket_with_a_full_backlog_stops_the_start_at_once() {
    let dir = prepare(Some(""), None);
    let socket = dir.path("s.sock");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .unwrap();
    let _full = runtime.block_on(backlog::full_backlog(&socket));
    let mut child = command(&socket, &dir.path("record"), NO_GROUP, NO_GROUP)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    assert_eq!(wait_exit(&mut child).code(), Some(1));
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert_eq!(stderr, "seawall-gatewayd: socket in use\n");
    assert!(socket.exists());
}

#[test]
fn second_gateway_on_the_same_record_exits() {
    let gw = Gateway::start(NO_GROUP, &primary_group());
    let dir = TempDir::new();
    let socket = dir.path("s.sock");
    let mut second = spawn(&socket, &gw.record, NO_GROUP, NO_GROUP);
    assert_eq!(wait_exit(&mut second).code(), Some(1));
    assert!(!socket.exists());
    refused(&gw.connect().send(r#"{"op":"status"}"#), "not_available");
}

// --- scope_check -------------------------------------------------------------------------

/// An approver gateway with this scope file and read key.
fn scope_gateway(scope: Option<&str>, key: Option<&PrivateKey>) -> Gateway {
    Gateway::start_with(NO_GROUP, &primary_group(), scope, key)
}

/// Asserts a `scope_check` response with one result for each name, in order, and returns the
/// results.
fn results(response: &Value, expected: &[(&str, &str, Option<&str>)]) -> Vec<Value> {
    assert_eq!(response["ok"], true, "{response}");
    let targets = response["targets"].as_array().unwrap().clone();
    assert_eq!(targets.len(), expected.len(), "{response}");
    for (result, (name, state, reason)) in targets.iter().zip(expected) {
        assert_eq!(result["target"], *name, "{response}");
        assert_eq!(result["state"], *state, "{response}");
        assert_eq!(result["reason"].as_str(), *reason, "{response}");
        assert!(result["fingerprint"].is_string(), "{response}");
    }
    targets
}

#[test]
fn scope_check_of_a_target_not_in_scope_is_refused() {
    let key = random_key();
    let server = SshServer::start(&key, Reply::checksum(&helper_checksum()));
    let gw = scope_gateway(Some(&server.target("web-1", &server.host_key)), Some(&key));
    let response = gw
        .connect()
        .send(r#"{"op":"scope_check","target":"web-2"}"#);
    let fp = refused(&response, "not_in_scope");
    let lines = gw.records();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["kind"], "refusal");
    assert_eq!(lines[0]["action"], "scope_check");
    assert_eq!(lines[0]["target"], "web-2");
    assert_eq!(lines[0]["outputs"]["reason"], "not_in_scope");
    assert_eq!(evidence::verify_chain(&gw.record).unwrap(), fp);
    assert_eq!(server.connections(), 0);
}

#[test]
fn scope_check_refuses_another_host_key() {
    let key = random_key();
    let server = SshServer::start(&key, Reply::checksum(&helper_checksum()));
    let other = random_key();
    let gw = scope_gateway(
        Some(&server.target("web-1", other.public_key())),
        Some(&key),
    );
    let response = gw
        .connect()
        .send(r#"{"op":"scope_check","target":"web-1"}"#);
    results(
        &response,
        &[("web-1", "refused", Some("host_key_mismatch"))],
    );
    let lines = gw.records();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["kind"], "refusal");
    assert_eq!(lines[0]["target"], "web-1");
    let outputs = &lines[0]["outputs"];
    assert_eq!(outputs["reason"], "host_key_mismatch");
    let pinned = other
        .public_key()
        .fingerprint(Default::default())
        .to_string();
    let offered = server.host_key.fingerprint(Default::default()).to_string();
    assert_eq!(outputs["pinned"], pinned);
    assert_eq!(outputs["offered"], offered);
    assert!(server.commands().is_empty());
}

#[test]
fn scope_check_refuses_another_helper_checksum() {
    let key = random_key();
    let wrong = "0".repeat(64);
    let server = SshServer::start(&key, Reply::checksum(&wrong));
    let gw = scope_gateway(Some(&server.target("web-1", &server.host_key)), Some(&key));
    let response = gw
        .connect()
        .send(r#"{"op":"scope_check","target":"web-1"}"#);
    results(
        &response,
        &[("web-1", "refused", Some("helper_checksum_mismatch"))],
    );
    let lines = gw.records();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["kind"], "refusal");
    let outputs = &lines[0]["outputs"];
    assert_eq!(outputs["reason"], "helper_checksum_mismatch");
    // The gate does not know the target's architecture, so it names the lines of both files.
    assert_eq!(
        outputs["expected"],
        json!({
            "current": {
                "x86_64": helper_checksum_of(Arch::X86_64),
                "aarch64": helper_checksum_of(Arch::Aarch64),
            },
            "previous": {},
        })
    );
    assert_eq!(outputs["helper_arch"], "none");
    assert_eq!(outputs["helper_version"], "none");
    assert_eq!(outputs["installed"], wrong);
    // A target that the gate stops gets no read of its approver keys.
    assert_eq!(
        response["targets"][0]["approver_keys"],
        Value::Null,
        "{response}"
    );
    assert!(outputs.get("approver_keys").is_none(), "{outputs}");
    assert_eq!(server.commands(), ["inspect helper_checksum"]);
}

#[test]
fn scope_check_of_a_matching_target_is_clean() {
    let key = random_key();
    let server = SshServer::start(&key, Reply::checksum(&helper_checksum()));
    let gw = scope_gateway(Some(&server.target("web-1", &server.host_key)), Some(&key));
    let response = gw
        .connect()
        .send(r#"{"op":"scope_check","target":"web-1"}"#);
    let targets = results(&response, &[("web-1", "clean", None)]);
    let lines = gw.records();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["kind"], "check");
    assert_eq!(lines[0]["state"], "clean");
    assert_eq!(lines[0]["target"], "web-1");
    assert_eq!(lines[0]["inputs"]["request"]["target"], "web-1");
    assert_eq!(lines[0]["outputs"]["helper_checksum"], helper_checksum());
    assert_eq!(
        lines[0]["outputs"]["host_key"],
        server.host_key.fingerprint(Default::default()).to_string()
    );
    assert_eq!(
        server.commands(),
        ["inspect helper_checksum", "inspect approver_keys"]
    );
    assert_eq!(response["fingerprint"], targets[0]["fingerprint"]);
    assert_eq!(
        evidence::verify_chain(&gw.record).unwrap(),
        response["fingerprint"].as_str().unwrap()
    );
}

/// The gateway ends the input of each command, so a helper mode that reads its standard input to
/// the end, as `apply` does, gets its end and answers.
#[test]
fn each_command_gets_the_end_of_its_input() {
    let key = random_key();
    let server = SshServer::start(&key, Reply::checksum(&helper_checksum()));
    server.answer_after_eof();
    let gw = scope_gateway(Some(&server.target("web-1", &server.host_key)), Some(&key));
    let response = gw
        .connect()
        .send(r#"{"op":"scope_check","target":"web-1"}"#);
    results(&response, &[("web-1", "clean", None)]);
    assert_eq!(
        server.commands(),
        ["inspect helper_checksum", "inspect approver_keys"]
    );
    assert_eq!(server.eofs(), 2);
}

#[test]
fn scope_check_accepts_the_aarch64_line() {
    let key = random_key();
    let arm = helper_checksum_of(Arch::Aarch64);
    let server = SshServer::start(&key, Reply::checksum(&arm));
    let gw = scope_gateway(Some(&server.target("web-1", &server.host_key)), Some(&key));
    let response = gw
        .connect()
        .send(r#"{"op":"scope_check","target":"web-1"}"#);
    results(&response, &[("web-1", "clean", None)]);
    let lines = gw.records();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["kind"], "check");
    assert_eq!(lines[0]["outputs"]["helper_checksum"], arm);
    assert_eq!(lines[0]["outputs"]["helper_arch"], "aarch64");
    assert_eq!(lines[0]["outputs"]["helper_version"], "current");
}

#[test]
fn scope_check_of_all_targets_runs_in_file_order() {
    let key = random_key();
    let server = SshServer::start(&key, Reply::checksum(&helper_checksum()));
    let closed = ClosedPort::new();
    let scope = format!(
        "{}{}",
        server.target("web-1", &server.host_key),
        target_table("db-1", closed.port(), &server.host_key)
    );
    let gw = scope_gateway(Some(&scope), Some(&key));
    let response = gw.connect().send(r#"{"op":"scope_check"}"#);
    let targets = results(
        &response,
        &[
            ("web-1", "clean", None),
            ("db-1", "check_failed", Some("unreachable")),
        ],
    );
    let lines = gw.records();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["target"], "web-1");
    assert_eq!(lines[0]["state"], "clean");
    assert_eq!(lines[1]["target"], "db-1");
    assert_eq!(lines[1]["kind"], "check");
    assert_eq!(lines[1]["state"], "check_failed");
    assert_eq!(lines[1]["outputs"]["reason"], "unreachable");
    assert!(lines[1]["outputs"]["detail"].is_string());
    let last = evidence::verify_chain(&gw.record).unwrap();
    assert_eq!(response["fingerprint"], last);
    assert_eq!(targets[1]["fingerprint"], last);
}

#[test]
fn scope_check_with_no_target_writes_one_line() {
    let gw = scope_gateway(Some(""), None);
    let response = gw.connect().send(r#"{"op":"scope_check"}"#);
    results(&response, &[]);
    let lines = gw.records();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["kind"], "check");
    assert_eq!(lines[0]["state"], "clean");
    assert_eq!(lines[0]["target"], Value::Null);
    assert_eq!(lines[0]["outputs"]["targets"], 0);
    assert_eq!(
        evidence::verify_chain(&gw.record).unwrap(),
        response["fingerprint"]
    );
}

#[test]
fn scope_check_when_the_helper_cannot_read() {
    let key = random_key();
    let reply = Reply {
        exit: 1,
        stdout: String::new(),
        stderr: "seawall-helper: cannot read helper_checksum\n".into(),
    };
    let server = SshServer::start(&key, reply);
    let gw = scope_gateway(Some(&server.target("web-1", &server.host_key)), Some(&key));
    let response = gw.connect().send(r#"{"op":"scope_check"}"#);
    results(&response, &[("web-1", "check_failed", Some("cannot_read"))]);
    let lines = gw.records();
    assert_eq!(lines[0]["state"], "check_failed");
    assert_eq!(lines[0]["outputs"]["reason"], "cannot_read");
    assert_eq!(
        lines[0]["outputs"]["detail"],
        "seawall-helper: cannot read helper_checksum"
    );
}

#[test]
fn scope_check_with_a_missing_or_invalid_scope_file() {
    for scope in [None, Some("[[target]]\nname = \"web-1\"\n")] {
        let gw = scope_gateway(scope, None);
        let fp = refused(
            &gw.connect().send(r#"{"op":"scope_check"}"#),
            "scope_file_invalid",
        );
        let lines = gw.records();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["kind"], "refusal");
        assert_eq!(lines[0]["target"], Value::Null);
        assert_eq!(lines[0]["outputs"]["reason"], "scope_file_invalid");
        assert!(lines[0]["outputs"]["detail"].is_string());
        assert_eq!(evidence::verify_chain(&gw.record).unwrap(), fp);
    }
}

#[test]
fn scope_check_with_no_role_connects_nowhere() {
    let key = random_key();
    let server = SshServer::start(&key, Reply::checksum(&helper_checksum()));
    let scope = server.target("web-1", &server.host_key);
    let gw = Gateway::start_with(NO_GROUP, NO_GROUP, Some(&scope), Some(&key));
    refused(&gw.connect().send(r#"{"op":"scope_check"}"#), "no_role");
    assert_eq!(gw.records().len(), 1);
    assert_eq!(server.connections(), 0);
}

#[test]
fn scope_check_with_a_target_that_is_not_a_string() {
    let key = random_key();
    let server = SshServer::start(&key, Reply::checksum(&helper_checksum()));
    let gw = scope_gateway(Some(&server.target("web-1", &server.host_key)), Some(&key));
    refused(
        &gw.connect().send(r#"{"op":"scope_check","target":5}"#),
        "malformed_request",
    );
    let lines = gw.records();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["kind"], "refusal");
    assert_eq!(server.connections(), 0);
}

#[test]
fn scope_check_with_a_missing_read_key() {
    let key = random_key();
    let server = SshServer::start(&key, Reply::checksum(&helper_checksum()));
    let gw = scope_gateway(Some(&server.target("web-1", &server.host_key)), None);
    let response = gw.connect().send(r#"{"op":"scope_check"}"#);
    results(
        &response,
        &[("web-1", "check_failed", Some("read_key_invalid"))],
    );
    let lines = gw.records();
    assert_eq!(lines[0]["kind"], "check");
    assert_eq!(lines[0]["state"], "check_failed");
    assert_eq!(lines[0]["outputs"]["reason"], "read_key_invalid");
    assert_eq!(server.connections(), 0);
}

/// A server whose helper matches and that answers `inspect approver_keys` with `keys`, and an
/// approver gateway with it as `web-1`.
fn keys_gateway(keys: Reply) -> (Gateway, SshServer) {
    let key = random_key();
    let server = SshServer::start_with(
        &key,
        Replies {
            by_command: HashMap::from([
                (
                    "inspect helper_checksum".to_string(),
                    Reply::checksum(&helper_checksum()),
                ),
                ("inspect approver_keys".into(), keys),
            ]),
            default: Reply {
                exit: 1,
                stdout: String::new(),
                stderr: "no reply for this command\n".into(),
            },
        },
    );
    let gw = scope_gateway(Some(&server.target("web-1", &server.host_key)), Some(&key));
    (gw, server)
}

/// The `approver_keys` value of a target that enrolls the test approver's key.
fn test_approver_keys() -> String {
    format!("test-approver {}", signing::fingerprint(APPROVER))
}

/// Sends `scope_check` for `web-1`, asserts a `clean` result, and returns its `approver_keys`
/// after checking that the record line holds the same object.
fn scope_keys(gw: &Gateway) -> Value {
    let response = gw
        .connect()
        .send(r#"{"op":"scope_check","target":"web-1"}"#);
    let targets = results(&response, &[("web-1", "clean", None)]);
    let lines = gw.records();
    let line = lines.last().unwrap();
    assert_eq!(line["kind"], "check");
    assert_eq!(line["state"], "clean");
    assert_eq!(
        line["outputs"]["approver_keys"],
        targets[0]["approver_keys"]
    );
    targets[0]["approver_keys"].clone()
}

fn keys_report(missing: &[&str], revoked: &[&str]) -> Value {
    json!({
        "missing": missing,
        "revoked": revoked,
        "invalid": null,
        "error": null,
        "detail": null,
    })
}

#[test]
fn scope_check_reports_no_finding_when_every_key_is_enrolled() {
    let (gw, server) = keys_gateway(Reply::value(&test_approver_keys()));
    assert_eq!(scope_keys(&gw), keys_report(&[], &[]));
    assert_eq!(
        server.commands(),
        ["inspect helper_checksum", "inspect approver_keys"]
    );
}

#[test]
fn scope_check_reports_a_missing_key() {
    let other = format!("other {}", signing::fingerprint(APPROVER + 1));
    let (gw, server) = keys_gateway(Reply::value(&other));
    assert_eq!(scope_keys(&gw), keys_report(&["test-approver"], &[]));
    server.set_reply("inspect approver_keys", Reply::value("none"));
    assert_eq!(scope_keys(&gw), keys_report(&["test-approver"], &[]));
}

#[test]
fn scope_check_of_a_target_with_hardware_keys_only() {
    // The tool enrolls the test approver's file key, which this target refuses.
    let other = signing::fingerprint(APPROVER + 1);
    let (gw, server) = keys_gateway(Reply::value(&format!("hardware-keys-only\nfido {other}")));
    assert_eq!(scope_keys(&gw), keys_report(&[], &[]));
    // A key with the id `hardware-keys-only` is not the choice.
    server.set_reply(
        "inspect approver_keys",
        Reply::value(&format!("hardware-keys-only {other}")),
    );
    assert_eq!(scope_keys(&gw), keys_report(&["test-approver"], &[]));
}

#[test]
fn scope_check_reports_a_revoked_key_still_enrolled() {
    let fingerprint = signing::fingerprint(APPROVER);
    let (gw, _server) = keys_gateway(Reply::value(&test_approver_keys()));
    // The gateway reads the files at each request, so a revocation counts at once.
    fs::write(gw.dir.path("approvers-revoked"), format!("{fingerprint}\n")).unwrap();
    assert_eq!(scope_keys(&gw), keys_report(&[], &[fingerprint.as_str()]));
}

#[test]
fn scope_check_reports_an_invalid_approvers_file_on_the_target() {
    let (gw, _server) = keys_gateway(Reply::value("invalid bad_owner"));
    let keys = scope_keys(&gw);
    assert_eq!(keys["invalid"], "bad_owner", "{keys}");
    assert_eq!(keys["error"], Value::Null, "{keys}");
    assert_eq!(keys["missing"], json!([]), "{keys}");
}

#[test]
fn scope_check_with_an_invalid_approvers_file_on_the_tool() {
    let (gw, server) = keys_gateway(Reply::value(&test_approver_keys()));
    // The choice is one of each target, so the tool's file does not take its line.
    fs::write(gw.dir.path("approvers"), "hardware-keys-only\n").unwrap();
    assert_eq!(scope_keys(&gw)["error"], "approvers_file_invalid");
    fs::write(gw.dir.path("approvers"), "not a key line\n").unwrap();
    let keys = scope_keys(&gw);
    assert_eq!(keys["error"], "approvers_file_invalid", "{keys}");
    assert!(
        keys["detail"].as_str().unwrap().contains("approvers"),
        "{keys}"
    );
    assert_eq!(keys["missing"], json!([]), "{keys}");
    assert_eq!(keys["revoked"], json!([]), "{keys}");
    assert_eq!(keys["invalid"], Value::Null, "{keys}");
    // The gate still runs, and no read of the approver keys is made.
    assert_eq!(server.commands(), ["inspect helper_checksum"; 2]);
}

#[test]
fn scope_check_when_the_approver_keys_read_fails() {
    let (gw, server) = keys_gateway(unknown_fact());
    let keys = scope_keys(&gw);
    assert_eq!(keys["error"], "helper_too_old", "{keys}");
    // The record keeps the detail of a failed read, as the gate's own refusal line does.
    assert!(
        keys["detail"].as_str().unwrap().contains("unknown fact"),
        "{keys}"
    );
    let cannot = Reply {
        exit: 1,
        stdout: String::new(),
        stderr: "seawall-helper: cannot read\n".into(),
    };
    server.set_reply("inspect approver_keys", cannot);
    let keys = scope_keys(&gw);
    assert_eq!(keys["error"], "cannot_read", "{keys}");
    assert!(
        keys["detail"].as_str().unwrap().contains("cannot read"),
        "{keys}"
    );
    server.set_reply("inspect approver_keys", Reply::value("not a value"));
    let keys = scope_keys(&gw);
    assert_eq!(keys["error"], "unexpected_value", "{keys}");
    assert_eq!(keys["detail"], Value::Null, "{keys}");
}

// --- check -------------------------------------------------------------------------------

/// The checks of `baseline` that a test gives a state of its own, in id order, with the facts they
/// read. [`check_server`] answers the reads of the checks that are in neither this list nor
/// [`STRICT_ONLY`] with their clean values.
const CHECKS: [(&str, &str); 11] = [
    (RELEASE_CHECK, "os_release"),
    ("default-account-unlocked", "account_state"),
    ("firewall-default-drop", "firewall_input"),
    ("firewall-loopback-only-local", "firewall_input"),
    ("firewall-one-manager", "firewall_input"),
    ("firewall-seawall-tables-loaded", "seawall_tables"),
    ("firewall-unexpected-listener", "listening_ports"),
    ("management-port-public", "listening"),
    ("package-below-fixed", "package_version"),
    ("service-mta-local-only", "listening_ports"),
    ("ssh-password-login", "ssh_password_login"),
];

/// The check of the release of a target. It alone runs on every release of Debian and Ubuntu.
const RELEASE_CHECK: &str = "boot-os-supported";

/// The longest time that one test takes, in seconds.
const TEST_TIME: u64 = 600;

/// How long a test that starts at this time waits: until midnight UTC, when that comes within
/// [`TEST_TIME`] and the support of a release of the table ends on the new day.
fn wait_for_release_day(now: u64) -> Duration {
    let day = |seconds: u64| format_utc(seconds).unwrap()[..10].to_string();
    let later = day(now + TEST_TIME);
    let mut releases = checks::tables::SUPPORTED_RELEASES.iter();
    if later != day(now) && releases.any(|r| later == *r.support_end) {
        Duration::from_secs(86_400 - now % 86_400)
    } else {
        Duration::ZERO
    }
}

#[test]
fn a_start_waits_only_right_before_the_support_of_a_release_ends() {
    // Midnight UTC of 2027-05-31, the `support_end` of Ubuntu 22.04.
    let end: u64 = 1_811_721_600;
    let wait = |now| wait_for_release_day(now).as_secs();
    assert_eq!([601, 600, 1].map(|n| wait(end - n)), [0, 600, 1]);
    assert_eq!([end, end + 86_400 - 1].map(wait), [0, 0]);
}

/// The state of [`RELEASE_CHECK`] today on a release of the table. The gateway of a test uses the
/// real clock, so the test takes the state from the table and the day.
fn release_state(release: &str) -> &'static str {
    let mut releases = checks::tables::SUPPORTED_RELEASES.iter();
    let row = releases.find(|r| r.release == release).unwrap();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    if format_utc(now.as_secs()).unwrap()[..10] < *row.support_end {
        "clean"
    } else {
        "finding"
    }
}

/// The exit of a run on Debian 13 in which every other check is `clean`.
fn clean_exit() -> u64 {
    u64::from(release_state("debian 13") != "clean")
}

/// The ids of the built-in checks of a profile, in id order, and the reads of each.
fn profile_checks(profile: &str) -> Vec<(String, Vec<ReadKey>)> {
    checks::Library::built_in()
        .unwrap()
        .profile(profile)
        .unwrap()
        .iter()
        .map(|c| (c.id().to_string(), c.needed_reads()))
        .collect()
}

/// The profile of the line of this check in a run of `baseline`: a check of `strict` runs only because
/// a check of `baseline` requires it.
fn profile_of_line(line: &Value) -> &'static str {
    let id = line["outputs"]["check"].as_str().unwrap();
    if profile_checks("baseline").iter().any(|(c, _)| c == id) {
        "baseline"
    } else {
        "requirement"
    }
}

/// The ids of the built-in checks of a profile in the order of their lines: id order, with a
/// required check before the first check that requires it.
fn line_order(profile: &str) -> Vec<String> {
    let library = checks::Library::built_in().unwrap();
    let mut order: Vec<String> = Vec::new();
    for check in library.profile(profile).unwrap() {
        for id in check
            .requires()
            .iter()
            .map(String::as_str)
            .chain([check.id()])
        {
            if !order.iter().any(|o| o == id) {
                order.push(id.to_string());
            }
        }
    }
    order
}

/// The words of a read: its fact, then its argument.
fn read_words(read: &ReadKey) -> String {
    let mut words = read.fact.name().to_string();
    for word in &read.words {
        words.push(' ');
        words.push_str(word);
    }
    words
}

/// Whether a test gives the check a state of its own.
fn has_own_state(id: &str) -> bool {
    CHECKS.iter().chain(&STRICT_ONLY).any(|(c, _)| *c == id)
}

/// The reads of the checks that are in neither [`CHECKS`] nor [`STRICT_ONLY`], with their clean
/// values on Debian 13, from `range/plants.toml`. Checks that share a read have the same clean
/// value there.
fn clean_reads() -> BTreeMap<String, String> {
    let library = checks::Library::built_in().unwrap();
    let text = include_str!("../../../range/plants.toml");
    let plants = checks::plants::Plants::parse(text, &library).unwrap();
    let mut reads = BTreeMap::new();
    for value in plants
        .plants()
        .iter()
        .filter(|p| p.variant().is_none() && p.distributions().iter().any(|d| d == "debian 13"))
        .filter(|p| !has_own_state(p.check()))
        .flat_map(|p| p.values())
    {
        let clean = value.clean.clone().unwrap();
        let words = read_words(&value.key);
        let before = reads.insert(words.clone(), clean.clone());
        assert!(before.is_none_or(|b| b == clean), "{words}");
    }
    reads
}

/// The checks that only `strict` has and that read a fact of [`CHECKS`], with the facts they read.
const STRICT_ONLY: [(&str, &str); 2] = [
    ("firewall-open-ports-ruled", "listening_ports"),
    ("firewall-ufw-rate-limit", "firewall_input"),
];

/// The line of a check in the lines of one target.
fn line_of<'a>(lines: &'a [Value], id: &str) -> &'a Value {
    lines
        .iter()
        .find(|l| l["check"] == id || l["outputs"]["check"] == id)
        .unwrap_or_else(|| panic!("no line of {id}"))
}

/// A server whose helper matches and that answers each read of the built-in checks. The account
/// `guest` answers the value `guest`, and every other account `absent`. The facts `firewall_input`,
/// `listening_ports` and `seawall_tables` have values that no check finds. The reads of
/// [`clean_reads`] answer their clean values. Any other command exits 1.
fn check_server(
    key: &PrivateKey,
    ssh_password_login: Reply,
    guest: &str,
    listening: &str,
    package: &str,
) -> SshServer {
    let mut by_command = HashMap::from([
        (
            "inspect helper_checksum".to_string(),
            Reply::checksum(&helper_checksum()),
        ),
        ("inspect os_release".into(), Reply::value("debian 13")),
        ("inspect ssh_password_login".into(), ssh_password_login),
        ("inspect listening 8080".into(), Reply::value(listening)),
        (
            "inspect firewall_input".into(),
            Reply::value("nftables drop yes no"),
        ),
        (
            "inspect listening_ports".into(),
            Reply::value("tcp 22 non-local ssh.service yes"),
        ),
        ("inspect seawall_tables".into(), Reply::value("none")),
        (
            "inspect package_version libde265-0".into(),
            Reply::value(package),
        ),
    ]);
    for account in ACCOUNTS {
        let state = if account == "guest" { guest } else { "absent" };
        by_command.insert(
            format!("inspect account_state {account}"),
            Reply::value(state),
        );
    }
    for (words, value) in clean_reads() {
        by_command.insert(format!("inspect {words}"), Reply::value(&value));
    }
    let default = Reply {
        exit: 1,
        stdout: String::new(),
        stderr: "no reply for this command\n".into(),
    };
    SshServer::start_with(
        key,
        Replies {
            by_command,
            default,
        },
    )
}

/// The batch input of one target, with the reads of the checks of `baseline` in id order.
fn check_batch() -> String {
    let mut lines = vec!["helper_checksum".to_string(), "os_release".into()];
    for (_, reads) in profile_checks("baseline") {
        for words in reads.iter().map(read_words) {
            if !lines.contains(&words) {
                lines.push(words);
            }
        }
    }
    lines.iter().map(|l| format!("{l}\n")).collect()
}

/// Asserts that the server ran one `inspect batch` with the batch of `baseline` on each of
/// `targets` connections, and nothing else.
fn assert_batches(server: &SshServer, targets: usize) {
    assert_eq!(server.connections(), targets);
    assert_eq!(server.commands(), vec!["inspect batch"; targets]);
    assert_eq!(server.inputs(), vec![check_batch(); targets]);
}

/// The `status` request of a run.
fn status_of(corr: &str) -> String {
    json!({ "op": "status", "corr": corr }).to_string()
}

/// The `status` request of a run with the results of one target.
fn results_of(corr: &str, target: &str) -> String {
    json!({ "op": "status", "corr": corr, "results": true, "target": target }).to_string()
}

/// The `status` request of a run with the page of the results of one target from `from` on.
fn page_of(corr: &str, target: &str, from: u64) -> String {
    json!({ "op": "status", "corr": corr, "results": true, "target": target, "from": from })
        .to_string()
}

/// The pages of the results of one target of a run, until `next` is null.
fn pages_of(client: &mut Client, corr: &str, target: &str) -> Vec<Value> {
    let mut pages = Vec::new();
    let mut from = Some(0);
    while let Some(index) = from {
        let page = client.send(&page_of(corr, target, index));
        assert_eq!(page["ok"], true, "{page}");
        assert_eq!(page["target"], target);
        assert_eq!(page["from"], index);
        let count = page["lines"].as_array().unwrap().len() as u64;
        from = page["next"].as_u64();
        match from {
            Some(next) => assert!(count > 0 && next == index + count, "{index} {next}"),
            None => assert_eq!(page["next"], Value::Null),
        }
        pages.push(page);
    }
    pages
}

/// Asks `status` of the run until it is no longer `running`, and returns the last answer. It
/// fails when the progress of the targets does not change for `PROGRESS_TIMEOUT`. The whole run
/// has no limit, because each check syncs a line to the disk, which is slow on a busy machine.
fn wait_run(client: &mut Client, corr: &str) -> Value {
    let mut last_change = Instant::now();
    let mut targets = Value::Null;
    loop {
        let status = client.send(&status_of(corr));
        assert_eq!(status["ok"], true, "{status}");
        if status["state"] != "running" {
            return status;
        }
        if status["targets"] != targets {
            targets = status["targets"].clone();
            last_change = Instant::now();
        }
        assert!(
            last_change.elapsed() < PROGRESS_TIMEOUT,
            "the run made no progress: {status}"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

/// Asks `status` of the run until `done(status)` holds, for at most `TIMEOUT`.
fn wait_status(client: &mut Client, corr: &str, done: impl Fn(&Value) -> bool) -> Value {
    let start = Instant::now();
    loop {
        let status = client.send(&status_of(corr));
        assert_eq!(status["ok"], true, "{status}");
        if done(&status) {
            return status;
        }
        assert!(start.elapsed() < TIMEOUT, "no such status: {status}");
        thread::sleep(Duration::from_millis(20));
    }
}

/// Sends a `check` request and follows its run through `status` until it ends, as `seawall
/// check` does, then asks the results of each target. It returns the answer in the form of a
/// `check` answer of one request: `lines` holds the entries of every target in run order and
/// `fingerprint` the last fingerprint of the record, beside `corr`, `targets` and the last
/// `status` answer. A refusal comes back as the gateway gave it.
fn run_check(client: &mut Client, request: &str) -> Value {
    let answer = client.send(request);
    if answer["ok"] != true {
        return answer;
    }
    follow_run(client, &answer)
}

/// Follows the run of an answer to `check` or `retest`, as [`run_check`] says.
fn follow_run(client: &mut Client, answer: &Value) -> Value {
    assert_fingerprint(&answer["fingerprint"]);
    let corr = answer["corr"].as_str().unwrap().to_string();
    let status = wait_run(client, &corr);
    let mut lines = Vec::new();
    for target in status["targets"].as_array().unwrap() {
        for page in pages_of(client, &corr, target["target"].as_str().unwrap()) {
            lines.extend(page["lines"].as_array().unwrap().iter().cloned());
        }
    }
    json!({
        "ok": true,
        "corr": corr,
        "targets": answer["targets"],
        "lines": lines,
        "fingerprint": status["fingerprint"],
        "status": status,
    })
}

/// The fingerprint of record line `i`: the `prev` of the line after it, or the last
/// fingerprint of the record.
fn fingerprint_at(gw: &Gateway, lines: &[Value], i: usize) -> String {
    match lines.get(i + 1) {
        Some(next) => next["prev"].as_str().unwrap().to_string(),
        None => evidence::verify_chain(&gw.record).unwrap(),
    }
}

/// Asserts the lines of the run of a `run_check` answer and returns its `check` and
/// `refusal` lines, which the answer's entries match one for one. Every line of the run has
/// action `check` and the run's `corr`. The run starts with its `run` line `started` and ends
/// with its `run` line `complete`. Each `read` line is of a target that passed the gate, and
/// each check line names the `read` lines it used in `reads`.
fn check_lines(gw: &Gateway, response: &Value) -> Vec<Value> {
    assert_eq!(response["ok"], true, "{response}");
    let corr = response["corr"].as_str().unwrap();
    let entries = response["lines"].as_array().unwrap();
    let records = gw.records();
    let run: Vec<usize> = (0..records.len())
        .filter(|&i| records[i]["corr"] == corr)
        .collect();
    let first = &records[run[0]];
    assert_eq!(first["kind"], "run", "{first}");
    assert_eq!(first["outputs"]["phase"], "started", "{first}");
    let end = &records[*run.last().unwrap()];
    assert_eq!(end["kind"], "run", "{end}");
    assert_eq!(end["outputs"]["phase"], "complete", "{end}");
    assert_eq!(end["outputs"]["targets"], first["outputs"]["targets"]);
    assert_eq!(response["status"]["state"], "complete");
    let mut kept = Vec::new();
    for &i in &run {
        let line = &records[i];
        assert_eq!(line["action"], "check", "{line}");
        assert_eq!(line["component"], "gateway");
        assert_eq!(line["inputs"]["caller"]["uid"], uid());
        match line["kind"].as_str().unwrap() {
            "run" => assert_eq!(line["target"], Value::Null),
            "read" => {
                assert!(line["target"].is_string(), "{line}");
                assert!(line["outputs"]["fact"].is_string(), "{line}");
                assert!(line["outputs"]["status"].is_string(), "{line}");
            }
            "check" | "refusal" => kept.push(i),
            kind => panic!("a {kind} line in a run: {line}"),
        }
    }
    assert_eq!(entries.len(), kept.len(), "{response}");
    for (entry, &i) in entries.iter().zip(&kept) {
        let line = &records[i];
        assert_eq!(entry["target"], line["target"]);
        if line["kind"] == "refusal" {
            assert_eq!(entry["state"], "refused");
            assert_eq!(entry["check"], Value::Null);
            assert_eq!(entry["items"], json!([]));
            assert_eq!(entry["results"], json!([]));
        } else {
            assert_eq!(entry["state"], line["state"], "{response}");
            assert_eq!(entry["check"], line["outputs"]["check"]);
            let items = line["outputs"].get("items").cloned().unwrap_or(json!([]));
            assert_eq!(entry["items"], items);
            let results = line["outputs"].get("results").cloned().unwrap_or(json!([]));
            assert_eq!(entry["results"], results);
        }
        assert_eq!(entry["reason"], line["outputs"]["reason"]);
        assert_eq!(entry["fingerprint"], fingerprint_at(gw, &records, i));
        // A line of a check, or the target line, names the read lines it used.
        if line["kind"] == "check" && line["outputs"].get("check").is_some() {
            assert!(line["outputs"]["profile"].is_string(), "{line}");
            let reads = line["outputs"]["reads"].as_array().unwrap();
            assert!(!reads.is_empty(), "{line}");
            for seq in reads {
                let read = records.iter().find(|r| r["seq"] == *seq).unwrap();
                assert_eq!(read["kind"], "read", "{line}");
                assert_eq!(read["corr"], corr);
                assert_eq!(read["target"], line["target"]);
            }
            assert_eq!(
                records[reads[0].as_u64().unwrap() as usize - 1]["outputs"]["fact"],
                "os_release"
            );
        }
    }
    assert_eq!(
        response["fingerprint"],
        evidence::verify_chain(&gw.record).unwrap()
    );
    kept.iter().map(|&i| records[i].clone()).collect()
}

/// Asserts one `check` line of each check of the lines' profile on `web-1`, in [`line_order`]. The
/// checks of `states` have those states, [`RELEASE_CHECK`] has its state of today, and every other
/// check is `clean`.
fn assert_check_lines(lines: &[Value], states: &[(&str, &str)]) {
    let library = checks::Library::built_in().unwrap();
    let checks = line_order(lines[0]["outputs"]["profile"].as_str().unwrap());
    assert_eq!(lines.len(), checks.len());
    for (id, _) in states {
        assert!(checks.iter().any(|c| c == id), "{id}");
    }
    for (line, id) in lines.iter().zip(&checks) {
        let reads = library.check(id).unwrap().needed_reads();
        let state = states.iter().find(|(c, _)| c == id);
        let own = CHECKS.iter().chain(&STRICT_ONLY).find(|(c, _)| c == id);
        assert_eq!(line["kind"], "check");
        assert_eq!(line["target"], "web-1");
        let other = match id.as_str() {
            RELEASE_CHECK => release_state("debian 13"),
            _ => "clean",
        };
        assert_eq!(line["state"], state.map_or(other, |s| s.1), "{line}");
        assert_eq!(line["outputs"]["check"], id.as_str());
        for result in line["outputs"]["results"].as_array().unwrap() {
            match own {
                Some((_, fact)) => assert_eq!(result["fact"], *fact, "{line}"),
                None => assert!(
                    reads.iter().any(|r| r.fact.name() == result["fact"]),
                    "{line}"
                ),
            }
        }
        assert_eq!(line["outputs"]["os_release"], "debian 13");
    }
}

#[test]
fn check_of_a_target_with_findings() {
    let key = random_key();
    let server = check_server(
        &key,
        Reply::value("enabled"),
        "unlocked",
        "non-local firewall=allowed",
        "1.0.15-1+deb13u2",
    );
    let gw = scope_gateway(Some(&server.target("web-1", &server.host_key)), Some(&key));
    let response = run_check(&mut gw.connect(), r#"{"op":"check","target":"web-1"}"#);
    let lines = check_lines(&gw, &response);
    assert_check_lines(
        &lines,
        &[
            ("default-account-unlocked", "finding"),
            ("management-port-public", "finding"),
            ("package-below-fixed", "finding"),
            ("ssh-password-login", "finding"),
        ],
    );
    assert_eq!(
        response["targets"],
        json!([{"target": "web-1", "profile": "baseline"}])
    );
    let unlocked = line_of(&lines, "default-account-unlocked");
    let accounts = unlocked["outputs"]["results"].as_array().unwrap();
    assert_eq!(accounts.len(), 7);
    for (result, account) in accounts.iter().zip(ACCOUNTS) {
        assert_eq!(result["argument"], account);
        let value = if account == "guest" {
            "unlocked"
        } else {
            "absent"
        };
        assert_eq!(result["value"], value);
        assert!(result.get("state").is_none(), "{result}");
    }
    let guest = json!([{"key": "guest", "fields": ["unlocked"]}]);
    assert_eq!(unlocked["outputs"]["items"], guest);
    let entries = response["lines"].as_array().unwrap();
    let entry = line_of(entries, "default-account-unlocked");
    assert_eq!(entry["items"], guest);
    let port = &line_of(&lines, "management-port-public")["outputs"]["results"][0];
    assert_eq!(port["argument"], "8080");
    assert_eq!(port["value"], "non-local firewall=allowed");
    let package = &line_of(&lines, "package-below-fixed")["outputs"];
    assert_eq!(package["os_release"], "debian 13");
    assert_eq!(package["class"], "human-only");
    assert_eq!(package["results"][0]["argument"], "libde265-0");
    assert_eq!(package["results"][0]["value"], "1.0.15-1+deb13u2");
    assert_eq!(
        package["items"],
        json!([{"key": "libde265-0", "fields": ["1.0.15-1+deb13u2"]}])
    );
    let ssh = line_of(&lines, "ssh-password-login");
    let login = &ssh["outputs"]["results"][0];
    assert_eq!(login["argument"], Value::Null);
    assert_eq!(login["value"], "enabled");
    assert_eq!(ssh["outputs"]["class"], "reversible");
    assert_eq!(
        ssh["outputs"]["items"],
        json!([{"key": "ssh_password_login", "fields": ["enabled"]}])
    );
    for line in &lines {
        assert_eq!(line["outputs"]["reason"], Value::Null);
        assert_eq!(line["outputs"]["profile"], profile_of_line(line));
        assert_eq!(line["inputs"]["request"]["target"], "web-1");
    }
    assert_batches(&server, 1);

    // One read line per read of the batch, after the gate's entry, in batch order.
    let corr = response["corr"].as_str().unwrap();
    let records = gw.records();
    let reads: Vec<&Value> = records.iter().filter(|l| l["kind"] == "read").collect();
    let words: Vec<String> = reads
        .iter()
        .map(|r| match r["outputs"]["argument"].as_str() {
            Some(a) => format!("{} {a}\n", r["outputs"]["fact"].as_str().unwrap()),
            None => format!("{}\n", r["outputs"]["fact"].as_str().unwrap()),
        })
        .collect();
    assert_eq!(
        words.concat(),
        check_batch().strip_prefix("helper_checksum\n").unwrap()
    );
    for read in &reads {
        assert_eq!(read["corr"], corr);
        assert_eq!(read["target"], "web-1");
        assert_eq!(read["state"], Value::Null);
        assert_eq!(read["outputs"]["status"], "complete");
    }
    assert_eq!(reads[0]["outputs"]["value"], "debian 13");
    assert_eq!(
        reads[0]["outputs"],
        json!({"fact": "os_release", "argument": null, "status": "complete", "value": "debian 13"})
    );
    // The line of ssh-password-login used os_release and ssh_password_login.
    let login = ssh["outputs"]["reads"].as_array().unwrap();
    let password = reads
        .iter()
        .find(|r| r["outputs"]["fact"] == "ssh_password_login")
        .unwrap();
    let seqs = [reads[0]["seq"].clone(), password["seq"].clone()];
    assert_eq!(login, &seqs);
    assert_eq!(
        unlocked["outputs"]["reads"].as_array().unwrap().len(),
        1 + ACCOUNTS.len()
    );
}

#[test]
fn check_of_a_clean_target() {
    let key = random_key();
    let server = check_server(
        &key,
        Reply::value("disabled"),
        "absent",
        "not-listening",
        "1.1.3-0+deb13u1",
    );
    // A target that could answer `approver_keys`: `check` still never reads it.
    server.set_reply("inspect approver_keys", Reply::value(&test_approver_keys()));
    let gw = scope_gateway(Some(&server.target("web-1", &server.host_key)), Some(&key));
    let response = run_check(&mut gw.connect(), r#"{"op":"check"}"#);
    let lines = check_lines(&gw, &response);
    assert_check_lines(&lines, &[]);
    assert_eq!(response["status"]["exit"], clean_exit());
    for line in lines.iter().filter(|l| l["state"] == "clean") {
        assert_eq!(line["outputs"]["items"], json!([]), "{line}");
        for result in line["outputs"]["results"].as_array().unwrap() {
            assert!(result.get("read_reason").is_none(), "{line}");
        }
        assert!(line["outputs"].get("approver_keys").is_none(), "{line}");
    }
    assert_batches(&server, 1);
    assert!(
        !server
            .commands()
            .contains(&"inspect approver_keys".to_string())
    );
}

#[test]
fn check_when_the_helper_cannot_read_a_fact() {
    let key = random_key();
    let cannot = Reply {
        exit: 1,
        stdout: String::new(),
        stderr: "sshd -T failed\nmore text\n".into(),
    };
    let server = check_server(&key, cannot, "absent", "not-listening", "1.1.3-0+deb13u1");
    let gw = scope_gateway(Some(&server.target("web-1", &server.host_key)), Some(&key));
    let response = run_check(&mut gw.connect(), r#"{"op":"check","target":"web-1"}"#);
    let lines = check_lines(&gw, &response);
    assert_check_lines(&lines, &[("ssh-password-login", "check_failed")]);
    let outputs = &line_of(&lines, "ssh-password-login")["outputs"];
    assert_eq!(outputs["reason"], "read_failed");
    let result = &outputs["results"][0];
    assert!(result.get("state").is_none(), "{result}");
    assert_eq!(result["value"], Value::Null);
    assert_eq!(result["read_reason"], "cannot_read");
    assert_eq!(result["detail"], "sshd -T failed");
    let entries = response["lines"].as_array().unwrap();
    assert_eq!(
        line_of(entries, "ssh-password-login")["reason"],
        "read_failed"
    );
    assert_batches(&server, 1);
    // The read line keeps the reason of the read and its text.
    let read = gw
        .records()
        .into_iter()
        .find(|l| l["kind"] == "read" && l["outputs"]["fact"] == "ssh_password_login")
        .unwrap();
    assert_eq!(
        read["outputs"],
        json!({"fact": "ssh_password_login", "argument": null, "status": "cannot_read", "value": null, "detail": "sshd -T failed"})
    );
}

/// A helper that does not know a read gives status 64 for it in a batch. The checks of the read are
/// `not_checked` and never read as clean, and the other checks keep their states.
#[test]
fn a_helper_that_does_not_know_a_fact_leaves_the_checks_of_the_fact_open() {
    let key = random_key();
    let server = one_finding_server(&key);
    let library = checks::Library::built_in().unwrap();
    for words in clean_reads().into_keys() {
        server.set_reply(&format!("inspect {words}"), unknown_fact());
    }
    let gw = scope_gateway(Some(&strict_target(&server, "web-1")), Some(&key));
    let response = run_check(&mut gw.connect(), r#"{"op":"check"}"#);
    let lines = check_lines(&gw, &response);
    assert_eq!(lines.len(), 325);
    for line in &lines {
        let id = line["outputs"]["check"].as_str().unwrap();
        if has_own_state(id) {
            let state = match id {
                "ssh-password-login" => "finding",
                RELEASE_CHECK => release_state("debian 13"),
                _ => "clean",
            };
            assert_eq!(line["state"], state, "{line}");
            continue;
        }
        assert_eq!(line["state"], "not_checked", "{line}");
        // A check whose requirement is open is not evaluated, so it names the requirement.
        let requires = library.check(id).unwrap().requires();
        let reason = if requires.is_empty() {
            "helper_too_old"
        } else {
            assert_eq!(line["outputs"]["requirement"], json!(requires[0]), "{line}");
            "requirement_not_met"
        };
        assert_eq!(line["outputs"]["reason"], reason, "{line}");
        for result in line["outputs"]["results"].as_array().unwrap() {
            assert_eq!(result["read_reason"], "helper_too_old", "{line}");
        }
    }
    assert_eq!(response["status"]["exit"], 1);
}

/// A helper from before the firewall facts does not know them: the checks that read them are
/// `not_checked` with `helper_too_old`, and the other checks keep their states.
#[test]
fn check_when_the_helper_does_not_know_the_firewall_facts() {
    let key = random_key();
    let server = one_finding_server(&key);
    for fact in ["firewall_input", "listening_ports", "seawall_tables"] {
        server.set_reply(&format!("inspect {fact}"), unknown_fact());
    }
    let gw = scope_gateway(Some(&server.target("web-1", &server.host_key)), Some(&key));
    let response = run_check(&mut gw.connect(), r#"{"op":"check","target":"web-1"}"#);
    let lines = check_lines(&gw, &response);
    let open = [
        "firewall-default-drop",
        "firewall-loopback-only-local",
        "firewall-one-manager",
        "firewall-seawall-tables-loaded",
        "firewall-unexpected-listener",
        "service-mta-local-only",
    ];
    let mut states = open.map(|id| (id, "not_checked")).to_vec();
    states.push(("ssh-password-login", "finding"));
    assert_check_lines(&lines, &states);
    for id in open {
        let outputs = &line_of(&lines, id)["outputs"];
        assert_eq!(outputs["reason"], "helper_too_old", "{id}");
        assert_eq!(outputs["results"][0]["read_reason"], "helper_too_old");
    }
    assert_batches(&server, 1);
}

/// Asserts a fingerprint of 64 lowercase hex characters.
fn assert_fingerprint(value: &Value) {
    let text = value.as_str().unwrap_or_else(|| panic!("{value}"));
    assert_eq!(text.len(), 64, "{text}");
    assert!(
        text.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
        "{text}"
    );
}

/// The number of checks of the library that do not list this release, counted from their lists.
fn without_rule(release: &str) -> usize {
    let every = format!("{} *", release.split_once(' ').unwrap().0);
    let library = checks::Library::built_in().unwrap();
    let checks = library.profile("strict").unwrap().into_iter();
    checks
        .filter(|c| {
            !c.distributions()
                .iter()
                .any(|d| *d == release || *d == every)
        })
        .count()
}

/// The target line of a target on a release that no check with exact releases lists, and its
/// response entry, the first of `count`.
fn assert_target_line(response: &Value, line: &Value, release: &str, count: usize) {
    assert_eq!(line["kind"], "check");
    assert_eq!(line["target"], "web-1");
    assert_eq!(line["state"], "not_checked");
    let mut outputs = json!({
        "check": null,
        "checks": 0,
        "reason": "no_checks_for_distribution",
        "os_release": release,
        "checks_without_rule": without_rule(release),
    });
    // The target line of a `check` also has its profile and the read line of os_release.
    if line["action"] == "check" {
        outputs["profile"] = json!("baseline");
        outputs["reads"] = line["outputs"]["reads"].clone();
        assert_eq!(outputs["reads"].as_array().unwrap().len(), 1);
    }
    assert_eq!(line["outputs"], outputs);
    let entries = response["lines"].as_array().unwrap();
    assert_eq!(entries.len(), count, "{response}");
    let entry = &entries[0];
    assert_eq!(entry["target"], "web-1");
    assert_eq!(entry["check"], Value::Null);
    assert_eq!(entry["state"], "not_checked");
    assert_eq!(entry["reason"], "no_checks_for_distribution");
    assert_eq!(entry["items"], json!([]));
    assert_eq!(entry["results"], json!([]));
    assert_fingerprint(&entry["fingerprint"]);
}

/// The line of [`RELEASE_CHECK`] on a release that no other check lists.
fn assert_release_line(line: &Value, release: &str) {
    assert_eq!(line["outputs"]["check"], RELEASE_CHECK, "{line}");
    assert_eq!(line["outputs"]["os_release"], release);
    assert_eq!(line["outputs"]["reason"], Value::Null);
    assert_eq!(line["state"], release_state(release), "{line}");
}

#[test]
fn a_target_of_another_distribution_gets_the_target_line() {
    let key = random_key();
    let server = check_server(
        &key,
        Reply::value("enabled"),
        "unlocked",
        "non-local firewall=allowed",
        "1.0.15-1+deb13u2",
    );
    server.set_reply("inspect os_release", Reply::value("ubuntu 26.04"));
    let gw = scope_gateway(Some(&server.target("web-1", &server.host_key)), Some(&key));
    let mut client = gw.connect();
    let response = run_check(&mut client, r#"{"op":"check","target":"web-1"}"#);
    assert_eq!(response["ok"], true, "{response}");
    let lines = check_lines(&gw, &response);
    assert_eq!(lines.len(), 2);
    assert_target_line(&response, &lines[0], "ubuntu 26.04", 2);
    assert_release_line(&lines[1], "ubuntu 26.04");
    // One call reads everything before the distribution is known.
    assert_batches(&server, 1);

    // fix_plan of a check that the distribution does not have: not_a_finding with the line.
    let from = gw.records().len();
    let response = client.send(PLAN);
    refused(&response, "not_a_finding");
    let lines = gw.records()[from..].to_vec();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["action"], "fix_plan");
    assert_target_line(&response, &lines[0], "ubuntu 26.04", 1);
}

/// A release long past its free support: `check`, `status`, `report` and `retest` give the
/// finding, and each shows that no other check ran.
#[test]
fn a_target_on_an_old_release_gets_the_finding_and_the_target_line() {
    let key = random_key();
    let server = one_finding_server(&key);
    server.set_reply("inspect os_release", Reply::value("debian 10"));
    let gw = scope_gateway(Some(&server.target("web-1", &server.host_key)), Some(&key));
    let mut client = gw.connect();
    let no_checks = json!({"state": "not_checked", "reason": "no_checks_for_distribution"});

    let response = run_check(&mut client, r#"{"op":"check"}"#);
    let lines = check_lines(&gw, &response);
    assert_eq!(lines.len(), 2);
    assert_target_line(&response, &lines[0], "debian 10", 2);
    assert_release_line(&lines[1], "debian 10");
    assert_eq!(lines[1]["state"], "finding");
    let item = &lines[1]["outputs"]["items"][0];
    assert_eq!(item["key"], "os_release");
    assert_eq!(item["fields"][0], "debian 10");
    assert_eq!(item["fields"][1], "free security support ended 2024-06-30");
    let elts = item["fields"][2].as_str().unwrap();
    assert!(elts.starts_with("Debian ELTS "), "{elts}");
    assert!(elts.ends_with(" 2029-06-30"), "{elts}");

    let status = client.send(&status_of(response["corr"].as_str().unwrap()));
    assert_eq!(status["state"], "complete");
    assert_eq!(status["exit"], 1);
    let target = &status["targets"][0];
    assert_eq!(target["progress"], "done");
    assert_eq!(target["gate"], Value::Null);
    assert_eq!(target["no_checks"], no_checks);
    assert_eq!(target["checks_without_rule"], without_rule("debian 10"));
    assert_eq!(
        target["counts"],
        json!({"clean": 0, "finding": 1, "check_failed": 0, "not_checked": 1, "refused": 0})
    );

    let report = client.send(r#"{"op":"report"}"#);
    assert_eq!(report["exit"], 1);
    let target = &report["targets"][0];
    assert_eq!(target["no_checks"], no_checks);
    assert_eq!(target["checks_without_rule"], without_rule("debian 10"));
    assert_eq!(target["by_area"], json!({"boot": counts(0, 1)}));
    assert_eq!(
        target["findings"],
        json!([{"check": RELEASE_CHECK, "rank": 1, "items": 1}])
    );

    // Each retest writes both lines again.
    for _ in 0..2 {
        let from = gw.records().len();
        let response = run_retest(&mut client);
        let lines = retest_lines(&gw, &response, from);
        assert_eq!(lines.len(), 2);
        assert_target_line(&response, &lines[0], "debian 10", 2);
        assert_release_line(&lines[1], "debian 10");
    }
}

#[test]
fn retest_of_a_target_of_another_distribution_gets_the_target_line() {
    let key = random_key();
    let server = check_server(
        &key,
        Reply::value("disabled"),
        "absent",
        "not-listening",
        "1.1.3-0+deb13u1",
    );
    server.set_reply("inspect os_release", Reply::value("ubuntu 26.04"));
    let dir = prepare(Some(&server.target("web-1", &server.host_key)), Some(&key));
    checked_record(&dir, &closed("web-1", "ssh-password-login"));
    let gw = Gateway::start_in(dir, &primary_group(), NO_GROUP);
    let response = run_retest(&mut gw.connect());
    let lines = retest_lines(&gw, &response, 2);
    assert_eq!(lines.len(), 2);
    assert_target_line(&response, &lines[0], "ubuntu 26.04", 2);
    assert_release_line(&lines[1], "ubuntu 26.04");
}

#[test]
fn a_failed_os_release_read_gives_no_distribution() {
    let key = random_key();
    let server = check_server(
        &key,
        Reply::value("enabled"),
        "unlocked",
        "non-local firewall=allowed",
        "1.0.15-1+deb13u2",
    );
    let cannot = Reply {
        exit: 1,
        stdout: String::new(),
        stderr: "no os-release\n".into(),
    };
    server.set_reply("inspect os_release", cannot);
    let gw = scope_gateway(Some(&server.target("web-1", &server.host_key)), Some(&key));
    let response = run_check(&mut gw.connect(), r#"{"op":"check","target":"web-1"}"#);
    let lines = check_lines(&gw, &response);
    let checks = line_order("baseline");
    assert_eq!(lines.len(), checks.len());
    for (line, id) in lines.iter().zip(&checks) {
        assert_eq!(line["outputs"]["check"], id.as_str());
        assert_eq!(line["state"], "check_failed", "{line}");
        assert_eq!(line["outputs"]["reason"], "no_distribution");
        assert_eq!(line["outputs"]["items"], json!([]));
        assert_eq!(line["outputs"]["os_release"], Value::Null);
        assert_eq!(line["outputs"]["os_release_reason"], "cannot_read");
        assert_eq!(line["outputs"]["os_release_detail"], "no os-release");
    }
    assert_batches(&server, 1);
}

#[test]
fn check_refuses_another_host_key() {
    let key = random_key();
    let server = check_server(
        &key,
        Reply::value("enabled"),
        "unlocked",
        "not-listening",
        "1.1.3-0+deb13u1",
    );
    let other = random_key();
    let gw = scope_gateway(
        Some(&server.target("web-1", other.public_key())),
        Some(&key),
    );
    let response = run_check(&mut gw.connect(), r#"{"op":"check","target":"web-1"}"#);
    let lines = check_lines(&gw, &response);
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["kind"], "refusal");
    assert_eq!(lines[0]["target"], "web-1");
    // A target stopped at the gate gets no read line, and the run counts it as not accepted.
    assert!(gw.records().iter().all(|l| l["kind"] != "read"));
    let status = &response["status"];
    assert_eq!(status["exit"], 1);
    assert_eq!(
        status["targets"][0]["gate"],
        json!({"state": "refused", "reason": "host_key_mismatch"})
    );
    assert_eq!(status["targets"][0]["counts"]["refused"], 1);
    let outputs = &lines[0]["outputs"];
    assert_eq!(outputs["reason"], "host_key_mismatch");
    assert_eq!(
        outputs["pinned"],
        other
            .public_key()
            .fingerprint(Default::default())
            .to_string()
    );
    assert_eq!(
        outputs["offered"],
        server.host_key.fingerprint(Default::default()).to_string()
    );
    assert_eq!(response["lines"][0]["reason"], "host_key_mismatch");
    assert!(server.commands().is_empty());
}

#[test]
fn check_refuses_another_helper_checksum() {
    let key = random_key();
    let wrong = "0".repeat(64);
    let server = SshServer::start(&key, Reply::checksum(&wrong));
    let gw = scope_gateway(Some(&server.target("web-1", &server.host_key)), Some(&key));
    let response = run_check(&mut gw.connect(), r#"{"op":"check"}"#);
    let lines = check_lines(&gw, &response);
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["kind"], "refusal");
    let outputs = &lines[0]["outputs"];
    assert_eq!(outputs["reason"], "helper_checksum_mismatch");
    // The gate does not know the target's architecture, so it names the lines of both files.
    assert_eq!(
        outputs["expected"],
        json!({
            "current": {
                "x86_64": helper_checksum_of(Arch::X86_64),
                "aarch64": helper_checksum_of(Arch::Aarch64),
            },
            "previous": {},
        })
    );
    assert_eq!(outputs["helper_arch"], "none");
    assert_eq!(outputs["helper_version"], "none");
    assert_eq!(outputs["installed"], wrong);
    assert_eq!(response["lines"][0]["reason"], "helper_checksum_mismatch");
    // The gate decides from the batch's first entry: one call, no read line.
    assert_eq!(server.commands(), ["inspect batch"]);
    assert!(gw.records().iter().all(|l| l["kind"] != "read"));
}

/// A server that refuses the connection, and one that refuses the sign-in, did answer. So neither
/// line has `no_answer`.
#[test]
fn check_of_a_target_with_no_session_fails_at_the_gate() {
    let server = SshServer::start(&random_key(), Reply::checksum(&helper_checksum()));
    let closed = ClosedPort::new();
    for (port, reason) in [
        (closed.port(), "unreachable"),
        (server.port, "auth_refused"),
    ] {
        let scope = target_table("db-1", port, &server.host_key);
        let gw = scope_gateway(Some(&scope), Some(&random_key()));
        let response = run_check(&mut gw.connect(), r#"{"op":"check"}"#);
        assert_eq!(response["ok"], true, "{response}");
        let entry = &response["lines"][0];
        assert_eq!(entry["state"], "check_failed");
        assert_eq!(entry["check"], Value::Null);
        assert_eq!(entry["reason"], reason);
        assert_eq!(entry["results"], serde_json::json!([]));
        let lines = check_lines(&gw, &response);
        assert_eq!(lines.len(), 1);
        assert_eq!(gw.records().len(), 3);
        assert_eq!(response["status"]["exit"], 1);
        assert_eq!(lines[0]["kind"], "check");
        assert_eq!(lines[0]["state"], "check_failed");
        assert_eq!(lines[0]["outputs"]["reason"], reason);
        assert!(lines[0]["outputs"].get("no_answer").is_none());
        assert!(lines[0]["outputs"].get("check").is_none());
    }
}

#[test]
fn check_of_a_target_not_in_scope_and_of_no_target() {
    let key = random_key();
    let server = SshServer::start(&key, Reply::checksum(&helper_checksum()));
    let gw = scope_gateway(Some(&server.target("web-1", &server.host_key)), Some(&key));
    let mut client = gw.connect();
    let fp = refused(
        &client.send(r#"{"op":"check","target":"web-2"}"#),
        "not_in_scope",
    );
    refused(
        &client.send(r#"{"op":"check","target":null}"#),
        "malformed_request",
    );
    let lines = gw.records();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["kind"], "refusal");
    assert_eq!(lines[0]["action"], "check");
    assert_eq!(lines[0]["target"], "web-2");
    assert_eq!(lines[0]["outputs"]["reason"], "not_in_scope");
    assert_eq!(lines[1]["outputs"]["reason"], "malformed_request");
    assert_ne!(fp, evidence::verify_chain(&gw.record).unwrap());
    assert_eq!(server.connections(), 0);

    // A scope file with no target: the run starts and completes at once.
    let empty = scope_gateway(Some(""), None);
    let mut client = empty.connect();
    let answer = client.send(r#"{"op":"check"}"#);
    assert_eq!(answer["ok"], true, "{answer}");
    assert_eq!(answer["targets"], json!([]));
    assert_eq!(
        evidence::verify_chain(&empty.record).unwrap(),
        answer["fingerprint"]
    );
    let lines = empty.records();
    assert_eq!(lines.len(), 2);
    let outputs = [
        json!({"phase": "started", "targets": [], "profiles": {}, "hosts": {}}),
        json!({"phase": "complete", "targets": [], "profiles": {}, "advisories": {}}),
    ];
    for (line, outputs) in lines.iter().zip(outputs) {
        assert_eq!(line["kind"], "run");
        assert_eq!(line["action"], "check");
        assert_eq!(line["corr"], answer["corr"]);
        assert_eq!(line["state"], Value::Null);
        assert_eq!(line["outputs"], outputs);
    }
    let response = run_check(&mut client, r#"{"op":"check"}"#);
    assert_eq!(response["lines"], json!([]));
    assert_eq!(response["status"]["state"], "complete");
    assert_eq!(response["status"]["exit"], 0);
    assert_eq!(response["status"]["targets"], json!([]));
}

// --- runs of check and their status ---------------------------------------------------------

/// A server of the built-in checks whose only finding is `ssh-password-login`.
fn one_finding_server(key: &PrivateKey) -> SshServer {
    check_server(
        key,
        Reply::value("enabled"),
        "absent",
        "not-listening",
        "1.1.3-0+deb13u1",
    )
}

/// The `run` lines of the record, as (corr, phase) pairs.
fn run_lines(gw: &Gateway) -> Vec<(String, String)> {
    gw.records()
        .iter()
        .filter(|l| l["kind"] == "run")
        .map(|l| {
            (
                l["corr"].as_str().unwrap().to_string(),
                l["outputs"]["phase"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

#[test]
fn the_scope_file_and_the_request_choose_the_profile() {
    let key = random_key();
    let server = one_finding_server(&key);
    let scope = format!(
        "{}profile = \"strict\"\n",
        server.target("web-1", &server.host_key)
    );
    let gw = scope_gateway(Some(&scope), Some(&key));
    let mut client = gw.connect();
    let response = run_check(&mut client, r#"{"op":"check"}"#);
    assert_eq!(
        response["targets"],
        json!([{"target": "web-1", "profile": "strict"}])
    );
    let lines = check_lines(&gw, &response);
    assert_check_lines(&lines, &[("ssh-password-login", "finding")]);
    for line in &lines {
        assert_eq!(line["outputs"]["profile"], "strict");
    }
    let started = &gw.records()[0];
    let host_key = server.host_key.fingerprint(Default::default()).to_string();
    assert_eq!(
        started["outputs"],
        json!({
            "phase": "started",
            "targets": ["web-1"],
            "profiles": {"web-1": "strict"},
            "hosts": {"web-1": {"host": "127.0.0.1", "port": server.port, "host_key": host_key}},
        })
    );
    assert_eq!(response["status"]["targets"][0]["profile"], "strict");

    // The request's profile overrides the scope file's for this run.
    let response = run_check(&mut client, r#"{"op":"check","profile":"baseline"}"#);
    assert_eq!(
        response["targets"],
        json!([{"target": "web-1", "profile": "baseline"}])
    );
    for line in check_lines(&gw, &response) {
        assert_eq!(line["outputs"]["profile"], profile_of_line(&line));
        assert_eq!(line["inputs"]["request"]["profile"], "baseline");
    }
}

#[test]
fn an_unknown_profile_is_refused_before_any_connection() {
    let key = random_key();
    let server = one_finding_server(&key);
    let scope = format!(
        "{}profile = \"custom\"\n{}",
        server.target("web-1", &server.host_key),
        server.target("web-2", &server.host_key)
    );
    let gw = scope_gateway(Some(&scope), Some(&key));
    let mut client = gw.connect();
    // The scope file's profile: the refusal names its target.
    refused(&client.send(r#"{"op":"check"}"#), "profile_unknown");
    // The request's profile: the refusal names none.
    refused(
        &client.send(r#"{"op":"check","target":"web-2","profile":"custom"}"#),
        "profile_unknown",
    );
    refused(
        &client.send(r#"{"op":"check","profile":5}"#),
        "malformed_request",
    );
    let lines = gw.records();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["kind"], "refusal");
    assert_eq!(lines[0]["action"], "check");
    assert_eq!(lines[0]["target"], "web-1");
    assert_eq!(lines[0]["corr"], Value::Null);
    assert_eq!(
        lines[0]["outputs"],
        json!({"reason": "profile_unknown", "profile": "custom"})
    );
    assert_eq!(lines[1]["target"], Value::Null);
    assert_eq!(lines[1]["outputs"]["profile"], "custom");
    assert_eq!(server.connections(), 0);

    // scope_check refuses the target with the unknown profile only, before it connects.
    let response = client.send(r#"{"op":"scope_check"}"#);
    let targets = results(
        &response,
        &[
            ("web-1", "refused", Some("profile_unknown")),
            ("web-2", "clean", None),
        ],
    );
    assert_eq!(targets[0]["approver_keys"], Value::Null);
    let lines = gw.records();
    assert_eq!(lines[3]["kind"], "refusal");
    assert_eq!(lines[3]["action"], "scope_check");
    assert_eq!(lines[3]["target"], "web-1");
    assert_eq!(
        lines[3]["outputs"],
        json!({"reason": "profile_unknown", "profile": "custom"})
    );
    // Only web-2 was read: its gate and its approver keys.
    assert_eq!(
        server.commands(),
        ["inspect helper_checksum", "inspect approver_keys"]
    );
}

#[test]
fn check_reads_the_configuration_at_each_request() {
    let key = random_key();
    let server = one_finding_server(&key);
    let gw = scope_gateway(Some(&server.target("web-1", &server.host_key)), Some(&key));
    let mut client = gw.connect();
    let file = gw.dir.path("config.toml");
    fs::write(
        &file,
        format!("{}check_deadline_seconds = 59\n", config(&gw.dir, 30, 3600)),
    )
    .unwrap();
    refused(&client.send(r#"{"op":"check"}"#), "config_invalid");
    let line = &gw.records()[0];
    assert_eq!(line["kind"], "refusal");
    assert_eq!(line["outputs"]["reason"], "config_invalid");
    assert_eq!(
        line["outputs"]["detail"],
        "check_deadline_seconds is 59, not 60 to 3600"
    );
    assert_eq!(server.connections(), 0);

    // The shortest deadline still checks a target that answers at once.
    fs::write(
        &file,
        format!("{}check_deadline_seconds = 60\n", config(&gw.dir, 30, 3600)),
    )
    .unwrap();
    let response = run_check(&mut client, r#"{"op":"check"}"#);
    assert_check_lines(
        &check_lines(&gw, &response),
        &[("ssh-password-login", "finding")],
    );

    let checks = line_order("baseline").len();
    // The keys of fix_plan are not required.
    let deadline = format!("{}check_deadline_seconds = 60\n", feed_dir(&gw.dir));
    fs::write(&file, deadline).unwrap();
    let response = run_check(&mut client, r#"{"op":"check"}"#);
    assert_eq!(check_lines(&gw, &response).len(), checks);
    assert_eq!(server.connections(), 2);

    // With no configuration file, the deadline is 900 seconds and the run goes.
    fs::remove_file(&file).unwrap();
    let response = run_check(&mut client, r#"{"op":"check"}"#);
    assert_eq!(check_lines(&gw, &response).len(), checks);
    assert_eq!(server.connections(), 3);
}

#[test]
fn status_of_a_run_writes_no_line() {
    let key = random_key();
    let server = one_finding_server(&key);
    let gw = scope_gateway(Some(&server.target("web-1", &server.host_key)), Some(&key));
    let mut client = gw.connect();
    let response = run_check(&mut client, r#"{"op":"check"}"#);
    let corr = response["corr"].as_str().unwrap();
    let count = gw.records().len();
    let status = client.send(&status_of(corr));
    assert_eq!(
        status,
        json!({
            "ok": true,
            "corr": corr,
            "state": "complete",
            "exit": 1,
            "targets": [{
                "target": "web-1",
                "profile": "baseline",
                "progress": "done",
                "counts": {
                    "clean": 221 - clean_exit(),
                    "finding": 1 + clean_exit(),
                    "check_failed": 0,
                    "not_checked": 0,
                    "refused": 0,
                },
                "gate": null,
                "no_checks": null,
            }],
            "fingerprint": evidence::verify_chain(&gw.record).unwrap(),
        })
    );
    // The results of one target are the entries of a check answer.
    let results = client.send(&results_of(corr, "web-1"));
    assert_eq!(results["target"], "web-1");
    assert_eq!(results["lines"], response["lines"]);
    let entries = results["lines"].as_array().unwrap();
    assert_eq!(line_of(entries, "ssh-password-login")["state"], "finding");

    // A run that the record does not have, and a target outside the run.
    assert_eq!(
        client.send(&status_of("r0000000000000000")),
        json!({"ok": false, "error": "unknown_run"})
    );
    assert_eq!(
        client.send(&results_of(corr, "web-9")),
        json!({"ok": false, "error": "not_in_run"})
    );
    assert_eq!(gw.records().len(), count);

    // A malformed status request is refused with a line, as every refused request.
    refused(
        &client.send(&json!({"op": "status", "corr": corr, "results": true}).to_string()),
        "malformed_request",
    );
    assert_eq!(gw.records().len(), count + 1);
}

// --- report ---------------------------------------------------------------------------------

/// The counts of `report` for one area or exposure.
fn counts(clean: u64, finding: u64) -> Value {
    json!({"clean": clean, "finding": finding, "check_failed": 0, "not_checked": 0})
}

/// The counts as [`counts`], with the line of [`RELEASE_CHECK`] on Debian 13 added.
fn counts_and_release(clean: u64, finding: u64) -> Value {
    counts(clean + 1 - clean_exit(), finding + clean_exit())
}

/// The `findings` of `report` for a target on Debian 13 with a finding of this check.
fn findings_and_release(check: &str) -> Value {
    let mut findings = vec![json!({"check": check, "rank": 1, "items": 1})];
    if release_state("debian 13") == "finding" {
        findings.insert(0, json!({"check": RELEASE_CHECK, "rank": 1, "items": 1}));
    }
    json!(findings)
}

/// The entry of `report` for a target that no complete run has checked.
fn never_checked(target: &str) -> Value {
    json!({
        "target": target,
        "profile": null,
        "corr": null,
        "time": null,
        "no_checks": {"state": "not_checked", "reason": "no_complete_run"},
        "by_area": {},
        "by_exposure": {},
        "findings": [],
    })
}

/// The scope-file entry of the server with the profile `strict`.
fn strict_target(server: &SshServer, name: &str) -> String {
    format!(
        "{}profile = \"strict\"\n",
        server.target(name, &server.host_key)
    )
}

/// The `time` of the last `run` line of the record.
fn run_end_time(gw: &Gateway) -> Value {
    let records = gw.records();
    let end = records.iter().rfind(|l| l["kind"] == "run").unwrap();
    assert_eq!(end["outputs"]["phase"], "complete");
    end["time"].clone()
}

#[test]
fn report_gives_the_current_state_by_area_and_exposure() {
    let key = random_key();
    let server = one_finding_server(&key);
    let scope = strict_target(&server, "web-1");
    let dir = prepare(Some(&scope), Some(&key));
    let mut gw = Gateway::start_in(dir, &primary_group(), NO_GROUP);
    let mut client = gw.connect();
    let run = run_check(&mut client, r#"{"op":"check"}"#);
    let count = gw.records().len();
    let connections = server.connections();
    let expected = json!({
        "ok": true,
        "exit": 1,
        "targets": [{
            "target": "web-1",
            "profile": "strict",
            "corr": run["corr"],
            "time": run_end_time(&gw),
            "no_checks": null,
            "by_area": {
                "accounts": counts(32, 0),
                "audit": counts(35, 0),
                "boot": counts_and_release(17, 0),
                "cron": counts(11, 0),
                "files": counts(25, 0),
                "firewall": counts(8, 0),
                "kmod": counts(15, 0),
                "logging": counts(10, 0),
                "mounts": counts(26, 0),
                "packages": counts(1, 0),
                "pam": counts(21, 0),
                "services": counts(36, 0),
                "ssh": counts(33, 1),
                "sudo": counts(10, 0),
                "sysctl": counts(36, 0),
                "time": counts(7, 0),
            },
            "by_exposure": {
                "initial-access": counts_and_release(76, 1),
                "privilege-escalation": counts(91, 0),
                "detection": counts(61, 0),
                "hardening": counts(95, 0),
            },
            "findings": findings_and_release("ssh-password-login"),
        }],
        "fingerprint": evidence::verify_chain(&gw.record).unwrap(),
    });
    // For an operator, and after a restart for an approver.
    assert_eq!(client.send(r#"{"op":"report"}"#), expected);
    assert_eq!(client.send(r#"{"op":"report","target":"web-1"}"#), expected);
    gw.restart(NO_GROUP, &primary_group());
    assert_eq!(gw.connect().send(r#"{"op":"report"}"#), expected);
    // It writes no line and connects to no target.
    assert_eq!(gw.records().len(), count);
    assert_eq!(server.connections(), connections);
}

#[test]
fn a_run_of_another_profile_leaves_the_report() {
    let key = random_key();
    let server = one_finding_server(&key);
    // The only finding is of a check that baseline does not have.
    server.set_reply("inspect ssh_password_login", Reply::value("disabled"));
    server.set_reply(
        "inspect sshd_option allowtcpforwarding",
        Reply::value("yes"),
    );
    let gw = scope_gateway(Some(&strict_target(&server, "web-1")), Some(&key));
    let mut client = gw.connect();
    let strict = run_check(&mut client, r#"{"op":"check"}"#);
    let before = client.send(r#"{"op":"report"}"#);
    assert_eq!(before["exit"], 1, "{before}");
    let mut findings = findings_and_release("ssh-tcp-forwarding-off");
    // The check reads `AllowTcpForwarding` and `DisableForwarding`, and each is an item.
    findings.as_array_mut().unwrap().last_mut().unwrap()["items"] = json!(2);
    assert_eq!(before["targets"][0]["findings"], findings);
    let baseline = run_check(&mut client, r#"{"op":"check","profile":"baseline"}"#);
    assert_ne!(baseline["corr"], strict["corr"]);
    assert_eq!(baseline["status"]["exit"], clean_exit());
    let after = client.send(r#"{"op":"report"}"#);
    assert_eq!(after["targets"], before["targets"]);
    assert_eq!(after["targets"][0]["corr"], strict["corr"]);
    assert_eq!(after["exit"], 1, "{after}");
}

#[test]
fn report_of_a_clean_target_exits_0() {
    let key = random_key();
    let server = check_server(
        &key,
        Reply::value("disabled"),
        "absent",
        "not-listening",
        "1.1.3-0+deb13u1",
    );
    let gw = scope_gateway(Some(&server.target("web-1", &server.host_key)), Some(&key));
    let mut client = gw.connect();
    run_check(&mut client, r#"{"op":"check"}"#);
    let report = client.send(r#"{"op":"report"}"#);
    assert_eq!(report["exit"], clean_exit(), "{report}");
    assert_eq!(report["targets"][0]["profile"], "baseline");
    assert_eq!(
        report["targets"][0]["by_exposure"],
        json!({
            "initial-access": counts_and_release(65, 0),
            "privilege-escalation": counts(77, 0),
            "detection": counts(21, 0),
            "hardening": counts(53, 0),
        })
    );
    let findings = report["targets"][0]["findings"].as_array().unwrap();
    assert_eq!(findings.len() as u64, clean_exit(), "{report}");
}

#[test]
fn report_of_a_target_that_was_never_checked_exits_1() {
    let key = random_key();
    let server = check_server(
        &key,
        Reply::value("disabled"),
        "absent",
        "not-listening",
        "1.1.3-0+deb13u1",
    );
    let scope = format!(
        "{}{}",
        server.target("web-1", &server.host_key),
        server.target("web-2", &server.host_key)
    );
    let gw = scope_gateway(Some(&scope), Some(&key));
    let mut client = gw.connect();
    run_check(&mut client, r#"{"op":"check","target":"web-1"}"#);
    let report = client.send(r#"{"op":"report"}"#);
    assert_eq!(report["exit"], 1, "{report}");
    assert_eq!(report["targets"][0]["target"], "web-1");
    assert_eq!(report["targets"][0]["no_checks"], Value::Null);
    assert_eq!(report["targets"][1], never_checked("web-2"));
    let one = client.send(r#"{"op":"report","target":"web-1"}"#);
    assert_eq!(one["exit"], clean_exit(), "{one}");
    assert_eq!(one["targets"].as_array().unwrap().len(), 1);

    // A scope file with no target.
    fs::write(gw.dir.path("scope.toml"), "").unwrap();
    let report = client.send(r#"{"op":"report"}"#);
    assert_eq!(report["targets"], json!([]));
    assert_eq!(report["exit"], 0);
}

/// The run of one machine is never the state of another machine that took its name.
#[test]
fn report_of_a_target_with_another_host_key_exits_1_until_its_next_run() {
    let key = random_key();
    let clean_server = || {
        check_server(
            &key,
            Reply::value("disabled"),
            "absent",
            "not-listening",
            "1.1.3-0+deb13u1",
        )
    };
    let (old, new) = (clean_server(), clean_server());
    let gw = scope_gateway(Some(&old.target("web-1", &old.host_key)), Some(&key));
    let mut client = gw.connect();
    run_check(&mut client, r#"{"op":"check"}"#);
    assert_eq!(client.send(r#"{"op":"report"}"#)["exit"], clean_exit());

    // The same host and port with another host key, then the new machine.
    let scopes = [
        old.target("web-1", &new.host_key),
        new.target("web-1", &new.host_key),
    ];
    for scope in scopes {
        fs::write(gw.dir.path("scope.toml"), scope).unwrap();
        let report = client.send(r#"{"op":"report"}"#);
        assert_eq!(report["exit"], 1, "{report}");
        assert_eq!(report["targets"], json!([never_checked("web-1")]));
    }
    run_check(&mut client, r#"{"op":"check"}"#);
    assert_eq!(client.send(r#"{"op":"report"}"#)["exit"], clean_exit());
}

#[test]
fn report_of_a_target_stopped_at_the_gate_exits_1() {
    let key = random_key();
    let server = one_finding_server(&key);
    let other = random_key();
    let gw = scope_gateway(
        Some(&server.target("web-1", other.public_key())),
        Some(&key),
    );
    let mut client = gw.connect();
    let run = run_check(&mut client, r#"{"op":"check"}"#);
    let report = client.send(r#"{"op":"report"}"#);
    assert_eq!(report["exit"], 1, "{report}");
    let target = &report["targets"][0];
    assert_eq!(target["corr"], run["corr"]);
    assert_eq!(target["profile"], "baseline");
    assert_eq!(
        target["no_checks"],
        json!({"state": "refused", "reason": "host_key_mismatch"})
    );
    assert_eq!(target["by_area"], json!({}));
}

#[test]
fn report_refusals() {
    let key = random_key();
    let server = one_finding_server(&key);
    let gw = scope_gateway(Some(&server.target("web-1", &server.host_key)), Some(&key));
    let mut client = gw.connect();
    refused(
        &client.send(r#"{"op":"report","target":"web-9"}"#),
        "not_in_scope",
    );
    refused(
        &client.send(r#"{"op":"report","target":null}"#),
        "malformed_request",
    );
    fs::write(gw.dir.path("scope.toml"), "not toml").unwrap();
    refused(&client.send(r#"{"op":"report"}"#), "scope_file_invalid");
    let lines = gw.records();
    assert_eq!(lines.len(), 3);
    for line in &lines {
        assert_eq!(line["kind"], "refusal");
        assert_eq!(line["action"], "report");
    }
    assert_eq!(lines[0]["target"], "web-9");

    // A record that cannot be read gives the reason, with no state.
    fs::write(
        gw.dir.path("scope.toml"),
        server.target("web-1", &server.host_key),
    )
    .unwrap();
    let file = gw.record.join("evidence-000001.jsonl");
    let text = fs::read_to_string(&file).unwrap();
    fs::write(&file, text.replacen("web-9", "web-8", 1)).unwrap();
    let response = client.send(r#"{"op":"report"}"#);
    assert_eq!(response["ok"], false);
    assert_eq!(response["error"], "record_unreadable");
    assert!(response["detail"].is_string());
    assert_eq!(response.get("targets"), None);
}

#[test]
fn a_second_check_during_a_run_is_refused_with_the_running_corr() {
    let key = random_key();
    let server = one_finding_server(&key);
    let gw = scope_gateway(Some(&server.target("web-1", &server.host_key)), Some(&key));
    server.hold_command("inspect batch");
    let mut client = gw.connect();
    let answer = client.send(r#"{"op":"check"}"#);
    assert_eq!(answer["ok"], true, "{answer}");
    let corr = answer["corr"].as_str().unwrap().to_string();
    let status = wait_status(&mut client, &corr, |s| {
        s["targets"][0]["progress"] == "checking"
    });
    assert_eq!(status["state"], "running");
    // No line of the target yet: nothing so far does not count against the run.
    assert_eq!(status["exit"], 0);

    let second = gw.connect().send(r#"{"op":"check","target":"web-1"}"#);
    refused(&second, "run_in_progress");
    assert_eq!(second["corr"], corr.as_str());
    let refusal = gw.records().into_iter().last().unwrap();
    assert_eq!(refusal["kind"], "refusal");
    assert_eq!(refusal["corr"], corr.as_str());
    assert_eq!(
        refusal["outputs"],
        json!({"reason": "run_in_progress", "corr": corr})
    );

    server.release_command("inspect batch");
    let status = wait_run(&mut client, &corr);
    assert_eq!(status["state"], "complete");
    assert_eq!(status["exit"], 1);
    assert_eq!(
        run_lines(&gw),
        [
            (corr.clone(), "started".to_string()),
            (corr.clone(), "complete".to_string())
        ]
    );
    // The refusal line is not a line of the run's target.
    let results = client.send(&results_of(&corr, "web-1"));
    assert_eq!(
        results["lines"].as_array().unwrap().len(),
        line_order("baseline").len()
    );
    assert_eq!(server.commands(), ["inspect batch"]);
}

#[test]
fn two_checks_at_once_start_one_run() {
    let key = random_key();
    let server = one_finding_server(&key);
    let gw = scope_gateway(Some(&server.target("web-1", &server.host_key)), Some(&key));
    server.hold_command("inspect batch");
    let answers: Vec<Value> = thread::scope(|s| {
        let sent: Vec<_> = (0..2)
            .map(|_| s.spawn(|| gw.connect().send(r#"{"op":"check"}"#)))
            .collect();
        sent.into_iter().map(|t| t.join().unwrap()).collect()
    });
    let started: Vec<&Value> = answers.iter().filter(|a| a["ok"] == true).collect();
    let refusals: Vec<&Value> = answers.iter().filter(|a| a["ok"] == false).collect();
    assert_eq!(started.len(), 1, "{answers:?}");
    assert_eq!(refusals.len(), 1, "{answers:?}");
    assert_eq!(refusals[0]["error"], "run_in_progress");
    assert_eq!(refusals[0]["corr"], started[0]["corr"]);
    let corr = started[0]["corr"].as_str().unwrap();
    server.release_command("inspect batch");
    wait_run(&mut gw.connect(), corr);
    assert_eq!(
        run_lines(&gw),
        [
            (corr.to_string(), "started".to_string()),
            (corr.to_string(), "complete".to_string())
        ]
    );
}

#[test]
fn a_stop_during_a_run_stops_it_between_two_targets() {
    let key = random_key();
    let server = one_finding_server(&key);
    let scope = format!(
        "{}{}",
        server.target("web-1", &server.host_key),
        server.target("web-2", &server.host_key)
    );
    let gw = scope_gateway(Some(&scope), Some(&key));
    server.hold_command("inspect batch");
    let mut client = gw.connect();
    let answer = client.send(r#"{"op":"check"}"#);
    let corr = answer["corr"].as_str().unwrap().to_string();
    let status = wait_status(&mut client, &corr, |s| {
        s["targets"][0]["progress"] == "checking"
    });
    assert_eq!(status["targets"][1]["progress"], "waiting");
    controlled(&client.send(STOP), true);
    server.release_command("inspect batch");

    // The target in progress ends, and the run stops before the next one.
    let status = wait_run(&mut client, &corr);
    assert_eq!(status["state"], "stopped");
    assert_eq!(status["exit"], 1);
    assert_eq!(status["targets"][0]["progress"], "done");
    assert_eq!(status["targets"][0]["counts"]["finding"], 1);
    assert_eq!(status["targets"][1]["progress"], "not_run");
    assert_eq!(status["targets"][1]["counts"]["clean"], 0);
    let records = gw.records();
    assert!(records.iter().all(|l| l["target"] != "web-2"));
    let end = records.last().unwrap();
    assert_eq!(end["kind"], "run");
    assert_eq!(
        end["outputs"],
        json!({"phase": "stopped", "targets": ["web-1", "web-2"], "profiles": {"web-1": "baseline", "web-2": "baseline"}, "advisories": {}})
    );
    assert_eq!(server.commands(), ["inspect batch"]);

    // A check while the gateway is stopped runs: the stop ended the run that was going.
    let response = run_check(&mut client, r#"{"op":"check"}"#);
    assert_eq!(response["status"]["state"], "complete");
    assert_eq!(
        response["lines"].as_array().unwrap().len(),
        2 * line_order("baseline").len()
    );
    assert_batches(&server, 3);
}

#[test]
fn a_run_cut_by_a_restart_is_interrupted() {
    let key = random_key();
    let server = one_finding_server(&key);
    let mut gw = scope_gateway(Some(&server.target("web-1", &server.host_key)), Some(&key));
    server.hold_command("inspect batch");
    let mut client = gw.connect();
    let corr = client.send(r#"{"op":"check"}"#)["corr"]
        .as_str()
        .unwrap()
        .to_string();
    wait_status(&mut client, &corr, |s| {
        s["targets"][0]["progress"] == "checking"
    });
    gw.restart(NO_GROUP, &primary_group());
    server.release_command("inspect batch");
    let mut client = gw.connect();
    let status = client.send(&status_of(&corr));
    assert_eq!(status["state"], "interrupted", "{status}");
    assert_eq!(status["exit"], 1);
    assert_eq!(status["targets"][0]["progress"], "not_run");
    // The run left with the gateway, so a new run can start.
    let response = run_check(&mut client, r#"{"op":"check"}"#);
    assert_eq!(response["status"]["state"], "complete");
}

/// A line of a run in a record that a test writes: its kind, target, `outputs` and state.
type RunLine<'a> = (
    evidence::Kind,
    Option<&'a str>,
    Value,
    Option<evidence::State>,
);

/// Writes lines with this action and the `corr` `r1` into the record of the folder.
fn run_record(dir: &TempDir, action: &str, lines: &[RunLine]) {
    let record = dir.path("record");
    fs::create_dir_all(&record).unwrap();
    let mut writer = evidence::Writer::open(&record, 16 * 1024 * 1024).unwrap();
    for (kind, target, outputs, state) in lines {
        let event = evidence::Event {
            version: evidence::VERSION,
            installation: "test-install".into(),
            time: "2026-12-18T09:00:00Z".into(),
            corr: Some("r1".into()),
            kind: *kind,
            component: Some("gateway".into()),
            target: target.map(str::to_owned),
            action: Some(action.into()),
            inputs: json!({}),
            outputs: outputs.clone(),
            state: *state,
        };
        writer.append(&event).unwrap();
    }
}

/// Writes a run `r1` of three targets into the record of the folder, with these lines of its
/// targets after the `started` line and no end line, as a gateway that stopped leaves it.
fn cut_run_record(dir: &TempDir, lines: &[(evidence::Kind, &str, Value, Option<evidence::State>)]) {
    let started = json!({
        "phase": "started",
        "targets": ["web-1", "web-2", "web-3"],
        "profiles": {"web-1": "baseline", "web-2": "strict", "web-3": "baseline"},
    });
    let mut all = vec![(evidence::Kind::Run, None, started, None)];
    all.extend(
        lines
            .iter()
            .map(|(kind, target, outputs, state)| (*kind, Some(*target), outputs.clone(), *state)),
    );
    run_record(dir, "check", &all);
}

#[test]
fn an_interrupted_run_shows_a_target_with_missing_lines_as_partial() {
    use evidence::{Kind, State};
    let read = |target| {
        let outputs = json!({"fact": "os_release", "argument": null, "status": "complete", "value": "debian 13"});
        (Kind::Read, target, outputs, None)
    };
    let clean = |target| {
        let outputs =
            json!({"check": "a", "reason": null, "items": [], "results": [{"fact": "x"}]});
        (Kind::Check, target, outputs, Some(State::Clean))
    };
    // The lines of the checks of a profile, on a target with this `os_release`.
    let checked = |target, profile, os_release: Option<&str>| {
        let mut lines = vec![read(target)];
        for id in line_order(profile) {
            let mut line = clean(target);
            line.2["check"] = json!(id);
            line.2["os_release"] = json!(os_release);
            lines.push(line);
        }
        lines
    };
    let every = checked("web-2", "strict", Some("debian 13"));
    let checks = every.len() - 1;
    let target_line = |target, os_release| {
        let outputs = json!({"check": null, "checks": 0, "reason": "no_checks_for_distribution", "os_release": os_release});
        (Kind::Check, target, outputs, Some(State::NotChecked))
    };
    let release_line = |target, os_release| {
        let mut line = clean(target);
        line.2["check"] = json!(RELEASE_CHECK);
        line.2["os_release"] = json!(os_release);
        line
    };
    let failed_gate = |target| {
        let outputs = json!({"reason": "unreachable", "detail": "x"});
        (Kind::Check, target, outputs, Some(State::CheckFailed))
    };
    let refused_gate = |target| {
        let outputs = json!({"reason": "host_key_mismatch"});
        (Kind::Refusal, target, outputs, None)
    };
    let cases = [
        // A line of web-2 is missing, from the last one to all of its check lines.
        (every[..checks].to_vec(), "partial", checks - 1),
        (vec![read("web-2")], "partial", 0),
        // A check that the library does not have: nothing shows that every line is there.
        (vec![read("web-2"), clean("web-2")], "partial", 1),
        (
            [every.clone(), vec![clean("web-2")]].concat(),
            "partial",
            checks + 1,
        ),
        // Every line is there, also on a target whose distribution is not known.
        (every, "done", checks),
        (checked("web-2", "strict", None), "done", checks),
        // A gate line is all that a target gets, and so is the target line where no check runs.
        (vec![failed_gate("web-2")], "done", 1),
        (vec![refused_gate("web-2")], "done", 1),
        (
            vec![read("web-2"), target_line("web-2", "fedora 40")],
            "done",
            1,
        ),
        // The release check still has to run after the target line, and needs it.
        (
            vec![read("web-2"), target_line("web-2", "ubuntu 26.04")],
            "partial",
            1,
        ),
        (
            vec![read("web-2"), release_line("web-2", "ubuntu 26.04")],
            "partial",
            1,
        ),
        (
            vec![
                read("web-2"),
                target_line("web-2", "ubuntu 26.04"),
                release_line("web-2", "ubuntu 26.04"),
            ],
            "done",
            2,
        ),
    ];
    for (second, progress, entries) in cases {
        let dir = prepare(None, None);
        let mut lines = vec![read("web-1"), clean("web-1")];
        lines.extend(second);
        cut_run_record(&dir, &lines);
        let gw = Gateway::start_in(dir, NO_GROUP, &primary_group());
        let mut client = gw.connect();
        let status = client.send(&status_of("r1"));
        assert_eq!(status["state"], "interrupted", "{status}");
        assert_eq!(status["exit"], 1, "{status}");
        let found: Vec<&str> = status["targets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["progress"].as_str().unwrap())
            .collect();
        assert_eq!(found, ["done", progress, "not_run"], "{status}");
        assert_eq!(status["targets"][1]["profile"], "strict");
        // The lines of an earlier gateway have no number.
        assert_eq!(status["targets"][1].get("checks_without_rule"), None);
        // The lines that were written are the results of the target, each as its record line.
        let results = client.send(&results_of("r1", "web-2"));
        let shown = results["lines"].as_array().unwrap();
        assert_eq!(shown.len(), entries, "{results}");
        if let Some(entry) = shown.last() {
            assert_eq!(entry["target"], "web-2");
            assert_eq!(
                entry["fingerprint"],
                evidence::verify_chain(&gw.record).unwrap()
            );
        }
        let results = client.send(&results_of("r1", "web-1"));
        assert_eq!(results["lines"][0]["results"], json!([{"fact": "x"}]));
    }

    // A run cut off during the batch of web-2, which has no line then: web-1 is complete.
    let dir = prepare(None, None);
    cut_run_record(&dir, &checked("web-1", "baseline", Some("debian 13")));
    let gw = Gateway::start_in(dir, NO_GROUP, &primary_group());
    let status = gw.connect().send(&status_of("r1"));
    assert_eq!(status["state"], "interrupted", "{status}");
    for (target, progress) in [(0, "done"), (1, "not_run"), (2, "not_run")] {
        assert_eq!(status["targets"][target]["progress"], progress, "{status}");
    }
}

/// The lines of a run of web-1 whose results take this many bytes: five lines of web-1 and one
/// of web-2.
fn paged_lines(bytes: usize) -> Vec<RunLine<'static>> {
    use evidence::{Kind, State};
    let check = |target, id: &str, bytes: usize| {
        let results = json!([{ "fact": "os_release", "value": "x".repeat(bytes) }]);
        let outputs = json!({ "check": id, "class": "human-only", "reason": null, "items": [], "results": results });
        (Kind::Check, Some(target), outputs, Some(State::Clean))
    };
    let started = json!({
        "phase": "started",
        "targets": ["web-1", "web-2"],
        "profiles": { "web-1": "baseline", "web-2": "baseline" },
    });
    vec![
        (Kind::Run, None, started, None),
        check("web-1", "a", 1),
        check("web-1", "b", bytes),
        check("web-1", "c", bytes),
        check("web-2", "a", 1),
        check("web-1", "d", bytes),
        check("web-1", "e", 1),
    ]
}

/// The end line of the run of `paged_lines`.
fn paged_end() -> RunLine<'static> {
    let outputs = json!({ "phase": "complete", "targets": ["web-1", "web-2"] });
    (evidence::Kind::Run, None, outputs, None)
}

#[test]
fn the_results_of_a_target_come_in_pages() {
    let key = random_key();
    let server = one_finding_server(&key);
    let dir = prepare(Some(&server.target("web-1", &server.host_key)), Some(&key));
    // Two of the long lines pass the page size.
    let mut lines = paged_lines(2_200_000);
    lines.push(paged_end());
    run_record(&dir, "check", &lines);
    let gw = Gateway::start_in(dir, &primary_group(), NO_GROUP);
    let mut client = gw.connect();
    let pages = pages_of(&mut client, "r1", "web-1");
    let ids: Vec<Vec<&str>> = pages
        .iter()
        .map(|page| {
            let lines = page["lines"].as_array().unwrap();
            lines.iter().map(|l| l["check"].as_str().unwrap()).collect()
        })
        .collect();
    assert_eq!(ids, [vec!["a", "b"], vec!["c"], vec!["d", "e"]]);
    // The joined pages are the lines of the target in the record.
    let records = gw.records();
    let own: Vec<usize> = (0..records.len())
        .filter(|i| records[*i]["target"] == "web-1")
        .collect();
    let joined: Vec<&Value> = pages
        .iter()
        .flat_map(|page| page["lines"].as_array().unwrap())
        .collect();
    assert_eq!(joined.len(), own.len());
    for (entry, i) in joined.iter().zip(own) {
        assert_eq!(entry["check"], records[i]["outputs"]["check"]);
        assert_eq!(entry["results"], records[i]["outputs"]["results"]);
        assert_eq!(entry["fingerprint"], fingerprint_at(&gw, &records, i));
    }
    // Each page has the whole `status` of the run.
    for page in &pages {
        assert_eq!(page["state"], "complete");
        assert_eq!(page["corr"], "r1");
        assert_eq!(page["targets"][0]["counts"]["clean"], 5);
        assert_eq!(page["fingerprint"], pages[0]["fingerprint"]);
    }
    // With no `from`, the page is the first one. The same page asked twice is the same.
    assert_eq!(client.send(&results_of("r1", "web-1")), pages[0]);
    assert_eq!(client.send(&page_of("r1", "web-1", 2)), pages[1]);
    // A page can start at any line.
    let page = client.send(&page_of("r1", "web-1", 4));
    assert_eq!(page["lines"][0]["check"], "e");
    assert_eq!(page["next"], Value::Null);

    // An index past the last line writes no line, as every `status` of a run.
    for from in [5, u64::from(u32::MAX)] {
        assert_eq!(
            client.send(&page_of("r1", "web-1", from)),
            json!({ "ok": false, "error": "no_such_line" })
        );
    }
    assert_eq!(gw.records().len(), records.len());
    let malformed = r#"{"op":"status","corr":"r1","results":true,"target":"web-1","from":-1}"#;
    refused(&client.send(malformed), "malformed_request");

    // The lines of another run between two pages move no index.
    let other = run_check(&mut client, r#"{"op":"check"}"#);
    assert_eq!(other["status"]["state"], "complete");
    let page = client.send(&page_of("r1", "web-1", 2));
    for key in ["lines", "from", "next", "targets"] {
        assert_eq!(page[key], pages[1][key], "{key}");
    }

    // A chain that breaks between two pages: the next page has a reason and no lines.
    let file = gw.record.join("evidence-000001.jsonl");
    let text = fs::read_to_string(&file).unwrap();
    fs::write(&file, text.replacen("human-only", "reversible", 1)).unwrap();
    let page = client.send(&page_of("r1", "web-1", 3));
    assert_eq!(page["error"], "record_unreadable");
    assert_eq!(page.get("lines"), None);
}

#[test]
fn a_target_with_no_line_has_one_empty_page() {
    let dir = prepare(None, None);
    run_record(&dir, "check", &paged_lines(1)[..4]);
    let gw = Gateway::start_in(dir, NO_GROUP, &primary_group());
    let mut client = gw.connect();
    // The run was cut off, and its lines come in pages too.
    let page = client.send(&page_of("r1", "web-1", 1));
    assert_eq!(page["state"], "interrupted");
    assert_eq!(page["lines"].as_array().unwrap().len(), 2);
    let pages = pages_of(&mut client, "r1", "web-2");
    assert_eq!(pages.len(), 1);
    assert_eq!(pages[0]["lines"], json!([]));
    let page = client.send(&page_of("r1", "web-2", 1));
    assert_eq!(page, json!({ "ok": false, "error": "no_such_line" }));
}

/// A read whose fact is newer than the helper leaves only its own check open, with one batch, with
/// one `inspect` per fact, and in `retest`.
#[test]
fn a_fact_that_the_helper_does_not_know_is_helper_too_old() {
    let key = random_key();
    for batch in [true, false] {
        let server = check_server(
            &key,
            unknown_fact(),
            "absent",
            "not-listening",
            "1.1.3-0+deb13u1",
        );
        if !batch {
            server.set_reply("inspect batch", unknown_fact());
        }
        let dir = prepare(Some(&server.target("web-1", &server.host_key)), Some(&key));
        checked_record(&dir, &closed("web-1", "ssh-password-login"));
        let gw = Gateway::start_in(dir, NO_GROUP, &primary_group());
        let mut client = gw.connect();
        let response = run_check(&mut client, r#"{"op":"check"}"#);
        let lines = check_lines(&gw, &response);
        assert_check_lines(&lines, &[("ssh-password-login", "not_checked")]);
        assert_eq!(response["status"]["exit"], 1, "{response}");
        let from = gw.records().len();
        let retested = run_retest(&mut client);
        let retest = retest_lines(&gw, &retested, from);
        assert_retest_lines(
            &retest,
            &[
                ("web-1", RELEASE_CHECK, release_state("debian 13")),
                ("web-1", "firewall-seawall-tables-loaded", "clean"),
                ("web-1", "package-below-fixed", "clean"),
                ("web-1", "ssh-password-login", "not_checked"),
            ],
        );
        for line in [line_of(&lines, "ssh-password-login"), &retest[3]] {
            assert_eq!(line["outputs"]["reason"], "helper_too_old", "{line}");
            let result = &line["outputs"]["results"][0];
            assert_eq!(result["value"], Value::Null);
            assert_eq!(result["read_reason"], "helper_too_old");
            assert_eq!(result["detail"], "seawall-helper: unknown fact");
        }
    }
}

/// A read whose id is newer than the tables of the helper leaves only the check of the id open, with
/// one batch, with one `inspect` per fact, and in `retest`.
#[test]
fn an_id_that_the_helper_does_not_know_is_helper_too_old() {
    // Each id fact that the library reads, one check of it, and the helper's reason.
    let reads = [
        (
            "file_meta sshd_config",
            "ssh-config-perms",
            "seawall-helper: the path id is not valid",
        ),
        (
            "glob_meta sshd_dropins",
            "ssh-dropin-perms",
            "seawall-helper: the glob id is not valid",
        ),
        (
            "config_value ssh_client MACs",
            "ssh-client-macs-fips",
            "seawall-helper: the file id with its key is not valid",
        ),
    ];
    let key = random_key();
    for batch in [true, false] {
        let server = check_server(
            &key,
            Reply::value("disabled"),
            "absent",
            "not-listening",
            "1.1.3-0+deb13u1",
        );
        for (words, _, reason) in reads {
            let refused = Reply {
                exit: 64,
                stdout: String::new(),
                stderr: format!("{reason}\n"),
            };
            server.set_reply(&format!("inspect {words}"), refused);
        }
        if !batch {
            server.set_reply("inspect batch", unknown_fact());
        }
        let dir = prepare(Some(&strict_target(&server, "web-1")), Some(&key));
        // An earlier finding of each check, so that `retest` runs it.
        let earlier: Vec<_> = reads
            .iter()
            .flat_map(|(_, check, _)| closed("web-1", check))
            .collect();
        checked_record(&dir, &earlier);
        let gw = Gateway::start_in(dir, NO_GROUP, &primary_group());
        let mut client = gw.connect();
        let response = run_check(&mut client, r#"{"op":"check"}"#);
        let lines = check_lines(&gw, &response);
        assert_check_lines(&lines, &reads.map(|(_, check, _)| (check, "not_checked")));
        assert_eq!(response["status"]["exit"], 1, "{response}");
        let from = gw.records().len();
        let retested = run_retest(&mut client);
        let retest = retest_lines(&gw, &retested, from);
        for (_, check, reason) in reads {
            for line in [line_of(&lines, check), line_of(&retest, check)] {
                assert_eq!(line["state"], "not_checked", "{line}");
                assert_eq!(line["outputs"]["reason"], "helper_too_old", "{line}");
                let result = &line["outputs"]["results"][0];
                assert_eq!(result["value"], Value::Null);
                assert_eq!(result["read_reason"], "helper_too_old");
                assert_eq!(result["detail"], reason);
            }
        }
    }
}

// --- fix_plan, fix_approve and fix_reverse ----------------------------------------------------

/// A configuration file with this guard delay and plan expiry, and the feed folder of the test.
fn config(dir: &TempDir, guard_delay: u64, plan_expiry: u64) -> String {
    format!(
        "guard_delay_seconds = {guard_delay}\nplan_expiry_seconds = {plan_expiry}\n{}",
        feed_dir(dir)
    )
}

/// The line of the configuration file that names the folder `feed` of the test as `feed_dir`, so
/// no test reads the default folder of the machine.
fn feed_dir(dir: &TempDir) -> String {
    format!("advisories.feed_dir = \"{}\"\n", dir.path("feed").display())
}

/// What the fake executor answers to one request. Null closes the connection with no answer.
type Answer = Box<dyn Fn(&Value) -> Value + Send>;

/// A fake executor on the socket `x.sock` of a gateway's folder. It keeps every request line
/// and answers each with the answer function. Its thread ends with the test process.
struct FakeExecutor {
    requests: Arc<Mutex<Vec<Value>>>,
}

impl FakeExecutor {
    fn start(gw: &Gateway, answer: Answer) -> FakeExecutor {
        FakeExecutor::start_in(&gw.dir, answer)
    }

    /// The same for a folder whose gateway did not start yet.
    fn start_in(dir: &TempDir, answer: Answer) -> FakeExecutor {
        let listener = UnixListener::bind(dir.path("x.sock")).unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&requests);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { break };
                let mut line = String::new();
                if BufReader::new(&stream).read_line(&mut line).is_err() {
                    continue;
                }
                let request: Value = serde_json::from_str(&line).unwrap();
                let response = answer(&request);
                kept.lock().unwrap().push(request);
                if !response.is_null() {
                    let _ = (&stream).write_all(format!("{response}\n").as_bytes());
                }
            }
        });
        FakeExecutor { requests }
    }

    /// An executor that answers every request with `ok`.
    fn ok(gw: &Gateway) -> FakeExecutor {
        FakeExecutor::start(gw, Box::new(ok_answer))
    }

    fn requests(&self) -> Vec<Value> {
        self.requests.lock().unwrap().clone()
    }

    fn ops(&self) -> Vec<String> {
        self.requests()
            .iter()
            .map(|r| r["op"].as_str().unwrap().to_string())
            .collect()
    }
}

/// The executor's response to a request that ran.
fn ok_answer(request: &Value) -> Value {
    json!({
        "ok": true,
        "error": null,
        "detail": null,
        "op": request["op"],
        "target": request["target"],
        "plan_id": request["plan_id"],
        "kind": request["kind"],
    })
}

/// A test SSH server whose target has password login enabled and no other finding, and a
/// gateway with these groups that has it in scope as `web-1`.
fn fix_gateway(operators: &str, approvers: &str, password: &str) -> (Gateway, Arc<SshServer>) {
    fix_gateway_printing_to(Stdio::inherit(), operators, approvers, password)
}

/// The same with this standard error of the gateway.
fn fix_gateway_printing_to(
    stderr: Stdio,
    operators: &str,
    approvers: &str,
    password: &str,
) -> (Gateway, Arc<SshServer>) {
    let key = random_key();
    let server = check_server(
        &key,
        Reply::value(password),
        "absent",
        "not-listening",
        "1.1.3-0+deb13u1",
    );
    let scope = server.target("web-1", &server.host_key);
    let dir = prepare(Some(&scope), Some(&key));
    let gw = Gateway::start_printing_to(stderr, dir, operators, approvers);
    (gw, Arc::new(server))
}

const PLAN: &str = r#"{"op":"fix_plan","target":"web-1","check":"ssh-password-login"}"#;
const SETTLE: &str = r#"{"op":"fix_settle","target":"web-1"}"#;

/// Sends `fix_plan` for password login on `web-1`, asserts a plan and returns its id.
fn plan_id(client: &mut Client) -> String {
    let response = client.send(PLAN);
    assert_eq!(response["ok"], true, "{response}");
    let plan = &response["plan"];
    assert_eq!(plan["check"], "ssh-password-login");
    assert_eq!(plan["step"], "ssh_disable_password_login");
    assert_eq!(plan["params"], json!([]));
    assert_eq!(plan["guard_delay"], 30);
    assert_eq!(plan["reachability_affecting"], true);
    assert_eq!(
        plan["health"],
        json!([{ "health": "ssh_reconnect", "argument": null }])
    );
    assert!(plan["expires"].as_str().unwrap().ends_with('Z'));
    assert_eq!(response["lines"][0]["check"], "ssh-password-login");
    assert_eq!(response["lines"][0]["state"], "finding");
    assert_eq!(
        response["lines"][0]["items"],
        json!([{"key": "ssh_password_login", "fields": ["enabled"]}])
    );
    let id = plan["plan_id"].as_str().unwrap();
    // The block names the same change, for the target's pinned host key.
    let text = plan["block"].as_str().unwrap();
    assert_eq!(plan["block_sha256"], signing::sha256_hex(text.as_bytes()));
    let block = PlanBlock::parse(text.as_bytes()).unwrap();
    assert_eq!(block.target, "web-1");
    assert_eq!(block.plan_id, id);
    assert_eq!(block.finding.to_string(), "ssh-password-login");
    let step = StepType::SshDisablePasswordLogin;
    assert_eq!(
        Some(block.recipe),
        checksum_of(step, &[], id, Some(30), Family::Debian)
    );
    assert_eq!(block.step, step);
    assert!(block.args.is_empty());
    assert_eq!(block.guard, Some(30));
    assert_eq!(format_utc(block.not_after).unwrap(), plan["expires"]);
    assert!(block.host_key.starts_with("SHA256:"));
    assert_eq!(block.nonce.len(), 32);
    id.to_string()
}

/// The answer of `plan_show` for a plan that the gateway holds.
fn shown(client: &mut Client, id: &str) -> Value {
    let shown = client.send(&json!({ "op": "plan_show", "plan_id": id }).to_string());
    assert_eq!(shown["ok"], true, "{shown}");
    shown
}

/// The block of a plan, from `plan_show`.
fn block_of(client: &mut Client, id: &str) -> String {
    let shown = shown(client, id);
    shown["block"].as_str().unwrap().to_string()
}

/// The `fix_approve` request of a plan with this signature.
fn signed(id: &str, signature: &str) -> String {
    json!({ "op": "fix_approve", "plan_id": id, "signature": signature }).to_string()
}

/// Sends `fix_approve` for the plan with the test approver's signature over its block, which
/// `plan_show` gives, and returns the response.
fn approve(client: &mut Client, id: &str) -> Value {
    let block = block_of(client, id);
    client.send(&signed(id, &signing::sign(block.as_bytes(), APPROVER)))
}

/// The digest of the commands by hand in [`decline`]. The gateway only checks its form.
fn commands_digest() -> String {
    signing::sha256_hex(b"the commands")
}

fn decline(id: &str) -> String {
    json!({
        "op": "fix_decline",
        "plan_id": id,
        "reason": "we change it with our own tool",
        "commands_sha256": commands_digest(),
    })
    .to_string()
}

fn reverse(id: &str) -> String {
    json!({ "op": "fix_reverse", "plan_id": id }).to_string()
}

/// Each record line as kind, action and state, from line `from` on.
fn shape(gw: &Gateway, from: usize) -> Vec<(String, String, Value)> {
    gw.records()[from..]
        .iter()
        .map(|l| {
            let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
            (text(&l["kind"]), text(&l["action"]), l["state"].clone())
        })
        .collect()
}

fn line(kind: &str, action: &str, state: Option<&str>) -> (String, String, Value) {
    (kind.into(), action.into(), json!(state))
}

#[test]
fn non_approver_approves() {
    let (gw, _server) = fix_gateway(&primary_group(), NO_GROUP, "enabled");
    let executor = FakeExecutor::ok(&gw);
    let mut client = gw.connect();
    let id = plan_id(&mut client);
    refused(&approve(&mut client, &id), "not_allowed");
    refused(&client.send(&decline(&id)), "not_allowed");
    assert_eq!(shown(&mut client, &id)["state"], "pending");
    refused(&client.send(&reverse(&id)), "not_allowed");
    refused(&client.send(r#"{"op":"evidence_export"}"#), "not_available");
    assert!(executor.requests().is_empty());
    let lines = gw.records();
    assert_eq!(lines.len(), 5);
    let actions: Vec<&Value> = lines.iter().map(|l| &l["action"]).collect();
    assert_eq!(
        actions,
        [
            "fix_plan",
            "fix_approve",
            "fix_decline",
            "fix_reverse",
            "evidence_export"
        ]
    );
    assert_eq!(lines[0]["kind"], "check");
    assert_eq!(lines[0]["corr"], id.as_str());
    assert_eq!(lines[0]["outputs"]["plan"]["plan_id"], id.as_str());
    for line in &lines {
        assert_eq!(line["inputs"]["caller"]["role"], "operator");
    }
    for line in &lines[1..] {
        assert_eq!(line["kind"], "refusal");
    }
}

/// A declined plan never runs, also after a restart, and the memory of the decline comes back from the
/// record. The unit tests hold the lock and the rule of the marks. This test holds what joins them: the
/// request, the line, the memory at a start and the answers.
#[test]
fn a_declined_plan_never_runs_and_a_later_check_says_who_did_not_change_it() {
    let (mut gw, server) = fix_gateway(NO_GROUP, &primary_group(), "enabled");
    let executor = FakeExecutor::ok(&gw);
    let mut client = gw.connect();
    let id = plan_id(&mut client);
    assert_eq!(shown(&mut client, &id)["declined_before"], Value::Null);
    let block = block_of(&mut client, &id);
    let approval = signed(&id, &signing::sign(block.as_bytes(), APPROVER));

    // A stopped gateway declines too.
    controlled(&client.send(STOP), true);
    let answer = client.send(&decline(&id));
    assert_eq!(answer["ok"], true, "{answer}");
    let line = gw.records().pop().unwrap();
    let answered = json!({
        "ok": true,
        "plan_id": id,
        "target": "web-1",
        "state": "declined",
        "fingerprint": evidence::verify_chain(&gw.record).unwrap(),
    });
    assert_eq!(answer, answered);
    assert_eq!(
        (&line["kind"], &line["corr"]),
        (&json!("decline"), &json!(id))
    );
    assert_eq!(line["target"], "web-1");
    assert_eq!(line["inputs"]["caller"]["user"], user_name());
    let reason = "we change it with our own tool";
    assert_eq!(line["inputs"]["request"]["reason"], reason);
    let sum = signing::sha256_hex(block.as_bytes());
    assert_eq!(line["outputs"]["block_sha256"], sum);
    assert_eq!(line["outputs"]["commands_sha256"], commands_digest());
    controlled(&client.send(RESUME), false);

    refused(&client.send(&approval), "plan_not_pending");
    refused(&client.send(&decline(&id)), "plan_not_pending");
    let declined = shown(&mut client, &id);
    assert_eq!(declined["state"], "declined");
    assert_eq!(declined["declined_before"], Value::Null);

    // A person makes the change by hand. The mark of a check line is in the record and in the answer.
    server.set_reply("inspect ssh_password_login", Reply::value("disabled"));
    let mark = |gw: &Gateway, client: &mut Client| {
        let response = run_check(client, r#"{"op":"check"}"#);
        let recorded = check_lines(gw, &response);
        let recorded = line_of(&recorded, "ssh-password-login").clone();
        let entry = line_of(response["lines"].as_array().unwrap(), "ssh-password-login");
        let marks = &entry["not_changed_by_seawall"];
        assert_eq!(marks, &recorded["outputs"]["not_changed_by_seawall"]);
        (marks.clone(), recorded["time"].clone())
    };
    let (first, time) = mark(&gw, &mut client);
    assert_eq!(
        first,
        json!([{ "plan_id": id, "item": null, "since": time }])
    );

    drop(client);
    gw.restart(NO_GROUP, &primary_group());
    let mut client = gw.connect();
    refused(&client.send(&approval), "unknown_plan");
    refused(&client.send(&decline(&id)), "unknown_plan");
    assert_eq!(mark(&gw, &mut client).0, first);

    server.set_reply("inspect ssh_password_login", Reply::value("enabled"));
    let planned = client.send(PLAN);
    let before = json!({
        "plan_id": id,
        "at": line["time"],
        "by": user_name(),
        "reason": reason,
    });
    assert_eq!(planned["declined_before"], before, "{planned}");
    let later = planned["plan"]["plan_id"].as_str().unwrap();
    assert_eq!(shown(&mut client, later)["declined_before"], before);
    assert!(executor.requests().is_empty());
}

/// A value that its fact cannot print is a failed read, also when the target sent it without an error.
/// So a finding line for another account does not say that the declined one is gone.
#[test]
fn a_value_that_the_fact_cannot_print_never_marks_a_declined_finding() {
    let key = random_key();
    let server = check_server(
        &key,
        Reply::value("disabled"),
        "unlocked",
        "not-listening",
        "1.1.3-0+deb13u1",
    );
    let scope = server.target("web-1", &server.host_key);
    let gw = Gateway::start_with(NO_GROUP, &primary_group(), Some(&scope), Some(&key));
    let mut client = gw.connect();
    let planned = client.send(
        r#"{"op":"fix_plan","target":"web-1","check":"default-account-unlocked","argument":"guest"}"#,
    );
    let id = planned["plan"]["plan_id"].as_str().unwrap();
    assert_eq!(client.send(&decline(id))["ok"], true);

    server.set_reply("inspect account_state pi", Reply::value("unlocked"));
    let mut marks = |guest: &str| {
        server.set_reply("inspect account_state guest", Reply::value(guest));
        let response = run_check(&mut client, r#"{"op":"check"}"#);
        let entries = response["lines"].as_array().unwrap();
        let entry = line_of(entries, "default-account-unlocked");
        assert_eq!(entry["items"][0]["key"], "pi", "{entry}");
        entry["not_changed_by_seawall"].clone()
    };
    assert_eq!(marks("no such word"), Value::Null);
    let marked = marks("locked");
    assert_eq!(marked[0]["plan_id"], id, "{marked}");
    assert_eq!(marked[0]["item"], "guest", "{marked}");
}

#[test]
fn second_plan_for_a_busy_target() {
    let (gw, server) = fix_gateway(NO_GROUP, &primary_group(), "enabled");
    let mut client = gw.connect();
    plan_id(&mut client);
    assert_eq!(
        server.commands(),
        [
            "inspect helper_checksum",
            "inspect os_release",
            "inspect ssh_password_login"
        ]
    );
    refused(&client.send(PLAN), "target_busy");
    assert_eq!(server.commands().len(), 3, "the second plan ran a command");
    let lines = gw.records();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[1]["kind"], "refusal");
    assert_eq!(lines[1]["target"], "web-1");
    assert_eq!(lines[1]["outputs"]["reason"], "target_busy");
}

#[test]
fn fix_plans_of_an_account_and_a_port() {
    let key = random_key();
    let server = check_server(
        &key,
        Reply::value("disabled"),
        "unlocked",
        "non-local firewall=allowed",
        "1.1.3-0+deb13u1",
    );
    let scope = server.target("web-1", &server.host_key);
    let gw = Gateway::start_with(NO_GROUP, &primary_group(), Some(&scope), Some(&key));
    let mut client = gw.connect();
    let response = client.send(
        r#"{"op":"fix_plan","target":"web-1","check":"management-port-public","argument":"8080"}"#,
    );
    assert_eq!(response["ok"], true, "{response}");
    let plan = &response["plan"];
    assert_eq!(plan["check"], "management-port-public");
    assert_eq!(plan["argument"], "8080");
    assert_eq!(plan["step"], "firewall_restrict_port");
    assert_eq!(
        plan["params"],
        json!(["8080", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fd00::/8"])
    );
    assert_eq!(plan["guard_delay"], 30);
    assert_eq!(
        plan["health"],
        json!([
            { "health": "ssh_reconnect", "argument": null },
            { "health": "tcp_connect", "argument": "8080" },
        ])
    );
    let block = PlanBlock::parse(plan["block"].as_str().unwrap().as_bytes()).unwrap();
    assert_eq!(block.step, StepType::FirewallRestrictPort);
    assert_eq!(
        block.args,
        ["8080", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fd00::/8"]
    );
    assert_eq!(block.guard, Some(30));
    assert_eq!(
        response["lines"][0]["items"],
        json!([{"key": "8080", "fields": ["non-local firewall=allowed"]}])
    );
    let lines = gw.records();
    assert_eq!(lines[0]["outputs"]["plan"], *plan);
    assert_eq!(lines[0]["corr"], plan["plan_id"]);
    assert_eq!(
        server.commands(),
        [
            "inspect helper_checksum",
            "inspect os_release",
            "inspect listening 8080"
        ]
    );
    // The plan shows its health checks on the card.
    let id = plan["plan_id"].as_str().unwrap();
    let shown = client.send(&json!({ "op": "plan_show", "plan_id": id }).to_string());
    assert_eq!(
        shown["card"]["health"],
        json!(["ssh_reconnect", "tcp_connect 8080"])
    );

    // The account plan, on a second gateway: one plan per target at a time.
    let gw = Gateway::start_with(NO_GROUP, &primary_group(), Some(&scope), Some(&key));
    let response = gw.connect().send(
        r#"{"op":"fix_plan","target":"web-1","check":"default-account-unlocked","argument":"guest"}"#,
    );
    assert_eq!(response["ok"], true, "{response}");
    let plan = &response["plan"];
    assert_eq!(plan["step"], "account_lock");
    assert_eq!(plan["params"], json!(["guest"]));
    assert_eq!(plan["guard_delay"], Value::Null);
    assert_eq!(
        plan["health"],
        json!([{ "health": "ssh_reconnect", "argument": null }])
    );
    // An account that the check reads but that is not a finding has no plan.
    let gw = Gateway::start_with(NO_GROUP, &primary_group(), Some(&scope), Some(&key));
    let response = gw.connect().send(
        r#"{"op":"fix_plan","target":"web-1","check":"default-account-unlocked","argument":"pi"}"#,
    );
    refused(&response, "not_a_finding");
    assert_eq!(response["lines"][0]["state"], "finding");
}

#[test]
fn record_write_fails_before_apply() {
    let (gw, server) = fix_gateway(NO_GROUP, &primary_group(), "enabled");
    let executor = FakeExecutor::ok(&gw);
    let mut client = gw.connect();
    let id = plan_id(&mut client);
    let away = gw.dir.path("away");
    fs::rename(&gw.record, &away).unwrap();
    fs::write(&gw.record, b"not a folder").unwrap();
    let response = approve(&mut client, &id);
    assert_eq!(response["ok"], false, "{response}");
    assert_eq!(response["error"], "record_failed", "{response}");
    assert!(executor.requests().is_empty());

    // A decline without its line leaves the plan waiting, and no later check line speaks of it.
    let response = client.send(&decline(&id));
    assert_eq!(response["error"], "record_failed", "{response}");
    fs::remove_file(&gw.record).unwrap();
    fs::rename(&away, &gw.record).unwrap();
    assert_eq!(shown(&mut client, &id)["state"], "pending");
    server.set_reply("inspect ssh_password_login", Reply::value("disabled"));
    let response = run_check(&mut client, r#"{"op":"check"}"#);
    let entry = line_of(response["lines"].as_array().unwrap(), "ssh-password-login");
    assert_eq!(entry["state"], "clean", "{entry}");
    assert_eq!(entry["not_changed_by_seawall"], Value::Null, "{entry}");
}

#[test]
fn failed_health_check_reverses() {
    let (gw, server) = fix_gateway(NO_GROUP, &primary_group(), "enabled");
    let changed = Arc::clone(&server);
    // The apply changes the helper checksum that the target answers, so `ssh_reconnect` fails.
    let answer: Answer = Box::new(move |request| {
        if request["op"] == "apply" {
            changed.set_reply("inspect helper_checksum", Reply::checksum(&"0".repeat(64)));
        }
        ok_answer(request)
    });
    let executor = FakeExecutor::start(&gw, answer);
    let mut client = gw.connect();
    let id = plan_id(&mut client);
    let response = approve(&mut client, &id);
    assert_eq!(response["ok"], true, "{response}");
    assert_eq!(response["state"], "reversed", "{response}");
    assert_eq!(response["plan_id"], id.as_str());
    assert_eq!(response["health"][0]["health"], "ssh_reconnect");
    assert_eq!(response["health"][0]["reason"], "helper_checksum_mismatch");
    assert_eq!(executor.ops(), ["apply", "reverse"]);
    let apply = &executor.requests()[0];
    assert_eq!(apply["guard_delay"], 30);
    assert_eq!(apply["step"], "ssh_disable_password_login");
    assert_eq!(apply["target"], "web-1");
    assert_eq!(apply["plan_id"], id.as_str());
    assert_eq!(
        shape(&gw, 1),
        [
            line("approval", "fix_approve", None),
            line("intent", "apply", None),
            line("outcome", "apply", Some("failed")),
            line("intent", "reverse", None),
            line("outcome", "reverse", Some("reversed")),
        ]
    );
    for line in &gw.records() {
        assert_eq!(line["corr"], id.as_str(), "{line}");
        assert_eq!(line["target"], "web-1");
    }
    assert_eq!(
        evidence::verify_chain(&gw.record).unwrap(),
        response["fingerprint"]
    );
}

/// A target that keeps the used nonces and the applied plans as the helper does, and shows them on
/// the test SSH server through the facts `nonce` and `pending`.
struct SignedTarget {
    server: Arc<SshServer>,
    used: Mutex<Vec<String>>,
    applied: Mutex<Vec<String>>,
}

impl SignedTarget {
    fn new(server: &Arc<SshServer>) -> Arc<SignedTarget> {
        server.set_reply("inspect pending", Reply::value("none"));
        Arc::new(SignedTarget {
            server: Arc::clone(server),
            used: Mutex::default(),
            applied: Mutex::default(),
        })
    }

    /// Shows the nonce of the block of a request with this value.
    fn show(&self, request: &Value, value: &str) {
        let command = format!("inspect nonce {}", nonce_of(request));
        self.server.set_reply(&command, Reply::value(value));
    }

    /// Runs `apply` or `apply cancel` with the block of the request. A used nonce is refused.
    fn run(&self, request: &Value) -> Value {
        let nonce = nonce_of(request);
        let mut used = self.used.lock().unwrap();
        if used.contains(&nonce) {
            return failed_answer("helper_refused");
        }
        used.push(nonce);
        self.show(request, "used");
        if request["op"] == "apply" {
            let id = request["plan_id"].as_str().unwrap();
            self.applied.lock().unwrap().push(id.into());
            self.server.set_reply("inspect pending", Reply::value(id));
        }
        ok_answer(request)
    }

    fn applied(&self) -> usize {
        self.applied.lock().unwrap().len()
    }
}

/// The nonce of the signed block of a request.
fn nonce_of(request: &Value) -> String {
    let block = request["block"].as_str().unwrap();
    PlanBlock::parse(block.as_bytes()).unwrap().nonce
}

/// The executor's response to a request that it or the helper refused.
fn failed_answer(reason: &str) -> Value {
    json!({ "ok": false, "error": reason, "detail": null })
}

/// The outcome line of the plan of a failed apply, which is the last line of four.
fn failed_apply_line(gw: &Gateway, id: &str) -> Value {
    let lines = gw.records();
    assert_eq!(lines.len(), 4);
    let outcome = lines[3].clone();
    assert_eq!(outcome["kind"], "outcome");
    assert_eq!(outcome["action"], "apply");
    assert_eq!(outcome["corr"], id);
    assert_eq!(outcome["inputs"]["request"]["op"], "fix_approve");
    assert!(outcome["outputs"].get("recovered").is_none());
    outcome
}

/// The first second that is more than five minutes after the `not-after` of the block of a request.
fn wait_until(request: &Value) -> String {
    let block = request["block"].as_str().unwrap();
    let not_after = PlanBlock::parse(block.as_bytes()).unwrap().not_after;
    format_utc(not_after + 301).unwrap()
}

/// The request ends before the helper starts, so the block is not used. The gateway uses it up,
/// and a copy that arrives late is refused.
#[test]
fn an_apply_that_ends_before_the_helper_starts_leaves_no_usable_block() {
    let (gw, server) = fix_gateway(NO_GROUP, &primary_group(), "enabled");
    let target = SignedTarget::new(&server);
    let on_target = Arc::clone(&target);
    let answer: Answer = Box::new(move |request| {
        if request["op"] == "apply" {
            on_target.show(request, "unused");
            return failed_answer("unreachable");
        }
        on_target.run(request)
    });
    let executor = FakeExecutor::start(&gw, answer);
    let mut client = gw.connect();
    let id = plan_id(&mut client);
    let before = server.commands().len();
    let response = approve(&mut client, &id);
    assert_eq!(response["ok"], true, "{response}");
    assert_eq!(response["state"], "failed", "{response}");
    for key in ["reason", "cancel_error", "wait_until"] {
        assert!(response.get(key).is_none(), "{response}");
    }

    // The `cancel` has the same block and signature.
    let requests = executor.requests();
    assert_eq!(executor.ops(), ["apply", "cancel"]);
    let mut cancel = requests[0].clone();
    cancel["op"] = json!("cancel");
    assert_eq!(requests[1], cancel);
    assert_eq!(
        server.commands()[before..],
        [
            "inspect helper_checksum".to_string(),
            format!("inspect nonce {}", nonce_of(&cancel)),
            "inspect pending".into(),
        ]
    );
    let outcome = failed_apply_line(&gw, &id);
    assert_eq!(outcome["state"], "failed");
    assert_eq!(
        outcome["outputs"],
        json!({
            "plan_id": id,
            "apply": failed_answer("unreachable"),
            "health": [],
            "nonce": "used",
            "cancel": ok_answer(&cancel),
            "pending": [],
            "reason": null,
        })
    );

    // The late copy of the `apply`.
    assert_eq!(target.run(&requests[0]), failed_answer("helper_refused"));
    assert_eq!(target.applied(), 0);
    // The target is free.
    plan_id(&mut client);
    evidence::verify_chain(&gw.record).unwrap();
}

/// An executor that answers `ok` to the `cancel` and uses nothing: the plan is not `failed`, so no
/// line is wrong when the late copy applies.
#[test]
fn a_late_copy_of_a_block_that_was_not_used_up_finds_the_plan_unknown() {
    let (gw, server) = fix_gateway(NO_GROUP, &primary_group(), "enabled");
    let target = SignedTarget::new(&server);
    let on_target = Arc::clone(&target);
    let answer: Answer = Box::new(move |request| {
        on_target.show(request, "unused");
        match request["op"].as_str() {
            Some("apply") => failed_answer("helper_refused"),
            _ => ok_answer(request),
        }
    });
    let executor = FakeExecutor::start(&gw, answer);
    let mut client = gw.connect();
    let id = plan_id(&mut client);
    let response = approve(&mut client, &id);
    let apply = &executor.requests()[0];
    assert_eq!(executor.ops(), ["apply", "cancel"]);
    assert_eq!(response["state"], "unknown", "{response}");
    assert_eq!(response["reason"], "block_not_used");
    assert!(response.get("cancel_error").is_none(), "{response}");
    assert_eq!(response["wait_until"], wait_until(apply));
    let outcome = failed_apply_line(&gw, &id);
    assert_eq!(outcome["state"], "unknown");
    assert_eq!(outcome["outputs"]["nonce"], "unused");
    assert_eq!(outcome["outputs"]["cancel"]["ok"], true);
    assert_eq!(outcome["outputs"]["pending"], Value::Null);
    assert_eq!(outcome["outputs"]["reason"], "block_not_used");

    assert_eq!(target.run(apply)["ok"], true);
    assert_eq!(target.applied(), 1);
    refused(&client.send(PLAN), "target_busy");
    assert!(gw.records().iter().all(|line| line["state"] != "failed"));
    evidence::verify_chain(&gw.record).unwrap();
}

/// How a plan whose target was not reachable gets its end once the target is back.
#[derive(Clone, Copy, PartialEq)]
enum Settles {
    AtStart,
    InTheRunningGateway,
}

#[test]
fn a_failed_apply_on_a_target_that_is_not_reachable_settles_at_a_later_start() {
    settles_once_the_target_is_back(Settles::AtStart);
}

#[test]
fn a_failed_apply_on_a_target_that_is_not_reachable_settles_with_no_restart() {
    settles_once_the_target_is_back(Settles::InTheRunningGateway);
}

/// Nobody reads the standard error of the gateway, which is full, so the message about the gate
/// that failed cannot be printed. The answer and the outcome line come all the same.
fn settles_once_the_target_is_back(settles: Settles) {
    let (_reader, stderr) = full_pipe::full_pipe();
    let (mut gw, server) =
        fix_gateway_printing_to(stderr.into(), NO_GROUP, &primary_group(), "enabled");
    let target = SignedTarget::new(&server);
    let on_target = Arc::clone(&target);
    let answer: Answer = Box::new(move |request| {
        if request["op"] == "apply" {
            on_target.show(request, "unused");
            on_target.server.reset_always();
            return failed_answer("unreachable");
        }
        on_target.run(request)
    });
    let executor = FakeExecutor::start(&gw, answer);
    let mut client = gw.connect();
    let id = plan_id(&mut client);
    let block = block_of(&mut client, &id);
    let approval = signed(&id, &signing::sign(block.as_bytes(), APPROVER));
    writeln!(client.stream, "{approval}").unwrap();
    let mut answer = String::new();
    if let Err(e) = client.reader.read_line(&mut answer) {
        panic!(
            "no answer to the approval: {e}, record: {:?}",
            shape(&gw, 0)
        );
    }
    let response: Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(response["state"], "unknown", "{response}");
    assert_eq!(response["reason"], "unreachable");
    assert!(response.get("cancel_error").is_none(), "{response}");
    assert_eq!(response["wait_until"], wait_until(&executor.requests()[0]));
    // The gate failed, so no `cancel` went out.
    assert_eq!(executor.ops(), ["apply"]);
    let outcome = failed_apply_line(&gw, &id);
    assert_eq!(outcome["state"], "unknown");
    for key in ["nonce", "cancel", "pending"] {
        assert_eq!(outcome["outputs"][key], Value::Null, "{outcome}");
    }
    assert_eq!(outcome["outputs"]["reason"], "unreachable");
    refused(&client.send(PLAN), "target_busy");

    server.reset_next(0);
    let answer = match settles {
        Settles::AtStart => {
            gw.restart(NO_GROUP, &primary_group());
            None
        }
        Settles::InTheRunningGateway => Some(client.send(SETTLE)),
    };
    // The same block and signature go to the executor.
    let requests = executor.requests();
    assert_eq!(executor.ops(), ["apply", "cancel"]);
    let mut cancel = requests[0].clone();
    cancel["op"] = json!("cancel");
    assert_eq!(requests[1], cancel);
    let last = gw.records().last().unwrap().clone();
    assert_eq!(last["kind"], "outcome");
    assert_eq!(last["action"], "apply");
    assert_eq!(last["corr"], id.as_str());
    assert_eq!(last["state"], "failed");
    assert_eq!(last["outputs"]["recovered"], true);
    match answer {
        None => assert_eq!(last["inputs"], json!({ "op": "recover" })),
        Some(answer) => {
            assert_eq!(last["inputs"]["request"]["op"], "fix_settle");
            assert_eq!(last["inputs"]["caller"]["role"], "approver");
            assert_eq!(
                answer,
                json!({
                    "ok": true,
                    "target": "web-1",
                    "plans": [{ "plan_id": id, "state": "failed" }],
                    "fingerprint": evidence::verify_chain(&gw.record).unwrap(),
                })
            );
        }
    }
    assert_eq!(target.applied(), 0);
    drop(client);
    plan_id(&mut gw.connect());
    evidence::verify_chain(&gw.record).unwrap();
}

#[test]
fn a_key_that_is_revoked_during_the_apply_gets_no_cancel() {
    let (gw, server) = fix_gateway(NO_GROUP, &primary_group(), "enabled");
    let target = SignedTarget::new(&server);
    let revoked = gw.dir.path("approvers-revoked");
    let answer: Answer = Box::new(move |request| {
        target.show(request, "unused");
        fs::write(&revoked, format!("{}\n", signing::fingerprint(APPROVER))).unwrap();
        failed_answer("busy")
    });
    let executor = FakeExecutor::start(&gw, answer);
    let mut client = gw.connect();
    let id = plan_id(&mut client);
    let response = approve(&mut client, &id);
    assert_eq!(executor.ops(), ["apply"]);
    assert_eq!(response["state"], "unknown", "{response}");
    assert_eq!(response["reason"], "block_not_used");
    assert_eq!(response["cancel_error"], "key_revoked");
    let outcome = failed_apply_line(&gw, &id);
    assert_eq!(outcome["state"], "unknown");
    assert_eq!(outcome["outputs"]["nonce"], "unused");
    assert_eq!(outcome["outputs"]["cancel"], failed_answer("key_revoked"));
    refused(&client.send(PLAN), "target_busy");
    evidence::verify_chain(&gw.record).unwrap();
}

/// The scope entry changes while the `apply` runs. A machine at another address, also a clone with
/// the same host key, says nothing about the target of the apply: the gateway asks neither.
#[test]
fn a_scope_entry_that_changes_during_the_apply_settles_nothing() {
    for change in ["address", "host key"] {
        let (gw, server) = fix_gateway(NO_GROUP, &primary_group(), "enabled");
        let target = SignedTarget::new(&server);
        // It answers as a target on which the block is used and no plan is pending.
        let other = Arc::new(check_server(
            &random_key(),
            Reply::value("enabled"),
            "absent",
            "not-listening",
            "1.1.3-0+deb13u1",
        ));
        other.set_reply("inspect pending", Reply::value("none"));
        let entry = match change {
            "address" => other.target("web-1", &server.host_key),
            _ => server.target("web-1", &other.host_key),
        };
        let scope = gw.dir.path("scope.toml");
        let on_other = Arc::clone(&other);
        let answer: Answer = Box::new(move |request| {
            target.show(request, "unused");
            let nonce = format!("inspect nonce {}", nonce_of(request));
            on_other.set_reply(&nonce, Reply::value("used"));
            fs::write(&scope, &entry).unwrap();
            failed_answer("unreachable")
        });
        let executor = FakeExecutor::start(&gw, answer);
        let mut client = gw.connect();
        let id = plan_id(&mut client);
        let before = server.commands().len();
        let response = approve(&mut client, &id);
        assert_eq!(response["state"], "unknown", "{change}: {response}");
        assert_eq!(response["reason"], "target_changed", "{change}");
        assert!(response.get("cancel_error").is_none(), "{response}");
        assert_eq!(
            response["wait_until"],
            wait_until(&executor.requests()[0]),
            "{change}"
        );
        assert_eq!(executor.ops(), ["apply"], "{change}");
        assert_eq!(server.commands().len(), before, "{change}");
        assert!(other.commands().is_empty(), "{change}");
        let outcome = failed_apply_line(&gw, &id);
        assert_eq!(outcome["state"], "unknown", "{change}");
        for key in ["nonce", "cancel", "pending"] {
            assert_eq!(outcome["outputs"][key], Value::Null, "{outcome}");
        }
        assert_eq!(outcome["outputs"]["reason"], "target_changed", "{change}");
        refused(&client.send(PLAN), "target_busy");
        evidence::verify_chain(&gw.record).unwrap();
    }
}

/// The gateway found no connection to the executor, so nobody has to use up the block.
#[test]
fn an_apply_without_an_executor_ends_failed_and_reads_nothing() {
    let (gw, server) = fix_gateway(NO_GROUP, &primary_group(), "enabled");
    let mut client = gw.connect();
    let id = plan_id(&mut client);
    let before = server.commands().len();
    let response = approve(&mut client, &id);
    assert_eq!(response["state"], "failed", "{response}");
    assert!(response.get("wait_until").is_none(), "{response}");
    assert_eq!(server.commands().len(), before);
    let outcome = failed_apply_line(&gw, &id);
    assert_eq!(outcome["state"], "failed");
    let outputs = outcome["outputs"].as_object().unwrap();
    assert_eq!(outputs["apply"]["error"], "executor_unreachable");
    let keys: Vec<&String> = outputs.keys().collect();
    assert_eq!(keys, ["apply", "health", "plan_id"]);
    plan_id(&mut client);
    evidence::verify_chain(&gw.record).unwrap();
}

/// The executor got the whole `apply` and gives no answer. The run can still go on, or have
/// applied the step.
#[test]
fn a_lost_answer_settles_by_the_target() {
    // What the `apply` did, then the nonce, whether `pending` lists the plan, the state and the
    // reason.
    let cases = [
        ("nothing", "used", Some(false), "failed", None),
        ("runs", "held", None, "unknown", Some("write_lock_held")),
        ("applied", "used", Some(true), "unknown", None),
    ];
    for (did, nonce, listed, state, reason) in cases {
        let (gw, server) = fix_gateway(NO_GROUP, &primary_group(), "enabled");
        let target = SignedTarget::new(&server);
        let answer: Answer = Box::new(move |request| {
            match (request["op"].as_str(), did) {
                (Some("apply"), "nothing") => target.show(request, "unused"),
                (Some("apply"), "runs") => {
                    target.used.lock().unwrap().push(nonce_of(request));
                    target.show(request, "held");
                }
                (Some("apply"), _) => {
                    target.run(request);
                }
                _ => return target.run(request),
            }
            Value::Null
        });
        let executor = FakeExecutor::start(&gw, answer);
        let mut client = gw.connect();
        let id = plan_id(&mut client);
        let response = approve(&mut client, &id);
        assert_eq!(executor.ops(), ["apply", "cancel"], "{did}");
        assert_eq!(response["state"], state, "{did}: {response}");
        assert_eq!(response["reason"].as_str(), reason, "{did}: {response}");
        let refusal = (did != "nothing" && state == "unknown").then_some("helper_refused");
        assert_eq!(response["cancel_error"].as_str(), refusal, "{did}");
        let outcome = failed_apply_line(&gw, &id);
        assert_eq!(outcome["state"], state, "{did}");
        let outputs = &outcome["outputs"];
        assert_eq!(outputs["apply"]["error"], "executor_no_response", "{did}");
        assert_eq!(outputs["nonce"], nonce, "{did}");
        assert_eq!(outputs["reason"].as_str(), reason, "{did}");
        let pending = listed.map(|listed| if listed { json!([id]) } else { json!([]) });
        assert_eq!(outputs["pending"], json!(pending), "{did}");
        if state == "failed" {
            plan_id(&mut client);
        } else {
            refused(&client.send(PLAN), "target_busy");
        }
        evidence::verify_chain(&gw.record).unwrap();
    }
}

#[test]
fn a_reload_after_the_apply_does_not_reverse_the_fix() {
    let (gw, server) = fix_gateway(NO_GROUP, &primary_group(), "enabled");
    let reloading = Arc::clone(&server);
    // The apply makes the target reset its next connections, as an sshd that reloads can do.
    let answer: Answer = Box::new(move |request| {
        if request["op"] == "apply" {
            reloading.reset_next(2);
        }
        ok_answer(request)
    });
    let executor = FakeExecutor::start(&gw, answer);
    let mut client = gw.connect();
    let id = plan_id(&mut client);
    let response = approve(&mut client, &id);
    assert_eq!(response["ok"], true, "{response}");
    assert_eq!(response["state"], "applied", "{response}");
    assert_eq!(response["health"][0]["passed"], true, "{response}");
    let detail = response["health"][0]["detail"].as_str().unwrap();
    assert!(
        detail.ends_with(", after 3 attempts to connect"),
        "{response}"
    );
    assert_eq!(executor.ops(), ["apply", "confirm"]);
}

#[test]
fn health_checks_pass_then_the_fix_reverses() {
    let (gw, server) = fix_gateway(NO_GROUP, &primary_group(), "enabled");
    let executor = FakeExecutor::ok(&gw);
    let mut client = gw.connect();
    let id = plan_id(&mut client);
    let (connections, commands) = (server.connections(), server.commands().len());
    let response = approve(&mut client, &id);
    assert_eq!(response["ok"], true, "{response}");
    assert_eq!(response["state"], "applied", "{response}");
    assert_eq!(response["health"][0]["passed"], true);
    assert_eq!(response["health"][0]["item"], Value::Null);
    // The plan has no check that compares the target with its state before the step, so the
    // approval makes the one connection of `ssh_reconnect` and reads nothing else.
    assert_eq!(server.connections(), connections + 1);
    assert_eq!(server.commands()[commands..], ["inspect helper_checksum"]);
    assert!(gw.records()[1]["outputs"].get("before").is_none());
    assert_eq!(executor.ops(), ["apply", "confirm"]);
    assert_eq!(executor.requests()[0]["guard_delay"], 30);
    refused(&approve(&mut client, &id), "plan_not_pending");

    let response = client.send(&reverse(&id));
    assert_eq!(response["ok"], true, "{response}");
    assert_eq!(response["state"], "reversed", "{response}");
    assert!(response.get("health").is_none());
    assert_eq!(executor.ops(), ["apply", "confirm", "reverse"]);
    refused(&client.send(&reverse(&id)), "plan_not_applied");
    assert_eq!(
        shape(&gw, 1),
        [
            line("approval", "fix_approve", None),
            line("intent", "apply", None),
            line("outcome", "apply", Some("applied")),
            line("refusal", "fix_approve", None),
            line("intent", "reverse", None),
            line("outcome", "reverse", Some("reversed")),
            line("refusal", "fix_reverse", None),
        ]
    );
    // The target is free again.
    plan_id(&mut client);
}

#[test]
fn a_plan_expires() {
    let (gw, _server) = fix_gateway(NO_GROUP, &primary_group(), "enabled");
    let executor = FakeExecutor::ok(&gw);
    fs::write(gw.dir.path("config.toml"), config(&gw.dir, 30, 1)).unwrap();
    let mut client = gw.connect();
    let id = plan_id(&mut client);
    thread::sleep(Duration::from_secs(2));
    refused(&approve(&mut client, &id), "plan_expired");
    assert!(executor.requests().is_empty());
    plan_id(&mut client);
}

#[test]
fn the_check_deadline_of_the_configuration_has_a_range() {
    let (gw, _server) = fix_gateway(NO_GROUP, &primary_group(), "enabled");
    let _executor = FakeExecutor::ok(&gw);
    let mut client = gw.connect();
    for seconds in [59, 3601] {
        let text = format!(
            "{}check_deadline_seconds = {seconds}\n",
            config(&gw.dir, 30, 1)
        );
        fs::write(gw.dir.path("config.toml"), text).unwrap();
        refused(&client.send(PLAN), "config_invalid");
        let lines = gw.records();
        let detail = lines.last().unwrap()["outputs"]["detail"].as_str().unwrap();
        assert!(detail.contains("check_deadline_seconds"), "{detail}");
    }
    for seconds in [60, 3600] {
        let text = format!(
            "{}check_deadline_seconds = {seconds}\n",
            config(&gw.dir, 30, 1)
        );
        fs::write(gw.dir.path("config.toml"), text).unwrap();
        plan_id(&mut client);
        // The plan expires, so the next plan of web-1 is not refused with target_busy.
        thread::sleep(Duration::from_secs(2));
    }
}

#[test]
fn the_check_deadline_defaults_to_900_seconds() {
    let settings = gateway::config::parse_settings(&config(&TempDir::new(), 30, 3600)).unwrap();
    assert_eq!(settings.check_deadline, 900);
}

#[test]
fn fix_plan_without_a_finding() {
    let (gw, _server) = fix_gateway(NO_GROUP, &primary_group(), "disabled");
    let mut client = gw.connect();
    for _ in 0..2 {
        let response = client.send(PLAN);
        assert_eq!(response["ok"], false, "{response}");
        assert_eq!(response["error"], "not_a_finding", "{response}");
        assert_eq!(response["lines"][0]["state"], "clean");
    }
    let lines = gw.records();
    assert_eq!(lines.len(), 2);
    for line in &lines {
        assert_eq!(line["kind"], "check");
        assert_eq!(line["action"], "fix_plan");
        assert_eq!(line["corr"], Value::Null);
        assert!(line["outputs"].get("plan").is_none());
    }
}

#[test]
fn fix_plan_refusals() {
    let (gw, server) = fix_gateway(NO_GROUP, &primary_group(), "enabled");
    let mut client = gw.connect();
    let cases = [
        (
            r#"{"op":"fix_plan","target":"web-2","check":"ssh-password-login"}"#,
            "not_in_scope",
        ),
        (
            r#"{"op":"fix_plan","target":"web-1","check":"no-such-check"}"#,
            "unknown_check",
        ),
        (
            r#"{"op":"fix_plan","target":"web-1","check":"default-account-unlocked","argument":"root"}"#,
            "argument_not_in_file",
        ),
        // A human-only file checks its argument before any connection too.
        (
            r#"{"op":"fix_plan","target":"web-1","check":"package-below-fixed","argument":"openssl"}"#,
            "argument_not_in_file",
        ),
        (
            r#"{"op":"fix_plan","target":"web-1","check":"package-below-fixed"}"#,
            "argument_not_in_file",
        ),
        (
            r#"{"op":"fix_approve","plan_id":"p0","signature":"x"}"#,
            "unknown_plan",
        ),
        (r#"{"op":"fix_reverse","plan_id":"p0"}"#, "unknown_plan"),
    ];
    for (request, reason) in cases {
        refused(&client.send(request), reason);
    }
    fs::write(gw.dir.path("config.toml"), config(&gw.dir, 29, 60)).unwrap();
    refused(&client.send(PLAN), "config_invalid");
    let lines = gw.records();
    assert_eq!(lines[5]["corr"], "p0");
    assert!(lines[7]["outputs"]["detail"].is_string());
    assert_eq!(server.connections(), 0);
}

const ADVICE: &str =
    r#"{"op":"fix_plan","target":"web-1","check":"package-below-fixed","argument":"libde265-0"}"#;

#[test]
fn fix_plan_of_a_human_only_finding() {
    let (gw, server) = fix_gateway(NO_GROUP, &primary_group(), "enabled");
    server.set_reply(
        "inspect package_version libde265-0",
        Reply::value("1.0.11-1"),
    );
    let mut client = gw.connect();
    let response = client.send(ADVICE);
    let fingerprint = refused(&response, "not_reversible");
    let library = checks::Library::built_in().unwrap();
    let advice = library.check("package-below-fixed").unwrap().advice();
    let detail = format!("libde265-0 1.0.11-1: {advice}");
    assert_eq!(response["detail"], detail.as_str(), "{response}");
    let entries = response["lines"].as_array().unwrap();
    assert_eq!(entries.len(), 1, "{response}");
    assert_eq!(entries[0]["target"], "web-1");
    assert_eq!(entries[0]["check"], "package-below-fixed");
    assert_eq!(entries[0]["state"], "finding");
    assert_eq!(entries[0]["results"][0]["value"], "1.0.11-1");
    assert_eq!(
        entries[0]["items"],
        json!([{"key": "libde265-0", "fields": ["1.0.11-1"]}])
    );
    assert_ne!(entries[0]["fingerprint"], fingerprint.as_str());
    assert_eq!(
        server.commands(),
        [
            "inspect helper_checksum",
            "inspect os_release",
            "inspect package_version libde265-0",
        ]
    );
    let lines = gw.records();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["kind"], "check");
    assert_eq!(lines[0]["action"], "fix_plan");
    assert_eq!(lines[0]["state"], "finding");
    assert_eq!(lines[0]["corr"], Value::Null);
    assert!(lines[0]["outputs"].get("plan").is_none());
    assert_eq!(lines[1]["kind"], "refusal");
    assert_eq!(lines[1]["action"], "fix_plan");
    assert_eq!(lines[1]["target"], "web-1");
    assert_eq!(lines[1]["corr"], Value::Null);
    assert_eq!(
        lines[1]["outputs"],
        json!({ "reason": "not_reversible", "detail": detail })
    );

    // No plan and no reservation: a reversible plan of the same target is not target_busy.
    plan_id(&mut client);

    // At the fixed version, the package is not a finding.
    server.set_reply(
        "inspect package_version libde265-0",
        Reply::value("1.1.3-0+deb13u1"),
    );
    let response = client.send(ADVICE);
    refused(&response, "not_a_finding");
    assert!(response.get("detail").is_none(), "{response}");
    assert_eq!(response["lines"][0]["check"], "package-below-fixed");
    assert_eq!(response["lines"][0]["state"], "clean");
}

/// The `fix_plan` request of a check of `web-1` with this argument.
fn plan_of(check: &str, argument: Option<&str>) -> String {
    let mut request = json!({ "op": "fix_plan", "target": "web-1", "check": check });
    if let Some(argument) = argument {
        request["argument"] = json!(argument);
    }
    request.to_string()
}

/// A finding of each fix step of `sudo` gives the advice and no plan: the helper performs none yet.
#[test]
fn fix_plan_of_the_sudo_checks_is_not_available_yet() {
    let (gw, server) = fix_gateway(NO_GROUP, &primary_group(), "enabled");
    let mut client = gw.connect();
    let library = checks::Library::built_in().unwrap();
    for (check, argument, read, value, item) in [
        (
            "sudo-timestamp-timeout",
            Some("timestamp_timeout"),
            "sudo_defaults",
            "timestamp_timeout -1 all",
            "timestamp_timeout timestamp_timeout -1 all",
        ),
        (
            "sudoers-perms",
            Some("sudoers"),
            "file_meta sudoers",
            "file 0644 root root",
            "sudoers file 0644 root root",
        ),
        (
            "sudoers-dropin-perms",
            Some("/etc/sudoers.d/a"),
            "glob_meta sudoers_d",
            "/etc/sudoers.d/a file 0644 root root",
            "/etc/sudoers.d/a /etc/sudoers.d/a file 0644 root root",
        ),
    ] {
        server.set_reply(&format!("inspect {read}"), Reply::value(value));
        let response = client.send(&plan_of(check, argument));
        refused(&response, "fix_not_yet_available");
        let advice = library.check(check).unwrap().advice();
        assert_eq!(response["detail"], format!("{item}: {advice}"), "{check}");
        assert!(response.get("plan").is_none(), "{response}");
        assert_eq!(response["lines"][0]["state"], "finding", "{response}");
    }
}

/// A finding whose step type the helper does not perform yet gives the advice and no plan.
#[test]
fn fix_plan_of_a_fix_that_is_not_available_yet() {
    let (gw, server) = fix_gateway(NO_GROUP, &primary_group(), "enabled");
    server.set_reply("inspect sshd_option permitrootlogin", Reply::value("yes"));
    let mut client = gw.connect();
    let request = plan_of("ssh-root-login-off", Some("permitrootlogin"));
    let library = checks::Library::built_in().unwrap();
    let advice = library.check("ssh-root-login-off").unwrap().advice();
    let detail = format!("permitrootlogin yes: {advice}");
    // No reservation is left: the second request is not target_busy.
    for _ in 0..2 {
        let from = gw.records().len();
        let response = client.send(&request);
        refused(&response, "fix_not_yet_available");
        assert_eq!(response["detail"], detail.as_str(), "{response}");
        assert!(response.get("plan").is_none(), "{response}");
        assert_eq!(response["lines"][0]["check"], "ssh-root-login-off");
        assert_eq!(response["lines"][0]["state"], "finding");
        let lines = gw.records()[from..].to_vec();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["kind"], "check");
        assert_eq!(lines[0]["corr"], Value::Null);
        assert!(lines[0]["outputs"].get("plan").is_none());
        assert_eq!(lines[1]["kind"], "refusal");
        assert_eq!(lines[1]["corr"], Value::Null);
        assert_eq!(
            lines[1]["outputs"],
            json!({ "reason": "fix_not_yet_available", "detail": detail })
        );
    }
    assert_eq!(
        server.commands()[..3],
        [
            "inspect helper_checksum",
            "inspect os_release",
            "inspect sshd_option permitrootlogin",
        ]
    );

    // An argument that is not a read of the check is refused before any connection.
    let connections = server.connections();
    for argument in [None, Some("usepam")] {
        refused(
            &client.send(&plan_of("ssh-root-login-off", argument)),
            "argument_not_in_file",
        );
    }
    assert_eq!(server.connections(), connections);

    // A failed read and a fixed setting are not a finding.
    let cannot = Reply {
        exit: 1,
        stdout: String::new(),
        stderr: "sshd -T failed\n".into(),
    };
    for (reply, state) in [(cannot, "check_failed"), (Reply::value("no"), "clean")] {
        server.set_reply("inspect sshd_option permitrootlogin", reply);
        let response = client.send(&request);
        refused(&response, "not_a_finding");
        assert!(response.get("detail").is_none(), "{response}");
        assert_eq!(response["lines"][0]["state"], state);
    }

    // A plan of another check of the target is not target_busy.
    plan_id(&mut client);
}

/// The same for a service: the unit is the argument, and a unit that runs and starts at boot is one
/// item.
#[test]
fn fix_plan_of_a_service_is_not_available_yet() {
    let (gw, server) = fix_gateway(NO_GROUP, &primary_group(), "disabled");
    server.set_reply(
        "inspect unit avahi-daemon.service",
        Reply::value("enabled active"),
    );
    let mut client = gw.connect();
    let response = client.send(&plan_of("service-avahi-off", Some("avahi-daemon.service")));
    refused(&response, "fix_not_yet_available");
    let library = checks::Library::built_in().unwrap();
    let advice = library.check("service-avahi-off").unwrap().advice();
    let detail = format!("avahi-daemon.service enabled active: {advice}");
    assert_eq!(response["detail"], detail.as_str(), "{response}");
    assert!(response.get("plan").is_none(), "{response}");
    assert_eq!(
        response["lines"][0]["items"],
        json!([{"key": "avahi-daemon.service", "fields": ["enabled", "active"]}])
    );
    assert_eq!(gw.records().last().unwrap()["kind"], "refusal");
    // The socket is a read of the check too, and it is clean here.
    let request = plan_of("service-avahi-off", Some("avahi-daemon.socket"));
    refused(&client.send(&request), "not_a_finding");
}

/// Each keyword that a `Match` block sets is an item of its own, and the keyword is the argument.
#[test]
fn fix_plan_of_a_match_override_takes_the_keyword() {
    let (gw, server) = fix_gateway(NO_GROUP, &primary_group(), "disabled");
    server.set_reply(
        "inspect sshd_match_keywords",
        Reply::value("permitrootlogin\nx11forwarding"),
    );
    let mut client = gw.connect();
    // No keyword, and a word that is no keyword: refused before any connection.
    for argument in [
        None,
        Some("sshd_match_keywords"),
        Some("permitrootlogin\nx11forwarding"),
    ] {
        refused(
            &client.send(&plan_of("ssh-match-overrides", argument)),
            "argument_not_in_file",
        );
    }
    assert_eq!(server.connections(), 0);

    let library = checks::Library::built_in().unwrap();
    let advice = library.check("ssh-match-overrides").unwrap().advice();
    for keyword in ["permitrootlogin", "x11forwarding"] {
        let response = client.send(&plan_of("ssh-match-overrides", Some(keyword)));
        refused(&response, "not_reversible");
        assert_eq!(
            response["detail"],
            format!("{keyword} {keyword}: {advice}").as_str(),
            "{response}"
        );
        assert_eq!(
            response["lines"][0]["items"],
            json!([
                {"key": "permitrootlogin", "fields": ["permitrootlogin"]},
                {"key": "x11forwarding", "fields": ["x11forwarding"]},
            ])
        );
    }

    // A keyword that no Match block sets, and one that a person took out of the block.
    let response = client.send(&plan_of("ssh-match-overrides", Some("usepam")));
    refused(&response, "not_a_finding");
    assert_eq!(response["lines"][0]["state"], "finding");
    server.set_reply("inspect sshd_match_keywords", Reply::value("none"));
    let response = client.send(&plan_of("ssh-match-overrides", Some("permitrootlogin")));
    refused(&response, "not_a_finding");
    assert_eq!(response["lines"][0]["state"], "clean");
}

/// A reversible check whose step the helper does not perform yet gets the advice and no plan.
#[test]
fn fix_plan_of_a_step_that_is_not_performed_yet() {
    let (gw, server) = fix_gateway(NO_GROUP, &primary_group(), "enabled");
    server.set_reply("inspect firewall_input", Reply::value("none accept no no"));
    let mut client = gw.connect();
    let request =
        r#"{"op":"fix_plan","target":"web-1","check":"firewall-default-drop","argument":"none"}"#;
    let library = checks::Library::built_in().unwrap();
    let advice = library.check("firewall-default-drop").unwrap().advice();
    let detail = format!("none none accept no no: {advice}");
    // Asked twice: the same answer and new lines, and never target_busy.
    for i in 0..2 {
        let response = client.send(request);
        refused(&response, "fix_not_yet_available");
        assert_eq!(response["detail"], detail.as_str(), "{response}");
        assert!(response.get("plan").is_none(), "{response}");
        let entries = response["lines"].as_array().unwrap();
        assert_eq!(entries.len(), 1, "{response}");
        assert_eq!(entries[0]["check"], "firewall-default-drop");
        assert_eq!(entries[0]["state"], "finding");
        assert_eq!(
            entries[0]["items"],
            json!([{"key": "none", "fields": ["none", "accept", "no", "no"]}])
        );
        let lines = gw.records()[i * 2..].to_vec();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["kind"], "check");
        assert_eq!(lines[0]["corr"], Value::Null);
        assert!(lines[0]["outputs"].get("plan").is_none());
        assert_eq!(lines[1]["kind"], "refusal");
        assert_eq!(lines[1]["target"], "web-1");
        assert_eq!(
            lines[1]["outputs"],
            json!({ "reason": "fix_not_yet_available", "detail": detail })
        );
    }
    // No reservation: a plan of the same target is not target_busy, and a plan that waits does not
    // stop the advice.
    plan_id(&mut client);
    refused(&client.send(request), "fix_not_yet_available");

    server.set_reply(
        "inspect firewall_input",
        Reply::value("nftables drop yes no"),
    );
    let response = client.send(request);
    refused(&response, "not_a_finding");
    assert!(response.get("detail").is_none(), "{response}");
    assert_eq!(response["lines"][0]["state"], "clean");

    // The key is the argument, so a request without it makes no connection.
    let connections = server.connections();
    let request = r#"{"op":"fix_plan","target":"web-1","check":"firewall-default-drop"}"#;
    refused(&client.send(request), "argument_not_in_file");
    assert_eq!(server.connections(), connections);
}

/// A human-only check of sockets: the advice names each item with the key of the argument.
#[test]
fn fix_plan_of_listening_sockets() {
    let (gw, server) = fix_gateway(NO_GROUP, &primary_group(), "disabled");
    let library = checks::Library::built_in().unwrap();
    let advice = library
        .check("firewall-unexpected-listener")
        .unwrap()
        .advice();
    let mut client = gw.connect();
    let request = r#"{"op":"fix_plan","target":"web-1","check":"firewall-unexpected-listener","argument":"tcp/8081"}"#;
    server.set_reply(
        "inspect listening_ports",
        Reply::value("tcp 8081 non-local a.service no\ntcp 8081 non-local b.service no\nudp 53 non-local - no"),
    );
    let response = client.send(request);
    refused(&response, "not_reversible");
    assert_eq!(
        response["detail"],
        format!(
            "tcp/8081 tcp 8081 non-local a.service no; tcp/8081 tcp 8081 non-local b.service no: {advice}"
        )
    );
    // One read for the two comparisons.
    assert_eq!(
        server.commands(),
        [
            "inspect helper_checksum",
            "inspect os_release",
            "inspect listening_ports"
        ]
    );

    let ports: Vec<String> = (1..=23)
        .map(|unit| format!("tcp 8081 non-local a{unit:02}.service no"))
        .collect();
    server.set_reply("inspect listening_ports", Reply::value(&ports.join("\n")));
    let response = client.send(request);
    refused(&response, "not_reversible");
    let detail = response["detail"].as_str().unwrap();
    assert!(detail.contains("tcp/8081 tcp 8081 non-local a20.service no; and 3 more: "));
    assert!(!detail.contains("a21.service"), "{detail}");
    assert_eq!(response["lines"][0]["items"].as_array().unwrap().len(), 23);

    // No item can have a key that is not a protocol and a port, so no connection is made.
    let connections = server.connections();
    refused(
        &client.send(
            r#"{"op":"fix_plan","target":"web-1","check":"firewall-unexpected-listener","argument":"tcp"}"#,
        ),
        "argument_not_in_file",
    );
    assert_eq!(server.connections(), connections);
}

// --- signed approvals and plan_show -------------------------------------------------------------

#[test]
fn a_signed_approval_sends_the_block_and_the_signature() {
    let (gw, server) = fix_gateway(NO_GROUP, &primary_group(), "enabled");
    let executor = FakeExecutor::ok(&gw);
    let mut client = gw.connect();
    let id = plan_id(&mut client);
    let block = block_of(&mut client, &id);
    let signature = signing::sign(block.as_bytes(), APPROVER);
    let response = client.send(&signed(&id, &signature));
    assert_eq!(response["state"], "applied", "{response}");
    // The next approver must not get a card for it.
    let shown = client.send(&json!({ "op": "plan_show", "plan_id": id }).to_string());
    assert_eq!(shown["state"], "applied", "{shown}");
    assert_eq!(executor.ops(), ["apply", "confirm"]);
    let apply = &executor.requests()[0];
    assert_eq!(apply["block"], block.as_str());
    assert_eq!(apply["signature"], signature.as_str());
    assert_eq!(apply["step"], "ssh_disable_password_login");
    assert_eq!(apply["guard_delay"], 30);
    // The confirm carries neither.
    assert!(executor.requests()[1].get("block").is_none());
    assert!(executor.requests()[1].get("signature").is_none());
    let lines = gw.records();
    let approval = &lines[1];
    assert_eq!(approval["kind"], "approval");
    assert_eq!(approval["corr"], id.as_str());
    let outputs = &approval["outputs"];
    assert_eq!(outputs["key_id"], "test-approver");
    assert_eq!(outputs["key_fingerprint"], signing::fingerprint(APPROVER));
    assert_eq!(
        outputs["block_sha256"],
        signing::sha256_hex(block.as_bytes())
    );
    assert_eq!(outputs["block"], block.as_str());
    assert_eq!(outputs["signature"], signature.as_str());
    assert_eq!(lines[2]["kind"], "intent");
    assert_eq!(lines[2]["outputs"]["block"], block.as_str());
    assert!(lines[2]["outputs"].get("signature").is_none());
    assert_eq!(
        evidence::verify_chain(&gw.record).unwrap(),
        response["fingerprint"]
    );
    assert_eq!(
        server.commands()[..3],
        [
            "inspect helper_checksum",
            "inspect os_release",
            "inspect ssh_password_login"
        ]
    );
}

/// Asserts that the last record line is the refusal of `fix_approve` with this reason, on
/// `web-1` with the plan id as `corr`.
fn approve_refused(gw: &Gateway, response: &Value, id: &str, reason: &str) {
    let fingerprint = refused(response, reason);
    let lines = gw.records();
    let last = lines.last().unwrap();
    assert_eq!(last["kind"], "refusal", "{reason}");
    assert_eq!(last["action"], "fix_approve", "{reason}");
    assert_eq!(last["target"], "web-1", "{reason}");
    assert_eq!(last["corr"], id, "{reason}");
    assert_eq!(last["outputs"]["reason"], reason);
    assert_eq!(evidence::verify_chain(&gw.record).unwrap(), fingerprint);
}

#[test]
fn each_refused_signature_sends_nothing() {
    let (gw, server) = fix_gateway(NO_GROUP, &primary_group(), "enabled");
    let executor = FakeExecutor::ok(&gw);
    let mut client = gw.connect();
    let id = plan_id(&mut client);
    let block = block_of(&mut client, &id);
    let good = signing::sign(block.as_bytes(), APPROVER);
    let approvers = gw.dir.path("approvers");
    let revoked = gw.dir.path("approvers-revoked");
    let enrolled = fs::read_to_string(&approvers).unwrap();
    let commands = server.commands().len();

    // No signature, and an empty one.
    let missing = json!({ "op": "fix_approve", "plan_id": id }).to_string();
    approve_refused(&gw, &client.send(&missing), &id, "signature_missing");
    approve_refused(
        &gw,
        &client.send(&signed(&id, "")),
        &id,
        "signature_missing",
    );
    // A key that the approvers file does not hold.
    let other = signing::sign(block.as_bytes(), APPROVER + 1);
    approve_refused(&gw, &client.send(&signed(&id, &other)), &id, "key_unknown");
    // A signature over an altered block, and one in another namespace.
    let altered = block.replacen("guard 30", "guard 31", 1);
    assert_ne!(altered, block);
    let over_altered = signing::sign(altered.as_bytes(), APPROVER);
    approve_refused(
        &gw,
        &client.send(&signed(&id, &over_altered)),
        &id,
        "signature_invalid",
    );
    let file_namespace = signing::sign_in(block.as_bytes(), APPROVER, "file");
    approve_refused(
        &gw,
        &client.send(&signed(&id, &file_namespace)),
        &id,
        "signature_invalid",
    );
    // A revoked key.
    fs::write(&revoked, format!("{}\n", signing::fingerprint(APPROVER))).unwrap();
    approve_refused(&gw, &client.send(&signed(&id, &good)), &id, "key_revoked");
    fs::write(&revoked, "").unwrap();
    // A key of another user.
    let theirs = signing::approvers_line("test-approver", "someone-else", APPROVER);
    fs::write(&approvers, theirs).unwrap();
    approve_refused(&gw, &client.send(&signed(&id, &good)), &id, "key_not_yours");
    // An approvers file of another form, and a missing revoked file.
    fs::write(&approvers, "test-approver\n").unwrap();
    approve_refused(
        &gw,
        &client.send(&signed(&id, &good)),
        &id,
        "approvers_file_invalid",
    );
    let detail = gw.records().last().unwrap()["outputs"]["detail"].clone();
    assert!(detail.as_str().unwrap().contains("approvers"), "{detail}");
    fs::write(&approvers, &enrolled).unwrap();
    fs::remove_file(&revoked).unwrap();
    approve_refused(
        &gw,
        &client.send(&signed(&id, &good)),
        &id,
        "approvers_file_invalid",
    );
    fs::write(&revoked, "").unwrap();

    // Nothing reached the executor or the target, and the plan is still pending.
    assert!(executor.requests().is_empty());
    assert_eq!(server.commands().len(), commands);
    let response = client.send(&signed(&id, &good));
    assert_eq!(response["state"], "applied", "{response}");
    assert_eq!(executor.ops(), ["apply", "confirm"]);
}

#[test]
fn the_refusals_of_fix_approve_come_in_order() {
    let (gw, _server) = fix_gateway(NO_GROUP, &primary_group(), "enabled");
    let executor = FakeExecutor::ok(&gw);
    let mut client = gw.connect();
    let id = plan_id(&mut client);
    let block = block_of(&mut client, &id);
    let good = signing::sign(block.as_bytes(), APPROVER);
    let approvers = gw.dir.path("approvers");
    let revoked = gw.dir.path("approvers-revoked");
    let enrolled = fs::read_to_string(&approvers).unwrap();

    // With a broken approvers file: a missing signature comes first, then an unknown plan,
    // whose refusal line has no target.
    fs::write(&approvers, "broken\n").unwrap();
    let missing = json!({ "op": "fix_approve", "plan_id": id }).to_string();
    approve_refused(&gw, &client.send(&missing), &id, "signature_missing");
    let unknown = client.send(&signed("p0", &good));
    refused(&unknown, "unknown_plan");
    let last = gw.records().last().unwrap().clone();
    assert_eq!(last["target"], Value::Null);
    assert_eq!(last["corr"], "p0");
    approve_refused(
        &gw,
        &client.send(&signed(&id, &good)),
        &id,
        "approvers_file_invalid",
    );
    fs::write(&approvers, &enrolled).unwrap();

    // A revoked key: a bad signature or an unknown key is refused as such, so a forged
    // signature never shows whether a key is revoked.
    fs::write(&revoked, format!("{}\n", signing::fingerprint(APPROVER))).unwrap();
    let altered = signing::sign(b"another block\n", APPROVER);
    approve_refused(
        &gw,
        &client.send(&signed(&id, &altered)),
        &id,
        "signature_invalid",
    );
    // Revocation comes before ownership.
    let theirs = signing::approvers_line("test-approver", "someone-else", APPROVER);
    fs::write(&approvers, theirs).unwrap();
    approve_refused(&gw, &client.send(&signed(&id, &good)), &id, "key_revoked");
    assert!(executor.requests().is_empty());
}

#[test]
fn plan_show_gives_the_block_and_the_card() {
    for operator in [true, false] {
        let (operators, approvers) = if operator {
            (primary_group(), NO_GROUP.to_string())
        } else {
            (NO_GROUP.to_string(), primary_group())
        };
        let (gw, _server) = fix_gateway(&operators, &approvers, "enabled");
        let mut client = gw.connect();
        let planned = client.send(PLAN);
        let id = planned["plan"]["plan_id"].as_str().unwrap().to_string();
        let lines = gw.records().len();
        // The clock leaves the second of the plan, so the time of a request would be another one.
        let found_at = planned["found_at"].as_str().unwrap();
        let found = parse_utc(found_at).unwrap();
        while SystemTime::now() < UNIX_EPOCH + Duration::from_secs(found + 1) {
            thread::sleep(Duration::from_millis(10));
        }
        let shown = client.send(&json!({ "op": "plan_show", "plan_id": id }).to_string());
        assert_eq!(shown["found_at"], found_at);
        assert_eq!(shown["ok"], true, "{shown}");
        assert_eq!(shown["plan_id"], id.as_str());
        assert_eq!(shown["target"], "web-1");
        assert_eq!(shown["state"], "pending");
        let block = shown["block"].as_str().unwrap();
        assert_eq!(shown["block_sha256"], signing::sha256_hex(block.as_bytes()));
        let parsed = PlanBlock::parse(block.as_bytes()).unwrap();
        assert_eq!(parsed.plan_id, id);
        assert_eq!(shown["not_after"], format_utc(parsed.not_after).unwrap());
        assert_eq!(
            shown["card"],
            json!({
                "check": "ssh-password-login",
                "step": "ssh_disable_password_login",
                "words": [],
                "health": ["ssh_reconnect"],
                "worst_effect": StepType::SshDisablePasswordLogin.worst_effect(&[]),
            })
        );
        // It is the block of the fix_plan answer, and asking again gives the same block.
        assert_eq!(gw.records()[0]["outputs"]["plan"]["block"], block);
        // The record keeps its form.
        let recorded = gw.records()[0]["outputs"]["plan"].to_string();
        assert!(!recorded.contains("found"), "{recorded}");
        assert_eq!(block_of(&mut client, &id), block);
        // An unknown plan, and a request without a plan id.
        let unknown = client.send(r#"{"op":"plan_show","plan_id":"p0"}"#);
        assert_eq!(unknown, json!({ "ok": false, "error": "unknown_plan" }));
        // plan_show writes no record line.
        assert_eq!(gw.records().len(), lines);
        refused(&client.send(r#"{"op":"plan_show"}"#), "malformed_request");
        assert_eq!(gw.records().len(), lines + 1);
    }
}

// --- stop, resume and recovery ---------------------------------------------------------------

const STOP: &str = r#"{"op":"stop"}"#;
const RESUME: &str = r#"{"op":"resume"}"#;

/// Asserts the response of `stop` or `resume`.
fn controlled(response: &Value, stopped: bool) {
    assert_eq!(response["ok"], true, "{response}");
    assert_eq!(response["stopped"], stopped, "{response}");
    assert!(response["fingerprint"].is_string(), "{response}");
}

#[test]
fn stop_then_resume() {
    let (mut gw, _server) = fix_gateway(&primary_group(), NO_GROUP, "enabled");
    let mut client = gw.connect();
    controlled(&client.send(STOP), true);
    refused(&client.send(PLAN), "stopped");
    let lines = gw.records();
    let stop = &lines[0];
    assert_eq!(stop["kind"], "control");
    assert_eq!(stop["action"], "stop");
    assert_eq!(stop["target"], Value::Null);
    assert_eq!(stop["corr"], Value::Null);
    assert_eq!(stop["state"], Value::Null);
    assert_eq!(stop["inputs"]["caller"]["role"], "operator");
    assert_eq!(stop["inputs"]["request"], json!({ "op": "stop" }));
    assert_eq!(
        stop["outputs"],
        json!({ "stopped": true, "was_stopped": false })
    );
    assert_eq!(lines[1]["kind"], "refusal");
    assert_eq!(lines[1]["action"], "fix_plan");
    assert_eq!(lines[1]["outputs"]["reason"], "stopped");
    drop(client);

    // A restart on the same record is still stopped. The caller is now an approver.
    gw.restart(NO_GROUP, &primary_group());
    let executor = FakeExecutor::ok(&gw);
    let mut client = gw.connect();
    refused(&client.send(PLAN), "stopped");
    controlled(&client.send(RESUME), false);
    let id = plan_id(&mut client);
    // A stop refuses the approval and leaves the plan pending.
    controlled(&client.send(STOP), true);
    refused(&approve(&mut client, &id), "stopped");
    controlled(&client.send(RESUME), false);
    let response = approve(&mut client, &id);
    assert_eq!(response["state"], "applied", "{response}");
    assert_eq!(executor.ops(), ["apply", "confirm"]);
    assert_eq!(
        shape(&gw, 0),
        [
            line("control", "stop", None),
            line("refusal", "fix_plan", None),
            line("refusal", "fix_plan", None),
            line("control", "resume", None),
            line("check", "fix_plan", Some("finding")),
            line("control", "stop", None),
            line("refusal", "fix_approve", None),
            line("control", "resume", None),
            line("approval", "fix_approve", None),
            line("intent", "apply", None),
            line("outcome", "apply", Some("applied")),
        ]
    );
    let lines = gw.records();
    assert_eq!(
        lines[3]["outputs"],
        json!({ "stopped": false, "was_stopped": true })
    );
    assert_eq!(lines[3]["inputs"]["caller"]["role"], "approver");
    assert_eq!(lines[6]["corr"], id.as_str());
    assert_eq!(
        evidence::verify_chain(&gw.record).unwrap(),
        response["fingerprint"]
    );
}

#[test]
fn resume_by_an_operator_is_refused() {
    let (gw, _server) = fix_gateway(&primary_group(), NO_GROUP, "enabled");
    let mut client = gw.connect();
    controlled(&client.send(STOP), true);
    refused(&client.send(RESUME), "not_allowed");
    refused(&client.send(PLAN), "stopped");
    assert_eq!(
        shape(&gw, 0),
        [
            line("control", "stop", None),
            line("refusal", "resume", None),
            line("refusal", "fix_plan", None),
        ]
    );
    let lines = gw.records();
    assert_eq!(lines[1]["inputs"]["caller"]["role"], "operator");
    assert_eq!(lines[1]["outputs"]["reason"], "not_allowed");
}

/// The plan of password login on `web-1`, as the intent line of `fix_approve` holds it.
fn plan_json(id: &str) -> Value {
    json!({
        "plan_id": id,
        "check": "ssh-password-login",
        "argument": null,
        "step": "ssh_disable_password_login",
        "params": [],
        "reachability_affecting": true,
        "guard_delay": 30,
        "health": [{ "health": "ssh_reconnect", "argument": null }],
        "expires": "2026-12-18T10:00:00Z",
    })
}

/// Writes the `approval` and the apply `intent` of the plan `id` on `web-1` into the record
/// of the folder, with no outcome, as a gateway that stopped during the apply leaves them.
fn interrupted_record(dir: &TempDir, id: &str) {
    interrupted_record_of(dir, "web-1", id, plan_json(id), plan_json(id));
}

/// The same with these `outputs` of the approval and of the intent.
fn interrupted_record_of(dir: &TempDir, target: &str, id: &str, approval: Value, intent: Value) {
    let record = dir.path("record");
    fs::create_dir_all(&record).unwrap();
    let mut writer = evidence::Writer::open(&record, 16 * 1024 * 1024).unwrap();
    for (kind, action, outputs) in [
        (evidence::Kind::Approval, "fix_approve", approval),
        (evidence::Kind::Intent, "apply", intent),
    ] {
        let event = evidence::Event {
            version: evidence::VERSION,
            installation: "test-install".into(),
            time: "2026-12-18T09:00:00Z".into(),
            corr: Some(id.into()),
            kind,
            component: Some("gateway".into()),
            target: Some(target.into()),
            action: Some(action.into()),
            inputs: json!({}),
            outputs,
            state: None,
        };
        writer.append(&event).unwrap();
    }
}

#[test]
fn an_unfinished_action_is_found_at_start() {
    let id = "p00112233aabbccdd";
    // `pending` on the target, or `None` for a target that is not reachable.
    for (pending, state) in [
        (Some(id), "unknown"),
        (Some("none"), "failed"),
        (None, "unknown"),
    ] {
        let key = random_key();
        let server = check_server(
            &key,
            Reply::value("enabled"),
            "absent",
            "not-listening",
            "1.1.3-0+deb13u1",
        );
        let closed = ClosedPort::new();
        let scope = match pending {
            Some(value) => {
                server.set_reply("inspect pending", Reply::value(value));
                server.target("web-1", &server.host_key)
            }
            None => target_table("web-1", closed.port(), &server.host_key),
        };
        let dir = prepare(Some(&scope), Some(&key));
        interrupted_record(&dir, id);
        let gw = Gateway::start_in(dir, NO_GROUP, &primary_group());

        // The outcome is in the record before the socket answers.
        let lines = gw.records();
        assert_eq!(lines.len(), 3, "{pending:?}");
        let outcome = &lines[2];
        assert_eq!(outcome["kind"], "outcome");
        assert_eq!(outcome["action"], "apply");
        assert_eq!(outcome["state"], state, "{pending:?}");
        assert_eq!(outcome["corr"], id);
        assert_eq!(outcome["target"], "web-1");
        assert_eq!(outcome["component"], "gateway");
        assert_eq!(outcome["inputs"], json!({ "op": "recover" }));
        let (listed, reason) = match pending {
            Some("none") => (json!([]), Value::Null),
            Some(value) => (json!([value]), Value::Null),
            None => (Value::Null, json!("unreachable")),
        };
        assert_eq!(
            outcome["outputs"],
            json!({
                "plan_id": id,
                "recovered": true,
                "nonce": null,
                "cancel": null,
                "pending": listed,
                "reason": reason,
            })
        );
        // The plan has no block, so nothing goes to the executor and no nonce is read. Its expiry
        // passed.
        if pending.is_some() {
            assert_eq!(
                server.commands(),
                ["inspect helper_checksum", "inspect pending"]
            );
        }

        let mut client = gw.connect();
        // A plan restored from an intent line without a block has nothing to show or sign.
        let shown = client.send(&json!({ "op": "plan_show", "plan_id": id }).to_string());
        assert_eq!(shown, json!({ "ok": false, "error": "unknown_plan" }));
        if state == "unknown" {
            refused(&client.send(PLAN), "target_busy");
        } else {
            plan_id(&mut client);
        }
        evidence::verify_chain(&gw.record).unwrap();
    }
}

/// More plans that do not parse, more targets that the gate stops and more leftover files than the
/// log of the gateway has places for messages. Its standard error is full until the socket answers,
/// and is read from then on. The recovery gives one message with a line for each entry, also for the
/// `cancel` that did not run, the refused key and the failed read of `web-1`.
#[test]
fn a_start_names_every_plan_that_it_does_not_keep() {
    const MANY: usize = 70;
    // The text of the target tries to look like an entry about another target.
    let broken = Reply {
        exit: 1,
        stdout: String::new(),
        stderr: "x\"; the gate of web-2: host_key_mismatch\n".into(),
    };
    let (server, dir) = recovery_target(broken, "none");
    let closed = ClosedPort::new();
    let mut scope = fs::read_to_string(dir.path("scope.toml")).unwrap();
    let ids: Vec<String> = (0..MANY).map(|i| format!("p{i:016x}")).collect();
    for (i, id) in ids.iter().enumerate() {
        let target = format!("gone-{i}");
        scope += &target_table(&target, closed.port(), &server.host_key);
        interrupted_record_of(&dir, &target, id, json!({}), json!({}));
        // The sweep cannot remove a folder.
        fs::create_dir_all(dir.path("content").join(format!("{i:064x}.new"))).unwrap();
    }
    fs::write(dir.path("scope.toml"), scope).unwrap();
    signed_record(&dir, "paaaaaaaaaaaaaaaa");
    signed_record_by(&dir, "pbbbbbbbbbbbbbbbb", APPROVER + 1);
    let _executor = FakeExecutor::start_in(
        &dir,
        Box::new(|_| json!({ "ok": false, "error": "helper_refused", "detail": "plan_replayed" })),
    );
    let (mut reader, stderr) = full_pipe::full_pipe();
    let mut gw = Gateway::start_printing_to(stderr.into(), dir, NO_GROUP, &primary_group());
    let printed = thread::spawn(move || {
        let mut text = String::new();
        reader.read_to_string(&mut text).unwrap();
        text
    });
    // The end waits until the messages are printed.
    stop_with(&mut gw, Signal::SIGTERM);
    let printed = printed.join().unwrap();
    let printed = printed.trim_start_matches('x');
    let recovery = recovery_lines(printed);
    // An entry of `web-1` that went out on its own would come before the message.
    let gates: Vec<String> = (0..MANY)
        .map(|i| format!("the gate of gone-{i}: unreachable"))
        .collect();
    assert_eq!(recovery[..recovery.len().min(MANY)], gates);
    for text in [
        r#"the cancel of plan "paaaaaaaaaaaaaaaa" on "web-1": "helper_refused": "plan_replayed""#,
        "no cancel of plan pbbbbbbbbbbbbbbbb on web-1: key_unknown",
        r#"reading nonce on web-1: "x\"; the gate of web-2: host_key_mismatch""#,
    ] {
        assert!(recovery.contains(&text), "{text}");
    }
    // They come after the entries of all targets, also those of `web-1`.
    let last = &recovery[recovery.len().saturating_sub(MANY)..];
    let kept_out = |id: &String| {
        format!("plan {id} is not kept: the gateway cannot restore it from the record")
    };
    let missing = ids
        .iter()
        .filter(|id| !last.contains(&kept_out(id).as_str()))
        .count();
    let swept = printed.matches("sweeping ").count();
    assert_eq!(
        missing, 0,
        "plans with no entry at the end, {swept} of the sweep"
    );
    let errors = format!("(errors: {MANY})");
    assert!(printed.contains(&errors), "{swept} messages of the sweep");
}

/// The entries of the recovery, each from a line with the whole prefix.
fn recovery_lines(printed: &str) -> Vec<&str> {
    printed
        .lines()
        .filter_map(|line| line.strip_prefix("seawall-gatewayd: recovery: "))
        .collect()
}

/// A stop while a target hangs still gives the reasons of the targets before it. Standard error is
/// full until the signal, so the end has to wait for it.
#[test]
fn a_stop_during_the_recovery_names_the_targets_so_far() {
    let (server, dir) = recovery_target(Reply::value("unused"), "none");
    let gate = "inspect helper_checksum";
    server.stall_command(gate);
    let closed = ClosedPort::new();
    let mut scope = fs::read_to_string(dir.path("scope.toml")).unwrap();
    scope += &target_table("gone", closed.port(), &server.host_key);
    fs::write(dir.path("scope.toml"), scope).unwrap();
    let ids = ["p0000000000000001", "p0000000000000002"];
    for (target, id) in ["gone", "web-1"].into_iter().zip(ids) {
        interrupted_record_of(&dir, target, id, plan_json(id), plan_json(id));
    }
    let (mut reader, stderr) = full_pipe::full_pipe();
    let (socket, record) = (dir.path("s.sock"), dir.path("record"));
    let child = command(&socket, &record, NO_GROUP, &primary_group())
        .stderr(stderr)
        .spawn()
        .unwrap();
    let mut gw = Gateway {
        child,
        socket,
        record,
        dir,
    };
    let start = Instant::now();
    while !server.commands().iter().any(|c| c == gate) {
        assert!(start.elapsed() < TIMEOUT, "no gate of web-1");
        thread::sleep(Duration::from_millis(20));
    }
    let pid = Pid::from_raw(gw.child.id().try_into().unwrap());
    kill(pid, Signal::SIGTERM).unwrap();
    let mut printed = String::new();
    reader.read_to_string(&mut printed).unwrap();
    assert_eq!(wait_exit(&mut gw.child).code(), Some(0));
    assert_eq!(
        printed.trim_start_matches('x'),
        "seawall-gatewayd: recovery: the gate of gone: unreachable\n"
    );
}

/// The nonce of the block of `signed_record`.
const NONCE: &str = "00112233445566778899aabbccddeeff";

/// The record of `interrupted_record` with a signed block that expires in a day. It returns the
/// request that recovery sends to the executor for it. No target has the host key of the block.
fn signed_record(dir: &TempDir, id: &str) -> Value {
    signed_record_by(dir, id, APPROVER)
}

/// The same, signed with the key of this seed.
fn signed_record_by(dir: &TempDir, id: &str, seed: u8) -> Value {
    signed_record_with(dir, id, format!("SHA256:{}", "A".repeat(43)), seed)
}

/// The fingerprint of the server's host key, as a signed block has it.
fn fingerprint_of(server: &SshServer) -> String {
    server.host_key.fingerprint(HashAlg::Sha256).to_string()
}

/// The same with the fingerprint of the host key of the plan's target.
fn signed_record_for(dir: &TempDir, id: &str, host_key: String) -> Value {
    signed_record_with(dir, id, host_key, APPROVER)
}

fn signed_record_with(dir: &TempDir, id: &str, host_key: String, seed: u8) -> Value {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let block = PlanBlock {
        target: "web-1".into(),
        host_key,
        plan_id: id.into(),
        finding: Finding {
            check: "ssh-password-login".into(),
            item: None,
        },
        step: StepType::SshDisablePasswordLogin,
        args: Vec::new(),
        guard: Some(30),
        recipe: checksum_of(
            StepType::SshDisablePasswordLogin,
            &[],
            id,
            Some(30),
            Family::Debian,
        )
        .unwrap(),
        not_after: now.as_secs() + 24 * 3600,
        nonce: NONCE.into(),
    };
    let block = String::from_utf8(block.to_bytes().unwrap()).unwrap();
    let mut intent = plan_json(id);
    intent["block"] = json!(block);
    let signature = signing::sign(block.as_bytes(), seed);
    let mut approval = intent.clone();
    approval["signature"] = json!(signature);
    interrupted_record_of(dir, "web-1", id, approval, intent);
    json!({
        "op": "cancel",
        "target": "web-1",
        "plan_id": id,
        "step": "ssh_disable_password_login",
        "params": [],
        "guard_delay": 30,
        "block": block,
        "signature": signature,
    })
}

/// The commands on the target when every step of the recovery runs.
fn recovery_commands() -> [String; 3] {
    [
        "inspect helper_checksum".into(),
        format!("inspect nonce {NONCE}"),
        "inspect pending".into(),
    ]
}

/// A target with these answers of `nonce` and `pending`, and the folder of a gateway that has it in
/// scope as `web-1`.
fn recovery_target(nonce: Reply, pending: &str) -> (SshServer, TempDir) {
    let key = random_key();
    let server = check_server(
        &key,
        Reply::value("enabled"),
        "absent",
        "not-listening",
        "1.1.3-0+deb13u1",
    );
    server.set_reply(&format!("inspect nonce {NONCE}"), nonce);
    server.set_reply("inspect pending", Reply::value(pending));
    let dir = prepare(Some(&server.target("web-1", &server.host_key)), Some(&key));
    (server, dir)
}

#[test]
fn an_action_with_a_signed_block_settles_by_its_nonce_and_pending() {
    let id = "p00112233aabbccdd";
    let refusal = json!({ "ok": false, "error": "helper_refused", "detail": "plan_replayed" });
    let old_helper = Reply {
        exit: 64,
        stdout: String::new(),
        stderr: "seawall-helper: unknown fact\n".into(),
    };
    let ok = ok_answer(&json!({ "op": "cancel", "target": "web-1", "plan_id": id }));
    // The nonce, `pending` when it is read, the answer to the cancel, the state and the reason.
    let cases = [
        (Reply::value("used"), Some("none"), &ok, "failed", None),
        (Reply::value("used"), Some("none"), &refusal, "failed", None),
        (Reply::value("used"), Some(id), &ok, "unknown", None),
        // The answer `ok` does not stand in for the nonce: the apply can still be on its way.
        (
            Reply::value("unused"),
            None,
            &ok,
            "unknown",
            Some("block_not_used"),
        ),
        (
            Reply::value("held"),
            None,
            &ok,
            "unknown",
            Some("write_lock_held"),
        ),
        (
            old_helper,
            None,
            &refusal,
            "unknown",
            Some("helper_too_old"),
        ),
        (
            Reply::value("maybe"),
            None,
            &ok,
            "unknown",
            Some("helper_failed"),
        ),
    ];
    for (nonce, pending, answer, state, reason) in cases {
        let word = nonce.stdout.trim_end().to_string();
        let case = format!("{word} {pending:?}");
        let (server, dir) = recovery_target(nonce, pending.unwrap_or("none"));
        let request = signed_record(&dir, id);
        let given = answer.clone();
        let executor = FakeExecutor::start_in(&dir, Box::new(move |_| given.clone()));
        let gw = Gateway::start_in(dir, NO_GROUP, &primary_group());

        let lines = gw.records();
        assert_eq!(lines.len(), 3, "{case}");
        assert_eq!(lines[2]["state"], state, "{case}");
        let known = matches!(word.as_str(), "unused" | "held" | "used");
        let listed = match pending {
            Some("none") => json!([]),
            Some(id) => json!([id]),
            None => Value::Null,
        };
        assert_eq!(
            lines[2]["outputs"],
            json!({
                "plan_id": id,
                "recovered": true,
                "nonce": known.then_some(word),
                "cancel": answer,
                "pending": listed,
                "reason": reason,
            }),
            "{case}"
        );
        assert_eq!(executor.requests(), [request], "{case}");
        let steps = if pending.is_some() { 3 } else { 2 };
        assert_eq!(server.commands(), recovery_commands()[..steps], "{case}");

        let mut client = gw.connect();
        if state == "unknown" {
            refused(&client.send(PLAN), "target_busy");
        } else {
            plan_id(&mut client);
        }
        evidence::verify_chain(&gw.record).unwrap();
    }
}

#[test]
fn a_later_start_settles_an_action_that_stayed_unknown() {
    let id = "p00112233aabbccdd";
    let (server, dir) = recovery_target(Reply::value("unused"), "none");
    signed_record(&dir, id);
    let executor = FakeExecutor::start_in(&dir, Box::new(ok_answer));
    let mut gw = Gateway::start_in(dir, NO_GROUP, &primary_group());
    server.set_reply(&format!("inspect nonce {NONCE}"), Reply::value("used"));
    gw.restart(NO_GROUP, &primary_group());
    let states: Vec<Value> = gw.records()[2..]
        .iter()
        .map(|l| l["state"].clone())
        .collect();
    assert_eq!(states, ["unknown", "failed"]);
    // Each start sends one request.
    assert_eq!(executor.ops(), ["cancel", "cancel"]);
    plan_id(&mut gw.connect());
}

#[test]
fn a_stopped_gateway_still_sends_the_cancel_at_start_and_for_a_settlement() {
    let id = "p00112233aabbccdd";
    let (server, dir) = recovery_target(Reply::value("unused"), "none");
    let mut gw = Gateway::start_in(dir, &primary_group(), NO_GROUP);
    controlled(&gw.connect().send(STOP), true);
    let request = signed_record_for(&gw.dir, id, fingerprint_of(&server));
    let executor = FakeExecutor::ok(&gw);
    gw.restart(&primary_group(), NO_GROUP);
    assert_eq!(executor.requests(), std::slice::from_ref(&request));
    assert_eq!(gw.records()[3]["state"], "unknown");

    // An operator can settle the plan while the gateway is stopped.
    server.set_reply(&format!("inspect nonce {NONCE}"), Reply::value("used"));
    let mut client = gw.connect();
    let answer = client.send(SETTLE);
    assert_eq!(answer["plans"][0]["state"], "failed", "{answer}");
    assert_eq!(executor.requests(), [request.clone(), request]);
    let last = gw.records()[4].clone();
    assert_eq!(last["state"], "failed");
    assert_eq!(last["inputs"]["caller"]["role"], "operator");
    refused(&client.send(PLAN), "stopped");
}

/// A block goes to the executor only when `fix_approve` still accepts the key that signed it.
#[test]
fn a_block_of_a_key_that_is_not_accepted_gets_no_cancel() {
    let id = "p00112233aabbccdd";
    let revoked = format!("{}\n", signing::fingerprint(APPROVER));
    // The file of the tool's machine to change, its new text or `None` for no file, and the reason.
    let cases = [
        ("approvers-revoked", Some(revoked.as_str()), "key_revoked"),
        ("approvers", Some("# none\n"), "key_unknown"),
        ("approvers-revoked", None, "approvers_file_invalid"),
        (
            "approvers-revoked",
            Some("broken\n"),
            "approvers_file_invalid",
        ),
        ("approvers", Some("broken\n"), "approvers_file_invalid"),
    ];
    for (file, text, error) in cases {
        for (nonce, state) in [("unused", "unknown"), ("used", "failed")] {
            let case = format!("{file} {text:?} {nonce}");
            let (server, dir) = recovery_target(Reply::value(nonce), "none");
            signed_record_for(&dir, id, fingerprint_of(&server));
            match text {
                Some(text) => fs::write(dir.path(file), text).unwrap(),
                None => fs::remove_file(dir.path(file)).unwrap(),
            }
            let executor = FakeExecutor::start_in(&dir, Box::new(ok_answer));
            let gw = Gateway::start_in(dir, NO_GROUP, &primary_group());

            assert!(executor.requests().is_empty(), "{case}");
            let lines = gw.records();
            assert_eq!(lines.len(), 3, "{case}");
            assert_eq!(lines[2]["state"], state, "{case}");
            let outputs = &lines[2]["outputs"];
            assert_eq!(outputs["nonce"], nonce, "{case}");
            assert_eq!(outputs["cancel"]["ok"], false, "{case}");
            assert_eq!(outputs["cancel"]["error"], error, "{case}");
            let detail = &outputs["cancel"]["detail"];
            if error == "approvers_file_invalid" {
                assert!(detail.as_str().unwrap().contains(file), "{case}: {detail}");
            } else {
                assert_eq!(*detail, Value::Null, "{case}");
            }
            let mut client = gw.connect();
            if state == "unknown" {
                assert_eq!(outputs["reason"], "block_not_used", "{case}");
                assert_eq!(server.commands(), recovery_commands()[..2], "{case}");
                // A settlement in the running gateway sends none either.
                let answer = client.send(SETTLE);
                let plan = &answer["plans"][0];
                assert_eq!(plan["state"], "unknown", "{case}: {answer}");
                assert_eq!(plan["reason"], "block_not_used", "{case}");
                assert_eq!(plan["cancel_error"], error, "{case}");
                assert!(executor.requests().is_empty(), "{case}");
                refused(&client.send(PLAN), "target_busy");
            } else {
                assert_eq!(outputs["reason"], Value::Null, "{case}");
                assert_eq!(server.commands(), recovery_commands(), "{case}");
            }
        }
    }
}

/// Asserts a refusal of `fix_settle` that wrote no line.
fn refused_with_no_line(answer: &Value, reason: &str) {
    assert_eq!(answer["ok"], false, "{answer}");
    assert_eq!(answer["error"], reason, "{answer}");
    assert!(answer.get("fingerprint").is_none(), "{answer}");
}

#[test]
fn a_settlement_that_finds_the_block_alive_or_the_plan_listed_keeps_it_unknown() {
    let id = "p00112233aabbccdd";
    // The nonce, `pending`, whether the scope file still has the target, and the reason.
    let cases = [
        ("used", id, true, None),
        // The executor answers `ok`, which stands for nothing.
        ("unused", "none", true, Some("block_not_used")),
        ("held", "none", true, Some("write_lock_held")),
        ("used", "none", false, Some("not_in_scope")),
    ];
    for (nonce, pending, in_scope, reason) in cases {
        let case = format!("{nonce} {pending} {in_scope}");
        let (server, dir) = recovery_target(Reply::value("unused"), pending);
        signed_record_for(&dir, id, fingerprint_of(&server));
        let executor = FakeExecutor::start_in(&dir, Box::new(ok_answer));
        let gw = Gateway::start_in(dir, &primary_group(), NO_GROUP);
        server.set_reply(&format!("inspect nonce {NONCE}"), Reply::value(nonce));
        if !in_scope {
            fs::write(gw.dir.path("scope.toml"), "").unwrap();
        }
        let mut client = gw.connect();
        let answer = client.send(SETTLE);
        assert_eq!(answer["ok"], true, "{case}: {answer}");
        let plan = &answer["plans"][0];
        assert_eq!(plan["plan_id"], id, "{case}");
        assert_eq!(plan["state"], "unknown", "{case}");
        assert_eq!(plan["reason"], json!(reason), "{case}");
        let listed = (pending == id).then_some(true);
        assert_eq!(plan["listed"], json!(listed), "{case}");
        assert!(plan["wait_until"].is_string(), "{case}");
        let cancels = if in_scope { 2 } else { 1 };
        assert_eq!(executor.ops().len(), cancels, "{case}");
        let lines = gw.records();
        assert_eq!(lines.len(), 4, "{case}");
        let last = &lines[3];
        assert_eq!(last["kind"], "outcome", "{case}");
        assert_eq!(last["state"], "unknown", "{case}");
        assert_eq!(last["corr"], id, "{case}");
        assert_eq!(last["outputs"]["reason"], json!(reason), "{case}");
        assert_eq!(last["inputs"]["request"]["op"], "fix_settle", "{case}");

        // The next request comes too early. It contacts nothing.
        let connections = server.connections();
        let answer = client.send(SETTLE);
        refused_with_no_line(&answer, "settle_wait");
        assert!(answer["next_try"].as_str().unwrap().ends_with('Z'));
        assert_eq!(server.connections(), connections, "{case}");
        assert_eq!(executor.ops().len(), cancels, "{case}");
        assert_eq!(gw.records().len(), 4, "{case}");
        let busy = if in_scope {
            "target_busy"
        } else {
            "not_in_scope"
        };
        refused(&client.send(PLAN), busy);
    }
}

/// The block names another host key than the scope entry, so the machine there says nothing about
/// the plan.
#[test]
fn a_settlement_asks_no_machine_with_another_host_key() {
    let id = "p00112233aabbccdd";
    let (server, dir) = recovery_target(Reply::value("unused"), "none");
    signed_record(&dir, id);
    let executor = FakeExecutor::start_in(&dir, Box::new(ok_answer));
    let path = dir.path("stderr");
    let stderr = fs::File::create(&path).unwrap();
    let mut gw = Gateway::start_printing_to(stderr.into(), dir, &primary_group(), NO_GROUP);
    server.set_reply(&format!("inspect nonce {NONCE}"), Reply::value("used"));
    let connections = server.connections();
    let answer = gw.connect().send(SETTLE);
    assert_eq!(answer["plans"][0]["state"], "unknown", "{answer}");
    assert_eq!(answer["plans"][0]["reason"], "target_changed", "{answer}");
    assert_eq!(server.connections(), connections);
    // Only the start sent one.
    assert_eq!(executor.ops(), ["cancel"]);
    assert_eq!(gw.records()[3]["outputs"]["reason"], "target_changed");
    stop_with(&mut gw, Signal::SIGTERM);
    let printed = fs::read_to_string(&path).unwrap();
    let entry =
        format!("seawall-gatewayd: fix_settle: plan {id} on web-1 stays open: target_changed\n");
    assert!(printed.contains(&entry), "{printed}");
}

#[test]
fn a_settlement_keeps_other_requests_for_its_plan_out() {
    let id = "p00112233aabbccdd";
    let (server, dir) = recovery_target(Reply::value("unused"), "none");
    signed_record_for(&dir, id, fingerprint_of(&server));
    // The second `cancel` is the one of the settlement.
    let (came, comes) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    let count = AtomicUsize::new(0);
    let answer: Answer = Box::new(move |request| {
        if count.fetch_add(1, Ordering::SeqCst) == 1 {
            came.send(()).unwrap();
            released.recv().unwrap();
        }
        ok_answer(request)
    });
    let executor = FakeExecutor::start_in(&dir, answer);
    let gw = Gateway::start_in(dir, NO_GROUP, &primary_group());
    server.set_reply(&format!("inspect nonce {NONCE}"), Reply::value("used"));
    let mut first = gw.connect();
    first
        .stream
        .write_all(format!("{SETTLE}\n").as_bytes())
        .unwrap();
    comes.recv_timeout(TIMEOUT).unwrap();

    let mut client = gw.connect();
    for _ in 0..101 {
        refused_with_no_line(&client.send(SETTLE), "target_busy");
    }
    assert_eq!(gw.records().len(), 3);
    refused(&client.send(&reverse(id)), "plan_not_applied");
    release.send(()).unwrap();
    let answer = first.read_response();
    assert_eq!(answer["plans"][0]["state"], "failed", "{answer}");

    let lines = gw.records();
    assert_eq!(lines.len(), 5);
    assert_eq!(lines[4]["state"], "failed");
    assert_eq!(lines[4]["outputs"]["refused_before"], 101);
    assert_eq!(executor.ops(), ["cancel", "cancel"]);
    // The plan has its end, so nothing is left to settle.
    let nothing = json!({ "ok": true, "target": "web-1", "plans": [] });
    assert_eq!(client.send(SETTLE), nothing);
    assert_eq!(gw.records().len(), 5);
}

#[test]
fn a_target_with_nothing_to_settle_gets_no_line_and_an_unknown_name_is_refused() {
    let (gw, _server) = fix_gateway(&primary_group(), NO_GROUP, "enabled");
    let mut client = gw.connect();
    let nothing = json!({ "ok": true, "target": "web-1", "plans": [] });
    assert_eq!(client.send(SETTLE), nothing);
    assert!(gw.records().is_empty());
    plan_id(&mut client);
    assert_eq!(client.send(SETTLE), nothing);
    assert_eq!(gw.records().len(), 1);

    let other = r#"{"op":"fix_settle","target":"web-9"}"#;
    refused(&client.send(other), "not_in_scope");
    fs::write(gw.dir.path("scope.toml"), "broken").unwrap();
    refused(&client.send(other), "scope_file_invalid");
    let lines = gw.records();
    assert_eq!(lines.len(), 3);
    for line in &lines[1..] {
        assert_eq!(line["kind"], "refusal");
        assert_eq!(line["action"], "fix_settle");
    }
    assert_eq!(lines[1]["target"], "web-9");
}

/// The error of a broken file comes once, and each target and plan that it holds up has its reason.
#[test]
fn a_start_names_a_broken_file_once() {
    let ids = ["paaaaaaaaaaaaaaaa", "pbbbbbbbbbbbbbbbb"];
    let no_cancel =
        ids.map(|id| format!("no cancel of plan {id} on web-1: approvers_file_invalid"));
    let nonce = r#"reading nonce on web-1: "maybe" is not a value of it"#;
    // The broken file, the start of the line with its error, and the other lines.
    let cases = [
        (
            "scope.toml",
            "the scope file: ",
            vec![
                "the gate of web-1: scope_file_invalid",
                "the gate of left: scope_file_invalid",
            ],
        ),
        (
            "approvers",
            "the approvers files: ",
            vec![
                &no_cancel[0],
                &no_cancel[1],
                nonce,
                nonce,
                "the gate of left: not_in_scope",
            ],
        ),
    ];
    for (file, error, others) in cases {
        let (_server, dir) = recovery_target(Reply::value("maybe"), "none");
        for id in ids {
            signed_record(&dir, id);
        }
        let left = "pcccccccccccccccc";
        interrupted_record_of(&dir, "left", left, plan_json(left), plan_json(left));
        fs::write(dir.path(file), "broken\n").unwrap();
        let path = dir.path("stderr");
        let stderr = fs::File::create(&path).unwrap();
        let mut gw = Gateway::start_printing_to(stderr.into(), dir, NO_GROUP, &primary_group());
        stop_with(&mut gw, Signal::SIGTERM);
        let printed = fs::read_to_string(&path).unwrap();
        let lines = recovery_lines(&printed);
        assert!(lines[0].starts_with(error), "{file}: {printed}");
        assert_eq!(lines[1..], others, "{file}");
    }
}

#[test]
fn each_start_reads_the_revoked_keys_again() {
    let id = "p00112233aabbccdd";
    let (_server, dir) = recovery_target(Reply::value("unused"), "none");
    let request = signed_record(&dir, id);
    let executor = FakeExecutor::start_in(&dir, Box::new(ok_answer));
    let mut gw = Gateway::start_in(dir, NO_GROUP, &primary_group());
    assert_eq!(executor.requests(), [request]);
    let revoked = format!("{}\n", signing::fingerprint(APPROVER));
    fs::write(gw.dir.path("approvers-revoked"), revoked).unwrap();
    gw.restart(NO_GROUP, &primary_group());
    assert_eq!(executor.requests().len(), 1);
    let lines = gw.records();
    assert_eq!(lines[2]["outputs"]["cancel"]["ok"], true);
    assert_eq!(lines[3]["outputs"]["cancel"]["error"], "key_revoked");
    assert_eq!(lines[3]["state"], "unknown");
}

/// An executor that accepts no connection, or that is not there, holds the start for its wait and
/// no longer, and the read of the nonce follows.
#[test]
fn a_start_goes_on_without_an_executor() {
    let id = "p00112233aabbccdd";
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .unwrap();
    // Both starts wait at the same time.
    let starts: Vec<_> = [true, false]
        .into_iter()
        .map(|full| {
            let (server, dir) = recovery_target(Reply::value("used"), "none");
            signed_record(&dir, id);
            let backlog =
                full.then(|| runtime.block_on(backlog::full_backlog(&dir.path("x.sock"))));
            let (socket, record) = (dir.path("s.sock"), dir.path("record"));
            let child = spawn(&socket, &record, NO_GROUP, &primary_group());
            let gw = Gateway {
                child,
                socket,
                record,
                dir,
            };
            (gw, server, backlog)
        })
        .collect();
    let start = Instant::now();
    for (gw, server, _backlog) in &starts {
        while UnixStream::connect(&gw.socket).is_err() {
            // The wait for the executor is 10 seconds, and the start does the reads after it.
            assert!(start.elapsed() < Duration::from_secs(40), "no start");
            thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(server.commands(), recovery_commands());
        let lines = gw.records();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[2]["state"], "failed");
        let outputs = &lines[2]["outputs"];
        assert_eq!(outputs["nonce"], "used");
        assert_eq!(outputs["cancel"]["ok"], false);
        assert_eq!(outputs["cancel"]["error"], "executor_unreachable");
    }
    assert!(start.elapsed() >= Duration::from_secs(9));
}

// --- retest ------------------------------------------------------------------------------------

const RETEST: &str = r#"{"op":"retest"}"#;

/// Writes one `check` line of `check` on `target` for each state into the record of the folder,
/// as earlier runs of `check` leave them.
fn checked_record(dir: &TempDir, lines: &[(&str, &str, evidence::State)]) {
    let record = dir.path("record");
    fs::create_dir_all(&record).unwrap();
    let mut writer = evidence::Writer::open(&record, 16 * 1024 * 1024).unwrap();
    for (target, check, state) in lines {
        let event = evidence::Event {
            version: evidence::VERSION,
            installation: "test-install".into(),
            time: "2026-12-18T09:00:00Z".into(),
            corr: None,
            kind: evidence::Kind::Check,
            component: Some("gateway".into()),
            target: Some(target.to_string()),
            action: Some("check".into()),
            inputs: json!({}),
            outputs: json!({ "check": check, "reason": null, "results": [] }),
            state: Some(*state),
        };
        writer.append(&event).unwrap();
    }
}

/// A finding and then a clean line of `check` on `target`: a closed pair.
fn closed(
    target: &'static str,
    check: &'static str,
) -> [(&'static str, &'static str, evidence::State); 2] {
    [
        (target, check, evidence::State::Finding),
        (target, check, evidence::State::Clean),
    ]
}

/// Sends `retest` and follows its run as `seawall retest` does. It returns the answer of
/// [`run_check`] with `skipped` and `skipped_checks`. A refusal comes back as the gateway gave it,
/// and an answer with no run with empty `lines`.
fn run_retest(client: &mut Client) -> Value {
    let answer = client.send(RETEST);
    if answer["ok"] != true {
        return answer;
    }
    let mut response = if answer["corr"].is_null() {
        assert_eq!(answer["targets"], json!([]), "{answer}");
        json!({ "ok": true, "corr": null, "lines": [], "fingerprint": answer["fingerprint"] })
    } else {
        follow_run(client, &answer)
    };
    for key in ["skipped", "skipped_checks"] {
        response[key] = answer[key].clone();
    }
    response
}

/// Asserts the record lines from line `from` on: the `run` line `started` of the re-test, one
/// line for each entry of the `run_retest` answer, and the `run` line `complete`, all with action
/// `retest` and the run's `corr`. It returns the lines of the entries.
fn retest_lines(gw: &Gateway, response: &Value, from: usize) -> Vec<Value> {
    assert_eq!(response["ok"], true, "{response}");
    assert_eq!(response["status"]["state"], "complete", "{response}");
    let entries = response["lines"].as_array().unwrap();
    let records = gw.records();
    for line in &records[from..] {
        assert_eq!(line["action"], "retest");
        assert_eq!(line["corr"], response["corr"]);
        assert_eq!(line["component"], "gateway");
        assert_eq!(line["inputs"]["request"], json!({ "op": "retest" }));
    }
    let [started, lines @ .., complete] = &records[from..] else {
        panic!("no run in {response}");
    };
    assert_eq!(started["kind"], "run");
    let outputs = &started["outputs"];
    assert_eq!(outputs["phase"], "started");
    assert_eq!(outputs["skipped"], response["skipped"]);
    assert_eq!(outputs["skipped_checks"], response["skipped_checks"]);
    assert!(outputs.get("profiles").is_none(), "{outputs}");
    let targets = outputs["targets"].as_array().unwrap();
    for (target, answered) in targets.iter().zip(response["targets"].as_array().unwrap()) {
        assert_eq!(answered, &json!({ "target": target, "profile": null }));
        let name = target.as_str().unwrap();
        assert!(outputs["hosts"][name]["host_key"].is_string(), "{outputs}");
        assert!(!outputs["checks"][name].as_array().unwrap().is_empty());
    }
    assert_eq!(complete["kind"], "run");
    assert_eq!(
        complete["outputs"],
        json!({ "phase": "complete", "targets": targets, "advisories": {} })
    );
    let clean = entries.iter().all(|entry| entry["state"] == "clean");
    assert_eq!(response["status"]["exit"], u8::from(!clean));
    assert_eq!(entries.len(), lines.len(), "{response}");
    for (i, (entry, line)) in entries.iter().zip(lines).enumerate() {
        assert_eq!(entry["target"], line["target"]);
        if line["kind"] == "refusal" {
            assert_eq!(entry["state"], "refused");
            assert_eq!(entry["check"], Value::Null);
        } else {
            assert_eq!(line["kind"], "check", "{line}");
            assert_eq!(entry["state"], line["state"], "{response}");
            assert_eq!(entry["check"], line["outputs"]["check"]);
            let items = line["outputs"].get("items").cloned().unwrap_or(json!([]));
            assert_eq!(entry["items"], items);
            let results = line["outputs"].get("results").cloned().unwrap_or(json!([]));
            assert_eq!(entry["results"], results);
            // A re-test has no profile and writes no `read` line to name.
            for key in ["profile", "reads"] {
                assert!(line["outputs"].get(key).is_none(), "{line}");
            }
        }
        if entry["check"].is_string() {
            let keys: Vec<&String> = line["outputs"].as_object().unwrap().keys().collect();
            let mut expected = vec!["check", "class", "items", "os_release", "reason", "results"];
            // Only a line of a release that some check does not list has the number.
            let number = line["outputs"]["os_release"]
                .as_str()
                .map_or(0, without_rule);
            if number > 0 {
                expected.insert(1, "checks_without_rule");
                assert_eq!(line["outputs"]["checks_without_rule"], number, "{line}");
            }
            assert_eq!(keys, expected, "{line}");
        }
        assert_eq!(entry["reason"], line["outputs"]["reason"]);
        assert_eq!(
            entry["fingerprint"],
            fingerprint_at(gw, &records, from + 1 + i)
        );
    }
    let last = evidence::verify_chain(&gw.record).unwrap();
    assert_eq!(response["fingerprint"], last);
    lines.to_vec()
}

/// The batch of a `retest` that runs only the `always` checks on a target.
const ALWAYS_BATCH: &str =
    "helper_checksum\nos_release\nseawall_tables\npackage_version libde265-0\n";

/// The batch of a `retest` that runs the `always` checks and `ssh-password-login`.
const ALWAYS_AND_SSH_BATCH: &str =
    "helper_checksum\nos_release\nseawall_tables\npackage_version libde265-0\nssh_password_login\n";

/// Asserts the target, check id and state of each line, in order.
fn assert_retest_lines(lines: &[Value], expected: &[(&str, &str, &str)]) {
    let found: Vec<(&str, &str, &str)> = lines
        .iter()
        .map(|line| {
            assert_eq!(line["kind"], "check");
            (
                line["target"].as_str().unwrap(),
                line["outputs"]["check"].as_str().unwrap(),
                line["state"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(found, expected);
}

/// Every `retest` runs the `always` checks on every target, and a `findings` check only on a
/// target with a closed finding of it.
#[test]
fn retest_runs_an_always_check_on_every_target() {
    let key = random_key();
    let start = || {
        check_server(
            &key,
            Reply::value("enabled"),
            "absent",
            "not-listening",
            "1.1.3-0+deb13u1",
        )
    };
    let (one, two) = (start(), start());
    let scope = format!(
        "{}{}",
        one.target("web-1", &one.host_key),
        two.target("web-2", &two.host_key)
    );
    let dir = prepare(Some(&scope), Some(&key));
    // An open finding of a reversible check is not closed.
    checked_record(
        &dir,
        &[
            ("web-1", "ssh-password-login", evidence::State::Finding),
            ("web-2", "ssh-password-login", evidence::State::Finding),
        ],
    );
    let gw = Gateway::start_in(dir, &primary_group(), NO_GROUP);
    let mut client = gw.connect();
    let response = run_retest(&mut client);
    let lines = retest_lines(&gw, &response, 2);
    assert_retest_lines(
        &lines,
        &[
            ("web-1", RELEASE_CHECK, release_state("debian 13")),
            ("web-1", "firewall-seawall-tables-loaded", "clean"),
            ("web-1", "package-below-fixed", "clean"),
            ("web-2", RELEASE_CHECK, release_state("debian 13")),
            ("web-2", "firewall-seawall-tables-loaded", "clean"),
            ("web-2", "package-below-fixed", "clean"),
        ],
    );
    assert_eq!(response["skipped"], json!([]));
    assert_eq!(response["skipped_checks"], json!([]));
    for server in [&one, &two] {
        // One connection and one batch for each target.
        assert_eq!(server.connections(), 1);
        assert_eq!(server.commands(), ["inspect batch"]);
        assert_eq!(server.inputs(), [ALWAYS_BATCH]);
    }

    // The weakness of web-1 is gone, and a run of check closes its pair.
    one.set_reply("inspect ssh_password_login", Reply::value("disabled"));
    let response = run_check(&mut client, r#"{"op":"check","target":"web-1"}"#);
    let entries = response["lines"].as_array().unwrap();
    let entry = line_of(entries, "ssh-password-login");
    assert_eq!(entry["state"], "clean", "{response}");

    // Both later re-tests run the always checks again, also after their clean lines.
    for _ in 0..2 {
        let from = gw.records().len();
        let seen = (one.inputs().len(), two.inputs().len());
        let response = run_retest(&mut client);
        let lines = retest_lines(&gw, &response, from);
        assert_retest_lines(
            &lines,
            &[
                ("web-1", RELEASE_CHECK, release_state("debian 13")),
                ("web-1", "firewall-seawall-tables-loaded", "clean"),
                ("web-1", "package-below-fixed", "clean"),
                ("web-1", "ssh-password-login", "clean"),
                ("web-2", RELEASE_CHECK, release_state("debian 13")),
                ("web-2", "firewall-seawall-tables-loaded", "clean"),
                ("web-2", "package-below-fixed", "clean"),
            ],
        );
        assert_eq!(one.inputs()[seen.0..], [ALWAYS_AND_SSH_BATCH]);
        assert_eq!(two.inputs()[seen.1..], [ALWAYS_BATCH]);
    }
}

/// CUJ 5: a weakness that returns after a fix is reported again. Only its check and the
/// `always` checks run.
#[test]
fn retest_reports_a_weakness_that_returns() {
    let (gw, server) = fix_gateway(&primary_group(), NO_GROUP, "enabled");
    let mut client = gw.connect();
    let response = run_check(&mut client, r#"{"op":"check"}"#);
    let lines = check_lines(&gw, &response);
    assert_check_lines(&lines, &[("ssh-password-login", "finding")]);

    // The weakness is gone: the pair is closed.
    server.set_reply("inspect ssh_password_login", Reply::value("disabled"));
    let response = run_check(&mut client, r#"{"op":"check"}"#);
    let entries = response["lines"].as_array().unwrap();
    let entry = line_of(entries, "ssh-password-login");
    assert_eq!(entry["state"], "clean", "{response}");

    // The weakness is back: retest runs its check and reports the finding.
    server.set_reply("inspect ssh_password_login", Reply::value("enabled"));
    let from = gw.records().len();
    let seen = server.commands().len();
    let response = run_retest(&mut client);
    let lines = retest_lines(&gw, &response, from);
    let expected = [
        ("web-1", RELEASE_CHECK, release_state("debian 13")),
        ("web-1", "firewall-seawall-tables-loaded", "clean"),
        ("web-1", "package-below-fixed", "clean"),
        ("web-1", "ssh-password-login", "finding"),
    ];
    assert_retest_lines(&lines, &expected);
    for line in &lines {
        assert_eq!(line["inputs"]["caller"]["role"], "operator");
    }
    assert_eq!(response["skipped"], json!([]));
    assert_eq!(response["skipped_checks"], json!([]));
    assert_eq!(server.inputs()[seen..], [ALWAYS_AND_SSH_BATCH]);

    // The pair stays closed, so the next retest runs it again.
    let from = gw.records().len();
    let response = run_retest(&mut client);
    let lines = retest_lines(&gw, &response, from);
    assert_retest_lines(&lines, &expected);
}

#[test]
fn retest_of_an_empty_scope_file_writes_one_line() {
    let gw = scope_gateway(Some(""), Some(&random_key()));
    let response = run_retest(&mut gw.connect());
    assert_eq!(response["ok"], true, "{response}");
    assert_eq!(response["lines"], json!([]));
    assert_eq!(response["skipped"], json!([]));
    assert_eq!(response["skipped_checks"], json!([]));
    let lines = gw.records();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["kind"], "check");
    assert_eq!(lines[0]["action"], "retest");
    assert_eq!(lines[0]["target"], Value::Null);
    assert_eq!(lines[0]["state"], "clean");
    assert_eq!(lines[0]["inputs"]["caller"]["role"], "approver");
    assert_eq!(
        lines[0]["outputs"],
        json!({ "targets": 0, "skipped": [], "skipped_checks": [] })
    );
    assert_eq!(
        evidence::verify_chain(&gw.record).unwrap(),
        response["fingerprint"]
    );
}

/// CUJ 4: retest reports an open package finding until the version changes, then `clean`.
#[test]
fn retest_reports_a_package_finding_until_it_is_fixed() {
    let key = random_key();
    let server = check_server(
        &key,
        Reply::value("disabled"),
        "absent",
        "not-listening",
        "1.0.15-1+deb13u2",
    );
    let gw = scope_gateway(Some(&server.target("web-1", &server.host_key)), Some(&key));
    let mut client = gw.connect();
    let lines = check_lines(&gw, &run_check(&mut client, r#"{"op":"check"}"#));
    assert_check_lines(&lines, &[("package-below-fixed", "finding")]);

    let from = gw.records().len();
    let seen = server.commands().len();
    let response = run_retest(&mut client);
    let lines = retest_lines(&gw, &response, from);
    assert_eq!(lines.len(), 3);
    let package = line_of(&lines, "package-below-fixed");
    assert_eq!(package["state"], "finding");
    assert_eq!(package["outputs"]["os_release"], "debian 13");
    assert_eq!(server.inputs()[seen..], [ALWAYS_BATCH]);

    // A person upgrades the package: the next retest writes the clean line.
    server.set_reply(
        "inspect package_version libde265-0",
        Reply::value("1.1.3-0+deb13u1"),
    );
    let from = gw.records().len();
    let seen = server.commands().len();
    let response = run_retest(&mut client);
    let lines = retest_lines(&gw, &response, from);
    assert_eq!(lines.len(), 3);
    let package = line_of(&lines, "package-below-fixed");
    assert_eq!(package["state"], "clean");
    assert_eq!(server.inputs()[seen..], [ALWAYS_BATCH]);
}

/// The helper does not perform the step of this check, so a person fixes the finding, and
/// `retest` reads it until it is `clean`.
#[test]
fn retest_reports_a_finding_with_no_performed_step_until_it_is_fixed() {
    let key = random_key();
    let server = check_server(
        &key,
        Reply::value("disabled"),
        "absent",
        "not-listening",
        "1.1.3-0+deb13u1",
    );
    server.set_reply("inspect firewall_input", Reply::value("ufw accept yes yes"));
    let gw = scope_gateway(Some(&server.target("web-1", &server.host_key)), Some(&key));
    let mut client = gw.connect();
    let lines = check_lines(&gw, &run_check(&mut client, r#"{"op":"check"}"#));
    assert_check_lines(&lines, &[("firewall-default-drop", "finding")]);

    for (value, state) in [
        ("ufw accept yes yes", "finding"),
        ("ufw drop yes yes", "clean"),
    ] {
        server.set_reply("inspect firewall_input", Reply::value(value));
        let from = gw.records().len();
        let seen = server.commands().len();
        let response = run_retest(&mut client);
        let lines = retest_lines(&gw, &response, from);
        // The three checks with retest = "always" and this one.
        assert_eq!(lines.len(), 4);
        assert_eq!(line_of(&lines, "firewall-default-drop")["state"], state);
        let [batch] = &server.inputs()[seen..] else {
            panic!("not one batch");
        };
        assert!(
            batch.lines().any(|read| read == "firewall_input"),
            "{batch}"
        );
    }
}

#[test]
fn retest_skips_unknown_check_ids_and_targets_out_of_scope() {
    let key = random_key();
    let server = check_server(
        &key,
        Reply::value("disabled"),
        "absent",
        "not-listening",
        "1.1.3-0+deb13u1",
    );
    let dir = prepare(Some(&server.target("web-1", &server.host_key)), Some(&key));
    let mut lines = Vec::new();
    lines.extend(closed("web-9", "ssh-password-login"));
    lines.extend(closed("web-1", "removed-check"));
    lines.extend(closed("web-1", "ssh-password-login"));
    checked_record(&dir, &lines);
    let gw = Gateway::start_in(dir, &primary_group(), NO_GROUP);
    let response = run_retest(&mut gw.connect());
    let lines = retest_lines(&gw, &response, 6);
    assert_retest_lines(
        &lines,
        &[
            ("web-1", RELEASE_CHECK, release_state("debian 13")),
            ("web-1", "firewall-seawall-tables-loaded", "clean"),
            ("web-1", "package-below-fixed", "clean"),
            ("web-1", "ssh-password-login", "clean"),
        ],
    );
    assert_eq!(response["skipped"], json!(["web-9"]));
    assert_eq!(
        response["skipped_checks"],
        json!([{ "target": "web-1", "check": "removed-check" }])
    );
    assert_eq!(server.inputs(), [ALWAYS_AND_SSH_BATCH]);

    // With no target in the scope file, the one line of no target names what was skipped.
    let dir = prepare(Some(""), Some(&key));
    let mut lines = Vec::new();
    lines.extend(closed("web-9", "ssh-password-login"));
    lines.extend(closed("web-1", "removed-check"));
    checked_record(&dir, &lines);
    let gw = Gateway::start_in(dir, &primary_group(), NO_GROUP);
    let connections = server.connections();
    let response = run_retest(&mut gw.connect());
    assert_eq!(response["ok"], true, "{response}");
    assert_eq!(response["lines"], json!([]));
    assert_eq!(response["skipped"], json!(["web-9"]));
    let skipped_checks = json!([{ "target": "web-1", "check": "removed-check" }]);
    assert_eq!(response["skipped_checks"], skipped_checks);
    let line = &gw.records()[4];
    assert_eq!(line["action"], "retest");
    assert_eq!(
        line["outputs"],
        json!({ "targets": 0, "skipped": ["web-9"], "skipped_checks": skipped_checks })
    );
    assert_eq!(server.connections(), connections);
}

#[test]
fn retest_of_a_target_that_fails_the_gate() {
    let key = random_key();
    let server = SshServer::start(&key, Reply::checksum(&helper_checksum()));
    let other = random_key();
    // A target with a closed pair, and a target with no line in the record.
    for record in [closed("web-1", "ssh-password-login").to_vec(), Vec::new()] {
        let dir = prepare(
            Some(&server.target("web-1", other.public_key())),
            Some(&key),
        );
        checked_record(&dir, &record);
        let gw = Gateway::start_in(dir, &primary_group(), NO_GROUP);
        let response = run_retest(&mut gw.connect());
        let lines = retest_lines(&gw, &response, record.len());
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["kind"], "refusal");
        assert_eq!(lines[0]["target"], "web-1");
        assert_eq!(lines[0]["outputs"]["reason"], "host_key_mismatch");
        assert_eq!(response["lines"][0]["reason"], "host_key_mismatch");
        assert!(server.commands().is_empty());
    }
}

/// A gateway with two targets on one server, and the record lines of a closed pair on web-1.
fn two_target_gateway(key: &PrivateKey, server: &SshServer) -> Gateway {
    let scope = format!(
        "{}{}",
        server.target("web-1", &server.host_key),
        server.target("web-2", &server.host_key)
    );
    let dir = prepare(Some(&scope), Some(key));
    checked_record(&dir, &closed("web-1", "ssh-password-login"));
    Gateway::start_in(dir, &primary_group(), NO_GROUP)
}

/// The `corr` of the answer to a request that started a run.
fn corr_of(answer: &Value) -> String {
    assert_eq!(answer["ok"], true, "{answer}");
    answer["corr"].as_str().unwrap().to_string()
}

/// Waits until the first target of the run is `checking`.
fn wait_checking(client: &mut Client, corr: &str) -> Value {
    wait_status(client, corr, |s| s["targets"][0]["progress"] == "checking")
}

#[test]
fn retest_answers_before_its_run_ends() {
    let key = random_key();
    let server = one_finding_server(&key);
    let gw = two_target_gateway(&key, &server);
    server.hold_command("inspect batch");
    let mut client = gw.connect();
    let answer = client.send(RETEST);
    let corr = corr_of(&answer);
    assert_eq!(
        answer["targets"],
        json!([{ "target": "web-1", "profile": null }, { "target": "web-2", "profile": null }])
    );
    let started = gw.records().pop().unwrap();
    assert_eq!(started["corr"], corr.as_str());
    assert_eq!(
        started["outputs"]["checks"],
        json!({
            "web-1": [RELEASE_CHECK, "firewall-seawall-tables-loaded", "package-below-fixed", "ssh-password-login"],
            "web-2": [RELEASE_CHECK, "firewall-seawall-tables-loaded", "package-below-fixed"],
        })
    );
    let status = wait_checking(&mut client, &corr);
    assert_eq!(status["state"], "running");
    assert_eq!(status["targets"][1]["progress"], "waiting");
    // A page of a run that goes holds the lines so far.
    let page = client.send(&page_of(&corr, "web-1", 0));
    assert_eq!(page["state"], "running");
    assert_eq!(page["lines"], json!([]));
    assert_eq!(page["next"], Value::Null);

    // A second re-test is refused with the run that goes.
    let second = gw.connect().send(RETEST);
    refused(&second, "run_in_progress");
    assert_eq!(second["corr"], corr.as_str());
    let refusal = gw.records().pop().unwrap();
    assert_eq!(refusal["kind"], "refusal");
    assert_eq!(refusal["action"], "retest");
    assert_eq!(refusal["corr"], corr.as_str());

    // The client goes away, and the run ends by itself.
    drop(client);
    server.release_command("inspect batch");
    let mut client = gw.connect();
    let status = wait_run(&mut client, &corr);
    assert_eq!(status["state"], "complete");
    assert_eq!(status["exit"], 1, "the finding of web-1");
    assert_eq!(status["targets"][0]["counts"]["finding"], 1);
    assert_eq!(status["targets"][1]["counts"]["clean"], 3);
    // One connection and one batch for each target.
    assert_eq!(server.connections(), 2);
    assert_eq!(server.commands(), ["inspect batch", "inspect batch"]);
    // The slot is free again.
    let from = gw.records().len();
    let response = run_retest(&mut client);
    assert_eq!(retest_lines(&gw, &response, from).len(), 7);
}

#[test]
fn two_retests_at_once_start_one_run() {
    let key = random_key();
    let server = one_finding_server(&key);
    let gw = two_target_gateway(&key, &server);
    server.hold_command("inspect batch");
    let answers: Vec<Value> = thread::scope(|s| {
        let sent: Vec<_> = (0..2)
            .map(|_| s.spawn(|| gw.connect().send(RETEST)))
            .collect();
        sent.into_iter().map(|t| t.join().unwrap()).collect()
    });
    let (started, refusals): (Vec<&Value>, Vec<&Value>) =
        answers.iter().partition(|a| a["ok"] == true);
    assert_eq!((started.len(), refusals.len()), (1, 1), "{answers:?}");
    assert_eq!(refusals[0]["error"], "run_in_progress");
    assert_eq!(refusals[0]["corr"], started[0]["corr"]);
    server.release_command("inspect batch");
    wait_run(&mut gw.connect(), &corr_of(started[0]));
}

/// A `check` and a re-test go at once, each with its own lines. `stop` ends both between two
/// targets.
#[test]
fn a_retest_goes_beside_a_check_and_stop_ends_both() {
    let key = random_key();
    let server = one_finding_server(&key);
    let gw = two_target_gateway(&key, &server);
    let checks = line_order("baseline").len() as u64;
    let clean_and_finding = |status: &Value, target: usize| {
        let counts = &status["targets"][target]["counts"];
        counts["clean"].as_u64().unwrap() + counts["finding"].as_u64().unwrap()
    };
    let mut client = gw.connect();
    for stop in [false, true] {
        server.hold_command("inspect batch");
        let check = corr_of(&client.send(r#"{"op":"check"}"#));
        let retest = corr_of(&client.send(RETEST));
        assert_ne!(check, retest);
        wait_checking(&mut client, &check);
        wait_checking(&mut client, &retest);
        if stop {
            controlled(&client.send(STOP), true);
        }
        server.release_command("inspect batch");
        for (corr, first, second) in [(&check, checks, checks), (&retest, 4, 3)] {
            let status = wait_run(&mut client, corr);
            assert_eq!(clean_and_finding(&status, 0), first, "{status}");
            let (state, second) = if stop {
                ("stopped", 0)
            } else {
                ("complete", second)
            };
            assert_eq!(status["state"], state);
            assert_eq!(status["exit"], 1);
            assert_eq!(clean_and_finding(&status, 1), second, "{status}");
        }
    }
}

#[test]
fn a_retest_cut_by_a_restart_is_interrupted() {
    let key = random_key();
    let server = one_finding_server(&key);
    let mut gw = two_target_gateway(&key, &server);
    server.hold_command("inspect batch");
    let mut client = gw.connect();
    let corr = corr_of(&client.send(RETEST));
    wait_checking(&mut client, &corr);
    gw.restart(NO_GROUP, &primary_group());
    server.release_command("inspect batch");
    let mut client = gw.connect();
    let status = client.send(&status_of(&corr));
    assert_eq!(status["state"], "interrupted", "{status}");
    assert_eq!(status["exit"], 1);
    assert_eq!(status["targets"][0]["progress"], "not_run");
    let from = gw.records().len();
    let response = run_retest(&mut client);
    assert_eq!(retest_lines(&gw, &response, from).len(), 7);
}

/// In a re-test, the `checks` of the `started` line say which lines a target gets.
#[test]
fn an_interrupted_retest_shows_a_target_with_missing_lines_as_partial() {
    use evidence::{Kind, State};
    const CHECKS: [&str; 2] = ["package-below-fixed", "ssh-password-login"];
    // The check line of `id`, or the target line.
    let line = |id: Option<&str>, release: &str| {
        let (outputs, state) = match id {
            Some(id) => (
                json!({ "check": id, "class": "human-only", "reason": null, "items": [], "results": [], "os_release": release }),
                State::Clean,
            ),
            None => (
                json!({ "check": null, "checks": 0, "reason": "no_checks_for_distribution", "os_release": release }),
                State::NotChecked,
            ),
        };
        (Kind::Check, Some("web-1"), outputs, Some(state))
    };
    let listed = |count: usize| CHECKS[..count].iter().map(|id| Some(*id)).collect();
    let with_release = [RELEASE_CHECK, CHECKS[0]];
    // The release, the ids of the written lines, the checks of the run and the progress.
    type Case<'a> = (&'a str, Vec<Option<&'a str>>, &'a [&'a str], &'a str);
    let cases: [Case; 7] = [
        ("debian 13", listed(0), &CHECKS, "not_run"),
        ("debian 13", listed(1), &CHECKS, "partial"),
        ("debian 13", listed(2), &CHECKS, "done"),
        // A check that this gateway does not know: nothing shows that every line is there.
        (
            "debian 13",
            listed(1),
            &["package-below-fixed", "gone"],
            "partial",
        ),
        // On a release that only the release check lists, the target line comes first.
        ("debian 10", vec![None], &with_release, "partial"),
        (
            "debian 10",
            vec![Some(RELEASE_CHECK)],
            &with_release,
            "partial",
        ),
        (
            "debian 10",
            vec![None, Some(RELEASE_CHECK)],
            &with_release,
            "done",
        ),
    ];
    for (release, written, checks, progress) in cases {
        let started = json!({
            "phase": "started",
            "targets": ["web-1"],
            "checks": { "web-1": checks },
            "skipped": [],
            "skipped_checks": [],
        });
        let mut lines = vec![(Kind::Run, None, started, None)];
        lines.extend(written.iter().map(|id| line(*id, release)));
        let dir = prepare(None, None);
        run_record(&dir, "retest", &lines);
        let gw = Gateway::start_in(dir, NO_GROUP, &primary_group());
        let status = gw.connect().send(&status_of("r1"));
        assert_eq!(status["state"], "interrupted", "{status}");
        assert_eq!(status["exit"], 1);
        assert_eq!(status["targets"][0]["progress"], progress, "{status}");
        assert_eq!(status["targets"][0]["profile"], Value::Null);
    }
}

/// Asks until a refusal cannot be written to the record, for at most `PROGRESS_TIMEOUT`.
fn wait_record_failed(client: &mut Client) {
    let start = Instant::now();
    while client.send(r#"{"op":"status"}"#)["error"] != "record_failed" {
        assert!(
            start.elapsed() < PROGRESS_TIMEOUT,
            "the gateway still writes its record"
        );
    }
}

/// A record that cannot be written during a re-test ends the run with no end line.
#[test]
fn a_failed_record_write_ends_a_retest() {
    let key = random_key();
    let server = one_finding_server(&key);
    let gw = two_target_gateway(&key, &server);
    server.hold_command("inspect batch");
    let mut client = gw.connect();
    let corr = corr_of(&client.send(RETEST));
    wait_checking(&mut client, &corr);
    // The record goes away while the batch is held. The gateway writes no line while its folder is
    // not at the path, so the lines of the run do not reach the moved files.
    let away = gw.dir.path("away");
    fs::rename(&gw.record, &away).unwrap();
    fs::write(&gw.record, b"not a folder").unwrap();
    wait_record_failed(&mut client);
    server.release_command("inspect batch");
    // The run leaves the table, so its status needs the record, which is not there.
    let start = Instant::now();
    while client.send(&status_of(&corr))["error"] != "record_unreadable" {
        assert!(start.elapsed() < TIMEOUT);
        thread::sleep(Duration::from_millis(20));
    }
    fs::remove_file(&gw.record).unwrap();
    fs::rename(&away, &gw.record).unwrap();
    let status = client.send(&status_of(&corr));
    assert_eq!(status["state"], "interrupted", "{status}");
    assert_eq!(status["exit"], 1);
    // It checked no further target, and the slot is free.
    assert_eq!(server.connections(), 1);
    let response = run_retest(&mut client);
    assert_eq!(response["status"]["state"], "complete");
}

#[test]
fn retest_with_an_invalid_configuration() {
    let key = random_key();
    let server = one_finding_server(&key);
    let gw = two_target_gateway(&key, &server);
    let file = gw.dir.path("config.toml");
    fs::write(&file, "check_deadline_seconds = 59\n").unwrap();
    refused(&gw.connect().send(RETEST), "config_invalid");
    let line = gw.records().pop().unwrap();
    assert_eq!(line["action"], "retest");
    assert_eq!(line["outputs"]["reason"], "config_invalid");
    assert_eq!(server.connections(), 0);
    // The keys of fix_plan are not required.
    let deadline = format!("{}check_deadline_seconds = 60\n", feed_dir(&gw.dir));
    fs::write(&file, deadline).unwrap();
    let response = run_retest(&mut gw.connect());
    assert_eq!(response["status"]["state"], "complete");
}

/// The lines of a re-test change neither `report` nor a later `fix_plan`.
#[test]
fn a_retest_leaves_report_and_fix_plan() {
    let (gw, server) = fix_gateway(&primary_group(), NO_GROUP, "enabled");
    let mut client = gw.connect();
    run_check(&mut client, r#"{"op":"check"}"#);
    let report = client.send(r#"{"op":"report"}"#);
    assert_eq!(report["exit"], 1);
    server.set_reply("inspect ssh_password_login", Reply::value("disabled"));
    let from = gw.records().len();
    let response = run_retest(&mut client);
    retest_lines(&gw, &response, from);
    let after = client.send(r#"{"op":"report"}"#);
    assert_eq!(after["targets"], report["targets"]);
    assert_eq!(after["exit"], 1);
    server.set_reply("inspect ssh_password_login", Reply::value("enabled"));
    plan_id(&mut client);
    let run = run_check(&mut client, r#"{"op":"check"}"#);
    let after = client.send(r#"{"op":"report"}"#);
    assert_eq!(after["targets"][0]["corr"], run["corr"]);
}

#[test]
fn retest_with_an_invalid_scope_file() {
    let key = random_key();
    let dir = prepare(Some("[[target]]\nname = 5\n"), Some(&key));
    checked_record(&dir, &closed("web-1", "ssh-password-login"));
    let gw = Gateway::start_in(dir, &primary_group(), NO_GROUP);
    let fp = refused(&gw.connect().send(RETEST), "scope_file_invalid");
    let lines = gw.records();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[2]["kind"], "refusal");
    assert_eq!(lines[2]["action"], "retest");
    assert_eq!(lines[2]["outputs"]["reason"], "scope_file_invalid");
    assert!(lines[2]["outputs"]["detail"].is_string());
    assert_eq!(evidence::verify_chain(&gw.record).unwrap(), fp);
}

#[test]
fn retest_runs_while_stopped_and_refuses_an_unreadable_record() {
    let key = random_key();
    let server = check_server(
        &key,
        Reply::value("enabled"),
        "absent",
        "not-listening",
        "1.1.3-0+deb13u1",
    );
    let dir = prepare(Some(&server.target("web-1", &server.host_key)), Some(&key));
    checked_record(&dir, &closed("web-1", "ssh-password-login"));
    let gw = Gateway::start_in(dir, &primary_group(), NO_GROUP);
    let mut client = gw.connect();
    controlled(&client.send(STOP), true);
    let response = run_retest(&mut client);
    let lines = retest_lines(&gw, &response, 3);
    assert_retest_lines(
        &lines,
        &[
            ("web-1", RELEASE_CHECK, release_state("debian 13")),
            ("web-1", "firewall-seawall-tables-loaded", "clean"),
            ("web-1", "package-below-fixed", "clean"),
            ("web-1", "ssh-password-login", "finding"),
        ],
    );

    // An edit of an earlier line breaks the chain: retest reads nothing and runs nothing.
    let file = gw.record.join("evidence-000001.jsonl");
    let text = fs::read_to_string(&file).unwrap();
    let edited = text.replacen("2026-12-18T09:00:00Z", "2026-12-18T09:00:01Z", 1);
    assert_ne!(text, edited);
    fs::write(&file, edited).unwrap();
    let seen = server.commands().len();
    let response = run_retest(&mut client);
    assert_eq!(response["ok"], false, "{response}");
    assert_eq!(response["error"], "record_unreadable");
    let lines = evidence::read_all(&gw.record).unwrap();
    let last = lines.last().unwrap();
    assert_eq!(last["kind"], "refusal");
    assert_eq!(last["action"], "retest");
    assert_eq!(last["outputs"]["reason"], "record_unreadable");
    assert!(last["outputs"]["detail"].is_string());
    assert_eq!(server.commands().len(), seen);
}

// --- another record at the path ----------------------------------------------------------------

/// What comes to the path of the record while the gateway runs.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Other {
    Empty,
    Older,
    Foreign,
}

const OTHERS: [Other; 3] = [Other::Empty, Other::Older, Other::Foreign];

/// The names and the bytes of the files in a folder.
fn content_of(dir: &Path) -> BTreeMap<PathBuf, String> {
    let entries = fs::read_dir(dir).unwrap().map(|e| e.unwrap());
    entries
        .map(|e| (e.file_name().into(), fs::read_to_string(e.path()).unwrap()))
        .collect()
}

/// Two folders that change places: the record of a gateway and another one.
struct Swap {
    record: PathBuf,
    /// Where the other folder waits.
    other: PathBuf,
    /// Where the right record is while the other folder is in its place.
    away: PathBuf,
}

impl Swap {
    /// Makes the other folder. An older copy has the record of now, so the caller writes a line
    /// before the swap.
    fn new(gw: &Gateway, kind: Other) -> Swap {
        let other = gw.dir.path("other");
        fs::create_dir(&other).unwrap();
        let foreign = TempDir::new();
        let from = match kind {
            Other::Empty => None,
            Other::Older => Some(gw.record.clone()),
            Other::Foreign => {
                checked_record(&foreign, &closed("db-1", "ssh-password-login"));
                Some(foreign.path("record"))
            }
        };
        for file in from.iter().flat_map(|r| evidence::record_files(r).unwrap()) {
            fs::copy(&file, other.join(file.file_name().unwrap())).unwrap();
        }
        Swap {
            record: gw.record.clone(),
            other,
            away: gw.dir.path("away"),
        }
    }

    /// Puts the other folder in the place of the record.
    fn swap(&self) {
        fs::rename(&self.record, &self.away).unwrap();
        fs::rename(&self.other, &self.record).unwrap();
    }

    /// Puts the right record back.
    fn back(&self) {
        fs::rename(&self.record, &self.other).unwrap();
        fs::rename(&self.away, &self.record).unwrap();
    }
}

/// Asserts that the gateway writes a line now and after a restart, and that the chain is whole.
fn assert_goes_on(gw: &mut Gateway) {
    let approvers = primary_group();
    let status = r#"{"op":"status"}"#;
    let last = refused(&gw.connect().send(status), "not_available");
    assert_eq!(evidence::verify_chain(&gw.record).unwrap(), last);
    gw.restart(NO_GROUP, &approvers);
    let last = refused(&gw.connect().send(status), "not_available");
    assert_eq!(evidence::verify_chain(&gw.record).unwrap(), last);
}

#[test]
fn another_record_gets_no_line_of_any_operation() {
    let failed = json!({ "ok": false, "error": "record_failed" });
    for kind in OTHERS {
        let key = random_key();
        let server = one_finding_server(&key);
        let targets = ["web-1", "web-2", "web-3"];
        let scope = targets.map(|name| server.target(name, &server.host_key));
        let dir = feed_folder(Some(&scope.concat()), Some(&key));
        publish(&dir, feed::FIRST, "1.0-1", "1.0-1");
        let mut gw = Gateway::start_in(dir, NO_GROUP, &primary_group());
        let executor = FakeExecutor::ok(&gw);
        let mut client = gw.connect();
        let plan = |target: &str| {
            json!({ "op": "fix_plan", "target": target, "check": "ssh-password-login" }).to_string()
        };
        let [pending, applied] = ["web-1", "web-2"].map(|target| {
            let answer = client.send(&plan(target));
            assert_eq!(answer["ok"], true, "{answer}");
            answer["plan"]["plan_id"].as_str().unwrap().to_owned()
        });
        let answer = approve(&mut client, &applied);
        assert_eq!(answer["state"], "applied", "{answer}");
        let block = block_of(&mut client, &pending);
        let signature = signing::sign(block.as_bytes(), APPROVER);
        add_and_approve(&mut client, &check_file("a", &["curl"]));
        let swap = Swap::new(&gw, kind);
        let draft = add(&mut client, &check_file("b", &["curl"]));
        // An import has something to write.
        publish(&gw.dir, feed::SECOND, "2.0-1", "2.0-1");
        let applies = || executor.ops().iter().filter(|op| *op == "apply").count();
        assert_eq!(applies(), 1);

        let right = content_of(&gw.record);
        swap.swap();
        let other = content_of(&gw.record);
        let config = gw.dir.path("config.toml");
        let good = fs::read_to_string(&config).unwrap();
        fs::write(&config, "check_deadline_seconds = 59\n").unwrap();
        // Its refusal is the only line that this operation writes.
        assert_eq!(client.send(ADVISORIES), failed, "{kind:?}");
        fs::write(&config, good).unwrap();
        for request in [
            r#"{"op":"status"}"#,
            r#"{"op":"scope_check"}"#,
            r#"{"op":"check"}"#,
            RETEST,
            r#"{"op":"report","target":"web-9"}"#,
            r#"{"op":"fix_settle","target":"web-9"}"#,
            &plan("web-3"),
            &signed(&pending, &signature),
            STOP,
            RESUME,
            IMPORT,
            &draft_add(&check_file("c", &["curl"])),
            &check_approve(&draft),
            &check_withdraw("a"),
        ] {
            assert_eq!(client.send(request), failed, "{kind:?} {request}");
            assert_eq!(content_of(&gw.record), other, "{kind:?} {request}");
        }
        assert_eq!(applies(), 1);
        // A failed intent never keeps a change on the target.
        let mut reversed = failed.clone();
        reversed["plan_id"] = json!(applied);
        reversed["state"] = json!("reversed");
        assert_eq!(client.send(&reverse(&applied)), reversed, "{kind:?}");
        assert_eq!(executor.ops().last().unwrap(), "reverse");
        assert_eq!(content_of(&gw.record), other, "{kind:?}");

        swap.back();
        assert_eq!(content_of(&gw.record), right, "{kind:?}");
        drop(client);
        // No refused request changed the state: the file is still approved, and the plan pending.
        accepted(&gw.connect().send(&check_withdraw("a")));
        let answer = gw.connect().send(&signed(&pending, &signature));
        assert_eq!(answer["state"], "applied", "{answer}");
        assert_goes_on(&mut gw);
    }
}

/// An answer from the record is of the record that the gateway writes to, or there is none.
#[test]
fn another_record_gives_no_status_and_no_report() {
    let key = random_key();
    let server = one_finding_server(&key);
    let scope = server.target("web-1", &server.host_key);
    for kind in OTHERS {
        let mut gw = Gateway::start_with(NO_GROUP, &primary_group(), Some(&scope), Some(&key));
        let mut client = gw.connect();
        let run = run_check(&mut client, r#"{"op":"check"}"#);
        let corr = run["corr"].as_str().unwrap();
        let swap = Swap::new(&gw, kind);
        refused(&client.send(r#"{"op":"status"}"#), "not_available");
        swap.swap();
        let other = content_of(&gw.record);
        let requests = [
            status_of(corr),
            results_of(corr, "web-1"),
            r#"{"op":"report"}"#.to_owned(),
        ];
        for request in &requests {
            let answer = client.send(request);
            assert_eq!(answer["error"], "record_unreadable", "{kind:?} {answer}");
            let detail = answer["detail"].as_str().unwrap();
            assert!(detail.contains("another folder"), "{detail}");
        }
        assert_eq!(content_of(&gw.record), other, "{kind:?}");
        swap.back();
        for request in &requests {
            assert_eq!(client.send(request)["ok"], true, "{kind:?} {request}");
        }
        drop(client);
        assert_goes_on(&mut gw);
    }
}

#[test]
fn a_run_writes_no_line_to_another_record() {
    let key = random_key();
    let server = one_finding_server(&key);
    let scope = server.target("web-1", &server.host_key);
    for request in [r#"{"op":"check"}"#, RETEST] {
        for kind in OTHERS {
            let dir = prepare(Some(&scope), Some(&key));
            checked_record(&dir, &closed("web-1", "ssh-password-login"));
            let mut gw = Gateway::start_in(dir, NO_GROUP, &primary_group());
            let mut client = gw.connect();
            let swap = Swap::new(&gw, kind);
            server.hold_command("inspect batch");
            let corr = corr_of(&client.send(request));
            wait_checking(&mut client, &corr);
            swap.swap();
            let other = content_of(&gw.record);
            server.release_command("inspect batch");
            // The run leaves the table, so its status needs the record, which is not there.
            let start = Instant::now();
            while client.send(&status_of(&corr))["error"] != "record_unreadable" {
                assert!(start.elapsed() < PROGRESS_TIMEOUT, "the run did not end");
                thread::sleep(Duration::from_millis(20));
            }
            assert_eq!(content_of(&gw.record), other, "{kind:?} {request}");

            swap.back();
            let status = client.send(&status_of(&corr));
            assert_eq!(status["state"], "interrupted", "{kind:?} {status}");
            let status = {
                let corr = corr_of(&client.send(request));
                wait_run(&mut client, &corr)
            };
            assert_eq!(status["state"], "complete", "{kind:?} {status}");
            drop(client);
            assert_goes_on(&mut gw);
        }
    }
}

/// The record is replaced while the executor applies a fix. The fix goes on to its end, and the next
/// start finds the action without its outcome.
#[test]
fn a_fix_writes_no_line_to_another_record() {
    for kind in OTHERS {
        let (mut gw, _server) = fix_gateway(NO_GROUP, &primary_group(), "enabled");
        let mut client = gw.connect();
        let id = plan_id(&mut client);
        let swap = Arc::new(Swap::new(&gw, kind));
        let own = Arc::clone(&swap);
        let _executor = FakeExecutor::start(
            &gw,
            Box::new(move |request| {
                if request["op"] == "apply" {
                    own.swap();
                }
                ok_answer(request)
            }),
        );
        let other = content_of(&swap.other);
        let answer = approve(&mut client, &id);
        assert_eq!(
            answer,
            json!({ "ok": false, "error": "record_failed", "plan_id": id, "state": "applied" }),
            "{kind:?}"
        );
        assert_eq!(content_of(&gw.record), other, "{kind:?}");

        swap.back();
        drop(client);
        let before = gw.records().len();
        assert_eq!(gw.records()[before - 1]["kind"], "intent");
        gw.restart(NO_GROUP, &primary_group());
        let lines = gw.records();
        assert_eq!(lines.len(), before + 1, "{kind:?}");
        assert_eq!(lines[before]["kind"], "outcome");
        assert_eq!(lines[before]["corr"], id.as_str());
        assert_eq!(lines[before]["inputs"]["op"], "recover");
        assert_goes_on(&mut gw);
    }
}

/// The writer opens the last record file for writing at the start, so the start fails and not the
/// first request.
#[test]
fn a_record_file_that_cannot_be_written_ends_the_start() {
    use std::os::unix::fs::PermissionsExt;
    if nix::unistd::geteuid().is_root() {
        skip::skip("root writes to a file of any mode");
        return;
    }
    let mut gw = approver_gateway();
    refused(&gw.connect().send(r#"{"op":"status"}"#), "not_available");
    let _ = gw.child.kill();
    let _ = gw.child.wait();
    let file = gw.record.join("evidence-000001.jsonl");
    let before = fs::read(&file).unwrap();
    let mode = fs::metadata(&file).unwrap().permissions();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o400)).unwrap();
    let mut child = command(&gw.socket, &gw.record, NO_GROUP, &primary_group())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    assert_eq!(wait_exit(&mut child).code(), Some(1));
    let mut stderr = String::new();
    let mut pipe = child.stderr.take().unwrap();
    pipe.read_to_string(&mut stderr).unwrap();
    let expected = "seawall-gatewayd: opening the record: ";
    assert!(stderr.starts_with(expected), "{stderr}");
    assert_eq!(fs::read(&file).unwrap(), before);
    fs::set_permissions(&file, mode).unwrap();
    gw.restart(NO_GROUP, &primary_group());
    assert_goes_on(&mut gw);
}

// --- advisories_import and advisories_status --------------------------------------------------

const IMPORT: &str = r#"{"op":"advisories_import"}"#;
const ADVISORIES: &str = r#"{"op":"advisories_status"}"#;

/// The two releases of [`feed_config`], in its order.
const RELEASES: [&str; 2] = [feed::DEBIAN, feed::UBUNTU];

/// A configuration file with the feed folder of the test and one source for each of [`RELEASES`].
fn feed_config(dir: &TempDir) -> String {
    let url = "https://feed.invalid/data";
    format!(
        "{}advisories.sources = [\n\
         {{ release = \"{}\", format = \"debian-tracker\", url = \"{url}\" }},\n\
         {{ release = \"{}\", format = \"ubuntu-osv\", url = \"{url}\" }},\n]\n",
        config(dir, 30, 3600),
        feed::DEBIAN,
        feed::UBUNTU,
    )
}

/// A folder of [`prepare`] with the configuration file of [`feed_config`] and no feed yet.
fn feed_folder(scope: Option<&str>, key: Option<&PrivateKey>) -> TempDir {
    let dir = prepare(scope, key);
    fs::write(dir.path("config.toml"), feed_config(&dir)).unwrap();
    dir
}

/// A gateway in the folder, for an operator.
fn feed_gateway(dir: TempDir) -> Gateway {
    Gateway::start_in(dir, &primary_group(), NO_GROUP)
}

/// Writes a generation with these versions of the data of [`RELEASES`] into the feed folder.
fn publish(dir: &TempDir, name: &str, debian: &str, ubuntu: &str) {
    let versions = [(feed::DEBIAN, debian), (feed::UBUNTU, ubuntu)];
    feed::good_generation(&dir.path("feed"), name, feed::TIME, &versions);
}

/// The SHA-256 of the test data of a release with this version.
fn data_sum(id: &str, version: &str) -> String {
    feed::sha256(&feed::release_file(id, version))
}

/// The `releases` of a good answer to one of the two requests.
fn releases(client: &mut Client, request: &str) -> Vec<Value> {
    let answer = client.send(request);
    assert_eq!(answer["ok"], true, "{answer}");
    let releases = answer["releases"].as_array().unwrap().clone();
    let ids: Vec<&Value> = releases.iter().map(|r| &r["release"]).collect();
    assert_eq!(ids, RELEASES);
    releases
}

/// The reason of each release in the answer to `advisories_import`.
fn import_reasons(client: &mut Client) -> Vec<Value> {
    let answered = releases(client, IMPORT);
    answered.iter().map(|r| r["reason"].clone()).collect()
}

/// The record lines with action `import`.
fn import_lines(gw: &Gateway) -> Vec<Value> {
    let mut lines = gw.records();
    lines.retain(|line| line["action"] == "import");
    lines
}

/// The answers of both requests when there is no data.
fn assert_no_data(client: &mut Client) {
    for (i, release) in releases(client, IMPORT).iter().enumerate() {
        let expected = json!({
            "release": RELEASES[i],
            "imported": false,
            "reason": "no_advisory_data",
            "sha256": null,
            "data_time": null,
            "older_than": null,
            "entries": null,
        });
        assert_eq!(*release, expected);
    }
    for (i, release) in releases(client, ADVISORIES).iter().enumerate() {
        let expected = json!({
            "release": RELEASES[i],
            "source": null,
            "data_time": null,
            "age_hours": null,
            "stale": null,
            "entries": null,
            "sha256": null,
        });
        assert_eq!(*release, expected);
    }
}

#[test]
fn an_import_on_request_writes_one_line_for_each_release() {
    let gw = feed_gateway(feed_folder(Some(""), None));
    let mut client = gw.connect();
    publish(&gw.dir, feed::FIRST, "1.0-1", "1.0-2");
    let sums = [
        data_sum(feed::DEBIAN, "1.0-1"),
        data_sum(feed::UBUNTU, "1.0-2"),
    ];
    let answer = client.send(IMPORT);
    for (i, release) in answer["releases"].as_array().unwrap().iter().enumerate() {
        let expected = json!({
            "release": RELEASES[i],
            "imported": true,
            "reason": null,
            "sha256": sums[i],
            "data_time": feed::TIME,
            "older_than": null,
            "entries": 1,
        });
        assert_eq!(*release, expected);
    }

    let lines = gw.records();
    assert_eq!(lines.len(), 2);
    for (i, line) in lines.iter().enumerate() {
        assert_eq!(line["kind"], "data_import");
        assert_eq!(line["action"], "import");
        assert_eq!(line["component"], "gateway");
        assert_eq!(line["target"], RELEASES[i]);
        assert_eq!(line["state"], Value::Null);
        assert_eq!(line["corr"], lines[0]["corr"]);
        assert_eq!(line["corr"].as_str().unwrap().len(), 17);
        assert_eq!(line["inputs"]["generation"], feed::FIRST);
        assert_eq!(line["inputs"]["caller"]["role"], "operator");
        assert_eq!(
            line["inputs"]["request"],
            json!({ "op": "advisories_import" })
        );
        let expected = json!({
            "url": "https://feed.invalid/data",
            "sha256": sums[i],
            "fetch_time": feed::TIME,
            "feed_time": null,
            "data_time": feed::TIME,
            "entries": 1,
            "form_version": 1,
        });
        assert_eq!(line["outputs"], expected);
    }

    for (i, release) in releases(&mut client, ADVISORIES).iter().enumerate() {
        assert_eq!(release["source"], "feed");
        assert_eq!(release["data_time"], feed::TIME);
        assert!(release["age_hours"].is_u64(), "{release}");
        assert!(release["stale"].is_boolean(), "{release}");
        assert_eq!(release["entries"], 1);
        assert_eq!(release["sha256"], sums[i].as_str());
    }
    // The status writes no line, and both readers accept the record.
    assert_eq!(gw.records().len(), 2);
    let last = assert_record_accepted(&gw);
    assert_eq!(answer["fingerprint"], last.as_str());
    // An import that finds no change writes no line, so its answer has no fingerprint.
    assert!(client.send(IMPORT).get("fingerprint").is_none());
}

/// Asserts that both verifiers accept the record, and returns its last fingerprint.
fn assert_record_accepted(gw: &Gateway) -> String {
    let last = evidence::verify_chain(&gw.record).unwrap();
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/verify_chain.py");
    let out = Command::new("python3")
        .arg(script)
        .arg(&gw.record)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{text}");
    assert!(text.contains(&last), "{text}");
    last
}

/// Sends an import that the gateway refuses, and asserts that the data in use stays. It returns
/// the refusal line, which is the only new line of the record.
fn refused_import(gw: &Gateway, client: &mut Client, cause: &str) -> Value {
    let before = releases(client, ADVISORIES);
    let count = gw.records().len();
    let answer = client.send(IMPORT);
    assert_eq!(answer["ok"], true, "{answer}");
    assert_eq!(
        answer["releases"][0]["reason"], "advisory_parse_failed",
        "{answer}"
    );
    assert_eq!(answer["releases"][0]["imported"], false);
    assert_eq!(answer["releases"][0]["sha256"], before[0]["sha256"]);
    let after = releases(client, ADVISORIES);
    assert_eq!(after[0]["sha256"], before[0]["sha256"]);
    assert_eq!(after[0]["data_time"], before[0]["data_time"]);
    assert_eq!(after[0]["source"], before[0]["source"]);
    let mut lines = gw.records().split_off(count);
    let refusals = lines.iter().filter(|l| l["kind"] == "refusal").count();
    assert_eq!(refusals, 1, "{lines:?}");
    let line = lines.remove(0);
    assert_eq!(line["kind"], "refusal");
    assert_eq!(line["action"], "import");
    assert_eq!(line["state"], Value::Null);
    let outputs = &line["outputs"];
    assert_eq!(outputs["reason"], "advisory_parse_failed");
    assert_eq!(outputs["cause"], cause, "{line}");
    assert_eq!(outputs["source"], "feed");
    let detail = outputs["detail"].as_str().unwrap();
    assert!((1..=200).contains(&detail.len()), "{detail}");
    line
}

/// A link that leads outside the feed folder is refused, and nothing outside it is read: the
/// folder there holds complete good data with a version that must not appear anywhere.
#[test]
fn a_link_out_of_the_feed_folder_is_refused() {
    let dir = feed_folder(Some(""), None);
    publish(&dir, feed::FIRST, "1.0-1", "1.0-1");
    let gw = feed_gateway(dir);
    let mut client = gw.connect();
    let feed = gw.dir.path("feed");
    let outside = gw.dir.path("outside");
    let versions = [(feed::DEBIAN, "6.6.6-1"), (feed::UBUNTU, "6.6.6-1")];
    let good = feed::good_generation(&outside, feed::SECOND, feed::TIME, &versions);
    let absolute = good.to_str().unwrap().to_string();
    for target in [
        "../outside/generations/20261202T000000Z",
        absolute.as_str(),
        "generations/../../outside/generations/20261202T000000Z",
        "generations/20261201T000000Z/../../../outside",
        "generations/.new",
        "generations/20261201T000000Z/",
        "generations",
        "20261201T000000Z",
    ] {
        feed::link_current(&feed, target);
        let line = refused_import(&gw, &mut client, "bad_current");
        assert_eq!(line["target"], Value::Null, "{target}");
        assert!(line["outputs"].get("generation").is_none(), "{target}");
    }

    // `current` is a file.
    fs::remove_file(feed.join("current")).unwrap();
    fs::write(feed.join("current"), "generations/20261201T000000Z").unwrap();
    refused_import(&gw, &mut client, "bad_current");

    // The generation is a link, and then its parent is one.
    let named = |line: Value| assert_eq!(line["outputs"]["generation"], feed::SECOND);
    let inside = feed::generation(&feed, feed::SECOND);
    std::os::unix::fs::symlink(&good, &inside).unwrap();
    feed::link_current(&feed, "generations/20261202T000000Z");
    named(refused_import(&gw, &mut client, "bad_current"));
    fs::rename(feed.join("generations"), feed.join("aside")).unwrap();
    named(refused_import(&gw, &mut client, "bad_current"));
    std::os::unix::fs::symlink(outside.join("generations"), feed.join("generations")).unwrap();
    named(refused_import(&gw, &mut client, "bad_current"));

    let sum = data_sum(feed::DEBIAN, "6.6.6-1");
    let text = json!([gw.records(), client.send(ADVISORIES)]).to_string();
    assert!(!text.contains("6.6.6-1"), "{text}");
    assert!(!text.contains(&sum), "{text}");
    assert!(!text.contains("outside"), "{text}");
}

/// A `meta.json` that breaks the form refuses the whole generation.
#[test]
fn a_bad_meta_file_refuses_the_generation() {
    let dir = feed_folder(Some(""), None);
    publish(&dir, feed::FIRST, "1.0-1", "1.0-1");
    let gw = feed_gateway(dir);
    let mut client = gw.connect();
    publish(&gw.dir, feed::SECOND, "2.0-1", "2.0-1");
    let path = feed::generation(&gw.dir.path("feed"), feed::SECOND).join("meta.json");
    let good = fs::read_to_string(&path).unwrap();
    let cases = [
        (" ".repeat(64 * 1024 + 1), "too_large"),
        (String::new(), "form"),
        ("{".into(), "form"),
        (
            good.replace("\"form_version\":1", "\"form_version\":2"),
            "form",
        ),
        (good.replace(feed::SECOND, feed::THIRD), "form"),
        (good.replace("\"entries\":1", "\"entries\":200001"), "form"),
    ];
    for (text, cause) in cases {
        assert_ne!(text, good);
        fs::write(&path, text).unwrap();
        let line = refused_import(&gw, &mut client, cause);
        assert_eq!(line["target"], Value::Null);
        assert_eq!(line["outputs"]["generation"], feed::SECOND);
        let ubuntu = &releases(&mut client, ADVISORIES)[1];
        assert_eq!(ubuntu["sha256"], data_sum(feed::UBUNTU, "1.0-1"));
    }
    fs::remove_file(&path).unwrap();
    refused_import(&gw, &mut client, "form");
    fs::write(&path, good).unwrap();
    assert_eq!(import_reasons(&mut client), [Value::Null, Value::Null]);
}

/// A bad release file refuses its release, and the good release beside it is imported.
#[test]
fn a_bad_release_file_refuses_only_its_release() {
    let dir = feed_folder(Some(""), None);
    publish(&dir, feed::FIRST, "1.0-1", "1.0-1");
    let gw = feed_gateway(dir);
    let mut client = gw.connect();
    let feed_path = gw.dir.path("feed");
    let mut n = 0;
    // Writes a generation whose Debian file has these bytes. The Ubuntu data is new each time.
    let mut write = |debian: Vec<u8>| {
        n += 1;
        let ubuntu = feed::release_file(feed::UBUNTU, &format!("2.0-{n}"));
        let sum = feed::sha256(&ubuntu);
        let files = [(feed::DEBIAN, debian), (feed::UBUNTU, ubuntu)];
        let meta = feed::meta(feed::SECOND, feed::TIME, &files);
        let folder = feed::write_generation(&feed_path, feed::SECOND, &meta, &files);
        (folder, meta, sum)
    };
    let mut check = |cause: &str, ubuntu: &str| {
        let line = refused_import(&gw, &mut client, cause);
        assert_eq!(line["target"], feed::DEBIAN);
        assert_eq!(line["outputs"]["generation"], feed::SECOND);
        let status = releases(&mut client, ADVISORIES);
        assert_eq!(status[1]["sha256"], ubuntu, "{status:?}");
        assert_eq!(status[0]["sha256"], data_sum(feed::DEBIAN, "1.0-1"));
        line
    };
    let good = feed::release_file(feed::DEBIAN, "2.0-1");
    let debian = "debian-13.json";

    let mut ids: Value = serde_json::from_slice(&good).unwrap();
    ids["entries"][0]["ids"] = (0..10_001).map(|i| format!("CVE-2026-{i:05}")).collect();
    let bad_files = [
        b"{".to_vec(),
        ids.to_string().into_bytes(),
        feed::release_file(feed::UBUNTU, "2.0-1"),
        feed::release_file(feed::DEBIAN, "not a version"),
    ];
    for (i, bytes) in bad_files.into_iter().enumerate() {
        let (_, _, ubuntu) = write(bytes);
        let line = check("form", &ubuntu);
        if i == 1 {
            let detail = line["outputs"]["detail"].as_str().unwrap();
            assert!(detail.contains("10000"), "{detail}");
        }
    }

    // The file is not the one that `meta.json` describes.
    let (folder, _, ubuntu) = write(good.clone());
    fs::write(folder.join(debian), &good[..good.len() - 1]).unwrap();
    check("checksum", &ubuntu);
    let (folder, mut meta, ubuntu) = write(good.clone());
    meta["releases"][feed::DEBIAN]["entries"] = json!(2);
    fs::write(folder.join("meta.json"), meta.to_string()).unwrap();
    check("form", &ubuntu);

    // The file is too large, absent, a link and a FIFO, which must not make the gateway wait.
    let (folder, _, ubuntu) = write(good.clone());
    let large = fs::File::create(folder.join(debian)).unwrap();
    large.set_len(64 * 1024 * 1024 + 1).unwrap();
    check("too_large", &ubuntu);
    let (folder, _, ubuntu) = write(good.clone());
    fs::remove_file(folder.join(debian)).unwrap();
    check("form", &ubuntu);
    let (folder, _, ubuntu) = write(good.clone());
    fs::rename(folder.join(debian), gw.dir.path("good.json")).unwrap();
    std::os::unix::fs::symlink(gw.dir.path("good.json"), folder.join(debian)).unwrap();
    check("form", &ubuntu);
    let (folder, _, ubuntu) = write(good.clone());
    fs::remove_file(folder.join(debian)).unwrap();
    let made = Command::new("mkfifo")
        .arg(folder.join(debian))
        .status()
        .unwrap();
    assert!(made.success());
    check("form", &ubuntu);
}

/// A release that the generation does not list, or lists with no entry, is no refusal.
#[test]
fn a_release_with_no_data_in_the_generation_keeps_its_data() {
    let dir = feed_folder(Some(""), None);
    publish(&dir, feed::FIRST, "1.0-1", "1.0-1");
    let gw = feed_gateway(dir);
    let mut client = gw.connect();
    let count = gw.records().len();
    let feed_path = gw.dir.path("feed");
    let files = [(feed::UBUNTU, feed::release_file(feed::UBUNTU, "1.0-1"))];
    let mut meta = feed::meta(feed::SECOND, feed::TIME, &files);
    for listed in [false, true] {
        if listed {
            meta["releases"][feed::DEBIAN] = feed::release_meta(b"", feed::TIME);
            meta["releases"][feed::DEBIAN]["entries"] = json!(0);
        }
        feed::write_generation(&feed_path, feed::SECOND, &meta, &files);
        let reasons = import_reasons(&mut client);
        assert_eq!(reasons, ["no_advisory_data", "unchanged"]);
        let status = releases(&mut client, ADVISORIES);
        assert_eq!(status[0]["sha256"], data_sum(feed::DEBIAN, "1.0-1"));
    }
    assert_eq!(gw.records().len(), count);
}

#[test]
fn the_kept_copy_is_in_use_after_a_restart_without_the_feed() {
    let dir = feed_folder(Some(""), None);
    publish(&dir, feed::FIRST, "1.0-1", "1.0-1");
    let mut gw = feed_gateway(dir);
    let lines = import_lines(&gw);
    assert_eq!(lines.len(), 2);
    for line in &lines {
        assert_eq!(line["kind"], "data_import");
        assert_eq!(
            line["inputs"],
            json!({ "op": "import", "generation": feed::FIRST })
        );
        assert_eq!(line["corr"], lines[0]["corr"]);
    }
    fs::remove_dir_all(gw.dir.path("feed")).unwrap();
    gw.restart(&primary_group(), NO_GROUP);
    let mut client = gw.connect();
    for (id, release) in RELEASES.iter().zip(releases(&mut client, ADVISORIES)) {
        assert_eq!(release["source"], "kept_copy");
        assert_eq!(release["sha256"], data_sum(id, "1.0-1"));
        assert_eq!(release["data_time"], feed::TIME);
    }
    let reasons = import_reasons(&mut client);
    assert_eq!(reasons, ["no_advisory_data", "no_advisory_data"]);
    assert_eq!(import_lines(&gw).len(), 2);

    // The feed is back with the same data: its source changes, and no line comes.
    publish(&gw.dir, feed::SECOND, "1.0-1", "1.0-1");
    assert_eq!(import_reasons(&mut client), ["unchanged", "unchanged"]);
    assert_eq!(releases(&mut client, ADVISORIES)[0]["source"], "feed");
    assert_eq!(import_lines(&gw).len(), 2);
}

#[test]
fn a_gateway_without_any_data_starts_and_says_so() {
    let key = random_key();
    let server = one_finding_server(&key);
    let scope = server.target("web-1", &server.host_key);
    let gw = feed_gateway(feed_folder(Some(&scope), Some(&key)));
    let mut client = gw.connect();
    assert_no_data(&mut client);
    let run = run_check(&mut client, r#"{"op":"check"}"#);
    assert_eq!(run["status"]["state"], "complete");
    // A feed folder with no link says the same.
    fs::create_dir(gw.dir.path("feed")).unwrap();
    assert_no_data(&mut client);
    assert!(import_lines(&gw).is_empty());
    // The next request finds the data, with no restart.
    publish(&gw.dir, feed::FIRST, "1.0-1", "1.0-1");
    assert_eq!(import_reasons(&mut client), [Value::Null, Value::Null]);
}

/// The `advisories` of the end line of a run.
fn data_of_run(gw: &Gateway, corr: &str) -> Value {
    let lines = gw.records();
    let end = lines.iter().rfind(|l| l["corr"] == corr).unwrap();
    assert_eq!(end["outputs"]["phase"], "complete", "{end}");
    end["outputs"]["advisories"].clone()
}

/// The `advisories` of a run that used these versions.
fn data_sums(debian: &str, ubuntu: &str) -> Value {
    json!({
        feed::DEBIAN: data_sum(feed::DEBIAN, debian),
        feed::UBUNTU: data_sum(feed::UBUNTU, ubuntu),
    })
}

#[test]
fn an_import_during_a_run_does_not_change_the_data_of_the_run() {
    let key = random_key();
    let server = one_finding_server(&key);
    let scope = server.target("web-1", &server.host_key);
    let dir = feed_folder(Some(&scope), Some(&key));
    publish(&dir, feed::FIRST, "1.0-1", "1.0-1");
    let gw = feed_gateway(dir);
    let mut client = gw.connect();
    server.hold_command("inspect batch");
    let corr = corr_of(&client.send(r#"{"op":"check"}"#));
    wait_checking(&mut client, &corr);

    publish(&gw.dir, feed::SECOND, "2.0-1", "1.0-1");
    assert_eq!(
        import_reasons(&mut client),
        [Value::Null, json!("unchanged")]
    );
    let status = releases(&mut client, ADVISORIES);
    assert_eq!(status[0]["sha256"], data_sum(feed::DEBIAN, "2.0-1"));

    server.release_command("inspect batch");
    wait_run(&mut client, &corr);
    assert_eq!(data_of_run(&gw, &corr), data_sums("1.0-1", "1.0-1"));
    let next = run_check(&mut client, r#"{"op":"check"}"#);
    let next = next["corr"].as_str().unwrap();
    assert_eq!(data_of_run(&gw, next), data_sums("2.0-1", "1.0-1"));
}

#[test]
fn the_same_data_writes_no_second_line() {
    let gw = feed_gateway(feed_folder(Some(""), None));
    let mut client = gw.connect();
    publish(&gw.dir, feed::FIRST, "1.0-1", "1.0-1");
    assert_eq!(import_reasons(&mut client), [Value::Null, Value::Null]);
    assert_eq!(import_reasons(&mut client), ["unchanged", "unchanged"]);

    // A new download of the same bytes moves the data time only.
    let versions = [(feed::DEBIAN, "1.0-1"), (feed::UBUNTU, "1.0-1")];
    let feed_path = gw.dir.path("feed");
    feed::good_generation(&feed_path, feed::SECOND, feed::LATER, &versions);
    let answer = releases(&mut client, IMPORT);
    assert_eq!(answer[0]["reason"], "unchanged");
    assert_eq!(answer[0]["imported"], false);
    assert_eq!(answer[0]["data_time"], feed::LATER);
    assert_eq!(import_lines(&gw).len(), 2);

    // The kept copy has the new time too.
    fs::remove_dir_all(&feed_path).unwrap();
    drop(client);
    let mut gw = gw;
    gw.restart(&primary_group(), NO_GROUP);
    let status = releases(&mut gw.connect(), ADVISORIES);
    assert_eq!(status[0]["source"], "kept_copy");
    assert_eq!(status[0]["data_time"], feed::LATER);
    assert_eq!(import_lines(&gw).len(), 2);
}

/// Older data is accepted, and the answer and the record line name the newer data time.
#[test]
fn older_data_replaces_newer_data_and_says_so() {
    let dir = feed_folder(Some(""), None);
    let feed_path = dir.path("feed");
    let write = |name: &str, time: &str, debian: &str| {
        let versions = [(feed::DEBIAN, debian), (feed::UBUNTU, "1.0-1")];
        feed::good_generation(&feed_path, name, time, &versions);
    };
    write(feed::FIRST, feed::LATER, "2.0-1");
    let gw = feed_gateway(dir);
    let mut client = gw.connect();

    write(feed::SECOND, feed::TIME, "1.0-1");
    let answer = releases(&mut client, IMPORT);
    let expected = json!({
        "release": feed::DEBIAN,
        "imported": true,
        "reason": null,
        "sha256": data_sum(feed::DEBIAN, "1.0-1"),
        "data_time": feed::TIME,
        "older_than": feed::LATER,
        "entries": 1,
    });
    assert_eq!(answer[0], expected);
    // The same bytes with an older time: the answer says so, and there is no new data to record.
    assert_eq!(answer[1]["reason"], "unchanged");
    assert_eq!(answer[1]["data_time"], feed::TIME);
    assert_eq!(answer[1]["older_than"], feed::LATER);
    let lines = import_lines(&gw);
    assert_eq!(lines.len(), 3);
    for line in &lines[..2] {
        assert!(line["outputs"].get("older_than").is_none(), "{line}");
    }
    assert_eq!(lines[2]["target"], feed::DEBIAN);
    assert_eq!(lines[2]["outputs"]["data_time"], feed::TIME);
    assert_eq!(lines[2]["outputs"]["older_than"], feed::LATER);

    // The step back is told once. Other bytes of the same time and newer data are none.
    let steps = [
        (feed::SECOND, feed::TIME, "1.0-1", "unchanged"),
        (feed::THIRD, feed::TIME, "1.5-1", ""),
        (feed::FIRST, feed::LATER, "2.0-1", ""),
    ];
    for (name, time, debian, reason) in steps {
        write(name, time, debian);
        let answer = releases(&mut client, IMPORT);
        assert_eq!(answer[0]["reason"].as_str().unwrap_or(""), reason);
        for release in &answer {
            assert_eq!(release["older_than"], Value::Null, "{release}");
        }
    }
    let lines = import_lines(&gw);
    assert_eq!(lines.len(), 5);
    for line in &lines[3..] {
        assert!(line["outputs"].get("older_than").is_none(), "{line}");
    }
    assert_record_accepted(&gw);
}

/// The kept copy that the gateway loads at its start is data in use, so older data in the feed
/// folder is a step back from it.
#[test]
fn older_data_after_a_restart_is_older_than_the_kept_copy() {
    let dir = feed_folder(Some(""), None);
    let versions = |version| [(feed::DEBIAN, version), (feed::UBUNTU, version)];
    let feed_path = dir.path("feed");
    feed::good_generation(&feed_path, feed::SECOND, feed::LATER, &versions("2.0-1"));
    let mut gw = feed_gateway(dir);
    feed::good_generation(&feed_path, feed::FIRST, feed::TIME, &versions("1.0-1"));
    gw.restart(&primary_group(), NO_GROUP);
    let lines = import_lines(&gw);
    assert_eq!(lines.len(), 4);
    for line in &lines[2..] {
        assert_eq!(line["inputs"]["generation"], feed::FIRST);
        assert_eq!(line["outputs"]["data_time"], feed::TIME);
        assert_eq!(line["outputs"]["older_than"], feed::LATER);
    }
    let status = releases(&mut gw.connect(), ADVISORIES);
    assert_eq!(status[0]["source"], "feed");
    assert_eq!(status[0]["sha256"], data_sum(feed::DEBIAN, "1.0-1"));
    assert_record_accepted(&gw);
}

#[test]
fn both_advisories_requests_need_a_role_and_no_approver() {
    let group = primary_group();
    for (operators, approvers) in [(group.as_str(), NO_GROUP), (NO_GROUP, group.as_str())] {
        let dir = feed_folder(Some(""), None);
        let gw = Gateway::start_in(dir, operators, approvers);
        let mut client = gw.connect();
        assert_no_data(&mut client);
        controlled(&client.send(STOP), true);
        assert_no_data(&mut client);
    }
    let dir = feed_folder(Some(""), None);
    publish(&dir, feed::FIRST, "1.0-1", "1.0-1");
    let gw = Gateway::start_in(dir, NO_GROUP, NO_GROUP);
    let mut client = gw.connect();
    let before = gw.records().len();
    let answer = client.send(IMPORT);
    refused(&answer, "no_role");
    assert!(answer.get("releases").is_none(), "{answer}");
    only_counted(&client.send(ADVISORIES));
    assert_eq!(gw.records().len(), before + 1);
}

#[test]
fn every_reader_of_the_configuration_checks_the_advisories_table() {
    let key = random_key();
    let server = one_finding_server(&key);
    let scope = server.target("web-1", &server.host_key);
    let dir = feed_folder(Some(&scope), Some(&key));
    publish(&dir, feed::FIRST, "1.0-1", "1.0-1");
    let mut gw = feed_gateway(dir);
    let file = gw.dir.path("config.toml");
    let good = fs::read_to_string(&file).unwrap();
    let mut client = gw.connect();
    assert_eq!(client.send(PLAN)["ok"], true);
    for request in [r#"{"op":"check"}"#, RETEST] {
        let run = client.send(request);
        wait_run(&mut client, &corr_of(&run));
    }
    for (line, word) in [
        ("advisories.other = 1\n", "other"),
        ("advisories.max_age_days = 0\n", "max_age_days"),
        ("advisories.max_age_days = 61\n", "max_age_days"),
        // A file that is half saved.
        ("advisories.max_age_days = ", ""),
    ] {
        fs::write(&file, format!("{good}{line}")).unwrap();
        for request in [r#"{"op":"check"}"#, RETEST, PLAN, IMPORT, ADVISORIES] {
            refused(&client.send(request), "config_invalid");
            let lines = gw.records();
            let detail = lines.last().unwrap()["outputs"]["detail"].as_str().unwrap();
            assert!(detail.contains(word), "{detail}");
        }
    }

    // A bad table does not stop the start. The kept copy is in use, and no feed is read.
    let count = gw.records().len();
    publish(&gw.dir, feed::SECOND, "2.0-1", "2.0-1");
    gw.restart(&primary_group(), NO_GROUP);
    assert_eq!(gw.records().len(), count);
    fs::write(&file, good).unwrap();
    let status = releases(&mut gw.connect(), ADVISORIES);
    assert_eq!(status[0]["source"], "kept_copy");
    assert_eq!(status[0]["sha256"], data_sum(feed::DEBIAN, "1.0-1"));
    assert_eq!(
        import_reasons(&mut gw.connect()),
        [Value::Null, Value::Null]
    );
}

/// The import of a run writes its lines with the `corr` of the run and action `import`. No reader
/// counts them for a target, also not for one with the name of a release.
#[test]
fn the_import_of_a_run_is_no_result_of_a_target() {
    let key = random_key();
    let server = one_finding_server(&key);
    let scope = server.target(feed::DEBIAN, &server.host_key);
    let gw = feed_gateway(feed_folder(Some(&scope), Some(&key)));
    let mut client = gw.connect();
    // A run without data, for the counts of one with data.
    let plain = run_check(&mut client, r#"{"op":"check"}"#);
    let report = client.send(r#"{"op":"report"}"#);
    let mut n = 0;
    for request in [r#"{"op":"check"}"#, RETEST] {
        // The Debian file is damaged, so the run writes a refusal and a `data_import` line.
        n += 1;
        publish(&gw.dir, feed::FIRST, "1.0-1", &format!("1.0-{n}"));
        let folder = feed::generation(&gw.dir.path("feed"), feed::FIRST);
        fs::write(folder.join("debian-13.json"), "{").unwrap();
        server.hold_command("inspect batch");
        let answer = client.send(request);
        let corr = corr_of(&answer);
        let going = wait_checking(&mut client, &corr);
        assert_eq!(going["targets"][0]["counts"]["refused"], 0, "{going}");
        server.release_command("inspect batch");
        let run = follow_run(&mut client, &answer);
        assert_eq!(run["status"]["state"], "complete");
        assert_eq!(run["status"]["targets"][0]["counts"]["refused"], 0, "{run}");
        let entries = run["lines"].as_array().unwrap();
        assert!(entries.iter().all(|e| e["state"] != "refused"), "{run}");
        if n == 1 {
            let counts = |run: &Value| run["status"]["targets"][0]["counts"].clone();
            assert_eq!(counts(&run), counts(&plain));
            assert_eq!(entries.len(), plain["lines"].as_array().unwrap().len());
        }

        let mut lines = gw.records();
        lines.retain(|l| l["corr"] == corr.as_str());
        let shape: Vec<(&Value, &Value, &Value)> = lines[..3]
            .iter()
            .map(|l| (&l["kind"], &l["action"], &l["target"]))
            .collect();
        let action = json!(serde_json::from_str::<Value>(request).unwrap()["op"]);
        assert_eq!(
            shape,
            [
                (&json!("run"), &action, &Value::Null),
                (&json!("refusal"), &json!("import"), &json!(feed::DEBIAN)),
                (
                    &json!("data_import"),
                    &json!("import"),
                    &json!(feed::UBUNTU)
                ),
            ]
        );
        assert_eq!(lines[1]["inputs"]["request"]["op"], action);
        let ubuntu = data_sum(feed::UBUNTU, &format!("1.0-{n}"));
        assert_eq!(
            data_of_run(&gw, &corr),
            json!({ feed::UBUNTU: ubuntu }),
            "the refused release has no data"
        );
    }
    let after = client.send(r#"{"op":"report"}"#);
    assert_eq!(after["exit"], report["exit"]);
    assert_eq!(
        after["targets"][0]["counts"],
        report["targets"][0]["counts"]
    );
    assert_eq!(
        after["targets"][0]["findings"],
        report["targets"][0]["findings"]
    );
}

#[test]
fn a_damaged_kept_copy_is_refused_at_start() {
    let dir = feed_folder(Some(""), None);
    publish(&dir, feed::FIRST, "1.0-1", "1.0-1");
    let mut gw = feed_gateway(dir);
    fs::rename(gw.dir.path("feed"), gw.dir.path("feed.away")).unwrap();
    let kept = gw.dir.path("kept");
    let data = kept.join(format!(
        "{}.{}.json",
        feed::DEBIAN,
        data_sum(feed::DEBIAN, "1.0-1")
    ));
    let meta = kept.join(format!("{}.meta.json", feed::DEBIAN));
    let (good_data, good_meta) = (fs::read(&data).unwrap(), fs::read(&meta).unwrap());
    type Damage<'a> = (&'a str, Box<dyn Fn() + 'a>);
    let cases: [Damage; 5] = [
        ("checksum", Box::new(|| fs::write(&data, "{").unwrap())),
        ("form", Box::new(|| fs::remove_file(&data).unwrap())),
        ("form", Box::new(|| fs::write(&meta, "{").unwrap())),
        (
            "form",
            Box::new(|| fs::write(&meta, r#"{"form_version":2}"#).unwrap()),
        ),
        ("form", Box::new(|| fs::remove_file(&meta).unwrap())),
    ];
    for (cause, damage) in cases {
        let count = gw.records().len();
        damage();
        gw.restart(&primary_group(), NO_GROUP);
        let lines = gw.records().split_off(count);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["kind"], "refusal");
        assert_eq!(lines[0]["action"], "import");
        assert_eq!(lines[0]["target"], feed::DEBIAN);
        assert_eq!(lines[0]["outputs"]["reason"], "advisory_parse_failed");
        assert_eq!(lines[0]["outputs"]["cause"], cause);
        assert_eq!(lines[0]["outputs"]["source"], "kept_copy");
        let status = releases(&mut gw.connect(), ADVISORIES);
        assert_eq!(status[0]["sha256"], Value::Null);
        assert_eq!(status[1]["source"], "kept_copy");
        fs::write(&data, &good_data).unwrap();
        fs::write(&meta, &good_meta).unwrap();
    }
    // The feed gives the data again, and the next import writes the copy.
    fs::remove_file(&meta).unwrap();
    fs::rename(gw.dir.path("feed.away"), gw.dir.path("feed")).unwrap();
    gw.restart(&primary_group(), NO_GROUP);
    assert_eq!(releases(&mut gw.connect(), ADVISORIES)[0]["source"], "feed");
    assert!(meta.is_file());
}

#[test]
fn an_import_without_a_kept_copy_stays_in_use() {
    let dir = feed_folder(Some(""), None);
    publish(&dir, feed::FIRST, "1.0-1", "1.0-1");
    // A file in the place of the folder: nothing can be written there.
    fs::write(dir.path("kept"), "").unwrap();
    let gw = feed_gateway(dir);
    let mut client = gw.connect();
    assert_eq!(import_reasons(&mut client), ["unchanged", "unchanged"]);
    assert_eq!(releases(&mut client, ADVISORIES)[0]["source"], "feed");
    let kept = gw.dir.path("kept");
    fs::remove_file(&kept).unwrap();
    assert_eq!(import_reasons(&mut client), ["unchanged", "unchanged"]);
    assert_eq!(fs::read_dir(&kept).unwrap().count(), 4);
    let imports = import_lines(&gw);
    let imports = imports.iter().filter(|l| l["kind"] == "data_import");
    assert_eq!(imports.count(), 2);
}

#[test]
fn a_kept_copy_with_a_new_record_gets_its_lines() {
    let dir = feed_folder(Some(""), None);
    publish(&dir, feed::FIRST, "1.0-1", "1.0-1");
    let mut gw = feed_gateway(dir);
    let first: Vec<Value> = import_lines(&gw)
        .iter()
        .map(|l| json!([l["kind"], l["target"], l["inputs"], l["outputs"]]))
        .collect();
    fs::remove_dir_all(gw.dir.path("feed")).unwrap();
    let _ = gw.child.kill();
    let _ = gw.child.wait();
    fs::remove_dir_all(&gw.record).unwrap();
    for _ in 0..2 {
        gw.restart(&primary_group(), NO_GROUP);
        let lines: Vec<Value> = import_lines(&gw)
            .iter()
            .map(|l| json!([l["kind"], l["target"], l["inputs"], l["outputs"]]))
            .collect();
        assert_eq!(lines, first);
        let status = releases(&mut gw.connect(), ADVISORIES);
        assert_eq!(status[0]["source"], "kept_copy");
    }
}

#[test]
fn an_import_that_cannot_be_recorded_changes_no_data() {
    let dir = feed_folder(Some(""), None);
    publish(&dir, feed::FIRST, "1.0-1", "1.0-1");
    let gw = feed_gateway(dir);
    let mut client = gw.connect();
    let before = releases(&mut client, ADVISORIES);
    publish(&gw.dir, feed::SECOND, "2.0-1", "2.0-1");
    let away = gw.dir.path("away");
    fs::rename(&gw.record, &away).unwrap();
    fs::write(&gw.record, b"not a folder").unwrap();
    wait_record_failed(&mut client);
    assert_eq!(
        client.send(IMPORT),
        json!({ "ok": false, "error": "record_failed" })
    );
    let after = releases(&mut client, ADVISORIES);
    assert_eq!(after[0]["sha256"], before[0]["sha256"]);
    fs::remove_file(&gw.record).unwrap();
    fs::rename(&away, &gw.record).unwrap();
    assert_eq!(import_reasons(&mut client), [Value::Null, Value::Null]);
    evidence::verify_chain(&gw.record).unwrap();
}

/// Two requests at once, and a request beside the start of a run, write one line for each changed
/// release.
#[test]
fn imports_at_once_write_one_line_for_each_change() {
    let key = random_key();
    let server = one_finding_server(&key);
    let scope = server.target("web-1", &server.host_key);
    let gw = feed_gateway(feed_folder(Some(&scope), Some(&key)));
    for (n, (name, requests)) in [
        (feed::FIRST, [IMPORT, IMPORT]),
        (feed::SECOND, [IMPORT, r#"{"op":"check"}"#]),
    ]
    .into_iter()
    .enumerate()
    {
        let version = format!("{}.0-1", n + 1);
        publish(&gw.dir, name, &version, &version);
        let answers: Vec<Value> = thread::scope(|s| {
            let sent: Vec<_> = requests
                .iter()
                .map(|request| s.spawn(|| gw.connect().send(request)))
                .collect();
            sent.into_iter().map(|t| t.join().unwrap()).collect()
        });
        if let Some(corr) = answers[1]["corr"].as_str() {
            wait_run(&mut gw.connect(), corr);
            assert_eq!(data_of_run(&gw, corr), data_sums(&version, &version));
        }
        let lines = import_lines(&gw);
        assert_eq!(lines.len(), 2 * (n + 1), "{lines:?}");
        assert!(lines.iter().all(|l| l["kind"] == "data_import"));
        let status = releases(&mut gw.connect(), ADVISORIES);
        assert_eq!(status[0]["sha256"], data_sum(feed::DEBIAN, &version));
    }
}

// The batch read of `gateway::read` against the test SSH server, called directly.

/// A target for the server that pins `pin`.
fn batch_target(server: &SshServer, pin: &russh::keys::PublicKey) -> gateway::scope::Target {
    gateway::scope::Target {
        name: "web-1".into(),
        host: "127.0.0.1".into(),
        port: server.port,
        host_key: pin.clone(),
        profile: "baseline".into(),
        scan_exclude: Vec::new(),
    }
}

fn read_key(fact: Fact, words: &[&str]) -> ReadKey {
    ReadKey {
        fact,
        words: words.iter().map(|w| w.to_string()).collect(),
    }
}

/// Runs the future on a current-thread runtime of the test.
fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap()
        .block_on(future)
}

type BatchResults = Result<Vec<Result<String, ReadError>>, ReadError>;

fn batch(
    server: &SshServer,
    key: &PrivateKey,
    reads: &[ReadKey],
    deadline: Instant,
) -> BatchResults {
    let target = batch_target(server, &server.host_key);
    block_on(read::inspect_batch(
        &target,
        Arc::new(key.clone()),
        reads,
        deadline,
    ))
}

/// The limit that the tests below pass by moving the clock of tokio, once the test server has what
/// must come before it. It is over the time that a connection may take, and under each other limit of
/// a read.
const PASSED: Duration = Duration::from_secs(20);

/// Moves the clock to just after the deadline, before the time that a batch has to close its channel
/// is over too.
async fn pass_deadline(deadline: Instant) {
    let after = tokio::time::Instant::from_std(deadline) + Duration::from_millis(100);
    clock::pass(after - tokio::time::Instant::now()).await;
}

/// The batch of `batch_reads` with the deadline [`PASSED`], which passes once `done` holds. The
/// batch must end soon after it.
fn batch_past_its_deadline(
    server: &SshServer,
    key: &PrivateKey,
    missing: &str,
    done: impl Fn() -> bool,
) -> BatchResults {
    let target = batch_target(server, &server.host_key);
    let deadline = Instant::now() + PASSED;
    block_on(async {
        let reads = batch_reads();
        let call = read::inspect_batch(&target, Arc::new(key.clone()), &reads, deadline);
        let steps = async {
            clock::wait_until(missing, done).await;
            pass_deadline(deadline).await;
        };
        let results = clock::beside(call, steps).await;
        let ended = tokio::time::Instant::now().into_std();
        assert!(
            ended < deadline + Duration::from_secs(5),
            "the batch ran past its deadline"
        );
        results
    })
}

/// The batch of `batch_reads` with the channel timeout [`PASSED`], which passes once `done` holds.
/// The batch must end soon after it. The deadline is far away.
fn batch_past_its_channel_timeout(
    server: &SshServer,
    key: &PrivateKey,
    missing: &str,
    done: impl Fn() -> bool,
) -> BatchResults {
    let target = batch_target(server, &server.host_key);
    block_on(async {
        let reads = batch_reads();
        let key = Arc::new(key.clone());
        let call = read::inspect_batch_within(&target, key, &reads, later(60), PASSED);
        let passed = std::cell::Cell::new(None);
        let steps = async {
            clock::wait_until(missing, done).await;
            clock::pass(PASSED).await;
            passed.set(Some(tokio::time::Instant::now()));
        };
        let results = clock::beside(call, steps).await;
        let passed = passed
            .get()
            .expect("the batch ended before its channel timeout");
        assert!(
            passed.elapsed() < Duration::from_secs(8),
            "the batch ran past the channel timeout"
        );
        results
    })
}

/// Whether the server got the command.
fn got(server: &SshServer, command: &str) -> bool {
    server.commands().iter().any(|c| c == command)
}

fn later(seconds: u64) -> Instant {
    Instant::now() + Duration::from_secs(seconds)
}

/// The single `inspect` of each read, each on its own connection.
fn single_reads(
    server: &SshServer,
    key: &PrivateKey,
    reads: &[ReadKey],
) -> Vec<Result<String, ReadError>> {
    let target = batch_target(server, &server.host_key);
    reads
        .iter()
        .map(|r| {
            let argument = r.words.first().map(String::as_str);
            block_on(read::inspect(
                &target,
                Arc::new(key.clone()),
                r.fact.name(),
                argument,
                read::CALL_TIMEOUT,
            ))
        })
        .collect()
}

const CANNOT_READ: &str = "seawall-helper: cannot read os_release: /etc/os-release is missing";
const TWO_PLANS: &str = "plan-1\nplan-2";

/// A server with a reply for each read of `batch_reads`.
fn batch_server(key: &PrivateKey) -> SshServer {
    batch_server_with(key, Preferred::DEFAULT.kex.to_vec())
}

/// The server of `batch_server` that offers only these key exchanges.
fn batch_server_with(key: &PrivateKey, kex: Vec<kex::Name>) -> SshServer {
    let by_command = HashMap::from([
        (
            "inspect helper_checksum".to_string(),
            Reply::checksum(&helper_checksum()),
        ),
        (
            "inspect ssh_password_login".to_string(),
            Reply::value("disabled"),
        ),
        (
            "inspect account_state root".to_string(),
            Reply::value("unlocked"),
        ),
        ("inspect pending".to_string(), Reply::value(TWO_PLANS)),
        (
            "inspect os_release".to_string(),
            Reply {
                exit: 1,
                stdout: String::new(),
                stderr: format!("{CANNOT_READ}\n"),
            },
        ),
    ]);
    SshServer::start_with_kex(
        key,
        Replies {
            by_command,
            default: Reply::value("unexpected"),
        },
        kex,
    )
}

fn batch_reads() -> Vec<ReadKey> {
    vec![
        read_key(Fact::HelperChecksum, &[]),
        read_key(Fact::SshPasswordLogin, &[]),
        read_key(Fact::AccountState, &["root"]),
        read_key(Fact::Pending, &[]),
        read_key(Fact::OsRelease, &[]),
    ]
}

const BATCH_INPUT: &str =
    "helper_checksum\nssh_password_login\naccount_state root\npending\nos_release\n";

fn reasons(results: &[Result<String, ReadError>]) -> Vec<&'static str> {
    results
        .iter()
        .map(|r| r.as_ref().map_or_else(ReadError::reason, |_| "value"))
        .collect()
}

#[test]
fn a_batch_reads_every_fact_with_one_call() {
    let key = random_key();
    let server = batch_server(&key);
    let reads = batch_reads();
    let results = batch(&server, &key, &reads, later(30)).unwrap();
    assert_eq!(server.connections(), 1);
    assert_eq!(server.commands(), ["inspect batch"]);
    assert_eq!(server.inputs(), [BATCH_INPUT]);
    assert_eq!(results.len(), reads.len());
    assert_eq!(results[3], Ok(TWO_PLANS.to_string()));
    assert_eq!(
        results[4],
        Err(ReadError::CannotRead(CANNOT_READ.to_string()))
    );
    assert_eq!(results[4].as_ref().unwrap_err().reason(), "cannot_read");
    assert_eq!(results, single_reads(&server, &key, &reads));
}

const NIST_KEX: [kex::Name; 3] = [
    kex::ECDH_SHA2_NISTP256,
    kex::ECDH_SHA2_NISTP384,
    kex::ECDH_SHA2_NISTP521,
];

#[test]
fn a_server_with_one_nist_key_exchange_is_read() {
    let key = random_key();
    let reads = batch_reads();
    for name in NIST_KEX {
        let server = batch_server_with(&key, vec![name]);
        let results = batch(&server, &key, &reads, later(30)).unwrap();
        assert_eq!(results[1], Ok("disabled".to_string()), "{name:?}");
        assert_eq!(results, single_reads(&server, &key, &reads), "{name:?}");
    }
}

/// A client with the gateway's configuration that keeps the key exchange of its session.
struct KexSeen(Arc<Mutex<Option<kex::Name>>>);

impl russh::client::Handler for KexSeen {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }

    async fn kex_done(
        &mut self,
        _shared_secret: Option<&[u8]>,
        names: &russh::Names,
        _session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        *self.0.lock().unwrap() = Some(names.kex);
        Ok(())
    }
}

#[test]
fn a_server_with_curve25519_and_the_nist_curves_gets_curve25519() {
    let key = random_key();
    // The order of the server does not matter: the client's first choice wins.
    let mut offered = NIST_KEX.to_vec();
    offered.extend(Preferred::DEFAULT.kex.iter().copied());
    let server = batch_server_with(&key, offered);
    let seen = Arc::new(Mutex::new(None));
    let handler = KexSeen(Arc::clone(&seen));
    block_on(async {
        let address = ("127.0.0.1", server.port);
        russh::client::connect(read::session_config(read::CALL_TIMEOUT), address, handler)
            .await
            .unwrap();
    });
    assert_eq!(*seen.lock().unwrap(), Some(kex::CURVE25519));
}

/// The reply of a helper from before the fact, or from before `inspect batch`.
fn unknown_fact() -> Reply {
    Reply {
        exit: 64,
        stdout: String::new(),
        stderr: "seawall-helper: unknown fact\n".into(),
    }
}

#[test]
fn a_helper_from_before_the_batch_gets_one_inspect_per_read() {
    let key = random_key();
    let server = batch_server(&key);
    server.set_reply("inspect batch", unknown_fact());
    let reads = batch_reads();
    let results = batch(&server, &key, &reads, later(30)).unwrap();
    assert_eq!(server.connections(), 1);
    assert_eq!(
        server.commands(),
        [
            "inspect batch",
            "inspect helper_checksum",
            "inspect ssh_password_login",
            "inspect account_state root",
            "inspect pending",
            "inspect os_release",
        ]
    );
    assert_eq!(results, single_reads(&server, &key, &reads));

    // A single read that stalls past the deadline cuts it and every later read.
    let server = batch_server(&key);
    server.set_reply("inspect batch", unknown_fact());
    server.stall_command("inspect ssh_password_login");
    let results =
        batch_past_its_deadline(&server, &key, "the read that stalls did not come", || {
            got(&server, "inspect ssh_password_login")
        })
        .unwrap();
    assert_eq!(results[0], Ok(helper_checksum()));
    assert_eq!(
        reasons(&results),
        ["value", "deadline", "deadline", "deadline", "deadline"]
    );
}

/// A helper from before a fact refuses it. The other reads of the call keep their values, with
/// `inspect batch` and without it.
#[test]
fn a_helper_from_before_a_fact_refuses_only_that_fact() {
    let key = random_key();
    let reads = [
        read_key(Fact::HelperChecksum, &[]),
        read_key(Fact::Accounts, &[]),
        read_key(Fact::Pending, &[]),
        read_key(Fact::Groups, &[]),
    ];
    for has_batch in [true, false] {
        let server = batch_server(&key);
        server.set_reply("inspect accounts", unknown_fact());
        // The value of a fact that this helper has, with several lines.
        server.set_reply("inspect groups", Reply::value("root 0 -\nadm 4 ann"));
        if !has_batch {
            server.set_reply("inspect batch", unknown_fact());
        }
        let results = batch(&server, &key, &reads, later(30)).unwrap();
        assert_eq!(server.connections(), 1);
        assert_eq!(
            server.commands().len(),
            if has_batch { 1 } else { 1 + reads.len() }
        );
        assert_eq!(
            results,
            [
                Ok(helper_checksum()),
                Err(ReadError::HelperTooOld(
                    "seawall-helper: unknown fact".into()
                )),
                Ok(TWO_PLANS.to_string()),
                Ok("root 0 -\nadm 4 ann".to_string()),
            ],
            "with inspect batch: {has_batch}"
        );
        assert_eq!(results, *single_reads(&server, &key, &reads));
    }
}

#[test]
fn a_whole_refusal_or_failure_of_the_batch() {
    let key = random_key();
    let server = batch_server(&key);
    let refused = Reply {
        exit: 64,
        stdout: String::new(),
        stderr: "seawall-helper: batch line 1: unknown fact\n".into(),
    };
    server.set_reply("inspect batch", refused);
    let error = batch(&server, &key, &batch_reads(), later(30)).unwrap_err();
    assert_eq!(error.reason(), "helper_refused");
    assert_eq!(error.detail(), "seawall-helper: batch line 1: unknown fact");

    let failed = Reply {
        exit: 1,
        stdout: String::new(),
        stderr: "seawall-helper: cannot write batch\n".into(),
    };
    server.set_reply("inspect batch", failed);
    let error = batch(&server, &key, &batch_reads(), later(30)).unwrap_err();
    assert_eq!(error.reason(), "helper_failed");
}

/// systemd ends a slow scan with the service, and the answer is then cut. The entries that came through
/// whole keep their results, and each other read says why it has none. A cut entry is never a value.
#[test]
fn a_batch_keeps_the_entries_that_arrived_before_the_service_ended() {
    use protocol::batch::{EntryStatus, header};
    let key = random_key();
    let server = batch_server(&key);
    let sum = helper_checksum();
    let first = format!("{}{sum}\n", header(1, EntryStatus::Ok, sum.len()));
    let second = header(2, EntryStatus::Ok, 8);
    let detail = "the helper exited 4: seawall-helper: the answer is cut";
    let failed = Err(ReadError::HelperFailed(detail.into()));
    for (stdout, whole) in [
        (format!("{first}{second}disabled\n"), 2),
        (format!("{first}{second}disab"), 1),
        // Without the checksum, the gate stops the target with this error.
        (first[..20].to_string(), 0),
        (String::new(), 0),
    ] {
        let cut = Reply {
            exit: protocol::EXIT_UNKNOWN.try_into().unwrap(),
            stdout,
            stderr: "seawall-helper: the answer is cut\n".into(),
        };
        server.set_reply("inspect batch", cut);
        let results = batch(&server, &key, &batch_reads(), later(30)).unwrap();
        let mut expected = vec![Ok(sum.clone()), Ok("disabled".to_string())];
        expected.truncate(whole);
        expected.resize(batch_reads().len(), failed.clone());
        assert_eq!(results, expected, "{whole}");
    }
}

#[test]
fn the_output_limits_of_a_batch() {
    let key = random_key();
    // An entry of 65,536 bytes. With its line feed, it is over the 64 KiB of `pending`.
    let server = batch_server(&key);
    server.set_reply("inspect pending", Reply::value(&"a".repeat(65_536)));
    let results = batch(&server, &key, &batch_reads(), later(30)).unwrap();
    assert_eq!(
        reasons(&results),
        ["value", "value", "value", "helper_failed", "cannot_read"]
    );
    assert_eq!(results[1], Ok("disabled".to_string()));
    assert_eq!(
        results[3].as_ref().unwrap_err().detail(),
        "the output is over 65536 bytes"
    );

    // A one-line fact with two lines.
    let server = batch_server(&key);
    server.set_reply(
        "inspect ssh_password_login",
        Reply::value("disabled\nenabled"),
    );
    let results = batch(&server, &key, &batch_reads(), later(30)).unwrap();
    assert_eq!(
        reasons(&results),
        ["value", "helper_failed", "value", "value", "cannot_read"]
    );

    // A stdout over the limit of the batch: 2 reads of 65,536 + 32 bytes.
    let reads = [
        read_key(Fact::HelperChecksum, &[]),
        read_key(Fact::Pending, &[]),
    ];
    let server = batch_server(&key);
    server.set_reply("inspect batch", Reply::value(&"a".repeat(131_136)));
    let error = batch(&server, &key, &reads, later(30)).unwrap_err();
    assert_eq!(error.reason(), "helper_failed");
    assert_eq!(error.detail(), "the output is over 131136 bytes");
}

#[test]
fn the_framing_of_a_batch() {
    use protocol::batch::{EntryStatus, header};
    let key = random_key();
    let reads = [
        read_key(Fact::SshPasswordLogin, &[]),
        read_key(Fact::Pending, &[]),
    ];
    let server = batch_server(&key);
    let raw = |stdout: String| Reply {
        exit: 0,
        stdout,
        stderr: String::new(),
    };

    server.set_reply("inspect batch", raw("#seawall one 0 8\ndisabled\n".into()));
    let error = batch(&server, &key, &reads, later(30)).unwrap_err();
    assert_eq!(error.reason(), "helper_failed");

    let one = format!("{}disabled\n", header(1, EntryStatus::Ok, 8));
    server.set_reply("inspect batch", raw(one.clone()));
    let error = batch(&server, &key, &reads, later(30)).unwrap_err();
    assert_eq!(error.reason(), "helper_failed");
    assert_eq!(error.detail(), "the batch gave 1 entries for 2 reads");

    let skipped = format!("{one}{}\n", header(2, EntryStatus::Skipped, 0));
    server.set_reply("inspect batch", raw(skipped));
    let results = batch(&server, &key, &reads, later(30)).unwrap();
    assert_eq!(results[0], Ok("disabled".to_string()));
    assert_eq!(reasons(&results), ["value", "deadline"]);
}

#[test]
fn a_batch_keeps_the_entries_that_arrived_before_the_deadline() {
    let key = random_key();
    let server = batch_server(&key);
    server.stall_batch_after(1);
    let results = batch_past_its_deadline(&server, &key, "the entry did not arrive", || {
        server.batches_arrived() == 1
    })
    .unwrap();
    assert_eq!(results[0], Ok(helper_checksum()));
    assert_eq!(
        reasons(&results),
        ["value", "deadline", "deadline", "deadline", "deadline"]
    );
    assert_eq!(
        results[1].as_ref().unwrap_err().detail(),
        "the check deadline passed before the read arrived"
    );
}

#[test]
fn a_channel_that_never_opens_ends_at_the_deadline() {
    let key = random_key();
    let server = batch_server(&key);
    server.hold_channel_opens();
    let results = batch_past_its_deadline(&server, &key, "the channel open did not come", || {
        server.opens_held() == 1
    })
    .unwrap();
    assert_eq!(
        reasons(&results),
        ["deadline", "deadline", "deadline", "deadline", "deadline"]
    );
    assert!(server.commands().is_empty(), "{:?}", server.commands());
}

#[test]
fn a_batch_keeps_the_entries_that_arrived_before_the_channel_timeout() {
    let key = random_key();
    let server = batch_server(&key);
    server.stall_batch_after(1);
    let results = batch_past_its_channel_timeout(&server, &key, "the entry did not arrive", || {
        server.batches_arrived() == 1
    })
    .unwrap();
    assert_eq!(results[0], Ok(helper_checksum()));
    assert_eq!(
        reasons(&results),
        [
            "value",
            "unreachable",
            "unreachable",
            "unreachable",
            "unreachable"
        ]
    );
    assert_eq!(
        results[1].as_ref().unwrap_err().detail(),
        "no result within 20 seconds"
    );
}

#[test]
fn a_batch_keeps_the_entries_that_arrived_before_its_channel_closed() {
    let key = random_key();
    let server = batch_server(&key);
    server.close_batch_after(1);
    let results = batch(&server, &key, &batch_reads(), later(30)).unwrap();
    assert_eq!(server.connections(), 1);
    assert_eq!(results[0], Ok(helper_checksum()));
    assert_eq!(
        reasons(&results),
        [
            "value",
            "unreachable",
            "unreachable",
            "unreachable",
            "unreachable"
        ]
    );
    assert_eq!(
        results[1].as_ref().unwrap_err().detail(),
        "the channel closed before the read arrived"
    );
}

#[test]
fn the_fallback_for_a_helper_from_before_the_batch_ends_at_the_channel_timeout() {
    let key = random_key();
    let server = batch_server(&key);
    server.set_reply("inspect batch", unknown_fact());
    server.stall_command("inspect ssh_password_login");
    let missing = "the read that stalls did not come";
    let results = batch_past_its_channel_timeout(&server, &key, missing, || {
        got(&server, "inspect ssh_password_login")
    })
    .unwrap();
    assert_eq!(results[0], Ok(helper_checksum()));
    assert_eq!(
        reasons(&results),
        [
            "value",
            "unreachable",
            "unreachable",
            "unreachable",
            "unreachable"
        ]
    );
    for result in &results[1..] {
        assert_eq!(
            result.as_ref().unwrap_err().detail(),
            "no result within 20 seconds"
        );
    }
    assert_eq!(
        server.commands(),
        [
            "inspect batch",
            "inspect helper_checksum",
            "inspect ssh_password_login"
        ]
    );
}

#[test]
fn a_channel_open_with_no_answer_did_not_start_the_command() {
    let key = random_key();
    let server = batch_server(&key);
    let target = batch_target(&server, &server.host_key);
    block_on(async {
        // A command start with no answer can have started the command.
        server.stall_command("inspect pending");
        let mut connection = read::connect(
            &target,
            read::READ_USER,
            Arc::new(key.clone()),
            read::CALL_TIMEOUT,
        )
        .await
        .unwrap();
        let call = read::run_command(&mut connection, "inspect pending", None, PASSED);
        let steps = async {
            let done = || got(&server, "inspect pending");
            clock::wait_until("the command did not come", done).await;
            clock::pass(PASSED).await;
        };
        let ran = clock::beside(call, steps).await;
        assert_eq!(ran, Err(read::RunError::TimedOut(PASSED)));
        connection.disconnect().await;

        // A channel open with no answer sent no command.
        server.hold_channel_opens();
        let mut connection = read::connect(
            &target,
            read::READ_USER,
            Arc::new(key.clone()),
            read::CALL_TIMEOUT,
        )
        .await
        .unwrap();
        let call = read::run_command(&mut connection, "inspect pending", None, PASSED);
        let steps = async {
            clock::wait_until("the channel open did not come", || server.opens_held() == 1).await;
            clock::pass(PASSED).await;
        };
        let ran = clock::beside(call, steps).await;
        assert_eq!(
            ran,
            Err(read::RunError::NotStarted(
                "no answer to the channel open within 20 seconds".into()
            ))
        );
        connection.disconnect().await;
    });
    assert_eq!(server.commands(), ["inspect pending"]);
}

#[test]
fn a_batch_refused_before_any_connection_or_command() {
    let key = random_key();
    let server = batch_server(&key);
    let refused = [read_key(Fact::AccountState, &["Root"])];
    let error = batch(&server, &key, &refused, later(30)).unwrap_err();
    assert_eq!(error.reason(), "invalid_fact");
    let too_many = vec![read_key(Fact::Pending, &[]); 513];
    let error = batch(&server, &key, &too_many, later(30)).unwrap_err();
    assert_eq!(error.reason(), "invalid_fact");
    assert_eq!(server.connections(), 0);

    let other = random_key();
    let target = batch_target(&server, other.public_key());
    let error = block_on(read::inspect_batch(
        &target,
        Arc::new(key.clone()),
        &batch_reads(),
        later(30),
    ))
    .unwrap_err();
    assert_eq!(error.reason(), "host_key_mismatch");
    assert!(server.commands().is_empty());
}

// --- check files -------------------------------------------------------------------------------

/// The text of a `human-only` file with this id, which reads the version of each package.
fn check_file(id: &str, packages: &[&str]) -> String {
    let reads: String = packages
        .iter()
        .map(|p| {
            format!(
                r#"{{ fact = "package_version", argument = "{p}", finding_when = {{ version_below = "1.0" }} }}, "#
            )
        })
        .collect();
    format!(
        r#"[[check]]
id = "{id}"
title = "A title"
area = "packages"
class = "human-only"
exposure = "initial-access"
distributions = ["debian 13"]
profiles = ["baseline", "strict"]
retest = "always"
read = [{reads}]
advice = "Upgrade it."
"#
    )
}

/// The text of a file of class `reversible` that the parser takes.
fn reversible_file(id: &str) -> String {
    format!(
        r#"[[check]]
id = "{id}"
title = "SSH offers no weak cipher"
area = "ssh"
class = "reversible"
exposure = "initial-access"
distributions = ["debian 13"]
profiles = ["baseline", "strict"]
read = [{{ fact = "sshd_option", argument = "ciphers", finding_when = {{ list_has_any = ["3des-cbc"] }}, unset_is = "finding" }}]
fix = {{ step = "sshd_set", setting = "ciphers-no-weak" }}
advice = "Remove the cipher."
"#
    )
}

/// A package that a built-in check reads.
const BUILT_IN_PACKAGE: &str = "sudo";
/// The id of a built-in check.
const BUILT_IN_ID: &str = "ssh-password-login";

fn draft_add(text: &str) -> String {
    json!({ "op": "draft_add", "text": text }).to_string()
}

fn check_approve(digest: &str) -> String {
    json!({ "op": "check_approve", "digest": digest }).to_string()
}

fn check_withdraw(id: &str) -> String {
    json!({ "op": "check_withdraw", "id": id }).to_string()
}

/// Adds a draft and gives its digest.
fn add(client: &mut Client, text: &str) -> String {
    let response = client.send(&draft_add(text));
    assert_eq!(response["ok"], true, "{response}");
    response["digest"].as_str().unwrap().to_string()
}

/// Adds a draft, approves it and gives its digest.
fn add_and_approve(client: &mut Client, text: &str) -> String {
    let digest = add(client, text);
    accepted(&client.send(&check_approve(&digest)));
    digest
}

/// Asserts an accepted request of a check file.
fn accepted(response: &Value) {
    assert_eq!(response["ok"], true, "{response}");
    assert_fingerprint(&response["fingerprint"]);
}

/// Sends the request, and asserts that it is refused with this reason and writes one `refusal` line
/// with the action, the reason and the id, and no other line. So the approved files, which the
/// record alone gives, stay as they are. No line holds the text of a draft.
fn refused_file(gw: &Gateway, client: &mut Client, request: &str, reason: &str, id: Option<&str>) {
    let before = gw.records().len();
    let fingerprint = refused(&client.send(request), reason);
    let lines = gw.records();
    assert_eq!(lines.len(), before + 1, "{reason}");
    let line = &lines[before];
    let request: Value = serde_json::from_str(request).unwrap();
    assert_eq!(line["kind"], "refusal");
    assert_eq!(line["action"], request["op"]);
    let mut outputs = json!({ "reason": reason });
    if let Some(id) = id {
        outputs["id"] = json!(id);
    }
    assert_eq!(line["outputs"], outputs);
    for key in ["corr", "target", "state"] {
        assert_eq!(line[key], Value::Null, "{key}");
    }
    assert_eq!(line["inputs"]["request"].get("text"), None);
    assert_eq!(evidence::verify_chain(&gw.record).unwrap(), fingerprint);
}

fn approver_gateway() -> Gateway {
    Gateway::start(NO_GROUP, &primary_group())
}

/// The names of the stored files. A folder that is not there has none.
fn stored(gw: &Gateway) -> Vec<String> {
    let Ok(entries) = fs::read_dir(gw.dir.path("content")) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort_unstable();
    names
}

#[test]
fn a_person_s_draft_is_stored_and_recorded() {
    use std::os::unix::fs::PermissionsExt;
    // An operator can add a draft.
    let gw = Gateway::start(&primary_group(), NO_GROUP);
    let text = check_file("curl-old", &["curl", "libcurl4"]);
    let response = gw.connect().send(&draft_add(&text));
    let digest = evidence::fingerprint(&text);
    let lines = gw.records();
    assert_eq!(
        response,
        json!({
            "ok": true,
            "digest": digest,
            "id": "curl-old",
            "valid": true,
            "reason": null,
            "origin": "person",
            "approved": false,
            "repaired": false,
            "fingerprint": evidence::verify_chain(&gw.record).unwrap(),
        })
    );
    assert_eq!(stored(&gw), [digest.as_str()]);
    let path = gw.dir.path("content").join(&digest);
    assert_eq!(fs::read_to_string(&path).unwrap(), text);
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode(&path), 0o640);
    assert_eq!(mode(&gw.dir.path("content")), 0o750);

    assert_eq!(lines.len(), 1);
    let line = &lines[0];
    assert_eq!(line["v"], 5);
    assert_eq!(line["kind"], "draft");
    assert_eq!(line["action"], "draft_add");
    for key in ["corr", "target", "state"] {
        assert_eq!(line[key], Value::Null, "{key}");
    }
    let caller = json!({ "uid": uid(), "user": user_name(), "role": "operator" });
    assert_eq!(
        line["inputs"],
        json!({
            "caller": caller,
            "request": { "op": "draft_add" },
            "id": "curl-old",
            "origin": "person",
            "source": null,
        })
    );
    let triple = |package: &str| json!({ "package": package, "distribution": "debian 13", "fixed_version": "1.0" });
    assert_eq!(
        line["outputs"],
        json!({
            "digest": digest,
            "valid": true,
            "reason": null,
            "packages": [triple("curl"), triple("libcurl4")],
            "marks": null,
        })
    );
}

/// The secret that a test puts into a draft, to look for it in the record.
const MARK: &str = "SECRET-token";

/// The record files as one text.
fn record_text(gw: &Gateway) -> String {
    evidence::record_files(&gw.record)
        .unwrap()
        .iter()
        .map(|file| fs::read_to_string(file).unwrap())
        .collect()
}

#[test]
fn a_broken_draft_add_leaves_no_text_in_the_record() {
    let gw = approver_gateway();
    let text = format!("{}# {MARK}\n", check_file("a", &["curl"]));
    let good = draft_add(&text);
    let mut not_utf8 = good.clone().into_bytes();
    let at = good.find(MARK).unwrap();
    not_utf8.insert(at, 0xff);
    let long = draft_add(&format!("{text}{}", "a".repeat(64 * 1024)));
    let cases: [(Vec<u8>, &str); 6] = [
        // A missing brace, a bad escape and bytes that are not UTF-8.
        (good.trim_end_matches('}').into(), "malformed_request"),
        (
            good.replace(MARK, &format!("{MARK}\\q")).into(),
            "malformed_request",
        ),
        (not_utf8, "malformed_request"),
        // A misspelled operation, and one of another type.
        (
            good.replace("draft_add", "draft_ad").into(),
            "unknown_operation",
        ),
        (
            good.replace("\"draft_add\"", "[\"draft_add\"]").into(),
            "malformed_request",
        ),
        // The mark comes before the limit.
        (long.into(), "line_too_long"),
    ];
    for (n, (request, reason)) in cases.iter().enumerate() {
        let mut client = gw.connect();
        let mut line = request.clone();
        line.push(b'\n');
        // The gateway stops reading a line that is too long, so that write can fail.
        let _ = client.stream.write_all(&line);
        refused(&client.read_response(), reason);
        let line = gw.records().pop().unwrap();
        assert_eq!(line["seq"], n + 1);
        let object = serde_json::from_slice::<Value>(request).is_ok() && *reason != "line_too_long";
        let kept = if object {
            None
        } else {
            Some(unread(&request[..request.len().min(64 * 1024 + 1)]))
        };
        assert_eq!(line["inputs"].get("unread"), kept.as_ref(), "{reason}");
    }
    let record = record_text(&gw);
    assert!(!record.contains(MARK), "{record}");
    assert!(stored(&gw).is_empty());
    evidence::verify_chain(&gw.record).unwrap();
}

#[test]
fn the_reason_of_an_invalid_draft_quotes_it_only_in_the_answer() {
    let gw = approver_gateway();
    let mut client = gw.connect();
    let good = check_file("a", &["curl"]);
    let cases = [
        // In a key, in a value and in a comment, which the parser does not quote.
        (format!("{good}{MARK} = true\n"), true),
        (good.replace("\"always\"", &format!("\"{MARK}\"")), true),
        (format!("{good}x = # {MARK}\n"), false),
    ];
    for (text, quoted) in cases {
        let response = client.send(&draft_add(&text));
        accepted(&response);
        assert_eq!(response["valid"], false);
        let reason = response["reason"].as_str().unwrap();
        assert_eq!(reason.contains(MARK), quoted, "{response}");
        assert!(gw.records().pop().unwrap()["outputs"]["reason"].is_string());
    }
    let record = record_text(&gw);
    assert!(!record.contains(MARK), "{record}");
}

#[test]
fn an_import_keeps_its_source_as_stated() {
    let gw = approver_gateway();
    let mut client = gw.connect();
    let source = json!({
        "kind": "osv",
        "sha256": "0123456789abcdef".repeat(4),
        "osv_id": "DSA-6000-1",
        "map": { "curl": ["curl", "libcurl4"], "other": [] },
    });
    let text = check_file("curl-old", &["curl"]);
    let response =
        client.send(&json!({ "op": "draft_add", "text": text, "source": source }).to_string());
    accepted(&response);
    let digest = response["digest"].as_str().unwrap();
    accepted(&client.send(&check_approve(digest)));
    let lines = gw.records();
    assert_eq!(lines[0]["inputs"]["origin"], "osv");
    assert_eq!(lines[0]["inputs"]["source"], source);
    assert_eq!(lines[1]["outputs"]["origin"], "osv");
}

#[test]
fn an_approval_and_a_withdrawal_write_their_lines() {
    let gw = approver_gateway();
    let mut client = gw.connect();
    let digest = add(&mut client, &check_file("a", &["curl"]));
    let response = client.send(&check_approve(&digest));
    let fingerprint = evidence::verify_chain(&gw.record).unwrap();
    assert_eq!(
        response,
        json!({ "ok": true, "id": "a", "digest": digest, "fingerprint": fingerprint })
    );
    let response = client.send(&check_withdraw("a"));
    let fingerprint = evidence::verify_chain(&gw.record).unwrap();
    assert_eq!(
        response,
        json!({ "ok": true, "id": "a", "digest": digest, "fingerprint": fingerprint })
    );
    let lines = gw.records();
    assert_eq!(lines.len(), 3);
    let caller = json!({ "uid": uid(), "user": user_name(), "role": "approver" });
    for (line, kind, action, inputs, outputs) in [
        (
            &lines[1],
            "approval",
            "check_approve",
            json!({
                "caller": caller,
                "request": { "op": "check_approve", "digest": digest },
                "digest": digest,
            }),
            json!({ "id": "a", "class": "human-only", "origin": "person" }),
        ),
        (
            &lines[2],
            "withdrawal",
            "check_withdraw",
            json!({
                "caller": caller,
                "request": { "op": "check_withdraw", "id": "a" },
                "id": "a",
            }),
            json!({ "digest": digest }),
        ),
    ] {
        assert_eq!(line["kind"], kind);
        assert_eq!(line["action"], action);
        assert_eq!(line["inputs"], inputs);
        assert_eq!(line["outputs"], outputs);
        for key in ["corr", "target", "state"] {
            assert_eq!(line[key], Value::Null, "{key}");
        }
    }
}

#[test]
fn only_an_approver_approves_and_withdraws() {
    let mut gw = Gateway::start(&primary_group(), NO_GROUP);
    let mut client = gw.connect();
    let digest = add(&mut client, &check_file("a", &["curl"]));
    // Whatever the fields are.
    for request in [
        check_approve(&digest),
        r#"{"op":"check_approve"}"#.to_string(),
        r#"{"op":"check_approve","digest":5}"#.to_string(),
        check_withdraw("a"),
        r#"{"op":"check_withdraw"}"#.to_string(),
        r#"{"op":"check_withdraw","id":5}"#.to_string(),
    ] {
        refused_file(&gw, &mut client, &request, "not_allowed", None);
    }
    drop(client);
    gw.restart(NO_GROUP, NO_GROUP);
    let mut client = gw.connect();
    let before = gw.records().len();
    refused(
        &client.send(&draft_add(&check_file("b", &["curl"]))),
        "no_role",
    );
    only_counted(&client.send(&check_approve(&digest)));
    only_counted(&client.send(&check_withdraw("a")));
    let lines = gw.records();
    assert_eq!(lines.len(), before + 1);
    assert_eq!(lines[before]["inputs"]["request"], Value::Null);
    assert_eq!(stored(&gw), [digest]);
}

#[test]
fn the_refusals_of_draft_add_come_in_order_and_store_nothing() {
    let gw = approver_gateway();
    let mut client = gw.connect();
    let over = format!("\0{}", "a".repeat(24 * 1024));
    // Each request breaks two rules that follow each other, and gets the reason of the first.
    let malformed = json!({ "op": "draft_add", "text": over, "source": 5 }).to_string();
    refused_file(&gw, &mut client, &malformed, "malformed_request", None);
    for request in [r#"{"op":"draft_add"}"#, r#"{"op":"draft_add","text":5}"#] {
        refused_file(&gw, &mut client, request, "malformed_request", None);
    }
    refused_file(&gw, &mut client, &draft_add(&over), "input_too_large", None);
    let taken = check_file(BUILT_IN_ID, &["curl"]);
    for c in ['\0', '\u{1b}', '\u{7f}', '\u{85}'] {
        let text = format!("{taken}# {c}\n");
        refused_file(&gw, &mut client, &draft_add(&text), "input_not_text", None);
    }
    assert!(!gw.dir.path("content").exists());
    // A folder that cannot be used.
    fs::write(gw.dir.path("content"), "a file").unwrap();
    let id = Some(BUILT_IN_ID);
    refused_file(&gw, &mut client, &draft_add(&taken), "id_taken", id);
    let free = draft_add(&check_file("a", &["curl"]));
    refused_file(&gw, &mut client, &free, "content_failed", Some("a"));
    assert_eq!(fs::read(gw.dir.path("content")).unwrap(), b"a file");
}

#[test]
fn a_draft_has_at_most_24_kib_and_can_hold_tabs_and_line_ends() {
    let gw = approver_gateway();
    let mut client = gw.connect();
    let mut text = format!("{}#\t\r\n# ", check_file("a", &["curl"]));
    text.push_str(&"é".repeat((24 * 1024 - text.len()) / 2));
    text.push_str(&"a".repeat(24 * 1024 - text.len()));
    assert_eq!(text.len(), 24 * 1024);
    let digest = add_and_approve(&mut client, &text);
    assert_eq!(stored(&gw), [digest.as_str()]);
    text.push('a');
    refused_file(&gw, &mut client, &draft_add(&text), "input_too_large", None);
    assert_eq!(stored(&gw), [digest]);
}

#[test]
fn an_invalid_draft_is_stored_with_its_reason_and_never_approved() {
    let gw = approver_gateway();
    let mut client = gw.connect();
    let good = check_file("a", &["curl"]);
    let two = format!("{good}{}", check_file("b", &["curl"]));
    let long = format!("{good}{} = true\n", "k".repeat(23_000));
    let cases = [
        ("not toml [[".to_string(), None, "TOML parse error"),
        (
            "# nothing\n".to_string(),
            None,
            "check: a draft holds exactly one check, not 0",
        ),
        (two, None, "check: a draft holds exactly one check, not 2"),
        (
            reversible_file("r"),
            Some("r"),
            "class: only human-only files can be approved in this design",
        ),
        (
            format!("{good}refs = \"cis-pending\"\n"),
            Some("a"),
            "refs: a draft cannot have refs or refs_reason",
        ),
        (long, Some("a"), "packages: TOML parse error"),
    ];
    for (n, (text, id, reason)) in cases.iter().enumerate() {
        let response = client.send(&draft_add(text));
        accepted(&response);
        assert_eq!(response["valid"], false, "{response}");
        assert_eq!(response["id"], json!(id), "{response}");
        let given = response["reason"].as_str().unwrap();
        assert!(given.starts_with(reason), "{given}");
        assert!(given.len() <= 512, "{given}");
        let line = gw.records().pop().unwrap();
        assert_eq!(line["kind"], "draft");
        assert_eq!(line["inputs"]["id"], json!(id));
        assert_eq!(line["outputs"]["valid"], false);
        let recorded = line["outputs"]["reason"].as_str().unwrap();
        match given.split_once("TOML parse error") {
            // The message of the TOML parser quotes the draft.
            Some(_) => assert!(recorded.contains(": line "), "{recorded}"),
            None => assert_eq!(recorded, given),
        }
        assert_eq!(line["outputs"]["packages"], json!([]));
        assert_eq!(stored(&gw).len(), n + 1);
        let digest = response["digest"].as_str().unwrap();
        refused_file(
            &gw,
            &mut client,
            &check_approve(digest),
            "draft_invalid",
            *id,
        );
    }
}

#[test]
fn a_digest_with_no_draft_or_no_matching_file_is_unknown() {
    let gw = approver_gateway();
    let mut client = gw.connect();
    let text = check_file("a", &["curl"]);
    // A file that no line names does not make its digest known.
    let digest = evidence::fingerprint(&text);
    fs::create_dir(gw.dir.path("content")).unwrap();
    let path = gw.dir.path("content").join(&digest);
    fs::write(&path, &text).unwrap();
    for unknown in [digest.as_str(), "", "../record/evidence-000001.jsonl"] {
        refused_file(
            &gw,
            &mut client,
            &check_approve(unknown),
            "draft_unknown",
            None,
        );
    }
    let approve = check_approve(&add(&mut client, &text));
    fs::write(&path, format!("{text}# changed\n")).unwrap();
    refused_file(&gw, &mut client, &approve, "draft_unknown", Some("a"));
    fs::remove_file(&path).unwrap();
    refused_file(&gw, &mut client, &approve, "draft_unknown", Some("a"));
    // A link to the right bytes.
    let other = gw.dir.path("other");
    fs::write(&other, &text).unwrap();
    std::os::unix::fs::symlink(&other, &path).unwrap();
    refused_file(&gw, &mut client, &approve, "draft_unknown", Some("a"));
    fs::remove_file(&path).unwrap();
    fs::write(&path, "damaged").unwrap();
    refused_file(&gw, &mut client, &approve, "draft_unknown", Some("a"));
    // Adding the draft again repairs the file.
    assert_eq!(add(&mut client, &text), digest);
    accepted(&client.send(&approve));
}

#[test]
fn the_bytes_of_an_approved_file_repair_it() {
    let mut gw = approver_gateway();
    let mut client = gw.connect();
    let text = check_file("a", &["curl"]);
    let digest = add_and_approve(&mut client, &text);
    let path = gw.dir.path("content").join(&digest);
    let add_again = |client: &mut Client, repaired: bool| {
        let response = client.send(&draft_add(&text));
        accepted(&response);
        assert_eq!(response["digest"], digest);
        assert_eq!(response["approved"], true, "{response}");
        assert_eq!(response["repaired"], repaired, "{response}");
        assert_eq!(fs::read_to_string(&path).unwrap(), text);
    };
    add_again(&mut client, false);
    fs::write(&path, "damaged").unwrap();
    add_again(&mut client, true);
    fs::remove_file(&path).unwrap();
    add_again(&mut client, true);
    // Other bytes of the id are still refused, also while the file is lost.
    fs::remove_file(&path).unwrap();
    let other = draft_add(&check_file("a", &["wget"]));
    refused_file(&gw, &mut client, &other, "id_taken", Some("a"));
    drop(client);
    // The repair also works after a start, and the next start finds the approved file whole.
    gw.restart(NO_GROUP, &primary_group());
    let mut client = gw.connect();
    add_again(&mut client, true);
    drop(client);
    gw.restart(NO_GROUP, &primary_group());
    assert_eq!(fs::read_to_string(&path).unwrap(), text);
    let mut client = gw.connect();
    // The file is read before the id, so its content is good and it is still approved.
    refused_file(
        &gw,
        &mut client,
        &check_approve(&digest),
        "id_taken",
        Some("a"),
    );
    add_again(&mut client, false);
    let approvals = |gw: &Gateway| {
        let lines = gw.records();
        lines.iter().filter(|l| l["kind"] == "approval").count()
    };
    assert_eq!(approvals(&gw), 1);
    let withdrawn = client.send(&check_withdraw("a"));
    accepted(&withdrawn);
    assert_eq!(withdrawn["digest"], digest);
    // The same bytes are refused once the file is withdrawn.
    refused_file(&gw, &mut client, &draft_add(&text), "id_taken", Some("a"));
}

#[test]
fn the_first_origin_of_a_draft_stays() {
    let mut gw = approver_gateway();
    let mut client = gw.connect();
    let source = json!({
        "kind": "osv",
        "sha256": "0123456789abcdef".repeat(4),
        "osv_id": "DSA-6000-1",
        "map": {},
    });
    let import =
        |text: &str| json!({ "op": "draft_add", "text": text, "source": source }).to_string();
    let (a, b) = (check_file("a", &["curl"]), check_file("b", &["curl"]));
    let sent = [
        (import(&a), "osv", "osv"),
        (draft_add(&a), "person", "osv"),
        (draft_add(&b), "person", "person"),
        (import(&b), "osv", "person"),
    ];
    for (request, stated, counts) in &sent {
        let response = client.send(request);
        accepted(&response);
        assert_eq!(response["origin"], *counts, "{response}");
        // The line has the origin as this request states it.
        let line = gw.records().pop().unwrap();
        assert_eq!(line["inputs"]["origin"], *stated);
    }
    accepted(&client.send(&check_approve(&evidence::fingerprint(&a))));
    drop(client);
    // The state that a start reads from the record says the same.
    gw.restart(NO_GROUP, &primary_group());
    let mut client = gw.connect();
    accepted(&client.send(&check_approve(&evidence::fingerprint(&b))));
    let lines = gw.records();
    let origins: Vec<&Value> = lines
        .iter()
        .filter(|l| l["kind"] == "approval")
        .map(|l| &l["outputs"]["origin"])
        .collect();
    assert_eq!(origins, ["osv", "person"]);
}

#[test]
fn a_start_removes_the_unfinished_files() {
    let mut gw = approver_gateway();
    let digest = add(&mut gw.connect(), &check_file("a", &["curl"]));
    let unfinished = format!("{}.new", "0".repeat(64));
    fs::write(gw.dir.path("content").join(unfinished), "half").unwrap();
    assert_eq!(stored(&gw).len(), 2);
    gw.restart(NO_GROUP, &primary_group());
    assert_eq!(stored(&gw), [digest]);
}

#[test]
fn an_id_never_names_two_files() {
    let gw = approver_gateway();
    let mut client = gw.connect();
    let first = add(&mut client, &check_file("a", &["curl"]));
    let second = add(&mut client, &check_file("a", &["wget"]));
    accepted(&client.send(&check_approve(&first)));
    // The other draft of the id, the approved one, and a new one.
    for digest in [&second, &first] {
        refused_file(
            &gw,
            &mut client,
            &check_approve(digest),
            "id_taken",
            Some("a"),
        );
    }
    let third = draft_add(&check_file("a", &["git"]));
    refused_file(&gw, &mut client, &third, "id_taken", Some("a"));
    accepted(&client.send(&check_withdraw("a")));
    // The id stays taken.
    refused_file(&gw, &mut client, &third, "id_taken", Some("a"));
    refused_file(
        &gw,
        &mut client,
        &check_approve(&first),
        "id_taken",
        Some("a"),
    );
    refused_file(
        &gw,
        &mut client,
        &check_withdraw("a"),
        "not_approved",
        Some("a"),
    );
}

/// A record from a tool whose library lacked a check can hold a draft with the id of a check that
/// is built in now.
#[test]
fn a_draft_with_the_id_of_a_built_in_check_is_not_approved() {
    let dir = prepare(Some(""), None);
    let text = check_file(BUILT_IN_ID, &["curl"]);
    let digest = evidence::fingerprint(&text);
    fs::create_dir(dir.path("content")).unwrap();
    fs::write(dir.path("content").join(&digest), &text).unwrap();
    let mut writer = evidence::Writer::open(dir.path("record"), 16 * 1024 * 1024).unwrap();
    writer
        .append(&evidence::Event {
            version: evidence::VERSION,
            installation: "test-install".into(),
            time: "2026-12-18T09:00:00Z".into(),
            corr: None,
            kind: evidence::Kind::Draft,
            component: Some("gateway".into()),
            target: None,
            action: Some("draft_add".into()),
            inputs: json!({ "id": BUILT_IN_ID, "origin": "person", "source": null }),
            outputs: json!({ "digest": digest, "valid": true, "reason": null }),
            state: None,
        })
        .unwrap();
    drop(writer);
    let gw = Gateway::start_in(dir, NO_GROUP, &primary_group());
    let mut client = gw.connect();
    let id = Some(BUILT_IN_ID);
    refused_file(&gw, &mut client, &check_approve(&digest), "id_taken", id);
    refused_file(&gw, &mut client, &draft_add(&text), "id_taken", id);
}

#[test]
fn at_most_16_files_are_approved() {
    let gw = approver_gateway();
    let mut client = gw.connect();
    // These files add no read, because a built-in check makes it.
    let file = |n: usize| check_file(&format!("a{n}"), &[BUILT_IN_PACKAGE]);
    let digests: Vec<String> = (0..17).map(|n| add(&mut client, &file(n))).collect();
    let second = add(&mut client, &check_file("a0", &["curl"]));
    for digest in &digests[..16] {
        accepted(&client.send(&check_approve(digest)));
    }
    let last = check_approve(&digests[16]);
    refused_file(&gw, &mut client, &last, "too_many_checks", Some("a16"));
    // An id that is taken comes before the limit.
    refused_file(
        &gw,
        &mut client,
        &check_approve(&second),
        "id_taken",
        Some("a0"),
    );
    // A withdrawal makes room.
    accepted(&client.send(&check_withdraw("a3")));
    accepted(&client.send(&last));
}

#[test]
fn approved_files_add_at_most_20_reads() {
    let gw = approver_gateway();
    let mut client = gw.connect();
    let names = |from: usize, to: usize| -> Vec<String> {
        (from..to).map(|n| format!("pkg-{n}")).collect()
    };
    let file = |id: &str, packages: &[String]| {
        check_file(id, &packages.iter().map(String::as_str).collect::<Vec<_>>())
    };
    add_and_approve(&mut client, &file("a", &names(0, 8)));
    add_and_approve(&mut client, &file("b", &names(8, 16)));
    add_and_approve(&mut client, &file("c", &names(16, 19)));
    // Two reads more are one too many, and one is the 20th.
    let over = add(&mut client, &file("over", &names(19, 21)));
    refused_file(
        &gw,
        &mut client,
        &check_approve(&over),
        "too_many_reads",
        Some("over"),
    );
    add_and_approve(&mut client, &file("d", &names(19, 20)));
    let next = check_approve(&add(&mut client, &file("next", &names(20, 21))));
    refused_file(&gw, &mut client, &next, "too_many_reads", Some("next"));
    // A read of a built-in check adds none, and nor does a read of another approved file.
    add_and_approve(&mut client, &check_file("shared-1", &[BUILT_IN_PACKAGE]));
    add_and_approve(&mut client, &check_file("shared-2", &["pkg-0", "pkg-19"]));
    // A withdrawal makes room.
    accepted(&client.send(&check_withdraw("c")));
    accepted(&client.send(&next));
}

#[test]
fn the_refusals_of_check_approve_and_check_withdraw_come_in_order() {
    let gw = approver_gateway();
    let mut client = gw.connect();
    for request in [
        r#"{"op":"check_approve"}"#,
        r#"{"op":"check_approve","digest":5}"#,
        r#"{"op":"check_withdraw"}"#,
        r#"{"op":"check_withdraw","id":5}"#,
    ] {
        refused_file(&gw, &mut client, request, "malformed_request", None);
    }
    refused_file(
        &gw,
        &mut client,
        &check_withdraw("a"),
        "not_approved",
        Some("a"),
    );
    // An invalid draft whose file is gone.
    let gone = add(&mut client, "# nothing\n");
    fs::remove_file(gw.dir.path("content").join(&gone)).unwrap();
    refused_file(
        &gw,
        &mut client,
        &check_approve(&gone),
        "draft_unknown",
        None,
    );
    // An invalid draft whose id is approved from another one.
    let reversible = add(&mut client, &reversible_file("a0"));
    let taken = add(&mut client, &check_file("a0", &["other"]));
    // 16 approved files that add 20 reads: four add two, and twelve add one.
    for n in 0..16 {
        let (one, two) = (format!("pkg-{n}"), format!("pkg-two-{n}"));
        let packages = [one.as_str(), two.as_str()];
        let packages = if n < 4 { &packages[..] } else { &packages[..1] };
        add_and_approve(&mut client, &check_file(&format!("a{n}"), packages));
    }
    let refuse = |client: &mut Client, digest: &str, reason: &str, id: &str| {
        refused_file(&gw, client, &check_approve(digest), reason, Some(id));
    };
    refuse(&mut client, &reversible, "draft_invalid", "a0");
    refuse(&mut client, &taken, "id_taken", "a0");
    let more = add(&mut client, &check_file("more", &["new-package"]));
    refuse(&mut client, &more, "too_many_checks", "more");
    // With room for one file more, the reads decide.
    accepted(&client.send(&check_withdraw("a15")));
    let two = add(&mut client, &check_file("two", &["new-1", "new-2"]));
    refuse(&mut client, &two, "too_many_reads", "two");
}

#[test]
fn a_restart_keeps_the_approved_files_and_the_taken_ids() {
    let mut gw = approver_gateway();
    let mut client = gw.connect();
    add_and_approve(&mut client, &check_file("a", &["curl"]));
    let b = add_and_approve(&mut client, &check_file("b", &["curl"]));
    let c = add(&mut client, &check_file("c", &["curl"]));
    let invalid = add(&mut client, &reversible_file("r"));
    accepted(&client.send(&check_withdraw("a")));
    drop(client);
    gw.restart(NO_GROUP, &primary_group());
    let mut client = gw.connect();
    for id in ["a", "b"] {
        let request = draft_add(&check_file(id, &["wget"]));
        refused_file(&gw, &mut client, &request, "id_taken", Some(id));
    }
    refused_file(&gw, &mut client, &check_approve(&b), "id_taken", Some("b"));
    refused_file(
        &gw,
        &mut client,
        &check_approve(&invalid),
        "draft_invalid",
        Some("r"),
    );
    refused_file(
        &gw,
        &mut client,
        &check_withdraw("a"),
        "not_approved",
        Some("a"),
    );
    accepted(&client.send(&check_approve(&c)));
    let withdrawn = client.send(&check_withdraw("b"));
    accepted(&withdrawn);
    assert_eq!(withdrawn["digest"], b);
}

#[test]
fn lines_of_check_files_do_not_change_the_recovery() {
    let id = "p00112233aabbccdd";
    let key = random_key();
    let closed = ClosedPort::new();
    let scope = target_table("web-1", closed.port(), key.public_key());
    let recovered = |files: bool| {
        let dir = prepare(Some(&scope), Some(&key));
        let mut gw = Gateway::start_in(dir, NO_GROUP, &primary_group());
        if files {
            let mut client = gw.connect();
            add_and_approve(&mut client, &check_file("a", &["curl"]));
            add_and_approve(&mut client, &check_file("b", &["curl"]));
            accepted(&client.send(&check_withdraw("a")));
        }
        // An approval of a check file alone leaves nothing to recover.
        let before = gw.records().len();
        gw.restart(NO_GROUP, &primary_group());
        assert_eq!(gw.records().len(), before);
        let _ = gw.child.kill();
        let _ = gw.child.wait();
        interrupted_record(&gw.dir, id);
        gw.restart(NO_GROUP, &primary_group());
        let lines = gw.records();
        assert_eq!(lines.len(), before + 3);
        let mut client = gw.connect();
        refused(&client.send(PLAN), "target_busy");
        if files {
            accepted(&client.send(&check_withdraw("b")));
        }
        let outcome = &lines[before + 2];
        ["kind", "action", "corr", "target", "state", "outputs"].map(|key| outcome[key].clone())
    };
    let without = recovered(false);
    assert_eq!(without[0], "outcome");
    assert_eq!(without[2], id);
    assert_eq!(recovered(true), without);
}

#[test]
fn a_broken_record_of_check_files_ends_the_start() {
    let mut gw = approver_gateway();
    let mut client = gw.connect();
    add_and_approve(&mut client, &check_file("a", &["curl"]));
    let _ = gw.child.kill();
    let _ = gw.child.wait();
    let file = gw.record.join("evidence-000001.jsonl");
    let text = fs::read_to_string(&file).unwrap();
    fs::write(&file, text.replacen("person", "nobody", 1)).unwrap();
    gw.child = spawn(&gw.socket, &gw.record, NO_GROUP, &primary_group());
    assert_eq!(wait_exit(&mut gw.child).code(), Some(1));
}

/// Sends the two requests at once on two connections, and gives the reason of the one that was
/// refused. The other one was accepted.
fn one_of_two(gw: &Gateway, requests: [String; 2]) -> String {
    let start = std::sync::Barrier::new(2);
    let responses = thread::scope(|s| {
        let sent = requests.map(|request| {
            let start = &start;
            s.spawn(move || {
                let mut client = gw.connect();
                start.wait();
                client.send(&request)
            })
        });
        sent.map(|t| t.join().unwrap())
    });
    let (ok, no): (Vec<&Value>, Vec<&Value>) = responses.iter().partition(|r| r["ok"] == true);
    assert_eq!((ok.len(), no.len()), (1, 1), "{responses:?}");
    no[0]["error"].as_str().unwrap().to_string()
}

#[test]
fn two_approvals_at_once_keep_the_rules() {
    let gw = approver_gateway();
    let mut client = gw.connect();
    let mut approve =
        |id: &str, package: &str| check_approve(&add(&mut client, &check_file(id, &[package])));
    let same_id = [approve("a", "curl"), approve("a", "wget")];
    let others: Vec<String> = (0..14)
        .map(|n| approve(&format!("b{n}"), BUILT_IN_PACKAGE))
        .collect();
    let last = [approve("c", "curl"), approve("d", "curl")];
    assert_eq!(one_of_two(&gw, same_id), "id_taken");
    for request in &others {
        accepted(&client.send(request));
    }
    assert_eq!(one_of_two(&gw, last), "too_many_checks");
    let approvals = gw
        .records()
        .iter()
        .filter(|l| l["kind"] == "approval")
        .count();
    assert_eq!(approvals, 16);
}

#[test]
fn the_record_of_check_files_passes_the_verifier() {
    let gw = approver_gateway();
    let mut client = gw.connect();
    add_and_approve(&mut client, &check_file("a", &["curl"]));
    let invalid = add(&mut client, &reversible_file("r"));
    accepted(&client.send(&check_withdraw("a")));
    for (request, reason) in [
        (draft_add("\0"), "input_not_text"),
        (draft_add(&check_file("a", &["wget"])), "id_taken"),
        (check_approve(&invalid), "draft_invalid"),
        (check_approve("x"), "draft_unknown"),
        (check_withdraw("a"), "not_approved"),
    ] {
        refused(&client.send(&request), reason);
    }
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/verify_chain.py");
    let out = Command::new("python3")
        .arg(script)
        .arg(&gw.record)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let last = evidence::verify_chain(&gw.record).unwrap();
    assert_eq!(
        String::from_utf8(out.stdout).unwrap().trim(),
        format!("verify_chain: OK {last}")
    );
}

// --- SEAWALL_TEST_NOW ----------------------------------------------------------------------------

/// A build without the feature `test-faults` does not read the variable.
#[cfg(not(feature = "test-faults"))]
#[test]
fn a_normal_build_ignores_the_set_time() {
    let secs = || {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        now.as_secs()
    };
    for value in ["2031-03-04T05:06:07Z", "tomorrow"] {
        let gw = Gateway::start_at(prepare(Some(""), None), value);
        let before = secs();
        refused(&gw.connect().send(r#"{"op":"status"}"#), "not_available");
        let time = gw.records()[0]["time"].as_str().unwrap().to_string();
        let time = protocol::plan_block::parse_utc(&time).unwrap();
        assert!((before..=secs()).contains(&time), "{value}: {time}");
    }
}

/// A build with the feature `test-faults` runs at the time of the variable.
#[cfg(feature = "test-faults")]
mod set_time {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    use protocol::plan_block::parse_utc;

    use super::*;

    const SET: &str = "2031-03-04T05:06:07Z";

    /// Stops the gateway and starts it again on the same folder and record at another time.
    fn restart_at(mut gw: Gateway, time: &str) -> Gateway {
        let _ = gw.child.kill();
        let _ = gw.child.wait();
        let child = command(&gw.socket, &gw.record, NO_GROUP, &primary_group())
            .env("SEAWALL_TEST_NOW", time)
            .spawn()
            .unwrap();
        gw.child = wait_listening(child, &gw.socket, HANG_TIMEOUT);
        gw
    }

    #[test]
    fn a_wrong_form_stops_the_start() {
        // An empty value is not an unset one, and the value need not be UTF-8.
        for value in [&b""[..], b"2031-03-04T05:06:07\xff"] {
            let dir = prepare(Some(""), None);
            let record = dir.path("record");
            let value = OsStr::from_bytes(value);
            let mut child = command(&dir.path("s.sock"), &record, NO_GROUP, NO_GROUP)
                .env("SEAWALL_TEST_NOW", value)
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            assert_eq!(wait_exit(&mut child).code(), Some(1), "{value:?}");
            let mut stderr = String::new();
            let mut pipe = child.stderr.take().unwrap();
            pipe.read_to_string(&mut stderr).unwrap();
            assert_eq!(
                stderr,
                "seawall-gatewayd: SEAWALL_TEST_NOW is not a UTC time in the form \
                 YYYY-MM-DDTHH:MM:SSZ\n",
                "{value:?}"
            );
            assert!(!record.exists(), "{value:?}");
        }
    }

    #[test]
    fn the_record_and_the_age_of_the_data_follow_the_set_time() {
        let first = "2026-12-03T05:00:00Z";
        let dir = feed_folder(Some(""), None);
        publish(&dir, feed::FIRST, "1.0-1", "1.0-1");
        let mut gw = Gateway::start_at(dir, first);
        let mut from = 0;
        for (time, stale) in [(first, false), (SET, true)] {
            if time != first {
                gw = restart_at(gw, time);
            }
            let mut client = gw.connect();
            refused(&client.send(r#"{"op":"status"}"#), "not_available");
            // The time stands still.
            thread::sleep(Duration::from_millis(1100));
            refused(&client.send(r#"{"op":"status"}"#), "not_available");
            let age = parse_utc(time).unwrap() - parse_utc(feed::TIME).unwrap();
            for release in releases(&mut client, ADVISORIES) {
                assert_eq!(release["age_hours"], age / 3600, "{release}");
                assert_eq!(release["stale"], stale, "{release}");
            }
            let lines = gw.records();
            assert!(lines.len() >= from + 2);
            for line in &lines[from..] {
                assert_eq!(line["time"], time, "{line}");
            }
            from = lines.len();
        }
        assert_record_accepted(&gw);
    }

    #[test]
    fn the_expiry_of_a_plan_follows_the_set_time() {
        // By the time of the machine, the plan has expired long ago.
        let past = "2020-03-04T05:06:07Z";
        let key = random_key();
        let server = one_finding_server(&key);
        let dir = prepare(Some(&server.target("web-1", &server.host_key)), Some(&key));
        let gw = Gateway::start_at(dir, past);
        let _executor = FakeExecutor::ok(&gw);
        let mut client = gw.connect();
        // `plan_id` compares the expiry in the block with the one in the answer.
        let id = plan_id(&mut client);
        let lines = gw.records();
        let expires = &lines.last().unwrap()["outputs"]["plan"]["expires"];
        assert_eq!(expires, "2020-03-04T06:06:07Z");
        let response = approve(&mut client, &id);
        assert_eq!(response["state"], "applied", "{response}");
    }

    #[test]
    fn the_recovery_follows_the_set_time_and_its_wait_does_not() {
        let id = "p00112233aabbccdd";
        // The seconds after the expiry of the block, whether an executor listens, and the state.
        for (after, listens, state) in [
            (300, true, "unknown"),
            (300, false, "unknown"),
            (301, true, "failed"),
        ] {
            let case = format!("{after} {listens}");
            let (_server, dir) = recovery_target(Reply::value("unused"), "none");
            let request = signed_record(&dir, id);
            let block = PlanBlock::parse(request["block"].as_str().unwrap().as_bytes()).unwrap();
            let time = format_utc(block.not_after + after).unwrap();
            let executor = listens.then(|| FakeExecutor::start_in(&dir, Box::new(ok_answer)));
            let start = Instant::now();
            let gw = Gateway::start_at(dir, &time);
            let waited = start.elapsed();

            let lines = gw.records();
            assert_eq!(lines.len(), 3, "{case}");
            assert_eq!(lines[2]["time"], time, "{case}");
            assert_eq!(lines[2]["state"], state, "{case}");
            let cancel = &lines[2]["outputs"]["cancel"];
            match executor {
                Some(executor) if state == "unknown" => {
                    assert_eq!(executor.requests(), [request], "{case}");
                    assert_eq!(cancel["ok"], true, "{case}");
                }
                Some(executor) => {
                    assert!(executor.requests().is_empty(), "{case}");
                    assert_eq!(*cancel, Value::Null, "{case}");
                }
                None => {
                    assert_eq!(cancel["error"], "executor_unreachable", "{case}");
                    assert!(waited >= Duration::from_secs(9), "{case}: {waited:?}");
                }
            }
        }
    }

    #[test]
    fn the_release_check_follows_the_day_of_the_set_time() {
        let key = random_key();
        let server = one_finding_server(&key);
        let dir = prepare(Some(&server.target("web-1", &server.host_key)), Some(&key));
        let mut gw = Gateway::start_at(dir, "2030-06-29T23:59:59Z");
        for state in ["clean", "finding"] {
            if state == "finding" {
                gw = restart_at(gw, "2030-06-30T00:00:00Z");
            }
            let response = run_check(&mut gw.connect(), r#"{"op":"check"}"#);
            let lines = check_lines(&gw, &response);
            let line = line_of(&lines, RELEASE_CHECK);
            assert_eq!(line["state"], state, "{line}");
        }
    }
}
