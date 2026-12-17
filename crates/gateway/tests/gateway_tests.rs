//! Starts `seawall-gatewayd` with a socket and a record in a temporary folder, and talks to it.

use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_seawall-gatewayd");
const TIMEOUT: Duration = Duration::from_secs(10);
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
    Command::new(BIN)
        .arg("--socket")
        .arg(socket)
        .arg("--record")
        .arg(record)
        .args(["--installation", "test-install"])
        .args(["--operators-group", operators])
        .args(["--approvers-group", approvers])
        .stdin(Stdio::null())
        .spawn()
        .unwrap()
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
    _dir: TempDir,
}

impl Gateway {
    fn start(operators: &str, approvers: &str) -> Gateway {
        let dir = TempDir::new();
        let socket = dir.path("s.sock");
        let record = dir.path("record");
        let mut child = spawn(&socket, &record, operators, approvers);
        let start = Instant::now();
        while UnixStream::connect(&socket).is_err() {
            if let Some(status) = child.try_wait().unwrap() {
                panic!("the gateway exited at start: {status}");
            }
            if start.elapsed() > TIMEOUT {
                let _ = child.kill();
                panic!("the gateway did not listen");
            }
            thread::sleep(Duration::from_millis(20));
        }
        Gateway {
            child,
            socket,
            record,
            _dir: dir,
        }
    }

    fn connect(&self) -> Client {
        Client::new(&self.socket)
    }

    fn records(&self) -> Vec<Value> {
        evidence::read_all(&self.record).unwrap()
    }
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
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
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
        .write_all(b"{\"op\":\"status\"}\n{\"op\":\"check\"}\n")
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
fn non_approver_approves() {
    let gw = Gateway::start(&primary_group(), NO_GROUP);
    let mut client = gw.connect();
    refused(&client.send(r#"{"op":"fix_approve"}"#), "not_allowed");
    refused(&client.send(r#"{"op":"fix_reverse"}"#), "not_allowed");
    refused(&client.send(r#"{"op":"check"}"#), "not_available");
    let lines = gw.records();
    assert_eq!(lines.len(), 3);
    let actions: Vec<&Value> = lines.iter().map(|l| &l["action"]).collect();
    assert_eq!(actions, ["fix_approve", "fix_reverse", "check"]);
    for line in &lines {
        assert_eq!(line["inputs"]["caller"]["role"], "operator");
    }
}

#[test]
fn no_role_is_refused_and_recorded() {
    let gw = Gateway::start(NO_GROUP, NO_GROUP);
    refused(&gw.connect().send(r#"{"op":"status"}"#), "no_role");
    let lines = gw.records();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["inputs"]["caller"]["role"], Value::Null);
    assert_eq!(lines[0]["outputs"]["reason"], "no_role");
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
    assert_eq!(lines[0]["inputs"]["request"], "not json");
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

/// Connects and sends one `status` request. It returns `None` when the gateway closes the
/// connection without an answer.
fn try_status(socket: &Path) -> Option<(Client, Value)> {
    let mut client = Client::new(socket);
    let _ = client.stream.write_all(b"{\"op\":\"status\"}\n");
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
    // The fifth connection of the same user is closed before it is read.
    assert!(try_status(&gw.socket).is_none());
    assert_eq!(gw.records().len(), 4);
    // Closing one connection gives its slot back.
    open.pop();
    let (_client, response) = answered(&gw.socket);
    refused(&response, "not_available");
    assert_eq!(gw.records().len(), 5);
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
