//! Starts `seawall-gatewayd` with a socket and a record in a temporary folder, and talks to it.
//! The `scope_check` and `check` cases use a test SSH server on `127.0.0.1` and keys made for the test,
//! never a real server or a key of the user.

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use russh::keys::ssh_key::LineEnding;
use russh::keys::{Algorithm, PrivateKey, PublicKey};
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId};
use serde_json::Value;
use sha2::{Digest, Sha256};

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
    let dir = socket.parent().unwrap();
    Command::new(BIN)
        .arg("--socket")
        .arg(socket)
        .arg("--record")
        .arg(record)
        .args(["--installation", "test-install"])
        .arg("--scope")
        .arg(dir.join("scope.toml"))
        .arg("--read-key")
        .arg(dir.join("read-key"))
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
        let dir = TempDir::new();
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
        .write_all(b"{\"op\":\"status\"}\n{\"op\":\"retest\"}\n")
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
    refused(&client.send(r#"{"op":"retest"}"#), "not_available");
    let lines = gw.records();
    assert_eq!(lines.len(), 3);
    let actions: Vec<&Value> = lines.iter().map(|l| &l["action"]).collect();
    assert_eq!(actions, ["fix_approve", "fix_reverse", "retest"]);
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

// --- scope_check -------------------------------------------------------------------------

/// What the test SSH server answers to a command.
#[derive(Clone)]
struct Reply {
    exit: u32,
    stdout: String,
    stderr: String,
}

impl Reply {
    fn checksum(sum: &str) -> Reply {
        Reply::value(sum)
    }

    /// Exit 0 with this value on one line.
    fn value(value: &str) -> Reply {
        Reply {
            exit: 0,
            stdout: format!("{value}\n"),
            stderr: String::new(),
        }
    }
}

/// The replies of the test SSH server: one for each command it knows, and a default for every
/// other command.
#[derive(Clone)]
struct Replies {
    by_command: HashMap<String, Reply>,
    default: Reply,
}

/// The checksum of the helper in this repository, as 64 lower-case hex digits.
fn helper_checksum() -> String {
    let bytes = fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../helper/seawall-helper"
    ))
    .unwrap();
    Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn random_key() -> PrivateKey {
    PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()
}

/// The per-connection handler of the test SSH server. It accepts only `seawall-read` with the
/// test's read key.
#[derive(Clone)]
struct TestHandler {
    read_key: PublicKey,
    replies: Replies,
    commands: Arc<Mutex<Vec<String>>>,
}

impl server::Handler for TestHandler {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if user == "seawall-read" && key.public_key.key_data() == self.read_key.key_data() {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let command = String::from_utf8_lossy(data).into_owned();
        let reply = self
            .replies
            .by_command
            .get(&command)
            .unwrap_or(&self.replies.default)
            .clone();
        self.commands.lock().unwrap().push(command);
        session.channel_success(channel)?;
        if !reply.stdout.is_empty() {
            session.data(channel, reply.stdout.into_bytes())?;
        }
        if !reply.stderr.is_empty() {
            session.extended_data(channel, 1, reply.stderr.into_bytes())?;
        }
        session.exit_status_request(channel, reply.exit)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }
}

/// A test SSH server on `127.0.0.1` in a thread of the test, with its own `tokio` runtime and a
/// random Ed25519 host key. It counts connections and keeps the commands it ran.
struct SshServer {
    port: u16,
    host_key: PublicKey,
    connections: Arc<AtomicUsize>,
    commands: Arc<Mutex<Vec<String>>>,
}

impl SshServer {
    /// A server that gives `reply` to every command.
    fn start(read_key: &PrivateKey, reply: Reply) -> SshServer {
        SshServer::start_with(
            read_key,
            Replies {
                by_command: HashMap::new(),
                default: reply,
            },
        )
    }

    fn start_with(read_key: &PrivateKey, replies: Replies) -> SshServer {
        let host = random_key();
        let host_key = host.public_key().clone();
        let config = Arc::new(server::Config {
            keys: vec![host],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::ZERO),
            inactivity_timeout: Some(Duration::from_secs(30)),
            ..Default::default()
        });
        let connections = Arc::new(AtomicUsize::new(0));
        let commands = Arc::new(Mutex::new(Vec::new()));
        let handler = TestHandler {
            read_key: read_key.public_key().clone(),
            replies,
            commands: Arc::clone(&commands),
        };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let count = Arc::clone(&connections);
        thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                loop {
                    let Ok((socket, _)) = listener.accept().await else {
                        continue;
                    };
                    count.fetch_add(1, Ordering::SeqCst);
                    let config = Arc::clone(&config);
                    let handler = handler.clone();
                    tokio::spawn(async move {
                        if let Ok(session) = server::run_stream(config, socket, handler).await {
                            let _ = session.await;
                        }
                    });
                }
            });
        });
        SshServer {
            port,
            host_key,
            connections,
            commands,
        }
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    fn commands(&self) -> Vec<String> {
        self.commands.lock().unwrap().clone()
    }

    /// A `[[target]]` table for this server that pins `pin`.
    fn target(&self, name: &str, pin: &PublicKey) -> String {
        target_table(name, self.port, pin)
    }
}

fn target_table(name: &str, port: u16, pin: &PublicKey) -> String {
    format!(
        "[[target]]\nname = \"{name}\"\nhost = \"127.0.0.1\"\nport = {port}\nhost_key = \"{}\"\n",
        pin.to_openssh().unwrap()
    )
}

/// A port on `127.0.0.1` that nothing listens on.
fn closed_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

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
    assert_eq!(outputs["expected"], helper_checksum());
    assert_eq!(outputs["installed"], wrong);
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
    assert_eq!(server.commands(), ["inspect helper_checksum"]);
    assert_eq!(response["fingerprint"], targets[0]["fingerprint"]);
    assert_eq!(
        evidence::verify_chain(&gw.record).unwrap(),
        response["fingerprint"].as_str().unwrap()
    );
}

#[test]
fn scope_check_of_all_targets_runs_in_file_order() {
    let key = random_key();
    let server = SshServer::start(&key, Reply::checksum(&helper_checksum()));
    let scope = format!(
        "{}{}",
        server.target("web-1", &server.host_key),
        target_table("db-1", closed_port(), &server.host_key)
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
        stderr: "sudo: a password is required\n".into(),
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
        "sudo: a password is required"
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

// --- check -------------------------------------------------------------------------------

/// The accounts of `default-account-unlocked`, in file order.
const ACCOUNTS: [&str; 7] = ["admin", "debian", "guest", "pi", "test", "ubuntu", "user"];

/// The built-in check files in file-name order, with their facts.
const CHECKS: [(&str, &str); 4] = [
    ("default-account-unlocked", "account_state"),
    ("management-port-public", "listening"),
    ("package-below-fixed", "package_version"),
    ("ssh-password-login", "ssh_password_login"),
];

/// A server whose helper matches and that answers each read of the four built-in files. The
/// account `guest` answers the value `guest`, and every other account `absent`. Any other command
/// exits 1.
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

/// The commands of one target that passed the gate, in order.
fn check_commands() -> Vec<String> {
    let mut commands = vec![
        "inspect helper_checksum".to_string(),
        "inspect os_release".into(),
    ];
    commands.extend(ACCOUNTS.map(|a| format!("inspect account_state {a}")));
    commands.push("inspect listening 8080".into());
    commands.push("inspect package_version libde265-0".into());
    commands.push("inspect ssh_password_login".into());
    commands
}

/// Asserts a `check` response whose entries match the record lines one for one, and returns
/// the lines.
fn check_lines(gw: &Gateway, response: &Value) -> Vec<Value> {
    assert_eq!(response["ok"], true, "{response}");
    let entries = response["lines"].as_array().unwrap();
    let lines = gw.records();
    assert_eq!(entries.len(), lines.len(), "{response}");
    for (entry, line) in entries.iter().zip(&lines) {
        assert_eq!(line["action"], "check");
        assert_eq!(line["component"], "gateway");
        assert_eq!(entry["target"], line["target"]);
        if line["kind"] == "refusal" {
            assert_eq!(entry["state"], "refused");
            assert_eq!(entry["check"], Value::Null);
            assert_eq!(entry["results"], serde_json::json!([]));
        } else {
            assert_eq!(entry["state"], line["state"], "{response}");
            assert_eq!(entry["check"], line["outputs"]["check"]);
            assert_eq!(entry["results"], line["outputs"]["results"]);
        }
        assert_eq!(entry["reason"], line["outputs"]["reason"]);
        assert!(entry["fingerprint"].is_string());
    }
    let last = evidence::verify_chain(&gw.record).unwrap();
    assert_eq!(response["fingerprint"], last);
    assert_eq!(entries.last().unwrap()["fingerprint"], last);
    lines
}

/// Asserts one `check` line of each built-in file on `web-1`, in file-name order, with
/// these states.
fn assert_check_lines(lines: &[Value], states: [&str; 4]) {
    assert_eq!(lines.len(), 4);
    for ((line, (id, fact)), state) in lines.iter().zip(CHECKS).zip(states) {
        assert_eq!(line["kind"], "check");
        assert_eq!(line["target"], "web-1");
        assert_eq!(line["state"], state, "{line}");
        assert_eq!(line["outputs"]["check"], id);
        assert_eq!(line["outputs"]["fact"], fact);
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
    let response = gw.connect().send(r#"{"op":"check","target":"web-1"}"#);
    let lines = check_lines(&gw, &response);
    assert_check_lines(&lines, ["finding"; 4]);
    let accounts = lines[0]["outputs"]["results"].as_array().unwrap();
    assert_eq!(accounts.len(), 7);
    for (result, account) in accounts.iter().zip(ACCOUNTS) {
        assert_eq!(result["argument"], account);
        let (value, state) = if account == "guest" {
            ("unlocked", "finding")
        } else {
            ("absent", "clean")
        };
        assert_eq!(result["value"], value);
        assert_eq!(result["state"], state);
    }
    let port = &lines[1]["outputs"]["results"][0];
    assert_eq!(port["argument"], "8080");
    assert_eq!(port["value"], "non-local firewall=allowed");
    let package = &lines[2]["outputs"];
    assert_eq!(package["os_release"], "debian 13");
    assert_eq!(package["class"], "human-only");
    assert_eq!(package["results"][0]["argument"], "libde265-0");
    assert_eq!(package["results"][0]["value"], "1.0.15-1+deb13u2");
    let login = &lines[3]["outputs"]["results"][0];
    assert_eq!(login["argument"], Value::Null);
    assert_eq!(login["value"], "enabled");
    assert_eq!(lines[3]["outputs"]["class"], "reversible");
    for line in &lines {
        assert_eq!(line["outputs"]["reason"], Value::Null);
        assert_eq!(line["inputs"]["request"]["target"], "web-1");
    }
    assert_eq!(server.commands(), check_commands());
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
    let gw = scope_gateway(Some(&server.target("web-1", &server.host_key)), Some(&key));
    let response = gw.connect().send(r#"{"op":"check"}"#);
    let lines = check_lines(&gw, &response);
    assert_check_lines(&lines, ["clean"; 4]);
    for line in &lines {
        for result in line["outputs"]["results"].as_array().unwrap() {
            assert_eq!(result["state"], "clean", "{line}");
            assert_eq!(result["reason"], Value::Null);
        }
    }
    assert_eq!(server.commands(), check_commands());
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
    let response = gw.connect().send(r#"{"op":"check","target":"web-1"}"#);
    let lines = check_lines(&gw, &response);
    assert_check_lines(&lines, ["clean", "clean", "clean", "check_failed"]);
    let outputs = &lines[3]["outputs"];
    assert_eq!(outputs["reason"], "read_failed");
    let result = &outputs["results"][0];
    assert_eq!(result["state"], "check_failed");
    assert_eq!(result["reason"], "read_failed");
    assert_eq!(result["value"], Value::Null);
    assert_eq!(result["read_reason"], "cannot_read");
    assert_eq!(result["detail"], "sshd -T failed");
    assert_eq!(response["lines"][3]["reason"], "read_failed");
    assert_eq!(server.commands(), check_commands());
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
    let response = gw.connect().send(r#"{"op":"check","target":"web-1"}"#);
    let lines = check_lines(&gw, &response);
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["kind"], "refusal");
    assert_eq!(lines[0]["target"], "web-1");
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
    let response = gw.connect().send(r#"{"op":"check"}"#);
    let lines = check_lines(&gw, &response);
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["kind"], "refusal");
    let outputs = &lines[0]["outputs"];
    assert_eq!(outputs["reason"], "helper_checksum_mismatch");
    assert_eq!(outputs["expected"], helper_checksum());
    assert_eq!(outputs["installed"], wrong);
    assert_eq!(response["lines"][0]["reason"], "helper_checksum_mismatch");
    assert_eq!(server.commands(), ["inspect helper_checksum"]);
}

#[test]
fn check_of_an_unreachable_target_fails_at_the_gate() {
    let key = random_key();
    let server = SshServer::start(&key, Reply::checksum(&helper_checksum()));
    let scope = target_table("db-1", closed_port(), &server.host_key);
    let gw = scope_gateway(Some(&scope), Some(&key));
    let response = gw.connect().send(r#"{"op":"check"}"#);
    assert_eq!(response["ok"], true, "{response}");
    let entry = &response["lines"][0];
    assert_eq!(entry["state"], "check_failed");
    assert_eq!(entry["check"], Value::Null);
    assert_eq!(entry["reason"], "unreachable");
    assert_eq!(entry["results"], serde_json::json!([]));
    let lines = gw.records();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["kind"], "check");
    assert_eq!(lines[0]["state"], "check_failed");
    assert_eq!(lines[0]["outputs"]["reason"], "unreachable");
    assert!(lines[0]["outputs"].get("check").is_none());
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

    let empty = scope_gateway(Some(""), None);
    let response = empty.connect().send(r#"{"op":"check"}"#);
    assert_eq!(response["ok"], true, "{response}");
    assert_eq!(response["lines"], serde_json::json!([]));
    let lines = empty.records();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["kind"], "check");
    assert_eq!(lines[0]["action"], "check");
    assert_eq!(lines[0]["state"], "clean");
    assert_eq!(lines[0]["outputs"]["targets"], 0);
    assert_eq!(
        evidence::verify_chain(&empty.record).unwrap(),
        response["fingerprint"]
    );
}
