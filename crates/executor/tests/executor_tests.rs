//! Starts `seawall-executord` with a socket and a scope file in a temporary folder, and talks to
//! it. The SSH cases use a test SSH server on `127.0.0.1` that accepts only `seawall-write` with a write
//! key made for the test, never a real server or a key of the user.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use protocol::sums::{Arch, HelperSums};
use russh::keys::ssh_key::LineEnding;
use russh::keys::{Algorithm, PrivateKey, PublicKey};
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId};
use serde_json::Value;

#[cfg(target_os = "linux")]
#[path = "../../gateway/tests/support/backlog.rs"]
mod backlog;

const BIN: &str = env!("CARGO_BIN_EXE_seawall-executord");
const TIMEOUT: Duration = Duration::from_secs(10);
const GATE: &str = "inspect helper_checksum";

/// A temporary folder, removed on drop. Its name is short, so the socket path stays under the
/// 104-byte limit of macOS.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> TempDir {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("ex-{}-{n}", std::process::id()));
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

fn id(args: &[&str]) -> Option<String> {
    let out = Command::new("id").args(args).output().unwrap();
    out.status
        .success()
        .then(|| String::from_utf8(out.stdout).unwrap().trim().to_string())
}

/// The name of the test user.
fn user_name() -> String {
    id(&["-un"]).unwrap()
}

fn uid_of(user: Option<&str>) -> Option<u32> {
    let mut args = vec!["-u"];
    args.extend(user);
    id(&args).map(|uid| uid.parse().unwrap())
}

fn command(socket: &Path, gateway_user: &str) -> Command {
    let dir = socket.parent().unwrap();
    let mut command = Command::new(BIN);
    command
        .arg("--socket")
        .arg(socket)
        .arg("--write-key")
        .arg(dir.join("write-key"))
        .arg("--scope")
        .arg(dir.join("scope.toml"))
        .args(["--gateway-user", gateway_user])
        .stdin(Stdio::null());
    command
}

fn spawn(socket: &Path, gateway_user: &str) -> Child {
    command(socket, gateway_user).spawn().unwrap()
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
            panic!("the executor did not exit");
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// A running executor, killed on drop. Its folder holds the socket `s.sock`.
struct Executor {
    child: Child,
    socket: PathBuf,
    /// The connection that showed that the executor listens, until the first `connect` takes it.
    first: RefCell<Option<Client>>,
    // Dropped after the process is killed.
    _dir: TempDir,
}

impl Executor {
    /// Starts an executor for `gateway_user` whose folder holds the scope file `scope.toml` when
    /// `scope` is given, and the write key `write-key` with mode 0600 when `key` is given.
    fn start(gateway_user: &str, scope: Option<&str>, key: Option<&PrivateKey>) -> Executor {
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
                .open(dir.path("write-key"))
                .unwrap()
                .write_all(text.as_bytes())
                .unwrap();
        }
        Executor::start_in(dir, gateway_user)
    }

    /// Starts an executor in this folder.
    ///
    /// It waits until a connection succeeds, because the socket file exists before the socket
    /// listens. The first `connect` returns that connection: one that closed here could still hold
    /// one of the executor's slots when the test starts.
    fn start_in(dir: TempDir, gateway_user: &str) -> Executor {
        let socket = dir.path("s.sock");
        let mut child = spawn(&socket, gateway_user);
        let start = Instant::now();
        let first = loop {
            if let Ok(stream) = UnixStream::connect(&socket) {
                break Client::new(stream);
            }
            if let Some(status) = child.try_wait().unwrap() {
                panic!("the executor exited at start: {status}");
            }
            if start.elapsed() > TIMEOUT {
                let _ = child.kill();
                panic!("the executor did not listen");
            }
            thread::sleep(Duration::from_millis(20));
        };
        Executor {
            child,
            socket,
            first: RefCell::new(Some(first)),
            _dir: dir,
        }
    }

    fn connect(&self) -> Client {
        let first = self.first.borrow_mut().take();
        first.unwrap_or_else(|| Client::new(UnixStream::connect(&self.socket).unwrap()))
    }
}

impl Drop for Executor {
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
    fn new(stream: UnixStream) -> Client {
        // macOS refuses the option with `InvalidInput` when the executor has already closed the
        // connection. A read then returns what was sent before and the end, without a wait, so
        // it needs no timeout. A zero timeout gives the same error, and `TIMEOUT` is not zero.
        if let Err(e) = stream.set_read_timeout(Some(TIMEOUT)) {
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

    /// Asserts that the executor closed the connection.
    fn assert_closed(&mut self) {
        let mut rest = Vec::new();
        match self.reader.read_to_end(&mut rest) {
            Ok(_) => assert!(rest.is_empty(), "more data after the response"),
            // Linux resets the connection when the executor closes it with unread data.
            Err(e) => assert_eq!(e.kind(), ErrorKind::ConnectionReset),
        }
    }
}

/// Asserts a refusal and returns the response.
fn refused(response: &Value, reason: &str) {
    assert_eq!(response["ok"], false, "{response}");
    assert_eq!(response["error"], reason, "{response}");
}

/// What the test SSH server answers to a command. An `exit` of `None` closes the channel with no
/// exit status.
#[derive(Clone)]
struct Reply {
    exit: Option<u32>,
    stdout: String,
    stderr: String,
}

impl Reply {
    fn exit(exit: u32, stderr: &str) -> Reply {
        Reply {
            exit: Some(exit),
            stdout: String::new(),
            stderr: stderr.to_string(),
        }
    }

    fn value(value: &str) -> Reply {
        Reply {
            exit: Some(0),
            stdout: format!("{value}\n"),
            stderr: String::new(),
        }
    }
}

/// The current line of one architecture in `helper/SHA256SUMS` of this repository, as 64
/// lower-case hex digits.
fn helper_checksum_of(arch: Arch) -> String {
    let sums = HelperSums::parse(
        include_str!("../../../helper/SHA256SUMS"),
        include_str!("../../../helper/SHA256SUMS.previous"),
    )
    .unwrap();
    sums.current[&arch]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The `x86_64` line of `helper/SHA256SUMS`: the architecture of the range, which the test
/// server answers with.
fn helper_checksum() -> String {
    helper_checksum_of(Arch::X86_64)
}

fn random_key() -> PrivateKey {
    PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()
}

/// The per-connection handler of the test SSH server. It accepts only `seawall-write` with the
/// test's write key. A command gets its reply after the end of its input, as a helper mode that
/// reads its standard input to the end does, and the server keeps what came on it.
#[derive(Clone)]
struct TestHandler {
    write_key: PublicKey,
    replies: HashMap<String, Reply>,
    commands: Arc<Mutex<Vec<String>>>,
    /// The standard input of each command, in the order of `commands`.
    inputs: Arc<Mutex<Vec<Vec<u8>>>>,
    /// The commands that wait for the end of their input: the index in `inputs` and the reply.
    waiting: HashMap<ChannelId, (usize, Reply)>,
}

/// Sends the reply on the channel and closes it.
fn send_reply(channel: ChannelId, reply: Reply, session: &mut Session) -> Result<(), russh::Error> {
    if !reply.stdout.is_empty() {
        session.data(channel, reply.stdout.into_bytes())?;
    }
    if !reply.stderr.is_empty() {
        session.extended_data(channel, 1, reply.stderr.into_bytes())?;
    }
    if let Some(exit) = reply.exit {
        session.exit_status_request(channel, exit)?;
    }
    session.eof(channel)?;
    session.close(channel)?;
    Ok(())
}

impl server::Handler for TestHandler {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if user == "seawall-write" && key.public_key.key_data() == self.write_key.key_data() {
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
        // A command with no canned reply succeeds and prints nothing.
        let reply = self
            .replies
            .get(&command)
            .cloned()
            .unwrap_or(Reply::exit(0, ""));
        self.commands.lock().unwrap().push(command);
        let index = {
            let mut inputs = self.inputs.lock().unwrap();
            inputs.push(Vec::new());
            inputs.len() - 1
        };
        session.channel_success(channel)?;
        self.waiting.insert(channel, (index, reply));
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some((index, _)) = self.waiting.get(&channel) {
            self.inputs.lock().unwrap()[*index].extend_from_slice(data);
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        match self.waiting.remove(&channel) {
            Some((_, reply)) => send_reply(channel, reply, session),
            None => Ok(()),
        }
    }
}

/// A test SSH server on `127.0.0.1` in a thread of the test, with its own `tokio` runtime and a
/// random Ed25519 host key. It keeps the commands it ran.
struct SshServer {
    port: u16,
    host_key: PublicKey,
    commands: Arc<Mutex<Vec<String>>>,
    inputs: Arc<Mutex<Vec<Vec<u8>>>>,
    /// How many of the next connections the server resets.
    resets: Arc<AtomicUsize>,
}

impl SshServer {
    /// A server whose gate reply is `gate`, with the other replies by command.
    fn start(
        write_key: &PrivateKey,
        gate: Reply,
        mut replies: HashMap<String, Reply>,
    ) -> SshServer {
        replies.insert(GATE.to_string(), gate);
        let host = random_key();
        let host_key = host.public_key().clone();
        let config = Arc::new(server::Config {
            keys: vec![host],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::ZERO),
            inactivity_timeout: Some(Duration::from_secs(30)),
            ..Default::default()
        });
        let commands = Arc::new(Mutex::new(Vec::new()));
        let inputs = Arc::new(Mutex::new(Vec::new()));
        let handler = TestHandler {
            write_key: write_key.public_key().clone(),
            replies,
            commands: Arc::clone(&commands),
            inputs: Arc::clone(&inputs),
            waiting: HashMap::new(),
        };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let resets = Arc::new(AtomicUsize::new(0));
        let to_reset = Arc::clone(&resets);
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
                    let left = to_reset.load(Ordering::SeqCst);
                    if left > 0 {
                        to_reset.store(left - 1, Ordering::SeqCst);
                        // With a linger time of zero, the close sends a reset.
                        let _ = socket.set_zero_linger();
                        continue;
                    }
                    // `run_stream` does not set it, and a client that is gone is no error.
                    let _ = socket.set_nodelay(true);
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
            commands,
            inputs,
            resets,
        }
    }

    /// Resets the next `n` connections before any byte, as a target whose sshd reloads can do.
    fn reset_next(&self, n: usize) {
        self.resets.store(n, Ordering::SeqCst);
    }

    /// The commands run so far, and none from now on.
    fn take_commands(&self) -> Vec<String> {
        std::mem::take(&mut *self.inputs.lock().unwrap());
        std::mem::take(&mut *self.commands.lock().unwrap())
    }

    /// Each command run so far with its standard input, and none from now on.
    fn take_runs(&self) -> Vec<(String, Vec<u8>)> {
        let inputs = std::mem::take(&mut *self.inputs.lock().unwrap());
        let commands = std::mem::take(&mut *self.commands.lock().unwrap());
        commands.into_iter().zip(inputs).collect()
    }

    /// A scope file with the target `web-1` on this server, pinned to `pin`.
    fn scope(&self, pin: &PublicKey) -> String {
        format!(
            "[[target]]\nname = \"web-1\"\nhost = \"127.0.0.1\"\nport = {}\nhost_key = \"{}\"\n",
            self.port,
            pin.to_openssh().unwrap()
        )
    }
}

/// A test SSH server with the right helper checksum and these mode replies, and an executor for
/// the test user that pins the server's host key.
fn setup(replies: HashMap<String, Reply>) -> (SshServer, Executor) {
    let key = random_key();
    let server = SshServer::start(&key, Reply::value(&helper_checksum()), replies);
    let executor = Executor::start(
        &user_name(),
        Some(&server.scope(&server.host_key)),
        Some(&key),
    );
    (server, executor)
}

const CONFIRM: &str = r#"{"op":"confirm","target":"web-1","plan_id":"p1","kind":"ssh"}"#;

#[test]
fn a_connection_from_another_user_is_refused() {
    let me = uid_of(None).unwrap();
    let other = if me != 0 {
        "root"
    } else {
        ["nobody", "daemon"]
            .into_iter()
            .find(|name| uid_of(Some(name)).is_some())
            .expect("no other user to name")
    };
    let other_uid = uid_of(Some(other)).unwrap();
    assert_ne!(other_uid, me, "the test needs a user other than its own");
    let executor = Executor::start(other, Some(""), None);
    let mut client = executor.connect();
    let response = client.read_response();
    assert_eq!(
        response,
        serde_json::json!({ "ok": false, "error": "not_allowed", "detail": null })
    );
    client.assert_closed();
}

#[test]
fn a_connection_over_the_limit_gets_busy() {
    let executor = Executor::start(&user_name(), Some(""), None);
    // Each answer shows that the executor serves the connection, which keeps its slot open.
    let served: Vec<Client> = (0..8)
        .map(|_| {
            let mut client = executor.connect();
            refused(&client.send(CONFIRM), "not_in_scope");
            client
        })
        .collect();
    let mut client = executor.connect();
    let response = client.read_response();
    assert_eq!(
        response,
        serde_json::json!({ "ok": false, "error": "busy", "detail": null })
    );
    client.assert_closed();
    drop(served);
}

#[test]
fn the_socket_has_mode_0666() {
    let executor = Executor::start(&user_name(), Some(""), None);
    // An answer comes from the accept loop, which starts after the mode is set.
    refused(&executor.connect().send(CONFIRM), "not_in_scope");
    let mode = fs::metadata(&executor.socket).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o666);
}

#[test]
fn an_unknown_gateway_user_exits_1() {
    let dir = TempDir::new();
    let mut child = spawn(&dir.path("s.sock"), "seawall-test-no-such-user");
    assert_eq!(wait_exit(&mut child).code(), Some(1));
}

#[test]
fn refusals_before_any_connection() {
    let executor = Executor::start(&user_name(), Some(""), None);
    let mut client = executor.connect();
    refused(
        &client.send(r#"{"op":"inspect","target":"web-1"}"#),
        "unknown_operation",
    );
    refused(&client.send("not json"), "malformed_request");
    refused(
        &client.send(r#"{"op":"apply","target":"web-1","plan_id":"p1","step":"account_lock","params":["a b"],"guard_delay":null}"#),
        "malformed_request",
    );
    refused(&client.send(CONFIRM), "not_in_scope");
    let response =
        client.send(r#"{"op":"reverse","target":"web-1","plan_id":"p1","kind":"firewall"}"#);
    refused(&response, "not_in_scope");
    assert_eq!(response["detail"], Value::Null);
}

#[test]
fn a_missing_scope_file_is_scope_file_invalid() {
    let executor = Executor::start(&user_name(), None, None);
    let response = executor.connect().send(CONFIRM);
    refused(&response, "scope_file_invalid");
    assert!(response["detail"].is_string(), "{response}");
}

#[test]
fn a_line_over_64_kib_closes_the_connection() {
    let executor = Executor::start(&user_name(), Some(""), None);
    let mut client = executor.connect();
    let mut writer = client.stream.try_clone().unwrap();
    // The executor stops reading after 64 KiB + 1 bytes, so the write can block or fail.
    let sender = thread::spawn(move || {
        let mut line = vec![b'a'; 64 * 1024 + 100];
        line.push(b'\n');
        let _ = writer.write_all(&line);
    });
    refused(&client.read_response(), "line_too_long");
    client.assert_closed();
    client.stream.shutdown(std::net::Shutdown::Both).ok();
    sender.join().unwrap();
}

/// The plan block and the signature of the `apply` requests of these tests. The executor passes
/// them on and does not check them: the helper does.
const BLOCK: &str = "seawall-plan 1\ntarget web-1\n";
const SIGNATURE: &str = "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n";

/// The `cancel` request with the fields of an `apply` request.
fn cancel_of(apply: &str) -> String {
    let mut request: Value = serde_json::from_str(apply).unwrap();
    request["op"] = "cancel".into();
    request.to_string()
}

/// An `apply` request on `web-1` with the block and the signature.
fn apply_request(plan: &str, step: &str, params: &[&str], guard_delay: Option<u64>) -> String {
    serde_json::json!({
        "op": "apply",
        "target": "web-1",
        "plan_id": plan,
        "step": step,
        "params": params,
        "guard_delay": guard_delay,
        "block": BLOCK,
        "signature": SIGNATURE,
    })
    .to_string()
}

#[test]
fn apply_confirm_and_reverse_run_the_gate_then_the_mode() {
    let (server, executor) = setup(HashMap::new());
    let mut client = executor.connect();
    let ssh = "ssh_disable_password_login";
    let fw = "firewall_restrict_port";
    let cases = [
        (
            apply_request("p1", ssh, &[], None),
            "apply ssh_disable_password_login p1",
        ),
        (
            apply_request("p2", ssh, &[], Some(300)),
            "apply ssh_disable_password_login p2 300",
        ),
        (
            apply_request("p3", "account_lock", &["guest"], None),
            "apply account_lock guest p3",
        ),
        (
            apply_request("p4", "account_lock", &["guest"], Some(30)),
            "apply account_lock guest p4 30",
        ),
        (
            apply_request("p5", fw, &["5432", "10.0.0.0/8"], None),
            "apply firewall_restrict_port 5432 10.0.0.0/8 p5",
        ),
        (
            apply_request("p6", fw, &["5432", "10.0.0.0/8,fd00::/8"], Some(3600)),
            "apply firewall_restrict_port 5432 10.0.0.0/8,fd00::/8 p6 3600",
        ),
        (
            cancel_of(&apply_request("p1", ssh, &[], Some(300))),
            "apply cancel ssh_disable_password_login p1 300",
        ),
        (
            cancel_of(&apply_request("p3", "account_lock", &["guest"], None)),
            "apply cancel account_lock guest p3",
        ),
        (CONFIRM.to_string(), "confirm ssh p1"),
        (
            r#"{"op":"reverse","target":"web-1","plan_id":"p1","kind":"firewall"}"#.to_string(),
            "reverse firewall p1",
        ),
    ];
    let pin = server
        .host_key
        .fingerprint(russh::keys::HashAlg::Sha256)
        .to_string();
    for (request, command) in cases {
        let response = client.send(&request);
        assert_eq!(response["ok"], true, "{response}");
        assert_eq!(response["error"], Value::Null, "{response}");
        assert_eq!(response["detail"], Value::Null, "{response}");
        let op = match command.strip_prefix("apply ") {
            Some(words) if words.starts_with("cancel ") => "cancel",
            _ => command.split(' ').next().unwrap(),
        };
        assert_eq!(response["op"], op);
        let kind = match op {
            "confirm" | "reverse" => Value::from(command.split(' ').nth(1)),
            _ => Value::Null,
        };
        assert_eq!(response["kind"], kind);
        assert_eq!(response["target"], "web-1");
        assert_eq!(response["host_key"], pin.as_str());
        assert_eq!(response["helper_checksum"], helper_checksum().as_str());
        // The gate gets no input. `apply` and `cancel` get the exact bytes of the block and
        // the signature, and `confirm` and `reverse` get none.
        let input: Vec<u8> = if matches!(op, "apply" | "cancel") {
            [BLOCK, SIGNATURE].concat().into_bytes()
        } else {
            Vec::new()
        };
        assert_eq!(
            server.take_runs(),
            [(GATE.to_string(), Vec::new()), (command.to_string(), input)]
        );
    }
}

#[test]
fn a_connection_reset_before_the_host_key_is_tried_again_and_each_command_runs_once() {
    let (server, executor) = setup(HashMap::new());
    let mut client = executor.connect();
    for (request, command) in [
        (CONFIRM, "confirm ssh p1"),
        (
            r#"{"op":"reverse","target":"web-1","plan_id":"p1","kind":"firewall"}"#,
            "reverse firewall p1",
        ),
    ] {
        server.reset_next(2);
        let response = client.send(request);
        assert_eq!(response["ok"], true, "{response}");
        assert_eq!(response["detail"], Value::Null, "{response}");
        assert_eq!(server.resets.load(Ordering::SeqCst), 0);
        assert_eq!(server.take_commands(), [GATE, command]);
    }
}

#[test]
fn an_apply_and_a_cancel_connect_once() {
    let (server, executor) = setup(HashMap::new());
    let mut client = executor.connect();
    let apply = apply_request("p1", "ssh_disable_password_login", &[], Some(300));
    let cancel = cancel_of(&apply);
    for (request, command) in [
        (apply, "apply ssh_disable_password_login p1 300"),
        (cancel, "apply cancel ssh_disable_password_login p1 300"),
    ] {
        server.reset_next(2);
        let response = client.send(&request);
        refused(&response, "unreachable");
        let detail = response["detail"].as_str().unwrap();
        assert!(detail.starts_with("connecting: "), "{detail}");
        assert!(!detail.contains("attempts"), "{detail}");
        // The server resets one connection, so one more reset is left.
        assert_eq!(server.resets.load(Ordering::SeqCst), 1);
        assert!(server.take_commands().is_empty());
        // Nothing was sent, so the same request can still run.
        server.reset_next(0);
        assert_eq!(client.send(&request)["ok"], true);
        assert_eq!(server.take_commands(), [GATE, command]);
    }
}

#[test]
fn a_mode_failure_after_resets_counts_the_attempts_to_connect() {
    let reply = Reply {
        exit: None,
        stdout: String::new(),
        stderr: String::new(),
    };
    let (server, executor) = setup(HashMap::from([("confirm ssh p1".to_string(), reply)]));
    server.reset_next(2);
    let response = executor.connect().send(CONFIRM);
    refused(&response, "no_result");
    assert_eq!(
        response["detail"], "no exit status, after 3 attempts to connect",
        "{response}"
    );
    assert_eq!(server.take_commands(), [GATE, "confirm ssh p1"]);
}

#[test]
fn an_apply_or_a_cancel_without_a_signature_connects_nowhere() {
    let (server, executor) = setup(HashMap::new());
    let mut client = executor.connect();
    let base = r#""target":"web-1","plan_id":"p1","step":"ssh_disable_password_login","params":[],"guard_delay":null"#;
    let too_long = "b".repeat(8192);
    for fields in [
        String::new(),
        format!(r#","block":{}"#, serde_json::json!(BLOCK)),
        format!(r#","signature":{}"#, serde_json::json!(SIGNATURE)),
        format!(
            r#","block":"{too_long}","signature":{}"#,
            serde_json::json!(SIGNATURE)
        ),
    ] {
        for op in ["apply", "cancel"] {
            refused(
                &client.send(&format!(r#"{{"op":"{op}",{base}{fields}}}"#)),
                "malformed_request",
            );
        }
    }
    assert!(server.take_commands().is_empty());
}

#[test]
fn a_host_key_mismatch_runs_no_command() {
    let key = random_key();
    let server = SshServer::start(&key, Reply::value(&helper_checksum()), HashMap::new());
    let other = random_key().public_key().clone();
    let executor = Executor::start(&user_name(), Some(&server.scope(&other)), Some(&key));
    let response = executor.connect().send(CONFIRM);
    refused(&response, "host_key_mismatch");
    let detail = response["detail"].as_str().unwrap();
    let offered = server
        .host_key
        .fingerprint(russh::keys::HashAlg::Sha256)
        .to_string();
    let pinned = other.fingerprint(russh::keys::HashAlg::Sha256).to_string();
    assert!(
        detail.contains(&offered) && detail.contains(&pinned),
        "{detail}"
    );
    assert!(server.take_commands().is_empty());
}

#[test]
fn the_aarch64_line_passes_the_gate() {
    let key = random_key();
    let arm = helper_checksum_of(Arch::Aarch64);
    let mut replies = HashMap::new();
    replies.insert("confirm ssh p1".to_string(), Reply::value(""));
    let server = SshServer::start(&key, Reply::value(&arm), replies);
    let executor = Executor::start(
        &user_name(),
        Some(&server.scope(&server.host_key)),
        Some(&key),
    );
    let response = executor.connect().send(CONFIRM);
    assert_eq!(response["ok"], true, "{response}");
    assert_eq!(response["helper_checksum"], arm.as_str());
    assert_eq!(server.take_commands(), [GATE, "confirm ssh p1"]);
}

#[test]
fn a_helper_checksum_mismatch_runs_no_mode() {
    let key = random_key();
    let wrong = "0".repeat(64);
    let server = SshServer::start(&key, Reply::value(&wrong), HashMap::new());
    let executor = Executor::start(
        &user_name(),
        Some(&server.scope(&server.host_key)),
        Some(&key),
    );
    let apply = apply_request("p1", "ssh_disable_password_login", &[], None);
    for request in [CONFIRM, &cancel_of(&apply)] {
        let response = executor.connect().send(request);
        refused(&response, "helper_checksum_mismatch");
        assert_eq!(response["helper_checksum"], wrong.as_str());
        assert!(response["host_key"].is_string(), "{response}");
        assert_eq!(server.take_commands(), [GATE]);
    }
}

#[test]
fn a_cancel_exit_1_and_64_map_to_their_reasons() {
    let command = "apply cancel ssh_disable_password_login p1".to_string();
    let request = cancel_of(&apply_request(
        "p1",
        "ssh_disable_password_login",
        &[],
        None,
    ));
    for (exit, detail, reason) in [
        (1, "seawall-helper: cannot sync x", "mode_failed"),
        (
            64,
            "seawall-helper: refused: plan_replayed",
            "helper_refused",
        ),
    ] {
        let reply = Reply::exit(exit, &format!("{detail}\n"));
        let (server, executor) = setup(HashMap::from([(command.clone(), reply)]));
        let response = executor.connect().send(&request);
        refused(&response, reason);
        assert_eq!(response["detail"], detail, "{response}");
        assert_eq!(server.take_commands(), [GATE, &command]);
    }
}

#[test]
fn a_gate_exit_1_is_cannot_read_and_runs_no_mode() {
    let key = random_key();
    let server = SshServer::start(
        &key,
        Reply::exit(1, "seawall-helper: cannot read helper_checksum\n"),
        HashMap::new(),
    );
    let executor = Executor::start(
        &user_name(),
        Some(&server.scope(&server.host_key)),
        Some(&key),
    );
    let response = executor.connect().send(CONFIRM);
    refused(&response, "cannot_read");
    assert_eq!(
        response["detail"],
        "seawall-helper: cannot read helper_checksum"
    );
    assert_eq!(server.take_commands(), [GATE]);
}

#[test]
fn mode_exits_map_to_reasons() {
    let replies = HashMap::from([
        (
            "confirm ssh p1".to_string(),
            Reply::exit(1, "seawall-helper: no applied step for p1\n"),
        ),
        (
            "confirm ssh p2".to_string(),
            Reply::exit(2, "seawall-helper: cannot stop the timer\n"),
        ),
        (
            "confirm ssh p3".to_string(),
            Reply::exit(64, "seawall-helper: refused\n"),
        ),
        (
            "confirm ssh p4".to_string(),
            Reply {
                exit: None,
                stdout: String::new(),
                stderr: String::new(),
            },
        ),
    ]);
    let (server, executor) = setup(replies);
    let mut client = executor.connect();
    for (plan, reason, detail) in [
        (
            "p1",
            "mode_failed",
            "seawall-helper: no applied step for p1",
        ),
        (
            "p2",
            "mode_failed_changed",
            "seawall-helper: cannot stop the timer",
        ),
        ("p3", "helper_refused", "seawall-helper: refused"),
        ("p4", "no_result", "no exit status"),
    ] {
        let response = client.send(&format!(
            r#"{{"op":"confirm","target":"web-1","plan_id":"{plan}","kind":"ssh"}}"#
        ));
        refused(&response, reason);
        assert_eq!(response["detail"], detail, "{response}");
        assert_eq!(response["helper_checksum"], helper_checksum().as_str());
        assert_eq!(
            server.take_commands(),
            [GATE.to_string(), format!("confirm ssh {plan}")]
        );
    }
}

#[test]
fn an_apply_exit_3_is_plan_in_use() {
    let reason = "seawall-helper: plan p1 already has a saved state";
    let replies = HashMap::from([(
        "apply ssh_disable_password_login p1".to_string(),
        Reply::exit(3, &format!("{reason}\n")),
    )]);
    let (server, executor) = setup(replies);
    let response = executor.connect().send(&apply_request(
        "p1",
        "ssh_disable_password_login",
        &[],
        None,
    ));
    refused(&response, "plan_in_use");
    assert_eq!(response["detail"], reason, "{response}");
    assert_eq!(
        server.take_commands(),
        [
            GATE.to_string(),
            "apply ssh_disable_password_login p1".to_string()
        ]
    );
}

#[test]
fn a_missing_write_key_is_write_key_invalid() {
    let key = random_key();
    let server = SshServer::start(&key, Reply::value(&helper_checksum()), HashMap::new());
    let executor = Executor::start(&user_name(), Some(&server.scope(&server.host_key)), None);
    refused(&executor.connect().send(CONFIRM), "write_key_invalid");
    assert!(server.take_commands().is_empty());
}

#[test]
fn a_second_executor_on_the_same_socket_exits_1() {
    let executor = Executor::start(&user_name(), Some(""), None);
    let mut second = spawn(&executor.socket, &user_name());
    assert_eq!(wait_exit(&mut second).code(), Some(1));
    refused(&executor.connect().send(CONFIRM), "not_in_scope");
}

/// The socket file of an executor that was killed refuses connections, and a new start takes its
/// place.
#[test]
fn a_stale_socket_is_replaced() {
    let dir = TempDir::new();
    drop(UnixListener::bind(dir.path("s.sock")).unwrap());
    let executor = Executor::start_in(dir, &user_name());
    refused(&executor.connect().send(CONFIRM), "scope_file_invalid");
}

/// A socket whose process accepts nothing and whose backlog is full is in use. The start neither
/// waits nor removes it.
#[cfg(target_os = "linux")]
#[test]
fn a_socket_with_a_full_backlog_stops_the_start_at_once() {
    let dir = TempDir::new();
    let socket = dir.path("s.sock");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .unwrap();
    let _full = runtime.block_on(backlog::full_backlog(&socket));
    let mut child = command(&socket, &user_name())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    assert_eq!(wait_exit(&mut child).code(), Some(1));
    let mut stderr = String::new();
    let mut pipe = child.stderr.take().unwrap();
    pipe.read_to_string(&mut stderr).unwrap();
    assert_eq!(stderr, "seawall-executord: socket in use\n");
    assert!(socket.exists());
}
