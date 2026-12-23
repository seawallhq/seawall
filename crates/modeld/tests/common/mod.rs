//! What the tests share: a folder, the two programs, a client of the socket and a small server for
//! replies that the stand-in does not give.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use model::Route;
use model::wire::{
    MAX_ANSWER, MAX_HEADER, Request, Response, parse_response, read_body, write_request,
};
use nix::sys::socket::{setsockopt, sockopt};
use nix::unistd::{Uid, User};
use sha2::{Digest, Sha256};

/// How long a test waits for something that must happen.
pub const PATIENCE: Duration = Duration::from_secs(60);

pub const MODEL: &str = "test-model";
pub const MAX_TOKENS: u32 = 64;
/// A digest that no file of a test has.
pub const NO_FILE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// The service checks no model file that changed in the last 2 seconds. This wait is a little longer.
pub fn wait_old_file() {
    thread::sleep(Duration::from_millis(2100));
}

/// Calls `ready` until it gives a value.
pub fn wait_for<T>(what: &str, mut ready: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(value) = ready() {
            return value;
        }
        assert!(start.elapsed() < PATIENCE, "no {what} in time");
        thread::sleep(Duration::from_millis(5));
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// A folder that is removed at the end of the test. Its path is short, because the path of a Unix
/// socket has a limit of about 100 bytes.
pub struct Folder(PathBuf);

impl Folder {
    pub fn new() -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!("md-{}-{n}", std::process::id()));
        fs::create_dir(&path).expect("a new folder");
        Folder(path)
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// Writes a file and gives its path.
    pub fn file(&self, name: &str, bytes: impl AsRef<[u8]>) -> PathBuf {
        let path = self.path(name);
        fs::write(&path, bytes).expect("a file");
        path
    }

    /// Makes a FIFO that nobody writes to.
    pub fn fifo(&self, name: &str) -> PathBuf {
        let path = self.path(name);
        let made = Command::new("mkfifo").arg(&path).status();
        assert!(made.expect("mkfifo runs").success());
        path
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A program that is killed at the end of the test.
pub struct Program(pub Child);

impl Program {
    pub fn kill(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }

    /// Waits until the program ends by itself.
    pub fn exit(&mut self) -> ExitStatus {
        wait_for("exit", || self.0.try_wait().expect("a status"))
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        self.kill();
    }
}

/// A request that the stand-in stored.
pub struct Stored {
    pub head: String,
    pub body: Vec<u8>,
}

impl Stored {
    /// The request line without its line end.
    pub fn line(&self) -> &str {
        self.head.lines().next().expect("a request line")
    }

    /// The values of a header.
    pub fn header(&self, name: &str) -> Vec<&str> {
        self.head
            .lines()
            .filter_map(|line| line.split_once(": "))
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
            .collect()
    }
}

/// The stand-in with its own folder of requests.
pub struct Stub {
    pub port: u16,
    _program: Program,
    bodies: PathBuf,
}

pub fn stub_command(answer: &Path, bodies: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_seawall-model-stub"));
    command.arg("--answer").arg(answer);
    command.arg("--bodies").arg(bodies);
    command
}

impl Stub {
    /// Starts the stand-in. `name` is its folder of requests in `folder`.
    pub fn start(folder: &Folder, name: &str, answer: &str) -> Self {
        let answer = folder.file(&format!("{name}.answer"), answer);
        let bodies = folder.path(name);
        fs::create_dir(&bodies).expect("a folder of requests");
        let mut child = stub_command(&answer, &bodies)
            .stdout(Stdio::piped())
            .spawn()
            .expect("the stand-in starts");
        let mut line = String::new();
        BufReader::new(child.stdout.take().expect("its output"))
            .read_line(&mut line)
            .expect("its first line");
        let port = line
            .trim_end()
            .strip_prefix("listening on 127.0.0.1:")
            .and_then(|port| port.parse().ok())
            .expect("its port");
        Stub {
            port,
            _program: Program(child),
            bodies,
        }
    }

    pub fn url(&self, mode: &str) -> String {
        format!("http://127.0.0.1:{}/{mode}/v1", self.port)
    }

    /// The requests so far, in their order.
    pub fn stored(&self) -> Vec<Stored> {
        let mut heads: Vec<PathBuf> = fs::read_dir(&self.bodies)
            .expect("the folder of requests")
            .map(|entry| entry.expect("an entry").path())
            .filter(|path| path.extension().is_some_and(|end| end == "head"))
            .collect();
        heads.sort();
        heads
            .iter()
            .map(|path| Stored {
                head: fs::read_to_string(path).expect("a head"),
                body: fs::read(path.with_extension("body")).expect("a body"),
            })
            .collect()
    }

    pub fn wait_stored(&self, count: usize) {
        wait_for("stored request", || {
            (self.stored().len() == count).then_some(())
        });
    }
}

/// A settings file in mode local with more lines for `[local]`.
pub fn settings(url: &str, more: &str) -> String {
    format!(
        "mode = 'local'\n[local]\nurl = '{url}'\nmodel = '{MODEL}'\nmax_output_tokens = {MAX_TOKENS}\n{more}\n"
    )
}

/// As [`settings`], with a digest that no check uses.
pub fn plain_settings(url: &str, more: &str) -> String {
    settings(url, &format!("model_sha256 = '{NO_FILE}'\n{more}"))
}

/// The user that runs the test.
pub fn own_user() -> String {
    User::from_uid(Uid::current())
        .expect("a lookup")
        .expect("the user of the test")
        .name
}

pub fn modeld_command(socket: &Path, config: &Path, user: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_seawall-modeld"));
    command.arg("--socket").arg(socket);
    command.arg("--config").arg(config);
    command.args(["--gateway-user", user]);
    command
}

/// The mode is the last step of the start, so a socket with it takes connections.
pub fn wait_socket(socket: &Path) {
    wait_for("socket", || {
        let mode = fs::metadata(socket).ok()?.permissions().mode();
        (mode & 0o777 == 0o666).then_some(())
    });
}

/// The service with its settings file, its socket and its standard error in one folder.
pub struct Modeld {
    pub program: Program,
    pub socket: PathBuf,
    pub config: PathBuf,
    pub folder: Folder,
}

impl Modeld {
    pub fn start(settings: &str) -> Self {
        Self::start_in(Folder::new(), settings, &own_user(), |_| {})
    }

    pub fn start_in(
        folder: Folder,
        settings: &str,
        user: &str,
        change: impl FnOnce(&mut Command),
    ) -> Self {
        let socket = folder.path("s");
        let config = folder.file("model.toml", settings);
        let stderr = File::create(folder.path("stderr")).expect("a file");
        let mut command = modeld_command(&socket, &config, user);
        command.stderr(stderr);
        change(&mut command);
        let program = Program(command.spawn().expect("the service starts"));
        wait_socket(&socket);
        Modeld {
            program,
            socket,
            config,
            folder,
        }
    }

    pub fn write_settings(&self, text: &str) {
        fs::write(&self.config, text).expect("the settings");
    }

    pub fn stderr(&self) -> String {
        fs::read_to_string(self.folder.path("stderr")).expect("the standard error")
    }

    pub fn status(&self) -> Response {
        ask(&self.socket, &Request::Status, b"").response
    }

    /// Calls the local route with the digest of the settings file as it is now.
    pub fn call(&self, body: &[u8]) -> Reply {
        ask(&self.socket, &self.request(body), body)
    }

    pub fn request(&self, body: &[u8]) -> Request {
        let config = fs::read(&self.config).unwrap_or_default();
        call_request(Route::Local, &sha256_hex(&config), body.len() as u64)
    }

    /// Calls until the check of the model file has ended.
    pub fn settled_call(&self, body: &[u8]) -> Reply {
        wait_for("result of the check", || {
            let reply = self.call(body);
            (reply.response != Response::refused(model::Reason::Busy, None)).then_some(reply)
        })
    }
}

pub fn call_request(route: Route, config_sha256: &str, body_bytes: u64) -> Request {
    Request::Call {
        route,
        config_sha256: config_sha256.to_string(),
        body_bytes,
    }
}

/// A body that passes the check of the fields.
pub fn prompt(text: &str) -> Vec<u8> {
    format!(r#"{{"model":"{MODEL}","max_tokens":{MAX_TOKENS},"messages":[{{"role":"user","content":"{text}"}}]}}"#)
        .into_bytes()
}

/// What the service answered.
pub struct Reply {
    /// The header line as it came.
    pub header: Vec<u8>,
    pub response: Response,
    pub body: Vec<u8>,
}

pub fn connect(socket: &Path) -> UnixStream {
    let stream = UnixStream::connect(socket).expect("a connection");
    limit_reads(&stream);
    stream
}

/// Ends a read that hangs. macOS refuses the limit when the service has closed the connection. Then
/// no read hangs.
fn limit_reads(stream: &UnixStream) {
    if let Err(error) = stream.set_read_timeout(Some(PATIENCE)) {
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error}");
    }
}

/// Allows the error of a write to a service that refused before it read everything.
fn sent(result: std::io::Result<()>) {
    if let Err(error) = result {
        assert!(
            matches!(
                error.kind(),
                ErrorKind::BrokenPipe | ErrorKind::ConnectionReset | ErrorKind::NotConnected
            ),
            "{error}"
        );
    }
}

/// Reads until the service closes the connection. Linux resets it when the service did not read
/// everything.
pub fn read_rest(stream: &mut impl Read) -> Vec<u8> {
    let mut bytes = Vec::new();
    if let Err(error) = stream.read_to_end(&mut bytes) {
        assert_eq!(error.kind(), ErrorKind::ConnectionReset, "{error}");
    }
    bytes
}

pub fn ask(socket: &Path, request: &Request, body: &[u8]) -> Reply {
    try_ask(socket, request, body).expect("a response")
}

/// `None` when the service closed the connection with no answer.
pub fn try_ask(socket: &Path, request: &Request, body: &[u8]) -> Option<Reply> {
    let mut stream = connect(socket);
    sent(write_request(&mut stream, request, body));
    read_reply(&mut stream, request)
}

pub fn read_reply(stream: &mut UnixStream, request: &Request) -> Option<Reply> {
    let bytes = read_rest(stream);
    if bytes.is_empty() {
        return None;
    }
    let end = bytes.iter().position(|byte| *byte == b'\n');
    let (header, mut body) = bytes.split_at(end.expect("a whole header") + 1);
    let response = parse_response(&header[..header.len() - 1], request).expect("a response");
    let length = match &response {
        Response::Called(called) => called.body_bytes,
        _ => 0,
    };
    assert_eq!(body.len() as u64, length, "bytes after the header");
    Some(Reply {
        header: header.to_vec(),
        response,
        body: read_body(&mut body, length, MAX_ANSWER).expect("a whole body"),
    })
}

/// Sends raw bytes, closes the writing side and gives the bytes of the answer.
pub fn send_raw(socket: &Path, bytes: &[u8]) -> Vec<u8> {
    let mut stream = connect(socket);
    sent(stream.write_all(bytes));
    // The service can be gone already.
    let _ = stream.shutdown(Shutdown::Write);
    read_rest(&mut stream)
}

/// A header of a `call` that no function of `model` writes.
pub fn raw_call(route: &str, config_sha256: &str, body_bytes: usize) -> Vec<u8> {
    let line = format!(
        r#"{{"op":"call","route":"{route}","config_sha256":"{config_sha256}","body_bytes":{body_bytes}}}"#
    );
    assert!(line.len() < MAX_HEADER);
    format!("{line}\n").into_bytes()
}

/// What a [`RawServer`] does with the connection after its reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    Close,
    /// Closes with a reset, a moment after the reply, so that the service gets the reply first.
    Reset,
    Hold,
}

/// A server on 127.0.0.1 that reads each request whole and gives the same raw reply.
pub struct RawServer {
    pub port: u16,
    connections: Arc<AtomicUsize>,
}

impl RawServer {
    pub fn start(reply: impl Into<Vec<u8>>, end: End) -> Self {
        let reply = reply.into();
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("an address").port();
        let connections = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&connections);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.expect("a connection");
                count.fetch_add(1, Ordering::SeqCst);
                read_http_request(&mut stream);
                // The service can stop reading before the end.
                let _ = stream.write_all(&reply);
                match end {
                    End::Close => {}
                    End::Reset => {
                        thread::sleep(Duration::from_millis(100));
                        let at_once = nix::libc::linger {
                            l_onoff: 1,
                            l_linger: 0,
                        };
                        // macOS refuses the option when the service has closed the connection.
                        let _ = setsockopt(&stream, sockopt::Linger, &at_once);
                    }
                    End::Hold => {
                        let _ = std::io::copy(&mut stream, &mut std::io::sink());
                    }
                }
            }
        });
        RawServer { port, connections }
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/v1", self.port)
    }

    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

fn read_http_request(stream: &mut TcpStream) {
    let mut reader = BufReader::new(stream);
    let mut length = 0;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).expect("a header line");
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            length = value.trim().parse().expect("a length");
        }
        if line.trim_end().is_empty() {
            break;
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).expect("a whole body");
}
