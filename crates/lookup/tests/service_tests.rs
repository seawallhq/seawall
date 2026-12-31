//! The program `seawall-lookupd` on a socket in a temporary folder. No test makes it send a query.

use crate::common;

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use common::{Folder, PATIENCE};
use domain::lookup::{
    MAX_REQUEST, Refusal, Request, Response, SourceError, SourceState, parse_response,
};

fn command(socket: &Path, more: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_seawall-lookupd"));
    command.arg("--socket").arg(socket).args(more);
    command.stdin(Stdio::null()).stderr(Stdio::piped());
    // Each of the two makes the program print one more line at its start.
    command
        .env_remove("SSL_CERT_FILE")
        .env_remove("SSL_CERT_DIR");
    command
}

/// The standard error of a program that was waited for. While the program runs, this would hang.
fn stderr_of(ended: &mut Child) -> String {
    let mut text = String::new();
    let mut pipe = ended.stderr.take().expect("standard error");
    pipe.read_to_string(&mut text).expect("text");
    text
}

/// A running `seawall-lookupd`, killed at the end of the test.
struct Daemon(Child);

impl Daemon {
    fn start(socket: &Path, more: &[&str]) -> Self {
        Self::start_as(&mut command(socket, more), socket)
    }

    /// Starts the program and waits until its socket answers.
    fn start_as(command: &mut Command, socket: &Path) -> Self {
        let mut daemon = Daemon(command.spawn().expect("the program starts"));
        let start = Instant::now();
        while UnixStream::connect(socket).is_err() {
            if let Some(status) = daemon.0.try_wait().expect("the program") {
                let stderr = stderr_of(&mut daemon.0);
                panic!("the program ended with {status}: {stderr}");
            }
            if start.elapsed() > PATIENCE {
                daemon.kill();
                let stderr = stderr_of(&mut daemon.0);
                panic!("no socket after {PATIENCE:?}: {stderr}");
            }
            thread::sleep(Duration::from_millis(10));
        }
        daemon
    }

    /// Kills the program with SIGKILL.
    fn kill(&mut self) {
        self.0.kill().expect("kill");
        self.0.wait().expect("the program");
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Runs the program to its end. Returns its exit code and its standard error.
fn run_to_end(socket: &Path, more: &[&str]) -> (Option<i32>, String) {
    let mut child = command(socket, more).spawn().expect("the program starts");
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("the program") {
            break status;
        }
        if start.elapsed() > PATIENCE {
            child.kill().expect("kill");
            child.wait().expect("the program");
            let stderr = stderr_of(&mut child);
            panic!("the program did not end after {PATIENCE:?}: {stderr}");
        }
        thread::sleep(Duration::from_millis(10));
    };
    (status.code(), stderr_of(&mut child))
}

/// Sends bytes and returns all that comes back until the service closes the connection.
fn exchange(socket: &Path, bytes: &[u8]) -> String {
    let mut stream = UnixStream::connect(socket).expect("connect");
    stream.set_read_timeout(Some(PATIENCE)).expect("a timeout");
    stream.write_all(bytes).expect("send");
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).expect("a response");
    let mut rest = String::new();
    reader.read_to_string(&mut rest).expect("the end");
    assert_eq!(rest, "", "more than one line");
    line
}

const END: &str = r#"{"op":"end_run","run":"r0123456789abcdef"}"#;

fn end_run(socket: &Path) -> String {
    exchange(socket, format!("{END}\n").as_bytes())
}

#[test]
fn only_the_owner_and_the_group_can_use_the_socket() {
    let folder = Folder::new();
    let _daemon = Daemon::start(&folder.socket(), &[]);
    // The mode follows the bind, so the first connection can come before it.
    assert_eq!(end_run(&folder.socket()), "{\"ok\":true}\n");
    let meta = fs::metadata(folder.socket()).expect("the socket");
    assert!(meta.file_type().is_socket());
    assert_eq!(meta.permissions().mode() & 0o777, 0o660);
}

#[test]
fn a_second_instance_stops_and_the_first_goes_on() {
    let folder = Folder::new();
    let _daemon = Daemon::start(&folder.socket(), &[]);
    let (code, stderr) = run_to_end(&folder.socket(), &[]);
    assert_eq!(code, Some(1), "{stderr}");
    let shown = folder.socket().display().to_string();
    let expected = format!("seawall-lookupd: {shown} is in use by another process\n");
    assert_eq!(stderr, expected);
    assert_eq!(end_run(&folder.socket()), "{\"ok\":true}\n");
}

#[test]
fn another_file_at_the_path_stops_the_start_and_stays() {
    let folder = Folder::new();
    fs::write(folder.socket(), "text").expect("a file");
    let (code, stderr) = run_to_end(&folder.socket(), &[]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.ends_with(" exists and is not a socket\n"),
        "{stderr}"
    );
    assert_eq!(stderr.lines().count(), 1);
    assert_eq!(
        fs::read_to_string(folder.socket()).expect("the file"),
        "text"
    );
}

#[test]
fn a_missing_folder_stops_the_start() {
    let folder = Folder::new();
    let (code, stderr) = run_to_end(&folder.0.join("none/s"), &[]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.starts_with("seawall-lookupd: binding "), "{stderr}");
}

#[test]
fn a_missing_socket_argument_is_a_usage_error() {
    let status = Command::new(env!("CARGO_BIN_EXE_seawall-lookupd"))
        .output()
        .expect("the program")
        .status;
    assert_eq!(status.code(), Some(2));
}

/// The service refuses a store that a variable names. It then runs without the certificate services
/// and the registries. A service that is off is still off, and has not failed.
#[test]
fn a_refused_certificate_store_leaves_the_other_operations() {
    let failed = SourceState::Failed(SourceError::Unavailable);
    for (more, certspotter) in [(&[][..], SourceState::Off), (&["--certspotter"], failed)] {
        let folder = Folder::new();
        let mut command = command(&folder.socket(), more);
        command.env("SSL_CERT_FILE", "unused");
        let mut daemon = Daemon::start_as(&mut command, &folder.socket());
        assert_eq!(end_run(&folder.socket()), "{\"ok\":true}\n");
        let request = Request::Ct {
            run: None,
            domain: "example.org".into(),
        };
        let line = request.to_line().expect("line");
        let answer = exchange(&folder.socket(), format!("{line}\n").as_bytes());
        let Ok(Response::Ct(found)) = parse_response(&request, answer.trim_end().as_bytes()) else {
            panic!("{answer}");
        };
        assert_eq!(found.sources.crtsh, failed);
        assert_eq!(found.sources.certspotter, certspotter, "{more:?}");
        daemon.kill();
        let stderr = stderr_of(&mut daemon.0);
        assert!(stderr.contains("SSL_CERT_FILE is set"), "{stderr}");
        assert_eq!(stderr.lines().count(), 1, "{stderr}");
    }
}

#[test]
fn a_bad_line_is_refused() {
    let folder = Folder::new();
    let _daemon = Daemon::start(&folder.socket(), &[]);
    let request = Request::EndRun {
        run: "r0123456789abcdef".into(),
    };
    let long = vec![b'a'; MAX_REQUEST + 1];
    for line in [
        &br#"{"op":"end_run","run":"r0123456789abcdef","extra":1}"#[..],
        br#"{"op":"proof_file","run":null,"host":"example.org"}"#,
        br#"{"op":"proof_dns","run":null,"domain":"example.org","token":"ab"}"#,
        b"text",
        b"",
        &long,
    ] {
        // The line over the limit is refused without its line feed.
        let end: &[u8] = if line.len() > MAX_REQUEST { b"" } else { b"\n" };
        let answer = exchange(&folder.socket(), &[line, end].concat());
        let response = parse_response(&request, answer.trim_end().as_bytes());
        let Ok(Response::Refused(refused)) = response else {
            panic!("{answer}");
        };
        assert_eq!(refused.error, Refusal::BadRequest);
        assert!(refused.detail.is_some_and(|detail| !detail.is_empty()));
    }
}

#[test]
fn end_run_can_be_repeated() {
    let folder = Folder::new();
    let _daemon = Daemon::start(&folder.socket(), &[]);
    for _ in 0..2 {
        assert_eq!(end_run(&folder.socket()), "{\"ok\":true}\n");
    }
}

#[test]
fn a_connection_that_closes_early_changes_nothing() {
    let folder = Folder::new();
    let _daemon = Daemon::start(&folder.socket(), &[]);
    // More than the connections that are served at once.
    for _ in 0..2 * lookup::MAX_CONNECTIONS {
        for bytes in [&b""[..], &END.as_bytes()[..10]] {
            let mut stream = UnixStream::connect(folder.socket()).expect("connect");
            stream.write_all(bytes).expect("send");
        }
    }
    assert_eq!(end_run(&folder.socket()), "{\"ok\":true}\n");
}

/// The kill leaves a stale socket. A listener of this process would not do: another test can start a
/// program at the same moment, which holds a copy of it for a while.
#[test]
fn a_start_after_a_kill_replaces_the_stale_socket() {
    let folder = Folder::new();
    let mut daemon = Daemon::start(&folder.socket(), &[]);
    daemon.kill();
    assert!(folder.socket().exists());
    assert!(UnixStream::connect(folder.socket()).is_err());
    let _daemon = Daemon::start(&folder.socket(), &[]);
    assert_eq!(end_run(&folder.socket()), "{\"ok\":true}\n");
}

/// A socket whose process accepts nothing and whose backlog is full is in use. The start neither
/// waits nor removes it. macOS refuses the connect, as for a stale socket.
#[cfg(target_os = "linux")]
#[test]
fn a_full_backlog_stops_the_start_at_once() {
    use tokio::net::{UnixSocket, UnixStream};

    let folder = Folder::new();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .expect("a runtime");
    let _full = runtime.block_on(async {
        let socket = UnixSocket::new_stream().expect("a socket");
        socket.bind(folder.socket()).expect("bind");
        let listener = socket.listen(1).expect("listen");
        let mut waiting = Vec::new();
        loop {
            match UnixStream::connect(folder.socket()).await {
                Ok(stream) => waiting.push(stream),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    return (listener, waiting);
                }
                Err(error) => panic!("filling the backlog: {error}"),
            }
            assert!(waiting.len() < 100, "the backlog does not fill");
        }
    });
    let (code, stderr) = run_to_end(&folder.socket(), &[]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.ends_with(" is in use by another process\n"),
        "{stderr}"
    );
    assert!(folder.socket().exists());
}

/// The argument is there only with the feature.
#[cfg(feature = "test-ranges")]
#[test]
fn root_hints_come_from_the_file() {
    let folder = Folder::new();
    let file = folder.0.join("hints");
    let path = file.to_str().expect("text");
    let (code, stderr) = run_to_end(&folder.socket(), &["--root-hints", path]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.starts_with("seawall-lookupd: root hints "),
        "{stderr}"
    );

    fs::write(&file, "a.example 127.0.0.1\n").expect("a file");
    let (code, stderr) = run_to_end(&folder.socket(), &["--root-hints", path]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.ends_with(": line 1: the address is reserved\n"),
        "{stderr}"
    );
    assert!(!folder.socket().exists());

    fs::write(&file, "a.example 198.51.100.1\n").expect("a file");
    let _daemon = Daemon::start(&folder.socket(), &["--root-hints", path]);
}
