//! Starts a program and waits for it no longer than a limit.

use std::fmt;
use std::io::{self, Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ended {
    /// Empty when a signal ended the program.
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl Ended {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    pub fn errors(&self) -> String {
        String::from_utf8_lossy(&self.stderr).trim().to_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// The program did not end in time. It was killed, and nobody waited for its end.
    NoAnswer(Duration),
    Io(String),
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoAnswer(limit) => write!(f, "no answer in {} seconds", limit.as_secs()),
            Self::Io(e) => f.write_str(e),
        }
    }
}

impl From<io::Error> for Failure {
    fn from(e: io::Error) -> Self {
        Self::Io(e.to_string())
    }
}

/// How often the wait for the end of a program looks again after its output has ended.
const TICK: Duration = Duration::from_millis(5);

fn reader(mut from: impl Read + Send + 'static) -> Receiver<io::Result<Vec<u8>>> {
    let (to, answer) = mpsc::channel();
    thread::spawn(move || {
        let mut bytes = Vec::new();
        // The receiver is gone after a time limit, and then nobody needs the answer.
        let _ = to.send(from.read_to_end(&mut bytes).map(|_| bytes));
    });
    answer
}

fn wait(
    child: &mut Child,
    input: Vec<u8>,
    end: Instant,
    limit: Duration,
) -> Result<Ended, Failure> {
    if let Some(mut stdin) = child.stdin.take() {
        thread::spawn(move || {
            // A program that ends without reading its input closes the pipe.
            let _ = stdin.write_all(&input);
        });
    }
    let missing = || Failure::Io("the program has no output pipe".to_string());
    let outputs = [
        reader(child.stdout.take().ok_or_else(missing)?),
        reader(child.stderr.take().ok_or_else(missing)?),
    ];
    let mut read = Vec::new();
    for output in outputs {
        let left = end.saturating_duration_since(Instant::now());
        match output.recv_timeout(left) {
            Ok(bytes) => read.push(bytes?),
            Err(RecvTimeoutError::Timeout) => return Err(Failure::NoAnswer(limit)),
            Err(RecvTimeoutError::Disconnected) => return Err(missing()),
        }
    }
    let stderr = read.pop().unwrap_or_default();
    let stdout = read.pop().unwrap_or_default();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Ended {
                code: status.code(),
                stdout,
                stderr,
            });
        }
        if Instant::now() >= end {
            return Err(Failure::NoAnswer(limit));
        }
        thread::sleep(TICK);
    }
}

/// Runs a program with `input` as its standard input, and gives its whole output. A program that
/// does not end within `limit` is killed.
pub fn run(command: &mut Command, input: Vec<u8>, limit: Duration) -> Result<Ended, Failure> {
    let end = Instant::now() + limit;
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let result = wait(&mut child, input, end, limit);
    if result.is_err() {
        // It can have ended by itself. A process that hangs in the kernel is not waited for.
        let _ = child.kill();
        let _ = child.try_wait();
    }
    result
}
