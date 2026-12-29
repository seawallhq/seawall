//! The admin channel of the range: a client of the QEMU guest agent of one machine.
//!
//! `range/up.sh` gives each machine a virtio-serial port `org.qemu.guest_agent.0` on the Unix socket
//! `<run folder>/<machine>.qga` of the range host, and `range/provision.sh` installs `qemu-guest-agent` in the
//! machine. The agent runs as root, so a case reads and changes machine state through it and never
//! through SSH: no SSH or sudo fix can cut the channel off, and the machine carries no extra account
//! or sudo rule. The agent reads one JSON command at a time and answers each with one JSON object on
//! a line of its own.
//!
//! The JSON building and parsing, the base64 codec and the match of a `guest-sync` answer are
//! portable and have unit tests on every host. The socket part is Linux only, as the range is.

use serde_json::{Value, json};

/// The line of one command: the JSON object and a line feed.
pub fn command_line(execute: &str, arguments: Option<Value>) -> String {
    let mut object = json!({ "execute": execute });
    if let Some(arguments) = arguments {
        object["arguments"] = arguments;
    }
    format!("{object}\n")
}

/// The value of an answer line: its `return` value, or an error with the agent's `error` class and
/// description, or with what else the line was.
pub fn answer(line: &[u8]) -> Result<Value, String> {
    let value: Value =
        serde_json::from_slice(line).map_err(|e| format!("the answer is not JSON: {e}"))?;
    if let Some(value) = value.get("return") {
        return Ok(value.clone());
    }
    if let Some(error) = value.get("error") {
        let class = error.get("class").and_then(Value::as_str).unwrap_or("?");
        let desc = error.get("desc").and_then(Value::as_str).unwrap_or("?");
        return Err(format!("the agent answered an error: {class}: {desc}"));
    }
    Err("the answer has neither return nor error".to_string())
}

/// Whether the line is the answer to `guest-sync` with this id. Any other line is a stale answer
/// of an earlier client, or bytes of a command that it left unfinished.
pub fn is_sync_answer(line: &[u8], id: u64) -> bool {
    serde_json::from_slice::<Value>(line)
        .ok()
        .and_then(|v| v.get("return").and_then(Value::as_u64))
        == Some(id)
}

/// The arguments of `guest-exec`: the program, its arguments, and the capture of its output.
pub fn exec_arguments(path: &str, args: &[&str]) -> Value {
    json!({ "path": path, "arg": args, "capture-output": true })
}

/// The process id of a `guest-exec` answer.
pub fn exec_pid(value: &Value) -> Result<i64, String> {
    value
        .get("pid")
        .and_then(Value::as_i64)
        .ok_or_else(|| format!("the answer has no pid: {value}"))
}

/// A program that the agent ran to its end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exec {
    /// The exit code.
    pub exit: i64,
    /// The standard output.
    pub stdout: Vec<u8>,
    /// The standard error.
    pub stderr: Vec<u8>,
}

/// A `guest-exec-status` answer: `None` while the program runs. A program that a signal ended,
/// or whose output the agent cut, is an error.
pub fn exec_status(value: &Value) -> Result<Option<Exec>, String> {
    let exited = value
        .get("exited")
        .and_then(Value::as_bool)
        .ok_or_else(|| format!("the answer has no exited: {value}"))?;
    if !exited {
        return Ok(None);
    }
    if let Some(signal) = value.get("signal").and_then(Value::as_i64) {
        return Err(format!("the program ended on signal {signal}"));
    }
    for cut in ["out-truncated", "err-truncated"] {
        if value.get(cut).and_then(Value::as_bool) == Some(true) {
            return Err(format!("the agent cut the output ({cut})"));
        }
    }
    let exit = value
        .get("exitcode")
        .and_then(Value::as_i64)
        .ok_or_else(|| format!("the answer has no exitcode: {value}"))?;
    let data = |name: &str| -> Result<Vec<u8>, String> {
        match value.get(name) {
            None => Ok(Vec::new()),
            Some(text) => text
                .as_str()
                .and_then(|t| base64_decode(t.as_bytes()))
                .ok_or_else(|| format!("{name} is not base64")),
        }
    };
    Ok(Some(Exec {
        exit,
        stdout: data("out-data")?,
        stderr: data("err-data")?,
    }))
}

/// The handle of a `guest-file-open` answer.
pub fn file_handle(value: &Value) -> Result<i64, String> {
    value
        .as_i64()
        .ok_or_else(|| format!("the answer is no file handle: {value}"))
}

/// The bytes of a `guest-file-read` answer, and whether the file ended.
pub fn file_read(value: &Value) -> Result<(Vec<u8>, bool), String> {
    let eof = value
        .get("eof")
        .and_then(Value::as_bool)
        .ok_or_else(|| format!("the answer has no eof: {value}"))?;
    let bytes = value
        .get("buf-b64")
        .and_then(Value::as_str)
        .and_then(|t| base64_decode(t.as_bytes()))
        .ok_or_else(|| "buf-b64 is missing or not base64".to_string())?;
    Ok((bytes, eof))
}

/// The count of a `guest-file-write` answer: the bytes written.
pub fn file_written(value: &Value) -> Result<u64, String> {
    value
        .get("count")
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("the answer has no count: {value}"))
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding, as the agent reads it.
pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let mut acc = 0u32;
        for (i, &b) in chunk.iter().enumerate() {
            acc |= u32::from(b) << (16 - 8 * i);
        }
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((acc >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The bytes of standard base64 with padding, as the agent writes it. `None` for any other text.
pub fn base64_decode(text: &[u8]) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let quads = text.chunks(4);
    let last = quads.len().saturating_sub(1);
    for (n, quad) in quads.enumerate() {
        let pad = quad.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && n != last) {
            return None;
        }
        let mut acc = 0u32;
        for &c in &quad[..4 - pad] {
            let v = ALPHABET.iter().position(|&a| a == c)?;
            acc = acc << 6 | v as u32;
        }
        acc <<= 6 * pad as u32;
        let bytes = acc.to_be_bytes();
        out.extend_from_slice(&bytes[1..4 - pad]);
    }
    Some(out)
}

#[cfg(target_os = "linux")]
pub use linux::Agent;

#[cfg(target_os = "linux")]
mod linux {
    use std::path::Path;
    use std::time::Duration;

    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;
    use tokio::time::{Instant, sleep, timeout};

    use super::{
        Exec, answer, base64_encode, command_line, exec_arguments, exec_pid, exec_status,
        file_handle, file_read, file_written, is_sync_answer,
    };

    /// How long the connect to the socket may take.
    const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
    /// How long one command may take, from its write to its answer.
    const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);
    /// How long `guest-sync` may take before the client connects again.
    const SYNC_TIMEOUT: Duration = Duration::from_secs(5);
    /// How long the client keeps trying to connect and sync, for an agent that is still starting.
    const START_WAIT: Duration = Duration::from_secs(60);
    /// How long a program of `guest-exec` may run.
    const EXEC_WAIT: Duration = Duration::from_secs(60);
    /// How often `guest-exec-status` asks.
    const EXEC_POLL: Duration = Duration::from_millis(200);
    /// The most bytes that the client reads for one command, its answer and any stale lines.
    const MAX_READ: usize = 4 * 1024 * 1024;
    /// The most bytes of one file that [`Agent::read_file`] reads.
    const MAX_FILE: usize = 1024 * 1024;
    /// The bytes of one `guest-file-read`.
    const READ_CHUNK: usize = 48 * 1024;
    /// The bytes of one `guest-file-write`. No run has shown one large write.
    const WRITE_CHUNK: usize = 64 * 1024;

    /// A connected and synced agent of one machine.
    pub struct Agent {
        machine: String,
        stream: UnixStream,
        /// Bytes read after the last full line.
        rest: Vec<u8>,
    }

    impl Agent {
        /// Connects to the socket and syncs with a fresh id, again and again for up to
        /// [`START_WAIT`] while the agent does not answer.
        pub async fn connect(socket: &Path, machine: &str) -> Result<Agent, String> {
            let deadline = Instant::now() + START_WAIT;
            loop {
                let last = match Agent::attempt(socket, machine).await {
                    Ok(agent) => return Ok(agent),
                    Err(e) => e,
                };
                if Instant::now() >= deadline {
                    return Err(format!(
                        "{machine}: no guest agent answered on {} within {} seconds: {last}",
                        socket.display(),
                        START_WAIT.as_secs()
                    ));
                }
                sleep(Duration::from_secs(1)).await;
            }
        }

        async fn attempt(socket: &Path, machine: &str) -> Result<Agent, String> {
            let stream = timeout(CONNECT_TIMEOUT, UnixStream::connect(socket))
                .await
                .map_err(|_| "the connect timed out".to_string())?
                .map_err(|e| format!("connecting: {e}"))?;
            let mut agent = Agent {
                machine: machine.to_string(),
                stream,
                rest: Vec::new(),
            };
            // The agent reads the id as a JSON integer; 32 random bits keep it exact.
            let id = u64::from(rand::random::<u32>());
            let sync = async {
                agent
                    .send(&command_line("guest-sync", Some(json!({ "id": id }))))
                    .await?;
                let mut budget = MAX_READ;
                loop {
                    let line = agent.read_line(&mut budget).await?;
                    if is_sync_answer(&line, id) {
                        return Ok::<(), String>(());
                    }
                }
            };
            timeout(SYNC_TIMEOUT, sync)
                .await
                .map_err(|_| "guest-sync got no answer".to_string())??;
            Ok(agent)
        }

        async fn send(&mut self, line: &str) -> Result<(), String> {
            self.stream
                .write_all(line.as_bytes())
                .await
                .map_err(|e| format!("writing: {e}"))
        }

        /// The next line, without its line feed. Every byte read counts against the budget.
        async fn read_line(&mut self, budget: &mut usize) -> Result<Vec<u8>, String> {
            loop {
                if let Some(end) = self.rest.iter().position(|&c| c == b'\n') {
                    let line = self.rest[..end].to_vec();
                    self.rest.drain(..=end);
                    return Ok(line);
                }
                let mut buf = [0u8; 8192];
                let n = self
                    .stream
                    .read(&mut buf)
                    .await
                    .map_err(|e| format!("reading: {e}"))?;
                if n == 0 {
                    return Err("the socket closed".to_string());
                }
                if n > *budget {
                    return Err(format!("the answer is over {MAX_READ} bytes"));
                }
                *budget -= n;
                self.rest.extend_from_slice(&buf[..n]);
            }
        }

        /// Runs one command and returns its `return` value. An error names the machine and the
        /// command.
        async fn call(&mut self, execute: &str, arguments: Value) -> Result<Value, String> {
            let line = command_line(execute, Some(arguments));
            let run = async {
                self.send(&line).await?;
                let mut budget = MAX_READ;
                let line = self.read_line(&mut budget).await?;
                answer(&line)
            };
            match timeout(COMMAND_TIMEOUT, run).await {
                Ok(Ok(value)) => Ok(value),
                Ok(Err(e)) => Err(format!("{}: {execute}: {e}", self.machine)),
                Err(_) => Err(format!(
                    "{}: {execute}: no answer within {} seconds",
                    self.machine,
                    COMMAND_TIMEOUT.as_secs()
                )),
            }
        }

        /// Runs the program with the arguments as root in the machine, and waits for its end.
        pub async fn exec(&mut self, path: &str, args: &[&str]) -> Result<Exec, String> {
            let pid = self.call("guest-exec", exec_arguments(path, args)).await?;
            let pid = exec_pid(&pid).map_err(|e| format!("{}: guest-exec: {e}", self.machine))?;
            let deadline = Instant::now() + EXEC_WAIT;
            loop {
                let status = self
                    .call("guest-exec-status", json!({ "pid": pid }))
                    .await?;
                match exec_status(&status) {
                    Ok(Some(exec)) => return Ok(exec),
                    Ok(None) => {}
                    Err(e) => {
                        return Err(format!(
                            "{}: guest-exec-status of {path}: {e}",
                            self.machine
                        ));
                    }
                }
                if Instant::now() >= deadline {
                    return Err(format!(
                        "{}: {path} still runs after {} seconds",
                        self.machine,
                        EXEC_WAIT.as_secs()
                    ));
                }
                sleep(EXEC_POLL).await;
            }
        }

        /// The bytes of a file of the machine, at most [`MAX_FILE`].
        pub async fn read_file(&mut self, path: &str) -> Result<Vec<u8>, String> {
            let handle = self
                .call("guest-file-open", json!({ "path": path, "mode": "r" }))
                .await?;
            let handle = file_handle(&handle)
                .map_err(|e| format!("{}: guest-file-open: {e}", self.machine))?;
            let mut bytes = Vec::new();
            let read = loop {
                let chunk = match self
                    .call(
                        "guest-file-read",
                        json!({ "handle": handle, "count": READ_CHUNK }),
                    )
                    .await
                    .and_then(|v| {
                        file_read(&v).map_err(|e| format!("{}: guest-file-read: {e}", self.machine))
                    }) {
                    Ok(chunk) => chunk,
                    Err(e) => break Err(e),
                };
                bytes.extend_from_slice(&chunk.0);
                if bytes.len() > MAX_FILE {
                    break Err(format!("{}: {path} is over {MAX_FILE} bytes", self.machine));
                }
                if chunk.1 {
                    break Ok(());
                }
            };
            let closed = self
                .call("guest-file-close", json!({ "handle": handle }))
                .await;
            read?;
            closed?;
            Ok(bytes)
        }

        /// Writes the bytes to a file of the machine, which the agent creates or empties first.
        pub async fn write_file(&mut self, path: &str, bytes: &[u8]) -> Result<(), String> {
            let handle = self
                .call("guest-file-open", json!({ "path": path, "mode": "w" }))
                .await?;
            let handle = file_handle(&handle)
                .map_err(|e| format!("{}: guest-file-open: {e}", self.machine))?;
            let mut written = Ok(());
            for chunk in bytes.chunks(WRITE_CHUNK) {
                written = self.write_chunk(handle, chunk, path).await;
                if written.is_err() {
                    break;
                }
            }
            let closed = self
                .call("guest-file-close", json!({ "handle": handle }))
                .await;
            written?;
            closed.map(drop)
        }

        async fn write_chunk(
            &mut self,
            handle: i64,
            bytes: &[u8],
            path: &str,
        ) -> Result<(), String> {
            let written = self
                .call(
                    "guest-file-write",
                    json!({ "handle": handle, "buf-b64": base64_encode(bytes) }),
                )
                .await?;
            let written = file_written(&written)
                .map_err(|e| format!("{}: guest-file-write: {e}", self.machine))?;
            if written != bytes.len() as u64 {
                return Err(format!(
                    "{}: guest-file-write wrote {written} of {} bytes to {path}",
                    self.machine,
                    bytes.len()
                ));
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_command_lines() {
        let sync = command_line("guest-sync", Some(json!({ "id": 7 })));
        assert!(sync.ends_with("}\n") && !sync.trim_end().contains('\n'));
        assert_eq!(
            serde_json::from_str::<Value>(&sync).unwrap(),
            json!({ "execute": "guest-sync", "arguments": { "id": 7 } })
        );
        assert_eq!(
            command_line("guest-ping", None),
            "{\"execute\":\"guest-ping\"}\n"
        );
        let exec: Value = serde_json::from_str(
            command_line(
                "guest-exec",
                Some(exec_arguments(
                    "/usr/bin/stat",
                    &["-c", "%a %u:%g %i", "/etc/shadow"],
                )),
            )
            .trim_end(),
        )
        .unwrap();
        assert_eq!(
            exec,
            json!({
                "execute": "guest-exec",
                "arguments": {
                    "path": "/usr/bin/stat",
                    "arg": ["-c", "%a %u:%g %i", "/etc/shadow"],
                    "capture-output": true
                }
            })
        );
    }

    #[test]
    fn the_answers() {
        assert_eq!(
            answer(br#"{"return": {"pid": 12}}"#),
            Ok(json!({ "pid": 12 }))
        );
        assert_eq!(answer(br#"{"return": {}}"#), Ok(json!({})));
        let error = answer(
            br#"{"error": {"class": "GenericError", "desc": "Guest agent command failed"}}"#,
        )
        .unwrap_err();
        assert_eq!(
            error,
            "the agent answered an error: GenericError: Guest agent command failed"
        );
        assert!(answer(b"{\"other\": 1}").is_err());
        assert!(answer(b"not json").is_err());
        assert!(answer(b"").is_err());
    }

    #[test]
    fn the_sync_answer_must_carry_the_id() {
        assert!(is_sync_answer(br#"{"return": 4294967295}"#, 4_294_967_295));
        assert!(!is_sync_answer(br#"{"return": 41}"#, 42));
        assert!(!is_sync_answer(br#"{"return": {"pid": 42}}"#, 42));
        assert!(!is_sync_answer(
            br#"{"error": {"class": "x", "desc": "y"}}"#,
            42
        ));
        assert!(!is_sync_answer(b"\xff{\"return\": 42", 42));
        assert!(!is_sync_answer(b"", 42));
    }

    #[test]
    fn the_exec_answers() {
        assert_eq!(exec_pid(&json!({ "pid": 1234 })), Ok(1234));
        assert!(exec_pid(&json!({})).is_err());
        assert_eq!(exec_status(&json!({ "exited": false })), Ok(None));
        assert_eq!(
            exec_status(&json!({
                "exited": true, "exitcode": 0,
                "out-data": base64_encode(b"640 0:42 77\n"),
            })),
            Ok(Some(Exec {
                exit: 0,
                stdout: b"640 0:42 77\n".to_vec(),
                stderr: Vec::new(),
            }))
        );
        assert_eq!(
            exec_status(&json!({
                "exited": true, "exitcode": 1, "err-data": base64_encode(b"no such file\n"),
            })),
            Ok(Some(Exec {
                exit: 1,
                stdout: Vec::new(),
                stderr: b"no such file\n".to_vec(),
            }))
        );
        assert!(exec_status(&json!({ "exited": true, "signal": 9 })).is_err());
        assert!(exec_status(&json!({ "exited": true })).is_err());
        assert!(exec_status(&json!({})).is_err());
        assert!(
            exec_status(&json!({ "exited": true, "exitcode": 0, "out-truncated": true })).is_err()
        );
        assert!(exec_status(&json!({ "exited": true, "exitcode": 0, "out-data": "%%" })).is_err());
    }

    #[test]
    fn the_file_answers() {
        assert_eq!(file_handle(&json!(1000)), Ok(1000));
        assert!(file_handle(&json!({})).is_err());
        assert_eq!(
            file_read(&json!({ "count": 3, "buf-b64": "YWJj", "eof": true })),
            Ok((b"abc".to_vec(), true))
        );
        assert_eq!(
            file_read(&json!({ "count": 0, "buf-b64": "", "eof": false })),
            Ok((Vec::new(), false))
        );
        assert!(file_read(&json!({ "buf-b64": "YWJj" })).is_err());
        assert!(file_read(&json!({ "eof": true })).is_err());
        assert_eq!(file_written(&json!({ "count": 5, "eof": false })), Ok(5));
        assert!(file_written(&json!({})).is_err());
    }

    #[test]
    fn base64_round_trips_and_refuses_other_text() {
        for data in [
            &b""[..],
            b"f",
            b"fo",
            b"foo",
            b"foob",
            b"fooba",
            b"foobar",
            &[0, 255, 128, 7],
        ] {
            let text = base64_encode(data);
            assert_eq!(
                base64_decode(text.as_bytes()).as_deref(),
                Some(data),
                "{text}"
            );
        }
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_decode(b"Zg==").as_deref(), Some(&b"f"[..]));
        for bad in [
            &b"Zg="[..],
            b"Zg===",
            b"Z===",
            b"Zg==Zg==",
            b"Zm9v!A==",
            b"Zm 9",
        ] {
            assert_eq!(base64_decode(bad), None, "{bad:?}");
        }
    }
}
