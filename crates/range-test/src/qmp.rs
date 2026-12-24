//! A client of the QEMU Machine Protocol (QMP) of one machine.
//!
//! `range/up.sh` gives each machine the Unix socket `<run folder>/<machine>.qmp` of the range host,
//! where its QEMU process answers. After a failure, `firewall-persist` and `by-hand` read the state of their
//! machine and of the processors there, for the log. It changes nothing in the machine. QEMU sends one JSON object
//! on each line: a greeting, an answer to each command, and events at any time, also before an answer.

use std::io::ErrorKind;
use std::path::Path;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::time::timeout;

use crate::console::printable;

/// How long one exchange may take: the connect with the greeting, or a command with its answer.
pub const EXCHANGE: Duration = Duration::from_secs(10);

/// The commands of QEMU's monitor whose text goes into the log: the registers of every processor, then
/// the two values that the UEFI firmware reads at its start and `range/up.sh` clears at each reset, the
/// memory map at 0x812000 and the number of processors at 0x8120c0.
const MONITOR: [&str; 3] = ["info registers -a", "xp /3gx 0x812000", "xp /1wx 0x8120c0"];

/// How the lines of the floating-point and vector registers start.
const LONG_REGISTERS: [&str; 6] = ["FCW=", "FPR", "Opmask", "XMM", "YMM", "ZMM"];

/// The state of a machine for a log, as QEMU gives it: whether the machine runs, then the text of each
/// command of [`MONITOR`]. The first failure gives one line and ends the reading.
pub async fn state_lines(run: &Path, machine: &str, limit: Duration) -> Vec<String> {
    let mut lines = vec![format!("the state of {machine} in QEMU:")];
    let read = async {
        let mut qemu = Qmp::connect(&run.join(format!("{machine}.qmp")), limit).await?;
        lines.push(format!("  query-status: {}", qemu.status().await?));
        for command in MONITOR {
            let text = qemu.monitor(command).await?;
            lines.push(format!("  {command}:"));
            lines.extend(
                text.lines()
                    .filter(|l| !l.trim().is_empty())
                    .filter(|l| !LONG_REGISTERS.iter().any(|start| l.starts_with(start)))
                    .map(|l| format!("    {l}")),
            );
        }
        Ok::<(), String>(())
    };
    if let Err(e) = read.await {
        lines.push(format!("  no state from here on: {e}"));
    }
    lines.iter().map(|l| printable(l.trim_end())).collect()
}

/// A connection that is ready for commands.
struct Qmp {
    stream: BufReader<UnixStream>,
    limit: Duration,
}

impl Qmp {
    /// Connects, reads the greeting and ends the negotiation of the capabilities.
    async fn connect(socket: &Path, limit: Duration) -> Result<Qmp, String> {
        let greet = async {
            let stream = UnixStream::connect(socket).await.map_err(|e| {
                if e.kind() == ErrorKind::NotFound {
                    format!("no QMP socket {}", socket.display())
                } else {
                    format!("connecting to {}: {e}", socket.display())
                }
            })?;
            let mut qmp = Qmp {
                stream: BufReader::new(stream),
                limit,
            };
            let greeting = qmp.read().await?;
            if greeting.get("QMP").is_none() {
                return Err(format!("QEMU sent no greeting but {greeting}"));
            }
            Ok(qmp)
        };
        let mut qmp = within(limit, "the greeting of QEMU", greet).await?;
        qmp.command("qmp_capabilities", None, "qmp_capabilities")
            .await?;
        Ok(qmp)
    }

    /// The state of the machine, such as `running`.
    async fn status(&mut self) -> Result<String, String> {
        let answer = self.command("query-status", None, "query-status").await?;
        answer
            .get("status")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| format!("query-status: the answer has no status: {answer}"))
    }

    /// The text that a command line of QEMU's monitor prints. QEMU keeps no fixed form for it, and
    /// answers an unknown command with a text too, so nothing may be decided from it.
    async fn monitor(&mut self, line: &str) -> Result<String, String> {
        let arguments = json!({ "command-line": line });
        let answer = self
            .command("human-monitor-command", Some(arguments), line)
            .await?;
        answer
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| format!("{line}: the answer is no text: {answer}"))
    }

    /// Sends a command and reads its answer. An error starts with `name`.
    async fn command(
        &mut self,
        execute: &str,
        arguments: Option<Value>,
        name: &str,
    ) -> Result<Value, String> {
        let limit = self.limit;
        let mut command = json!({ "execute": execute });
        if let Some(arguments) = arguments {
            command["arguments"] = arguments;
        }
        let exchange = async {
            let line = format!("{command}\n");
            self.stream
                .get_mut()
                .write_all(line.as_bytes())
                .await
                .map_err(|e| format!("{name}: writing: {e}"))?;
            loop {
                let mut line = self.read().await.map_err(|e| format!("{name}: {e}"))?;
                if line.get("event").is_some() {
                    continue;
                }
                return match line.get_mut("return") {
                    Some(value) => Ok(value.take()),
                    None => Err(format!("{name}: QEMU answered {line}")),
                };
            }
        };
        within(limit, name, exchange).await
    }

    async fn read(&mut self) -> Result<Value, String> {
        let mut line = Vec::new();
        self.stream
            .read_until(b'\n', &mut line)
            .await
            .map_err(|e| format!("reading: {e}"))?;
        if line.is_empty() {
            return Err("the socket closed".to_string());
        }
        serde_json::from_slice(&line).map_err(|e| format!("a line that is not JSON: {e}"))
    }
}

/// The result of an exchange, or an error when it takes longer than the limit.
async fn within<T>(
    limit: Duration,
    what: &str,
    exchange: impl Future<Output = Result<T, String>>,
) -> Result<T, String> {
    timeout(limit, exchange).await.unwrap_or_else(|_| {
        Err(format!(
            "{what}: no answer within {} seconds",
            limit.as_secs_f64()
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixListener;

    const GREETING: &str = "{\"QMP\": {\"version\": {}, \"capabilities\": [\"oob\"]}}\r\n";
    const EMPTY: &str = "{\"return\": {}}\r\n";
    const RUNNING: &str = "{\"return\": {\"status\": \"running\", \"running\": true}}\r\n";
    const EVENT: &str = "{\"timestamp\": {\"seconds\": 1}, \"event\": \"RESET\", \"data\": {\"guest\": true, \"reason\": \"guest-reset\"}}\r\n";
    const REFUSED: &str = "{\"error\": {\"class\": \"GenericError\", \"desc\": \"no\"}}\r\n";

    /// The commands that a full reading sends.
    const COMMANDS: [&str; 5] = [
        r#"{"execute":"qmp_capabilities"}"#,
        r#"{"execute":"query-status"}"#,
        r#"{"arguments":{"command-line":"info registers -a"},"execute":"human-monitor-command"}"#,
        r#"{"arguments":{"command-line":"xp /3gx 0x812000"},"execute":"human-monitor-command"}"#,
        r#"{"arguments":{"command-line":"xp /1wx 0x8120c0"},"execute":"human-monitor-command"}"#,
    ];

    /// The answer to a monitor command.
    fn text(text: &str) -> String {
        format!("{}\r\n", json!({ "return": text }))
    }

    fn block_on<T>(work: impl Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap()
            .block_on(work)
    }

    /// [`state_lines`] with a stand-in for QEMU that sends the first text after the connect and one
    /// more after each command. After the last, it waits for one more command, then closes the socket.
    /// With `silent`, it keeps the socket open. Returns the lines and the commands that came.
    fn exchange(texts: &[&str], silent: bool) -> (Vec<String>, Vec<String>) {
        let folder = crate::tools::Scratch::new().unwrap();
        let limit = Duration::from_millis(if silent { 200 } else { 10_000 });
        let client = state_lines(&folder.path, "m", limit);
        let server = async {
            let listener = UnixListener::bind(folder.path.join("m.qmp")).unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            let mut commands = Vec::new();
            for (n, text) in texts.iter().enumerate() {
                if n > 0 {
                    let mut line = String::new();
                    stream.read_line(&mut line).await.unwrap();
                    commands.push(line.trim_end().to_string());
                }
                stream.write_all(text.as_bytes()).await.unwrap();
            }
            (commands, stream)
        };
        block_on(async {
            // The server binds the socket before its first wait, so it is polled first.
            let serve = async {
                let (mut commands, mut stream) = server.await;
                if !silent {
                    stream.get_mut().shutdown().await.unwrap();
                }
                // What comes after the last answer: nothing, unless the reading went on.
                let mut rest = String::new();
                while stream.read_line(&mut rest).await.unwrap_or(0) > 0 {}
                commands.extend(rest.lines().map(str::to_string));
                commands
            };
            let (commands, lines) = tokio::join!(biased; serve, client);
            (lines, commands)
        })
    }

    #[test]
    fn the_state_of_a_machine() {
        let registers = "\r\nCPU#0\r\nRAX=0000000000000000 RBX=000000001fe8f47b\r\nRIP=000000001fe8f47b RFL=00000046 HLT=0\r\nEFER=0000000000000d00\r\nFCW=037f FSW=0000 [ST=0] FTW=00 MXCSR=00001f80\r\nFPR0=0000000000000000 0000\r\nOpmask00=00000000\r\nXMM00=0000000000000000\r\nYMM00=0000000000000000\r\nZMM00=0000000000000000\r\n";
        let map = "0000000000812000: 0x000020000017a5d0 0x0000000000000268\r\n0000000000812010: 0x0000000000000000\r\n";
        let count = "00000000008120c0:\t0x00000268\u{1b}[2J\r\n";
        // An event can come before an answer.
        let first = format!("{EVENT}{}", text(registers));
        let texts = [GREETING, EMPTY, RUNNING, &first, &text(map), &text(count)];
        let (lines, commands) = exchange(&texts, false);
        assert_eq!(
            lines,
            [
                "the state of m in QEMU:",
                "  query-status: running",
                "  info registers -a:",
                "    CPU#0",
                "    RAX=0000000000000000 RBX=000000001fe8f47b",
                "    RIP=000000001fe8f47b RFL=00000046 HLT=0",
                "    EFER=0000000000000d00",
                "  xp /3gx 0x812000:",
                "    0000000000812000: 0x000020000017a5d0 0x0000000000000268",
                "    0000000000812010: 0x0000000000000000",
                "  xp /1wx 0x8120c0:",
                "    00000000008120c0: 0x00000268 [2J",
            ]
        );
        assert_eq!(commands, COMMANDS);
    }

    #[test]
    fn the_first_failure_ends_the_reading() {
        let registers = text("CPU#0\r\n");
        for (texts, sent, want) in [
            (&["{}\r\n"][..], 0, "QEMU sent no greeting but {}"),
            (&[""], 0, "the socket closed"),
            (&["QMP\r\n"], 0, "a line that is not JSON"),
            (&[GREETING, ""], 1, "qmp_capabilities: the socket closed"),
            (
                &[GREETING, EMPTY, EMPTY],
                2,
                "query-status: the answer has no status",
            ),
            (
                &[GREETING, EMPTY, RUNNING, REFUSED],
                3,
                "info registers -a: QEMU answered {\"error\"",
            ),
            (
                &[GREETING, EMPTY, RUNNING, EVENT],
                3,
                "info registers -a: the socket closed",
            ),
            (
                &[GREETING, EMPTY, RUNNING, &registers, EMPTY],
                4,
                "xp /3gx 0x812000: the answer is no text: {}",
            ),
        ] {
            let (lines, commands) = exchange(texts, false);
            let last = lines.last().unwrap();
            let want = format!("  no state from here on: {want}");
            assert!(last.starts_with(&want), "{last:?}, not {want:?}");
            assert_eq!(lines.iter().filter(|l| l.contains("no state")).count(), 1);
            assert_eq!(commands, COMMANDS[..sent], "{want:?}");
        }
    }

    #[test]
    fn a_silent_socket_ends_at_the_limit() {
        for (texts, sent, what) in [
            (&[""][..], 0, "the greeting of QEMU"),
            (&[GREETING, ""], 1, "qmp_capabilities"),
            (&[GREETING, EMPTY, RUNNING, EVENT], 3, "info registers -a"),
        ] {
            let (lines, commands) = exchange(texts, true);
            assert_eq!(
                lines.last().unwrap(),
                &format!("  no state from here on: {what}: no answer within 0.2 seconds")
            );
            assert_eq!(commands, COMMANDS[..sent]);
        }
    }

    #[test]
    fn a_machine_without_the_socket() {
        let folder = crate::tools::Scratch::new().unwrap();
        let lines = block_on(state_lines(&folder.path, "m", EXCHANGE));
        let socket = folder.path.join("m.qmp");
        assert_eq!(
            lines,
            [
                "the state of m in QEMU:".to_string(),
                format!(
                    "  no state from here on: no QMP socket {}",
                    socket.display()
                ),
            ]
        );
    }
}
