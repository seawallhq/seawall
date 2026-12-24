//! A client of the QEMU Machine Protocol (QMP) of one machine.
//!
//! `range/up.sh` gives each machine the Unix socket `<run folder>/<machine>.qmp` of the range host,
//! where its QEMU process answers. `firewall-persist` asks it for the state of a machine that did not
//! come back and resets that machine once. QEMU sends one JSON object on each line: a greeting, an
//! answer to each command, and events at any time, also before an answer.

use std::io::ErrorKind;
use std::path::Path;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::time::timeout;

/// How long one exchange may take: the connect with the greeting, or a command with its answer.
pub const EXCHANGE: Duration = Duration::from_secs(10);

/// A connection that is ready for commands.
pub struct Qmp {
    stream: BufReader<UnixStream>,
    limit: Duration,
}

impl Qmp {
    /// Connects, reads the greeting and ends the negotiation of the capabilities.
    pub async fn connect(socket: &Path, limit: Duration) -> Result<Qmp, String> {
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
        qmp.command("qmp_capabilities").await?;
        Ok(qmp)
    }

    /// The state of the machine, such as `running`.
    pub async fn status(&mut self) -> Result<String, String> {
        let answer = self.command("query-status").await?;
        answer
            .get("status")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| format!("query-status: the answer has no status: {answer}"))
    }

    /// Resets the machine, as its reset button does.
    pub async fn system_reset(&mut self) -> Result<(), String> {
        self.command("system_reset").await.map(|_| ())
    }

    async fn command(&mut self, name: &str) -> Result<Value, String> {
        let limit = self.limit;
        let exchange = async {
            let line = format!("{{\"execute\":\"{name}\"}}\n");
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
    const RESET: &str = "{\"timestamp\": {\"seconds\": 1}, \"event\": \"RESET\", \"data\": {\"guest\": false, \"reason\": \"host-qmp-system-reset\"}}\r\n";

    /// Status and reset of a stand-in for QEMU that sends the first text after the connect and one
    /// more after each command. After the last, it closes the socket, or with `silent` keeps it open.
    /// Returns the result and the commands that came.
    fn exchange(texts: &[&str], silent: bool) -> (Result<String, String>, Vec<String>) {
        let folder = crate::tools::Scratch::new().unwrap();
        let socket = folder.path.join("m.qmp");
        let limit = Duration::from_millis(if silent { 200 } else { 10_000 });
        let client = async {
            let mut qmp = Qmp::connect(&socket, limit).await?;
            let status = qmp.status().await?;
            qmp.system_reset().await?;
            Ok(status)
        };
        let server = async {
            let listener = UnixListener::bind(&socket).unwrap();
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
            (commands, silent.then_some(stream))
        };
        tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap()
            .block_on(async {
                // The server binds the socket before its first wait, so it is polled first.
                let ((commands, _open), result) = tokio::join!(biased; server, client);
                (result, commands)
            })
    }

    #[test]
    fn the_status_and_a_reset() {
        let (result, commands) = exchange(&[GREETING, EMPTY, RUNNING, EMPTY], false);
        assert_eq!(result.as_deref(), Ok("running"));
        assert_eq!(
            commands,
            [
                "{\"execute\":\"qmp_capabilities\"}",
                "{\"execute\":\"query-status\"}",
                "{\"execute\":\"system_reset\"}"
            ]
        );
        // An event can come before an answer.
        let answer = format!("{RESET}{EMPTY}");
        let (result, _) = exchange(&[GREETING, EMPTY, RUNNING, &answer], false);
        assert_eq!(result.as_deref(), Ok("running"));
    }

    #[test]
    fn a_failed_exchange_names_its_command() {
        let refused = "{\"error\": {\"class\": \"GenericError\", \"desc\": \"no\"}}\r\n";
        for (texts, want) in [
            (&["{}\r\n"][..], "QEMU sent no greeting but {}"),
            (&[""], "the socket closed"),
            (&["QMP\r\n"], "a line that is not JSON"),
            (&[GREETING, ""], "qmp_capabilities: the socket closed"),
            (
                &[GREETING, EMPTY, EMPTY],
                "query-status: the answer has no status",
            ),
            (
                &[GREETING, EMPTY, RUNNING, refused],
                "system_reset: QEMU answered {\"error\"",
            ),
            (
                &[GREETING, EMPTY, RUNNING, RESET],
                "system_reset: the socket closed",
            ),
        ] {
            let error = exchange(texts, false).0.unwrap_err();
            assert!(error.starts_with(want), "{error:?}, not {want:?}");
        }
    }

    #[test]
    fn a_silent_socket_ends_at_the_limit() {
        for (texts, what) in [
            (&[""][..], "the greeting of QEMU"),
            (&[GREETING, ""], "qmp_capabilities"),
            (&[GREETING, EMPTY, RUNNING, RESET], "system_reset"),
        ] {
            let error = exchange(texts, true).0.unwrap_err();
            assert_eq!(error, format!("{what}: no answer within 0.2 seconds"));
        }
    }

    #[test]
    fn a_machine_without_the_socket() {
        let folder = crate::tools::Scratch::new().unwrap();
        let socket = folder.path.join("m.qmp");
        let connect = async { Qmp::connect(&socket, EXCHANGE).await.map(|_| ()) };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        assert_eq!(
            runtime.block_on(connect),
            Err(format!("no QMP socket {}", socket.display()))
        );
    }
}
