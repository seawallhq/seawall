//! Two questions to the gateway: does it answer, and is a run still going.
//!
//! The program only connects, and asks `status` of a run. `status` changes nothing and writes no
//! line. Every step has a time limit, because the program must never wait for a gateway that hangs.

use std::collections::BTreeSet;
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::sys::socket::{AddressFamily, SockFlag, SockType, UnixAddr, connect, socket};
use serde_json::{Value, json};

use crate::list::{Live, Progress, Silence};

/// The pause between two looks at the gateway.
pub(crate) const PAUSE: Duration = Duration::from_secs(5);
/// The time for a connect, and the time for a question with its answer.
const LIMIT: Duration = Duration::from_secs(2);
/// The longest answer.
const MOST: usize = 1024 * 1024;
/// So many failed connects in a row mean that the gateway does not answer.
const FAILURES: u32 = 2;

/// The gateway behind one socket, and what the program knows about it.
#[derive(Debug)]
pub(crate) struct Gateway {
    socket: PathBuf,
    limit: Duration,
    /// The last time a connect worked, in Unix seconds.
    answered: Option<u64>,
    failures: u32,
    /// The open runs of the record that the gateway does not call running. The answer to a question
    /// about an ended run costs the gateway a read of the whole record, so it gets it once.
    over: BTreeSet<String>,
}

impl Gateway {
    pub(crate) fn new(socket: PathBuf) -> Gateway {
        Gateway {
            socket,
            limit: LIMIT,
            answered: None,
            failures: 0,
            over: BTreeSet::new(),
        }
    }

    /// Looks once, at `now` in Unix seconds. `open` has the runs without an end line, the newest
    /// first. Without `may_ask` it only connects, because the gateway writes a refusal line for a
    /// question of a user without a role.
    pub(crate) fn look(&mut self, open: &[String], may_ask: bool, now: u64) -> Live {
        // It closes the connection at once: a user has only four.
        if self.connect().is_err() {
            self.failures += 1;
            let silent = self.failures >= FAILURES;
            return Live {
                silence: silent.then_some(Silence {
                    since: self.answered,
                }),
                run: None,
            };
        }
        self.failures = 0;
        self.answered = Some(now);
        self.over.retain(|id| open.contains(id));
        let mut run = None;
        for id in open.iter().filter(|_| may_ask) {
            if self.over.contains(id) {
                continue;
            }
            match self.status(id) {
                Ok(Some(progress)) => {
                    run = Some(progress);
                    break;
                }
                Ok(None) => {
                    self.over.insert(id.clone());
                }
                // No answer says nothing. The next look asks again.
                Err(_) => {}
            }
        }
        Live { silence: None, run }
    }

    /// Connects without a wait in the system: on Linux, a blocking connect to a listener with a full
    /// queue has no end.
    fn connect(&self) -> io::Result<UnixStream> {
        let end = Instant::now() + self.limit;
        #[cfg(target_os = "linux")]
        let flags = SockFlag::SOCK_CLOEXEC;
        #[cfg(not(target_os = "linux"))]
        let flags = SockFlag::empty();
        let stream = socket(AddressFamily::Unix, SockType::Stream, flags, None)?;
        let stream = UnixStream::from(stream);
        stream.set_nonblocking(true)?;
        let address = UnixAddr::new(&self.socket)?;
        loop {
            match connect(stream.as_raw_fd(), &address) {
                Ok(()) => break,
                // The queue is full. It can have a place in a moment.
                Err(Errno::EAGAIN) if Instant::now() < end => {
                    thread::sleep(Duration::from_millis(50));
                }
                Err(e) => return Err(e.into()),
            }
        }
        stream.set_nonblocking(false)?;
        Ok(stream)
    }

    /// The progress of a run, or `None` when the gateway says that it is not running.
    fn status(&self, id: &str) -> io::Result<Option<Progress>> {
        let stream = self.connect()?;
        let end = Instant::now() + self.limit;
        let left = || {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::Error::from(ErrorKind::TimedOut));
            }
            Ok(Some(left))
        };
        stream.set_write_timeout(left()?)?;
        let question = json!({"op": "status", "corr": id});
        (&stream).write_all(format!("{question}\n").as_bytes())?;
        let mut line = Vec::new();
        let mut part = [0; 16 * 1024];
        // The end of the line ends the answer. An answer without it was cut.
        while line.last() != Some(&b'\n') {
            stream.set_read_timeout(left()?)?;
            let read = match (&stream).read(&mut part) {
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                other => other?,
            };
            if read == 0 || line.len() + read > MOST {
                return Err(ErrorKind::InvalidData.into());
            }
            line.extend_from_slice(&part[..read]);
        }
        Ok(progress(id, &serde_json::from_slice(&line)?))
    }
}

/// The progress in an answer to `status`. Only a run that the gateway calls `running` has one.
fn progress(id: &str, answer: &Value) -> Option<Progress> {
    if answer["ok"] != true || answer["corr"] != id || answer["state"] != "running" {
        return None;
    }
    let targets = answer["targets"].as_array()?;
    let of = |progress: &'static str| targets.iter().filter(move |t| t["progress"] == progress);
    Some(Progress {
        id: id.to_string(),
        begun: targets.len() - of("waiting").count(),
        total: targets.len(),
        checking: of("checking")
            .filter_map(|target| target["target"].as_str())
            .map(str::to_string)
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader};
    use std::os::unix::net::UnixListener;

    use super::*;
    use crate::support::TempDir;

    fn gateway(socket: PathBuf) -> Gateway {
        Gateway {
            limit: Duration::from_millis(300),
            ..Gateway::new(socket)
        }
    }

    fn running(id: &str) -> String {
        json!({"ok": true, "corr": id, "state": "running", "targets": [
            {"target": "web-01", "progress": "done"},
            {"target": "web-02", "progress": "checking"},
            {"target": "web-03", "progress": "waiting"},
        ]})
        .to_string()
    }

    /// The program waits for ever, or shows a check that does not run.
    #[test]
    fn only_a_whole_answer_that_says_running_shows_a_run() {
        let progress = Progress {
            id: "r-1".to_string(),
            begun: 2,
            total: 3,
            checking: vec!["web-02".to_string()],
        };
        let cases: [(&str, Option<String>, bool, bool); 9] = [
            ("running", Some(running("r-1") + "\n"), true, true),
            ("another run", Some(running("r-2") + "\n"), false, false),
            ("cut", Some(running("r-1")), false, true),
            ("no JSON", Some("hello\n".to_string()), false, true),
            ("closed", Some(String::new()), false, true),
            ("hangs", None, false, true),
            (
                "too long",
                Some(running("r-1") + &" ".repeat(MOST) + "\n"),
                false,
                true,
            ),
            (
                "interrupted",
                Some(running("r-1").replace("running", "interrupted") + "\n"),
                false,
                false,
            ),
            (
                "refused",
                Some("{\"ok\":false,\"error\":\"unknown_op\"}\n".to_string()),
                false,
                false,
            ),
        ];
        for (name, answer, shows, asks_again) in cases {
            let dir = TempDir::new();
            let socket = dir.0.join("s");
            let listener = UnixListener::bind(&socket).unwrap();
            let (asked, questions) = std::sync::mpsc::channel();
            // It ends with the test program.
            thread::spawn(move || {
                let mut held = Vec::new();
                for stream in listener.incoming() {
                    let stream = stream.unwrap();
                    let mut line = String::new();
                    BufReader::new(&stream).read_line(&mut line).unwrap();
                    if line.is_empty() {
                        continue;
                    }
                    asked.send(line).unwrap();
                    match &answer {
                        Some(answer) => drop((&stream).write_all(answer.as_bytes())),
                        None => held.push(stream),
                    }
                }
            });
            let mut gateway = gateway(socket);
            let open = ["r-1".to_string()];
            assert_eq!(gateway.look(&open, false, 1).run, None, "{name}");
            assert!(
                questions.try_recv().is_err(),
                "{name}: asked without a role"
            );
            for look in [2, 3] {
                let from = Instant::now();
                let live = gateway.look(&open, true, look);
                assert!(from.elapsed() < Duration::from_secs(20), "{name}");
                assert_eq!(live.run, shows.then(|| progress.clone()), "{name}");
                assert_eq!(live.silence, None, "{name}");
            }
            let questions: Vec<String> = questions.try_iter().collect();
            assert_eq!(questions.len(), if asks_again { 2 } else { 1 }, "{name}");
            assert_eq!(questions[0], "{\"corr\":\"r-1\",\"op\":\"status\"}\n");
        }
    }

    /// One lost connect raises an alarm, or a stopped gateway raises none.
    #[test]
    fn two_failures_in_a_row_are_silence() {
        let dir = TempDir::new();
        let socket = dir.0.join("s");
        let mut gateway = gateway(socket.clone());
        let silent = |since| Some(Silence { since });
        assert_eq!(gateway.look(&[], true, 10).silence, None);
        assert_eq!(gateway.look(&[], true, 15).silence, silent(None));
        let listener = UnixListener::bind(&socket).unwrap();
        assert_eq!(gateway.look(&[], true, 20).silence, None);
        drop(listener);
        assert_eq!(gateway.look(&[], true, 25).silence, None);
        assert_eq!(gateway.look(&[], true, 30).silence, silent(Some(20)));
        assert_eq!(gateway.look(&[], true, 35).silence, silent(Some(20)));
    }
}
