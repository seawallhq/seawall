//! `seawall model statement`: what the programs of Seawall can send, from the settings file of the
//! model service and from what systemd reports about its unit.
//!
//! The command needs no role. It uses no socket of Seawall, and it reads and writes no record. The
//! crate `model` holds the text and the choice of the claims. This file runs `systemctl show`, with
//! one time limit for the whole run. When the answer does not come, is not whole or has another
//! form, the unit is "not read" and the statement makes the weaker claim.

use std::io::Read;
use std::path::Path;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use model::config;
use model::statement::{MAX_SHOW_BYTES, PROPERTIES, Statement, UNIT, Unit};

use crate::output::Outcome;

/// The time that `systemctl` has to print its answer and to exit.
const SHOW_LIMIT: Duration = Duration::from_secs(10);
/// The time between two looks at a program that has closed its output and still runs.
const EXIT_POLL: Duration = Duration::from_millis(10);

/// Prints the statement for the settings file at `config`. An invalid file gives no statement.
pub(crate) fn statement(config: &Path) -> Outcome {
    let config = match config::load(config) {
        Ok(config) => config,
        Err(error) => return Outcome::failure("config_invalid", error.to_string(), None),
    };
    let statement = Statement::new(config, read_unit("systemctl", UNIT, SHOW_LIMIT));
    Outcome::success(statement.fields(), statement.lines(), None)
}

/// Asks `program` for the properties of `unit`. `None` when it gives no whole answer in `limit`.
fn read_unit(program: &str, unit: &str, limit: Duration) -> Option<Unit> {
    answer(start(program, unit)?, limit)
}

fn start(program: &str, unit: &str) -> Option<Child> {
    Command::new(program)
        .args(["show", unit, "--no-pager"])
        .arg(format!("--property={}", PROPERTIES.join(",")))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()
}

/// Reads the answer of a started `systemctl`. The process has ended when this returns.
fn answer(mut child: Child, limit: Duration) -> Option<Unit> {
    let deadline = Instant::now() + limit;
    let output = child
        .stdout
        .take()
        .and_then(|pipe| read_output(pipe, deadline))
        .filter(|_| exits_well(&mut child, deadline));
    // Both do nothing for a process that has ended.
    let _ = child.kill();
    let _ = child.wait();
    Unit::parse(&output?)
}

/// Reads the pipe to its end, or to one byte over the limit, which `Unit::parse` refuses.
///
/// A thread reads, because a read of a pipe has no time limit. A program that `systemctl` started
/// can hold the pipe open after it, so the thread is not joined and ends with this program.
fn read_output(pipe: ChildStdout, deadline: Instant) -> Option<Vec<u8>> {
    let (sender, receiver) = mpsc::channel();
    thread::Builder::new()
        .spawn(move || {
            let mut bytes = Vec::new();
            let read = pipe.take(MAX_SHOW_BYTES as u64 + 1).read_to_end(&mut bytes);
            let _ = sender.send(read.ok().map(|_| bytes));
        })
        .ok()?;
    receiver.recv_timeout(left(deadline)).ok()?
}

/// Whether the process exits with 0 before the deadline.
fn exits_well(child: &mut Child, deadline: Instant) -> bool {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if left(deadline).is_zero() => return false,
            Ok(None) => thread::sleep(EXIT_POLL.min(left(deadline))),
            Err(_) => return false,
        }
    }
}

fn left(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

#[cfg(test)]
#[path = "../../tests/support/script.rs"]
mod script;

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    const ANSWER: &str = "cat <<'END'
IPAddressAllow=127.0.0.0/8 ::1/128
IPAddressDeny=::/0 0.0.0.0/0
User=seawall-model
LoadState=loaded
ActiveState=active
END
";
    /// The limit of a stub that never gives a whole answer.
    const SHORT: Duration = Duration::from_millis(300);

    /// A script in a folder of its own, removed on drop.
    struct Stub(PathBuf);

    impl Stub {
        fn new(text: &str) -> Stub {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let n = COUNTER.fetch_add(1, Ordering::SeqCst);
            let dir = std::env::temp_dir().join(format!("model-{}-{n}", std::process::id()));
            fs::create_dir_all(&dir).unwrap();
            script::write_script(&dir.join("systemctl"), &format!("#!/bin/sh\n{text}"));
            Stub(dir)
        }

        fn start(&self) -> Child {
            start(self.0.join("systemctl").to_str().unwrap(), UNIT).unwrap()
        }
    }

    impl Drop for Stub {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn runs(pid: u32) -> bool {
        Command::new("sh")
            .args(["-c", "kill -0 \"$1\" 2>/dev/null", "sh", &pid.to_string()])
            .status()
            .unwrap()
            .success()
    }

    #[test]
    fn a_whole_answer_gives_the_unit() {
        let stub = Stub::new(ANSWER);
        let unit = answer(stub.start(), Duration::from_secs(60)).unwrap();
        assert_eq!(unit.load_state, "loaded");
        assert_eq!(unit.user.as_deref(), Some("seawall-model"));
        assert_eq!(unit.ip_address_deny, ["0.0.0.0/0", "::/0"]);
    }

    #[test]
    fn a_run_without_an_end_is_cut_off_and_leaves_no_process() {
        for (case, text) in [
            ("never answers", "exec sleep 30\n".to_string()),
            // The child of the stub keeps the pipe open after the stub has exited.
            ("a child keeps the pipe", format!("sleep 8 &\n{ANSWER}")),
            (
                "answers and never exits",
                format!("{ANSWER}exec sleep 30 >/dev/null\n"),
            ),
            ("prints without end", "exec yes LoadState=loaded\n".into()),
        ] {
            let stub = Stub::new(&text);
            let child = stub.start();
            let pid = child.id();
            assert!(runs(pid), "{case}");
            let begin = Instant::now();
            assert_eq!(answer(child, SHORT), None, "{case}");
            let took = begin.elapsed();
            assert!(took < Duration::from_secs(5), "{case}: {took:?}");
            assert!(!runs(pid), "{case}");
        }
    }

    #[test]
    fn a_program_that_does_not_start_gives_no_unit() {
        assert_eq!(read_unit("/nonexistent/systemctl", UNIT, SHORT), None);
    }

    /// Reads a unit that every system with systemd has. In CI this must run, and as a user without
    /// rights: there it shows that such a user can read the properties.
    #[test]
    fn the_real_systemctl_gives_a_unit() {
        let ci = std::env::var_os("GITHUB_ACTIONS").is_some();
        for path in ["/run/systemd/system", "/run/dbus/system_bus_socket"] {
            if !Path::new(path).exists() {
                assert!(!ci, "{path} is missing");
                println!("not run: {path} is missing");
                return;
            }
        }
        assert!(
            !ci || !nix::unistd::geteuid().is_root(),
            "CI must run this as a user without rights"
        );
        let unit = read_unit("systemctl", "systemd-journald.service", SHOW_LIMIT)
            .expect("systemctl gave no whole answer");
        assert_eq!(unit.load_state, "loaded");
    }
}
