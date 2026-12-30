//! Runs the programs of both sides: by absolute path, in the folder `/`, with the environment cleared
//! except `PATH` and `LC_ALL`, and no shell (docs/designs/check_library.md, "The Rust helper", "Code rules").
//! Standard error goes to `/dev/null`, except in [`run_with_stderr`]. The read of the ruleset uses
//! it to say why `nft` failed. The listings of the write side use it to see whether `nft` gave a
//! reason, and quote it for `nft list tables`. The read of `kmod` uses it to see whether `modprobe` found the
//! module, and never quotes it, because it can hold a line of `modprobe.d` with a secret. [`run`]
//! captures standard output, as the shell's `$(...)` does, and [`run_through`] gives the program an
//! input too. The write modes send the standard output of every other program to `/dev/null`, as the
//! shell's `exec >/dev/null 2>/dev/null` of `enter_write_mode` does: [`status`] and
//! [`run_with_input`].
//!
//! Two kinds of runs have a limit of time. [`run_within`] kills the program and gives it [`END_WAIT`] to
//! end. The walk of `scan` uses it, because a program there can hang on a mount whose server is gone.
//! [`run_or_leave`] and [`run_this_or_leave`] return at the limit. The SSH fix uses them: its filter
//! refuses the signal, and its waits must fit into the time of its service.

use std::fmt;
use std::io::{self, Read, Write};
use std::process::{Child, Command, Stdio, id};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::thread;
use std::time::{Duration, Instant};

use protocol::release::Family;
use protocol::tables::Program;

/// The `PATH` of every program, the shell helper's.
pub const PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// The file of this program, also when another one is at its path by now. In the service of the SSH
/// fix, `/proc` has only the folder of the main process. A child of it then opens the link of the
/// main process, which goes to the same program.
const THIS_PROGRAM: &str = "/proc/self/exe";

/// The time between two looks at a program with a time limit.
const PAUSE: Duration = Duration::from_millis(10);

/// What a program printed and how it ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    /// The exit code, or `None` when a signal ended the program.
    pub code: Option<i32>,
    /// The bytes of standard output, with trailing newlines cut, as the shell's `$(...)` cuts them.
    pub stdout: Vec<u8>,
}

impl Output {
    /// The output of a program that ended with `code` and printed `stdout`.
    pub fn new(code: Option<i32>, mut stdout: Vec<u8>) -> Self {
        while stdout.last() == Some(&b'\n') {
            stdout.pop();
        }
        Self { code, stdout }
    }

    /// Standard output as text: each invalid UTF-8 byte is U+FFFD.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    /// Whether the program exited 0.
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }
}

/// The program could not be started or waited for.
#[derive(Debug)]
pub struct RunError(pub io::Error);

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for RunError {}

/// Runs `program` with `args`. Standard input is `/dev/null`, standard error goes to
/// `/dev/null`, as the shell's `2>/dev/null` of `run_fact`, and standard output is captured.
/// There is no timeout, as in the shell helper.
pub fn run(program: Program, args: &[&str], family: Option<Family>) -> Result<Output, RunError> {
    let output = command(program, args, family)?
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .output()
        .map_err(RunError)?;
    Ok(Output::new(output.status.code(), output.stdout))
}

/// [`run`], with the bytes of standard error beside the output. Both are read at once, so a
/// program that fills one of them does not block.
pub fn run_with_stderr(
    program: Program,
    args: &[&str],
    family: Option<Family>,
) -> Result<(Output, Vec<u8>), RunError> {
    let output = command(program, args, family)?
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .stdout(Stdio::piped())
        .output()
        .map_err(RunError)?;
    Ok((
        Output::new(output.status.code(), output.stdout),
        output.stderr,
    ))
}

/// Runs `program` with `args`, standard input from `/dev/null` and standard output and error to
/// `/dev/null`. Gives the exit code, or `None` when a signal ended the program.
pub fn status(
    program: Program,
    args: &[&str],
    family: Option<Family>,
) -> Result<Option<i32>, RunError> {
    let status = command(program, args, family)?
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(RunError)?;
    Ok(status.code())
}

/// [`run`], for at most `limit`. Then the program gets a signal to end, and the result is an error at once.
/// The filter of the SSH fix refuses that signal. systemd ends the program there, at the end of the service.
/// With no time left, the program does not start.
pub fn run_or_leave(
    program: Program,
    args: &[&str],
    family: Option<Family>,
    limit: Duration,
) -> Result<Output, RunError> {
    if limit.is_zero() {
        return Err(RunError(io::ErrorKind::TimedOut.into()));
    }
    leave_after(command(program, args, family)?, limit).map_err(RunError)
}

/// Runs this helper once more with `args`, for at most `limit`, for a read that can wait for a server on the
/// network. The kernel cannot always end such a wait, also not with SIGKILL. A thread that waits there keeps the
/// files of its process open, and with them the lock of the helper. The other process has none of them, so
/// the lock is free as soon as this process ends, however it ends.
pub fn run_this_or_leave(args: &[&str], limit: Duration) -> Result<Output, RunError> {
    leave_after(prepared(THIS_PROGRAM, args), limit).map_err(RunError)
}

fn leave_after(mut command: Command, limit: Duration) -> io::Result<Output> {
    let start = Instant::now();
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut stdout = child.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
    // A thread reads, so a full pipe does not stop the program. Nothing waits for a thread that is late.
    let (send, read) = channel();
    thread::Builder::new().spawn(move || {
        let mut bytes = Vec::new();
        let _ = send.send(stdout.read_to_end(&mut bytes).map(|_| bytes));
    })?;
    loop {
        if let Some(status) = child.try_wait()? {
            let left = limit.saturating_sub(start.elapsed());
            let bytes = read
                .recv_timeout(left)
                .map_err(|_| io::ErrorKind::TimedOut)??;
            return Ok(Output::new(status.code(), bytes));
        }
        if start.elapsed() >= limit {
            let _ = child.kill();
            return Err(io::ErrorKind::TimedOut.into());
        }
        thread::sleep(PAUSE);
    }
}

/// Runs `program` with `args` and writes `input` to its standard input, as the shell's
/// `printf '%s\n' "$pf_rules" | nft -f -`. Standard output and error go to `/dev/null`. A failed
/// write of the input is an error after the program has been waited for, so the caller never
/// takes a program that read only part of its input for a success.
pub fn run_with_input(
    program: Program,
    args: &[&str],
    input: &[u8],
    family: Option<Family>,
) -> Result<Option<i32>, RunError> {
    let mut child = command(program, args, family)?
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(RunError)?;
    let written = match child.stdin.take() {
        Some(mut stdin) => stdin.write_all(input),
        None => Err(io::Error::from(io::ErrorKind::BrokenPipe)),
    };
    // The pipe is closed here, so the program sees the end of its input.
    let status = child.wait().map_err(RunError)?;
    written.map_err(RunError)?;
    Ok(status.code())
}

/// Runs `program` with `args`, writes `input` to its standard input and captures its standard output.
/// Standard error goes to `/dev/null`. The write is in a thread, so a program that prints before it
/// has read everything does not block. A failed write is an error, whatever the exit code, because the
/// program did not see the whole input then.
pub fn run_through(
    program: Program,
    args: &[&str],
    input: &[u8],
    family: Option<Family>,
) -> Result<Output, RunError> {
    through(command(program, args, family)?, input)
}

fn through(mut command: Command, input: &[u8]) -> Result<Output, RunError> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(RunError)?;
    let broken = || io::Error::from(io::ErrorKind::BrokenPipe);
    let stdin = child.stdin.take();
    let (output, written) = thread::scope(|scope| {
        // The thread closes the pipe, so the program sees the end of its input.
        let write = scope.spawn(|| stdin.ok_or_else(broken)?.write_all(input));
        (child.wait_with_output(), write.join())
    });
    let output = output.map_err(RunError)?;
    written
        .unwrap_or_else(|_| Err(broken()))
        .map_err(RunError)?;
    Ok(Output::new(output.status.code(), output.stdout))
}

/// How a run with a time limit ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Within {
    /// The program ended within the time, and its output within the limit.
    Ended(Output),
    /// The program was killed, because of its time or its output, and it is gone.
    Stopped,
    /// The program was killed and did not end within [`END_WAIT`]: a call in the kernel holds it. Nobody
    /// waits for it any more.
    Left,
}

/// The time that a killed program gets to end.
const END_WAIT: Duration = Duration::from_secs(2);
/// The time between two looks at whether a program has ended.
const END_PAUSE: Duration = Duration::from_millis(5);

/// [`run`] for at most `time`, and for an output of at most `max` bytes. The program is killed at the
/// first of the two limits. The end of the output counts as a part of the run, so a child of the program
/// that keeps the pipe open does not hold the caller.
pub fn run_within(
    program: Program,
    args: &[&str],
    family: Option<Family>,
    time: Duration,
    max: usize,
) -> Result<Within, RunError> {
    within(command(program, args, family)?, time, max)
}

fn within(mut command: Command, time: Duration, max: usize) -> Result<Within, RunError> {
    let start = Instant::now();
    let left = || time.saturating_sub(start.elapsed());
    let mut child = command
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(RunError)?;
    let (sender, receiver) = channel();
    if let Some(stdout) = child.stdout.take() {
        // Nobody waits for this thread. It ends with the last program that has the pipe open.
        thread::spawn(move || {
            let mut bytes = Vec::new();
            let limit = (max as u64).saturating_add(1);
            let read = stdout.take(limit).read_to_end(&mut bytes);
            let _ = sender.send(read.map(|_| bytes));
        });
    }
    let output = match receiver.recv_timeout(left()) {
        Ok(Ok(bytes)) if bytes.len() <= max => Some(bytes),
        Ok(_) | Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => None,
    };
    if let Some(bytes) = output
        && ends(&mut child, left())?
    {
        let status = child.wait().map_err(RunError)?;
        return Ok(Within::Ended(Output::new(status.code(), bytes)));
    }
    // An error says that the program has ended already.
    let _ = child.kill();
    if ends(&mut child, END_WAIT)? {
        Ok(Within::Stopped)
    } else {
        Ok(Within::Left)
    }
}

/// A program that can be asked whether it has ended.
trait Ending {
    fn has_ended(&mut self) -> io::Result<bool>;
}

impl Ending for Child {
    fn has_ended(&mut self) -> io::Result<bool> {
        Ok(self.try_wait()?.is_some())
    }
}

/// Whether the program ends within the time.
fn ends(program: &mut impl Ending, time: Duration) -> Result<bool, RunError> {
    let start = Instant::now();
    loop {
        if program.has_ended().map_err(RunError)? {
            return Ok(true);
        }
        if start.elapsed() >= time {
            return Ok(false);
        }
        thread::sleep(END_PAUSE);
    }
}

/// Gives this process and the programs that it starts later the lowest CPU priority. Gives the id of this
/// process, for `ionice`.
pub fn lowest_priority() -> u32 {
    // The walk is right with any priority, so a failure changes nothing.
    let _ = rustix::process::setpriority_process(None, 19);
    id()
}

/// The command of `program`: its absolute path, `args`, the cleared environment and the working
/// directory `/`. systemd starts the services there, so `sshd -T` resolves a relative path as the SSH
/// service does, and not in the folder of the account that called the helper. A program that has no
/// path in the family of the system is an error, so it never starts.
fn command(program: Program, args: &[&str], family: Option<Family>) -> Result<Command, RunError> {
    let missing = || {
        let why = format!("this system has no known path for {}", program.name());
        RunError(io::Error::new(io::ErrorKind::NotFound, why))
    };
    let path = program.path().get(family).ok_or_else(missing)?;
    Ok(prepared(path, args))
}

/// The command of the program at `path`, with the environment and the folder that [`command`] names.
fn prepared(path: &str, args: &[&str]) -> Command {
    let mut command = Command::new(path);
    command
        .args(args)
        .current_dir("/")
        .env_clear()
        .env("PATH", PATH)
        .env("LC_ALL", "C");
    command
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::fsops;

    #[test]
    fn the_output_keeps_its_bytes_without_trailing_newlines() {
        let output = |bytes: &[u8]| Output::new(Some(0), bytes.to_vec());
        assert_eq!(output(b"x\xff\n\xfe\n\n").stdout, b"x\xff\n\xfe");
        let text = |bytes: &[u8]| output(bytes).text();
        assert_eq!(text(b"a\nb\n\n"), "a\nb");
        assert_eq!(text(b""), "");
        assert_eq!(text(b"\n"), "");
        assert_eq!(text(b"x\xff\n"), "x\u{FFFD}");
        assert_eq!(text(b"a\r\n"), "a\r");
    }

    #[test]
    fn a_program_runs_in_the_root_folder() {
        let command = command(Program::Getent, &["passwd"], None).unwrap();
        assert_eq!(command.get_current_dir(), Some(Path::new("/")));
    }

    /// The fault: the helper starts a program on a system that does not have it, or `ss` by the path of
    /// the other family.
    #[test]
    fn a_program_starts_only_by_the_path_of_the_system() {
        let path = |program, family| {
            let command = command(program, &[], family).map_err(|e| e.0.kind())?;
            Ok(command.get_program().to_str().unwrap().to_string())
        };
        let (debian, red_hat) = (Some(Family::Debian), Some(Family::RedHat));
        let missing = Err(io::ErrorKind::NotFound);
        for program in [Program::DpkgQuery, Program::AptConfig, Program::AaStatus] {
            assert!(path(program, debian).is_ok(), "{program:?}");
            assert_eq!(path(program, red_hat), missing, "{program:?}");
            assert_eq!(path(program, None), missing, "{program:?}");
        }
        assert_eq!(path(Program::Ss, debian), Ok("/bin/ss".to_string()));
        assert_eq!(path(Program::Ss, red_hat), Ok("/usr/sbin/ss".to_string()));
        assert_eq!(path(Program::Ss, None), missing);
        assert!(path(Program::Systemctl, None).is_ok());
    }

    /// The fault: a full pipe stops the program and the helper for ever, or a program that read only a
    /// part of its input counts as a success.
    #[test]
    fn a_program_reads_and_prints_more_than_a_pipe_holds() {
        let input = b"0123456789abcdef".repeat(64 * 1024);
        let output = through(Command::new("/bin/cat"), &input).unwrap();
        assert!(output.success() && output.stdout == input);
        assert!(through(Command::new("/bin/true"), &input).is_err());
        let code = through(Command::new("/bin/false"), b"").unwrap().code;
        assert_eq!(code, Some(1));
    }

    /// The fault: a program that hangs, or its child, holds the scan.
    #[test]
    fn a_run_within_a_time_ends_with_it() {
        let shell = |script: &str| {
            let mut command = Command::new("/bin/sh");
            command.args(["-c", script]);
            command
        };
        let short = Duration::from_millis(300);
        let long = Duration::from_secs(60);
        let ended = |code, text: &[u8]| Within::Ended(Output::new(Some(code), text.to_vec()));
        let start = Instant::now();
        assert_eq!(
            within(shell("echo a; exit 3"), long, 2).unwrap(),
            ended(3, b"a")
        );
        assert_eq!(
            within(shell("exec sleep 60"), short, 9).unwrap(),
            Within::Stopped
        );
        // The program closes its output and goes on.
        let closed = shell("exec sleep 60 >/dev/null");
        assert_eq!(within(closed, short, 9).unwrap(), Within::Stopped);
        // The child holds the pipe after the program has ended.
        let child = shell("sleep 5 & exit 0");
        assert_eq!(within(child, short, 9).unwrap(), Within::Stopped);
        // An output with no end.
        assert_eq!(
            within(shell("exec yes"), long, 999).unwrap(),
            Within::Stopped
        );
        assert!(start.elapsed() < Duration::from_secs(30));

        struct Held;
        impl Ending for Held {
            fn has_ended(&mut self) -> io::Result<bool> {
                Ok(false)
            }
        }
        assert!(!ends(&mut Held, short).unwrap());
    }

    /// The fault: a program that waits for a server holds the undo, and its lock, for ever.
    #[test]
    fn a_program_with_a_limit_does_not_hold_the_helper() {
        let shell = |script: &str| {
            let mut command = Command::new("/bin/sh");
            command.args(["-c", script]);
            command
        };
        let why = leave_after(
            shell("while :; do sleep 1; done"),
            Duration::from_millis(50),
        );
        assert_eq!(why.unwrap_err().kind(), io::ErrorKind::TimedOut);
        // The limit of a program that ends is wide, so a slow machine does not fail the test. The input is
        // empty, and the output is more than a pipe holds.
        let wide = Duration::from_secs(300);
        let script = "cat; head -c 200000 /dev/zero | tr '\\0' x; exit 3";
        let ended = leave_after(shell(script), wide).unwrap();
        assert_eq!((ended.code, ended.stdout.len()), (Some(3), 200_000));
    }

    /// The fault: a program that never ends keeps the lock of the helper after the helper has ended.
    #[test]
    fn a_program_that_stays_does_not_hold_the_lock() {
        let folder = std::env::temp_dir().join(format!("helper-stays-{}", std::process::id()));
        std::fs::create_dir(&folder).unwrap();
        let path = |name: &str| folder.join(name);
        let lock = fsops::open_lock(&path("lock")).unwrap();
        fsops::lock(&lock).unwrap();
        let mut command = Command::new("/bin/sh");
        let script = ": >started; while [ ! -e end ]; do sleep 0.05; done";
        command.args(["-c", script]).current_dir(&folder);
        let stays = thread::spawn(move || leave_after(command, Duration::from_secs(300)));
        while !path("started").exists() && !stays.is_finished() {
            thread::sleep(PAUSE);
        }
        assert!(!fsops::lock_is_free(&path("lock")).unwrap());
        // The end of the helper closes its files.
        drop(lock);
        // The lock can outlive the close: a program that another test starts holds a copy of the
        // descriptor until its `exec`.
        let start = Instant::now();
        let is_free = || fsops::lock_is_free(&path("lock")).unwrap();
        let mut free = is_free();
        while !free && start.elapsed() < Duration::from_secs(30) {
            thread::sleep(PAUSE);
            free = is_free();
        }
        let still_there = !stays.is_finished();
        std::fs::write(path("end"), "").unwrap();
        let ended = stays.join().unwrap();
        std::fs::remove_dir_all(&folder).unwrap();
        assert!(free && still_there);
        assert!(ended.unwrap().success());
    }

    /// `getent` is in `libc-bin`, on every Debian and Ubuntu system.
    #[test]
    fn run_gives_the_exit_code_and_the_output() {
        let root = run(Program::Getent, &["passwd", "root"], None).unwrap();
        assert!(root.success());
        assert!(root.stdout.starts_with(b"root:"), "{root:?}");
        assert!(!root.stdout.ends_with(b"\n"));
        let absent = run(
            Program::Getent,
            &["passwd", "seawall-no-such-account"],
            None,
        )
        .unwrap();
        assert_eq!(absent.code, Some(2));
        assert_eq!(absent.stdout, b"");
    }

    /// `dpkg-query` writes one line for each name that it does not know. Together they are more than
    /// a pipe holds, so a read of one stream alone would block.
    #[test]
    fn run_with_stderr_gives_the_exit_code_and_both_outputs() {
        let names: Vec<String> = (0..4000).map(|i| format!("seawall-no-such-{i}")).collect();
        let mut args = vec!["-W", "libc-bin"];
        args.extend(names.iter().map(String::as_str));
        let (out, stderr) =
            run_with_stderr(Program::DpkgQuery, &args, Some(Family::Debian)).unwrap();
        assert_eq!(out.code, Some(1));
        assert!(out.stdout.starts_with(b"libc-bin"), "{out:?}");
        assert!(stderr.len() > 1 << 16, "{} bytes", stderr.len());
        let lines = String::from_utf8(stderr).unwrap();
        let first = lines.lines().next().unwrap();
        assert!(first.ends_with("seawall-no-such-0"), "{first:?}");
        assert_eq!(lines.lines().count(), names.len());

        let (out, stderr) = run_with_stderr(Program::Getent, &["passwd", "root"], None).unwrap();
        assert!(out.success() && out.stdout.starts_with(b"root:"), "{out:?}");
        assert_eq!(stderr, b"");
    }

    #[test]
    fn status_and_run_with_input_give_the_exit_code() {
        assert_eq!(
            status(Program::Getent, &["passwd", "root"], None).unwrap(),
            Some(0)
        );
        assert_eq!(
            status(
                Program::Getent,
                &["passwd", "seawall-no-such-account"],
                None
            )
            .unwrap(),
            Some(2)
        );
        // `getent` never reads its input. With an empty input nothing is written, so the result
        // is the exit code whenever `getent` exits. A short input would race the exit of
        // `getent`: a write after it gives a broken pipe.
        assert_eq!(
            run_with_input(Program::Getent, &["passwd", "root"], b"", None).unwrap(),
            Some(0)
        );
        // An input larger than the pipe holds blocks the write until `getent` exits, so the
        // write always fails. That failure is the error, even though `getent` exited 0.
        let unread = run_with_input(Program::Getent, &["passwd", "root"], &[b'x'; 1 << 20], None);
        assert_eq!(unread.unwrap_err().0.kind(), io::ErrorKind::BrokenPipe);
    }
}
