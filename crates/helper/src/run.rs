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

use std::fmt;
use std::io::{self, Write};
use std::process::{Command, Stdio};
use std::thread;

use protocol::tables::Program;

/// The `PATH` of every program, the shell helper's.
pub const PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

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
pub fn run(program: Program, args: &[&str]) -> Result<Output, RunError> {
    let output = command(program, args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .output()
        .map_err(RunError)?;
    Ok(Output::new(output.status.code(), output.stdout))
}

/// [`run`], with the bytes of standard error beside the output. Both are read at once, so a
/// program that fills one of them does not block.
pub fn run_with_stderr(program: Program, args: &[&str]) -> Result<(Output, Vec<u8>), RunError> {
    let output = command(program, args)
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
pub fn status(program: Program, args: &[&str]) -> Result<Option<i32>, RunError> {
    let status = command(program, args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(RunError)?;
    Ok(status.code())
}

/// Runs `program` with `args` and writes `input` to its standard input, as the shell's
/// `printf '%s\n' "$pf_rules" | nft -f -`. Standard output and error go to `/dev/null`. A failed
/// write of the input is an error after the program has been waited for, so the caller never
/// takes a program that read only part of its input for a success.
pub fn run_with_input(
    program: Program,
    args: &[&str],
    input: &[u8],
) -> Result<Option<i32>, RunError> {
    let mut child = command(program, args)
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
pub fn run_through(program: Program, args: &[&str], input: &[u8]) -> Result<Output, RunError> {
    through(command(program, args), input)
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

/// The command of `program`: its absolute path, `args`, the cleared environment and the working
/// directory `/`. systemd starts the services there, so `sshd -T` resolves a relative path as the SSH
/// service does, and not in the folder of the account that called the helper.
fn command(program: Program, args: &[&str]) -> Command {
    let mut command = Command::new(program.path());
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
        let command = command(Program::Getent, &["passwd"]);
        assert_eq!(command.get_current_dir(), Some(Path::new("/")));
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

    /// `getent` is in `libc-bin`, on every Debian and Ubuntu system.
    #[test]
    fn run_gives_the_exit_code_and_the_output() {
        let root = run(Program::Getent, &["passwd", "root"]).unwrap();
        assert!(root.success());
        assert!(root.stdout.starts_with(b"root:"), "{root:?}");
        assert!(!root.stdout.ends_with(b"\n"));
        let absent = run(Program::Getent, &["passwd", "seawall-no-such-account"]).unwrap();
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
        let (out, stderr) = run_with_stderr(Program::DpkgQuery, &args).unwrap();
        assert_eq!(out.code, Some(1));
        assert!(out.stdout.starts_with(b"libc-bin"), "{out:?}");
        assert!(stderr.len() > 1 << 16, "{} bytes", stderr.len());
        let lines = String::from_utf8(stderr).unwrap();
        let first = lines.lines().next().unwrap();
        assert!(first.ends_with("seawall-no-such-0"), "{first:?}");
        assert_eq!(lines.lines().count(), names.len());

        let (out, stderr) = run_with_stderr(Program::Getent, &["passwd", "root"]).unwrap();
        assert!(out.success() && out.stdout.starts_with(b"root:"), "{out:?}");
        assert_eq!(stderr, b"");
    }

    #[test]
    fn status_and_run_with_input_give_the_exit_code() {
        assert_eq!(
            status(Program::Getent, &["passwd", "root"]).unwrap(),
            Some(0)
        );
        assert_eq!(
            status(Program::Getent, &["passwd", "seawall-no-such-account"]).unwrap(),
            Some(2)
        );
        // `getent` never reads its input. With an empty input nothing is written, so the result
        // is the exit code whenever `getent` exits. A short input would race the exit of
        // `getent`: a write after it gives a broken pipe.
        assert_eq!(
            run_with_input(Program::Getent, &["passwd", "root"], b"").unwrap(),
            Some(0)
        );
        // An input larger than the pipe holds blocks the write until `getent` exits, so the
        // write always fails. That failure is the error, even though `getent` exited 0.
        let unread = run_with_input(Program::Getent, &["passwd", "root"], &[b'x'; 1 << 20]);
        assert_eq!(unread.unwrap_err().0.kind(), io::ErrorKind::BrokenPipe);
    }
}
