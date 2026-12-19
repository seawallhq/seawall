//! Runs the programs of the facts: by absolute path, with the environment cleared except `PATH`
//! and `LC_ALL`, and no shell (docs/designs/check_library.md, "The Rust helper", "Code rules").

use std::fmt;
use std::io;
use std::process::{Command, Stdio};

use protocol::tables::Program;

/// The `PATH` of every program, the shell helper's.
pub const PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// What a program printed and how it ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    /// The exit code, or `None` when a signal ended the program.
    pub code: Option<i32>,
    /// Standard output as text, with trailing newlines cut, as the shell's `$(...)` cuts them.
    /// Each invalid UTF-8 byte is U+FFFD.
    pub stdout: String,
}

impl Output {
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
    let output = Command::new(program.path())
        .args(args)
        .env_clear()
        .env("PATH", PATH)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .output()
        .map_err(RunError)?;
    Ok(Output {
        code: output.status.code(),
        stdout: text(&output.stdout),
    })
}

/// The text of a program's output: invalid UTF-8 bytes become U+FFFD, and trailing newlines are
/// cut.
pub fn text(bytes: &[u8]) -> String {
    let mut s = String::from_utf8_lossy(bytes).into_owned();
    s.truncate(s.trim_end_matches('\n').len());
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_cuts_trailing_newlines_and_replaces_invalid_bytes() {
        assert_eq!(text(b"a\nb\n\n"), "a\nb");
        assert_eq!(text(b""), "");
        assert_eq!(text(b"\n"), "");
        assert_eq!(text(b"x\xff\n"), "x\u{FFFD}");
        assert_eq!(text(b"a\r\n"), "a\r");
    }

    /// `getent` is in `libc-bin`, on every Debian and Ubuntu system.
    #[test]
    fn run_gives_the_exit_code_and_the_output() {
        let root = run(Program::Getent, &["passwd", "root"]).unwrap();
        assert!(root.success());
        assert!(root.stdout.starts_with("root:"), "{root:?}");
        assert!(!root.stdout.ends_with('\n'));
        let absent = run(Program::Getent, &["passwd", "seawall-no-such-account"]).unwrap();
        assert_eq!(absent.code, Some(2));
        assert_eq!(absent.stdout, "");
    }
}
