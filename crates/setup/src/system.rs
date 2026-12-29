//! The server as the other modules see it: its paths, the owners of its files, and its programs.

use std::fs::{self, Metadata};
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

/// How long a program can run.
pub const PROGRAM_LIMIT: Duration = Duration::from_secs(90);

/// The longest wait between two looks at a program that runs. The first ones are shorter.
const PAUSE: Duration = Duration::from_millis(50);

/// The folders of the programs. The `PATH` of the person does not count.
const PROGRAM_DIRS: [&str; 4] = ["/usr/sbin", "/usr/bin", "/sbin", "/bin"];

/// What the program needs from a server.
pub trait System {
    /// Where a path of the server is.
    fn path(&self, path: &str) -> PathBuf;
    /// Whether this process has the user id of root.
    fn is_root(&self) -> bool;
    /// Gives a file or a folder to an account and a group. A link is not followed.
    fn own(&self, path: &Path, uid: u32, gid: u32) -> io::Result<()>;
    /// The owner and the group of the file at a path of the server.
    fn owner(&self, path: &str, meta: &Metadata) -> (u32, u32);
    /// Runs a program of the server with a time limit. The error has its words and what it printed.
    fn run(&self, program: &str, words: &[&str]) -> Result<String, String>;

    /// The path of a program, if the server has it.
    fn program(&self, name: &str) -> Option<PathBuf> {
        PROGRAM_DIRS
            .iter()
            .map(|folder| self.path(&format!("{folder}/{name}")))
            .find(|path| fs::metadata(path).is_ok_and(|meta| meta.is_file()))
    }
}

/// The server that this program runs on.
#[derive(Debug, Clone, Copy, Default)]
pub struct Server;

impl System for Server {
    fn path(&self, path: &str) -> PathBuf {
        PathBuf::from(path)
    }

    fn is_root(&self) -> bool {
        // The owner of this folder is the effective user of the process.
        fs::metadata("/proc/self").is_ok_and(|meta| meta.uid() == 0)
    }

    fn own(&self, path: &Path, uid: u32, gid: u32) -> io::Result<()> {
        std::os::unix::fs::lchown(path, Some(uid), Some(gid))
    }

    fn owner(&self, _path: &str, meta: &Metadata) -> (u32, u32) {
        (meta.uid(), meta.gid())
    }

    fn run(&self, program: &str, words: &[&str]) -> Result<String, String> {
        let path = self
            .program(program)
            .ok_or_else(|| format!("{program} is not there"))?;
        run_within(&path, words, PROGRAM_LIMIT)
    }
}

/// Runs a program with no input and with an environment of its own, and ends it after `limit`. Gives
/// its standard output. A run that does not end with 0 is an error.
pub fn run_within(program: &Path, words: &[&str], limit: Duration) -> Result<String, String> {
    let name = program.file_name().unwrap_or(program.as_os_str());
    let shown = [&[name.to_string_lossy().as_ref()], words]
        .concat()
        .join(" ");
    let mut child = Command::new(program)
        .args(words)
        .env_clear()
        .env("PATH", PROGRAM_DIRS.join(":"))
        .env("LC_ALL", "C")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{shown}: {e}"))?;
    let end = Instant::now() + limit;
    let outputs = (follow(child.stdout.take()), follow(child.stderr.take()));
    let mut pause = Duration::from_millis(1);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < end => {
                thread::sleep(pause);
                pause = PAUSE.min(pause * 2);
            }
            Ok(None) => {
                stop(&mut child);
                return Err(format!(
                    "{shown}: it did not end within {} seconds",
                    limit.as_secs()
                ));
            }
            Err(e) => {
                stop(&mut child);
                return Err(format!("{shown}: {e}"));
            }
        }
    };
    // A program that the child started can hold the pipe open, so this wait has a limit too.
    let text = |output: &mpsc::Receiver<Vec<u8>>| {
        let bytes = output.recv_timeout(Duration::from_secs(5));
        String::from_utf8_lossy(&bytes.unwrap_or_default()).into_owned()
    };
    let (stdout, stderr) = (text(&outputs.0), text(&outputs.1));
    if status.success() {
        return Ok(stdout);
    }
    Err(format!("{shown}: {status}: {}", printable(&stderr)))
}

fn stop(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// Reads a pipe to its end in a thread, so that a full pipe does not hold the program.
fn follow(pipe: Option<impl Read + Send + 'static>) -> mpsc::Receiver<Vec<u8>> {
    let (send, receive) = mpsc::channel();
    thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(mut pipe) = pipe {
            let _ = pipe.read_to_end(&mut bytes);
        }
        let _ = send.send(bytes);
    });
    receive
}

/// The text of a program for the terminal of root: no character of it can control the terminal.
fn printable(text: &str) -> String {
    text.trim()
        .chars()
        .map(|c| if c == '\n' || !c.is_control() { c } else { '?' })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A program that hangs would leave the person before a half-made part with no word.
    #[test]
    fn a_program_has_a_time_limit() {
        let sh = Path::new("/bin/sh");
        let start = Instant::now();
        let hangs = run_within(sh, &["-c", "sleep 60"], Duration::from_millis(100));
        assert!(hangs.unwrap_err().contains("did not end within"));
        assert!(start.elapsed() < Duration::from_secs(30));
        // More than a pipe holds.
        let long = "i=0; while [ $i -lt 20000 ]; do echo 0123456789; i=$((i+1)); done";
        let long = run_within(sh, &["-c", long], PROGRAM_LIMIT);
        assert_eq!(long.unwrap().len(), 220_000);
        let failed = run_within(sh, &["-c", "echo why >&2; exit 3"], PROGRAM_LIMIT);
        let failed = failed.unwrap_err();
        assert!(failed.contains("3") && failed.ends_with("why"), "{failed}");
    }
}
