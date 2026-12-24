//! The serial console of a range machine, as QEMU writes it to a file of the range host.
//!
//! `range/up.sh` names the file in `<run folder>/<machine>.console-file`. `firewall-persist` reads
//! it for two things: its last lines go into the log of a failed case, and [`reset_is_due`] tells a
//! machine that stopped after Linux had ended from one that hangs in its start or its shutdown.
//! Every part is portable and has unit tests on every host.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// How long the console must stay silent before [`reset_is_due`] holds.
pub const SILENCE: Duration = Duration::from_secs(60);

/// How many of the last lines of a console go into the log of a failed case.
const LAST_LINES: usize = 20;

/// The console file of the machine's present start.
pub fn console_file(run: &Path, machine: &str) -> Result<PathBuf, String> {
    let path = run.join(format!("{machine}.console-file"));
    std::fs::read_to_string(&path)
        .map(|text| PathBuf::from(text.trim_end_matches('\n')))
        .map_err(|e| format!("cannot read {}: {e}", path.display()))
}

/// The bytes of the file from an offset on.
pub fn read_from(path: &Path, offset: u64) -> Result<Vec<u8>, String> {
    let read = || {
        let mut file = File::open(path)?;
        if file.metadata()?.len() < offset {
            return Err(std::io::Error::other("the file is shorter than before"));
        }
        file.seek(SeekFrom::Start(offset))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        Ok(bytes)
    };
    read().map_err(|e| format!("cannot read the console {}: {e}", path.display()))
}

/// How long nothing has been written to the console file, by the file's own time. So the count starts
/// at the last byte, and not when somebody first looked. Zero when the time cannot be read or lies in
/// the future.
pub fn silent_for(path: &Path) -> Duration {
    std::fs::metadata(path)
        .and_then(|meta| meta.modified())
        .ok()
        .and_then(|written| SystemTime::now().duration_since(written).ok())
        .unwrap_or_default()
}

/// Whether the machine may be reset: what it wrote since its restart began ends with the kernel's
/// restart line, it has been silent for [`SILENCE`] since then, and it was not reset before. The
/// kernel writes that line last, so Linux has ended, and nothing of the next start has written to the
/// console. After any later byte, the fault can lie in the start of the machine, and a reset would
/// hide it.
pub fn reset_is_due(since: Option<&[u8]>, silent: Duration, was_reset: bool) -> bool {
    silent >= SILENCE && reset_can_come(since, was_reset)
}

/// Whether [`reset_is_due`] holds once the console has been silent for long enough.
pub fn reset_can_come(since: Option<&[u8]>, was_reset: bool) -> bool {
    !was_reset && since.is_some_and(ends_with_the_restart_line)
}

/// Whether the text ends with the full line `reboot: Restarting system` of the kernel, alone or
/// followed by `reboot: machine restart`. A halt or a power-off writes another line.
fn ends_with_the_restart_line(text: &[u8]) -> bool {
    let text = String::from_utf8_lossy(text);
    let Some(text) = text.strip_suffix('\n') else {
        return false;
    };
    let mut lines = text.rsplit('\n').map(kernel_message);
    match lines.next().flatten() {
        Some("reboot: Restarting system") => true,
        Some("reboot: machine restart") => {
            lines.next().flatten() == Some("reboot: Restarting system")
        }
        _ => false,
    }
}

/// The message of a kernel line, such as `[  888.357106] reboot: Restarting system`. `None` for any
/// other line.
fn kernel_message(line: &str) -> Option<&str> {
    let (time, message) = line
        .trim_end_matches('\r')
        .strip_prefix('[')?
        .split_once("] ")?;
    let time = time.trim_start();
    let is_time = !time.is_empty() && time.bytes().all(|c| c.is_ascii_digit() || c == b'.');
    is_time.then_some(message)
}

/// The line with a space for each control character. The firmware, the boot loader and systemd write
/// escape sequences, which could clear the terminal that shows the log.
pub fn printable(line: &str) -> String {
    line.replace(char::is_control, " ")
}

/// The last lines of a machine's console for a log, after a line that names them, or one line that
/// says why there are none.
pub fn last_lines(run: &Path, machine: &str) -> Vec<String> {
    let bytes = match console_file(run, machine).and_then(|path| read_from(&path, 0)) {
        Ok(bytes) => bytes,
        Err(e) => return vec![format!("{machine}: {e}")],
    };
    let text = String::from_utf8_lossy(&bytes);
    let all: Vec<&str> = text.lines().collect();
    let last = &all[all.len().saturating_sub(LAST_LINES)..];
    let mut lines = vec![format!(
        "the last {} lines of the console of {machine}:",
        last.len()
    )];
    lines.extend(
        last.iter()
            .map(|l| format!("  {}", printable(l.trim_end_matches('\r')))),
    );
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    const RESTART: &str = "[  888.357106] reboot: Restarting system\r\n";
    const MACHINE: &str = "[  888.357900] reboot: machine restart\r\n";

    fn due(text: &str, silent: u64) -> bool {
        reset_is_due(Some(text.as_bytes()), Duration::from_secs(silent), false)
    }

    #[test]
    fn a_reset_needs_the_restart_line_and_silence() {
        let shutdown = "[  OK  ] Reached target reboot.target.\r\n";
        for good in [
            RESTART.to_string(),
            format!("{shutdown}{RESTART}"),
            format!("{shutdown}{RESTART}{MACHINE}"),
        ] {
            assert!(due(&good, 60), "{good:?}");
            assert!(!due(&good, 59), "{good:?}");
            assert!(!reset_is_due(Some(good.as_bytes()), SILENCE, true));
        }
        for bad in [
            String::new(),
            shutdown.to_string(),
            MACHINE.to_string(),
            format!("{shutdown}{MACHINE}"),
            // The machine halted or powered off.
            "[  888.357106] reboot: System halted\r\n".to_string(),
            "[  888.357106] reboot: Power down\r\n".to_string(),
            // A later byte, of the firmware, the boot loader or the kernel.
            format!("{RESTART}\r\n"),
            format!("{RESTART}B"),
            format!("{RESTART}{MACHINE}BdsDxe: loading Boot0001\r\n"),
            format!("{RESTART}[    0.000000] Linux version 6.12\r\n"),
            // A line that QEMU has not written to its end, and one with more after it.
            "[  888.357106] reboot: Restarting sys".to_string(),
            "[  888.357106] reboot: Restarting system".to_string(),
            "[  888.357106] reboot: Restarting system with command 'x'\r\n".to_string(),
            // Not a line of the kernel.
            "reboot: Restarting system\r\n".to_string(),
            "[  OK  ] reboot: Restarting system\r\n".to_string(),
        ] {
            assert!(!due(&bad, 600), "{bad:?}");
        }
        assert!(!reset_is_due(None, Duration::from_secs(600), false));
    }

    #[test]
    fn the_silence_counts_from_the_last_write() {
        let scratch = crate::tools::Scratch::new().unwrap();
        let console = scratch.path.join("m.console");
        assert_eq!(silent_for(&console), Duration::ZERO);
        let file = File::create(&console).unwrap();
        assert!(silent_for(&console) < SILENCE);
        let written = |time| {
            file.set_modified(time).unwrap();
            silent_for(&console)
        };
        let silent = written(SystemTime::now() - Duration::from_secs(70));
        assert!(silent >= Duration::from_secs(70) && silent < Duration::from_secs(130));
        assert_eq!(
            written(SystemTime::now() + Duration::from_secs(600)),
            Duration::ZERO
        );
    }

    #[test]
    fn a_reset_can_come_before_the_silence_is_long_enough() {
        assert!(reset_can_come(Some(RESTART.as_bytes()), false));
        assert!(!reset_can_come(Some(RESTART.as_bytes()), true));
        assert!(!reset_can_come(
            Some(b"[    0.000000] Linux version\r\n"),
            false
        ));
        assert!(!reset_can_come(None, false));
    }

    #[test]
    fn a_console_file() {
        let scratch = crate::tools::Scratch::new().unwrap();
        let run = scratch.path.as_path();
        let console = run.join("m.variant.console");
        assert!(console_file(run, "m").is_err());
        assert_eq!(last_lines(run, "m").len(), 1);
        std::fs::write(
            run.join("m.console-file"),
            format!("{}\n", console.display()),
        )
        .unwrap();
        assert_eq!(console_file(run, "m").unwrap(), console);
        assert!(read_from(&console, 0).unwrap_err().contains("m.variant"));
        let lines = last_lines(run, "m");
        assert!(lines.len() == 1 && lines[0].starts_with("m: cannot read"));

        // The line of an earlier restart does not count.
        std::fs::write(&console, RESTART).unwrap();
        let from = RESTART.len() as u64;
        assert_eq!(read_from(&console, from).unwrap(), b"");
        assert!(!reset_is_due(
            Some(&read_from(&console, from).unwrap()),
            SILENCE,
            false
        ));
        assert!(read_from(&console, from + 1).is_err());

        let text: String = (0..25).map(|i| format!("line {i}\r\n")).collect();
        std::fs::write(&console, text).unwrap();
        let lines = last_lines(run, "m");
        assert_eq!(lines.len(), 21);
        assert_eq!(lines[0], "the last 20 lines of the console of m:");
        assert_eq!(lines[1], "  line 5");
        assert_eq!(lines[20], "  line 24");

        std::fs::write(&console, "\u{1b}[2J\u{1b}[01;01Hmenu\tone\r\n").unwrap();
        assert_eq!(last_lines(run, "m")[1], "   [2J [01;01Hmenu one");
    }
}
