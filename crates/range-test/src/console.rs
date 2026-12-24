//! The serial console of a range machine, as QEMU writes it to a file of the range host.
//!
//! `range/up.sh` names the file in `<run folder>/<machine>.console-file`. `firewall-persist` reads
//! the file only after a failure, and prints its last lines into the log.
//! Every part is portable and has unit tests on every host.

use std::path::{Path, PathBuf};

/// How many of the last lines of a console go into the log of a failed case.
const LAST_LINES: usize = 20;

/// The console file of the machine's present start.
fn console_file(run: &Path, machine: &str) -> Result<PathBuf, String> {
    let path = run.join(format!("{machine}.console-file"));
    std::fs::read_to_string(&path)
        .map(|text| PathBuf::from(text.trim_end_matches('\n')))
        .map_err(|e| format!("cannot read {}: {e}", path.display()))
}

/// The line with a space for each control character. The firmware, the boot loader and systemd write
/// escape sequences, which could clear the terminal that shows the log.
pub fn printable(line: &str) -> String {
    line.replace(char::is_control, " ")
}

/// The last lines of a machine's console for a log, after a line that names them, or one line that
/// says why there are none.
pub fn last_lines(run: &Path, machine: &str) -> Vec<String> {
    let read = console_file(run, machine).and_then(|path| {
        std::fs::read(&path).map_err(|e| format!("cannot read the console {}: {e}", path.display()))
    });
    let bytes = match read {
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
        let lines = last_lines(run, "m");
        assert!(lines.len() == 1 && lines[0].starts_with("m: cannot read the console"));
        assert!(lines[0].contains("m.variant.console"), "{lines:?}");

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
