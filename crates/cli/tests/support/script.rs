//! Writes a script that a test starts.

use std::path::Path;
use std::process::Command;

/// Writes an executable script. A child process writes it, so this process never has the file open
/// for writing. Otherwise a process that another thread starts at that moment has a copy of the
/// open file until its own exec, and Linux refuses to start the script: "Text file busy".
pub fn write_script(path: &Path, text: &str) {
    let status = Command::new("sh")
        .args(["-c", r#"printf '%s' "$2" >"$1" && chmod 755 "$1""#, "sh"])
        .arg(path)
        .arg(text)
        .status()
        .expect("sh");
    assert!(status.success(), "cannot write {}", path.display());
}
