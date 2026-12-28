//! The check of the unit: an old systemd ignores a directive that it does not know, and a person can
//! change a unit. A service with a full `/run` could ask a daemon of the machine to act for it.

use std::fs;
use std::io;
use std::path::Path;

/// Whether `run`, which is `/run` outside the tests, holds nothing but `systemd` with nothing but
/// `incoming` in it, which some versions of systemd leave in the empty `/run` of a service.
pub fn check(run: &Path) -> Result<(), String> {
    let names = |folder: &Path| -> io::Result<Vec<_>> {
        let entries = fs::read_dir(folder)?;
        entries.map(|entry| Ok(entry?.file_name())).collect()
    };
    let holds_only = |folder: &Path, name: &str| match names(folder) {
        Ok(names) if names.iter().all(|found| found == name) => Ok(!names.is_empty()),
        Ok(_) => Err("sandbox_missing: /run is not empty".to_owned()),
        Err(_) => Err("sandbox_missing: /run cannot be listed".to_owned()),
    };
    if holds_only(run, "systemd")? {
        holds_only(&run.join("systemd"), "incoming")?;
    }
    Ok(())
}
