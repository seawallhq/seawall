//! The folder of the provider list: the lock, and a write that keeps the old list until every new
//! file is whole.

use std::fmt;
use std::fs::{self, File, TryLockError};
use std::io::{self, Write};
use std::path::Path;

/// Writes the files into the folder, in their order. Each file gets its name only when all are
/// written, so a run that fails before that leaves the old files. The lock is on the open folder,
/// so it needs no file, and the system frees it with the process.
pub fn write(dir: &Path, files: &[(&str, &[u8])]) -> Result<(), String> {
    let folder = named(dir.display(), File::open(dir))?;
    match folder.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => {
            return Err(format!(
                "{}: another run writes to this folder",
                dir.display()
            ));
        }
        Err(TryLockError::Error(error)) => return named(dir.display(), Err(error)),
    }
    for (name, bytes) in files {
        let new = new_name(name);
        let write = || {
            let mut file = File::create(dir.join(&new))?;
            file.write_all(bytes)?;
            file.sync_all()
        };
        named(&new, write())?;
    }
    for (name, _) in files {
        let rename = || {
            // The names before this one reach the disk first, so the last file is never the only
            // new one after a power failure.
            folder.sync_all()?;
            fs::rename(dir.join(new_name(name)), dir.join(name))
        };
        named(name, rename()).map_err(|why| {
            format!("{why}. Some files can be new and others old: run the tool again")
        })?;
    }
    named(dir.display(), folder.sync_all())
}

fn new_name(name: &str) -> String {
    format!(".{name}.new")
}

fn named<T>(name: impl fmt::Display, result: io::Result<T>) -> Result<T, String> {
    result.map_err(|error| format!("{name}: {error}"))
}
