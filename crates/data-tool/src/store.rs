//! The folder of the provider list: the lock, and a write that keeps the old list until every new
//! file is whole.

use std::fmt;
use std::fs::{self, File, TryLockError};
use std::io::{self, Write};
use std::path::Path;

use domain::data;

/// The open folder, locked for this run. The system frees the lock with the process.
struct Locked(File);

impl Drop for Locked {
    /// Closing the file is not enough while a process that is just starting has a copy of it.
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// Writes the files and then the file `date` into the folder. Each file gets its name only when all
/// are written, so a run that fails before that leaves the old files. The lock is on the open
/// folder, so it needs no file, and the system frees it with the process.
pub fn write(dir: &Path, files: &[(&str, &[u8])], date: &str) -> Result<(), String> {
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
    let folder = Locked(folder);
    let mut files = files.to_vec();
    files.push(("date", date.as_bytes()));
    for (name, bytes) in &files {
        let new = new_name(name);
        let write = || {
            let mut file = File::create(dir.join(&new))?;
            file.write_all(bytes)?;
            file.sync_all()
        };
        named(&new, write())?;
    }
    // A list that is half new must show the older of the two days. So the date gets its name last,
    // or first when it is before the day in the folder.
    if is_before_the_day_in(dir, date) {
        files.rotate_right(1);
    }
    for (name, _) in &files {
        let rename = || {
            // The names before this one reach the disk first, so the order also holds after a power
            // failure.
            folder.0.sync_all()?;
            fs::rename(dir.join(new_name(name)), dir.join(name))
        };
        named(name, rename()).map_err(|why| {
            format!("{why}. Some files can be new and others old: run the tool again")
        })?;
    }
    named(dir.display(), folder.0.sync_all())
}

/// Whether the date is before the one in the folder. A folder without a readable day has none.
fn is_before_the_day_in(dir: &Path, date: &str) -> bool {
    let Ok(old) = crate::read(&dir.join("date"), "date") else {
        return false;
    };
    match (data::parse_date(date), data::parse_date(&old)) {
        // Two days in this form compare as their texts do.
        (Ok(new), Ok(old)) => new < old,
        _ => false,
    }
}

fn new_name(name: &str) -> String {
    format!(".{name}.new")
}

fn named<T>(name: impl fmt::Display, result: io::Result<T>) -> Result<T, String> {
    result.map_err(|error| format!("{name}: {error}"))
}
