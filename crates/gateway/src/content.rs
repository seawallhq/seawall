//! The content store: files of one folder, each named by the SHA-256 of its bytes in lower-case
//! hexadecimal.
//!
//! The record is the index: a line names a file by its digest, and a file that no line names means
//! nothing. So a read checks the bytes against the name, and an edit of a file never passes for
//! the content that a line names.
//!
//! See docs/designs/models_local_operation.md, "The content store".

use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use gateway::scope::sum_hex;
use nix::fcntl::OFlag;
use sha2::{Digest, Sha256};

use crate::drafts::{MAX_TEXT, valid_digest};
use crate::log;

/// The end of the name of a file that is not finished, after its digest.
const NEW: &str = ".new";

/// The name of a file with these bytes.
pub fn digest(bytes: &[u8]) -> String {
    sum_hex(&Sha256::digest(bytes).into())
}

/// What [`write`] did.
#[derive(Debug, PartialEq, Eq)]
pub struct Stored {
    pub digest: String,
    /// Whether it wrote the file, because no file held the bytes. Otherwise the file stayed.
    pub written: bool,
}

/// Stores the bytes under their digest. When it returns, the file and its name are on disk.
///
/// A file that already holds the bytes stays, and it and the folder are synced again, for a sync
/// that failed in an earlier call. A file whose bytes do not match its name is replaced, so that a
/// damaged file does not make its content unusable for ever.
///
/// An error leaves no new file, with one exception: when the last sync of the folder fails, the
/// whole file is there under its digest, and it stays, because it can be content that a line names.
pub fn write(dir: &Path, bytes: &[u8]) -> io::Result<Stored> {
    let digest = digest(bytes);
    create_dir(dir)?;
    let path = dir.join(&digest);
    let written = !read_regular(&path).is_ok_and(|held| held == bytes);
    if written {
        let new = dir.join(format!("{digest}{NEW}"));
        // A call that stopped midway can have left it.
        remove(&new)?;
        if let Err(e) = write_new(&new, bytes).and_then(|()| fs::rename(&new, &path)) {
            if let Err(e) = remove(&new) {
                log::error(format_args!("removing {}: {e}", new.display()));
            }
            return Err(e);
        }
    } else {
        File::open(&path)?.sync_all()?;
    }
    sync_dir(dir)?;
    Ok(Stored { digest, written })
}

/// Removes each unfinished file that a gateway left when it was stopped in the middle of a write.
/// Only the start calls it, when no write runs. It touches no other name, and an error is only
/// logged, because the gateway also works without the folder. All errors of the entries give one
/// message, with the first of them, because the queue of the log has few places.
pub fn sweep(dir: &Path) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return,
        Err(e) => {
            log::error(format_args!("reading {}: {e}", dir.display()));
            return;
        }
    };
    let mut errors = 0;
    let mut first = None;
    for entry in entries {
        let swept = entry.and_then(|entry| {
            let name = entry.file_name();
            let digest = name.to_str().and_then(|name| name.strip_suffix(NEW));
            if digest.is_some_and(valid_digest) {
                remove(&entry.path())
            } else {
                Ok(())
            }
        });
        if let Err(e) = swept {
            errors += 1;
            first.get_or_insert(e);
        }
    }
    if let Some(e) = first {
        log::error(format_args!(
            "sweeping {}: {e} (errors: {errors})",
            dir.display()
        ));
    }
}

/// Writes a new file with these bytes and syncs it.
fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .open(path)?;
    // The umask does not decide the mode.
    file.set_permissions(Permissions::from_mode(0o640))?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Removes the file when it is there.
fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// The bytes that the digest names. `None` when there is no such file, it is not a regular file,
/// it is over the limit of a draft, it cannot be read or its bytes do not match. Standard error
/// then has one line that says why.
///
/// The digest is one of the record, never text of a caller, because it becomes a file name.
pub fn read(dir: &Path, digest: &str) -> Option<Vec<u8>> {
    let path = dir.join(digest);
    let why = match read_regular(&path) {
        Ok(bytes) if self::digest(&bytes) == digest => return Some(bytes),
        Ok(_) => "the bytes do not match the name".to_string(),
        Err(e) => e.to_string(),
    };
    log::error(format_args!("reading {}: {why}", path.display()));
    None
}

/// The bytes of a regular file of at most [`MAX_TEXT`] bytes. It does not follow a link, and it
/// does not wait on a pipe.
fn read_regular(path: &Path) -> io::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags((OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK).bits())
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_TEXT as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_TEXT {
        return Err(io::Error::other(format!("over {MAX_TEXT} bytes")));
    }
    Ok(bytes)
}

/// Creates the folder with mode 0750 when it is missing, and no parent of it. It syncs the parent
/// at each call, for a sync that failed in an earlier one.
fn create_dir(dir: &Path) -> io::Result<()> {
    match DirBuilder::new().mode(0o750).create(dir) {
        // The umask does not decide the mode.
        Ok(()) => fs::set_permissions(dir, Permissions::from_mode(0o750))?,
        Err(e) if e.kind() == ErrorKind::AlreadyExists && dir.is_dir() => {}
        Err(e) => return Err(e),
    }
    sync_dir(match dir.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    })
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::os::unix::fs::{MetadataExt, symlink};
    use std::path::PathBuf;

    /// A new temporary folder, which the caller removes, and the path of a store in it.
    fn store(name: &str) -> (PathBuf, PathBuf) {
        let tmp = std::env::temp_dir().join(format!("gwc-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let dir = tmp.join("content");
        (tmp, dir)
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort_unstable();
        names
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().mode() & 0o7777
    }

    #[test]
    fn a_file_has_the_name_of_its_bytes_and_the_modes_of_the_store() {
        let (tmp, dir) = store("write");
        let digest = write(&dir, b"abc").unwrap().digest;
        assert_eq!(
            digest,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(names(&dir), [digest.as_str()]);
        assert_eq!(mode(&dir), 0o750);
        assert_eq!(mode(&dir.join(&digest)), 0o640);
        assert_eq!(read(&dir, &digest).unwrap(), b"abc");
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn a_matching_file_is_kept_and_another_one_is_replaced() {
        let (tmp, dir) = store("keep");
        let Stored { digest, written } = write(&dir, b"abc").unwrap();
        assert!(written);
        let path = dir.join(&digest);
        let inode = fs::metadata(&path).unwrap().ino();
        assert!(!write(&dir, b"abc").unwrap().written);
        assert_eq!(fs::metadata(&path).unwrap().ino(), inode);
        fs::write(&path, b"abd").unwrap();
        assert_eq!(read(&dir, &digest), None);
        assert!(write(&dir, b"abc").unwrap().written);
        assert_eq!(read(&dir, &digest).unwrap(), b"abc");
        // A link to the right bytes is replaced by a file.
        let other = tmp.join("other");
        fs::write(&other, b"abc").unwrap();
        fs::remove_file(&path).unwrap();
        symlink(&other, &path).unwrap();
        assert_eq!(read(&dir, &digest), None);
        write(&dir, b"abc").unwrap();
        assert!(fs::symlink_metadata(&path).unwrap().is_file());
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn a_write_goes_on_after_a_call_that_stopped_midway() {
        let (tmp, dir) = store("leftover");
        let digest = digest(b"abc");
        // It stopped before the rename.
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join(format!("{digest}.new")), b"a").unwrap();
        assert_eq!(read(&dir, &digest), None);
        assert_eq!(write(&dir, b"abc").unwrap().digest, digest);
        assert_eq!(names(&dir), [digest.as_str()]);
        // It stopped after the rename, so the file is there.
        assert!(!write(&dir, b"abc").unwrap().written);
        assert_eq!(read(&dir, &digest).unwrap(), b"abc");
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn a_write_that_fails_leaves_no_new_file() {
        let (tmp, dir) = store("failed");
        let digest = digest(b"abc");
        // The new file is written, and then the rename over a folder fails.
        fs::create_dir_all(dir.join(&digest)).unwrap();
        assert!(write(&dir, b"abc").is_err());
        assert_eq!(names(&dir), [digest.as_str()]);
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn a_sweep_removes_only_unfinished_files() {
        let (tmp, dir) = store("sweep");
        // No folder is no error, and none is created.
        sweep(&dir);
        assert!(!dir.exists());
        let digest = write(&dir, b"abc").unwrap().digest;
        let other = self::digest(b"abd");
        fs::write(dir.join(format!("{digest}.new")), b"a").unwrap();
        fs::write(dir.join(format!("{other}.new")), b"").unwrap();
        // Names that no write makes. The folder cannot be removed, and the sweep goes on.
        fs::write(dir.join("notes.new"), b"a").unwrap();
        fs::write(dir.join(&other), b"damaged").unwrap();
        let folder = format!("{}.new", "0".repeat(64));
        fs::create_dir(dir.join(&folder)).unwrap();
        sweep(&dir);
        let mut left = [digest.as_str(), &other, "notes.new", &folder];
        left.sort_unstable();
        assert_eq!(names(&dir), left);
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn a_folder_that_cannot_be_used_is_an_error() {
        let (tmp, dir) = store("folder");
        // No parent is created.
        assert!(write(&dir.join("sub"), b"abc").is_err());
        assert!(!dir.exists());
        fs::write(&dir, b"a file").unwrap();
        assert!(write(&dir, b"abc").is_err());
        assert_eq!(fs::read(&dir).unwrap(), b"a file");
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn a_read_takes_only_a_regular_file_within_the_limit() {
        let (tmp, dir) = store("read");
        let most = vec![b'a'; MAX_TEXT];
        let digest = write(&dir, &most).unwrap().digest;
        assert_eq!(read(&dir, &digest).unwrap(), most);
        let over = vec![b'a'; MAX_TEXT + 1];
        let name = self::digest(&over);
        fs::write(dir.join(&name), &over).unwrap();
        assert_eq!(read(&dir, &name), None);
        let missing = self::digest(b"missing");
        assert_eq!(read(&dir, &missing), None);
        fs::create_dir(dir.join(&missing)).unwrap();
        assert_eq!(read(&dir, &missing), None);
        fs::remove_dir_all(tmp).unwrap();
    }
}
