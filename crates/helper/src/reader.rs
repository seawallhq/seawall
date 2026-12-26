//! The file reader: the service `files`. It can read every file of the target, so it does as little as
//! possible. It takes one path of a closed list and copies the bytes, or one id of a fixed folder and
//! copies the metadata of its entries. It starts no program, writes no file and parses nothing but the
//! lines of `/etc/shadow`, which leave it without their hashes.
//!
//! An answer starts with the line `found` or `absent`, so a file that does not exist never looks like
//! an empty one. The check service reads an answer with [`file_of`] and [`folder_of`].

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use protocol::parse::passwd_shadow;
use protocol::tables::{meta_folder, reader_gives};

use crate::fsops::{self, FsError, Meta};
use crate::way_in::MAX_INNER_ANSWER;

const SHADOW: &str = "/etc/shadow";
const FOUND: &[u8] = b"found\n";
const ABSENT: &[u8] = b"absent\n";
/// The most bytes of a file, and of the entries of a folder.
const MAX_BYTES: usize = MAX_INNER_ANSWER - 64;
/// The reason for a path that is anything but a regular file.
pub const NOT_REGULAR: &str = "it is not a regular file";

/// `read <path>`: the answer with the bytes of the file.
pub fn read(path: &str) -> Result<Vec<u8>, String> {
    read_in(Path::new("/"), path)
}

/// `meta <folder id>`: the answer with the entries of the folder.
pub fn meta(id: &str) -> Result<Vec<u8>, String> {
    let folder = meta_folder(id).ok_or("the folder is not on the list")?;
    meta_in(Path::new("/"), folder)
}

/// [`read`] in the folder `root`, which is `/` outside the tests.
fn read_in(root: &Path, path: &str) -> Result<Vec<u8>, String> {
    if !reader_gives(path) {
        return Err("the path is not on the list".to_string());
    }
    let opened = fsops::read_with_meta(&under(root, path), MAX_BYTES);
    let Some((meta, mut bytes)) = there(opened)? else {
        return Ok(ABSENT.to_vec());
    };
    visible(meta)?;
    if bytes.len() > MAX_BYTES {
        return Err("it is too large".to_string());
    }
    if path == SHADOW {
        let text = passwd_shadow::without_hashes(&String::from_utf8_lossy(&bytes));
        bytes = text.map_err(|e| e.to_string())?.into_bytes();
    }
    Ok([FOUND, &bytes].concat())
}

/// [`meta`] in the folder `root`. An entry is `<mode in octal> <owner> <group> <name>` and a zero
/// byte, which no name holds.
fn meta_in(root: &Path, folder: &str) -> Result<Vec<u8>, String> {
    let Some((meta, entries)) = there(fsops::list_meta(&under(root, folder)))? else {
        return Ok(ABSENT.to_vec());
    };
    visible(meta)?;
    let mut answer = FOUND.to_vec();
    for (name, meta) in entries {
        let fields = format!("{:o} {} {} ", meta.raw_mode(), meta.uid, meta.gid);
        answer.extend_from_slice(fields.as_bytes());
        answer.extend_from_slice(name.as_bytes());
        answer.push(0);
        if answer.len() > MAX_BYTES {
            return Err("it has too many entries".to_string());
        }
    }
    Ok(answer)
}

fn under(root: &Path, path: &str) -> std::path::PathBuf {
    root.join(path.trim_start_matches('/'))
}

/// `None` for a path that does not exist, and the reason for one that cannot be read. No reason names
/// the path.
fn there<T>(result: Result<T, FsError>) -> Result<Option<T>, String> {
    match result {
        Ok(found) => Ok(Some(found)),
        Err(FsError::Io(e)) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(FsError::NotRegular) => Err(NOT_REGULAR.to_string()),
        Err(FsError::Io(e)) => Err(format!("it cannot be opened: {e}")),
    }
}

/// systemd puts an empty file or folder of mode 0 over a path that a unit hides. Its text would look
/// like the one of a file that sets nothing.
fn visible(meta: Meta) -> Result<(), String> {
    if meta.mode == 0 {
        return Err("it is hidden".to_string());
    }
    Ok(())
}

/// The bytes in the answer to `read`, or `None` for a file that does not exist.
pub(crate) fn file_of(answer: &[u8]) -> Result<Option<&[u8]>, String> {
    if answer == ABSENT {
        return Ok(None);
    }
    let odd = || "the file reader gave an unexpected answer".to_string();
    answer.strip_prefix(FOUND).map(Some).ok_or_else(odd)
}

/// The entries of a folder by their names.
pub(crate) type Entries = BTreeMap<OsString, Meta>;

/// The entries in the answer to `meta`, or `None` for a folder that does not exist.
pub(crate) fn folder_of(answer: &[u8]) -> Result<Option<Entries>, String> {
    let Some(text) = file_of(answer)? else {
        return Ok(None);
    };
    let entry = |line: &[u8]| {
        let mut fields = line.splitn(4, |c| *c == b' ');
        let mut number = |radix| {
            let text = std::str::from_utf8(fields.next()?).ok()?;
            u32::from_str_radix(text, radix).ok()
        };
        let meta = Meta::from_raw(number(8)?, number(10)?, number(10)?);
        let name = fields.next().filter(|name| !name.is_empty())?;
        Some((OsStr::from_bytes(name).to_os_string(), meta))
    };
    let lines = text.split_inclusive(|c| *c == 0);
    let entries: Option<Entries> = lines.map(|line| entry(line.strip_suffix(&[0])?)).collect();
    let odd = || "the file reader gave an unexpected answer".to_string();
    entries.map(Some).ok_or_else(odd)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;

    use super::*;

    /// A folder in the place of `/`, removed on drop.
    struct Root(PathBuf);

    impl Root {
        fn new(name: &str) -> Self {
            let folder = format!("seawall-reader-{name}-{}", std::process::id());
            let root = std::env::temp_dir().canonicalize().unwrap().join(folder);
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir(&root).unwrap();
            Self(root)
        }

        fn file(&self, path: &str, bytes: impl AsRef<[u8]>, mode: u32) {
            let path = under(&self.0, path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, bytes).unwrap();
            self.mode(&path, mode);
        }

        fn mode(&self, path: &Path, mode: u32) {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        }

        fn read(&self, path: &str) -> Result<Option<Vec<u8>>, String> {
            let answer = read_in(&self.0, path)?;
            Ok(file_of(&answer)?.map(<[u8]>::to_vec))
        }
    }

    impl Drop for Root {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// The fault: a path that is given out and must not be, or a file that the reader cannot see and
    /// that it calls absent or empty.
    #[test]
    fn the_reader_gives_only_visible_files_of_its_list() {
        let root = Root::new("read");
        let text = b"a\xff\0\n";
        for path in [
            "/etc/sudoers",
            "/etc/security/opasswd",
            "/etc/chrony/chrony.keys",
            "/etc/ssh/ssh_host_rsa_key",
            "/etc/ssh/ssh_config",
            "/root/.ssh/id",
            "/run/systemd/journald.conf",
            "/target/a.conf",
        ] {
            root.file(path, text, 0o600);
        }
        assert_eq!(root.read("/etc/sudoers"), Ok(Some(text.to_vec())));
        assert_eq!(root.read("/etc/rsyslog.conf"), Ok(None));
        root.file("/etc/rsyslog.conf", "", 0o600);
        assert_eq!(root.read("/etc/rsyslog.conf"), Ok(Some(Vec::new())));
        let listed = Err("the path is not on the list".to_string());
        for path in [
            "/etc/security/opasswd",
            "/etc/chrony/chrony.keys",
            "/etc/ssh/ssh_host_rsa_key",
            "/etc/ssh/ssh_config",
            "/root/.ssh/id",
            "/etc/sudoers.d/../sudoers",
            "/run/systemd/journald.conf",
            "/run/systemd/journald.conf.d/a.conf",
        ] {
            assert_eq!(root.read(path), listed, "{path}");
        }
        // A link, a link in a folder of the path, a folder and a hidden file.
        let at = |path: &str| under(&root.0, path);
        symlink(at("/etc/sudoers"), at("/etc/profile")).unwrap();
        symlink(at("/target"), at("/etc/rsyslog.d")).unwrap();
        std::fs::create_dir(at("/etc/login.defs")).unwrap();
        root.file("/etc/bash.bashrc", "", 0);
        for (path, why) in [
            ("/etc/profile", "it cannot be opened"),
            ("/etc/rsyslog.d/a.conf", "it cannot be opened"),
            ("/etc/login.defs", NOT_REGULAR),
            // Root opens it and sees the mode, and another account cannot open it.
            ("/etc/bash.bashrc", "it "),
        ] {
            let refused = root.read(path).unwrap_err();
            assert!(refused.starts_with(why), "{path}: {refused}");
        }
        for (size, fits) in [(MAX_BYTES, true), (MAX_BYTES + 1, false)] {
            root.file("/etc/pam.d/su", vec![b'x'; size], 0o600);
            assert_eq!(root.read("/etc/pam.d/su").is_ok(), fits, "{size}");
        }
        root.file("/etc/shadow", "a:$6$seawall:1::::::\n", 0o640);
        let shadow = root.read("/etc/shadow").unwrap().unwrap();
        assert_eq!(shadow, b"a:sha512:1::::::\n");
        root.file("/etc/shadow", "a:$6$seawall\n", 0o640);
        let refused = root.read("/etc/shadow").unwrap_err();
        assert!(!refused.contains("seawall"), "{refused}");
    }

    /// The fault: a folder that cannot be read looks empty, or a name in it is lost.
    #[test]
    fn the_reader_describes_the_entries_of_a_folder() {
        let root = Root::new("meta");
        let folder = "/etc/ssl/private";
        let entries = || folder_of(&meta_in(&root.0, folder)?);
        assert_eq!(entries(), Ok(None));
        root.file("/etc/ssl/private/a b\n", "key", 0o640);
        let path = under(&root.0, folder);
        symlink("/nowhere", path.join("link")).unwrap();
        std::fs::create_dir(path.join(OsStr::from_bytes(b"\xff"))).unwrap();
        let found = entries().unwrap().unwrap();
        let names: Vec<&OsStr> = found.keys().map(OsString::as_os_str).collect();
        assert_eq!(
            names,
            [
                "a b\n".as_ref(),
                "link".as_ref(),
                OsStr::from_bytes(b"\xff")
            ]
        );
        for (name, meta) in &found {
            let seen = fsops::lstat_meta(&path.join(name)).unwrap();
            assert_eq!(seen.as_ref(), Some(meta));
        }
        root.mode(&path, 0);
        // Root reads the folder all the same, and another account does not.
        assert!(entries().is_err());
        root.mode(&path, 0o700);
        symlink(&path, under(&root.0, "/etc/audit")).unwrap();
        assert!(meta_in(&root.0, "/etc/audit").is_err());
        assert!(meta("../etc").is_err());
        for odd in [
            &b""[..],
            b"x",
            b"found\n1 2",
            b"found\n100644 0 0 a",
            b"found\n1 0 0 \0",
        ] {
            assert!(folder_of(odd).is_err(), "{odd:?}");
        }
    }
}
