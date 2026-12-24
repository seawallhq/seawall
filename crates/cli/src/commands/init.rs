//! `init`: the install of Seawall on the tool's machine, with its directories, its files and the
//! key pairs of the gateway and the executor. `probe key` writes its key pair with the same
//! `write_key_pair` and `roll_back`.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use nix::sys::stat::{Mode, fchmod};
use nix::unistd::{Gid, Uid, User, fchown};
use rand::Rng;
use serde_json::Value;
use ssh_key::{Algorithm, LineEnding, PrivateKey};

use crate::output::Outcome;
use crate::record::{record_reason, verify_twice};

/// What `init` created, so a failed run can remove it.
pub(crate) enum Created {
    Dir(PathBuf),
    File(PathBuf),
}

pub(crate) fn init(
    etc: &Path,
    keys: &Path,
    record: &Path,
    gateway_user: &str,
    executor_user: &str,
) -> Outcome {
    let gw = match lookup_user(gateway_user) {
        Ok(user) => user,
        Err(outcome) => return outcome,
    };
    let exec = match lookup_user(executor_user) {
        Ok(user) => user,
        Err(outcome) => return outcome,
    };
    let installation = etc.join("installation");
    for path in [
        installation.clone(),
        keys.join("gw"),
        keys.join("exec"),
        keys.join("read.pub"),
        keys.join("write.pub"),
    ] {
        if fs::symlink_metadata(&path).is_ok() {
            return Outcome::failure(
                "already_initialised",
                format!("{} exists already", path.display()),
                None,
            );
        }
    }
    let mut created = Vec::new();
    let written = match write_install(&mut created, etc, keys, &installation, gw, exec) {
        Ok(written) => written,
        Err(e) => {
            roll_back(&created);
            return Outcome::failure("io_error", e, None);
        }
    };
    let (id, read_pub, write_pub) = written;
    // The installation is done even when the record does not verify: `evidence verify` reports
    // the record.
    let (fingerprint, detail) = match fs::symlink_metadata(record) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            (Some(evidence::ZERO_FINGERPRINT.to_string()), None)
        }
        _ => match verify_twice(record) {
            Ok(fp) => (Some(fp), None),
            Err(e) => (None, Some(format!("{}: {e}", record_reason(&e)))),
        },
    };
    let mut outcome = Outcome::success(
        vec![
            ("installation", Value::from(id.as_str())),
            ("read_key", Value::from(read_pub.as_str())),
            ("write_key", Value::from(write_pub.as_str())),
            ("detail", detail.map_or(Value::Null, Value::from)),
        ],
        vec![
            format!("installation: {id}"),
            format!("read key: {read_pub}"),
            format!("write key: {write_pub}"),
        ],
        fingerprint,
    );
    if let Some(Value::String(text)) = outcome.json.get("detail") {
        outcome.error_text = Some(text.clone());
    }
    outcome
}

/// Removes what a failed run created, in reverse order, so a rerun starts clean. The list holds
/// only what the run itself made with an exclusive create, so nothing older is removed.
pub(crate) fn roll_back(created: &[Created]) {
    for item in created.iter().rev() {
        let _ = match item {
            Created::Dir(path) => fs::remove_dir(path),
            Created::File(path) => fs::remove_file(path),
        };
    }
}

/// A service user: its uid and its primary group.
#[derive(Clone, Copy)]
pub(crate) struct Owner {
    pub(crate) uid: Uid,
    gid: Gid,
}

pub(crate) fn lookup_user(name: &str) -> Result<Owner, Outcome> {
    match User::from_name(name) {
        Ok(Some(user)) => Ok(Owner {
            uid: user.uid,
            gid: user.gid,
        }),
        Ok(None) => Err(Outcome::failure(
            "unknown_user",
            format!("no user {name}"),
            None,
        )),
        Err(e) => Err(Outcome::failure(
            "io_error",
            format!("cannot look up the user {name}: {e}"),
            None,
        )),
    }
}

/// Writes the keys and then the installation identifier. Returns the identifier and the two
/// public key lines. Each thing it creates goes into `created` as soon as it exists.
fn write_install(
    created: &mut Vec<Created>,
    etc: &Path,
    keys: &Path,
    installation: &Path,
    gw: Owner,
    exec: Owner,
) -> Result<(String, String, String), String> {
    let dir_mode = Mode::from_bits_truncate(0o755);
    create_dirs(created, etc, dir_mode).map_err(at(etc))?;
    create_dirs(created, keys, dir_mode).map_err(at(keys))?;

    let key_dir_mode = Mode::from_bits_truncate(0o700);
    let mut public_lines = Vec::new();
    for (owner, folder, name, comment) in [
        (gw, "gw", "read", "seawall-read"),
        (exec, "exec", "write", "seawall-write"),
    ] {
        // A strict create: only the run that made the folder writes in it, so two runs at the same
        // time never share one.
        let path = keys.join(folder);
        create_dir(created, &path, key_dir_mode, Some(owner)).map_err(at(&path))?;
        public_lines.push(write_key_pair(created, keys, folder, owner, name, comment)?);
    }
    sync_dir(keys).map_err(at(keys))?;

    // The identifier goes last, so the file marks a finished init.
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    let id = uuid_v4(bytes);
    create_file(
        created,
        installation,
        Mode::from_bits_truncate(0o644),
        None,
        format!("{id}\n").as_bytes(),
    )
    .map_err(at(installation))?;
    sync_dir(etc).map_err(at(etc))?;
    let write_pub = public_lines.pop().unwrap_or_default();
    let read_pub = public_lines.pop().unwrap_or_default();
    Ok((id, read_pub, write_pub))
}

/// Writes a new Ed25519 key pair: the private key `<keys>/<folder>/<name>`, mode 0600 and owned by
/// `owner`, and the public key `<keys>/<name>.pub`, mode 0644 and owned by the user that runs the
/// command. The folder must exist. An existing file is an error and stays as it is. Returns the
/// public key line. The caller syncs `keys`.
pub(crate) fn write_key_pair(
    created: &mut Vec<Created>,
    keys: &Path,
    folder: &str,
    owner: Owner,
    name: &str,
    comment: &str,
) -> Result<String, String> {
    let folder = keys.join(folder);
    let mut key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
        .map_err(|e| format!("cannot make the {name} key: {e}"))?;
    key.set_comment(comment);
    let private = key
        .to_openssh(LineEnding::LF)
        .map_err(|e| format!("cannot encode the {name} key: {e}"))?;
    let path = folder.join(name);
    create_file(
        created,
        &path,
        Mode::from_bits_truncate(0o600),
        Some(owner),
        private.as_bytes(),
    )
    .map_err(at(&path))?;
    sync_dir(&folder).map_err(at(&folder))?;
    let public = key
        .public_key()
        .to_openssh()
        .map_err(|e| format!("cannot encode the {name} public key: {e}"))?;
    let path = keys.join(format!("{name}.pub"));
    create_file(
        created,
        &path,
        Mode::from_bits_truncate(0o644),
        None,
        format!("{public}\n").as_bytes(),
    )
    .map_err(at(&path))?;
    Ok(public)
}

/// Maps an I/O error to a text that names the path.
pub(crate) fn at(path: &Path) -> impl Fn(io::Error) -> String + '_ {
    move |e| format!("{}: {e}", path.display())
}

/// A UUID version 4 in lower case from 16 random bytes.
fn uuid_v4(mut b: [u8; 16]) -> String {
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// Creates `dir` and its missing parents with `mode`, recording each folder it creates.
fn create_dirs(created: &mut Vec<Created>, dir: &Path, mode: Mode) -> io::Result<()> {
    let mut missing = Vec::new();
    for ancestor in dir.ancestors() {
        if ancestor.as_os_str().is_empty() || fs::symlink_metadata(ancestor).is_ok() {
            break;
        }
        missing.push(ancestor);
    }
    for folder in missing.into_iter().rev() {
        create_dir(created, folder, mode, None)?;
        sync_dir(parent_of(folder))?;
    }
    Ok(())
}

/// Creates one folder, records it, sets its mode with `fchmod` so the umask cannot change it, and
/// its owner when one is given. The folder is recorded straight after it is made, so a failed
/// later step leaves it for the rollback.
pub(crate) fn create_dir(
    created: &mut Vec<Created>,
    dir: &Path,
    mode: Mode,
    owner: Option<Owner>,
) -> io::Result<()> {
    DirBuilder::new().mode(0o700).create(dir)?;
    created.push(Created::Dir(dir.to_path_buf()));
    let f = File::open(dir)?;
    if let Some(owner) = owner {
        fchown(&f, Some(owner.uid), Some(owner.gid))?;
    }
    fchmod(&f, mode)?;
    Ok(())
}

/// Creates a new file with `O_CREAT | O_EXCL`, records it, sets its owner and mode, writes it
/// and syncs it.
fn create_file(
    created: &mut Vec<Created>,
    path: &Path,
    mode: Mode,
    owner: Option<Owner>,
    contents: &[u8],
) -> io::Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    created.push(Created::File(path.to_path_buf()));
    if let Some(owner) = owner {
        fchown(&f, Some(owner.uid), Some(owner.gid))?;
    }
    fchmod(&f, mode)?;
    f.write_all(contents)?;
    f.sync_all()
}

pub(crate) fn parent_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_is_version_4() {
        for bytes in [[0u8; 16], [0xffu8; 16], [0x5au8; 16]] {
            let id = uuid_v4(bytes);
            assert_eq!(id.len(), 36, "{id}");
            assert_eq!(&id[14..15], "4", "{id}");
            assert!(["8", "9", "a", "b"].contains(&&id[19..20]), "{id}");
            assert_eq!(id, id.to_lowercase());
            for i in [8, 13, 18, 23] {
                assert_eq!(&id[i..i + 1], "-", "{id}");
            }
        }
        let mut bytes = [0u8; 16];
        rand::rng().fill_bytes(&mut bytes);
        let id = uuid_v4(bytes);
        assert_eq!(&id[14..15], "4");
    }
}
