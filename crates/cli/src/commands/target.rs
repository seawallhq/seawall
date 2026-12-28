//! `target setup <name>`: writes the file that the setup program of a server reads, with the name of the
//! target and the public read key. `protocol::setup_file` gives its form.
//!
//! The command reads the scope file and `read.pub`, which every account can read, so it needs no root. It
//! uses neither the gateway nor the record, so it ends with `fingerprint: unknown`. The file belongs to
//! the person who runs the command and has mode 0644, because it holds no secret. It never replaces a
//! file.
//!
//! Exit codes: 0 when the command wrote the file. 1 otherwise.

use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use protocol::setup_file::{MAX_SETUP_FILE, SetupFile};
use serde_json::Value;

use crate::commands::init::{at, sync_dir};
use crate::output::Outcome;

/// `target setup <name> [--scope <file>] [--keys <dir>] [--out <dir>]`.
pub(crate) fn setup(name: &str, scope: &Path, keys: &Path, out: &Path) -> Outcome {
    let targets = match gateway::scope::load(scope) {
        Ok(scope) => scope.targets,
        Err(detail) => return Outcome::failure("scope_invalid", detail, None),
    };
    if targets.iter().all(|target| target.name != name) {
        let detail = format!("{} has no target {name}", scope.display());
        return Outcome::failure("unknown_target", detail, None);
    }
    let public = keys.join("read.pub");
    let text = match read_key(&public) {
        Ok(text) => text,
        Err(e) => return Outcome::failure("io_error", at(&public)(e), None),
    };
    let Some(setup) = SetupFile::new(name, &text) else {
        let detail = format!(
            "{} is not the ssh-ed25519 key that seawall init writes",
            public.display()
        );
        return Outcome::failure("key_invalid", detail, None);
    };
    let path = out.join(format!("{name}.setup"));
    let mut file = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let detail = format!(
                "{} exists, and Seawall never replaces it. If an earlier run was interrupted, or \
                 the file has an old key, remove it and run the command again",
                path.display()
            );
            return Outcome::failure("already_exists", detail, None);
        }
        Err(e) => return Outcome::failure("io_error", at(&path)(e), None),
    };
    // The mode for a umask that takes a right away. A USB stick can refuse every mode.
    let _ = file.set_permissions(Permissions::from_mode(0o644));
    let written = file
        .write_all(setup.text().as_bytes())
        .and_then(|()| file.sync_all())
        .and_then(|()| sync_dir(out));
    if let Err(e) = written {
        let _ = fs::remove_file(&path);
        return Outcome::failure("io_error", at(&path)(e), None);
    }
    let file = path.display().to_string();
    Outcome::success(
        vec![
            ("target", Value::from(name)),
            ("file", Value::from(file.as_str())),
            ("read_key_fingerprint", Value::from(setup.fingerprint())),
        ],
        vec![
            format!("setup_file: {file}"),
            format!("read_key: {}", setup.fingerprint()),
        ],
        None,
    )
}

/// The text of the public key file. A file with more bytes than a setup file has is no key.
fn read_key(path: &Path) -> io::Result<String> {
    if !fs::metadata(path)?.is_file() {
        return Err(io::Error::other("it is no regular file"));
    }
    let mut text = String::new();
    File::open(path)?
        .take(MAX_SETUP_FILE as u64)
        .read_to_string(&mut text)?;
    Ok(text)
}
