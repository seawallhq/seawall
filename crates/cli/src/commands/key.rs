//! The approver's key commands of `seawall`: `key create` and `key show`. The design is
//! docs/designs/check_library.md, "Approver-signed plans", "The approver's key".
//!
//! `key create` writes an Ed25519 key pair in OpenSSH form, encrypted with a passphrase, with the
//! key id as the key's comment. `key show` prints the approver line `<key id> <key type> <base64
//! public key> <user>` from the `.pub` file. Neither command reads the record or the gateway, so
//! both end with `fingerprint: unknown`.
//!
//! Exit codes: 0 when the command wrote the key pair or printed the line. 1 otherwise.

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, IsTerminal, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde_json::Value;
use ssh_key::{Algorithm, LineEnding, PrivateKey, PublicKey};

use crate::output::Outcome;

/// The key file under the home folder when `--key` is not given.
pub(crate) const DEFAULT_KEY: &str = ".config/seawall/approver_ed25519";

/// The largest key file that the commands read: an OpenSSH key file is a few hundred bytes.
pub(crate) const MAX_KEY_FILE: u64 = 64 * 1024;

/// The key file: `key` when given, else [`DEFAULT_KEY`] under `$HOME`. An error is the text
/// for `key_invalid`.
pub(crate) fn key_path(key: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(key) = key {
        return Ok(key.to_path_buf());
    }
    match std::env::var_os("HOME") {
        Some(home) if !home.is_empty() => Ok(PathBuf::from(home).join(DEFAULT_KEY)),
        _ => Err("HOME is not set: give the key file with --key".into()),
    }
}

/// The `.pub` file next to the key file.
pub(crate) fn public_path(key: &Path) -> PathBuf {
    let mut name = key.as_os_str().to_os_string();
    name.push(".pub");
    PathBuf::from(name)
}

/// Prompts on the terminal and reads a passphrase without echo. `rpassword` opens `/dev/tty`, so
/// this never reads a pipe on standard input.
pub(crate) fn prompt_passphrase(prompt: &str) -> Result<String, String> {
    rpassword::prompt_password(prompt).map_err(|e| format!("cannot read the passphrase: {e}"))
}

/// Reads a passphrase of `key create`. From a terminal it prompts and reads without echo. When standard input is
/// not a terminal, it reads one line of standard input, without the prompt: a script or a test
/// gives one line for each prompt.
pub(crate) fn read_passphrase(prompt: &str) -> Result<String, String> {
    if io::stdin().is_terminal() {
        return prompt_passphrase(prompt);
    }
    let mut line = String::new();
    let n = io::stdin()
        .read_line(&mut line)
        .map_err(|e| format!("cannot read the passphrase: {e}"))?;
    if n == 0 {
        return Err("standard input ended before the passphrase".into());
    }
    let line = line.strip_suffix('\n').unwrap_or(&line);
    Ok(line.strip_suffix('\r').unwrap_or(line).to_string())
}

/// Reads a whole regular file of at most `max` bytes.
pub(crate) fn read_small(path: &Path, max: u64) -> Result<Vec<u8>, String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
        .open(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    let mut bytes = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if bytes.len() as u64 > max {
        return Err(format!("{} is larger than {max} bytes", path.display()));
    }
    Ok(bytes)
}

/// The name of the user that runs the command.
fn user_name() -> Result<String, String> {
    match nix::unistd::User::from_uid(nix::unistd::getuid()) {
        Ok(Some(user)) => Ok(user.name),
        Ok(None) => Err("the user that runs the command has no name".into()),
        Err(e) => Err(format!(
            "cannot look up the user that runs the command: {e}"
        )),
    }
}

/// Writes a new file with this mode, which the umask does not narrow. It refuses an existing
/// file or link.
fn write_new(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)?;
    file.set_permissions(fs::Permissions::from_mode(mode))?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// `key create --id <key id> [--key <file>]`.
pub(crate) fn create(key: Option<&Path>, id: &str) -> Outcome {
    let path = match key_path(key) {
        Ok(path) => path,
        Err(detail) => return Outcome::failure("key_invalid", detail, None),
    };
    let public = public_path(&path);
    for file in [&path, &public] {
        if fs::symlink_metadata(file).is_ok() {
            return Outcome::failure(
                "key_exists",
                format!(
                    "{} exists: the command never replaces a key",
                    file.display()
                ),
                None,
            );
        }
    }
    let first = match read_passphrase("Passphrase for the new key: ") {
        Ok(first) => first,
        Err(detail) => return Outcome::failure("passphrase_unreadable", detail, None),
    };
    if first.is_empty() {
        return Outcome::failure(
            "passphrase_empty",
            "the key needs a passphrase".into(),
            None,
        );
    }
    let second = match read_passphrase("The same passphrase again: ") {
        Ok(second) => second,
        Err(detail) => return Outcome::failure("passphrase_unreadable", detail, None),
    };
    if first != second {
        return Outcome::failure(
            "passphrase_mismatch",
            "the two passphrases differ".into(),
            None,
        );
    }
    let user = match user_name() {
        Ok(user) => user,
        Err(detail) => return Outcome::failure("key_write_failed", detail, None),
    };
    let written = (|| -> Result<String, String> {
        let mut key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
            .map_err(|e| format!("cannot make the key: {e}"))?;
        key.set_comment(id);
        let encrypted = key
            .encrypt(&mut rand::rng(), first.as_bytes())
            .map_err(|e| format!("cannot encrypt the key: {e}"))?;
        let private = encrypted
            .to_openssh(LineEnding::LF)
            .map_err(|e| format!("cannot encode the key: {e}"))?;
        let public_line = key
            .public_key()
            .to_openssh()
            .map_err(|e| format!("cannot encode the public key: {e}"))?;
        if let Some(folder) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(folder)
                .map_err(|e| format!("cannot create {}: {e}", folder.display()))?;
        }
        write_new(&path, private.as_bytes(), 0o600)
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        if let Err(e) = write_new(&public, format!("{public_line}\n").as_bytes(), 0o644) {
            let _ = fs::remove_file(&path);
            return Err(format!("cannot write {}: {e}", public.display()));
        }
        Ok(public_line)
    })();
    let public_line = match written {
        Ok(written) => written,
        Err(detail) => return Outcome::failure("key_write_failed", detail, None),
    };
    let Some(line) = approver_line(&public_line, &user) else {
        return Outcome::failure(
            "key_write_failed",
            "the public key line has no key id".into(),
            None,
        );
    };
    let mut outcome = show_outcome(&public, &line);
    outcome.lines.insert(0, format!("key: {}", path.display()));
    outcome
        .json
        .insert("key".into(), Value::from(path.display().to_string()));
    outcome
}

/// The fields of an approver line.
struct ApproverLine {
    id: String,
    key_type: String,
    base64: String,
    user: String,
}

impl ApproverLine {
    fn text(&self) -> String {
        format!(
            "{} {} {} {}",
            self.id, self.key_type, self.base64, self.user
        )
    }
}

/// The approver line of an OpenSSH public key line `<type> <base64> <key id>`, or `None` when
/// the comment is not a key id.
fn approver_line(public_line: &str, user: &str) -> Option<ApproverLine> {
    let mut words = public_line.split(' ');
    let key_type = words.next()?;
    let base64 = words.next()?;
    let id = words.next()?;
    if words.next().is_some() || !protocol::sshsig::valid_key_id(id) {
        return None;
    }
    Some(ApproverLine {
        id: id.to_string(),
        key_type: key_type.to_string(),
        base64: base64.to_string(),
        user: user.to_string(),
    })
}

fn show_outcome(public: &Path, line: &ApproverLine) -> Outcome {
    Outcome::success(
        vec![
            ("public_key_file", Value::from(public.display().to_string())),
            ("key_id", Value::from(line.id.as_str())),
            ("key_type", Value::from(line.key_type.as_str())),
            ("public_key", Value::from(line.base64.as_str())),
            ("user", Value::from(line.user.as_str())),
            ("line", Value::from(line.text())),
        ],
        vec![
            format!("public key: {}", public.display()),
            format!("approver: {}", line.text()),
        ],
        None,
    )
}

/// `key show [--key <file>]`: the approver line of the `.pub` file next to the key file.
pub(crate) fn show(key: Option<&Path>) -> Outcome {
    let line = (|| -> Result<(PathBuf, ApproverLine), String> {
        let public = public_path(&key_path(key)?);
        let bytes = read_small(&public, MAX_KEY_FILE)?;
        let text =
            String::from_utf8(bytes).map_err(|_| format!("{} is not UTF-8", public.display()))?;
        let parsed = PublicKey::from_openssh(text.trim_end())
            .map_err(|e| format!("{} is not an OpenSSH public key: {e}", public.display()))?;
        if !matches!(
            parsed.algorithm(),
            Algorithm::Ed25519 | Algorithm::SkEd25519
        ) {
            return Err(format!(
                "{} is a {} key: an approver key is ssh-ed25519 or sk-ssh-ed25519@openssh.com",
                public.display(),
                parsed.algorithm()
            ));
        }
        let encoded = parsed
            .to_openssh()
            .map_err(|e| format!("cannot encode the public key: {e}"))?;
        let line = approver_line(&encoded, &user_name()?).ok_or_else(|| {
            format!(
                "the comment of {} is not a key id (1 to 32 of a-z, 0-9 and -, not starting with -)",
                public.display()
            )
        })?;
        Ok((public, line))
    })();
    match line {
        Ok((public, line)) => show_outcome(&public, &line),
        Err(detail) => Outcome::failure("key_invalid", detail, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_approver_line_needs_a_key_id_comment() {
        let line = approver_line("ssh-ed25519 AAAA alice-laptop", "alice").unwrap();
        assert_eq!(line.text(), "alice-laptop ssh-ed25519 AAAA alice");
        for public in [
            "ssh-ed25519 AAAA",
            "ssh-ed25519 AAAA Alice",
            "ssh-ed25519 AAAA alice@host",
            "ssh-ed25519 AAAA -alice",
            "ssh-ed25519 AAAA alice laptop",
        ] {
            assert!(approver_line(public, "alice").is_none(), "{public}");
        }
    }

    #[test]
    fn the_public_file_is_next_to_the_key() {
        assert_eq!(
            public_path(Path::new("/a/approver_ed25519")),
            PathBuf::from("/a/approver_ed25519.pub")
        );
    }
}
