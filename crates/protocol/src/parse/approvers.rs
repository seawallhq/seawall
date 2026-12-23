//! The approvers file of a target, `/etc/seawall-target/approvers`, and the value of the fact
//! `approver_keys` ("Approver-signed plans" of docs/designs/check_library.md).
//!
//! [`parse`] reads the file's text only. The checks of the file itself (it exists, is a regular
//! file, is owned by root and is writable by root only) are the helper's, which reports them with
//! the reasons `missing`, `not_regular`, `bad_owner` and `bad_mode` of [`ApproversError`].

use crate::facts::MAX_OUTPUT;
use crate::sshsig::{KeyId, PublicKey, base64_decode};

/// The line that makes the target take hardware keys only. A key line has at least three fields, so
/// the text is still a legal key id.
pub const HARDWARE_KEYS_ONLY: &str = "hardware-keys-only";

/// The most key lines of the file.
pub const MAX_APPROVERS: usize = 64;

/// The reasons of an invalid approvers file, in the order of [`ApproversError`]. The fact prints
/// `invalid <reason>`.
pub const REASONS: [&str; 10] = [
    "bad_line",
    "too_many",
    "duplicate_id",
    "duplicate_key",
    "too_big",
    "missing",
    "not_regular",
    "bad_owner",
    "bad_mode",
    "file_key",
];

/// An enrolled key: its id and its public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approver {
    /// The key id, chosen by the approver.
    pub id: KeyId,
    /// The public key.
    pub key: PublicKey,
}

/// A valid approvers file.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ApproversFile {
    /// Whether the file has the line [`HARDWARE_KEYS_ONLY`]. No key is then an `ssh-ed25519` key.
    pub hardware_keys_only: bool,
    /// The enrolled keys, in file order.
    pub keys: Vec<Approver>,
}

/// Why the approvers file is invalid. Every `apply` is then refused with
/// `approvers_file_invalid`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApproversError {
    /// A line that is neither a comment, nor a key line, nor the first line
    /// [`HARDWARE_KEYS_ONLY`], or text that does not end in a line feed.
    BadLine,
    /// More than [`MAX_APPROVERS`] key lines.
    TooMany,
    /// A key id on two lines.
    DuplicateId,
    /// The same public key under two ids.
    DuplicateKey,
    /// More than [`MAX_OUTPUT`] bytes.
    TooBig,
    /// The file does not exist.
    Missing,
    /// The path is a link or not a regular file.
    NotRegular,
    /// The file is not owned by root.
    BadOwner,
    /// The file is writable by its group or by others.
    BadMode,
    /// An `ssh-ed25519` key in a file with the line [`HARDWARE_KEYS_ONLY`].
    FileKey,
}

impl ApproversError {
    /// The reason, one of [`REASONS`].
    pub fn reason(self) -> &'static str {
        REASONS[self as usize]
    }
}

/// The enrolled keys of the approvers file's text, and whether it takes hardware keys only.
///
/// A line is `#` and anything, or `<key id> <key type> <base64 public key>` with an optional
/// ` <comment>`, the fields separated by one space. The key type is `ssh-ed25519` or
/// `sk-ssh-ed25519@openssh.com` and is the type inside the blob. The text is printable ASCII,
/// each line ends in a line feed, and an empty line is `bad_line`.
///
/// One line, anywhere in the file, can be exactly [`HARDWARE_KEYS_ONLY`]. An `ssh-ed25519` key
/// anywhere in such a file is `file_key`. The check is on the key type: it cannot tell whether a
/// key lives in a device.
pub fn parse(text: &[u8]) -> Result<ApproversFile, ApproversError> {
    if text.len() > MAX_OUTPUT {
        return Err(ApproversError::TooBig);
    }
    if text.is_empty() {
        return Ok(ApproversFile::default());
    }
    if !text
        .iter()
        .all(|&c| c == b'\n' || (0x20..=0x7e).contains(&c))
    {
        return Err(ApproversError::BadLine);
    }
    let text = std::str::from_utf8(text).map_err(|_| ApproversError::BadLine)?;
    let body = text.strip_suffix('\n').ok_or(ApproversError::BadLine)?;
    let mut hardware_keys_only = false;
    let mut approvers: Vec<Approver> = Vec::new();
    for line in body.split('\n') {
        if line.starts_with('#') {
            continue;
        }
        if line == HARDWARE_KEYS_ONLY && !hardware_keys_only {
            hardware_keys_only = true;
            continue;
        }
        // A second line `hardware-keys-only` is no key line, so it is `bad_line` here.
        let approver = key_line(line).ok_or(ApproversError::BadLine)?;
        if approvers.len() == MAX_APPROVERS {
            return Err(ApproversError::TooMany);
        }
        if approvers.iter().any(|a| a.id == approver.id) {
            return Err(ApproversError::DuplicateId);
        }
        if approvers.iter().any(|a| a.key == approver.key) {
            return Err(ApproversError::DuplicateKey);
        }
        approvers.push(approver);
    }
    // After the loop, so the place of the line in the file does not matter.
    if hardware_keys_only
        && approvers
            .iter()
            .any(|a| matches!(a.key, PublicKey::Ed25519(_)))
    {
        return Err(ApproversError::FileKey);
    }
    Ok(ApproversFile {
        hardware_keys_only,
        keys: approvers,
    })
}

/// The key of a key line, if the line has the form.
fn key_line(line: &str) -> Option<Approver> {
    let mut fields = line.splitn(4, ' ');
    let (id, key_type, b64) = (fields.next()?, fields.next()?, fields.next()?);
    if fields.next().is_some_and(str::is_empty) {
        return None;
    }
    let key = PublicKey::from_blob(&base64_decode(b64.as_bytes())?)?;
    (key.key_type() == key_type).then_some(Approver {
        id: KeyId::new(id)?,
        key,
    })
}

/// The value of the fact `approver_keys`: `<key id> <fingerprint>` per key in file order, one per
/// line, or `none` when no key is enrolled. The line [`HARDWARE_KEYS_ONLY`] comes before the keys
/// when the file has it.
pub fn approver_keys_value(file: &ApproversFile) -> String {
    if file.keys.is_empty() {
        return "none".to_string();
    }
    let choice = file
        .hardware_keys_only
        .then(|| HARDWARE_KEYS_ONLY.to_string());
    let keys = file
        .keys
        .iter()
        .map(|a| format!("{} {}", a.id, a.key.fingerprint()));
    choice
        .into_iter()
        .chain(keys)
        .collect::<Vec<_>>()
        .join("\n")
}
