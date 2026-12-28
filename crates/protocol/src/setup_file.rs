//! The setup file: what `seawall target setup` writes on the tool's machine and `seawall-setup` reads
//! on the server. It has the name of the target and the public read key, and no secret.
//!
//! The text has exactly three lines, each with a line feed at its end:
//!
//! ```text
//! seawall-setup 1
//! target <name>
//! read_key ssh-ed25519 <base64>
//! ```
//!
//! [`SetupFile::parse`] refuses every other text, so the file cannot add an option, a second key or a
//! comment to the key file of the server. A file with one more key gets another number in its first line.

use std::fmt;

use crate::plan_block::valid_target_name;
use crate::recipe::HELPER_PATH;
use crate::sshsig::{PublicKey, SSH_ED25519, base64_decode};

/// The first line of a setup file of this version.
pub const FIRST_LINE: &str = "seawall-setup 1";

/// The most bytes of a setup file.
pub const MAX_SETUP_FILE: usize = 4096;

/// The account that the read key logs in to. It is also the comment of the key, as `seawall init`
/// writes it.
pub const READ_ACCOUNT: &str = "seawall-read";

/// Why a text is not a setup file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupFileError {
    /// The text has more than [`MAX_SETUP_FILE`] bytes.
    TooLong,
    /// The first line is not [`FIRST_LINE`].
    Version,
    /// The text is not the three lines, or one has another form.
    Form,
}

impl fmt::Display for SetupFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLong => "it has more than 4096 bytes",
            Self::Version => "its first line is not \"seawall-setup 1\"",
            Self::Form => {
                "it is not the three lines that seawall target setup writes, or it was cut off"
            }
        })
    }
}

impl std::error::Error for SetupFileError {}

/// A setup file: the name of the target and the read key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupFile {
    target: String,
    /// The base64 of the key, which decodes to an `ssh-ed25519` key.
    read_key: String,
    fingerprint: String,
}

impl SetupFile {
    /// The setup file for a target and the text of a public key file, such as `read.pub`: one line
    /// `ssh-ed25519 <base64>` with an optional comment, which is dropped. `None` when the name or the
    /// key has another form.
    pub fn new(target: &str, public_key: &str) -> Option<Self> {
        let line = public_key.strip_suffix('\n').unwrap_or(public_key);
        if line.contains('\n') {
            return None;
        }
        let mut fields = line.splitn(3, ' ');
        let (key_type, base64) = (fields.next()?, fields.next()?);
        Self::of_fields(target, key_type, base64)
    }

    fn of_fields(target: &str, key_type: &str, base64: &str) -> Option<Self> {
        let key = PublicKey::from_blob(&base64_decode(base64.as_bytes())?)?;
        let fits = valid_target_name(target)
            && key_type == SSH_ED25519
            && matches!(key, PublicKey::Ed25519(_));
        fits.then(|| Self {
            target: target.to_string(),
            read_key: base64.to_string(),
            fingerprint: key.fingerprint(),
        })
    }

    /// The setup file with these bytes.
    pub fn parse(bytes: &[u8]) -> Result<Self, SetupFileError> {
        if bytes.len() > MAX_SETUP_FILE {
            return Err(SetupFileError::TooLong);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| SetupFileError::Form)?;
        let lines: Vec<&str> = text.split('\n').collect();
        if lines.first() != Some(&FIRST_LINE) {
            return Err(SetupFileError::Version);
        }
        // The last line feed leaves an empty text after it.
        let &[_, target, key, ""] = lines.as_slice() else {
            return Err(SetupFileError::Form);
        };
        let fields = || {
            let target = target.strip_prefix("target ")?;
            let (key_type, base64) = key.strip_prefix("read_key ")?.split_once(' ')?;
            Self::of_fields(target, key_type, base64)
        };
        fields().ok_or(SetupFileError::Form)
    }

    /// The text of the file.
    pub fn text(&self) -> String {
        format!(
            "{FIRST_LINE}\ntarget {}\nread_key {SSH_ED25519} {}\n",
            self.target, self.read_key
        )
    }

    /// The name of the target in the scope file.
    pub fn target(&self) -> &str {
        &self.target
    }

    /// The fingerprint of the read key, as `ssh-keygen -l` prints it.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// The line of `authorized_keys` for the read key, without its line feed. The key can start the
    /// front part of the helper and nothing else.
    pub fn authorized_key(&self) -> String {
        format!(
            "restrict,command=\"set -f; exec {HELPER_PATH} ask $SSH_ORIGINAL_COMMAND\" \
             {SSH_ED25519} {} {READ_ACCOUNT}",
            self.read_key
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea";

    /// A text that is not exactly what the tool writes could put an option or a second key into the
    /// key file of the server, and a cut file could lose a part of the key.
    #[test]
    fn only_the_written_form_is_read() {
        let file = SetupFile::new("web-1", &format!("ssh-ed25519 {KEY} any comment\n")).unwrap();
        let text = file.text();
        assert_eq!(SetupFile::parse(text.as_bytes()), Ok(file.clone()));
        assert_eq!(
            file.authorized_key(),
            format!(
                "restrict,command=\"set -f; exec /usr/local/sbin/seawall-helper ask \
                 $SSH_ORIGINAL_COMMAND\" ssh-ed25519 {KEY} seawall-read"
            )
        );
        let key_line = format!("read_key ssh-ed25519 {KEY}");
        let sk = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAINdamAGC\
                  sQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1EaAAAABHNzaDo=";
        for (what, text) in [
            (
                "an option",
                text.replace("ssh-ed25519", "command=\"id\" ssh-ed25519"),
            ),
            ("a second key", format!("{text}{key_line}\n")),
            ("a comment", text.replace(KEY, &format!("{KEY} x"))),
            (
                "another key type",
                text.replace(&format!("ssh-ed25519 {KEY}"), sk),
            ),
            (
                "a type that is not that of the key",
                text.replace("ssh-ed25519", "ssh-rsa"),
            ),
            (
                "an unknown line",
                text.replace("target ", "write_key x\ntarget "),
            ),
            (
                "another order",
                format!("{FIRST_LINE}\n{key_line}\ntarget web-1\n"),
            ),
            ("a missing last line feed", text.trim_end().to_string()),
            ("a carriage return", text.replace('\n', "\r\n")),
            ("a target with a slash", text.replace("web-1", "../web")),
            ("another version", text.replace("setup 1", "setup 2")),
            ("an empty file", String::new()),
        ] {
            assert!(SetupFile::parse(text.as_bytes()).is_err(), "{what}");
        }
        // Also when only the length is wrong.
        let long = format!("{text}{}", "\n".repeat(MAX_SETUP_FILE));
        assert_eq!(
            SetupFile::parse(long.as_bytes()),
            Err(SetupFileError::TooLong)
        );
        for key in [
            format!("ssh-ed25519 {KEY}\nssh-ed25519 {KEY}\n"),
            format!("restrict ssh-ed25519 {KEY}\n"),
            sk.to_string(),
        ] {
            assert_eq!(SetupFile::new("web-1", &key), None, "{key}");
        }
    }
}
