//! The tool-side approver files of the gateway, and the check of an approver's signature before
//! `fix_approve` sends a plan to the executor, and before each `cancel`, at a start, after a failed
//! `apply` and for a `fix_settle` ("Approver-signed plans" of docs/designs/check_library.md).
//!
//! `/etc/seawall/approvers` enrolls each approver's key with the user that may sign with it: lines
//! `<key id> <user> <key type> <base64 public key>` and lines that start with `#`, at most
//! [`MAX_APPROVERS`] key lines, with the key-type rules of the target's approvers file.
//! `/etc/seawall/approvers-revoked` holds one `SHA256:<base64>` fingerprint per line of a revoked
//! key, and lines that start with `#`. The gateway reads both files whole at each `fix_approve`
//! and before each `cancel`, at a start, after a failed `apply` and for a `fix_settle`, so a
//! revocation takes effect at once.
//!
//! [`Approvers::check`] verifies through `crates/protocol`, as the helper does on the target, and
//! refuses in this order: `key_unknown` or `signature_invalid` (from `sshsig::verify`), then
//! `key_revoked`, then `key_not_yours`. Revocation comes after the signature check, so a forged
//! or unknown signature never tells whether a key is revoked. A `cancel` has no caller to
//! compare with, so it uses [`Approvers::valid_key`], which makes the same checks without the last
//! one.

use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use nix::fcntl::OFlag;
use protocol::parse::approvers::{self as target_file, Approver, MAX_APPROVERS};
use protocol::sshsig::{self, SigError, valid_fingerprint};

/// The most bytes of either file.
pub const MAX_FILE: usize = 64 * 1024;

/// The most bytes of a user name.
const MAX_USER: usize = 32;

/// An enrolled key and the user that may sign with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enrolled {
    /// The key id and the public key.
    pub approver: Approver,
    /// The user name on the tool's machine.
    pub user: String,
}

/// The key that signed a plan block, after every check passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signer {
    /// The enrolled key id.
    pub key_id: String,
    /// The SHA-256 fingerprint of the key, as `ssh-keygen -l` prints it.
    pub fingerprint: String,
}

/// The two files, read and parsed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Approvers {
    /// The enrolled keys, in file order.
    pub enrolled: Vec<Enrolled>,
    /// The fingerprints of the revoked keys.
    pub revoked: Vec<String>,
}

impl Approvers {
    /// Reads and parses both files. The error is `approvers_file_invalid`'s detail: which file and
    /// why.
    pub fn load(approvers: &Path, revoked: &Path) -> Result<Self, String> {
        let enrolled = read_file(approvers)
            .and_then(|text| parse_approvers(&text))
            .map_err(|e| format!("{}: {e}", approvers.display()))?;
        let revoked_keys = read_file(revoked)
            .and_then(|text| parse_revoked(&text))
            .map_err(|e| format!("{}: {e}", revoked.display()))?;
        Ok(Self {
            enrolled,
            revoked: revoked_keys,
        })
    }

    /// Checks the armored signature over the block, and gives the enrolled key that signed it, or
    /// the refusal reason: `key_unknown`, `signature_invalid` or `key_revoked`, in this order.
    pub fn valid_key(&self, block: &[u8], signature: &str) -> Result<&Enrolled, &'static str> {
        let keys: Vec<Approver> = self.enrolled.iter().map(|e| e.approver.clone()).collect();
        let key_id = sshsig::verify(block, signature, &keys).map_err(|e| match e {
            SigError::KeyUnknown => "key_unknown",
            SigError::SignatureInvalid => "signature_invalid",
        })?;
        let enrolled = self
            .enrolled
            .iter()
            .find(|e| e.approver.id == key_id)
            .ok_or("key_unknown")?;
        if self.revoked.contains(&enrolled.approver.key.fingerprint()) {
            return Err("key_revoked");
        }
        Ok(enrolled)
    }

    /// Checks the armored signature over the block for the caller's user, and gives the key
    /// that signed it, or the refusal reason: one of [`Approvers::valid_key`], then
    /// `key_not_yours`. A caller with no user name owns no key.
    pub fn check(
        &self,
        block: &[u8],
        signature: &str,
        user: Option<&str>,
    ) -> Result<Signer, &'static str> {
        let enrolled = self.valid_key(block, signature)?;
        if user != Some(enrolled.user.as_str()) {
            return Err("key_not_yours");
        }
        Ok(Signer {
            key_id: enrolled.approver.id.to_string(),
            fingerprint: enrolled.approver.key.fingerprint(),
        })
    }
}

/// The bytes of a file of at most [`MAX_FILE`] bytes, reached with no link at its last part, that
/// is a regular file.
pub fn read_file(path: &Path) -> Result<Vec<u8>, String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(OFlag::O_NOFOLLOW.bits())
        .open(path)
        .map_err(|e| format!("cannot open it: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot read it: {e}"))?;
    if !meta.is_file() {
        return Err("not a regular file".to_string());
    }
    let mut bytes = Vec::new();
    file.take(MAX_FILE as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read it: {e}"))?;
    if bytes.len() > MAX_FILE {
        return Err(format!("over {MAX_FILE} bytes"));
    }
    Ok(bytes)
}

/// The lines of a file's text: printable ASCII, each line ending in a line feed, no empty line.
/// Lines that start with `#` are left out, with the line number of each line kept.
fn lines(text: &[u8]) -> Result<Vec<(usize, &str)>, String> {
    if text.is_empty() {
        return Ok(Vec::new());
    }
    if !text
        .iter()
        .all(|&c| c == b'\n' || (0x20..=0x7e).contains(&c))
    {
        return Err("a byte that is not printable ASCII".to_string());
    }
    let text = std::str::from_utf8(text).map_err(|_| "not ASCII".to_string())?;
    let body = text
        .strip_suffix('\n')
        .ok_or_else(|| "the last line does not end in a line feed".to_string())?;
    let mut out = Vec::new();
    for (i, line) in body.split('\n').enumerate() {
        if line.is_empty() {
            return Err(format!("line {} is empty", i + 1));
        }
        if !line.starts_with('#') {
            out.push((i + 1, line));
        }
    }
    Ok(out)
}

/// A user name: 1 to 32 characters of letters, digits, `.`, `_` and `-`, not starting with `-`.
fn valid_user(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_USER
        && !s.starts_with('-')
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// The enrolled keys of `/etc/seawall/approvers`'s text, in file order.
pub fn parse_approvers(text: &[u8]) -> Result<Vec<Enrolled>, String> {
    let mut enrolled: Vec<Enrolled> = Vec::new();
    for (n, line) in lines(text)? {
        let bad = || format!("line {n} is not <key id> <user> <key type> <base64 public key>");
        let mut fields = line.split(' ');
        let (Some(id), Some(user), Some(key_type), Some(b64), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return Err(bad());
        };
        if !valid_user(user) {
            return Err(bad());
        }
        // The key id, the key type and the key have the form of the target's approvers file, so
        // that file's parser checks them. Its line `hardware-keys-only` has no such fields, so it
        // is refused above: the choice is one of each target.
        let parsed =
            target_file::parse(format!("{id} {key_type} {b64}\n").as_bytes()).map_err(|_| bad())?;
        let [approver] = <[Approver; 1]>::try_from(parsed.keys).map_err(|_| bad())?;
        if enrolled.len() == MAX_APPROVERS {
            return Err(format!("more than {MAX_APPROVERS} key lines"));
        }
        if enrolled.iter().any(|e| e.approver.id == approver.id) {
            return Err(format!("line {n} repeats the key id {}", approver.id));
        }
        if enrolled.iter().any(|e| e.approver.key == approver.key) {
            return Err(format!("line {n} repeats a key under another id"));
        }
        enrolled.push(Enrolled {
            approver,
            user: user.to_string(),
        });
    }
    Ok(enrolled)
}

/// The fingerprints of `/etc/seawall/approvers-revoked`'s text, one per line.
pub fn parse_revoked(text: &[u8]) -> Result<Vec<String>, String> {
    lines(text)?
        .into_iter()
        .map(|(n, line)| {
            if valid_fingerprint(line) {
                Ok(line.to_string())
            } else {
                Err(format!("line {n} is not a SHA256 fingerprint"))
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    use ed25519_dalek::{Signer as _, SigningKey};
    use protocol::sshsig::{BEGIN, END, HASH, NAMESPACE, PublicKey, SSH_ED25519};
    use sha2::{Digest, Sha512};

    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    fn base64(data: &[u8]) -> String {
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let mut acc = 0u32;
            for (i, &b) in chunk.iter().enumerate() {
                acc |= u32::from(b) << (16 - 8 * i);
            }
            for i in 0..4 {
                if i <= chunk.len() {
                    out.push(char::from(ALPHABET[((acc >> (18 - 6 * i)) & 63) as usize]));
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn public(seed: u8) -> PublicKey {
        PublicKey::Ed25519(key(seed).verifying_key().to_bytes())
    }

    fn line(id: &str, user: &str, seed: u8) -> String {
        format!(
            "{id} {user} {SSH_ED25519} {}\n",
            base64(&public(seed).to_blob())
        )
    }

    fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_be_bytes());
        out.extend_from_slice(bytes);
    }

    /// The armored signature of the seed's key over the bytes, in this namespace.
    fn sign(bytes: &[u8], seed: u8, namespace: &str) -> String {
        let mut data = b"SSHSIG".to_vec();
        put_string(&mut data, namespace.as_bytes());
        put_string(&mut data, b"");
        put_string(&mut data, HASH.as_bytes());
        put_string(&mut data, &Sha512::digest(bytes));
        let mut signature = Vec::new();
        put_string(&mut signature, SSH_ED25519.as_bytes());
        put_string(&mut signature, &key(seed).sign(&data).to_bytes());
        let mut blob = b"SSHSIG".to_vec();
        blob.extend_from_slice(&1u32.to_be_bytes());
        put_string(&mut blob, &public(seed).to_blob());
        put_string(&mut blob, namespace.as_bytes());
        put_string(&mut blob, b"");
        put_string(&mut blob, HASH.as_bytes());
        put_string(&mut blob, &signature);
        format!("{BEGIN}\n{}\n{END}\n", base64(&blob))
    }

    const BLOCK: &[u8] = b"a block\n";

    fn approvers(revoked: &[u8]) -> Approvers {
        let text = format!(
            "# approvers\n{}{}",
            line("alice", "alice", 1),
            line("bob", "bob", 2)
        );
        Approvers {
            enrolled: parse_approvers(text.as_bytes()).unwrap(),
            revoked: revoked
                .iter()
                .map(|&seed| public(seed).fingerprint())
                .collect(),
        }
    }

    #[test]
    fn a_signature_of_the_callers_key_passes() {
        let signer = approvers(&[])
            .check(BLOCK, &sign(BLOCK, 1, NAMESPACE), Some("alice"))
            .unwrap();
        assert_eq!(signer.key_id, "alice");
        assert_eq!(signer.fingerprint, public(1).fingerprint());
    }

    #[test]
    fn the_refusals_come_in_their_order() {
        let a = approvers(&[1, 3]);
        let good = sign(BLOCK, 1, NAMESPACE);
        // An unknown key comes before revocation and ownership, also for a revoked key.
        assert_eq!(
            a.check(BLOCK, &sign(BLOCK, 3, NAMESPACE), Some("alice")),
            Err("key_unknown")
        );
        // A bad signature of a revoked key is signature_invalid, not key_revoked.
        assert_eq!(
            a.check(b"another block\n", &good, Some("bob")),
            Err("signature_invalid")
        );
        assert_eq!(
            a.check(BLOCK, &sign(BLOCK, 1, "file"), Some("bob")),
            Err("signature_invalid")
        );
        assert_eq!(
            a.check(BLOCK, "garbage", Some("bob")),
            Err("signature_invalid")
        );
        // The check without a caller gives the same reasons.
        assert_eq!(
            a.valid_key(BLOCK, &sign(BLOCK, 3, NAMESPACE)),
            Err("key_unknown")
        );
        assert_eq!(
            a.valid_key(b"another block\n", &good),
            Err("signature_invalid")
        );
        assert_eq!(a.valid_key(BLOCK, &good), Err("key_revoked"));
        // Revocation comes before ownership.
        assert_eq!(a.check(BLOCK, &good, Some("bob")), Err("key_revoked"));
        let a = approvers(&[]);
        assert_eq!(a.check(BLOCK, &good, Some("bob")), Err("key_not_yours"));
        assert_eq!(a.check(BLOCK, &good, None), Err("key_not_yours"));
        assert_eq!(a.valid_key(BLOCK, &good).unwrap().user, "alice");
        // No key enrolled at all.
        assert_eq!(
            Approvers::default().check(BLOCK, &good, Some("alice")),
            Err("key_unknown")
        );
    }

    #[test]
    fn the_shipped_files_hold_no_key() {
        let approvers = parse_approvers(include_bytes!("../../../packaging/approvers")).unwrap();
        assert!(approvers.is_empty());
        let revoked =
            parse_revoked(include_bytes!("../../../packaging/approvers-revoked")).unwrap();
        assert!(revoked.is_empty());
    }

    #[test]
    fn the_approvers_file_forms() {
        assert_eq!(parse_approvers(b"").unwrap(), Vec::new());
        assert_eq!(parse_approvers(b"# only a comment\n").unwrap(), Vec::new());
        let one = parse_approvers(line("alice-2", "a.lice_1", 1).as_bytes()).unwrap();
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].approver.id.as_str(), "alice-2");
        assert_eq!(one[0].user, "a.lice_1");
        assert_eq!(one[0].approver.key, public(1));
        let good = line("alice", "alice", 1);
        let b64 = base64(&public(1).to_blob());
        let bad = [
            good.trim_end().to_string(),
            "hardware-keys-only\n".to_string(),
            format!("hardware-keys-only\n{good}"),
            format!("\n{good}"),
            format!("{good}\n"),
            format!("{} comment\n", good.trim_end()),
            format!("alice {SSH_ED25519} {b64}\n"),
            format!("alice  alice {SSH_ED25519} {b64}\n"),
            format!("Alice alice {SSH_ED25519} {b64}\n"),
            format!("alice -alice {SSH_ED25519} {b64}\n"),
            format!("alice {} {SSH_ED25519} {b64}\n", "a".repeat(33)),
            format!("alice al/ice {SSH_ED25519} {b64}\n"),
            format!("alice alice ssh-rsa {b64}\n"),
            format!("alice alice {SSH_ED25519} {}\n", &b64[1..]),
            format!("{}\r\n", good.trim_end()),
            good.replace("alice alice", "alice \u{e9}"),
            line("alice", "alice", 1) + &line("alice", "bob", 2),
            line("alice", "alice", 1) + &line("bob", "bob", 1),
        ];
        for text in bad {
            assert!(parse_approvers(text.as_bytes()).is_err(), "{text:?}");
        }
    }

    #[test]
    fn at_most_64_key_lines() {
        let text: String = (0..=MAX_APPROVERS)
            .map(|i| line(&format!("k{i}"), "alice", u8::try_from(i + 1).unwrap()))
            .collect();
        let lines: Vec<&str> = text.split_inclusive('\n').collect();
        let sixty_four: String = lines[..MAX_APPROVERS].concat();
        // Some seeds are not keys of the right form, so count what parses.
        let parsed = parse_approvers(sixty_four.as_bytes()).unwrap();
        assert_eq!(parsed.len(), MAX_APPROVERS);
        assert!(
            parse_approvers(text.as_bytes())
                .unwrap_err()
                .contains("more than 64")
        );
    }

    #[test]
    fn the_revoked_file_forms() {
        let fp = public(1).fingerprint();
        assert_eq!(parse_revoked(b"").unwrap(), Vec::<String>::new());
        assert_eq!(
            parse_revoked(format!("# revoked\n{fp}\n").as_bytes()).unwrap(),
            std::slice::from_ref(&fp)
        );
        for bad in [
            fp.to_string(),
            format!("{fp} lost\n"),
            format!("\n{fp}\n"),
            format!("{}\n", &fp[..fp.len() - 1]),
            "SHA256:short\n".to_string(),
            format!("md5{}\n", &fp[6..]),
        ] {
            assert!(parse_revoked(bad.as_bytes()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_files_are_read_whole_with_no_link() {
        let dir = std::env::temp_dir().join(format!("gwa-{}-files", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("approvers");
        let revoked = dir.join("approvers-revoked");
        std::fs::write(&file, line("alice", "alice", 1)).unwrap();
        std::fs::write(&revoked, "# none\n").unwrap();
        let loaded = Approvers::load(&file, &revoked).unwrap();
        assert_eq!(loaded.enrolled.len(), 1);
        assert!(loaded.revoked.is_empty());

        let link = dir.join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(Approvers::load(&link, &revoked).is_err());
        assert!(Approvers::load(&file, &dir).is_err());
        assert!(Approvers::load(&file, &dir.join("missing")).is_err());
        std::fs::write(&revoked, vec![b'#'; MAX_FILE + 1]).unwrap();
        let detail = Approvers::load(&file, &revoked).unwrap_err();
        assert!(
            detail.contains("approvers-revoked") && detail.contains("bytes"),
            "{detail}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
