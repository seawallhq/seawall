//! OpenSSH signatures (`SSHSIG`, the form of `ssh-keygen -Y sign`) over the bytes that an approver
//! signs, and the OpenSSH public keys that check them. Plan blocks use it, by the rules of
//! "Approver-signed plans" of docs/designs/check_library.md, and so do domain states, by the rules
//! of "Signed domain decisions" of docs/designs/domain_assessment.md. Copy plans are the third kind,
//! by "The signed plan" of docs/designs/copies.md. Each kind has its own namespace, so a signature of
//! one is never valid for another.
//!
//! The wire forms are OpenSSH's: `PROTOCOL.sshsig` for the armor, the blob and the signed data,
//! and `PROTOCOL.u2f` and `ssh-ed25519-sk.c` for `sk-ssh-ed25519@openssh.com`. Two key types are
//! accepted: `ssh-ed25519`, and `sk-ssh-ed25519@openssh.com` for a FIDO hardware key. The
//! Ed25519 check is `ed25519-dalek`'s `verify_strict`.
//!
//! [`verify`] checks a plan block, and [`verify_in`] the bytes of any namespace. Both find the key by
//! its public key bytes among the enrolled keys, so the key id that they return comes from the
//! approvers file, never from the signature. Neither parses the bytes: the plan's form, expiry and
//! nonce are the helper's checks.

use std::fmt;

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256, Sha512};

use crate::parse::approvers::Approver;

/// The namespace of a plan signature, `ssh-keygen -Y sign -n seawall-plan`.
pub const NAMESPACE: &str = "seawall-plan";

/// The namespace of a copy plan signature, `ssh-keygen -Y sign -n seawall-copy`.
pub const COPY_NAMESPACE: &str = "seawall-copy";

/// The hash of a signature in every namespace, the default of `ssh-keygen -Y sign`.
pub const HASH: &str = "sha512";

/// The most bytes of an armored signature.
pub const MAX_SIGNATURE: usize = 8192;

/// The key type of an Ed25519 key.
pub const SSH_ED25519: &str = "ssh-ed25519";

/// The key type of an Ed25519 key on a FIDO hardware key.
pub const SK_SSH_ED25519: &str = "sk-ssh-ed25519@openssh.com";

/// The most bytes of a key id.
pub const KEY_ID_MAX_LEN: usize = 32;

/// The first line of an armored signature.
pub const BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";

/// The last line of an armored signature.
pub const END: &str = "-----END SSH SIGNATURE-----";

const MAGIC: &[u8] = b"SSHSIG";
const VERSION: u32 = 1;
const FINGERPRINT_PREFIX: &str = "SHA256:";

/// The flag of a hardware-key signature that says the user touched the key.
const USER_PRESENCE: u8 = 0x01;

/// Why a signature was refused. [`SigError::reason`] gives the refusal reason of "Approver-signed
/// plans".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigError {
    /// The signature's public key is no enrolled key.
    KeyUnknown,
    /// The armor, the blob, the namespace, the hash or the Ed25519 signature is wrong, or a
    /// hardware-key signature lacks the user-presence flag.
    SignatureInvalid,
}

impl SigError {
    /// The refusal reason: `key_unknown` or `signature_invalid`.
    pub fn reason(self) -> &'static str {
        match self {
            Self::KeyUnknown => "key_unknown",
            Self::SignatureInvalid => "signature_invalid",
        }
    }
}

impl fmt::Display for SigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason())
    }
}

impl std::error::Error for SigError {}

/// A key id: `^[a-z0-9][a-z0-9-]{0,31}$`, chosen by the approver.
pub fn valid_key_id(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= KEY_ID_MAX_LEN
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// A key id that has the form of [`valid_key_id`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyId(String);

impl KeyId {
    /// The key id, if the text has its form.
    pub fn new(s: &str) -> Option<Self> {
        valid_key_id(s).then(|| Self(s.to_string()))
    }

    /// The key id as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// An OpenSSH public key of an accepted type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKey {
    /// `ssh-ed25519`: the 32-byte Ed25519 key.
    Ed25519([u8; 32]),
    /// `sk-ssh-ed25519@openssh.com`: the 32-byte Ed25519 key and the key's application string,
    /// which is part of the signed message.
    SkEd25519 {
        /// The Ed25519 key.
        key: [u8; 32],
        /// The application string, `ssh:` unless the key was made with another.
        application: String,
    },
}

impl PublicKey {
    /// The key type, as OpenSSH names it.
    pub fn key_type(&self) -> &'static str {
        match self {
            Self::Ed25519(_) => SSH_ED25519,
            Self::SkEd25519 { .. } => SK_SSH_ED25519,
        }
    }

    /// The key of an OpenSSH public key blob: `string` type, `string` 32-byte key, and for
    /// `sk-ssh-ed25519@openssh.com` `string` application, with no trailing byte. `None` for
    /// another key type, a key that is not an Ed25519 point, or any other form.
    pub fn from_blob(blob: &[u8]) -> Option<Self> {
        let mut r = Reader(blob);
        let key_type = r.string()?;
        let key: [u8; 32] = r.string()?.try_into().ok()?;
        // A key that is not a point could verify no signature, so it is refused here.
        VerifyingKey::from_bytes(&key).ok()?;
        let key = if key_type == SSH_ED25519.as_bytes() {
            Self::Ed25519(key)
        } else if key_type == SK_SSH_ED25519.as_bytes() {
            let application = r.string()?;
            // OpenSSH reads the application as a C string: not empty, with no NUL byte.
            if application.is_empty() || application.contains(&0) {
                return None;
            }
            Self::SkEd25519 {
                key,
                application: String::from_utf8(application.to_vec()).ok()?,
            }
        } else {
            return None;
        };
        r.is_empty().then_some(key)
    }

    /// The OpenSSH public key blob, the bytes that [`PublicKey::from_blob`] reads.
    pub fn to_blob(&self) -> Vec<u8> {
        let mut blob = Vec::new();
        put_string(&mut blob, self.key_type().as_bytes());
        match self {
            Self::Ed25519(key) => put_string(&mut blob, key),
            Self::SkEd25519 { key, application } => {
                put_string(&mut blob, key);
                put_string(&mut blob, application.as_bytes());
            }
        }
        blob
    }

    /// The SHA-256 fingerprint, as `ssh-keygen -l` prints it: `SHA256:` and the unpadded base64
    /// of the SHA-256 of the blob.
    pub fn fingerprint(&self) -> String {
        fingerprint_of_blob(&self.to_blob())
    }

    /// The 32-byte Ed25519 key.
    fn ed25519(&self) -> &[u8; 32] {
        match self {
            Self::Ed25519(key) | Self::SkEd25519 { key, .. } => key,
        }
    }
}

/// The SHA-256 fingerprint of an OpenSSH public key blob of any key type, as `ssh-keygen -l` prints
/// it: `SHA256:` and the unpadded base64 of the SHA-256 of the blob.
pub fn fingerprint_of_blob(blob: &[u8]) -> String {
    format!(
        "{FINGERPRINT_PREFIX}{}",
        base64_encode_unpadded(&Sha256::digest(blob))
    )
}

/// The fingerprint of the first line of an OpenSSH public key file, such as
/// `/etc/ssh/ssh_host_ed25519_key.pub`: `<key type> <base64 blob>` and an optional ` <comment>`.
/// Any key type counts, as for a host key. `None` when the line does not have that form, or when
/// the blob does not start with the key type of the line.
pub fn fingerprint_of_public_key_line(text: &str) -> Option<String> {
    let line = text.split('\n').next()?;
    let mut fields = line.splitn(3, ' ');
    let (key_type, b64) = (fields.next()?, fields.next()?);
    let blob = base64_decode(b64.as_bytes())?;
    let mut r = Reader(&blob);
    (r.string()? == key_type.as_bytes()).then(|| fingerprint_of_blob(&blob))
}

/// A SHA-256 fingerprint as `ssh-keygen -l` prints it: `SHA256:` and the 43 base64 characters of
/// 32 bytes, the last of which leaves its two low bits zero.
pub fn valid_fingerprint(s: &str) -> bool {
    s.strip_prefix(FINGERPRINT_PREFIX).is_some_and(|b64| {
        let b = b64.as_bytes();
        b.len() == 43
            && b.iter().all(|&c| base64_value(c).is_some())
            && base64_value(b[42]).is_some_and(|v| v & 3 == 0)
    })
}

/// The fields of an `SSHSIG` blob. The public key and the signature stay opaque bytes here.
struct Sshsig {
    public_key: Vec<u8>,
    namespace: Vec<u8>,
    reserved: Vec<u8>,
    hash: Vec<u8>,
    signature: Vec<u8>,
}

impl Sshsig {
    /// The blob of an armored signature: the armor, the base64, the magic `SSHSIG`, version 1,
    /// the five strings and no trailing byte.
    fn from_armored(text: &str) -> Option<Self> {
        let blob = dearmor(text)?;
        let mut r = Reader(&blob);
        if r.bytes(MAGIC.len())? != MAGIC || r.u32()? != VERSION {
            return None;
        }
        let sig = Self {
            public_key: r.string()?.to_vec(),
            namespace: r.string()?.to_vec(),
            reserved: r.string()?.to_vec(),
            hash: r.string()?.to_vec(),
            signature: r.string()?.to_vec(),
        };
        r.is_empty().then_some(sig)
    }
}

/// Checks the armored `SSHSIG` signature over a plan block: [`verify_in`] with [`NAMESPACE`].
pub fn verify(block: &[u8], signature: &str, enrolled: &[Approver]) -> Result<KeyId, SigError> {
    verify_in(NAMESPACE, block, signature, enrolled)
}

/// Checks the armored `SSHSIG` signature over the bytes, made in the namespace, against the enrolled
/// keys, and returns the enrolled id of the key that signed it.
///
/// The steps, in order: the outer framing (`signature_invalid`), the public key bytes against
/// each enrolled key's blob (`key_unknown`), then the signature blob, the namespace, the hash, the
/// Ed25519 check and the user-presence flag of a hardware key (`signature_invalid`).
pub fn verify_in(
    namespace: &str,
    bytes: &[u8],
    signature: &str,
    enrolled: &[Approver],
) -> Result<KeyId, SigError> {
    let sig = Sshsig::from_armored(signature).ok_or(SigError::SignatureInvalid)?;
    let approver = enrolled
        .iter()
        .find(|a| a.key.to_blob() == sig.public_key)
        .ok_or(SigError::KeyUnknown)?;
    if check(&approver.key, &sig, namespace, bytes) {
        Ok(approver.id.clone())
    } else {
        Err(SigError::SignatureInvalid)
    }
}

/// Whether the signature of the blob is the key's over the bytes, in the namespace with [`HASH`].
fn check(key: &PublicKey, sig: &Sshsig, namespace: &str, bytes: &[u8]) -> bool {
    if sig.namespace != namespace.as_bytes() || sig.hash != HASH.as_bytes() {
        return false;
    }
    // The signature blob: `string` key type, `string` 64-byte signature, and for a hardware key
    // a flags byte and a `uint32` counter (PROTOCOL.u2f, "Signature encoding").
    let mut r = Reader(&sig.signature);
    let Some(sig_type) = r.string() else {
        return false;
    };
    if sig_type != key.key_type().as_bytes() {
        return false;
    }
    let Some(ed_sig) = r.string().and_then(|s| <[u8; 64]>::try_from(s).ok()) else {
        return false;
    };
    let data = signed_data(&sig.namespace, &sig.reserved, &sig.hash, bytes);
    let message = match key {
        PublicKey::Ed25519(_) => data,
        PublicKey::SkEd25519 { application, .. } => {
            let (Some(flags), Some(counter)) = (r.u8(), r.u32()) else {
                return false;
            };
            if flags & USER_PRESENCE == 0 {
                return false;
            }
            sk_message(application, flags, counter, &data)
        }
    };
    if !r.is_empty() {
        return false;
    }
    let Ok(verifying) = VerifyingKey::from_bytes(key.ed25519()) else {
        return false;
    };
    verifying
        .verify_strict(&message, &Signature::from_bytes(&ed_sig))
        .is_ok()
}

/// The data that an `SSHSIG` signature signs (PROTOCOL.sshsig, "Signed Data"): the magic
/// `SSHSIG`, `string` namespace, `string` reserved, `string` hash algorithm and `string` the
/// SHA-512 of the signed bytes. Only `sha512` gets this far.
fn signed_data(namespace: &[u8], reserved: &[u8], hash: &[u8], bytes: &[u8]) -> Vec<u8> {
    let mut data = MAGIC.to_vec();
    put_string(&mut data, namespace);
    put_string(&mut data, reserved);
    put_string(&mut data, hash);
    put_string(&mut data, &Sha512::digest(bytes));
    data
}

/// The message that a FIDO key signs for `sk-ssh-ed25519@openssh.com` (`ssh_ed25519_sk_verify` of
/// OpenSSH's `ssh-ed25519-sk.c`): the SHA-256 of the application, the flags byte, the counter as
/// a big-endian `uint32` and the SHA-256 of the signed data.
fn sk_message(application: &str, flags: u8, counter: u32, data: &[u8]) -> Vec<u8> {
    let mut message = Sha256::digest(application.as_bytes()).to_vec();
    message.push(flags);
    message.extend_from_slice(&counter.to_be_bytes());
    message.extend_from_slice(&Sha256::digest(data));
    message
}

/// The blob inside the armor: the line `-----BEGIN SSH SIGNATURE-----`, one or more base64 lines,
/// the line `-----END SSH SIGNATURE-----` and an optional final line feed. Line feeds only, at
/// most [`MAX_SIGNATURE`] bytes.
fn dearmor(text: &str) -> Option<Vec<u8>> {
    if text.len() > MAX_SIGNATURE {
        return None;
    }
    let body = text.strip_prefix(BEGIN)?.strip_prefix('\n')?;
    let body = body.strip_suffix('\n').unwrap_or(body);
    let body = body.strip_suffix(END)?.strip_suffix('\n')?;
    let mut b64 = Vec::with_capacity(body.len());
    for line in body.split('\n') {
        if line.is_empty() {
            return None;
        }
        b64.extend_from_slice(line.as_bytes());
    }
    base64_decode(&b64)
}

/// Strict standard base64 with padding: a length that is a multiple of 4, at most two `=` at the
/// end and nowhere else, and zero bits after the last byte. `None` for any other text, an empty
/// one included.
pub(crate) fn base64_decode(text: &[u8]) -> Option<Vec<u8>> {
    if text.is_empty() || !text.len().is_multiple_of(4) {
        return None;
    }
    let pad = text.iter().rev().take_while(|&&c| c == b'=').count();
    if pad > 2 {
        return None;
    }
    let values = text[..text.len() - pad]
        .iter()
        .map(|&c| base64_value(c))
        .collect::<Option<Vec<u8>>>()?;
    let mut out = Vec::with_capacity(values.len() * 3 / 4);
    for chunk in values.chunks(4) {
        let mut acc: u32 = 0;
        for &v in chunk {
            acc = acc << 6 | u32::from(v);
        }
        match chunk.len() {
            4 => out.extend_from_slice(&acc.to_be_bytes()[1..]),
            // Three characters hold 18 bits: two bytes and two bits that must be zero.
            3 if acc & 0b11 == 0 => out.extend_from_slice(&(acc >> 2).to_be_bytes()[2..]),
            // Two characters hold 12 bits: one byte and four bits that must be zero.
            2 if acc & 0b1111 == 0 => out.push((acc >> 4) as u8),
            _ => return None,
        }
    }
    Some(out)
}

/// Standard base64 with no padding, as `ssh-keygen -l` prints a fingerprint.
pub(crate) fn base64_encode_unpadded(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let mut acc: u32 = 0;
        for (i, &b) in chunk.iter().enumerate() {
            acc |= u32::from(b) << (16 - 8 * i);
        }
        for i in 0..=chunk.len() {
            out.push(char::from(ALPHABET[((acc >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    out
}

/// The value of a character of the standard base64 alphabet.
fn base64_value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Appends an SSH `string`: a big-endian `uint32` length, then the bytes.
fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("an SSH string is shorter than 4 GiB");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

/// A reader of the SSH wire form over a byte slice. Each method returns `None` when too few
/// bytes are left.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.bytes(1).map(|b| b[0])
    }

    fn u32(&mut self) -> Option<u32> {
        self.bytes(4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let len = usize::try_from(self.u32()?).ok()?;
        self.bytes(len)
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trips_and_refuses_non_canonical_text() {
        for (data, padded) in [
            (&b""[..], ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
        ] {
            assert_eq!(base64_encode_unpadded(data), padded.trim_end_matches('='));
            if !data.is_empty() {
                assert_eq!(base64_decode(padded.as_bytes()).as_deref(), Some(data));
            }
        }
        for bad in [
            "", "Zg", "Zh==", "Zm9=", "Zg=", "Z===", "Zm 9", "Zg==Zg==", "Zm9v\n", "Zm-v",
        ] {
            assert_eq!(base64_decode(bad.as_bytes()), None, "{bad:?}");
        }
    }

    #[test]
    fn key_ids() {
        for good in ["a", "0", "alice", "alice-2", &"a".repeat(32)] {
            assert!(valid_key_id(good), "{good:?}");
        }
        for bad in ["", "-a", "Alice", "a_b", "a b", &"a".repeat(33)] {
            assert!(!valid_key_id(bad), "{bad:?}");
        }
    }
}
