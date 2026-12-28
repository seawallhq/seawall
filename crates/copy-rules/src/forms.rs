//! The forms of a private key and of a password hash.

/// Whether the text holds the first line of a private key in the PEM, OpenSSH, SSH2 or PuTTY form.
/// The line counts alone, also when the rest is cut off.
pub fn has_private_key(text: &str) -> bool {
    // PEM and OpenSSH, then SSH2.
    let block = ["-----BEGIN ", "---- BEGIN "].iter().any(|begin| {
        text.match_indices(begin).any(|(at, _)| {
            let label = &text[at + begin.len()..];
            let end = label.find(['-', '\n', '\r']).unwrap_or(label.len());
            label[..end].contains("PRIVATE KEY")
        })
    });
    // The first line of a PuTTY file goes on with the version of the form and a colon.
    const PUTTY: &str = "PuTTY-User-Key-File-";
    block
        || text.match_indices(PUTTY).any(|(at, _)| {
            let version = &text[at + PUTTY.len()..];
            let rest = version.trim_start_matches(|c: char| c.is_ascii_digit());
            rest.len() < version.len() && rest.starts_with(':')
        })
}

/// The first bytes of a Java key store in its two forms, and of a KeePass database.
const KEY_STORES: [&[u8]; 3] = [
    b"\xfe\xed\xfe\xed",
    b"\xce\xce\xce\xce",
    b"\x03\xd9\xa2\x9a",
];

/// The tag, the content and the rest behind the first DER value of the bytes.
fn der(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, bytes) = bytes.split_first()?;
    let (&first, bytes) = bytes.split_first()?;
    let (length, bytes) = match first {
        0..=0x7f => (usize::from(first), bytes),
        0x81..=0x84 => {
            let (length, bytes) = bytes.split_at_checked(usize::from(first & 0x7f))?;
            let length = length.iter().fold(0, |sum, &b| sum << 8 | usize::from(b));
            (length, bytes)
        }
        _ => return None,
    };
    let (content, rest) = bytes.split_at_checked(length)?;
    Some((tag, content, rest))
}

/// Whether the bytes start with a private key in DER: PKCS#1, PKCS#8, SEC1 or PKCS#12. All but an
/// encrypted PKCS#8 key start with a version of one byte. A certificate and a public key do not.
fn is_der_key(bytes: &[u8]) -> bool {
    const INTEGER: u8 = 0x02;
    const OCTETS: u8 = 0x04;
    const NAME: u8 = 0x06;
    const SEQUENCE: u8 = 0x30;
    let Some((SEQUENCE, content, _)) = der(bytes) else {
        return false;
    };
    let Some((tag, first, rest)) = der(content) else {
        return false;
    };
    let second = der(rest).map(|(tag, _, _)| tag);
    match tag {
        INTEGER => {
            matches!(first, [0 | 1 | 3]) && matches!(second, Some(INTEGER | OCTETS | SEQUENCE))
        }
        SEQUENCE => first.first() == Some(&NAME) && second == Some(OCTETS),
        _ => false,
    }
}

/// Whether the bytes of a file hold a private key: one in text form anywhere, or a file that is a
/// key or a key store in binary form. A text of two bytes for each letter, as Windows
/// programs write it, has a zero byte beside each ASCII letter, so the zero bytes are also left out.
pub(crate) fn file_has_private_key(bytes: &[u8]) -> bool {
    if is_der_key(bytes) || KEY_STORES.iter().any(|store| bytes.starts_with(store)) {
        return true;
    }
    if has_private_key(&String::from_utf8_lossy(bytes)) {
        return true;
    }
    bytes.contains(&0) && {
        let letters: Vec<u8> = bytes.iter().copied().filter(|&byte| byte != 0).collect();
        has_private_key(&String::from_utf8_lossy(&letters))
    }
}

/// The marks of a password hash that has no `$<name>$`, in lower case.
const HASH_MARKS: [&str; 11] = [
    "{sha",
    "{ssha",
    "{md5}",
    "{smd5}",
    "{crypt}",
    "{bcrypt}",
    "{pbkdf2",
    "{argon2",
    "pbkdf2_sha",
    "pbkdf2:sha",
    "scrypt:",
];

/// Whether the text holds a password hash in a known form: `$<name>$` as in `/etc/shadow`, a mark
/// of LDAP or of a web framework, SCRAM, or the forms of MySQL and PostgreSQL.
pub(crate) fn has_password_hash(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let hex = |text: &str, length: usize| {
        text.len() >= length && text.bytes().take(length).all(|b| b.is_ascii_hexdigit())
    };
    let named = lower.match_indices('$').any(|(at, _)| {
        lower[at + 1..].split_once('$').is_some_and(|(name, rest)| {
            let known = |c: u8| c.is_ascii_alphanumeric() || c == b'-';
            (1..=16).contains(&name.len()) && name.bytes().all(known) && !rest.is_empty()
        })
    });
    named
        || HASH_MARKS.iter().any(|mark| lower.contains(mark))
        || lower.contains("scram-sha-")
        || lower
            .match_indices('*')
            .any(|(at, _)| hex(&lower[at + 1..], 40))
        || lower
            .match_indices("md5")
            .any(|(at, _)| hex(&lower[at + 3..], 32))
}
