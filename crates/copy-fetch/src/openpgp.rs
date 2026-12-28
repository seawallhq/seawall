//! The signature of a list: the cleartext form of OpenPGP (RFC 9580), with version 4 signatures of
//! RSA keys over SHA-256 or SHA-512, which Debian and Ubuntu use.
//!
//! The dates in a signature and in a list do not count, because a dated list is past them.

use base64ct::{Base64, Encoding};
use ring::signature::{
    RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA512, RsaParameters, RsaPublicKeyComponents,
};

use crate::keys::{Key, number};
use crate::request::Archive;

const BEGIN: &str = "-----BEGIN PGP SIGNED MESSAGE-----\n";
const SIGNATURE: &str = "\n-----BEGIN PGP SIGNATURE-----\n";
const END: &str = "\n-----END PGP SIGNATURE-----\n";
/// The number of the packet of a signature.
const SIGNATURE_PACKET: u8 = 2;
/// The part of a signature that holds the fingerprint of its key.
const ISSUER_FINGERPRINT: u8 = 33;
/// The part that holds the id of its key: the last 8 bytes of the fingerprint.
const ISSUER_KEY_ID: u8 = 16;

/// Why a list does not count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// The list is whole, and no signature of it names a built-in key of the archive.
    UnknownSigner,
    /// The list has another form, or a signature of a built-in key is wrong.
    Bad(&'static str),
}

/// The signed text of a list, without its signature. One good signature of a key of the archive is
/// enough.
pub fn verify(list: &[u8], archive: Archive, keys: &[Key]) -> Result<String, Refused> {
    let form = Refused::Bad("the list does not have the signed form");
    let (lines, armor) = split(list).ok_or(form.clone())?;
    // The line ends that the signature covers. The last line has none.
    let signed = lines.join("\r\n");
    let packets = dearmor(armor).ok_or(form.clone())?;
    let mut rest = &packets[..];
    let mut wrong = false;
    while !rest.is_empty() {
        let (tag, packet, after) = next_packet(rest).ok_or(form.clone())?;
        rest = after;
        if tag != SIGNATURE_PACKET {
            return Err(form);
        }
        let Some(issuer) = issuer(packet) else {
            continue;
        };
        let mut keys = keys.iter().filter(|key| key.archive == archive);
        let Some(key) = keys.find(|key| key.fingerprint.ends_with(issuer)) else {
            continue;
        };
        if is_good(packet, signed.as_bytes(), key).is_some() {
            return Ok(lines.join("\n"));
        }
        wrong = true;
    }
    Err(if wrong {
        Refused::Bad("the signature of a built-in key is wrong")
    } else {
        Refused::UnknownSigner
    })
}

/// The lines of the text as they are signed, and the armor of the signatures. `None` when there is
/// anything outside of the two.
fn split(list: &[u8]) -> Option<(Vec<&str>, &str)> {
    let list = std::str::from_utf8(list).ok()?;
    if list.contains('\r') {
        return None;
    }
    let mut rest = list.strip_prefix(BEGIN)?;
    loop {
        let (line, after) = rest.split_once('\n')?;
        rest = after;
        if line.is_empty() {
            break;
        }
        line.strip_prefix("Hash: ")?;
    }
    let (text, armor) = rest.split_once(SIGNATURE)?;
    let lines = text.split('\n').map(|line| {
        let line = match line.strip_prefix("- ") {
            Some(line) => line,
            // Only a line of the armor starts with a dash.
            None if line.starts_with('-') => return None,
            None => line,
        };
        Some(line.trim_end_matches([' ', '\t']))
    });
    Some((lines.collect::<Option<_>>()?, armor.strip_suffix(END)?))
}

/// The bytes of an armor: header lines, an empty line, Base64, and a checksum, which has no value next
/// to a signature.
fn dearmor(armor: &str) -> Option<Vec<u8>> {
    let mut lines = armor.split('\n');
    for line in lines.by_ref() {
        if line.is_empty() {
            break;
        }
        line.split_once(": ")?;
    }
    let mut text = String::new();
    while let Some(line) = lines.next() {
        if line.starts_with('=') {
            if lines.next().is_some() {
                return None;
            }
            break;
        }
        text.push_str(line);
    }
    Base64::decode_vec(&text).ok()
}

/// The length of a part or of a packet of the new form, and what follows it.
fn length(bytes: &[u8]) -> Option<(usize, &[u8])> {
    let (&first, rest) = bytes.split_first()?;
    match first {
        0..192 => Some((usize::from(first), rest)),
        192..224 => {
            let (&second, rest) = rest.split_first()?;
            let high = usize::from(first) - 192;
            Some(((high << 8) + usize::from(second) + 192, rest))
        }
        255 => {
            let (length, rest) = rest.split_first_chunk()?;
            Some((u32::from_be_bytes(*length) as usize, rest))
        }
        // A packet in pieces, which a signature never is.
        _ => None,
    }
}

/// The number and the body of the first packet, and what follows it.
fn next_packet(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&head, rest) = bytes.split_first()?;
    let (tag, length, rest) = match head {
        0xc0.. => {
            let (length, rest) = length(rest)?;
            (head & 0x3f, length, rest)
        }
        0x80.. => {
            let size = match head & 3 {
                0 => 1,
                1 => 2,
                2 => 4,
                _ => return None,
            };
            let (length, rest) = rest.split_at_checked(size)?;
            let length = length.iter().fold(0, |sum, b| (sum << 8) | usize::from(*b));
            ((head >> 2) & 0xf, length, rest)
        }
        _ => return None,
    };
    let (body, rest) = rest.split_at_checked(length)?;
    Some((tag, body, rest))
}

/// Splits off the parts of a signature that follow their length in two bytes.
fn parts(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, rest) = bytes.split_first_chunk()?;
    rest.split_at_checked(usize::from(u16::from_be_bytes(*length)))
}

/// The start of a version 4 signature, up to the end of its signed parts, those parts, and the rest.
fn hashed(packet: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let (&[4, _, _, _], rest) = packet.split_first_chunk()? else {
        return None;
    };
    let (signed, rest) = parts(rest)?;
    Some((&packet[..6 + signed.len()], signed, rest))
}

/// The fingerprint of the key that made the signature, or its last 8 bytes. A signature of another
/// version has none here.
///
/// The first list of Ubuntu 22.04 names its key only by the id, in the parts that are not signed. That
/// is enough, because the name only selects the key, and the key decides.
fn issuer(packet: &[u8]) -> Option<&[u8]> {
    let (_, signed, rest) = hashed(packet)?;
    if let Some(value) = part(signed, ISSUER_FINGERPRINT) {
        return value.strip_prefix(&[4]).filter(|value| value.len() == 20);
    }
    let (unsigned, _) = parts(rest)?;
    let id = part(signed, ISSUER_KEY_ID).or_else(|| part(unsigned, ISSUER_KEY_ID));
    id.filter(|id| id.len() == 8)
}

/// The value of the first part of a kind.
fn part(mut parts: &[u8], wanted: u8) -> Option<&[u8]> {
    while !parts.is_empty() {
        let (length, rest) = length(parts)?;
        let (part, rest) = rest.split_at_checked(length)?;
        parts = rest;
        let (kind, value) = part.split_first()?;
        // The highest bit marks a part that a reader must know.
        if kind & 0x7f == wanted {
            return Some(value);
        }
    }
    None
}

/// Whether the key made this signature over the text.
fn is_good(packet: &[u8], text: &[u8], key: &Key) -> Option<()> {
    let (start, _, rest) = hashed(packet)?;
    // A signature of a text, with RSA.
    let parameters: &RsaParameters = match packet[1..4] {
        [1, 1, 8] => &RSA_PKCS1_2048_8192_SHA256,
        [1, 1, 10] => &RSA_PKCS1_2048_8192_SHA512,
        _ => return None,
    };
    // The parts that are not signed, then the first two bytes of the digest.
    let (_, rest) = parts(rest)?;
    let (value, rest) = number(rest.get(2..)?)?;
    if !rest.is_empty() {
        return None;
    }
    // OpenPGP leaves out zeros at the start, and ring wants the length of the modulus.
    let mut signature = vec![0; key.modulus.len().checked_sub(value.len())?];
    signature.extend_from_slice(value);

    let mut message = text.to_vec();
    message.extend_from_slice(start);
    message.extend_from_slice(&[4, 0xff]);
    message.extend_from_slice(&u32::try_from(start.len()).ok()?.to_be_bytes());
    let key = RsaPublicKeyComponents {
        n: &key.modulus,
        e: &key.exponent,
    };
    key.verify(parameters, &message, &signature).ok()
}
