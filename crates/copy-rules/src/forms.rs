//! The forms of a private key and of a password hash.

/// The fewest characters after the `1` of an age identity. A whole one has more, but a key that is
/// cut off must not pass.
const MIN_AGE_KEY: usize = 20;
/// The base64 characters of a key after its option name: a key of WireGuard, ED25519 or ECDSA P-256,
/// then one of ECDSA P-384, then one of ED448. A `=` after them holds nothing of the key.
const NAMED_KEYS: [usize; 3] = [43, 64, 76];

/// Whether the text holds a private key of a known form.
///
/// The first line of the PEM, OpenSSH, SSH2, PuTTY or DNSSEC form refuses alone, also when the rest
/// is cut off. An age identity and an option name such as `PrivateKey` refuse only with a value of
/// the form of a key, because a harmless text can name them. Nothing is decoded.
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
        || has_age_identity(text)
        || has_dnssec_key(text)
        || has_named_key(text)
}

/// Whether the text holds an age identity: a native one, a post-quantum one or one of a plugin. age
/// writes it in upper case. The case does not count here, because upper case gives the key back.
fn has_age_identity(text: &str) -> bool {
    let text = &text.to_ascii_uppercase();
    // The Bech32 characters.
    let key_character = |byte: u8| b"QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L".contains(&byte);
    let has = |text, prefix| has_key(text, prefix, MIN_AGE_KEY, key_character, |_| true);
    let name_character = |c: char| {
        c.is_ascii_uppercase() || c.is_ascii_digit() || matches!(c, '+' | '-' | '.' | '_')
    };
    has(text, "AGE-SECRET-KEY-1")
        || has(text, "AGE-SECRET-KEY-PQ-1")
        // The name of a plugin can hold a `-1` too, so each `-1` after the prefix is tried. Each run
        // of name characters is read once, so repeated prefixes cost no extra time.
        || text.split(|c| !name_character(c)).any(|run| {
            run.split_once("AGE-PLUGIN-")
                .is_some_and(|(_, rest)| has(rest, "-1"))
        })
}

/// Whether the text holds the first line of a DNSSEC private key file, up to its version number.
fn has_dnssec_key(text: &str) -> bool {
    const FORMAT: &str = "Private-key-format:";
    text.match_indices(FORMAT).any(|(at, _)| {
        text[at + FORMAT.len()..]
            .trim_start()
            .strip_prefix('v')
            .is_some_and(|version| version.starts_with(|c: char| c.is_ascii_digit()))
    })
}

/// Whether the text holds a private key after its option name, as WireGuard, NetworkManager, OpenWrt
/// and a DNSSEC private key file write it.
///
/// `wg` ignores the case of the name and the white space around the `=`, and a mail can break the
/// line there. White space alone does not join a name and a key, because a path can stand after the
/// name. A run of base64 characters of another length is no key.
fn has_named_key(text: &str) -> bool {
    // Lower case changes ASCII letters only, so an offset is the same in both texts.
    let lower = text.to_ascii_lowercase();
    ["privatekey", "private-key", "private_key"]
        .iter()
        .flat_map(|name| lower.match_indices(name))
        .any(|(at, name)| {
            let rest = &text[at + name.len()..];
            let value = rest.trim_start_matches(|c: char| {
                c.is_whitespace() || matches!(c, '=' | ':' | '\'' | '"')
            });
            let between = &rest[..rest.len() - value.len()];
            let base64 = |byte: &u8| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/');
            !between.trim().is_empty()
                && NAMED_KEYS.contains(&value.bytes().take_while(base64).count())
        })
}

/// Whether the text holds the prefix, after a text that `allowed` accepts, and then at least
/// `length` key characters.
pub fn has_key(
    text: &str,
    prefix: &str,
    length: usize,
    key_character: fn(u8) -> bool,
    allowed: fn(&str) -> bool,
) -> bool {
    text.match_indices(prefix).any(|(at, _)| {
        text.as_bytes()
            .get(at + prefix.len()..at + prefix.len() + length)
            .is_some_and(|key| key.iter().copied().all(key_character))
            && allowed(&text[..at])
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

/// The marks of a private key of `age`, of BIND and of a Tor service. In a file of a server, the mark
/// counts alone. [`has_private_key`] also filters the text for a model, which can name a form, so it
/// wants more of the key.
const KEY_MARKS: [&str; 3] = ["AGE-SECRET-KEY-", "Private-key-format:", "ed25519v1-secret"];

/// Whether the bytes of a file hold a private key: one in text form anywhere, or a file that is a
/// key or a key store in binary form.
pub(crate) fn file_has_private_key(bytes: &[u8]) -> bool {
    is_der_key(bytes)
        || KEY_STORES.iter().any(|store| bytes.starts_with(store))
        || in_text(bytes, |text| {
            has_private_key(text) || KEY_MARKS.iter().any(|mark| text.contains(mark))
        })
}

/// Whether a line of the file is a name, a colon and then a password hash, as in `/etc/shadow` and in
/// the password files of web servers. A hash at another place of a line does not count, because
/// program code holds such texts too.
pub(crate) fn file_has_hash_line(bytes: &[u8]) -> bool {
    in_text(bytes, |text| {
        text.lines().any(|line| {
            line.split_once(':')
                .is_some_and(|(name, rest)| !name.is_empty() && starts_with_hash(rest))
        })
    })
}

/// Tests the bytes as text, and once more without the zero bytes of a text of two bytes for each
/// letter.
fn in_text(bytes: &[u8], test: fn(&str) -> bool) -> bool {
    test(&String::from_utf8_lossy(bytes))
        || bytes.contains(&0) && {
            let letters: Vec<u8> = bytes.iter().copied().filter(|&byte| byte != 0).collect();
            test(&String::from_utf8_lossy(&letters))
        }
}

/// The marks of a password hash that has no `$<name>$`, in lower case.
const WORD_MARKS: [&str; 4] = ["pbkdf2_sha", "pbkdf2:sha", "scrypt:", "scram-sha-"];

/// The schemes of a hash behind a name in braces, in lower case. One part of the name is a scheme with
/// or without a number, as in `{SSHA512}` or `{CRAM-MD5}`. `{shared}` in a path is none.
const SCHEMES: [&str; 14] = [
    "argon2", "argon2d", "argon2i", "argon2id", "bcrypt", "crypt", "issha", "md5", "pbkdf2",
    "scram", "scrypt", "sha", "smd5", "ssha",
];

/// The signs between the parts of a name in braces, as in `{x-issha, 1024}`.
const NAME_SIGNS: &str = "-._, @";

/// The names between two `$` that count before a quote or a `;`, in lower case. There, settings and
/// scripts often hold three variables in a row, such as `"$scheme:$host$uri$args";`.
const HASH_IDS: [&str; 26] = [
    "1",
    "2",
    "2a",
    "2b",
    "2x",
    "2y",
    "3",
    "5",
    "6",
    "7",
    "apr1",
    "argon2d",
    "argon2i",
    "argon2id",
    "bcrypt-sha256",
    "gy",
    "h",
    "md5",
    "p",
    "pbkdf2",
    "pbkdf2-sha256",
    "pbkdf2-sha512",
    "s",
    "scrypt",
    "sha1",
    "y",
];

/// The signs of which one ends a hash in a list or a statement.
const CLOSERS: [char; 3] = ['"', '\'', ';'];

/// The most signs of a name in braces or between two `$`.
const MAX_NAME: usize = 32;

/// The most names in braces before a hash.
const MAX_NAMES: usize = 2;

/// What stands before the hash of a locked account.
const LOCKS: [char; 2] = ['!', '*'];

/// Whether the text is a short name of letters, digits and the other given signs.
fn is_name(text: &str, others: &str) -> bool {
    let known = |c: char| c.is_ascii_alphanumeric() || others.contains(c);
    (1..=MAX_NAME).contains(&text.len()) && text.chars().all(known)
}

/// Whether a name in braces, in lower case, is the name of a scheme.
fn is_scheme(name: &str) -> bool {
    let number = |rest: &str| rest.bytes().all(|b| b.is_ascii_digit());
    let known = |part: &str| {
        let mut schemes = SCHEMES.iter();
        schemes.any(|scheme| part.strip_prefix(scheme).is_some_and(number))
    };
    is_name(name, NAME_SIGNS) && name.split(|c| NAME_SIGNS.contains(c)).any(known)
}

/// The letters of a hash up to a colon, a space or the end. A quote or a `;` ends it too, when the
/// line then holds only the signs that close a list or a statement. Another end means program code.
fn hash_letters(text: &str) -> Option<&str> {
    let letter = |c: char| c.is_ascii_alphanumeric() || "./$=,+-_".contains(c);
    let end = text.find(|c| !letter(c)).unwrap_or(text.len());
    let tail = text[end..].lines().next().unwrap_or_default();
    let closed = tail
        .strip_prefix(CLOSERS)
        .is_some_and(|rest| rest.chars().all(|c| " ,;]}".contains(c)));
    let whole = text[end..].starts_with(|c: char| c == ':' || c.is_whitespace());
    (whole || closed || end == text.len()).then(|| &text[..end])
}

/// Whether the text starts with a whole password hash in one of the forms that the README lists.
/// Two names in braces can stand before a hash of any form, as in `{ldap}{SSHA}...`.
fn starts_with_hash(text: &str) -> bool {
    let text = text.to_ascii_lowercase();
    let mut rest = text.as_str();
    for _ in 0..MAX_NAMES {
        let Some((name, behind)) = in_braces(rest.trim_start_matches(LOCKS)) else {
            break;
        };
        let letters = hash_letters(behind.trim_start_matches(LOCKS));
        if is_scheme(name) && letters.is_some_and(|hash| hash.len() >= 8) {
            return true;
        }
        if name.chars().count() > MAX_NAME {
            return false;
        }
        rest = behind;
    }
    is_hash(rest)
}

/// The name in braces at the start of the text, and the rest.
fn in_braces(text: &str) -> Option<(&str, &str)> {
    text.strip_prefix('{')?.split_once('}')
}

/// Whether the text in lower case starts with a whole password hash without a scheme in braces.
fn is_hash(text: &str) -> bool {
    let hash = text.trim_start_matches(LOCKS);
    let hex = |text: &str, length| {
        hash_letters(text)
            .is_some_and(|h| h.len() == length && h.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    // The `*` of MySQL is part of its form and no lock.
    let star = text[..text.len() - hash.len()].ends_with('*');
    if star && hex(hash, 40) || hash.strip_prefix("md5").is_some_and(|rest| hex(rest, 32)) {
        return true;
    }
    // Django writes the name of its own scheme before a whole hash, with one `$` or two.
    let (word, rest) = hash.split_at(hash.find('$').unwrap_or(hash.len()));
    is_dollar_hash(hash)
        || is_name(word, "-_")
            && (is_dollar_hash(rest) || rest.strip_prefix('$').is_some_and(is_dollar_hash))
        || WORD_MARKS.iter().any(|mark| hash.starts_with(mark)) && hash.contains('$')
}

/// Whether the text starts with `$<name>$` and then a salt and a hash, or both in one long part.
/// `$home$path` in a script is neither. The name can hold a number of rounds.
fn is_dollar_hash(text: &str) -> bool {
    let long = |hash: &str| hash.len() >= 22 || (hash.len() >= 8 && hash.contains('$'));
    text.strip_prefix('$')
        .and_then(|text| text.split_once('$'))
        .is_some_and(|(name, rest)| {
            // The number of rounds stands behind a comma.
            let id = name.split(',').next().unwrap_or_default();
            let known =
                |hash: &str| HASH_IDS.contains(&id) || !rest[hash.len()..].starts_with(CLOSERS);
            is_name(name, "-,=") && hash_letters(rest).is_some_and(|hash| long(hash) && known(hash))
        })
}

/// Whether the text holds a password hash in a known form at any place: `$<name>$` as in
/// `/etc/shadow`, a scheme in braces, a mark of a web framework, SCRAM, or the forms of MySQL and
/// PostgreSQL. It is the check of a value that the card shows as no secret, so it takes more for a
/// hash than the check of a file.
pub(crate) fn has_password_hash(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let hex = |text: &str, length: usize| {
        text.len() >= length && text.bytes().take(length).all(|b| b.is_ascii_hexdigit())
    };
    // Variables in a row, as in `$scheme$proxy_host$request_uri`, are words of small letters.
    let mixed = text.rfind(|c: char| c.is_ascii_uppercase() || c.is_ascii_digit());
    let named = text.match_indices('$').any(|(at, _)| {
        text[at + 1..].split_once('$').is_some_and(|(name, rest)| {
            let id = name.split(',').next().unwrap_or_default();
            let known = HASH_IDS.contains(&id.to_ascii_lowercase().as_str());
            is_name(name, "-,=")
                && rest.len() >= 8
                && (known || mixed.is_some_and(|last| last > at))
        })
    });
    let braces = lower.match_indices('{').any(|(at, _)| {
        let name = lower[at + 1..].split_once('}');
        name.is_some_and(|(name, _)| is_scheme(name))
    });
    named
        || braces
        || WORD_MARKS.iter().any(|mark| lower.contains(mark))
        || lower
            .match_indices('*')
            .any(|(at, _)| hex(&lower[at + 1..], 40))
        || lower
            .match_indices("md5")
            .any(|(at, _)| hex(&lower[at + 3..], 32))
}
