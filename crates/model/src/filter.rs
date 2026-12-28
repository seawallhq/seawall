//! The filter of an advisory: it refuses a text that holds a secret or a value of the scope file.
//!
//! The filter runs before a prompt is built, on both routes. It refuses the whole text and never
//! changes it. It limits mistakes and does not stop a secret in a form that it does not know.
//! docs/designs/models_local_operation.md, "What goes into a prompt", gives the rules and the known
//! limits.

use std::fmt;
use std::net::IpAddr;

/// The fewest key characters after a prefix that starts with `sk-`.
const MIN_SK_KEY: usize = 20;
/// The fewest key characters after `AKIA`.
const MIN_AKIA_KEY: usize = 16;
/// The fewest characters after the `1` of an age identity. A whole one has more, but a key that is
/// cut off must not pass.
const MIN_AGE_KEY: usize = 20;
/// The base64 characters of a key after its option name: a key of WireGuard, ED25519 or ECDSA P-256,
/// then one of ECDSA P-384, then one of ED448. A `=` after them holds nothing of the key.
const NAMED_KEYS: [usize; 3] = [43, 64, 76];

/// The values of the scope file that no prompt can hold.
///
/// This crate does not read the scope file, so the caller fills in every list. The filter skips an
/// empty value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScopeValues {
    /// The names of the targets.
    pub names: Vec<String>,
    /// The host names and the addresses of the targets. The filter also finds the short form of an
    /// address, and a host name without its trailing dot.
    pub hosts: Vec<String>,
    /// The public key lines of the targets. The filter looks for the base64 part, which is the first
    /// field that starts with `AAAA`, so another comment does not hide the key. When a value has no
    /// such field, the filter looks for the whole value.
    pub host_keys: Vec<String>,
    /// The names of the domains. The filter also finds a name below a domain.
    pub domains: Vec<String>,
    /// The address ranges of the domains. The filter finds a range as it is written here, and not an
    /// address inside it.
    pub ranges: Vec<String>,
}

/// A text that may enter a prompt. Only [`check`] and the built-in test advisory give one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Filtered<'a>(&'a str);

impl<'a> Filtered<'a> {
    /// A text of this crate, which needs no filter.
    pub(crate) const fn built_in(text: &'static str) -> Self {
        Filtered(text)
    }

    /// The text, unchanged.
    pub fn as_str(self) -> &'a str {
        self.0
    }
}

/// Why a text is refused. It holds nothing of the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// A private key of a known form, or its first line.
    PrivateKey,
    /// A value of the scope file.
    ScopeValue,
    /// The installation identifier.
    InstallationId,
    /// A string of the form of a provider key.
    KeyLike,
}

impl Refusal {
    /// The word of the record.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PrivateKey => "private_key",
            Self::ScopeValue => "scope_value",
            Self::InstallationId => "installation_id",
            Self::KeyLike => "key_like",
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for Refusal {}

/// Checks a text. The first reason that holds, in the order of [`Refusal`], is the error.
pub fn check<'a>(
    text: &'a str,
    scope: &ScopeValues,
    installation: &str,
) -> Result<Filtered<'a>, Refusal> {
    if has_private_key(text) {
        return Err(Refusal::PrivateKey);
    }
    // Lower case changes ASCII letters only, so an offset is the same in both texts.
    let lower = text.to_ascii_lowercase();
    if needles(scope)
        .iter()
        .any(|value| has_whole(text, &lower, value))
    {
        return Err(Refusal::ScopeValue);
    }
    let installation = installation.trim().to_ascii_lowercase();
    if !installation.is_empty() && lower.contains(&installation) {
        return Err(Refusal::InstallationId);
    }
    if has_key_like(text) {
        return Err(Refusal::KeyLike);
    }
    Ok(Filtered(text))
}

/// Whether the text holds a private key of a known form.
///
/// The first line of the PEM, OpenSSH, SSH2, PuTTY or DNSSEC form refuses alone, also when the rest
/// is cut off. An age identity and an option name such as `PrivateKey` refuse only with a value of
/// the form of a key, because a harmless text can name them. Nothing is decoded.
fn has_private_key(text: &str) -> bool {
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

/// The texts to look for, in lower case. An empty one is left out, because every text holds it.
fn needles(scope: &ScopeValues) -> Vec<String> {
    let mut values: Vec<String> = Vec::new();
    values.extend(scope.names.iter().cloned());
    for host in &scope.hosts {
        let host = host.trim();
        if let Ok(address) = host.parse::<IpAddr>() {
            values.push(address.to_string());
        }
        values.push(host.strip_suffix('.').unwrap_or(host).to_string());
    }
    for key in &scope.host_keys {
        let base64 = key
            .split_whitespace()
            .find(|field| field.starts_with("AAAA"));
        values.push(base64.unwrap_or(key).to_string());
    }
    values.extend(scope.domains.iter().cloned());
    values.extend(scope.ranges.iter().cloned());
    values
        .iter()
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| !value.is_empty())
        .collect()
}

/// Whether the text holds the value with no letter or digit right before or after it. `lower` is
/// the text in lower case, and `value` is in lower case and not empty.
fn has_whole(text: &str, lower: &str, value: &str) -> bool {
    let step = value.chars().next().map_or(1, char::len_utf8);
    // Each search starts one character after the last hit, because hits can overlap.
    let mut from = 0;
    while let Some(at) = lower[from..].find(value) {
        let start = from + at;
        let after = text[start + value.len()..].chars().next();
        if !ends_in_word(&text[..start]) && !after.is_some_and(char::is_alphanumeric) {
            return true;
        }
        from = start + step;
    }
    false
}

/// Whether a text ends in a letter or a digit that belongs to a word. The last character of an
/// escape does not: in `\nweb` of a pasted log, the word is `web`.
fn ends_in_word(before: &str) -> bool {
    before
        .chars()
        .next_back()
        .is_some_and(char::is_alphanumeric)
        && !ends_in_escape(before)
}

/// Whether a text ends in `\n`, `\r` or `\t` written as two characters, in `\uXXXX` or `\xXX`, in
/// `%XX` of a URL, in `=XX` of quoted-printable text, or in a color code of a terminal.
fn ends_in_escape(before: &str) -> bool {
    let ends_in_hex = |mark: &str, digits: usize| {
        let bytes = before.as_bytes();
        bytes.len().checked_sub(digits).is_some_and(|at| {
            bytes[..at].ends_with(mark.as_bytes()) && bytes[at..].iter().all(u8::is_ascii_hexdigit)
        })
    };
    [r"\n", r"\r", r"\t"]
        .iter()
        .any(|escape| before.ends_with(escape))
        || ends_in_hex(r"\u", 4)
        || ends_in_hex(r"\x", 2)
        || ends_in_hex("%", 2)
        || ends_in_hex("=", 2)
        || ends_in_color_code(before)
}

/// Whether a text ends in a color code or another control sequence of a terminal, such as `[31m`.
///
/// The escape character before the `[` does not matter. A log writes it in many forms, such as
/// `\x1b`, `\033`, `\e` or `^[`, or leaves it out. A sequence with no number counts only with one of
/// the letters that programs use so, because `[a` is also the start of a link text.
fn ends_in_color_code(before: &str) -> bool {
    let Some(letter) = before.chars().next_back().filter(char::is_ascii_alphabetic) else {
        return false;
    };
    let start = &before[..before.len() - 1];
    let mut rest = start;
    while let Some(shorter) = rest
        .strip_suffix(|c: char| c.is_ascii_digit() || matches!(c, ';' | ':' | '?'))
        .or_else(|| strip_written(rest, "3b"))
    {
        rest = shorter;
    }
    // U+009B is the one-character form of the escape character and `[`.
    let opened = rest.ends_with(['[', '\u{9b}'])
        || strip_written(rest, "5b").is_some()
        || strip_written(rest, "9b").is_some();
    opened && (rest.len() < start.len() || matches!(letter, 'm' | 'K' | 'H' | 'J'))
}

/// The text without the character of this code at its end, written as `\xXX`, `\u00XX`, `%XX` or
/// `=XX`.
fn strip_written<'a>(text: &'a str, code: &str) -> Option<&'a str> {
    [r"\x", r"\u00", "%", "="].iter().find_map(|mark| {
        let at = text.len().checked_sub(mark.len() + code.len())?;
        let written = text.get(at..)?;
        written
            .eq_ignore_ascii_case(&format!("{mark}{code}"))
            .then(|| &text[..at])
    })
}

/// Whether the text holds a string of the form of a provider key.
///
/// A bare `sk-` counts only outside a word, because `task-`, `risk-` and `disk-` with a long tail
/// are normal words of an advisory. The other prefixes count anywhere, so that a key joined to a
/// letter does not pass. The cost is a rare refusal of a harmless text, such as one with the slug
/// `disk-or-partition-table-corruption`.
fn has_key_like(text: &str) -> bool {
    let sk_character = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-');
    let akia_character = |byte: u8| byte.is_ascii_uppercase() || byte.is_ascii_digit();
    has_key(text, "sk-ant-", MIN_SK_KEY, sk_character, |_| true)
        || has_key(text, "sk-or-", MIN_SK_KEY, sk_character, |_| true)
        || has_key(text, "AKIA", MIN_AKIA_KEY, akia_character, |_| true)
        || has_key(text, "sk-", MIN_SK_KEY, sk_character, |before| {
            !ends_in_word(before)
        })
}

/// Whether the text holds the prefix, after a text that `allowed` accepts, and then at least
/// `length` key characters.
fn has_key(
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
