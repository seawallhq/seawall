//! The scope file, the host-key pin and the checksum of the helper that ships with the tool.
//!
//! The scope file is TOML with a list of `[[target]]` tables and no other key:
//!
//! ```toml
//! [[target]]
//! name = "web-1"
//! host = "203.0.113.10"
//! port = 22
//! host_key = "ssh-ed25519 AAAA... web-1"
//! ```
//!
//! An unknown key, a duplicate name, a bad value or a file over 1 MiB makes the whole file
//! invalid.

use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

use protocol::sums::{Arch, HelperSums};
use russh::keys::{HashAlg, PublicKey};
use serde::Deserialize;

/// The largest scope file.
pub const MAX_SCOPE_BYTES: u64 = 1024 * 1024;

/// The checksums of the helper that ships with the tool, from the same commit as the gateway:
/// `helper/SHA256SUMS`, one line per architecture.
static SUMS_CURRENT: &str = include_str!("../../../helper/SHA256SUMS");

/// The checksums of the helper of the previous release: `helper/SHA256SUMS.previous`, which
/// has no line before the first release.
static SUMS_PREVIOUS: &str = include_str!("../../../helper/SHA256SUMS.previous");

/// The only host-key type that the SSH client of the gateway negotiates.
const HOST_KEY_TYPE: &str = "ssh-ed25519";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    #[serde(default)]
    target: Vec<RawTarget>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTarget {
    name: String,
    host: String,
    port: Option<i64>,
    host_key: String,
}

/// One target of the scope file.
#[derive(Debug, Clone)]
pub struct Target {
    /// The name that requests and the record use.
    pub name: String,
    /// A DNS name or an IP address.
    pub host: String,
    /// The SSH port.
    pub port: u16,
    /// The pinned host key.
    pub host_key: PublicKey,
}

/// The targets of a valid scope file, in file order.
#[derive(Debug, Clone)]
pub struct Scope {
    pub targets: Vec<Target>,
}

impl Scope {
    /// The target with this name, if the file has one.
    pub fn get(&self, name: &str) -> Option<&Target> {
        self.targets.iter().find(|t| t.name == name)
    }
}

/// Reads and checks the scope file at `path`. The error is a text for the record.
pub fn load(path: &Path) -> Result<Scope, String> {
    let file = File::open(path).map_err(|e| format!("opening {}: {e}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(MAX_SCOPE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("reading {}: {e}", path.display()))?;
    if bytes.len() as u64 > MAX_SCOPE_BYTES {
        return Err(format!("the scope file is over {MAX_SCOPE_BYTES} bytes"));
    }
    let text = String::from_utf8(bytes).map_err(|_| "the scope file is not UTF-8".to_string())?;
    parse(&text)
}

/// Checks the text of a scope file.
pub fn parse(text: &str) -> Result<Scope, String> {
    if text.len() as u64 > MAX_SCOPE_BYTES {
        return Err(format!("the scope file is over {MAX_SCOPE_BYTES} bytes"));
    }
    let raw: RawFile = toml::from_str(text).map_err(|e| e.message().to_string())?;
    let mut names = HashSet::new();
    let mut targets = Vec::with_capacity(raw.target.len());
    for (i, t) in raw.target.into_iter().enumerate() {
        let n = i + 1;
        if !valid_name(&t.name) {
            return Err(format!("target {n}: the name {:?} is not valid", t.name));
        }
        if !names.insert(t.name.clone()) {
            return Err(format!("target {n}: the name {} is given twice", t.name));
        }
        if !valid_host(&t.host) {
            return Err(format!("target {}: the host is not valid", t.name));
        }
        let port = match t.port {
            None => 22,
            Some(p) => u16::try_from(p)
                .ok()
                .filter(|&p| p != 0)
                .ok_or_else(|| format!("target {}: the port {p} is not valid", t.name))?,
        };
        let host_key =
            parse_host_key(&t.host_key).map_err(|e| format!("target {}: {e}", t.name))?;
        targets.push(Target {
            name: t.name,
            host: t.host,
            port,
            host_key,
        });
    }
    Ok(Scope { targets })
}

/// A target name: `^[a-z0-9][a-z0-9.-]{0,62}$`.
pub fn valid_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}

/// A host: not empty, at most 253 bytes, with no blank or control character.
fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// One OpenSSH public key line of type `ssh-ed25519`, with or without its comment.
fn parse_host_key(line: &str) -> Result<PublicKey, String> {
    let kind = line.split_whitespace().next().unwrap_or("");
    if kind != HOST_KEY_TYPE {
        return Err(format!(
            "the host_key type {kind:?} is not supported, only {HOST_KEY_TYPE}"
        ));
    }
    PublicKey::from_openssh(line.trim()).map_err(|e| format!("the host_key is not valid: {e}"))
}

/// Whether the offered host key is the pinned one. The comment does not count.
pub fn same_key(pinned: &PublicKey, offered: &PublicKey) -> bool {
    pinned.key_data() == offered.key_data()
}

/// The SHA-256 fingerprint of a key, as OpenSSH prints it: `SHA256:<base64>`.
pub fn fingerprint(key: &PublicKey) -> String {
    key.fingerprint(HashAlg::Sha256).to_string()
}

/// The checksums of the helper that ships with the tool and of the helper of the previous
/// release, parsed once from the embedded `helper/SHA256SUMS` and `helper/SHA256SUMS.previous`.
///
/// # Panics
///
/// When an embedded file does not parse. That is a build defect, and the unit test
/// `the_embedded_sums_parse` fails on it before such a gateway ships.
pub fn expected_helper_checksums() -> &'static HelperSums {
    static SUMS: OnceLock<HelperSums> = OnceLock::new();
    SUMS.get_or_init(|| {
        HelperSums::parse(SUMS_CURRENT, SUMS_PREVIOUS)
            .unwrap_or_else(|e| panic!("the embedded helper/SHA256SUMS files: {e}"))
    })
}

/// A checksum of a sums file as 64 lower-case hex digits, the form `helper_checksum` prints.
pub fn sum_hex(sum: &[u8; 32]) -> String {
    sum.iter().map(|b| format!("{b:02x}")).collect()
}

/// The current line of one architecture as 64 lower-case hex digits.
pub fn current_checksum(sums: &HelperSums, arch: Arch) -> String {
    sums.current.get(&arch).map(sum_hex).unwrap_or_default()
}

/// Both current lines, for the detail of a refusal: `x86_64 <hex>, aarch64 <hex>`.
pub fn current_checksums_text(sums: &HelperSums) -> String {
    Arch::ALL
        .iter()
        .map(|&arch| format!("{} {}", arch.name(), current_checksum(sums, arch)))
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two Ed25519 public keys from `ssh-keygen -t ed25519`, with no private key kept.
    const KEY_A: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJJMxwkNMB5ymiGms7byjP5enLOf1/+LHWnDXBMI/E8S";
    const KEY_B: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBgRUMQaOAu9wq0HsBRAt7S6SFNnaTCOi+rsmElhNOdz";

    fn target(name: &str, extra: &str) -> String {
        format!(
            "[[target]]\nname = \"{name}\"\nhost = \"192.0.2.1\"\nhost_key = \"{KEY_A}\"\n{extra}\n"
        )
    }

    #[test]
    fn a_valid_file_with_two_targets() {
        let text = format!("{}{}", target("web-1", ""), target("db.2", "port = 2222"));
        let scope = parse(&text).unwrap();
        assert_eq!(scope.targets.len(), 2);
        assert_eq!(scope.targets[0].name, "web-1");
        assert_eq!(scope.targets[0].port, 22);
        assert_eq!(scope.targets[0].host, "192.0.2.1");
        assert_eq!(scope.targets[1].name, "db.2");
        assert_eq!(scope.targets[1].port, 2222);
        assert!(scope.get("db.2").is_some());
        assert!(scope.get("web-3").is_none());
    }

    #[test]
    fn an_empty_file_has_no_target() {
        assert!(parse("").unwrap().targets.is_empty());
    }

    #[test]
    fn errors_make_the_file_invalid() {
        let cases = [
            ("unknown key", target("web-1", "user = \"root\"")),
            (
                "unknown top-level key",
                format!("x = 1\n{}", target("web-1", "")),
            ),
            (
                "duplicate name",
                format!("{}{}", target("web-1", ""), target("web-1", "")),
            ),
            ("upper-case name", target("Web-1", "")),
            ("name with a leading dash", target("-web", "")),
            ("name of 64 characters", target(&"a".repeat(64), "")),
            ("port 0", target("web-1", "port = 0")),
            ("port 65536", target("web-1", "port = 65536")),
            ("negative port", target("web-1", "port = -1")),
            ("port as a string", target("web-1", "port = \"22\"")),
            (
                "missing host_key",
                "[[target]]\nname = \"a\"\nhost = \"h\"\n".to_string(),
            ),
            (
                "host with a blank",
                format!("[[target]]\nname = \"a\"\nhost = \"a b\"\nhost_key = \"{KEY_A}\"\n"),
            ),
            (
                "bad host_key",
                "[[target]]\nname = \"a\"\nhost = \"h\"\nhost_key = \"ssh-ed25519 AAAA\"\n"
                    .to_string(),
            ),
            ("not TOML", "[[target]\n".to_string()),
        ];
        for (what, text) in cases {
            assert!(parse(&text).is_err(), "{what} was accepted");
        }
    }

    #[test]
    fn a_name_of_63_characters_is_valid() {
        assert!(valid_name(&"a".repeat(63)));
        assert!(valid_name("0"));
        assert!(!valid_name(""));
        assert!(!valid_name(".a"));
    }

    #[test]
    fn another_host_key_type_is_an_error_that_names_it() {
        let text = "[[target]]\nname = \"a\"\nhost = \"h\"\nhost_key = \"ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBPkHVZ4sqXyNozG17o3eWrXb5+4B9ccrhhUTP1bTUyKMdN2T7X2OuVA7ZcHpX+Q363MwQgxg7jNYy5PVBXyfONI= x\"\n";
        let error = parse(text).unwrap_err();
        assert!(error.contains("ecdsa-sha2-nistp256"), "{error}");
    }

    #[test]
    fn a_file_over_1_mib_is_invalid() {
        let mut text = target("web-1", "");
        text.push('#');
        text.push_str(&"x".repeat(MAX_SCOPE_BYTES as usize));
        let error = parse(&text).unwrap_err();
        assert!(error.contains("over"), "{error}");

        let dir = std::env::temp_dir().join(format!("gws-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("scope.toml");
        std::fs::write(&path, &text).unwrap();
        let error = load(&path).unwrap_err();
        assert!(error.contains("over"), "{error}");
        assert!(load(&dir.join("missing.toml")).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_pin_ignores_the_comment() {
        let bare = PublicKey::from_openssh(KEY_A).unwrap();
        let commented = PublicKey::from_openssh(&format!("{KEY_A} web-1")).unwrap();
        let other = PublicKey::from_openssh(KEY_B).unwrap();
        assert!(same_key(&bare, &commented));
        assert!(same_key(&commented, &bare));
        assert!(!same_key(&bare, &other));
        assert_eq!(fingerprint(&bare), fingerprint(&commented));
        assert!(fingerprint(&bare).starts_with("SHA256:"));
        assert_ne!(fingerprint(&bare), fingerprint(&other));
    }

    #[test]
    fn the_embedded_sums_parse() {
        let sums = HelperSums::parse(SUMS_CURRENT, SUMS_PREVIOUS).unwrap();
        assert_eq!(expected_helper_checksums(), &sums);
        for arch in Arch::ALL {
            let hex = current_checksum(&sums, arch);
            assert_eq!(hex.len(), 64);
            assert!(
                hex.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "{hex}"
            );
            assert_eq!(sums.matches(&hex), protocol::sums::SumMatch::Current(arch));
            let line = format!("{hex}  {}\n", arch.file_name());
            assert!(SUMS_CURRENT.contains(&line), "{line}");
        }
        let text = current_checksums_text(&sums);
        assert!(text.starts_with("x86_64 "), "{text}");
        assert!(text.contains(", aarch64 "), "{text}");
    }
}
