//! The scope file, the host-key pin and the checksum of the helper that ships with the tool.
//!
//! The scope file is TOML with a list of `[[target]]` tables, a list of `[[domain]]` tables and no
//! other key. Each list can be missing:
//!
//! ```toml
//! [[target]]
//! name = "web-1"
//! host = "203.0.113.10"
//! port = 22
//! host_key = "ssh-ed25519 AAAA... web-1"
//! profile = "strict"
//! scan_exclude = ["/srv/data"]
//!
//! [[domain]]
//! name = "example.org"
//! ranges = ["192.0.2.0/28"]
//! dkim_selectors = ["s1"]
//! ```
//!
//! `port` defaults to 22 and `profile` to `baseline`. The file checks only the form of a
//! profile name, the form of a target name. The gateway checks that the name is a profile of its
//! library when it runs `check` or `scope_check`. `scan_exclude` is the list of the paths that the
//! fact `scan` leaves out on this target, at most 16. Without it, the scan leaves out none.
//!
//! A `[[domain]]` table declares a domain, the operator's own public address ranges and extra DKIM
//! selectors. docs/designs/domain_assessment.md, "Scope file", gives its rules. The range of the
//! example lies in a reserved block, so only a build with the feature `test-ranges` accepts it.
//!
//! An unknown key, a duplicate name, a bad value or a file over 1 MiB makes the whole file
//! invalid.
//!
//! [`approver_report`] compares a target's `approver_keys` value with the tool-side approvers
//! files, for `scope_check`.

use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

use domain::decision::valid_domain;
use domain::lookup;
use domain::net::Policy;
use domain::net::ipnet::IpNet;
use protocol::args::ArgError;
use protocol::facts::Fact;
use protocol::parse::approvers::{HARDWARE_KEYS_ONLY, REASONS};
use protocol::sshsig;
use protocol::sums::{Arch, HelperSums};
use russh::keys::{HashAlg, PublicKey};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::approvers::Approvers;

/// The largest scope file.
pub const MAX_SCOPE_BYTES: u64 = 1024 * 1024;
/// The most `[[domain]]` tables of a scope file.
pub const MAX_DOMAINS: usize = 5;
/// The most ranges of one domain.
pub const MAX_RANGES: usize = 64;
/// The most DKIM selectors of one domain.
pub const MAX_SELECTORS: usize = 32;
/// The shortest prefix of an IPv4 range, so a range holds at most 65,536 addresses.
const MIN_PREFIX_V4: u8 = 16;
/// The shortest prefix of an IPv6 range.
const MIN_PREFIX_V6: u8 = 48;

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
    #[serde(default)]
    domain: Vec<RawDomain>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTarget {
    name: String,
    host: String,
    port: Option<i64>,
    host_key: String,
    profile: Option<String>,
    #[serde(default)]
    scan_exclude: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDomain {
    name: String,
    #[serde(default)]
    ranges: Vec<String>,
    #[serde(default)]
    dkim_selectors: Vec<String>,
}

/// The profile of a target whose scope-file table has no `profile` key.
pub const DEFAULT_PROFILE: &str = "baseline";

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
    /// The name of the profile whose checks `check` runs on the target: the `profile` key, or
    /// `baseline`.
    pub profile: String,
    /// The paths that `scan` leaves out on the target, in the form of its argument words.
    pub scan_exclude: Vec<String>,
}

impl Target {
    /// What the `started` line of a run says about the machine behind the name: its host, its
    /// port and the fingerprint of its pinned host key. Two entries with the same name and
    /// another identity can be two machines.
    pub fn identity(&self) -> Value {
        json!({
            "host": self.host,
            "port": self.port,
            "host_key": fingerprint(&self.host_key),
        })
    }
}

/// One domain of the scope file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Domain {
    /// The DNS name, lower case, with no trailing dot.
    pub name: String,
    /// The operator's own address ranges, each in its network form and outside the reserved blocks.
    pub ranges: Vec<IpNet>,
    /// The DKIM selectors to try besides the built-in ones.
    pub dkim_selectors: Vec<String>,
}

/// The targets and the domains of a valid scope file, each in file order.
#[derive(Debug, Clone)]
pub struct Scope {
    pub targets: Vec<Target>,
    pub domains: Vec<Domain>,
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
        let profile = match t.profile {
            None => DEFAULT_PROFILE.to_string(),
            Some(p) if valid_name(&p) => p,
            Some(p) => {
                return Err(format!("target {}: the profile {p:?} is not valid", t.name));
            }
        };
        check_scan_exclude(&t.scan_exclude).map_err(|e| format!("target {}: {e}", t.name))?;
        targets.push(Target {
            name: t.name,
            host: t.host,
            port,
            host_key,
            profile,
            scan_exclude: t.scan_exclude,
        });
    }
    let domains = check_domains(raw.domain)?;
    Ok(Scope { targets, domains })
}

/// Checks the excluded paths with the form that the helper takes, so no path of the file can make it
/// refuse a whole batch.
fn check_scan_exclude(paths: &[String]) -> Result<(), String> {
    let words: Vec<&str> = paths.iter().map(String::as_str).collect();
    Fact::Scan.check_arguments(&words).map_err(|e| match e {
        ArgError::Count { expected, got } => {
            format!("scan_exclude has {got} paths, over {expected}")
        }
        ArgError::Form { index } => {
            format!(
                "the path {:?} of scan_exclude is not valid",
                words[index - 1]
            )
        }
    })
}

fn check_domains(raw: Vec<RawDomain>) -> Result<Vec<Domain>, String> {
    if raw.len() > MAX_DOMAINS {
        return Err(format!(
            "the file has {} domains, over {MAX_DOMAINS}",
            raw.len()
        ));
    }
    let mut names = HashSet::new();
    let mut domains = Vec::with_capacity(raw.len());
    for (i, d) in raw.into_iter().enumerate() {
        let n = i + 1;
        if !valid_domain(&d.name) {
            return Err(format!("domain {n}: the name {:?} is not valid", d.name));
        }
        if !names.insert(d.name.clone()) {
            return Err(format!("domain {n}: the name {} is given twice", d.name));
        }
        let fail = |problem: String| format!("domain {}: {problem}", d.name);
        if d.ranges.len() > MAX_RANGES {
            return Err(fail(format!(
                "{} ranges, over {MAX_RANGES}",
                d.ranges.len()
            )));
        }
        let ranges = d
            .ranges
            .iter()
            .map(|text| parse_range(text))
            .collect::<Result<_, _>>()
            .map_err(fail)?;
        if d.dkim_selectors.len() > MAX_SELECTORS {
            return Err(fail(format!(
                "{} DKIM selectors, over {MAX_SELECTORS}",
                d.dkim_selectors.len()
            )));
        }
        if let Some(bad) = d.dkim_selectors.iter().find(|s| !valid_selector(s)) {
            return Err(fail(format!("the DKIM selector {bad:?} is not valid")));
        }
        // Both parts can be valid and still make a name that no DNS query can carry.
        let too_long =
            |selector: &&String| !lookup::valid_name(&format!("{selector}._domainkey.{}", d.name));
        if let Some(bad) = d.dkim_selectors.iter().find(too_long) {
            return Err(fail(format!(
                "the DNS name of the DKIM selector {bad:?} is over 253 characters"
            )));
        }
        domains.push(Domain {
            name: d.name,
            ranges,
            dkim_selectors: d.dkim_selectors,
        });
    }
    Ok(domains)
}

/// A DKIM selector: `^[a-z0-9][a-z0-9._-]{0,62}$`, in labels that a DNS query can carry.
fn valid_selector(selector: &str) -> bool {
    selector.len() <= 63
        && selector.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && lookup::valid_name(selector)
}

/// One declared range. A range with host bits is refused and not cut, because the cut range would
/// declare more addresses than the operator wrote.
fn parse_range(text: &str) -> Result<IpNet, String> {
    let range: IpNet = text
        .parse()
        .map_err(|_| format!("the range {text:?} is not <address>/<prefix length>"))?;
    let shortest = match range {
        IpNet::V4(_) => MIN_PREFIX_V4,
        IpNet::V6(_) => MIN_PREFIX_V6,
    };
    if range.prefix_len() < shortest {
        return Err(format!("the range {range} is wider than /{shortest}"));
    }
    let network = range.trunc();
    if range != network {
        return Err(format!(
            "the range {range} is not in its network form, {network}"
        ));
    }
    if Policy::standard().overlaps_reserved(&range) {
        return Err(format!("the range {range} overlaps a reserved block"));
    }
    Ok(range)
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

/// The `approver_keys` object of one target in a `scope_check` response and on its passing
/// gate line: `{"missing":[...],"revoked":[...],"invalid":...,"error":...,"detail":...}`.
///
/// `value` is the target's `approver_keys` value, or the reason and the detail of a failed
/// read. `tool` is the
/// tool-side approvers files, or the error text of `Approvers::load`.
///
/// * `missing`: the key id of each enrolled key of the tool, in file order, whose fingerprint is
///   not revoked and that the target does not enroll. For a target that takes hardware keys only,
///   it leaves out the `ssh-ed25519` keys, which that target refuses.
/// * `revoked`: each fingerprint of the target's value, in the target's order, that the tool's
///   revoked file lists.
/// * `invalid`: the reason of a target value `invalid <reason>`.
/// * `error`: `approvers_file_invalid` when the tool's files did not load, the read reason when
///   the read failed, or `unexpected_value` when the value is not of the form of `approver_keys`.
/// * `detail`: the load error with `approvers_file_invalid`, the detail of the read when the
///   read failed (for `host_key_mismatch`, the pinned and the offered fingerprints), otherwise
///   null.
pub fn approver_report(value: Result<&str, (&str, &str)>, tool: Result<&Approvers, &str>) -> Value {
    let report = |missing: Vec<String>,
                  revoked: Vec<String>,
                  invalid: Option<&str>,
                  error: Option<&str>,
                  detail: Option<&str>| {
        json!({
            "missing": missing,
            "revoked": revoked,
            "invalid": invalid,
            "error": error,
            "detail": detail,
        })
    };
    let tool = match tool {
        Ok(tool) => tool,
        Err(detail) => {
            return report(
                Vec::new(),
                Vec::new(),
                None,
                Some("approvers_file_invalid"),
                Some(detail),
            );
        }
    };
    let value = match value {
        Ok(value) if Fact::ApproverKeys.can_print(value) => value,
        Ok(_) => return report(Vec::new(), Vec::new(), None, Some("unexpected_value"), None),
        Err((reason, detail)) => {
            return report(Vec::new(), Vec::new(), None, Some(reason), Some(detail));
        }
    };
    if let Some(reason) = value
        .strip_prefix("invalid ")
        .filter(|reason| REASONS.contains(reason))
    {
        return report(Vec::new(), Vec::new(), Some(reason), None, None);
    }
    let enrolled: Vec<&str> = if value == "none" {
        Vec::new()
    } else {
        value
            .split('\n')
            .filter_map(|line| line.split_once(' ').map(|(_, fingerprint)| fingerprint))
            .collect()
    };
    // The whole first line, because `hardware-keys-only` is also a legal key id.
    let hardware_keys_only = value.split('\n').next() == Some(HARDWARE_KEYS_ONLY);
    let missing = tool
        .enrolled
        .iter()
        .filter(|e| {
            let fingerprint = e.approver.key.fingerprint();
            let refused =
                hardware_keys_only && matches!(e.approver.key, sshsig::PublicKey::Ed25519(_));
            !refused
                && !tool.revoked.contains(&fingerprint)
                && !enrolled.contains(&fingerprint.as_str())
        })
        .map(|e| e.approver.id.to_string())
        .collect();
    let revoked = enrolled
        .iter()
        .filter(|fingerprint| tool.revoked.iter().any(|r| r == *fingerprint))
        .map(|fingerprint| fingerprint.to_string())
        .collect();
    report(missing, revoked, None, None, None)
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
    fn the_profile_defaults_to_baseline() {
        let text = format!(
            "{}{}",
            target("web-1", ""),
            target("db-1", "profile = \"strict\"")
        );
        let scope = parse(&text).unwrap();
        assert_eq!(scope.targets[0].profile, "baseline");
        assert_eq!(scope.targets[1].profile, "strict");
        // The file checks the form only: a name that no profile has is the gateway's refusal.
        let scope = parse(&target("web-1", "profile = \"custom-1\"")).unwrap();
        assert_eq!(scope.targets[0].profile, "custom-1");
    }

    #[test]
    fn the_excluded_paths_of_a_target() {
        let with = |paths: &[&str]| target("web-1", &format!("scan_exclude = {paths:?}"));
        let of = |text: &str| parse(text).unwrap().targets.remove(0).scan_exclude;
        assert!(of(&target("web-1", "")).is_empty());
        assert!(of(&with(&[])).is_empty());
        assert_eq!(of(&with(&["/srv/a", "/b"])), ["/srv/a", "/b"]);
        assert_eq!(of(&with(&["/srv"; 16])).len(), 16);
        // The message names the count or the bad path, because one bad path stops every target.
        let error = parse(&with(&["/srv"; 17])).unwrap_err();
        assert_eq!(error, "target web-1: scan_exclude has 17 paths, over 16");
        for bad in ["srv", "/a/../b", "/srv/", "/a b", "/", ""] {
            let error = parse(&with(&["/srv", bad])).unwrap_err();
            let named = format!("target web-1: the path {bad:?} of scan_exclude is not valid");
            assert_eq!(error, named);
        }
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
                "upper-case profile",
                target("web-1", "profile = \"Strict\""),
            ),
            ("empty profile", target("web-1", "profile = \"\"")),
            ("profile with a blank", target("web-1", "profile = \"a b\"")),
            (
                "profile as a list",
                target("web-1", "profile = [\"strict\"]"),
            ),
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

    /// The tool-side approvers file with one random Ed25519 key for each id, in this order, the
    /// fingerprints of those keys, and the fingerprint of one more key that the file does not
    /// enroll.
    fn tool(ids: &[&str]) -> (Approvers, Vec<String>, String) {
        let random = || {
            let key =
                russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519)
                    .unwrap();
            let line = key.public_key().to_openssh().unwrap();
            let mut words = line.split_whitespace();
            format!("{} {}", words.next().unwrap(), words.next().unwrap())
        };
        let text: String = ids
            .iter()
            .map(|id| format!("{id} {id} {}\n", random()))
            .collect();
        let enrolled = crate::approvers::parse_approvers(text.as_bytes()).unwrap();
        let fingerprints = enrolled
            .iter()
            .map(|e| e.approver.key.fingerprint())
            .collect();
        let other = crate::approvers::parse_approvers(format!("x x {}\n", random()).as_bytes())
            .unwrap()[0]
            .approver
            .key
            .fingerprint();
        let approvers = Approvers {
            enrolled,
            revoked: Vec::new(),
        };
        (approvers, fingerprints, other)
    }

    fn found(missing: &[&str], revoked: &[&str]) -> Value {
        json!({
            "missing": missing,
            "revoked": revoked,
            "invalid": null,
            "error": null,
            "detail": null,
        })
    }

    #[test]
    fn approver_report_of_the_keys_on_a_target() {
        let (mut tool, fp, other) = tool(&["alice", "bob", "carol"]);
        let lines = |keys: &[(&str, &str)]| -> String {
            keys.iter()
                .map(|(id, fp)| format!("{id} {fp}"))
                .collect::<Vec<_>>()
                .join("\n")
        };
        let every = lines(&[("alice", &fp[0]), ("bob", &fp[1]), ("carol", &fp[2])]);
        assert_eq!(approver_report(Ok(&every), Ok(&tool)), found(&[], &[]));
        // A key id on the target does not count, only its fingerprint.
        let renamed = lines(&[("a", &fp[0]), ("b", &fp[1]), ("c", &fp[2])]);
        assert_eq!(approver_report(Ok(&renamed), Ok(&tool)), found(&[], &[]));
        let no_bob = lines(&[("alice", &fp[0]), ("carol", &fp[2])]);
        assert_eq!(
            approver_report(Ok(&no_bob), Ok(&tool)),
            found(&["bob"], &[])
        );
        // `missing` keeps the order of the tool's file, whatever the target's order.
        let only_bob = lines(&[("bob", &fp[1])]);
        assert_eq!(
            approver_report(Ok(&only_bob), Ok(&tool)),
            found(&["alice", "carol"], &[])
        );
        assert_eq!(
            approver_report(Ok("none"), Ok(&tool)),
            found(&["alice", "bob", "carol"], &[])
        );
        // A key that the tool does not enroll and that is not revoked is not reported.
        let extra = lines(&[
            ("alice", &fp[0]),
            ("bob", &fp[1]),
            ("carol", &fp[2]),
            ("x", &other),
        ]);
        assert_eq!(approver_report(Ok(&extra), Ok(&tool)), found(&[], &[]));

        // A revoked key that the tool no longer enrolls, still on the target.
        tool.revoked = vec![other.clone()];
        assert_eq!(
            approver_report(Ok(&extra), Ok(&tool)),
            found(&[], &[other.as_str()])
        );
        // A key both enrolled on the tool and revoked is revoked, never missing.
        tool.revoked = vec![fp[1].clone()];
        assert_eq!(approver_report(Ok(&no_bob), Ok(&tool)), found(&[], &[]));
        assert_eq!(
            approver_report(Ok(&every), Ok(&tool)),
            found(&[], &[fp[1].as_str()])
        );
        assert_eq!(
            approver_report(Ok("none"), Ok(&tool)),
            found(&["alice", "carol"], &[])
        );
        // `revoked` keeps the order of the target's value.
        tool.revoked = vec![fp[0].clone(), fp[2].clone()];
        let reversed = lines(&[("carol", &fp[2]), ("bob", &fp[1]), ("alice", &fp[0])]);
        assert_eq!(
            approver_report(Ok(&reversed), Ok(&tool)),
            found(&[], &[fp[2].as_str(), fp[0].as_str()])
        );
        // An empty tool file misses no key.
        let empty = Approvers::default();
        assert_eq!(approver_report(Ok("none"), Ok(&empty)), found(&[], &[]));
    }

    /// A hardware key's approver, made from a fixed Ed25519 point.
    fn hardware(id: &str) -> crate::approvers::Enrolled {
        let key = russh::keys::PublicKey::from_openssh(KEY_A).unwrap();
        let key = key.key_data().ed25519().unwrap().0;
        crate::approvers::Enrolled {
            approver: protocol::parse::approvers::Approver {
                id: sshsig::KeyId::new(id).unwrap(),
                key: sshsig::PublicKey::SkEd25519 {
                    key,
                    application: "ssh:".to_string(),
                },
            },
            user: id.to_string(),
        }
    }

    #[test]
    fn approver_report_of_a_target_with_hardware_keys_only() {
        let (mut tool, fp, other) = tool(&["alice", "bob"]);
        tool.enrolled.push(hardware("fido"));
        let fido = tool.enrolled[2].approver.key.fingerprint();
        // The target refuses the file keys of alice and bob, so they are not missing there.
        let value = format!("hardware-keys-only\nfido {fido}");
        assert_eq!(approver_report(Ok(&value), Ok(&tool)), found(&[], &[]));
        // A hardware key of the tool that the target lacks still is.
        let value = format!("hardware-keys-only\nx {other}");
        assert_eq!(
            approver_report(Ok(&value), Ok(&tool)),
            found(&["fido"], &[])
        );
        // The same keys without the choice.
        let value = format!("fido {fido}");
        assert_eq!(
            approver_report(Ok(&value), Ok(&tool)),
            found(&["alice", "bob"], &[])
        );
        // A first line whose key id is `hardware-keys-only` is a key line, not the choice.
        let value = format!("hardware-keys-only {}\nfido {fido}", fp[0]);
        assert_eq!(approver_report(Ok(&value), Ok(&tool)), found(&["bob"], &[]));
        // `none` does not carry the choice, so every key is missing.
        assert_eq!(
            approver_report(Ok("none"), Ok(&tool)),
            found(&["alice", "bob", "fido"], &[])
        );
        assert_eq!(
            approver_report(Ok("invalid file_key"), Ok(&tool))["invalid"],
            "file_key"
        );
        // A revoked key is listed as before.
        tool.revoked = vec![fido.clone()];
        let value = format!("hardware-keys-only\nfido {fido}");
        assert_eq!(
            approver_report(Ok(&value), Ok(&tool)),
            found(&[], &[fido.as_str()])
        );
    }

    #[test]
    fn approver_report_of_an_invalid_value_a_failed_read_and_a_bad_tool_file() {
        let (tool, fp, _) = tool(&["alice"]);
        let only = |field: &str, value: &str| {
            let mut report = found(&[], &[]);
            report[field] = Value::from(value);
            report
        };
        assert_eq!(
            approver_report(Ok("invalid bad_mode"), Ok(&tool)),
            only("invalid", "bad_mode")
        );
        assert_eq!(
            approver_report(Ok("invalid bad_owner"), Ok(&tool)),
            only("invalid", "bad_owner")
        );
        for value in [
            "hello",
            "invalid nonsense",
            &"0".repeat(64),
            &format!("alice {}\nalice {}", fp[0], fp[0]),
            "",
        ] {
            assert_eq!(
                approver_report(Ok(value), Ok(&tool)),
                only("error", "unexpected_value"),
                "{value:?}"
            );
        }
        for reason in [
            "helper_refused",
            "cannot_read",
            "unreachable",
            "helper_failed",
            "host_key_mismatch",
        ] {
            let detail = "the target offered SHA256:b, the pin is SHA256:a";
            let mut expected = only("error", reason);
            expected["detail"] = Value::from(detail);
            assert_eq!(approver_report(Err((reason, detail)), Ok(&tool)), expected);
        }
        let detail =
            "/etc/seawall/approvers: line 1 is not <key id> <user> <key type> <base64 public key>";
        let mut expected = only("error", "approvers_file_invalid");
        expected["detail"] = Value::from(detail);
        // The tool's files come first: no value counts when they did not load.
        assert_eq!(approver_report(Ok("none"), Err(detail)), expected);
        assert_eq!(
            approver_report(Err(("unreachable", "timed out")), Err(detail)),
            expected
        );
    }
}
