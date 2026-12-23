//! The nuclei template set: the list of the nuclei templates that a person reviewed and allowed.
//!
//! The set is checks-library/nuclei/templates.toml. "The template set" and "The set's format" of
//! docs/designs/domain_assessment.md give its rules and its form. [`TemplateSet::parse`] refuses
//! a text that breaks either, so every reader of the set gets the same refusals.
//! [`TemplateSet::render`] writes the one form of the file. This module reads no file.

use std::collections::BTreeSet;
use std::fmt::{self, Write as _};

use serde::Deserialize;

/// The protocols that a template of the set can have. Each is also a folder of the release.
pub const PROTOCOLS: [&str; 5] = ["dns", "http", "network", "ssl", "websocket"];

/// The protocols that nuclei has and the set refuses.
pub const EXCLUDED_PROTOCOLS: [&str; 5] = ["code", "file", "headless", "javascript", "workflow"];

/// The tags that the set refuses, with each spelling that the templates release uses. They are
/// compared without ASCII case, and with each part of a tag between dots, because the release has
/// tags such as `intrusive.vkev`, two tags joined by a typing error.
pub const EXCLUDED_TAGS: [&str; 10] = [
    "intrusive",
    "dos",
    "fuzz",
    "fuzzing",
    "bruteforce",
    "creds-stuffing",
    "default-login",
    "default-logins",
    "default-credentials",
    "oast",
];

/// The folders of the release whose templates trigger a known flaw, compared without ASCII case.
pub const FLAW_FOLDERS: [&str; 3] = ["cves", "cnvd", "vulnerabilities"];

/// The outside checks that a template can feed.
pub const CHECKS: [&str; 3] = ["admin-panel-exposed", "default-page", "known-version"];

/// The most requests of a template.
pub const MAX_REQUESTS: u64 = 5;

/// The only version of the form.
const VERSION: u64 = 1;

/// The most bytes of the text of a set.
const MAX_BYTES: usize = 1024 * 1024;

/// The most entries of a set.
const MAX_ENTRIES: usize = 4096;

/// The most bytes of a path.
const MAX_PATH: usize = 255;

/// The most tags of an entry, and the most characters of a tag.
const MAX_TAGS: usize = 64;

/// The most characters of the name of a reviewer.
const MAX_REVIEWER: usize = 200;

/// The most characters of the reason of a separate review.
const MAX_REASON: usize = 2000;

/// The most characters of a quoted value or of a message of the `toml` crate in an error.
const MAX_QUOTED: usize = 200;

/// The comment at the start of the file.
const HEADER: &str = "\
# The nuclei templates that a person reviewed and allowed. checks-library/README.md gives the rules.
# `seawall-data nuclei-templates` writes this file and keeps no other comment.
";

/// The template set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateSet {
    /// The version of the form, 1.
    pub version: u64,
    /// The pinned nuclei release, such as `3.11.1`.
    pub nuclei: String,
    /// The pinned release of the templates, such as `v10.5.4`.
    pub templates: String,
    /// The SHA-256 of the file `templates-checksum.txt` of that release, which differs in each
    /// release.
    pub templates_sha256: String,
    /// The hashes of the nuclei binary.
    pub binary: Binary,
    /// The allowed templates, in the order of the text.
    pub entries: Vec<Template>,
}

/// The SHA-256 of the file `nuclei` in the archive of the release, for each processor type.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binary {
    /// The binary for `x86_64`.
    pub x86_64: String,
    /// The binary for `aarch64`.
    pub aarch64: String,
}

/// An allowed template with its review.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Template {
    /// The path of the file inside the templates release.
    pub path: String,
    /// The SHA-256 of the file, or empty until `seawall-data nuclei-templates` fills it.
    pub sha256: String,
    /// The protocol of the template's blocks, as the reviewer read it.
    pub protocol: String,
    /// The number of requests that the template sends.
    pub requests: u64,
    /// The tags, as the template has them.
    pub tags: Vec<String>,
    /// The outside check that the template feeds.
    pub check: String,
    /// The template's requests only read a version, as the reviewer read them.
    pub version_only: bool,
    /// The template sends a flaw-trigger request, as the reviewer read it.
    pub flaw_trigger: bool,
    /// The date of the review, `YYYY-MM-DD`.
    pub reviewed: String,
    /// The person who read the template.
    pub reviewer: String,
    /// The reason of the separate review of a template that sends a flaw-trigger request, or empty.
    pub flaw_trigger_review: String,
}

/// Why a template set is refused. [`TemplateSetError::detail`] gives the reason as one word, and
/// `Display` gives that word and a sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplateSetError {
    /// The TOML, a key, a value or a length is wrong.
    Form(String),
    /// The template of this path has a protocol that the set refuses.
    ExcludedProtocol {
        /// The path of the entry.
        path: String,
        /// The protocol.
        protocol: String,
    },
    /// The template of this path has a tag that the set refuses.
    ExcludedTag {
        /// The path of the entry.
        path: String,
        /// The tag, as the entry has it.
        tag: String,
    },
    /// The template of this path sends more than [`MAX_REQUESTS`] requests.
    TooManyRequests {
        /// The path of the entry.
        path: String,
        /// The number of requests.
        requests: u64,
    },
    /// The entry of this path names a check that is not in [`CHECKS`].
    UnknownCheck {
        /// The path of the entry.
        path: String,
        /// The check.
        check: String,
    },
    /// The template of this path sends a flaw-trigger request, or is one of a known flaw that does
    /// more than read a version, and the entry has no reason of a separate review.
    FlawTriggerReview {
        /// The path of the entry.
        path: String,
    },
}

impl TemplateSetError {
    /// The reason: `form`, `excluded_protocol`, `excluded_tag`, `too_many_requests`,
    /// `unknown_check` or `flaw_trigger_review`.
    pub fn detail(&self) -> &'static str {
        match self {
            Self::Form(_) => "form",
            Self::ExcludedProtocol { .. } => "excluded_protocol",
            Self::ExcludedTag { .. } => "excluded_tag",
            Self::TooManyRequests { .. } => "too_many_requests",
            Self::UnknownCheck { .. } => "unknown_check",
            Self::FlawTriggerReview { .. } => "flaw_trigger_review",
        }
    }
}

impl fmt::Display for TemplateSetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: ", self.detail())?;
        match self {
            Self::Form(message) => f.write_str(message),
            Self::ExcludedProtocol { path, protocol } => {
                write!(f, "`{path}` has the protocol `{protocol}`")
            }
            Self::ExcludedTag { path, tag } => write!(f, "`{path}` has the tag `{tag}`"),
            Self::TooManyRequests { path, requests } => {
                write!(
                    f,
                    "`{path}` sends {requests} requests, more than {MAX_REQUESTS}"
                )
            }
            Self::UnknownCheck { path, check } => {
                write!(f, "`{path}` names the unknown check `{}`", printable(check))
            }
            Self::FlawTriggerReview { path } => write!(
                f,
                "`{path}` sends a flaw-trigger request, or is a template of a known flaw that \
                 does more than read a version, and `flaw_trigger_review` is empty"
            ),
        }
    }
}

impl std::error::Error for TemplateSetError {}

/// The keys of the file. A set with no `[[template]]` is valid.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSet {
    version: u64,
    nuclei: String,
    templates: String,
    templates_sha256: String,
    binary: Binary,
    #[serde(default)]
    template: Vec<Template>,
}

impl TemplateSet {
    /// The set of this TOML text. The form of the whole set comes first, then the safety rules of
    /// each entry in the order of the text, so a text with more than one fault always gives the
    /// same reason.
    pub fn parse(text: &str) -> Result<Self, TemplateSetError> {
        if text.len() > MAX_BYTES {
            return Err(form(format!("the set is over {MAX_BYTES} bytes")));
        }
        let raw: RawSet = toml::from_str(text).map_err(|e| toml_error(text, &e))?;
        check_tables(text)?;
        if raw.version != VERSION {
            return Err(form(format!("`version` is not {VERSION}")));
        }
        if !is_release(&raw.nuclei) {
            return Err(form("`nuclei` is not a release such as `3.11.1`"));
        }
        if !raw.templates.strip_prefix('v').is_some_and(is_release) {
            return Err(form("`templates` is not a release such as `v10.5.4`"));
        }
        if !is_sha256(&raw.templates_sha256) {
            return Err(form("`templates_sha256` is not 64 lowercase hex digits"));
        }
        for (key, hash) in [
            ("x86_64", &raw.binary.x86_64),
            ("aarch64", &raw.binary.aarch64),
        ] {
            if !is_sha256(hash) {
                return Err(form(format!(
                    "`{key}` of `[binary]` is not 64 lowercase hex digits"
                )));
            }
        }
        if raw.template.len() > MAX_ENTRIES {
            return Err(form(format!("the set has more than {MAX_ENTRIES} entries")));
        }
        let mut paths = BTreeSet::new();
        for entry in &raw.template {
            let fault = entry
                .form_fault()
                .or_else(|| (!paths.insert(&entry.path)).then(|| "the path is repeated".into()));
            if let Some(fault) = fault {
                return Err(form(format!("`{}`: {fault}", printable(&entry.path))));
            }
        }
        for entry in &raw.template {
            entry.check_rules()?;
        }
        Ok(Self {
            version: raw.version,
            nuclei: raw.nuclei,
            templates: raw.templates,
            templates_sha256: raw.templates_sha256,
            binary: raw.binary,
            entries: raw.template,
        })
    }

    /// The text of the set in the one form of the file, with the entries sorted by path.
    /// [`TemplateSet::parse`] of it gives this set with its entries sorted.
    pub fn render(&self) -> String {
        let mut entries: Vec<&Template> = self.entries.iter().collect();
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        let mut out = format!(
            "{HEADER}version = {}\nnuclei = {}\ntemplates = {}\n\
             templates_sha256 = {}\n\n[binary]\nx86_64 = {}\naarch64 = {}\n",
            self.version,
            quote(&self.nuclei),
            quote(&self.templates),
            quote(&self.templates_sha256),
            quote(&self.binary.x86_64),
            quote(&self.binary.aarch64),
        );
        for entry in entries {
            entry.render(&mut out);
        }
        out
    }
}

impl Template {
    /// What breaks the form of the entry, if anything does.
    fn form_fault(&self) -> Option<String> {
        if !is_path(&self.path) {
            return Some(format!(
                "`path` is not a relative path to a .yaml file, of at most {MAX_PATH} characters \
                 of A-Z, a-z, 0-9, `.`, `_`, `-` and `/`"
            ));
        }
        if !self.sha256.is_empty() && !is_sha256(&self.sha256) {
            return Some("`sha256` is not empty or 64 lowercase hex digits".into());
        }
        let protocol = self.protocol.as_str();
        if PROTOCOLS.contains(&protocol) {
            // The folder can be the one of another allowed protocol, because the release keeps
            // some templates there.
            let folder = self.path.split('/').next().unwrap_or_default();
            if !PROTOCOLS.contains(&folder) {
                return Some(format!(
                    "the folder `{folder}` holds no template of the protocol `{protocol}`"
                ));
            }
        } else if !EXCLUDED_PROTOCOLS.contains(&protocol) {
            return Some(format!(
                "`protocol` has the unknown value `{}`",
                printable(protocol)
            ));
        }
        if self.requests == 0 {
            return Some("`requests` is not 1 or more".into());
        }
        if self.tags.len() > MAX_TAGS {
            return Some(format!("`tags` has more than {MAX_TAGS} tags"));
        }
        let mut seen = BTreeSet::new();
        for tag in &self.tags {
            if !is_tag(tag) {
                return Some(format!("the tag `{}` has the wrong form", printable(tag)));
            }
            if !seen.insert(tag) {
                return Some(format!("the tag `{tag}` is repeated"));
            }
        }
        if self.version_only && self.flaw_trigger {
            return Some("`version_only` and `flaw_trigger` are both true".into());
        }
        if !is_date(&self.reviewed) {
            return Some("`reviewed` is not a date `YYYY-MM-DD`".into());
        }
        if self.reviewer.is_empty() || !is_line(&self.reviewer, MAX_REVIEWER) {
            return Some(format!(
                "`reviewer` is not 1 to {MAX_REVIEWER} characters with no control character"
            ));
        }
        if !is_line(&self.flaw_trigger_review, MAX_REASON) {
            return Some(format!(
                "`flaw_trigger_review` is not at most {MAX_REASON} characters with no control \
                 character"
            ));
        }
        None
    }

    /// Refuses an entry that breaks a safety rule.
    fn check_rules(&self) -> Result<(), TemplateSetError> {
        let path = || self.path.clone();
        if EXCLUDED_PROTOCOLS.contains(&self.protocol.as_str()) {
            return Err(TemplateSetError::ExcludedProtocol {
                path: path(),
                protocol: self.protocol.clone(),
            });
        }
        let excluded = |tag: &&String| {
            tag.split('.')
                .any(|part| EXCLUDED_TAGS.iter().any(|t| part.eq_ignore_ascii_case(t)))
        };
        if let Some(tag) = self.tags.iter().find(excluded) {
            return Err(TemplateSetError::ExcludedTag {
                path: path(),
                tag: tag.clone(),
            });
        }
        if self.requests > MAX_REQUESTS {
            return Err(TemplateSetError::TooManyRequests {
                path: path(),
                requests: self.requests,
            });
        }
        if !CHECKS.contains(&self.check.as_str()) {
            return Err(TemplateSetError::UnknownCheck {
                path: path(),
                check: self.check.clone(),
            });
        }
        let separate = self.flaw_trigger || (self.is_known_flaw() && !self.version_only);
        if separate && self.flaw_trigger_review.trim().is_empty() {
            return Err(TemplateSetError::FlawTriggerReview { path: path() });
        }
        Ok(())
    }

    /// Whether this is a template of a known flaw: by a tag, a folder or the name of the file. A
    /// net for a reviewer who leaves `flaw_trigger` false by mistake.
    fn is_known_flaw(&self) -> bool {
        self.tags.iter().any(|tag| is_flaw_tag(tag))
            || self.path.split('/').any(|part| {
                FLAW_FOLDERS.iter().any(|f| part.eq_ignore_ascii_case(f)) || is_flaw_file(part)
            })
    }

    fn render(&self, out: &mut String) {
        let tags: Vec<String> = self.tags.iter().map(|tag| quote(tag)).collect();
        // Writing to a String cannot fail.
        let _ = write!(
            out,
            "\n[[template]]\npath = {}\nsha256 = {}\nprotocol = {}\nrequests = {}\ntags = [{}]\n\
             check = {}\nversion_only = {}\nflaw_trigger = {}\nreviewed = {}\nreviewer = {}\n\
             flaw_trigger_review = {}\n",
            quote(&self.path),
            quote(&self.sha256),
            quote(&self.protocol),
            self.requests,
            tags.join(", "),
            quote(&self.check),
            self.version_only,
            self.flaw_trigger,
            quote(&self.reviewed),
            quote(&self.reviewer),
            quote(&self.flaw_trigger_review),
        );
    }
}

fn form(message: impl Into<String>) -> TemplateSetError {
    TemplateSetError::Form(message.into())
}

/// Refuses `[binary]` or an entry written as an array of values without keys, which a derived
/// struct also accepts.
fn check_tables(text: &str) -> Result<(), TemplateSetError> {
    let table: toml::Table = toml::from_str(text).map_err(|e| toml_error(text, &e))?;
    if !table.get("binary").is_some_and(toml::Value::is_table) {
        return Err(form("`binary` is not a table"));
    }
    let entries = table.get("template").and_then(toml::Value::as_array);
    if entries.is_some_and(|entries| !entries.iter().all(toml::Value::is_table)) {
        return Err(form("an entry of `template` is not a table"));
    }
    Ok(())
}

/// `X.Y.Z`, decimal numbers with no leading zero.
fn is_release(text: &str) -> bool {
    let number = |part: &str| {
        !part.is_empty()
            && part.bytes().all(|b| b.is_ascii_digit())
            && (part == "0" || !part.starts_with('0'))
    };
    text.split('.').count() == 3 && text.split('.').all(number)
}

fn is_sha256(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_path(path: &str) -> bool {
    let part = |part: &str| {
        !matches!(part, "" | "." | "..")
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    path.len() <= MAX_PATH && path.ends_with(".yaml") && path.split('/').all(part)
}

/// A tag as a template can have it: the templates separate their tags with commas.
fn is_tag(tag: &str) -> bool {
    (1..=MAX_TAGS).contains(&tag.len())
        && tag.bytes().all(|b| matches!(b, b' '..=b'~') && b != b',')
        && !tag.starts_with(' ')
        && !tag.ends_with(' ')
}

/// `cve` or `cnvd`, alone or with a number, such as `cve2026` or `cve-2026-1234`. `cvent` is not
/// one.
fn is_flaw_tag(tag: &str) -> bool {
    let tag = tag.to_ascii_lowercase();
    ["cve", "cnvd"].iter().any(|name| {
        tag.strip_prefix(name).is_some_and(|rest| {
            let number = rest.strip_prefix('-').unwrap_or(rest);
            rest.is_empty() || number.starts_with(|c: char| c.is_ascii_digit())
        })
    })
}

/// A name such as `CVE-2026-1234.yaml`.
fn is_flaw_file(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.starts_with("cve-") || name.starts_with("cnvd-")
}

/// A calendar date `YYYY-MM-DD`.
fn is_date(text: &str) -> bool {
    let bytes = text.as_bytes();
    let shape = bytes.len() == 10
        && bytes.iter().enumerate().all(|(i, b)| match i {
            4 | 7 => *b == b'-',
            _ => b.is_ascii_digit(),
        });
    if !shape {
        return false;
    }
    let number = |range: std::ops::Range<usize>| {
        bytes[range]
            .iter()
            .fold(0u32, |n, b| n * 10 + u32::from(b - b'0'))
    };
    let (year, month, day) = (number(0..4), number(5..7), number(8..10));
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=days).contains(&day)
}

fn is_line(text: &str, max: usize) -> bool {
    text.chars().count() <= max && !text.chars().any(char::is_control)
}

/// A value of the text for an error message, which a program prints on a terminal: cut, and with
/// no control character.
fn printable(text: &str) -> String {
    text.chars()
        .take(MAX_QUOTED)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// A TOML basic string. The form refuses control characters, so only two characters need an escape.
fn quote(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

/// The error of a text that is not TOML or does not have the keys and types of a set, with its
/// line.
fn toml_error(text: &str, error: &toml::de::Error) -> TemplateSetError {
    let message = printable(error.message());
    let before = error
        .span()
        .and_then(|span| text.as_bytes().get(..span.start));
    form(match before {
        Some(before) => {
            let line = 1 + before.iter().filter(|byte| **byte == b'\n').count();
            format!("line {line}: {message}")
        }
        None => message,
    })
}
