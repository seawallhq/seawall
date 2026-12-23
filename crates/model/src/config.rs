//! The settings file of the model service, `/etc/seawall/model.toml` by default.
//!
//! The file is a regular file of at most 64 KiB of UTF-8 TOML. A missing file means that models are
//! off. Any other file that cannot be read or breaks a rule is an error, never "off". The hosted route is not built
//! yet, so every setting that sends a prompt to another machine is refused.
//! docs/designs/models_local_operation.md, "Configuration", lists the keys.

use std::fmt;
use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, ErrorKind, Read};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::RangeInclusive;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use toml::{Table, Value};

use crate::{Route, sha256_hex, valid_sha256};

/// The largest settings file.
const MAX_CONFIG_BYTES: usize = 64 * 1024;
/// The most bytes of a URL.
const MAX_URL: usize = 256;
/// The most bytes of a model name.
const MAX_MODEL: usize = 256;
/// The range of `timeout_seconds`.
pub(crate) const TIMEOUT_SECONDS: RangeInclusive<u32> = 1..=900;
/// The range of `max_output_tokens`.
pub(crate) const MAX_OUTPUT_TOKENS: RangeInclusive<u32> = 1..=16_384;

const HOSTED: &str = "the hosted route is not built yet";

/// Whether models are on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// No model.
    Off,
    /// The local route only.
    Local,
}

/// The values of a valid settings file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub mode: Mode,
    /// Always there in mode local. In mode off the table can stay in the file.
    pub local: Option<LocalRoute>,
}

impl Settings {
    /// The route of a call that names none.
    pub fn default_route(&self) -> Option<Route> {
        match self.mode {
            Mode::Off => None,
            Mode::Local => Some(Route::Local),
        }
    }
}

/// The `[local]` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalRoute {
    /// A plain HTTP address of this machine that ends in `/v1`.
    pub url: String,
    /// The name that the runtime serves.
    pub model: String,
    /// The SHA-256 of the model file.
    pub model_sha256: String,
    /// The model file to check against `model_sha256`. This crate does not open it.
    pub model_path: Option<PathBuf>,
    /// The file that holds the key of the runtime. This crate does not open it.
    pub api_key_file: Option<PathBuf>,
    pub timeout_seconds: u32,
    pub max_output_tokens: u32,
}

/// What [`load`] read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub settings: Settings,
    /// The SHA-256 of the bytes that gave the settings. `None` when there is no file.
    pub sha256: Option<String>,
}

/// Why a settings file is refused. No text here repeats a value of the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    /// The key at fault, such as `local.url`. `None` when the file cannot be read or is not TOML.
    pub key: Option<String>,
    pub text: String,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.key {
            Some(key) => write!(f, "`{key}`: {}", self.text),
            None => f.write_str(&self.text),
        }
    }
}

impl std::error::Error for ConfigError {}

fn at_key(key: &str, text: impl Into<String>) -> ConfigError {
    ConfigError {
        key: Some(key.to_string()),
        text: text.into(),
    }
}

fn no_key(text: impl Into<String>) -> ConfigError {
    ConfigError {
        key: None,
        text: text.into(),
    }
}

/// Opens a regular file. A FIFO at the path does not block the open.
pub fn open_regular(path: &Path) -> io::Result<(File, Metadata)> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "it is not a regular file",
        ));
    }
    Ok((file, meta))
}

/// Reads the settings file at `path` and checks it. The digest is the one of the same bytes.
pub fn load(path: &Path) -> Result<Config, ConfigError> {
    let failed = |action, error: io::Error| no_key(format!("{action} {}: {error}", path.display()));
    let file = match open_regular(path) {
        Ok((file, _)) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Ok(Config {
                settings: Settings {
                    mode: Mode::Off,
                    local: None,
                },
                sha256: None,
            });
        }
        Err(error) => return Err(failed("opening", error)),
    };
    let mut bytes = Vec::new();
    // One byte over the limit is enough for `parse` to refuse the file.
    file.take(MAX_CONFIG_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| failed("reading", error))?;
    let settings = parse(&bytes)?;
    Ok(Config {
        settings,
        sha256: Some(sha256_hex(&bytes)),
    })
}

/// Checks the bytes of a settings file. The first broken rule gives the error.
pub fn parse(bytes: &[u8]) -> Result<Settings, ConfigError> {
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(no_key(format!(
            "the settings file is over {MAX_CONFIG_BYTES} bytes"
        )));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| no_key("the settings file is not UTF-8"))?;
    let table: Table = text.parse().map_err(|error| not_toml(text, &error))?;

    let mode = match table.get("mode").map(Value::as_str) {
        None | Some(Some("off")) => Mode::Off,
        Some(Some("local")) => Mode::Local,
        Some(Some("hosted-and-local")) => return Err(at_key("mode", HOSTED)),
        Some(_) => return Err(at_key("mode", "is not \"off\" or \"local\"")),
    };
    if table.contains_key("hosted") {
        return Err(at_key("hosted", HOSTED));
    }
    known_keys(&table, "", &["mode", "default_route", "local"])?;
    let names_local = match table.get("default_route").map(Value::as_str) {
        None => false,
        Some(Some("local")) => true,
        Some(Some("hosted")) => return Err(at_key("default_route", HOSTED)),
        Some(_) => return Err(at_key("default_route", "is not \"local\"")),
    };
    let local = match table.get("local") {
        None => None,
        Some(Value::Table(local)) => Some(local_route(local)?),
        Some(_) => return Err(at_key("local", "is not a table")),
    };
    if local.is_none() && (mode == Mode::Local || names_local) {
        return Err(at_key("local", "is missing"));
    }
    Ok(Settings { mode, local })
}

/// The error of a file that is not TOML. The message of the `toml` crate can quote a value and its
/// `Display` form prints the line, so only the line number is taken from it.
fn not_toml(text: &str, error: &toml::de::Error) -> ConfigError {
    let before = error
        .span()
        .and_then(|span| text.as_bytes().get(..span.start));
    no_key(match before {
        Some(before) => {
            let line = 1 + before.iter().filter(|byte| **byte == b'\n').count();
            format!("the settings file is not valid TOML, line {line}")
        }
        None => "the settings file is not valid TOML".to_string(),
    })
}

/// Refuses a key of `table` that is not in `known`.
fn known_keys(table: &Table, prefix: &str, known: &[&str]) -> Result<(), ConfigError> {
    match table.keys().find(|key| !known.contains(&key.as_str())) {
        None => Ok(()),
        Some(key) => Err(at_key(&format!("{prefix}{key}"), "is not a known key")),
    }
}

fn local_route(table: &Table) -> Result<LocalRoute, ConfigError> {
    known_keys(
        table,
        "local.",
        &[
            "url",
            "model",
            "model_sha256",
            "model_path",
            "api_key_file",
            "timeout_seconds",
            "max_output_tokens",
        ],
    )?;
    Ok(LocalRoute {
        url: text(
            table,
            "url",
            valid_local_url,
            "is not http://<loopback address>[:<port>][/<path>]/v1 of at most 256 bytes, with the \
             address written as a number",
        )?,
        model: text(
            table,
            "model",
            valid_model,
            "is not a name of 1 to 256 bytes with no control character",
        )?,
        model_sha256: text(
            table,
            "model_sha256",
            valid_sha256,
            "is not 64 lower-case hex digits",
        )?,
        model_path: path(table, "model_path")?,
        api_key_file: path(table, "api_key_file")?,
        timeout_seconds: number(table, "timeout_seconds", TIMEOUT_SECONDS, 600)?,
        max_output_tokens: number(table, "max_output_tokens", MAX_OUTPUT_TOKENS, 4096)?,
    })
}

/// A required text of `[local]` that passes `valid`.
fn text(
    table: &Table,
    key: &str,
    valid: fn(&str) -> bool,
    problem: &str,
) -> Result<String, ConfigError> {
    let name = format!("local.{key}");
    let value = table.get(key).ok_or_else(|| at_key(&name, "is missing"))?;
    match value.as_str() {
        Some(text) if valid(text) => Ok(text.to_string()),
        _ => Err(at_key(&name, problem)),
    }
}

/// An optional absolute path of `[local]`. No system call can open a path with a NUL byte.
fn path(table: &Table, key: &str) -> Result<Option<PathBuf>, ConfigError> {
    let Some(value) = table.get(key) else {
        return Ok(None);
    };
    match value.as_str() {
        Some(text) if text.starts_with('/') && !text.chars().any(char::is_control) => {
            Ok(Some(PathBuf::from(text)))
        }
        _ => Err(at_key(
            &format!("local.{key}"),
            "is not an absolute path with no control character",
        )),
    }
}

/// An optional integer of `[local]`.
fn number(
    table: &Table,
    key: &str,
    range: RangeInclusive<u32>,
    default: u32,
) -> Result<u32, ConfigError> {
    let Some(value) = table.get(key) else {
        return Ok(default);
    };
    value
        .as_integer()
        .and_then(|number| u32::try_from(number).ok())
        .filter(|number| range.contains(number))
        .ok_or_else(|| {
            at_key(
                &format!("local.{key}"),
                format!(
                    "is not an integer from {} to {}",
                    range.start(),
                    range.end()
                ),
            )
        })
}

/// Whether the text is a model name: 1 to 256 bytes with no control character.
pub(crate) fn valid_model(text: &str) -> bool {
    (1..=MAX_MODEL).contains(&text.len()) && !text.chars().any(char::is_control)
}

/// Whether the text is an address of the local route: `http://`, a loopback address as a number, an
/// optional port and a path that ends in `/v1`.
///
/// Every part is on an allow list, so that no URL parser can read another host in the text: there is
/// no user name, no escape, no `..`, no query and no fragment.
pub(crate) fn valid_local_url(text: &str) -> bool {
    let Some((authority, path)) = text
        .strip_prefix("http://")
        .and_then(|rest| rest.split_once('/'))
    else {
        return false;
    };
    let (loopback, port) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((host, port)) = rest.split_once(']') else {
            return false;
        };
        let address = host.parse::<Ipv6Addr>();
        (address.is_ok_and(|address| address.is_loopback()), port)
    } else {
        let (host, port) = authority.split_at(authority.find(':').unwrap_or(authority.len()));
        let address = host.parse::<Ipv4Addr>();
        (address.is_ok_and(|address| address.is_loopback()), port)
    };
    text.len() <= MAX_URL
        && loopback
        && (port.is_empty() || port.strip_prefix(':').is_some_and(valid_port))
        && path.split('/').all(valid_segment)
        && path.rsplit('/').next() == Some("v1")
}

/// Digits only: the number parser of the standard library also takes a sign.
fn valid_port(text: &str) -> bool {
    text.bytes().all(|byte| byte.is_ascii_digit()) && text.parse::<u16>().is_ok_and(|port| port > 0)
}

fn valid_segment(text: &str) -> bool {
    !matches!(text, "" | "." | "..")
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'~' | b'-'))
}
