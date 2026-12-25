//! The egress statement: what the programs of Seawall can send, to which address and under which
//! settings, and what Seawall does not control.
//!
//! The statement comes from the settings file and from what systemd reports about the unit of the
//! model service. This module runs no program: [`Unit::parse`] takes the output of
//! `systemctl show`. docs/designs/models_local_operation.md, "The egress statement", gives the
//! rules.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::config::{Config, LocalRoute, Mode};

/// The unit of the model service.
pub const UNIT: &str = "seawall-modeld.service";

/// The properties of the unit that [`Unit::parse`] needs.
pub const PROPERTIES: [&str; 5] = [
    "LoadState",
    "ActiveState",
    "User",
    "IPAddressDeny",
    "IPAddressAllow",
];

/// The most bytes of an answer of `systemctl show`.
pub const MAX_SHOW_BYTES: usize = 64 * 1024;

const PROMPT_HOLDS: [&str; 5] = [
    "the model name",
    "the output limit",
    "the built-in instructions",
    "the form of the answer",
    "the advisory text after the filter",
];
const PROMPT_NEVER_TAKES: [&str; 4] = ["the scope file", "the keys", "the record", "target names"];
const PROMPT_LIMIT: &str = "it refuses an advisory with a key or a scope value in a form that it \
                            knows. Another form passes.";

/// Every connection to another machine and every name lookup of the programs of Seawall on the
/// tool's machine, but the call to the model. A change to what a program sends changes this list.
const CONNECTIONS: [&str; 5] = [
    "the gateway and the executor connect to the targets of the scope file over SSH",
    "the gateway opens TCP connections to ports of a target as health checks of a fix, and sends \
     nothing on them",
    "the gateway and the executor look up the host name of a target with the resolver of this \
     machine",
    "seawall-lookupd sends DNS queries to servers of the internet, and HTTPS requests to a \
     certificate search service, to a second one with --certspotter, and to the address registries",
    "seawall-fetch looks up the servers of the security feeds with the resolver of this machine, \
     and downloads the feeds over HTTPS",
];

const NO_CALL: &str = "Seawall makes no model call.";
const LOOPBACK_AND_UNIT_DENIES: &str = "Seawall's model service sends prompts only to a loopback address on this machine. Its \
     configuration allows no other address, and its unit denies every other address.";
const LOOPBACK_ONLY: &str = "Seawall's model service sends prompts only to a loopback address on this machine. Its \
     configuration allows no other address. Its unit's address settings were not read or allow \
     more.";
const NOT_CONTROLLED: &str = "Seawall does not control what the runtime or endpoint, or any other \
                              program on this machine, sends.";

/// What systemd reports about a unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unit {
    /// `loaded`, or why systemd has no such unit, such as `not-found`.
    pub load_state: String,
    pub active_state: String,
    /// `None` when the unit names no user. systemd then runs a system unit as root.
    pub user: Option<String>,
    /// The entries of `IPAddressDeny=`, sorted.
    pub ip_address_deny: Vec<String>,
    /// The entries of `IPAddressAllow=`, sorted.
    pub ip_address_allow: Vec<String>,
}

impl Unit {
    /// Reads the output of `systemctl show` for [`PROPERTIES`]. The lines do not follow the order of
    /// the request, so a line is found by its key. The order of the entries differs from run to run.
    ///
    /// `None` when the output is over [`MAX_SHOW_BYTES`], is not UTF-8, has a control character in
    /// a line, or does not have each key exactly once.
    pub fn parse(output: &[u8]) -> Option<Unit> {
        if output.len() > MAX_SHOW_BYTES {
            return None;
        }
        let text = std::str::from_utf8(output).ok()?;
        if text.chars().any(|c| c != '\n' && c.is_control()) {
            return None;
        }
        let value = |key: &str| {
            let mut values = text
                .split('\n')
                .filter_map(|line| line.split_once('='))
                .filter(|(name, _)| *name == key)
                .map(|(_, value)| value);
            values.next().filter(|_| values.next().is_none())
        };
        let list = |key| {
            let mut entries: Vec<String> =
                value(key)?.split_whitespace().map(String::from).collect();
            entries.sort();
            Some(entries)
        };
        Some(Unit {
            load_state: value("LoadState")?.to_string(),
            active_state: value("ActiveState")?.to_string(),
            user: Some(value("User")?.to_string()).filter(|user| !user.is_empty()),
            ip_address_deny: list("IPAddressDeny")?,
            ip_address_allow: list("IPAddressAllow")?,
        })
    }

    fn loaded(&self) -> bool {
        self.load_state == "loaded"
    }

    /// Whether the lists of the unit deny every address but loopback. An entry of the allow list
    /// that is not an address range counts as one that allows more.
    fn loopback_only(&self) -> bool {
        let denies = |range| {
            self.ip_address_deny
                .iter()
                .any(|entry| parse_range(entry) == Some(range))
        };
        self.loaded()
            && denies((Ipv4Addr::UNSPECIFIED.into(), 0))
            && denies((Ipv6Addr::UNSPECIFIED.into(), 0))
            && self
                .ip_address_allow
                .iter()
                .all(|entry| parse_range(entry).is_some_and(inside_loopback))
    }
}

/// An address and its prefix length, such as `127.0.0.0/8`.
fn parse_range(entry: &str) -> Option<(IpAddr, u8)> {
    let (address, prefix) = entry.split_once('/')?;
    let address: IpAddr = address.parse().ok()?;
    let longest = if address.is_ipv4() { 32 } else { 128 };
    let prefix = prefix.parse().ok().filter(|prefix| *prefix <= longest)?;
    Some((address, prefix))
}

/// Whether every address of the range is a loopback address.
fn inside_loopback((address, prefix): (IpAddr, u8)) -> bool {
    match address {
        IpAddr::V4(address) => address.is_loopback() && prefix >= 8,
        IpAddr::V6(address) => address.is_loopback() && prefix == 128,
    }
}

/// The statement for one settings file and one state of the unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    path: PathBuf,
    config: Config,
    unit: Option<Unit>,
}

impl Statement {
    /// `path` is the settings file that gave `config`. `unit` is `None` when the unit was not read.
    pub fn new(path: &Path, config: Config, unit: Option<Unit>) -> Statement {
        Statement {
            path: path.to_path_buf(),
            config,
            unit,
        }
    }

    /// Whether there was a settings file. A missing one means mode off, so a mistyped path shows
    /// only here.
    fn found(&self) -> bool {
        self.config.sha256.is_some()
    }

    /// The route that the model service can use. In mode off, a `[local]` table can stay in the
    /// file, and nothing uses it.
    fn local(&self) -> Option<&LocalRoute> {
        match self.config.settings.mode {
            Mode::Off => None,
            Mode::Local => self.config.settings.local.as_ref(),
        }
    }

    fn mode(&self) -> &'static str {
        match self.config.settings.mode {
            Mode::Off => "off",
            Mode::Local => "local",
        }
    }

    /// The claims, in the order of the statement.
    fn claims(&self) -> [&'static str; 2] {
        let first = match self.config.settings.mode {
            Mode::Off => NO_CALL,
            Mode::Local if self.unit.as_ref().is_some_and(Unit::loopback_only) => {
                LOOPBACK_AND_UNIT_DENIES
            }
            Mode::Local => LOOPBACK_ONLY,
        };
        [first, NOT_CONTROLLED]
    }

    /// The statement as lines of text.
    pub fn lines(&self) -> Vec<String> {
        let found = if self.found() { "found" } else { "not found" };
        let mut lines = vec![
            // The path can hold any character. The quoted form keeps it on one line.
            format!("settings file: {found} at {:?}", self.path),
            format!("mode: {}", self.mode()),
        ];
        match self.local() {
            None => lines.push("default route: none".into()),
            Some(local) => {
                lines.push("default route: local".into());
                lines.extend(local_lines(local));
            }
        }
        lines.extend(unit_lines(self.unit.as_ref()));
        lines.push(format!("a prompt holds: {}", PROMPT_HOLDS.join(", ")));
        lines.push(format!(
            "Seawall itself never puts into a prompt: {}",
            PROMPT_NEVER_TAKES.join(", ")
        ));
        lines.push(format!("limit of the filter: {PROMPT_LIMIT}"));
        lines.extend(CONNECTIONS.map(|text| format!("connection: {text}")));
        lines.extend(self.claims().map(|text| format!("claim: {text}")));
        lines.push(format!(
            "config_sha256: {}",
            self.config.sha256.as_deref().unwrap_or("none")
        ));
        lines
    }

    /// The statement as the fields of a JSON object.
    pub fn fields(&self) -> Vec<(&'static str, Value)> {
        let local = self.local();
        vec![
            ("config_path", json!(self.path.to_string_lossy())),
            ("config_found", json!(self.found())),
            ("mode", json!(self.mode())),
            ("default_route", json!(local.map(|_| "local"))),
            (
                "local",
                json!(local.map(|local| json!({
                    "url": local.url,
                    "model": local.model,
                    "model_sha256": local.model_sha256,
                    "model_path": local.model_path.as_deref().map(shown),
                    "api_key_file": local.api_key_file.as_deref().map(shown),
                    "timeout_seconds": local.timeout_seconds,
                    "max_output_tokens": local.max_output_tokens,
                }))),
            ),
            // The hosted route is not built yet.
            ("hosted", Value::Null),
            (
                "service",
                json!(self.unit.as_ref().map(|unit| json!({
                    "unit": UNIT,
                    "load_state": unit.load_state,
                    "active_state": unit.active_state,
                    "user": unit.user,
                    "ip_address_deny": unit.ip_address_deny,
                    "ip_address_allow": unit.ip_address_allow,
                }))),
            ),
            ("prompt_holds", json!(PROMPT_HOLDS)),
            ("prompt_never_takes", json!(PROMPT_NEVER_TAKES)),
            ("prompt_limit", json!(PROMPT_LIMIT)),
            ("connections", json!(CONNECTIONS)),
            ("claims", json!(self.claims())),
            ("config_sha256", json!(self.config.sha256)),
        ]
    }
}

/// A path of the settings file. It comes from UTF-8 text, so nothing is lost.
fn shown(path: &Path) -> String {
    path.display().to_string()
}

fn local_lines(local: &LocalRoute) -> [String; 6] {
    [
        format!("local route: {}", local.url),
        format!("model: {}", local.model),
        format!("model file sha256: {}", local.model_sha256),
        match &local.model_path {
            Some(path) => format!(
                "model file check: the model service checks {}",
                path.display()
            ),
            None => "model file check: none, because local.model_path is not set".into(),
        },
        match &local.api_key_file {
            Some(path) => format!("runtime key: sent to the runtime, from {}", path.display()),
            None => "runtime key: none".into(),
        },
        format!(
            "limits: timeout_seconds={} max_output_tokens={}",
            local.timeout_seconds, local.max_output_tokens
        ),
    ]
}

fn unit_lines(unit: Option<&Unit>) -> Vec<String> {
    let Some(unit) = unit else {
        return vec![format!("unit: {UNIT} not read")];
    };
    if !unit.loaded() {
        return vec![format!("unit: {UNIT} {}", unit.load_state)];
    }
    let list = |entries: &[String]| match entries {
        [] => "none".to_string(),
        _ => entries.join(" "),
    };
    vec![
        format!(
            "unit: {UNIT} state={} user={}",
            unit.active_state,
            unit.user.as_deref().unwrap_or("root")
        ),
        format!("unit denies: {}", list(&unit.ip_address_deny)),
        format!("unit allows: {}", list(&unit.ip_address_allow)),
    ]
}
