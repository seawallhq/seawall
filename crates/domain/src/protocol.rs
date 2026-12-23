//! The messages between the gateway and the probe, and their limits.
//!
//! One SSH session carries one JSON request line to the probe and JSON lines back. The probe parses
//! the request with [`parse_request`], and the gateway parses each line of the answer with
//! [`parse_reply`], against the request that it sent. Each side refuses everything outside the types
//! and the limits here, and writes no line that breaks one of these rules.
//! docs/designs/domain_assessment.md, "Probe protocol (part two)", gives the format.
//!
//! The module judges one line at a time. The rules over a session stay with the gateway: one line
//! for each check, nothing after `end`, and the total of the bytes.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;
use std::ops::RangeInclusive;

use protocol::plan_block::parse_utc;
use serde::de::{self, DeserializeOwned, Deserializer};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{Map, Value};

use crate::lookup::{BadMessage, address_or_null, bad, canonical, valid_name};
use crate::proof::valid_token;
use crate::reasons::Reason;
use crate::runs::valid_run_id;

/// The version of these messages.
pub const PROTOCOL: u32 = 1;
/// The most bytes of a line, without its line feed.
pub const MAX_LINE: usize = 64 * 1024;
/// The most addresses of a `host` request.
pub const MAX_ADDRESSES: usize = 4;
/// The most results of a `check` line.
pub const MAX_RESULTS: usize = 256;
/// The most bytes of the `evidence` of one result, as JSON.
pub const MAX_EVIDENCE: usize = 4 * 1024;
/// The most characters of a text for a person: a `detail`, or the text of an error key.
pub const MAX_DETAIL: usize = 256;

/// Every reason of a `refused` line, in the order of the probe's steps.
pub const REFUSALS: [Reason; 27] = [
    Reason::BadRequest,
    Reason::UnknownCheck,
    Reason::AllowlistInvalid,
    Reason::LimitsInvalid,
    Reason::EgressInvalid,
    Reason::NucleiMismatch,
    Reason::Stopped,
    Reason::Busy,
    Reason::ProviderListStale,
    Reason::DomainNotAllowed,
    Reason::ApproversFileInvalid,
    Reason::AllowlistUnsigned,
    Reason::AllowlistMalformed,
    Reason::AllowlistKeyUnknown,
    Reason::AllowlistSignatureInvalid,
    Reason::AllowlistOtherProbe,
    Reason::AllowlistReplayed,
    Reason::AllowlistExpired,
    Reason::AllowlistRevoked,
    Reason::HostNotAllowed,
    Reason::AddressReserved,
    Reason::AddressThirdParty,
    Reason::AddressNotAllowed,
    Reason::CheckNotAllowed,
    Reason::EgressUnknown,
    Reason::ProbeAddressMismatch,
    Reason::ProbeNotProved,
];

/// Why the probe refuses the signed state of a domain, in the order of its checks.
pub const DOMAIN_REFUSALS: [Reason; 9] = [
    Reason::ApproversFileInvalid,
    Reason::AllowlistUnsigned,
    Reason::AllowlistMalformed,
    Reason::AllowlistKeyUnknown,
    Reason::AllowlistSignatureInvalid,
    Reason::AllowlistOtherProbe,
    Reason::AllowlistReplayed,
    Reason::AllowlistExpired,
    Reason::AllowlistRevoked,
];

/// A request to the probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    /// Ask what the probe has installed. The braces make serde refuse an unknown key.
    Hello {},
    /// Test one host.
    Host(HostRequest),
}

/// The values of a `host` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostRequest {
    pub run: String,
    pub domain: String,
    pub host: String,
    /// `<n>/<m>`: this session is part n of the m sessions of the host.
    pub part: String,
    #[serde(deserialize_with = "addresses")]
    pub addresses: Vec<IpAddr>,
    /// The ids of the checks. It can be empty: the probe then runs its refusals and its proof check
    /// only.
    pub checks: Vec<String>,
    pub swept: Vec<Swept>,
}

/// The open ports of an address that an earlier session of the run swept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Swept {
    #[serde(deserialize_with = "address")]
    pub address: IpAddr,
    /// Whether each port is one of `ports.toml` is a check of the probe.
    pub open: Vec<u16>,
    /// The host of that session.
    pub host: String,
}

/// One line of the probe's answer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Reply {
    Hello(Box<Hello>),
    /// The probe did not run the request.
    Refused(Refused),
    /// Every step before the checks passed.
    Accepted(Accepted),
    /// A check ended.
    Check(Check),
    /// The session ended.
    End(End),
}

/// What the probe has installed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    pub protocol: u32,
    pub data_sha256: String,
    /// The SHA-256 of the installed allowlist. Null, with `allowlist_error`, when it is missing or
    /// invalid.
    #[serde(deserialize_with = "Option::deserialize")]
    pub allowlist_sha256: Option<String>,
    /// The SHA-256 of the section of each domain. Null together with `allowlist_sha256`.
    #[serde(deserialize_with = "Option::deserialize")]
    pub allowlist_domains: Option<BTreeMap<String, String>>,
    /// The domains whose signed state the probe refuses, each with one of [`DOMAIN_REFUSALS`].
    #[serde(deserialize_with = "domain_refusals")]
    pub allowlist_refused: BTreeMap<String, Reason>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub allowlist_error: Option<String>,
    /// Null, with `limits_error`, when the file is missing or invalid.
    #[serde(deserialize_with = "Option::deserialize")]
    pub limits: Option<Limits>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub limits_error: Option<String>,
    pub egress: Egress,
    #[serde(deserialize_with = "Option::deserialize")]
    pub egress_error: Option<String>,
    pub port25: Port25,
    /// `YYYY-MM-DD`.
    pub provider_list_date: String,
    pub stopped: bool,
    pub test_ranges: bool,
    /// Null when nuclei is not installed.
    #[serde(deserialize_with = "Option::deserialize")]
    pub nuclei_isolation: Option<Isolation>,
}

/// The limits of the probe, from its limits file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// New TCP connections a second to one address.
    pub connections_per_second: u32,
    /// Completed TCP connections open to one address at once.
    pub open_connections: u32,
    /// HTTP requests a second to one address.
    pub http_requests_per_second: u32,
    /// DNS queries a second of one session.
    pub dns_queries_per_second: u32,
    /// Time for one TCP connect of the sweep.
    pub sweep_timeout_seconds: u32,
    /// Time for one TCP connect of the other checks.
    pub connect_timeout_seconds: u32,
    /// Time to wait for each read.
    pub io_timeout_seconds: u32,
    /// Time for each address of a session.
    pub address_seconds: u32,
    /// Sessions at once.
    pub parallel_hosts: u32,
    /// New connections, DNS queries and HTTP requests a second, all sessions together.
    pub total_per_second: u32,
}

/// The last check of the address that the probe's traffic leaves from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Egress {
    /// Null when the check found none, or none is kept.
    #[serde(deserialize_with = "address_or_null")]
    pub address: Option<IpAddr>,
    /// The time of the check, in UTC. Null when none is kept.
    #[serde(deserialize_with = "Option::deserialize")]
    pub checked: Option<String>,
}

/// The result of the probe's test of outbound port 25.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Port25 {
    Open,
    Blocked,
    /// The test gave no clear result, or none is kept.
    Unknown,
}

/// How the probe holds nuclei to the addresses of a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Isolation {
    Namespace,
    Proxy,
}

/// Why the probe did not run a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Refused {
    /// One of [`REFUSALS`].
    #[serde(deserialize_with = "refusal")]
    pub reason: Reason,
    pub detail: String,
}

/// The limits and the address that hold for the session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Accepted {
    pub limits: Limits,
    pub egress: SessionEgress,
    pub port25: Port25,
}

/// The address that the traffic of a session leaves from. A session without one is refused, so
/// both values are always there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionEgress {
    #[serde(deserialize_with = "address")]
    pub address: IpAddr,
    /// The time of the check, in UTC.
    pub checked: String,
}

/// The state of a check, or of one of its results.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckState {
    Finding,
    Clean,
    CheckFailed,
    NotChecked,
}

/// The results of one check on the host.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Check {
    /// The id of the check.
    pub check: String,
    pub state: CheckState,
    #[serde(deserialize_with = "Option::deserialize")]
    pub reason: Option<String>,
    /// One result for each address and port that the check read.
    pub results: Vec<CheckResult>,
}

/// What a check saw at one address and port.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckResult {
    #[serde(deserialize_with = "address")]
    pub address: IpAddr,
    pub port: u16,
    /// A value of the check's observation, with `finding` and `clean` only. Whether the observation
    /// has this value is a check of the gateway.
    #[serde(deserialize_with = "Option::deserialize")]
    pub value: Option<String>,
    pub state: CheckState,
    /// Why there is no value, with `check_failed` and `not_checked` only.
    #[serde(deserialize_with = "Option::deserialize")]
    pub reason: Option<String>,
    /// Its keys are free: they depend on the observation.
    pub evidence: Map<String, Value>,
}

/// The end of a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct End {
    pub state: EndState,
    /// Set exactly with `failed`.
    #[serde(deserialize_with = "Option::deserialize")]
    pub reason: Option<String>,
}

/// How a session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndState {
    Done,
    /// By the end of the input or the stop file.
    Stopped,
    TimeLimit,
    Failed,
}

/// Why a line of the probe is no answer to the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplyError {
    /// The line breaks a rule of the messages.
    Bad(BadMessage),
    /// The probe answers `hello` in this other version of the messages.
    Protocol(u32),
}

impl fmt::Display for ReplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReplyError::Bad(error) => error.fmt(f),
            ReplyError::Protocol(version) => {
                write!(
                    f,
                    "the probe has protocol version {version}, not {PROTOCOL}"
                )
            }
        }
    }
}

impl std::error::Error for ReplyError {}

impl From<BadMessage> for ReplyError {
    fn from(error: BadMessage) -> Self {
        ReplyError::Bad(error)
    }
}

impl Serialize for Reason {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// The reason of the list that has this name.
fn reason_of<E: de::Error>(list: &[Reason], name: &str) -> Result<Reason, E> {
    let mut list = list.iter().copied();
    list.find(|reason| reason.as_str() == name)
        .ok_or_else(|| E::custom("a reason is not one of its list"))
}

fn refusal<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Reason, D::Error> {
    reason_of(&REFUSALS, &String::deserialize(deserializer)?)
}

fn domain_refusals<'de, D>(deserializer: D) -> Result<BTreeMap<String, Reason>, D::Error>
where
    D: Deserializer<'de>,
{
    BTreeMap::<String, String>::deserialize(deserializer)?
        .into_iter()
        .map(|(domain, name)| Ok((domain, reason_of(&DOMAIN_REFUSALS, &name)?)))
        .collect()
}

/// An address in its canonical text form.
fn address<'de, D: Deserializer<'de>>(deserializer: D) -> Result<IpAddr, D::Error> {
    canonical(String::deserialize(deserializer)?)
}

/// A list of addresses, each in its canonical text form.
fn addresses<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<IpAddr>, D::Error> {
    let words = Vec::<String>::deserialize(deserializer)?;
    words.into_iter().map(canonical).collect()
}

/// Whether no value of the list comes twice.
fn different<T: Ord>(list: impl IntoIterator<Item = T>) -> bool {
    let mut seen = BTreeSet::new();
    list.into_iter().all(|value| seen.insert(value))
}

/// A part `<n>/<m>` with 1 <= n <= m <= 65535, without a leading zero.
fn valid_part(part: &str) -> bool {
    let number = |text: &str| {
        let number = text.parse::<u16>().ok()?;
        (number > 0 && number.to_string() == text).then_some(number)
    };
    part.split_once('/')
        .and_then(|(n, m)| Some(number(n)? <= number(m)?))
        .unwrap_or(false)
}

/// The form of a check id.
fn valid_check_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && !id.starts_with('-')
        && id
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

/// The form of a value of an observation and of the reason of a check or an end.
fn valid_word(word: &str) -> bool {
    (1..=64).contains(&word.len())
        && word
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_'))
}

/// A text for a person, which can be empty.
fn valid_detail(text: &str) -> bool {
    text.chars().count() <= MAX_DETAIL && !text.chars().any(char::is_control)
}

fn read<T: DeserializeOwned>(line: &[u8]) -> Result<T, BadMessage> {
    if line.len() > MAX_LINE {
        return bad("the line is over 64 KiB");
    }
    Ok(serde_json::from_slice(line)?)
}

impl Request {
    /// The request as one line, without a line feed. An error when the probe would refuse it.
    pub fn to_line(&self) -> Result<String, BadMessage> {
        let line = serde_json::to_string(self)?;
        parse_request(line.as_bytes())?;
        Ok(line)
    }
}

/// Parses a request line, on the side of the probe.
///
/// It leaves to the probe what needs its data: whether a swept port is in `ports.toml`, whether a
/// check id exists, and whether the host is under the domain.
pub fn parse_request(line: &[u8]) -> Result<Request, BadMessage> {
    let request: Request = read(line)?;
    if let Request::Host(host) = &request {
        host.check()?;
    }
    Ok(request)
}

impl HostRequest {
    fn check(&self) -> Result<(), BadMessage> {
        if !valid_run_id(&self.run) {
            return bad("`run` is not a run id");
        }
        if !valid_name(&self.domain) {
            return bad("`domain` is not a lower-case DNS name");
        }
        if !valid_name(&self.host) {
            return bad("`host` is not a lower-case DNS name");
        }
        if !valid_part(&self.part) {
            return bad("`part` is not `<n>/<m>`");
        }
        if !(1..=MAX_ADDRESSES).contains(&self.addresses.len()) {
            return bad("`addresses` does not hold 1 to 4 addresses");
        }
        if !different(&self.addresses) {
            return bad("`addresses` names an address twice");
        }
        if !self.checks.iter().all(|id| valid_check_id(id)) {
            return bad("`checks` holds a text that is no check id");
        }
        if !different(&self.checks) {
            return bad("`checks` names a check twice");
        }
        if !different(self.swept.iter().map(|swept| swept.address)) {
            return bad("`swept` names an address twice");
        }
        for swept in &self.swept {
            if !self.addresses.contains(&swept.address) {
                return bad("`swept` names an address that is not in `addresses`");
            }
            if swept.open.contains(&0) || !different(&swept.open) {
                return bad("`swept` holds port 0 or a port twice");
            }
            if !valid_name(&swept.host) {
                return bad("a host of `swept` is not a lower-case DNS name");
            }
        }
        Ok(())
    }
}

impl Reply {
    /// The answer as one line, without a line feed. An error when the gateway would refuse it for
    /// every request.
    pub fn to_line(&self) -> Result<String, BadMessage> {
        let line = serde_json::to_string(self)?;
        read::<Reply>(line.as_bytes())?.check()?;
        Ok(line)
    }

    /// Whether the line can answer the request.
    fn answers(&self, request: &Request) -> Result<(), BadMessage> {
        match (request, self) {
            (_, Reply::Refused(_))
            | (Request::Hello {}, Reply::Hello(_))
            | (Request::Host(_), Reply::Accepted(_) | Reply::End(_)) => Ok(()),
            (Request::Host(host), Reply::Check(check)) => {
                if !host.checks.contains(&check.check) {
                    return bad("the request does not hold this check");
                }
                let asked = |result: &CheckResult| host.addresses.contains(&result.address);
                if !check.results.iter().all(asked) {
                    return bad("a result has an address that the request does not hold");
                }
                Ok(())
            }
            _ => bad("the line does not answer this request"),
        }
    }

    /// Whether the values hold, whatever the request was.
    fn check(&self) -> Result<(), BadMessage> {
        match self {
            Reply::Hello(hello) => hello.check(),
            Reply::Refused(refused) => {
                if !valid_detail(&refused.detail) {
                    return bad("`detail` is over 256 characters or holds a control character");
                }
                Ok(())
            }
            Reply::Accepted(accepted) => {
                accepted.limits.check()?;
                if parse_utc(&accepted.egress.checked).is_err() {
                    return bad("`checked` is not a time");
                }
                Ok(())
            }
            Reply::Check(check) => check.check(),
            Reply::End(end) => {
                if (end.state == EndState::Failed) != end.reason.is_some() {
                    return bad("an end has a reason exactly when it is `failed`");
                }
                if !end.reason.as_deref().is_none_or(valid_word) {
                    return bad("the reason of the end is not a word");
                }
                Ok(())
            }
        }
    }
}

/// The first look at an answer to `hello`: a probe of another version can have other keys.
#[derive(Deserialize)]
struct Version {
    r#type: String,
    protocol: Value,
}

/// Parses one line of the probe's answer, on the side that sent `request`.
pub fn parse_reply(request: &Request, line: &[u8]) -> Result<Reply, ReplyError> {
    if let Request::Hello {} = request
        && let Ok(Version { r#type, protocol }) = read(line)
        && r#type == "hello"
        && let Some(version) = protocol.as_u64().and_then(|n| u32::try_from(n).ok())
        && version != PROTOCOL
    {
        return Err(ReplyError::Protocol(version));
    }
    let reply: Reply = read(line)?;
    reply.check()?;
    reply.answers(request)?;
    Ok(reply)
}

impl Hello {
    fn check(&self) -> Result<(), BadMessage> {
        if self.protocol != PROTOCOL {
            return bad("`protocol` is not the version of these messages");
        }
        if !valid_token(&self.data_sha256) {
            return bad("`data_sha256` is not a SHA-256");
        }
        let invalid = self.allowlist_error.is_some();
        if self.allowlist_sha256.is_none() != invalid || self.allowlist_domains.is_none() != invalid
        {
            return bad("the allowlist keys are null exactly with `allowlist_error`");
        }
        if !self.allowlist_sha256.as_deref().is_none_or(valid_token) {
            return bad("`allowlist_sha256` is not a SHA-256");
        }
        let empty = BTreeMap::new();
        let domains = self.allowlist_domains.as_ref().unwrap_or(&empty);
        for (domain, hash) in domains {
            if !valid_name(domain) || !valid_token(hash) {
                return bad("`allowlist_domains` holds a wrong name or SHA-256");
            }
        }
        if !self
            .allowlist_refused
            .keys()
            .all(|domain| domains.contains_key(domain))
        {
            return bad("`allowlist_refused` names a domain that is not in `allowlist_domains`");
        }
        if self.limits.is_some() == self.limits_error.is_some() {
            return bad("`limits` is null exactly with `limits_error`");
        }
        if let Some(limits) = &self.limits {
            limits.check()?;
        }
        let checked = self.egress.checked.as_deref();
        if self.egress.address.is_some() && checked.is_none() {
            return bad("`egress` has an address without the time of its check");
        }
        if !checked.is_none_or(|time| parse_utc(time).is_ok()) {
            return bad("`checked` is not a time");
        }
        for error in [
            &self.allowlist_error,
            &self.limits_error,
            &self.egress_error,
        ] {
            if error
                .as_deref()
                .is_some_and(|text| text.is_empty() || !valid_detail(text))
            {
                return bad(
                    "the text of an error key is empty, over 256 characters or holds a control character",
                );
            }
        }
        if parse_utc(&format!("{}T00:00:00Z", self.provider_list_date)).is_err() {
            return bad("`provider_list_date` is not a date");
        }
        Ok(())
    }
}

impl Limits {
    /// Each value with its key and its bounds.
    fn bounds(&self) -> [(&'static str, u32, RangeInclusive<u32>); 10] {
        [
            (
                "connections_per_second",
                self.connections_per_second,
                1..=20,
            ),
            ("open_connections", self.open_connections, 1..=8),
            (
                "http_requests_per_second",
                self.http_requests_per_second,
                1..=10,
            ),
            (
                "dns_queries_per_second",
                self.dns_queries_per_second,
                1..=50,
            ),
            ("sweep_timeout_seconds", self.sweep_timeout_seconds, 1..=3),
            (
                "connect_timeout_seconds",
                self.connect_timeout_seconds,
                1..=10,
            ),
            ("io_timeout_seconds", self.io_timeout_seconds, 1..=30),
            ("address_seconds", self.address_seconds, 30..=600),
            ("parallel_hosts", self.parallel_hosts, 1..=20),
            ("total_per_second", self.total_per_second, 5..=200),
        ]
    }

    fn check(&self) -> Result<(), BadMessage> {
        for (key, value, bounds) in self.bounds() {
            if !bounds.contains(&value) {
                return bad(format!("`{key}` is out of its bounds"));
            }
        }
        Ok(())
    }
}

impl CheckState {
    /// The state of a check line with these results, or `None` without one.
    fn of(results: &[CheckResult]) -> Option<Self> {
        let order = [
            CheckState::Finding,
            CheckState::CheckFailed,
            CheckState::NotChecked,
            CheckState::Clean,
        ];
        order
            .into_iter()
            .find(|state| results.iter().any(|result| result.state == *state))
    }

    /// Whether the check read its target.
    fn is_read(self) -> bool {
        matches!(self, CheckState::Finding | CheckState::Clean)
    }
}

impl Check {
    fn check(&self) -> Result<(), BadMessage> {
        if !valid_check_id(&self.check) {
            return bad("`check` is not a check id");
        }
        if !self.reason.as_deref().is_none_or(valid_word) {
            return bad("the reason of the check is not a word");
        }
        if self.state.is_read() && self.reason.is_some() {
            return bad("a check that is `finding` or `clean` has a reason");
        }
        match CheckState::of(&self.results) {
            Some(state) if state != self.state => {
                return bad("the state of the check is not the one of its results");
            }
            None if self.state.is_read() || self.reason.is_none() => {
                return bad(
                    "a check without a result is not `check_failed` or `not_checked` with a reason",
                );
            }
            _ => {}
        }
        if self.results.len() > MAX_RESULTS {
            return bad("the check has over 256 results");
        }
        if !different(self.results.iter().map(|r| (r.address, r.port))) {
            return bad("two results have the same address and port");
        }
        self.results.iter().try_for_each(CheckResult::check)
    }
}

impl CheckResult {
    fn check(&self) -> Result<(), BadMessage> {
        if self.port == 0 {
            return bad("a result has port 0");
        }
        let read = self.state.is_read();
        if self.value.is_some() != read || self.reason.is_some() == read {
            return bad("a result has a value exactly when it was read, and otherwise a reason");
        }
        if ![&self.value, &self.reason]
            .into_iter()
            .flatten()
            .all(|word| valid_word(word))
        {
            return bad("the value or the reason of a result is not a word");
        }
        if serde_json::to_string(&self.evidence)?.len() > MAX_EVIDENCE {
            return bad("the evidence of a result is over 4 KiB");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const RUN: &str = "r0123456789abcdef";
    const HOST_LINE: &str = r#"{"op":"host","run":"r0123456789abcdef","domain":"example.org","host":"www.example.org","part":"1/1","addresses":["192.0.2.10","2001:db8::10"],"checks":["port-exposed","tls-old-protocol"],"swept":[]}"#;
    const CHECK_LINE: &str = r#"{"type":"check","check":"tls-old-protocol","state":"finding","reason":null,"results":[{"address":"192.0.2.10","port":443,"value":"old_accepted","state":"finding","reason":null,"evidence":{"accepted":["tls1.0","tls1.2"]}}]}"#;
    const LIMITS: &str = r#"{"connections_per_second":5,"open_connections":2,"http_requests_per_second":2,"dns_queries_per_second":10,"sweep_timeout_seconds":1,"connect_timeout_seconds":3,"io_timeout_seconds":5,"address_seconds":80,"parallel_hosts":10,"total_per_second":50}"#;

    fn hello_line() -> String {
        let (data, file, section) = ("0a".repeat(32), "1b".repeat(32), "2c".repeat(32));
        format!(
            r#"{{"type":"hello","protocol":1,"data_sha256":"{data}","allowlist_sha256":"{file}","allowlist_domains":{{"example.org":"{section}"}},"allowlist_refused":{{}},"allowlist_error":null,"limits":{LIMITS},"limits_error":null,"egress":{{"address":"203.0.113.5","checked":"2027-01-15T10:02:11Z"}},"egress_error":null,"port25":"open","provider_list_date":"2026-12-18","stopped":false,"test_ranges":false,"nuclei_isolation":null}}"#
        )
    }

    fn accepted_line() -> String {
        format!(
            r#"{{"type":"accepted","limits":{LIMITS},"egress":{{"address":"203.0.113.5","checked":"2027-01-15T10:02:11Z"}},"port25":"blocked"}}"#
        )
    }

    fn json(line: &str) -> Value {
        serde_json::from_str(line).expect("JSON")
    }

    fn host_request() -> Request {
        parse_request(HOST_LINE.as_bytes()).expect("a request")
    }

    fn request(json: &Value) -> Result<Request, BadMessage> {
        parse_request(json.to_string().as_bytes())
    }

    fn to_hello(json: &Value) -> Result<Reply, ReplyError> {
        parse_reply(&Request::Hello {}, json.to_string().as_bytes())
    }

    fn to_host(json: &Value) -> Result<Reply, ReplyError> {
        parse_reply(&host_request(), json.to_string().as_bytes())
    }

    /// The value with the one at the path replaced.
    fn with(json: &Value, path: &str, value: Value) -> Value {
        let mut json = json.clone();
        *json.pointer_mut(path).expect("a value") = value;
        json
    }

    /// Removes each key and adds an unknown one, in the object at each path.
    fn refuses_other_keys(good: &Value, paths: &[&str], accepts: impl Fn(&Value) -> bool) {
        assert!(accepts(good), "{good}");
        for path in paths {
            let object = good.pointer(path).and_then(Value::as_object);
            let object = object.expect("an object");
            for key in object.keys() {
                let mut less = object.clone();
                less.remove(key);
                let json = with(good, path, less.into());
                assert!(!accepts(&json), "without {path}/{key}");
            }
            let mut more = object.clone();
            more.insert("extra".into(), json!(1));
            assert!(!accepts(&with(good, path, more.into())), "extra in {path}");
        }
    }

    /// Whether the line parses, and is written again as the same text.
    fn round_trips(request: &Request, line: &str) {
        let reply = parse_reply(request, line.as_bytes()).expect(line);
        assert_eq!(reply.to_line().expect("a line"), line);
    }

    #[test]
    fn requests_round_trip() {
        let hello = Request::Hello {};
        assert_eq!(hello.to_line().expect("a line"), r#"{"op":"hello"}"#);
        assert_eq!(parse_request(br#"{"op":"hello"}"#), Ok(hello));
        let swept = r#""swept":[{"address":"192.0.2.10","open":[443,22],"host":"example.org"}]}"#;
        for line in [HOST_LINE, &HOST_LINE.replace(r#""swept":[]}"#, swept)] {
            let request = parse_request(line.as_bytes()).expect(line);
            assert_eq!(request.to_line().expect("a line"), line);
        }
    }

    #[test]
    fn a_request_with_other_keys_is_refused() {
        refuses_other_keys(&json!({"op": "hello"}), &[""], |json| request(json).is_ok());
        let entry = json!({"address": "192.0.2.10", "open": [443], "host": "example.org"});
        let good = with(&json(HOST_LINE), "/swept", json!([entry]));
        refuses_other_keys(&good, &["", "/swept/0"], |json| request(json).is_ok());
        for line in [
            "",
            "null",
            "[]",
            "{",
            r#"{"op":"other"}"#,
            r#"{"op":"hello","op":"hello"}"#,
            r#"{"op":"hello"} {}"#,
            &HOST_LINE[..HOST_LINE.len() - 1],
            &HOST_LINE.replace(r#""part""#, r#""run":"r0123456789abcdef","part""#),
        ] {
            assert!(parse_request(line.as_bytes()).is_err(), "{line}");
        }
    }

    #[test]
    fn the_values_of_a_host_request() {
        let good = json(HOST_LINE);
        let four = json!(["192.0.2.1", "192.0.2.2", "192.0.2.3", "2001:db8::1"]);
        let mut five = four.clone();
        five.as_array_mut()
            .expect("a list")
            .push(json!("192.0.2.4"));
        let swept = |address: &str, open: Value| json!([{"address": address, "open": open, "host": "example.org"}]);
        let id = "a".repeat(64);
        for (path, value) in [
            ("/addresses", json!(["192.0.2.1"])),
            ("/addresses", four),
            ("/part", json!("1/2")),
            ("/part", json!("2/2")),
            ("/part", json!("65535/65535")),
            ("/checks", json!([])),
            ("/checks", json!([id, "0-a"])),
            ("/swept", swept("192.0.2.10", json!([]))),
            ("/swept", swept("2001:db8::10", json!([1, 65535]))),
            // The probe refuses this host later, with its own reason.
            ("/host", json!("www.example.net")),
        ] {
            let json = with(&good, path, value);
            let request = request(&json).unwrap_or_else(|e| panic!("{e}: {json}"));
            assert!(request.to_line().is_ok());
        }
        let twice = json!([
            {"address": "192.0.2.10", "open": [22], "host": "example.org"},
            {"address": "192.0.2.10", "open": [443], "host": "example.org"},
        ]);
        let odd_host = json!([{"address": "192.0.2.10", "open": [22], "host": "Example.org"}]);
        for (path, value) in [
            ("/run", json!("r1")),
            ("/run", json!(null)),
            ("/domain", json!("Example.org")),
            ("/domain", json!("")),
            ("/host", json!("www.example.org.")),
            ("/part", json!("")),
            ("/part", json!("1")),
            ("/part", json!("0/1")),
            ("/part", json!("2/1")),
            ("/part", json!("1/0")),
            ("/part", json!("01/1")),
            ("/part", json!("1/01")),
            ("/part", json!("+1/1")),
            ("/part", json!("1/1/1")),
            ("/part", json!(" 1/1")),
            ("/part", json!("1/65536")),
            ("/addresses", json!([])),
            ("/addresses", five),
            ("/addresses", json!(["192.0.2.1", "192.0.2.1"])),
            ("/addresses", json!(["192.0.2.01"])),
            ("/addresses", json!(["2001:DB8::1"])),
            ("/addresses", json!(["2001:db8:0::1"])),
            ("/addresses", json!(["example.org"])),
            ("/checks", json!([""])),
            ("/checks", json!(["a".repeat(65)])),
            ("/checks", json!(["-a"])),
            ("/checks", json!(["A"])),
            ("/checks", json!(["a_b"])),
            ("/checks", json!(["port-exposed", "port-exposed"])),
            ("/swept", swept("192.0.2.11", json!([22]))),
            ("/swept", swept("192.0.2.10", json!([0]))),
            ("/swept", swept("192.0.2.10", json!([65536]))),
            ("/swept", swept("192.0.2.10", json!([22, 22]))),
            ("/swept", twice),
            ("/swept", odd_host),
        ] {
            let json = with(&good, path, value);
            assert!(request(&json).is_err(), "{json}");
        }

        // The writer refuses the same values.
        let Request::Host(mut host) = host_request() else {
            panic!("a host request");
        };
        host.part = "2/1".into();
        assert!(Request::Host(host).to_line().is_err());
    }

    #[test]
    fn a_line_has_a_limit() {
        let mut line = HOST_LINE.as_bytes().to_vec();
        line.resize(MAX_LINE, b' ');
        assert!(parse_request(&line).is_ok());
        line.push(b' ');
        assert!(parse_request(&line).is_err());
        let mut line = CHECK_LINE.as_bytes().to_vec();
        line.resize(MAX_LINE, b' ');
        assert!(parse_reply(&host_request(), &line).is_ok());
        line.push(b' ');
        assert!(parse_reply(&host_request(), &line).is_err());

        // The writer: a request whose check ids fill the line, then one character more.
        let Request::Host(mut host) = host_request() else {
            panic!("a host request");
        };
        host.checks = (0..900).map(|n| format!("{n:064}")).collect();
        let length = |host: &HostRequest| {
            let request = Request::Host(host.clone());
            serde_json::to_string(&request).expect("JSON").len()
        };
        // Each id takes 64 characters, its quotes and a comma.
        while length(&host) + 67 <= MAX_LINE {
            host.checks.push(format!("{:064}", host.checks.len()));
        }
        let rest = MAX_LINE - length(&host);
        // Two ids in place of the last one take the exact room. The second adds 3 characters.
        let last = host.checks.len() - 1;
        let both = 64 + rest - 3;
        host.checks[last] = "b".repeat(both / 2);
        host.checks.push("c".repeat(both - both / 2));
        let line = Request::Host(host.clone()).to_line().expect("the limit");
        assert_eq!(line.len(), MAX_LINE);
        host.checks[last].push('b');
        let error = Request::Host(host).to_line().expect_err("over the limit");
        assert_eq!(error.to_string(), "the line is over 64 KiB");

        let result = |port: u16| CheckResult {
            address: "192.0.2.10".parse().expect("an address"),
            port,
            value: Some("open".into()),
            state: CheckState::Finding,
            reason: None,
            evidence: Map::from_iter([("text".to_owned(), json!("a".repeat(4000)))]),
        };
        let check = |results: u16| {
            Reply::Check(Check {
                check: "port-exposed".into(),
                state: CheckState::Finding,
                reason: None,
                results: (1..=results).map(result).collect(),
            })
        };
        assert!(check(15).to_line().is_ok());
        assert!(check(17).to_line().is_err());
    }

    #[test]
    fn the_largest_messages_of_a_run_fit() {
        let addresses = ["192.0.2.1", "192.0.2.2", "192.0.2.3", "2001:db8::1"];
        let ports: Vec<u16> = (65000..65047).collect();
        let label = "a".repeat(63);
        let name = format!("{label}.{label}.{label}.{}", "a".repeat(61));
        let swept: Value = addresses
            .iter()
            .map(|address| json!({"address": address, "open": ports, "host": name}))
            .collect();
        let checks: Vec<String> = (0..14).map(|n| format!("{n:064}")).collect();
        let host = json!({
            "op": "host", "run": RUN, "domain": name, "host": name, "part": "1/1",
            "addresses": addresses, "checks": checks, "swept": swept,
        });
        let host = request(&host).expect("a request");
        assert!(host.to_line().is_ok());

        // A domain has at most 238 characters, because its proof record has 15 more.
        let hash = "2c".repeat(32);
        let names = (0..100).map(|n| format!("{n:063}.{label}.{label}.{}", "a".repeat(46)));
        let names: Vec<String> = names.collect();
        assert_eq!(names[0].len(), 238);
        let domains: BTreeMap<&String, &String> = names.iter().map(|name| (name, &hash)).collect();
        let longest = "allowlist_signature_invalid";
        let refused: BTreeMap<&String, &str> = names.iter().map(|name| (name, longest)).collect();
        let hello = with(&json(&hello_line()), "/allowlist_domains", json!(domains));
        let hello = with(&hello, "/allowlist_refused", json!(refused));
        assert!(to_hello(&hello).expect("a reply").to_line().is_ok());
    }

    #[test]
    fn hello_round_trips() {
        round_trips(&Request::Hello {}, &hello_line());
        let good = json(&hello_line());
        let text = "é".repeat(MAX_DETAIL);
        let nothing = json!({"address": null, "checked": null});
        let unknown = json!({"address": null, "checked": "2027-01-15T10:02:11Z"});
        for changes in [
            vec![
                ("/allowlist_sha256", json!(null)),
                ("/allowlist_domains", json!(null)),
                ("/allowlist_error", json!(text)),
            ],
            vec![("/allowlist_domains", json!({}))],
            vec![("/limits", json!(null)), ("/limits_error", json!("x"))],
            vec![
                ("/egress", nothing),
                ("/egress_error", json!("no such file")),
                ("/port25", json!("unknown")),
            ],
            vec![("/egress", unknown), ("/port25", json!("blocked"))],
            vec![("/nuclei_isolation", json!("namespace"))],
            vec![("/nuclei_isolation", json!("proxy"))],
        ] {
            let json = changes
                .into_iter()
                .fold(good.clone(), |json, (path, value)| with(&json, path, value));
            let reply = to_hello(&json).unwrap_or_else(|e| panic!("{e}: {json}"));
            assert!(reply.to_line().is_ok());
        }
        for reason in REFUSALS {
            let refused = json!({"example.org": reason.as_str()});
            let accepted = to_hello(&with(&good, "/allowlist_refused", refused)).is_ok();
            assert_eq!(accepted, DOMAIN_REFUSALS.contains(&reason), "{reason}");
        }
    }

    #[test]
    fn a_hello_with_other_keys_or_values_is_refused() {
        let good = json(&hello_line());
        refuses_other_keys(&good, &["", "/limits", "/egress"], |json| {
            to_hello(json).is_ok()
        });
        let hash = "2c".repeat(32);
        for (path, value) in [
            ("/type", json!("other")),
            ("/protocol", json!(null)),
            ("/protocol", json!("1")),
            ("/protocol", json!(-1)),
            ("/data_sha256", json!(null)),
            ("/data_sha256", json!("0A".repeat(32))),
            ("/data_sha256", json!("0a".repeat(31))),
            ("/allowlist_sha256", json!(null)),
            ("/allowlist_sha256", json!("x")),
            ("/allowlist_domains", json!(null)),
            ("/allowlist_domains", json!({"Example.org": hash})),
            ("/allowlist_domains", json!({"example.org": "x"})),
            ("/allowlist_domains", json!({"example.org": null})),
            ("/allowlist_refused", json!(null)),
            (
                "/allowlist_refused",
                json!({"example.net": "allowlist_expired"}),
            ),
            ("/allowlist_refused", json!({"example.org": "other"})),
            ("/allowlist_error", json!("damaged")),
            ("/limits", json!(null)),
            ("/limits_error", json!("damaged")),
            ("/egress", json!(null)),
            ("/egress/checked", json!(null)),
            ("/egress/checked", json!("2027-01-15 10:02:11")),
            ("/egress/checked", json!("2027-02-30T10:02:11Z")),
            ("/egress/address", json!("203.0.113.05")),
            ("/egress_error", json!("")),
            ("/egress_error", json!("a\nb")),
            ("/egress_error", json!("a".repeat(MAX_DETAIL + 1))),
            ("/port25", json!("closed")),
            ("/port25", json!(null)),
            ("/provider_list_date", json!("2026-02-30")),
            ("/provider_list_date", json!("2026-1-1")),
            ("/provider_list_date", json!(null)),
            ("/stopped", json!(0)),
            ("/nuclei_isolation", json!("none")),
        ] {
            let json = with(&good, path, value);
            let error = to_hello(&json).expect_err(path);
            assert!(matches!(error, ReplyError::Bad(_)), "{path}");
        }
        // Without an allowlist, no domain can be refused.
        let mut json = good.clone();
        json["allowlist_sha256"] = json!(null);
        json["allowlist_domains"] = json!(null);
        json["allowlist_error"] = json!("damaged");
        assert!(to_hello(&json).is_ok());
        json["allowlist_refused"] = json!({"example.org": "allowlist_expired"});
        assert!(to_hello(&json).is_err());
    }

    #[test]
    fn a_hello_of_another_version_is_named() {
        for json in [
            with(&json(&hello_line()), "/protocol", json!(2)),
            json!({"type": "hello", "protocol": 2, "other": {"a": []}}),
        ] {
            let error = to_hello(&json).expect_err("another version");
            assert_eq!(error, ReplyError::Protocol(2));
            assert!(error.to_string().contains("version 2"));
            let error = to_host(&json).expect_err("no answer to `host`");
            assert!(matches!(error, ReplyError::Bad(_)));
        }
        // Only `hello` carries the version.
        let error = to_hello(&json!({"type": "end", "protocol": 2})).expect_err("no hello");
        assert!(matches!(error, ReplyError::Bad(_)));
        let Ok(Reply::Hello(mut hello)) = to_hello(&json(&hello_line())) else {
            panic!("a hello");
        };
        hello.protocol = 2;
        assert!(Reply::Hello(hello).to_line().is_err());
    }

    #[test]
    fn each_limit_has_its_bounds() {
        let bounds = [
            ("connections_per_second", 1, 20),
            ("open_connections", 1, 8),
            ("http_requests_per_second", 1, 10),
            ("dns_queries_per_second", 1, 50),
            ("sweep_timeout_seconds", 1, 3),
            ("connect_timeout_seconds", 1, 10),
            ("io_timeout_seconds", 1, 30),
            ("address_seconds", 30, 600),
            ("parallel_hosts", 1, 20),
            ("total_per_second", 5, 200),
        ];
        let (good, accepted) = (json(&hello_line()), json(&accepted_line()));
        assert_eq!(good["limits"].as_object().map(Map::len), Some(bounds.len()));
        for (key, least, most) in bounds {
            let path = format!("/limits/{key}");
            for (value, holds) in [
                (least - 1, false),
                (least, true),
                (most, true),
                (most + 1, false),
            ] {
                let json = with(&good, &path, json!(value));
                assert_eq!(to_hello(&json).is_ok(), holds, "{key} {value}");
                let json = with(&accepted, &path, json!(value));
                assert_eq!(to_host(&json).is_ok(), holds, "{key} {value}");
            }
        }
    }

    #[test]
    fn refused_lines() {
        let line = r#"{"type":"refused","reason":"busy","detail":"every slot is taken"}"#;
        round_trips(&Request::Hello {}, line);
        round_trips(&host_request(), line);
        let good = json(line);
        refuses_other_keys(&good, &[""], |json| to_host(json).is_ok());
        for reason in Reason::ALL {
            let accepted = to_host(&with(&good, "/reason", json!(reason.as_str()))).is_ok();
            assert_eq!(accepted, REFUSALS.contains(&reason), "{reason}");
        }
        assert!(!REFUSALS.contains(&Reason::BadTerms));
        assert!(different(REFUSALS.map(Reason::as_str)));
        for (path, value, holds) in [
            ("/reason", json!("other"), false),
            ("/reason", json!(null), false),
            ("/detail", json!(""), true),
            ("/detail", json!("é".repeat(256)), true),
            ("/detail", json!("a".repeat(257)), false),
            ("/detail", json!("a\tb"), false),
            ("/detail", json!(null), false),
        ] {
            let json = with(&good, path, value);
            assert_eq!(to_host(&json).is_ok(), holds, "{json}");
        }
    }

    #[test]
    fn accepted_lines() {
        round_trips(&host_request(), &accepted_line());
        let good = json(&accepted_line());
        refuses_other_keys(&good, &["", "/limits", "/egress"], |json| {
            to_host(json).is_ok()
        });
        for (path, value) in [
            ("/limits", json!(null)),
            ("/egress", json!(null)),
            ("/egress/address", json!(null)),
            ("/egress/address", json!("2001:DB8::1")),
            ("/egress/checked", json!(null)),
            ("/egress/checked", json!("today")),
            ("/port25", json!("closed")),
        ] {
            assert!(to_host(&with(&good, path, value)).is_err(), "{path}");
        }
    }

    /// A result at a port of the first address of the request, in this state.
    fn result(port: u32, state: &str) -> Value {
        let (value, reason) = match state {
            "finding" | "clean" => (json!("seen"), json!(null)),
            _ => (json!(null), json!("timeout")),
        };
        json!({
            "address": "192.0.2.10", "port": port, "value": value, "state": state,
            "reason": reason, "evidence": {},
        })
    }

    #[test]
    fn a_check_line_and_its_limits() {
        round_trips(&host_request(), CHECK_LINE);
        let good = json(CHECK_LINE);
        refuses_other_keys(&good, &["", "/results/0"], |json| to_host(json).is_ok());

        let of = |count: u32| -> Value { (1..=count).map(|n| result(n, "finding")).collect() };
        assert!(to_host(&with(&good, "/results", of(256))).is_ok());
        assert!(to_host(&with(&good, "/results", of(257))).is_err());

        // The key, its quotes and the braces take 8 bytes.
        let evidence = |bytes: usize| json!({"a": "b".repeat(bytes - 8)});
        assert_eq!(evidence(4096).to_string().len(), 4096);
        let nested = json!({"a": {"b": [1, null, {"c": true}]}, "extra": 1});
        for (path, value, holds) in [
            ("/results/0/evidence", evidence(4096), true),
            ("/results/0/evidence", evidence(4097), false),
            ("/results/0/evidence", nested, true),
            ("/results/0/evidence", json!({}), true),
            ("/results/0/evidence", json!([]), false),
            ("/results/0/evidence", json!(null), false),
            ("/results/0/address", json!("2001:db8::10"), true),
            ("/results/0/address", json!("192.0.2.11"), false),
            ("/results/0/address", json!("2001:DB8::10"), false),
            ("/results/0/port", json!(65535), true),
            ("/results/0/port", json!(0), false),
            ("/results/0/port", json!(65536), false),
            ("/results/0/value", json!("a".repeat(64)), true),
            ("/results/0/value", json!("a".repeat(65)), false),
            ("/results/0/value", json!(""), false),
            ("/results/0/value", json!("Seen"), false),
            ("/results/0/value", json!("a b"), false),
            ("/check", json!("port-exposed"), true),
            ("/check", json!("axfr-allowed"), false),
            ("/check", json!("-"), false),
            ("/reason", json!("timeout"), false),
        ] {
            let json = with(&good, path, value);
            assert_eq!(to_host(&json).is_ok(), holds, "{path} {json}");
        }

        let same = json!([result(443, "finding"), result(443, "clean")]);
        assert!(to_host(&with(&good, "/results", same)).is_err());
        let mut other = result(443, "clean");
        other["address"] = json!("2001:db8::10");
        let two = json!([result(443, "finding"), other]);
        assert!(to_host(&with(&good, "/results", two)).is_ok());
    }

    /// The probe writes no evidence that the gateway cannot read, such as one that is nested too
    /// deep for its parser.
    #[test]
    fn evidence_that_is_nested_too_deep_is_not_written() {
        let Ok(Reply::Check(mut check)) = to_host(&json(CHECK_LINE)) else {
            panic!("a check");
        };
        let deep = (0..200).fold(json!(1), |inner, _| json!([inner]));
        check.results[0].evidence.insert("deep".into(), deep);
        assert!(Reply::Check(check).to_line().is_err());
    }

    #[test]
    fn the_state_of_a_result_decides_its_value_and_reason() {
        let good = json(CHECK_LINE);
        for state in ["finding", "clean", "check_failed", "not_checked"] {
            let read = matches!(state, "finding" | "clean");
            for value in [json!(null), json!("seen")] {
                for reason in [json!(null), json!("timeout")] {
                    let mut entry = result(443, state);
                    entry["value"] = value.clone();
                    entry["reason"] = reason.clone();
                    let mut json = with(&good, "/results", json!([entry]));
                    json["state"] = json!(state);
                    let holds = value.is_null() != read && reason.is_null() == read;
                    assert_eq!(to_host(&json).is_ok(), holds, "{json}");
                }
            }
        }
    }

    #[test]
    fn the_state_of_a_line_follows_its_results() {
        let states = ["finding", "check_failed", "not_checked", "clean"];
        // Every set of result states, as the bits of a number. The first state of the list that the
        // set holds is the one of the line.
        for set in 0..16_u32 {
            let held: Vec<&str> = (0..4)
                .filter(|bit| set & 1 << bit != 0)
                .map(|bit| states[bit])
                .collect();
            // The order of the results does not matter.
            let results = held.iter().rev().zip(1..);
            let results: Value = results.map(|(state, port)| result(port, state)).collect();
            for state in states {
                for reason in [json!(null), json!("timeout")] {
                    let json = json!({
                        "type": "check", "check": "port-exposed", "state": state,
                        "reason": reason, "results": results,
                    });
                    let read = matches!(state, "finding" | "clean");
                    let holds = match held.first() {
                        Some(first) => *first == state && (reason.is_null() || !read),
                        None => !read && !reason.is_null(),
                    };
                    assert_eq!(to_host(&json).is_ok(), holds, "{json}");
                }
            }
        }
        let odd = json!({
            "type": "check", "check": "port-exposed", "state": "check_failed",
            "reason": "Timed out", "results": [],
        });
        assert!(to_host(&odd).is_err());
    }

    #[test]
    fn a_clean_sweep_of_four_addresses_fits() {
        let addresses = ["192.0.2.1", "192.0.2.2", "192.0.2.3", "2001:db8::1"];
        let request = with(&json(HOST_LINE), "/addresses", json!(addresses));
        let request = parse_request(request.to_string().as_bytes()).expect("a request");
        let results: Vec<CheckResult> = addresses
            .iter()
            .flat_map(|address| (1..=35).map(move |port| (address, port)))
            .map(|(address, port)| CheckResult {
                address: address.parse().expect("an address"),
                port,
                value: Some("none_open".into()),
                state: CheckState::Clean,
                reason: None,
                evidence: Map::new(),
            })
            .collect();
        assert_eq!(results.len(), 140);
        let check = Reply::Check(Check {
            check: "port-exposed".into(),
            state: CheckState::Clean,
            reason: None,
            results,
        });
        let line = check.to_line().expect("a line");
        assert_eq!(parse_reply(&request, line.as_bytes()), Ok(check));
    }

    #[test]
    fn end_lines() {
        round_trips(
            &host_request(),
            r#"{"type":"end","state":"done","reason":null}"#,
        );
        round_trips(
            &host_request(),
            r#"{"type":"end","state":"failed","reason":"internal"}"#,
        );
        let good = json!({"type": "end", "state": "done", "reason": null});
        refuses_other_keys(&good, &[""], |json| to_host(json).is_ok());
        for state in ["done", "stopped", "time_limit", "failed", "other"] {
            for reason in [json!(null), json!("internal"), json!("Not a word")] {
                let json = json!({"type": "end", "state": state, "reason": reason});
                let holds = match state {
                    "failed" => reason == "internal",
                    "other" => false,
                    _ => reason.is_null(),
                };
                assert_eq!(to_host(&json).is_ok(), holds, "{json}");
            }
        }
    }

    #[test]
    fn a_line_answers_its_own_request() {
        let end = r#"{"type":"end","state":"done","reason":null}"#;
        for line in [&accepted_line(), CHECK_LINE, end] {
            assert!(to_host(&json(line)).is_ok(), "{line}");
            assert!(to_hello(&json(line)).is_err(), "{line}");
        }
        assert!(to_host(&json(&hello_line())).is_err());
    }
}
