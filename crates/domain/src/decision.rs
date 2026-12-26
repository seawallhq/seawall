//! The signed state of a domain: the whole set of its standing decisions, as text that an approver
//! signs. docs/designs/domain_assessment.md, "Signed domain decisions", gives the form and the
//! rules.
//!
//! [`decide`] makes the next state from the latest one and one decision. [`State::to_bytes`] and
//! [`State::parse`] are the one writer and the one reader of the form, and [`verify`] checks an
//! approver's signature over the bytes.
//!
//! The module opens no file and asks no clock. It judges only what the state alone can show. The
//! rules that need the record, the scope file or the time stay with its callers: a reserved or a
//! provider's address, a port that is no finding, an expired authorisation.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use protocol::parse::approvers::Approver;
use protocol::plan_block::{format_utc, parse_utc};
use protocol::sshsig::{KeyId, SigError, valid_fingerprint, verify_in};
use protocol::sums::sha256_hex;

use crate::lookup::valid_name;
use crate::proof::{record_name, valid_token};
use crate::reasons::Reason;

/// The namespace of a state's signature, `ssh-keygen -Y sign -n seawall-domain`.
pub const NAMESPACE: &str = "seawall-domain";

/// The first line of a state of this version.
pub const FIRST_LINE: &str = "seawall-domain 1";

/// The most bytes of a state.
pub const MAX_STATE: usize = 1_048_576;

/// The most bytes of a state after a decision that can add entries. The rest of [`MAX_STATE`] is room
/// for the lines that every decision changes, so that a full state can still be revoked.
pub const MAX_GROWN: usize = MAX_STATE - 1024;

/// The `prev` of the first state of a domain.
const NO_PREV: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// How many days after the day of its signature an authorisation can end.
const MAX_DAYS: u64 = 366;

const DAY: u64 = 86_400;

/// The bytes or the values do not have the form of a state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateError;

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the domain state does not have its form")
    }
}

impl std::error::Error for StateError {}

/// Why [`decide`] made no state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionError {
    /// The decision does not fit the latest state or the rules of its values.
    Refused(Reason),
    /// A value that the caller checks first is out of its form, or the new state is too large.
    Form(StateError),
}

impl From<StateError> for DecisionError {
    fn from(error: StateError) -> Self {
        Self::Form(error)
    }
}

impl fmt::Display for DecisionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(reason) => reason.fmt(f),
            Self::Form(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for DecisionError {}

/// What the approver did, as the `action` line names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Authorise,
    Revoke,
    Confirm,
    Unconfirm,
    Override,
    Except,
    Unexcept,
    Sign,
}

impl Action {
    /// Every action.
    pub const ALL: [Action; 8] = [
        Action::Authorise,
        Action::Revoke,
        Action::Confirm,
        Action::Unconfirm,
        Action::Override,
        Action::Except,
        Action::Unexcept,
        Action::Sign,
    ];

    /// Whether the action can add entries or lengthen the terms.
    fn can_grow(self) -> bool {
        match self {
            Action::Authorise | Action::Confirm | Action::Override | Action::Except => true,
            Action::Revoke | Action::Unconfirm | Action::Unexcept | Action::Sign => false,
        }
    }

    /// The name in the `action` line.
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Authorise => "authorise",
            Action::Revoke => "revoke",
            Action::Confirm => "confirm",
            Action::Unconfirm => "unconfirm",
            Action::Override => "override",
            Action::Except => "except",
            Action::Unexcept => "unexcept",
            Action::Sign => "sign",
        }
    }
}

/// Who signs a state, when, and for which probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signing {
    /// The user name of the approver.
    pub approver: String,
    /// In Unix seconds.
    pub signed_at: u64,
    /// The SHA-256 fingerprint of the probe's host key, as `ssh-keygen -l` prints it. `None` while
    /// there is no probe.
    pub probe_host_key: Option<String>,
}

/// The proof of the domain that the authorisation names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Proof {
    Dns {
        token: String,
    },
    File {
        token: String,
        /// The host that serves the file.
        host: String,
    },
}

/// The terms of the written authorisation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Terms {
    pub proof: Proof,
    pub document_sha256: String,
    /// The last day, in UTC, on which tests are allowed: `YYYY-MM-DD`.
    pub expires: String,
    /// ISO 3166-1 alpha-2 codes in upper case, in the order of the request.
    pub countries: Vec<String>,
    /// The text that names who signed the document.
    pub signed_by: String,
    pub probe_v4: Option<Ipv4Addr>,
    pub probe_v6: Option<Ipv6Addr>,
    /// The declared ranges, in their network form.
    pub ranges: BTreeSet<IpNet>,
}

/// An approver's word that an address of a provider may be tested.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Override {
    pub provider: String,
    pub reason: String,
}

/// The state of a domain after one decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    pub domain: String,
    /// 1 for the first state of the domain, then one more for each.
    pub seq: u64,
    /// The SHA-256 of the bytes of the state before, or 64 zeros for the first state.
    pub prev: String,
    pub action: Action,
    pub signing: Signing,
    pub terms: Terms,
    pub revoked: bool,
    /// The declared ranges that are confirmed as a whole.
    pub confirmed_ranges: BTreeSet<IpNet>,
    /// The confirmed hosts, each with its confirmed addresses.
    pub hosts: BTreeMap<String, BTreeSet<IpAddr>>,
    /// By host and address.
    pub overrides: BTreeMap<(String, IpAddr), Override>,
    /// The reason of each port exception, by host and port.
    pub exceptions: BTreeMap<(String, u16), String>,
}

/// One decision of an approver about a domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Records the terms of a written authorisation, in place of the earlier ones.
    Authorise(Terms),
    /// Ends the authorisation.
    Revoke,
    /// Confirms each host with exactly these addresses.
    ConfirmHosts(BTreeMap<String, BTreeSet<IpAddr>>),
    /// Confirms a declared range as a whole.
    ConfirmRange(IpNet),
    /// Removes the confirmation, the overrides and the exceptions of each host.
    UnconfirmHosts(BTreeSet<String>),
    /// Removes the confirmation of a range.
    UnconfirmRange(IpNet),
    /// Allows the test of an address that belongs to a provider.
    Override {
        host: String,
        address: IpAddr,
        provider: String,
        reason: String,
    },
    /// Records that a port is meant to be open.
    Except {
        host: String,
        port: u16,
        reason: String,
    },
    /// Removes a port exception.
    Unexcept { host: String, port: u16 },
    /// Signs the same decisions again, such as with a new key.
    Sign,
}

impl Decision {
    fn action(&self) -> Action {
        match self {
            Decision::Authorise(_) => Action::Authorise,
            Decision::Revoke => Action::Revoke,
            Decision::ConfirmHosts(_) | Decision::ConfirmRange(_) => Action::Confirm,
            Decision::UnconfirmHosts(_) | Decision::UnconfirmRange(_) => Action::Unconfirm,
            Decision::Override { .. } => Action::Override,
            Decision::Except { .. } => Action::Except,
            Decision::Unexcept { .. } => Action::Unexcept,
            Decision::Sign => Action::Sign,
        }
    }

    /// Whether the hosts, the provider and the port have their form, and a list of hosts is not
    /// empty. The caller checks these before it asks for a decision.
    fn names_are_valid(&self, domain: &str) -> bool {
        match self {
            Decision::ConfirmHosts(hosts) => {
                !hosts.is_empty() && hosts.keys().all(|host| valid_host(host, domain))
            }
            Decision::UnconfirmHosts(hosts) => {
                !hosts.is_empty() && hosts.iter().all(|host| valid_host(host, domain))
            }
            Decision::Override { host, provider, .. } => {
                valid_host(host, domain) && valid_provider(provider)
            }
            Decision::Except { host, port, .. } | Decision::Unexcept { host, port } => {
                valid_host(host, domain) && *port != 0
            }
            Decision::Authorise(_)
            | Decision::Revoke
            | Decision::ConfirmRange(_)
            | Decision::UnconfirmRange(_)
            | Decision::Sign => true,
        }
    }
}

/// The state that follows the latest one after the decision. `latest` is `None` for a domain that
/// has no state yet, whose first decision is always an authorisation.
///
/// The caller has checked that `latest` is the latest signed state of the domain. Two decisions on
/// one latest state give two states with the same `seq`, and the caller accepts one of them.
pub fn decide(
    domain: &str,
    latest: Option<&State>,
    decision: Decision,
    signing: Signing,
) -> Result<State, DecisionError> {
    if !valid_domain(domain)
        || !decision.names_are_valid(domain)
        || format_utc(signing.signed_at).is_err()
    {
        return Err(StateError.into());
    }
    let action = decision.action();
    let mut state = match (latest, &decision) {
        (Some(latest), _) if latest.domain == domain => State {
            seq: latest.seq.checked_add(1).ok_or(StateError)?,
            prev: sha256_hex(&latest.to_bytes()?),
            action,
            signing,
            ..latest.clone()
        },
        (Some(_), _) => return Err(StateError.into()),
        (None, Decision::Authorise(terms)) => State {
            domain: domain.to_owned(),
            seq: 1,
            prev: NO_PREV.to_owned(),
            action,
            signing,
            terms: terms.clone(),
            revoked: false,
            confirmed_ranges: BTreeSet::new(),
            hosts: BTreeMap::new(),
            overrides: BTreeMap::new(),
            exceptions: BTreeMap::new(),
        },
        (None, _) => return Err(DecisionError::Refused(Reason::NoAuthorisation)),
    };
    state.apply(decision).map_err(DecisionError::Refused)?;
    // The rendering checks every value that no rule above names, and the size.
    let size = state.to_bytes()?.len();
    if action.can_grow() && size > MAX_GROWN {
        return Err(StateError.into());
    }
    Ok(state)
}

/// Checks the armored `SSHSIG` signature over the bytes of a state against the enrolled keys, and
/// returns the enrolled id of the key that signed it.
///
/// It does not parse the bytes. Whether the key is revoked and belongs to the approver that the
/// state names are checks of the caller.
pub fn verify(bytes: &[u8], signature: &str, enrolled: &[Approver]) -> Result<KeyId, SigError> {
    verify_in(NAMESPACE, bytes, signature, enrolled)
}

impl State {
    /// The bytes of the state, which an approver signs. An error when a value does not have its
    /// form, so that no state is written that [`State::parse`] refuses.
    pub fn to_bytes(&self) -> Result<Vec<u8>, StateError> {
        let bytes = self.render()?.into_bytes();
        // A line feed or a space inside a value cannot come back equal.
        if Self::parse(&bytes)? != *self {
            return Err(StateError);
        }
        Ok(bytes)
    }

    /// The state of these bytes, if they have the form exactly: the bytes that
    /// [`State::to_bytes`] gives for it, and no others.
    ///
    /// The limit of 366 days and [`MAX_GROWN`] are rules of [`decide`] and not of the form. So a state
    /// with a later end, or of any action with up to [`MAX_STATE`] bytes, parses.
    pub fn parse(bytes: &[u8]) -> Result<Self, StateError> {
        if bytes.len() > MAX_STATE {
            return Err(StateError);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| StateError)?;
        let state = Self::read(text).ok_or(StateError)?;
        // The readers of numbers, addresses and ranges accept more than one form of a value. The
        // comparison leaves one, and one order of the lines, with no line twice.
        if !state.is_valid() || state.render()? != text {
            return Err(StateError);
        }
        Ok(state)
    }

    fn render(&self) -> Result<String, StateError> {
        let terms = &self.terms;
        let signed_at = format_utc(self.signing.signed_at).map_err(|_| StateError)?;
        let host_key = self.signing.probe_host_key.as_deref().unwrap_or("-");
        let (method, token, proof_host) = match &terms.proof {
            Proof::Dns { token } => ("dns", token, "-"),
            Proof::File { token, host } => ("file", token, host.as_str()),
        };
        let v4 = terms.probe_v4.map(|address| address.to_string());
        let v6 = terms.probe_v6.map(|address| address.to_string());
        let mut addresses: Vec<String> = v4.into_iter().chain(v6).collect();
        if addresses.is_empty() {
            addresses.push("-".to_owned());
        }
        let mut lines = vec![
            FIRST_LINE.to_owned(),
            format!("domain {}", self.domain),
            format!("seq {}", self.seq),
            format!("prev {}", self.prev),
            format!("action {}", self.action.as_str()),
            format!("approver {}", self.signing.approver),
            format!("signed-at {signed_at}"),
            format!("probe-host-key {host_key}"),
            format!("proof {method} {token} {proof_host}"),
            format!(
                "authorisation {} {} {}",
                terms.document_sha256,
                terms.expires,
                terms.countries.join(",")
            ),
            format!("signed-by {}", terms.signed_by),
            format!("probe-addresses {}", addresses.join(",")),
            format!("not-after {}T23:59:59Z", terms.expires),
            format!("revoked {}", if self.revoked { "yes" } else { "no" }),
        ];
        lines.extend(terms.ranges.iter().map(|range| format!("range {range}")));
        let confirmed = self.confirmed_ranges.iter();
        lines.extend(confirmed.map(|range| format!("confirmed-range {range}")));
        for (host, addresses) in &self.hosts {
            let mut line = format!("host {host}");
            for address in addresses {
                line.push_str(&format!(" {address}"));
            }
            lines.push(line);
        }
        for ((host, address), Override { provider, reason }) in &self.overrides {
            lines.push(format!("override {host} {address} {provider} {reason}"));
        }
        for ((host, port), reason) in &self.exceptions {
            lines.push(format!("except {host} {port} {reason}"));
        }
        lines.push("end\n".to_owned());
        Ok(lines.join("\n"))
    }

    /// The values of the lines, which can still be out of their form.
    fn read(text: &str) -> Option<Self> {
        let mut lines = Lines(text.strip_suffix('\n')?.split('\n').collect(), 0);
        if lines.next()? != FIRST_LINE {
            return None;
        }
        let domain = lines.field("domain")?.to_owned();
        let seq = lines.field("seq")?.parse().ok()?;
        let prev = lines.field("prev")?.to_owned();
        let action = lines.field("action")?;
        let action = Action::ALL.into_iter().find(|a| a.as_str() == action)?;
        let signing = Signing {
            approver: lines.field("approver")?.to_owned(),
            signed_at: parse_utc(lines.field("signed-at")?).ok()?,
            probe_host_key: match lines.field("probe-host-key")? {
                "-" => None,
                fingerprint => Some(fingerprint.to_owned()),
            },
        };
        let [method, token, host] = words(lines.field("proof")?)?;
        let token = token.to_owned();
        let proof = match (method, host) {
            ("dns", "-") => Proof::Dns { token },
            ("file", host) => Proof::File {
                token,
                host: host.to_owned(),
            },
            _ => return None,
        };
        let [document_sha256, expires, countries] = words(lines.field("authorisation")?)?;
        let signed_by = lines.field("signed-by")?.to_owned();
        let (mut probe_v4, mut probe_v6) = (None, None);
        let addresses = lines.field("probe-addresses")?;
        if addresses != "-" {
            for address in addresses.split(',') {
                match address.parse().ok()? {
                    IpAddr::V4(address) => probe_v4 = Some(address),
                    IpAddr::V6(address) => probe_v6 = Some(address),
                }
            }
        }
        // The day comes from the authorisation line, and the comparison of `parse` checks this one.
        lines.field("not-after")?;
        let revoked = match lines.field("revoked")? {
            "yes" => true,
            "no" => false,
            _ => return None,
        };
        let mut ranges = BTreeSet::new();
        while let Some(range) = lines.field("range") {
            ranges.insert(range.parse().ok()?);
        }
        let mut confirmed_ranges = BTreeSet::new();
        while let Some(range) = lines.field("confirmed-range") {
            confirmed_ranges.insert(range.parse().ok()?);
        }
        let mut hosts = BTreeMap::new();
        while let Some(host) = lines.field("host") {
            let (host, addresses) = host.split_once(' ')?;
            let addresses = addresses.split(' ').map(|address| address.parse().ok());
            hosts.insert(host.to_owned(), addresses.collect::<Option<_>>()?);
        }
        let mut overrides = BTreeMap::new();
        while let Some(entry) = lines.field("override") {
            let [host, address, provider, reason] = words(entry)?;
            let value = Override {
                provider: provider.to_owned(),
                reason: reason.to_owned(),
            };
            overrides.insert((host.to_owned(), address.parse().ok()?), value);
        }
        let mut exceptions = BTreeMap::new();
        while let Some(entry) = lines.field("except") {
            let [host, port, reason] = words(entry)?;
            exceptions.insert((host.to_owned(), port.parse().ok()?), reason.to_owned());
        }
        if lines.next()? != "end" || lines.next().is_some() {
            return None;
        }
        Some(State {
            domain,
            seq,
            prev,
            action,
            signing,
            terms: Terms {
                proof,
                document_sha256: document_sha256.to_owned(),
                expires: expires.to_owned(),
                countries: countries.split(',').map(str::to_owned).collect(),
                signed_by,
                probe_v4,
                probe_v6,
                ranges,
            },
            revoked,
            confirmed_ranges,
            hosts,
            overrides,
            exceptions,
        })
    }

    /// Whether every value has its form and the lines agree with each other.
    fn is_valid(&self) -> bool {
        let host_key = self.signing.probe_host_key.as_deref();
        let host = |host: &str| valid_host(host, &self.domain);
        let first = self.seq == 1;
        valid_domain(&self.domain)
            && self.seq > 0
            && valid_sha256(&self.prev)
            && first == (self.prev == NO_PREV)
            && (!first || self.action == Action::Authorise)
            && match self.action {
                Action::Authorise => !self.revoked,
                Action::Revoke => self.revoked,
                _ => true,
            }
            && valid_user(&self.signing.approver)
            && host_key.is_none_or(valid_fingerprint)
            && self.terms.is_valid(&self.domain)
            && self.confirmed_ranges.is_subset(&self.terms.ranges)
            && self.hosts.keys().all(|name| host(name))
            && self.overrides.iter().all(|((name, _), entry)| {
                host(name) && valid_provider(&entry.provider) && valid_reason(&entry.reason)
            })
            && self
                .exceptions
                .iter()
                .all(|((name, port), reason)| host(name) && *port != 0 && valid_reason(reason))
    }

    /// Changes the standing decisions as the decision says.
    fn apply(&mut self, decision: Decision) -> Result<(), Reason> {
        match decision {
            Decision::Authorise(terms) => {
                if !terms.is_valid(&self.domain) || !terms.end_in_time(self.signing.signed_at) {
                    return Err(Reason::BadTerms);
                }
                self.terms = terms;
                self.revoked = false;
                let declared = &self.terms.ranges;
                let before = self.confirmed_ranges.len();
                self.confirmed_ranges
                    .retain(|range| declared.contains(range));
                if self.confirmed_ranges.len() < before {
                    self.end_exceptions_of_ranges();
                }
            }
            Decision::Revoke => self.revoked = true,
            Decision::ConfirmHosts(hosts) => {
                if hosts.values().any(BTreeSet::is_empty) {
                    return Err(Reason::NoAddress);
                }
                self.hosts.extend(hosts);
            }
            Decision::ConfirmRange(range) => {
                if !self.terms.ranges.contains(&range) {
                    return Err(Reason::NotDeclared);
                }
                self.confirmed_ranges.insert(range);
            }
            Decision::UnconfirmHosts(hosts) => {
                if !hosts.iter().all(|host| self.names(host)) {
                    return Err(Reason::NotConfirmed);
                }
                self.hosts.retain(|host, _| !hosts.contains(host));
                self.overrides.retain(|(host, _), _| !hosts.contains(host));
                self.exceptions.retain(|(host, _), _| !hosts.contains(host));
            }
            Decision::UnconfirmRange(range) => {
                if !self.confirmed_ranges.remove(&range) {
                    return Err(Reason::NotConfirmed);
                }
                self.end_exceptions_of_ranges();
            }
            Decision::Override {
                host,
                address,
                provider,
                reason,
            } => {
                if !valid_reason(&reason) {
                    return Err(Reason::BadReason);
                }
                let entry = Override { provider, reason };
                self.overrides.insert((host, address), entry);
            }
            Decision::Except { host, port, reason } => {
                if !valid_reason(&reason) {
                    return Err(Reason::BadReason);
                }
                self.exceptions.insert((host, port), reason);
            }
            Decision::Unexcept { host, port } => {
                if self.exceptions.remove(&(host, port)).is_none() {
                    return Err(Reason::NoException);
                }
            }
            Decision::Sign => {}
        }
        Ok(())
    }

    /// Whether the host has a `host` or an `override` line.
    fn names(&self, host: &str) -> bool {
        let first = (host.to_owned(), IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let next = self.overrides.range(first..).next();
        self.hosts.contains_key(host) || next.is_some_and(|((name, _), _)| name == host)
    }

    /// Ends the exceptions of each host that only a range confirmed, after a confirmed range went.
    /// The state does not say which hosts lie in which range, so this can end the exception of a host
    /// in a range that stays. Its port is then a finding again, which is the safe side.
    fn end_exceptions_of_ranges(&mut self) {
        let mut exceptions = std::mem::take(&mut self.exceptions);
        exceptions.retain(|(host, _), _| self.names(host));
        self.exceptions = exceptions;
    }
}

impl Terms {
    /// Whether every term has its form.
    fn is_valid(&self, domain: &str) -> bool {
        let proof = match &self.proof {
            Proof::Dns { token } => valid_token(token),
            Proof::File { token, host } => valid_token(token) && valid_host(host, domain),
        };
        let different: BTreeSet<&String> = self.countries.iter().collect();
        proof
            && valid_sha256(&self.document_sha256)
            && self.last_day().is_some()
            && (1..=50).contains(&self.countries.len())
            && different.len() == self.countries.len()
            && self
                .countries
                .iter()
                .all(|code| code.len() == 2 && code.bytes().all(|byte| byte.is_ascii_uppercase()))
            && valid_text(&self.signed_by, 1, 256)
            && self.ranges.iter().all(|range| *range == range.trunc())
    }

    /// The days from 1970-01-01 to the day of `expires`, when it is a date.
    fn last_day(&self) -> Option<u64> {
        let midnight = parse_utc(&format!("{}T00:00:00Z", self.expires)).ok()?;
        Some(midnight / DAY)
    }

    /// Whether the last day is the day of the signature or one of the [`MAX_DAYS`] after it.
    fn end_in_time(&self, signed_at: u64) -> bool {
        let today = signed_at / DAY;
        self.last_day()
            .is_some_and(|day| (today..=today + MAX_DAYS).contains(&day))
    }
}

/// The lines of a state, and the index of the next one.
struct Lines<'a>(Vec<&'a str>, usize);

impl<'a> Lines<'a> {
    fn next(&mut self) -> Option<&'a str> {
        let line = self.0.get(self.1)?;
        self.1 += 1;
        Some(line)
    }

    /// The value of the next line when the line has this name. Otherwise the line stays the next.
    fn field(&mut self, name: &str) -> Option<&'a str> {
        let value = self.0.get(self.1)?.strip_prefix(name)?.strip_prefix(' ')?;
        self.1 += 1;
        Some(value)
    }
}

/// The value cut at its first `N - 1` spaces, so that the last word can hold spaces.
fn words<const N: usize>(value: &str) -> Option<[&str; N]> {
    value.splitn(N, ' ').collect::<Vec<_>>().try_into().ok()
}

/// A domain of the scope file: a name with two or more labels and no `_`, short enough for the name
/// of its proof record. Its last label is not only digits: no such domain exists, and `192.0.2.10`
/// and `127.1` are forms of an IPv4 address.
pub fn valid_domain(domain: &str) -> bool {
    let numeric = |label: &str| label.bytes().all(|byte| byte.is_ascii_digit());
    valid_name(&record_name(domain))
        && domain.contains('.')
        && !domain.contains('_')
        && !domain.rsplit('.').next().is_some_and(numeric)
}

/// A host of the domain: the domain or a name under it.
fn valid_host(host: &str, domain: &str) -> bool {
    valid_name(host)
        && host
            .strip_suffix(domain)
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

/// A user name as the approvers file holds it.
fn valid_user(user: &str) -> bool {
    (1..=32).contains(&user.len())
        && !user.starts_with('-')
        && user
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// The name of a provider file.
fn valid_provider(provider: &str) -> bool {
    (1..=32).contains(&provider.len())
        && provider
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

/// A SHA-256 as 64 lower-case hex digits, which is also the form of a token.
fn valid_sha256(text: &str) -> bool {
    valid_token(text)
}

fn valid_reason(reason: &str) -> bool {
    valid_text(reason, 20, 1000)
}

/// A text of a person: its length in characters, no control character and none that
/// [`hides_or_moves_text`], no white space at either end, and no three single quotes in a row, which
/// would end the TOML string that holds the state.
fn valid_text(text: &str, least: usize, most: usize) -> bool {
    (least..=most).contains(&text.chars().count())
        && !text
            .chars()
            .any(|c| c.is_control() || hides_or_moves_text(c))
        && text.trim() == text
        && !text.contains("'''")
}

/// Whether the character shows nothing, changes the order of the text or breaks its line, such as
/// U+200B, U+202E and U+2028. A printed line can then look different from the bytes that an approver
/// signs.
///
/// These are the characters of Unicode 18.0 with the general category `Cf`, `Zl` or `Zp`, or with the
/// property `Default_Ignorable_Code_Point`. The table is fixed, so that the form of a state does not
/// change with a toolchain.
pub fn hides_or_moves_text(c: char) -> bool {
    matches!(
        c,
        '\u{ad}'
            | '\u{34f}'
            | '\u{600}'..='\u{605}'
            | '\u{61c}'
            | '\u{6dd}'
            | '\u{70f}'
            | '\u{890}'..='\u{891}'
            | '\u{8e2}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}'
            | '\u{110cd}'
            | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e0fff}'
    )
}
