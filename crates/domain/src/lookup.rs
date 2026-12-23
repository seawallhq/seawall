//! The messages of the lookup socket and their limits.
//!
//! One connection carries one JSON request line and one JSON response line. The lookup service
//! parses the request with [`parse_request`], and the gateway parses the response with
//! [`parse_response`], against the request that it sent. Each side refuses everything outside the
//! types and the limits here, so the gateway trusts no answer from the internet because the
//! lookup service passed it on. docs/designs/domain_assessment.md, "The lookup service", gives the
//! format.

use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize};

use crate::proof::{record_name, valid_token};
use crate::runs::valid_run_id;

/// The most bytes of a request line, without its line feed.
pub const MAX_REQUEST: usize = 64 * 1024;
/// The most bytes of a response line, without its line feed.
pub const MAX_RESPONSE: usize = 4 * 1024 * 1024;
/// The most entries of one list of `answers`.
pub const MAX_ENTRIES: usize = 64;
/// The most bytes of a text value: a TXT string, or the value of a CAA record.
pub const MAX_TEXT: usize = 4 * 1024;
/// The most characters of the `detail` of a refused request.
pub const MAX_DETAIL: usize = 256;

/// The most entries of `proof_dns`, over its two lists.
pub const MAX_PROOF_SERVERS: usize = 32;

/// Whether the text is a DNS name as the messages carry it: lower case, no trailing dot, at most
/// 253 characters, in labels of 1 to 63 characters from `a-z`, `0-9`, `-` and `_` that neither
/// start nor end with `-`.
pub fn valid_name(text: &str) -> bool {
    text.len() <= 253
        && text.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
        })
}

/// A DNS record type that a request can ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum RecordType {
    A,
    Aaaa,
    Cname,
    Mx,
    Ns,
    Txt,
    Caa,
    Ptr,
}

/// A request to the lookup service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    /// Ask the authoritative servers of a name for its records.
    Resolve {
        /// The run that asks, or null outside a run.
        #[serde(deserialize_with = "Option::deserialize")]
        run: Option<String>,
        name: String,
        types: Vec<RecordType>,
    },
    /// Ask every authoritative server of a domain for its proof record.
    ProofDns {
        /// The run that asks, or null outside a run.
        #[serde(deserialize_with = "Option::deserialize")]
        run: Option<String>,
        /// A name short enough for the name of its proof record.
        domain: String,
        token: String,
    },
    /// The run ended: drop what the resolver keeps for it.
    EndRun { run: String },
}

/// The response to a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    /// `resolve` ran. It can still have failed: `rcode` and `error` say so.
    Resolved(Resolved),
    /// `proof_dns` ran. It is no verdict: [`crate::proof::proved`] judges it.
    Proof(DnsProof),
    /// `end_run` is done.
    Ended,
    /// The lookup service refused the request.
    Refused(Refused),
}

/// The values of the `resolve` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    pub name: String,
    pub rcode: Rcode,
    pub error: Option<ResolveError>,
    pub answers: Answers,
}

/// The outcome of a `resolve` over all its types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Rcode {
    /// Every type has an answer. An empty list means that the servers have no such record.
    Noerror,
    /// The name does not exist, or the end of its CNAME chain does not.
    Nxdomain,
    /// At least one type has no answer.
    Servfail,
}

/// Why a `resolve` has no answer, or not the whole one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ResolveError {
    /// No server replied in time.
    Timeout,
    /// A reply did not parse.
    Malformed,
    /// A limit of the resolver ended the work or cut a list.
    Limit,
}

/// The records of a `resolve`, by type. A type that was not asked is `None` here and has no key
/// in the message.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE", deny_unknown_fields, default)]
pub struct Answers {
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "addresses"
    )]
    pub a: Option<Vec<Ipv4Addr>>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "addresses"
    )]
    pub aaaa: Option<Vec<Ipv6Addr>>,
    /// The first link of the name's CNAME chain. `Some(None)` when the name has none.
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub cname: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub mx: Option<Vec<Mx>>,
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub ns: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub txt: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub caa: Option<Vec<Caa>>,
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub ptr: Option<Vec<String>>,
}

/// One MX record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mx {
    pub preference: u16,
    /// A DNS name, or `.` for a domain that takes no mail.
    pub exchange: String,
}

/// One CAA record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Caa {
    pub flags: u8,
    /// 1 to 15 ASCII letters and digits.
    pub tag: String,
    pub value: String,
}

/// The values of the `proof_dns` response: what each authoritative server of the domain says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsProof {
    pub domain: String,
    /// Set when the lists can be incomplete.
    pub error: Option<ProofError>,
    /// One entry for each address of each name server of the domain.
    pub servers: Vec<ServerAnswer>,
    /// The target of the proof record's CNAME, when a server answered with one.
    pub cname: Option<CnameProof>,
}

/// The name that the proof record is an alias of, and what its servers say.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CnameProof {
    pub name: String,
    pub servers: Vec<ServerAnswer>,
}

/// Why the server lists of a `proof_dns` can be incomplete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProofError {
    /// No server replied in time.
    Timeout,
    /// A reply did not parse.
    Malformed,
    /// A limit ended the search, or there are too many servers.
    Limit,
    /// Servers replied, and none gave a usable reply, or a zone named no servers of its own.
    Servfail,
}

/// What one address of a name server says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerAnswer {
    pub name: String,
    /// Null for a name without a known address, or with a failed address lookup.
    #[serde(deserialize_with = "address_or_null")]
    pub address: Option<IpAddr>,
    pub answer: Answer,
}

/// An answer to the question for the proof record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Answer {
    /// The record with the token.
    Token,
    /// An alias to the name in `cname`.
    Cname,
    /// TXT records without the token, or an alias to another name.
    Other,
    /// A reply without a TXT record that counts, or a failed lookup of the server's addresses.
    None,
    /// No reply, or a server name without an address.
    NoAnswer,
}

/// Why the lookup service did not run a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub error: Refusal,
    pub detail: Option<String>,
}

/// The kinds of a refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    BadRequest,
    Busy,
    Internal,
}

/// A line that is not a valid message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadMessage(String);

impl fmt::Display for BadMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BadMessage {}

impl From<serde_json::Error> for BadMessage {
    fn from(error: serde_json::Error) -> Self {
        BadMessage(error.to_string())
    }
}

pub(crate) fn bad<T>(problem: impl Into<String>) -> Result<T, BadMessage> {
    Err(BadMessage(problem.into()))
}

/// A key that is there: its value, also when that is null. A missing key takes the default.
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// An address in its canonical text form, or null.
pub(crate) fn address_or_null<'de, D>(deserializer: D) -> Result<Option<IpAddr>, D::Error>
where
    D: Deserializer<'de>,
{
    let word = Option::<String>::deserialize(deserializer)?;
    word.map(canonical).transpose()
}

pub(crate) fn canonical<T, E>(word: String) -> Result<T, E>
where
    T: FromStr + ToString,
    E: de::Error,
{
    word.parse::<T>()
        .ok()
        .filter(|address| address.to_string() == word)
        .ok_or_else(|| E::custom("an address is not in its canonical form"))
}

/// A list of addresses, each in its canonical text form.
fn addresses<'de, D, T>(deserializer: D) -> Result<Option<Vec<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: FromStr + ToString,
{
    let words = Vec::<String>::deserialize(deserializer)?;
    words
        .into_iter()
        .map(canonical)
        .collect::<Result<_, _>>()
        .map(Some)
}

impl Request {
    /// The request as one line, without a line feed.
    pub fn to_line(&self) -> Result<String, BadMessage> {
        Ok(serde_json::to_string(self)?)
    }

    fn check(&self) -> Result<(), BadMessage> {
        match self {
            Request::Resolve { run, name, types } => {
                if run.as_deref().is_some_and(|run| !valid_run_id(run)) {
                    return bad("`run` is not a run id");
                }
                if !valid_name(name) {
                    return bad("`name` is not a lower-case DNS name");
                }
                if types.is_empty() {
                    return bad("`types` is empty");
                }
                if types.iter().collect::<BTreeSet<_>>().len() != types.len() {
                    return bad("`types` names a type twice");
                }
            }
            Request::ProofDns { run, domain, token } => {
                if run.as_deref().is_some_and(|run| !valid_run_id(run)) {
                    return bad("`run` is not a run id");
                }
                if !valid_name(&record_name(domain)) {
                    return bad("`domain` is not a lower-case DNS name of at most 238 characters");
                }
                if !valid_token(token) {
                    return bad("`token` is not 64 lower-case hex digits");
                }
            }
            Request::EndRun { run } => {
                if !valid_run_id(run) {
                    return bad("`run` is not a run id");
                }
            }
        }
        Ok(())
    }
}

/// Parses a request line, on the side of the lookup service.
pub fn parse_request(line: &[u8]) -> Result<Request, BadMessage> {
    if line.len() > MAX_REQUEST {
        return bad("the request is over 64 KiB");
    }
    let request: Request = serde_json::from_slice(line)?;
    request.check()?;
    Ok(request)
}

/// The first look at a response: every other key waits for the type that `ok` leads to.
#[derive(Deserialize)]
struct Head {
    ok: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResolvedLine {
    ok: bool,
    name: String,
    rcode: Rcode,
    #[serde(deserialize_with = "Option::deserialize")]
    error: Option<ResolveError>,
    answers: Answers,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofLine {
    ok: bool,
    domain: String,
    #[serde(deserialize_with = "Option::deserialize")]
    error: Option<ProofError>,
    servers: Vec<ServerAnswer>,
    #[serde(deserialize_with = "Option::deserialize")]
    cname: Option<CnameProof>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EndedLine {
    ok: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RefusedLine {
    ok: bool,
    error: Refusal,
    #[serde(deserialize_with = "Option::deserialize")]
    detail: Option<String>,
}

impl Response {
    /// A refusal, its `detail` cut to the limit.
    pub fn refused(error: Refusal, detail: Option<&str>) -> Self {
        Response::Refused(Refused {
            error,
            detail: detail.map(|text| text.chars().take(MAX_DETAIL).collect()),
        })
    }

    /// The response as one line, without a line feed.
    pub fn to_line(&self) -> Result<String, BadMessage> {
        let line = match self {
            Response::Resolved(resolved) => {
                let resolved = resolved.clone();
                serde_json::to_string(&ResolvedLine {
                    ok: true,
                    name: resolved.name,
                    rcode: resolved.rcode,
                    error: resolved.error,
                    answers: resolved.answers,
                })
            }
            Response::Proof(proof) => {
                let proof = proof.clone();
                serde_json::to_string(&ProofLine {
                    ok: true,
                    domain: proof.domain,
                    error: proof.error,
                    servers: proof.servers,
                    cname: proof.cname,
                })
            }
            Response::Ended => serde_json::to_string(&EndedLine { ok: true }),
            Response::Refused(refused) => serde_json::to_string(&RefusedLine {
                ok: false,
                error: refused.error,
                detail: refused.detail.clone(),
            }),
        };
        Ok(line?)
    }
}

/// Parses a response line, on the side that sent `request`.
pub fn parse_response(request: &Request, line: &[u8]) -> Result<Response, BadMessage> {
    if line.len() > MAX_RESPONSE {
        return bad("the response is over 4 MiB");
    }
    let head: Head = serde_json::from_slice(line)?;
    if !head.ok {
        let RefusedLine { error, detail, .. } = serde_json::from_slice(line)?;
        if detail
            .as_ref()
            .is_some_and(|text| text.chars().count() > MAX_DETAIL)
        {
            return bad("`detail` is over 256 characters");
        }
        return Ok(Response::Refused(Refused { error, detail }));
    }
    match request {
        Request::EndRun { .. } => {
            let _: EndedLine = serde_json::from_slice(line)?;
            Ok(Response::Ended)
        }
        Request::Resolve { name, types, .. } => {
            let line: ResolvedLine = serde_json::from_slice(line)?;
            let resolved = Resolved {
                name: line.name,
                rcode: line.rcode,
                error: line.error,
                answers: line.answers,
            };
            resolved.check(name, types)?;
            Ok(Response::Resolved(resolved))
        }
        Request::ProofDns { domain, .. } => {
            let line: ProofLine = serde_json::from_slice(line)?;
            let proof = DnsProof {
                domain: line.domain,
                error: line.error,
                servers: line.servers,
                cname: line.cname,
            };
            proof.check(domain)?;
            Ok(Response::Proof(proof))
        }
    }
}

impl DnsProof {
    /// Whether these are values that a `proof_dns` of this domain can have.
    fn check(&self, domain: &str) -> Result<(), BadMessage> {
        if self.domain != domain {
            return bad("`domain` is not the domain that was asked");
        }
        let of_target = self.cname.as_ref().map_or(&[][..], |cname| &cname.servers);
        if self.servers.len() + of_target.len() > MAX_PROOF_SERVERS {
            return bad("the server lists hold over 32 entries");
        }
        if self
            .cname
            .as_ref()
            .is_some_and(|cname| !valid_name(&cname.name))
        {
            return bad("the name of `cname` is not a lower-case DNS name");
        }
        for list in [&self.servers, of_target] {
            let mut seen = BTreeSet::new();
            for entry in list {
                if !valid_name(&entry.name) {
                    return bad("a server name is not a lower-case DNS name");
                }
                if !seen.insert((&entry.name, entry.address)) {
                    return bad("a list names a server address twice");
                }
                if entry.address.is_none()
                    && !matches!(entry.answer, Answer::None | Answer::NoAnswer)
                {
                    return bad("a server without an address has an answer");
                }
            }
        }
        let is_link = |entry: &ServerAnswer| entry.answer == Answer::Cname;
        if of_target.iter().any(is_link) {
            return bad("a server of the CNAME target answers with a CNAME");
        }
        if self.servers.iter().any(is_link) != self.cname.is_some() {
            return bad("`cname` and the answers do not fit together");
        }
        Ok(())
    }
}

impl Resolved {
    /// Whether these are values that a `resolve` of this name and these types can have.
    fn check(&self, name: &str, types: &[RecordType]) -> Result<(), BadMessage> {
        if self.name != name {
            return bad("`name` is not the name that was asked");
        }
        self.answers.check_values()?;
        let asked: BTreeSet<RecordType> = types.iter().copied().collect();
        let keys = match self.rcode {
            Rcode::Servfail => BTreeSet::new(),
            Rcode::Noerror | Rcode::Nxdomain => asked,
        };
        if self.answers.keys() != keys {
            return bad("`answers` does not hold the keys of the asked types");
        }
        let lists = self.answers.list_lengths();
        let fits = match (self.rcode, self.error) {
            (Rcode::Servfail, _) | (Rcode::Noerror, None) => true,
            (Rcode::Noerror, Some(ResolveError::Limit)) => lists.contains(&MAX_ENTRIES),
            (Rcode::Nxdomain, None) => lists.iter().all(|&length| length == 0),
            (Rcode::Noerror | Rcode::Nxdomain, Some(_)) => false,
        };
        if !fits {
            return bad("`rcode`, `error` and `answers` do not fit together");
        }
        Ok(())
    }
}

impl Answers {
    /// An empty answer for each type: an empty list, or null for `CNAME`.
    pub(crate) fn empty(types: &[RecordType]) -> Self {
        let mut answers = Answers::default();
        for record_type in types {
            match record_type {
                RecordType::A => answers.a = Some(Vec::new()),
                RecordType::Aaaa => answers.aaaa = Some(Vec::new()),
                RecordType::Cname => answers.cname = Some(None),
                RecordType::Mx => answers.mx = Some(Vec::new()),
                RecordType::Ns => answers.ns = Some(Vec::new()),
                RecordType::Txt => answers.txt = Some(Vec::new()),
                RecordType::Caa => answers.caa = Some(Vec::new()),
                RecordType::Ptr => answers.ptr = Some(Vec::new()),
            }
        }
        answers
    }

    /// The types that have a key.
    fn keys(&self) -> BTreeSet<RecordType> {
        [
            (RecordType::A, self.a.is_some()),
            (RecordType::Aaaa, self.aaaa.is_some()),
            (RecordType::Cname, self.cname.is_some()),
            (RecordType::Mx, self.mx.is_some()),
            (RecordType::Ns, self.ns.is_some()),
            (RecordType::Txt, self.txt.is_some()),
            (RecordType::Caa, self.caa.is_some()),
            (RecordType::Ptr, self.ptr.is_some()),
        ]
        .into_iter()
        .filter_map(|(record_type, there)| there.then_some(record_type))
        .collect()
    }

    /// The length of each list. `CNAME` is no list.
    fn list_lengths(&self) -> [usize; 7] {
        fn length<T>(list: &Option<Vec<T>>) -> usize {
            list.as_ref().map_or(0, Vec::len)
        }
        [
            length(&self.a),
            length(&self.aaaa),
            length(&self.mx),
            length(&self.ns),
            length(&self.txt),
            length(&self.caa),
            length(&self.ptr),
        ]
    }

    fn check_values(&self) -> Result<(), BadMessage> {
        if self.list_lengths().iter().any(|&n| n > MAX_ENTRIES) {
            return bad("a list of `answers` holds over 64 entries");
        }
        let mut names = [&self.ns, &self.ptr].into_iter().flatten().flatten();
        let exchanges = self.mx.iter().flatten().map(|mx| &mx.exchange);
        if !names.all(|name| valid_name(name))
            || !self.cname.iter().flatten().all(|name| valid_name(name))
            || !exchanges
                .into_iter()
                .all(|name| name == "." || valid_name(name))
        {
            return bad("a name of `answers` is not a lower-case DNS name");
        }
        let caa = || self.caa.iter().flatten();
        if !caa().all(|caa| valid_caa_tag(&caa.tag)) {
            return bad("the tag of a CAA record is not 1 to 15 letters and digits");
        }
        let mut texts = self.txt.iter().flatten().chain(caa().map(|caa| &caa.value));
        if texts.any(|text| text.len() > MAX_TEXT) {
            return bad("a text value of `answers` is over 4 KiB");
        }
        Ok(())
    }
}

fn valid_caa_tag(tag: &str) -> bool {
    (1..=15).contains(&tag.len()) && tag.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

/// One record of an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Value {
    Address(IpAddr),
    Cname(String),
    Mx(Mx),
    Ns(String),
    Txt(String),
    Caa(Caa),
    Ptr(String),
}

impl Answers {
    /// Adds a value under its type. Returns false when the list of the type is full, and leaves
    /// the value out.
    pub(crate) fn add(&mut self, value: Value) -> bool {
        fn push<T>(list: &mut Option<Vec<T>>, value: T) -> bool {
            let list = list.get_or_insert_default();
            let room = list.len() < MAX_ENTRIES;
            if room {
                list.push(value);
            }
            room
        }
        match value {
            Value::Address(IpAddr::V4(address)) => push(&mut self.a, address),
            Value::Address(IpAddr::V6(address)) => push(&mut self.aaaa, address),
            Value::Cname(name) => {
                // The first link counts, as when a chain is followed.
                self.cname.get_or_insert_default().get_or_insert(name);
                true
            }
            Value::Mx(mx) => push(&mut self.mx, mx),
            Value::Ns(name) => push(&mut self.ns, name),
            Value::Txt(text) => push(&mut self.txt, text),
            Value::Caa(caa) => push(&mut self.caa, caa),
            Value::Ptr(name) => push(&mut self.ptr, name),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value as Json, json};

    const RUN: &str = "r0123456789abcdef";
    const ALL_TYPES: [RecordType; 8] = [
        RecordType::A,
        RecordType::Aaaa,
        RecordType::Cname,
        RecordType::Mx,
        RecordType::Ns,
        RecordType::Txt,
        RecordType::Caa,
        RecordType::Ptr,
    ];

    fn ask(types: &[RecordType]) -> Request {
        Request::Resolve {
            run: Some(RUN.into()),
            name: "example.org".into(),
            types: types.to_vec(),
        }
    }

    fn request(json: &Json) -> Result<Request, BadMessage> {
        parse_request(json.to_string().as_bytes())
    }

    fn response(types: &[RecordType], json: &Json) -> Result<Response, BadMessage> {
        parse_response(&ask(types), json.to_string().as_bytes())
    }

    /// The JSON of an answer to `types` with these answers.
    fn answered(answers: Json) -> Json {
        json!({"ok": true, "name": "example.org", "rcode": "noerror", "error": null, "answers": answers})
    }

    #[test]
    fn names() {
        let long_label = "a".repeat(63);
        let longest = format!("{long_label}.{long_label}.{long_label}.{}", "a".repeat(61));
        assert_eq!(longest.len(), 253);
        for name in [
            "org",
            "a.b",
            "_dmarc.example.org",
            "xn--a.b-c",
            "1.2",
            &longest,
        ] {
            assert!(valid_name(name), "{name}");
        }
        let long_label = "a".repeat(64);
        let too_long = format!("{longest}a");
        for name in [
            "",
            ".",
            "a.",
            ".a",
            "a..b",
            "A.b",
            "-a.b",
            "a-.b",
            "a b",
            "a/b",
            "é.org",
            &long_label,
            &too_long,
        ] {
            assert!(!valid_name(name), "{name}");
        }
    }

    #[test]
    fn requests_round_trip() {
        let requests = [
            ask(&ALL_TYPES),
            Request::Resolve {
                run: None,
                name: "example.org".into(),
                types: vec![RecordType::Txt],
            },
            Request::EndRun { run: RUN.into() },
        ];
        for request in requests {
            let line = request.to_line().expect("line");
            assert_eq!(parse_request(line.as_bytes()), Ok(request));
        }
        assert_eq!(
            ask(&[RecordType::Aaaa]).to_line().expect("line"),
            r#"{"op":"resolve","run":"r0123456789abcdef","name":"example.org","types":["AAAA"]}"#
        );
    }

    const TOKEN: &str = "abababababababababababababababababababababababababababababababab";

    fn ask_proof() -> Request {
        Request::ProofDns {
            run: None,
            domain: "example.org".into(),
            token: TOKEN.into(),
        }
    }

    #[test]
    fn a_proof_request_round_trips() {
        let request = ask_proof();
        let line = request.to_line().expect("line");
        let expected =
            format!(r#"{{"op":"proof_dns","run":null,"domain":"example.org","token":"{TOKEN}"}}"#);
        assert_eq!(line, expected);
        assert_eq!(parse_request(line.as_bytes()), Ok(request));
    }

    #[test]
    fn refused_proof_requests() {
        // The name of the record has 15 characters more than the domain.
        let of_length = |last: usize| {
            let label = "a".repeat(63);
            [&label, &label, &label, &"a".repeat(last)]
                .map(String::as_str)
                .join(".")
        };
        let good = json!({"op": "proof_dns", "run": RUN, "domain": of_length(46), "token": TOKEN});
        assert_eq!(of_length(46).len(), 238);
        assert!(request(&good).is_ok());
        for (key, value) in [
            ("run", json!("r1")),
            ("domain", json!(of_length(47))),
            ("domain", json!("Example.org")),
            ("domain", json!("example.org.")),
            ("domain", json!("")),
            ("domain", json!(null)),
            ("token", json!(TOKEN.to_uppercase())),
            ("token", json!(TOKEN[1..])),
            ("token", json!(format!("{TOKEN}a"))),
            ("extra", json!(1)),
        ] {
            let mut json = good.clone();
            json[key] = value;
            assert!(request(&json).is_err(), "{json}");
        }
        for key in ["op", "run", "domain", "token"] {
            let mut json = good.clone();
            json.as_object_mut().expect("object").remove(key);
            assert!(request(&json).is_err(), "{json}");
        }
    }

    #[test]
    fn proof_responses_round_trip() {
        let entry = |name: &str, address: Option<&str>, answer| ServerAnswer {
            name: name.into(),
            address: address.map(|text| text.parse().expect("address")),
            answer,
        };
        let empty = DnsProof {
            domain: "example.org".into(),
            error: Some(ProofError::Servfail),
            servers: Vec::new(),
            cname: None,
        };
        let full = DnsProof {
            error: None,
            servers: vec![
                entry("ns1.example.org", Some("192.0.2.53"), Answer::Cname),
                entry("ns1.example.org", Some("2001:db8::53"), Answer::NoAnswer),
                entry("ns1.example.org", None, Answer::None),
                entry("ns2.example.org", None, Answer::NoAnswer),
                entry("ns3.example.org", Some("192.0.2.54"), Answer::Other),
            ],
            cname: Some(CnameProof {
                name: "t.example.net".into(),
                servers: vec![entry("ns1.example.org", Some("192.0.2.53"), Answer::Token)],
            }),
            ..empty.clone()
        };
        for (proof, expected) in [
            (
                empty,
                r#"{"ok":true,"domain":"example.org","error":"servfail","servers":[],"cname":null}"#,
            ),
            (
                full,
                concat!(
                    r#"{"ok":true,"domain":"example.org","error":null,"servers":["#,
                    r#"{"name":"ns1.example.org","address":"192.0.2.53","answer":"cname"},"#,
                    r#"{"name":"ns1.example.org","address":"2001:db8::53","answer":"no_answer"},"#,
                    r#"{"name":"ns1.example.org","address":null,"answer":"none"},"#,
                    r#"{"name":"ns2.example.org","address":null,"answer":"no_answer"},"#,
                    r#"{"name":"ns3.example.org","address":"192.0.2.54","answer":"other"}],"#,
                    r#""cname":{"name":"t.example.net","servers":["#,
                    r#"{"name":"ns1.example.org","address":"192.0.2.53","answer":"token"}]}}"#,
                ),
            ),
        ] {
            let response = Response::Proof(proof);
            let line = response.to_line().expect("line");
            assert_eq!(line, expected);
            assert_eq!(parse_response(&ask_proof(), line.as_bytes()), Ok(response));
        }
    }

    #[test]
    fn refused_proof_responses() {
        let parse = |json: &Json| parse_response(&ask_proof(), json.to_string().as_bytes());
        let entry = |n: usize, answer: &str| json!({"name": "ns.example.org", "address": format!("192.0.2.{n}"), "answer": answer});
        let list = |from: usize, to: usize, answer: &str| -> Json {
            (from..to).map(|n| entry(n, answer)).collect()
        };
        let good = json!({
            "ok": true, "domain": "example.org", "error": null,
            "servers": list(0, 20, "cname"),
            "cname": {"name": "t.example.net", "servers": list(0, 12, "token")},
        });
        assert!(parse(&good).is_ok());
        let null = |answer: &str| json!({"name": "a", "address": null, "answer": answer});
        for (path, value) in [
            ("/domain", json!("example.net")),
            ("/error", json!("other")),
            ("/servers", json!(null)),
            ("/servers", list(0, 21, "cname")),
            ("/servers", json!([])),
            ("/servers", list(0, 20, "token")),
            ("/servers/1", entry(0, "none")),
            ("/servers/1", null("token")),
            ("/servers/1", null("cname")),
            ("/servers/1", null("other")),
            ("/servers/1/name", json!("NS.example.org")),
            ("/servers/1/name", json!(".")),
            ("/servers/1/address", json!("192.0.2.01")),
            ("/servers/1/address", json!("2001:DB8::1")),
            ("/servers/1/address", json!("ns.example.org")),
            ("/servers/1/answer", json!("proved")),
            ("/servers/1", json!({"name": "a", "answer": "none"})),
            (
                "/servers/1",
                json!({"name": "a", "address": null, "answer": "none", "x": 1}),
            ),
            ("/cname", json!(null)),
            ("/cname/name", json!("T.example.net")),
            ("/cname/servers", list(0, 13, "token")),
            ("/cname/servers/1", entry(0, "token")),
            ("/cname/servers/1", entry(1, "cname")),
            ("/cname", json!({"name": "t.example.net"})),
            (
                "/cname",
                json!({"name": "t.example.net", "servers": [], "x": 1}),
            ),
        ] {
            let mut json = good.clone();
            *json.pointer_mut(path).expect("a value") = value;
            assert!(parse(&json).is_err(), "{path} {json}");
        }
        // One null entry of a name is fine, two are not.
        let mut json = good.clone();
        json["servers"][1] = null("none");
        assert!(parse(&json).is_ok());
        json["servers"][2] = null("no_answer");
        assert!(parse(&json).is_err());

        for key in ["ok", "domain", "error", "servers", "cname"] {
            let mut json = good.clone();
            json.as_object_mut().expect("object").remove(key);
            assert!(parse(&json).is_err(), "{json}");
        }
        let mut json = good.clone();
        json["extra"] = json!(1);
        assert!(parse(&json).is_err());
    }

    #[test]
    fn refused_requests() {
        let good = json!({"op": "resolve", "run": null, "name": "example.org", "types": ["A"]});
        assert!(request(&good).is_ok());
        for (key, value) in [
            ("op", json!("ct")),
            ("run", json!("r1")),
            ("run", json!(1)),
            ("name", json!("Example.org")),
            ("name", json!("example.org.")),
            ("types", json!([])),
            ("types", json!(["A", "A"])),
            ("types", json!(["SOA"])),
            ("types", json!(["a"])),
            ("extra", json!(1)),
        ] {
            let mut json = good.clone();
            json[key] = value;
            assert!(request(&json).is_err(), "{json}");
        }
        for key in ["op", "run", "name", "types"] {
            let mut json = good.clone();
            json.as_object_mut().expect("object").remove(key);
            assert!(request(&json).is_err(), "{json}");
        }
        for json in [
            json!({"op": "end_run"}),
            json!({"op": "end_run", "run": null}),
            json!({"op": "end_run", "run": "r1"}),
            json!({"op": "end_run", "run": RUN, "name": "example.org"}),
        ] {
            assert!(request(&json).is_err(), "{json}");
        }
        for line in [
            "",
            "null",
            "{",
            r#"{"op":"end_run","op":"end_run","run":"r0123456789abcdef"}"#,
        ] {
            assert!(parse_request(line.as_bytes()).is_err(), "{line}");
        }
    }

    #[test]
    fn a_request_line_has_a_limit() {
        let mut line = ask(&[RecordType::A]).to_line().expect("line").into_bytes();
        line.resize(MAX_REQUEST, b' ');
        assert!(parse_request(&line).is_ok());
        line.push(b' ');
        assert!(parse_request(&line).is_err());
    }

    /// Answers with every type.
    fn full_answers() -> Answers {
        Answers {
            a: Some(vec![Ipv4Addr::new(192, 0, 2, 1)]),
            aaaa: Some(vec!["2001:db8::1".parse().expect("address")]),
            cname: Some(Some("www.example.net".into())),
            mx: Some(vec![Mx {
                preference: 0,
                exchange: ".".into(),
            }]),
            ns: Some(vec!["ns.example.net".into()]),
            txt: Some(vec!["v=spf1 -all".into()]),
            caa: Some(vec![Caa {
                flags: 128,
                tag: "issue".into(),
                value: ";".into(),
            }]),
            ptr: Some(vec!["host.example.net".into()]),
        }
    }

    #[test]
    fn responses_round_trip() {
        let resolved = |rcode, error, answers| {
            Response::Resolved(Resolved {
                name: "example.org".into(),
                rcode,
                error,
                answers,
            })
        };
        let mut chain = Answers::empty(&ALL_TYPES);
        chain.cname = Some(Some("www.example.net".into()));
        let mut full_list = Answers::empty(&ALL_TYPES);
        full_list.txt = Some(vec!["é".repeat(MAX_TEXT / 2); MAX_ENTRIES]);
        let none = Answers::default;
        for response in [
            resolved(Rcode::Noerror, None, full_answers()),
            resolved(Rcode::Noerror, None, Answers::empty(&ALL_TYPES)),
            resolved(Rcode::Noerror, None, full_list.clone()),
            resolved(Rcode::Noerror, Some(ResolveError::Limit), full_list),
            resolved(Rcode::Nxdomain, None, Answers::empty(&ALL_TYPES)),
            resolved(Rcode::Nxdomain, None, chain),
            resolved(Rcode::Servfail, None, none()),
            resolved(Rcode::Servfail, Some(ResolveError::Timeout), none()),
            resolved(Rcode::Servfail, Some(ResolveError::Malformed), none()),
            resolved(Rcode::Servfail, Some(ResolveError::Limit), none()),
            Response::refused(Refusal::BadRequest, Some("why")),
            Response::refused(Refusal::Busy, None),
            Response::refused(Refusal::Internal, None),
        ] {
            let line = response.to_line().expect("line");
            assert_eq!(
                parse_response(&ask(&ALL_TYPES), line.as_bytes()),
                Ok(response)
            );
        }
        let end = Request::EndRun { run: RUN.into() };
        let line = Response::Ended.to_line().expect("line");
        assert_eq!(line, r#"{"ok":true}"#);
        assert_eq!(parse_response(&end, line.as_bytes()), Ok(Response::Ended));
        assert!(parse_response(&end, br#"{"ok":true,"name":"example.org"}"#).is_err());
        assert!(parse_response(&ask(&ALL_TYPES), line.as_bytes()).is_err());
    }

    #[test]
    fn the_keys_are_the_asked_types() {
        let answers = Answers::empty(&[RecordType::A, RecordType::Cname]);
        let line = Response::Resolved(Resolved {
            name: "example.org".into(),
            rcode: Rcode::Noerror,
            error: None,
            answers,
        });
        assert_eq!(
            line.to_line().expect("line"),
            r#"{"ok":true,"name":"example.org","rcode":"noerror","error":null,"answers":{"A":[],"CNAME":null}}"#
        );
        let good = answered(json!({"A": [], "CNAME": null}));
        assert!(response(&[RecordType::Cname, RecordType::A], &good).is_ok());
        assert!(response(&[RecordType::A], &good).is_err());
        assert!(response(&[RecordType::A, RecordType::Aaaa], &good).is_err());
        assert!(response(&[RecordType::A], &answered(json!({}))).is_err());
    }

    #[test]
    fn refused_response_values() {
        let long = "a".repeat(MAX_TEXT + 1);
        let many = vec!["192.0.2.1"; MAX_ENTRIES + 1];
        for (record_type, value) in [
            (RecordType::A, json!(null)),
            (RecordType::A, json!(["192.0.2.01"])),
            (RecordType::A, json!(["2001:db8::1"])),
            (RecordType::A, json!(many)),
            (RecordType::Aaaa, json!(["2001:DB8::1"])),
            (RecordType::Aaaa, json!(["2001:db8:0::1"])),
            (RecordType::Cname, json!("Example.org")),
            (RecordType::Cname, json!([])),
            (RecordType::Mx, json!([{"preference": 1, "exchange": ""}])),
            (
                RecordType::Mx,
                json!([{"preference": 65536, "exchange": "."}]),
            ),
            (
                RecordType::Mx,
                json!([{"preference": 1, "exchange": ".", "x": 1}]),
            ),
            (RecordType::Ns, json!(["."])),
            (RecordType::Ns, json!(["0/25.example.org"])),
            (RecordType::Txt, json!([long])),
            (
                RecordType::Caa,
                json!([{"flags": 256, "tag": "issue", "value": ""}]),
            ),
            (
                RecordType::Caa,
                json!([{"flags": 0, "tag": "", "value": ""}]),
            ),
            (
                RecordType::Caa,
                json!([{"flags": 0, "tag": "a-b", "value": ""}]),
            ),
            (
                RecordType::Caa,
                json!([{"flags": 0, "tag": "issue", "value": long}]),
            ),
            (RecordType::Caa, json!([{"flags": 0, "tag": "issue"}])),
            (RecordType::Ptr, json!(["host.example.org."])),
        ] {
            let key = serde_json::to_value(record_type).expect("key");
            let json = answered(json!({ key.as_str().expect("text"): value }));
            assert!(response(&[record_type], &json).is_err(), "{key} {value}");
        }
    }

    #[test]
    fn refused_response_pairs_and_keys() {
        let full = vec!["192.0.2.1"; MAX_ENTRIES];
        for (rcode, error, answers) in [
            ("noerror", json!("timeout"), json!({"A": []})),
            ("noerror", json!("malformed"), json!({"A": []})),
            // A cut list is a full one.
            ("noerror", json!("limit"), json!({"A": ["192.0.2.1"]})),
            ("nxdomain", json!("limit"), json!({"A": full})),
            ("nxdomain", json!("timeout"), json!({"A": []})),
            ("nxdomain", json!(null), json!({"A": ["192.0.2.1"]})),
            ("servfail", json!(null), json!({"A": []})),
            ("refused", json!(null), json!({})),
            ("noerror", json!("other"), json!({"A": []})),
            ("noerror", json!(null), json!({"A": [], "SOA": []})),
        ] {
            let json = json!({"ok": true, "name": "example.org", "rcode": rcode, "error": error, "answers": answers});
            assert!(response(&[RecordType::A], &json).is_err(), "{json}");
        }
        let good = answered(json!({"A": []}));
        assert!(response(&[RecordType::A], &good).is_ok());
        for (key, value) in [
            ("name", json!("example.net")),
            ("ok", json!("true")),
            ("extra", json!(1)),
        ] {
            let mut json = good.clone();
            json[key] = value;
            assert!(response(&[RecordType::A], &json).is_err(), "{json}");
        }
        for key in ["ok", "name", "rcode", "error", "answers"] {
            let mut json = good.clone();
            json.as_object_mut().expect("object").remove(key);
            assert!(response(&[RecordType::A], &json).is_err(), "{json}");
        }
    }

    #[test]
    fn refusals_have_a_closed_form() {
        let long = "é".repeat(MAX_DETAIL + 1);
        let Response::Refused(refused) = Response::refused(Refusal::Busy, Some(&long)) else {
            panic!("not a refusal");
        };
        assert_eq!(refused.detail.expect("detail").chars().count(), MAX_DETAIL);
        let good = json!({"ok": false, "error": "bad_request", "detail": null});
        assert!(response(&[RecordType::A], &good).is_ok());
        for json in [
            json!({"ok": false, "error": "bad_request"}),
            json!({"ok": false, "error": "other", "detail": null}),
            json!({"ok": false, "error": "busy", "detail": long}),
            json!({"ok": false, "error": "busy", "detail": null, "extra": 1}),
        ] {
            assert!(response(&[RecordType::A], &json).is_err(), "{json}");
        }
    }

    #[test]
    fn a_response_line_has_a_limit_that_the_largest_response_fits() {
        // The worst text is a control character, which JSON writes with six bytes.
        let text = "\u{1}".repeat(MAX_TEXT);
        let name = [
            "a".repeat(63),
            "a".repeat(63),
            "a".repeat(63),
            "a".repeat(61),
        ]
        .join(".");
        let mut answers = full_answers();
        answers.txt = Some(vec![text.clone(); MAX_ENTRIES]);
        answers.caa = Some(vec![
            Caa {
                flags: 255,
                tag: "a".repeat(15),
                value: text
            };
            MAX_ENTRIES
        ]);
        answers.ns = Some(vec![name.clone(); MAX_ENTRIES]);
        answers.ptr = Some(vec![name.clone(); MAX_ENTRIES]);
        answers.mx = Some(vec![
            Mx {
                preference: 65535,
                exchange: name
            };
            MAX_ENTRIES
        ]);
        let response = Response::Resolved(Resolved {
            name: "example.org".into(),
            rcode: Rcode::Noerror,
            error: None,
            answers,
        });
        let mut line = response.to_line().expect("line").into_bytes();
        assert_eq!(parse_response(&ask(&ALL_TYPES), &line), Ok(response));
        line.resize(MAX_RESPONSE, b' ');
        assert!(parse_response(&ask(&ALL_TYPES), &line).is_ok());
        line.push(b' ');
        assert!(parse_response(&ask(&ALL_TYPES), &line).is_err());
    }
}
