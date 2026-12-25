//! The rules for the mail and DNS settings of a domain: the value of each passive observation, from
//! DNS answers that are already parsed.
//!
//! docs/designs/domain_assessment.md, "Outside checks", gives the values and the rules. The functions
//! are pure: the caller sends the queries and hands over each [`Reply`]. [`spf_names_needed`] names
//! the SPF records that are still missing.
//!
//! An answer that failed gives [`Judged::Failed`], never a value. That holds for each reply that an
//! observation reads, also when another reply already shows a weakness.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};

use base64ct::{Base64Unpadded, Encoding};
use spki::der::asn1::UintRef;
use spki::der::{self, Decode, Reader, SliceReader};
use spki::{ObjectIdentifier, SubjectPublicKeyInfoRef};

use crate::decision::hides_or_moves_text;
use crate::lookup::{MAX_ENTRIES, MAX_TEXT, Rcode, ResolveError, Resolved, valid_name};
use crate::reasons::Reason;

/// The most DNS lookups of an SPF check (RFC 7208, section 4.6.4). It also bounds the links of a
/// chain of `redirect=`.
const MAX_LOOKUPS: usize = 10;

/// The least length in bytes of a text that the resolver can have cut. It cuts at [`MAX_TEXT`]
/// between two characters, and a character has at most 4 bytes.
const MAYBE_CUT: usize = MAX_TEXT - 3;

/// The most bytes of all evidence entries of one outcome.
const MAX_EVIDENCE: usize = 4 * 1024;

/// The least size in bits of an RSA key that is not weak.
const STRONG_RSA: usize = 2048;

/// The algorithm `rsaEncryption` of a public key.
const RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");

/// The answer to one `resolve`, or why the request gave no response, such as
/// [`Reason::LookupUnavailable`].
pub type Reply = Result<Resolved, Reason>;

/// What the rules say about one observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub result: Judged,
    /// What the result was read from. All entries together have at most 4 KiB, and no character that
    /// controls a terminal, hides or moves text.
    pub evidence: Vec<String>,
}

/// The result of one observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Judged {
    /// A value of the observation.
    Value(&'static str),
    /// There was nothing to judge.
    NotChecked(Reason),
    /// A DNS answer that the observation reads failed.
    Failed(Reason),
}

impl Outcome {
    fn new(result: Judged, entries: impl IntoIterator<Item = String>) -> Self {
        let mut room = MAX_EVIDENCE;
        let evidence = entries
            .into_iter()
            .map(|entry| printable(&entry))
            .filter(|entry| match room.checked_sub(entry.len()) {
                Some(rest) => {
                    room = rest;
                    true
                }
                None => false,
            })
            .collect();
        Outcome { result, evidence }
    }
}

/// The text with U+FFFD for each control character and each character that hides or moves text.
fn printable(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() || hides_or_moves_text(c) {
                char::REPLACEMENT_CHARACTER
            } else {
                c
            }
        })
        .collect()
}

// Replies.

/// The answer of a reply that did not fail.
pub fn answered(reply: &Reply) -> Result<&Resolved, Reason> {
    let resolved = reply.as_ref().map_err(|reason| *reason)?;
    match (resolved.rcode, resolved.error) {
        (Rcode::Noerror | Rcode::Nxdomain, None) | (Rcode::Noerror, Some(ResolveError::Limit)) => {
            Ok(resolved)
        }
        (_, Some(ResolveError::Timeout)) => Err(Reason::Timeout),
        (_, Some(ResolveError::Malformed)) => Err(Reason::Malformed),
        (_, Some(ResolveError::Limit)) => Err(Reason::Limit),
        (_, Some(ResolveError::Disagree)) => Err(Reason::ServersDisagree),
        (Rcode::Servfail, None) => Err(Reason::Servfail),
    }
}

/// The TXT records of a reply that `counts` selects. A list or a selected record that can be cut is
/// [`Reason::Limit`], because the part that is missing can change the result.
fn texts(reply: &Reply, counts: impl Fn(&str) -> bool) -> Result<Vec<&str>, Reason> {
    let resolved = answered(reply)?;
    let list = resolved.answers.txt.as_ref().ok_or(Reason::NoAnswer)?;
    if resolved.error == Some(ResolveError::Limit) && list.len() >= MAX_ENTRIES {
        return Err(Reason::Limit);
    }
    let selected: Vec<&str> = list
        .iter()
        .map(String::as_str)
        .filter(|text| counts(text))
        .collect();
    if selected.iter().any(|text| text.len() >= MAYBE_CUT) {
        return Err(Reason::Limit);
    }
    Ok(selected)
}

/// The value for the number of records of a kind that must be there once.
fn how_many(records: &[&str]) -> &'static str {
    match records.len() {
        0 => "missing",
        1 => "one",
        _ => "multiple",
    }
}

/// The evidence entry of a record.
fn entry(name: &str, record: &str) -> String {
    format!("{name}: {record}")
}

/// The evidence entries of the records of one reply.
fn entries(reply: &Reply, records: &[&str]) -> Vec<String> {
    let name = reply.as_ref().map_or("", |resolved| &resolved.name);
    records.iter().map(|record| entry(name, record)).collect()
}

// Tag lists: DMARC and DKIM.

fn trim(text: &str) -> &str {
    text.trim_matches([' ', '\t', '\r', '\n'])
}

/// The tags of a list `name=value; name=value`, in its order. A part without a name or without `=`
/// is left out.
fn tags(text: &str) -> Vec<(&str, &str)> {
    text.split(';')
        .filter_map(|part| part.split_once('='))
        .map(|(name, value)| (trim(name), trim(value)))
        .filter(|(name, _)| !name.is_empty())
        .collect()
}

fn tag<'a>(tags: &[(&str, &'a str)], name: &str) -> Option<&'a str> {
    tags.iter().find(|tag| tag.0 == name).map(|tag| tag.1)
}

/// Whether a tag occurs twice, which makes the whole list invalid (RFC 6376, section 3.2).
fn repeats_a_tag(tags: &[(&str, &str)]) -> bool {
    let mut seen = BTreeSet::new();
    !tags.iter().all(|(name, _)| seen.insert(name))
}

// SPF.

/// A name that an `include:` or a `redirect=` gives.
enum Target<'a> {
    /// A name that the caller can ask for.
    Name(String),
    /// The term of a name that depends on the message, or that is no DNS name.
    Open(&'a str),
}

impl<'a> Target<'a> {
    /// Reads the name in a term of the record of `owner`. A plain `%{d}` stands for that owner. Any
    /// other `%` stays, and no valid name has one.
    fn new(owner: &str, word: &'a str, name: &str) -> Self {
        let lower = name.to_ascii_lowercase().replace("%{d}", owner);
        let name = lower.strip_suffix('.').unwrap_or(&lower);
        if valid_name(name) {
            Target::Name(name.to_owned())
        } else {
            Target::Open(word)
        }
    }
}

/// What the rules need from one SPF record.
#[derive(Default)]
struct Spf<'a> {
    /// A term is out of its form, so receivers answer `permerror` and apply no end.
    broken: bool,
    /// The value of the first `all`.
    all: Option<&'static str>,
    /// The terms that cost a lookup.
    lookups: usize,
    /// The names of `include:`, up to the first `all`, each with whether its term lets the servers
    /// pass that it matches.
    includes: Vec<(bool, Target<'a>)>,
    /// The first `all`, or a network before it, lets every IPv4 or every IPv6 server pass.
    open: bool,
    /// The names of `redirect=`. More than one is a syntax error.
    redirects: Vec<Target<'a>>,
}

fn is_spf(text: &str) -> bool {
    let version = "v=spf1";
    text.get(..version.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(version))
        && matches!(text.as_bytes().get(version.len()), None | Some(b' '))
}

/// Reads a record of `owner` that [`is_spf`] accepts. It goes on after a syntax error.
fn parse_spf<'a>(owner: &str, text: &'a str) -> Spf<'a> {
    let mut spf = Spf::default();
    let mut explanations = 0;
    for word in text.split(' ').filter(|word| !word.is_empty()).skip(1) {
        // The grammar of a term has printable ASCII only.
        spf.broken |= !word.bytes().all(|byte| byte.is_ascii_graphic());
        if let Some((name, value)) = modifier(word) {
            match name.to_ascii_lowercase().as_str() {
                "redirect" => {
                    spf.broken |= !valid_domain_spec(value);
                    spf.redirects.push(Target::new(owner, word, value));
                }
                "exp" => {
                    spf.broken |= !valid_domain_spec(value);
                    explanations += 1;
                }
                // Receivers ignore the modifier, but its macros are part of the grammar.
                _ => spf.broken |= after_macros(value).is_none(),
            }
            continue;
        }
        let (value, term) = match word.as_bytes().first() {
            Some(b'-') => ("fail", word.get(1..)),
            Some(b'~') => ("softfail", word.get(1..)),
            Some(b'?') => ("neutral", word.get(1..)),
            Some(b'+') => ("pass", word.get(1..)),
            _ => ("pass", Some(word)),
        };
        let term = term.unwrap_or_default();
        let (name, rest) = term.split_at(term.find([':', '/']).unwrap_or(term.len()));
        let name = name.to_ascii_lowercase();
        let argument = rest.strip_prefix(':');
        let fits = match name.as_str() {
            "all" => rest.is_empty(),
            "include" | "exists" => argument.is_some_and(valid_domain_spec),
            "ptr" => rest.is_empty() || argument.is_some_and(valid_domain_spec),
            "a" | "mx" => valid_host_term(rest),
            "ip4" => argument.is_some_and(|a| valid_network::<Ipv4Addr>(a, 32)),
            "ip6" => argument.is_some_and(|a| valid_network::<Ipv6Addr>(a, 128)),
            _ => false,
        };
        spf.broken |= !fits;
        // Receivers ignore every mechanism after `all`.
        if spf.all.is_some() {
            continue;
        }
        let passes = value == "pass";
        match name.as_str() {
            "all" if fits => {
                spf.all = Some(value);
                spf.open |= passes;
            }
            "ip4" | "ip6" => spf.open |= passes && fits && rest.ends_with("/0"),
            "include" => {
                spf.lookups += 1;
                let target = Target::new(owner, word, argument.unwrap_or_default());
                spf.includes.push((passes, target));
            }
            "a" | "mx" | "ptr" | "exists" => spf.lookups += 1,
            _ => {}
        }
    }
    spf.broken |= spf.redirects.len() > 1 || explanations > 1;
    if spf.all.is_some() {
        // Receivers ignore `redirect=` beside `all`.
        spf.redirects.clear();
    }
    spf.lookups += spf.redirects.len();
    spf
}

/// The name and the value of a term `name=value`.
fn modifier(word: &str) -> Option<(&str, &str)> {
    let (name, value) = word.split_once('=')?;
    let valid = name.starts_with(|c: char| c.is_ascii_alphabetic())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
    valid.then_some((name, value))
}

/// Whether the text after `a` or `mx` is an optional name with optional prefix lengths, such as
/// `:mail.example/24//64`.
fn valid_host_term(rest: &str) -> bool {
    // A name can hold a `/`, but it never ends in one with a number. So the lengths are read from
    // the end, and a bad one stays in the name and makes it invalid.
    let rest = without_prefix(rest, "//", 128);
    let rest = without_prefix(rest, "/", 32);
    rest.is_empty() || rest.strip_prefix(':').is_some_and(valid_domain_spec)
}

/// The text without a valid prefix length at its end.
fn without_prefix<'a>(text: &'a str, separator: &str, longest: u8) -> &'a str {
    match text.rsplit_once(separator) {
        Some((before, length)) if valid_prefix(length, longest) => before,
        _ => text,
    }
}

/// Whether the text is a `domain-spec` (RFC 7208, section 7.1): it ends in a macro, or in a dot and
/// a top label that is no number. One more dot can follow the label.
///
/// The RFC leaves open what receivers do with a name that has an empty or a too long label, and some
/// answer `permerror`. So such a name is not valid here, unless a macro makes its length unknown.
fn valid_domain_spec(text: &str) -> bool {
    let Some(tail) = after_macros(text) else {
        return false;
    };
    if tail.is_empty() {
        return !text.is_empty();
    }
    let name = tail.strip_suffix('.').unwrap_or(tail);
    let ends_well = name
        .rsplit_once('.')
        .is_some_and(|(_, label)| valid_top_label(label));
    let fixed = tail.len() == text.len();
    let fits = name.len() <= 253 && name.split('.').all(|label| (1..=63).contains(&label.len()));
    ends_well && (!fixed || fits)
}

/// Whether the text has only letters, digits and inner hyphens, and is no number.
fn valid_top_label(label: &str) -> bool {
    label
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        && label.bytes().any(|byte| !byte.is_ascii_digit())
        && !label.starts_with('-')
        && !label.ends_with('-')
}

/// The text after its last macro, which is the whole text when it has none. `None` when a `%` starts
/// no valid macro.
fn after_macros(text: &str) -> Option<&str> {
    let mut tail = text;
    while let Some((_, from)) = tail.split_once('%') {
        tail = match from.strip_prefix('{') {
            Some(inside) => {
                let (body, after) = inside.split_once('}')?;
                valid_macro(body).then_some(after)?
            }
            None => from.strip_prefix(['%', '_', '-'])?,
        };
    }
    Some(tail)
}

/// Whether the text between `%{` and `}` is a letter, an optional number that is not 0, an optional
/// `r` and delimiters. The letters `c`, `r` and `t` are only for the text of an explanation (RFC
/// 7208, section 7.2).
fn valid_macro(body: &str) -> bool {
    let Some(rest) = body.strip_prefix(|c: char| "slodiphv".contains(c.to_ascii_lowercase()))
    else {
        return false;
    };
    let delimiters = rest.trim_start_matches(|c: char| c.is_ascii_digit());
    let digits = rest.strip_suffix(delimiters).unwrap_or_default();
    let delimiters = delimiters.strip_prefix(['r', 'R']).unwrap_or(delimiters);
    (digits.is_empty() || digits.bytes().any(|digit| digit != b'0'))
        && delimiters
            .bytes()
            .all(|byte| matches!(byte, b'.' | b'-' | b'+' | b',' | b'/' | b'_' | b'='))
}

/// Whether the text is an address with an optional prefix length.
fn valid_network<T: std::str::FromStr>(text: &str, longest: u8) -> bool {
    let (address, length) = match text.split_once('/') {
        Some((address, length)) => (address, Some(length)),
        None => (text, None),
    };
    address.parse::<T>().is_ok() && length.is_none_or(|n| valid_prefix(n, longest))
}

fn valid_prefix(text: &str, longest: u8) -> bool {
    text.bytes().all(|byte| byte.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'))
        && text.parse::<u8>().is_ok_and(|length| length <= longest)
}

/// The SPF records of a name.
fn spf_records<'a>(
    name: &str,
    replies: &'a BTreeMap<String, Reply>,
) -> Result<Vec<&'a str>, Reason> {
    texts(replies.get(name).ok_or(Reason::NoAnswer)?, is_spf)
}

/// What was read on the way through SPF records.
#[derive(Default)]
struct Trail {
    /// The first reply that failed.
    failed: Option<Reason>,
    /// The names without a reply.
    missing: Vec<String>,
    /// The evidence entries, in the order of reading.
    evidence: Vec<String>,
}

impl Trail {
    /// Notes a term of the record of `owner` whose name nobody can ask for.
    fn skip(&mut self, owner: &str, word: &str) {
        self.evidence
            .push(entry(owner, &format!("{word} was not followed")));
    }

    /// The SPF records of a name, or `None` when its reply failed or is missing.
    fn read<'a>(
        &mut self,
        name: &str,
        replies: &'a BTreeMap<String, Reply>,
    ) -> Option<Vec<&'a str>> {
        match spf_records(name, replies) {
            Ok(records) => {
                let found = records.iter().map(|record| entry(name, record));
                self.evidence.extend(found);
                Some(records)
            }
            Err(reason) => {
                self.failed.get_or_insert(reason);
                if !replies.contains_key(name) {
                    self.missing.push(name.to_owned());
                }
                None
            }
        }
    }
}

/// A record on the way through the includes and redirects.
struct Step<'a> {
    /// The names from the domain to the owner of the record.
    path: Vec<String>,
    text: &'a str,
    /// A server that this record lets pass also passes for the domain. That holds while each term on
    /// the way is a `redirect=` or an `include:` with the qualifier `+`, in a valid record.
    counts: bool,
}

/// What the walk through the includes and redirects of one record found.
struct Walk {
    lookups: usize,
    /// A name leads back to itself.
    looped: bool,
    /// A record on the way lets every server pass for the domain.
    open: bool,
}

/// Follows the includes and redirects of one record of the domain, level by level.
///
/// It reads every record of a level to its end. It stops after the level in which the count goes
/// over the limit, so it reads at most [`MAX_LOOKUPS`] names. It also stops after a level with a
/// missing reply, because the count of that level is not known yet.
fn walk(domain: &str, record: &str, replies: &BTreeMap<String, Reply>, trail: &mut Trail) -> Walk {
    let mut found = Walk {
        lookups: 0,
        looped: false,
        open: false,
    };
    let mut level = vec![Step {
        path: vec![domain.to_owned()],
        text: record,
        counts: true,
    }];
    while !level.is_empty() {
        let mut next = Vec::new();
        for Step { path, text, counts } in level.drain(..) {
            let owner = path.last().map_or(domain, String::as_str);
            let spf = parse_spf(owner, text);
            let counts = counts && !spf.broken;
            found.lookups += spf.lookups;
            found.open |= counts && spf.open;
            let redirects = spf.redirects.into_iter().map(|target| (true, target));
            for (passes, target) in spf.includes.into_iter().chain(redirects) {
                match target {
                    Target::Name(name) if path.contains(&name) => found.looped = true,
                    Target::Name(name) => next.push((path.clone(), name, counts && passes)),
                    Target::Open(word) => trail.skip(owner, word),
                }
            }
        }
        if found.lookups > MAX_LOOKUPS {
            break;
        }
        for (mut path, name, counts) in next {
            // Receivers stop at a name without exactly one record, so its terms cost no lookup.
            if let Some([text]) = trail.read(&name, replies).as_deref() {
                path.push(name);
                level.push(Step { path, text, counts });
            }
        }
        if !trail.missing.is_empty() {
            break;
        }
    }
    found
}

/// The end of the policy: the first `all`, along the chain of `redirect=`. `None` when the domain
/// has no SPF record or a reply failed.
fn policy_end(
    domain: &str,
    replies: &BTreeMap<String, Reply>,
    trail: &mut Trail,
) -> Option<&'static str> {
    let mut chain = vec![domain.to_owned()];
    while let Some(name) = chain.last() {
        let records = trail.read(name, replies)?;
        if records.is_empty() && chain.len() == 1 {
            return None;
        }
        let [record] = records.as_slice() else {
            break;
        };
        let spf = parse_spf(name, record);
        if spf.broken {
            break;
        }
        if spf.all.is_some() {
            return spf.all;
        }
        match spf.redirects.into_iter().next() {
            // The chain has one link less than names.
            Some(Target::Name(next)) if !chain.contains(&next) && chain.len() <= MAX_LOOKUPS => {
                chain.push(next);
            }
            Some(Target::Open(word)) => {
                trail.skip(name, word);
                break;
            }
            _ => break,
        }
    }
    Some("no_all")
}

/// Whether the one SPF record of the domain, or a record behind it, lets every server pass. Receivers
/// apply no term of a record with a syntax error, so nothing is read behind such a record of the domain.
fn lets_everyone_pass(domain: &str, replies: &BTreeMap<String, Reply>, trail: &mut Trail) -> bool {
    match spf_records(domain, replies).as_deref() {
        Ok([record]) if !parse_spf(domain, record).broken => {
            walk(domain, record, replies, trail).open
        }
        _ => false,
    }
}

/// The entries without repeats, in their order.
fn distinct(list: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    list.into_iter()
        .filter(|item| seen.insert(item.clone()))
        .collect()
}

/// The names whose TXT answer the SPF rules still need, each once. The caller asks for them, adds
/// each reply, also a failed one, and calls again until the list is empty. It starts with the domain
/// itself.
///
/// A domain with one SPF record needs at most 20 names besides itself, and one with several at most
/// 10 for each record.
pub fn spf_names_needed(domain: &str, replies: &BTreeMap<String, Reply>) -> Vec<String> {
    if !replies.contains_key(domain) {
        return vec![domain.to_owned()];
    }
    let mut missing = Vec::new();
    for record in spf_records(domain, replies).unwrap_or_default() {
        let mut trail = Trail::default();
        walk(domain, record, replies, &mut trail);
        missing.append(&mut trail.missing);
    }
    let mut trail = Trail::default();
    policy_end(domain, replies, &mut trail);
    missing.append(&mut trail.missing);
    distinct(missing)
}

/// `spf_record`: whether the domain has exactly one SPF record.
pub fn spf_record(domain: &str, replies: &BTreeMap<String, Reply>) -> Outcome {
    let mut trail = Trail::default();
    let records = trail.read(domain, replies);
    let result = match (trail.failed, records) {
        (Some(reason), _) => Judged::Failed(reason),
        (None, records) => Judged::Value(how_many(&records.unwrap_or_default())),
    };
    Outcome::new(result, trail.evidence)
}

/// `spf_all`: the end of the SPF policy that receivers apply. It is `pass` when a term before that
/// end already lets every server pass, so the included records are read too, unless the end is `pass`.
pub fn spf_all(domain: &str, replies: &BTreeMap<String, Reply>) -> Outcome {
    let mut trail = Trail::default();
    let mut end = policy_end(domain, replies, &mut trail);
    if end.is_some_and(|end| end != "pass") && lets_everyone_pass(domain, replies, &mut trail) {
        end = Some("pass");
    }
    let result = match (trail.failed, end) {
        (Some(reason), _) => Judged::Failed(reason),
        (None, Some(end)) => Judged::Value(end),
        (None, None) => Judged::NotChecked(Reason::NoSpf),
    };
    Outcome::new(result, distinct(trail.evidence))
}

/// `spf_lookups`: whether an SPF check stays within the limit of 10 lookups and ends. Each record of
/// the domain is counted on its own, and the worst result holds.
pub fn spf_lookups(domain: &str, replies: &BTreeMap<String, Reply>) -> Outcome {
    let mut trail = Trail::default();
    let records = trail.read(domain, replies).unwrap_or_default();
    let mut looped = false;
    let mut over = false;
    for record in &records {
        // A missing name of one record does not end the walk of the next one.
        let mut own = Trail::default();
        let found = walk(domain, record, replies, &mut own);
        looped |= found.looped;
        over |= found.lookups > MAX_LOOKUPS;
        trail.failed = trail.failed.or(own.failed);
        trail.evidence.append(&mut own.evidence);
    }
    let result = if let Some(reason) = trail.failed {
        Judged::Failed(reason)
    } else if records.is_empty() {
        Judged::NotChecked(Reason::NoSpf)
    } else if looped {
        Judged::Value("loop")
    } else if over {
        Judged::Value("over_limit")
    } else {
        Judged::Value("within_limit")
    };
    Outcome::new(result, distinct(trail.evidence))
}

// DMARC.

/// Whether the first tag is `v=DMARC1`. Whitespace before it counts too: receivers can differ on such
/// a record, and beside a second one it can make them discard both. [`parse_dmarc`] gives it no policy.
fn is_dmarc(text: &str) -> bool {
    let first = text.split(';').next().unwrap_or_default();
    tags(first).first() == Some(&("v", "DMARC1"))
}

/// What one DMARC record asks receivers to do.
struct Dmarc {
    policy: &'static str,
    /// `t=y` turns `quarantine` into `none` for receivers that follow RFC 9989.
    lowered_to_none: bool,
    /// The tags that leave subdomains open: `sp` or `np` with the value `none`.
    open_tags: Vec<&'static str>,
}

/// Reads a record that [`is_dmarc`] accepts, by RFC 9989. `pct` is from RFC 7489, which receivers
/// can still follow.
fn parse_dmarc(text: &str) -> Dmarc {
    let tags = tags(text);
    let word = |name| tag(&tags, name).map(str::to_ascii_lowercase);
    let known = |word: &str| matches!(word, "none" | "quarantine" | "reject");
    let subdomains = [("sp", word("sp")), ("np", word("np"))];
    // The grammar has no whitespace before `v` (RFC 9989, section 4.8).
    let applies = text.starts_with('v')
        && !repeats_a_tag(&tags)
        && subdomains
            .iter()
            .all(|(_, value)| value.as_deref().is_none_or(known));
    let testing = word("t").as_deref() == Some("y");
    let partial = testing
        || tag(&tags, "pct")
            .filter(|pct| pct.len() <= 3 && pct.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|pct| pct.parse::<u16>().ok())
            .is_some_and(|pct| pct < 100);
    let policy = match (word("p").as_deref(), partial) {
        _ if !applies => "none",
        (Some("reject"), false) => "reject",
        (Some("reject"), true) => "reject_partial",
        (Some("quarantine"), false) => "quarantine",
        (Some("quarantine"), true) => "quarantine_partial",
        _ => "none",
    };
    let open_tags = subdomains
        .into_iter()
        .filter(|(_, value)| value.as_deref() == Some("none"))
        .map(|(name, _)| name)
        .collect();
    Dmarc {
        policy,
        lowered_to_none: testing && policy == "quarantine_partial",
        open_tags,
    }
}

/// `dmarc_record`, from the TXT reply of `_dmarc.<domain>`: whether it has exactly one DMARC record.
pub fn dmarc_record(reply: &Reply) -> Outcome {
    match texts(reply, is_dmarc) {
        Ok(records) => Outcome::new(Judged::Value(how_many(&records)), entries(reply, &records)),
        Err(reason) => Outcome::new(Judged::Failed(reason), []),
    }
}

/// `dmarc_policy`, from the TXT reply of `_dmarc.<domain>`: the policy that receivers apply. It is
/// `none` for several records and for a record that receivers cannot apply.
pub fn dmarc_policy(reply: &Reply) -> Outcome {
    let records = match texts(reply, is_dmarc) {
        Ok(records) => records,
        Err(reason) => return Outcome::new(Judged::Failed(reason), []),
    };
    let result = match records.as_slice() {
        [] => Judged::NotChecked(Reason::NoDmarc),
        [record] => Judged::Value(parse_dmarc(record).policy),
        _ => Judged::Value("none"),
    };
    Outcome::new(result, entries(reply, &records))
}

/// `spoofing_level`: how easily others can send mail in the name of the domain, from the TXT replies
/// for SPF and the one of `_dmarc.<domain>`. It always reads all of them, so a failed one gives
/// [`Judged::Failed`] also when the others already decide the level.
pub fn spoofing_level(domain: &str, replies: &BTreeMap<String, Reply>, dmarc: &Reply) -> Outcome {
    let policy = dmarc_policy(dmarc);
    let end = spf_all(domain, replies);
    let lookups = spf_lookups(domain, replies);
    let failed = [policy.result, end.result, lookups.result]
        .into_iter()
        .find_map(|result| match result {
            Judged::Failed(reason) => Some(reason),
            _ => None,
        });
    if let Some(reason) = failed {
        let read = [policy.evidence, end.evidence, lookups.evidence].concat();
        return Outcome::new(Judged::Failed(reason), distinct(read));
    }

    let dmarc_records = texts(dmarc, is_dmarc).unwrap_or_default();
    let policy = match policy.result {
        Judged::Value(policy) => policy,
        _ => "none",
    };
    if policy == "none" {
        let cause = match how_many(&dmarc_records) {
            "one" => entry("dmarc_policy", policy),
            count => entry("dmarc_record", count),
        };
        return Outcome::new(Judged::Value("high"), [cause]);
    }
    let records: Vec<Dmarc> = dmarc_records.into_iter().map(parse_dmarc).collect();
    if records.iter().any(|record| record.lowered_to_none) {
        let causes = [entry("dmarc_policy", policy), entry("t", "y")];
        return Outcome::new(Judged::Value("high"), causes);
    }

    let mut weak = Vec::new();
    let mut good = Vec::new();
    let mut add = |is_good: bool, name: &str, value: &str| {
        let list = if is_good { &mut good } else { &mut weak };
        list.push(entry(name, value));
    };
    add(policy == "reject", "dmarc_policy", policy);
    for record in records {
        for open_tag in record.open_tags {
            add(false, open_tag, "none");
        }
    }
    let spf_count = how_many(&spf_records(domain, replies).unwrap_or_default());
    add(spf_count == "one", "spf_record", spf_count);
    if let Judged::Value(end) = end.result {
        add(matches!(end, "fail" | "softfail"), "spf_all", end);
    }
    if let Judged::Value(lookups) = lookups.result {
        add(lookups == "within_limit", "spf_lookups", lookups);
    }
    if weak.is_empty() {
        Outcome::new(Judged::Value("low"), good)
    } else {
        Outcome::new(Judged::Value("medium"), weak)
    }
}

// DKIM.

/// A public key of a DKIM record.
enum Key {
    /// An RSA key with a modulus of this many bits.
    Rsa(usize),
    Ed25519,
}

/// The key of a TXT record at a selector, or why it holds none.
fn dkim_key(text: &str) -> Result<Key, &'static str> {
    let malformed = "a TXT record that is not a valid DKIM key";
    let tags = tags(text);
    let version = tag(&tags, "v").is_none() || tags.first() == Some(&("v", "DKIM1"));
    if repeats_a_tag(&tags) || !version {
        return Err(malformed);
    }
    let encoded: String = tag(&tags, "p")
        .ok_or(malformed)?
        .split_ascii_whitespace()
        .collect();
    if encoded.is_empty() {
        return Err("a revoked key");
    }
    let bytes = Base64Unpadded::decode_vec(encoded.trim_end_matches('=')).map_err(|_| malformed)?;
    match tag(&tags, "k") {
        None | Some("rsa") => rsa_bits(&bytes).map(Key::Rsa).ok_or(malformed),
        Some("ed25519") if bytes.len() == 32 => Ok(Key::Ed25519),
        Some("ed25519") => Err(malformed),
        Some(_) => Err("a key of an unknown type"),
    }
}

/// The bits of the modulus of an RSA public key: a SubjectPublicKeyInfo, which mail services
/// publish, or the RSAPublicKey that RFC 6376 names.
fn rsa_bits(bytes: &[u8]) -> Option<usize> {
    let key = match SubjectPublicKeyInfoRef::from_der(bytes) {
        Ok(info) if info.algorithm.oid == RSA => info.subject_public_key.as_bytes()?,
        Ok(_) => return None,
        Err(_) => bytes,
    };
    let mut reader = SliceReader::new(key).ok()?;
    let modulus = reader
        .sequence(|fields| {
            let modulus = UintRef::decode(fields)?;
            UintRef::decode(fields)?;
            Ok::<_, der::Error>(modulus.as_bytes())
        })
        .ok()?;
    reader.finish().ok()?;
    let zeros = modulus.first()?.leading_zeros() as usize;
    (modulus.len() * 8)
        .checked_sub(zeros)
        .filter(|&bits| bits > 0)
}

/// `dkim_keys`, from each selector with the TXT reply of `<selector>._domainkey.<domain>`: whether a
/// key is weak. Without a key at any selector there is nothing to judge, because the domain can use
/// a selector that Seawall does not know.
pub fn dkim_keys(selectors: &[(String, Reply)]) -> Outcome {
    let mut failed = None;
    let (mut weak, mut strong, mut none) = (Vec::new(), Vec::new(), Vec::new());
    for (selector, reply) in selectors {
        // Every TXT record at a selector can be a key.
        let records = match texts(reply, |_| true) {
            Ok(records) => records,
            Err(reason) => {
                failed.get_or_insert(reason);
                none.push(entry(selector, reason.as_str()));
                continue;
            }
        };
        if records.is_empty() {
            none.push(entry(selector, "no TXT record"));
        }
        for record in records {
            match dkim_key(record) {
                Ok(Key::Rsa(bits)) => {
                    let list = if bits < STRONG_RSA {
                        &mut weak
                    } else {
                        &mut strong
                    };
                    list.push(entry(selector, &format!("RSA key of {bits} bits")));
                }
                Ok(Key::Ed25519) => strong.push(entry(selector, "Ed25519 key")),
                Err(why) => none.push(entry(selector, why)),
            }
        }
    }
    if let Some(reason) = failed {
        return Outcome::new(Judged::Failed(reason), [weak, strong, none].concat());
    }
    if !weak.is_empty() {
        return Outcome::new(Judged::Value("weak_rsa"), weak);
    }
    let result = if strong.is_empty() {
        Judged::NotChecked(Reason::NoSelector)
    } else {
        Judged::Value("strong")
    };
    Outcome::new(result, [strong, none].concat())
}

// MTA-STS, CAA and aliases.

/// The whitespace of the grammar of RFC 8461, section 3.1.
const WSP: [char; 2] = [' ', '\t'];

/// Whether the text starts with `v=STSv1`, with a `;` after optional whitespace.
fn is_mta_sts(text: &str) -> bool {
    text.strip_prefix("v=STSv1")
        .is_some_and(|rest| rest.trim_start_matches(WSP).starts_with(';'))
}

/// Whether a record that [`is_mta_sts`] accepts follows the grammar of RFC 8461, section 3.1, to its
/// end and has one `id`. Senders ignore a record with a syntax error anywhere.
fn valid_mta_sts(text: &str) -> bool {
    let rest = text.strip_prefix("v=STSv1").unwrap_or_default();
    // One `;` can end the record. Whitespace is valid only beside a `;`.
    let fields = match rest.trim_end_matches(WSP).strip_suffix(';') {
        Some(fields) => fields,
        None if rest.ends_with(WSP) => return false,
        None => rest,
    };
    let mut ids = 0;
    // The first part is what stands between the version and its `;`.
    for field in fields.split(';').skip(1) {
        let Some((name, value)) = field.trim_matches(WSP).split_once('=') else {
            return false;
        };
        let valid = if name == "id" {
            ids += 1;
            (1..=32).contains(&value.len())
                && value.bytes().all(|byte| byte.is_ascii_alphanumeric())
        } else {
            valid_extension(name, value)
        };
        if !valid {
            return false;
        }
    }
    ids == 1
}

/// Whether a field other than `id` has a valid name and a valid value.
fn valid_extension(name: &str, value: &str) -> bool {
    name.len() <= 32
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-.".contains(&byte))
        && !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'=')
}

/// `mta_sts_record`, from the MX reply of the domain and the TXT reply of `_mta-sts.<domain>`. The
/// second one is read only when the domain takes mail.
pub fn mta_sts_record(apex: &Reply, record: &Reply) -> Outcome {
    let exchanges = answered(apex).and_then(|r| r.answers.mx.as_ref().ok_or(Reason::NoAnswer));
    match exchanges {
        Err(reason) => return Outcome::new(Judged::Failed(reason), []),
        // The exchange `.` says that the domain takes no mail (RFC 7505).
        Ok(list) if list.iter().all(|mx| mx.exchange == ".") => {
            return Outcome::new(Judged::NotChecked(Reason::NoMx), []);
        }
        Ok(_) => {}
    }
    match texts(record, is_mta_sts) {
        Ok(records) => {
            let present = matches!(records.as_slice(), [one] if valid_mta_sts(one));
            let value = if present { "present" } else { "missing" };
            Outcome::new(Judged::Value(value), entries(record, &records))
        }
        Err(reason) => Outcome::new(Judged::Failed(reason), []),
    }
}

/// `caa_record`, from the CAA reply of the domain: whether it has a CAA record of its own.
pub fn caa_record(reply: &Reply) -> Outcome {
    let resolved = answered(reply);
    let list =
        resolved.and_then(|r| Ok((&r.name, r.answers.caa.as_ref().ok_or(Reason::NoAnswer)?)));
    match list {
        Ok((name, records)) => {
            let value = if records.is_empty() {
                "missing"
            } else {
                "present"
            };
            let evidence = records
                .iter()
                .map(|caa| entry(name, &format!("{} {} {}", caa.flags, caa.tag, caa.value)));
            Outcome::new(Judged::Value(value), evidence)
        }
        Err(reason) => Outcome::new(Judged::Failed(reason), []),
    }
}

/// `cname_target`, from the A, AAAA and CNAME reply of a host: whether the name that the host is an
/// alias of exists.
pub fn cname_target(reply: &Reply) -> Outcome {
    let resolved = match answered(reply) {
        Ok(resolved) => resolved,
        Err(reason) => return Outcome::new(Judged::Failed(reason), []),
    };
    let answers = &resolved.answers;
    // Only the address queries follow the alias. Without them, nothing shows that its end exists.
    let (Some(link), Some(_), Some(_)) = (&answers.cname, &answers.a, &answers.aaaa) else {
        return Outcome::new(Judged::Failed(Reason::NoAnswer), []);
    };
    match link {
        None => Outcome::new(Judged::NotChecked(Reason::NoCname), []),
        Some(target) => {
            let value = if resolved.rcode == Rcode::Nxdomain {
                "nxdomain"
            } else {
                "resolves"
            };
            Outcome::new(Judged::Value(value), [target.clone()])
        }
    }
}
