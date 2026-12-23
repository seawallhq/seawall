//! The proof that the operator controls a domain, by a DNS TXT record, or one web host, by a file.
//!
//! The record `_seawall-proof.<domain>` holds a token. [`prove`] asks every authoritative name server
//! of the domain for it, and [`proved`] judges the answers: every name server must give the token.
//! An answer that is missing, cut or not trustworthy is never a proof.
//!
//! [`file_url`] is the address of the proof file, and [`file_proves`] judges its content. The fetch,
//! with its rules for the status, the redirect and the certificate, is the caller's.
//!
//! docs/designs/domain_assessment.md, "Ownership proof", gives the rules.

use std::collections::HashMap;
use std::future::poll_fn;
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;

use tokio::time::timeout;

use crate::dns::proto::rr::Name;
use crate::dns::{Addresses, Budget, Resolver, Spent, TxtReply, wire_name};
use crate::lookup::{
    Answer, CnameProof, DnsProof, MAX_PROOF_SERVERS, ProofError, ServerAnswer, valid_name,
};

/// The most bytes of a proof file that a caller reads.
pub const MAX_PROOF_FILE: usize = 64 * 1024;

/// How long after the earliest failed proof another failed one makes the domain lapse.
pub const LAPSE: Duration = Duration::from_secs(3600);

/// A new token: 32 random bytes as 64 lower-case hex digits.
pub fn new_token() -> String {
    let bytes: [u8; 32] = rand::random();
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Whether the text has the form of a token.
pub fn valid_token(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// The name of the domain's proof record.
pub fn record_name(domain: &str) -> String {
    format!("_seawall-proof.{domain}")
}

/// The whole text of the proof record.
pub fn record_value(token: &str) -> String {
    format!("seawall-proof={token}")
}

/// The path of the proof file on its host. The caller has checked the token.
pub fn file_path(token: &str) -> String {
    format!("/.well-known/seawall-proof/{token}")
}

/// The address of the proof file. The caller has checked the host and the token.
pub fn file_url(host: &str, token: &str) -> String {
    format!("https://{host}{}", file_path(token))
}

/// Whether the content of the proof file proves the control of its host: the token, alone or with
/// one line end after it, LF or CR LF, because an editor ends a file with one.
pub fn file_proves(body: &[u8], token: &str) -> bool {
    let content = match body.strip_suffix(b"\n") {
        Some(line) => line.strip_suffix(b"\r").unwrap_or(line),
        None => body,
    };
    valid_token(token) && content == token.as_bytes()
}

/// Whether the answers prove the control of the domain: the search was complete, there is a name
/// server, and each one gives the token. When a server answers with a CNAME, the same holds for the
/// servers of its target.
pub fn proved(proof: &DnsProof) -> bool {
    let target_has_servers = match &proof.cname {
        Some(cname) => !cname.servers.is_empty(),
        None => proof
            .servers
            .iter()
            .all(|entry| entry.answer != Answer::Cname),
    };
    proof.error.is_none()
        && !proof.servers.is_empty()
        && target_has_servers
        && without_token(proof).is_empty()
}

/// The name servers that fail the proof, of the domain and of the CNAME target, each once.
///
/// A name server gives the token when at least one of its addresses does and no address gives
/// another reply. An address without a reply does not fail a server whose other address gives the
/// token, since a machine without IPv6 gets no reply from any IPv6 address.
///
/// It can be empty although the domain is not [`proved`]: with `error` set, a missing server is not
/// known by name.
pub fn without_token(proof: &DnsProof) -> Vec<&str> {
    let of_target = proof.cname.iter().flat_map(|cname| &cname.servers);
    let mut failed = Vec::new();
    collect_failed(&proof.servers, true, &mut failed);
    collect_failed(of_target, false, &mut failed);
    failed
}

/// Adds the names of one list that fail. Only the domain's own servers can answer with a CNAME.
fn collect_failed<'a>(
    list: impl IntoIterator<Item = &'a ServerAnswer>,
    cname_counts: bool,
    failed: &mut Vec<&'a str>,
) {
    let mut names: Vec<(&str, bool, bool)> = Vec::new();
    for entry in list {
        let good = match entry.answer {
            Answer::Token => true,
            Answer::Cname => cname_counts,
            Answer::Other | Answer::None | Answer::NoAnswer => false,
        };
        let bad = !good && entry.answer != Answer::NoAnswer;
        match names.iter_mut().find(|(name, ..)| *name == entry.name) {
            Some((_, any_good, any_bad)) => {
                *any_good |= good;
                *any_bad |= bad;
            }
            None => names.push((&entry.name, good, bad)),
        }
    }
    for (name, any_good, any_bad) in names {
        if (!any_good || any_bad) && !failed.contains(&name) {
            failed.push(name);
        }
    }
}

/// Asks every address of every authoritative name server of the domain for the proof record, and
/// follows one CNAME. It gives no verdict: see [`proved`]. Every failure is a value of the result. A
/// domain or a token of another form gives `malformed`, and no query is sent.
pub async fn prove(resolver: &Resolver, domain: &str, token: &str) -> DnsProof {
    let failed = |error| DnsProof {
        domain: domain.to_owned(),
        error: Some(error),
        servers: Vec::new(),
        cname: None,
    };
    if !valid_name(&record_name(domain)) || !valid_token(token) {
        return failed(ProofError::Malformed);
    }
    timeout(resolver.request_time(), ask_all(resolver, domain, token))
        .await
        .unwrap_or_else(|_| failed(ProofError::Timeout))
}

async fn ask_all(resolver: &Resolver, domain: &str, token: &str) -> DnsProof {
    let label = record_name(domain);
    let value = record_value(token);
    let mut search = Search {
        resolver,
        budget: Budget::default(),
        known: HashMap::new(),
        error: None,
    };
    let (zone, mut servers) = search.servers(domain, MAX_PROOF_SERVERS).await;
    let replies = ask_servers(resolver, &zone, &label, &servers).await;

    let mut target: Option<String> = None;
    for (entry, reply) in servers.iter_mut().zip(replies) {
        entry.answer = match reply {
            None => continue,
            Some(TxtReply::Link(name)) if *target.get_or_insert_with(|| name.clone()) == name => {
                Answer::Cname
            }
            Some(TxtReply::Link(_)) => Answer::Other,
            Some(reply) => text_answer(&reply, &value),
        };
    }

    let mut cname = None;
    if let Some(name) = target {
        // Also when a reply held the target's record already: only its own servers speak for it.
        let room = MAX_PROOF_SERVERS - servers.len();
        let (zone, mut servers) = search.servers(&name, room).await;
        let replies = ask_servers(resolver, &zone, &name, &servers).await;
        for (entry, reply) in servers.iter_mut().zip(replies) {
            if let Some(reply) = reply {
                entry.answer = text_answer(&reply, &value);
            }
        }
        cname = Some(CnameProof { name, servers });
    }
    DnsProof {
        domain: domain.to_owned(),
        error: search.error,
        servers,
        cname,
    }
}

/// The answer of a reply where no CNAME is followed.
fn text_answer(reply: &TxtReply, value: &str) -> Answer {
    match reply {
        TxtReply::Texts(texts) if texts.iter().any(|text| text == value) => Answer::Token,
        TxtReply::Texts(texts) if !texts.is_empty() => Answer::Other,
        TxtReply::Texts(_) | TxtReply::Link(_) => Answer::None,
        TxtReply::Silent => Answer::NoAnswer,
    }
}

/// The search of one request for the name servers and their addresses.
struct Search<'a> {
    resolver: &'a Resolver,
    budget: Budget,
    /// The addresses of the server names that were looked up. One server often serves both the
    /// domain and the CNAME target.
    known: HashMap<String, Addresses>,
    error: Option<ProofError>,
}

impl Search<'_> {
    /// The first failure stays, except that a limit replaces it.
    fn note(&mut self, error: ProofError) {
        if error == ProofError::Limit {
            self.error = Some(error);
        } else {
            self.error.get_or_insert(error);
        }
    }

    /// The zone that the name is in, and one entry for each address of its servers. An entry has the
    /// answer that it keeps when nothing can be asked. A list over `room` is empty.
    async fn servers(&mut self, name: &str, room: usize) -> (Name, Vec<ServerAnswer>) {
        let Ok(name) = wire_name(name) else {
            self.note(ProofError::Malformed);
            return (Name::root(), Vec::new());
        };
        let found = self.resolver.name_servers(&name, &mut self.budget).await;
        if let Some(error) = found.error {
            self.note(error);
        }
        let mut entries = Vec::new();
        // Each name has at least one entry, so too many names need no lookup.
        if found.names.len() <= room {
            for name in &found.names {
                let Ok(addresses) = self.addresses(name).await else {
                    entries.clear();
                    self.note(ProofError::Limit);
                    return (found.zone, entries);
                };
                let entry = |address, answer| ServerAnswer {
                    name: name.clone(),
                    address,
                    answer,
                };
                let known = addresses.known.iter();
                entries.extend(known.map(|address| entry(Some(*address), Answer::NoAnswer)));
                if addresses.failed {
                    // The name can have an address that nobody asks.
                    entries.push(entry(None, Answer::None));
                } else if addresses.known.is_empty() {
                    entries.push(entry(None, Answer::NoAnswer));
                }
                if entries.len() > room {
                    break;
                }
            }
        }
        if found.names.len() > room || entries.len() > room {
            entries.clear();
            self.note(ProofError::Limit);
        }
        (found.zone, entries)
    }

    async fn addresses(&mut self, name: &str) -> Result<Addresses, Spent> {
        if let Some(known) = self.known.get(name) {
            return Ok(known.clone());
        }
        let found = self.resolver.addresses(name, &mut self.budget).await?;
        self.known.insert(name.to_owned(), found.clone());
        Ok(found)
    }
}

/// Asks every entry with an address at the same time, so silent servers cost one wait together. An
/// entry without an address gives `None`.
async fn ask_servers(
    resolver: &Resolver,
    zone: &Name,
    name: &str,
    servers: &[ServerAnswer],
) -> Vec<Option<TxtReply>> {
    let Ok(name) = &wire_name(name) else {
        return Vec::new();
    };
    let ask = |entry: &ServerAnswer| {
        let address = entry.address;
        async move {
            match address {
                Some(address) => Some(resolver.txt_of(address, zone, name).await),
                None => None,
            }
        }
    };
    join(servers.iter().map(ask)).await
}

/// Runs the futures together in the task of the caller, and gives their results in order. When the
/// caller drops it, all of them end.
async fn join<F: Future>(futures: impl Iterator<Item = F>) -> Vec<F::Output> {
    let mut futures: Vec<Pin<Box<F>>> = futures.map(Box::pin).collect();
    let mut results: Vec<Option<F::Output>> = futures.iter().map(|_| None).collect();
    poll_fn(|context| {
        let mut waiting = false;
        for (future, result) in futures.iter_mut().zip(&mut results) {
            if result.is_none() {
                match future.as_mut().poll(context) {
                    Poll::Ready(output) => *result = Some(output),
                    Poll::Pending => waiting = true,
                }
            }
        }
        if waiting {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await;
    results.into_iter().flatten().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_content_of_the_proof_file() {
        let token = "ab".repeat(32);
        assert_eq!(
            file_path(&token),
            format!("/.well-known/seawall-proof/{token}")
        );
        assert_eq!(
            file_url("www.example.org", &token),
            format!("https://www.example.org/.well-known/seawall-proof/{token}")
        );
        for body in [token.clone(), format!("{token}\n"), format!("{token}\r\n")] {
            assert!(file_proves(body.as_bytes(), &token), "{body:?}");
        }
        for body in [
            String::new(),
            "\n".to_owned(),
            format!("{token}\r"),
            format!("{token}\n\n"),
            format!("{token}\r\n\r\n"),
            format!("{token}\n\r\n"),
            format!("{token} "),
            format!(" {token}"),
            format!("\n{token}"),
            format!("{token}\n{token}"),
            format!("{token}\nmore\n"),
            format!("<p>{token}</p>"),
            format!("seawall-proof={token}"),
            token.to_uppercase(),
            token[1..].to_owned(),
            "ac".repeat(32),
        ] {
            assert!(!file_proves(body.as_bytes(), &token), "{body:?}");
        }
        let mut not_utf8 = token.clone().into_bytes();
        not_utf8.push(0xff);
        assert!(!file_proves(&not_utf8, &token));
        // A token out of its form proves nothing, also when the file holds the same text.
        for token in ["", "abc", &token.to_uppercase()] {
            assert!(!file_proves(token.as_bytes(), token), "{token:?}");
        }
    }
}
