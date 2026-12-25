//! The search for every authoritative name server of a name, and the request `resolve_agreed`, which
//! asks them all for the records of one type and compares their answers.
//!
//! A server that holds other records than the rest, or that gives no usable answer, fails the
//! request. So an answer of [`resolve_agreed`] is that of every server. The proof of
//! [`crate::proof`] uses the same search and judges the answers for itself.
//!
//! docs/designs/domain_assessment.md, "The lookup service", gives the rules.

use std::collections::HashMap;
use std::future::poll_fn;
use std::pin::Pin;
use std::task::Poll;

use crate::dns::proto::rr::Name;
use crate::dns::{
    Addresses, Budget, End, Resolver, ServerReply, Spent, Trouble, wire_name, wire_type,
};
use crate::lookup::{
    Answer, Answers, MAX_PROOF_SERVERS, ProofError, Rcode, RecordType, ResolveError, Resolved,
    ServerAnswer, Value, valid_name,
};

/// Asks every address of every authoritative name server of the name for its records of one type,
/// and gives the records when all servers agree on them. Two servers with different answers give
/// `disagree`. When every server gives the same alias, the same holds for the servers of its target.
///
/// Every failure is a value of the result. A name that is not in the form of [`valid_name`] gives
/// `malformed`, and no query is sent.
pub async fn resolve_agreed(resolver: &Resolver, name: &str, record_type: RecordType) -> Resolved {
    resolver
        .in_time(name, ask_all(resolver, name, record_type))
        .await
}

async fn ask_all(
    resolver: &Resolver,
    name: &str,
    record_type: RecordType,
) -> Result<(Rcode, Option<ResolveError>, Answers), Option<ResolveError>> {
    let malformed = Some(ResolveError::Malformed);
    if !valid_name(name) {
        return Err(malformed);
    }
    let mut name = wire_name(name).map_err(|_| malformed)?;
    // The whole chain, so that its length and its loops are checked over all steps.
    let mut chain = vec![name.clone()];
    let mut search = Search::new(resolver);
    let mut room = MAX_PROOF_SERVERS;
    let end = loop {
        let (zone, servers) = search.servers_of(&name, room).await;
        room -= servers.len();
        let ask = |entry: &ServerAnswer| {
            let (address, failed) = (entry.address, entry.answer == Answer::None);
            let (zone, chain) = (&zone, &chain);
            async move {
                match address {
                    Some(address) => {
                        let rr_type = wire_type(record_type);
                        resolver.records_of(address, zone, chain, rr_type).await
                    }
                    // The server can have an address that nobody asks.
                    None if failed => ServerReply::Bad(None),
                    None => ServerReply::Silent,
                }
            }
        };
        let replies = join(servers.iter().map(ask)).await;
        match agreed(&servers, replies, search.error)? {
            Said::End(end) => break end,
            // Also when a reply held the target's records already: only its own servers speak for it.
            Said::Link(target) => {
                chain.push(target.clone());
                name = target;
            }
        }
    };
    let mut answers = Answers::empty(&[record_type]);
    let values = match end {
        End::NoName => return Ok((Rcode::Nxdomain, None, answers)),
        End::Empty => Vec::new(),
        End::Records(values) => values,
    };
    let mut cut = false;
    for value in values {
        cut |= !answers.add(value);
    }
    Ok((Rcode::Noerror, cut.then_some(ResolveError::Limit), answers))
}

/// What the servers of a name say together, or why there is no such answer. Two different answers
/// come first, then the error of the search, then the servers without a usable answer.
///
/// A server has a usable answer when at least one of its addresses gives one and no address gives a
/// bad reply. An address without a reply does not fail it, since a machine without IPv6 gets no
/// reply from any IPv6 address. The proof has the same rule.
fn agreed(
    servers: &[ServerAnswer],
    replies: Vec<ServerReply>,
    search: Option<ProofError>,
) -> Result<Said, Option<ResolveError>> {
    let mut common: Option<Said> = None;
    let mut trouble: Option<Trouble> = None;
    let mut replies = replies.into_iter();
    for server in servers.chunk_by(|one, next| one.name == next.name) {
        let mut good = false;
        let mut bad = false;
        for reply in replies.by_ref().take(server.len()) {
            match reply {
                ServerReply::Said(said) => {
                    good = true;
                    match &common {
                        None => common = Some(said),
                        Some(common) if common.agrees(&said) => {}
                        Some(_) => return Err(Some(ResolveError::Disagree)),
                    }
                }
                ServerReply::Bad(error) => {
                    bad = true;
                    trouble.get_or_insert_default().note(error);
                }
                ServerReply::Silent => {}
            }
        }
        if !good && !bad {
            let silent = Some(ResolveError::Timeout);
            trouble.get_or_insert_default().note(silent);
        }
    }
    if let Some(error) = search {
        return Err(match error {
            ProofError::Timeout => Some(ResolveError::Timeout),
            ProofError::Malformed => Some(ResolveError::Malformed),
            ProofError::Limit => Some(ResolveError::Limit),
            ProofError::Servfail => None,
        });
    }
    if let Some(trouble) = trouble {
        return Err(trouble.error());
    }
    // Without an answer here, no zone below the root holds the name, so it has no server to ask.
    common.ok_or(None)
}

/// A usable answer of one server.
pub(crate) enum Said {
    /// The first CNAME link of the name.
    Link(Name),
    End(End),
}

impl Said {
    /// Whether two answers say the same. The order of the records does not count. How often a value
    /// comes does: two TXT records can hold one text in different strings, and
    /// [`Resolver::records_of`] leaves out a record that a reply repeats.
    fn agrees(&self, other: &Said) -> bool {
        match (self, other) {
            (Said::Link(one), Said::Link(other)) => one == other,
            (Said::End(End::Records(one)), Said::End(End::Records(other))) => {
                counts(one) == counts(other)
            }
            (Said::End(End::Empty), Said::End(End::Empty))
            | (Said::End(End::NoName), Said::End(End::NoName)) => true,
            _ => false,
        }
    }
}

/// How often each value comes.
fn counts(values: &[Value]) -> HashMap<&Value, usize> {
    let mut counts = HashMap::new();
    for value in values {
        *counts.entry(value).or_default() += 1;
    }
    counts
}

/// The search of one request for the name servers and their addresses.
pub(crate) struct Search<'a> {
    resolver: &'a Resolver,
    budget: Budget,
    /// The addresses of the server names that were looked up. One server often serves both the
    /// domain and the CNAME target.
    known: HashMap<String, Addresses>,
    /// Set when a list of servers can be incomplete.
    pub(crate) error: Option<ProofError>,
}

impl<'a> Search<'a> {
    pub(crate) fn new(resolver: &'a Resolver) -> Self {
        Search {
            resolver,
            budget: Budget::default(),
            known: HashMap::new(),
            error: None,
        }
    }

    /// The first failure stays, except that a limit replaces it.
    fn note(&mut self, error: ProofError) {
        if error == ProofError::Limit {
            self.error = Some(error);
        } else {
            self.error.get_or_insert(error);
        }
    }

    /// The servers of a name in the form of the messages: see [`Search::servers_of`].
    pub(crate) async fn servers(&mut self, name: &str, room: usize) -> (Name, Vec<ServerAnswer>) {
        match wire_name(name) {
            Ok(name) => self.servers_of(&name, room).await,
            Err(_) => {
                self.note(ProofError::Malformed);
                (Name::root(), Vec::new())
            }
        }
    }

    /// The zone that the name is in, and one entry for each address of its servers. An entry has the
    /// answer that it keeps when nothing can be asked. A list over `room` is empty. The entries of
    /// one server stand together.
    async fn servers_of(&mut self, name: &Name, room: usize) -> (Name, Vec<ServerAnswer>) {
        let found = self.resolver.name_servers(name, &mut self.budget).await;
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

/// Runs the futures together in the task of the caller, and gives their results in order. When the
/// caller drops it, all of them end.
pub(crate) async fn join<F: Future>(futures: impl Iterator<Item = F>) -> Vec<F::Output> {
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
