//! The DNS resolver.
//!
//! It asks the servers itself, from the root down, and trusts no recursive resolver. It takes a
//! record only from a server that is responsible for the record's name.
//! docs/designs/domain_assessment.md, "The lookup service", gives its rules.
//!
//! A caller owns one [`Resolver`] for each run. It keeps the zone cuts that it found, never an
//! answer, and starts no task, so a dropped future leaves nothing running. Requests that run at the
//! same time share the zone cuts, and none waits for another. Resolvers with clones of one
//! [`ResolverConfig`] share its pace.

use std::collections::{HashMap, HashSet};
use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, MutexGuard, PoisonError};
use std::time::Duration;

pub use hickory_proto as proto;
use proto::ProtoError;
use proto::op::{Edns, Header, Message, MessageType, OpCode, Query, ResponseCode};
use proto::rr::{DNSClass, Name, RData, Record, RecordType as RrType};
use proto::serialize::binary::{BinDecodable, BinDecoder};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Mutex;
use tokio::time::{Instant, sleep_until, timeout, timeout_at};

use crate::lookup::{
    Answers, Caa, MAX_TEXT, Mx, ProofError, Rcode, RecordType, ResolveError, Resolved, Value,
    valid_name,
};
use crate::net::Policy;
use crate::servers::Said;

/// The UDP size that a query announces, and the largest UDP reply that counts.
const UDP_SIZE: u16 = 1232;
/// The longest wait for the reply to one query, with its repeats.
const QUERY_TIME: Duration = Duration::from_secs(5);
/// When a query without a reply is sent again, in fifths of its time: after 1 and 3 seconds.
const REPEATS: [u32; 2] = [1, 3];
/// The longest time of one [`Resolver::resolve`], and of one proof request. The gateway waits 90
/// seconds.
const REQUEST_TIME: Duration = Duration::from_secs(80);
/// The most random ports that a query tries to bind.
const BIND_TRIES: usize = 16;
/// The most links of a CNAME chain.
const MAX_LINKS: usize = 8;
/// The most referrals that one [`Resolver::resolve`] follows. A proof request counts them for each
/// name that it looks up.
const MAX_REFERRALS: usize = 16;
/// The most queries that one [`Resolver::resolve`] sends, and the search of a proof request for the
/// name servers and their addresses.
const MAX_QUERIES: usize = 64;
/// How deep the lookup of a server's name can lead to the lookup of another server's name.
const MAX_DEPTH: usize = 4;
/// The most NS names, and the most addresses, that the resolver keeps of one zone. A request sends
/// no more queries than this, so it could not ask more servers.
const MAX_SERVERS: usize = MAX_QUERIES;
/// The most zones in the cache.
const MAX_ZONES: usize = 10_000;
/// The most memory of the zones in the cache, as [`Zone::cost`] counts it: 32 MiB. The unit of the
/// lookup service allows 256 MiB for the whole process, and a zone with [`MAX_SERVERS`] long names
/// takes over 20 KiB.
const MAX_CACHE: usize = 32 * 1024 * 1024;
/// The longest time that a zone stays in the cache.
const MAX_ZONE_TIME: Duration = Duration::from_secs(2 * 60 * 60);

/// Where a resolver starts, and which addresses it may ask.
#[derive(Debug, Clone)]
pub struct ResolverConfig {
    roots: Vec<SocketAddr>,
    policy: Policy,
    query_time: Duration,
    request_time: Duration,
    pace: Option<Pace>,
    #[cfg(feature = "test-ranges")]
    sockets: HashMap<IpAddr, SocketAddr>,
}

/// The least time between the starts of two queries, over every clone.
#[derive(Debug, Clone)]
struct Pace {
    gap: Duration,
    /// When the next query can start. The query that waits for it holds the lock, so the others
    /// queue in order, and one that is dropped takes no turn.
    next: Arc<Mutex<Instant>>,
}

impl Pace {
    async fn wait(&self) {
        let mut next = self.next.lock().await;
        sleep_until(*next).await;
        *next = Instant::now() + self.gap;
    }
}

impl ResolverConfig {
    /// The root servers, such as those of [`crate::data::root_hints`], on port 53.
    pub fn new(roots: impl IntoIterator<Item = IpAddr>, policy: Policy) -> Self {
        ResolverConfig {
            roots: roots.into_iter().map(dns_socket).collect(),
            policy,
            query_time: QUERY_TIME,
            request_time: REQUEST_TIME,
            pace: None,
            #[cfg(feature = "test-ranges")]
            sockets: HashMap::new(),
        }
    }

    /// Starts no two queries less than `gap` apart, over all resolvers with a clone of the result.
    /// The wait counts toward the time of the request, not toward the time of the query. A query
    /// with its repeats and its TCP retry counts once.
    pub fn with_pace(mut self, gap: Duration) -> Self {
        self.pace = Some(Pace {
            gap,
            next: Arc::new(Mutex::new(Instant::now())),
        });
        self
    }

    #[cfg(not(feature = "test-ranges"))]
    fn socket(&self, server: SocketAddr) -> SocketAddr {
        server
    }

    /// The socket of a test server that stands for the address, or the address itself.
    #[cfg(feature = "test-ranges")]
    fn socket(&self, server: SocketAddr) -> SocketAddr {
        *self.sockets.get(&server.ip()).unwrap_or(&server)
    }
}

/// The hooks of the tests.
#[cfg(feature = "test-ranges")]
impl ResolverConfig {
    /// Root servers with their ports.
    pub fn with_root_sockets(mut self, roots: impl IntoIterator<Item = SocketAddr>) -> Self {
        self.roots = roots.into_iter().collect();
        self
    }

    /// Sends the queries for `server` to `socket`. The policy checks both addresses.
    pub fn with_server(mut self, server: IpAddr, socket: SocketAddr) -> Self {
        self.sockets.insert(server, socket);
        self
    }

    /// Other limits for the time of one query and of one request.
    pub fn with_times(mut self, query: Duration, request: Duration) -> Self {
        self.query_time = query;
        self.request_time = request;
        self
    }
}

fn dns_socket(address: IpAddr) -> SocketAddr {
    SocketAddr::new(address, 53)
}

/// A resolver with the zone cuts of one run.
#[derive(Debug)]
pub struct Resolver {
    config: ResolverConfig,
    cache: std::sync::Mutex<Cache>,
}

/// The zone cuts of a run, within [`MAX_ZONES`] and [`MAX_CACHE`].
#[derive(Debug, Default)]
struct Cache {
    zones: HashMap<Name, Zone>,
    /// The sum of [`Zone::cost`] over the zones.
    bytes: usize,
}

/// A zone cut: a zone and the servers that a referral named for it.
#[derive(Debug, Clone)]
struct Zone {
    name: Name,
    /// The names of the servers. Empty for the root zone, whose servers the configuration gives.
    ns: Vec<Name>,
    /// The known addresses of the servers.
    servers: Vec<SocketAddr>,
    expires: Instant,
}

impl Zone {
    /// The memory that the zone takes in the cache, estimated a little high.
    fn cost(&self) -> usize {
        // A long name has its bytes on the heap, in up to two pieces.
        let heap = |name: &Name| name.len() + 32;
        // The table has free slots, and its key is a second copy of the name.
        let slot = 2 * size_of::<(Name, Zone)>() + 2 * heap(&self.name);
        let ns = self.ns.iter().map(|name| size_of::<Name>() + heap(name));
        slot + ns.sum::<usize>() + self.servers.len() * size_of::<SocketAddr>()
    }
}

impl Cache {
    /// The closest zone to the name that is in the cache and has not expired.
    fn closest(&mut self, name: &Name) -> Option<Zone> {
        let now = Instant::now();
        let mut parent = name.clone();
        while !parent.is_root() {
            match self.zones.get(&parent) {
                Some(zone) if zone.expires > now => return Some(zone.clone()),
                Some(_) => {
                    self.remove(&parent);
                }
                None => {}
            }
            parent = parent.base_name();
        }
        None
    }

    /// Keeps a zone cut, unless it has expired already or the cache has no room for it. The expired
    /// zones make room first. Without room, a zone of the same name stays as it was.
    fn keep(&mut self, zone: &Zone) {
        let now = Instant::now();
        if zone.expires <= now {
            return;
        }
        if !self.has_room(zone) {
            self.remove_expired(now);
            if !self.has_room(zone) {
                return;
            }
        }
        self.remove(&zone.name);
        self.bytes += zone.cost();
        self.zones.insert(zone.name.clone(), zone.clone());
    }

    /// Whether the zone fits, in place of the one of its name.
    fn has_room(&self, zone: &Zone) -> bool {
        let old = self.zones.get(&zone.name).map(Zone::cost);
        let bytes = self.bytes - old.unwrap_or(0) + zone.cost();
        (old.is_some() || self.zones.len() < MAX_ZONES) && bytes <= MAX_CACHE
    }

    fn remove_expired(&mut self, now: Instant) {
        self.zones.retain(|_, zone| {
            let live = zone.expires > now;
            if !live {
                self.bytes -= zone.cost();
            }
            live
        });
    }

    fn remove(&mut self, name: &Name) -> Option<Zone> {
        let zone = self.zones.remove(name)?;
        self.bytes -= zone.cost();
        Some(zone)
    }

    /// Adds the addresses that a lookup of a server name found to a zone in the cache. The one that
    /// just helped comes first, then the others of the lookup, then those known before. When the
    /// larger zone does not fit, the old one stays.
    fn keep_servers(&mut self, zone: &Name, helped: SocketAddr, found: &[SocketAddr], ttl: u32) {
        if let Some(mut zone) = self.zones.get(zone).cloned() {
            zone.expires = zone.expires.min(expiry(ttl));
            zone.servers.retain(|known| !found.contains(known));
            let others = found.iter().copied().filter(|server| *server != helped);
            zone.servers
                .splice(0..0, std::iter::once(helped).chain(others));
            zone.servers.truncate(MAX_SERVERS);
            if zone.expires <= Instant::now() {
                self.remove(&zone.name);
            } else {
                self.keep(&zone);
            }
        }
    }
}

/// What one request has used up: a [`Resolver::resolve`] over all its types and the names of its
/// servers, or the search of a proof request.
#[derive(Default)]
pub(crate) struct Budget {
    referrals: usize,
    queries: usize,
    /// The NS names whose lookup gave no address, with the depth of that lookup. A name is looked
    /// up again only from a smaller depth, so servers that name each other cost no endless work.
    missing: HashMap<Name, (usize, Trouble)>,
    /// The servers that gave no reply. They are asked last for the rest of the request, so a dead
    /// server does not cost its wait again for each type.
    silent: HashSet<SocketAddr>,
    /// The zones whose server names are being looked up, because no known address helped. A lookup
    /// that leads back to one of them asks its known addresses, since a server that failed for one
    /// question can still give the address of another server. It does not look the names up again.
    open: Vec<Name>,
}

/// What a zone's servers are asked.
#[derive(Clone, Copy)]
struct Question<'a> {
    zone: &'a Zone,
    /// The CNAME chain. Its last name is the one to ask for.
    chain: &'a [Name],
    rr_type: RrType,
    depth: usize,
}

/// How far one question has come with the servers of its zone.
#[derive(Default)]
struct Progress {
    /// The trouble of the servers that were asked. Only when none was does `rest` count.
    asked: Option<Trouble>,
    rest: Trouble,
    /// The servers that this question went to.
    tried: Vec<SocketAddr>,
    /// The servers left for last, because they gave no reply earlier in the request.
    last: Vec<SocketAddr>,
}

/// Why a lookup has no answer.
enum Failure {
    /// This lookup failed. Another server name can still lead to an answer.
    Lookup(Option<ResolveError>),
    /// The referrals or the queries of the whole request are used up.
    Spent,
}

/// What went wrong with the servers that were passed over.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Trouble {
    replied: bool,
    malformed: bool,
    limited: bool,
}

impl Trouble {
    pub(crate) fn note(&mut self, error: Option<ResolveError>) {
        match error {
            None => self.replied = true,
            Some(ResolveError::Timeout) => {}
            Some(ResolveError::Malformed) => self.malformed = true,
            Some(ResolveError::Limit) => self.limited = true,
            // Only the comparison of whole answers gives it, so no server is passed over for it.
            Some(ResolveError::Disagree) => self.replied = true,
        }
    }

    fn merge(&mut self, other: Trouble) {
        self.replied |= other.replied;
        self.malformed |= other.malformed;
        self.limited |= other.limited;
    }

    pub(crate) fn error(self) -> Option<ResolveError> {
        if self.limited {
            Some(ResolveError::Limit)
        } else if self.malformed {
            Some(ResolveError::Malformed)
        } else if !self.replied {
            Some(ResolveError::Timeout)
        } else {
            None
        }
    }
}

/// What a lookup of one name and one type ended with.
struct Found {
    end: End,
    /// The smallest TTL of the records that led there.
    ttl: u32,
}

/// The end of a lookup, or of what one reply says about it.
pub(crate) enum End {
    /// Records of the asked type.
    Records(Vec<Value>),
    /// The name is there, without a record of the asked type.
    Empty,
    /// The name does not exist.
    NoName,
}

/// What a usable reply says.
enum Step {
    /// Ask the servers of this zone, which is closer to the name.
    Referral(Zone),
    /// The CNAME links that the reply adds to the chain, and the end of it. Without an end, the
    /// last link's target must be asked again.
    Answer {
        links: Vec<Name>,
        end: Option<End>,
        ttl: u32,
    },
}

/// What came of asking one server.
enum Asked {
    Step(Step),
    /// Pass the server over, for this reason.
    Passed(Option<ResolveError>),
    /// The policy refuses the address, and nothing was sent.
    Reserved,
}

/// The authoritative servers of a name.
pub(crate) struct NameServers {
    /// The zone that the name is in. The root when no zone below it is known.
    pub zone: Name,
    /// The names of the servers, each once. Empty when no zone below the root is known.
    pub names: Vec<String>,
    /// Set when the names can be incomplete.
    pub error: Option<ProofError>,
}

/// The addresses of a server name.
#[derive(Debug, Clone, Default)]
pub(crate) struct Addresses {
    /// IPv4 before IPv6, each once.
    pub known: Vec<IpAddr>,
    /// The lookup of at least one family failed, so the name can have other addresses.
    pub failed: bool,
}

/// The queries of the request, or the referrals of a name, are used up.
pub(crate) struct Spent;

/// What a server says about the TXT records of a name.
pub(crate) enum TxtReply {
    /// The records. Empty also after a reply that does not count, such as an error code or a
    /// malformed one.
    Texts(Vec<String>),
    /// The first CNAME link of the name.
    Link(String),
    /// The server sent nothing, or the policy refuses its address.
    Silent,
}

/// What a server says about the records of one type of a name.
pub(crate) enum ServerReply {
    Said(Said),
    /// A reply that does not count, with the error that it leads to.
    Bad(Option<ResolveError>),
    /// The server sent nothing, or the policy refuses its address.
    Silent,
}

type Lookup<'a> = Pin<Box<dyn Future<Output = Result<Found, Failure>> + Send + 'a>>;

impl Resolver {
    pub fn new(config: ResolverConfig) -> Self {
        Resolver {
            config,
            cache: std::sync::Mutex::default(),
        }
    }

    /// The zone cuts. No holder of the lock waits for anything, so a request never holds it during
    /// a query.
    fn cache(&self) -> MutexGuard<'_, Cache> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Drops the zone cuts, at the end of a run.
    pub fn clear(&self) {
        *self.cache() = Cache::default();
    }

    /// Asks the authoritative servers of the name for each type, and gives the values of the
    /// `resolve` response. Every failure is one of these values. A name that is not in the form of
    /// [`valid_name`] gives `malformed`, and no query is sent.
    pub async fn resolve(&self, name: &str, types: &[RecordType]) -> Resolved {
        self.in_time(name, self.resolve_types(name, types)).await
    }

    /// Gives the outcome of a request for the name, which ends when its time is over.
    pub(crate) async fn in_time(
        &self,
        name: &str,
        work: impl Future<Output = Result<(Rcode, Option<ResolveError>, Answers), Option<ResolveError>>>,
    ) -> Resolved {
        let (rcode, error, answers) = match timeout(self.request_time(), work).await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(error)) => (Rcode::Servfail, error, Answers::default()),
            Err(_) => (
                Rcode::Servfail,
                Some(ResolveError::Timeout),
                Answers::default(),
            ),
        };
        Resolved {
            name: name.to_owned(),
            rcode,
            error,
            answers,
        }
    }

    /// The types one after the other. The first that fails ends the request.
    async fn resolve_types(
        &self,
        name: &str,
        types: &[RecordType],
    ) -> Result<(Rcode, Option<ResolveError>, Answers), Option<ResolveError>> {
        let malformed = Some(ResolveError::Malformed);
        if !valid_name(name) {
            return Err(malformed);
        }
        let name = wire_name(name).map_err(|_| malformed)?;
        let mut budget = Budget::default();
        let mut answers = Answers::empty(types);
        let mut cut = false;
        let mut no_name = false;
        let mut exists = false;
        for &record_type in types {
            let found = self.lookup(&name, wire_type(record_type), &mut budget, 0);
            match found.await.map_err(Failure::error)?.end {
                End::NoName => no_name = true,
                End::Empty => exists |= record_type != RecordType::Cname,
                End::Records(values) => {
                    exists |= record_type != RecordType::Cname;
                    for value in values {
                        cut |= !answers.add(value);
                    }
                }
            }
        }
        match (no_name, exists) {
            // The servers contradict each other.
            (true, true) => Err(None),
            (true, false) => Ok((Rcode::Nxdomain, None, answers)),
            (false, _) => Ok((Rcode::Noerror, cut.then_some(ResolveError::Limit), answers)),
        }
    }

    /// Looks one type up, along the CNAME chain of the name. `depth` is 0 for the name of the
    /// request, and one more for each server name whose address another lookup needs.
    fn lookup<'a>(
        &'a self,
        name: &'a Name,
        rr_type: RrType,
        budget: &'a mut Budget,
        depth: usize,
    ) -> Lookup<'a> {
        Box::pin(async move {
            let mut chain = vec![name.clone()];
            let mut smallest = u32::MAX;
            loop {
                let (links, end, ttl) = self.ask(&chain, rr_type, budget, depth).await?;
                chain.extend(links);
                smallest = smallest.min(ttl);
                if let Some(end) = end {
                    return Ok(Found { end, ttl: smallest });
                }
            }
        })
    }

    /// Asks for the last name of the chain, from its closest known zone down to a zone that answers.
    async fn ask(
        &self,
        chain: &[Name],
        rr_type: RrType,
        budget: &mut Budget,
        depth: usize,
    ) -> Result<(Vec<Name>, Option<End>, u32), Failure> {
        let mut zone = self.closest_zone(chain.last().unwrap_or(&Name::root()));
        self.walk(&mut zone, chain, rr_type, budget, depth).await
    }

    /// Asks for the last name of the chain, from this zone down to a zone that answers. Also after a
    /// failure, `zone` is the last zone that the referrals led to.
    async fn walk(
        &self,
        zone: &mut Zone,
        chain: &[Name],
        rr_type: RrType,
        budget: &mut Budget,
        depth: usize,
    ) -> Result<(Vec<Name>, Option<End>, u32), Failure> {
        loop {
            let question = Question {
                zone,
                chain,
                rr_type,
                depth,
            };
            match self.ask_zone(question, budget).await? {
                Step::Answer { links, end, ttl } => return Ok((links, end, ttl)),
                Step::Referral(next) => {
                    if budget.referrals == MAX_REFERRALS {
                        return Err(Failure::Spent);
                    }
                    budget.referrals += 1;
                    self.cache().keep(&next);
                    *zone = next;
                }
            }
        }
    }

    /// Asks the servers of a zone one after the other, until one gives a usable reply: the known
    /// addresses first, IPv4 before IPv6 and those that gave no reply earlier in the request last,
    /// then in the same way the addresses that a lookup of the server names adds.
    async fn ask_zone(&self, question: Question<'_>, budget: &mut Budget) -> Result<Step, Failure> {
        let zone = question.zone;
        let mut progress = Progress::default();
        let ipv4 = zone.servers.iter().filter(|server| server.is_ipv4());
        let ipv6 = zone.servers.iter().filter(|server| server.is_ipv6());
        for &server in ipv4.chain(ipv6) {
            let step = self.try_server(server, question, budget, &mut progress);
            if let Some(step) = step.await? {
                return Ok(step);
            }
        }
        // Before the lookups, which can use up the queries and the referrals of the request.
        if let Some(step) = self.try_last(question, budget, &mut progress).await? {
            return Ok(step);
        }
        if budget.open.contains(&zone.name) {
            progress.rest.limited = true;
        } else {
            budget.open.push(zone.name.clone());
            let step = self.try_names(question, budget, &mut progress).await;
            budget.open.pop();
            if let Some(step) = step? {
                return Ok(step);
            }
            if let Some(step) = self.try_last(question, budget, &mut progress).await? {
                return Ok(step);
            }
        }
        let trouble = progress.asked.unwrap_or(progress.rest);
        Err(Failure::Lookup(trouble.error()))
    }

    /// Asks the servers that were left for last, because they gave no reply earlier in the request.
    async fn try_last(
        &self,
        question: Question<'_>,
        budget: &mut Budget,
        progress: &mut Progress,
    ) -> Result<Option<Step>, Failure> {
        for server in std::mem::take(&mut progress.last) {
            // The address of a server name is not worth a second wait.
            if question.depth > 0 {
                let asked = progress.asked.get_or_insert_default();
                asked.note(Some(ResolveError::Timeout));
                continue;
            }
            budget.silent.remove(&server);
            let step = self.try_server(server, question, budget, progress);
            if let Some(step) = step.await? {
                return Ok(Some(step));
            }
        }
        Ok(None)
    }

    /// Looks up the names of the zone's servers, one at a time, and asks the addresses that were
    /// not tried yet. Also a name with a known address is looked up: that address did not help, and
    /// the name can have others.
    async fn try_names(
        &self,
        question: Question<'_>,
        budget: &mut Budget,
        progress: &mut Progress,
    ) -> Result<Option<Step>, Failure> {
        let Question { zone, depth, .. } = question;
        for ns in &zone.ns {
            if depth == MAX_DEPTH {
                progress.rest.limited = true;
                break;
            }
            if let Some((tried, trouble)) = budget.missing.get(ns)
                && *tried <= depth
            {
                progress.rest.merge(*trouble);
                continue;
            }
            let mut missing = Trouble::default();
            let mut has_address = false;
            for address_type in [RrType::A, RrType::AAAA] {
                let found = match self.lookup(ns, address_type, budget, depth + 1).await {
                    Ok(found) => found,
                    Err(Failure::Spent) => return Err(Failure::Spent),
                    Err(Failure::Lookup(error)) => {
                        missing.note(error);
                        continue;
                    }
                };
                let End::Records(values) = found.end else {
                    missing.note(None);
                    continue;
                };
                has_address = true;
                let servers: Vec<SocketAddr> = values
                    .iter()
                    .filter_map(|value| match value {
                        Value::Address(address) => Some(dns_socket(*address)),
                        _ => None,
                    })
                    .take(MAX_SERVERS)
                    .collect();
                for &server in &servers {
                    let step = self.try_server(server, question, budget, progress);
                    if let Some(step) = step.await? {
                        self.cache()
                            .keep_servers(&zone.name, server, &servers, found.ttl);
                        return Ok(Some(step));
                    }
                }
            }
            if !has_address {
                budget.missing.insert(ns.clone(), (depth, missing));
                progress.rest.merge(missing);
            }
        }
        Ok(None)
    }

    /// Asks one server, unless this question went to it already. A server that gave no reply
    /// earlier in the request is left for last.
    async fn try_server(
        &self,
        server: SocketAddr,
        question: Question<'_>,
        budget: &mut Budget,
        progress: &mut Progress,
    ) -> Result<Option<Step>, Failure> {
        if progress.tried.contains(&server) {
            return Ok(None);
        }
        if budget.silent.contains(&server) {
            if !progress.last.contains(&server) {
                progress.last.push(server);
            }
            return Ok(None);
        }
        progress.tried.push(server);
        match self.ask_server(server, question, budget).await? {
            Asked::Step(step) => return Ok(Some(step)),
            Asked::Passed(error) => {
                if error == Some(ResolveError::Timeout) {
                    budget.silent.insert(server);
                }
                progress.asked.get_or_insert_default().note(error);
            }
            Asked::Reserved => progress.rest.limited = true,
        }
        Ok(None)
    }

    /// Sends one query to one server, when the policy allows its address.
    async fn ask_server(
        &self,
        server: SocketAddr,
        question: Question<'_>,
        budget: &mut Budget,
    ) -> Result<Asked, Failure> {
        let Some(socket) = self.allowed_socket(server) else {
            return Ok(Asked::Reserved);
        };
        if budget.queries == MAX_QUERIES {
            return Err(Failure::Spent);
        }
        budget.queries += 1;
        let Question {
            zone,
            chain,
            rr_type,
            ..
        } = question;
        let name = chain.last().cloned().unwrap_or_default();
        let reply = match self.send(socket, name, rr_type).await {
            Ok(reply) => reply,
            Err(NoReply::Malformed) => {
                return Ok(Asked::Passed(Some(ResolveError::Malformed)));
            }
            Err(NoReply::Nothing | NoReply::Truncated) => {
                return Ok(Asked::Passed(Some(ResolveError::Timeout)));
            }
        };
        match read_reply(&reply, &zone.name, chain, rr_type) {
            Ok(step) => Ok(Asked::Step(step)),
            Err(Unusable::PassOver(error)) => Ok(Asked::Passed(error)),
            Err(Unusable::Chain) => Err(Failure::Lookup(Some(ResolveError::Limit))),
        }
    }

    /// Where a query for the server goes, or `None` when the policy refuses its address.
    fn allowed_socket(&self, server: SocketAddr) -> Option<SocketAddr> {
        let socket = self.config.socket(server);
        let policy = self.config.policy;
        (policy.allows(server.ip()) && policy.allows(socket.ip())).then_some(socket)
    }

    /// Sends one query, when its turn has come, and waits for the reply.
    async fn send(
        &self,
        socket: SocketAddr,
        name: Name,
        rr_type: RrType,
    ) -> Result<Message, NoReply> {
        if let Some(pace) = &self.config.pace {
            pace.wait().await;
        }
        exchange(socket, &Query::query(name, rr_type), self.config.query_time).await
    }

    /// The longest time of a request.
    pub(crate) fn request_time(&self) -> Duration {
        self.config.request_time
    }

    /// The authoritative servers of the zone that the name is in. A server that only the delegation
    /// or only the zone itself names counts too.
    ///
    /// The referrals end in a zone Z. It can still serve a zone below it, whose cut no referral
    /// shows, so its servers are asked for the NS records of the name and of each parent up to Z.
    /// The first name that has some is the zone. When not even Z has some, the names of its
    /// delegation are all that is known, and they can be incomplete.
    pub(crate) async fn name_servers(&self, name: &Name, budget: &mut Budget) -> NameServers {
        let mut zone = self.closest_zone(name);
        let mut asked = name.clone();
        let (own, failure) = loop {
            budget.referrals = 0;
            let chain = std::slice::from_ref(&asked);
            match self.walk(&mut zone, chain, RrType::NS, budget, 0).await {
                Err(failure) => break (Vec::new(), Some(failure)),
                Ok((links, Some(End::Records(values)), _)) if links.is_empty() => {
                    break (values, None);
                }
                Ok(_) if asked == zone.name => break (Vec::new(), None),
                Ok(_) => asked = asked.base_name(),
            }
            if asked.is_root() {
                break (Vec::new(), None);
            }
        };
        let mut servers = NameServers {
            zone: asked,
            names: Vec::new(),
            error: None,
        };
        if let Some(failure) = failure {
            let spent = matches!(failure, Failure::Spent);
            servers.error = Some(failure.into());
            // Only the delegation of the name itself says which zone it is in.
            if spent || zone.name != *name {
                servers.zone = Name::root();
                return servers;
            }
        }
        for value in own {
            if let Value::Ns(name) = value
                && !servers.names.contains(&name)
            {
                servers.names.push(name);
            }
        }
        // The servers of a zone below the root replied, and named no server of it.
        if servers.names.is_empty() && !servers.zone.is_root() {
            servers.error.get_or_insert(ProofError::Servfail);
        }
        if servers.zone == zone.name {
            for name in &zone.ns {
                match name_text(name) {
                    Some(name) if servers.names.contains(&name) => {}
                    Some(name) => servers.names.push(name),
                    None => {
                        servers.error.get_or_insert(ProofError::Malformed);
                    }
                }
            }
        }
        servers
    }

    /// The addresses of a server name, its two families looked up apart. A server that gave no reply
    /// earlier in the request is not asked again.
    pub(crate) async fn addresses(
        &self,
        name: &str,
        budget: &mut Budget,
    ) -> Result<Addresses, Spent> {
        let mut addresses = Addresses::default();
        let Ok(name) = wire_name(name) else {
            addresses.failed = true;
            return Ok(addresses);
        };
        budget.referrals = 0;
        for family in [RrType::A, RrType::AAAA] {
            match self.lookup(&name, family, budget, 1).await {
                Ok(Found {
                    end: End::Records(values),
                    ..
                }) => {
                    for value in values {
                        if let Value::Address(address) = value
                            && !addresses.known.contains(&address)
                        {
                            addresses.known.push(address);
                        }
                    }
                }
                Ok(_) => {}
                Err(Failure::Lookup(_)) => addresses.failed = true,
                Err(Failure::Spent) => return Err(Spent),
            }
        }
        Ok(addresses)
    }

    /// Asks one server of the zone for the TXT records of the name. No answer of another server
    /// stands in for its own, and nothing of it is kept.
    pub(crate) async fn txt_of(&self, server: IpAddr, zone: &Name, name: &Name) -> TxtReply {
        let Some(socket) = self.allowed_socket(dns_socket(server)) else {
            return TxtReply::Silent;
        };
        let reply = match self.send(socket, name.clone(), RrType::TXT).await {
            Ok(reply) => reply,
            Err(NoReply::Nothing) => return TxtReply::Silent,
            Err(NoReply::Malformed | NoReply::Truncated) => return TxtReply::Texts(Vec::new()),
        };
        let chain = std::slice::from_ref(name);
        let Ok(Step::Answer { links, end, .. }) = read_reply(&reply, zone, chain, RrType::TXT)
        else {
            return TxtReply::Texts(Vec::new());
        };
        if let Some(link) = links.first() {
            return name_text(link).map_or(TxtReply::Texts(Vec::new()), TxtReply::Link);
        }
        // A record in a reply that denies its name proves nothing.
        if reply.metadata.response_code == ResponseCode::NXDomain {
            return TxtReply::Texts(Vec::new());
        }
        let Some(End::Records(values)) = end else {
            return TxtReply::Texts(Vec::new());
        };
        let text = |value| match value {
            Value::Txt(text) => Some(text),
            _ => None,
        };
        TxtReply::Texts(values.into_iter().filter_map(text).collect())
    }

    /// Asks one server of the zone for the records of the last name of a CNAME chain. No answer of
    /// another server stands in for its own, and nothing of it is kept. A record that the reply
    /// repeats comes once.
    pub(crate) async fn records_of(
        &self,
        server: IpAddr,
        zone: &Name,
        chain: &[Name],
        rr_type: RrType,
    ) -> ServerReply {
        let Some(socket) = self.allowed_socket(dns_socket(server)) else {
            return ServerReply::Silent;
        };
        let name = chain.last().cloned().unwrap_or_default();
        let mut reply = match self.send(socket, name, rr_type).await {
            Ok(reply) => reply,
            Err(NoReply::Nothing) => return ServerReply::Silent,
            Err(NoReply::Malformed) => return ServerReply::Bad(Some(ResolveError::Malformed)),
            Err(NoReply::Truncated) => return ServerReply::Bad(Some(ResolveError::Timeout)),
        };
        // By the data of the records, since two of them can have one value: `read_value` joins the
        // strings of a TXT record.
        let mut seen = HashSet::new();
        reply.answers.retain(|record| {
            seen.insert((record.name.clone(), record.dns_class, record.data.clone()))
        });
        match read_reply(&reply, zone, chain, rr_type) {
            Ok(Step::Answer { links, end, .. }) => match (links.into_iter().next(), end) {
                (Some(link), _) => ServerReply::Said(Said::Link(link)),
                (None, Some(end)) => ServerReply::Said(Said::End(end)),
                (None, None) => ServerReply::Bad(None),
            },
            Ok(Step::Referral(_)) => ServerReply::Bad(None),
            Err(Unusable::PassOver(error)) => ServerReply::Bad(error),
            Err(Unusable::Chain) => ServerReply::Bad(Some(ResolveError::Limit)),
        }
    }

    /// The zone closest to the name whose servers are known. That is the root at the least.
    fn closest_zone(&self, name: &Name) -> Zone {
        self.cache().closest(name).unwrap_or_else(|| Zone {
            name: Name::root(),
            ns: Vec::new(),
            servers: self.config.roots.clone(),
            expires: Instant::now(),
        })
    }
}

impl Failure {
    fn error(self) -> Option<ResolveError> {
        match self {
            Failure::Lookup(error) => error,
            Failure::Spent => Some(ResolveError::Limit),
        }
    }
}

impl From<Failure> for ProofError {
    fn from(failure: Failure) -> Self {
        match failure.error() {
            Some(ResolveError::Timeout) => ProofError::Timeout,
            Some(ResolveError::Malformed) => ProofError::Malformed,
            Some(ResolveError::Limit) => ProofError::Limit,
            None | Some(ResolveError::Disagree) => ProofError::Servfail,
        }
    }
}

/// The name of a message as the resolver works with it.
pub(crate) fn wire_name(name: &str) -> Result<Name, ProtoError> {
    Name::from_labels(name.split('.').map(str::as_bytes))
}

/// The name whose PTR record holds the reverse name of an address, in the form of [`valid_name`].
pub fn reverse_name(address: IpAddr) -> String {
    let name = Name::from(address).to_ascii();
    name.trim_end_matches('.').to_owned()
}

fn expiry(ttl: u32) -> Instant {
    Instant::now() + Duration::from_secs(ttl.into()).min(MAX_ZONE_TIME)
}

pub(crate) fn wire_type(record_type: RecordType) -> RrType {
    match record_type {
        RecordType::A => RrType::A,
        RecordType::Aaaa => RrType::AAAA,
        RecordType::Cname => RrType::CNAME,
        RecordType::Mx => RrType::MX,
        RecordType::Ns => RrType::NS,
        RecordType::Txt => RrType::TXT,
        RecordType::Caa => RrType::CAA,
        RecordType::Ptr => RrType::PTR,
    }
}

/// Why a server gave no reply to a query.
#[derive(Debug)]
enum NoReply {
    /// Nothing came, or the connection failed.
    Nothing,
    /// The reply does not parse, or breaks a size limit.
    Malformed,
    /// A truncated reply came over UDP, and no whole one over TCP.
    Truncated,
}

impl From<io::Error> for NoReply {
    fn from(_: io::Error) -> Self {
        NoReply::Nothing
    }
}

/// What a received message is to the query that waits.
enum Received {
    /// Not a reply to it.
    Other,
    Malformed,
    /// A reply to it that did not fit.
    Truncated,
    Reply(Box<Message>),
}

/// Sends the query and waits for its reply, over UDP and, after a truncated reply, over TCP. While
/// no reply comes, it sends the same datagram again at the times of [`REPEATS`], since one can get
/// lost. The wait ends after `limit`, over both.
async fn exchange(server: SocketAddr, query: &Query, limit: Duration) -> Result<Message, NoReply> {
    let end = Instant::now() + limit;
    let id: u16 = rand::random();
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.add_query(query.clone());
    let mut edns = Edns::new();
    edns.set_max_payload(UDP_SIZE);
    message.set_edns(edns);
    let bytes = message.to_vec().map_err(|_| NoReply::Malformed)?;

    let over_udp = exchange_udp(server, query, id, &bytes, limit);
    if let Some(reply) = timeout_at(end, over_udp)
        .await
        .unwrap_or(Err(NoReply::Nothing))?
    {
        return Ok(reply);
    }
    match timeout_at(end, exchange_tcp(server, query, id, &bytes)).await {
        Ok(Err(NoReply::Nothing)) | Err(_) => Err(NoReply::Truncated),
        Ok(result) => result,
    }
}

/// The exchange over UDP. `None` is a truncated reply.
async fn exchange_udp(
    server: SocketAddr,
    query: &Query,
    id: u16,
    bytes: &[u8],
    limit: Duration,
) -> Result<Option<Message>, NoReply> {
    let socket = bind_random_port(server).await?;
    // From here on, the system drops a datagram of another sender, and reports a closed port.
    socket.connect(server).await?;
    let start = Instant::now();
    socket.send(bytes).await?;
    let mut repeats = REPEATS.iter().map(|fifths| start + limit * *fifths / 5);
    let mut repeat = repeats.next();
    // One byte more than a reply can have, to see that it is too long.
    let mut buffer = [0; UDP_SIZE as usize + 1];
    loop {
        let receive = socket.recv_from(&mut buffer);
        let received = match repeat {
            Some(at) => timeout_at(at, receive).await,
            None => Ok(receive.await),
        };
        let Ok(received) = received else {
            socket.send(bytes).await?;
            repeat = repeats.next();
            continue;
        };
        let (length, sender) = received?;
        // A datagram that came before `connect` can have another sender.
        if (sender.ip(), sender.port()) != (server.ip(), server.port()) {
            continue;
        }
        let received = read_message(&buffer[..length], id, query);
        match received {
            Received::Other => {}
            _ if length > UDP_SIZE.into() => return Err(NoReply::Malformed),
            Received::Malformed => return Err(NoReply::Malformed),
            Received::Truncated => return Ok(None),
            Received::Reply(reply) => return Ok(Some(*reply)),
        }
    }
}

async fn exchange_tcp(
    server: SocketAddr,
    query: &Query,
    id: u16,
    bytes: &[u8],
) -> Result<Message, NoReply> {
    let mut stream = TcpStream::connect(server).await?;
    let mut framed = u16::try_from(bytes.len())
        .map_err(|_| NoReply::Malformed)?
        .to_be_bytes()
        .to_vec();
    framed.extend(bytes);
    stream.write_all(&framed).await?;
    loop {
        let mut reply = vec![0; stream.read_u16().await?.into()];
        stream.read_exact(&mut reply).await?;
        match read_message(&reply, id, query) {
            Received::Other => {}
            // Over TCP, nothing has to be cut.
            Received::Malformed | Received::Truncated => return Err(NoReply::Malformed),
            Received::Reply(reply) => return Ok(*reply),
        }
    }
}

/// A UDP socket on a random port, of the address family of the server.
async fn bind_random_port(server: SocketAddr) -> io::Result<UdpSocket> {
    let any: IpAddr = match server {
        SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let mut result = Err(ErrorKind::AddrInUse.into());
    for _ in 0..BIND_TRIES {
        let port = rand::random_range(1024..=u16::MAX);
        result = UdpSocket::bind((any, port)).await;
        match &result {
            Err(error) if error.kind() == ErrorKind::AddrInUse => {}
            _ => break,
        }
    }
    result
}

/// Holds a message against the query: its id, that it is a response, and its question.
fn read_message(bytes: &[u8], id: u16, query: &Query) -> Received {
    if bytes.first_chunk() != Some(&id.to_be_bytes()) {
        return Received::Other;
    }
    let mut decoder = BinDecoder::new(bytes);
    let Ok(header) = Header::read(&mut decoder) else {
        return Received::Malformed;
    };
    if header.metadata.message_type != MessageType::Response
        || header.metadata.op_code != OpCode::Query
    {
        return Received::Other;
    }
    let Ok(questions) = Message::read_queries(&mut decoder, header.counts.queries.into()) else {
        return Received::Malformed;
    };
    // `Name` compares without case.
    if questions != std::slice::from_ref(query) {
        return Received::Other;
    }
    // A truncated message can end inside a record, so only its head is read.
    if header.metadata.truncation {
        return Received::Truncated;
    }
    match Message::from_vec(bytes) {
        Ok(message) => Received::Reply(Box::new(message)),
        Err(_) => Received::Malformed,
    }
}

/// Why a reply leads no further.
enum Unusable {
    /// Ask the next server.
    PassOver(Option<ResolveError>),
    /// The CNAME chain is too long or a loop.
    Chain,
}

/// Reads a reply of a server of `zone` to a query for the last name of `chain`.
fn read_reply(
    reply: &Message,
    zone: &Name,
    chain: &[Name],
    rr_type: RrType,
) -> Result<Step, Unusable> {
    let asked = chain.last().cloned().unwrap_or_default();
    let no_name = match reply.metadata.response_code {
        ResponseCode::NoError => false,
        ResponseCode::NXDomain => true,
        _ => return Err(Unusable::PassOver(None)),
    };
    // The records that the server may speak for.
    let records = |section: &'_ [Record]| -> Vec<Record> {
        let own = |record: &&Record| record.dns_class == DNSClass::IN && zone.zone_of(&record.name);
        section.iter().filter(own).cloned().collect()
    };
    let answers = records(&reply.answers);
    let soas: Vec<Name> = records(&reply.authorities)
        .into_iter()
        .filter(|record| record.record_type() == RrType::SOA)
        .map(|record| record.name)
        .collect();
    let has_soa = reply
        .authorities
        .iter()
        .any(|record| record.record_type() == RrType::SOA);
    let authoritative = reply.metadata.authoritative;
    let speaks_of = |name: &Name| {
        answers.iter().any(|record| {
            record.name == *name
                && (record.record_type() == rr_type || record.record_type() == RrType::CNAME)
        })
    };
    if !no_name
        && (!authoritative || (!has_soa && !speaks_of(&asked)))
        && let Some(next) = read_referral(reply, zone, &asked)
    {
        return Ok(Step::Referral(next));
    }
    if !authoritative {
        return Err(Unusable::PassOver(None));
    }

    let mut links: Vec<Name> = Vec::new();
    let mut ttl = u32::MAX;
    loop {
        let last = links.last().unwrap_or(&asked);
        let of_last = || answers.iter().filter(|record| record.name == *last);
        let mut values = Vec::new();
        for record in of_last().filter(|record| record.record_type() == rr_type) {
            ttl = ttl.min(record.ttl);
            let malformed = Unusable::PassOver(Some(ResolveError::Malformed));
            values.push(read_value(&record.data).ok_or(malformed)?);
        }
        if !values.is_empty() {
            return Ok(Step::Answer {
                links,
                end: Some(End::Records(values)),
                ttl,
            });
        }
        let link = of_last().find_map(|record| match &record.data {
            RData::CNAME(target) => Some((target.0.clone(), record.ttl)),
            _ => None,
        });
        let Some((target, link_ttl)) = link else {
            break;
        };
        // The chain starts with the name itself, which is no link.
        let too_long = chain.len() + links.len() > MAX_LINKS;
        if too_long || chain.contains(&target) || links.contains(&target) {
            return Err(Unusable::Chain);
        }
        ttl = ttl.min(link_ttl);
        links.push(target);
    }
    // The server speaks for the end of a chain only with a proof. Without a link, it speaks for the
    // name that it was asked for.
    let last = links.last().unwrap_or(&asked);
    let proved = links.is_empty() || soas.iter().any(|owner| owner.zone_of(last));
    let end = proved.then_some(if no_name { End::NoName } else { End::Empty });
    Ok(Step::Answer { links, end, ttl })
}

/// The zone cut that a reply names: strictly below the zone of the server that replied, and the
/// name or a parent of it. The closest one to the name counts.
fn read_referral(reply: &Message, zone: &Name, name: &Name) -> Option<Zone> {
    let below = |record: &&Record| {
        record.dns_class == DNSClass::IN
            && record.record_type() == RrType::NS
            && record.name != *zone
            && zone.zone_of(&record.name)
            && record.name.zone_of(name)
    };
    let cut = reply
        .authorities
        .iter()
        .filter(below)
        .max_by_key(|record| record.name.iter().len())?;
    let mut ttl = u32::MAX;
    let mut ns: Vec<Name> = Vec::new();
    for record in reply.authorities.iter().filter(below) {
        if let RData::NS(target) = &record.data
            && record.name == cut.name
            && !ns.contains(&target.0)
            && ns.len() < MAX_SERVERS
        {
            ttl = ttl.min(record.ttl);
            ns.push(target.0.clone());
        }
    }
    // Glue counts for these names only, and only from a server that is responsible for them.
    let mut servers = Vec::new();
    for record in &reply.additionals {
        let address: IpAddr = match &record.data {
            RData::A(address) => address.0.into(),
            RData::AAAA(address) => address.0.into(),
            _ => continue,
        };
        if record.dns_class == DNSClass::IN
            && ns.contains(&record.name)
            && zone.zone_of(&record.name)
            && servers.len() < MAX_SERVERS
        {
            ttl = ttl.min(record.ttl);
            servers.push(dns_socket(address));
        }
    }
    Some(Zone {
        name: cut.name.clone(),
        ns,
        servers,
        expires: expiry(ttl),
    })
}

/// The value of a record as the response carries it. None when a name in it has another form.
fn read_value(data: &RData) -> Option<Value> {
    Some(match data {
        RData::A(address) => Value::Address(address.0.into()),
        RData::AAAA(address) => Value::Address(address.0.into()),
        RData::CNAME(name) => Value::Cname(name_text(&name.0)?),
        RData::NS(name) => Value::Ns(name_text(&name.0)?),
        RData::PTR(name) => Value::Ptr(name_text(&name.0)?),
        RData::MX(mx) => Value::Mx(Mx {
            preference: mx.preference,
            exchange: if mx.exchange.is_root() {
                ".".to_owned()
            } else {
                name_text(&mx.exchange)?
            },
        }),
        RData::TXT(txt) => Value::Txt(cut_text(&txt.txt_data.concat())),
        RData::CAA(caa) => Value::Caa(Caa {
            flags: u8::from(caa.issuer_critical) << 7 | caa.reserved_flags,
            tag: caa.tag.clone(),
            value: cut_text(&caa.value),
        }),
        _ => return None,
    })
}

/// The name in lower case, without a trailing dot, when it has the form of the messages.
fn name_text(name: &Name) -> Option<String> {
    let labels: Vec<&str> = name
        .iter()
        .map(std::str::from_utf8)
        .collect::<Result<_, _>>()
        .ok()?;
    // A dot inside a label would read as two labels.
    if labels.iter().any(|label| label.contains('.')) {
        return None;
    }
    let text = labels.join(".").to_ascii_lowercase();
    valid_name(&text).then_some(text)
}

/// The bytes as text, cut to the limit of a text value between two characters.
fn cut_text(bytes: &[u8]) -> String {
    let mut text = String::from_utf8_lossy(bytes).into_owned();
    text.truncate(text.floor_char_boundary(MAX_TEXT));
    text
}

#[cfg(test)]
mod generated_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn zone(name: &str, ttl: u32) -> Zone {
        Zone {
            name: Name::from_ascii(name).expect("name"),
            ns: Vec::new(),
            servers: Vec::new(),
            expires: expiry(ttl),
        }
    }

    #[test]
    fn the_cache_has_a_cap_and_keeps_no_expired_zone() {
        let config = ResolverConfig::new([], Policy::standard());
        let resolver = Resolver::new(config);
        let keep = |name: &str, ttl| resolver.cache().keep(&zone(name, ttl));
        keep("expired.test.", 0);
        assert!(resolver.cache().zones.is_empty());
        for n in 0..MAX_ZONES {
            keep(&format!("z{n}.test."), 60);
        }
        assert_eq!(resolver.cache().zones.len(), MAX_ZONES);
        keep("one-more.test.", 60);
        assert_eq!(resolver.cache().zones.len(), MAX_ZONES);
        let name = Name::from_ascii("one-more.test.").expect("name");
        assert!(resolver.closest_zone(&name).name.is_root());
        // A zone that is there can still be renewed.
        keep("Z1.test.", 7200);
        let name = Name::from_ascii("www.z1.test.").expect("name");
        let renewed = resolver.closest_zone(&name).expires;
        assert!(renewed > Instant::now() + Duration::from_secs(7000));
    }

    /// Zones with the most and the longest names that a referral can bring.
    fn largest_zones() -> impl Fn(usize) -> Zone {
        let long = |n: usize| {
            let labels = [
                format!("{n:0>60}"),
                "a".repeat(63),
                "b".repeat(63),
                "c".repeat(63),
            ];
            Name::from_labels(labels.iter().map(String::as_bytes)).expect("name")
        };
        let ns: Vec<Name> = (0..MAX_SERVERS).map(long).collect();
        let servers = (0..MAX_SERVERS).map(|n| dns_socket(Ipv6Addr::from(n as u128).into()));
        let servers: Vec<SocketAddr> = servers.collect();
        move |n| Zone {
            name: long(n),
            ns: ns.clone(),
            servers: servers.clone(),
            expires: expiry(3600),
        }
    }

    #[test]
    fn the_cache_has_a_cap_in_bytes() {
        let sum = |cache: &Cache| cache.zones.values().map(Zone::cost).sum::<usize>();
        let largest = largest_zones();
        let mut cache = Cache::default();
        for n in 0..MAX_ZONES {
            cache.keep(&largest(n));
        }
        let kept = cache.zones.len();
        assert!((1000..2000).contains(&kept), "{kept}");
        assert!(cache.bytes <= MAX_CACHE);
        assert!(cache.bytes + largest(0).cost() > MAX_CACHE);
        assert_eq!(cache.bytes, sum(&cache));

        // A renewed zone counts once, and new addresses count too.
        let first = largest(0);
        cache.keep(&first);
        assert_eq!((cache.zones.len(), cache.bytes), (kept, sum(&cache)));
        let helped = dns_socket(Ipv4Addr::LOCALHOST.into());
        cache.keep_servers(&first.name, helped, &[helped], 60);
        assert_eq!(cache.zones[&first.name].servers[0], helped);
        assert_eq!((cache.zones.len(), cache.bytes), (kept, sum(&cache)));

        // An expired zone makes room when its name is asked for.
        cache.keep_servers(&first.name, helped, &[helped], 0);
        assert!(cache.closest(&first.name).is_none());
        assert_eq!((cache.zones.len(), cache.bytes), (kept - 1, sum(&cache)));
        cache.keep(&largest(MAX_ZONES));
        assert_eq!(cache.zones.len(), kept);
    }

    #[test]
    fn a_zone_that_grows_past_the_cap_stays_as_it_was() {
        let largest = largest_zones();
        let mut cache = Cache::default();
        let small = zone("small.test.", 3600);
        cache.keep(&small);
        for n in 0..2000 {
            cache.keep(&largest(n));
        }
        // Fill the rest, so that less room is left than the addresses below take.
        for n in 0..100 {
            cache.keep(&zone(&format!("z{n}.test."), 3600));
        }
        let (kept, bytes) = (cache.zones.len(), cache.bytes);
        let found = &largest(0).servers;
        assert!(bytes + found.len() * size_of::<SocketAddr>() > MAX_CACHE);

        cache.keep_servers(&small.name, found[0], found, 60);
        assert_eq!(cache.zones[&small.name].servers, []);
        assert_eq!((cache.zones.len(), cache.bytes), (kept, bytes));
        assert!(cache.closest(&small.name).is_some());
    }

    #[test]
    fn expired_zones_make_room_in_a_full_cache() {
        let sum = |cache: &Cache| cache.zones.values().map(Zone::cost).sum::<usize>();
        // Full by its bytes, then full by its number of zones.
        let largest = largest_zones();
        let common = |n: usize| zone(&format!("z{n}.test."), 3600);
        let sources: [&dyn Fn(usize) -> Zone; 2] = [&largest, &common];
        for source in sources {
            let mut cache = Cache::default();
            for n in 0..MAX_ZONES {
                cache.keep(&source(n));
            }
            let kept = cache.zones.len();
            let more = source(MAX_ZONES);
            cache.keep(&more);
            assert!(!cache.zones.contains_key(&more.name));
            assert_eq!(cache.zones.len(), kept);

            let live = source(0).name;
            for zone in cache.zones.values_mut() {
                if zone.name != live {
                    zone.expires = Instant::now();
                }
            }
            cache.keep(&more);
            assert_eq!(cache.zones.len(), 2);
            assert!(cache.zones.contains_key(&live));
            assert!(cache.zones.contains_key(&more.name));
            assert_eq!(cache.bytes, sum(&cache));
        }
    }

    /// The zones of a run with 10,000 names, each with its own zone, fit.
    #[test]
    fn the_cap_in_bytes_leaves_room_for_common_zones() {
        let mut cache = Cache::default();
        for n in 0..MAX_ZONES {
            let mut zone = zone(&format!("customer-{n}.example.test."), 60);
            let ns = (0..4).map(|s| format!("ns-{s}.dns-provider.example.test."));
            zone.ns = ns
                .map(|name| Name::from_ascii(name).expect("name"))
                .collect();
            zone.servers = vec![dns_socket(Ipv4Addr::LOCALHOST.into()); 8];
            cache.keep(&zone);
        }
        assert_eq!(cache.zones.len(), MAX_ZONES);
    }

    #[test]
    fn a_zone_stays_two_hours_at_most() {
        let limit = Instant::now() + MAX_ZONE_TIME;
        assert!(expiry(u32::MAX) >= limit);
        assert!(expiry(u32::MAX) < limit + Duration::from_secs(60));
    }
}
