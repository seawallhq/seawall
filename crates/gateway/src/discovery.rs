//! The search for the hosts of a domain in a passive run: which names it asks for, what counts as a host,
//! and the record lines that the hosts get.
//!
//! [`Finder::search`] asks and judges, and [`Finder::write`] writes the lines through a function of the
//! caller. Neither knows the lookup service or the record: the caller hands over [`Ask`] and the hosts
//! that the record has.
//!
//! See docs/designs/domain_assessment.md, "Passive runs (part one)", "Outbound traffic" and "Record".

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::Duration;

use checks::outside::{OutsideCheck, OutsideLibrary};
use domain::classify::{Class, classify};
use domain::ct::Source;
use domain::data::{DATE, Providers, parse_date, providers};
use domain::dns::reverse_name;
use domain::hosts::{
    Change, Host, HostAddress, HostSource, Hosts, can_pass, certified, made_up_label, wildcard_name,
};
use domain::lookup::{
    self, Certificates, MAX_ENTRIES, Rcode, RecordType, ResolveError, Resolved, SourceState,
    valid_name,
};
use domain::mail::{Judged, Outcome, Reply, answered, cname_target};
use domain::net::Policy;
use domain::net::ipnet::IpNet;
use domain::reasons::Reason;
use serde_json::{Value, json};
use tokio::time::Instant;

use crate::passive::{CheckLine, OPEN, Question, ask_all, ask_records, exists, line, stopped_line};

/// The types that show whether a name is a host. Each is a request of its own, because a type that fails
/// also fails the other types of its request.
const TYPES: [RecordType; 3] = [RecordType::A, RecordType::Aaaa, RecordType::Cname];
/// The most links of an alias that a line holds: as many as the resolver follows.
const MAX_LINKS: usize = 8;
/// The last part of the time of a search, which only the questions about addresses can use. So names that
/// use up their time leave about 90 owners to each run, at one request a second.
const FACTS_TIME: Duration = Duration::from_secs(90);

/// What the search asks the lookup service.
pub(crate) trait Ask {
    fn resolve(&self, name: String, record: RecordType) -> impl Future<Output = Reply>;
    /// The names under the domain in the certificate logs.
    fn certificates(&self) -> impl Future<Output = Result<Certificates, Reason>>;
    /// The owner of an address, or the word that says why there is no answer.
    fn owner(&self, address: IpAddr) -> impl Future<Output = Result<Option<String>, String>>;
}

/// What the `outcome` line says about the search.
#[derive(Debug, PartialEq)]
pub(crate) struct Summary {
    /// The state of each certificate source.
    pub(crate) ct: Value,
    /// The answer of wildcard DNS, or null.
    pub(crate) wildcard_dns: Value,
    /// Why the test for wildcard DNS has no result.
    pub(crate) wildcard_reason: Option<Reason>,
    /// The counts of the hosts.
    pub(crate) hosts: Value,
}

/// The lines of one host, in the order of their writes. The check comes first: when a crash parts the
/// two, the next run compares with the old host and writes both again.
#[derive(Debug, PartialEq)]
pub(crate) struct HostLines {
    host: String,
    check: Option<CheckLine>,
    found: Option<Host>,
}

/// What a search found.
#[derive(Debug, PartialEq)]
pub(crate) struct Found {
    pub(crate) lines: Vec<HostLines>,
    pub(crate) summary: Summary,
    /// Whether the time ended before every answer was there.
    pub(crate) truncated: bool,
}

/// One record line of a host.
#[derive(Debug, PartialEq)]
pub(crate) enum HostLine {
    Check(CheckLine),
    Found(Host),
}

/// How the writes of the host lines ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Written {
    All,
    /// A stop ended them, and each check that is left has its line, as far as the time allowed.
    Stopped,
    /// The time ended first, and a host without a line stays as the record has it.
    Late,
    Failed,
}

/// The addresses of one family of a name.
#[derive(Debug, Default, PartialEq)]
struct Addresses {
    list: BTreeSet<IpAddr>,
    /// The resolver cut the list, so it shows no address that is missing.
    cut: bool,
}

/// What DNS says about one name, type by type.
struct Answers {
    a: Result<Addresses, Reason>,
    aaaa: Result<Addresses, Reason>,
    cname: Result<Option<String>, Reason>,
    /// The address queries say that the name, or the end of its alias, does not exist.
    missing: bool,
}

impl Answers {
    /// Merges the replies for A, AAAA and CNAME. When one type shows that the name exists, a type that
    /// denies it comes from a server that contradicts the others, so that type failed. A reply with an
    /// alias shows nothing about it, because the address types then speak of the end of the alias.
    fn merge(mut replies: [Reply; 3]) -> Self {
        let has_alias = |r: &Reply| {
            r.as_ref()
                .is_ok_and(|r| matches!(r.answers.cname, Some(Some(_))))
        };
        let shows = |r: &Reply| exists(r) == Some(true) && !has_alias(r);
        let there = replies.iter().any(shows);
        for reply in &mut replies {
            if there && exists(reply) == Some(false) {
                *reply = Err(Reason::Servfail);
            }
        }
        let [a, aaaa, cname] = &replies;
        Answers {
            a: addresses(a, |answers| Some(ips(answers.a.as_ref()?))),
            aaaa: addresses(aaaa, |answers| Some(ips(answers.aaaa.as_ref()?))),
            cname: answered(cname)
                .and_then(|resolved| resolved.answers.cname.clone().ok_or(Reason::NoAnswer)),
            missing: exists(a) == Some(false),
        }
    }

    /// The reason of each type that failed.
    fn failures(&self) -> impl Iterator<Item = Reason> {
        let (a, aaaa) = (self.a.as_ref().err(), self.aaaa.as_ref().err());
        [a, aaaa, self.cname.as_ref().err()]
            .into_iter()
            .flatten()
            .copied()
    }

    fn failure(&self) -> Option<Reason> {
        self.failures().next()
    }

    /// Whether the time ended before each type had its answer.
    fn is_late(&self) -> bool {
        self.failures().any(|reason| reason == Reason::TimeLimit)
    }

    /// Whether a type gave an address or an alias.
    fn shows_host(&self) -> bool {
        let some = |family: &Result<Addresses, _>| {
            let addresses = family.as_ref();
            addresses.is_ok_and(|addresses| !addresses.list.is_empty())
        };
        some(&self.a) || some(&self.aaaa) || self.alias().is_some()
    }

    fn alias(&self) -> Option<&String> {
        self.cname.as_ref().ok()?.as_ref()
    }

    /// Whether this answer equals the one of wildcard DNS. Two answers with an alias are equal when it is
    /// the same alias. A type that failed is not compared.
    fn equals(&self, wildcard: &Answers) -> bool {
        if self.cname.is_ok() {
            match (self.alias(), wildcard.alias()) {
                (None, None) => {}
                (own, other) => return own == other,
            }
        }
        let same = |own: &Result<Addresses, _>, other: &Result<Addresses, _>| match (own, other) {
            (Ok(own), Ok(other)) => own.list == other.list || own.cut && other.cut,
            _ => true,
        };
        same(&self.a, &wildcard.a) && same(&self.aaaa, &wildcard.aaaa)
    }

    /// The addresses of the host. A type that failed keeps those of the last line.
    fn addresses(&self, last: Option<&Host>) -> BTreeSet<IpAddr> {
        let of = |family: &Result<Addresses, _>, is_own: fn(&IpAddr) -> bool| {
            let last = last.into_iter().flat_map(|host| &host.addresses);
            let last: BTreeSet<IpAddr> = last.map(|a| a.address).filter(is_own).collect();
            match family {
                Err(_) => last,
                Ok(now) if !now.cut => now.list.clone(),
                // A cut list shows no address that is gone, so the last ones stay. A list that was full
                // stays as it is, or a set that rotates would grow in each run.
                Ok(_) if last.len() >= MAX_ENTRIES => last,
                Ok(now) => &last | &now.list,
            }
        };
        let mut all = of(&self.a, IpAddr::is_ipv4);
        all.extend(of(&self.aaaa, IpAddr::is_ipv6));
        all
    }

    /// The reply that `cname_target` judges: one for all three types.
    fn reply(&self, name: &str) -> Reply {
        let (a, aaaa) = (self.a.as_ref(), self.aaaa.as_ref());
        let (a, aaaa) = (a.map_err(|r| *r)?, aaaa.map_err(|r| *r)?);
        let cname = self.cname.clone()?;
        let mut answers = lookup::Answers {
            a: Some(Vec::new()),
            aaaa: Some(Vec::new()),
            cname: Some(cname),
            ..lookup::Answers::default()
        };
        for address in a.list.iter().chain(&aaaa.list) {
            match address {
                IpAddr::V4(address) => answers.a.get_or_insert_default().push(*address),
                IpAddr::V6(address) => answers.aaaa.get_or_insert_default().push(*address),
            }
        }
        Ok(Resolved {
            name: name.to_owned(),
            rcode: if self.missing {
                Rcode::Nxdomain
            } else {
                Rcode::Noerror
            },
            error: None,
            answers,
        })
    }
}

fn ips<T: Copy + Into<IpAddr>>(list: &[T]) -> BTreeSet<IpAddr> {
    list.iter().map(|address| (*address).into()).collect()
}

fn addresses(
    reply: &Reply,
    list: impl Fn(&lookup::Answers) -> Option<BTreeSet<IpAddr>>,
) -> Result<Addresses, Reason> {
    let resolved = answered(reply)?;
    Ok(Addresses {
        list: list(&resolved.answers).ok_or(Reason::NoAnswer)?,
        cut: resolved.error == Some(ResolveError::Limit),
    })
}

/// The result of the test for wildcard DNS.
enum Wildcard {
    None,
    /// What every made-up name answers.
    Answer(Answers),
    Failed(Reason),
}

/// Who owns an address and what its reverse name is, each with the reason when it is not known.
#[derive(Clone)]
struct Facts {
    owner: Result<Option<String>, String>,
    reverse: Result<Option<String>, String>,
}

impl Facts {
    /// The facts of a reserved address. A question about it would name a private address to a server on
    /// the internet, so nobody is asked.
    fn reserved() -> Self {
        Facts {
            owner: Err("no_registry".to_owned()),
            reverse: Err(Reason::AddressReserved.as_str().to_owned()),
        }
    }

    fn of(address: &HostAddress) -> Self {
        let fact = |value: &Option<String>, reason: &Option<String>| {
            reason.clone().map_or_else(|| Ok(value.clone()), Err)
        };
        Facts {
            owner: fact(&address.rdap_owner, &address.rdap_reason),
            reverse: fact(&address.reverse, &address.reverse_reason),
        }
    }
}

/// Whether a fact still needs a question.
fn is_open(fact: &Result<Option<String>, String>) -> bool {
    fact.as_ref().is_err_and(|reason| can_pass(reason))
}

/// The certificate search of one run.
struct Search {
    names: Option<Certificates>,
    /// The state of each source for the `outcome` line.
    states: Value,
    /// Each source that was asked gave its whole answer.
    whole: bool,
}

impl Search {
    fn new(answer: Result<Certificates, Reason>) -> Self {
        let certificates = match answer {
            Ok(certificates) => certificates,
            Err(reason) => {
                let failed = json!({
                    "state": "failed",
                    "reason": reason.as_str(),
                    "truncated": null,
                    "names": 0,
                });
                return Search {
                    names: None,
                    states: json!({ "crt.sh": failed, "certspotter": failed }),
                    whole: false,
                };
            }
        };
        let sources = &certificates.sources;
        let state = |state: SourceState, source: Source| {
            let names = certificates.names.iter();
            let count = names.filter(|name| name.sources.contains(&source)).count();
            let mut entry = json!(state);
            entry["names"] = json!(count);
            entry
        };
        let whole = |state| {
            matches!(
                state,
                SourceState::Ok { truncated: None } | SourceState::Off
            )
        };
        Search {
            states: json!({
                "crt.sh": state(sources.crtsh, Source::CrtSh),
                "certspotter": state(sources.certspotter, Source::CertSpotter),
            }),
            whole: whole(sources.crtsh) && whole(sources.certspotter),
            names: Some(certificates),
        }
    }

    /// Whether a wildcard certificate covers the host. A search that is not whole keeps the last word.
    fn covers(&self, host: &str, last: Option<&Host>) -> bool {
        let names = self.names.as_ref();
        names.is_some_and(|names| names.wildcard_covers(host))
            || !self.whole && last.is_some_and(|last| last.wildcard_certificate)
    }
}

/// The search for hosts and the data that it uses.
pub(crate) struct Finder {
    labels: Vec<String>,
    providers: Providers,
    /// The day of the provider list.
    pub(crate) provider_date: &'static str,
    /// The check of an alias to a name that does not exist.
    alias: OutsideCheck,
}

impl Finder {
    pub(crate) fn new(library: &OutsideLibrary) -> Result<Finder, String> {
        let alias = library
            .checks()
            .find(|check| check.observation().name == "cname_target");
        Ok(Finder {
            labels: library.labels().to_vec(),
            providers: providers().map_err(|e| format!("the provider list: {e}"))?,
            provider_date: parse_date(DATE)
                .map_err(|e| format!("the date of the provider list: {e}"))?,
            alias: alias.ok_or("no check reads cname_target")?.clone(),
        })
    }

    /// Searches for the hosts of a domain. `ranges` are its declared ranges, and `last` holds the hosts
    /// of the record. After `end`, nothing more is asked, and what has no answer then is as it was. The
    /// names end [`FACTS_TIME`] earlier. When the caller drops the call, the open requests are dropped
    /// with it.
    pub(crate) async fn search(
        &self,
        domain: &str,
        ranges: &[IpNet],
        last: &Hosts,
        end: Instant,
        ask: &impl Ask,
    ) -> Found {
        let names_end = end - FACTS_TIME;
        let made_up = format!("{}.{domain}", made_up_label());
        let mut answers = ask_names([made_up.clone()], names_end, ask).await;
        let Some(answers) = answers.remove(&made_up) else {
            unreachable!("an answer for each name");
        };
        let mut truncated = answers.is_late();
        // The alias of a wildcard is the alias of every name that is not listed, so it gets the check too.
        let check = (answers.alias().is_some() || last.has_wildcard_alias())
            .then(|| self.check(&made_up, &answers));
        let mut lines: Vec<HostLines> = check
            .into_iter()
            .map(|check| HostLines {
                host: wildcard_name(domain),
                check: Some(check),
                found: None,
            })
            .collect();
        let wildcard = match answers.failure() {
            Some(reason) => Wildcard::Failed(reason),
            None if answers.shows_host() => Wildcard::Answer(answers),
            None => Wildcard::None,
        };
        let certificates = ask_all(vec![()], 1, names_end, |()| ask.certificates())
            .await
            .pop();
        let certificates = certificates.flatten().unwrap_or(Err(Reason::TimeLimit));
        truncated |= matches!(certificates, Err(Reason::TimeLimit));
        let search = Search::new(certificates);

        let names = self.names(domain, &search, last);
        let answers = ask_names(in_order(domain, &names, last), names_end, ask).await;
        let mut hosts = BTreeMap::new();
        let mut gone = Vec::new();
        let mut unanswered = 0;
        for (name, sources) in names {
            let answer = &answers[&name];
            unanswered += usize::from(answer.failure().is_some());
            truncated |= answer.is_late();
            let present = last.get(&name).filter(|host| !host.gone);
            let guess = name != domain && !certified(&sources);
            let is_host = match &wildcard {
                // Only the test shows whether a label is a host of its own.
                Wildcard::Failed(_) if guess && present.is_none() => false,
                // Without a whole certificate search, a name that is missing there says nothing.
                Wildcard::Answer(all)
                    if guess
                        && answer.equals(all)
                        && (present.is_none() || answer.failure().is_none() && search.whole) =>
                {
                    false
                }
                _ => answer.shows_host() || present.is_some() && answer.failure().is_some(),
            };
            if is_host {
                hosts.insert(name, sources);
            } else if let Some(host) = present {
                gone.push((name, host));
            }
        }

        let mut placed = BTreeMap::new();
        for name in hosts.keys() {
            let present = last.get(name).filter(|host| !host.gone);
            placed.insert(name.clone(), answers[name].addresses(present));
        }
        let facts = self.facts(placed.values().flatten(), last, end, ask).await;
        truncated |= facts.values().any(|facts| {
            let late = |fact: &Result<_, String>| fact.as_ref().is_err_and(|r| r == "time_limit");
            late(&facts.owner) || late(&facts.reverse)
        });

        let (mut new, mut changed) = (0, 0);
        let found = hosts.len();
        for (name, mut sources) in hosts {
            let (answer, before) = (&answers[&name], last.get(&name));
            let present = before.filter(|host| !host.gone);
            if answer.shows_host() {
                sources.insert(HostSource::Dns);
            }
            let names = links(&name, &answers, present);
            let address = |address: &IpAddr| {
                let policy = Policy::standard();
                let class = classify(*address, &names[1..], ranges, &self.providers, policy);
                let Facts { owner, reverse } = facts[address].clone();
                HostAddress {
                    address: *address,
                    class: class.into(),
                    provider: match class {
                        Class::ThirdParty(provider) => Some(provider.to_owned()),
                        _ => None,
                    },
                    rdap_reason: owner.as_ref().err().cloned(),
                    rdap_owner: owner.ok().flatten(),
                    reverse_reason: reverse.as_ref().err().cloned(),
                    reverse: reverse.ok().flatten(),
                }
            };
            let addresses = placed[&name].iter().map(address).collect();
            let host = Host {
                cname: match &answer.cname {
                    Ok(alias) => alias.clone(),
                    Err(_) => present.and_then(|host| host.cname.clone()),
                },
                addresses,
                sources,
                wildcard_certificate: search.covers(&name, before),
                new: before.is_none(),
                gone: false,
                names,
            };
            let change = host.change(before);
            match change {
                Some(Change::New) => new += 1,
                Some(_) => changed += 1,
                None => {}
            }
            let was_alias = present.is_some_and(|host| host.cname.is_some());
            let check = (host.cname.is_some() || was_alias).then(|| self.check(&name, answer));
            lines.push(HostLines {
                host: name,
                check,
                found: change.is_some().then_some(host),
            });
        }
        let ended = gone.len();
        lines.extend(gone.into_iter().map(|(name, host)| HostLines {
            check: host.cname.is_some().then(|| self.no_alias()),
            found: Some(host.ended()),
            host: name,
        }));
        let (wildcard_dns, wildcard_reason) = match wildcard {
            Wildcard::None => (Value::Null, None),
            Wildcard::Failed(reason) => (Value::Null, Some(reason)),
            Wildcard::Answer(answers) => {
                let addresses = answers.addresses(None);
                let answer = json!({ "cname": answers.alias(), "addresses": addresses });
                (answer, None)
            }
        };
        Found {
            lines,
            summary: Summary {
                ct: search.states,
                wildcard_dns,
                wildcard_reason,
                hosts: json!({
                    "found": found,
                    "new": new,
                    "changed": changed,
                    "gone": ended,
                    "unanswered": unanswered,
                }),
            },
            truncated,
        }
    }

    /// The names to ask, each with where it comes from, now or in its last line: the domain, the names of
    /// the certificates, the labels under the domain, and the hosts of the record that are not gone.
    fn names(
        &self,
        domain: &str,
        search: &Search,
        last: &Hosts,
    ) -> BTreeMap<String, BTreeSet<HostSource>> {
        let mut names = BTreeMap::from([(domain.to_owned(), BTreeSet::new())]);
        for logged in search.names.iter().flat_map(|found| &found.names) {
            let sources: &mut BTreeSet<_> = names.entry(logged.name.clone()).or_default();
            sources.extend(
                logged
                    .sources
                    .iter()
                    .map(|source| HostSource::from(*source)),
            );
        }
        let labels = self.labels.iter().map(|label| format!("{label}.{domain}"));
        for name in labels.filter(|name| valid_name(name)) {
            names.entry(name).or_default().insert(HostSource::Label);
        }
        for (name, _) in last.present() {
            names.entry(name.to_owned()).or_default();
        }
        for (name, sources) in &mut names {
            sources.extend(last.get(name).into_iter().flat_map(|host| &host.sources));
        }
        names
    }

    /// The facts of each address. Those that the record has stay, unless a later question can answer
    /// what is missing.
    async fn facts(
        &self,
        addresses: impl Iterator<Item = &IpAddr>,
        last: &Hosts,
        end: Instant,
        ask: &impl Ask,
    ) -> BTreeMap<IpAddr, Facts> {
        let late = || Err(Reason::TimeLimit.as_str().to_owned());
        let mut facts: BTreeMap<IpAddr, Facts> = BTreeMap::new();
        for address in addresses {
            let unknown = || Facts {
                owner: late(),
                reverse: late(),
            };
            let reserved = !Policy::standard().allows(*address);
            let known = if reserved {
                Facts::reserved()
            } else {
                unknown()
            };
            facts.insert(*address, known);
        }
        for known in last.present().flat_map(|(_, host)| &host.addresses) {
            // Another build can have counted the address as reserved.
            let reserved =
                known.reverse_reason.as_deref() == Some(Reason::AddressReserved.as_str());
            if let Some(facts) = facts.get_mut(&known.address).filter(|_| !reserved) {
                let known = Facts::of(known);
                if is_open(&facts.owner) {
                    facts.owner = known.owner;
                }
                if is_open(&facts.reverse) {
                    facts.reverse = known.reverse;
                }
            }
        }
        let open = |fact: fn(&Facts) -> &Result<Option<String>, String>| -> Vec<IpAddr> {
            let open = facts.iter().filter(|(_, facts)| is_open(fact(facts)));
            open.map(|(address, _)| *address).collect()
        };
        let owners = open(|facts| &facts.owner);
        let reverses = open(|facts| &facts.reverse);
        // The registries get one request at a time, because the service starts one a second and more would
        // wait in it past the time of their request.
        let ptr = |address| ask.resolve(reverse_name(address), RecordType::Ptr);
        let (owned, reversed) = tokio::join!(
            ask_all(owners.clone(), 1, end, |address| ask.owner(address)),
            ask_all(reverses.clone(), OPEN - 1, end, ptr),
        );
        for (address, owner) in owners.into_iter().zip(owned) {
            if let Some(facts) = facts.get_mut(&address) {
                facts.owner = owner.unwrap_or_else(late);
            }
        }
        for (address, reply) in reverses.into_iter().zip(reversed) {
            if let Some(facts) = facts.get_mut(&address) {
                facts.reverse = reply.map_or_else(late, |reply| first_name(&reply));
            }
        }
        facts
    }

    /// The check line of a name that is an alias, or was one in the record.
    fn check(&self, name: &str, answer: &Answers) -> CheckLine {
        match &answer.cname {
            Ok(None) => self.no_alias(),
            _ => line(&self.alias, cname_target(&answer.reply(name))),
        }
    }

    /// The check line of a host that is no alias any more.
    fn no_alias(&self) -> CheckLine {
        let outcome = Outcome {
            result: Judged::NotChecked(Reason::NoCname),
            evidence: Vec::new(),
        };
        line(&self.alias, outcome)
    }

    /// Writes the lines of a search, one host after the other. It looks for a stop and for the end of
    /// the time before the first line of each host, so neither leaves a finding without its host. The
    /// first write that fails is the last one.
    pub(crate) fn write(
        &self,
        found: Vec<HostLines>,
        last: &Hosts,
        stopped: impl Fn() -> bool,
        late: impl Fn() -> bool,
        mut write: impl FnMut(&str, HostLine) -> bool,
    ) -> Written {
        let mut checked = BTreeSet::new();
        for HostLines { host, check, found } in found {
            if stopped() {
                return self.write_stopped(last, &checked, late, write);
            }
            if late() {
                return Written::Late;
            }
            let check = check.map(HostLine::Check);
            for line in check.into_iter().chain(found.map(HostLine::Found)) {
                let is_check = matches!(line, HostLine::Check(_));
                if !write(&host, line) {
                    return Written::Failed;
                }
                if is_check {
                    checked.insert(host.clone());
                }
            }
        }
        Written::All
    }

    /// Writes the line of the check for each alias of the record that has none in this run, after a stop.
    /// It writes none after the end of the time.
    pub(crate) fn write_stopped(
        &self,
        last: &Hosts,
        checked: &BTreeSet<String>,
        late: impl Fn() -> bool,
        mut write: impl FnMut(&str, HostLine) -> bool,
    ) -> Written {
        let wildcard = last
            .has_wildcard_alias()
            .then(|| wildcard_name(last.domain()));
        let hosts = last.present().filter(|(_, host)| host.cname.is_some());
        let mut left = wildcard
            .as_deref()
            .into_iter()
            .chain(hosts.map(|(name, _)| name))
            .filter(|name| !checked.contains(*name))
            .take_while(|_| !late());
        if left.all(|name| write(name, HostLine::Check(stopped_line(&self.alias)))) {
            Written::Stopped
        } else {
            Written::Failed
        }
    }
}

/// The names in the order of their questions: the domain and the labels, the names of the certificates
/// that the record does not have, and then the hosts of the record. The time can end before the last one,
/// and a new host is worth more than a second look at a known one.
fn in_order(
    domain: &str,
    names: &BTreeMap<String, BTreeSet<HostSource>>,
    last: &Hosts,
) -> Vec<String> {
    let mut order: Vec<_> = names.iter().collect();
    order.sort_by_key(|(name, sources)| {
        if *name == domain || sources.contains(&HostSource::Label) {
            0
        } else if last.get(name).is_none() {
            1
        } else {
            2
        }
    });
    order.into_iter().map(|(name, _)| name.clone()).collect()
}

/// Asks for the three types of each name.
async fn ask_names(
    names: impl IntoIterator<Item = String>,
    end: Instant,
    ask: &impl Ask,
) -> BTreeMap<String, Answers> {
    let names: Vec<String> = names.into_iter().collect();
    let of_name = |name: &String| TYPES.map(|record| (name.clone(), record));
    let questions: Vec<Question> = names.iter().flat_map(of_name).collect();
    let ask = |name, record| ask.resolve(name, record);
    let mut replies = ask_records(questions, end, &ask).await.into_iter();
    let mut next = || replies.next().unwrap_or(Err(Reason::TimeLimit));
    let answers = names.into_iter().map(|name| {
        let replies = [next(), next(), next()];
        (name, Answers::merge(replies))
    });
    answers.collect()
}

/// The host and the names that it is an alias of, link by link. A link of the last line stays when its
/// name has no good answer now, so a fault of one name does not change the class of another host.
fn links(host: &str, answers: &BTreeMap<String, Answers>, last: Option<&Host>) -> Vec<String> {
    let mut names = vec![host.to_owned()];
    while names.len() <= MAX_LINKS {
        let from = &names[names.len() - 1];
        let next = match answers.get(from).map(|answer| &answer.cname) {
            Some(Ok(alias)) => alias.as_ref(),
            _ => {
                let mut last = last.into_iter().flat_map(|host| host.names.windows(2));
                last.find(|link| link[0] == *from).map(|link| &link[1])
            }
        };
        match next.filter(|next| !names.contains(next)) {
            Some(next) => names.push(next.clone()),
            None => break,
        }
    }
    names
}

/// The first name of a PTR reply, or `None` when the address has none.
fn first_name(reply: &Reply) -> Result<Option<String>, String> {
    let names = answered(reply).and_then(|r| r.answers.ptr.as_ref().ok_or(Reason::NoAnswer));
    match names {
        Ok(names) => Ok(names.first().cloned()),
        Err(reason) => Err(reason.as_str().to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::cell::{Cell, RefCell};
    use std::future::pending;
    use std::time::Duration;

    use checks::Library;
    use domain::ct::LoggedName;
    use domain::lookup::{self, SourceError, Sources};
    use evidence::State;
    use tokio::runtime::Builder;
    use tokio::time::sleep;

    const DOMAIN: &str = "a.example";
    const ONE: &str = "8.8.8.8";
    const TWO: &str = "8.8.4.4";
    const SIX: &str = "2001:4860:4860::8888";
    /// Every build refuses it.
    const RESERVED: &str = "169.254.1.1";
    const OK: SourceState = SourceState::Ok { truncated: None };

    /// What a name says about one type.
    #[derive(Clone, Copy)]
    enum Say {
        /// These records: addresses with a space between them, or one alias. An empty text is no record.
        Is(&'static str),
        /// These addresses, and more that the resolver left out.
        Cut(&'static str),
        Missing,
        Fails,
        Hangs,
    }
    use Say::{Cut, Fails, Hangs, Is, Missing};

    /// A zone and the services of a run. A name that is not there does not exist.
    struct Fake {
        /// The answers for A, AAAA and CNAME of a label. `*` answers for each name that is not here.
        zone: Vec<(&'static str, [Say; 3])>,
        logged: Vec<&'static str>,
        /// The services that know these names, and whether they know a certificate for each host.
        known_by: Vec<Source>,
        covers_all: bool,
        crtsh: SourceState,
        /// The word of each question about an owner that fails, and of one about a reverse name.
        owner_fails: Option<&'static str>,
        reverse_fails: Option<Reason>,
        /// The names whose addresses were asked, in the order of the questions.
        names: RefCell<Vec<String>>,
        /// The addresses whose owner was asked, and the number of reverse names that were.
        asked: RefCell<Vec<IpAddr>>,
        reverses: Cell<usize>,
        open: Cell<usize>,
        most: Cell<usize>,
    }

    fn fake(zone: &[(&'static str, [Say; 3])]) -> Fake {
        Fake {
            zone: zone.to_vec(),
            logged: Vec::new(),
            known_by: vec![Source::CrtSh],
            covers_all: false,
            crtsh: OK,
            owner_fails: None,
            reverse_fails: None,
            names: RefCell::default(),
            asked: RefCell::default(),
            reverses: Cell::new(0),
            open: Cell::new(0),
            most: Cell::new(0),
        }
    }

    impl Ask for Fake {
        async fn resolve(&self, name: String, record: RecordType) -> Reply {
            let mut answers = lookup::Answers::default();
            if record == RecordType::Ptr {
                self.reverses.set(self.reverses.get() + 1);
                if let Some(reason) = self.reverse_fails {
                    return Err(reason);
                }
                answers.ptr = Some(vec!["one.example".into(), "two.example".into()]);
                return Ok(resolved(name, Rcode::Noerror, answers));
            }
            if record == RecordType::A {
                self.names.borrow_mut().push(name.clone());
            }
            let label = name.strip_suffix(DOMAIN).unwrap().trim_end_matches('.');
            let named = |label: &str| self.zone.iter().find(|(name, _)| *name == label);
            // Wildcard DNS says nothing about the domain itself.
            let entry = named(label).or(named("*").filter(|_| !label.is_empty()));
            let says = entry.map_or([Missing; 3], |(_, says)| *says);
            let at = TYPES.iter().position(|of| *of == record).unwrap();
            let (text, rcode) = match says[at] {
                Is(text) | Cut(text) => (text, Rcode::Noerror),
                Missing => ("", Rcode::Nxdomain),
                Fails => return Err(Reason::Timeout),
                Hangs => return pending().await,
            };
            let words = text.split_whitespace();
            match record {
                RecordType::A => answers.a = Some(words.map(|w| w.parse().unwrap()).collect()),
                RecordType::Aaaa => {
                    answers.aaaa = Some(words.map(|w| w.parse().unwrap()).collect());
                }
                _ => answers.cname = Some(words.last().map(str::to_owned)),
            }
            let cut = matches!(says[at], Cut(_)).then_some(ResolveError::Limit);
            Ok(Resolved {
                error: cut,
                ..resolved(name, rcode, answers)
            })
        }

        async fn certificates(&self) -> Result<Certificates, Reason> {
            let logged = |label: &&str| LoggedName {
                name: format!("{label}.{DOMAIN}"),
                sources: self.known_by.clone(),
                wildcard_below: false,
            };
            let all = self.covers_all.then(|| LoggedName {
                name: DOMAIN.into(),
                sources: self.known_by.clone(),
                wildcard_below: true,
            });
            Ok(Certificates {
                sources: Sources {
                    crtsh: self.crtsh,
                    certspotter: SourceState::Off,
                },
                names: all
                    .into_iter()
                    .chain(self.logged.iter().map(logged))
                    .collect(),
            })
        }

        async fn owner(&self, address: IpAddr) -> Result<Option<String>, String> {
            self.asked.borrow_mut().push(address);
            self.open.set(self.open.get() + 1);
            self.most.set(self.most.get().max(self.open.get()));
            sleep(Duration::from_secs(1)).await;
            self.open.set(self.open.get() - 1);
            self.owner_fails
                .map_or(Ok(Some("Owner".into())), |word| Err(word.into()))
        }
    }

    fn resolved(name: String, rcode: Rcode, answers: lookup::Answers) -> Resolved {
        Resolved {
            name,
            rcode,
            error: None,
            answers,
        }
    }

    fn finder() -> crate::passive::Checks {
        crate::outside_checks(&Library::built_in().unwrap()).unwrap()
    }

    /// One search with 30 minutes, on a clock that moves on at once when every request waits.
    fn search(fake: &Fake, last: &Hosts) -> Found {
        let mut builder = Builder::new_current_thread();
        let runtime = builder.enable_time().start_paused(true).build().unwrap();
        runtime.block_on(async {
            let end = Instant::now() + Duration::from_secs(1800);
            let checks = finder();
            checks.finder.search(DOMAIN, &[], last, end, fake).await
        })
    }

    /// Adds a line to the hosts as the record gives it back.
    fn record(last: &mut Hosts, host: &str, line: &HostLine) {
        let (kind, action, outputs) = match line {
            HostLine::Found(found) => ("discovery", "discover", json!(found)),
            HostLine::Check(check) => ("check", "outside_check", check.outputs.clone()),
        };
        let target = format!("{DOMAIN}/{host}");
        let line = json!({ "kind": kind, "action": action, "target": target, "outputs": outputs });
        last.add(&line).unwrap();
    }

    /// The hosts of the record after a first run.
    fn after(fake: &Fake) -> Hosts {
        let last = Hosts::new(DOMAIN);
        written(search(fake, &last), last)
    }

    /// The hosts of the record after the lines of a run.
    fn written(found: Found, mut last: Hosts) -> Hosts {
        let old = last.clone();
        let write = |host: &str, line| {
            record(&mut last, host, &line);
            true
        };
        assert_eq!(
            finder()
                .finder
                .write(found.lines, &old, || false, || false, write),
            Written::All
        );
        last
    }

    /// Each host with what its line says, and the reason or the state of its check.
    fn told(found: &Found) -> Vec<String> {
        let lines = found.lines.iter().filter_map(|lines| {
            let label = lines.host.strip_suffix(DOMAIN).unwrap();
            let line = lines.found.as_ref().map(|host| match host {
                Host { new: true, .. } => "new",
                Host { gone: true, .. } => "gone",
                _ => "changed",
            });
            let check = lines.check.as_ref().map(|check| {
                let reason = check.outputs["reason"].as_str();
                reason.unwrap_or(check.state.name())
            });
            let words = [Some(label.trim_end_matches('.')), line, check];
            let is_told = line.is_some() || check.is_some();
            is_told.then(|| words.into_iter().flatten().collect::<Vec<_>>().join(" "))
        });
        lines.collect()
    }

    #[test]
    fn wildcard_dns_makes_no_host_of_a_label() {
        let one = [Is(ONE), Is(""), Is("")];
        let two = [Is(TWO), Is(""), Is("")];
        let cut = SourceState::Ok {
            truncated: Some(lookup::Cut::Names),
        };
        let failed = SourceState::Failed(SourceError::Http(503));
        let logged = |zone: &[_], crtsh| Fake {
            logged: vec!["shop"],
            crtsh,
            ..fake(zone)
        };
        let known = || fake(&[("www", one)]);
        let dangling = [Missing, Missing, Is("gone.other.example")];
        let unsure = [Fails, Is(""), Is("")];
        let rows = [
            // A name from a certificate is a host, and so is a label with another answer.
            (
                None,
                logged(&[("*", one), ("mail", two)], OK),
                vec!["mail new", "shop new"],
            ),
            // Only a part of the answer is there, and it is that of the wildcard.
            (
                None,
                fake(&[("*", one), ("www", [Is(ONE), Fails, Is("")])]),
                vec![],
            ),
            // Two lists that the resolver cut show two parts of what can be one list.
            (
                None,
                fake(&[
                    ("*", [Cut(ONE), Is(""), Is("")]),
                    ("www", [Cut(TWO), Is(""), Is("")]),
                ]),
                vec![],
            ),
            // The test failed: no new host comes from a label alone, and a known one stays.
            (
                None,
                logged(&[("*", unsure), ("www", one), ("shop", two)], OK),
                vec!["shop new"],
            ),
            (Some(known()), fake(&[("*", unsure), ("www", one)]), vec![]),
            // A known host leaves only after a certificate search that can name it.
            (Some(known()), fake(&[("*", one)]), vec!["www gone"]),
            (
                Some(known()),
                logged(&[("*", one)], failed),
                vec!["shop new"],
            ),
            (Some(known()), logged(&[("*", one)], cut), vec!["shop new"]),
            (
                Some(known()),
                fake(&[("*", one), ("www", [Is(ONE), Fails, Is("")])]),
                vec![],
            ),
            // The alias of a host that leaves is no finding any more.
            (
                Some(fake(&[("www", dangling)])),
                fake(&[("*", dangling)]),
                vec!["* finding", "www gone no_cname"],
            ),
        ];
        for (at, (before, now, expected)) in rows.into_iter().enumerate() {
            let last = before.map_or(Hosts::new(DOMAIN), |before| after(&before));
            assert_eq!(told(&search(&now, &last)), expected, "row {at}");
        }
    }

    #[test]
    fn a_type_that_failed_takes_nothing_from_a_host() {
        // The addresses and the alias of `www` in its line, after a first run with these answers.
        let both = [Is(ONE), Is(SIX), Is("")];
        let alias = [Is(ONE), Is(""), Is("lb.other.example")];
        let full: Vec<String> = (0..MAX_ENTRIES).map(|n| format!("8.8.1.{n}")).collect();
        let full = [Is(full.join(" ").leak()), Is(""), Is("")];
        let rows = [
            (None, [Is(ONE), Fails, Is("")], Some((vec![ONE], None))),
            // One server says that the name does not exist.
            (None, [Is(ONE), Missing, Missing], Some((vec![ONE], None))),
            (None, [Fails, Is(""), Is("")], None),
            (Some(both), [Fails, Is(SIX), Is("")], None),
            (Some(both), [Fails, Is(""), Is("")], Some((vec![ONE], None))),
            (Some(both), [Missing, Is(SIX), Is("")], None),
            // The alias query shows that the name exists, so the servers contradict each other.
            (Some(both), [Missing, Missing, Is("")], None),
            (Some(both), [Missing, Fails, Is("")], None),
            (Some(both), [Hangs, Hangs, Hangs], None),
            // The time cut two types, and the first one failed for another reason.
            (None, [Fails, Hangs, Hangs], None),
            // A cut list shows no address that is gone. A line that is full takes no more of them.
            (
                Some(both),
                [Cut(TWO), Is(SIX), Is("")],
                Some((vec![TWO, ONE, SIX], None)),
            ),
            (Some(full), [Cut(TWO), Is(""), Is("")], None),
            (
                Some(alias),
                [Is(TWO), Is(""), Fails],
                Some((vec![TWO], Some("lb.other.example"))),
            ),
        ];
        for (at, (before, now, expected)) in rows.into_iter().enumerate() {
            let last = before.map_or(Hosts::new(DOMAIN), |says| after(&fake(&[("www", says)])));
            let found = search(&fake(&[("www", now)]), &last);
            let host = found.lines.iter().find_map(|lines| lines.found.as_ref());
            let host = host.map(|host| {
                assert!(!host.gone, "row {at}");
                let addresses = host.addresses.iter().map(|a| a.address.to_string());
                (addresses.collect::<Vec<_>>(), host.cname.as_deref())
            });
            let expected = expected.map(|(addresses, cname)| {
                (addresses.into_iter().map(str::to_owned).collect(), cname)
            });
            assert_eq!(host, expected, "row {at}");
            let answered = now.iter().all(|say| matches!(say, Is(_) | Cut(_)));
            let unanswered = usize::from(!answered);
            assert_eq!(found.summary.hosts["unanswered"], unanswered, "row {at}");
            let late = now.iter().any(|say| matches!(say, Hangs));
            assert_eq!(found.truncated, late, "row {at}");
        }
    }

    #[test]
    fn a_wildcard_alias_to_a_missing_name_is_a_finding_until_it_is_gone() {
        let dangling = [Missing, Missing, Is("gone.other.example")];
        let healthy = [Is(ONE), Is(""), Is("lb.other.example")];
        let mut last = Hosts::new(DOMAIN);
        // What a made-up name answers, the line of the run, and how many lines a stop writes instead.
        for (at, (every, expected, stops)) in [
            (Some(dangling), vec!["* finding"], 0),
            (Some(dangling), vec!["* finding"], 1),
            // The alias can still be there.
            (Some([Is(ONE), Is(""), Fails]), vec!["* timeout"], 1),
            (Some(healthy), vec!["* clean"], 1),
            (None, vec!["* no_cname"], 1),
            (None, vec![], 0),
        ]
        .into_iter()
        .enumerate()
        {
            let zone: Vec<_> = every.into_iter().map(|says| ("*", says)).collect();
            let found = search(&fake(&zone), &last);
            assert_eq!(told(&found), expected, "run {at}");
            // A run that a stop ends closes nothing.
            let (mut stopped, mut lines) = (last.clone(), 0);
            let write = |host: &str, line| {
                record(&mut stopped, host, &line);
                lines += 1;
                true
            };
            let ended = finder()
                .finder
                .write_stopped(&last, &BTreeSet::new(), || false, write);
            assert_eq!((ended, lines), (Written::Stopped, stops), "run {at}");
            assert_eq!(stopped, last, "run {at}");
            last = written(found, last);
        }
    }

    #[test]
    fn names_that_use_up_their_time_leave_time_for_owners() {
        let slow = [("mail", [Hangs; 3]), ("www", [Is(ONE), Is(""), Is("")])];
        let fake = fake(&slow);
        let found = search(&fake, &Hosts::new(DOMAIN));
        assert!(found.truncated);
        assert_eq!(told(&found), ["www new"]);
        let www = found.lines[0].found.as_ref().unwrap();
        assert_eq!(www.addresses[0].rdap_owner.as_deref(), Some("Owner"));
    }

    #[test]
    fn a_certificate_that_is_new_or_gone_gives_one_line_and_a_failed_source_none() {
        let (one, both) = (
            vec![Source::CrtSh],
            vec![Source::CrtSh, Source::CertSpotter],
        );
        let failed = SourceState::Failed(SourceError::Http(503));
        let mut last = Hosts::new(DOMAIN);
        // The sources that know `www`, whether a wildcard certificate covers it, and the state of crt.sh.
        for (at, (known_by, covers_all, crtsh, expected)) in [
            (&one, false, OK, vec!["www new"]),
            (&one, true, OK, vec!["www changed"]),
            (&one, true, OK, vec![]),
            (&one, false, failed, vec![]),
            (&one, true, OK, vec![]),
            (&one, false, OK, vec!["www changed"]),
            (&both, false, OK, vec!["www changed"]),
            (&one, false, failed, vec![]),
            (&both, false, OK, vec![]),
        ]
        .into_iter()
        .enumerate()
        {
            let run = Fake {
                logged: vec!["www"],
                known_by: known_by.clone(),
                covers_all,
                crtsh,
                ..fake(&[("www", [Is(ONE), Is(""), Is("")])])
            };
            let found = search(&run, &last);
            assert_eq!(told(&found), expected, "run {at}");
            last = written(found, last);
        }
    }

    #[test]
    fn a_reserved_address_is_not_asked_and_owners_are_asked_one_at_a_time() {
        let zone = [
            ("", [Is(ONE), Is(SIX), Is("")]),
            ("www", [Is("8.8.4.4 169.254.1.1"), Is(""), Is("")]),
        ];
        let fake = fake(&zone);
        let found = search(&fake, &Hosts::new(DOMAIN));
        assert_eq!(fake.most.get(), 1);
        let expected = [TWO, ONE, SIX].map(|address| address.parse::<IpAddr>().unwrap());
        assert_eq!(*fake.asked.borrow(), expected);
        let www = found.lines[1].found.as_ref().unwrap();
        assert_eq!(
            json!(www.addresses),
            json!([
                { "address": TWO, "class": "unconfirmed", "provider": null, "rdap_owner": "Owner",
                  "rdap_reason": null, "reverse": "one.example", "reverse_reason": null },
                { "address": RESERVED, "class": "reserved", "provider": null, "rdap_owner": null,
                  "rdap_reason": "no_registry", "reverse": null, "reverse_reason": "address_reserved" },
            ])
        );
    }

    #[test]
    fn a_question_that_failed_is_asked_again_when_the_fault_can_pass() {
        let zone = [("www", [Is(ONE), Is(""), Is("")])];
        // The words of the first and the second run about the owner and the reverse name, and how many
        // questions of each kind the second and the third run ask.
        let (servfail, malformed) = (Some(Reason::Servfail), Some(Reason::Malformed));
        for (owners, reverse, again) in [
            ([None, None], None, [(0, 0), (0, 0)]),
            ([Some("source_unavailable"); 2], None, [(1, 0), (1, 0)]),
            ([Some("http_429"); 2], None, [(1, 0), (1, 0)]),
            ([Some("http_503"); 2], None, [(1, 0), (1, 0)]),
            ([Some("http_404"); 2], None, [(0, 0), (0, 0)]),
            ([None, None], servfail, [(0, 1), (0, 1)]),
            ([None, None], malformed, [(0, 0), (0, 0)]),
            // The second reason stays, so the record needs it, or each later run asks again.
            ([Some("timeout"), Some("http_404")], None, [(1, 0), (0, 0)]),
        ] {
            let row = format!("{owners:?} {reverse:?}");
            let failing = |owner_fails| Fake {
                owner_fails,
                reverse_fails: reverse,
                ..fake(&zone)
            };
            let mut last = after(&failing(owners[0]));
            let runs = [failing(owners[1]), fake(&zone)];
            // A second failure of the same kind gives no line. An answer and a reason that stays do.
            let lines = [owners[0] != owners[1], again[1] != (0, 0)];
            for ((run, count), line) in runs.iter().zip(again).zip(lines) {
                let found = search(run, &last);
                let expected = if line { vec!["www changed"] } else { vec![] };
                assert_eq!(told(&found), expected, "{row}");
                let asked = (run.asked.borrow().len(), run.reverses.get());
                assert_eq!(asked, count, "{row}");
                last = written(found, last);
            }
        }
    }

    #[test]
    fn a_fault_of_one_alias_changes_no_other_host() {
        let zone = |lb| fake(&[("www", [Is(ONE), Is(""), Is("lb.a.example")]), ("lb", lb)]);
        let first = zone([Is(ONE), Is(""), Is("d1.cloudfront.net")]);
        let last = after(&Fake {
            logged: vec!["lb"],
            ..first
        });
        let www = last.get("www.a.example").unwrap();
        assert_eq!(
            www.names,
            ["www.a.example", "lb.a.example", "d1.cloudfront.net"]
        );
        assert_eq!(www.addresses[0].provider.as_deref(), Some("aws"));
        let second = Fake {
            logged: vec!["aa"],
            ..zone([Is(ONE), Is(""), Fails])
        };
        let found = search(&second, &last);
        assert_eq!(told(&found), ["lb timeout", "www clean"]);
        // The labels come before the new name of a certificate, and a known host comes last.
        let names = second.names.borrow();
        assert_eq!(names[1], DOMAIN);
        assert_eq!(names[names.len() - 2..], ["aa.a.example", "lb.a.example"]);
    }

    #[test]
    fn a_removed_alias_closes_its_finding() {
        let dangling = [Missing, Missing, Is("gone.other.example")];
        let first = fake(&[("www", dangling)]);
        assert_eq!(
            told(&search(&first, &Hosts::new(DOMAIN))),
            ["www new finding"]
        );
        let last = after(&first);
        assert_eq!(told(&search(&first, &last)), ["www finding"]);
        for (now, expected) in [
            ([Is(ONE), Is(""), Is("")], "www changed no_cname"),
            // The alias is gone for sure, whatever the addresses are.
            ([Fails, Is(""), Is("")], "www changed no_cname"),
            ([Is(ONE), Is(""), Fails], "www changed timeout"),
            ([Missing; 3], "www gone no_cname"),
        ] {
            let now = fake(&[("www", now)]);
            let found = search(&now, &last);
            assert_eq!(told(&found), [expected]);
            // The run is cut after the check, so the next one writes both again.
            let mut kept = last.clone();
            let mut writes = 0;
            let write = |host: &str, line| {
                writes += 1;
                if writes == 1 {
                    record(&mut kept, host, &line);
                }
                writes == 1
            };
            let written = finder()
                .finder
                .write(found.lines, &last, || false, || false, write);
            assert_eq!((written, writes), (Written::Failed, 2));
            assert_eq!(told(&search(&now, &kept)), [expected]);
        }
    }

    #[test]
    fn a_stop_during_the_writes_leaves_no_check_without_its_host() {
        let alias = [Is(ONE), Is(""), Is("lb.other.example")];
        let last = after(&fake(&[("mail", alias), ("www", alias)]));
        let changed = [Is(TWO), Is(""), Is("lb.other.example")];
        let found = search(&fake(&[("mail", changed), ("www", changed)]), &last);
        let stop = Cell::new(false);
        let mut lines = Vec::new();
        let write = |host: &str, line: HostLine| {
            lines.push(match line {
                HostLine::Found(_) => format!("{host} found"),
                HostLine::Check(CheckLine { state, outputs }) => {
                    // It comes between the check and the `discovery` line of the first host.
                    stop.set(true);
                    assert_eq!(outputs["reason"] == "stopped", state == State::NotChecked);
                    format!("{host} {}", state.name())
                }
            });
            true
        };
        let written = finder()
            .finder
            .write(found.lines, &last, || stop.get(), || false, write);
        assert_eq!(written, Written::Stopped);
        let expected = [
            "mail.a.example clean",
            "mail.a.example found",
            "www.a.example not_checked",
        ];
        assert_eq!(lines, expected);
    }
}
