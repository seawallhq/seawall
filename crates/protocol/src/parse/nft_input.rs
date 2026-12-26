//! `firewall_input`, `seawall_tables` and the field `ruled` of `listening_ports`: what the input
//! chains of `nft list ruleset` do as a whole. [`super::nft_rules`] reads the rules and walks the
//! chains, and [`super::nft`] answers for one port.
//!
//! Each answer errs toward a finding: a match that the reader does not know ([`Test::Other`]) never
//! makes an accept narrow, never lets a drop count and never names a port.
//!
//! Each call has one [`Work`], which every loop here charges, so that no text keeps the helper busy
//! for long. When it is spent, the answer is a fixed one, whatever the call had found so far.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::ops::ControlFlow;

use super::ParseError;
use super::nft::{KEPT, Work, structure};
use super::nft_rules::{
    Addresses, FAMILIES, Family, Kind, Name, PORTS, Ports, Question, Range, Ruleset, Test,
    V4_MULTICAST, common, count, cover, every, inside, is_source, joined, meet, protocols,
    takes_new, takes_port,
};
use super::ss::Socket;

const V4_LOOPBACK: Range = (0x7f00_0000, 0x7fff_ffff);
const V6_LOOPBACK: Range = (1, 1);
const V6_MULTICAST: Range = (0xff << 120, u128::MAX);

/// Both facts ask about each new TCP or UDP packet.
const ANY_PORT: Question = Question {
    port: None,
    udp: true,
};

/// The ports that the ranges do not hold.
fn other_ports(ranges: &[Range], work: &Work) -> Vec<Range> {
    let mut out = Vec::new();
    if !work.spend(ranges.len()) {
        return out;
    }
    let mut next = 0;
    for (lo, hi) in ranges {
        if next < *lo {
            out.push((next, lo - 1));
        }
        next = hi + 1;
    }
    if next < PORTS {
        out.push((next, PORTS - 1));
    }
    out
}

/// Whether the matches let a new TCP connection to port 22 in from another interface than `lo`.
fn takes_ssh(tests: &[&Test]) -> bool {
    takes_new(tests) && protocols(tests).0 && takes_port(tests, 22)
}

/// Whether the matches let a new TCP or UDP packet with a loopback source in from another
/// interface than `lo`. A match on a multicast destination and the match of DHCP replies, UDP 67
/// to 68, do not: ufw has such accepts before the rules that a person adds.
fn takes_loopback(tests: &[&Test]) -> bool {
    let (tcp, udp) = protocols(tests);
    let one = |ports: &Ports, port| *ports.ranges == [(port, port)];
    let from_67 = tests
        .iter()
        .any(|t| matches!(t, Test::SourcePort { neg: false, ports } if one(ports, 67)));
    let to_68 = tests
        .iter()
        .any(|t| matches!(t, Test::DestPort { neg: false, ports } if one(ports, 68)));
    if !takes_new(tests) || !(tcp || udp) || (!tcp && from_67 && to_68) {
        return false;
    }
    !tests.iter().any(|t| match t {
        Test::Source {
            neg,
            v6,
            list: Some(list),
            ..
        } => {
            let ranges = &list.ranges;
            let loopback = if *v6 { V6_LOOPBACK } else { V4_LOOPBACK };
            if *neg {
                cover(ranges, loopback)
            } else {
                !meet(ranges, loopback)
            }
        }
        Test::Dest {
            neg: false,
            v6,
            list,
        } => inside(&list.ranges, if *v6 { V6_MULTICAST } else { V4_MULTICAST }),
        _ => false,
    })
}

/// Whether the matches are only a source that holds every loopback address, and an interface
/// other than `lo`.
fn is_loopback_source(tests: &[&Test]) -> bool {
    let whole = |t: &Test| {
        matches!(t, Test::Source { neg: false, v6, alone: true, list: Some(list) }
            if cover(&list.ranges, if *v6 { V6_LOOPBACK } else { V4_LOOPBACK }))
    };
    tests.iter().any(|t| whole(t)) && tests.iter().all(|t| whole(t) || matches!(t, Test::NotLo))
}

/// Whether the match makes an accept narrow: the closed list of "Firewall values" in
/// docs/designs/check_library.md.
fn narrows(test: &Test) -> bool {
    match test {
        Test::Lo | Test::DestGroup => true,
        Test::Source { .. } => is_source(test),
        Test::Dest {
            neg: false,
            v6: false,
            list,
        } => list.group,
        Test::Dest {
            neg: false,
            v6: true,
            list,
        } => inside(&list.ranges, V6_MULTICAST),
        Test::Protocol {
            neg: false,
            tcp,
            udp,
        } => !tcp && !udp,
        Test::DestPort { neg: false, ports } => ports.few(),
        Test::State { neg: false, .. } => !takes_new(&[test]),
        _ => false,
    }
}

/// What an accept that is not broad on its own lets in.
struct Part<'a> {
    /// The list of each source match that is not on every address.
    sources: Vec<&'a Addresses>,
    ports: Vec<Range>,
    tcp: bool,
    udp: bool,
}

/// The part of an accept with these matches. `None` when another match narrows it too, or when its
/// sources cannot be read: no other accept can then make up for the rest.
fn part<'a>(tests: &[&'a Test], work: &Work) -> Option<Part<'a>> {
    let whole = |t: &&Test| match t {
        Test::Source { list, .. } => !is_source(t) || list.is_some(),
        Test::DestPort { neg: false, .. } => true,
        _ => !narrows(t),
    };
    if !tests.iter().all(whole) {
        return None;
    }
    let mut sources = Vec::new();
    let mut ports = vec![(0, PORTS - 1)];
    for test in tests {
        match test {
            Test::Source {
                list: Some(list), ..
            } if is_source(test) => sources.push(&**list),
            Test::DestPort {
                neg: false,
                ports: more,
            } => ports = common(&ports, &more.ranges, work),
            _ => {}
        }
    }
    let (tcp, udp) = protocols(tests);
    let kept = work.spend(KEPT * (1 + sources.len() + ports.len()));
    kept.then_some(Part {
        sources,
        ports,
        tcp,
        udp,
    })
}

/// Whether the sorted ranges together hold the whole of `all`.
fn together(ranges: impl Iterator<Item = Range>, all: Range) -> bool {
    let mut next = all.0;
    for (lo, hi) in ranges {
        if lo > next {
            return false;
        }
        if hi >= all.1 {
            return true;
        }
        next = next.max(hi + 1);
    }
    false
}

/// Whether the accepts, all of one protocol, together let every source of the family reach more
/// than half of the ports.
fn open_together<'a>(
    parts: impl Iterator<Item = &'a Part<'a>>,
    family: Family,
    work: &Work,
) -> bool {
    let all = every(family == Family::V6);
    let mut open = Vec::new();
    // One group for each list of source matches, so a long set is worked out once. A list of
    // addresses stands for itself by its number.
    let mut groups: Vec<(&[&Addresses], Vec<Range>)> = Vec::new();
    let mut numbers: HashMap<Vec<usize>, usize> = HashMap::new();
    for part in parts {
        if !work.spend(KEPT * (1 + part.sources.len() + part.ports.len())) {
            return false;
        }
        if part.sources.is_empty() {
            open.extend(&part.ports);
            continue;
        }
        let key = part.sources.iter().map(|list| list.number).collect();
        let group = *numbers.entry(key).or_insert_with(|| {
            groups.push((&part.sources, Vec::new()));
            groups.len() - 1
        });
        groups[group].1.extend(&part.ports);
    }
    // The sources of every group, each range with the place of its group.
    let mut sources: Vec<(Range, usize)> = Vec::new();
    // The same accepts take every port from one edge up to the next.
    let mut edges = Vec::new();
    for (i, (lists, ports)) in groups.iter_mut().enumerate() {
        let both = |s: Vec<Range>, list: &&Addresses| common(&s, &list.ranges, work);
        let ranges = lists.iter().fold(vec![all], both);
        *ports = joined(std::mem::take(ports));
        if !work.spend(KEPT * (ranges.len() + 2 * ports.len())) {
            return false;
        }
        sources.extend(ranges.into_iter().map(|range| (range, i)));
        edges.extend(ports.iter().flat_map(|(lo, hi)| [*lo, hi + 1]));
    }
    sources.sort_unstable();
    if together(sources.iter().map(|(range, _)| *range), all) {
        edges.sort_unstable();
        edges.dedup();
        for edge in edges.windows(2) {
            if !work.spend(groups.len() + sources.len()) {
                return false;
            }
            let (lo, hi) = (edge[0], edge[1] - 1);
            let take = |(_, ports): &(_, Vec<Range>)| meet(ports, (lo, lo));
            let taken: Vec<bool> = groups.iter().map(take).collect();
            let at = sources.iter().filter(|(_, group)| taken[*group]);
            if together(at.map(|(range, _)| *range), all) {
                open.push((lo, hi));
            }
        }
    }
    count(&joined(open)).is_none_or(|n| n > PORTS / 2)
}

/// Whether the matches are those of a rule of `ufw limit 22/tcp` for every connection: TCP, a
/// destination port match that holds 22, `ct state new` and `recent`, and no other.
fn is_ssh_limit(tests: &[&Test]) -> bool {
    let port = |t: &Test| matches!(t, Test::DestPort { neg: false, ports } if meet(&ports.ranges, (22, 22)));
    tests.iter().any(|t| port(t))
        && protocols(tests) == (true, false)
        && tests.iter().all(|t| match t {
            Test::Protocol { tcp, .. } => *tcp,
            Test::State {
                neg: false, new, ..
            } => *new,
            Test::Recent => true,
            _ => port(t),
        })
}

impl Ruleset<'_> {
    /// Whether the base chain leads to ufw's own input chain and that chain has a rule. A
    /// disabled ufw leaves its chains, empty.
    fn leads_to_ufw(&self, base: usize, family: Family) -> bool {
        self.any(base, family, takes_new, |e| match e.kind {
            Kind::Jump(target) => {
                target.name == Name::UfwInput
                    && target.chain.is_some_and(|c| self.chains[c].texts > 0)
            }
            _ => false,
        })
    }

    /// The input base chains of ufw. With `IPV6=no`, ufw writes the chain `INPUT` of the other
    /// family with `policy drop` and an accept from `lo` only, so that chain is ufw's too.
    fn ufw(&self) -> BTreeSet<usize> {
        let mut out = BTreeSet::new();
        for family in FAMILIES {
            for base in self.bases(family) {
                if self.leads_to_ufw(base, family) {
                    out.insert(base);
                }
            }
        }
        if out.is_empty() {
            return out;
        }
        for family in FAMILIES {
            for base in self.bases(family) {
                let chain = &self.chains[base];
                let table = &self.tables[chain.table];
                if table.family != "inet"
                    && table.name == "filter"
                    && chain.name == "INPUT"
                    && chain.drop
                    && !self.any(base, family, takes_new, |e| {
                        e.accepts() && !e.tests.iter().any(|t| matches!(t, Test::Lo))
                    })
                {
                    out.insert(base);
                }
            }
        }
        out
    }

    /// The manager: `none`, `ufw`, `firewalld`, `nftables` or `mixed`. A chain that only rejects or
    /// drops some sources, as that of fail2ban does, is no manager.
    fn manager(&self, ufw: &BTreeSet<usize>) -> &'static str {
        let mut managers = BTreeSet::new();
        for family in FAMILIES {
            for base in self.bases(family) {
                let chain = &self.chains[base];
                let table = &self.tables[chain.table];
                if ufw.contains(&base) {
                    managers.insert("ufw");
                } else if table.family == "inet" && table.name == "firewalld" {
                    managers.insert("firewalld");
                } else if chain.drop || self.any(base, family, takes_new, |e| e.accepts()) {
                    managers.insert("nftables");
                }
            }
        }
        match managers.len() {
            0 => "none",
            1 => managers.pop_first().unwrap_or("none"),
            _ => "mixed",
        }
    }

    /// Whether an input chain with `policy drop` drops what no narrow accept lets in. Accepts that
    /// are each narrow can be broad together.
    fn drops_by_default(&self, family: Family) -> bool {
        self.bases(family).any(|base| {
            if !self.chains[base].drop {
                return false;
            }
            let mut broad = false;
            let mut parts = Vec::new();
            self.walk(base, family, takes_new, |e| {
                if e.accepts() {
                    if !e.tests.iter().any(|t| narrows(t)) {
                        broad = true;
                        return ControlFlow::Break(());
                    }
                    parts.extend(part(e.tests, self.work));
                }
                ControlFlow::Continue(())
            });
            !broad
                && !open_together(parts.iter().filter(|p| p.tcp), family, self.work)
                && !open_together(parts.iter().filter(|p| p.udp), family, self.work)
        })
    }

    /// Whether an input chain drops loopback sources from other interfaces than `lo`, before an
    /// accept lets one in.
    fn guards_loopback(&self, family: Family) -> bool {
        self.bases(family).any(|base| {
            let mut guards = self.chains[base].drop;
            self.walk(base, family, takes_loopback, |e| {
                if e.accepts() && takes_loopback(e.tests) {
                    guards = false;
                } else if e.kind == Kind::Drop && !e.passed && is_loopback_source(e.tests) {
                    guards = true;
                } else {
                    return ControlFlow::Continue(());
                }
                ControlFlow::Break(())
            });
            guards
        })
    }

    /// Whether ufw limits every new connection to TCP port 22 of the family, before an accept
    /// with no source match lets one in.
    fn limits_ssh(&self, ufw: &BTreeSet<usize>, family: Family) -> bool {
        self.bases(family)
            .filter(|base| ufw.contains(base))
            .any(|base| {
                let mut limits = false;
                self.walk(base, family, takes_ssh, |e| {
                    let open = e.accepts() && takes_ssh(e.tests);
                    if open && !e.tests.iter().any(|t| is_source(t)) {
                        return ControlFlow::Break(());
                    }
                    limits = matches!(e.kind, Kind::Jump(target) if target.name == Name::UfwLimit)
                        && !e.passed
                        && is_ssh_limit(e.tests);
                    if limits {
                        return ControlFlow::Break(());
                    }
                    ControlFlow::Continue(())
                });
                limits
            })
    }

    /// Whether an input chain with `policy drop` lets in no new connection to TCP port 22.
    fn closes_ssh(&self, family: Family) -> bool {
        self.bases(family).any(|base| {
            self.chains[base].drop
                && !self.any(base, family, takes_ssh, |e| {
                    e.accepts() && takes_ssh(e.tests)
                })
        })
    }
}

fn yes_no(yes: bool) -> &'static str {
    if yes { "yes" } else { "no" }
}

/// The value of [`firewall_input`] for a ruleset that takes too much work, or whose text is not clear
/// ([`super::nft_clear`]).
pub const UNSURE: &str = "mixed accept no no";

/// The value of `firewall_input` from the output of `nft list ruleset`:
/// `<manager> <policy> <loopback_guard> <ssh_limit>`. "Firewall values" in
/// docs/designs/check_library.md defines each field, and the value for a ruleset that takes too
/// much work.
pub fn firewall_input(ruleset: &str) -> Result<String, ParseError> {
    let work = &Work::new();
    let rs = Ruleset::new(structure(ruleset, work)?, ANY_PORT, work);
    let ufw = rs.ufw();
    let policy = if FAMILIES.iter().all(|f| rs.drops_by_default(*f)) {
        "drop"
    } else {
        "accept"
    };
    let guard = FAMILIES.iter().all(|f| rs.guards_loopback(*f));
    let limited = FAMILIES.map(|f| rs.limits_ssh(&ufw, f));
    let limit = limited.contains(&true)
        && FAMILIES
            .iter()
            .zip(limited)
            .all(|(f, limited)| limited || rs.closes_ssh(*f));
    let manager = rs.manager(&ufw);
    if work.spent() {
        return Ok(UNSURE.to_string());
    }
    Ok(format!(
        "{manager} {policy} {} {}",
        yes_no(guard),
        yes_no(limit)
    ))
}

/// The ports that the accept rules of a ruleset name, for each address family.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuledPorts {
    v4: NamedPorts,
    v6: NamedPorts,
}

/// The ports that the accept rules name for one address family.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct NamedPorts {
    tcp: Vec<Range>,
    udp: Vec<Range>,
}

impl RuledPorts {
    /// Reads the output of `nft list ruleset`. A port is ruled for a protocol and a family when an accept that
    /// an input base chain reaches names it, and can let in a new packet from another interface
    /// than `lo`. An accept with a match that was left out and can limit that ([`Test::Cut`]) names no
    /// port. A match that covers more than half of the ports names none, and nor does a
    /// negated one. No port is ruled in a ruleset that takes too much work.
    pub fn read(ruleset: &str) -> Result<Self, ParseError> {
        let work = &Work::new();
        let rs = Ruleset::new(structure(ruleset, work)?, ANY_PORT, work);
        let [mut v4, mut v6] = FAMILIES.map(|family| NamedPorts::of(&rs, family));
        if work.spent() {
            (v4, v6) = Default::default();
        }
        Ok(Self { v4, v6 })
    }

    /// Whether accept rules name the port for each family that the socket serves.
    pub fn has(&self, socket: &Socket) -> bool {
        let named = |ports: &NamedPorts| ports.has(socket.protocol, socket.port);
        (socket.v4 || socket.v6)
            && (!socket.v4 || named(&self.v4))
            && (!socket.v6 || named(&self.v6))
    }
}

impl NamedPorts {
    fn of(rs: &Ruleset, family: Family) -> Self {
        let mut out = Self::default();
        for base in rs.bases(family) {
            rs.walk(base, family, takes_new, |e| {
                let cut = e.tests.iter().any(|t| matches!(t, Test::Cut));
                if e.kind == Kind::Accept && takes_new(e.tests) && !cut {
                    out.add(e.tests, rs.work);
                }
                ControlFlow::Continue(())
            });
        }
        Self {
            tcp: joined(out.tcp),
            udp: joined(out.udp),
        }
    }

    /// Adds the ports that one accept names.
    fn add(&mut self, tests: &[&Test], work: &Work) {
        let names = |t: &&Test| matches!(t, Test::DestPort { neg: false, ports } if ports.few());
        if !tests.iter().any(names) {
            return;
        }
        let mut named = vec![(0, PORTS - 1)];
        for test in tests {
            if let Test::DestPort { neg, ports } = test {
                named = if *neg {
                    common(&named, &other_ports(&ports.ranges, work), work)
                } else {
                    common(&named, &ports.ranges, work)
                };
            }
        }
        let (tcp, udp) = protocols(tests);
        for (ports, takes) in [(&mut self.tcp, tcp), (&mut self.udp, udp)] {
            if takes && work.spend(KEPT * named.len()) {
                ports.extend(&named);
            }
        }
    }

    /// Whether an accept rule names the port. The protocol is `udp`, or else TCP.
    fn has(&self, protocol: &str, port: u16) -> bool {
        let ports = if protocol == "udp" {
            &self.udp
        } else {
            &self.tcp
        };
        meet(ports, (port.into(), port.into()))
    }
}

/// The value of `seawall_tables` for the names of the table files, from the output of
/// `nft list ruleset`: one line `<table> <loaded|missing>` for each, sorted, or `none`. A table is
/// loaded when `table inet <name>` is not dormant and has an input base chain with a rule. A
/// flush removes the rules and keeps the chain. Each table is missing in a ruleset that takes too
/// much work.
pub fn seawall_tables(ruleset: &str, tables: &BTreeSet<String>) -> Result<String, ParseError> {
    let work = &Work::new();
    let text = structure(ruleset, work)?;
    // By the number of the table, so that a long name is hashed once and not for each chain.
    let mut ruled = vec![false; text.tables.len()];
    for chain in &text.chains {
        ruled[chain.table] |= chain.input && !chain.rules.is_empty();
    }
    let mut loaded: HashSet<&str> = text
        .tables
        .iter()
        .zip(ruled)
        .filter(|(table, ruled)| *ruled && table.family == "inet" && !table.dormant)
        .map(|(table, _)| table.name)
        .collect();
    if !work.spend(tables.len()) {
        loaded.clear();
    }
    let state = |table: &str| match loaded.contains(table) {
        true => "loaded",
        false => "missing",
    };
    let lines: Vec<String> = tables
        .iter()
        .map(|table| format!("{table} {}", state(table)))
        .collect();
    Ok(if lines.is_empty() {
        "none".to_string()
    } else {
        lines.join("\n")
    })
}
