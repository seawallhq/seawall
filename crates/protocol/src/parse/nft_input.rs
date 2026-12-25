//! `firewall_input`, `seawall_tables` and the field `ruled` of `listening_ports`: what the input
//! chains of `nft list ruleset` do as a whole. [`super::nft`] reads the structure of the ruleset,
//! and answers for one port.
//!
//! Each rule becomes its matches and its verdict. A walk of a base chain then gives the accepts,
//! drops and jumps in rule order, each with the matches of the jumps that lead to it. A match
//! that this module does not know is [`Test::Other`]. Each answer errs toward a finding: `Other`
//! never makes an accept narrow, never lets a drop count and never names a port.
//!
//! Each call has one [`Work`], which every loop here charges, so that no text keeps the helper busy
//! for long. When it is spent, the answer is a fixed one, whatever the call had found so far. A
//! step of a walk charges the matches on its path. So each question about a match has to be a fixed
//! number of steps, or a binary search: the elements of a set are read once, into [`Facts`].

use std::collections::{BTreeSet, HashMap, HashSet};
use std::ops::ControlFlow;
use std::rc::Rc;

use super::nft::{
    KEPT, MAX_JUMP_DEPTH, Numbers, Structure, Table, Work, drop_comments, elements, hfield, quoted,
    structure, tokens, unq,
};
use super::ss::Socket;
use super::{ParseError, all_digits, decimal};

/// The most rules that one walk visits. A longer walk ends as unsure.
const MAX_VISITS: usize = 200_000;

/// The number of ports.
const PORTS: u128 = 65_536;

/// Numbers from the first to the last, both included.
type Range = (u128, u128);

const V4_ALL: Range = (0, u32::MAX as u128);
const V4_LOOPBACK: Range = (0x7f00_0000, 0x7fff_ffff);
const V4_MULTICAST: Range = (0xe000_0000, 0xefff_ffff);
const V4_BROADCAST: Range = (u32::MAX as u128, u32::MAX as u128);
const V6_ALL: Range = (0, u128::MAX);
const V6_LOOPBACK: Range = (1, 1);
const V6_MULTICAST: Range = (0xff << 120, u128::MAX);

// A list of ranges is always as [`joined`] gives it, so a question on it is a binary search.

/// The ranges sorted, with those that touch joined.
fn joined(mut ranges: Vec<Range>) -> Vec<Range> {
    ranges.sort_unstable();
    ranges.dedup_by(|next, last| {
        let touch = next.0 <= last.1.saturating_add(1);
        if touch {
            last.1 = last.1.max(next.1);
        }
        touch
    });
    ranges
}

/// The first of the ranges that ends at the number or after it.
fn first_to(ranges: &[Range], number: u128) -> Option<&Range> {
    ranges.get(ranges.partition_point(|(_, hi)| *hi < number))
}

/// Whether the ranges together hold the whole of `all`.
fn cover(ranges: &[Range], all: Range) -> bool {
    first_to(ranges, all.0).is_some_and(|(lo, hi)| *lo <= all.0 && all.1 <= *hi)
}

/// Whether `all` holds each of the ranges.
fn inside(ranges: &[Range], all: Range) -> bool {
    ranges.first().is_none_or(|(lo, _)| all.0 <= *lo)
        && ranges.last().is_none_or(|(_, hi)| *hi <= all.1)
}

/// Whether one of the ranges holds a number of `other`.
fn meet(ranges: &[Range], other: Range) -> bool {
    first_to(ranges, other.0).is_some_and(|(lo, _)| *lo <= other.1)
}

/// How many numbers the ranges of ports hold.
fn count(ports: &[Range]) -> u128 {
    ports.iter().map(|(lo, hi)| hi - lo + 1).sum()
}

/// The numbers that both lists of ranges hold.
fn common(a: &[Range], b: &[Range], work: &Work) -> Vec<Range> {
    let (mut i, mut j) = (0, 0);
    let mut out = Vec::new();
    if !work.spend(a.len() + b.len()) {
        return out;
    }
    while let (Some(x), Some(y)) = (a.get(i), b.get(j)) {
        let both = (x.0.max(y.0), x.1.min(y.1));
        if both.0 <= both.1 {
            out.push(both);
        }
        if x.1 < y.1 {
            i += 1;
        } else {
            j += 1;
        }
    }
    out
}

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

/// A port or a range of ports.
fn port_range(e: &str) -> Option<Range> {
    let (lo, hi) = e.split_once('-').unwrap_or((e, e));
    if !all_digits(lo) || !all_digits(hi) {
        return None;
    }
    let range = (decimal(lo).into(), decimal(hi).into());
    (range.0 <= range.1).then_some(range)
}

/// An address as a number.
fn address(a: &str, v6: bool) -> Option<u128> {
    if v6 {
        a.parse::<std::net::Ipv6Addr>().ok().map(u128::from)
    } else {
        a.parse::<std::net::Ipv4Addr>()
            .ok()
            .map(|a| u32::from(a).into())
    }
}

/// An address, a prefix or a range of addresses.
fn address_range(e: &str, v6: bool) -> Option<Range> {
    if let Some((lo, hi)) = e.split_once('-') {
        let range = (address(lo, v6)?, address(hi, v6)?);
        return (range.0 <= range.1).then_some(range);
    }
    let Some((base, len)) = e.split_once('/') else {
        let one = address(e, v6)?;
        return Some((one, one));
    };
    let bits: u32 = if v6 { 128 } else { 32 };
    let len: u32 = len.parse().ok().filter(|l| *l <= bits)?;
    // The host bits. A shift by all 128 bits has no result, and leaves none of them.
    let host = u128::MAX.checked_shl(bits - len).map_or(u128::MAX, |m| !m);
    let base = address(base, v6)? & !host;
    Some((base, base | host))
}

/// The addresses of a match. Equal lists of one ruleset are one value.
#[derive(Debug)]
struct Addresses {
    /// The place of the list among the different ones, in the order of their first use.
    number: usize,
    ranges: Rc<[Range]>,
    /// Each range is in the multicast range of IPv4 or is its broadcast address.
    group: bool,
}

/// The ports of a match.
#[derive(Debug)]
struct Ports {
    ranges: Box<[Range]>,
    count: u128,
}

impl Ports {
    /// Whether they are at most half of all ports.
    fn few(&self) -> bool {
        self.count <= PORTS / 2
    }
}

/// One match of a rule.
#[derive(Debug)]
enum Test {
    /// The interface is `lo`.
    Lo,
    /// The interface is not `lo`.
    NotLo,
    /// A source address, with `None` for a set that cannot be read.
    Source {
        neg: bool,
        v6: bool,
        list: Option<Rc<Addresses>>,
    },
    /// A destination address.
    Dest {
        neg: bool,
        v6: bool,
        list: Rc<Addresses>,
    },
    /// `fib daddr type` of multicast and broadcast only.
    DestGroup,
    /// A protocol: whether the match lets TCP and UDP through, after its negation.
    Protocol { neg: bool, tcp: bool, udp: bool },
    /// A source port.
    SourcePort { neg: bool, ports: Rc<Ports> },
    /// A destination port.
    DestPort { neg: bool, ports: Rc<Ports> },
    /// `ct state`: whether it names `new`, and `untracked`.
    State {
        neg: bool,
        new: bool,
        untracked: bool,
    },
    /// The iptables match `recent`: `xt match "recent"`, without its parameters. [`tokens`] gives
    /// the older form of nftables 1.0.2 the same words.
    Recent,
    /// Any other match, and any statement that is not known.
    Other,
}

/// What a match looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Selector {
    Interface,
    Source { v6: bool },
    Dest { v6: bool },
    DestType,
    Protocol,
    Family,
    SourcePort,
    DestPort,
    State,
    Other,
}

impl Selector {
    /// The selector that reads the elements of a set in the same way.
    fn kind(self) -> Self {
        match self {
            Self::Dest { v6 } => Self::Source { v6 },
            Self::SourcePort => Self::DestPort,
            _ => self,
        }
    }

    /// The match of this selector on the elements of its value. `None` when they cannot be read.
    fn test(self, neg: bool, facts: Option<Facts>) -> Test {
        match (self, facts) {
            (Self::Interface, Some(Facts::Only(true))) if neg => Test::NotLo,
            (Self::Interface, Some(Facts::Only(true))) => Test::Lo,
            (Self::DestType, Some(Facts::Only(true))) if !neg => Test::DestGroup,
            (Self::Source { v6 }, Some(Facts::Addresses(list))) => Test::Source {
                neg,
                v6,
                list: Some(list),
            },
            (Self::Source { v6 }, _) => Test::Source {
                neg,
                v6,
                list: None,
            },
            (Self::Dest { v6 }, Some(Facts::Addresses(list))) => Test::Dest { neg, v6, list },
            (Self::Protocol, Some(Facts::Protocol { tcp, udp })) => Test::Protocol {
                neg,
                tcp: tcp.is_none_or(|tcp| tcp != neg),
                udp: udp.is_none_or(|udp| udp != neg),
            },
            (Self::Protocol, _) => Test::Protocol {
                neg,
                tcp: true,
                udp: true,
            },
            (Self::SourcePort, Some(Facts::Ports(ports))) => Test::SourcePort { neg, ports },
            (Self::DestPort, Some(Facts::Ports(ports))) => Test::DestPort { neg, ports },
            (Self::State, Some(Facts::State { new, untracked })) => Test::State {
                neg,
                new,
                untracked,
            },
            _ => Test::Other,
        }
    }
}

/// What the elements of a value or of a named set say to one kind of selector.
#[derive(Debug, Clone)]
enum Facts {
    Addresses(Rc<Addresses>),
    Ports(Rc<Ports>),
    /// Whether they hold TCP, and UDP. `None` when one cannot be read, which can be both.
    Protocol {
        tcp: Option<bool>,
        udp: Option<bool>,
    },
    /// The only element is this family.
    Family(Family),
    /// There are elements, and only those that the selector knows: `lo` for an interface,
    /// `multicast` and `broadcast` for a type of address.
    Only(bool),
    State {
        new: bool,
        untracked: bool,
    },
}

/// The values of the rules of a ruleset. Each set is read once for each kind of selector, and the
/// rules that name it share the result.
struct Values<'a> {
    work: &'a Work,
    sets: &'a [String],
    set_numbers: &'a Numbers<'a>,
    /// By the number of the set and the [`Selector::kind`]. `None` when it cannot be read.
    read: HashMap<(usize, Selector), Option<Facts>>,
    addresses: HashMap<Rc<[Range]>, Rc<Addresses>>,
}

impl<'a> Values<'a> {
    /// Reads the elements for a selector. `None` when they cannot be read.
    fn facts<'e>(
        &mut self,
        selector: Selector,
        elements: impl Iterator<Item = &'e str>,
    ) -> Option<Facts> {
        let work = self.work;
        let mut elements = elements.take_while(|_| work.spend(1));
        Some(match selector.kind() {
            Selector::Source { v6 } => {
                let ranges = ranges(elements, |e| address_range(e, v6), work)?;
                Facts::Addresses(self.shared(ranges))
            }
            Selector::DestPort => {
                let ranges = ranges(elements, port_range, work)?;
                Facts::Ports(Rc::new(Ports {
                    count: count(&ranges),
                    ranges: ranges.into(),
                }))
            }
            Selector::Protocol => protocol(elements),
            Selector::Family => {
                let family = match elements.next()? {
                    "ipv4" => Family::V4,
                    "ipv6" => Family::V6,
                    _ => return None,
                };
                if elements.next().is_some() {
                    return None;
                }
                Facts::Family(family)
            }
            Selector::Interface => Facts::Only(only(elements, &["lo"])),
            Selector::DestType => Facts::Only(only(elements, &["multicast", "broadcast"])),
            Selector::State => {
                let (mut new, mut untracked) = (false, false);
                for name in elements {
                    new |= name == "new";
                    untracked |= name == "untracked";
                }
                Facts::State { new, untracked }
            }
            _ => return None,
        })
    }

    /// The elements of a named set of the table for a selector. `None` when there is no such set,
    /// or when it cannot be read.
    fn named(&mut self, selector: Selector, table: usize, name: &str) -> Option<Facts> {
        let set = *self.set_numbers.get(&(table, name))?;
        let key = (set, selector.kind());
        if let Some(facts) = self.read.get(&key) {
            return facts.clone();
        }
        let sets = self.sets;
        let facts = self.facts(selector, elements(&sets[set]));
        self.read.insert(key, facts.clone());
        facts
    }

    /// The one value for equal lists of addresses.
    fn shared(&mut self, ranges: Vec<Range>) -> Rc<Addresses> {
        if let Some(list) = self.addresses.get(ranges.as_slice()) {
            return list.clone();
        }
        let ranges: Rc<[Range]> = ranges.into();
        let list = Rc::new(Addresses {
            number: self.addresses.len(),
            group: ranges
                .iter()
                .all(|r| inside(&[*r], V4_MULTICAST) || *r == V4_BROADCAST),
            ranges: ranges.clone(),
        });
        self.addresses.insert(ranges, list.clone());
        list
    }
}

/// The ranges of the elements. `None` when one cannot be read.
fn ranges<'e>(
    elements: impl Iterator<Item = &'e str>,
    read: impl Fn(&str) -> Option<Range>,
    work: &Work,
) -> Option<Vec<Range>> {
    let mut out = Vec::new();
    for e in elements {
        let range = read(e)?;
        if !work.spend(KEPT) {
            return None;
        }
        out.push(range);
    }
    Some(joined(out))
}

/// Whether there are elements, and each is one of the words.
fn only<'e>(elements: impl Iterator<Item = &'e str>, words: &[&str]) -> bool {
    let mut elements = elements.peekable();
    elements.peek().is_some() && elements.all(|e| words.contains(&e))
}

/// The protocols, by name or number.
fn protocol<'e>(elements: impl Iterator<Item = &'e str>) -> Facts {
    let (mut tcp, mut udp) = (Some(false), Some(false));
    for e in elements {
        if let Some(range) = port_range(e) {
            tcp = tcp.map(|tcp| tcp || meet(&[range], (6, 6)));
            udp = udp.map(|udp| udp || meet(&[range], (17, 17)));
        } else if e == "tcp" {
            tcp = tcp.map(|_| true);
        } else if e == "udp" {
            udp = udp.map(|_| true);
        } else if !e.starts_with(|c: char| c.is_ascii_lowercase())
            || !e
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        {
            (tcp, udp) = (None, None);
        }
    }
    Facts::Protocol { tcp, udp }
}

/// The protocol that a match on a field of its header implies.
const fn implied(tcp: bool, udp: bool) -> Test {
    Test::Protocol {
        neg: false,
        tcp,
        udp,
    }
}

/// The chain that a jump or a goto leads to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Target {
    /// `None` when there is no such chain.
    chain: Option<usize>,
    name: Name,
}

/// The names of chains that mean something.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Name {
    /// `ufw-before-input` or `ufw6-before-input`.
    UfwInput,
    /// `ufw-user-limit` or `ufw6-user-limit`.
    UfwLimit,
    Other,
}

/// The verdict of a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Accept,
    Drop,
    Return,
    Jump(Target),
    Goto(Target),
}

/// A rule with a verdict.
#[derive(Debug)]
struct Rule {
    /// The matches of every entry.
    tests: Box<[Test]>,
    /// The verdicts in order: those of the verdict maps, each with the match on its key, then the
    /// verdict of the rule itself. Each of them counts as a rule of its own.
    entries: Box<[(Option<Test>, Verdict)]>,
    /// The rule can match IPv4 packets.
    v4: bool,
    /// The rule can match IPv6 packets.
    v6: bool,
}

/// The reader of one rule.
struct Reader<'a, 'v> {
    tokens: &'a [&'a str],
    values: &'a mut Values<'v>,
    chains: &'a Numbers<'v>,
    /// The table of the rule, which holds its chains and named sets.
    table: usize,
    tests: Vec<Test>,
    v4: bool,
    v6: bool,
    verdict: Option<Verdict>,
    /// The entries of a verdict map.
    entries: Vec<(Option<Test>, Verdict)>,
}

impl<'a> Reader<'a, '_> {
    /// Keeps a match of the rule.
    fn test(&mut self, test: Test) {
        if self.values.work.spend(KEPT) {
            self.tests.push(test);
        }
    }

    /// Keeps an entry of a verdict map.
    fn entry(&mut self, test: Test, verdict: Verdict) {
        if self.values.work.spend(KEPT) {
            self.entries.push((Some(test), verdict));
        }
    }

    /// The token at `i`, or `""` past the end.
    fn at(&self, i: usize) -> &'a str {
        self.tokens.get(i).copied().unwrap_or("")
    }

    /// The index after the `}` of the `{` at `i`.
    fn after_braces(&self, i: usize) -> usize {
        let mut depth = 0;
        for j in i..self.tokens.len() {
            match self.at(j) {
                "{" => depth += 1,
                "}" => {
                    depth -= 1;
                    if depth == 0 {
                        return j + 1;
                    }
                }
                _ => {}
            }
        }
        self.tokens.len()
    }

    /// The verdict at `i`: `accept`, `drop`, `return`, `jump <chain>` or `goto <chain>`.
    fn verdict_at(&self, i: usize) -> Option<Verdict> {
        let target = || {
            let name = unq(self.at(i + 1));
            Target {
                chain: self.chains.get(&(self.table, name)).copied(),
                name: match name {
                    "ufw-before-input" | "ufw6-before-input" => Name::UfwInput,
                    "ufw-user-limit" | "ufw6-user-limit" => Name::UfwLimit,
                    _ => Name::Other,
                },
            }
        };
        Some(match self.at(i) {
            "accept" => Verdict::Accept,
            "drop" => Verdict::Drop,
            "return" => Verdict::Return,
            "jump" => Verdict::Jump(target()),
            "goto" => Verdict::Goto(target()),
            _ => return None,
        })
    }

    /// Reads the whole rule.
    fn read(&mut self) {
        let mut i = 0;
        while i < self.tokens.len() {
            i = match self.at(i) {
                "counter" => {
                    let mut j = i + 1;
                    while matches!(self.at(j), "packets" | "bytes" | "name") {
                        j += 2;
                    }
                    j
                }
                "log" => {
                    let mut j = i + 1;
                    while matches!(
                        self.at(j),
                        "prefix" | "group" | "snaplen" | "queue-threshold" | "level" | "flags"
                    ) {
                        j += 2;
                    }
                    j
                }
                // The rest of a reject is how it answers. A rejected packet is not let in.
                "reject" => return,
                // A program outside the kernel decides, so the packet can be let in.
                "queue" => {
                    self.test(Test::Other);
                    self.verdict = Some(Verdict::Accept);
                    return;
                }
                // The same as a target of iptables, without the extension files of iptables.
                "xt" if self.at(i + 1) == "target" && unq(self.at(i + 2)) == "NFQUEUE" => {
                    self.test(Test::Other);
                    self.verdict = Some(Verdict::Accept);
                    return;
                }
                "xt" if self.at(i + 1) == "match" => {
                    self.test(if unq(self.at(i + 2)) == "recent" {
                        Test::Recent
                    } else {
                        Test::Other
                    });
                    i + 3
                }
                "continue" => i + 1,
                "jump" | "goto" => {
                    self.verdict = self.verdict_at(i);
                    i + 2
                }
                "accept" | "drop" | "return" => {
                    self.verdict = self.verdict_at(i);
                    i + 1
                }
                "vmap" => self.verdict_map(Selector::Other, i),
                "{" => {
                    self.test(Test::Other);
                    self.after_braces(i)
                }
                _ => match self.selector(i) {
                    Some((selector, next)) => self.value(selector, next),
                    None => {
                        self.test(Test::Other);
                        i + 1
                    }
                },
            };
        }
    }

    /// The selector at `i` and the index after it. The protocol and the family that it implies go
    /// into the rule.
    fn selector(&mut self, i: usize) -> Option<(Selector, usize)> {
        let (word, field) = (self.at(i), self.at(i + 1));
        let port = |s| match s {
            "dport" => Selector::DestPort,
            "sport" => Selector::SourcePort,
            _ => Selector::Other,
        };
        Some(match (word, field) {
            ("iif" | "iifname", _) => (Selector::Interface, i + 1),
            ("ip" | "ip6", _) if hfield(field) => {
                let v6 = word == "ip6";
                if v6 {
                    self.v4 = false;
                } else {
                    self.v6 = false;
                }
                let selector = match field {
                    "saddr" => Selector::Source { v6 },
                    "daddr" => Selector::Dest { v6 },
                    "protocol" | "nexthdr" => Selector::Protocol,
                    _ => Selector::Other,
                };
                (selector, i + 2)
            }
            ("meta", "l4proto") => (Selector::Protocol, i + 2),
            ("meta", "nfproto") => (Selector::Family, i + 2),
            ("tcp" | "udp", _) => {
                self.test(implied(word == "tcp", word == "udp"));
                (port(field), i + 2)
            }
            ("th", _) => (port(field), i + 2),
            (
                "icmp" | "icmpv6" | "igmp" | "esp" | "ah" | "comp" | "udplite" | "sctp" | "dccp",
                _,
            ) => {
                self.test(implied(false, false));
                (Selector::Other, i + 2)
            }
            ("ct", "state") => (Selector::State, i + 2),
            ("fib", "daddr") if self.at(i + 2) == "type" => (Selector::DestType, i + 3),
            _ => return None,
        })
    }

    /// Reads the operator and the value of a selector at `i`, and gives the index after them.
    fn value(&mut self, selector: Selector, mut i: usize) -> usize {
        if self.at(i) == "vmap" {
            return self.verdict_map(selector, i);
        }
        let mut neg = false;
        match self.at(i) {
            "==" | "eq" => i += 1,
            "!=" | "ne" => {
                neg = true;
                i += 1;
            }
            "<" | ">" | "<=" | ">=" | "lt" | "gt" | "le" | "ge" => {
                self.test(Test::Other);
                return i + 2;
            }
            // A mask, such as `ip saddr & 255.0.0.0 == 10.0.0.0`.
            "&" | "|" | "^" | "<<" | ">>" | "map" | "" => {
                self.test(Test::Other);
                return i + 1;
            }
            _ => {}
        }
        let (facts, next) = if self.at(i) == "{" {
            let next = self.after_braces(i);
            let inner = &self.tokens[i + 1..next.saturating_sub(1).max(i + 1)];
            let elements = inner
                .split(|t| *t == ",")
                .filter_map(|e| e.first().map(|w| unq(w)));
            (self.values.facts(selector, elements), next)
        } else if let Some(name) = self.at(i).strip_prefix('@') {
            (self.values.named(selector, self.table, unq(name)), i + 1)
        } else {
            let more = self.tokens[(i + 1).min(self.tokens.len())..].chunks(2);
            let more = more.take_while(|c| c[0] == ",");
            let next = i + 1 + 2 * more.clone().count();
            let first = std::iter::once(self.at(i));
            let elements = first.chain(more.map(|c| c.get(1).copied().unwrap_or("")));
            (self.values.facts(selector, elements.map(unq)), next)
        };
        match facts {
            Some(Facts::Family(family)) if (family == Family::V4) == neg => self.v4 = false,
            Some(Facts::Family(_)) => self.v6 = false,
            facts => self.test(selector.test(neg, facts)),
        }
        next
    }

    /// Reads the verdict map at `i`, the `vmap` token, on the value of the selector. A named map
    /// and an entry that cannot be read can accept.
    fn verdict_map(&mut self, selector: Selector, i: usize) -> usize {
        if self.at(i + 1) != "{" {
            self.entry(Test::Other, Verdict::Accept);
            return i + 2;
        }
        let next = self.after_braces(i + 1);
        let mut start = i + 2;
        while start + 1 < next {
            let mut end = start;
            while end + 1 < next && self.at(end) != "," {
                end += 1;
            }
            let colon = (start..end).find(|j| self.at(*j) == ":");
            let verdict = colon.and_then(|c| self.verdict_at(c + 1));
            let continues = colon.is_some_and(|c| self.at(c + 1) == "continue");
            match verdict {
                Some(verdict) => {
                    let test = match unq(self.at(start)) {
                        "*" => Test::Other,
                        key => {
                            let facts = self.values.facts(selector, std::iter::once(key));
                            selector.test(false, facts)
                        }
                    };
                    self.entry(test, verdict);
                }
                None if continues => {}
                None => self.entry(Test::Other, Verdict::Accept),
            }
            start = end + 1;
        }
        next
    }
}

/// The rule of a rule text of a chain of the table. `None` for a rule with no verdict, or with
/// `reject`.
fn rule<'v>(
    text: &str,
    table: usize,
    chains: &Numbers<'v>,
    values: &mut Values<'v>,
) -> Option<Rule> {
    let work = values.work;
    let text = quoted(&drop_comments(text));
    let mut reader = Reader {
        tokens: &tokens(&text, work),
        values,
        chains,
        table,
        tests: Vec::new(),
        v4: true,
        v6: true,
        verdict: None,
        entries: Vec::new(),
    };
    reader.read();
    // A concatenation, such as `ip saddr . tcp dport { 10.0.0.1 . 22 }`, is one match of several
    // fields. None of them is read.
    if reader.tokens.contains(&".") {
        (reader.v4, reader.v6) = (true, true);
        reader.tests = vec![Test::Other];
        for (test, _) in &mut reader.entries {
            *test = Some(Test::Other);
        }
    }
    let own = reader.verdict.map(|verdict| (None, verdict));
    reader.entries.extend(own);
    if reader.entries.is_empty() || !work.spend(KEPT) {
        return None;
    }
    Some(Rule {
        tests: reader.tests.into(),
        entries: reader.entries.into(),
        v4: reader.v4,
        v6: reader.v6,
    })
}

/// Whether the matches let a new packet in from another interface than `lo`.
fn takes_new(tests: &[&Test]) -> bool {
    !tests.iter().any(|t| match t {
        Test::Lo => true,
        Test::State {
            neg: false,
            new,
            untracked,
        } => !new && !untracked,
        _ => false,
    })
}

/// Whether the matches let TCP through, and UDP.
fn protocols(tests: &[&Test]) -> (bool, bool) {
    tests.iter().fold((true, true), |all, t| match t {
        Test::Protocol { tcp, udp, .. } => (all.0 && *tcp, all.1 && *udp),
        _ => all,
    })
}

/// Whether every destination port match lets the port through.
fn takes_port(tests: &[&Test], port: u128) -> bool {
    tests.iter().all(|t| match t {
        Test::DestPort { neg, ports } => meet(&ports.ranges, (port, port)) != *neg,
        _ => true,
    })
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
        matches!(t, Test::Source { neg: false, v6, list: Some(list) }
            if cover(&list.ranges, if *v6 { V6_LOOPBACK } else { V4_LOOPBACK }))
    };
    tests.iter().any(|t| whole(t)) && tests.iter().all(|t| whole(t) || matches!(t, Test::NotLo))
}

/// Whether the match is on a source address, and not on every address.
fn is_source(test: &Test) -> bool {
    match test {
        Test::Source {
            neg: false,
            v6,
            list,
        } => list
            .as_ref()
            .is_none_or(|l| !cover(&l.ranges, if *v6 { V6_ALL } else { V4_ALL })),
        _ => false,
    }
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
    let all = match family {
        Family::V4 => V4_ALL,
        Family::V6 => V6_ALL,
    };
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
    count(&joined(open)) > PORTS / 2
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

/// What a walk meets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Accept,
    Drop,
    /// A jump or goto, before the events of its chain.
    Jump(Target),
    /// A chain that does not exist, a loop, or a walk that is too deep or too long.
    Unsure,
}

#[derive(Debug)]
struct Event<'a, 'p> {
    kind: Kind,
    /// The matches of the rule and of the jumps that lead to it.
    tests: &'p [&'a Test],
    /// A `return` or `goto` before it can have taken the packet past this point.
    passed: bool,
}

impl Event<'_, '_> {
    /// Whether it lets a packet in, or can.
    fn accepts(&self) -> bool {
        matches!(self.kind, Kind::Accept | Kind::Unsure)
    }
}

#[derive(Debug)]
struct Chain<'a> {
    /// The number of its table.
    table: usize,
    name: &'a str,
    /// A base chain with `hook input` of a table that filters IP packets and is not dormant.
    input: bool,
    drop: bool,
    /// The number of rule texts.
    texts: usize,
    rules: Vec<Rule>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    V4,
    V6,
}

const FAMILIES: [Family; 2] = [Family::V4, Family::V6];

/// The tables and the chains of a ruleset, by their number.
#[derive(Debug)]
struct Ruleset<'a> {
    tables: Vec<Table<'a>>,
    /// Those of a table that filters no IP packets have no rules here.
    chains: Vec<Chain<'a>>,
    work: &'a Work,
}

/// One walk of a base chain. It hands each event to `judge`, which ends the walk when it has its
/// answer.
struct Walk<'a, F> {
    rs: &'a Ruleset<'a>,
    family: Family,
    /// Whether the matches take the packet that the walk is about, for `return` and `goto`.
    takes: fn(&[&Test]) -> bool,
    judge: F,
    visits: usize,
    path: Vec<&'a Test>,
    /// The chains that the walk is in.
    stack: Vec<usize>,
}

impl<'a, F: FnMut(&Event<'a, '_>) -> ControlFlow<()>> Walk<'a, F> {
    fn event(&mut self, kind: Kind, passed: bool) -> ControlFlow<()> {
        (self.judge)(&Event {
            kind,
            tests: &self.path,
            passed,
        })
    }

    fn chain(&mut self, chain: usize, mut passed: bool) -> ControlFlow<()> {
        self.stack.push(chain);
        for rule in &self.rs.chains[chain].rules {
            for (test, verdict) in &rule.entries {
                self.visits += 1;
                if self.visits == MAX_VISITS {
                    self.path.clear();
                    self.event(Kind::Unsure, passed)?;
                    return ControlFlow::Break(());
                }
                let depth = self.path.len();
                let applies = match self.family {
                    Family::V4 => rule.v4,
                    Family::V6 => rule.v6,
                };
                // The judge looks at each match on the path, so they count at each event.
                let price = if applies { depth + rule.tests.len() } else { 0 };
                if !self.rs.work.spend(1 + price) {
                    return ControlFlow::Break(());
                }
                if !applies {
                    continue;
                }
                self.path.extend(rule.tests.iter().chain(test));
                match verdict {
                    Verdict::Accept => self.event(Kind::Accept, passed)?,
                    Verdict::Drop => self.event(Kind::Drop, passed)?,
                    Verdict::Return => passed |= (self.takes)(&self.path),
                    Verdict::Jump(target) | Verdict::Goto(target) => {
                        self.event(Kind::Jump(*target), passed)?;
                        match target.chain {
                            Some(next)
                                if self.stack.len() <= MAX_JUMP_DEPTH
                                    && !self.stack.contains(&next) =>
                            {
                                self.chain(next, passed)?;
                            }
                            _ => self.event(Kind::Unsure, passed)?,
                        }
                        // After a goto, a packet does not come back to this chain.
                        if matches!(verdict, Verdict::Goto(_)) {
                            passed |= (self.takes)(&self.path);
                        }
                    }
                }
                self.path.truncate(depth);
            }
        }
        self.stack.pop();
        ControlFlow::Continue(())
    }
}

impl<'a> Ruleset<'a> {
    fn new(text: Structure<'a>, work: &'a Work) -> Self {
        let Structure {
            tables,
            chains: texts,
            chain_numbers,
            sets,
            set_numbers,
        } = text;
        let mut values = Values {
            work,
            sets: &sets,
            set_numbers: &set_numbers,
            read: HashMap::new(),
            addresses: HashMap::new(),
        };
        let mut chains = Vec::with_capacity(texts.len());
        for chain in texts {
            let table = &tables[chain.table];
            let filters = matches!(table.family, "ip" | "ip6" | "inet");
            let mut rules = Vec::new();
            for text in &chain.rules {
                if !filters || work.spent() {
                    break;
                }
                rules.extend(rule(text, chain.table, &chain_numbers, &mut values));
            }
            chains.push(Chain {
                table: chain.table,
                name: chain.name,
                input: chain.input && filters && !table.dormant,
                drop: chain.drop,
                texts: chain.rules.len(),
                rules,
            });
        }
        Self {
            tables,
            chains,
            work,
        }
    }

    /// The numbers of the input base chains that see packets of the family.
    fn bases(&self, family: Family) -> impl Iterator<Item = usize> {
        (0..self.chains.len()).filter(move |base| {
            let chain = &self.chains[*base];
            chain.input
                && match self.tables[chain.table].family {
                    "ip" => family == Family::V4,
                    "ip6" => family == Family::V6,
                    _ => true,
                }
        })
    }

    /// Hands the events of a base chain, in rule order, to `judge` until it breaks.
    fn walk<'r>(
        &'r self,
        base: usize,
        family: Family,
        takes: fn(&[&Test]) -> bool,
        judge: impl FnMut(&Event<'r, '_>) -> ControlFlow<()>,
    ) {
        let mut walk = Walk {
            rs: self,
            family,
            takes,
            judge,
            visits: 0,
            path: Vec::new(),
            stack: Vec::new(),
        };
        // The judge keeps its own answer.
        let _ = walk.chain(base, false);
    }

    /// Whether one of the events of a base chain is as `wanted`.
    fn any(
        &self,
        base: usize,
        family: Family,
        takes: fn(&[&Test]) -> bool,
        wanted: impl Fn(&Event) -> bool,
    ) -> bool {
        let mut found = false;
        self.walk(base, family, takes, |e| {
            found = wanted(e);
            if found {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        });
        found
    }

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

/// The value of `firewall_input` from the output of `nft list ruleset`:
/// `<manager> <policy> <loopback_guard> <ssh_limit>`. "Firewall values" in
/// docs/designs/check_library.md defines each field, and the value for a ruleset that takes too
/// much work.
pub fn firewall_input(ruleset: &str) -> Result<String, ParseError> {
    let work = &Work::new();
    let rs = Ruleset::new(structure(ruleset, work)?, work);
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
        return Ok("mixed accept no no".to_string());
    }
    Ok(format!(
        "{manager} {policy} {} {}",
        yes_no(guard),
        yes_no(limit)
    ))
}

/// The ports that the accept rules of a ruleset name, for each address family.
#[derive(Debug, Clone, PartialEq, Eq)]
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
    /// than `lo`. A match that covers more than half of the ports names none, and nor does a
    /// negated one. No port is ruled in a ruleset that takes too much work.
    pub fn read(ruleset: &str) -> Result<Self, ParseError> {
        let work = &Work::new();
        let rs = Ruleset::new(structure(ruleset, work)?, work);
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
                if e.kind == Kind::Accept && takes_new(e.tests) {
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
