//! The rules of `nft list ruleset`, for the facts that read what the input chains do. [`super::nft`]
//! reads the structure of the ruleset.
//!
//! Each rule becomes its matches and its verdict. A walk of a base chain then gives the accepts,
//! drops and jumps in rule order, each with the matches of the jumps that lead to it. A match
//! that this module does not know is [`Test::Other`].
//!
//! Each call has one [`Work`], which every loop here charges, so that no text keeps the helper busy
//! for long. A step of a walk charges the matches on its path. So each question about a match has to
//! be a fixed number of steps, or a binary search: the elements of a set are read once, into
//! [`Facts`].

use std::collections::HashMap;
use std::ops::ControlFlow;
use std::rc::Rc;

use super::nft::{
    KEPT, MAX_JUMP_DEPTH, Numbers, Structure, Table, Work, drop_comments, elements, hfield, quoted,
    tokens, unq,
};
use super::{all_digits, decimal};

/// The most rules that one walk visits. A longer walk ends as unsure.
const MAX_VISITS: usize = 200_000;

/// The number of ports.
pub(super) const PORTS: u128 = 65_536;

/// Numbers from the first to the last, both included.
pub(super) type Range = (u128, u128);

pub(super) const V4_ALL: Range = (0, u32::MAX as u128);
pub(super) const V4_MULTICAST: Range = (0xe000_0000, 0xefff_ffff);
const V4_BROADCAST: Range = (u32::MAX as u128, u32::MAX as u128);
pub(super) const V6_ALL: Range = (0, u128::MAX);

// A list of ranges is always as [`joined`] gives it, so a question on it is a binary search.

/// The ranges sorted, with those that touch joined.
pub(super) fn joined(mut ranges: Vec<Range>) -> Vec<Range> {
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
pub(super) fn cover(ranges: &[Range], all: Range) -> bool {
    first_to(ranges, all.0).is_some_and(|(lo, hi)| *lo <= all.0 && all.1 <= *hi)
}

/// Whether `all` holds each of the ranges.
pub(super) fn inside(ranges: &[Range], all: Range) -> bool {
    ranges.first().is_none_or(|(lo, _)| all.0 <= *lo)
        && ranges.last().is_none_or(|(_, hi)| *hi <= all.1)
}

/// Whether one of the ranges holds a number of `other`.
pub(super) fn meet(ranges: &[Range], other: Range) -> bool {
    first_to(ranges, other.0).is_some_and(|(lo, _)| *lo <= other.1)
}

/// How many numbers the ranges of ports hold.
pub(super) fn count(ports: &[Range]) -> u128 {
    ports.iter().map(|(lo, hi)| hi - lo + 1).sum()
}

/// The numbers that both lists of ranges hold.
pub(super) fn common(a: &[Range], b: &[Range], work: &Work) -> Vec<Range> {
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
pub(super) struct Addresses {
    /// The place of the list among the different ones, in the order of their first use.
    pub(super) number: usize,
    pub(super) ranges: Rc<[Range]>,
    /// Each range is in the multicast range of IPv4 or is its broadcast address.
    pub(super) group: bool,
}

/// The ports of a match.
#[derive(Debug)]
pub(super) struct Ports {
    pub(super) ranges: Box<[Range]>,
    count: u128,
}

impl Ports {
    /// Whether they are at most half of all ports.
    pub(super) fn few(&self) -> bool {
        self.count <= PORTS / 2
    }
}

/// One match of a rule.
#[derive(Debug)]
pub(super) enum Test {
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
pub(super) struct Target {
    /// `None` when there is no such chain.
    pub(super) chain: Option<usize>,
    pub(super) name: Name,
}

/// The names of chains that mean something.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Name {
    /// `ufw-before-input` or `ufw6-before-input`.
    UfwInput,
    /// `ufw-user-limit` or `ufw6-user-limit`.
    UfwLimit,
    Other,
}

/// The verdict of a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Verdict {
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
pub(super) fn takes_new(tests: &[&Test]) -> bool {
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
pub(super) fn protocols(tests: &[&Test]) -> (bool, bool) {
    tests.iter().fold((true, true), |all, t| match t {
        Test::Protocol { tcp, udp, .. } => (all.0 && *tcp, all.1 && *udp),
        _ => all,
    })
}

/// Whether every destination port match lets the port through.
pub(super) fn takes_port(tests: &[&Test], port: u128) -> bool {
    tests.iter().all(|t| match t {
        Test::DestPort { neg, ports } => meet(&ports.ranges, (port, port)) != *neg,
        _ => true,
    })
}

/// What a walk meets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Accept,
    Drop,
    /// A jump or goto, before the events of its chain.
    Jump(Target),
    /// A chain that does not exist, a loop, or a walk that is too deep or too long.
    Unsure,
}

#[derive(Debug)]
pub(super) struct Event<'a, 'p> {
    pub(super) kind: Kind,
    /// The matches of the rule and of the jumps that lead to it.
    pub(super) tests: &'p [&'a Test],
    /// A `return` or `goto` before it can have taken the packet past this point.
    pub(super) passed: bool,
}

impl Event<'_, '_> {
    /// Whether it lets a packet in, or can.
    pub(super) fn accepts(&self) -> bool {
        matches!(self.kind, Kind::Accept | Kind::Unsure)
    }
}

#[derive(Debug)]
pub(super) struct Chain<'a> {
    /// The number of its table.
    pub(super) table: usize,
    pub(super) name: &'a str,
    /// A base chain with `hook input` of a table that filters IP packets and is not dormant.
    pub(super) input: bool,
    pub(super) drop: bool,
    /// The number of rule texts.
    pub(super) texts: usize,
    rules: Vec<Rule>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Family {
    V4,
    V6,
}

pub(super) const FAMILIES: [Family; 2] = [Family::V4, Family::V6];

/// The tables and the chains of a ruleset, by their number.
#[derive(Debug)]
pub(super) struct Ruleset<'a> {
    pub(super) tables: Vec<Table<'a>>,
    /// Those of a table that filters no IP packets have no rules here.
    pub(super) chains: Vec<Chain<'a>>,
    pub(super) work: &'a Work,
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
    pub(super) fn new(text: Structure<'a>, work: &'a Work) -> Self {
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
    pub(super) fn bases(&self, family: Family) -> impl Iterator<Item = usize> {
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
    pub(super) fn walk<'r>(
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
    pub(super) fn any(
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
}
