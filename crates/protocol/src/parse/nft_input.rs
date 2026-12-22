//! `firewall_input`, `seawall_tables` and the field `ruled` of `listening_ports`: what the input
//! chains of `nft list ruleset` do as a whole. [`super::nft`] reads the structure of the ruleset,
//! and answers for one port.
//!
//! Each rule becomes its matches and its verdict. A walk of a base chain then gives the accepts,
//! drops and jumps in rule order, each with the matches of the jumps that lead to it. A match
//! that this module does not know is [`Test::Other`]. Each answer errs toward a finding: `Other`
//! never makes an accept narrow, never lets a drop count and never names a port.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::nft::{
    ChainKey, MAX_JUMP_DEPTH, Structure, drop_comments, hfield, quoted, structure, unq,
};
use super::ss::Socket;
use super::{ParseError, all_digits, decimal, fields};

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

/// The ranges sorted, with those that touch joined.
fn joined(ranges: &[Range]) -> Vec<Range> {
    let mut sorted = ranges.to_vec();
    sorted.sort_unstable();
    let mut out: Vec<Range> = Vec::new();
    for (lo, hi) in sorted {
        match out.last_mut() {
            Some(last) if lo <= last.1.saturating_add(1) => last.1 = last.1.max(hi),
            _ => out.push((lo, hi)),
        }
    }
    out
}

/// Whether the ranges together hold the whole of `all`.
fn cover(ranges: &[Range], all: Range) -> bool {
    joined(ranges)
        .iter()
        .any(|(lo, hi)| *lo <= all.0 && all.1 <= *hi)
}

/// Whether `all` holds each of the ranges.
fn inside(ranges: &[Range], all: Range) -> bool {
    ranges.iter().all(|(lo, hi)| all.0 <= *lo && *hi <= all.1)
}

/// Whether one of the ranges holds a number of `other`.
fn meet(ranges: &[Range], other: Range) -> bool {
    ranges
        .iter()
        .any(|(lo, hi)| *lo <= other.1 && other.0 <= *hi)
}

/// The numbers that both lists of ranges hold.
fn common(a: &[Range], b: &[Range]) -> Vec<Range> {
    let (a, b) = (joined(a), joined(b));
    let (mut i, mut j) = (0, 0);
    let mut out = Vec::new();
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

/// One match of a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Test {
    /// The interface is `lo`.
    Lo,
    /// The interface is not `lo`.
    NotLo,
    /// A source address, with `None` for a set that cannot be read.
    Source {
        neg: bool,
        v6: bool,
        ranges: Option<Vec<Range>>,
    },
    /// A destination address.
    Dest {
        neg: bool,
        v6: bool,
        ranges: Vec<Range>,
    },
    /// `fib daddr type` of multicast and broadcast only.
    DestGroup,
    /// A protocol: whether the match lets TCP and UDP through, after its negation.
    Protocol { neg: bool, tcp: bool, udp: bool },
    /// A source port.
    SourcePort { neg: bool, ranges: Vec<Range> },
    /// A destination port.
    DestPort { neg: bool, ranges: Vec<Range> },
    /// `ct state`.
    State { neg: bool, names: Vec<String> },
    /// The iptables match `recent`. Newer `nft` releases print `xt match "recent"` without its
    /// parameters. nftables 1.0.2 prints `# recent:` and the parameters.
    Recent,
    /// Any other match, and any statement that is not known.
    Other,
}

/// What a match looks at.
#[derive(Debug, Clone, Copy)]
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
    /// The match of this selector on the elements of its value. `None` when they cannot be read.
    fn test(self, neg: bool, elements: Option<&[String]>) -> Test {
        let ports = || -> Option<Vec<Range>> { elements?.iter().map(|e| port_range(e)).collect() };
        let addresses =
            |v6| -> Option<Vec<Range>> { elements?.iter().map(|e| address_range(e, v6)).collect() };
        let all_in = |words: &[&str]| {
            elements.is_some_and(|e| !e.is_empty() && e.iter().all(|x| words.contains(&x.as_str())))
        };
        match self {
            Self::Interface if all_in(&["lo"]) => {
                if neg {
                    Test::NotLo
                } else {
                    Test::Lo
                }
            }
            Self::Source { v6 } => Test::Source {
                neg,
                v6,
                ranges: addresses(v6),
            },
            Self::Dest { v6 } => {
                addresses(v6).map_or(Test::Other, |ranges| Test::Dest { neg, v6, ranges })
            }
            Self::DestType if !neg && all_in(&["multicast", "broadcast"]) => Test::DestGroup,
            Self::Protocol => protocol(neg, elements),
            Self::SourcePort => {
                ports().map_or(Test::Other, |ranges| Test::SourcePort { neg, ranges })
            }
            Self::DestPort => ports().map_or(Test::Other, |ranges| Test::DestPort { neg, ranges }),
            Self::State => elements.map_or(Test::Other, |names| Test::State {
                neg,
                names: names.to_vec(),
            }),
            Self::Interface | Self::DestType | Self::Family | Self::Other => Test::Other,
        }
    }
}

/// The match on a protocol, by name or number. An element that cannot be read can be both TCP
/// and UDP.
fn protocol(neg: bool, elements: Option<&[String]>) -> Test {
    let (mut tcp, mut udp, mut unread) = (false, false, elements.is_none());
    for e in elements.unwrap_or_default() {
        if let Some(range) = port_range(e) {
            tcp |= meet(&[range], (6, 6));
            udp |= meet(&[range], (17, 17));
        } else {
            match e.as_str() {
                "tcp" => tcp = true,
                "udp" => udp = true,
                name => {
                    unread |= !name.starts_with(|c: char| c.is_ascii_lowercase())
                        || !name
                            .bytes()
                            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-');
                }
            }
        }
    }
    Test::Protocol {
        neg,
        tcp: unread || tcp != neg,
        udp: unread || udp != neg,
    }
}

/// The protocol that a match on a field of its header implies.
const fn implied(tcp: bool, udp: bool) -> Test {
    Test::Protocol {
        neg: false,
        tcp,
        udp,
    }
}

/// The verdict of a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Verdict {
    Accept,
    Drop,
    Return,
    Jump(String),
    Goto(String),
}

/// A rule with a verdict. A verdict map gives one rule for each of its entries.
#[derive(Debug, Clone)]
struct Rule {
    tests: Vec<Test>,
    /// The rule can match IPv4 packets.
    v4: bool,
    /// The rule can match IPv6 packets.
    v6: bool,
    verdict: Verdict,
}

/// The reader of one rule.
struct Reader<'a> {
    tokens: Vec<&'a str>,
    sets: &'a HashMap<ChainKey, Vec<String>>,
    /// The chain of the rule, whose table holds its named sets.
    chain: &'a ChainKey,
    tests: Vec<Test>,
    v4: bool,
    v6: bool,
    verdict: Option<Verdict>,
    /// The entries of a verdict map.
    entries: Vec<(Test, Verdict)>,
}

impl<'a> Reader<'a> {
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
        let target = || unq(self.at(i + 1)).to_string();
        Some(match self.at(i) {
            "accept" => Verdict::Accept,
            "drop" => Verdict::Drop,
            "return" => Verdict::Return,
            "jump" => Verdict::Jump(target()),
            "goto" => Verdict::Goto(target()),
            _ => return None,
        })
    }

    /// The index after the parameters of `recent` that start at `i`, in the order in which
    /// iptables prints them. `None` when they have another form. The name of the list is any text,
    /// so it can hold a blank or be a word such as `accept`. It ends at `side:`.
    fn after_recent(&self, mut i: usize) -> Option<usize> {
        while self.at(i) != "name:" {
            i += match self.at(i) {
                "SET" | "CHECK" | "UPDATE" | "REMOVE" | "reap" | "TTL-Match" => 1,
                "seconds:" | "hit_count:" => 2,
                _ => return None,
            };
        }
        let side = (i + 2..self.tokens.len()).find(|j| self.at(*j) == "side:")?;
        if !matches!(self.at(side + 1), "source" | "dest") {
            return None;
        }
        let end = side + 2;
        Some(if self.at(end) == "mask:" {
            end + 2
        } else {
            end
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
                    self.tests.push(Test::Other);
                    self.verdict = Some(Verdict::Accept);
                    return;
                }
                "xt" if self.at(i + 1) == "match" => {
                    self.tests.push(if unq(self.at(i + 2)) == "recent" {
                        Test::Recent
                    } else {
                        Test::Other
                    });
                    i + 3
                }
                // nftables 1.0.2 prints the match as a comment, and the next match of the rule can
                // follow its parameters: `# recent: CHECK name: x side: source mask:
                // 255.255.255.255 tcp dport 22`. Any other comment stays unknown.
                "#" => {
                    let negated = self.at(i + 1) == "!";
                    let word = i + 1 + usize::from(negated);
                    let end = (self.at(word) == "recent:")
                        .then(|| self.after_recent(word + 1))
                        .flatten();
                    self.tests.push(if end.is_some() && !negated {
                        Test::Recent
                    } else {
                        Test::Other
                    });
                    end.unwrap_or(i + 1)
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
                    self.tests.push(Test::Other);
                    self.after_braces(i)
                }
                _ => match self.selector(i) {
                    Some((selector, next)) => self.value(selector, next),
                    None => {
                        self.tests.push(Test::Other);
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
                self.tests.push(implied(word == "tcp", word == "udp"));
                (port(field), i + 2)
            }
            ("th", _) => (port(field), i + 2),
            (
                "icmp" | "icmpv6" | "igmp" | "esp" | "ah" | "comp" | "udplite" | "sctp" | "dccp",
                _,
            ) => {
                self.tests.push(implied(false, false));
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
                self.tests.push(Test::Other);
                return i + 2;
            }
            // A mask, such as `ip saddr & 255.0.0.0 == 10.0.0.0`.
            "&" | "|" | "^" | "<<" | ">>" | "map" | "" => {
                self.tests.push(Test::Other);
                return i + 1;
            }
            _ => {}
        }
        let (elements, next) = if self.at(i) == "{" {
            let next = self.after_braces(i);
            let inner = &self.tokens[i + 1..next.saturating_sub(1).max(i + 1)];
            let elements = inner
                .split(|t| *t == ",")
                .filter_map(|e| e.first().map(|w| unq(w).to_string()))
                .collect();
            (Some(elements), next)
        } else if let Some(name) = self.at(i).strip_prefix('@') {
            let (family, table, _) = self.chain;
            let key = (family.clone(), table.clone(), unq(name).to_string());
            (self.sets.get(&key).cloned(), i + 1)
        } else {
            let mut elements = vec![unq(self.at(i)).to_string()];
            let mut next = i + 1;
            while self.at(next) == "," {
                elements.push(unq(self.at(next + 1)).to_string());
                next += 2;
            }
            (Some(elements), next)
        };
        if let (Selector::Family, Some([family])) = (selector, elements.as_deref()) {
            match family.as_str() {
                "ipv4" if neg => self.v4 = false,
                "ipv4" => self.v6 = false,
                "ipv6" if neg => self.v6 = false,
                "ipv6" => self.v4 = false,
                _ => self.tests.push(Test::Other),
            }
            return next;
        }
        self.tests.push(selector.test(neg, elements.as_deref()));
        next
    }

    /// Reads the verdict map at `i`, the `vmap` token, on the value of the selector. A named map
    /// and an entry that cannot be read can accept.
    fn verdict_map(&mut self, selector: Selector, i: usize) -> usize {
        if self.at(i + 1) != "{" {
            self.entries.push((Test::Other, Verdict::Accept));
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
            let key = unq(self.at(start)).to_string();
            let test = if key == "*" {
                Test::Other
            } else {
                selector.test(false, Some(&[key]))
            };
            match verdict {
                Some(verdict) => self.entries.push((test, verdict)),
                None if continues => {}
                None => self.entries.push((Test::Other, Verdict::Accept)),
            }
            start = end + 1;
        }
        next
    }
}

/// The rules of a rule text of the chain. Empty for a rule with no verdict, or with `reject`.
fn rules(text: &str, chain: &ChainKey, sets: &HashMap<ChainKey, Vec<String>>) -> Vec<Rule> {
    let text = quoted(&drop_comments(text))
        .replace('{', " { ")
        .replace('}', " } ")
        .replace(',', " , ");
    let mut reader = Reader {
        tokens: fields(&text),
        sets,
        chain,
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
            *test = Test::Other;
        }
    }
    let (v4, v6) = (reader.v4, reader.v6);
    let mut out: Vec<Rule> = reader
        .entries
        .into_iter()
        .map(|(test, verdict)| Rule {
            tests: reader.tests.iter().cloned().chain([test]).collect(),
            v4,
            v6,
            verdict,
        })
        .collect();
    if let Some(verdict) = reader.verdict {
        out.push(Rule {
            tests: reader.tests,
            v4,
            v6,
            verdict,
        });
    }
    out
}

/// Whether the matches let a new packet in from another interface than `lo`.
fn takes_new(tests: &[&Test]) -> bool {
    !tests.iter().any(|t| match t {
        Test::Lo => true,
        Test::State { neg: false, names } => !names.iter().any(|n| n == "new" || n == "untracked"),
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
        Test::DestPort { neg, ranges } => meet(ranges, (port, port)) != *neg,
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
    let one = |ranges: &[Range], port| joined(ranges) == [(port, port)];
    let from_67 = tests
        .iter()
        .any(|t| matches!(t, Test::SourcePort { neg: false, ranges } if one(ranges, 67)));
    let to_68 = tests
        .iter()
        .any(|t| matches!(t, Test::DestPort { neg: false, ranges } if one(ranges, 68)));
    if !takes_new(tests) || !(tcp || udp) || (!tcp && from_67 && to_68) {
        return false;
    }
    !tests.iter().any(|t| match t {
        Test::Source {
            neg,
            v6,
            ranges: Some(ranges),
        } => {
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
            ranges,
        } => inside(ranges, if *v6 { V6_MULTICAST } else { V4_MULTICAST }),
        _ => false,
    })
}

/// Whether the matches are only a source that holds every loopback address, and an interface
/// other than `lo`.
fn is_loopback_source(tests: &[&Test]) -> bool {
    let whole = |t: &Test| {
        matches!(t, Test::Source { neg: false, v6, ranges: Some(ranges) }
            if cover(ranges, if *v6 { V6_LOOPBACK } else { V4_LOOPBACK }))
    };
    tests.iter().any(|t| whole(t)) && tests.iter().all(|t| whole(t) || **t == Test::NotLo)
}

/// Whether the match is on a source address, and not on every address.
fn is_source(test: &Test) -> bool {
    match test {
        Test::Source {
            neg: false,
            v6,
            ranges,
        } => ranges
            .as_ref()
            .is_none_or(|r| !cover(r, if *v6 { V6_ALL } else { V4_ALL })),
        _ => false,
    }
}

/// Whether a set of ports holds at most half of all ports.
fn few_ports(ranges: &[Range]) -> bool {
    let count: u128 = joined(ranges).iter().map(|(lo, hi)| hi - lo + 1).sum();
    count <= PORTS / 2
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
            ranges,
        } => ranges
            .iter()
            .all(|r| inside(&[*r], V4_MULTICAST) || *r == V4_BROADCAST),
        Test::Dest {
            neg: false,
            v6: true,
            ranges,
        } => inside(ranges, V6_MULTICAST),
        Test::Protocol {
            neg: false,
            tcp,
            udp,
        } => !tcp && !udp,
        Test::DestPort { neg: false, ranges } => few_ports(ranges),
        Test::State { neg: false, .. } => !takes_new(&[test]),
        _ => false,
    }
}

/// What an accept that is not broad on its own lets in: the ranges of each source match that is not
/// on every address, and the ports. `None` when another match narrows it too, or when its sources
/// cannot be read: no other accept can then make up for the rest.
fn part<'a>(tests: &[&'a Test]) -> Option<(Vec<&'a [Range]>, Vec<Range>)> {
    let mut sources = Vec::new();
    let mut ports = vec![(0, PORTS - 1)];
    for test in tests {
        match test {
            Test::Source { ranges, .. } if is_source(test) => sources.push(ranges.as_deref()?),
            Test::DestPort { neg: false, ranges } => ports = common(&ports, ranges),
            _ if narrows(test) => return None,
            _ => {}
        }
    }
    Some((sources, ports))
}

/// Whether the accepts together let every source of the family reach more than half of the ports.
/// The accepts are the parts that [`part`] gives, all of one protocol.
fn open_together(accepts: Vec<(Vec<&[Range]>, Vec<Range>)>, family: Family) -> bool {
    let all = match family {
        Family::V4 => V4_ALL,
        Family::V6 => V6_ALL,
    };
    // One entry for each list of source matches, so a long set is worked out once.
    let mut by_source: BTreeMap<Vec<&[Range]>, Vec<Range>> = BTreeMap::new();
    for (sources, ports) in accepts {
        by_source.entry(sources).or_default().extend(ports);
    }
    let mut open = by_source.remove(&Vec::new()).unwrap_or_default();
    let partial: Vec<(Vec<Range>, Vec<Range>)> = by_source
        .into_iter()
        .map(|(sources, ports)| {
            let sources = sources.iter().fold(vec![all], |s, r| common(&s, r));
            (sources, joined(&ports))
        })
        .collect();
    let sources_at = |port: Option<u128>| -> Vec<Range> {
        partial
            .iter()
            .filter(|(_, ports)| port.is_none_or(|p| meet(ports, (p, p))))
            .flat_map(|(sources, _)| sources.iter().copied())
            .collect()
    };
    if cover(&sources_at(None), all) {
        // The same accepts take every port from one edge up to the next.
        let edges: BTreeSet<u128> = partial
            .iter()
            .flat_map(|(_, ports)| ports.iter().flat_map(|(lo, hi)| [*lo, hi + 1]))
            .collect();
        for (lo, next) in edges.iter().zip(edges.iter().skip(1)) {
            if cover(&sources_at(Some(*lo)), all) {
                open.push((*lo, next - 1));
            }
        }
    }
    !few_ports(&open)
}

/// Whether the matches are those of a rule of `ufw limit 22/tcp` for every connection: TCP, a
/// destination port match that holds 22, `ct state new` and `recent`, and no other.
fn is_ssh_limit(tests: &[&Test]) -> bool {
    let port =
        |t: &Test| matches!(t, Test::DestPort { neg: false, ranges } if meet(ranges, (22, 22)));
    tests.iter().any(|t| port(t))
        && protocols(tests) == (true, false)
        && tests.iter().all(|t| match t {
            Test::Protocol { tcp, .. } => *tcp,
            Test::State { neg: false, names } => names.iter().any(|n| n == "new"),
            Test::Recent => true,
            _ => port(t),
        })
}

/// What a walk met.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind<'a> {
    Accept,
    Drop,
    /// A jump or goto to the chain of this name, before the events of that chain.
    Jump(&'a str),
    /// A chain that does not exist, a loop, or a walk that is too deep or too long.
    Unsure,
}

#[derive(Debug)]
struct Event<'a> {
    kind: Kind<'a>,
    /// The matches of the rule and of the jumps that lead to it.
    tests: Vec<&'a Test>,
    /// A `return` or `goto` before it can have taken the packet past this point.
    passed: bool,
}

impl Event<'_> {
    /// Whether it lets a packet in, or can.
    fn accepts(&self) -> bool {
        matches!(self.kind, Kind::Accept | Kind::Unsure)
    }
}

#[derive(Debug)]
struct Chain {
    /// A base chain with `hook input` of a table that is not dormant.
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

/// The chains of the tables that filter IP packets.
#[derive(Debug)]
struct Ruleset {
    chains: BTreeMap<ChainKey, Chain>,
}

/// One walk of a base chain.
struct Walk<'a> {
    rs: &'a Ruleset,
    family: Family,
    /// Whether the matches take the packet that the walk is about, for `return` and `goto`.
    takes: fn(&[&Test]) -> bool,
    visits: usize,
    path: Vec<&'a Test>,
    /// The chains that the walk is in.
    stack: Vec<&'a ChainKey>,
    events: Vec<Event<'a>>,
}

impl<'a> Walk<'a> {
    fn event(&mut self, kind: Kind<'a>, passed: bool) {
        self.events.push(Event {
            kind,
            tests: self.path.clone(),
            passed,
        });
    }

    fn chain(&mut self, key: &'a ChainKey, chain: &'a Chain, mut passed: bool) {
        self.stack.push(key);
        for rule in &chain.rules {
            if self.visits == MAX_VISITS {
                break;
            }
            self.visits += 1;
            if self.visits == MAX_VISITS {
                self.path.clear();
                self.event(Kind::Unsure, passed);
                break;
            }
            let applies = match self.family {
                Family::V4 => rule.v4,
                Family::V6 => rule.v6,
            };
            if !applies {
                continue;
            }
            let depth = self.path.len();
            self.path.extend(&rule.tests);
            match &rule.verdict {
                Verdict::Accept => self.event(Kind::Accept, passed),
                Verdict::Drop => self.event(Kind::Drop, passed),
                Verdict::Return => passed |= (self.takes)(&self.path),
                Verdict::Jump(name) | Verdict::Goto(name) => {
                    self.event(Kind::Jump(name), passed);
                    let target = (key.0.clone(), key.1.clone(), name.clone());
                    match self.rs.chains.get_key_value(&target) {
                        Some((k, c))
                            if self.stack.len() <= MAX_JUMP_DEPTH && !self.stack.contains(&k) =>
                        {
                            self.chain(k, c, passed);
                        }
                        _ => self.event(Kind::Unsure, passed),
                    }
                    // After a goto, a packet does not come back to this chain.
                    if matches!(rule.verdict, Verdict::Goto(_)) {
                        passed |= (self.takes)(&self.path);
                    }
                }
            }
            self.path.truncate(depth);
        }
        self.stack.pop();
    }
}

impl Ruleset {
    fn new(text: &Structure) -> Self {
        let mut chains = BTreeMap::new();
        for (key, chain) in &text.chains {
            if !matches!(key.0.as_str(), "ip" | "ip6" | "inet") {
                continue;
            }
            let dormant = text.dormant.contains(&(key.0.clone(), key.1.clone()));
            chains.insert(
                key.clone(),
                Chain {
                    input: chain.input && !dormant,
                    drop: chain.drop,
                    texts: chain.rules.len(),
                    rules: chain
                        .rules
                        .iter()
                        .flat_map(|r| rules(r, key, &text.sets))
                        .collect(),
                },
            );
        }
        Self { chains }
    }

    /// The input base chains that see packets of the family.
    fn bases(&self, family: Family) -> impl Iterator<Item = (&ChainKey, &Chain)> {
        self.chains.iter().filter(move |(key, chain)| {
            chain.input
                && match key.0.as_str() {
                    "ip" => family == Family::V4,
                    "ip6" => family == Family::V6,
                    _ => true,
                }
        })
    }

    /// The events of a base chain, in rule order.
    fn events<'a>(
        &'a self,
        (key, chain): (&'a ChainKey, &'a Chain),
        family: Family,
        takes: fn(&[&Test]) -> bool,
    ) -> Vec<Event<'a>> {
        let mut walk = Walk {
            rs: self,
            family,
            takes,
            visits: 0,
            path: Vec::new(),
            stack: Vec::new(),
            events: Vec::new(),
        };
        walk.chain(key, chain, false);
        walk.events
    }

    /// Whether the base chain leads to ufw's own input chain and that chain has a rule. A
    /// disabled ufw leaves its chains, empty.
    fn leads_to_ufw(&self, base: (&ChainKey, &Chain), family: Family) -> bool {
        let (table_family, table, _) = base.0;
        self.events(base, family, takes_new).iter().any(|e| {
            let Kind::Jump(name @ ("ufw-before-input" | "ufw6-before-input")) = e.kind else {
                return false;
            };
            let key = (table_family.clone(), table.clone(), name.to_string());
            self.chains.get(&key).is_some_and(|c| c.texts > 0)
        })
    }

    /// The input base chains of ufw. With `IPV6=no`, ufw writes the chain `INPUT` of the other
    /// family with `policy drop` and an accept from `lo` only, so that chain is ufw's too.
    fn ufw(&self) -> BTreeSet<&ChainKey> {
        let mut out = BTreeSet::new();
        for family in FAMILIES {
            for base in self.bases(family) {
                if self.leads_to_ufw(base, family) {
                    out.insert(base.0);
                }
            }
        }
        if out.is_empty() {
            return out;
        }
        for family in FAMILIES {
            for base in self.bases(family) {
                let (table_family, table, name) = base.0;
                if table_family != "inet"
                    && table == "filter"
                    && name == "INPUT"
                    && base.1.drop
                    && self
                        .events(base, family, takes_new)
                        .iter()
                        .all(|e| !e.accepts() || e.tests.contains(&&Test::Lo))
                {
                    out.insert(base.0);
                }
            }
        }
        out
    }

    /// The manager: `none`, `ufw`, `firewalld`, `nftables` or `mixed`. A chain that only rejects or
    /// drops some sources, as that of fail2ban does, is no manager.
    fn manager(&self, ufw: &BTreeSet<&ChainKey>) -> &'static str {
        let mut managers = BTreeSet::new();
        for family in FAMILIES {
            for base in self.bases(family) {
                let (table_family, table, _) = base.0;
                if ufw.contains(base.0) {
                    managers.insert("ufw");
                } else if table_family == "inet" && table == "firewalld" {
                    managers.insert("firewalld");
                } else if base.1.drop
                    || self
                        .events(base, family, takes_new)
                        .iter()
                        .any(Event::accepts)
                {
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
            if !base.1.drop {
                return false;
            }
            let (mut tcp, mut udp) = (Vec::new(), Vec::new());
            for e in self.events(base, family, takes_new) {
                if !e.accepts() {
                    continue;
                }
                if !e.tests.iter().any(|t| narrows(t)) {
                    return false;
                }
                let Some(part) = part(&e.tests) else {
                    continue;
                };
                let (takes_tcp, takes_udp) = protocols(&e.tests);
                if takes_tcp {
                    tcp.push(part.clone());
                }
                if takes_udp {
                    udp.push(part);
                }
            }
            !open_together(tcp, family) && !open_together(udp, family)
        })
    }

    /// Whether an input chain drops loopback sources from other interfaces than `lo`, before an
    /// accept lets one in.
    fn guards_loopback(&self, family: Family) -> bool {
        self.bases(family).any(|base| {
            for e in self.events(base, family, takes_loopback) {
                if e.accepts() && takes_loopback(&e.tests) {
                    return false;
                }
                if e.kind == Kind::Drop && !e.passed && is_loopback_source(&e.tests) {
                    return true;
                }
            }
            base.1.drop
        })
    }

    /// Whether ufw limits every new connection to TCP port 22 of the family, before an accept
    /// with no source match lets one in.
    fn limits_ssh(&self, ufw: &BTreeSet<&ChainKey>, family: Family) -> bool {
        self.bases(family)
            .filter(|(key, _)| ufw.contains(key))
            .any(|base| {
                for e in self.events(base, family, takes_ssh) {
                    if e.accepts() && takes_ssh(&e.tests) && !e.tests.iter().any(|t| is_source(t)) {
                        return false;
                    }
                    if matches!(e.kind, Kind::Jump("ufw-user-limit" | "ufw6-user-limit"))
                        && !e.passed
                        && is_ssh_limit(&e.tests)
                    {
                        return true;
                    }
                }
                false
            })
    }

    /// Whether an input chain with `policy drop` lets in no new connection to TCP port 22.
    fn closes_ssh(&self, family: Family) -> bool {
        self.bases(family).any(|base| {
            base.1.drop
                && !self
                    .events(base, family, takes_ssh)
                    .iter()
                    .any(|e| e.accepts() && takes_ssh(&e.tests))
        })
    }
}

fn yes_no(yes: bool) -> &'static str {
    if yes { "yes" } else { "no" }
}

/// The value of `firewall_input` from the output of `nft list ruleset`:
/// `<manager> <policy> <loopback_guard> <ssh_limit>`. "Firewall values" in
/// docs/designs/check_library.md defines each field.
pub fn firewall_input(ruleset: &str) -> Result<String, ParseError> {
    let rs = Ruleset::new(&structure(ruleset)?);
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
    Ok(format!(
        "{} {policy} {} {}",
        rs.manager(&ufw),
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
#[derive(Debug, Clone, PartialEq, Eq)]
struct NamedPorts {
    tcp: Vec<bool>,
    udp: Vec<bool>,
}

impl RuledPorts {
    /// Reads the output of `nft list ruleset`. A port is ruled for a protocol and a family when an accept that
    /// an input base chain reaches names it, and can let in a new packet from another interface
    /// than `lo`. A match that covers more than half of the ports names none, and nor does a
    /// negated one.
    pub fn read(ruleset: &str) -> Result<Self, ParseError> {
        let rs = Ruleset::new(&structure(ruleset)?);
        Ok(Self {
            v4: NamedPorts::of(&rs, Family::V4),
            v6: NamedPorts::of(&rs, Family::V6),
        })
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
        let mut out = Self {
            tcp: vec![false; 65_536],
            udp: vec![false; 65_536],
        };
        for base in rs.bases(family) {
            for e in rs.events(base, family, takes_new) {
                if e.kind == Kind::Accept && takes_new(&e.tests) {
                    out.add(&e.tests);
                }
            }
        }
        out
    }

    /// Adds the ports that one accept names.
    fn add(&mut self, tests: &[&Test]) {
        let (tcp, udp) = protocols(tests);
        let named = tests.iter().find_map(|t| match t {
            Test::DestPort { neg: false, ranges } if few_ports(ranges) => Some(ranges),
            _ => None,
        });
        let Some(named) = named else {
            return;
        };
        for (lo, hi) in named {
            for port in *lo..=(*hi).min(PORTS - 1) {
                if !takes_port(tests, port) {
                    continue;
                }
                if let Ok(i) = usize::try_from(port) {
                    self.tcp[i] |= tcp;
                    self.udp[i] |= udp;
                }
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
        ports[usize::from(port)]
    }
}

/// The value of `seawall_tables` for the names of the table files, from the output of
/// `nft list ruleset`: one line `<table> <loaded|missing>` for each, sorted, or `none`. A table is
/// loaded when `table inet <name>` is not dormant and has an input base chain with a rule. A
/// flush removes the rules and keeps the chain.
pub fn seawall_tables(ruleset: &str, tables: &BTreeSet<String>) -> Result<String, ParseError> {
    let rs = Ruleset::new(&structure(ruleset)?);
    let lines: Vec<String> = tables
        .iter()
        .map(|table| {
            let loaded = rs
                .chains
                .iter()
                .any(|((f, t, _), c)| f == "inet" && t == table && c.input && c.texts > 0);
            format!("{table} {}", if loaded { "loaded" } else { "missing" })
        })
        .collect();
    Ok(if lines.is_empty() {
        "none".to_string()
    } else {
        lines.join("\n")
    })
}
