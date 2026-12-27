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
    CUT, KEPT, MAX_JUMP_DEPTH, Numbers, Structure, Table, Work, drop_comments, hfield, quoted,
    tokens, unq,
};
use super::{all_digits, decimal};

/// The most rules that one walk visits. A longer walk ends as unsure.
const MAX_VISITS: usize = 200_000;

/// The number of ports.
pub(super) const PORTS: u128 = 65_536;

/// Numbers from the first to the last, both included.
pub(super) type Range = (u128, u128);

const V4_ALL: Range = (0, u32::MAX as u128);
pub(super) const V4_MULTICAST: Range = (0xe000_0000, 0xefff_ffff);
const V4_BROADCAST: Range = (u32::MAX as u128, u32::MAX as u128);
const V6_ALL: Range = (0, u128::MAX);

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

/// How many numbers the ranges hold. `None` for every IPv6 address, one more than a `u128` holds.
pub(super) fn count(ranges: &[Range]) -> Option<u128> {
    ranges.iter().try_fold(0_u128, |all, (lo, hi)| {
        all.checked_add(hi - lo)?.checked_add(1)
    })
}

/// Every address of the family.
pub(super) fn every(v6: bool) -> Range {
    if v6 { V6_ALL } else { V4_ALL }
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
    /// A source address, with `None` for a named set that is not in the ruleset.
    Source {
        neg: bool,
        v6: bool,
        /// The match takes each packet with such a source. That of a concatenation needs its other
        /// fields too, and that of `ct original` a packet that is tracked.
        alone: bool,
        list: Option<Rc<Addresses>>,
    },
    /// A source address under a mask, of which only the number of addresses is known. It leaves some
    /// address out.
    Masked(Masked),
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
    /// A match of iptables that nftables 1.0.2 prints as a comment, with other matches that can leave out
    /// new packets ([`CUT`]).
    Cut,
    /// Any other match, and any statement that is not known.
    Other,
}

/// The addresses of a source under a mask.
#[derive(Debug, Clone, Copy)]
pub(super) struct Masked {
    /// How many addresses the match takes at most.
    pub(super) count: u128,
    pub(super) mask: u128,
    pub(super) neg: bool,
    /// The [`Addresses::number`] of the numbers that the source has under the mask.
    pub(super) number: usize,
}

/// What a match looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Selector {
    Interface,
    Source {
        v6: bool,
        /// The address that connection tracking keeps, `ct original ip saddr`.
        tracked: bool,
    },
    Dest {
        v6: bool,
    },
    DestType,
    Protocol,
    /// The protocol of the header after the IPv6 header, which can be an extension header.
    NextHeader,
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
            Self::Source { v6, .. } | Self::Dest { v6 } => Self::Source { v6, tracked: false },
            Self::SourcePort => Self::DestPort,
            _ => self,
        }
    }

    /// The match of this selector on the elements of its value. `None` when there is no such set, or
    /// when an element cannot be read and the selector has no other answer.
    fn test(self, neg: bool, facts: Option<Facts>) -> Test {
        match (self, facts) {
            (Self::Interface, Some(Facts::Only(true))) if neg => Test::NotLo,
            (Self::Interface, Some(Facts::Only(true))) => Test::Lo,
            (Self::DestType, Some(Facts::Only(true))) if !neg => Test::DestGroup,
            (Self::Source { v6, tracked }, Some(Facts::Addresses(list))) => Test::Source {
                neg,
                v6,
                alone: !tracked,
                list: Some(list),
            },
            (Self::Source { v6, tracked }, None) => Test::Source {
                neg,
                v6,
                alone: !tracked,
                list: None,
            },
            (Self::Dest { v6 }, Some(Facts::Addresses(list))) => Test::Dest { neg, v6, list },
            (Self::Protocol, Some(Facts::Protocol { tcp, udp })) => Test::Protocol {
                neg,
                tcp: tcp.is_none_or(|tcp| tcp != neg),
                udp: udp.is_none_or(|udp| udp != neg),
            },
            // A negated match takes TCP and UDP behind an extension header.
            (Self::NextHeader, Some(Facts::Protocol { tcp, udp })) if !neg => {
                implied(tcp != Some(false), udp != Some(false))
            }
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

/// A calculation on a field before the comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Mask {
    None,
    /// The address is taken with this mask.
    Of(u128),
    /// Any other one, or one on another field.
    Unknown,
}

/// The most fields of a concatenation that are read. One with more can take every packet.
const MAX_FIELDS: usize = 16;

/// A field of a match, at its place in the concatenation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Field {
    place: usize,
    selector: Selector,
    mask: Mask,
}

/// The fields of a match: one, or several that dots divide, such as `ip saddr . tcp dport`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
struct Fields {
    places: usize,
    /// Those that say something about a value.
    known: Vec<Field>,
}

impl Fields {
    fn add(&mut self, selector: Selector, mask: Mask) {
        if selector != Selector::Other && self.places < MAX_FIELDS {
            self.known.push(Field {
                place: self.places,
                selector,
                mask,
            });
        }
    }

    /// The selector of a match on one whole field.
    fn single(&self) -> Option<Selector> {
        match self.known[..] {
            [field] if self.places == 1 && field.mask == Mask::None => Some(field.selector),
            _ => None,
        }
    }

    /// The source address among the fields of a concatenation or under a mask, whether it is an IPv6
    /// one, and its place. A whole address says more than one under a mask.
    fn source(&self) -> Option<(Field, bool)> {
        let source = |field: &&Field| {
            matches!(field.selector, Selector::Source { .. }) && field.mask != Mask::Unknown
        };
        let sources = || self.known.iter().filter(source);
        let whole = sources().find(|field| field.mask == Mask::None);
        let field = *whole.or_else(|| sources().next())?;
        let v6 = matches!(field.selector, Selector::Source { v6: true, .. });
        (self.places <= MAX_FIELDS).then_some((field, v6))
    }

    /// The fields that read the elements of a set in the same way. In a concatenation, the place of
    /// the source and that of the port count too, so only the same fields do.
    fn kind(&self) -> Self {
        let mut kind = self.clone();
        if let (1, [field]) = (self.places, &mut kind.known[..]) {
            field.selector = field.selector.kind();
        }
        kind
    }

    /// The match of these fields on the elements of their value. `None` when there is no such set, or
    /// when none of the fields is known.
    fn test(&self, neg: bool, facts: Option<Facts>) -> Test {
        if let Some(selector) = self.single() {
            return selector.test(neg, facts);
        }
        let Some((source, v6)) = self.source() else {
            return Test::Other;
        };
        // A negated concatenation takes each source with another value in the other fields.
        if neg && self.places > 1 {
            return Test::Other;
        }
        match (source.mask, facts) {
            (Mask::None, Some(Facts::Addresses(list))) => Test::Source {
                neg,
                v6,
                alone: false,
                list: Some(list),
            },
            (Mask::None, None) => Test::Source {
                neg,
                v6,
                alone: false,
                list: None,
            },
            (Mask::Of(mask), Some(Facts::Masked { number, held })) => {
                let last = every(v6).1;
                // The number of all addresses is one more than the last one.
                let count = match held {
                    Some(held) if neg => (last - held).checked_add(1).filter(|n| *n <= last),
                    held => held,
                };
                count.map_or(Test::Other, |count| {
                    Test::Masked(Masked {
                        count,
                        mask,
                        neg,
                        number,
                    })
                })
            }
            (Mask::Of(mask), None) => Test::Masked(Masked {
                count: 0,
                mask,
                neg,
                number: usize::MAX,
            }),
            _ => Test::Other,
        }
    }
}

/// What the elements of a value or of a named set say to the fields of a match.
#[derive(Debug, Clone)]
enum Facts {
    Addresses(Rc<Addresses>),
    /// An element is `*` or cannot be read, so they can hold every address.
    EveryAddress,
    /// The numbers of a source under a mask, and how many addresses have one of them. `None` for
    /// every address.
    Masked {
        number: usize,
        held: Option<u128>,
    },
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

/// The packets that a fact asks about, for the elements of a concatenation: one for another packet
/// lets no source in.
#[derive(Debug, Clone, Copy)]
pub(super) struct Question {
    /// The one destination port, or every port.
    pub(super) port: Option<u16>,
    /// UDP packets too, and not only TCP.
    pub(super) udp: bool,
}

/// The values of the rules of a ruleset. Each set is read once for each kind of fields, and the
/// rules that name it share the result.
struct Values<'a> {
    work: &'a Work,
    question: Question,
    sets: &'a [String],
    set_numbers: &'a Numbers<'a>,
    /// The tokens of each set that a rule names.
    tokens: HashMap<usize, Rc<[&'a str]>>,
    /// By the number of the set and the [`Fields::kind`].
    read: HashMap<(usize, Fields), Option<Facts>>,
    addresses: HashMap<Rc<[Range]>, Rc<Addresses>>,
}

impl<'a> Values<'a> {
    /// Reads the elements for the fields. `None` when they say nothing that is known.
    fn facts<'e>(
        &mut self,
        fields: &Fields,
        elements: impl Iterator<Item = &'e [&'e str]>,
    ) -> Option<Facts> {
        let Some(selector) = fields.single() else {
            return self.source_facts(fields, elements);
        };
        let work = self.work;
        let mut values = elements.take_while(|_| work.spend(1)).map(value);
        Some(match selector.kind() {
            Selector::Source { v6, .. } => match ranges(values, |e| address_range(e, v6), work) {
                Some(ranges) => Facts::Addresses(self.shared(ranges)),
                None => Facts::EveryAddress,
            },
            Selector::DestPort => {
                let ranges = ranges(values, port_range, work)?;
                Facts::Ports(Rc::new(Ports {
                    count: count(&ranges).unwrap_or(u128::MAX),
                    ranges: ranges.into(),
                }))
            }
            Selector::Protocol => protocol(values),
            Selector::NextHeader => {
                let mut extension = false;
                let facts =
                    protocol(values.inspect(|v| extension |= v.is_some_and(is_extension_header)));
                if extension {
                    return None;
                }
                facts
            }
            Selector::Family => {
                let family = match values.next()?? {
                    "ipv4" => Family::V4,
                    "ipv6" => Family::V6,
                    _ => return None,
                };
                if values.next().is_some() {
                    return None;
                }
                Facts::Family(family)
            }
            Selector::Interface => Facts::Only(only(values, &["lo"])),
            Selector::DestType => Facts::Only(only(values, &["multicast", "broadcast"])),
            Selector::State => {
                let (mut new, mut untracked) = (false, false);
                for name in values {
                    let (is_new, is_untracked) = state(name);
                    new |= is_new;
                    untracked |= is_untracked;
                }
                Facts::State { new, untracked }
            }
            _ => return None,
        })
    }

    /// The same for the source address of a concatenation, or for one under a mask.
    fn source_facts<'e>(
        &mut self,
        fields: &Fields,
        elements: impl Iterator<Item = &'e [&'e str]>,
    ) -> Option<Facts> {
        let (source, v6) = fields.source()?;
        let Some(ranges) = self.held(fields, source.place, v6, elements) else {
            return Some(Facts::EveryAddress);
        };
        let Mask::Of(mask) = source.mask else {
            return Some(Facts::Addresses(self.shared(ranges)));
        };
        // The two ends of a range cost a step for each bit of an address.
        self.work.spend(KEPT * ranges.len());
        Some(Facts::Masked {
            held: under_mask(&ranges, mask, v6),
            number: self.shared(ranges).number,
        })
    }

    /// The addresses at a place of the elements that a packet of the question can meet. `None` for
    /// every address: an element is `*`, or it cannot be read.
    fn held<'e>(
        &self,
        fields: &Fields,
        place: usize,
        v6: bool,
        elements: impl Iterator<Item = &'e [&'e str]>,
    ) -> Option<Vec<Range>> {
        let mut out = Vec::new();
        for element in elements {
            if !self.work.spend(1 + element.len()) {
                return None;
            }
            let values = values(element).filter(|v| v.len() == fields.places)?;
            // nft can print the values after a `0` wrong.
            let zero = values.iter().position(|v| *v == "0");
            let right = |place: usize| zero.is_none_or(|zero| place <= zero);
            let excludes = |field: &Field| {
                field.mask == Mask::None
                    && right(field.place)
                    && self.excludes(field.selector, values[field.place])
            };
            if fields.known.iter().any(excludes) {
                continue;
            }
            if !right(place) || !self.work.spend(KEPT) {
                return None;
            }
            out.push(address_range(values[place], v6)?);
        }
        Some(joined(out))
    }

    /// Whether no packet of the question has the value.
    fn excludes(&self, selector: Selector, value: &str) -> bool {
        match selector {
            Selector::Interface => value == "lo",
            Selector::NextHeader if is_extension_header(value) => false,
            Selector::Protocol | Selector::NextHeader => {
                match protocol(std::iter::once(Some(value))) {
                    Facts::Protocol { tcp, udp } => {
                        tcp == Some(false) && (!self.question.udp || udp == Some(false))
                    }
                    _ => false,
                }
            }
            Selector::DestPort => self.question.port.is_some_and(|port| {
                port_range(value).is_some_and(|range| !meet(&[range], (port.into(), port.into())))
            }),
            Selector::State => state(Some(value)) == (false, false),
            _ => false,
        }
    }

    /// The tokens of a named set or map of the table. `None` when there is none.
    fn named_tokens(&mut self, table: usize, name: &str) -> Option<(usize, Rc<[&'a str]>)> {
        let set = *self.set_numbers.get(&(table, name))?;
        let (sets, work) = (self.sets, self.work);
        let read = || tokens(&sets[set], work).into();
        Some((set, self.tokens.entry(set).or_insert_with(read).clone()))
    }

    /// The elements of a named set of the table for the fields. `None` when there is no such set,
    /// or when they say nothing that is known.
    fn named(&mut self, fields: &Fields, table: usize, name: &str) -> Option<Facts> {
        let (set, tokens) = self.named_tokens(table, name)?;
        let key = (set, fields.kind());
        if let Some(facts) = self.read.get(&key) {
            return facts.clone();
        }
        let facts = self.facts(fields, elements(&tokens).map(|e| entry(e).0));
        if self.work.spend(KEPT * (1 + fields.known.len())) {
            self.read.insert(key, facts.clone());
        }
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

/// The elements of a set or a map, from the tokens between its braces.
fn elements<'e>(set: &'e [&'e str]) -> impl Iterator<Item = &'e [&'e str]> {
    set.split(|t| *t == ",").filter(|e| !e.is_empty())
}

/// The key of an element and what a map gives for it, which is empty in a set. The options of the
/// element, such as `timeout`, stand behind its key.
fn entry<'e>(element: &'e [&'e str]) -> (&'e [&'e str], &'e [&'e str]) {
    match element.iter().rposition(|t| *t == ":") {
        Some(colon) => (&element[..colon], &element[colon + 1..]),
        None => (element, &[]),
    }
}

/// Whether the word starts the options of an element.
fn is_option(word: &str) -> bool {
    matches!(
        word,
        "timeout" | "expires" | "counter" | "quota" | "limit" | "last" | "comment"
    )
}

/// The value of an element with one field. `None` when it is `*`, or cannot be read.
fn value<'e>(element: &'e [&'e str]) -> Option<&'e str> {
    let more = element.get(1).is_some_and(|word| !is_option(word));
    let first = element.first().filter(|word| **word != "*" && !more)?;
    Some(unq(first))
}

/// The values of an element of a concatenation. `None` when it is `*`, or cannot be read.
fn values<'e>(element: &'e [&'e str]) -> Option<Vec<&'e str>> {
    let mut out = Vec::new();
    for pair in element.chunks(2) {
        if pair[0] == "*" || out.len() == MAX_FIELDS {
            return None;
        }
        out.push(unq(pair[0]));
        match pair.get(1) {
            Some(&".") => {}
            None => return Some(out),
            Some(word) => return is_option(word).then_some(out),
        }
    }
    // A dot with no value after it.
    None
}

/// The ranges of the values. `None` when one cannot be read.
fn ranges<'e>(
    values: impl Iterator<Item = Option<&'e str>>,
    read: impl Fn(&str) -> Option<Range>,
    work: &Work,
) -> Option<Vec<Range>> {
    let mut out = Vec::new();
    for value in values {
        let range = read(value?)?;
        if !work.spend(KEPT) {
            return None;
        }
        out.push(range);
    }
    Some(joined(out))
}

/// How many addresses have one of the numbers under the mask. `None` for every address.
fn under_mask(numbers: &[Range], mask: u128, v6: bool) -> Option<u128> {
    // How many numbers up to this one the mask can give: those with no bit outside it.
    let up_to = |last: u128| {
        let mut n = 0;
        for bit in (0..u128::BITS).rev().map(|b| 1_u128 << b) {
            if last & bit != 0 {
                n += 1_u128 << (mask & (bit - 1)).count_ones();
                if mask & bit == 0 {
                    return n;
                }
            }
        }
        n + 1
    };
    let count = |(lo, hi): &Range| up_to(*hi) - lo.checked_sub(1).map_or(0, up_to);
    let met: u128 = numbers.iter().map(count).sum();
    // A mask of zero leaves 128 other bits, and a shift by all of them has no result.
    if met == 0 {
        return Some(0);
    }
    if met == 1 << mask.count_ones() {
        return None;
    }
    // Each of the numbers stands for the addresses that differ in the other bits.
    Some(met << (every(v6).1 & !mask).count_ones())
}

/// Whether there are values, and each is one of the words.
fn only<'e>(values: impl Iterator<Item = Option<&'e str>>, words: &[&str]) -> bool {
    let mut values = values.peekable();
    values.peek().is_some() && values.all(|v| v.is_some_and(|v| words.contains(&v)))
}

/// Whether the state can be `new`, and `untracked`. nft prints both by their names, so a word that is
/// not known is neither.
fn state(name: Option<&str>) -> (bool, bool) {
    name.map_or((true, true), |name| (name == "new", name == "untracked"))
}

/// The protocols, by name or number.
fn protocol<'e>(values: impl Iterator<Item = Option<&'e str>>) -> Facts {
    let (mut tcp, mut udp) = (Some(false), Some(false));
    for e in values {
        let e = e.unwrap_or("*");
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

/// Whether the value of `ip6 nexthdr` takes an extension header that the kernel steps over to find TCP
/// or UDP: hop-by-hop options, routing, fragment or destination options. A packet with an
/// authentication header is no such case: it passes the chain once more without that header.
fn is_extension_header(value: &str) -> bool {
    match port_range(value) {
        Some(range) => [0, 43, 44, 60].iter().any(|n| meet(&[range], (*n, *n))),
        // `/etc/protocols` has two names for 0, and nft prints the first one.
        None => matches!(
            value,
            "ip" | "hopopt" | "ipv6-route" | "ipv6-frag" | "ipv6-opts"
        ),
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

/// Whether the word is a field of the header of a protocol above IP, such as `dport`.
fn protocol_field(word: &str) -> bool {
    matches!(
        word,
        "sport"
            | "dport"
            | "sequence"
            | "ackseq"
            | "doff"
            | "reserved"
            | "flags"
            | "window"
            | "checksum"
            | "urgptr"
            | "option"
            | "length"
            | "csumcov"
            | "vtag"
            | "chunk"
            | "type"
            | "code"
            | "id"
            | "mtu"
            | "gateway"
            | "max-delay"
            | "taddr"
            | "daddr"
            | "group"
            | "mrt"
            | "spi"
            | "nexthdr"
            | "hdrlength"
            | "cpi"
    )
}

/// Whether the word is a field of a TCP option or of an SCTP chunk, such as `size`. A word that is not
/// here counts as no field, so the match implies no protocol.
fn part_field(word: &str) -> bool {
    matches!(
        word,
        // Of an option.
        "kind"
            | "length"
            | "size"
            | "count"
            | "left"
            | "right"
            | "tsval"
            | "tsecr"
            | "subtype"
            // Of a chunk, which also has a length.
            | "type"
            | "flags"
            | "tsn"
            | "stream"
            | "ssn"
            | "ppid"
            | "init-tag"
            | "a-rwnd"
            | "num-outbound-streams"
            | "num-inbound-streams"
            | "initial-tsn"
            | "cum-tsn-ack"
            | "num-gap-ack-blocks"
            | "num-dup-tsns"
            | "lowest-tsn"
            | "seqno"
            | "new-cum-tsn"
    )
}

/// Whether the word starts a statement, or ends the text. nftables prints no such word as a value: the
/// name of a label or of an interface has quotes.
pub(super) fn starts_statement(word: &str) -> bool {
    matches!(
        word,
        "" | "accept"
            | "drop"
            | "return"
            | "jump"
            | "goto"
            | "continue"
            | "queue"
            | "reject"
            | "xt"
            | "counter"
            | "log"
            | "limit"
            | "quota"
    )
}

/// Whether the word calculates with a value.
fn is_operator(word: &str) -> bool {
    matches!(
        word,
        "&" | "|" | "^" | "<<" | ">>" | "and" | "or" | "xor" | "lshift" | "rshift"
    )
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
enum Verdict {
    Accept,
    Drop,
    Return,
    Jump(Target),
    Goto(Target),
}

/// One verdict of a rule, with what a packet needs to reach it.
#[derive(Debug)]
struct Entry {
    /// How many matches of the rule stand before it.
    tests: usize,
    /// The match on its key in a verdict map.
    key: Option<Test>,
    verdict: Verdict,
    /// It can take IPv4 packets.
    v4: bool,
    /// It can take IPv6 packets.
    v6: bool,
}

/// A rule with a verdict.
#[derive(Debug)]
struct Rule {
    tests: Box<[Test]>,
    /// The verdicts in order: those of the verdict maps, then the verdict of the rule itself. Each of
    /// them counts as a rule of its own.
    entries: Box<[Entry]>,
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
    /// The entries of the verdict maps.
    entries: Vec<Entry>,
}

impl<'a> Reader<'a, '_> {
    /// Keeps a match of the rule.
    fn test(&mut self, test: Test) {
        if self.values.work.spend(KEPT) {
            self.tests.push(test);
        }
    }

    /// Keeps a match of the rule on the elements of a value.
    fn limit(&mut self, fields: &Fields, neg: bool, facts: Option<Facts>) {
        match facts {
            Some(Facts::Family(family)) if (family == Family::V4) == neg => self.v4 = false,
            Some(Facts::Family(_)) => self.v6 = false,
            facts => self.test(fields.test(neg, facts)),
        }
    }

    /// Keeps a verdict behind the matches so far.
    fn entry(&mut self, key: Option<Test>, verdict: Verdict) {
        if self.values.work.spend(KEPT) {
            self.entries.push(Entry {
                tests: self.tests.len(),
                key,
                verdict,
                v4: self.v4,
                v6: self.v6,
            });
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

    /// The tokens between the braces that start at `i`, and the index after them.
    fn braces(&self, i: usize) -> (&'a [&'a str], usize) {
        let next = self.after_braces(i);
        let end = next.saturating_sub(1).max(i + 1);
        (self.tokens.get(i + 1..end).unwrap_or(&[]), next)
    }

    /// The index after the first token at `i` or behind it that `ends`, or that of the first
    /// statement. So a value that is read too far still leaves the rule its verdict.
    fn after(&self, mut i: usize, ends: impl Fn(&str) -> bool) -> usize {
        while !starts_statement(self.at(i)) {
            i += 1;
            if ends(self.at(i - 1)) {
                break;
            }
        }
        i
    }

    /// The index `n` tokens after `i`, or that of the first statement behind the token at `i`.
    fn past(&self, i: usize, n: usize) -> usize {
        let more = (i + 1..i + n).take_while(|j| !starts_statement(self.at(*j)));
        i + 1 + more.count()
    }

    /// The verdict at `i`: `accept`, `drop`, `return`, `jump <chain>` or `goto <chain>`.
    fn verdict_at(&self, i: usize) -> Option<Verdict> {
        self.verdict_of(&self.tokens[i.min(self.tokens.len())..])
    }

    /// The verdict that the words start with.
    fn verdict_of(&self, words: &[&str]) -> Option<Verdict> {
        let target = || {
            let name = unq(words.get(1).unwrap_or(&""));
            Target {
                chain: self.chains.get(&(self.table, name)).copied(),
                name: match name {
                    "ufw-before-input" | "ufw6-before-input" => Name::UfwInput,
                    "ufw-user-limit" | "ufw6-user-limit" => Name::UfwLimit,
                    _ => Name::Other,
                },
            }
        };
        Some(match *words.first()? {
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
                    self.test(match unq(self.at(i + 2)) {
                        "recent" => Test::Recent,
                        CUT => Test::Cut,
                        _ => Test::Other,
                    });
                    i + 3
                }
                "continue" => i + 1,
                "jump" | "goto" => {
                    self.verdict = self.verdict_at(i);
                    // The rules of a chain with no name stand in braces. They are not read.
                    if self.at(i + 1) == "{" {
                        return;
                    }
                    i + 2
                }
                "accept" | "drop" | "return" => {
                    self.verdict = self.verdict_at(i);
                    i + 1
                }
                // The name behind it can be a word such as `reject`.
                "meter" => {
                    self.test(Test::Other);
                    i + 2
                }
                "set" | "to" => self.statement_value(i),
                "vmap" => match self.value(&Fields::default(), i) {
                    Some(next) => next,
                    None => return,
                },
                "{" => {
                    self.test(Test::Other);
                    self.after_braces(i)
                }
                _ => match self.fields(i) {
                    Some((fields, next)) => match self.value(&fields, next) {
                        Some(next) => next,
                        None => return,
                    },
                    None => {
                        self.test(Test::Other);
                        i + 1
                    }
                },
            };
        }
    }

    /// Reads the value of a statement, such as `meta mark set ct mark` or `snat to ip saddr`, whose
    /// first word is at `i`, and gives the index after it. It limits nothing, but the packet needs the
    /// headers of its fields, and a key of each map in it.
    fn statement_value(&mut self, mut i: usize) -> usize {
        self.test(Test::Other);
        loop {
            // Past `set`, `to` or an operator.
            i += 1;
            i = if self.at(i).starts_with('(') {
                self.after(i, |word| word.ends_with(')'))
            } else if let Some((fields, next)) = self.fields(i) {
                match self.at(next) {
                    // Only a verdict map can end the rule here.
                    "map" => self.value(&fields, next).unwrap_or(next + 1),
                    _ => next,
                }
            } else if starts_statement(self.at(i)) {
                return i;
            } else {
                let mut j = i + 1;
                while self.at(j) == "," && !starts_statement(self.at(j + 1)) {
                    j += 2;
                }
                j
            };
            if !is_operator(self.at(i)) && !matches!(self.at(i), "." | ":") {
                return i;
            }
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
                self.family(v6);
                let selector = match field {
                    "saddr" => Selector::Source { v6, tracked: false },
                    "daddr" => Selector::Dest { v6 },
                    "protocol" => Selector::Protocol,
                    "nexthdr" => Selector::NextHeader,
                    _ => Selector::Other,
                };
                (selector, i + 2)
            }
            ("meta", "l4proto") => (Selector::Protocol, i + 2),
            ("meta", "nfproto") => (Selector::Family, i + 2),
            ("tcp" | "udp", _) if protocol_field(field) => {
                if self.needs_header(field, i + 3) {
                    self.test(implied(word == "tcp", word == "udp"));
                }
                (port(field), i + 2)
            }
            ("th", _) if protocol_field(field) => (port(field), i + 2),
            (
                "icmp" | "icmpv6" | "igmp" | "esp" | "ah" | "comp" | "udplite" | "sctp" | "dccp",
                _,
            ) if protocol_field(field) => {
                if self.needs_header(field, i + 3) {
                    self.test(implied(false, false));
                }
                (Selector::Other, i + 2)
            }
            ("ct", "state") => (Selector::State, i + 2),
            ("ct", "original" | "reply") if matches!(self.at(i + 2), "ip" | "ip6") => {
                let v6 = self.at(i + 2) == "ip6";
                self.family(v6);
                // The original direction has the addresses of the packets of the client. The source of
                // a reply is the server.
                let selector = match (field, self.at(i + 3)) {
                    ("original", "saddr") => Selector::Source { v6, tracked: true },
                    _ => Selector::Other,
                };
                (selector, self.past(i, 4))
            }
            ("ct", "original" | "reply") => (Selector::Other, self.past(i, 3)),
            // Any other key has a value that can be a word with another meaning, such as `tcp`.
            ("ct" | "meta", _) => (Selector::Other, self.past(i, 2)),
            ("fib", "daddr") if self.at(i + 2) == "type" => (Selector::DestType, i + 3),
            // The dots of its key divide no fields.
            ("fib", _) => {
                let mut key = self.past(i, 2);
                while self.at(key) == "." {
                    key = self.past(key, 2);
                }
                (Selector::Other, self.after(key, |_| true))
            }
            ("jhash" | "symhash" | "numgen", _) => (Selector::Other, self.after_hash(i)),
            _ => return None,
        })
    }

    /// Whether only a packet of the protocol can meet the match on the field. `i` is the index after
    /// the name of an option or a chunk. A packet of another protocol has none, so a test of its presence
    /// limits nothing, unless it asks for one that is there. A field of it needs the header.
    fn needs_header(&self, field: &str, i: usize) -> bool {
        if !matches!(field, "option" | "chunk") {
            return true;
        }
        match self.at(i) {
            // The comma stands in a raw option, `@<kind>,<offset>,<length>`.
            "exists" | "," => true,
            "!=" => self.at(i + 1) == "missing",
            word => part_field(word),
        }
    }

    /// The rule needs a header of the family.
    fn family(&mut self, v6: bool) {
        if v6 {
            self.v4 = false;
        } else {
            self.v6 = false;
        }
    }

    /// The index after the hash or the number at `i`, such as `jhash ip saddr . tcp dport mod 4 seed
    /// 0x1`. The packet needs the headers of its fields, and their dots divide no fields of a match.
    fn after_hash(&mut self, mut i: usize) -> usize {
        i += 1;
        while self.at(i) != "mod" {
            if starts_statement(self.at(i)) {
                return i;
            }
            i = match self.at(i) {
                // Not read as a hash of its own, because a text can have any number of these words.
                "jhash" | "symhash" | "numgen" => i + 1,
                _ => self.selector(i).map_or(i + 1, |(_, next)| next),
            };
        }
        i = self.past(i, 2);
        while matches!(self.at(i), "seed" | "offset") {
            i = self.past(i, 2);
        }
        i
    }

    /// The fields of the match at `i` and the index after them: that of the operator or the value.
    /// `None` when the word there starts no field that is known. A dot at `i` stands behind a field
    /// that is not known, and one that is not known among the others keeps its place.
    fn fields(&mut self, mut i: usize) -> Option<(Fields, usize)> {
        let mut fields = Fields::default();
        if self.at(i) == "." {
            fields.places = 1;
            i += 1;
        }
        loop {
            if let Some((selector, next)) = self.selector(i) {
                let (mask, next) = self.mask(selector, next);
                fields.add(selector, mask);
                i = next;
            } else if fields.places == 0 {
                return None;
            } else {
                i = self.after_unknown_field(i);
            }
            fields.places += 1;
            if self.at(i) != "." {
                return Some((fields, i));
            }
            i += 1;
        }
    }

    /// The index after a field that is not known: that of the next dot, the operator or the value.
    fn after_unknown_field(&self, mut i: usize) -> usize {
        loop {
            let word = self.at(i);
            let ends = starts_statement(word)
                || matches!(
                    word,
                    "." | "{" | "vmap" | "map" | "==" | "eq" | "!=" | "ne" | "set" | "to"
                )
                // `@th,16,16` is a field.
                || (word.starts_with('@') && self.at(i + 1) != ",");
            if ends {
                return i;
            }
            i += 1;
        }
    }

    /// The calculation on a field at `i`, such as `& 255.0.0.0`, and the index after it.
    fn mask(&mut self, selector: Selector, mut i: usize) -> (Mask, usize) {
        let mut mask = Mask::None;
        while is_operator(self.at(i)) {
            let operand = self.at(i + 1);
            mask = match (selector, mask, self.at(i)) {
                (Selector::Source { v6, .. }, Mask::None, "&" | "and") => {
                    match address(operand, v6) {
                        // The whole address.
                        Some(bits) if bits == every(v6).1 => Mask::None,
                        Some(bits) => Mask::Of(bits),
                        None => Mask::Unknown,
                    }
                }
                _ => Mask::Unknown,
            };
            i = if operand.starts_with('(') {
                self.after(i + 1, |word| word.ends_with(')'))
            } else {
                match self.selector(i + 1) {
                    Some((_, next)) => next,
                    None => self.past(i, 2),
                }
            };
        }
        (mask, i)
    }

    /// Reads the operator and the value of a match at `i`, and gives the index after them. `None` when
    /// no packet gets past them to the rest of the rule.
    fn value(&mut self, fields: &Fields, mut i: usize) -> Option<usize> {
        if self.at(i) == "vmap" {
            return self.verdict_map(fields, i + 1);
        }
        let mut neg = false;
        match self.at(i) {
            // The keys of a map are its elements, because a packet with another key ends the rule.
            "==" | "eq" | "map" => i += 1,
            "!=" | "ne" => {
                neg = true;
                i += 1;
            }
            // nft prints `ct state & (established | related) == 0` as `ct state ! established,related`.
            "<" | ">" | "<=" | ">=" | "lt" | "gt" | "le" | "ge" | "!" => {
                self.test(Test::Other);
                return Some(self.past(i, 2));
            }
            _ => {}
        }
        // The field stands alone, or `set` changes it.
        if starts_statement(self.at(i)) || self.at(i) == "set" {
            self.test(Test::Other);
            return Some(i);
        }
        let (facts, next) = if self.at(i) == "{" {
            let (list, next) = self.braces(i);
            let keys = elements(list).map(|e| entry(e).0);
            (self.values.facts(fields, keys), next)
        } else if let Some(name) = self.at(i).strip_prefix('@') {
            (self.values.named(fields, self.table, unq(name)), i + 1)
        } else {
            let mut next = i + 1;
            while (self.at(next) == "," || (self.at(next) == "." && fields.places > 1))
                && !starts_statement(self.at(next + 1))
            {
                next += 2;
            }
            let list = self.tokens.get(i..next).unwrap_or(&[]);
            (self.values.facts(fields, elements(list)), next)
        };
        self.limit(fields, neg, facts);
        Some(next)
    }

    /// Reads the verdict map at `i`, and gives the index after it. `None` when none of its elements
    /// continues, because a key that is not in the map ends the rule. A map that is not in the ruleset,
    /// and a verdict that cannot be read, can accept.
    fn verdict_map(&mut self, fields: &Fields, i: usize) -> Option<usize> {
        let named;
        let (list, next) = if self.at(i) == "{" {
            self.braces(i)
        } else {
            let name = self.at(i).strip_prefix('@').unwrap_or("");
            let map = self.values.named_tokens(self.table, unq(name));
            let Some((_, tokens)) = map else {
                self.entry(Some(Test::Other), Verdict::Accept);
                self.test(Test::Other);
                return Some(self.after(i, |_| true));
            };
            named = tokens;
            (&*named, i + 1)
        };
        // A rule reads a named map again.
        if !self.values.work.spend(list.len()) {
            return None;
        }
        let mut continues = false;
        for (key, given) in elements(list).map(entry) {
            if given.first() == Some(&"continue") {
                continues = true;
                continue;
            }
            let Some(verdict) = self.verdict_of(given) else {
                self.entry(Some(Test::Other), Verdict::Accept);
                continue;
            };
            let facts = self.values.facts(fields, std::iter::once(key));
            self.entry(Some(fields.test(false, facts)), verdict);
        }
        if !continues {
            return None;
        }
        let keys = elements(list).map(entry);
        let keys = keys.filter(|(_, given)| given.first() == Some(&"continue"));
        let facts = self.values.facts(fields, keys.map(|(key, _)| key));
        self.limit(fields, false, facts);
        Some(next)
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
    if let Some(verdict) = reader.verdict {
        reader.entry(None, verdict);
    }
    if reader.entries.is_empty() || !work.spend(KEPT) {
        return None;
    }
    Some(Rule {
        tests: reader.tests.into(),
        entries: reader.entries.into(),
    })
}

/// Whether the match is on a source address, and not on every address.
pub(super) fn is_source(test: &Test) -> bool {
    match test {
        Test::Source {
            neg: false,
            v6,
            list,
            ..
        } => list.as_ref().is_none_or(|l| !cover(&l.ranges, every(*v6))),
        _ => false,
    }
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
    /// A base chain of the type `filter` with `hook input`, of a table that filters IP packets and is
    /// not dormant.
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
            for entry in &rule.entries {
                self.visits += 1;
                if self.visits == MAX_VISITS {
                    self.path.clear();
                    self.event(Kind::Unsure, passed)?;
                    return ControlFlow::Break(());
                }
                let depth = self.path.len();
                let applies = match self.family {
                    Family::V4 => entry.v4,
                    Family::V6 => entry.v6,
                };
                // The judge looks at each match on the path, so they count at each event.
                let price = if applies { depth + entry.tests } else { 0 };
                if !self.rs.work.spend(1 + price) {
                    return ControlFlow::Break(());
                }
                if !applies {
                    continue;
                }
                self.path.extend(&rule.tests[..entry.tests]);
                self.path.extend(&entry.key);
                match entry.verdict {
                    Verdict::Accept => self.event(Kind::Accept, passed)?,
                    Verdict::Drop => self.event(Kind::Drop, passed)?,
                    Verdict::Return => passed |= (self.takes)(&self.path),
                    Verdict::Jump(target) | Verdict::Goto(target) => {
                        self.event(Kind::Jump(target), passed)?;
                        // The search for a loop.
                        if !self.rs.work.spend(self.stack.len()) {
                            return ControlFlow::Break(());
                        }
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
                        if matches!(entry.verdict, Verdict::Goto(_)) {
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
    /// The rules of the ruleset. What an element of a concatenation says depends on the question.
    pub(super) fn new(text: Structure<'a>, question: Question, work: &'a Work) -> Self {
        let Structure {
            tables,
            chains: texts,
            chain_numbers,
            sets,
            set_numbers,
            ..
        } = text;
        let mut values = Values {
            work,
            question,
            sets: &sets,
            set_numbers: &set_numbers,
            tokens: HashMap::new(),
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
