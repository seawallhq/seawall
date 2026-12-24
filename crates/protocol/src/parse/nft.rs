//! `listening`, second half: the output of `nft list ruleset`, as `nft_awk` of the shell helper
//! reads it, for a port that [`super::ss`] found listening beyond the loopback.
//!
//! Only accept rules in base chains with `hook input` and `policy drop`, and in the chains they
//! reach by `jump` or `goto`, count. A rule that cannot be fully classified counts as matching
//! the port, so that the answer errs toward `allowed`.

//!
//! A server can send any text, also one made to be slow. So each call has one [`Work`], and every
//! loop that can take more steps than the text is long charges it. At its limit, the call gives its
//! unsure answer. The amount of work comes from the text alone, so one text always has one answer.

use std::borrow::Cow;
use std::cell::Cell;
use std::collections::HashMap;

use super::{ParseError, all_digits, decimal, lines};

/// How the firewall treats a new connection to the port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Firewall {
    /// A counted accept with no source-address match lets anyone in, in some family.
    Allowed,
    /// Each family is blocked or lets in only the sources that its accepts name.
    Restricted,
    /// Every family has a drop-policy input chain with no counted accept.
    Blocked,
}

impl Firewall {
    /// The word of the `listening` value: `non-local firewall=<name>`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Restricted => "restricted",
            Self::Blocked => "blocked",
        }
    }
}

pub(super) const FORM: ParseError = ParseError("nft printed a ruleset of an unexpected form");

/// The deepest `jump` and `goto` walk. A deeper walk counts as an open accept.
pub(super) const MAX_JUMP_DEPTH: usize = 16;

/// The work of one call. "Firewall values" in docs/designs/check_library.md says what counts.
const LIMIT: usize = 16_000_000;

/// The price of a byte of the text. It covers every pass over the text and over its rules.
const BYTE: usize = 2;

/// The price of a token of a rule.
const TOKEN: usize = 4;

/// The price of an item that the call keeps, such as a chain, a rule, a match or a range. It is
/// above the price of a step, so the limit is one on the memory too.
pub(super) const KEPT: usize = 16;

/// The work that is left for one call of a reader. A step costs 1.
#[derive(Debug)]
pub(super) struct Work {
    left: Cell<usize>,
    spent: Cell<bool>,
}

impl Work {
    pub(super) fn new() -> Self {
        Self {
            left: Cell::new(LIMIT),
            spent: Cell::new(false),
        }
    }

    /// Takes the price of a piece of work, before it is done. `false` when it is more than what is
    /// left, and from then on: the caller stops, and the call gives its unsure answer.
    pub(super) fn spend(&self, price: usize) -> bool {
        match self.left.get().checked_sub(price) {
            Some(left) if !self.spent.get() => self.left.set(left),
            _ => self.spent.set(true),
        }
        !self.spent.get()
    }

    /// Whether the call reached its limit.
    pub(super) fn spent(&self) -> bool {
        self.spent.get()
    }
}

/// Removes one pair of double quotes around the whole token.
pub(super) fn unq(s: &str) -> &str {
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

/// Removes each quoted string `"[^"]*"`, as awk's `gsub(/"[^"]*"/, "")` does.
fn drop_quoted(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(start) = rest.find('"') {
        match rest[start + 1..].find('"') {
            Some(len) => {
                out.push_str(&rest[..start]);
                rest = &rest[start + 1 + len + 1..];
            }
            None => break,
        }
    }
    out.push_str(rest);
    out
}

/// The open braces minus the close braces outside quoted strings.
fn bal(s: &str) -> i64 {
    let t = drop_quoted(s);
    let open = t.matches('{').count() as i64;
    let close = t.matches('}').count() as i64;
    open - close
}

/// Replaces each quoted string with one token, so that a brace, a comma or a blank inside it does
/// not change how the rule is split. A string of plain name characters, such as `"lo"` or a chain
/// name, is kept, so that `iif`, `iifname`, `jump` and `goto` still read their values.
pub(super) fn quoted(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(start) = rest.find('"') {
        let Some(len) = rest[start + 1..].find('"') else {
            break;
        };
        let inner = &rest[start + 1..start + 1 + len];
        out.push_str(&rest[..start]);
        if inner
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.@/:-".contains(&c))
        {
            out.push('"');
            out.push_str(inner);
            out.push('"');
        } else {
            out.push_str("\"q\"");
        }
        rest = &rest[start + 1 + len + 1..];
    }
    out.push_str(rest);
    out
}

/// Removes each `comment "..."`, as `gsub(/comment "[^"]*"/, "")` does.
pub(super) fn drop_comments(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(start) = rest.find("comment \"") {
        let body = start + "comment \"".len();
        match rest[body..].find('"') {
            Some(len) => {
                out.push_str(&rest[..start]);
                rest = &rest[body + len + 1..];
            }
            None => {
                // No closing quote here, so awk's match moves on to the next "comment \"".
                out.push_str(&rest[..body]);
                rest = &rest[body..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// The words of a line or a rule.
fn words(s: &str) -> impl Iterator<Item = &str> {
    s.split([' ', '\t']).filter(|w| !w.is_empty())
}

/// The tokens of a rule text that [`drop_comments`] and [`quoted`] gave. A brace and a comma are tokens of their own.
/// Empty when the work does not allow them.
pub(super) fn tokens<'a>(rule: &'a str, work: &Work) -> Vec<&'a str> {
    let split = || {
        rule.split_inclusive([' ', '\t', '{', '}', ','])
            .flat_map(|piece| {
                let mark = usize::from(piece.ends_with(['{', '}', ',']));
                let (word, mark) = piece.split_at(piece.len() - mark);
                [word.trim_end_matches([' ', '\t']), mark]
            })
            .filter(|token| !token.is_empty())
    };
    let n = split().count();
    if !work.spend(n * TOKEN) {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(n);
    out.extend(split());
    comment_matches(out)
}

/// Whether nftables 1.0.2 printed a match or a target of iptables in the line as a comment. A `#` is
/// a word of its own there. Nothing else in a rule is, outside quoted strings.
fn has_comment_match(line: &str) -> bool {
    drop_quoted(line).split([' ', '\t']).any(|w| w == "#")
}

/// The tokens of a rule with each match that nftables 1.0.2 prints as a comment in the form of the
/// newer releases. `# recent: SET name: x side: source` becomes `xt match recent`, and any other
/// comment becomes `xt match #`, a match that no reader knows. So no word of a comment, such as the
/// name `accept` of a set, is read as a part of the rule.
///
/// A name can hold blanks, so the end of a comment is not always clear. Then the rest of the matches
/// is left out with it, up to the counter that iptables writes before the target. A rule with fewer
/// matches lets more in, so this reading does not hide an open port. A comment after the counter is a
/// target that gives no verdict, such as `# add-set x src`, and is left out.
fn comment_matches(tokens: Vec<&str>) -> Vec<&str> {
    if !tokens.contains(&"#") {
        return tokens;
    }
    let end = matches_end(&tokens);
    // Only a comment that is one word, at the end, takes more tokens in the new form.
    let mut out = Vec::with_capacity(tokens.len() + 2);
    let mut i = 0;
    while i < tokens.len() {
        if tokens[i] != "#" {
            out.push(tokens[i]);
            i += 1;
            continue;
        }
        if i >= end {
            break;
        }
        let (name, next) = known_comment(&tokens[..end], i).unwrap_or(("#", end));
        out.extend(["xt", "match", name]);
        i = next;
    }
    out
}

/// The index after the matches of a rule of iptables: its last `counter packets <n> bytes <n>`, or
/// without one the verdict at the end of the rule.
fn matches_end(tokens: &[&str]) -> usize {
    let counter = tokens.windows(5).rposition(|w| {
        w[0] == "counter"
            && w[1] == "packets"
            && all_digits(w[2])
            && w[3] == "bytes"
            && all_digits(w[4])
    });
    counter.unwrap_or(match tokens {
        [.., "jump" | "goto", _] => tokens.len() - 2,
        [.., "accept" | "drop" | "return"] => tokens.len() - 1,
        _ => (0..tokens.len())
            .rev()
            .find(|i| starts_queue(tokens, *i))
            .unwrap_or(tokens.len()),
    })
}

/// Whether a queue starts at `i`, in one of the forms that nftables prints: `queue` alone or before
/// one of its parameters, or `xt target "NFQUEUE"`. A comment match can hold the word `queue` too, as
/// the name of a set.
fn starts_queue(tokens: &[&str], i: usize) -> bool {
    let next = tokens.get(i + 1);
    match tokens[i] {
        "queue" => next.is_none_or(|n| matches!(*n, "num" | "to" | "flags" | "bypass" | "fanout")),
        "xt" => {
            next == Some(&"target") && tokens.get(i + 2).is_some_and(|name| unq(name) == "NFQUEUE")
        }
        _ => false,
    }
}

/// The name and the end of the comment at `i` of the matches of a rule, when its form is known and
/// its end is clear.
fn known_comment(matches: &[&str], i: usize) -> Option<(&'static str, usize)> {
    let at = |i: usize| matches.get(i).copied().unwrap_or("");
    let negated = at(i + 1) == "!";
    let word = i + 1 + usize::from(negated);
    // The next comment, or the end of the matches.
    let stop = (word..matches.len())
        .find(|j| at(*j) == "#")
        .unwrap_or(matches.len());
    let (name, end) = match at(word) {
        "recent:" => {
            let end = after_recent(&matches[..stop], word + 1)?;
            (if negated { "#" } else { "recent" }, end)
        }
        "match-set" => ("#", after_set(&matches[..stop], word + 1)?),
        // `# #conn src/32 > 3` holds no name.
        "#conn" if all_digits(at(word + 3)) => return Some(("#", word + 4)),
        _ => return None,
    };
    // A name can hold a `#` too. Matches between two comments can then be a part of the name.
    (end == stop || stop == matches.len()).then_some((name, end))
}

/// The index after the parameters of `recent` that start at `i`, in the order in which iptables
/// prints them. `None` when they have another form, or more than one possible end. The name of the
/// list is any text, so it can hold a blank or be a word such as `accept`. It ends at `side:`.
fn after_recent(tokens: &[&str], mut i: usize) -> Option<usize> {
    let at = |i: usize| tokens.get(i).copied().unwrap_or("");
    while at(i) != "name:" {
        i += match at(i) {
            "SET" | "CHECK" | "UPDATE" | "REMOVE" | "reap" | "TTL-Match" => 1,
            "seconds:" | "hit_count:" => 2,
            _ => return None,
        };
    }
    let mut sides = (i + 2..tokens.len()).filter(|j| at(*j) == "side:");
    let side = sides.next()?;
    if sides.next().is_some() || !matches!(at(side + 1), "source" | "dest") {
        return None;
    }
    let end = side + 2;
    Some(if at(end) == "mask:" { end + 2 } else { end })
}

/// The index after the name and the sides of `match-set <name> src,dst`, with the name at `i`.
/// `None` when the name has more than one word, or can have.
fn after_set(tokens: &[&str], i: usize) -> Option<usize> {
    let side = |i: usize| matches!(tokens.get(i), Some(&("src" | "dst")));
    if !side(i + 1) {
        return None;
    }
    let mut end = i + 2;
    while tokens.get(end) == Some(&",") && side(end + 1) {
        end += 2;
    }
    (!(end..tokens.len()).any(side)).then_some(end)
}

/// `^[0-9]+-[0-9]+$`: the two ends of a range.
fn range(e: &str) -> Option<(u64, u64)> {
    let (lo, hi) = e.split_once('-')?;
    (all_digits(lo) && all_digits(hi)).then(|| (decimal(lo), decimal(hi)))
}

/// The tokens of a rule, with awk's view of a token past the end: an empty string.
struct Tokens<'a>(Vec<&'a str>);

impl<'a> Tokens<'a> {
    /// The token at the 1-based index `i`, or `""` past either end, as awk's `t[i]`.
    fn at(&self, i: usize) -> &'a str {
        if i == 0 {
            return "";
        }
        self.0.get(i - 1).copied().unwrap_or("")
    }

    fn n(&self) -> usize {
        self.0.len()
    }

    /// The index of the value after a match keyword at `i`, skipping `==` or `eq`. 0 for any
    /// other operator.
    fn vat(&self, mut i: usize) -> usize {
        let n = self.n();
        if i > n {
            return 0;
        }
        if matches!(self.at(i), "==" | "eq") {
            i += 1;
        }
        if i > n {
            return 0;
        }
        if matches!(
            self.at(i),
            "!=" | "ne" | "<" | ">" | "<=" | ">=" | "lt" | "gt" | "le" | "ge"
        ) {
            return 0;
        }
        i
    }

    /// Whether the statement at `i` hands the packet to a program outside the kernel, which can let
    /// it in. nftables prints the target of iptables as `xt target "NFQUEUE"` when the extension
    /// files of iptables are missing. A chain can have the name `queue`.
    fn queue(&self, i: usize) -> bool {
        match self.at(i) {
            "queue" => !matches!(self.at(i - 1), "jump" | "goto"),
            "xt" => self.at(i + 1) == "target" && unq(self.at(i + 2)) == "NFQUEUE",
            _ => false,
        }
    }

    /// The elements of the value at `j`: a literal set `{ a, b }`, a list `a,b` or one value.
    /// Empty for a named set, a map or a form it cannot read. Each token is charged, because a list
    /// that does not end is read to the end of the rule, and the rule can start many of them.
    fn elems(&self, mut j: usize, work: &Work) -> Vec<&'a str> {
        let n = self.n();
        let mut e = Vec::new();
        if self.at(j) == "{" {
            j += 1;
            while j <= n && self.at(j) != "}" {
                if !work.spend(1) {
                    return Vec::new();
                }
                if self.at(j) != "," {
                    e.push(unq(self.at(j)));
                }
                j += 1;
            }
            if j > n {
                return Vec::new();
            }
            return e;
        }
        if self.at(j).starts_with('@') || matches!(self.at(j), "vmap" | "map") {
            return e;
        }
        e.push(unq(self.at(j)));
        while j + 2 <= n && self.at(j + 1) == "," && work.spend(1) {
            j += 2;
            e.push(unq(self.at(j)));
        }
        e
    }

    /// Whether the verdict map at `j` (`vmap`) of a `ct state` match can accept a packet of a
    /// new connection. A literal map whose keys that map to accept are only `established` and
    /// `related`, with no other verdict than accept, drop, continue or return, cannot. Any other
    /// form, such as a named map, a jump or goto value or a key form it cannot read, can.
    fn ctvmap(&self, mut j: usize, work: &Work) -> bool {
        let n = self.n();
        if j + 1 > n || self.at(j + 1) != "{" {
            return true;
        }
        j += 2;
        while j + 2 <= n && work.spend(1) {
            let (k, v) = (self.at(j), self.at(j + 2));
            if self.at(j + 1) != ":" || k.is_empty() || !k.bytes().all(|c| c.is_ascii_lowercase()) {
                return true;
            }
            if v == "accept" {
                if k != "established" && k != "related" {
                    return true;
                }
            } else if !matches!(v, "drop" | "continue" | "return") {
                return true;
            }
            j += 3;
            if j > n {
                return true;
            }
            if self.at(j) == "}" {
                return false;
            }
            if self.at(j) != "," {
                return true;
            }
            j += 1;
        }
        true
    }
}

/// Whether one of the elements can hold the port.
fn port_in(e: &[&str], port: u64) -> bool {
    e.iter().any(|x| {
        if all_digits(x) {
            decimal(x) == port
        } else if let Some((lo, hi)) = range(x) {
            lo <= port && port <= hi
        } else {
            true
        }
    })
}

/// Whether one of the elements can be TCP.
fn tcp_in(e: &[&str]) -> bool {
    e.iter().any(|x| {
        if *x == "tcp" || *x == "6" {
            true
        } else if all_digits(x) {
            false
        } else if let Some((lo, hi)) = range(x) {
            lo <= 6 && 6 <= hi
        } else {
            // ^[a-z][a-z0-9-]*$: the name of another protocol.
            !(x.starts_with(|c: char| c.is_ascii_lowercase())
                && x.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-'))
        }
    })
}

/// The fields of the ip and ip6 headers. A match on one of them limits a rule to IPv4 (`ip`) or
/// IPv6 (`ip6`).
pub(super) fn hfield(f: &str) -> bool {
    matches!(
        f,
        "saddr"
            | "daddr"
            | "protocol"
            | "version"
            | "hdrlength"
            | "dscp"
            | "ecn"
            | "length"
            | "id"
            | "frag-off"
            | "ttl"
            | "checksum"
            | "nexthdr"
            | "flowlabel"
            | "hoplimit"
    )
}

/// What a rule does when it matches.
#[derive(Debug, Clone, Copy)]
enum Kind {
    /// No verdict that counts.
    Other,
    /// `accept`, `queue`, or a verdict map that can accept.
    Accept,
    /// `jump` or `goto` to the chain of that number, or to one that does not exist.
    Jump(Option<usize>),
}

#[derive(Debug)]
struct Rule {
    /// The rule does not match the port.
    no_match: bool,
    /// The rule carries a source-address match.
    saddr: bool,
    /// 4 or 6 when an ip or ip6 header match limits the rule, 0 when none does, and 3 when it has
    /// both, which no packet matches.
    family: u8,
    kind: Kind,
}

/// Reads a rule. `chain` gives the number of the chain with a name.
fn classify(r: &str, port: u64, chain: impl Fn(&str) -> Option<usize>, work: &Work) -> Rule {
    let s = quoted(&drop_comments(r));
    let t = Tokens(tokens(&s, work));
    let n = t.n();
    let mut d: i64 = 0;
    let (mut acc, mut nm, mut sa, mut vm, mut f4, mut f6) =
        (false, false, false, false, false, false);
    let mut tgt = "";
    for i in 1..=n {
        let k = t.at(i);
        let next = t.at(i + 1);
        if k == "{" {
            d += 1;
            continue;
        }
        if k == "}" {
            d -= 1;
            continue;
        }
        if k == "vmap" {
            // A ct state verdict map that accepts only established and related packets matches
            // no new connection, as "ct state established,related accept" does not.
            if !(d == 0
                && i > 2
                && t.at(i - 2) == "ct"
                && t.at(i - 1) == "state"
                && !t.ctvmap(i, work))
            {
                vm = true;
            }
            continue;
        }
        if d > 0 {
            continue;
        }
        if k == "ip" && hfield(next) {
            f4 = true;
        } else if k == "ip6" && hfield(next) {
            f6 = true;
        }
        if t.queue(i) {
            // The rest says which queue gets the packet. It is no match, also when nft computes
            // the number from fields of the packet.
            acc = true;
            break;
        }
        if k == "accept" {
            acc = true;
        } else if (k == "jump" || k == "goto") && i < n {
            tgt = unq(next);
        } else if k == "tcp" && next == "dport" {
            let j = t.vat(i + 2);
            if j > 0 {
                let e = t.elems(j, work);
                if !e.is_empty() && !port_in(&e, port) {
                    nm = true;
                }
            }
        } else if k == "iif" || k == "iifname" {
            let j = t.vat(i + 1);
            if j > 0 {
                let e = t.elems(j, work);
                if !e.is_empty() && e.iter().all(|x| *x == "lo") {
                    nm = true;
                }
            }
        } else if k == "ct" && next == "state" {
            let j = t.vat(i + 2);
            if j > 0 {
                let e = t.elems(j, work);
                if !e.is_empty() && e.iter().all(|x| *x == "established" || *x == "related") {
                    nm = true;
                }
            }
        } else if matches!(k, "udp" | "udplite" | "sctp" | "dccp" | "icmp" | "icmpv6")
            && matches!(
                next,
                "sport"
                    | "dport"
                    | "length"
                    | "checksum"
                    | "csumcov"
                    | "vtag"
                    | "chunk"
                    | "type"
                    | "code"
                    | "id"
                    | "sequence"
                    | "mtu"
                    | "gateway"
                    | "max-delay"
                    | "taddr"
                    | "daddr"
            )
        {
            nm = true;
        } else if (k == "meta" && next == "l4proto")
            || (k == "ip" && next == "protocol")
            || (k == "ip6" && next == "nexthdr")
        {
            let j = t.vat(i + 2);
            if j > 0 {
                let e = t.elems(j, work);
                if !e.is_empty() && !tcp_in(&e) {
                    nm = true;
                }
            }
        } else if (k == "ip" || k == "ip6") && next == "saddr" {
            let j = t.vat(i + 2);
            if j > 0 && !matches!(t.at(j), "vmap" | "map" | "0.0.0.0/0" | "::/0") {
                sa = true;
            }
        }
    }
    let family = match (f4, f6) {
        (true, true) => 3,
        (true, false) => 4,
        (false, true) => 6,
        (false, false) => 0,
    };
    let kind = if vm || acc {
        Kind::Accept
    } else if !tgt.is_empty() {
        Kind::Jump(chain(tgt))
    } else {
        Kind::Other
    };
    Rule {
        no_match: nm,
        saddr: sa,
        family,
        kind,
    }
}

/// A chain with its rules read for one port.
struct Chain<'a> {
    /// The family of its table.
    family: &'a str,
    /// A base chain with `hook input` and `policy drop` of a table that is not dormant.
    counts: bool,
    rules: Vec<Rule>,
}

/// The chains of a ruleset, by their number.
struct Ruleset<'a> {
    chains: Vec<Chain<'a>>,
    work: &'a Work,
}

/// What a walk found: a counted rule matches (`any`), and one with no source-address match does
/// (`open`). The walk ends at the first one that is open.
#[derive(Default)]
struct Found {
    any: bool,
    open: bool,
}

impl Found {
    fn accept(&mut self, open: bool) {
        self.any = true;
        self.open |= open;
    }
}

impl Ruleset<'_> {
    /// Walks a chain for family `fam` (4 or 6) with the source-address match of the jump path.
    /// A rule limited to the other family, or to both, does not match, and nor does a jump path
    /// through it.
    fn walk(&self, chain: usize, fam: u8, sa: bool, depth: usize, found: &mut Found) {
        if depth > MAX_JUMP_DEPTH {
            found.accept(true);
            return;
        }
        for rule in &self.chains[chain].rules {
            if found.open {
                return;
            }
            if !self.work.spend(1) {
                found.accept(true);
                return;
            }
            if rule.no_match || (rule.family != 0 && rule.family != fam) {
                continue;
            }
            let s = sa || rule.saddr;
            match rule.kind {
                Kind::Accept => found.accept(!s),
                Kind::Jump(Some(target)) => self.walk(target, fam, s, depth + 1, found),
                // A jump to a chain that does not exist counts as an open accept.
                Kind::Jump(None) => found.accept(true),
                Kind::Other => {}
            }
        }
    }

    /// The state of family `fam` (4 or 6).
    fn family_state(&self, fam: u8) -> Firewall {
        let mut st = Firewall::Allowed;
        for (number, chain) in self.chains.iter().enumerate() {
            let applies = match fam {
                4 => chain.family == "ip" || chain.family == "inet",
                _ => chain.family == "ip6" || chain.family == "inet",
            };
            if !chain.counts || !applies {
                continue;
            }
            let mut found = Found::default();
            self.walk(number, fam, false, 0, &mut found);
            if !found.any {
                return Firewall::Blocked;
            }
            if !found.open {
                st = Firewall::Restricted;
            }
        }
        st
    }
}

/// A table.
#[derive(Debug)]
pub(super) struct Table<'a> {
    pub(super) family: &'a str,
    pub(super) name: &'a str,
    /// It has `flags dormant`, so it filters no packet.
    pub(super) dormant: bool,
}

/// A chain as the ruleset writes it.
#[derive(Debug)]
pub(super) struct ChainText<'a> {
    /// The number of its table.
    pub(super) table: usize,
    pub(super) name: &'a str,
    /// The chain is a base chain with `hook input`.
    pub(super) input: bool,
    /// The base chain has `policy drop`.
    pub(super) drop: bool,
    /// The text of each rule, in order. A rule that spans lines is one text.
    pub(super) rules: Vec<Cow<'a, str>>,
}

/// The number of each chain or set, by the number of its table and its name.
pub(super) type Numbers<'a> = HashMap<(usize, &'a str), usize>;

/// The structure of a ruleset. Each table, chain and set has a number, its place in the order of
/// the text. So no step of a walk copies or compares a name, which can be long.
#[derive(Debug, Default)]
pub(super) struct Structure<'a> {
    pub(super) tables: Vec<Table<'a>>,
    pub(super) chains: Vec<ChainText<'a>>,
    pub(super) chain_numbers: Numbers<'a>,
    /// The text between the braces of `elements = { a, b }` of each named set. Empty for a set with
    /// no such line. [`elements`] splits it.
    pub(super) sets: Vec<String>,
    pub(super) set_numbers: Numbers<'a>,
}

/// The text of the elements in the text of a set's block.
fn set_elements(block: &str) -> String {
    let text = quoted(&drop_comments(block));
    let list = text.split_once("elements = {").map_or("", |(_, rest)| rest);
    list.split('}').next().unwrap_or(list).to_string()
}

/// The elements of a set, without their options: the first word of each part.
pub(super) fn elements(set: &str) -> impl Iterator<Item = &str> {
    set.split(',')
        .filter_map(|element| words(element).next().map(unq))
}

/// Reads the structure of `nft list ruleset`: `table <family> <name> {`, then `chain <name> {`
/// or other blocks, and `flags dormant`. nftables 1.1.3 can write a comment after the brace of a
/// table line, from a word that starts with `#`, which is not read. Of the other blocks, only the
/// elements of named sets are kept. In a chain, the `type ... hook ...` line, `comment` and
/// `devices` lines, and rules, which can span lines while their braces are open. A line that starts
/// with `#` is a rule in a chain and is not read anywhere else. Braces inside
/// quoted strings do not count, and nor do those of a rule with a comment match, which is one line
/// and can hold the name of a set. Any other structure is refused.
///
/// The text and each item that is kept are charged. When the work does not allow the next one, the
/// structure ends there.
pub(super) fn structure<'a>(ruleset: &'a str, work: &Work) -> Result<Structure<'a>, ParseError> {
    let mut out = Structure::default();
    if !work.spend(ruleset.len().saturating_mul(BYTE)) {
        return Ok(out);
    }
    let mut table_numbers: HashMap<(&str, &str), usize> = HashMap::new();
    let mut depth = 0;
    // The numbers of the table and the chain that the line is in.
    let (mut tab, mut cur) = (0, 0);
    let mut in_rule = false;
    let mut buf = String::new();
    let mut rb: i64 = 0;
    let mut skip: i64 = 0;
    let mut set: Option<(&str, String)> = None;
    for raw in lines(ruleset) {
        let line = raw
            .trim_start_matches([' ', '\t'])
            .trim_end_matches([' ', '\t']);
        // A rule of a chain starts with `#` when nftables 1.0.2 prints its first match as a comment.
        let rule_line = depth == 2 && !in_rule && skip <= 0;
        if line.is_empty() || (line.starts_with('#') && !rule_line) {
            continue;
        }
        if in_rule {
            buf.push(' ');
            buf.push_str(line);
            rb += bal(line);
            if rb > 0 {
                continue;
            }
            in_rule = false;
            if !work.spend(KEPT) {
                return Ok(out);
            }
            let rule = std::mem::take(&mut buf);
            out.chains[cur].rules.push(Cow::Owned(rule));
            continue;
        }
        if skip > 0 {
            skip += bal(line);
            if let Some((_, block)) = &mut set {
                block.push(' ');
                block.push_str(line);
            }
            if skip <= 0
                && let Some((name, block)) = set.take()
            {
                if !work.spend(KEPT) {
                    return Ok(out);
                }
                out.set_numbers.insert((tab, name), out.sets.len());
                out.sets.push(set_elements(&block));
            }
            continue;
        }
        if depth == 0 {
            let w: Vec<&str> = words(line).take(5).collect();
            if w.len() >= 4
                && w[0] == "table"
                && w[3] == "{"
                && w.get(4).is_none_or(|x| x.starts_with('#'))
            {
                if !work.spend(KEPT) {
                    return Ok(out);
                }
                let (family, name) = (w[1], unq(w[2]));
                tab = *table_numbers.entry((family, name)).or_insert_with(|| {
                    out.tables.push(Table {
                        family,
                        name,
                        dormant: false,
                    });
                    out.tables.len() - 1
                });
                depth = 1;
                continue;
            }
            return Err(FORM);
        }
        if depth == 1 {
            if line == "}" {
                depth = 0;
                continue;
            }
            let w: Vec<&str> = words(line).take(4).collect();
            if w[0] == "chain" {
                if w.len() != 3 || w[2] != "{" {
                    return Err(FORM);
                }
                if !work.spend(KEPT) {
                    return Ok(out);
                }
                let name = unq(w[1]);
                cur = *out.chain_numbers.entry((tab, name)).or_insert_with(|| {
                    out.chains.push(ChainText {
                        table: tab,
                        name,
                        input: false,
                        drop: false,
                        rules: Vec::new(),
                    });
                    out.chains.len() - 1
                });
                depth = 2;
                continue;
            }
            // A dormant table filters no packet, so its chains do not count.
            if w[0] == "flags" {
                out.tables[tab].dormant |= line.split([' ', ',', ';']).any(|w| w == "dormant");
                continue;
            }
            let b = bal(line);
            if b > 0 {
                skip = b;
                if w[0] == "set" && w.len() == 3 {
                    set = Some((unq(w[1]), String::new()));
                }
            } else if b < 0 {
                return Err(FORM);
            }
            continue;
        }
        if line == "}" {
            depth = 1;
            continue;
        }
        if is_hook_line(line) {
            out.chains[cur].input |= line.contains(" hook input ");
            out.chains[cur].drop |= line.contains("policy drop;");
            continue;
        }
        if line.starts_with("comment ") || line.starts_with("devices ") {
            continue;
        }
        let b = if has_comment_match(line) {
            0
        } else {
            bal(line)
        };
        if b > 0 {
            in_rule = true;
            buf = line.to_string();
            rb = b;
            continue;
        }
        if b < 0 {
            return Err(FORM);
        }
        if !work.spend(KEPT) {
            return Ok(out);
        }
        out.chains[cur].rules.push(Cow::Borrowed(line));
    }
    if depth != 0 || in_rule || skip > 0 {
        return Err(FORM);
    }
    Ok(out)
}

/// Reads the output of `nft list ruleset` for `port` and the families that listen beyond the
/// loopback (`v4`, `v6`, from [`super::ss::listening`]). Per family, `blocked` when a drop-policy
/// input chain has no counted accept, `restricted` when every counted accept carries a
/// source-address match. Over the families: `blocked` when all are blocked, `restricted` when
/// each is blocked or restricted, else `allowed`. Both families false is refused, and so is a
/// ruleset of another structure than that of `nft list ruleset`. A ruleset that takes too much work
/// is `allowed`.
pub fn firewall(ruleset: &str, port: u16, v4: bool, v6: bool) -> Result<Firewall, ParseError> {
    if !v4 && !v6 {
        return Err(FORM);
    }
    let port = u64::from(port);
    let work = &Work::new();
    let text = structure(ruleset, work)?;
    let mut chains = Vec::with_capacity(text.chains.len());
    for chain in text.chains {
        let number = |name: &str| text.chain_numbers.get(&(chain.table, name)).copied();
        let mut rules = Vec::with_capacity(chain.rules.len());
        for rule in &chain.rules {
            if !work.spend(KEPT) {
                return Ok(Firewall::Allowed);
            }
            rules.push(classify(rule, port, number, work));
        }
        let table = &text.tables[chain.table];
        chains.push(Chain {
            family: table.family,
            counts: chain.input && chain.drop && !table.dormant,
            rules,
        });
    }
    let rs = Ruleset { chains, work };
    let mut states = Vec::new();
    if v4 {
        states.push(rs.family_state(4));
    }
    if v6 {
        states.push(rs.family_state(6));
    }
    Ok(if work.spent() {
        Firewall::Allowed
    } else if states.iter().all(|s| *s == Firewall::Blocked) {
        Firewall::Blocked
    } else if states.iter().all(|s| *s != Firewall::Allowed) {
        Firewall::Restricted
    } else {
        Firewall::Allowed
    })
}

/// `^type [a-z]+ hook `: the line of a base chain.
fn is_hook_line(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("type ") else {
        return false;
    };
    let name_len = rest.bytes().take_while(|c| c.is_ascii_lowercase()).count();
    name_len > 0 && rest[name_len..].starts_with(" hook ")
}
