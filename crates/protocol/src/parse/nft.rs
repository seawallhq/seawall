//! `listening`, second half: the output of `nft list ruleset`, for a port that [`super::ss`] found
//! listening beyond the loopback. The structure of the text, for each fact that reads it, is here
//! too, and [`super::nft_rules`] reads the rules.
//!
//! Only accept rules in base chains of the type `filter` with `hook input` and `policy drop`, and in
//! the chains they reach by `jump` or `goto`, count. A match that is not known counts as matching the
//! port and every source, so that the answer errs toward `allowed`.
//!
//! A server can send any text, also one made to be slow. So each call has one [`Work`], and every
//! loop that can take more steps than the text is long charges it. At its limit, the call gives its
//! unsure answer. The amount of work comes from the text alone, so one text always has one answer.

use std::borrow::Cow;
use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;

use super::nft_rules::{
    Family, Question, Range, Ruleset, Test, common, count, every, is_source, joined, protocols,
    takes_new, takes_port,
};
use super::{ParseError, all_digits, lines};

/// How the firewall treats a new connection to the port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Firewall {
    /// The counted accepts let every source in, in some family.
    Allowed,
    /// Each family is blocked or lets in only some sources.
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
pub(super) fn drop_quoted(s: &str) -> String {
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

/// Removes each `comment "..."`. The word `comment` counts only outside quoted text, so a log prefix
/// that ends in it stays.
///
/// The number of quotes can be odd: nftables 1.0.2 prints the names in a match of iptables without
/// quotes, and every version prints a quote inside a comment without an escape. Then it is not clear
/// which text is quoted, and the word counts everywhere.
pub(super) fn drop_comments(s: &str) -> String {
    let paired = s.matches('"').count().is_multiple_of(2);
    let mut out = String::new();
    let mut rest = s;
    while let Some(open) = rest.find('"') {
        let before = rest[..open]
            .strip_suffix("comment ")
            .filter(|before| before.is_empty() || before.ends_with([' ', '\t']));
        let end = rest[open + 1..].find('"').map(|len| open + 1 + len + 1);
        let (kept, next) = match (before, end) {
            (Some(before), Some(end)) => (before, end),
            (None, Some(end)) if paired => (&rest[..end], end),
            _ => (&rest[..=open], open + 1),
        };
        out.push_str(kept);
        rest = &rest[next..];
    }
    out.push_str(rest);
    out
}

/// The words of a line or a rule.
pub(super) fn words(s: &str) -> impl Iterator<Item = &str> {
    s.split([' ', '\t']).filter(|w| !w.is_empty())
}

/// The pieces of a rule text. A brace and a comma are pieces of their own.
pub(super) fn pieces(rule: &str) -> impl Iterator<Item = &str> {
    rule.split_inclusive([' ', '\t', '{', '}', ','])
        .flat_map(|piece| {
            let mark = usize::from(piece.ends_with(['{', '}', ',']));
            let (word, mark) = piece.split_at(piece.len() - mark);
            [word.trim_end_matches([' ', '\t']), mark]
        })
        .filter(|token| !token.is_empty())
}

/// The tokens of a rule text that [`drop_comments`] and [`quoted`] gave: its [`pieces`], with the
/// comment matches in one form. Empty when the work does not allow them.
pub(super) fn tokens<'a>(rule: &'a str, work: &Work) -> Vec<&'a str> {
    let n = pieces(rule).count();
    if !work.spend(n * TOKEN) {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(n);
    out.extend(pieces(rule));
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
/// matches lets more in, so this reading does not hide an open port. When one of them can leave out
/// new packets, the name is [`CUT`], and an accept with it names no port. A comment after the counter is a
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
        let (name, next) = known_comment(&tokens[..end], i).unwrap_or_else(|| {
            let cut = &tokens[i..end];
            (if limits_new(cut) { CUT } else { "#" }, end)
        });
        out.extend(["xt", "match", name]);
        i = next;
    }
    out
}

/// The name of a comment that took a match with it which can leave out new packets or a port.
pub(super) const CUT: &str = "#cut";

/// Whether the words of a comment and of the matches behind it hold a match that can leave out every new
/// packet, or name another port. One state that takes a new or an untracked packet does neither.
fn limits_new(words: &[&str]) -> bool {
    if words
        .iter()
        .any(|w| matches!(*w, "dport" | "iif" | "iifname"))
    {
        return true;
    }
    let mut states = (0..words.len()).filter(|i| words[*i] == "state");
    let (Some(i), second) = (states.next(), states.next()) else {
        return false;
    };
    let negated = words.get(i + 1) == Some(&"!=");
    let mut values = words[i + 1 + usize::from(negated)..].chunks(2);
    let takes = |value: &[&str]| matches!(value[0], "new" | "untracked");
    let end = values.find(|value| takes(value) || value.get(1) != Some(&","));
    second.is_some() || end.is_some_and(takes) == negated
}

/// The index after the matches of a rule of iptables: its last `counter packets <n> bytes <n>`, or
/// without one the verdict at the end of the rule.
pub(super) fn matches_end(tokens: &[&str]) -> usize {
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
pub(super) fn known_comment(matches: &[&str], i: usize) -> Option<(&'static str, usize)> {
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

/// What the accepts of one base chain let in, for one family.
struct Accepts<'a> {
    work: &'a Work,
    /// Every address of the family.
    all: Range,
    /// An accept can take a new connection to the port.
    any: bool,
    /// One of them takes every source.
    open: bool,
    /// The source matches of each accept, sorted, so that accepts with the same ones count once.
    seen: HashSet<Vec<(usize, u128, bool)>>,
    /// The sources of the accepts whose addresses are known.
    ranges: Vec<Range>,
    /// How many addresses the other accepts take at most. `None` for more than a `u128` holds.
    more: Option<u128>,
}

impl Accepts<'_> {
    /// Adds an accept with these matches.
    fn add(&mut self, tests: &[&Test]) {
        self.any = true;
        let mut lists = Vec::new();
        // The most addresses that the matches under a mask leave.
        let mut most = None;
        let mut key = Vec::new();
        for test in tests {
            match test {
                Test::Source { list, .. } if is_source(test) => {
                    let Some(list) = list else {
                        // The sources of a set that is not in the ruleset are not known.
                        return;
                    };
                    key.push((list.number, u128::MAX, false));
                    lists.push(list);
                }
                Test::Masked(masked) => {
                    key.push((masked.number, masked.mask, masked.neg));
                    let least = most.map_or(masked.count, |most: u128| most.min(masked.count));
                    most = Some(least);
                }
                _ => {}
            }
        }
        if key.is_empty() {
            self.open = true;
            return;
        }
        key.sort_unstable();
        key.dedup();
        if !self.work.spend(KEPT * (1 + key.len())) || !self.seen.insert(key) {
            return;
        }
        let ranges = lists.iter().fold(vec![self.all], |ranges, list| {
            common(&ranges, &list.ranges, self.work)
        });
        if let Some(most) = most {
            let taken = count(&ranges).map_or(most, |known| known.min(most));
            self.more = self.more.and_then(|more| more.checked_add(taken));
        } else if self.work.spend(KEPT * ranges.len()) {
            self.ranges.extend(ranges);
        }
    }

    /// The state of the family behind this chain alone.
    fn state(self) -> Firewall {
        if !self.any {
            return Firewall::Blocked;
        }
        let known = count(&joined(self.ranges));
        let taken = known.and_then(|known| self.more?.checked_add(known));
        if self.open || taken.is_none_or(|taken| taken > self.all.1) {
            Firewall::Allowed
        } else {
            Firewall::Restricted
        }
    }
}

/// The state of a new TCP connection to the port over the family.
fn family_state(rs: &Ruleset, port: u16, family: Family) -> Firewall {
    let mut state = Firewall::Allowed;
    for base in rs.bases(family).filter(|base| rs.chains[*base].drop) {
        let mut accepts = Accepts {
            work: rs.work,
            all: every(family == Family::V6),
            any: false,
            open: false,
            seen: HashSet::new(),
            ranges: Vec::new(),
            more: Some(0),
        };
        // An earlier `return` or `goto` changes nothing here.
        rs.walk(
            base,
            family,
            |_| false,
            |e| {
                let takes = || {
                    takes_new(e.tests) && protocols(e.tests).0 && takes_port(e.tests, port.into())
                };
                if e.accepts() && takes() {
                    accepts.add(e.tests);
                }
                if accepts.open {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            },
        );
        match accepts.state() {
            Firewall::Blocked => return Firewall::Blocked,
            Firewall::Restricted => state = Firewall::Restricted,
            Firewall::Allowed => {}
        }
    }
    state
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
    /// The chain is a base chain of the type `filter` with `hook input`. The kernel passes a new
    /// connection through one of the type `nat` only while something makes it track connections, so
    /// such a chain closes nothing for certain.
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
    /// The text between the braces of `elements = { a, b }` of each named set and map. Empty for one
    /// with no such line.
    pub(super) sets: Vec<String>,
    pub(super) set_numbers: Numbers<'a>,
    /// How many lines start a table or a block of a table ([`starts_block`]).
    pub(super) blocks: usize,
    /// The length of the first line of each rule that spans lines, in order.
    pub(super) first_lines: Vec<usize>,
    /// The text has a line that nftables prints only for a name or a text with a quote or a line end:
    /// one with an odd number of quotes, one that has no place in a table, one with a `#` at its start
    /// in a rule that spans lines, or one that is no rule and stands behind a rule of its chain.
    /// nftables prints the flags of a table on one line, before its comment.
    pub(super) odd_line: bool,
}

/// Whether the line is the first one of a table or of a block of a table.
fn starts_block(line: &str) -> bool {
    let mut parts = words(line);
    let words: [&str; 5] = std::array::from_fn(|_| parts.next().unwrap_or(""));
    match words {
        ["table", _, _, "{", _] | ["ct", "helper" | "timeout" | "expectation", _, "{", ""] => true,
        [
            "chain" | "set" | "map" | "counter" | "quota" | "limit" | "flowtable" | "secmark"
            | "synproxy" | "tunnel",
            name,
            "{",
            "",
            "",
        ] => {
            // A rule can end in `counter jump {`. No name is one of these two words.
            !matches!(name, "jump" | "goto")
        }
        _ => false,
    }
}

/// The text of the elements in the text of the block of a set or a map.
fn set_elements(block: &str) -> String {
    let text = quoted(&drop_comments(block));
    let list = text.split_once("elements = {").map_or("", |(_, rest)| rest);
    list.split('}').next().unwrap_or(list).to_string()
}

/// Reads the structure of `nft list ruleset`: `table <family> <name> {`, then `chain <name> {`
/// or other blocks, and `flags dormant`. nftables 1.1.3 can write a comment after the brace of a
/// table line, from a word that starts with `#`, which is not read. Of the other blocks, only the
/// elements of named sets and maps are kept. In a chain, the `type ... hook ...` line, `comment` and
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
    let mut no_more_flags = false;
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
        let no_rule = line.is_empty()
            || is_hook_line(line)
            || line.starts_with("comment ")
            || line.starts_with("devices ");
        let table_line = depth == 1 && skip <= 0 && !matches!(line, "" | "}");
        let block = starts_block(line);
        out.blocks += usize::from(block);
        let flags = table_line && line.starts_with("flags ");
        out.odd_line |= in_rule && line.starts_with('#')
            || flags && no_more_flags
            || rule_line && no_rule && !out.chains[cur].rules.is_empty()
            || !line.matches('"').count().is_multiple_of(2)
            || table_line
                && !block
                && (bal(line) != 0
                    || !(line.starts_with("flags ") || line.starts_with("comment ")));
        no_more_flags |= flags || table_line && line.starts_with("comment ");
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
                no_more_flags = false;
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
                if matches!(w[0], "set" | "map") && w.len() == 3 {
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
            if line.starts_with("type filter ") {
                out.chains[cur].input |= line.contains(" hook input ");
                out.chains[cur].drop |= line.contains("policy drop;");
            }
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
            out.first_lines.push(line.len());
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
/// input chain has no counted accept, `restricted` when the counted accepts of one leave some source
/// out. Over the families: `blocked` when all are blocked, `restricted` when
/// each is blocked or restricted, else `allowed`. Both families false is refused, and so is a
/// ruleset of another structure than that of `nft list ruleset`. A ruleset that takes too much work
/// is `allowed`.
pub fn firewall(ruleset: &str, port: u16, v4: bool, v6: bool) -> Result<Firewall, ParseError> {
    if !v4 && !v6 {
        return Err(FORM);
    }
    let work = &Work::new();
    let question = Question {
        port: Some(port),
        udp: false,
    };
    let rs = Ruleset::new(structure(ruleset, work)?, question, work);
    let families = [(v4, Family::V4), (v6, Family::V6)];
    let states: Vec<Firewall> = families
        .into_iter()
        .filter(|(listens, _)| *listens)
        .map(|(_, family)| family_state(&rs, port, family))
        .collect();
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
