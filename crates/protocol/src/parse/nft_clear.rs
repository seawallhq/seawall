//! Whether the text of `nft list ruleset` can be read in one way only, from the output of
//! `nft -j list ruleset`.
//!
//! The text has no escapes: a quote, a comma, a blank or a brace in a name or a comment can make one
//! rule look like another. The JSON escapes them, but it leaves out what most matches of iptables
//! check. So [`super::nft`] and [`super::nft_input`] read the text, and the JSON is the proof that it is
//! clear. What this file accepts is a closed list. Any other text is not clear, and the caller then
//! gives the unsure answer.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use super::nft::{
    ChainText, Work, drop_quoted, known_comment, matches_end, pieces as split_pieces, quoted,
    structure, words as split_words,
};
use super::nft_rules::starts_statement;

/// The deepest JSON that is read. A deeper one is not clear.
const MAX_DEPTH: usize = 64;

/// The family, the table and the name of a chain or a set.
type Key<'a> = (&'a str, &'a str, &'a str);

/// A rule of the JSON.
#[derive(Default)]
struct Rule {
    /// It has a match or a target of iptables, whose texts are not in the JSON.
    iptables: bool,
    /// How many `counter` statements it has.
    counters: usize,
    /// How many statements it has behind the first counter.
    behind: usize,
    /// It has a statement other than a match, a limit, a counter or a log. So it can have a verdict.
    /// nftables 1.0.2 does not say what a target of iptables is, and then it can have one too.
    verdict: bool,
    /// The text of a chain with no name in it, such as `jump {`, `accept` and `}` on three lines.
    chain: Option<String>,
    /// It has statements. A rule without one prints nothing, or only a comment, which looks like the
    /// comment of its chain.
    statements: bool,
}

/// A chain of the JSON.
#[derive(Default)]
struct Chain {
    input: bool,
    drop: bool,
    rules: Vec<Rule>,
}

/// Whether the text of `nft list ruleset` has one reading. `json` is the output of
/// `nft -j list ruleset` for the same rules.
///
/// *   Each name and text in the JSON is ordinary ([`is_ordinary`]).
/// *   Text and JSON have the same chains, each once, with the same hook, policy and number of rules,
///     the same sets and maps, and as many blocks. This finds a text that adds a line.
/// *   No line is odd ([`super::nft::Structure::odd_line`]), and only a chain with no name makes a
///     rule longer than one line ([`is_chain_rule`]). This finds a text that hides lines. The JSON does
///     not have every text: nftables before 1.0.9 leaves out the comments of tables, chains and some
///     objects.
/// *   A chain with no name (`jump {` or `goto {`) and a free text never stand in one ruleset. A free
///     text is a comment, a log prefix or a match or target of iptables, whose texts are not in the
///     JSON. It can add lines that such a chain takes in.
/// *   A rule of iptables has its texts at the places that [`is_clear_iptables_rule`] knows.
pub fn is_clear(ruleset: &str, json: &[u8]) -> bool {
    let work = &Work::new();
    let Ok(text) = structure(ruleset, work) else {
        return false;
    };
    // nft leaves a text that is no UTF-8 out of the JSON, without an error.
    if work.spent() || ruleset.contains('\u{FFFD}') || text.odd_line {
        return false;
    }
    let Some(json) = Json::read(json) else {
        return false;
    };
    // This looks at the whole output, so it does not depend on how the reader takes a line. nft prints
    // each comment and log prefix behind one of these words, also one that is not in the JSON.
    let has = |words: [&str; 2]| words.iter().any(|word| ruleset.contains(word));
    if (json.has_unnamed_chain || has(["jump {", "goto {"]))
        && (json.has_free_text || has(["comment \"", "prefix \""]))
    {
        return false;
    }
    let mut first_lines = text.first_lines.iter();
    let same_sets = text.set_numbers.len() == json.sets.len()
        && text.set_numbers.keys().all(|(table, name)| {
            let table = &text.tables[*table];
            json.sets.contains(&(table.family, table.name, *name))
        });
    let same_chain = |chain: &ChainText| {
        let table = &text.tables[chain.table];
        let key = (table.family, table.name, chain.name);
        json.chains.get(&key).is_some_and(|other| {
            (chain.input, chain.drop) == (other.input, other.drop)
                && chain.rules.len() == other.rules.len()
                && (chain.rules.iter().zip(&other.rules)).all(|(rule, other)| {
                    // The reader joins the lines of a rule, and only then owns its text.
                    let same_lines = match (rule, &other.chain) {
                        (Cow::Borrowed(_), None) => true,
                        (Cow::Owned(rule), Some(chain)) => (first_lines.next())
                            .is_some_and(|line| is_chain_rule(rule, *line, chain)),
                        _ => false,
                    };
                    same_lines && (!other.iptables || is_clear_iptables_rule(rule, other))
                })
        })
    };
    text.blocks == json.blocks
        && same_sets
        && text.chains.len() == json.chains.len()
        && text.chains.iter().all(same_chain)
}

/// The words of a text with one blank between them.
fn joined(text: &str) -> String {
    text.split_ascii_whitespace().collect::<Vec<_>>().join(" ")
}

/// Whether the rule is one line up to `jump {` or `goto {` and then the chain with no name of the JSON.
/// `line` is the length of its first line.
///
/// The JSON has the chain as one string, with the quotes of its texts as they are. So its last brace
/// has to be the one that ends it. A line that another text adds, and that opens a brace, then never
/// stands for the rule: it takes in the rule too, so it is longer.
fn is_chain_rule(rule: &str, line: usize, chain: &str) -> bool {
    let chain = joined(chain);
    let braces = drop_quoted(&chain);
    let mut open = 0;
    let ends = (braces.char_indices()).find_map(|(at, c)| {
        open += i32::from(c == '{') - i32::from(c == '}');
        (c == '}' && open == 0).then_some(at + 1)
    });
    let start = line.saturating_sub("jump {".len());
    ends == Some(braces.len()) && rule.get(start..).map(joined) == Some(chain)
}

/// Whether nft can print the name without quotes and no reader takes a part of it for something else.
fn is_name(name: &[u8]) -> bool {
    name.first()
        .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
        && !matches!(name, b"jump" | b"goto")
        && (name.iter()).all(|c| c.is_ascii_alphanumeric() || b"_./-:@".contains(c))
}

/// Whether the string of the JSON, still with its escapes, is ordinary for its key.
fn is_ordinary(key: &[u8], text: &[u8]) -> bool {
    match (key, text) {
        // nft prints these in quotes, whatever they hold. The only escape is that of a backslash.
        (b"comment" | b"prefix", _) => escapes(text).all(|c| c == b'\\'),
        (b"name" | b"table" | b"chain" | b"target", _) => is_name(text),
        (_, [b'@', name @ ..]) => is_name(name),
        // A chain with no name is one string, which the text has word for word.
        (
            b"expr",
            [b'j', b'u', b'm', b'p', b' ', b'{', ..] | [b'g', b'o', b't', b'o', b' ', b'{', ..],
        ) => escapes(text).all(|c| b"\\\"nt".contains(&c)),
        // A name of the system, such as that of a mark, stands without quotes.
        _ => {
            (matches!(key, b"policy" | b"map")
                || std::str::from_utf8(text)
                    .is_ok_and(|text| !text.split(' ').any(starts_statement)))
                && (text.iter())
                    .all(|c| c.is_ascii_alphanumeric() || b"_./-:@+ *%=~!<>&|^\\".contains(c))
                && escapes(text).all(|c| c == b'\\')
        }
    }
}

/// The character behind the backslash of each escape.
fn escapes(text: &[u8]) -> impl Iterator<Item = u8> {
    let mut bytes = text.iter().copied();
    std::iter::from_fn(move || bytes.find(|c| *c == b'\\').and_then(|_| bytes.next()))
}

/// Whether a rule with a match or a target of iptables has one reading. Its texts, such as a log
/// prefix or the name of a helper, are not in the JSON.
///
/// iptables writes one counter in each rule, and behind it at most one target. nft prints nothing for
/// some matches, such as a comment. So a rule without a counter can be an empty line, and a name with a
/// line end in another rule can then stand in for it. Any other form is not clear.
///
/// A rule that has no verdict in the JSON, nor in the words of its text, closes and opens nothing. So
/// its texts do not matter.
///
/// Each quoted string stands at a known [`place`], and none runs from one text into another
/// ([`spans_two`]). So a text with quotes in it looks like strings with words of the same text between
/// them. Behind the name of a helper or the text of `string`, only the words of [`says_nothing`] stand
/// before the next quote. A log prefix is the last string.
///
/// nftables 1.0.2 prints the name of a set or a list behind a `#` without quotes, and
/// [`super::nft::tokens`] leaves that comment out. Such a name can hold a `#` too, and the rest of the
/// name then looks like a match. So with more than one `#`, the matches of the rule stand behind the last
/// comment, with no word that nft prints behind such a name.
/// The name of a hashlimit stands behind `meter` there ([`is_meter`]).
///
/// A name can also print a counter, which ends the matches for the reader. So the text has as many
/// counters as the JSON. The name of an interface in a target can print a verdict. So behind the first
/// word of a target stands none, except where nft itself prints one or the name is a known one.
fn is_clear_iptables_rule(rule: &str, json: &Rule) -> bool {
    if json.counters != 1 || json.behind > 1 {
        return false;
    }
    // The words as the reader has them.
    let read = quoted(rule);
    let words: Vec<&str> = split_pieces(&read).collect();
    let packets = words.windows(2).filter(|w| *w == ["counter", "packets"]);
    if packets.count() != json.counters {
        return false;
    }
    let is_verdict = |word: &&str| {
        matches!(
            *word,
            "accept" | "drop" | "return" | "jump" | "goto" | "queue" | "vmap"
        )
    };
    if !json.verdict && !words.iter().any(is_verdict) && !rule.contains("NFQUEUE") {
        return true;
    }
    if has_system_name(&split_words(rule).collect::<Vec<_>>()) {
        return false;
    }
    let end = matches_end(&words);
    // The first word behind the five of the counter is the verdict, or it names the target. Behind these,
    // no free name follows, or the reader leaves it out.
    let known = matches!(
        words.get(end + 5),
        Some(&("jump" | "goto" | "tproxy" | "#"))
    );
    if !known && words.iter().skip(end + 6).any(is_verdict) {
        return false;
    }
    let pieces: Vec<&str> = rule.split('"').collect();
    let last = pieces.len() - 1;
    let (mut behind_text, mut behind_name) = (false, false);
    for i in (0..last).step_by(2) {
        let before: Vec<&str> = split_words(pieces[i]).collect();
        behind_name |= has_bare_name(&before);
        if behind_text && !says_nothing(&before)
            || (behind_text || behind_name) && spans_two(pieces[i + 1])
        {
            return false;
        }
        match place(&before) {
            Some(Place::Fixed) => {}
            Some(Place::Text) => behind_text = true,
            Some(Place::Prefix) if i + 2 == last => {}
            _ => return false,
        }
    }
    let mut starts = (0..end).filter(|i| words[*i] == "#");
    if let (Some(mut at), Some(_)) = (starts.next(), starts.next()) {
        while at < end {
            // The matches of the rule. A name with a comment in it has the word of its own match behind it.
            if words[at] != "#" {
                let ends = |word: &&str| matches!(*word, "src" | "dst" | "side:");
                if words[at..end].iter().any(ends) {
                    return false;
                }
                break;
            }
            at = known_comment(&words[..end], at).map_or(end, |(_, next)| next);
        }
    }
    (0..words.len())
        .filter(|i| words[*i] == "meter")
        .all(|i| is_meter(&words[i + 1..]))
}

/// Whether the words can hold a name from a file of the system that every nftables prints without quotes
/// and the JSON does not have: a connection label, which can hold blanks, or a group of interfaces or a
/// realm that is no number. The system itself names group 0 `default` and realm 0 `cosmos`.
fn has_system_name(words: &[&str]) -> bool {
    let is_number = |word: &str| {
        let digits = word.strip_prefix("0x");
        matches!(word, "default" | "cosmos")
            || digits.is_some_and(|d| d.bytes().all(|c| c.is_ascii_hexdigit()))
    };
    (0..words.len()).any(|i| match (words[i], &words[i + 1..]) {
        ("ct", ["label", ..]) => true,
        ("iifgroup" | "oifgroup" | "rtclassid", value) => match value {
            ["and", mask, "==" | "!=", value, ..] => !is_number(mask) || !is_number(value),
            ["!=", value, ..] | [value, ..] => !is_number(value),
            [] => true,
        },
        _ => false,
    })
}

/// What a quoted string in a rule of iptables is.
enum Place {
    /// The name of an interface or of an extension, a time or the numbers of `u32`.
    Fixed,
    /// The name of a helper or the text of `string`. The match is one that the reader does not know.
    Text,
    /// A log prefix.
    Prefix,
}

/// The place that a quoted string has behind the words. `None` when none can stand there.
fn place(before: &[&str]) -> Option<Place> {
    Some(match before {
        [.., "iifname" | "oifname" | "hour" | "time" | "day"]
        | [.., "iifname" | "oifname", "!="]
        | [.., "xt", "match" | "target"]
        | [.., "#", "u32"]
        | [.., "#", "u32", "!"]
        | ["-"] => Place::Fixed,
        [.., "ct", "helper"]
        | [.., "ct", "helper", "!="]
        | [.., "STRING", "match"]
        | [.., "STRING", "match", "!"] => Place::Text,
        [.., "log", "prefix"] => Place::Prefix,
        _ => return None,
    })
}

/// Whether the words can hold a name that nftables 1.0.2 prints without quotes: behind `meter`, or in
/// a comment other than those of `string` and `u32`, whose texts have quotes.
fn has_bare_name(words: &[&str]) -> bool {
    let bare = |i: usize| !matches!(words.get(i + 1), Some(&("STRING" | "u32")));
    (0..words.len()).any(|i| words[i] == "meter" || words[i] == "#" && bare(i))
}

/// Whether a string between two quotes looks as if it runs from one text or name into the next one,
/// because a quote in one of them opens or closes it. Words of the rule are then hidden in it. Such a
/// string ends where the quote of a text opens, with the words that nft prints there and a blank. Or
/// it ends in a name that is printed without quotes: behind a `#` or behind `meter` with nftables 1.0.2,
/// or in a target, behind the counter. The
/// first text of a rule with no such name before it starts at its own quote, so it is no such string. The
/// names that every nftables prints without quotes are not clear at all ([`has_system_name`]).
fn spans_two(string: &str) -> bool {
    string.contains(" # ")
        || string.contains(" meter ")
        || string.contains(" counter packets ")
        || string.ends_with(' ') && place(&split_words(string).collect::<Vec<_>>()).is_some()
}

/// Whether the words between a free text and the next quote are a match that no reader knows, or the
/// counter and a log prefix. When the text itself holds them, they close nothing: such a match narrows
/// no accept and lets no drop count, and a second counter is not clear.
fn says_nothing(words: &[&str]) -> bool {
    let digits = |word: &str| word.bytes().all(|c| c.is_ascii_digit());
    let words = match words {
        // The end of a `STRING match` of nftables 1.0.2.
        ["ALGO", "name", "bm" | "kmp", rest @ ..] => {
            let rest = match rest {
                ["FROM", from, rest @ ..] if digits(from) => rest,
                _ => rest,
            };
            match rest {
                ["TO", to, "ICASE", rest @ ..] | ["TO", to, rest @ ..] if digits(to) => rest,
                _ => return false,
            }
        }
        _ => words,
    };
    match words {
        [
            "counter",
            "packets",
            packets,
            "bytes",
            bytes,
            "log",
            "prefix",
        ]
        | [
            "counter",
            "packets",
            packets,
            "bytes",
            bytes,
            "xt",
            "target",
        ] => digits(packets) && digits(bytes),
        ["xt", "match"]
        | ["#", "u32"]
        | ["#", "u32", "!"]
        | ["#", "STRING", "match"]
        | ["#", "STRING", "match", "!"]
        | ["ct", "helper"]
        | ["ct", "helper", "!="]
        | ["meta", "hour" | "time" | "day"]
        | ["-"] => true,
        _ => false,
    }
}

/// Whether the words behind `meter` are one ordinary name and its rate in braces. The rate has a slash,
/// which the kernel refuses in such a name. So a name with a brace has no slash before the next brace.
fn is_meter(words: &[&str]) -> bool {
    let [name, "{", rest @ ..] = words else {
        return false;
    };
    let mut rate = rest.split(|word| word.contains(['{', '}']));
    is_name(name.as_bytes())
        && rate
            .next()
            .is_some_and(|rate| rate.iter().any(|w| w.contains('/')))
}

/// The reader of the JSON. It goes over the bytes once.
#[derive(Default)]
struct Json<'a> {
    bytes: &'a [u8],
    at: usize,
    chains: HashMap<Key<'a>, Chain>,
    sets: HashSet<Key<'a>>,
    /// The number of objects that the text has as blocks.
    blocks: usize,
    /// A rule has a chain with no name.
    has_unnamed_chain: bool,
    /// Something has a comment, a log prefix or a match or target of iptables.
    has_free_text: bool,
    /// The strings of the object that is read, with their keys.
    fields: Vec<(&'a [u8], &'a [u8])>,
    /// What the object has when it is a rule.
    rule: Rule,
}

impl<'a> Json<'a> {
    /// The chains and the sets. `None` when a name or a text is not ordinary, or when the output is
    /// not whole or has another form.
    fn read(bytes: &'a [u8]) -> Option<Self> {
        let mut json = Self {
            bytes,
            ..Self::default()
        };
        json.take(b'{')?;
        (json.string()? == b"nftables").then_some(())?;
        json.take(b':')?;
        json.list(b'[', b']', Self::object)?;
        json.take(b'}')?;
        json.next().is_none().then_some(json)
    }

    /// The next byte that is no blank.
    fn next(&mut self) -> Option<u8> {
        while self.bytes.get(self.at)?.is_ascii_whitespace() {
            self.at += 1;
        }
        self.bytes.get(self.at).copied()
    }

    fn take(&mut self, byte: u8) -> Option<()> {
        (self.next()? == byte).then(|| self.at += 1)
    }

    /// The text of a string, with its escapes.
    fn string(&mut self) -> Option<&'a [u8]> {
        self.take(b'"')?;
        let start = self.at;
        loop {
            match self.bytes.get(self.at)? {
                b'"' => break,
                b'\\' => self.at += 2,
                _ => self.at += 1,
            }
        }
        self.at += 1;
        self.bytes.get(start..self.at - 1)
    }

    /// The items between two brackets, with commas between them.
    fn list(
        &mut self,
        open: u8,
        close: u8,
        mut item: impl FnMut(&mut Self) -> Option<()>,
    ) -> Option<()> {
        self.take(open)?;
        if self.next()? == close {
            return self.take(close);
        }
        loop {
            item(self)?;
            if self.next()? == close {
                return self.take(close);
            }
            self.take(b',')?;
        }
    }

    /// A value, with the key that it stands behind. An item of an array has the key of the array.
    fn value(&mut self, key: &'a [u8], depth: usize) -> Option<()> {
        self.has_free_text |= matches!(key, b"comment" | b"prefix" | b"xt");
        if key == b"xt" {
            self.rule.iptables = true;
            return self.extension();
        }
        self.rule.counters += usize::from(key == b"counter");
        match self.next()? {
            b'{' if depth < MAX_DEPTH => {
                let statement = key == b"expr" && depth == 2;
                self.list(b'{', b'}', |json| {
                    let key = json.string()?;
                    json.take(b':')?;
                    json.rule.verdict |= statement
                        && !matches!(key, b"match" | b"limit" | b"counter" | b"log" | b"xt");
                    json.value(key, depth + 1)
                })
            }
            b'[' if depth < MAX_DEPTH => self.list(b'[', b']', |json| {
                if key == b"expr" && depth == 1 {
                    json.rule.statements = true;
                    json.rule.behind += usize::from(json.rule.counters > 0);
                }
                json.value(key, depth + 1)
            }),
            b'"' => {
                let text = self.string()?;
                if depth == 1 {
                    self.fields.push((key, text));
                }
                if key == b"expr" && text.ends_with(b"}") {
                    let text = std::str::from_utf8(text).ok()?;
                    let text = text.replace("\\n", "\n").replace("\\t", "\t");
                    self.rule.chain = Some(text.replace("\\\"", "\""));
                    self.has_unnamed_chain = true;
                }
                is_ordinary(key, text).then_some(())
            }
            // A number, `true`, `false` or `null`.
            _ => {
                let rest = &self.bytes[self.at..];
                let len = (rest.iter())
                    .take_while(|c| c.is_ascii_alphanumeric() || b"+-.".contains(c))
                    .count();
                self.at += len;
                (len > 0).then_some(())
            }
        }
    }

    /// The value of `xt`, a match or a target of iptables: its type and its name, or `null`.
    fn extension(&mut self) -> Option<()> {
        let (mut kind, mut name): (&[u8], &[u8]) = (b"", b"");
        if self.next()? == b'{' {
            self.list(b'{', b'}', |json| {
                let key = json.string()?;
                json.take(b':')?;
                let text = json.string()?;
                match key {
                    b"type" => kind = text,
                    b"name" => name = text,
                    _ => return None,
                }
                is_ordinary(key, text).then_some(())
            })?;
        } else {
            let null = self.bytes.get(self.at..self.at + 4) == Some(b"null");
            null.then(|| self.at += 4)?;
        }
        self.rule.verdict |= kind != b"match" && (kind != b"target" || name != b"LOG");
        Some(())
    }

    /// A field of the object that was read last.
    fn field(&self, key: &str) -> &'a str {
        (self.fields.iter())
            .find(|(k, _)| *k == key.as_bytes())
            .and_then(|(_, text)| std::str::from_utf8(text).ok())
            .unwrap_or("")
    }

    /// One object of the ruleset, such as `{"chain": {...}}`.
    fn object(&mut self) -> Option<()> {
        self.take(b'{')?;
        let kind = self.string()?;
        self.take(b':')?;
        self.fields.clear();
        self.rule = Rule::default();
        if kind == b"metainfo" {
            self.list(b'{', b'}', |json| {
                json.string()?;
                json.take(b':')?;
                match json.next()? {
                    b'"' => json.string().map(|_| ()),
                    _ => json.value(b"", MAX_DEPTH),
                }
            })?;
            return self.take(b'}');
        }
        self.value(kind, 0)?;
        self.take(b'}')?;
        self.blocks += usize::from(kind != b"rule");
        let field = |key| self.field(key);
        let named = (field("family"), field("table"), field("name"));
        match kind {
            b"chain" => {
                let filter = field("type") == "filter";
                let chain = Chain {
                    input: filter && field("hook") == "input",
                    drop: filter && field("policy") == "drop",
                    rules: Vec::new(),
                };
                self.chains.insert(named, chain).is_none().then_some(())
            }
            b"rule" => {
                let key = (named.0, named.1, field("chain"));
                let rule = std::mem::take(&mut self.rule);
                let statements = rule.statements;
                self.chains.get_mut(&key)?.rules.push(rule);
                statements.then_some(())
            }
            b"set" | b"map" => self.sets.insert(named).then_some(()),
            b"table" | b"counter" | b"quota" | b"limit" | b"flowtable" | b"secmark"
            | b"synproxy" | b"tunnel" | b"ct helper" | b"ct timeout" | b"ct expectation" => {
                Some(())
            }
            _ => None,
        }
    }
}
