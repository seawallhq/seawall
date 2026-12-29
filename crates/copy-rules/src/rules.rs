//! The form of `copy.toml` for one server, and its checks.

use std::collections::HashSet;
use std::fmt;
use std::net::IpAddr;

use protocol::release::Family;
use serde::Deserialize;
use toml::Spanned;

use crate::path::CleanPath;
use crate::system::{Archive, System, system};
use crate::{accounts, forms, places};

/// The most bytes of the rules.
const MAX_TEXT: usize = 256 << 10;

/// Why the rules are refused. It never holds a text of the rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleError {
    /// The line of `copy.toml`, when one line is wrong.
    pub line: Option<usize>,
    pub reason: &'static str,
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.line {
            Some(line) => write!(f, "line {line}: {}", self.reason),
            None => f.write_str(self.reason),
        }
    }
}

impl std::error::Error for RuleError {}

/// A key in a file.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Place {
    pub file: CleanPath,
    pub key: String,
}

/// An address, or a network without host bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Network {
    pub address: IpAddr,
    pub prefix: u8,
}

/// One line of the rules. Each kind gives its line for the card in `card.rs`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Rule {
    Folder(CleanPath),
    /// A folder below `/home`, which root has to open too.
    HomeFolder(CleanPath),
    File(CleanPath),
    /// A file below `/home`, which root has to open too.
    HomeFile(CleanPath),
    /// A kind of file, such as `.csv`, in one folder.
    Kind {
        folder: CleanPath,
        kind: String,
    },
    Own(Network),
    KeepName(String),
    Keep(Place),
    SecretAt(Place),
    NotSecret {
        file: CleanPath,
        /// `None` for a text that has no key.
        key: Option<String>,
        value: String,
    },
    Pair(Place, Place),
    Archive(Archive),
}

/// A rule with its line in `copy.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub number: usize,
    pub rule: Rule,
}

/// The checked rules of one server. They are enough for the card. [`Rules::for_server`] gives the
/// rules that can read a server.
#[derive(Clone)]
pub struct Rules {
    server: String,
    lines: Vec<Line>,
    system: &'static dyn System,
}

impl fmt::Debug for Rules {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rules")
            .field("server", &self.server)
            .field("lines", &self.lines)
            .finish_non_exhaustive()
    }
}

/// The rules with the folders below `/home` that root on the server has opened. Only they classify.
#[derive(Debug, Clone)]
pub struct ServerRules {
    lines: Vec<Line>,
    pub(crate) system: SystemOf,
    pub(crate) folders: Vec<CleanPath>,
    pub(crate) files: HashSet<CleanPath>,
    kinds: Vec<(CleanPath, String)>,
    /// The files that a line names as having a place for a secret.
    pub(crate) secret_files: HashSet<CleanPath>,
}

/// The system of the rules, which has nothing to print.
#[derive(Clone, Copy)]
pub(crate) struct SystemOf(pub &'static dyn System);

impl fmt::Debug for SystemOf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("System")
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRules {
    server: Vec<Spanned<RawServer>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawServer {
    name: Spanned<String>,
    #[serde(default)]
    folders: Vec<Spanned<String>>,
    #[serde(default)]
    files: Vec<Spanned<String>>,
    #[serde(default)]
    also: Vec<RawAlso>,
    #[serde(default)]
    own: Vec<Spanned<String>>,
    #[serde(default)]
    keep_name: Vec<Spanned<String>>,
    #[serde(default)]
    keep: Vec<RawPlace>,
    #[serde(default)]
    secret_at: Vec<RawPlace>,
    #[serde(default)]
    not_secret: Vec<RawNotSecret>,
    #[serde(default)]
    pair: Vec<[RawPlace; 2]>,
    #[serde(default)]
    archive: Vec<Spanned<toml::Table>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAlso {
    folder: Spanned<String>,
    kinds: Vec<Spanned<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPlace {
    file: Spanned<String>,
    key: Spanned<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNotSecret {
    file: Spanned<String>,
    key: Option<Spanned<String>>,
    value: Option<Spanned<String>>,
}

/// Checks the texts of the rules, and turns a place in `copy.toml` into the number of its line.
struct Reader {
    /// The place of each line feed.
    ends: Vec<usize>,
}

impl Reader {
    fn line(&self, at: usize) -> usize {
        1 + self.ends.partition_point(|&end| end < at)
    }

    fn error<T>(&self, of: &Spanned<T>, reason: &'static str) -> RuleError {
        RuleError {
            line: Some(self.line(of.span().start)),
            reason,
        }
    }

    /// A text that a person can read on the card as it is.
    fn text(&self, raw: &Spanned<String>) -> Result<String, RuleError> {
        let text = raw.get_ref();
        if text.is_empty() {
            return Err(self.error(raw, "a text is empty"));
        }
        if text.chars().any(unreadable) {
            return Err(self.error(raw, "a text holds a character that a person cannot see"));
        }
        Ok(text.clone())
    }

    fn path(&self, raw: &Spanned<String>) -> Result<CleanPath, RuleError> {
        CleanPath::parse(&self.text(raw)?).ok_or_else(|| {
            let reason = "a path starts with / and has no ., no .. and no empty part";
            self.error(raw, reason)
        })
    }

    fn folder(&self, raw: &Spanned<String>) -> Result<CleanPath, RuleError> {
        let folder = self.path(raw)?;
        match places::folder_refusal(&folder) {
            Some(reason) => Err(self.error(raw, reason)),
            None => Ok(folder),
        }
    }

    fn file(&self, raw: &Spanned<String>) -> Result<CleanPath, RuleError> {
        let file = self.path(raw)?;
        match places::file_refusal(&file) {
            Some(reason) => Err(self.error(raw, reason)),
            None => Ok(file),
        }
    }

    fn place(&self, raw: &RawPlace) -> Result<Place, RuleError> {
        let RawPlace { file, key } = raw;
        Ok(Place {
            file: self.file(file)?,
            key: self.text(key)?,
        })
    }
}

/// Whether a person who reads the card cannot see this character, or takes it for another one: a
/// control character, a character that changes the direction or has no width, or a blank that is
/// no normal space.
fn unreadable(c: char) -> bool {
    c.is_control()
        || (c.is_whitespace() && c != ' ')
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
}

/// A server name in the form of a target name of the scope file.
fn valid_server(name: &str) -> bool {
    let word = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    name.len() <= 63
        && name.bytes().next().is_some_and(word)
        && name.bytes().all(|b| word(b) || matches!(b, b'.' | b'-'))
}

fn parse_network(text: &str) -> Option<Network> {
    let (address, prefix) = match text.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (text, None),
    };
    let parsed: IpAddr = address.parse().ok()?;
    let (bits, value) = match parsed {
        IpAddr::V4(v4) => (32, u128::from(u32::from(v4)) << 96),
        IpAddr::V6(v6) => (128, u128::from(v6)),
    };
    let number = match prefix {
        Some(prefix) => prefix.parse::<u8>().ok()?,
        None => bits,
    };
    let canonical = parsed.to_string() == address
        && prefix.is_none_or(|prefix| prefix == number.to_string())
        && (1..=bits).contains(&number)
        && value.checked_shl(u32::from(number)).unwrap_or(0) == 0;
    canonical.then_some(Network {
        address: parsed,
        prefix: number,
    })
}

impl Rules {
    /// Reads `copy.toml` of a server of this family.
    pub fn parse(text: &str, family: Family) -> Result<Rules, RuleError> {
        let whole = |reason| RuleError { line: None, reason };
        let system = system(family).map_err(whole)?;
        if text.len() > MAX_TEXT {
            return Err(whole("the rules are larger than 256 KiB"));
        }
        let reader = Reader {
            ends: text.match_indices('\n').map(|(at, _)| at).collect(),
        };
        // The text of a toml error quotes the rules, so only its place is used.
        let raw: RawRules = toml::from_str(text).map_err(|error| RuleError {
            line: error.span().map(|span| reader.line(span.start)),
            reason: "no TOML, an unknown or missing key, or a value of another type",
        })?;
        let RawRules { mut server } = raw;
        if let Some(second) = server.get(1) {
            return Err(reader.error(second, "the rules hold more than one server"));
        }
        let Some(server) = server.pop() else {
            return Err(whole("the rules hold no server"));
        };
        let RawServer {
            name,
            folders,
            files,
            also,
            own,
            keep_name,
            keep,
            secret_at,
            not_secret,
            pair,
            archive,
        } = server.into_inner();
        if !valid_server(name.get_ref()) {
            return Err(reader.error(&name, "this is no server name"));
        }
        let mut lines = Lines::new(&reader);
        let mut opened = Vec::new();
        for raw in &folders {
            let folder = reader.folder(raw)?;
            opened.push(folder.clone());
            let home = folder.within(places::HOME);
            let rule = if home { Rule::HomeFolder } else { Rule::Folder };
            lines.add(raw, rule(folder))?;
        }
        for raw in &files {
            let file = reader.file(raw)?;
            let home = file.within(places::HOME);
            let rule = if home { Rule::HomeFile } else { Rule::File };
            lines.add(raw, rule(file))?;
        }
        for RawAlso { folder: raw, kinds } in &also {
            let folder = reader.folder(raw)?;
            if !opened.iter().any(|open| folder.within(open.as_str())) {
                return Err(reader.error(raw, "no line folders opens this folder"));
            }
            if kinds.is_empty() {
                return Err(reader.error(raw, "also names no kind"));
            }
            for raw in kinds {
                let kind = reader.text(raw)?;
                if let Some(reason) = places::kind_refusal(&kind) {
                    return Err(reader.error(raw, reason));
                }
                let folder = folder.clone();
                lines.add(raw, Rule::Kind { folder, kind })?;
            }
        }
        for raw in &own {
            let network = parse_network(&reader.text(raw)?).ok_or_else(|| {
                let reason = "own holds an address, or a network without host bits and not /0";
                reader.error(raw, reason)
            })?;
            lines.add(raw, Rule::Own(network))?;
        }
        for raw in &keep_name {
            let name = reader.text(raw)?;
            if !accounts::valid(&name) {
                return Err(reader.error(raw, "this is no account name"));
            }
            lines.add(raw, Rule::KeepName(name))?;
        }
        // The places whose value the card shows as readable.
        let mut readable = HashSet::new();
        for raw in &keep {
            let place = reader.place(raw)?;
            lines.add_place(&raw.file, &place)?;
            readable.insert(place.clone());
            lines.add(&raw.file, Rule::Keep(place))?;
        }
        for raw in &secret_at {
            let place = reader.place(raw)?;
            lines.add_place(&raw.file, &place)?;
            lines.add(&raw.file, Rule::SecretAt(place))?;
        }
        for raw in &not_secret {
            let RawNotSecret {
                file: at,
                key,
                value,
            } = raw;
            let file = reader.file(at)?;
            let key = key.as_ref().map(|key| reader.text(key)).transpose()?;
            let Some(value) = value else {
                return Err(reader.error(at, "not_secret needs the value"));
            };
            let empty = value.get_ref().is_empty();
            if empty && key.is_none() {
                return Err(reader.error(value, "not_secret needs a key or a value"));
            }
            let text = value.get_ref();
            if forms::file_has_private_key(text.as_bytes()) || forms::has_password_hash(text) {
                return Err(reader.error(value, "a private key or a password hash is a secret"));
            }
            let value = if empty {
                String::new()
            } else {
                reader.text(value)?
            };
            // A text without keys can hold more than one value.
            if let Some(key) = key.clone() {
                let file = file.clone();
                let place = Place { file, key };
                lines.add_place(at, &place)?;
                readable.insert(place);
            }
            lines.add(at, Rule::NotSecret { file, key, value })?;
        }
        for [first, second] in &pair {
            let mut places = [reader.place(first)?, reader.place(second)?];
            places.sort();
            let [one, other] = places;
            if one == other {
                return Err(reader.error(&second.file, "a pair needs two places"));
            }
            if readable.contains(&one) || readable.contains(&other) {
                let reason = "a pair names a place that stays readable by keep or not_secret";
                return Err(reader.error(&first.file, reason));
            }
            lines.add(&first.file, Rule::Pair(one, other))?;
        }
        for raw in archive {
            let checked = system.archive(raw.get_ref().clone());
            let archive = checked.map_err(|reason| reader.error(&raw, reason))?;
            lines.add(&raw, Rule::Archive(archive))?;
        }
        let mut lines = lines.lines;
        lines.sort_by_key(|line| line.number);
        Ok(Rules {
            server: name.into_inner(),
            lines,
            system,
        })
    }

    pub fn server(&self) -> &str {
        &self.server
    }

    /// Every rule, in the order of its line.
    pub fn lines(&self) -> &[Line] {
        &self.lines
    }

    /// Whether an account keeps its name in a copy: a list inside Seawall or a `keep_name` holds it.
    pub fn keeps_name(&self, name: &str) -> bool {
        accounts::is_known(name)
            || self
                .lines
                .iter()
                .any(|line| matches!(&line.rule, Rule::KeepName(kept) if kept == name))
    }

    /// The rules for a server on which root has opened these folders below `/home`. A line that
    /// names another place below `/home` is refused.
    pub fn for_server<T: AsRef<str>>(&self, shown_homes: &[T]) -> Result<ServerRules, RuleError> {
        let mut shown = Vec::new();
        for home in shown_homes {
            let home = CleanPath::parse(home.as_ref()).filter(|home| home.below(places::HOME));
            shown.push(home.ok_or(RuleError {
                line: None,
                reason: "a folder that root opens lies below /home",
            })?);
        }
        let mut rules = ServerRules {
            lines: self.lines.clone(),
            system: SystemOf(self.system),
            folders: Vec::new(),
            files: HashSet::new(),
            kinds: Vec::new(),
            secret_files: HashSet::new(),
        };
        for line in &self.lines {
            for named in line.rule.named() {
                let open = |home: &CleanPath| named.path.within(home.as_str());
                if named.path.within(places::HOME) && !shown.iter().any(open) {
                    return Err(RuleError {
                        line: Some(line.number),
                        reason: "root on the server has not opened this place below /home",
                    });
                }
            }
            match &line.rule {
                Rule::Folder(folder) | Rule::HomeFolder(folder) => {
                    rules.folders.push(folder.clone());
                }
                Rule::File(file) | Rule::HomeFile(file) => {
                    rules.files.insert(file.clone());
                }
                Rule::Kind { folder, kind } => rules.kinds.push((folder.clone(), kind.clone())),
                Rule::SecretAt(Place { file, key: _ })
                | Rule::NotSecret {
                    file,
                    key: _,
                    value: _,
                } => {
                    rules.secret_files.insert(file.clone());
                }
                Rule::Pair(one, other) => {
                    let files = [one, other].map(|place| place.file.clone());
                    rules.secret_files.extend(files);
                }
                Rule::Own(_) | Rule::KeepName(_) | Rule::Keep(_) | Rule::Archive(_) => {}
            }
        }
        Ok(rules)
    }
}

impl ServerRules {
    pub fn lines(&self) -> &[Line] {
        &self.lines
    }

    /// Whether a line `also` names the kind of this file in a folder above it.
    pub(crate) fn also(&self, path: &CleanPath) -> bool {
        self.kinds
            .iter()
            .any(|(folder, kind)| path.below(folder.as_str()) && places::has_kind(path, kind))
    }
}

/// A place in the tree that a rule names.
pub(crate) struct Named<'a> {
    pub path: &'a CleanPath,
    pub folder: bool,
}

impl Rule {
    /// The places in the tree that the rule names.
    pub(crate) fn named(&self) -> Vec<Named<'_>> {
        let place = |path, folder| Named { path, folder };
        match self {
            Rule::Folder(path) | Rule::HomeFolder(path) => vec![place(path, true)],
            Rule::Kind { folder, kind: _ } => vec![place(folder, true)],
            Rule::File(path) | Rule::HomeFile(path) => vec![place(path, false)],
            Rule::Keep(at) | Rule::SecretAt(at) => vec![place(&at.file, false)],
            Rule::NotSecret {
                file,
                key: _,
                value: _,
            } => vec![place(file, false)],
            Rule::Pair(one, other) => [one, other].map(|at| place(&at.file, false)).into(),
            Rule::Own(_) | Rule::KeepName(_) | Rule::Archive(_) => Vec::new(),
        }
    }
}

/// The lines so far, with what must not come twice.
struct Lines<'a> {
    reader: &'a Reader,
    lines: Vec<Line>,
    seen: HashSet<Rule>,
    /// The places of `keep`, `secret_at` and `not_secret`.
    places: HashSet<Place>,
}

impl<'a> Lines<'a> {
    fn new(reader: &'a Reader) -> Self {
        Lines {
            reader,
            lines: Vec::new(),
            seen: HashSet::new(),
            places: HashSet::new(),
        }
    }

    fn add<T>(&mut self, at: &Spanned<T>, rule: Rule) -> Result<(), RuleError> {
        if !self.seen.insert(rule.clone()) {
            return Err(self.reader.error(at, "a rule stands twice"));
        }
        let number = self.reader.line(at.span().start);
        self.lines.push(Line { number, rule });
        Ok(())
    }

    fn add_place(&mut self, at: &Spanned<String>, place: &Place) -> Result<(), RuleError> {
        if !self.places.insert(place.clone()) {
            let reason = "one place stands twice in keep, secret_at and not_secret";
            return Err(self.reader.error(at, reason));
        }
        Ok(())
    }
}
