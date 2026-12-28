//! Reads a folder with the files of a server, and gives each path one class.

use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use md5::{Digest, Md5};
use nix::fcntl::OFlag;

use crate::class::{Class, Reason, Word};
use crate::forms;
use crate::path::{CleanPath, MERGED};
use crate::places::{self, FileKind};
use crate::rules::{Named, Rule, ServerRules};
use crate::system::Packages;

/// The most bytes of a file that can leave.
const MAX_FILE: u64 = 32 << 20;
/// The most bytes of a file of the package lists.
const MAX_LIST: u64 = 256 << 20;
/// The most paths of a tree.
const MAX_ENTRIES: usize = 5_000_000;
/// The most links on the way to one path, as in the kernel.
const MAX_LINKS: usize = 40;

/// Why a tree has no classes. The place is a path of the server or a line of the rules. A program
/// that reads a server treats every one as a stop and does not pass it on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeError {
    place: String,
    reason: &'static str,
}

impl TreeError {
    pub(crate) fn new(place: &str, reason: &'static str) -> TreeError {
        TreeError {
            // A name can hold a line feed or a control character of a terminal.
            place: place.escape_debug().to_string(),
            reason,
        }
    }

    fn at(path: &Path, reason: &'static str) -> TreeError {
        TreeError::new(&path.to_string_lossy(), reason)
    }

    fn rule(line: usize, reason: &'static str) -> TreeError {
        TreeError::new(&format!("line {line} of the rules"), reason)
    }
}

impl fmt::Display for TreeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.place, self.reason)
    }
}

impl std::error::Error for TreeError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Folder,
    File,
    Link,
    /// A socket, a pipe or a device.
    Special,
}

/// One path of the tree with its class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    path: PathBuf,
    class: Class,
    reason: Reason,
    word: Option<Word>,
    target: Option<Class>,
    pub(crate) kind: Kind,
    /// The folder where a look counts the path when it stays.
    pub(crate) counted_at: String,
}

impl Entry {
    /// The path on the server, such as `/etc/hosts`.
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn class(&self) -> Class {
        self.class
    }

    pub fn reason(&self) -> Reason {
        self.reason
    }

    /// The word for a file of a package in class A, B or D.
    pub fn word(&self) -> Option<Word> {
        self.word
    }

    /// For a link, the class of its target, and nothing else about the target.
    pub fn target(&self) -> Option<Class> {
        self.target
    }
}

/// What is wrong with a place that a rule names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Problem {
    Missing,
    /// The place is a link, or lies below one, and nothing follows it. The class is the one of the
    /// link's target.
    IsLink(Class),
    /// A folder where the rule names a file, or the other way round.
    OtherKind,
    /// The place is there, and nothing of it leaves. A file that stays because it holds a private key
    /// or a list of password hashes gets no report, because a look does not name it.
    Stays,
}

/// A place of the rules that does not do what its line says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    /// The line in `copy.toml`.
    pub line: usize,
    pub problem: Problem,
}

/// Every path of a tree, in the order of the paths, each with one class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing {
    entries: Vec<Entry>,
    reports: Vec<Report>,
}

impl Listing {
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The places of the rules that are missing, stay, are links or are of another kind, by line. No
    /// report says whether a key or a value stands in a file, because the word of a rule can be a
    /// guess at a secret.
    pub fn reports(&self) -> &[Report] {
        &self.reports
    }
}

/// Opens files below a folder and follows no link in it.
pub(crate) struct Files {
    root: PathBuf,
}

impl Files {
    fn place(&self, path: &Path) -> PathBuf {
        self.root.join(path.strip_prefix("/").unwrap_or(path))
    }

    /// Checks that no folder above the path is a link.
    fn check_above(&self, path: &Path) -> Result<(), TreeError> {
        for above in path.ancestors().skip(1).filter(|a| a.parent().is_some()) {
            let folder = fs::symlink_metadata(self.place(above)).is_ok_and(|m| m.is_dir());
            if !folder {
                return Err(TreeError::at(above, "this is no folder that can be read"));
            }
        }
        Ok(())
    }

    /// Opens a regular file. A pipe that took its place does not hold the program.
    fn open(&self, path: &Path) -> Result<(File, u64), TreeError> {
        self.check_above(path)?;
        let flags = OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK;
        let opened = OpenOptions::new()
            .read(true)
            .custom_flags(flags.bits())
            .open(self.place(path))
            .and_then(|file| file.metadata().map(|metadata| (file, metadata)));
        match opened {
            Ok((file, metadata)) if metadata.is_file() => Ok((file, metadata.len())),
            _ => Err(TreeError::at(path, "this is no file that can be read")),
        }
    }

    /// The bytes of a file, or `None` when it is larger than the limit.
    fn read_up_to(&self, path: &Path, limit: u64) -> Result<Option<Vec<u8>>, TreeError> {
        let (file, length) = self.open(path)?;
        if length > limit {
            return Ok(None);
        }
        let mut bytes = Vec::new();
        file.take(limit + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| TreeError::at(path, "this is no file that can be read"))?;
        Ok((bytes.len() as u64 <= limit).then_some(bytes))
    }

    /// The bytes of a file of the package lists.
    pub(crate) fn read(&self, path: &str) -> Result<Vec<u8>, TreeError> {
        self.read_up_to(Path::new(path), MAX_LIST)?
            .ok_or_else(|| TreeError::new(path, "this file is too large"))
    }

    fn md5(&self, path: &Path) -> Result<[u8; 16], TreeError> {
        let (mut file, _) = self.open(path)?;
        let mut hash = Md5::new();
        let mut part = vec![0; 64 << 10];
        loop {
            let length = file
                .read(&mut part)
                .map_err(|_| TreeError::at(path, "this is no file that can be read"))?;
            if length == 0 {
                return Ok(hash.finalize().into());
            }
            hash.update(&part[..length]);
        }
    }

    /// The names in a folder.
    pub(crate) fn names(&self, path: &str) -> Result<Vec<OsString>, TreeError> {
        let path = Path::new(path);
        self.check_above(path)?;
        let place = self.place(path);
        fs::symlink_metadata(&place)
            .and_then(|metadata| match metadata.is_dir() {
                true => fs::read_dir(&place),
                false => Err(io::ErrorKind::NotADirectory.into()),
            })
            .and_then(|names| names.map(|name| Ok(name?.file_name())).collect())
            .map_err(|_| TreeError::at(path, "this is no folder that can be read"))
    }
}

/// A path of the tree as the walk found it.
struct Node {
    path: PathBuf,
    /// `None` when the name breaks the rules of a path.
    clean: Option<CleanPath>,
    kind: Kind,
    /// The device and the number of a file with a second name.
    shared: Option<(u64, u64)>,
    /// The text of a link.
    link: Option<PathBuf>,
}

/// Every path of the tree, in the order of the paths. The walk enters no place that is never
/// copied.
fn walk(files: &Files) -> Result<Vec<Node>, TreeError> {
    let mut nodes: Vec<Node> = Vec::new();
    let mut open = vec![PathBuf::from("/")];
    while let Some(path) = open.pop() {
        let bad = |_| TreeError::at(&path, "this path cannot be read");
        let place = files.place(&path);
        let metadata = fs::symlink_metadata(&place).map_err(bad)?;
        let clean = CleanPath::of(&path);
        let kind = match metadata.file_type() {
            kind if kind.is_dir() => Kind::Folder,
            kind if kind.is_file() => Kind::File,
            kind if kind.is_symlink() => Kind::Link,
            _ => Kind::Special,
        };
        let link = match kind {
            Kind::Link => Some(fs::read_link(&place).map_err(bad)?),
            _ => None,
        };
        if kind == Kind::Folder && !clean.as_ref().is_some_and(places::never) {
            for name in fs::read_dir(&place).map_err(bad)? {
                open.push(path.join(name.map_err(bad)?.file_name()));
            }
        }
        let shared = kind == Kind::File && metadata.nlink() > 1;
        if nodes.len() == MAX_ENTRIES || open.len() > MAX_ENTRIES {
            return Err(TreeError::new("/", "the tree has more than 5000000 paths"));
        }
        nodes.push(Node {
            clean,
            kind,
            shared: shared.then(|| (metadata.dev(), metadata.ino())),
            link,
            path,
        });
    }
    nodes.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(nodes)
}

fn find(nodes: &[Node], path: impl AsRef<Path>) -> Option<(usize, &Node)> {
    let path = path.as_ref();
    let at = nodes
        .binary_search_by(|node| node.path.as_path().cmp(path))
        .ok()?;
    Some((at, &nodes[at]))
}

/// Where a link leads, as text.
fn target_of(node: &Node) -> Option<CleanPath> {
    let link = node.link.as_ref()?.to_str()?;
    // The clean path of a link such as `/lib` lies below `/usr`, and its text counts from `/`.
    if node.path.parent() == Some(Path::new("/")) {
        return CleanPath::parse("/")?.target(link);
    }
    node.clean.as_ref()?.target(link)
}

/// Where a path leads when each link on the way is followed, as the kernel does it: the path after
/// each link, and the real path last. Empty when no link lies on the way.
fn follow(nodes: &[Node], path: &Path) -> Vec<CleanPath> {
    let mut found = Vec::new();
    let mut links = 0;
    let mut done = PathBuf::from("/");
    let mut rest = path.to_path_buf();
    loop {
        let mut parts = rest.components();
        let Some(part) = parts.next() else {
            break;
        };
        let mut after = parts.as_path().to_path_buf();
        match part {
            Component::RootDir => done = PathBuf::from("/"),
            Component::ParentDir => {
                done.pop();
            }
            Component::Normal(name) if done.parent().is_none() && is_merged(name) => {
                after = Path::new("usr").join(name).join(after);
            }
            Component::Normal(name) => {
                done.push(name);
                let link = find(nodes, &done).and_then(|(_, node)| node.link.as_ref());
                if let Some(link) = link {
                    links += 1;
                    if links > MAX_LINKS {
                        return found;
                    }
                    after = link.join(after);
                    let step = CleanPath::of(&done).zip(after.to_str());
                    found.extend(step.and_then(|(at, text)| at.target(text)));
                    done.pop();
                }
            }
            Component::CurDir | Component::Prefix(_) => {}
        }
        rest = after;
    }
    if links > 0 {
        found.extend(CleanPath::of(&done));
    }
    found
}

fn is_merged(name: &OsStr) -> bool {
    name.to_str().is_some_and(|name| MERGED.contains(&name))
}

/// Checks that each merged folder is missing or a link to its folder below `/usr`.
fn check_merged(nodes: &[Node]) -> Result<(), TreeError> {
    for node in nodes {
        let Some(name) = node.path.strip_prefix("/").ok().and_then(Path::to_str) else {
            continue;
        };
        let merged = node.link.as_ref().and_then(|link| link.to_str());
        let expected = format!("usr/{name}");
        if MERGED.contains(&name)
            && merged.map(|link| link.trim_matches('/')) != Some(expected.as_str())
        {
            return Err(TreeError::at(
                &node.path,
                "this folder is no link to the one below /usr",
            ));
        }
    }
    Ok(())
}

/// Decides the class of a path from the path, the rules and the package lists.
struct Places<'a> {
    rules: &'a ServerRules,
    packages: &'a Packages,
    /// The folders that hold a file that only a raw database folder holds.
    databases: HashSet<CleanPath>,
    /// Where a link moved a place with a guard, and the names of that place. So no rule opens such a
    /// place through its second name.
    moved: HashMap<CleanPath, HashSet<CleanPath>>,
}

impl<'a> Places<'a> {
    fn new(rules: &'a ServerRules, packages: &'a Packages, nodes: &[Node]) -> Places<'a> {
        let mark = |node: &&Node| {
            places::DATABASE_MARKS
                .iter()
                .any(|m| node.path.ends_with(m))
        };
        let databases = nodes
            .iter()
            .filter(mark)
            .filter_map(|node| node.clean.as_ref()?.parent())
            .collect();
        let mut places = Places {
            rules,
            packages,
            databases,
            moved: HashMap::new(),
        };
        for place in places::guarded() {
            for at in follow(nodes, place.as_ref()) {
                places.moved.entry(at).or_default().insert(place.clone());
            }
        }
        // A link in a place with a guard moves a part of it. Each new place can hold more links.
        let links: Vec<&Node> = nodes.iter().filter(|node| node.link.is_some()).collect();
        let mut open = links.clone();
        while let Some(link) = open.pop() {
            let guards = places.guards(link);
            if guards.is_empty() {
                continue;
            }
            for at in follow(nodes, &link.path) {
                let names = places.moved.entry(at.clone()).or_default();
                let before = names.len();
                names.extend(guards.iter().cloned());
                if names.len() > before {
                    let first = links.partition_point(|l| l.path.as_path() < at.as_ref());
                    let below = links[first..].iter();
                    open.extend(below.take_while(|l| l.path.starts_with(&at)));
                }
            }
        }
        places
    }

    /// The names that stand for the guards of a link.
    fn guards(&self, link: &Node) -> Vec<CleanPath> {
        // A name that breaks the rules of a path counts as a name in the clean folder above it.
        let clean = link.clean.clone().or_else(|| {
            let above = link.path.ancestors().find_map(CleanPath::of)?;
            CleanPath::parse(&format!("{}/-", above.as_str().trim_end_matches('/')))
        });
        let Some(path) = clean else {
            return Vec::new();
        };
        let names = self.names(&path);
        let mut guards: Vec<&str> = names.iter().flat_map(places::guards).collect();
        if self.marked(&names) {
            guards.push(places::ANY_DATABASE);
        }
        if !self.packages.contains_key(&path) {
            guards.extend(places::name_guards(&path));
        }
        guards.into_iter().filter_map(CleanPath::parse).collect()
    }

    /// The path, and its other names through a link.
    fn names(&self, path: &CleanPath) -> Vec<CleanPath> {
        let mut names = vec![path.clone()];
        for above in path.upwards() {
            let moved = self.moved.get(&above).into_iter().flatten();
            names.extend(moved.filter_map(|from| path.moved(&above, from)));
        }
        names
    }

    /// Whether one of the names lies in a folder with a mark of a database.
    fn marked(&self, names: &[CleanPath]) -> bool {
        let mut above = names.iter().flat_map(CleanPath::upwards);
        above.any(|folder| self.databases.contains(&folder))
    }

    fn in_named_folder(&self, path: &CleanPath, kind: Kind) -> bool {
        self.rules.folders.iter().any(|folder| match kind {
            Kind::File => path.below(folder.as_str()),
            _ => path.within(folder.as_str()),
        })
    }

    /// The first answer that fits, in the order of docs/designs/copies.md, "What is copied".
    fn class(&self, path: &CleanPath, kind: Kind) -> (Class, Reason) {
        let names = self.names(path);
        let any = |test: fn(&CleanPath) -> bool| names.iter().any(test);
        let package = self.packages.contains_key(path);
        let named = self.in_named_folder(path, kind);
        if kind == Kind::Special {
            return (Class::F, Reason::SpecialFile);
        }
        if any(places::never) || (kind == Kind::File && !package && places::core_dump(path)) {
            return (Class::F, Reason::NeverCopied);
        }
        if any(places::secret_place) {
            return (Class::C, Reason::SecretPlace);
        }
        let database = any(places::database) || self.marked(&names);
        // The name of a folder says nothing, and neither does the one of a link in a named folder.
        let by_name = kind == Kind::File || (kind == Kind::Link && !named);
        if kind == Kind::File && names[1..].iter().any(places::secret_name) {
            return (Class::C, Reason::SecretName);
        }
        if by_name && places::secret_name(path) {
            if named || !package {
                return (Class::C, Reason::SecretName);
            }
            if !database {
                return (Class::A, Reason::Package);
            }
        }
        if database {
            return (Class::E, Reason::Database);
        }
        if names[1..].iter().any(|name| name.within(places::HOME)) && !path.within(places::HOME) {
            return (Class::E, Reason::DataPlace);
        }
        if kind != Kind::Folder && self.rules.files.contains(path) {
            let settings = match kind {
                Kind::File => places::is_settings(path),
                _ => places::settings_place(path),
            };
            let class = if settings { Class::B } else { Class::D };
            return (class, Reason::NamedFile);
        }
        let mut folders = self.rules.folders.iter();
        if folders.any(|folder| places::framework_folder(path, folder).is_some()) {
            return (Class::E, Reason::FrameworkData);
        }
        if places::settings_place(path) {
            return (Class::B, Reason::Settings);
        }
        if named {
            if kind != Kind::File {
                return (Class::D, Reason::NamedFolder);
            }
            return match places::file_kind(path) {
                FileKind::Code | FileKind::Settings => (Class::D, Reason::NamedFolder),
                _ if self.rules.also(path) => (Class::D, Reason::NamedKind),
                FileKind::Data => (Class::E, Reason::DataKind),
                FileKind::Compiled => (Class::F, Reason::Compiled),
                FileKind::Unit | FileKind::Unknown => (Class::F, Reason::OtherKind),
            };
        }
        if package {
            (Class::A, Reason::Package)
        } else if places::data_place(path) {
            (Class::E, Reason::DataPlace)
        } else {
            (Class::F, Reason::Unknown)
        }
    }

    /// The folder where a look counts the path when it stays: the top of a data place, of a database
    /// or of the uploads of a program, or else the folder of the path.
    fn counted_at(&self, node: &Node) -> CleanPath {
        // A folder whose name breaks the rules shows the clean folder above it.
        let above = node.path.ancestors().skip(1).find_map(CleanPath::of);
        let above = above.or_else(|| node.clean.clone());
        let Some(folder) = above else {
            unreachable!("the root is a clean path");
        };
        let mut tops: Vec<CleanPath> = folder
            .upwards()
            .filter(|above| self.databases.contains(above))
            .collect();
        tops.extend(places::counted_at(&folder));
        tops.extend(
            CleanPath::parse("/").and_then(|root| places::framework_folder(&folder, &root)),
        );
        for above in folder.upwards() {
            for from in self.moved.get(&above).into_iter().flatten() {
                let top = folder
                    .moved(&above, from)
                    .and_then(|name| places::counted_at(&name));
                // The home of one person counts at the folder above it, which does not name them.
                tops.extend(top.and_then(|top| top.moved(from, &above).or_else(|| above.parent())));
            }
        }
        tops.into_iter()
            .min_by_key(|top| top.as_str().len())
            .unwrap_or(folder)
    }
}

/// How often the key stands in the bytes as a whole word, in upper or lower case.
fn count_key(bytes: &[u8], key: &str) -> usize {
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let key = key.as_bytes();
    let starts = key.first().copied().is_some_and(word);
    let ends = key.last().copied().is_some_and(word);
    count(bytes, |at| {
        let after = at + key.len();
        bytes
            .get(at..after)
            .is_some_and(|text| text.eq_ignore_ascii_case(key))
            && !(starts && at > 0 && word(bytes[at - 1]))
            && !(ends && bytes.get(after).copied().is_some_and(word))
    })
}

/// How often the value stands in the bytes, also where two of them overlap.
fn count_value(bytes: &[u8], value: &str) -> usize {
    count(bytes, |at| bytes[at..].starts_with(value.as_bytes()))
}

fn count(bytes: &[u8], found: impl Fn(usize) -> bool) -> usize {
    (0..bytes.len()).filter(|&at| found(at)).count()
}

impl ServerRules {
    /// Reads a folder with the files of a server, such as `/` or an unpacked backup. The folder
    /// must not change in the meantime.
    pub fn read(&self, root: &Path) -> Result<Listing, TreeError> {
        let files = Files {
            root: root.to_path_buf(),
        };
        let system = self.system.0;
        let state = system.state(&files)?;
        let nodes = walk(&files)?;
        check_merged(&nodes)?;
        let packages = system.packages(&state, &files)?;
        let places = Places::new(self, &packages, &nodes);

        let by_place: Vec<(Class, Reason)> = nodes
            .iter()
            .map(|node| match &node.clean {
                Some(path) => places.class(path, node.kind),
                None => (Class::F, Reason::BadName),
            })
            .collect();
        let shared = |wanted: fn(Class, Reason) -> bool| -> HashSet<(u64, u64)> {
            let all = nodes.iter().zip(&by_place);
            all.filter(|(_, (class, reason))| wanted(*class, *reason))
                .filter_map(|(node, _)| node.shared)
                .collect()
        };
        let guarded = Guarded {
            secrets: shared(|class, _| class == Class::C),
            databases: shared(|_, reason| reason == Reason::Database),
        };

        let mut entries = Vec::with_capacity(nodes.len());
        for (node, answer) in nodes.iter().zip(by_place) {
            let (class, reason, word) = match &node.clean {
                Some(path) => self.judge(&files, &packages, &guarded, node, path, answer)?,
                None => (answer.0, answer.1, None),
            };
            entries.push(Entry {
                path: node.path.clone(),
                class,
                reason,
                word,
                target: None,
                kind: node.kind,
                counted_at: places.counted_at(node).as_str().to_string(),
            });
        }
        let targets: Vec<Option<Class>> = nodes
            .iter()
            .map(|node| {
                node.link.as_ref()?;
                let Some(target) = target_of(node) else {
                    return Some(Class::F);
                };
                Some(match find(&nodes, &target) {
                    Some((at, _)) => entries[at].class,
                    None => places.class(&target, Kind::File).0,
                })
            })
            .collect();
        for (entry, target) in entries.iter_mut().zip(targets) {
            entry.target = target;
        }
        let reports = self.check_rules(&files, &nodes, &entries)?;
        if system.state(&files)? != state {
            return Err(TreeError::new(
                "/",
                "the packages changed during the read, try again later",
            ));
        }
        Ok(Listing { entries, reports })
    }

    /// The class and the word of a path after a look into the file. The content only takes away: it
    /// never lets a file out that its place holds back.
    fn judge(
        &self,
        files: &Files,
        packages: &Packages,
        guarded: &Guarded,
        node: &Node,
        path: &CleanPath,
        (class, reason): (Class, Reason),
    ) -> Result<(Class, Reason, Option<Word>), TreeError> {
        let package = packages.get(path);
        if !leaves(class) || node.kind == Kind::Folder {
            return Ok((class, reason, None));
        }
        let same = || -> Result<bool, TreeError> {
            let recorded = package.map_or(&[][..], |file| &file.recorded);
            if node.kind != Kind::File || recorded.is_empty() {
                return Ok(false);
            }
            let sum = files.md5(&node.path)?;
            Ok(recorded.iter().all(|known| *known == sum))
        };
        // The word is decided from the path and the rules before a file is opened.
        let word = match package {
            None => None,
            Some(file)
                if self.secret_files.contains(path)
                    || places::may_hold_secret(path, file.conffile) =>
            {
                Some(Word::Judged)
            }
            Some(_) if same()? => Some(Word::Same),
            Some(_) => Some(Word::Changed),
        };
        if class == Class::A || node.kind == Kind::Link {
            return Ok((class, reason, word));
        }
        let taken = |class, reason| Ok((class, reason, None));
        if node.shared.is_some_and(|id| guarded.secrets.contains(&id)) {
            return taken(Class::C, Reason::LinkedSecret);
        }
        if node
            .shared
            .is_some_and(|id| guarded.databases.contains(&id))
        {
            return taken(Class::E, Reason::LinkedDatabase);
        }
        if reason == Reason::Settings && word == Some(Word::Same) {
            return Ok((Class::A, Reason::Package, word));
        }
        let Some(bytes) = files.read_up_to(&node.path, MAX_FILE)? else {
            return taken(Class::F, Reason::TooLarge);
        };
        if forms::file_has_private_key(&bytes) {
            return taken(Class::C, Reason::PrivateKey);
        }
        if forms::file_has_hash_line(&bytes) {
            return taken(Class::C, Reason::PasswordHash);
        }
        if bytes.starts_with(b"\x7fELF") && reason != Reason::NamedFile {
            return taken(Class::F, Reason::Compiled);
        }
        Ok((class, reason, word))
    }

    /// Looks at each place that a rule names.
    fn check_rules(
        &self,
        files: &Files,
        nodes: &[Node],
        entries: &[Entry],
    ) -> Result<Vec<Report>, TreeError> {
        let mut reports = Vec::new();
        for line in self.lines() {
            for named in line.rule.named() {
                let problem = problem_of(nodes, entries, &named);
                if problem.is_none() {
                    check_text(files, &line.rule, line.number, entries, &named)?;
                }
                reports.extend(problem.map(|problem| Report {
                    line: line.number,
                    problem,
                }));
            }
        }
        Ok(reports)
    }
}

/// The numbers of the files with a second name that lie in a secret store or a database.
struct Guarded {
    secrets: HashSet<(u64, u64)>,
    databases: HashSet<(u64, u64)>,
}

fn leaves(class: Class) -> bool {
    matches!(class, Class::A | Class::B | Class::D)
}

/// What is wrong with the place of a rule.
fn problem_of(nodes: &[Node], entries: &[Entry], named: &Named) -> Option<Problem> {
    let mut above: Vec<CleanPath> = named.path.upwards().collect();
    above.reverse();
    let link = above
        .iter()
        .filter_map(|path| find(nodes, path))
        .find(|(_, node)| node.kind == Kind::Link);
    if let Some((at, _)) = link {
        return Some(Problem::IsLink(entries[at].target.unwrap_or(Class::F)));
    }
    let Some((at, node)) = find(nodes, named.path) else {
        return Some(Problem::Missing);
    };
    let wanted = if named.folder {
        Kind::Folder
    } else {
        Kind::File
    };
    if node.kind != wanted {
        return Some(Problem::OtherKind);
    }
    let by_content = matches!(
        entries[at].reason,
        Reason::PrivateKey | Reason::PasswordHash
    );
    (!leaves(entries[at].class) && !by_content).then_some(Problem::Stays)
}

/// Refuses a `not_secret` whose key or value stands twice in its file. A file that stays is not read.
fn check_text(
    files: &Files,
    rule: &Rule,
    line: usize,
    entries: &[Entry],
    named: &Named,
) -> Result<(), TreeError> {
    let Rule::NotSecret { key, value, .. } = rule else {
        return Ok(());
    };
    let path = named.path.as_ref();
    let entry = entries.binary_search_by(|entry| entry.path.as_path().cmp(path));
    if !entry.is_ok_and(|at| leaves(entries[at].class)) {
        return Ok(());
    }
    let bytes = files
        .read_up_to(path, MAX_FILE)?
        .ok_or_else(|| TreeError::rule(line, "the file is larger than 32 MiB"))?;
    let (found, reason) = match key {
        Some(key) => (
            count_key(&bytes, key),
            "the key stands more than once in the file",
        ),
        None => (
            count_value(&bytes, value),
            "the value stands more than once in the file",
        ),
    };
    if found > 1 {
        return Err(TreeError::rule(line, reason));
    }
    Ok(())
}
