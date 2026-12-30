//! The fake machine of the unit tests, and the fixtures and calls that more than one fact's tests
//! use.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use protocol::facts::Fact;
use protocol::names;
use protocol::parse::approvers::ApproversError;
use protocol::release::Family;
use protocol::tables::Program;
use rustix::fs::FileType;

use super::accounts::{GROUP, PASSWD, SHADOW};
use super::login_files::{ENVIRONMENT, PROFILE_D, SHELLS};
use super::packages::DPKG_FORMAT;
use super::{Cannot, HELPER_PATH, Host, LOGIN_DEFS, PENDING_DIR, TABLES_DIR, batch_on, run_on};
use crate::BatchEntry;
use crate::family::OS_RELEASE;
use crate::fsops::{FsError, Kind, Loops, Meta};
use crate::run::{Output, RunError};
use crate::tries::RETRY_TIME;

pub(crate) const MACHINES: [&str; 4] = [
    "debian-clean",
    "debian-planted",
    "ubuntu-clean",
    "ubuntu-planted",
];

/// The files of a login shell, for `shell_settings`.
pub(crate) const PROFILE: &str = "/etc/profile";
pub(crate) const BASH_BASHRC: &str = "/etc/bash.bashrc";
pub(crate) const ROOT_BASHRC: &str = "/root/.bashrc";

pub(crate) const DISTRIBUTIONS: [&str; 2] = ["debian-13", "ubuntu-24.04"];

pub(crate) const LIST_UNITS: &str = "systemctl list-units --all --plain --no-legend --no-pager --type=timer seawall-reverse-*.timer seawall-undo-ssh@*.timer seawall-undo-firewall@*.timer";

pub(crate) const SHOW_SSH: &str =
    "systemctl show --no-pager -p LoadState,UnitFileState,ActiveState -- ssh.service";

pub(crate) const SHOW_SERVICES: &str = "systemctl show --no-pager -p Id,Type,ActiveState,SubState,NRestarts --type=service --state=active,reloading,refreshing,activating,failed *";

pub(crate) const RULESET: &str = "nft list ruleset";
pub(crate) const RULESET_JSON: &str = "nft -j list ruleset";

/// The words of an argument text, one space between them.
pub(crate) fn words(arguments: Option<&str>) -> Vec<String> {
    arguments
        .into_iter()
        .flat_map(|text| text.split(' '))
        .map(str::to_string)
        .collect()
}

/// A file of the range fixtures of crates/protocol.
pub(crate) fn fixture(module: &str, name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../protocol/tests/fixtures")
        .join(module)
        .join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

pub(crate) fn fixture_names(module: &str, prefix: &str) -> Vec<String> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../protocol/tests/fixtures")
        .join(module);
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with(prefix))
        .collect();
    names.sort();
    names
}

pub(crate) fn dpkg(name: &str) -> String {
    format!("dpkg-query -W {DPKG_FORMAT} {name}")
}

/// How a fake program ends.
#[derive(Clone)]
pub(crate) enum Exit {
    Code(i32, Vec<u8>),
    Signal,
}

/// The names in a folder, or how the read of it fails.
pub(crate) type Names = Result<Vec<String>, fn() -> io::Error>;

/// One answer of a program that has a list of them.
#[derive(Clone)]
pub(crate) struct Answer {
    pub(crate) exit: Exit,
    pub(crate) stderr: Vec<u8>,
}

impl Answer {
    /// An exit code with an output and no error text.
    pub(crate) fn exit(code: i32, stdout: &str) -> Self {
        Self {
            exit: Exit::Code(code, stdout.as_bytes().to_vec()),
            stderr: Vec::new(),
        }
    }

    pub(crate) fn signal() -> Self {
        Self {
            exit: Exit::Signal,
            stderr: Vec::new(),
        }
    }

    /// An exit code with an error text and no output.
    pub(crate) fn failed(code: i32, stderr: &[u8]) -> Self {
        Self {
            exit: Exit::Code(code, Vec::new()),
            stderr: stderr.to_vec(),
        }
    }
}

/// A machine in memory. A program with no entry is missing: it cannot be started.
pub(crate) struct Fake {
    pub(crate) programs: HashMap<String, Exit>,
    /// The answers of a program whose standard error is read, one for each run. They come before
    /// its entry in `programs`.
    pub(crate) answers: RefCell<HashMap<String, VecDeque<Answer>>>,
    pub(crate) files: HashMap<PathBuf, String>,
    /// Paths that exist but cannot be read, such as a link to nothing.
    pub(crate) unreadable: HashSet<PathBuf>,
    /// The names in each folder.
    pub(crate) folders: HashMap<PathBuf, Vec<String>>,
    /// Files and folders that the helper may not open.
    pub(crate) denied: HashSet<PathBuf>,
    /// Paths that lead to the null device.
    pub(crate) null: HashSet<PathBuf>,
    /// Paths that lead to a named pipe.
    pub(crate) pipes: HashSet<PathBuf>,
    /// Paths that lead to a socket, which cannot be opened.
    pub(crate) sockets: HashSet<PathBuf>,
    /// Paths whose kind cannot be read.
    pub(crate) no_kind: HashSet<PathBuf>,
    /// Links that lead back to themselves.
    pub(crate) loops: HashSet<PathBuf>,
    /// Files that their owner can execute.
    pub(crate) executable: HashSet<PathBuf>,
    /// Files whose mode cannot be read, although their text can.
    pub(crate) no_mode: HashSet<PathBuf>,
    /// The metadata after links of each path, or the error of its `stat`. Any other is absent.
    pub(crate) stats: HashMap<PathBuf, Result<Meta, io::ErrorKind>>,
    pub(crate) stated: RefCell<Vec<PathBuf>>,
    /// The target of each link, or the error of its `readlink`. Any other path is no link.
    pub(crate) links: HashMap<PathBuf, Result<PathBuf, io::ErrorKind>>,
    pub(crate) globs: HashMap<String, Vec<PathBuf>>,
    pub(crate) helper: Option<Vec<u8>>,
    /// The names of the waiting plans in the folder of each kind, or how it fails. A kind with no
    /// entry has no folder.
    pub(crate) pending: HashMap<String, Names>,
    pub(crate) now: SystemTime,
    /// The pauses between tries, in order. None of them sleeps.
    pub(crate) pauses: RefCell<Vec<Duration>>,
    /// The time since `start` on the steady clock. The pauses and the runs move it.
    pub(crate) clock: Cell<Duration>,
    pub(crate) start: Instant,
    /// How long each run of a program takes when its standard error is read.
    pub(crate) run_time: Duration,
    pub(crate) retry_time: Cell<Duration>,
    pub(crate) read: RefCell<Vec<PathBuf>>,
    pub(crate) approvers: Result<Vec<u8>, ApproversError>,
    /// The names in the tables folder, or how it fails.
    pub(crate) tables: Result<Vec<String>, fn() -> FsError>,
    /// The programs that ran, in order.
    pub(crate) ran: RefCell<Vec<String>>,
    /// The metadata of each path. A path with no entry is absent.
    pub(crate) metas: HashMap<PathBuf, Meta>,
    /// The matches of each pattern of `glob_existing`. A pattern with no entry has none, except a
    /// path with no metacharacter that exists.
    pub(crate) matches: HashMap<String, Vec<PathBuf>>,
    /// Patterns with a folder that cannot be read.
    pub(crate) closed: HashSet<String>,
    /// Whether each nonce file, or the state folder of a kind, exists. `None` cannot be read. Any other path has no file.
    pub(crate) nonces: HashMap<PathBuf, Option<bool>>,
    /// Whether the lock of the write modes is free. `None` cannot be read.
    pub(crate) lock_free: Option<bool>,
    pub(crate) kernel_release: String,
    pub(crate) kernel_version: String,
    /// The size of a file when it is not that of its text.
    pub(crate) sizes: HashMap<PathBuf, u64>,
}

impl Fake {
    pub(crate) fn new() -> Self {
        Self {
            programs: HashMap::new(),
            answers: RefCell::new(HashMap::new()),
            files: HashMap::new(),
            unreadable: HashSet::new(),
            folders: HashMap::new(),
            denied: HashSet::new(),
            null: HashSet::new(),
            pipes: HashSet::new(),
            sockets: HashSet::new(),
            no_kind: HashSet::new(),
            loops: HashSet::new(),
            executable: HashSet::new(),
            no_mode: HashSet::new(),
            stats: HashMap::new(),
            stated: RefCell::new(Vec::new()),
            links: HashMap::new(),
            globs: HashMap::new(),
            helper: None,
            pending: HashMap::new(),
            now: UNIX_EPOCH + Duration::from_secs(20_806 * 86_400 + 3600),
            pauses: RefCell::new(Vec::new()),
            clock: Cell::new(Duration::ZERO),
            start: Instant::now(),
            run_time: Duration::ZERO,
            retry_time: Cell::new(RETRY_TIME),
            read: RefCell::new(Vec::new()),
            approvers: Err(ApproversError::Missing),
            tables: Err(|| FsError::Io(io::Error::from(io::ErrorKind::NotFound))),
            ran: RefCell::new(Vec::new()),
            metas: HashMap::new(),
            matches: HashMap::new(),
            closed: HashSet::new(),
            nonces: HashMap::new(),
            lock_free: Some(true),
            kernel_release: "6.8.0-155-generic".to_string(),
            kernel_version: "#155-Ubuntu SMP".to_string(),
            sizes: HashMap::new(),
        }
    }

    /// The names of the waiting plans of one kind.
    pub(crate) fn names(mut self, kind: &str, names: &[&str]) -> Self {
        let names = names.iter().map(|n| n.to_string()).collect();
        self.pending.insert(kind.to_string(), Ok(names));
        self
    }

    pub(crate) fn program(self, command: &str, code: i32, out: &str) -> Self {
        self.program_bytes(command, code, out.as_bytes())
    }

    /// A program whose output can hold bytes that are no UTF-8.
    pub(crate) fn program_bytes(mut self, command: &str, code: i32, out: &[u8]) -> Self {
        self.programs
            .insert(command.to_string(), Exit::Code(code, out.to_vec()));
        self
    }

    /// The ruleset of `table <family> <name>` with a drop-policy input chain that holds the rules, as
    /// text and as JSON.
    pub(crate) fn rules(self, family: &str, name: &str, rules: &[&str]) -> Self {
        let lines: String = rules.iter().map(|rule| format!("\t\t{rule}\n")).collect();
        let text = format!(
            "table {family} {name} {{\n\tchain input {{\n\t\ttype filter hook input priority filter; \
             policy drop;\n{lines}\t}}\n}}\n"
        );
        let of = format!("\"family\": \"{family}\", \"table\": \"{name}\"");
        let rule = format!(", {{\"rule\": {{{of}, \"chain\": \"input\", \"expr\": [null]}}}}");
        let json = format!(
            "{{\"nftables\": [{{\"table\": {{\"family\": \"{family}\", \"name\": \"{name}\"}}}}, \
             {{\"chain\": {{{of}, \"name\": \"input\", \"type\": \"filter\", \
             \"hook\": \"input\", \"policy\": \"drop\"}}}}{}]}}",
            rule.repeat(rules.len())
        );
        self.program(RULESET, 0, &text)
            .program(RULESET_JSON, 0, &json)
    }

    pub(crate) fn signal(mut self, command: &str) -> Self {
        self.programs.insert(command.to_string(), Exit::Signal);
        self
    }

    pub(crate) fn answers(self, command: &str, answers: Vec<Answer>) -> Self {
        self.answers
            .borrow_mut()
            .insert(command.to_string(), answers.into());
        self
    }

    pub(crate) fn file(mut self, path: &str, text: &str) -> Self {
        self.files.insert(PathBuf::from(path), text.to_string());
        self
    }

    pub(crate) fn unreadable(mut self, path: &str) -> Self {
        self.unreadable.insert(PathBuf::from(path));
        self
    }

    pub(crate) fn folder(mut self, path: &str, names: &[&str]) -> Self {
        self.folders.insert(
            PathBuf::from(path),
            names.iter().map(|n| n.to_string()).collect(),
        );
        self
    }

    pub(crate) fn denied(mut self, path: &str) -> Self {
        self.denied.insert(PathBuf::from(path));
        self
    }

    pub(crate) fn null(mut self, path: &str) -> Self {
        self.null.insert(PathBuf::from(path));
        self
    }

    pub(crate) fn pipe(mut self, path: &str) -> Self {
        self.pipes.insert(PathBuf::from(path));
        self
    }

    pub(crate) fn socket(mut self, path: &str) -> Self {
        self.sockets.insert(PathBuf::from(path));
        self
    }

    pub(crate) fn no_kind(mut self, path: &str) -> Self {
        self.no_kind.insert(PathBuf::from(path));
        self
    }

    pub(crate) fn looping(mut self, path: &str) -> Self {
        self.loops.insert(PathBuf::from(path));
        self
    }

    pub(crate) fn executable(mut self, path: &str) -> Self {
        self.executable.insert(PathBuf::from(path));
        self
    }

    pub(crate) fn no_mode(mut self, path: &str) -> Self {
        self.no_mode.insert(PathBuf::from(path));
        self
    }

    pub(crate) fn directory(mut self, path: &str, mode: u32, uid: u32, gid: u32) -> Self {
        let meta = Meta {
            kind: FileType::Directory,
            mode,
            uid,
            gid,
        };
        self.stats.insert(PathBuf::from(path), Ok(meta));
        self
    }

    pub(crate) fn stat_error(mut self, path: &str, kind: io::ErrorKind) -> Self {
        self.stats.insert(PathBuf::from(path), Err(kind));
        self
    }

    /// A link to nothing: a `stat` of the path finds no file.
    pub(crate) fn link(mut self, path: &str, target: Result<&str, io::ErrorKind>) -> Self {
        self.links
            .insert(PathBuf::from(path), target.map(PathBuf::from));
        self
    }

    pub(crate) fn glob_to(mut self, pattern: &str, paths: &[&str]) -> Self {
        self.globs.insert(
            pattern.to_string(),
            paths.iter().map(PathBuf::from).collect(),
        );
        self
    }

    pub(crate) fn meta(
        mut self,
        path: impl AsRef<Path>,
        kind: FileType,
        mode: u32,
        ids: u32,
    ) -> Self {
        let meta = Meta {
            kind,
            mode,
            uid: ids,
            gid: ids,
        };
        self.metas.insert(path.as_ref().to_path_buf(), meta);
        self
    }

    pub(crate) fn matching(mut self, pattern: &str, paths: &[&str]) -> Self {
        self.matches.insert(
            pattern.to_string(),
            paths.iter().map(PathBuf::from).collect(),
        );
        self
    }

    /// `getent` knows this id as this name, in both databases.
    pub(crate) fn named(self, id: u32, name: &str) -> Self {
        self.program(
            &format!("getent passwd {id}"),
            0,
            &format!("{name}:x:{id}:{id}:{name}:/:/bin/sh\n"),
        )
        .program(
            &format!("getent group {id}"),
            0,
            &format!("{name}:x:{id}:\n"),
        )
    }

    /// The arguments are the words, with one space between them.
    pub(crate) fn read(&self, fact: Fact, arguments: Option<&str>) -> Result<String, String> {
        run_on(self, fact, &words(arguments)).map_err(|Cannot(r)| r)
    }
}

/// The command line of a program, as the keys of [`Fake::programs`] have it.
fn command_key(program: Program, args: &[&str]) -> String {
    std::iter::once(program.name())
        .chain(args.iter().copied())
        .collect::<Vec<_>>()
        .join(" ")
}

fn output(exit: &Exit) -> Output {
    match exit {
        Exit::Code(code, out) => Output::new(Some(*code), out.clone()),
        Exit::Signal => Output::new(None, Vec::new()),
    }
}

impl Host for Fake {
    /// The family that the file of the fake names. A fake without the file is a Debian system.
    fn family(&self) -> Option<Family> {
        match self.files.get(Path::new(OS_RELEASE)) {
            Some(text) => names::family_of_file(text),
            None => Some(Family::Debian),
        }
    }

    /// A program with no path in the family does not start, as in [`crate::run`].
    fn run(&self, program: Program, args: &[&str]) -> Result<Output, RunError> {
        if program.path().get(self.family()).is_none() {
            return Err(RunError(io::Error::from(io::ErrorKind::NotFound)));
        }
        let key = command_key(program, args);
        self.ran.borrow_mut().push(key.clone());
        match self.programs.get(&key) {
            Some(exit) => Ok(output(exit)),
            None => Err(RunError(io::Error::from(io::ErrorKind::NotFound))),
        }
    }

    fn run_with_stderr(
        &self,
        program: Program,
        args: &[&str],
    ) -> Result<(Output, Vec<u8>), RunError> {
        self.clock.set(self.clock.get() + self.run_time);
        let key = command_key(program, args);
        let next = self
            .answers
            .borrow_mut()
            .get_mut(&key)
            .and_then(VecDeque::pop_front);
        if let Some(answer) = next {
            self.ran.borrow_mut().push(key);
            return Ok((output(&answer.exit), answer.stderr));
        }
        Ok((self.run(program, args)?, Vec::new()))
    }

    /// The key of the program ends in ` <` and the input, without its last line feed.
    fn run_through(
        &self,
        program: Program,
        args: &[&str],
        input: &[u8],
    ) -> Result<Output, RunError> {
        let input = format!("<{}", String::from_utf8_lossy(input).trim_end_matches('\n'));
        self.run(program, &[args, &[&input]].concat())
    }

    fn read_config(&self, path: &Path) -> Result<String, FsError> {
        self.read.borrow_mut().push(path.to_path_buf());
        if self.null.contains(path) || self.pipes.contains(path) || self.folders.contains_key(path)
        {
            return Err(FsError::NotRegular);
        }
        if self.sockets.contains(path) {
            return Err(rustix::io::Errno::NXIO.into());
        }
        if self.loops.contains(path) {
            return Err(rustix::io::Errno::LOOP.into());
        }
        if self.denied.contains(path) {
            return Err(FsError::Io(io::ErrorKind::PermissionDenied.into()));
        }
        self.files
            .get(path)
            .cloned()
            .ok_or_else(|| FsError::Io(io::Error::from(io::ErrorKind::NotFound)))
    }

    fn read_config_max(&self, path: &Path, max: usize) -> Result<Vec<u8>, FsError> {
        let mut bytes = self.read_config(path)?.into_bytes();
        bytes.truncate(max + 1);
        Ok(bytes)
    }

    fn glob(&self, pattern: &str) -> Result<Vec<PathBuf>, FsError> {
        let itself = || vec![PathBuf::from(pattern)];
        Ok(self.globs.get(pattern).cloned().unwrap_or_else(itself))
    }

    fn exists_or_link(&self, path: &Path) -> Result<bool, FsError> {
        if self.denied.contains(path) {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied).into());
        }
        Ok(self.files.contains_key(path) || self.unreadable.contains(path))
    }

    fn lstat(&self, path: &Path) -> Result<Option<Meta>, FsError> {
        if self.unreadable.contains(path) {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied).into());
        }
        Ok(self.metas.get(path).copied())
    }

    fn glob_existing(&self, pattern: &str, _: Loops) -> Result<Vec<PathBuf>, FsError> {
        if self.closed.contains(pattern) {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied).into());
        }
        if let Some(paths) = self.matches.get(pattern) {
            return Ok(paths.clone());
        }
        let path = PathBuf::from(pattern);
        let is_path = !pattern.contains(['*', '?', '[']) && self.exists_or_link(&path)?;
        Ok(if is_path { vec![path] } else { Vec::new() })
    }

    fn kind(&self, path: &Path) -> Result<Option<Kind>, FsError> {
        // A path with a slash at its end is the same folder.
        let path: PathBuf = path.components().collect();
        if self.no_kind.contains(&path) {
            return Err(FsError::Io(io::ErrorKind::PermissionDenied.into()));
        }
        if self.loops.contains(&path) {
            return Err(rustix::io::Errno::LOOP.into());
        }
        Ok(if self.folders.contains_key(&path) {
            Some(Kind::Folder)
        } else if self.null.contains(&path) {
            Some(Kind::Null)
        } else if self.pipes.contains(&path) || self.sockets.contains(&path) {
            Some(Kind::Other)
        } else if self.files.contains_key(&path) || self.denied.contains(&path) {
            Some(Kind::File)
        } else {
            None
        })
    }

    fn is_executable(&self, path: &Path) -> Result<bool, FsError> {
        if self.no_mode.contains(path) {
            return Err(FsError::Io(io::ErrorKind::PermissionDenied.into()));
        }
        Ok(self.executable.contains(path))
    }

    fn list_config(&self, dir: &Path) -> Result<Vec<String>, FsError> {
        let dir: PathBuf = dir.components().collect();
        if self.denied.contains(&dir) {
            return Err(FsError::Io(io::ErrorKind::PermissionDenied.into()));
        }
        self.folders
            .get(&dir)
            .cloned()
            .ok_or_else(|| FsError::Io(io::ErrorKind::NotFound.into()))
    }

    fn read_no_follow(&self, path: &Path, sink: &mut dyn FnMut(&[u8])) -> Result<(), FsError> {
        let bytes = if path == Path::new(HELPER_PATH) {
            self.helper.clone().ok_or(FsError::NotRegular)?
        } else {
            self.read_config(path)?.into_bytes()
        };
        for piece in bytes.chunks(3) {
            sink(piece);
        }
        Ok(())
    }

    /// A denied file has a size here, so that a test reaches the read of it.
    fn file_size(&self, path: &Path) -> Result<u64, FsError> {
        let text = self.files.get(path).map(|text| text.len() as u64);
        let size = self.sizes.get(path).copied().or(text);
        size.ok_or_else(|| FsError::Io(io::ErrorKind::NotFound.into()))
    }

    fn stat(&self, path: &Path) -> Result<Option<Meta>, FsError> {
        self.stated.borrow_mut().push(path.to_path_buf());
        // A `.` at the end needs the right to enter the folder.
        let text = path.to_string_lossy();
        let enters = text.trim_end_matches('/').ends_with("/.");
        match self.stats.get(path) {
            None => Ok(None),
            Some(Ok(meta)) if enters && meta.mode & 0o001 == 0 => {
                Err(io::Error::from(io::ErrorKind::PermissionDenied).into())
            }
            Some(Ok(meta)) => Ok(Some(*meta)),
            Some(Err(kind)) => Err(io::Error::from(*kind).into()),
        }
    }

    /// With a slash at its end, the path is what the link leads to, and no link.
    fn read_link(&self, path: &Path) -> Result<Option<PathBuf>, FsError> {
        if path.to_string_lossy().ends_with('/') {
            return Ok(None);
        }
        match self.links.get(path) {
            None => Ok(None),
            Some(Ok(target)) => Ok(Some(target.clone())),
            Some(Err(kind)) => Err(io::Error::from(*kind).into()),
        }
    }

    /// Through a link that is the whole path or a folder in front of it. A path in a closed folder
    /// cannot be resolved.
    fn resolve(&self, path: &Path) -> Option<PathBuf> {
        if path
            .ancestors()
            .skip(1)
            .any(|folder| self.denied.contains(folder))
        {
            return None;
        }
        let link = path.ancestors().find_map(|folder| {
            let target = self.links.get(folder)?.as_ref().ok()?;
            Some(target.join(path.strip_prefix(folder).ok()?))
        });
        // `join` of an empty rest leaves a slash at the end.
        Some(link.map_or_else(|| path.to_path_buf(), |real| real.components().collect()))
    }

    fn now(&self) -> SystemTime {
        self.now
    }

    fn instant(&self) -> Instant {
        self.start + self.clock.get()
    }

    fn pause(&self, time: Duration) {
        self.pauses.borrow_mut().push(time);
        self.clock.set(self.clock.get() + time);
    }

    fn retry_time(&self) -> &Cell<Duration> {
        &self.retry_time
    }

    fn approvers_file(&self) -> Result<Vec<u8>, ApproversError> {
        self.approvers.clone()
    }

    fn list_names(&self, dir: &Path) -> Result<Vec<String>, FsError> {
        if let Ok(kind) = dir.strip_prefix(PENDING_DIR) {
            return match self.pending.get(kind.to_str().unwrap()) {
                None => Err(FsError::Io(io::ErrorKind::NotFound.into())),
                Some(names) => names.clone().map_err(|e| FsError::Io(e())),
            };
        }
        assert_eq!(dir, Path::new(TABLES_DIR));
        self.tables.clone().map_err(|e| e())
    }

    fn has_entry(&self, path: &Path) -> Result<bool, FsError> {
        self.read.borrow_mut().push(path.to_path_buf());
        self.nonces
            .get(path)
            .copied()
            .unwrap_or(Some(false))
            .ok_or(FsError::NotRegular)
    }

    fn lock_is_free(&self, path: &Path) -> Result<bool, FsError> {
        self.read.borrow_mut().push(path.to_path_buf());
        self.lock_free.ok_or(FsError::NotRegular)
    }

    fn kernel_release(&self) -> String {
        self.kernel_release.clone()
    }

    fn kernel_version(&self) -> String {
        self.kernel_version.clone()
    }
}

/// A clean machine with the recorded account and login files.
pub(crate) fn clean_machine(distribution: &str) -> Fake {
    let mut fake = Fake::new();
    for (path, module, name) in [
        (PASSWD, "passwd_shadow", "passwd"),
        (SHADOW, "passwd_shadow", "shadow"),
        (GROUP, "passwd_shadow", "group"),
        (LOGIN_DEFS, "shell_settings", "login.defs"),
        (ENVIRONMENT, "shell_settings", "environment"),
        (SHELLS, "shell_settings", "shells"),
        (PROFILE, "shell_settings", "profile"),
        (BASH_BASHRC, "shell_settings", "bash.bashrc"),
        ("/root/.profile", "shell_settings", "root.profile"),
        (ROOT_BASHRC, "shell_settings", "root.bashrc"),
    ] {
        fake = fake.file(path, &fixture(module, &format!("{distribution}.{name}")));
    }
    let prefix = format!("{distribution}.profile.d.");
    let mut paths = Vec::new();
    for name in fixture_names("shell_settings", &prefix) {
        let file = name.strip_prefix(&prefix).unwrap();
        let file = file.strip_suffix(".txt").unwrap();
        let path = format!("/etc/profile.d/{file}");
        fake = fake.file(&path, &fixture("shell_settings", &name));
        paths.push(path);
    }
    let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
    fake = fake
        .glob_to(PROFILE_D, &paths)
        .directory("/", 0o755, 0, 0)
        .directory("/root", 0o700, 0, 0);
    for folder in [
        "/usr",
        "/usr/local",
        "/usr/local/sbin",
        "/usr/local/bin",
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        "/bin",
    ] {
        fake = fake.directory(folder, 0o755, 0, 0);
    }
    fake
}

pub(crate) fn entry(fact: Fact, arguments: Option<&str>) -> BatchEntry {
    BatchEntry::Fact {
        fact,
        arguments: words(arguments),
    }
}

/// A clock that reads `t0` for its first `early` calls and `t0 + late` after them.
pub(crate) fn clock(early: usize, late: Duration) -> impl FnMut() -> Instant {
    let t0 = Instant::now();
    let mut calls = 0;
    move || {
        calls += 1;
        if calls <= early { t0 } else { t0 + late }
    }
}

pub(crate) fn run_batch(
    host: &Fake,
    entries: &[BatchEntry],
    now: impl FnMut() -> Instant,
) -> String {
    let mut out = Vec::new();
    batch_on(host, entries, &mut out, now).unwrap();
    String::from_utf8(out).unwrap()
}

/// Each file of each fact: missing, unreadable and not a regular file. No reason holds a text of a
/// file. A fact comes with the files that must exist, then those that can be missing.
pub(crate) fn file_errors(facts: &[(Fact, &[&str], &[&str])]) {
    for (fact, required, optional) in facts {
        for path in *required {
            let mut missing = clean_machine("debian-13");
            missing.files.remove(Path::new(path));
            for fake in [
                missing,
                clean_machine("debian-13").denied(path),
                clean_machine("debian-13").null(path),
            ] {
                assert_eq!(
                    fake.read(*fact, None).unwrap_err(),
                    format!("{path} is missing or unreadable"),
                    "{fact:?}"
                );
            }
        }
        for path in *optional {
            let mut missing = clean_machine("debian-13");
            missing.files.remove(Path::new(path));
            assert!(missing.read(*fact, None).is_ok(), "{fact:?} {path}");
            for fake in [
                clean_machine("debian-13").denied(path),
                clean_machine("debian-13").null(path),
            ] {
                assert_eq!(
                    fake.read(*fact, None).unwrap_err(),
                    format!("{path} cannot be read"),
                    "{fact:?}"
                );
            }
        }
    }
}
