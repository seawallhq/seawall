//! The inventory of one running service, taken from inside its limits and compared with the
//! reviewed list. It asks status questions only: it writes nothing, connects to nothing and sends
//! nothing, and it starts only itself, `systemctl` and `systemd-analyze`.
//!
//! The program starts itself again. A supervisor holds the time limit, the inventory holds the
//! comparison, and one child for each kind of process enters the view of the service.

pub mod calls;
pub mod handles;
pub mod judge;
pub mod list;
#[cfg(target_os = "linux")]
pub mod look;
pub mod proc;
#[cfg(target_os = "linux")]
pub mod sys;

/// The kernel calls of the inventory, on a system that has none of them. The comparison and the
/// readers still build and run there.
#[cfg(not(target_os = "linux"))]
pub mod sys {
    use std::fs::Metadata;
    use std::io;
    use std::path::Path;

    fn none<T>() -> io::Result<T> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    pub fn same_files(_: u32, _: u32) -> io::Result<bool> {
        none()
    }

    pub fn socket_protocol(_: &Path) -> io::Result<String> {
        none()
    }

    pub fn without_opening(_: &Path) -> io::Result<(Metadata, String)> {
        none()
    }

    pub fn shared_memory_device() -> Result<(u32, u32), String> {
        Err("the inventory runs on Linux only".to_string())
    }
}

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use handles::{Found, Handles, OpenFile, still_open};
use judge::{MAIN, RoleFacts, SETTINGS, START, UnitFacts, View, WORKER};
use list::List;
use proc::{Fail, Proc, Status, Task, rights};

use crate::run::run;
use crate::services::{Release, Service};

/// The time limit of a whole inventory.
pub const LIMIT: Duration = Duration::from_secs(60);

/// What the inventory itself leaves of the limit, so that it can still name what is missing.
const MARGIN: Duration = Duration::from_secs(2);

/// The first try and at most seven new ones.
const TRIES: u32 = 8;

/// A new try starts only with this much time left.
const LEAST: Duration = Duration::from_secs(5);

/// How many processes of one kind a look tries, when one ends during the look.
const ALIKE: usize = 5;

/// The exit codes.
pub const CLEAN: i32 = 0;
pub const NOT_CLEAN: i32 = 1;
pub const NO_PROCESS: i32 = 2;
pub const NOT_COMPLETE: i32 = 3;

const SPACES: [&str; 7] = ["cgroup", "ipc", "mnt", "net", "pid", "user", "uts"];

/// The folders for temporary files, which a lock replaces.
const TEMPORARY: [&str; 3] = ["/tmp", "/var/tmp", "/dev/shm"];

/// The text without characters that could change a line or a terminal.
pub fn plain(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// What makes two threads of a service alike. A look at one of them then counts for all.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    uids: [u32; 4],
    gids: [u32; 4],
    groups: Vec<u32>,
    permitted: u64,
    limit: u64,
    no_gain: String,
    filter: String,
    root: String,
    spaces: Vec<String>,
}

/// The threads of one kind.
#[derive(Debug, Clone)]
struct Kind {
    role: &'static str,
    key: Key,
    status: Status,
    tasks: Vec<Task>,
    /// Threads of the same kind with a table of open files of their own.
    tables: Vec<Task>,
}

/// Where the inventory reads. A test puts made-up sources in their place.
#[derive(Debug, Clone)]
pub struct Sources {
    pub proc: Proc,
    pub control_groups: PathBuf,
    pub accounts: PathBuf,
    pub groups: PathBuf,
    pub systemctl: Vec<String>,
    pub analyze: Vec<String>,
}

impl Default for Sources {
    fn default() -> Self {
        Self {
            proc: Proc::at(Path::new("/proc")),
            control_groups: "/sys/fs/cgroup".into(),
            accounts: "/etc/passwd".into(),
            groups: "/etc/group".into(),
            systemctl: vec!["systemctl".to_string()],
            analyze: vec!["systemd-analyze".to_string()],
        }
    }
}

pub struct Inventory<'a> {
    pub sources: Sources,
    pub service: Service,
    pub release: &'a Release,
    pub list: &'a List,
    pub end: Instant,
}

/// The result of one try.
#[derive(Debug, Default)]
struct Try {
    report: String,
    verdict: Vec<String>,
    missing: Vec<String>,
    no_process: bool,
}

/// What the unit says about itself.
#[derive(Debug, Default)]
struct Unit {
    facts: UnitFacts,
    control_group: String,
    main: u32,
}

/// The blanks between the words of a command, as systemd has them.
const BLANKS: [char; 4] = [' ', '\t', '\n', '\r'];

/// The character of an escape such as `\x2b`, and the text after it. `text` starts behind the
/// backslash.
fn escaped(text: &str) -> Option<(char, &str)> {
    let first = text.chars().next()?;
    let (skip, digits, base) = match first {
        'x' => (1, 2, 16),
        'u' => (1, 4, 16),
        'U' => (1, 8, 16),
        '0'..='7' => (0, 3, 8),
        // The others give no mark of a command, so their value does not matter here.
        _ => return Some((first, &text[first.len_utf8()..])),
    };
    let number = text.get(skip..skip + digits)?;
    let c = char::from_u32(u32::from_str_radix(number, base).ok()?)?;
    Some((c, &text[skip + digits..]))
}

/// The first word of a command without its quotes and escapes, and the text after the word. systemd
/// drops a line with an unknown escape or an open quote, and this reads it as well as it can: at
/// worst, the inventory names a command that never runs.
fn word(text: &str) -> (String, &str) {
    let mut out = String::new();
    let mut quote = None;
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        let after = &rest[c.len_utf8()..];
        rest = after;
        match quote {
            _ if c == '\\' => {
                if let Some((c, after)) = escaped(after) {
                    out.push(c);
                    rest = after;
                }
            }
            Some(open) if c == open => quote = None,
            None if c == '"' || c == '\'' => quote = Some(c),
            None if BLANKS.contains(&c) => break,
            _ => out.push(c),
        }
    }
    (out, rest.trim_start_matches(BLANKS))
}

/// The marks and the program at the start of a command, such as `+-` and `/usr/bin/a`.
pub fn marks_and_program(command: &str) -> (String, String) {
    let (word, _) = word(command);
    let end = word.find(|c| !"-@:!|+".contains(c)).unwrap_or(word.len());
    (word[..end].to_string(), word[end..].to_string())
}

/// The text after a sign that stands alone, or nothing when the text does not start with it.
fn after_sign<'a>(text: &'a str, sign: &str) -> Option<&'a str> {
    let after = text.strip_prefix(sign)?;
    let rest = after.trim_start_matches(BLANKS);
    (after.is_empty() || rest.len() < after.len()).then_some(rest)
}

/// The commands of one value. A `;` alone stands between two of them, and `\;` is an argument.
fn split_commands(value: &str) -> Vec<&str> {
    let mut commands = Vec::new();
    let mut rest = value.trim_start_matches(BLANKS);
    while !rest.is_empty() {
        let (first, mut after) = word(rest);
        if first == ";" {
            rest = after;
            continue;
        }
        let start = rest;
        let mut end = start.len();
        while !after.is_empty() {
            if let Some(next) = after_sign(after, ";") {
                end = start.len() - after.len();
                after = next;
                break;
            }
            after = after_sign(after, "\\;").unwrap_or_else(|| word(after).1);
        }
        commands.push(start[..end].trim_end_matches(BLANKS));
        rest = after;
    }
    commands
}

/// The commands of a unit that run outside the lock, from the output of `systemctl cat`. These are
/// the ones with `+`. systemd reads the marks of each command on a line, after it has taken the
/// quotes and escapes away. With the old setting `PermissionsStartOnly=yes`, each command that is
/// not in `ExecStart` runs without the limits on rights, calls and writes, so it counts too.
pub fn commands_outside(unit: &str) -> Vec<String> {
    // A line that ends with a backslash goes on after the comments that follow it.
    let mut lines: Vec<String> = Vec::new();
    let mut goes_on = false;
    for line in unit.lines() {
        if line.trim_start().starts_with(['#', ';']) {
            continue;
        }
        // Two backslashes at the end are one that is escaped, and join nothing.
        let more = (line.len() - line.trim_end_matches('\\').len()) % 2 == 1;
        let part = if more { &line[..line.len() - 1] } else { line };
        match lines.last_mut() {
            Some(last) if goes_on => {
                last.push(' ');
                last.push_str(part);
            }
            _ => lines.push(part.to_string()),
        }
        goes_on = more;
    }
    let mut commands: Vec<(String, String)> = Vec::new();
    let mut start_only = false;
    for line in &lines {
        let Some((name, command)) = line.split_once('=') else {
            continue;
        };
        let (name, command) = (name.trim(), command.trim());
        if name == "PermissionsStartOnly" {
            // systemd passes over a value that it does not know.
            match command.to_ascii_lowercase().as_str() {
                "1" | "yes" | "y" | "true" | "t" | "on" => start_only = true,
                "0" | "no" | "n" | "false" | "f" | "off" => start_only = false,
                _ => {}
            }
        }
        if !name.starts_with("Exec") || !name.bytes().all(|b| b.is_ascii_alphanumeric()) {
            continue;
        }
        if command.is_empty() {
            commands.retain(|(n, _)| n != name);
        } else {
            let each = split_commands(command).into_iter();
            commands.extend(each.map(|c| (name.to_string(), c.to_string())));
        }
    }
    commands
        .into_iter()
        .filter(|(name, command)| {
            (start_only && name != "ExecStart") || marks_and_program(command).0.contains('+')
        })
        .map(|(name, command)| format!("{name}={command}"))
        .collect()
}

impl Inventory<'_> {
    fn left(&self) -> Duration {
        self.end.saturating_duration_since(Instant::now())
    }

    /// Runs one of the two programs of systemd. An exit code other than 0 is an error.
    fn systemd(&self, program: &[String], arguments: &[&str]) -> Result<String, String> {
        let words: Vec<&str> = program.iter().map(String::as_str).collect();
        let (first, more) = words.split_first().ok_or("no program")?;
        let mut command = Command::new(first);
        command.args(more).args(arguments);
        command.env("SYSTEMD_COLORS", "0").env("LC_ALL", "C");
        let name = format!("{} {}", words.join(" "), arguments.join(" "));
        match run(&mut command, Vec::new(), self.left()) {
            Ok(ended) if ended.code == Some(0) => Ok(ended.text()),
            Ok(ended) => Err(match ended.code {
                Some(code) => format!("{name}: exit code {code}: {}", ended.errors()),
                None => format!("{name}: ended by a signal"),
            }),
            Err(e) => Err(format!("{name}: {e}")),
        }
    }

    fn unit(&self) -> Result<Unit, String> {
        let name = self.service.unit(self.release);
        let mut arguments = vec!["show", name.as_str()];
        let more = ["ControlGroup", "MainPID", "SystemCallFilter"];
        for property in more.iter().chain(&SETTINGS) {
            arguments.extend(["-p", property]);
        }
        let shown = self.systemd(&self.sources.systemctl, &arguments)?;
        let mut values: BTreeMap<String, String> = shown
            .lines()
            .filter_map(|l| l.split_once('='))
            .map(|(k, v)| (k.to_string(), v.trim().to_string()))
            .collect();
        let mut take = |property: &str| {
            let value = values.remove(property);
            value.ok_or_else(|| format!("systemctl show {name}: no line {property}"))
        };
        let control_group = take("ControlGroup")?;
        let main = take("MainPID")?;
        let main = main.parse().map_err(|e| format!("MainPID {main}: {e}"))?;
        let filter = take("SystemCallFilter")?;
        let text = self.systemd(&self.sources.systemctl, &["cat", &name])?;
        Ok(Unit {
            facts: UnitFacts {
                filter: filter.split_whitespace().map(str::to_string).collect(),
                settings: values,
                outside: commands_outside(&text),
            },
            control_group,
            main,
        })
    }

    /// The complete list of calls of the tracked lock text on this systemd.
    pub fn wanted_calls(&self) -> Result<BTreeSet<String>, String> {
        let text = self.systemd(&self.sources.analyze, &["syscall-filter", "--no-pager"])?;
        let groups = calls::groups(&text)?;
        let lock = self
            .release
            .fill(self.service.lock_text(), std::env::consts::ARCH);
        calls::expand(&lock, &groups)
    }

    /// The processes of the unit, those in groups below its own included.
    fn members(&self, unit: &Unit) -> Result<Vec<u32>, String> {
        let group = unit.control_group.trim_start_matches('/');
        if group.is_empty() {
            return Ok(Vec::new());
        }
        for base in [
            self.sources.control_groups.clone(),
            self.sources.control_groups.join("systemd"),
        ] {
            let top = base.join(group);
            match fs::metadata(&top) {
                Ok(_) => return group_members(&top),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("{}: {e}", top.display())),
            }
        }
        Ok(Vec::new())
    }

    /// Sorts the threads of processes into kinds, the main process first.
    fn kinds(&self, main: u32, pids: &[u32], missing: &mut Vec<String>) -> Vec<Kind> {
        let mut pids = pids.to_vec();
        pids.sort_by_key(|p| (*p != main, *p));
        let mut kinds = Vec::new();
        for pid in pids {
            let role = if pid == main { MAIN } else { WORKER };
            match self.sort_process(pid, role, &mut kinds) {
                Ok(()) | Err(Fail::Ended) => {}
                Err(Fail::Trouble(e)) => missing.push(e),
            }
        }
        kinds
    }

    fn key(&self, task: Task) -> Result<(Key, Status), Fail> {
        let proc = &self.sources.proc;
        let status = proc.status(task)?;
        let mut spaces = Vec::new();
        for space in SPACES {
            spaces.push(proc.link(task, &format!("ns/{space}"))?);
        }
        let key = Key {
            uids: status.uids,
            gids: status.gids,
            groups: status.groups.clone(),
            permitted: status.permitted,
            limit: status.limit,
            no_gain: status.no_gain.clone(),
            filter: status.filter.clone(),
            root: proc.link(task, "root")?,
            spaces,
        };
        Ok((key, status))
    }

    fn sort_process(
        &self,
        pid: u32,
        role: &'static str,
        kinds: &mut Vec<Kind>,
    ) -> Result<(), Fail> {
        let first = Task::first(pid);
        let (own, status) = self.key(first)?;
        let mut add = |key: Key, status: Status, task: Task, alike: bool| {
            let at = kinds.iter().position(|k| k.role == role && k.key == key);
            let at = at.unwrap_or_else(|| {
                kinds.push(Kind {
                    role,
                    key,
                    status,
                    tasks: Vec::new(),
                    tables: Vec::new(),
                });
                kinds.len() - 1
            });
            if alike {
                kinds[at].tables.push(task);
            } else {
                kinds[at].tasks.push(task);
            }
        };
        add(own.clone(), status, first, false);
        for name in self.sources.proc.names(first, "task")? {
            let Ok(tid) = name.parse() else {
                return Err(Fail::Trouble(format!(
                    "process {pid}: unknown thread {name:?}"
                )));
            };
            let task = Task { pid, tid };
            if task.is_first() {
                continue;
            }
            match self.key(task) {
                Ok((key, status)) if key != own => add(key, status, task, false),
                // An error of the question counts as a table of its own, which is then read too.
                Ok((key, status)) if !sys::same_files(pid, tid).unwrap_or(false) => {
                    add(key, status, task, true);
                }
                Ok(_) | Err(Fail::Ended) => {}
                Err(fail) => return Err(fail),
            }
        }
        Ok(())
    }

    /// The kinds of the processes of the unit. A new process of the service is root until it changes
    /// its account, for a moment. What still looks odd after a second counts.
    fn settled(
        &self,
        unit: &Unit,
        pids: &[u32],
        missing: &mut Vec<String>,
        odd: impl Fn(&Kind) -> bool,
    ) -> Vec<Kind> {
        let mut found = Vec::new();
        let mut kinds = self.kinds(unit.main, pids, &mut found);
        for _ in 0..4 {
            let was: Vec<(Key, Task)> = kinds
                .iter()
                .filter(|k| odd(k))
                .flat_map(|k| k.tasks.iter().map(|t| (k.key.clone(), *t)))
                .collect();
            if was.is_empty() || self.left() < LEAST {
                break;
            }
            thread::sleep(Duration::from_secs(1));
            found.clear();
            match self.members(unit) {
                Ok(pids) => kinds = self.kinds(unit.main, &pids, &mut found),
                Err(e) => {
                    found.push(e);
                    break;
                }
            }
            let stays = |k: &Kind| {
                let mut tasks = k.tasks.iter();
                tasks.any(|t| was.iter().any(|(key, task)| *key == k.key && task == t))
            };
            if kinds.iter().any(stays) {
                break;
            }
        }
        missing.append(&mut found);
        kinds
    }

    /// Every other process of the system. One whose group cannot be read is never taken for one of
    /// the service.
    fn others(&self, unit: &Unit, own: &[u32], missing: &mut Vec<String>) -> BTreeMap<u32, Status> {
        let proc = &self.sources.proc;
        let mut others = BTreeMap::new();
        let names = match fs::read_dir(proc.root()) {
            Ok(names) => names,
            Err(e) => {
                missing.push(format!("{}: {e}", proc.root().display()));
                return others;
            }
        };
        let this = [std::process::id(), std::os::unix::process::parent_id()];
        for name in names {
            let name = match name {
                Ok(name) => name.file_name(),
                Err(e) => {
                    missing.push(format!("{}: {e}", proc.root().display()));
                    break;
                }
            };
            let Some(pid) = name.to_str().and_then(|n| n.parse().ok()) else {
                continue;
            };
            if own.contains(&pid) || this.contains(&pid) {
                continue;
            }
            let task = Task::first(pid);
            let status = match proc.status(task) {
                Ok(status) => status,
                Err(Fail::Ended) => continue,
                Err(Fail::Trouble(e)) => {
                    missing.push(e);
                    continue;
                }
            };
            // A thread of the kernel.
            if !status.memory {
                continue;
            }
            match proc.groups(task) {
                // One of the service that started a moment ago.
                Ok(groups) if groups.iter().any(|g| belongs(g, &unit.control_group)) => continue,
                Ok(_) => {}
                Err(Fail::Ended) => continue,
                Err(Fail::Trouble(e)) => missing.push(e),
            }
            others.insert(pid, status);
        }
        others
    }

    fn one(&self) -> Try {
        let mut result = Try::default();
        let unit = match self.unit() {
            Ok(unit) => unit,
            Err(e) => {
                result.missing.push(e);
                return result;
            }
        };
        let own = match self.members(&unit) {
            Ok(own) => own,
            Err(e) => {
                result.missing.push(e);
                return result;
            }
        };
        if own.is_empty() {
            result.no_process = true;
            return result;
        }
        if let Err(e) = self.look_around(&unit, &own, &mut result) {
            result.missing.push(e);
        }
        result
    }

    fn look_around(&self, unit: &Unit, own: &[u32], result: &mut Try) -> Result<(), String> {
        let missing = &mut result.missing;
        let report = &mut result.report;
        let want = self.wanted_calls()?;
        let names = Accounts::read(&self.sources)?;
        let memory = sys::shared_memory_device()?;
        let mut system = BTreeMap::new();
        for folder in TEMPORARY {
            match fs::metadata(folder) {
                Ok(f) => _ = system.insert(folder.to_string(), (f.dev(), f.ino())),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("{folder}: {e}")),
            }
        }
        let system_spaces = SPACES
            .iter()
            .map(|space| {
                self.sources
                    .proc
                    .link(Task::first(1), &format!("ns/{space}"))
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| match e {
                Fail::Ended => "the first process has ended".to_string(),
                Fail::Trouble(e) => e,
            })?;
        let main = Task::first(unit.main);
        let main_mounts = match self.sources.proc.parsed(main, "mountinfo", proc::mounts) {
            Ok(mounts) => mounts.iter().map(|m| m.id).collect::<Vec<_>>(),
            Err(Fail::Ended) => return Err("the service has no main process".to_string()),
            Err(Fail::Trouble(e)) => return Err(e),
        };

        let mut kinds = self.settled(unit, own, missing, root_beside_main);
        let root_main = kinds.iter().any(|k| k.role == MAIN && k.status.uid() == 0);
        let others = self.others(unit, own, missing);
        let seen = kinds.clone();
        // The start and stop commands of root live shortly, so nobody sees them here. One look as
        // root with the upper limit of the unit stands for them.
        if let Some(main) = kinds.iter().find(|k| k.role == MAIN).filter(|_| !root_main) {
            let mut start = main.clone();
            start.role = START;
            start.status.name = "start-command".to_string();
            start.status.uids = [0; 4];
            start.status.gids = [0; 4];
            start.status.groups = vec![0];
            start.status.permitted = start.status.limit;
            start.tables.clear();
            kinds.push(start);
        }
        let _ = writeln!(
            report,
            "## {}: {} processes, {} looks",
            self.service.unit(self.release),
            own.len(),
            kinds.len()
        );
        describe_unit(report, &unit.facts);

        let context = Context {
            unit,
            names: &names,
            memory,
            main_mounts: &main_mounts,
            system: &system,
            system_spaces: &system_spaces,
            others: &others,
        };
        let mut roles = Vec::new();
        for kind in &kinds {
            match self.observe(kind, &context, report) {
                Ok(facts) => {
                    let title = facts.title();
                    let view = &facts.view;
                    let list = |q: &String| format!("{title}: could not list {q}");
                    missing.extend(view.unlisted.iter().map(list));
                    missing.extend(view.troubles.iter().map(|q| format!("{title}: {q}")));
                    roles.push(facts);
                }
                Err(e) => missing.push(format!("{} {}: {e}", kind.role, kind.status.name)),
            }
        }

        // A kind of process that came up during the look, or a role of the list that did not run.
        let now = self.members(unit)?;
        let new = |k: &Kind| came_up(&seen, k);
        for kind in self
            .settled(unit, &now, missing, new)
            .iter()
            .filter(|k| new(k))
        {
            missing.push(format!(
                "a new kind of process came up during the look: {}({})",
                kind.status.name,
                names.account(kind.status.uid())
            ));
        }
        let service = self.service.key();
        missing.extend(judge::unseen(self.list, service, &roles, root_main)?);
        result.verdict = judge::judge(self.list, service, &want, &unit.facts, &roles)?;
        Ok(())
    }

    /// The open files and the mappings of every process of one kind.
    fn open_files(&self, kind: &Kind, context: &Context) -> Result<Handles, String> {
        let proc = &self.sources.proc;
        let mut handles = Handles::default();
        for task in kind.tasks.iter().chain(&kind.tables) {
            let read = handles
                .read_files(proc, *task, context.main_mounts)
                .and_then(|()| {
                    // The memory belongs to the process, and not to one of its threads.
                    let process = Task::first(task.pid);
                    handles.read_mappings(proc, process, context.main_mounts, context.memory)
                });
            if let Err(Fail::Trouble(e)) = read {
                return Err(e);
            }
        }
        Ok(handles)
    }

    /// Sorts the open files that give more than the account has. A file that was closed during the
    /// look counts no more. One that its holders no longer have can be open at another number or in
    /// another process, so the open files of the kind are read again before it counts as closed.
    fn after_the_look<'h>(
        &self,
        kind: &Kind,
        handles: &'h Handles,
        own: &[usize],
        context: &Context,
    ) -> Result<AfterLook<'h>, String> {
        let mut after = AfterLook::default();
        let mut gone = Vec::new();
        for (i, (file, holders)) in handles.files.iter().enumerate() {
            if own.contains(&i) {
                continue;
            }
            if still_open(&self.sources.proc, file, holders) {
                after.open.push(file);
            } else {
                gone.push(file);
            }
        }
        if gone.is_empty() {
            return Ok(after);
        }
        let mut missing = Vec::new();
        let pids = self.members(context.unit)?;
        let kinds = self.settled(context.unit, &pids, &mut missing, root_beside_main);
        if !missing.is_empty() {
            return Err(missing.join(", "));
        }
        let now = match kinds.iter().find(|k| alike(k, kind)) {
            Some(kind) => self.open_files(kind, context)?,
            None => Handles::default(),
        };
        for file in gone {
            match now.find(file) {
                Found::Same => after.open.push(file),
                Found::Changed => after.moved.push(format!(
                    "{} is open in another way than before the look",
                    file.text()
                )),
                Found::Closed => after.closed.push(file.text()),
            }
        }
        Ok(after)
    }

    /// Looks from inside at one kind of process.
    fn observe(
        &self,
        kind: &Kind,
        context: &Context,
        report: &mut String,
    ) -> Result<RoleFacts, String> {
        let mut handles = Handles::default();
        if kind.role != START {
            handles = self.open_files(kind, context)?;
        }
        let files: Vec<&OpenFile> = handles.files.keys().collect();
        let mut facts = None;
        // A process can end during the look. One of the same kind will do.
        for task in kind.tasks.iter().take(ALIKE) {
            match self.look(kind, *task, &files, context) {
                Ok(found) => {
                    facts = Some(found);
                    break;
                }
                Err(Fail::Ended) => {}
                Err(Fail::Trouble(e)) => return Err(e),
            }
        }
        let mut facts = facts.ok_or("each process of this kind ended during the look")?;
        let after = self.after_the_look(kind, &handles, &facts.view.own, context)?;
        facts.view.troubles.extend(after.moved);
        let mut closed = after.closed;
        for file in after.open {
            if file.mapped {
                facts.mapped.push(file.text());
            } else {
                facts.files.push(file.text());
            }
        }
        facts.handles = handles.other.keys().cloned().collect();
        for texts in [&mut facts.files, &mut facts.mapped, &mut closed] {
            texts.sort();
            texts.dedup();
        }
        describe(report, &facts, kind, &files, &closed, &handles, context);
        Ok(facts)
    }

    fn look(
        &self,
        kind: &Kind,
        task: Task,
        files: &[&OpenFile],
        context: &Context,
    ) -> Result<RoleFacts, Fail> {
        let proc = &self.sources.proc;
        let who = &kind.status;
        let mounts = proc::in_view(&proc.parsed(task, "mountinfo", proc::mounts)?);
        let tables = proc.tables(task)?;
        let read = |e: String| proc.fail(task, "net", &io::Error::other(e));
        let ports = proc::ports(&tables).map_err(read)?;
        let names = proc::names(&tables["unix"]).map_err(read)?;
        let question = serde_json::json!({
            "task": task,
            "who": who,
            "files": files,
            "root": kind.key.root,
            "mounts": mounts,
            "others": context.others.keys().collect::<Vec<_>>(),
            "system": context.system,
        });
        let view = self
            .ask(&question)
            .map_err(|e| proc.fail(task, "root", &io::Error::other(e)))?;
        let name = |pid: &u32| context.others.get(pid).map(|s| s.name.clone());
        let mut groups: BTreeSet<u32> = who.gids.into_iter().collect();
        groups.extend(&who.groups);
        let accounts: BTreeSet<u32> = who.uids.into_iter().collect();
        let shared = SPACES
            .iter()
            .zip(&kind.key.spaces)
            .zip(context.system_spaces);
        Ok(RoleFacts {
            role: kind.role,
            accounts: accounts.iter().map(|u| context.names.account(*u)).collect(),
            groups: groups.iter().map(|g| context.names.group(*g)).collect(),
            root: kind.key.root.clone(),
            mounts,
            ports,
            names: names.reachable,
            spaces: shared
                .filter(|((_, own), system)| own == system)
                .map(|((space, _), _)| (*space).to_string())
                .collect(),
            signals: context
                .others
                .values()
                .filter(|other| who.may_signal(other))
                .map(|other| format!("{}({})", other.name, context.names.account(other.uid())))
                .collect(),
            processes: view.processes.iter().filter_map(name).collect(),
            files: Vec::new(),
            mapped: Vec::new(),
            handles: Vec::new(),
            status: who.clone(),
            view,
        })
    }

    /// One look in a child, with a time limit: a folder on a dead network never holds the caller.
    fn ask(&self, question: &serde_json::Value) -> Result<View, String> {
        let program = std::env::current_exe().map_err(|e| format!("this program: {e}"))?;
        let mut command = Command::new(program);
        command.arg("look");
        let ended = run(&mut command, question.to_string().into_bytes(), self.left())
            .map_err(|e| format!("the look: {e}"))?;
        if ended.code != Some(0) {
            return Err(format!("the look: {}", ended.errors()));
        }
        serde_json::from_slice(&ended.stdout).map_err(|e| format!("the look: {e}"))
    }

    /// The whole inventory: its report and its exit code.
    pub fn take(&self) -> (String, i32) {
        let start = Instant::now();
        let pause = Duration::from_secs(1);
        let (last, tries) = again(self.end, pause, || self.one(), |t| !t.missing.is_empty());
        let name = self.service.unit(self.release);
        let mut report = last.report;
        let seconds = start.elapsed().as_secs_f32();
        let _ = writeln!(report, "\nlook took {seconds:.2} s, try {tries}");
        if last.no_process {
            let _ = writeln!(report, "RESULT {name} NO PROCESS");
            return (report, NO_PROCESS);
        }
        let (word, code) = if !last.missing.is_empty() {
            let more = match last.verdict.len() {
                0 => String::new(),
                n => format!(", and NOT ON THE LIST: {n}"),
            };
            (format!("NOT COMPLETE{more}"), NOT_COMPLETE)
        } else if last.verdict.is_empty() {
            ("ALL ON THE LIST".to_string(), CLEAN)
        } else {
            let word = format!("NOT ON THE LIST: {}", last.verdict.len());
            (word, NOT_CLEAN)
        };
        let _ = writeln!(report, "RESULT {name} {word}");
        for text in &last.missing {
            let _ = writeln!(report, "  ? {}", plain(text));
        }
        for text in &last.verdict {
            let _ = writeln!(report, "  ! {}", plain(text));
        }
        (report, code)
    }
}

/// Whether no look has seen a kind of process, because it came up afterwards.
fn came_up(seen: &[Kind], kind: &Kind) -> bool {
    !seen.iter().any(|k| alike(k, kind))
}

fn alike(a: &Kind, b: &Kind) -> bool {
    a.role == b.role && a.key == b.key
}

/// A new process of the service is root until it changes its account.
fn root_beside_main(kind: &Kind) -> bool {
    kind.role != MAIN && kind.key.uids.contains(&0)
}

/// Whether a control group is the one of the unit or lies below it.
fn belongs(group: &str, unit: &str) -> bool {
    !unit.is_empty()
        && group
            .strip_prefix(unit)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

fn group_members(top: &Path) -> Result<Vec<u32>, String> {
    let mut members = Vec::new();
    let mut open = vec![top.to_path_buf()];
    while let Some(folder) = open.pop() {
        let failed = |e: io::Error| format!("{}: {e}", folder.display());
        let read = || -> io::Result<(String, Vec<PathBuf>)> {
            let mut below = Vec::new();
            for entry in fs::read_dir(&folder)? {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    below.push(entry.path());
                }
            }
            Ok((fs::read_to_string(folder.join("cgroup.procs"))?, below))
        };
        match read() {
            Ok((text, below)) => {
                for line in text.lines() {
                    members.push(line.parse().map_err(|e| failed(io::Error::other(e)))?);
                }
                open.extend(below);
            }
            // The group went away with its last process.
            Err(e) if e.kind() == io::ErrorKind::NotFound && !folder.exists() => {}
            Err(e) => return Err(failed(e)),
        }
    }
    Ok(members)
}

/// Processes that came or went during the look: tries again while there is time, at most
/// [`TRIES`] times in all. Gives the last result and the number of tries.
fn again<T>(
    end: Instant,
    pause: Duration,
    mut one: impl FnMut() -> T,
    incomplete: impl Fn(&T) -> bool,
) -> (T, u32) {
    let mut tries = 1;
    loop {
        let result = one();
        if !incomplete(&result) || tries == TRIES || Instant::now() + LEAST >= end {
            return (result, tries);
        }
        thread::sleep(pause);
        tries += 1;
    }
}

/// Runs the inventory as a child and holds its time limit. A child that does not answer, or that
/// ends in any other way than with a result, counts as not complete.
pub fn supervise(command: &mut Command, limit: Duration) -> (String, i32) {
    let trouble = |e: String| {
        (
            format!("RESULT NOT COMPLETE\n  ? {}\n", plain(&e)),
            NOT_COMPLETE,
        )
    };
    match run(command, Vec::new(), limit) {
        Ok(ended) => match ended.code {
            Some(code @ (CLEAN | NOT_CLEAN | NO_PROCESS | NOT_COMPLETE))
                if ended.text().contains("\nRESULT ") =>
            {
                (ended.text(), code)
            }
            _ => trouble(format!(
                "the inventory ended without a result: {}",
                ended.errors()
            )),
        },
        Err(e) => trouble(e.to_string()),
    }
}

/// The end of an inventory that starts now, a moment before its supervisor stops it.
pub fn end_of(limit: Duration) -> Instant {
    Instant::now() + limit.saturating_sub(MARGIN)
}

struct Accounts {
    accounts: BTreeMap<u32, String>,
    groups: BTreeMap<u32, String>,
}

impl Accounts {
    fn read(sources: &Sources) -> Result<Self, String> {
        let read = |path: &Path| match fs::read(path) {
            Ok(text) => Ok(proc::accounts(&String::from_utf8_lossy(&text))),
            Err(e) => Err(format!("{}: {e}", path.display())),
        };
        Ok(Self {
            accounts: read(&sources.accounts)?,
            groups: read(&sources.groups)?,
        })
    }

    fn account(&self, uid: u32) -> String {
        self.accounts.get(&uid).cloned().unwrap_or(uid.to_string())
    }

    fn group(&self, gid: u32) -> String {
        self.groups.get(&gid).cloned().unwrap_or(gid.to_string())
    }
}

/// The open files that give more than the account has, as they are after a look.
#[derive(Debug, Default)]
struct AfterLook<'h> {
    open: Vec<&'h OpenFile>,
    /// Files that are open in another way than before the look. The look is then not complete.
    moved: Vec<String>,
    closed: Vec<String>,
}

/// What every look of one try shares.
struct Context<'a> {
    unit: &'a Unit,
    names: &'a Accounts,
    memory: (u32, u32),
    main_mounts: &'a [u64],
    system: &'a BTreeMap<String, (u64, u64)>,
    system_spaces: &'a [String],
    others: &'a BTreeMap<u32, Status>,
}

fn joined<T: AsRef<str>>(things: impl IntoIterator<Item = T>, between: &str) -> String {
    let things: Vec<String> = things.into_iter().map(|t| plain(t.as_ref())).collect();
    if things.is_empty() {
        "none".to_string()
    } else {
        things.join(between)
    }
}

fn describe_unit(report: &mut String, unit: &UnitFacts) {
    let settings = unit.settings.iter().map(|(k, v)| match v.as_str() {
        "" => format!("{k}=(empty)"),
        v => format!("{k}={}", v.replace(' ', ",")),
    });
    for (name, text) in [
        (
            "commands outside the lock, as root",
            joined(&unit.outside, " || "),
        ),
        ("settings", joined(settings, " ")),
        ("calls in the setting", unit.filter.len().to_string()),
        ("calls to watch", joined(unit.watched(), " ")),
    ] {
        let _ = writeln!(report, "{name}: {text}");
    }
}

/// Prints everything that a look has seen, also what nothing compares.
fn describe(
    report: &mut String,
    facts: &RoleFacts,
    kind: &Kind,
    files: &[&OpenFile],
    closed: &[String],
    handles: &Handles,
    context: &Context,
) {
    let view = &facts.view;
    let who = &facts.status;
    let own: BTreeSet<String> = view
        .own
        .iter()
        .filter_map(|i| files.get(*i))
        .map(|f| f.text())
        .collect();
    let counted = |things: &BTreeMap<String, usize>| {
        let things: Vec<String> = things.iter().map(|(k, n)| format!("{k}: {n}")).collect();
        joined(things, " | ")
    };
    let same: Vec<String> = context
        .others
        .values()
        .filter(|o| {
            o.permitted & !who.permitted == 0 && (who.has("setuid") || o.uid() == who.uid())
        })
        .map(|o| format!("{}({})", o.name, context.names.account(o.uid())))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let _ = writeln!(
        report,
        "\n# {}, {} alike: account {}, groups {}, may not gain rights: {}, filter mode: {}",
        plain(&facts.title()),
        kind.tasks.len(),
        joined(&facts.accounts, " "),
        joined(&facts.groups, " "),
        who.no_gain,
        who.filter
    );
    for (name, text) in [
        (
            "open files, no more than the account may do itself",
            joined(own, " | "),
        ),
        ("open files that give more", joined(&facts.files, " | ")),
        ("mapped files that give more", joined(&facts.mapped, " | ")),
        ("closed again during the look", joined(closed, " | ")),
        (
            "open files without a path, all alike",
            counted(&handles.other),
        ),
        ("shared memory without a file", counted(&handles.memory)),
        ("root folder", plain(&facts.root)),
        (
            "shares with the system",
            joined(facts.spaces.iter().chain(&view.same_folders), " | "),
        ),
        ("ports in reach", joined(&facts.ports, " | ")),
        ("socket names without a path", joined(&facts.names, " | ")),
        ("rights", joined(rights(who.permitted), " ")),
        ("upper limit", joined(rights(who.limit), " ")),
        (
            "can change to",
            (if who.has("setuid") {
                "any account"
            } else {
                "none"
            })
            .to_string(),
        ),
        (
            "other processes with rights not above its own",
            joined(same, " | "),
        ),
        ("may send a signal to", joined(&facts.signals, " | ")),
        ("other processes in view", joined(&facts.processes, " | ")),
        (
            "of these, root folder readable",
            view.readable_roots.len().to_string(),
        ),
        (
            "kernel folders in view",
            joined(&view.kernel_folders, " | "),
        ),
        ("could not be listed", joined(&view.unlisted, " | ")),
        (
            "names that went away during the look",
            view.gone.to_string(),
        ),
        (
            "writable folders, topmost",
            joined(&view.writable_folders, " | "),
        ),
        (
            "writable files elsewhere",
            joined(&view.writable_files, " | "),
        ),
        (
            "writable and programs may start",
            joined(facts.startable(), " | "),
        ),
        ("socket files", joined(&view.sockets, " | ")),
        ("named pipes", joined(&view.pipes, " | ")),
        (
            "replaced by an empty stand-in",
            joined(&view.stand_ins, " | "),
        ),
        ("devices", joined(&view.devices, " | ")),
        ("things of an unknown type", joined(&view.unknown, " | ")),
    ] {
        let _ = writeln!(report, "{name}: {text}");
    }
    let _ = writeln!(report, "mounts:");
    for m in &facts.mounts {
        let mark = |is: bool, yes: &'static str, no: &'static str| if is { yes } else { no };
        let _ = writeln!(
            report,
            "    {} {} {} {} {} {}",
            plain(&m.point),
            plain(&m.kind),
            mark(m.writable, "rw", "ro"),
            mark(m.programs, "exec", "noexec"),
            mark(m.suid, "suid", "nosuid"),
            mark(m.devices, "dev", "nodev")
        );
    }
    let _ = writeln!(report, "programs may start in:");
    for (folder, names) in &view.programs {
        let names = joined(names, " ");
        let _ = writeln!(report, "    {}: {names}", plain(folder));
    }
    let _ = writeln!(report, "names in view:");
    for (folder, names) in &view.names {
        let names = match names {
            Some(names) => joined(names, " "),
            None => "not there".to_string(),
        };
        let _ = writeln!(report, "    {folder}: {names}");
    }
}

/// Made-up sources for the tests of this module and of its parts.
#[cfg(test)]
pub mod testing {
    use std::path::{Path, PathBuf};
    use std::{fs, process};

    use super::proc::Proc;

    /// A folder that stands for `/proc`. It is removed at the end of the test.
    pub struct Tree(PathBuf);

    impl Tree {
        pub fn new(name: &str) -> Self {
            let folder = std::env::temp_dir().join(format!("lock-lab-{}-{name}", process::id()));
            fs::create_dir_all(&folder).unwrap();
            Self(folder)
        }

        pub fn proc(&self) -> Proc {
            Proc::at(&self.0)
        }

        pub fn path(&self, name: &str) -> PathBuf {
            let path = self.0.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            path
        }

        pub fn write(&self, name: &str, text: &str) {
            fs::write(self.path(name), text).unwrap();
        }

        /// A folder in place of a file gives an error to every account, root included.
        pub fn unreadable(&self, name: &str) {
            let path = self.path(name);
            let _ = fs::remove_file(&path);
            fs::create_dir_all(path).unwrap();
        }

        pub fn link(&self, name: &str, goal: &Path) {
            let path = self.path(name);
            let _ = fs::remove_file(&path);
            std::os::unix::fs::symlink(goal, path).unwrap();
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    pub fn status_text(name: &str, uid: u32, rights: u64) -> String {
        format!(
            "Name:\t{name}\nState:\tS (sleeping)\nPPid:\t1\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n\
             Gid:\t{uid}\t{uid}\t{uid}\t{uid}\nGroups:\t{uid} \nVmSize:\t 100 kB\n\
             CapPrm:\t{rights:016x}\nCapBnd:\t{rights:016x}\nNoNewPrivs:\t1\nSeccomp:\t2\n"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{Tree, status_text};
    use super::*;

    const DEBIAN: &Release = &crate::services::RELEASES[0];

    fn inventory<'a>(tree: &Tree, list: &'a List, systemctl: &str) -> Inventory<'a> {
        let words = ["sh", "-c", systemctl, "systemctl"];
        Inventory {
            sources: Sources {
                proc: tree.proc(),
                control_groups: tree.path("groups"),
                systemctl: words.map(str::to_string).to_vec(),
                ..Sources::default()
            },
            service: Service::Nginx,
            release: DEBIAN,
            list,
            end: Instant::now() + Duration::from_secs(30),
        }
    }

    const SHOW: &str = "echo ControlGroup=/a.service; echo MainPID=7; echo SystemCallFilter=read;";

    #[test]
    fn an_error_of_systemctl_is_not_complete() {
        let tree = Tree::new("systemctl");
        let list = List::tracked().unwrap();
        let unit = |script: &str| inventory(&tree, &list, script).unit();
        assert_eq!(unit(SHOW).unwrap().main, 7);
        let cat = format!("[ $1 = cat ] && {{ echo no unit >&2; exit 1; }}; {SHOW}");
        let error = unit(&cat).unwrap_err();
        assert!(
            error.contains("cat nginx.service: exit code 1: no unit"),
            "{error}"
        );
        let result = inventory(&tree, &list, &cat).one();
        assert_eq!(result.missing, [error]);
        // An answer without a line that every systemd has.
        assert!(unit("echo MainPID=7").unwrap_err().contains("ControlGroup"));
    }

    #[test]
    fn a_process_with_an_unreadable_group_is_not_one_of_the_service() {
        let tree = Tree::new("others");
        let list = List::tracked().unwrap();
        // Linux gives no process such a high number, so none of these is the test itself.
        for (pid, group) in [
            (5_000_007, "/a.service"),
            (5_000_008, "/a.service/sub"),
            (5_000_009, "/a.service2"),
        ] {
            tree.write(&format!("{pid}/status"), &status_text("p", 5, 0));
            tree.write(&format!("{pid}/cgroup"), &format!("0::{group}\n"));
        }
        tree.write("5000010/status", &status_text("p", 5, 0));
        tree.unreadable("5000010/cgroup");
        // A process that has ended and still has its number gives errors too.
        tree.write(
            "5000011/status",
            &status_text("p", 5, 0).replace("S (", "Z ("),
        );
        let unit = Unit {
            control_group: "/a.service".to_string(),
            ..Unit::default()
        };
        let mut missing = Vec::new();
        let others = inventory(&tree, &list, "").others(&unit, &[5_000_007], &mut missing);
        assert_eq!(
            others.into_keys().collect::<Vec<_>>(),
            [5_000_009, 5_000_010]
        );
        assert_eq!(missing.len(), 1, "{missing:?}");
        assert!(missing[0].contains("5000010/cgroup"));
    }

    #[test]
    fn a_process_that_outlives_its_first_thread_is_not_complete() {
        let tree = Tree::new("first-thread");
        let list = List::tracked().unwrap();
        // Linux gives no process such a high number, so this is not the test itself.
        let pid = 5_000_012;
        let ended = status_text("p", 0, 0).replace("S (sleeping)", "Z (zombie)");
        tree.write(&format!("{pid}/status"), &ended);
        tree.write(&format!("{pid}/task/{pid}/status"), &ended);
        let inventory = inventory(&tree, &list, "");
        let missing = || {
            let (mut own, mut other) = (Vec::new(), Vec::new());
            assert!(inventory.kinds(7, &[pid], &mut own).is_empty());
            let others = inventory.others(&Unit::default(), &[], &mut other);
            assert!(others.is_empty(), "{others:?}");
            [own, other]
        };
        assert_eq!(missing(), [[""; 0]; 2]);
        // Now another thread of the process still runs.
        let live = format!("{pid}/task/5000013/status");
        tree.write(&live, &status_text("p", 0, 0));
        for part in missing() {
            assert_eq!(part.len(), 1, "{part:?}");
            assert!(part[0].contains("5000012/status"), "{part:?}");
        }
    }

    #[test]
    fn the_processes_of_groups_below_the_unit_belong_to_it() {
        let tree = Tree::new("members");
        let list = List::tracked().unwrap();
        tree.write("groups/a.service/cgroup.procs", "7\n8\n");
        tree.write("groups/a.service/sub/cgroup.procs", "9\n");
        let unit = Unit {
            control_group: "/a.service".to_string(),
            ..Unit::default()
        };
        let inventory = inventory(&tree, &list, "");
        assert_eq!(inventory.members(&unit), Ok(vec![7, 8, 9]));
        tree.unreadable("groups/a.service/sub/cgroup.procs");
        assert!(inventory.members(&unit).unwrap_err().contains("sub"));
    }

    #[test]
    fn a_command_with_a_plus_is_outside_the_lock() {
        let unit = "# /a\n[Service]\nExecStartPre=+/bin/old\nExecStart=/bin/a \\\n# text\n  +b\n\
                    # /b\n[Service]\nExecStartPre=\nExecStartPre = -+/bin/c \\\n  d\n\
                    ExecStop=/bin/e + f\n";
        assert_eq!(commands_outside(unit), ["ExecStartPre=-+/bin/c    d"]);
        // systemd reads the marks of each command on a line, and after it has taken away quotes and
        // escapes. An odd number of backslashes at the end joins two lines, an even one does not.
        let rows = [
            ("/bin/a ; +/bin/b x", &["+/bin/b x"][..]),
            (
                "+/bin/a x ; /bin/b ; ; -+/bin/c",
                &["+/bin/a x", "-+/bin/c"],
            ),
            ("\"+/bin/a\" x", &["\"+/bin/a\" x"]),
            ("-'+'/bin/a", &["-'+'/bin/a"]),
            ("\\x2b/bin/a", &["\\x2b/bin/a"]),
            ("\\053/bin/a", &["\\053/bin/a"]),
            ("/bin/a \\; +/bin/b", &[]),
            ("/bin/a ';' +/bin/b", &[]),
            ("/bin/a '; +/bin/b'", &[]),
            ("/bin/a x; +/bin/b", &[]),
            ("/bin/a \\\\\nExecStop=+/bin/b", &["+/bin/b"]),
        ];
        let wrong = rows.iter().filter_map(|(value, outside)| {
            let found = commands_outside(&format!("ExecStop={value}\n"));
            let wanted: Vec<_> = outside.iter().map(|c| format!("ExecStop={c}")).collect();
            (found != wanted).then_some((value, found))
        });
        assert_eq!(wrong.collect::<Vec<_>>(), []);
        // With this old setting, only the commands of `ExecStart` have the lock.
        let unit = |value: &str| {
            let text = "ExecStart=/bin/a\nExecStop=/bin/b\nPermissionsStartOnly=no\n";
            commands_outside(&format!("{text}PermissionsStartOnly = {value}\n"))
        };
        assert_eq!(unit("yes"), ["ExecStop=/bin/b"]);
        assert_eq!(unit("no"), [""; 0]);
    }

    #[test]
    fn a_kind_that_came_up_during_the_look_is_new() {
        let tree = Tree::new("new-kind");
        let list = List::tracked().unwrap();
        let process = |pid: u32, uid: u32| {
            tree.write(&format!("{pid}/status"), &status_text("p", uid, 0));
            tree.path(&format!("{pid}/task/{pid}/status"));
            tree.link(&format!("{pid}/root"), Path::new("/"));
            for space in SPACES {
                tree.link(&format!("{pid}/ns/{space}"), Path::new("a"));
            }
        };
        let inventory = inventory(&tree, &list, "");
        let kinds = |pids: &[u32]| {
            let mut missing = Vec::new();
            let kinds = inventory.kinds(7, pids, &mut missing);
            assert!(missing.is_empty(), "{missing:?}");
            kinds
        };
        for (pid, uid) in [(7, 0), (8, 5), (9, 5), (10, 6), (11, 0)] {
            process(pid, uid);
        }
        let seen = kinds(&[7, 8]);
        let new = |pids: &[u32]| -> Vec<u32> {
            let now = kinds(pids);
            let new = now.iter().filter(|k| came_up(&seen, k));
            new.flat_map(|k| k.tasks.iter().map(|t| t.pid)).collect()
        };
        // One more of a known kind, then another account, then a worker that is like the main
        // process.
        assert_eq!(new(&[7, 8, 9]), [0; 0]);
        assert_eq!(new(&[7, 8, 10]), [10]);
        assert_eq!(new(&[7, 8, 11]), [11]);
    }

    #[test]
    fn a_file_that_moved_during_the_look_is_not_closed() {
        let tree = Tree::new("moved");
        let list = List::tracked().unwrap();
        let process = |pid: u32| {
            tree.write(&format!("{pid}/status"), &status_text("p", 5, 0));
            tree.write(&format!("{pid}/maps"), "");
            tree.path(&format!("{pid}/task/{pid}/status"));
            tree.path(&format!("{pid}/fd/0"));
            tree.link(&format!("{pid}/root"), Path::new("/"));
            for space in SPACES {
                tree.link(&format!("{pid}/ns/{space}"), Path::new("a"));
            }
        };
        let open = |place: &str, file: &str, flags: &str| {
            let (pid, number) = place.split_once('/').unwrap();
            tree.link(&format!("{pid}/fd/{number}"), &tree.path(file));
            let info = format!("flags:\t{flags}\nmnt_id:\t40\n");
            tree.write(&format!("{pid}/fdinfo/{number}"), &info);
        };
        for file in ["stays", "number", "process", "changed", "closed"] {
            tree.write(file, "text");
        }
        for pid in [8, 9] {
            process(pid);
        }
        open("8/3", "stays", "0");
        open("8/4", "number", "0");
        open("8/5", "changed", "0");
        open("8/6", "closed", "0");
        open("9/3", "process", "0");
        tree.write("groups/a.service/cgroup.procs", "8\n9\n");

        let inventory = inventory(&tree, &list, "");
        let kinds = inventory.kinds(7, &[8, 9], &mut Vec::new());
        assert_eq!(kinds.len(), 1);
        let unit = Unit {
            control_group: "/a.service".to_string(),
            main: 7,
            ..Unit::default()
        };
        let context = Context {
            unit: &unit,
            names: &Accounts {
                accounts: BTreeMap::new(),
                groups: BTreeMap::new(),
            },
            memory: (0, 1),
            main_mounts: &[40],
            system: &BTreeMap::new(),
            system_spaces: &[],
            others: &BTreeMap::new(),
        };
        let handles = inventory.open_files(&kinds[0], &context).unwrap();
        assert_eq!(handles.files.len(), 5);

        // Two files get another number. One of them is now open to write. Process 9 ends, and a new
        // process of the same kind has its file.
        for number in [4, 5, 6] {
            fs::remove_file(tree.path(&format!("8/fd/{number}"))).unwrap();
        }
        open("8/14", "number", "0");
        open("8/15", "changed", "1");
        fs::remove_dir_all(tree.path("9/fd").parent().unwrap()).unwrap();
        process(10);
        open("10/3", "process", "0");
        tree.write("groups/a.service/cgroup.procs", "8\n10\n");

        let after = inventory
            .after_the_look(&kinds[0], &handles, &[], &context)
            .unwrap();
        let names = |texts: Vec<&str>| -> Vec<String> {
            let name = |text: &str| {
                let path = text.split(" (").next().unwrap_or_default();
                path.rsplit('/').next().unwrap_or_default().to_string()
            };
            texts.into_iter().map(name).collect()
        };
        let open = after.open.iter().map(|f| f.path.as_str()).collect();
        let mut open = names(open);
        open.sort();
        assert_eq!(open, ["number", "process", "stays"]);
        let closed = after.closed.iter().map(String::as_str).collect();
        assert_eq!(names(closed), ["closed"]);
        assert_eq!(after.moved.len(), 1, "{:?}", after.moved);
        assert!(after.moved[0].contains("changed"), "{:?}", after.moved);
    }

    #[test]
    fn a_child_that_does_not_answer_is_not_complete() {
        let sh = |script: &str| {
            let mut command = Command::new("sh");
            command.args(["-c", script]);
            command
        };
        let limit = Duration::from_millis(300);
        let (report, code) = supervise(&mut sh("sleep 60"), limit);
        assert_eq!(code, NOT_COMPLETE);
        assert!(report.contains("no answer"), "{report}");
        // An end without a result is no clean one.
        let long = Duration::from_secs(30);
        assert_eq!(supervise(&mut sh("exit 0"), long).1, NOT_COMPLETE);
        let good = "echo; echo RESULT a";
        assert_eq!(supervise(&mut sh(good), long).1, CLEAN);
    }

    #[test]
    fn an_eighth_new_try_does_not_start() {
        let far = Instant::now() + Duration::from_secs(600);
        let count = |end: Instant, good: u32| {
            let mut n = 0;
            let one = || {
                n += 1;
                n
            };
            again(end, Duration::ZERO, one, |n| *n != good).1
        };
        assert_eq!(count(far, 3), 3);
        assert_eq!(count(far, 100), 8);
        // Too little time for a new one.
        assert_eq!(count(Instant::now(), 100), 1);
    }
}
