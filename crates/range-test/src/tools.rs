//! The shared parts of the ported cases: the machines file and the distributions, the scratch
//! folder, the builds of the tree and of its changed copies, the gateway and executor processes,
//! the calls of the command line and the scratch scope files.
//!
//! The machines file, the scope edits and the source edits are pure functions with unit tests.
//! The builds, the processes and the calls use only the standard library.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

use serde::Deserialize;

/// A distribution of the range, as `--distribution` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Distribution {
    Debian13,
    Ubuntu2404,
    Debian12,
    Ubuntu2204,
}

impl Distribution {
    /// Every distribution, Debian 13 first: the order in which a case picks the first one.
    pub const ALL: [Distribution; 4] = [
        Distribution::Debian13,
        Distribution::Ubuntu2404,
        Distribution::Debian12,
        Distribution::Ubuntu2204,
    ];

    /// The name of `--distribution` and of the expected file: the value of `distribution` in
    /// the machines file with a `-` for its blank.
    pub fn flag(self) -> &'static str {
        match self {
            Distribution::Debian13 => "debian-13",
            Distribution::Ubuntu2404 => "ubuntu-24.04",
            Distribution::Debian12 => "debian-12",
            Distribution::Ubuntu2204 => "ubuntu-22.04",
        }
    }

    /// The value of `distribution` in the machines file.
    pub fn machines_value(self) -> &'static str {
        match self {
            Distribution::Debian13 => "debian 13",
            Distribution::Ubuntu2404 => "ubuntu 24.04",
            Distribution::Debian12 => "debian 12",
            Distribution::Ubuntu2204 => "ubuntu 22.04",
        }
    }

    pub fn from_flag(flag: &str) -> Option<Distribution> {
        Self::ALL.into_iter().find(|d| d.flag() == flag)
    }

    /// The distributions of a `--distribution` value, a comma-separated list, in the order of
    /// [`Distribution::ALL`]. An empty, unknown or repeated entry is an error.
    pub fn from_list(list: &str) -> Result<Vec<Distribution>, String> {
        let mut named = Vec::new();
        for entry in list.split(',') {
            let distribution = Self::from_flag(entry).ok_or_else(|| {
                let known = Self::ALL.map(Self::flag).join(", ");
                format!("unknown distribution {entry:?}: one or more of {known}")
            })?;
            if named.contains(&distribution) {
                return Err(format!("the distribution {entry} is given twice"));
            }
            named.push(distribution);
        }
        Ok(Self::ALL
            .into_iter()
            .filter(|d| named.contains(d))
            .collect())
    }

    fn from_machines_value(value: &str) -> Option<Distribution> {
        Self::ALL.into_iter().find(|d| d.machines_value() == value)
    }
}

/// The distributions of a run: those of `--distribution`, or all of them.
pub fn chosen(list: Option<&[Distribution]>) -> Vec<Distribution> {
    list.unwrap_or(&Distribution::ALL).to_vec()
}

/// The message of a case that needs the machine, which is outside the chosen distributions.
fn skip_message(machine: &str, chosen: &[Distribution]) -> String {
    let flags: Vec<&str> = chosen.iter().map(|d| d.flag()).collect();
    format!("{machine} is not in --distribution {}", flags.join(","))
}

/// The role of a range machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Default,
    Clean,
    Planted,
}

impl Role {
    fn from_name(name: &str) -> Option<Role> {
        match name {
            "default" => Some(Role::Default),
            "clean" => Some(Role::Clean),
            "planted" => Some(Role::Planted),
            _ => None,
        }
    }
}

/// One machine of the machines file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    pub name: String,
    pub role: Role,
    pub distribution: Distribution,
    /// The machine's own loopback address. Every planted machine has one.
    pub address: Option<String>,
}

#[derive(Deserialize)]
struct MachinesFile {
    #[serde(default)]
    machine: Vec<MachineEntry>,
}

/// The keys of a `[[machine]]` that the cases read. `range/up.sh` checks the others.
#[derive(Deserialize)]
struct MachineEntry {
    name: String,
    role: String,
    distribution: String,
    address: Option<String>,
}

/// Whether the text is `127.0.0.<n>` with n from 2 to 254, the address form of a planted machine.
fn planted_address(address: &str) -> bool {
    address
        .strip_prefix("127.0.0.")
        .filter(|n| !n.is_empty() && n.len() <= 3 && n.bytes().all(|c| c.is_ascii_digit()))
        .and_then(|n| n.parse::<u16>().ok())
        .is_some_and(|n| (2..=254).contains(&n))
}

/// The machines of the machines file, in file order. A machine with an unknown role or
/// distribution, a planted machine without an address of the form `127.0.0.<n>` (n from 2 to
/// 254), or a file with no machine is an error.
pub fn load_machines(text: &str) -> Result<Vec<Machine>, String> {
    let file: MachinesFile =
        toml::from_str(text).map_err(|e| format!("the machines file does not parse: {e}"))?;
    if file.machine.is_empty() {
        return Err("the machines file has no machine".to_string());
    }
    file.machine
        .into_iter()
        .map(|m| {
            let role = Role::from_name(&m.role).ok_or_else(|| {
                format!("the machine {} has the unknown role {:?}", m.name, m.role)
            })?;
            let distribution =
                Distribution::from_machines_value(&m.distribution).ok_or_else(|| {
                    format!(
                        "the machine {} has the unknown distribution {:?}",
                        m.name, m.distribution
                    )
                })?;
            if role == Role::Planted && !m.address.as_deref().is_some_and(planted_address) {
                return Err(format!(
                    "the planted machine {} has no address 127.0.0.<n> with n from 2 to 254",
                    m.name
                ));
            }
            Ok(Machine {
                name: m.name,
                role,
                distribution,
                address: m.address,
            })
        })
        .collect()
}

/// The machine of the role and distribution, the first in file order.
pub fn machine_of(
    machines: &[Machine],
    role: Role,
    distribution: Distribution,
) -> Option<&Machine> {
    machines
        .iter()
        .find(|m| m.role == role && m.distribution == distribution)
}

/// The machines of the roles whose distribution is one of the chosen, in file order.
pub fn machines_of<'a>(
    machines: &'a [Machine],
    roles: &[Role],
    chosen: &[Distribution],
) -> Vec<&'a Machine> {
    machines
        .iter()
        .filter(|m| roles.contains(&m.role) && chosen.contains(&m.distribution))
        .collect()
}

/// A TOML basic string of the text.
pub fn toml_string(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// One `[[target]]` of a scope file: its name and its lines, the header line included.
#[derive(Debug, Clone)]
struct ScopeBlock {
    name: String,
    lines: Vec<String>,
}

/// The lines before the first `[[target]]` and the target blocks of a scope file as
/// `range/up.sh` writes it: each block a `[[target]]` line, then `key = value` lines, comments and
/// blank lines. Another table header, or a block with no `name = "..."` line, is an error.
fn scope_blocks(text: &str) -> Result<(Vec<String>, Vec<ScopeBlock>), String> {
    let mut header = Vec::new();
    let mut blocks: Vec<ScopeBlock> = Vec::new();
    for line in text.lines() {
        if line == "[[target]]" {
            blocks.push(ScopeBlock {
                name: String::new(),
                lines: vec![line.to_string()],
            });
            continue;
        }
        if line.trim_start().starts_with('[') {
            return Err(format!(
                "scope.toml has a table other than [[target]]: {line}"
            ));
        }
        match blocks.last_mut() {
            None => header.push(line.to_string()),
            Some(block) => {
                if let Some(name) = line
                    .strip_prefix("name = \"")
                    .and_then(|r| r.strip_suffix('"'))
                {
                    block.name = name.to_string();
                }
                block.lines.push(line.to_string());
            }
        }
    }
    if blocks.iter().any(|b| b.name.is_empty()) {
        return Err("scope.toml has a target with no name line".to_string());
    }
    Ok((header, blocks))
}

/// Whether the text is a host name or address: letters, digits, dots and dashes.
pub fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-')
}

/// A scratch scope file: the header of the run's scope file and the targets of the picks, each
/// a target name and the host to write in place of its `host`, in the run file's order, every other
/// key as the run file has it. A pick that the run file lacks, a target with not exactly one
/// `host` line, an invalid host or a result that the scope loader refuses is an error.
pub fn scratch_scope(text: &str, picks: &[(&str, &str)]) -> Result<String, String> {
    let (header, blocks) = scope_blocks(text)?;
    for (name, host) in picks {
        if !valid_host(host) {
            return Err(format!(
                "the host {host:?} of {name} is not a host name or address"
            ));
        }
        if !blocks.iter().any(|b| b.name == *name) {
            return Err(format!("the run's scope.toml has no target {name}"));
        }
    }
    let mut out: Vec<String> = header;
    for block in blocks {
        let Some((_, host)) = picks.iter().find(|(name, _)| *name == block.name) else {
            continue;
        };
        let hosts = block
            .lines
            .iter()
            .filter(|l| l.starts_with("host = "))
            .count();
        if hosts != 1 {
            return Err(format!(
                "the target {} has {hosts} host lines, not one",
                block.name
            ));
        }
        for line in block.lines {
            if line.starts_with("host = ") {
                out.push(format!("host = {}", toml_string(host)));
            } else {
                out.push(line);
            }
        }
    }
    let mut out = out.join("\n");
    out.push('\n');
    super::load_scope(&out)?;
    Ok(out)
}

/// The scope file with the `host_key` line of the target replaced by that of the other target.
pub fn swap_host_key(text: &str, target: &str, from: &str) -> Result<String, String> {
    let (header, blocks) = scope_blocks(text)?;
    let key_line = |name: &str| -> Result<String, String> {
        let block = blocks
            .iter()
            .find(|b| b.name == name)
            .ok_or_else(|| format!("the scope file has no target {name}"))?;
        let lines: Vec<&String> = block
            .lines
            .iter()
            .filter(|l| l.starts_with("host_key = "))
            .collect();
        match lines.as_slice() {
            [line] => Ok((*line).clone()),
            _ => Err(format!("the target {name} has not one host_key line")),
        }
    };
    let other = key_line(from)?;
    key_line(target)?;
    let mut out = header;
    for block in blocks {
        let swap = block.name == target;
        for line in block.lines {
            if swap && line.starts_with("host_key = ") {
                out.push(other.clone());
            } else {
                out.push(line);
            }
        }
    }
    let mut out = out.join("\n");
    out.push('\n');
    Ok(out)
}

/// The text with the one match of `old` replaced by `new`. No match or more than one is an error,
/// so a changed copy is never built unchanged.
pub fn replace_once(text: &str, old: &str, new: &str, what: &str) -> Result<String, String> {
    match text.matches(old).count() {
        1 => Ok(text.replacen(old, new, 1)),
        n => Err(format!("{what} has {n} matches of {old:?}, not one")),
    }
}

/// An edit of the changed copy of the tree: the file, its one match and the text in its place.
pub struct Edit {
    pub file: &'static str,
    pub old: &'static str,
    pub new: &'static str,
}

/// The edits of `gateway-changed`. `helper-fails` needs a package check that names no package, and
/// `health-fails` a health check that has no time. Neither case reads what the other one needs, so
/// one gateway has both.
pub const EDITS: [Edit; 2] = [
    Edit {
        file: "checks-library/packages.toml",
        old: "argument = \"libde265-0\"",
        new: "argument = \"seawall-range-broken\"",
    },
    Edit {
        file: "crates/gateway/src/health.rs",
        old: "pub const SSH_RECONNECT_TIMEOUT: Duration = Duration::from_secs(20);",
        new: "pub const SSH_RECONNECT_TIMEOUT: Duration = Duration::from_millis(1);",
    },
];

/// The names of the two gateways of the build: the tree's and the one with [`EDITS`].
pub const GATEWAYS: [&str; 2] = ["gateway-main", "gateway-changed"];

/// Copies the folder `from` to the new folder `to`, without the entries of `skip`, which are paths
/// relative to `from`. Each copied file gets the current time as its modification time, so that
/// Cargo builds a copy again in a build folder that holds an earlier copy. Symbolic links are
/// copied as links.
pub fn copy_tree(from: &Path, to: &Path, skip: &[PathBuf]) -> Result<(), String> {
    copy_folder(from, to, Path::new(""), skip, SystemTime::now())
}

/// Copies one folder of the tree. `inside` is its path relative to the top of the copy.
fn copy_folder(
    from: &Path,
    to: &Path,
    inside: &Path,
    skip: &[PathBuf],
    now: SystemTime,
) -> Result<(), String> {
    std::fs::create_dir(to).map_err(|e| format!("cannot create {}: {e}", to.display()))?;
    let entries =
        std::fs::read_dir(from).map_err(|e| format!("cannot read {}: {e}", from.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("cannot read {}: {e}", from.display()))?;
        let name = entry.file_name();
        let relative = inside.join(&name);
        if skip.contains(&relative) {
            continue;
        }
        let source = entry.path();
        let target = to.join(&name);
        let kind = entry
            .file_type()
            .map_err(|e| format!("cannot read {}: {e}", source.display()))?;
        if kind.is_dir() {
            copy_folder(&source, &target, &relative, skip, now)?;
        } else if kind.is_file() {
            std::fs::copy(&source, &target).map_err(|e| {
                format!(
                    "cannot copy {} to {}: {e}",
                    source.display(),
                    target.display()
                )
            })?;
            std::fs::File::options()
                .write(true)
                .open(&target)
                .and_then(|f| f.set_modified(now))
                .map_err(|e| format!("cannot set the time of {}: {e}", target.display()))?;
        } else if kind.is_symlink() {
            copy_link(&source, &target)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn copy_link(source: &Path, target: &Path) -> Result<(), String> {
    let link = std::fs::read_link(source)
        .map_err(|e| format!("cannot read the link {}: {e}", source.display()))?;
    std::os::unix::fs::symlink(&link, target)
        .map_err(|e| format!("cannot create the link {}: {e}", target.display()))
}

#[cfg(not(unix))]
fn copy_link(source: &Path, _target: &Path) -> Result<(), String> {
    Err(format!("cannot copy the link {}", source.display()))
}

/// A scratch folder under the temporary folder, removed with everything in it on drop.
pub struct Scratch {
    pub path: PathBuf,
}

impl Scratch {
    pub fn new() -> Result<Scratch, String> {
        let path = std::env::temp_dir().join(format!(
            "seawall-range-test.{}.{}",
            std::process::id(),
            super::random_hex(4)
        ));
        std::fs::create_dir(&path).map_err(|e| format!("cannot create {}: {e}", path.display()))?;
        set_mode(&path, 0o700)?;
        Ok(Scratch { path })
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[cfg(unix)]
pub fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|e| format!("cannot set the mode of {}: {e}", path.display()))
}

#[cfg(not(unix))]
pub fn set_mode(_path: &Path, _mode: u32) -> Result<(), String> {
    Ok(())
}

/// The most bytes of a Unix socket path, without its final zero byte.
pub const MAX_SOCKET_PATH: usize = 107;

/// Checks that the path fits a Unix socket address.
pub fn check_socket_path(path: &Path) -> Result<(), String> {
    let len = path.as_os_str().len();
    if len > MAX_SOCKET_PATH {
        return Err(format!(
            "the socket path {} has {len} bytes, more than the {MAX_SOCKET_PATH} of a Unix socket: set a shorter TMPDIR",
            path.display()
        ));
    }
    Ok(())
}

/// The last lines of a log file, or nothing when it is missing or empty.
pub fn tail(path: &Path, lines: usize) -> Vec<String> {
    let Ok(text) = std::fs::read(path) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&text);
    let all: Vec<&str> = text.lines().collect();
    all[all.len().saturating_sub(lines)..]
        .iter()
        .map(|l| l.to_string())
        .collect()
}

/// The first bytes of a text, for a message.
pub fn head(bytes: &[u8], max: usize) -> String {
    String::from_utf8_lossy(&bytes[..bytes.len().min(max)]).into_owned()
}

/// A process of the test, a gateway or the executor, stopped on drop.
pub struct Service {
    child: Child,
    socket: PathBuf,
}

/// How long a starting service has to accept a connection on its socket.
const SOCKET_WAIT: Duration = Duration::from_secs(30);

/// How long a service has to end after SIGTERM, before SIGKILL.
const STOP_WAIT: Duration = Duration::from_secs(10);

impl Service {
    /// Starts the program with its standard output and error appended to the log, and waits up
    /// to 30 seconds until a connection to its socket succeeds. The file alone is not enough: it
    /// is there before the process listens, and a connection is refused until then. An old socket
    /// file is removed first, so that the connection can only reach this process.
    ///
    /// The connection is closed at once and sends no request. The service can count it for a
    /// moment against its limit (4 for each user in the gateway, 8 in the executor). That is
    /// harmless here, because the cases make their calls one after another.
    pub fn start(
        program: &Path,
        args: &[OsString],
        socket: &Path,
        log: &Path,
        what: &str,
    ) -> Result<Service, String> {
        check_socket_path(socket)?;
        let _ = std::fs::remove_file(socket);
        let out = std::fs::File::options()
            .create(true)
            .append(true)
            .open(log)
            .map_err(|e| format!("cannot open {}: {e}", log.display()))?;
        let err = out
            .try_clone()
            .map_err(|e| format!("cannot open {}: {e}", log.display()))?;
        let child = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(out)
            .stderr(err)
            .spawn()
            .map_err(|e| format!("cannot start {what}: {e}"))?;
        let mut service = Service {
            child,
            socket: socket.to_path_buf(),
        };
        let start = Instant::now();
        loop {
            let refused = match try_connect(socket) {
                Ok(()) => return Ok(service),
                Err(e) => e,
            };
            if let Ok(Some(status)) = service.child.try_wait() {
                return Err(format!("{what} stopped at its start: {status}"));
            }
            if start.elapsed() >= SOCKET_WAIT {
                return Err(format!(
                    "{what} accepted no connection within {} seconds: {refused}",
                    SOCKET_WAIT.as_secs()
                ));
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    /// Sends SIGTERM, waits up to 10 seconds for the process, then kills it, and removes its
    /// socket.
    pub fn stop(&mut self) {
        self.stop_within(STOP_WAIT);
    }

    fn stop_within(&mut self, wait: Duration) {
        if let Ok(None) = self.child.try_wait() {
            let _ = Command::new("kill")
                .arg("-TERM")
                .arg(self.child.id().to_string())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let start = Instant::now();
            while let Ok(None) = self.child.try_wait() {
                if start.elapsed() >= wait {
                    eprintln!(
                        "seawall-range-test: the process {} did not end after SIGTERM, sending SIGKILL",
                        self.child.id()
                    );
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        let _ = std::fs::remove_file(&self.socket);
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Connects to the socket and closes the connection.
#[cfg(unix)]
fn try_connect(socket: &Path) -> std::io::Result<()> {
    std::os::unix::net::UnixStream::connect(socket).map(drop)
}

#[cfg(not(unix))]
fn try_connect(_socket: &Path) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

/// The result of one call of the command line.
pub struct CliOutput {
    /// The exit status, or -1 when a signal ended it.
    pub exit: i32,
    /// The standard output as JSON, or `Null` when it is not JSON.
    pub json: serde_json::Value,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// The words of the call, for a message.
    pub what: String,
}

impl CliOutput {
    /// Checks that the call exited with one of the codes. The message holds the first 2000
    /// bytes of the output and 500 of the standard error.
    pub fn expect_exit(&self, want: &[i32]) -> Result<(), String> {
        if want.contains(&self.exit) {
            return Ok(());
        }
        Err(format!(
            "{} exited {}, not {}: {} {}",
            self.what,
            self.exit,
            want.iter()
                .map(i32::to_string)
                .collect::<Vec<_>>()
                .join(" or "),
            head(&self.stdout, 2000),
            head(&self.stderr, 500)
        ))
    }
}

/// Runs `seawall --json <args>` and, with a socket, `--socket <socket>` after the arguments.
pub fn seawall(bin: &Path, args: &[&str], socket: Option<&Path>) -> Result<CliOutput, String> {
    let mut command = Command::new(bin);
    command.arg("--json").args(args);
    if let Some(socket) = socket {
        command.arg("--socket").arg(socket);
    }
    let what = format!("seawall {}", args.join(" "));
    let out = command
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run {what}: {e}"))?;
    Ok(CliOutput {
        exit: out.status.code().unwrap_or(-1),
        json: serde_json::from_slice(&out.stdout).unwrap_or(serde_json::Value::Null),
        stdout: out.stdout,
        stderr: out.stderr,
        what,
    })
}

/// The result of one call of the command line in its text form, with two times since its start.
pub struct TextOutput {
    /// Its `json` is `Null`.
    pub out: CliOutput,
    /// When the first line of the standard output was read, or its end when it is empty.
    pub first_line: Duration,
    /// When the process had ended.
    pub ended: Duration,
}

/// Runs `seawall <args> --socket <socket>` without `--json`, and notes when its first line came.
/// Empty output is not an error of the call.
pub fn seawall_text(bin: &Path, args: &[&str], socket: &Path) -> Result<TextOutput, String> {
    let what = format!("seawall {}", args.join(" "));
    let start = Instant::now();
    let mut child = Command::new(bin)
        .args(args)
        .arg("--socket")
        .arg(socket)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run {what}: {e}"))?;
    let stdout = child.stdout.take().expect("the standard output is piped");
    let mut stderr = child.stderr.take().expect("the standard error is piped");
    // A thread reads the standard error, so a child that fills that pipe never blocks.
    let errors = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stderr.read_to_end(&mut bytes).map(|_| bytes)
    });
    let read = read_timed(stdout, start);
    if read.is_err() {
        let _ = child.kill();
    }
    let status = child.wait();
    let ended = start.elapsed();
    let errors = errors.join();
    let (stdout, first_line) =
        read.map_err(|e| format!("cannot read the standard output of {what}: {e}"))?;
    let status = status.map_err(|e| format!("cannot wait for {what}: {e}"))?;
    let stderr = errors
        .map_err(|_| format!("the reader of the standard error of {what} panicked"))?
        .map_err(|e| format!("cannot read the standard error of {what}: {e}"))?;
    Ok(TextOutput {
        out: CliOutput {
            exit: status.code().unwrap_or(-1),
            json: serde_json::Value::Null,
            stdout,
            stderr,
            what,
        },
        first_line,
        ended,
    })
}

/// Everything that the pipe gives, and the time from `start` to the end of its first line.
fn read_timed(pipe: impl Read, start: Instant) -> std::io::Result<(Vec<u8>, Duration)> {
    let mut pipe = BufReader::new(pipe);
    let mut bytes = Vec::new();
    pipe.read_until(b'\n', &mut bytes)?;
    let first_line = start.elapsed();
    pipe.read_to_end(&mut bytes)?;
    Ok((bytes, first_line))
}

/// Runs a program to its end, its output passed through, and fails unless it exits 0.
pub fn run_program(command: &mut Command, what: &str) -> Result<(), String> {
    let status = command
        .stdin(Stdio::null())
        .status()
        .map_err(|e| format!("cannot run {what}: {e}"))?;
    if !status.success() {
        return Err(format!("{what} failed: {status}"));
    }
    Ok(())
}

/// The standard output of a program that must exit 0, without its last line feed.
pub fn program_output(program: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run {program}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{program} {} failed: {}",
            args.join(" "),
            head(&out.stderr, 500)
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(text.strip_suffix('\n').unwrap_or(&text).to_string())
}

/// Whether two files have the same bytes.
pub fn same_file(a: &Path, b: &Path) -> Result<bool, String> {
    let read = |p: &Path| -> Result<Vec<u8>, String> {
        let mut bytes = Vec::new();
        std::fs::File::open(p)
            .and_then(|mut f| f.read_to_end(&mut bytes))
            .map_err(|e| format!("cannot read {}: {e}", p.display()))?;
        Ok(bytes)
    };
    Ok(read(a)? == read(b)?)
}

/// The binaries of the build, in the bin folder of the scratch folder or of the folder of `--build`.
pub struct Bins {
    pub dir: PathBuf,
}

impl Bins {
    /// The binaries of a build in the folder.
    pub fn of(folder: &Path) -> Bins {
        Bins {
            dir: folder.join("bin"),
        }
    }

    /// The end of a build: each of the programs is there, and the two gateways differ.
    pub fn checked(self, programs: Programs) -> Result<Bins, String> {
        let [main, changed] = GATEWAYS.map(|name| self.gateway(name));
        let mut want = Vec::new();
        if programs.copy {
            want.push(self.copy_fetch());
        }
        if programs.host {
            want.extend([
                self.seawall(),
                self.executor(),
                main.clone(),
                changed.clone(),
            ]);
        }
        if programs.setup {
            want.push(self.setup());
        }
        if programs.feed {
            want.extend([self.fetch(), self.static_gateway()]);
        }
        for program in want {
            if !program.is_file() {
                return Err(format!("the build has no program {}", program.display()));
            }
        }
        if programs.host && same_file(&main, &changed)? {
            let [main, changed] = GATEWAYS;
            return Err(format!(
                "the {main} build is the same binary as the {changed} build"
            ));
        }
        Ok(self)
    }

    pub fn seawall(&self) -> PathBuf {
        self.dir.join("seawall")
    }

    pub fn executor(&self) -> PathBuf {
        self.dir.join("seawall-executord")
    }

    pub fn copy_fetch(&self) -> PathBuf {
        self.dir.join("seawall-copy-fetch")
    }

    pub fn setup(&self) -> PathBuf {
        self.dir.join("seawall-setup")
    }

    pub fn fetch(&self) -> PathBuf {
        self.dir.join("seawall-fetch")
    }

    /// The gateway for the machines. The others run on the range host.
    pub fn static_gateway(&self) -> PathBuf {
        self.dir.join("gateway-static")
    }

    pub fn gateway(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }
}

/// The programs that a build makes. No case of the integration check uses the program of `copy-shelf`, so
/// `scripts/check-integration.sh` compiles it in one leg of a pull request itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Programs {
    /// The command line, the executor and the two gateways, which run on the range host.
    pub host: bool,
    /// The setup program.
    pub setup: bool,
    /// The feed program and the static gateway of `feed-service`.
    pub feed: bool,
    /// The package shelf of `copy-shelf`.
    pub copy: bool,
}

impl Programs {
    /// The programs that the cases use. A list in which no case uses one gives every program.
    pub fn of(cases: &[&str]) -> Programs {
        let programs = Programs {
            host: cases.iter().any(|c| crate::GATEWAY_CASES.contains(c)),
            setup: cases.contains(&"setup"),
            feed: cases.contains(&"feed-service"),
            copy: cases.contains(&"copy-shelf"),
        };
        if programs.host || programs.setup || programs.feed || programs.copy {
            return programs;
        }
        Programs {
            host: true,
            setup: true,
            feed: true,
            copy: true,
        }
    }
}

/// The target of the setup program and of the gateway for the machines: static, so they run on a machine
/// with an older C library than the one of the range host. The machines are `x86_64`.
const STATIC_TARGET: &str = "x86_64-unknown-linux-musl";

/// The places of a build: the tree, its build folder, and the cargo to run.
pub struct BuildPlaces {
    pub tree: PathBuf,
    /// `CARGO_TARGET_DIR`, or `target/` of the tree.
    pub target_dir: PathBuf,
    pub cargo: OsString,
}

impl BuildPlaces {
    /// The places of this tree.
    pub fn of_the_tree() -> Result<BuildPlaces, String> {
        let tree = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let tree = tree
            .canonicalize()
            .map_err(|e| format!("cannot find the tree {}: {e}", tree.display()))?;
        let target_dir = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| tree.join("target"));
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo"));
        Ok(BuildPlaces {
            tree,
            target_dir,
            cargo,
        })
    }

    /// The build folder of the changed copies, inside the tree's build folder, so that their
    /// builds never replace a binary of the tree's own build.
    pub fn copies_dir(&self) -> PathBuf {
        self.target_dir.join("range-test-copies")
    }
}

/// `cargo build --release --locked` of the packages of the tree at `tree`, into the build folder, for
/// the range host or for another target.
fn cargo_build(
    places: &BuildPlaces,
    tree: &Path,
    target_dir: &Path,
    packages: &[&str],
    target: Option<&str>,
) -> Result<(), String> {
    let mut command = Command::new(&places.cargo);
    command
        .args(["build", "--release", "--locked", "--manifest-path"])
        .arg(tree.join("Cargo.toml"))
        .env("CARGO_TARGET_DIR", target_dir);
    for p in packages {
        command.args(["-p", p]);
    }
    if let Some(target) = target {
        command.args(["--target", target]);
        // The C code of a crate needs only the headers of the compiler, so no musl compiler is needed.
        command.env(format!("CC_{}", target.replace('-', "_")), "gcc");
    }
    run_program(&mut command, &format!("cargo build of {}", tree.display()))
}

/// Copies a built binary out of the build folder.
fn copy_out(target_dir: &Path, binary: &str, to: &Path) -> Result<(), String> {
    let from = target_dir.join("release").join(binary);
    std::fs::copy(&from, to)
        .map(|_| ())
        .map_err(|e| format!("cannot copy {} to {}: {e}", from.display(), to.display()))
}

/// The entries of the tree that its copies leave out, relative to the tree: `target`, `.git` and
/// each of the folders that lies inside the tree under another name: the build folder and the folder
/// that the copy goes to. Every path must exist, and `tree` must be canonical.
fn copy_skips(tree: &Path, folders: &[&Path]) -> Result<Vec<PathBuf>, String> {
    let mut skip = vec![PathBuf::from("target"), PathBuf::from(".git")];
    for folder in folders {
        let folder = folder
            .canonicalize()
            .map_err(|e| format!("cannot find the folder {}: {e}", folder.display()))?;
        if let Ok(inside) = folder.strip_prefix(tree)
            && !skip.iter().any(|s| s == inside)
        {
            skip.push(inside.to_path_buf());
        }
    }
    Ok(skip)
}

/// The case `build`: those of the [`Programs`] that the run uses: the package shelf, the gateway, the
/// executor and the command line of the tree, the setup program, the feed program and a static gateway, and last the
/// gateway of a copy with [`EDITS`], built in [`BuildPlaces::copies_dir`]. The programs go to `bin/` of the folder. The
/// two gateways must differ. Each call of cargo gets the same packages in every run that has them, so a program never
/// depends on the cases of the run for the features of its crates.
pub fn build(places: &BuildPlaces, folder: &Path, programs: Programs) -> Result<Bins, String> {
    let bins = Bins::of(folder);
    std::fs::create_dir_all(&bins.dir)
        .map_err(|e| format!("cannot create {}: {e}", bins.dir.display()))?;
    let (tree, target_dir) = (&places.tree, &places.target_dir);
    let static_dir = target_dir.join(STATIC_TARGET);
    let target = Some(STATIC_TARGET);
    if programs.copy {
        cargo_build(places, tree, target_dir, &["copy-fetch"], None)?;
        copy_out(target_dir, "seawall-copy-fetch", &bins.copy_fetch())?;
    }
    if programs.setup {
        // A build of its own, so that the setup program gets no feature of a crate that only the gateway asks for.
        cargo_build(places, tree, target_dir, &["setup"], target)?;
        copy_out(&static_dir, "seawall-setup", &bins.setup())?;
    }
    if programs.feed {
        cargo_build(places, tree, target_dir, &["fetch"], None)?;
        copy_out(target_dir, "seawall-fetch", &bins.fetch())?;
        cargo_build(places, tree, target_dir, &["gateway"], target)?;
        copy_out(&static_dir, "seawall-gatewayd", &bins.static_gateway())?;
    }
    if programs.host {
        cargo_build(
            places,
            tree,
            target_dir,
            &["gateway", "executor", "cli"],
            None,
        )?;
        copy_out(
            target_dir,
            "seawall-gatewayd",
            &bins.gateway("gateway-main"),
        )?;
        copy_out(target_dir, "seawall-executord", &bins.executor())?;
        copy_out(target_dir, "seawall", &bins.seawall())?;
        let copies = places.copies_dir();
        let skip = copy_skips(tree, &[target_dir, folder])?;
        let [_, changed] = GATEWAYS;
        let copy = folder.join("tree-changed");
        copy_tree(tree, &copy, &skip)?;
        for edit in &EDITS {
            let path = copy.join(edit.file);
            let text = std::fs::read_to_string(&path)
                .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            std::fs::write(&path, replace_once(&text, edit.old, edit.new, edit.file)?)
                .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        }
        cargo_build(places, &copy, &copies, &["gateway"], None)?;
        copy_out(&copies, "seawall-gatewayd", &bins.gateway(changed))?;
        std::fs::remove_dir_all(&copy)
            .map_err(|e| format!("cannot remove {}: {e}", copy.display()))?;
    }
    bins.checked(programs)
}

/// A gateway of a case: the binary, the scope file, the record and whether it serves the fix
/// cases, with the run's approvers, the configuration and the executor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewaySpec {
    pub gateway: &'static str,
    pub scope: PathBuf,
    pub record: Record,
}

/// The two records of a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Record {
    /// The check cases and `default-expected`: installation `test-inspect`.
    Inspect,
    /// The fix cases: installation `test-fixes`.
    Fixes,
}

impl Record {
    pub fn file(self) -> &'static str {
        match self {
            Record::Inspect => "record-inspect",
            Record::Fixes => "record-fixes",
        }
    }

    pub fn installation(self) -> &'static str {
        match self {
            Record::Inspect => "test-inspect",
            Record::Fixes => "test-fixes",
        }
    }
}

/// What a case ended with, when it did not fail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Done,
    /// The case needs a machine outside the chosen distributions: the message after `skip <case>: `.
    Skip(String),
}

/// The state of one program run: the run folder, the machines, the scratch folder, the build and
/// the running services. The services come before the scratch folder, so that they stop before
/// it is removed.
pub struct Ctx {
    pub gateway: Option<(GatewaySpec, Service)>,
    /// The executor and its scope file.
    pub executor: Option<(PathBuf, Service)>,
    pub bins: Option<Bins>,
    pub scratch: Scratch,
    pub run: PathBuf,
    pub places: BuildPlaces,
    pub machines: Vec<Machine>,
    pub chosen: Vec<Distribution>,
    /// The text of the run's scope file.
    pub scope_text: String,
    /// The host of each target in the scope files of the check cases.
    pub target_host: String,
    pub group: String,
    pub user: String,
    /// The plans that `fix-closes` applied, and the fact of each before its plan:
    /// (machine, check) to (plan id, prior fact).
    pub applied: BTreeMap<(String, String), (String, Vec<u8>)>,
}

impl Ctx {
    /// The run's files, the machines file, the scratch folder with the keys copied in, and the
    /// two approvers files of the check cases.
    pub fn new(run: &Path, list: Option<&[Distribution]>) -> Result<Ctx, String> {
        let places = BuildPlaces::of_the_tree()?;
        let machines_file = std::env::var_os("SEAWALL_RANGE_MACHINES")
            .map(PathBuf::from)
            .unwrap_or_else(|| places.tree.join("range/machines.toml"));
        let text = std::fs::read_to_string(&machines_file).map_err(|e| {
            format!(
                "cannot read the machines file {}: {e}",
                machines_file.display()
            )
        })?;
        let machines = load_machines(&text)?;
        let target_host =
            std::env::var("SEAWALL_RANGE_TARGET_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
        if !valid_host(&target_host) {
            return Err(format!(
                "SEAWALL_RANGE_TARGET_HOST is not a host name or address: {target_host}"
            ));
        }
        let scope_path = run.join("scope.toml");
        let scope_text = std::fs::read_to_string(&scope_path)
            .map_err(|e| format!("cannot read {}: {e}", scope_path.display()))?;
        let scratch = Scratch::new()?;
        for key in ["read_key", "write_key", "approver_ed25519"] {
            let to = scratch.path.join(key);
            std::fs::copy(run.join(key), &to).map_err(|e| format!("cannot copy {key}: {e}"))?;
            set_mode(&to, 0o600)?;
        }
        std::fs::copy(run.join("approvers"), scratch.path.join("approvers"))
            .map_err(|e| format!("cannot copy approvers: {e}"))?;
        let write = |name: &str, text: &str| {
            std::fs::write(scratch.path.join(name), text)
                .map_err(|e| format!("cannot write {name}: {e}"))
        };
        write("approvers-none", "# The check cases approve no plan.\n")?;
        write(
            "approvers-revoked",
            "# No key is revoked in the range test.\n",
        )?;
        // The gateway reads no security data of the machine that runs the test: this folder does
        // not exist.
        // A JSON string is a TOML string too.
        let feed = serde_json::Value::from(scratch.path.join("feed").display().to_string());
        write(
            "config.toml",
            &format!(
                "guard_delay_seconds = 120\nplan_expiry_seconds = 3600\n\n\
                 [advisories]\nfeed_dir = {feed}\n"
            ),
        )?;
        let group = program_output("id", &["-gn"])?;
        let user = program_output("id", &["-un"])?;
        Ok(Ctx {
            gateway: None,
            executor: None,
            bins: None,
            scratch,
            run: run.to_path_buf(),
            places,
            machines,
            chosen: chosen(list),
            scope_text,
            target_host,
            group,
            user,
            applied: BTreeMap::new(),
        })
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.scratch.path.join(name)
    }

    pub fn bins(&self) -> Result<&Bins, String> {
        self.bins
            .as_ref()
            .ok_or_else(|| "the case build has not run".to_string())
    }

    /// The machine of the role in the first chosen distribution: the machine of a case that
    /// needs one.
    pub fn first(&self, role: Role) -> Result<&Machine, String> {
        let d = self.chosen[0];
        machine_of(&self.machines, role, d)
            .ok_or_else(|| format!("the machines file has no {role:?} machine of {}", d.flag()))
    }

    /// The skip of a case that needs the machine, which is outside `--distribution`.
    pub fn skip(&self, machine: &str) -> Outcome {
        Outcome::Skip(skip_message(machine, &self.chosen))
    }

    /// The machines of the roles in the chosen distributions.
    pub fn of(&self, roles: &[Role]) -> Vec<&Machine> {
        machines_of(&self.machines, roles, &self.chosen)
    }

    /// Writes the scratch scope file `<case>.scope.toml` of the picks and returns its path.
    pub fn write_scope(&self, case: &str, picks: &[(&str, &str)]) -> Result<PathBuf, String> {
        let text = scratch_scope(&self.scope_text, picks)?;
        self.write_scope_text(case, &text)
    }

    pub fn write_scope_text(&self, case: &str, text: &str) -> Result<PathBuf, String> {
        let path = self.path(&format!("{case}.scope.toml"));
        std::fs::write(&path, text).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        Ok(path)
    }

    /// The gateway socket.
    pub fn socket(&self) -> PathBuf {
        self.path("gateway.sock")
    }

    /// Starts the gateway of the spec, unless it already runs. A fix gateway also needs the
    /// executor on the same scope file.
    pub fn gateway(&mut self, spec: GatewaySpec) -> Result<(), String> {
        if self.gateway.as_ref().is_some_and(|(s, _)| *s == spec) {
            return Ok(());
        }
        self.gateway = None;
        let fixes = spec.record == Record::Fixes;
        if fixes
            && !self
                .executor
                .as_ref()
                .is_some_and(|(s, _)| *s == spec.scope)
        {
            self.executor = None;
            let socket = self.path("executor.sock");
            let mut args: Vec<OsString> = vec!["--socket".into(), socket.clone().into()];
            args.push("--write-key".into());
            args.push(self.path("write_key").into());
            args.push("--scope".into());
            args.push(spec.scope.clone().into());
            args.push("--gateway-user".into());
            args.push(self.user.clone().into());
            let service = Service::start(
                &self.bins()?.executor(),
                &args,
                &socket,
                &self.path("executor.log"),
                "the executor",
            )?;
            self.executor = Some((spec.scope.clone(), service));
        }
        let approvers = if fixes { "approvers" } else { "approvers-none" };
        let mut args: Vec<OsString> = Vec::new();
        let mut pair = |flag: &str, value: OsString| {
            args.push(flag.into());
            args.push(value);
        };
        pair("--socket", self.socket().into());
        pair("--record", self.path(spec.record.file()).into());
        pair("--installation", spec.record.installation().into());
        pair("--scope", spec.scope.clone().into());
        pair("--approvers", self.path(approvers).into());
        pair("--approvers-revoked", self.path("approvers-revoked").into());
        pair("--read-key", self.path("read_key").into());
        pair("--operators-group", self.group.clone().into());
        pair("--approvers-group", self.group.clone().into());
        pair("--config", self.path("config.toml").into());
        pair("--advisories-dir", self.path("advisories").into());
        if fixes {
            pair("--executor-socket", self.path("executor.sock").into());
        }
        let service = Service::start(
            &self.bins()?.gateway(spec.gateway),
            &args,
            &self.socket(),
            &self.path("gateway.log"),
            &format!("the gateway {}", spec.gateway),
        )?;
        self.gateway = Some((spec, service));
        Ok(())
    }

    /// Stops the gateway and the executor.
    pub fn stop(&mut self) {
        self.gateway = None;
        self.executor = None;
    }

    /// `seawall --json <args> --socket <gateway socket>`.
    pub fn seawall(&self, args: &[&str]) -> Result<CliOutput, String> {
        seawall(&self.bins()?.seawall(), args, Some(&self.socket()))
    }

    /// `seawall <args> --socket <gateway socket>`, in the text form.
    pub fn seawall_text(&self, args: &[&str]) -> Result<TextOutput, String> {
        seawall_text(&self.bins()?.seawall(), args, &self.socket())
    }

    /// The last 20 lines of the gateway's and the executor's logs, for the message of a failure.
    pub fn log_tails(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (name, what) in [("gateway.log", "gateway"), ("executor.log", "executor")] {
            let lines = tail(&self.path(name), 20);
            if !lines.is_empty() {
                out.push(format!(
                    "seawall-range-test: the last lines of the {what}'s output:"
                ));
                out.extend(lines);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJJMxwkNMB5ymiGms7byjP5enLOf1/+LHWnDXBMI/E8S";

    #[test]
    fn the_committed_machines_file_loads() {
        let text = include_str!("../../../range/machines.toml");
        let machines = load_machines(text).unwrap();
        let rows: Vec<(&str, Role, Distribution, Option<&str>)> = machines
            .iter()
            .map(|m| {
                (
                    m.name.as_str(),
                    m.role,
                    m.distribution,
                    m.address.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            rows,
            [
                (
                    "debian-planted",
                    Role::Planted,
                    Distribution::Debian13,
                    Some("127.0.0.2")
                ),
                ("debian-clean", Role::Clean, Distribution::Debian13, None),
                (
                    "ubuntu-planted",
                    Role::Planted,
                    Distribution::Ubuntu2404,
                    Some("127.0.0.3")
                ),
                ("ubuntu-clean", Role::Clean, Distribution::Ubuntu2404, None),
                (
                    "debian-default",
                    Role::Default,
                    Distribution::Debian13,
                    None
                ),
                (
                    "ubuntu-default",
                    Role::Default,
                    Distribution::Ubuntu2404,
                    None
                ),
                (
                    "debian12-planted",
                    Role::Planted,
                    Distribution::Debian12,
                    Some("127.0.0.4")
                ),
                ("debian12-clean", Role::Clean, Distribution::Debian12, None),
                (
                    "debian12-default",
                    Role::Default,
                    Distribution::Debian12,
                    None
                ),
                (
                    "ubuntu2204-planted",
                    Role::Planted,
                    Distribution::Ubuntu2204,
                    Some("127.0.0.5")
                ),
                (
                    "ubuntu2204-clean",
                    Role::Clean,
                    Distribution::Ubuntu2204,
                    None
                ),
                (
                    "ubuntu2204-default",
                    Role::Default,
                    Distribution::Ubuntu2204,
                    None
                ),
            ]
        );
        let ubuntu = chosen(Some(&[Distribution::Ubuntu2404]));
        let names: Vec<&str> = machines_of(&machines, &[Role::Planted, Role::Clean], &ubuntu)
            .iter()
            .map(|m| m.name.as_str())
            .collect();
        assert_eq!(names, ["ubuntu-planted", "ubuntu-clean"]);
        assert_eq!(
            machine_of(&machines, Role::Default, Distribution::Debian13).map(|m| m.name.as_str()),
            Some("debian-default")
        );
        assert_eq!(chosen(None), Distribution::ALL.to_vec());
        let older = [Distribution::Debian12, Distribution::Ubuntu2204];
        let names: Vec<&str> = machines_of(&machines, &[Role::Planted], &chosen(Some(&older)))
            .iter()
            .map(|m| m.name.as_str())
            .collect();
        assert_eq!(names, ["debian12-planted", "ubuntu2204-planted"]);
    }

    #[test]
    fn a_list_of_distributions() {
        let list = Distribution::from_list;
        assert_eq!(list("debian-12"), Ok(vec![Distribution::Debian12]));
        let both = Ok(vec![Distribution::Debian13, Distribution::Ubuntu2204]);
        assert_eq!(list("debian-13,ubuntu-22.04"), both);
        // The order of the list does not choose the first machine.
        assert_eq!(list("ubuntu-22.04,debian-13"), both);
        for bad in [
            "",
            ",",
            "debian-13,",
            ",debian-13",
            "debian-13,,debian-12",
            "debian-13, debian-12",
            "debian-13,ubuntu-26.04",
        ] {
            assert!(list(bad).unwrap_err().contains("unknown"), "{bad:?}");
        }
        assert!(
            list("debian-13,debian-12,debian-13")
                .unwrap_err()
                .contains("twice")
        );
        assert_eq!(
            skip_message(
                "debian-planted",
                &[Distribution::Debian12, Distribution::Ubuntu2204]
            ),
            "debian-planted is not in --distribution debian-12,ubuntu-22.04"
        );
    }

    #[test]
    fn the_machines_file_refusals() {
        let one = |extra: &str| {
            format!(
                "[[machine]]\nname = \"m\"\nimage = \"debian\"\ndistribution = \"debian 13\"\nssh_port = 2201\n{extra}"
            )
        };
        assert!(load_machines(&one("role = \"clean\"\n")).is_ok());
        assert!(load_machines(&one("role = \"planted\"\naddress = \"127.0.0.2\"\n")).is_ok());
        assert!(load_machines(&one("role = \"planted\"\naddress = \"127.0.0.254\"\n")).is_ok());
        for bad in [
            "role = \"planted\"\n",
            "role = \"planted\"\naddress = \"127.0.0.1\"\n",
            "role = \"planted\"\naddress = \"127.0.0.255\"\n",
            "role = \"planted\"\naddress = \"127.0.0.02x\"\n",
            "role = \"planted\"\naddress = \"10.0.0.2\"\n",
            "role = \"other\"\n",
        ] {
            assert!(load_machines(&one(bad)).is_err(), "{bad}");
        }
        assert!(load_machines("[defaults]\ncpus = 1\n").is_err());
        assert!(
            load_machines(
                "[[machine]]\nname = \"m\"\nrole = \"clean\"\ndistribution = \"debian 10\"\n"
            )
            .is_err()
        );
        assert_eq!(
            Distribution::from_flag("ubuntu-24.04"),
            Some(Distribution::Ubuntu2404)
        );
        assert_eq!(Distribution::from_flag("ubuntu 24.04"), None);
        assert_eq!(Distribution::from_flag("ubuntu-26.04"), None);
    }

    fn run_scope() -> String {
        format!(
            "# The scope file of the run.\n\n[[target]]\nname = \"a\"\nhost = \"127.0.0.1\"\nport = 2201\nhost_key = \"{KEY} a\"\nprofile = \"strict\"\n\n[[target]]\nname = \"b\"\nhost = \"127.0.0.1\"\nport = 2202\nhost_key = \"{KEY} b\"\nprofile = \"strict\"\n\n[[target]]\nname = \"c\"\nhost = \"127.0.0.1\"\nport = 2203\nhost_key = \"{KEY} c\"\nprofile = \"strict\"\n"
        )
    }

    #[test]
    fn a_scratch_scope_file_holds_the_picks_only() {
        let text = scratch_scope(
            &run_scope(),
            &[("c", "127.0.0.3"), ("a", "host.docker.internal")],
        )
        .unwrap();
        let targets = crate::load_scope(&text).unwrap();
        let rows: Vec<(&str, &str, u16)> = targets
            .iter()
            .map(|t| (t.name.as_str(), t.host.as_str(), t.port))
            .collect();
        assert_eq!(
            rows,
            [
                ("a", "host.docker.internal", 2201),
                ("c", "127.0.0.3", 2203)
            ]
        );
        assert!(text.starts_with("# The scope file of the run.\n"));
        assert_eq!(text.matches("profile = \"strict\"").count(), 2);
        assert!(text.contains(&format!("host_key = \"{KEY} c\"")));
        assert!(scratch_scope(&run_scope(), &[("d", "127.0.0.1")]).is_err());
        assert!(scratch_scope(&run_scope(), &[("a", "bad host")]).is_err());
        assert!(scratch_scope(&run_scope(), &[("a", "")]).is_err());
        assert!(scratch_scope(&run_scope(), &[]).is_err());
        let two_hosts = run_scope().replace("port = 2201\n", "port = 2201\nhost = \"x\"\n");
        assert!(scratch_scope(&two_hosts, &[("a", "127.0.0.1")]).is_err());
        assert!(scratch_scope("[defaults]\n", &[("a", "127.0.0.1")]).is_err());
    }

    #[test]
    fn the_host_key_of_another_target() {
        let base = scratch_scope(&run_scope(), &[("a", "127.0.0.1"), ("b", "127.0.0.1")]).unwrap();
        let text = swap_host_key(&base, "a", "b").unwrap();
        assert_eq!(text.matches(&format!("host_key = \"{KEY} b\"")).count(), 2);
        assert!(!text.contains(&format!("{KEY} a")));
        assert_eq!(crate::load_scope(&text).unwrap().len(), 2);
        assert!(swap_host_key(&base, "a", "c").is_err());
        assert!(swap_host_key(&base, "c", "a").is_err());
    }

    #[test]
    fn the_edits_match_once() {
        assert_eq!(replace_once("a x b", "x", "y", "f").unwrap(), "a y b");
        assert!(replace_once("a b", "x", "y", "f").is_err());
        assert!(replace_once("x x", "x", "y", "f").is_err());
    }

    /// The edits match the files of this tree exactly once.
    #[test]
    fn the_changes_match_the_tree() {
        for (edit, text) in EDITS.iter().zip([
            include_str!("../../../checks-library/packages.toml"),
            include_str!("../../gateway/src/health.rs"),
        ]) {
            let changed = replace_once(text, edit.old, edit.new, edit.file).unwrap();
            assert_ne!(changed, text, "{}", edit.file);
        }
    }

    #[test]
    fn a_tree_copy_skips_the_build_folder_and_git() {
        let dir = std::env::temp_dir().join(format!("range-test-copy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let from = dir.join("from");
        std::fs::create_dir_all(from.join("target/release")).unwrap();
        std::fs::create_dir_all(from.join(".git")).unwrap();
        std::fs::create_dir_all(from.join("crates/a/target")).unwrap();
        std::fs::create_dir_all(from.join("out/build")).unwrap();
        std::fs::write(from.join("out/build/bin"), "x").unwrap();
        std::fs::write(from.join("out/kept"), "z").unwrap();
        std::fs::write(from.join("Cargo.toml"), "x").unwrap();
        std::fs::write(from.join("target/release/bin"), "x").unwrap();
        std::fs::write(from.join("crates/a/target/kept"), "y").unwrap();
        std::fs::write(from.join(".git/HEAD"), "x").unwrap();
        let old = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        std::fs::File::options()
            .write(true)
            .open(from.join("Cargo.toml"))
            .unwrap()
            .set_modified(old)
            .unwrap();
        let to = dir.join("to");
        let skip = ["target", ".git", "out/build"].map(PathBuf::from);
        copy_tree(&from, &to, &skip).unwrap();
        assert_eq!(std::fs::read_to_string(to.join("Cargo.toml")).unwrap(), "x");
        assert_eq!(
            std::fs::read_to_string(to.join("crates/a/target/kept")).unwrap(),
            "y"
        );
        assert_eq!(std::fs::read_to_string(to.join("out/kept")).unwrap(), "z");
        assert!(!to.join("target").exists());
        assert!(!to.join(".git").exists());
        assert!(!to.join("out/build").exists());
        let modified = std::fs::metadata(to.join("Cargo.toml"))
            .unwrap()
            .modified()
            .unwrap();
        assert!(modified > old);
        assert!(copy_tree(&from, &to, &[]).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The build script of the gateway compares the digest of the helper's sources. A copy of the
    /// build must give the value of the tree, also after its edit, or its release build fails.
    #[test]
    fn a_tree_copy_has_the_digest_of_the_tree() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let want = xtask::inputs::digest(&root).unwrap();
        let scratch = Scratch::new().unwrap();
        let copy = scratch.path.join("tree");
        let skip = ["target", ".git"].map(PathBuf::from);
        copy_tree(&root, &copy, &skip).unwrap();
        assert_eq!(xtask::inputs::digest(&copy).unwrap(), want);
        for edit in &EDITS {
            let file = copy.join(edit.file);
            let text = std::fs::read_to_string(&file).unwrap();
            std::fs::write(
                &file,
                replace_once(&text, edit.old, edit.new, edit.file).unwrap(),
            )
            .unwrap();
            assert_eq!(xtask::inputs::digest(&copy).unwrap(), want, "{}", edit.file);
        }
    }

    /// A text call with `/bin/sh -c <script>` as the program. The shell takes `--socket` and the
    /// path as `$0` and `$1`.
    #[cfg(unix)]
    fn sh(script: &str) -> TextOutput {
        seawall_text(Path::new("/bin/sh"), &["-c", script], Path::new("/none")).unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn a_text_call_notes_when_its_first_line_came() {
        /// The first line, then the rest. It notes when the rest is asked for.
        struct Parts {
            first: &'static [u8],
            rest: &'static [u8],
            asked: std::rc::Rc<std::cell::Cell<Option<Instant>>>,
        }
        impl Read for Parts {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                if !self.first.is_empty() {
                    return self.first.read(buffer);
                }
                if self.asked.get().is_none() {
                    let now = Instant::now();
                    self.asked.set(Some(now));
                    // Every time that is read after this one is later, not equal.
                    while Instant::now() == now {}
                }
                self.rest.read(buffer)
            }
        }
        let asked = std::rc::Rc::default();
        let parts = Parts {
            first: b"first\n",
            rest: b"more\nlast\n",
            asked: std::rc::Rc::clone(&asked),
        };
        let start = Instant::now();
        let (bytes, first_line) = read_timed(parts, start).unwrap();
        assert_eq!(bytes, b"first\nmore\nlast\n");
        // A read that took the time only at its end would note it after the rest was asked for.
        let asked = asked.get().expect("the rest was asked for");
        assert!(start + first_line <= asked);

        // The real call. The zeros do not fit in the pipe, so the last line comes after them.
        let text = sh("echo first; head -c 2000000 /dev/zero; echo last; exit 1");
        assert!(text.out.stdout.starts_with(b"first\n"));
        assert!(text.out.stdout.ends_with(b"\0last\n"));
        assert_eq!(text.out.json, serde_json::Value::Null);
        assert!(text.out.expect_exit(&[1]).is_ok());
        assert!(text.out.expect_exit(&[0]).is_err());
        assert!(
            text.first_line <= text.ended,
            "{:?} {:?}",
            text.first_line,
            text.ended
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_text_call_with_no_output() {
        let text = sh("exit 1");
        assert!(text.out.stdout.is_empty());
        assert!(text.out.stderr.is_empty());
        assert_eq!(text.out.exit, 1);
    }

    #[cfg(unix)]
    #[test]
    fn a_text_call_with_a_full_standard_error() {
        // 200000 bytes, more than the 64 KiB of a pipe, before the first line of the output.
        let text = sh("printf '%0200000d' 0 >&2; echo done");
        assert_eq!(text.out.stdout, b"done\n");
        assert_eq!(text.out.stderr.len(), 200_000);
        assert_eq!(text.out.exit, 0);
    }

    #[cfg(unix)]
    #[test]
    fn a_text_call_of_a_missing_program() {
        let missing = seawall_text(Path::new("/none/seawall"), &["check"], Path::new("/none"));
        let error = missing.err().unwrap();
        assert!(error.starts_with("cannot run seawall check: "), "{error}");
    }

    #[test]
    fn a_read_error_of_a_pipe() {
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("broken"))
            }
        }
        let start = Instant::now();
        assert!(read_timed(Broken, start).is_err());
        assert!(read_timed((&b"first\n"[..]).chain(Broken), start).is_err());
    }

    #[test]
    fn the_copies_skip_a_build_folder_inside_the_tree() {
        let dir = std::env::temp_dir().join(format!("range-test-skips-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for folder in ["tree/target", "tree/build", "tree/out/build", "elsewhere"] {
            std::fs::create_dir_all(dir.join(folder)).unwrap();
        }
        let dir = dir.canonicalize().unwrap();
        let tree = dir.join("tree");
        let skips = |target_dir: &str| -> Vec<String> {
            copy_skips(&tree, &[&dir.join(target_dir)])
                .unwrap()
                .iter()
                .map(|s| s.to_string_lossy().into_owned())
                .collect()
        };
        assert_eq!(skips("tree/target"), ["target", ".git"]);
        assert_eq!(skips("tree/build"), ["target", ".git", "build"]);
        assert_eq!(skips("tree/out/build"), ["target", ".git", "out/build"]);
        // A path with `..` names the same folder.
        assert_eq!(
            skips("elsewhere/../tree/build"),
            ["target", ".git", "build"]
        );
        assert_eq!(skips("elsewhere"), ["target", ".git"]);
        assert!(copy_skips(&tree, &[&dir.join("missing")]).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_built_folder_has_every_program_and_two_gateways() {
        let dir = std::env::temp_dir().join(format!("range-test-built-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        let [main, changed] = GATEWAYS;
        let programs = [
            "seawall",
            "seawall-executord",
            "seawall-copy-fetch",
            "seawall-setup",
            "seawall-fetch",
            "gateway-static",
            main,
            changed,
        ];
        for program in programs {
            std::fs::write(dir.join("bin").join(program), program).unwrap();
        }
        let every = Programs::of(&[]);
        // Faults: a run of every case, or a build for no named case, leaves a program out.
        assert_eq!(Programs::of(&crate::CASES), every);
        assert_eq!(Programs::of(&["build"]), every);
        let check = || Bins::of(&dir).checked(every).map(|_| ());
        assert_eq!(check(), Ok(()));
        for program in programs {
            let path = dir.join("bin").join(program);
            std::fs::remove_file(&path).unwrap();
            assert!(check().unwrap_err().contains("has no program"), "{program}");
            std::fs::write(&path, program).unwrap();
        }
        // A run needs only the programs that its cases use.
        for (case, unused, used) in [
            ("setup", "seawall-fetch", "seawall-setup"),
            ("feed-service", main, "gateway-static"),
            ("full-check", "seawall-setup", "seawall-executord"),
            ("setup", "seawall-copy-fetch", "seawall-setup"),
            ("copy-shelf", "seawall-setup", "seawall-copy-fetch"),
        ] {
            let check = || {
                let programs = Programs::of(&["build", "way-in", case]);
                Bins::of(&dir).checked(programs).map(|_| ())
            };
            for (program, there) in [(unused, true), (used, false)] {
                let path = dir.join("bin").join(program);
                std::fs::remove_file(&path).unwrap();
                assert_eq!(check().is_ok(), there, "{case} {program}");
                std::fs::write(&path, program).unwrap();
            }
        }
        std::fs::write(dir.join("bin").join(changed), main).unwrap();
        assert!(check().unwrap_err().contains("the same binary"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Stops a service whose program is the `sh` script, once the script has written its file
    /// `ready`, and returns the signal that ended it.
    #[cfg(unix)]
    fn stop_script(name: &str, script: &str, wait: Duration) -> Option<i32> {
        use std::os::unix::process::ExitStatusExt;
        let dir = std::env::temp_dir().join(format!("range-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("socket");
        std::fs::write(&socket, "").unwrap();
        let child = Command::new("sh")
            .args(["-c", script])
            .current_dir(&dir)
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let mut service = Service {
            child,
            socket: socket.clone(),
        };
        let start = Instant::now();
        while !dir.join("ready").exists() {
            assert!(start.elapsed() < Duration::from_secs(20), "{name}");
            std::thread::sleep(Duration::from_millis(10));
        }
        service.stop_within(wait);
        assert!(!socket.exists(), "{name}");
        let status = service.child.try_wait().unwrap().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        status.signal()
    }

    #[cfg(unix)]
    #[test]
    fn a_service_that_ignores_sigterm_is_killed() {
        const SIGTERM: i32 = 15;
        const SIGKILL: i32 = 9;
        assert_eq!(
            stop_script("term", ": >ready; exec sleep 60", Duration::from_secs(20)),
            Some(SIGTERM)
        );
        // An ignored signal stays ignored after `exec`.
        assert_eq!(
            stop_script(
                "kill",
                "trap '' TERM; : >ready; exec sleep 60",
                Duration::from_millis(300)
            ),
            Some(SIGKILL)
        );
    }

    /// Starts a service whose program is the `sh` script, in a new folder. The folder holds
    /// `stale`, a socket file where nothing listens, and `live`, the socket of the returned
    /// listener. The script starts in the folder, and the socket of the service is `s`.
    #[cfg(unix)]
    fn start_script(
        name: &str,
        script: &str,
    ) -> (
        PathBuf,
        std::os::unix::net::UnixListener,
        Result<Service, String>,
    ) {
        use std::os::unix::net::UnixListener;
        let dir = std::env::temp_dir().join(format!("range-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        drop(UnixListener::bind(dir.join("stale")).unwrap());
        let live = UnixListener::bind(dir.join("live")).unwrap();
        live.set_nonblocking(true).unwrap();
        let args = [
            "-c".into(),
            format!("cd \"$1\" || exit 1; {script}").into(),
            "sh".into(),
            dir.clone().into_os_string(),
        ];
        let started = Service::start(
            Path::new("sh"),
            &args,
            &dir.join("s"),
            &dir.join("log"),
            name,
        );
        (dir, live, started)
    }

    #[cfg(unix)]
    #[test]
    fn a_service_has_started_once_it_accepts_a_connection() {
        let (dir, live, started) = start_script(
            "accepts",
            "mv stale s; sleep 1; mv -f live s; exec sleep 60",
        );
        let service = started.unwrap_or_else(|e| panic!("{e}"));
        // The start has connected to the live socket, not only seen the stale file.
        live.accept().unwrap();
        drop(service);
        assert!(!dir.join("s").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_service_that_ends_before_it_accepts_has_not_started() {
        let (dir, _live, started) = start_script("ends", "mv stale s; sleep 1; exit 7");
        let error = started.err().expect("the service has not started");
        assert!(error.contains("stopped at its start"), "{error}");
        assert!(!dir.join("s").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn socket_paths_and_strings() {
        assert!(check_socket_path(Path::new(&"/".repeat(107))).is_ok());
        assert!(check_socket_path(Path::new(&"/".repeat(108))).is_err());
        assert_eq!(toml_string("a\"b\\c"), "\"a\\\"b\\\\c\"");
        assert_eq!(toml_string("a\nb"), "\"a\\u000Ab\"");
        assert!(valid_host("host.docker.internal"));
        assert!(!valid_host("a b"));
        assert!(!valid_host("a\"b"));
    }

    #[test]
    fn the_last_lines_of_a_log() {
        let path = std::env::temp_dir().join(format!("range-test-log-{}", std::process::id()));
        assert!(tail(&path, 20).is_empty());
        let text: String = (1..=30).map(|n| format!("line {n}\n")).collect();
        std::fs::write(&path, text).unwrap();
        let lines = tail(&path, 20);
        assert_eq!(lines.len(), 20);
        assert_eq!(lines[0], "line 11");
        assert_eq!(lines[19], "line 30");
        std::fs::remove_file(&path).unwrap();
        assert_eq!(head(b"abcdef", 3), "abc");
    }
}
