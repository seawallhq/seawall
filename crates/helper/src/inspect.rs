//! `inspect`: reads one of the helper's 29 facts, or each fact of a batch ([`batch_on`]). The
//! first 7 read as `run_fact` and the `fact_*` functions of `helper/seawall-helper` read them.
//! `approver_keys` reads the approvers file with the file checks of a signed `apply`
//! ([`crate::signature`]). `sshd_option` runs `sshd -T`, and `sshd_match_keywords` reads
//! `sshd_config` and its `Include` files. `listening_ports`, `firewall_input` and
//! `seawall_tables` read the sockets and the ruleset, and `unit` and `active_units` read
//! `systemctl show`. `file_meta` and `glob_meta` print the `lstat` of the paths behind a table
//! key. `crate::files` reads `config_value`, `pam_stack` and `limits`. `accounts`, `groups`,
//! `shells`, `root_path` and `shell_settings` read the account and login files and run no program.
//! `sudo_defaults` and `sudo_rules` read the output of `cvtsudoers`. `package_versions` reads the
//! files of dpkg and `apt_sources` those of apt, and neither runs a program.
//! The programs run through [`crate::run`] and the files are read through [`crate::fsops`], behind
//! the [`Host`] trait, so the unit tests drive every branch with a fake host. The parsers of
//! `protocol::parse` turn the outputs into the values.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use protocol::args::{ArgError, valid_plan_id, valid_seawall_table};
use protocol::batch::{self, DEADLINE_SECONDS, EntryStatus, UNKNOWN_FACT};
use protocol::facts::{Fact, escape};
use protocol::parse::approvers::{self, ApproversError};
use protocol::parse::{
    FileMeta, ParseError, apt_sources, cgroup, dpkg_status, nft, nft_input, os_release,
    passwd_shadow, shell_settings, ss, sshd, sudoers, systemd_show,
};
use protocol::tables::{Program, path_of, patterns_of};
use rustix::fs::FileType;
use sha2::{Digest, Sha256};

use crate::files;
use crate::fsops::{self, FsError, Kind, Meta};
use crate::run::{self, Output, RunError};
use crate::signature::{self, APPROVERS_FILE, SIGNED_DIR};
use crate::{BatchEntry, PREFIX, argument_reason};

/// The path of the installed helper, which `helper_checksum` hashes.
pub const HELPER_PATH: &str = "/usr/local/sbin/seawall-helper";
/// The folder of the saved states, whose plan folders `pending` lists.
pub const STATE_DIR: &str = "/var/lib/seawall-target";
/// The main sshd configuration file.
pub const SSHD_CONFIG: &str = "/etc/ssh/sshd_config";
/// The file that `os_release` reads.
pub const OS_RELEASE: &str = "/etc/os-release";
/// The folder of the Seawall firewall files, one `<table>.nft` for each table.
pub const TABLES_DIR: &str = "/etc/seawall-target/nftables";
/// The files that `accounts`, `groups` and `root_path` read.
pub const PASSWD: &str = "/etc/passwd";
/// The password states and the aging fields of `accounts`.
pub const SHADOW: &str = "/etc/shadow";
/// The groups.
pub const GROUP: &str = "/etc/group";
/// `UID_MIN` and `ENV_SUPATH`.
pub const LOGIN_DEFS: &str = "/etc/login.defs";
/// The login shells.
pub const SHELLS: &str = "/etc/shells";
/// The `PATH` that `pam_env` sets.
pub const ENVIRONMENT: &str = "/etc/environment";
/// The files of a login shell, for `shell_settings`.
pub const PROFILE: &str = "/etc/profile";
/// The file that `/etc/profile` sources in bash.
pub const BASH_BASHRC: &str = "/etc/bash.bashrc";
/// The files that `/etc/profile` sources in its loop.
pub const PROFILE_D: &str = "/etc/profile.d/*.sh";
/// Root's files that a login bash looks for. It reads the first that exists.
pub const ROOT_PROFILES: [&str; 3] = ["/root/.bash_profile", "/root/.bash_login", "/root/.profile"];
/// The file that root's profile sources.
pub const ROOT_BASHRC: &str = "/root/.bashrc";
/// The main sudoers file.
pub const SUDOERS: &str = "/etc/sudoers";
/// The drop-ins of the sudoers file.
pub const SUDOERS_DROP_INS: &str = "/etc/sudoers.d/*";
/// The status of every package.
pub const DPKG_STATUS: &str = "/var/lib/dpkg/status";
/// The folder of dpkg's journal: the changes that are not in the status file yet, in files whose
/// names are numbers.
pub const DPKG_JOURNAL: &str = "/var/lib/dpkg/updates";
/// The most bytes of the status file and the journal together. A real status file has about 900
/// bytes for each package.
pub const MAX_DPKG_BYTES: usize = 32 * 1024 * 1024;
/// The main file of the package sources.
pub const APT_SOURCES: &str = "/etc/apt/sources.list";
/// The folder of the other files of package sources.
pub const APT_SOURCES_D: &str = "/etc/apt/sources.list.d";
/// The most bytes of all files of package sources together.
pub const MAX_APT_BYTES: usize = 1024 * 1024;
/// The most files that `package_versions` reads of the journal, and `apt_sources` of its folder.
pub const MAX_LISTED_FILES: usize = 1024;

/// The fact cannot be read: exit 1 with the line `seawall-helper: cannot read <fact>: <reason>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cannot(pub String);

impl Cannot {
    fn new(reason: &str) -> Self {
        Self(reason.to_string())
    }
}

impl From<ParseError> for Cannot {
    fn from(e: ParseError) -> Self {
        Self::new(e.0)
    }
}

/// What a fact needs from the machine.
pub trait Host {
    /// Runs a program: [`run::run`].
    fn run(&self, program: Program, args: &[&str]) -> Result<Output, RunError>;
    /// The text of a configuration file: [`fsops::read_config`].
    fn read_config(&self, path: &Path) -> Result<String, FsError>;
    /// The first bytes of a configuration file, `max` and one more: [`fsops::read_config_max`].
    fn read_config_max(&self, path: &Path, max: usize) -> Result<Vec<u8>, FsError>;
    /// The pathname expansion of an `Include` pattern: [`fsops::glob`].
    fn glob(&self, pattern: &str) -> Vec<PathBuf>;
    /// `[ -e ] || [ -L ]`: [`fsops::exists_or_link`].
    fn exists_or_link(&self, path: &Path) -> bool;
    /// The metadata of a path, its last link not followed: [`fsops::lstat_meta`].
    fn lstat(&self, path: &Path) -> Result<Option<Meta>, FsError>;
    /// The paths that match a pattern: [`fsops::glob_existing`].
    fn glob_existing(&self, pattern: &str) -> Result<Vec<PathBuf>, FsError>;
    /// What a path is after its links: [`fsops::kind`].
    fn kind(&self, path: &Path) -> Result<Option<Kind>, FsError>;
    /// Whether the owner of a file can execute it: [`fsops::is_executable`].
    fn is_executable(&self, path: &Path) -> Result<bool, FsError>;
    /// The names in a folder of configuration files: [`fsops::list_config`].
    fn list_config(&self, dir: &Path) -> Result<Vec<String>, FsError>;
    /// Opens a regular file with no link on its path ([`fsops::open_no_follow`]) and hands its
    /// bytes to `sink` in pieces, to the end.
    fn read_no_follow(&self, path: &Path, sink: &mut dyn FnMut(&[u8])) -> Result<(), FsError>;
    /// The metadata of a path after links: [`fsops::stat_meta`].
    fn stat(&self, path: &Path) -> Result<Option<Meta>, FsError>;
    /// The target of a link: [`fsops::read_link`].
    fn read_link(&self, path: &Path) -> Result<Option<PathBuf>, FsError>;
    /// The plan folders of `pending`: [`fsops::plan_dirs`].
    fn plan_dirs(&self, dir: &Path) -> Result<Vec<String>, FsError>;
    /// The clock.
    fn now(&self) -> SystemTime;
    /// The approvers file after its file checks: [`signature::read_approvers`].
    fn approvers_file(&self) -> Result<Vec<u8>, ApproversError>;
    /// The text of `/proc/<pid>/cgroup`. An error when the process has gone.
    fn cgroup(&self, pid: u32) -> Result<String, FsError>;
    /// The names in a folder with no link on its path: [`fsops::list_names`].
    fn list_names(&self, dir: &Path) -> Result<Vec<String>, FsError>;
}

/// The machine the helper runs on.
pub struct RealHost;

impl Host for RealHost {
    fn run(&self, program: Program, args: &[&str]) -> Result<Output, RunError> {
        run::run(program, args)
    }

    fn read_config(&self, path: &Path) -> Result<String, FsError> {
        fsops::read_config(path)
    }

    fn read_config_max(&self, path: &Path, max: usize) -> Result<Vec<u8>, FsError> {
        fsops::read_config_max(path, max)
    }

    fn glob(&self, pattern: &str) -> Vec<PathBuf> {
        fsops::glob(pattern)
    }

    fn exists_or_link(&self, path: &Path) -> bool {
        fsops::exists_or_link(path)
    }

    fn lstat(&self, path: &Path) -> Result<Option<Meta>, FsError> {
        fsops::lstat_meta(path)
    }

    fn glob_existing(&self, pattern: &str) -> Result<Vec<PathBuf>, FsError> {
        fsops::glob_existing(pattern)
    }

    fn kind(&self, path: &Path) -> Result<Option<Kind>, FsError> {
        fsops::kind(path)
    }

    fn is_executable(&self, path: &Path) -> Result<bool, FsError> {
        fsops::is_executable(path)
    }

    fn list_config(&self, dir: &Path) -> Result<Vec<String>, FsError> {
        fsops::list_config(dir)
    }

    fn read_no_follow(&self, path: &Path, sink: &mut dyn FnMut(&[u8])) -> Result<(), FsError> {
        let mut file = std::fs::File::from(fsops::open_no_follow(path)?);
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match file.read(&mut buf) {
                Ok(0) => return Ok(()),
                Ok(n) => sink(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e.into()),
            }
        }
    }

    fn stat(&self, path: &Path) -> Result<Option<Meta>, FsError> {
        fsops::stat_meta(path)
    }

    fn read_link(&self, path: &Path) -> Result<Option<PathBuf>, FsError> {
        fsops::read_link(path)
    }

    fn plan_dirs(&self, dir: &Path) -> Result<Vec<String>, FsError> {
        fsops::plan_dirs(dir)
    }

    fn now(&self) -> SystemTime {
        SystemTime::now()
    }

    fn approvers_file(&self) -> Result<Vec<u8>, ApproversError> {
        signature::read_approvers(Path::new(APPROVERS_FILE), 0)
    }

    fn cgroup(&self, pid: u32) -> Result<String, FsError> {
        fsops::read_config(Path::new(&format!("/proc/{pid}/cgroup")))
    }

    fn list_names(&self, dir: &Path) -> Result<Vec<String>, FsError> {
        fsops::list_names(dir)
    }
}

/// Reads the fact on this machine. The argument words are those that [`crate::parse_args`] checked.
pub fn run<T: AsRef<str>>(fact: Fact, arguments: &[T]) -> Result<String, Cannot> {
    run_on(&RealHost, fact, arguments)
}

/// Reads the fact through `host`. The value must have the fact's form and fit its output limit
/// with its newline, else the fact cannot be read.
pub fn run_on<T: AsRef<str>>(
    host: &dyn Host,
    fact: Fact,
    arguments: &[T],
) -> Result<String, Cannot> {
    let word = |i: usize| arguments.get(i).map_or("", AsRef::as_ref);
    let arg = word(0);
    let value = match fact {
        Fact::SshPasswordLogin => ssh_password_login(host)?,
        Fact::AccountState => account_state(host, arg)?,
        Fact::Listening => listening(host, arg)?,
        Fact::PackageVersion => package_version(host, arg)?,
        Fact::HelperChecksum => helper_checksum(host)?,
        Fact::Pending => pending(host)?,
        Fact::OsRelease => os_release(host)?,
        Fact::ApproverKeys => approver_keys(host),
        Fact::SshdOption => sshd_option(host, arg)?,
        Fact::SshdMatchKeywords => sshd_match_keywords(host)?,
        Fact::ListeningPorts => listening_ports(host)?,
        Fact::FirewallInput => nft_input::firewall_input(&ruleset(host)?)?,
        Fact::SeawallTables => seawall_tables(host)?,
        Fact::Unit => unit(host, arg)?,
        Fact::ActiveUnits => active_units(host)?,
        Fact::FileMeta => file_meta(host, arg)?,
        Fact::GlobMeta => glob_meta(host, arg)?,
        Fact::ConfigValue => files::config_value(host, arg, word(1))?,
        Fact::PamStack => files::pam_stack(host, arg)?,
        Fact::Limits => files::hard_limit(host, arg)?,
        Fact::Accounts => accounts(host)?,
        Fact::Groups => passwd_shadow::groups_value(&groups(host)?)?,
        Fact::Shells => shell_settings::shells(&optional(host, SHELLS)?),
        Fact::RootPath => root_path(host)?,
        Fact::ShellSettings => shell_settings(host)?,
        Fact::SudoDefaults => sudo_defaults(host)?,
        Fact::SudoRules => sudo_rules(host)?,
        Fact::PackageVersions => package_versions(host)?,
        Fact::AptSources => apt_sources(host)?,
    };
    if !fact.can_print(&value) || value.len() + 1 > fact.max_output() {
        return Err(Cannot::new("the value has an unexpected form"));
    }
    Ok(value)
}

/// Reads each entry of a checked batch on this machine and writes it to `out`, with the real
/// clock.
pub fn batch(entries: &[BatchEntry], out: &mut dyn Write) -> io::Result<()> {
    batch_on(&RealHost, entries, out, Instant::now)
}

/// Reads each entry of a checked batch through `host`, in order, and writes each to `out` as
/// soon as it is read: the header line `#seawall <index> <status> <length>`, then the bytes and
/// a line feed. The bytes are the value of a single `inspect` for status 0, and its stderr line
/// for status 1 and for an unknown fact or an unknown id, status 64. All without their line feed.
/// The deadline is [`DEADLINE_SECONDS`] after the first reading of `now`. An entry not started by
/// then is `skipped`, whatever its fact. An entry that has started runs to its end. A failed write
/// stops the batch.
pub fn batch_on(
    host: &dyn Host,
    entries: &[BatchEntry],
    out: &mut dyn Write,
    mut now: impl FnMut() -> Instant,
) -> io::Result<()> {
    let deadline = now().checked_add(Duration::from_secs(DEADLINE_SECONDS));
    for (i, entry) in entries.iter().enumerate() {
        let (status, bytes) = if deadline.is_some_and(|d| now() >= d) {
            (EntryStatus::Skipped, String::new())
        } else {
            match entry {
                BatchEntry::Unknown => (EntryStatus::Refused, format!("{PREFIX}{UNKNOWN_FACT}")),
                BatchEntry::UnknownId { fact } => {
                    let reason = argument_reason(*fact, ArgError::Form { index: 1 });
                    (EntryStatus::Refused, format!("{PREFIX}{reason}"))
                }
                BatchEntry::Fact { fact, arguments } => match run_on(host, *fact, arguments) {
                    Ok(value) => (EntryStatus::Ok, value),
                    Err(Cannot(reason)) => (
                        EntryStatus::Cannot,
                        format!("{PREFIX}cannot read {}: {reason}", fact.name()),
                    ),
                },
            }
        };
        out.write_all(batch::header(i + 1, status, bytes.len()).as_bytes())?;
        out.write_all(bytes.as_bytes())?;
        out.write_all(b"\n")?;
    }
    Ok(())
}

/// Runs a program and keeps its output when it exited 0, else gives `reason`.
fn run_ok(
    host: &dyn Host,
    program: Program,
    args: &[&str],
    reason: &str,
) -> Result<String, Cannot> {
    match host.run(program, args) {
        Ok(out) if out.success() => Ok(out.stdout),
        _ => Err(Cannot::new(reason)),
    }
}

/// The exit code of a program that started and exited, else `None`.
fn exit_code(host: &dyn Host, program: Program, args: &[&str]) -> (Option<i32>, String) {
    match host.run(program, args) {
        Ok(out) => (out.code, out.stdout),
        Err(_) => (None, String::new()),
    }
}

const SSHD_FILE: &str = "an sshd configuration file cannot be read";

/// The output of `sshd -T`: the effective configuration of the SSH server.
fn sshd_t(host: &dyn Host) -> Result<String, Cannot> {
    run_ok(host, Program::Sshd, &["-T"], "sshd -T failed")
}

/// The text of the main sshd configuration file.
fn sshd_config(host: &dyn Host) -> Result<String, Cannot> {
    host.read_config(Path::new(SSHD_CONFIG))
        .map_err(|_| Cannot::new(SSHD_FILE))
}

/// The texts of the files that an `Include` pattern matches. A path that does not exist, such as a
/// pattern with no file, is left out.
fn sshd_include(host: &dyn Host, pattern: &str) -> Result<Vec<String>, ParseError> {
    host.glob(pattern)
        .iter()
        .filter(|path| host.exists_or_link(path))
        .map(|path| host.read_config(path).map_err(|_| ParseError(SSHD_FILE)))
        .collect()
}

fn ssh_password_login(host: &dyn Host) -> Result<String, Cannot> {
    let out = sshd_t(host)?;
    let global = sshd::effective(&out)?;
    // The shell's early returns for "yes *" and "no yes yes": no file is read.
    if global.password || (global.kbd_interactive && global.use_pam) {
        return Ok("enabled".to_string());
    }
    let flags = sshd::match_flags(&sshd_config(host)?, |pattern| sshd_include(host, pattern))?;
    Ok(sshd::password_login(global, flags).to_string())
}

fn sshd_option(host: &dyn Host, keyword: &str) -> Result<String, Cannot> {
    Ok(sshd::option(&sshd_t(host)?, keyword)?)
}

fn sshd_match_keywords(host: &dyn Host) -> Result<String, Cannot> {
    Ok(sshd::match_keywords(&sshd_config(host)?, |pattern| {
        sshd_include(host, pattern)
    })?)
}

/// Today, in days since 1970-01-01.
fn today(host: &dyn Host) -> Result<u64, Cannot> {
    let since = host
        .now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Cannot::new("date failed"))?;
    Ok(since.as_secs() / 86_400)
}

fn account_state(host: &dyn Host, name: &str) -> Result<String, Cannot> {
    match exit_code(host, Program::Getent, &["passwd", name]).0 {
        Some(0) => {}
        Some(2) => return Ok("absent".to_string()),
        _ => return Err(Cannot::new("getent failed")),
    }
    let status = run_ok(host, Program::Passwd, &["-S", name], "passwd -S failed")?;
    let letter = passwd_shadow::status_letter(&status, name)?;
    const EXPIRY: &str = "cannot read the expiry date";
    let shadow = run_ok(host, Program::Getent, &["shadow", name], EXPIRY)?;
    let expiry = passwd_shadow::expiry(&shadow, name).map_err(|_| Cannot::new(EXPIRY))?;
    Ok(passwd_shadow::account_state(letter, expiry, today(host)?).to_string())
}

fn listening(host: &dyn Host, port: &str) -> Result<String, Cannot> {
    // parse_args checked the port, so this does not fail.
    let port: u16 = port
        .parse()
        .map_err(|_| Cannot::new("the port is not valid"))?;
    let out = run_ok(host, Program::Ss, &["-Hltn"], "ss failed")?;
    let (v4, v6) = match ss::listening(&out, port)? {
        ss::Listening::NotListening => return Ok("not-listening".to_string()),
        ss::Listening::LocalOnly => return Ok("local-only".to_string()),
        ss::Listening::NonLocal { v4, v6 } => (v4, v6),
    };
    let firewall = nft::firewall(&ruleset(host)?, port, v4, v6)?;
    Ok(format!("non-local firewall={}", firewall.name()))
}

/// The output of `nft list ruleset`.
fn ruleset(host: &dyn Host) -> Result<String, Cannot> {
    run_ok(
        host,
        Program::Nft,
        &["list", "ruleset"],
        "nft list ruleset failed",
    )
}

/// One line for each distinct listening socket, sorted, or `none`.
fn listening_ports(host: &dyn Host) -> Result<String, Cannot> {
    let sockets = ss::sockets(&run_ok(host, Program::Ss, &["-Hlntup"], "ss failed")?)?;
    if sockets.is_empty() {
        return Ok("none".to_string());
    }
    // Each process is read once, right after `ss` named it.
    let mut units: BTreeMap<u32, Option<String>> = BTreeMap::new();
    for pid in sockets.iter().flat_map(|s| &s.pids) {
        units.entry(*pid).or_insert_with(|| {
            let text = host.cgroup(*pid).ok()?;
            cgroup::unit(&text).map(str::to_string)
        });
    }
    let ruled = nft_input::RuledPorts::read(&ruleset(host)?)?;
    let lines: BTreeSet<(&str, u16, &str, &str, &str)> = sockets
        .iter()
        .map(|s| {
            (
                s.protocol,
                s.port,
                if s.local { "local" } else { "non-local" },
                owner(&s.pids, &units).unwrap_or("-"),
                if ruled.has(s) { "yes" } else { "no" },
            )
        })
        .collect();
    Ok(lines
        .into_iter()
        .map(|(protocol, port, scope, unit, ruled)| {
            format!("{protocol} {port} {scope} {unit} {ruled}")
        })
        .collect::<Vec<_>>()
        .join("\n"))
}

/// The one unit of the processes that hold a socket. systemd, pid 1, also holds the socket of a
/// service that it starts on the first connection, so it counts only when it is alone.
fn owner<'a>(pids: &[u32], units: &'a BTreeMap<u32, Option<String>>) -> Option<&'a str> {
    let mut found = None;
    for pid in pids.iter().filter(|pid| **pid != 1 || pids.len() == 1) {
        let unit = units.get(pid)?.as_deref()?;
        if found.is_some_and(|f| f != unit) {
            return None;
        }
        found = Some(unit);
    }
    found
}

/// The table of each file in [`TABLES_DIR`], and whether the running ruleset has it. The name of a
/// file gives its table, and a file of another name is left out.
fn seawall_tables(host: &dyn Host) -> Result<String, Cannot> {
    let names = match host.list_names(Path::new(TABLES_DIR)) {
        Ok(names) => names,
        Err(FsError::Io(e)) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(_) => return Err(Cannot(format!("{TABLES_DIR} cannot be listed"))),
    };
    let tables: BTreeSet<String> = names
        .iter()
        .filter_map(|name| name.strip_suffix(".nft"))
        .filter(|table| valid_seawall_table(table))
        .map(str::to_string)
        .collect();
    if tables.is_empty() {
        return Ok("none".to_string());
    }
    Ok(nft_input::seawall_tables(&ruleset(host)?, &tables)?)
}

/// The format of `dpkg-query`, as the shell passes it in one word.
const DPKG_FORMAT: &str = "-f=${db:Status-Status} ${Version}\n";

fn package_version(host: &dyn Host, name: &str) -> Result<String, Cannot> {
    let out = match exit_code(host, Program::DpkgQuery, &["-W", DPKG_FORMAT, name]) {
        (Some(0), out) => out,
        // dpkg-query exits 1 when no package matches the name.
        (Some(1), _) => return Ok("not-installed".to_string()),
        _ => return Err(Cannot::new("dpkg-query failed")),
    };
    Ok(dpkg_status::package_version(&out)?.value().to_string())
}

fn helper_checksum(host: &dyn Host) -> Result<String, Cannot> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hasher = Sha256::new();
    host.read_no_follow(Path::new(HELPER_PATH), &mut |bytes| hasher.update(bytes))
        .map_err(|_| Cannot::new("sha256sum failed"))?;
    let mut hex = String::with_capacity(64);
    for b in hasher.finalize().iter() {
        hex.push(char::from(HEX[usize::from(b >> 4)]));
        hex.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    Ok(hex)
}

fn pending(host: &dyn Host) -> Result<String, Cannot> {
    let mut ids = BTreeSet::new();
    match host.plan_dirs(Path::new(STATE_DIR)) {
        // The folder of the nonce files has the form of a plan id, and is none.
        Ok(names) => ids.extend(
            names
                .into_iter()
                .filter(|n| valid_plan_id(n) && n != SIGNED_DIR),
        ),
        Err(_) => return Err(Cannot(format!("{STATE_DIR} is not a directory"))),
    }
    let units = run_ok(
        host,
        Program::Systemctl,
        &[
            "list-units",
            "--all",
            "--plain",
            "--no-legend",
            "--no-pager",
            "--type=timer",
            "seawall-reverse-*.timer",
        ],
        "systemctl list-units failed",
    )?;
    for line in units.split('\n') {
        // A failed unit can carry a mark in the first column, so the unit is the first of fields
        // 1 and 2 that ends in .timer.
        let unit = line
            .split([' ', '\t'])
            .filter(|f| !f.is_empty())
            .take(2)
            .find(|f| f.ends_with(".timer"));
        let id = unit
            .and_then(|u| u.strip_prefix("seawall-reverse-"))
            .and_then(|u| u.strip_suffix(".timer"));
        if let Some(id) = id.filter(|id| valid_plan_id(id)) {
            ids.insert(id.to_string());
        }
    }
    if ids.is_empty() {
        return Ok("none".to_string());
    }
    Ok(ids.into_iter().collect::<Vec<_>>().join("\n"))
}

/// The enrolled keys, `none`, or `invalid <reason>`: every outcome is a value.
fn approver_keys(host: &dyn Host) -> String {
    match host
        .approvers_file()
        .and_then(|bytes| approvers::parse(&bytes))
    {
        Ok(list) => approvers::approver_keys_value(&list),
        Err(e) => format!("invalid {}", e.reason()),
    }
}

const SYSTEMCTL_SHOW: &str = "systemctl show failed";

fn unit(host: &dyn Host, name: &str) -> Result<String, Cannot> {
    let out = run_ok(
        host,
        Program::Systemctl,
        &[
            "show",
            "--no-pager",
            "-p",
            "LoadState,UnitFileState,ActiveState",
            // A unit name can start with `-`, as `-.mount` does.
            "--",
            name,
        ],
        SYSTEMCTL_SHOW,
    )?;
    Ok(systemd_show::unit(&out)?)
}

fn active_units(host: &dyn Host) -> Result<String, Cannot> {
    let out = run_ok(
        host,
        Program::Systemctl,
        &[
            "show",
            "--no-pager",
            "-p",
            "Id,Type,ActiveState,SubState,NRestarts",
            "--type=service",
            "--state=active,reloading,refreshing,activating,failed",
            // No shell runs, so the pattern reaches systemctl as it is.
            "*",
        ],
        SYSTEMCTL_SHOW,
    )?;
    Ok(systemd_show::active_units(&out)?)
}

/// The output of `cvtsudoers` for the file and the files that it includes. `-c ''` ignores
/// `/etc/cvtsudoers.conf`, which can leave rules out. With `expand`, the aliases are expanded.
fn cvtsudoers(host: &dyn Host, file: &str, expand: bool) -> Result<String, Cannot> {
    let args: &[&str] = if expand {
        &["-c", "", "-e", "-f", "sudoers", file]
    } else {
        &["-c", "", "-f", "sudoers", file]
    };
    run_ok(host, Program::Cvtsudoers, args, "cvtsudoers failed")
}

fn sudo_defaults(host: &dyn Host) -> Result<String, Cannot> {
    Ok(sudoers::defaults(&cvtsudoers(host, SUDOERS, false)?)?)
}

fn sudo_rules(host: &dyn Host) -> Result<String, Cannot> {
    let plain = cvtsudoers(host, SUDOERS, false)?;
    let expanded = cvtsudoers(host, SUDOERS, true)?;
    let mut drop_ins = Vec::new();
    for path in host.glob(SUDOERS_DROP_INS) {
        // A pattern without a match comes back as itself.
        if !host.exists_or_link(&path) {
            continue;
        }
        let Some(path) = path.to_str() else {
            continue;
        };
        let name = path.rsplit('/').next().unwrap_or(path);
        if !sudoers::is_drop_in(name) {
            continue;
        }
        // The rules of a drop-in that cannot be read are in the merged output, so they stay in the
        // value, under the main file.
        if let Ok(output) = cvtsudoers(host, path, false) {
            drop_ins.push((name.to_string(), output));
        }
    }
    Ok(sudoers::rules(&plain, &expanded, &drop_ins)?)
}

/// The bytes that the files of one fact may still have.
struct Budget {
    left: usize,
    /// The reason when the files have more.
    over: &'static str,
}

impl Budget {
    /// The text of a file, each invalid UTF-8 byte as U+FFFD. The first error is the file's own, and
    /// the second is that the files are too large.
    fn read(&mut self, host: &dyn Host, path: &Path) -> Result<Result<String, FsError>, Cannot> {
        let bytes = match host.read_config_max(path, self.left) {
            Ok(bytes) => bytes,
            Err(e) => return Ok(Err(e)),
        };
        self.left = self
            .left
            .checked_sub(bytes.len())
            .ok_or_else(|| Cannot::new(self.over))?;
        Ok(Ok(String::from_utf8_lossy(&bytes).into_owned()))
    }
}

fn dpkg_budget() -> Budget {
    Budget {
        left: MAX_DPKG_BYTES,
        over: "the package status is too large",
    }
}

/// dpkg removes its journal only after the status file holds it. So the journal is read first, and
/// what is gone from it by then is in the status file that is read after it.
fn package_versions(host: &dyn Host) -> Result<String, Cannot> {
    let mut budget = dpkg_budget();
    let journal = match dpkg_journal(host, &mut budget)? {
        Some(journal) => journal,
        None => {
            budget = dpkg_budget();
            Vec::new()
        }
    };
    let status = budget
        .read(host, Path::new(DPKG_STATUS))?
        .map_err(|_| Cannot(format!("{DPKG_STATUS} is missing or unreadable")))?;
    Ok(dpkg_status::package_versions(&status, &journal)?)
}

/// The texts of dpkg's journal in the order of their numbers, or `None` when a file is gone since
/// the listing. An older file that was read may then be older than the status file, so none counts.
fn dpkg_journal(host: &dyn Host, budget: &mut Budget) -> Result<Option<Vec<String>>, Cannot> {
    let unreadable = || Cannot(format!("{DPKG_JOURNAL} cannot be read"));
    let mut names = match host.list_config(Path::new(DPKG_JOURNAL)) {
        Ok(names) => names,
        Err(e) if e.is_missing() => return Ok(Some(Vec::new())),
        Err(_) => return Err(unreadable()),
    };
    names.retain(|name| !name.is_empty() && name.bytes().all(|c| c.is_ascii_digit()));
    if names.len() > MAX_LISTED_FILES {
        return Err(Cannot(format!("{DPKG_JOURNAL} has too many files")));
    }
    // dpkg gives all names one length.
    names.sort_by(|a, b| (a.len(), a).cmp(&(b.len(), b)));
    let mut texts = Vec::new();
    for name in names {
        match budget.read(host, &Path::new(DPKG_JOURNAL).join(name))? {
            Ok(text) => texts.push(text),
            Err(e) if e.is_missing() => return Ok(None),
            Err(_) => return Err(unreadable()),
        }
    }
    Ok(Some(texts))
}

/// apt reads the main file first and then those of the folder, sorted by name. It ignores a path
/// that leads to no regular file.
fn apt_sources(host: &dyn Host) -> Result<String, Cannot> {
    let mut names = match host.list_config(Path::new(APT_SOURCES_D)) {
        Ok(names) => names,
        Err(e) if e.is_missing() => Vec::new(),
        Err(_) => return Err(Cannot(format!("{APT_SOURCES_D} cannot be read"))),
    };
    names.sort();
    let mut paths = vec![(apt_sources::Format::OneLine, PathBuf::from(APT_SOURCES))];
    paths.extend(names.iter().filter_map(|name| {
        let format = apt_sources::source_format(name)?;
        Some((format, Path::new(APT_SOURCES_D).join(name)))
    }));
    if paths.len() > MAX_LISTED_FILES + 1 {
        return Err(Cannot(format!("{APT_SOURCES_D} has too many files")));
    }
    let unreadable = || Cannot::new("a file of package sources cannot be read");
    let mut budget = Budget {
        left: MAX_APT_BYTES,
        over: "the files of package sources are too large",
    };
    let mut files = Vec::new();
    for (format, path) in paths {
        if host.kind(&path).map_err(|_| unreadable())? == Some(Kind::File) {
            let text = budget.read(host, &path)?.map_err(|_| unreadable())?;
            files.push((format, text));
        }
    }
    Ok(apt_sources::apt_sources(&files)?)
}

fn os_release(host: &dyn Host) -> Result<String, Cannot> {
    Ok(os_release::parse(&required(host, OS_RELEASE)?)?.value())
}

/// The text of a file that the fact cannot do without.
fn required(host: &dyn Host, path: &str) -> Result<String, Cannot> {
    host.read_config(Path::new(path))
        .map_err(|_| Cannot(format!("{path} is missing or unreadable")))
}

/// The text of a file that may be missing, `None` when it is. A file that is there and cannot be
/// read is an error.
fn existing(host: &dyn Host, path: &str) -> Result<Option<String>, Cannot> {
    match host.read_config(Path::new(path)) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.is_missing() => Ok(None),
        Err(_) => Err(Cannot(format!("{path} cannot be read"))),
    }
}

/// [`existing`], with an empty text for a missing file.
fn optional(host: &dyn Host, path: &str) -> Result<String, Cannot> {
    Ok(existing(host, path)?.unwrap_or_default())
}

fn passwd(host: &dyn Host) -> Result<Vec<passwd_shadow::Account>, Cannot> {
    Ok(passwd_shadow::passwd(&required(host, PASSWD)?)?)
}

fn groups(host: &dyn Host) -> Result<Vec<passwd_shadow::Group>, Cannot> {
    Ok(passwd_shadow::group(&required(host, GROUP)?)?)
}

/// The metadata of a path after links, as the parsers read it.
fn stat(host: &dyn Host, path: impl AsRef<Path>) -> Result<Option<FileMeta>, FsError> {
    Ok(host.stat(path.as_ref())?.map(|meta| FileMeta {
        kind: type_word(meta.kind),
        mode: meta.mode,
        uid: meta.uid,
        gid: meta.gid,
    }))
}

fn accounts(host: &dyn Host) -> Result<String, Cannot> {
    let context = passwd_shadow::AccountContext {
        shadow: &passwd_shadow::shadow(&required(host, SHADOW)?)?,
        groups: &groups(host)?,
        uid_min: shell_settings::uid_min(&optional(host, LOGIN_DEFS)?)?,
        today: today(host)?,
    };
    Ok(passwd_shadow::accounts_value(
        &passwd(host)?,
        &context,
        |home| stat(host, home),
    )?)
}

/// The most links that [`nearest_folder`] follows, as many as the kernel does for one path.
const MAX_LINKS: usize = 40;

/// The metadata after links of the nearest folder above `path` that exists: a user who can write to
/// it can make the absent `path`. A link to nothing leads to the place that it names, because that
/// is where the missing folder would be. `None` when there is no such folder, or too many links.
fn nearest_folder(host: &dyn Host, path: &str) -> Result<Option<FileMeta>, FsError> {
    // Without a slash at its end, a path names the link itself.
    let mut path: PathBuf = Path::new(path).components().collect();
    let mut links = 0;
    loop {
        if let Some(target) = host.read_link(&path)? {
            links += 1;
            if links > MAX_LINKS {
                return Ok(None);
            }
            // An absolute target takes the place of the whole path.
            path.pop();
            path = path.join(target).components().collect();
        } else if !path.pop() {
            return Ok(None);
        }
        if let Some(meta) = stat(host, &path)? {
            return Ok(Some(meta));
        }
    }
}

fn root_path(host: &dyn Host) -> Result<String, Cannot> {
    let unreadable = || Cannot::new("a folder of PATH cannot be read");
    let (accounts, groups) = (passwd(host)?, groups(host)?);
    let folders =
        shell_settings::root_folders(&optional(host, LOGIN_DEFS)?, &optional(host, ENVIRONMENT)?)?;
    shell_settings::root_path_value(
        &folders,
        |folder| stat(host, folder).map_err(|_| unreadable()),
        |folder| {
            nearest_folder(host, folder)
                .ok()
                .flatten()
                .ok_or_else(unreadable)
        },
        |uid| passwd_shadow::owner_name(&accounts, uid),
        |gid| passwd_shadow::group_name(&groups, gid),
    )
}

fn shell_settings(host: &dyn Host) -> Result<String, Cannot> {
    let mut files = shell_settings::LoginFiles {
        profile: optional(host, PROFILE)?,
        bash_bashrc: optional(host, BASH_BASHRC)?,
        root_bashrc: optional(host, ROOT_BASHRC)?,
        ..Default::default()
    };
    // With no match, the expansion gives the pattern itself, which is a missing file.
    for path in host.glob(PROFILE_D) {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        match host.read_config(&path) {
            Ok(text) => files.profile_d.push((name.into_owned(), text)),
            Err(e) if e.is_missing() => {}
            Err(_) => return Err(Cannot::new("a file of /etc/profile.d cannot be read")),
        }
    }
    for path in ROOT_PROFILES {
        if let Some(text) = existing(host, path)? {
            files.root_profile = text;
            break;
        }
    }
    Ok(shell_settings::shell_settings(&files))
}

/// The word of a file type, one of `protocol::facts::FILE_TYPES`.
fn type_word(kind: FileType) -> &'static str {
    match kind {
        FileType::RegularFile => "file",
        FileType::Directory => "directory",
        FileType::Symlink => "link",
        FileType::Fifo => "fifo",
        FileType::Socket => "socket",
        FileType::CharacterDevice => "char-device",
        FileType::BlockDevice => "block-device",
        FileType::Unknown => "unknown",
    }
}

/// The names of the owners and groups of one fact read. Each id is looked up once.
struct Names<'a> {
    host: &'a dyn Host,
    users: BTreeMap<u32, String>,
    groups: BTreeMap<u32, String>,
}

impl<'a> Names<'a> {
    fn new(host: &'a dyn Host) -> Self {
        Self {
            host,
            users: BTreeMap::new(),
            groups: BTreeMap::new(),
        }
    }

    /// The fields `<type> <mode> <owner> <group>` of a file.
    fn fields(&mut self, meta: Meta) -> Result<String, Cannot> {
        // A passwd line has 7 fields and a group line has 4.
        let owner = name_of(self.host, &mut self.users, "passwd", 7, meta.uid)?;
        let group = name_of(self.host, &mut self.groups, "group", 4, meta.gid)?;
        let kind = type_word(meta.kind);
        Ok(format!("{kind} {:04o} {owner} {group}", meta.mode))
    }
}

/// The name of an id in the database, as one word, or the number when `getent` reports the id as
/// unknown (exit 2). Any other end of `getent` makes the fact unreadable.
fn name_of(
    host: &dyn Host,
    known: &mut BTreeMap<u32, String>,
    database: &str,
    line_fields: usize,
    id: u32,
) -> Result<String, Cannot> {
    if let Some(name) = known.get(&id) {
        return Ok(name.clone());
    }
    let number = id.to_string();
    let name = match exit_code(host, Program::Getent, &[database, &number]) {
        (Some(0), out) => {
            let fields: Vec<&str> = out.split(':').collect();
            if out.contains('\n')
                || fields.len() != line_fields
                || fields[0].is_empty()
                || fields[2] != number
            {
                return Err(Cannot::new("getent printed an unexpected line"));
            }
            escape(fields[0].as_bytes())
        }
        (Some(2), _) => number,
        _ => return Err(Cannot::new("getent failed")),
    };
    known.insert(id, name.clone());
    Ok(name)
}

const LSTAT_FAILED: &str = "lstat failed";

fn file_meta(host: &dyn Host, id: &str) -> Result<String, Cannot> {
    // parse_args checked the id, so this does not fail.
    let path = path_of(id).ok_or_else(|| Cannot::new("the path id is not valid"))?;
    match host.lstat(Path::new(path)) {
        Ok(Some(meta)) => Names::new(host).fields(meta),
        Ok(None) => Ok("absent".to_string()),
        Err(_) => Err(Cannot::new(LSTAT_FAILED)),
    }
}

fn glob_meta(host: &dyn Host, id: &str) -> Result<String, Cannot> {
    // parse_args checked the id, so this does not fail.
    let patterns = patterns_of(id).ok_or_else(|| Cannot::new("the glob id is not valid"))?;
    let mut names = Names::new(host);
    // By the printed path, so the lines are sorted and no path comes twice.
    let mut files = BTreeMap::new();
    for pattern in patterns {
        let paths = host
            .glob_existing(pattern)
            .map_err(|_| Cannot::new("a folder or file of the pattern cannot be read"))?;
        for path in paths {
            match host.lstat(&path) {
                Ok(Some(meta)) => {
                    files.insert(escape(path.as_os_str().as_bytes()), names.fields(meta)?);
                }
                // The file went away after its folder was listed.
                Ok(None) => {}
                Err(_) => return Err(Cannot::new(LSTAT_FAILED)),
            }
        }
    }
    if files.is_empty() {
        return Ok("absent".to_string());
    }
    let lines: Vec<String> = files
        .into_iter()
        .map(|(path, fields)| format!("{path} {fields}"))
        .collect();
    Ok(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::{HashMap, HashSet};
    use std::io;
    use std::time::Duration;

    use protocol::facts::FILE_TYPES;
    use protocol::tables::{CONFIG_KEYS, GLOB_PATTERNS, PAM_SERVICES, PATH_FILES, config_file};

    use crate::signature::testing;

    const MACHINES: [&str; 4] = [
        "debian-clean",
        "debian-planted",
        "ubuntu-clean",
        "ubuntu-planted",
    ];
    const DROP_INS: &str = "/etc/ssh/sshd_config.d/*.conf";

    /// The words of an argument text, one space between them.
    fn words(arguments: Option<&str>) -> Vec<String> {
        arguments
            .into_iter()
            .flat_map(|text| text.split(' '))
            .map(str::to_string)
            .collect()
    }

    /// A file of the range fixtures of crates/protocol.
    fn fixture(module: &str, name: &str) -> String {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../protocol/tests/fixtures")
            .join(module)
            .join(name);
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    fn fixture_names(module: &str, prefix: &str) -> Vec<String> {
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

    /// How a fake program ends.
    #[derive(Clone)]
    enum Exit {
        Code(i32, String),
        Signal,
    }

    /// A machine in memory. A program with no entry is missing: it cannot be started.
    struct Fake {
        programs: HashMap<String, Exit>,
        files: HashMap<PathBuf, String>,
        /// Paths that exist but cannot be read, such as a link to nothing.
        unreadable: HashSet<PathBuf>,
        /// The names in each folder.
        folders: HashMap<PathBuf, Vec<String>>,
        /// Files and folders that the helper may not open.
        denied: HashSet<PathBuf>,
        /// Paths that lead to the null device.
        null: HashSet<PathBuf>,
        /// Files that their owner can execute.
        executable: HashSet<PathBuf>,
        /// Files whose mode cannot be read, although their text can.
        no_mode: HashSet<PathBuf>,
        /// The metadata after links of each path, or the error of its `stat`. Any other is absent.
        stats: HashMap<PathBuf, Result<Meta, io::ErrorKind>>,
        stated: RefCell<Vec<PathBuf>>,
        /// The target of each link, or the error of its `readlink`. Any other path is no link.
        links: HashMap<PathBuf, Result<PathBuf, io::ErrorKind>>,
        globs: HashMap<String, Vec<PathBuf>>,
        helper: Option<Vec<u8>>,
        plans: Option<Vec<String>>,
        now: SystemTime,
        read: RefCell<Vec<PathBuf>>,
        approvers: Result<Vec<u8>, ApproversError>,
        /// The cgroup file of each process.
        cgroups: HashMap<u32, String>,
        /// The pids whose cgroup file was read, in order.
        cgroups_read: RefCell<Vec<u32>>,
        /// The names in the tables folder, or how it fails.
        tables: Result<Vec<String>, fn() -> FsError>,
        /// The programs that ran, in order.
        ran: RefCell<Vec<String>>,
        /// The metadata of each path. A path with no entry is absent.
        metas: HashMap<PathBuf, Meta>,
        /// The matches of each pattern of `glob_existing`. A pattern with no entry has none.
        matches: HashMap<String, Vec<PathBuf>>,
        /// Patterns with a folder that cannot be read.
        closed: HashSet<String>,
    }

    impl Fake {
        fn new() -> Self {
            Self {
                programs: HashMap::new(),
                files: HashMap::new(),
                unreadable: HashSet::new(),
                folders: HashMap::new(),
                denied: HashSet::new(),
                null: HashSet::new(),
                executable: HashSet::new(),
                no_mode: HashSet::new(),
                stats: HashMap::new(),
                stated: RefCell::new(Vec::new()),
                links: HashMap::new(),
                globs: HashMap::new(),
                helper: None,
                plans: Some(Vec::new()),
                now: UNIX_EPOCH + Duration::from_secs(20_806 * 86_400 + 3600),
                read: RefCell::new(Vec::new()),
                approvers: Err(ApproversError::Missing),
                cgroups: HashMap::new(),
                cgroups_read: RefCell::new(Vec::new()),
                tables: Err(|| FsError::Io(io::Error::from(io::ErrorKind::NotFound))),
                ran: RefCell::new(Vec::new()),
                metas: HashMap::new(),
                matches: HashMap::new(),
                closed: HashSet::new(),
            }
        }

        fn program(mut self, command: &str, code: i32, out: &str) -> Self {
            self.programs
                .insert(command.to_string(), Exit::Code(code, out.to_string()));
            self
        }

        fn signal(mut self, command: &str) -> Self {
            self.programs.insert(command.to_string(), Exit::Signal);
            self
        }

        fn file(mut self, path: &str, text: &str) -> Self {
            self.files.insert(PathBuf::from(path), text.to_string());
            self
        }

        fn unreadable(mut self, path: &str) -> Self {
            self.unreadable.insert(PathBuf::from(path));
            self
        }

        fn folder(mut self, path: &str, names: &[&str]) -> Self {
            self.folders.insert(
                PathBuf::from(path),
                names.iter().map(|n| n.to_string()).collect(),
            );
            self
        }

        fn denied(mut self, path: &str) -> Self {
            self.denied.insert(PathBuf::from(path));
            self
        }

        fn null(mut self, path: &str) -> Self {
            self.null.insert(PathBuf::from(path));
            self
        }

        fn executable(mut self, path: &str) -> Self {
            self.executable.insert(PathBuf::from(path));
            self
        }

        fn no_mode(mut self, path: &str) -> Self {
            self.no_mode.insert(PathBuf::from(path));
            self
        }

        fn directory(mut self, path: &str, mode: u32, uid: u32, gid: u32) -> Self {
            let meta = Meta {
                kind: FileType::Directory,
                mode,
                uid,
                gid,
            };
            self.stats.insert(PathBuf::from(path), Ok(meta));
            self
        }

        fn stat_error(mut self, path: &str, kind: io::ErrorKind) -> Self {
            self.stats.insert(PathBuf::from(path), Err(kind));
            self
        }

        /// A link to nothing: a `stat` of the path finds no file.
        fn link(mut self, path: &str, target: Result<&str, io::ErrorKind>) -> Self {
            self.links
                .insert(PathBuf::from(path), target.map(PathBuf::from));
            self
        }

        fn glob_to(mut self, pattern: &str, paths: &[&str]) -> Self {
            self.globs.insert(
                pattern.to_string(),
                paths.iter().map(PathBuf::from).collect(),
            );
            self
        }

        fn meta(mut self, path: impl AsRef<Path>, kind: FileType, mode: u32, ids: u32) -> Self {
            let meta = Meta {
                kind,
                mode,
                uid: ids,
                gid: ids,
            };
            self.metas.insert(path.as_ref().to_path_buf(), meta);
            self
        }

        fn matching(mut self, pattern: &str, paths: &[&str]) -> Self {
            self.matches.insert(
                pattern.to_string(),
                paths.iter().map(PathBuf::from).collect(),
            );
            self
        }

        /// `getent` knows this id as this name, in both databases.
        fn named(self, id: u32, name: &str) -> Self {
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
        fn read(&self, fact: Fact, arguments: Option<&str>) -> Result<String, String> {
            run_on(self, fact, &words(arguments)).map_err(|Cannot(r)| r)
        }
    }

    impl Host for Fake {
        fn run(&self, program: Program, args: &[&str]) -> Result<Output, RunError> {
            let key = std::iter::once(program.name())
                .chain(args.iter().copied())
                .collect::<Vec<_>>()
                .join(" ");
            self.ran.borrow_mut().push(key.clone());
            match self.programs.get(&key) {
                Some(Exit::Code(code, out)) => Ok(Output {
                    code: Some(*code),
                    stdout: run::text(out.as_bytes()),
                }),
                Some(Exit::Signal) => Ok(Output {
                    code: None,
                    stdout: String::new(),
                }),
                None => Err(RunError(io::Error::from(io::ErrorKind::NotFound))),
            }
        }

        fn read_config(&self, path: &Path) -> Result<String, FsError> {
            self.read.borrow_mut().push(path.to_path_buf());
            if self.null.contains(path) || self.folders.contains_key(path) {
                return Err(FsError::NotRegular);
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

        fn glob(&self, pattern: &str) -> Vec<PathBuf> {
            self.globs
                .get(pattern)
                .cloned()
                .unwrap_or_else(|| vec![PathBuf::from(pattern)])
        }

        fn exists_or_link(&self, path: &Path) -> bool {
            self.files.contains_key(path) || self.unreadable.contains(path)
        }

        fn lstat(&self, path: &Path) -> Result<Option<Meta>, FsError> {
            if self.unreadable.contains(path) {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied).into());
            }
            Ok(self.metas.get(path).copied())
        }

        fn glob_existing(&self, pattern: &str) -> Result<Vec<PathBuf>, FsError> {
            if self.closed.contains(pattern) {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied).into());
            }
            Ok(self.matches.get(pattern).cloned().unwrap_or_default())
        }

        fn kind(&self, path: &Path) -> Result<Option<Kind>, FsError> {
            // A path with a slash at its end is the same folder.
            let path: PathBuf = path.components().collect();
            Ok(if self.folders.contains_key(&path) {
                Some(Kind::Folder)
            } else if self.null.contains(&path) {
                Some(Kind::Null)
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
            assert_eq!(path, Path::new(HELPER_PATH));
            let bytes = self.helper.as_ref().ok_or(FsError::NotRegular)?;
            for piece in bytes.chunks(3) {
                sink(piece);
            }
            Ok(())
        }

        fn stat(&self, path: &Path) -> Result<Option<Meta>, FsError> {
            self.stated.borrow_mut().push(path.to_path_buf());
            match self.stats.get(path) {
                None => Ok(None),
                Some(Ok(meta)) => Ok(Some(*meta)),
                Some(Err(kind)) => Err(io::Error::from(*kind).into()),
            }
        }

        fn read_link(&self, path: &Path) -> Result<Option<PathBuf>, FsError> {
            match self.links.get(path) {
                None => Ok(None),
                Some(Ok(target)) => Ok(Some(target.clone())),
                Some(Err(kind)) => Err(io::Error::from(*kind).into()),
            }
        }

        fn plan_dirs(&self, dir: &Path) -> Result<Vec<String>, FsError> {
            assert_eq!(dir, Path::new(STATE_DIR));
            self.plans.clone().ok_or(FsError::NotDirectory)
        }

        fn now(&self) -> SystemTime {
            self.now
        }

        fn approvers_file(&self) -> Result<Vec<u8>, ApproversError> {
            self.approvers.clone()
        }

        fn cgroup(&self, pid: u32) -> Result<String, FsError> {
            self.cgroups_read.borrow_mut().push(pid);
            self.cgroups
                .get(&pid)
                .cloned()
                .ok_or_else(|| FsError::Io(io::Error::from(io::ErrorKind::NotFound)))
        }

        fn list_names(&self, dir: &Path) -> Result<Vec<String>, FsError> {
            assert_eq!(dir, Path::new(TABLES_DIR));
            self.tables.clone().map_err(|e| e())
        }
    }

    // --- os_release ------------------------------------------------------------------------

    #[test]
    fn os_release_reads_the_fixtures() {
        for machine in MACHINES {
            let fake = Fake::new().file(
                OS_RELEASE,
                &fixture("os_release", &format!("{machine}.os-release")),
            );
            let want = if machine.starts_with("debian") {
                "debian 13"
            } else {
                "ubuntu 24.04"
            };
            assert_eq!(fake.read(Fact::OsRelease, None).unwrap(), want, "{machine}");
        }
    }

    #[test]
    fn os_release_reasons() {
        assert_eq!(
            Fake::new().read(Fact::OsRelease, None).unwrap_err(),
            "/etc/os-release is missing or unreadable"
        );
        // The parser's reason holds the prefix once.
        let fake = Fake::new().file(OS_RELEASE, "VERSION_ID=13\n");
        assert_eq!(
            fake.read(Fact::OsRelease, None).unwrap_err(),
            "/etc/os-release: no ID line"
        );
    }

    // --- ssh_password_login ----------------------------------------------------------------

    fn sshd_t(triple: &str) -> String {
        let [p, k, u] = triple.split(' ').collect::<Vec<_>>()[..] else {
            panic!("{triple}");
        };
        format!(
            "port 22\npasswordauthentication {p}\nkbdinteractiveauthentication {k}\nusepam {u}\n"
        )
    }

    #[test]
    fn ssh_password_login_reads_the_fixtures() {
        for machine in MACHINES {
            let drop_ins = fixture_names("sshd", &format!("{machine}.sshd_config.d."));
            let paths: Vec<String> = drop_ins
                .iter()
                .map(|n| format!("/etc/ssh/sshd_config.d/{}", n.rsplit_once(".d.").unwrap().1))
                .collect();
            let mut fake = Fake::new()
                .program("sshd -T", 0, &fixture("sshd", &format!("{machine}.sshd-T")))
                .file(
                    SSHD_CONFIG,
                    &fixture("sshd", &format!("{machine}.sshd_config")),
                );
            for (name, path) in drop_ins.iter().zip(&paths) {
                fake = fake.file(path, &fixture("sshd", name));
            }
            let path_refs: Vec<&str> = paths.iter().map(String::as_str).collect();
            fake = fake.glob_to(DROP_INS, &path_refs);
            let planted = machine.ends_with("planted");
            let want = if planted { "enabled" } else { "disabled" };
            assert_eq!(
                fake.read(Fact::SshPasswordLogin, None).unwrap(),
                want,
                "{machine}"
            );
            if planted {
                // The global value decides: no file is read.
                assert!(fake.read.borrow().is_empty(), "{machine}");
            } else {
                let mut want_read = vec![PathBuf::from(SSHD_CONFIG)];
                want_read.extend(paths.iter().map(PathBuf::from));
                assert_eq!(*fake.read.borrow(), want_read, "{machine}");
            }
        }
    }

    #[test]
    fn ssh_password_login_program_failures() {
        for fake in [
            Fake::new(),
            Fake::new().program("sshd -T", 255, &sshd_t("no no yes")),
            Fake::new().signal("sshd -T"),
        ] {
            assert_eq!(
                fake.read(Fact::SshPasswordLogin, None).unwrap_err(),
                "sshd -T failed"
            );
        }
        let fake = Fake::new().program("sshd -T", 0, "passwordauthentication maybe\n");
        assert_eq!(
            fake.read(Fact::SshPasswordLogin, None).unwrap_err(),
            "sshd -T printed no single passwordauthentication, kbdinteractiveauthentication or usepam line"
        );
    }

    #[test]
    fn ssh_password_login_global_triples() {
        // "no yes yes" is enabled with no file read, even when the main file cannot be read.
        for (triple, want) in [
            ("yes no no", "enabled"),
            ("yes yes yes", "enabled"),
            ("no yes yes", "enabled"),
        ] {
            let fake = Fake::new().program("sshd -T", 0, &sshd_t(triple));
            assert_eq!(fake.read(Fact::SshPasswordLogin, None).unwrap(), want);
            assert!(fake.read.borrow().is_empty(), "{triple}");
        }
        for triple in ["no no yes", "no yes no", "no no no"] {
            let fake = Fake::new()
                .program("sshd -T", 0, &sshd_t(triple))
                .file(SSHD_CONFIG, "PasswordAuthentication no\n");
            assert_eq!(
                fake.read(Fact::SshPasswordLogin, None).unwrap(),
                "disabled",
                "{triple}"
            );
        }
    }

    #[test]
    fn ssh_password_login_unreadable_main_file() {
        let fake = Fake::new().program("sshd -T", 0, &sshd_t("no no yes"));
        assert_eq!(
            fake.read(Fact::SshPasswordLogin, None).unwrap_err(),
            SSHD_FILE
        );
    }

    #[test]
    fn ssh_password_login_follows_include_globs() {
        let base = Fake::new()
            .program("sshd -T", 0, &sshd_t("no no yes"))
            .file(
                SSHD_CONFIG,
                "Include /etc/ssh/d/*.conf\nInclude extra.conf\n",
            );
        let fake = Fake::new()
            .program("sshd -T", 0, &sshd_t("no no yes"))
            .file(SSHD_CONFIG, "Include /etc/ssh/d/*.conf\n")
            .glob_to(
                "/etc/ssh/d/*.conf",
                &["/etc/ssh/d/a.conf", "/etc/ssh/d/b.conf"],
            )
            .file("/etc/ssh/d/a.conf", "Port 22\n")
            .file(
                "/etc/ssh/d/b.conf",
                "Match User x\n  PasswordAuthentication yes\n",
            );
        assert_eq!(fake.read(Fact::SshPasswordLogin, None).unwrap(), "enabled");
        // A Match block with keyboard-interactive on and the global no no yes.
        let kbd = |triple: &str| {
            Fake::new()
                .program("sshd -T", 0, &sshd_t(triple))
                .file(SSHD_CONFIG, "Include kbd.conf\n")
                .file(
                    "/etc/ssh/kbd.conf",
                    "Match Group g\nKbdInteractiveAuthentication yes\n",
                )
                .read(Fact::SshPasswordLogin, None)
                .unwrap()
        };
        assert_eq!(kbd("no no yes"), "enabled");
        assert_eq!(kbd("no no no"), "disabled");
        // A pattern that matches nothing gives the pattern itself, which does not exist: skipped.
        assert_eq!(base.read(Fact::SshPasswordLogin, None).unwrap(), "disabled");
        // A link to nothing exists for [ -L ] and cannot be read.
        let dangling = Fake::new()
            .program("sshd -T", 0, &sshd_t("no no yes"))
            .file(SSHD_CONFIG, "Include dangling.conf\n")
            .unreadable("/etc/ssh/dangling.conf");
        assert_eq!(
            dangling.read(Fact::SshPasswordLogin, None).unwrap_err(),
            SSHD_FILE
        );
        // A configuration error of the parser goes through.
        let bad = Fake::new()
            .program("sshd -T", 0, &sshd_t("no no yes"))
            .file(SSHD_CONFIG, "Match all\nInclude x.conf\n");
        assert_eq!(
            bad.read(Fact::SshPasswordLogin, None).unwrap_err(),
            "an Include line inside a Match block"
        );
    }

    // --- sshd_option -----------------------------------------------------------------------

    #[test]
    fn sshd_option_reads_the_fixtures() {
        for machine in MACHINES {
            let fake =
                Fake::new().program("sshd -T", 0, &fixture("sshd", &format!("{machine}.sshd-T")));
            for (keyword, want) in [
                ("permitrootlogin", "without-password"),
                ("allowusers", "unset"),
                ("banner", "none"),
                ("listenaddress", "[::]:22\n0.0.0.0:22"),
                ("setenv", "set"),
                ("forcecommand", "none"),
            ] {
                assert_eq!(
                    fake.read(Fact::SshdOption, Some(keyword)).unwrap(),
                    want,
                    "{machine} {keyword}"
                );
            }
            // It reads no file.
            assert!(fake.read.borrow().is_empty(), "{machine}");
        }
    }

    #[test]
    fn sshd_option_reasons() {
        let read = |fake: Fake| fake.read(Fact::SshdOption, Some("banner")).unwrap_err();
        for fake in [
            Fake::new(),
            Fake::new().program("sshd -T", 255, "port 22\nbanner none\n"),
            Fake::new().signal("sshd -T"),
        ] {
            assert_eq!(read(fake), "sshd -T failed");
        }
        for (out, reason) in [
            ("", "sshd -T printed no port line"),
            ("banner none\n", "sshd -T printed no port line"),
            (
                "port 22\nbanner\n",
                "sshd -T printed a line of the keyword with no value",
            ),
            (
                "port 22\nbanner unset\n",
                "the value of the keyword is a word that reads as not set",
            ),
            // The value form refuses a control character.
            (
                "port 22\nbanner /etc/a\u{1b}b\n",
                "the value has an unexpected form",
            ),
        ] {
            assert_eq!(
                read(Fake::new().program("sshd -T", 0, out)),
                reason,
                "{out:?}"
            );
        }
    }

    #[test]
    fn sshd_option_output_limit() {
        // The value and its line feed fit in 64 KiB, one more byte does not.
        let read = |len: usize| {
            Fake::new()
                .program(
                    "sshd -T",
                    0,
                    &format!("port 22\nbanner {}\n", "a".repeat(len)),
                )
                .read(Fact::SshdOption, Some("banner"))
        };
        assert_eq!(read(64 * 1024 - 1).unwrap().len(), 64 * 1024 - 1);
        assert_eq!(
            read(64 * 1024).unwrap_err(),
            "the value has an unexpected form"
        );
    }

    // --- sshd_match_keywords ---------------------------------------------------------------

    #[test]
    fn sshd_match_keywords_reads_the_fixtures() {
        for machine in MACHINES {
            // No program is there, so the fact runs none.
            let mut fake = Fake::new().file(
                SSHD_CONFIG,
                &fixture("sshd", &format!("{machine}.sshd_config")),
            );
            let mut paths = Vec::new();
            for name in fixture_names("sshd", &format!("{machine}.sshd_config.d.")) {
                let path = format!(
                    "/etc/ssh/sshd_config.d/{}",
                    name.rsplit_once(".d.").unwrap().1
                );
                fake = fake.file(&path, &fixture("sshd", &name));
                paths.push(path);
            }
            let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
            fake = fake.glob_to(DROP_INS, &refs);
            assert_eq!(
                fake.read(Fact::SshdMatchKeywords, None).unwrap(),
                "none",
                "{machine}"
            );
            let mut want_read = vec![PathBuf::from(SSHD_CONFIG)];
            want_read.extend(paths.iter().map(PathBuf::from));
            assert_eq!(*fake.read.borrow(), want_read, "{machine}");
        }
    }

    #[test]
    fn sshd_match_keywords_follows_include_globs() {
        let fake = Fake::new()
            .file(
                SSHD_CONFIG,
                "Include d/*.conf\nInclude none.conf\nMatch User x\nBanner none\n",
            )
            .glob_to(
                "/etc/ssh/d/*.conf",
                &["/etc/ssh/d/a.conf", "/etc/ssh/d/b.conf"],
            )
            .file("/etc/ssh/d/a.conf", "Port 22\n")
            .file("/etc/ssh/d/b.conf", "Match all\nSKeyAuthentication yes\n");
        assert_eq!(
            fake.read(Fact::SshdMatchKeywords, None).unwrap(),
            "banner\nkbdinteractiveauthentication"
        );
    }

    #[test]
    fn sshd_match_keywords_reasons() {
        let read = |fake: Fake| fake.read(Fact::SshdMatchKeywords, None).unwrap_err();
        assert_eq!(read(Fake::new()), SSHD_FILE);
        // A link to nothing exists for [ -L ] and cannot be read.
        assert_eq!(
            read(
                Fake::new()
                    .file(SSHD_CONFIG, "Include dangling.conf\n")
                    .unreadable("/etc/ssh/dangling.conf")
            ),
            SSHD_FILE
        );
        assert_eq!(
            read(Fake::new().file(SSHD_CONFIG, "Match all\nInclude x.conf\n")),
            "an Include line inside a Match block"
        );
    }

    // --- account_state ---------------------------------------------------------------------

    fn account(name: &str, letter: &str, field8: &str) -> Fake {
        Fake::new()
            .program(
                &format!("getent passwd {name}"),
                0,
                &format!("{name}:x:1000:1000::/home/{name}:/bin/sh\n"),
            )
            .program(
                &format!("passwd -S {name}"),
                0,
                &format!("{name} {letter} 2026-01-01 0 99999 7 -1\n"),
            )
            .program(
                &format!("getent shadow {name}"),
                0,
                &format!("{name}:seawall-fixture-secret-0:20000:0:99999:7::{field8}:\n"),
            )
    }

    #[test]
    fn account_state_reads_the_fixtures() {
        let mut count = 0;
        for machine in MACHINES {
            for name in fixture_names("passwd_shadow", &format!("{machine}.passwd-S.")) {
                let user = name.rsplit('.').next().unwrap();
                let fake = Fake::new()
                    .program(&format!("getent passwd {user}"), 0, "x\n")
                    .program(
                        &format!("passwd -S {user}"),
                        0,
                        &fixture("passwd_shadow", &name),
                    )
                    .program(
                        &format!("getent shadow {user}"),
                        0,
                        &fixture("passwd_shadow", &format!("{machine}.shadow.{user}")),
                    );
                let value = fake.read(Fact::AccountState, Some(user)).unwrap();
                assert_eq!(value, "unlocked", "{name}");
                assert!(!value.contains("seawall-fixture-secret"));
                count += 1;
            }
        }
        assert_eq!(count, 6);
    }

    #[test]
    fn account_state_values() {
        let today = 20_806;
        assert_eq!(
            account("admin", "L", "1")
                .read(Fact::AccountState, Some("admin"))
                .unwrap(),
            "locked"
        );
        assert_eq!(
            account("admin", "L", &today.to_string())
                .read(Fact::AccountState, Some("admin"))
                .unwrap(),
            "locked"
        );
        for (letter, field8) in [
            ("L", "20807"),
            ("L", ""),
            ("L", "0"),
            ("P", "1"),
            ("NP", "1"),
        ] {
            assert_eq!(
                account("admin", letter, field8)
                    .read(Fact::AccountState, Some("admin"))
                    .unwrap(),
                "unlocked",
                "{letter} {field8}"
            );
        }
        let absent = Fake::new().program("getent passwd guest", 2, "");
        assert_eq!(
            absent.read(Fact::AccountState, Some("guest")).unwrap(),
            "absent"
        );
    }

    #[test]
    fn account_state_reasons() {
        for fake in [
            Fake::new(),
            Fake::new().program("getent passwd admin", 1, ""),
            Fake::new().program("getent passwd admin", 127, ""),
            Fake::new().signal("getent passwd admin"),
        ] {
            assert_eq!(
                fake.read(Fact::AccountState, Some("admin")).unwrap_err(),
                "getent failed"
            );
        }
        let fail = |fake: Fake| fake.read(Fact::AccountState, Some("admin")).unwrap_err();
        let mut f = account("admin", "L", "1");
        f.programs.remove("passwd -S admin");
        assert_eq!(fail(f), "passwd -S failed");
        assert_eq!(
            fail(account("admin", "L", "1").program("passwd -S admin", 0, "root L\n")),
            "passwd -S printed an unexpected form"
        );
        assert_eq!(
            fail(account("admin", "L", "1").program("getent shadow admin", 2, "")),
            "cannot read the expiry date"
        );
        assert_eq!(
            fail(account("admin", "L", "1x")),
            "cannot read the expiry date"
        );
        assert_eq!(
            fail(account("admin", "L", "1234567890")),
            "cannot read the expiry date"
        );
        let mut before = account("admin", "L", "1");
        before.now = UNIX_EPOCH - Duration::from_secs(1);
        assert_eq!(fail(before), "date failed");
    }

    // --- package_version -------------------------------------------------------------------

    fn dpkg(name: &str) -> String {
        format!("dpkg-query -W {DPKG_FORMAT} {name}")
    }

    #[test]
    fn package_version_reads_the_fixtures() {
        for (machine, version) in [
            ("debian-planted", "1.0.15-1+deb13u2"),
            ("debian-clean", "1.1.3-0+deb13u1"),
            ("ubuntu-planted", "1.0.15-1build3"),
            ("ubuntu-clean", "1.0.15-1ubuntu0.2"),
        ] {
            let fake = Fake::new().program(
                &dpkg("libde265-0"),
                0,
                &fixture("dpkg_status", &format!("{machine}.dpkg.libde265-0")),
            );
            assert_eq!(
                fake.read(Fact::PackageVersion, Some("libde265-0")).unwrap(),
                version,
                "{machine}"
            );
        }
    }

    #[test]
    fn package_version_exit_codes_and_reasons() {
        let read = |fake: Fake| fake.read(Fact::PackageVersion, Some("vim"));
        assert_eq!(
            read(Fake::new().program(&dpkg("vim"), 1, "")).unwrap(),
            "not-installed"
        );
        for fake in [
            Fake::new(),
            Fake::new().program(&dpkg("vim"), 2, ""),
            Fake::new().signal(&dpkg("vim")),
        ] {
            assert_eq!(read(fake).unwrap_err(), "dpkg-query failed");
        }
        assert_eq!(
            read(Fake::new().program(&dpkg("vim"), 0, "half-installed 2:9.1-1\n")).unwrap_err(),
            "the package is in a state other than installed, not installed or config files"
        );
        assert_eq!(
            read(Fake::new().program(&dpkg("vim"), 0, "installed 1\ninstalled 2\n")).unwrap_err(),
            "the installed versions differ or have an unexpected form"
        );
        assert_eq!(
            read(Fake::new().program(&dpkg("vim"), 0, "config-files 1\n")).unwrap(),
            "not-installed"
        );
    }

    // --- listening -------------------------------------------------------------------------

    #[test]
    fn listening_reads_the_fixtures() {
        for machine in MACHINES {
            let fake = Fake::new()
                .program("ss -Hltn", 0, &fixture("ss", &format!("{machine}.ss")))
                .program(
                    "nft list ruleset",
                    0,
                    &fixture("nft", &format!("{machine}.nft")),
                );
            let read = |port| fake.read(Fact::Listening, Some(port)).unwrap();
            assert_eq!(read("22"), "non-local firewall=allowed", "{machine}");
            assert_eq!(read("53"), "local-only", "{machine}");
            let www = if machine.ends_with("planted") {
                "non-local firewall=allowed"
            } else {
                "not-listening"
            };
            assert_eq!(read("8080"), www, "{machine}");
        }
    }

    #[test]
    fn listening_reasons() {
        let ss = "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n";
        let read = |fake: Fake| fake.read(Fact::Listening, Some("22"));
        for fake in [
            Fake::new(),
            Fake::new().program("ss -Hltn", 1, ss),
            Fake::new().signal("ss -Hltn"),
        ] {
            assert_eq!(read(fake).unwrap_err(), "ss failed");
        }
        assert_eq!(
            read(Fake::new().program("ss -Hltn", 0, "LISTEN 0 128 nowhere 0.0.0.0:*\n"))
                .unwrap_err(),
            "ss printed a local address of an unexpected form"
        );
        assert_eq!(
            read(Fake::new().program("ss -Hltn", 0, ss)).unwrap_err(),
            "nft list ruleset failed"
        );
        assert_eq!(
            read(
                Fake::new()
                    .program("ss -Hltn", 0, ss)
                    .program("nft list ruleset", 1, "")
            )
            .unwrap_err(),
            "nft list ruleset failed"
        );
        assert_eq!(
            read(Fake::new().program("ss -Hltn", 0, ss).program(
                "nft list ruleset",
                0,
                "table inet f {\n"
            ))
            .unwrap_err(),
            "nft printed a ruleset of an unexpected form"
        );
        // No ruleset: nothing filters the port.
        assert_eq!(
            read(
                Fake::new()
                    .program("ss -Hltn", 0, ss)
                    .program("nft list ruleset", 0, "")
            )
            .unwrap(),
            "non-local firewall=allowed"
        );
    }

    // --- listening_ports, firewall_input and seawall_tables ---------------------------------

    const RULESET: &str = "nft list ruleset";

    fn unit_line(unit: &str) -> String {
        format!("0::/system.slice/{unit}\n")
    }

    #[test]
    fn listening_ports_reads_the_range_recordings() {
        // The processes of the recordings, and the units that the images run them in.
        type Machine<'a> = (&'a str, &'a [(u32, &'a str)], &'a str);
        let machines: [Machine<'_>; 2] = [
            (
                "debian-clean",
                &[
                    (365, "systemd-resolved.service"),
                    (649, "systemd-networkd.service"),
                    (771, "ssh.service"),
                ],
                "tcp 22 non-local ssh.service no\n\
                 tcp 53 local systemd-resolved.service no\n\
                 tcp 5355 non-local systemd-resolved.service no\n\
                 udp 53 local systemd-resolved.service no\n\
                 udp 68 non-local systemd-networkd.service no\n\
                 udp 5355 non-local systemd-resolved.service no",
            ),
            (
                "ubuntu-clean",
                &[
                    (494, "systemd-resolved.service"),
                    (666, "systemd-networkd.service"),
                    (995, "ssh.service"),
                ],
                "tcp 22 non-local ssh.service no\n\
                 tcp 53 local systemd-resolved.service no\n\
                 udp 53 local systemd-resolved.service no\n\
                 udp 68 non-local systemd-networkd.service no",
            ),
        ];
        for (machine, processes, want) in machines {
            let mut fake = Fake::new()
                .program(
                    "ss -Hlntup",
                    0,
                    &fixture("ss", &format!("{machine}.ss-Hlntup")),
                )
                .program(RULESET, 0, &fixture("nft", &format!("{machine}.nft")));
            for (pid, unit) in processes {
                fake.cgroups.insert(*pid, unit_line(unit));
            }
            fake.cgroups.insert(1, "0::/init.scope\n".to_string());
            assert_eq!(fake.read(Fact::ListeningPorts, None).unwrap(), want);
            // One read for each process, not for each socket.
            let mut read = fake.cgroups_read.borrow().clone();
            read.sort_unstable();
            let mut pids: Vec<u32> = processes.iter().map(|(pid, _)| *pid).collect();
            if machine.starts_with("ubuntu") {
                pids.insert(0, 1);
            }
            assert_eq!(read, pids, "{machine}");
            assert_eq!(*fake.ran.borrow(), ["ss -Hlntup", RULESET]);
            // A second read is a new read of the state at that time.
            fake.cgroups.clear();
            let gone = fake.read(Fact::ListeningPorts, None).unwrap();
            assert!(gone.lines().all(|l| l.ends_with(" - no")), "{gone}");
        }
    }

    #[test]
    fn listening_ports_owners() {
        let read = |users: &str, cgroups: &[(u32, &str)]| {
            let mut fake = Fake::new()
                .program(
                    "ss -Hlntup",
                    0,
                    &format!("tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* {users}\n"),
                )
                .program(RULESET, 0, &fixture("nft", "ufw-allow.nft"));
            for (pid, unit) in cgroups {
                fake.cgroups.insert(*pid, unit_line(unit));
            }
            fake.read(Fact::ListeningPorts, None).unwrap()
        };
        let two = "users:((\"a\",pid=7,fd=3),(\"b\",pid=8,fd=3))";
        let with_systemd = "users:((\"a\",pid=7,fd=3),(\"systemd\",pid=1,fd=9))";
        let systemd = "users:((\"systemd\",pid=1,fd=9))";
        for (users, cgroups, owner) in [
            (two, &[(7, "x.service"), (8, "x.service")][..], "x.service"),
            (two, &[(7, "x.service"), (8, "y.service")], "-"),
            (two, &[(7, "x.service")], "-"),
            (
                with_systemd,
                &[(1, "init.scope"), (7, "x.service")],
                "x.service",
            ),
            (with_systemd, &[(1, "init.scope")], "-"),
            (systemd, &[(1, "init.scope")], "init.scope"),
            ("", &[(1, "init.scope")], "-"),
        ] {
            assert_eq!(
                read(users, cgroups),
                format!("tcp 22 non-local {owner} yes"),
                "{users} {cgroups:?}"
            );
        }
    }

    /// A rule for IPv4 only leaves the port of an IPv6 or a dual-family socket without a rule.
    #[test]
    fn listening_ports_ruled_for_each_family() {
        let rules = "table ip filter {\n\tchain input {\n\t\ttype filter hook input priority 0; policy drop;\n\t\ttcp dport 8080 accept\n\t}\n}\n";
        for (addresses, want) in [
            (&["0.0.0.0"][..], "tcp 8080 non-local - yes"),
            (&["[2001:db8::1]"], "tcp 8080 non-local - no"),
            (&["[::]"], "tcp 8080 non-local - no"),
            (&["*"], "tcp 8080 non-local - no"),
            (
                &["0.0.0.0", "[::]"],
                "tcp 8080 non-local - no\ntcp 8080 non-local - yes",
            ),
        ] {
            let sockets: String = addresses
                .iter()
                .map(|a| format!("tcp LISTEN 0 128 {a}:8080 *:*\n"))
                .collect();
            let fake = Fake::new()
                .program("ss -Hlntup", 0, &sockets)
                .program(RULESET, 0, rules);
            assert_eq!(
                fake.read(Fact::ListeningPorts, None).unwrap(),
                want,
                "{addresses:?}"
            );
        }
    }

    #[test]
    fn listening_ports_without_a_socket_and_over_the_limit() {
        let none = Fake::new().program("ss -Hlntup", 0, "");
        assert_eq!(none.read(Fact::ListeningPorts, None).unwrap(), "none");
        let many = |n: u32| {
            let sockets: String = (0..n)
                .flat_map(|i| ["tcp LISTEN", "udp UNCONN"].map(|s| (s, i)))
                .map(|(s, i)| format!("{s} 0 0 10.0.0.1:{} 0.0.0.0:*\n", 10_000 + i))
                .collect();
            Fake::new()
                .program("ss -Hlntup", 0, &sockets)
                .program(RULESET, 0, "")
                .read(Fact::ListeningPorts, None)
        };
        // `tcp 10000 non-local - no` and its line feed have 25 bytes.
        let most = 262_144 / 25 / 2;
        let value = many(most).unwrap();
        assert!(value.len() > 65_536 && value.len() < 262_144);
        assert_eq!(
            many(most + 1).unwrap_err(),
            "the value has an unexpected form"
        );
    }

    #[test]
    fn listening_ports_reasons() {
        let ss = "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n";
        let read = |fake: Fake| fake.read(Fact::ListeningPorts, None).unwrap_err();
        for fake in [
            Fake::new(),
            Fake::new().program("ss -Hlntup", 1, ss),
            Fake::new().signal("ss -Hlntup"),
        ] {
            assert_eq!(read(fake), "ss failed");
        }
        assert_eq!(
            read(Fake::new().program("ss -Hlntup", 0, "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n")),
            "ss printed a socket of an unexpected form"
        );
        for fake in [
            Fake::new(),
            Fake::new().program(RULESET, 1, ""),
            Fake::new().signal(RULESET),
        ] {
            assert_eq!(
                read(fake.program("ss -Hlntup", 0, ss)),
                "nft list ruleset failed"
            );
        }
        assert_eq!(
            read(
                Fake::new()
                    .program("ss -Hlntup", 0, ss)
                    .program(RULESET, 0, "table inet f {\n")
            ),
            "nft printed a ruleset of an unexpected form"
        );
    }

    #[test]
    fn firewall_input_values_and_reasons() {
        let read = |fake: Fake| fake.read(Fact::FirewallInput, None);
        assert_eq!(
            read(Fake::new().program(RULESET, 0, "")).unwrap(),
            "none accept no no"
        );
        let fake = Fake::new().program(RULESET, 0, &fixture("nft", "ufw-guard.nft"));
        for _ in 0..2 {
            assert_eq!(
                fake.read(Fact::FirewallInput, None).unwrap(),
                "ufw drop yes yes"
            );
        }
        for fake in [
            Fake::new(),
            Fake::new().program(RULESET, 1, ""),
            Fake::new().signal(RULESET),
        ] {
            assert_eq!(read(fake).unwrap_err(), "nft list ruleset failed");
        }
        assert_eq!(
            read(Fake::new().program(RULESET, 0, "table inet f {\n")).unwrap_err(),
            "nft printed a ruleset of an unexpected form"
        );
    }

    #[test]
    fn seawall_tables_values_and_reasons() {
        let read = |fake: &Fake| fake.read(Fact::SeawallTables, None);
        let names = |names: &[&str]| Ok(names.iter().map(|n| n.to_string()).collect());
        // No folder, an empty one and one with other names only: `nft` does not run.
        let mut fake = Fake::new();
        assert_eq!(read(&fake).unwrap(), "none");
        for other in [
            &[][..],
            &[
                ".seawall-p1.nft.new",
                "seawall-p1",
                "seawall-p1.nft.bak",
                "seawall-0a.nft",
                "p1.nft",
                "README",
            ],
        ] {
            fake.tables = names(other);
            assert_eq!(read(&fake).unwrap(), "none", "{other:?}");
        }
        assert!(fake.ran.borrow().is_empty());

        let mut fake = Fake::new().program(RULESET, 0, &fixture("nft", "restrict-port.nft"));
        fake.tables = names(&["seawall-p2.nft", "seawall-p1.nft", "x.nft"]);
        for _ in 0..2 {
            assert_eq!(
                read(&fake).unwrap(),
                "seawall-p1 loaded\nseawall-p2 missing"
            );
        }
        for mut fake in [
            Fake::new(),
            Fake::new().program(RULESET, 1, ""),
            Fake::new().signal(RULESET),
        ] {
            fake.tables = names(&["seawall-p1.nft"]);
            assert_eq!(read(&fake).unwrap_err(), "nft list ruleset failed");
        }
        // A link, a file or a folder that cannot be opened.
        for kind in [
            (|| FsError::NotDirectory) as fn() -> FsError,
            || FsError::Io(io::Error::from(io::ErrorKind::NotADirectory)),
            || {
                FsError::Io(io::Error::from_raw_os_error(
                    rustix::io::Errno::LOOP.raw_os_error(),
                ))
            },
            || FsError::Io(io::Error::from(io::ErrorKind::PermissionDenied)),
        ] {
            let mut fake = Fake::new().program(RULESET, 0, "");
            fake.tables = Err(kind);
            assert_eq!(
                read(&fake).unwrap_err(),
                "/etc/seawall-target/nftables cannot be listed"
            );
        }
    }

    /// The real folder reads: this process has a cgroup, and a link in the place of the tables
    /// folder is not followed.
    #[test]
    fn the_real_host_reads_a_cgroup_and_refuses_a_linked_folder() {
        let text = RealHost.cgroup(std::process::id()).unwrap();
        assert!(text.contains(":/"), "{text:?}");
        assert!(RealHost.cgroup(u32::MAX).is_err());
        let base = std::env::temp_dir().join(format!("seawall-tables-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("real")).unwrap();
        let base = base.canonicalize().unwrap();
        std::fs::write(base.join("real/seawall-p1.nft"), "").unwrap();
        std::os::unix::fs::symlink(base.join("real"), base.join("link")).unwrap();
        assert_eq!(
            RealHost.list_names(&base.join("real")).unwrap(),
            ["seawall-p1.nft"]
        );
        for refused in ["link", "real/seawall-p1.nft"] {
            let Err(FsError::Io(e)) = RealHost.list_names(&base.join(refused)) else {
                panic!("{refused} was listed");
            };
            assert_ne!(e.kind(), io::ErrorKind::NotFound, "{refused}");
        }
        let Err(FsError::Io(e)) = RealHost.list_names(&base.join("absent")) else {
            panic!("an absent folder was listed");
        };
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
        std::fs::remove_dir_all(&base).unwrap();
    }

    // --- helper_checksum -------------------------------------------------------------------

    #[test]
    fn helper_checksum_hashes_the_file() {
        let mut fake = Fake::new();
        fake.helper = Some(b"abc".to_vec());
        assert_eq!(
            fake.read(Fact::HelperChecksum, None).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let mut big = Fake::new();
        big.helper = Some(vec![7u8; 200_000]);
        assert_eq!(
            big.read(Fact::HelperChecksum, None).unwrap(),
            protocol::sums::sha256_hex(&[7u8; 200_000])
        );
        assert_eq!(
            Fake::new().read(Fact::HelperChecksum, None).unwrap_err(),
            "sha256sum failed"
        );
    }

    // --- pending ---------------------------------------------------------------------------

    const LIST_UNITS: &str = "systemctl list-units --all --plain --no-legend --no-pager --type=timer seawall-reverse-*.timer";

    #[test]
    fn pending_merges_and_sorts() {
        let mut fake = Fake::new().program(
            LIST_UNITS,
            0,
            "seawall-reverse-p1.timer loaded active waiting Reverse\n\
             \u{25cf} seawall-reverse-a1.timer loaded failed failed Reverse\n\
             seawall-reverse-bad.id.timer loaded active waiting x\n\
             seawall-reverse-.timer loaded active waiting x\n\
             other.timer loaded active waiting x\n\
             x y seawall-reverse-third.timer\n\
             seawall-reverse-Z9.timer\n",
        );
        // The folder of the nonce files is no plan.
        fake.plans = Some(vec![
            "p1".into(),
            "b2".into(),
            "0bad".into(),
            "_c".into(),
            "signed".into(),
        ]);
        assert_eq!(
            fake.read(Fact::Pending, None).unwrap(),
            "Z9\n_c\na1\nb2\np1"
        );
        let none = Fake::new().program(LIST_UNITS, 0, "");
        assert_eq!(none.read(Fact::Pending, None).unwrap(), "none");
    }

    #[test]
    fn pending_reasons() {
        let mut not_dir = Fake::new().program(LIST_UNITS, 0, "");
        not_dir.plans = None;
        assert_eq!(
            not_dir.read(Fact::Pending, None).unwrap_err(),
            "/var/lib/seawall-target is not a directory"
        );
        for fake in [
            Fake::new(),
            Fake::new().program(LIST_UNITS, 1, ""),
            Fake::new().signal(LIST_UNITS),
        ] {
            assert_eq!(
                fake.read(Fact::Pending, None).unwrap_err(),
                "systemctl list-units failed"
            );
        }
    }

    // --- approver_keys ---------------------------------------------------------------------

    fn approvers(text: Result<&str, ApproversError>) -> Fake {
        let mut fake = Fake::new();
        fake.approvers = text.map(|t| t.as_bytes().to_vec());
        fake
    }

    #[test]
    fn approver_keys_prints_the_enrolled_keys() {
        let alice = fixture("sshsig", "approver.pub");
        let bob = fixture("sshsig", "second.pub");
        let fingerprint = |name: &str| {
            fixture("sshsig", &format!("{name}.fingerprint"))
                .split(' ')
                .nth(1)
                .unwrap()
                .to_string()
        };
        let two = format!("# approvers\nalice {alice}bob-2 {bob}");
        assert_eq!(
            approvers(Ok(&two)).read(Fact::ApproverKeys, None).unwrap(),
            format!(
                "alice {}\nbob-2 {}",
                fingerprint("approver"),
                fingerprint("second")
            )
        );
        for text in ["", "# no key yet\n"] {
            assert_eq!(
                approvers(Ok(text)).read(Fact::ApproverKeys, None).unwrap(),
                "none",
                "{text:?}"
            );
        }
    }

    #[test]
    fn approver_keys_prints_each_invalid_reason() {
        let alice = fixture("sshsig", "approver.pub");
        let many: String = (0..65u8)
            .map(|i| format!("k{i} {}\n", testing::public_line(i)))
            .collect();
        let cases = [
            (Ok("alice\n".to_string()), "bad_line"),
            (
                Ok(format!("alice {alice}").trim_end().to_string()),
                "bad_line",
            ),
            (Ok(many), "too_many"),
            (Ok(format!("alice {alice}alice {alice}")), "duplicate_id"),
            (Ok(format!("alice {alice}bob {alice}")), "duplicate_key"),
            (Ok("#".repeat(70 * 1024)), "too_big"),
            (Err(ApproversError::Missing), "missing"),
            (Err(ApproversError::NotRegular), "not_regular"),
            (Err(ApproversError::BadOwner), "bad_owner"),
            (Err(ApproversError::BadMode), "bad_mode"),
        ];
        for (text, reason) in cases {
            let fake = approvers(text.as_deref().map_err(|e| *e));
            assert_eq!(
                fake.read(Fact::ApproverKeys, None).unwrap(),
                format!("invalid {reason}")
            );
        }
    }

    // --- unit and active_units -------------------------------------------------------------

    const SHOW_SSH: &str =
        "systemctl show --no-pager -p LoadState,UnitFileState,ActiveState -- ssh.service";
    const SHOW_SERVICES: &str = "systemctl show --no-pager -p Id,Type,ActiveState,SubState,NRestarts --type=service --state=active,reloading,refreshing,activating,failed *";

    #[test]
    fn unit_reads_the_fixtures() {
        for (machine, want) in [
            ("debian-clean", "enabled active"),
            ("ubuntu-clean", "disabled active"),
        ] {
            let text = fixture("systemd_show", &format!("{machine}.units"));
            let block = text
                .split("\n\n")
                .find(|b| b.starts_with("Id=ssh.service\n"))
                .unwrap();
            let fake = Fake::new().program(SHOW_SSH, 0, &format!("{block}\n"));
            assert_eq!(
                fake.read(Fact::Unit, Some("ssh.service")).unwrap(),
                want,
                "{machine}"
            );
        }
        let root = "systemctl show --no-pager -p LoadState,UnitFileState,ActiveState -- -.mount";
        let fake = Fake::new().program(
            root,
            0,
            "LoadState=loaded\nActiveState=active\nUnitFileState=\n",
        );
        assert_eq!(fake.read(Fact::Unit, Some("-.mount")).unwrap(), "- active");
    }

    #[test]
    fn active_units_reads_the_fixtures() {
        for (machine, count) in [("debian-clean", 40), ("ubuntu-clean", 59)] {
            let fake = Fake::new().program(
                SHOW_SERVICES,
                0,
                &fixture("systemd_show", &format!("{machine}.active-services")),
            );
            let value = fake.read(Fact::ActiveUnits, None).unwrap();
            assert_eq!(value.lines().count(), count, "{machine}");
            assert!(
                value
                    .lines()
                    .any(|l| l.starts_with("systemd-journald.service ")
                        && l.ends_with(" active running 0")),
                "{machine}"
            );
            assert!(!value.contains("seawall-fixture-secret"), "{machine}");
        }
    }

    #[test]
    fn unit_and_active_units_reasons() {
        for (command, fact, argument) in [
            (SHOW_SSH, Fact::Unit, Some("ssh.service")),
            (SHOW_SERVICES, Fact::ActiveUnits, None),
        ] {
            for fake in [
                Fake::new(),
                Fake::new().program(command, 1, ""),
                Fake::new().signal(command),
            ] {
                assert_eq!(
                    fake.read(fact, argument).unwrap_err(),
                    "systemctl show failed",
                    "{fact:?}"
                );
            }
            let form = Fake::new().program(command, 0, "ActiveState=active\n");
            assert_eq!(
                form.read(fact, argument).unwrap_err(),
                "systemctl show printed an unexpected form",
                "{fact:?}"
            );
            // A state that the fact does not have.
            let unknown = Fake::new().program(
                command,
                0,
                "Id=a.service\nType=other\nLoadState=loaded\nUnitFileState=other\n\
                 ActiveState=active\nSubState=running\nNRestarts=0\n",
            );
            assert_eq!(
                unknown.read(fact, argument).unwrap_err(),
                "the value has an unexpected form",
                "{fact:?}"
            );
        }
        let empty = |command, fact, argument| {
            Fake::new()
                .program(command, 0, "")
                .read(fact, argument)
                .unwrap_err()
        };
        assert_eq!(
            empty(SHOW_SSH, Fact::Unit, Some("ssh.service")),
            "systemctl show printed an unexpected form"
        );
        assert_eq!(
            empty(SHOW_SERVICES, Fact::ActiveUnits, None),
            "systemctl show listed no active service"
        );
    }

    #[test]
    fn active_units_has_its_own_output_limit() {
        // Each line of the value has 96 bytes, its line feed included.
        let services = |n: usize| {
            let text: String = (0..n)
                .map(|i| {
                    format!(
                        "Id=s{i:062}.service\nType=simple\nActiveState=active\n\
                         SubState=running\nNRestarts=0\n\n"
                    )
                })
                .collect();
            Fake::new()
                .program(SHOW_SERVICES, 0, &text)
                .read(Fact::ActiveUnits, None)
        };
        let value = services(1000).unwrap();
        assert_eq!(value.len() + 1, 96_000);
        assert_eq!(value.lines().count(), 1000);
        assert_eq!(
            services(3000).unwrap_err(),
            "the value has an unexpected form"
        );
    }

    // --- file_meta and glob_meta -----------------------------------------------------------

    const FILE: FileType = FileType::RegularFile;

    #[test]
    fn file_meta_reads_the_path_of_each_id() {
        for (i, (id, path)) in PATH_FILES.iter().enumerate() {
            let mode = 0o600 + u32::try_from(i).unwrap();
            let fake = Fake::new().meta(path, FILE, mode, 0).named(0, "root");
            assert_eq!(
                fake.read(Fact::FileMeta, Some(id)).unwrap(),
                format!("file {mode:04o} root root"),
                "{id}"
            );
            assert_eq!(
                Fake::new().read(Fact::FileMeta, Some(id)).unwrap(),
                "absent"
            );
        }
    }

    #[test]
    fn glob_meta_reads_the_patterns_of_each_id() {
        for (id, patterns) in GLOB_PATTERNS {
            let mut fake = Fake::new().named(0, "root");
            let mut want = Vec::new();
            for (i, pattern) in patterns.iter().enumerate() {
                let path = format!("/match-{i}");
                fake = fake.matching(pattern, &[&path]).meta(&path, FILE, 0o640, 0);
                want.push(format!("{path} file 0640 root root"));
            }
            assert_eq!(
                fake.read(Fact::GlobMeta, Some(id)).unwrap(),
                want.join("\n"),
                "{id}"
            );
            assert_eq!(
                Fake::new().read(Fact::GlobMeta, Some(id)).unwrap(),
                "absent"
            );
        }
    }

    #[test]
    fn each_type_and_mode_prints_its_word() {
        let kinds = [
            FILE,
            FileType::Directory,
            FileType::Symlink,
            FileType::Fifo,
            FileType::Socket,
            FileType::CharacterDevice,
            FileType::BlockDevice,
            FileType::Unknown,
        ];
        assert_eq!(kinds.map(type_word), FILE_TYPES);
        for kind in kinds {
            for (mode, text) in [(0, "0000"), (0o44, "0044"), (0o6755, "6755")] {
                let fake = Fake::new()
                    .meta("/etc/passwd", kind, mode, 0)
                    .named(0, "root");
                assert_eq!(
                    fake.read(Fact::FileMeta, Some("passwd")).unwrap(),
                    format!("{} {text} root root", type_word(kind))
                );
            }
        }
    }

    #[test]
    fn an_id_without_a_name_prints_as_its_number() {
        let fake = Fake::new()
            .meta("/etc/passwd", FILE, 0o644, 4242)
            .program("getent passwd 4242", 2, "")
            .program("getent group 4242", 2, "");
        assert_eq!(
            fake.read(Fact::FileMeta, Some("passwd")).unwrap(),
            "file 0644 4242 4242"
        );
    }

    #[test]
    fn a_lookup_that_fails_makes_the_fact_unreadable() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n";
        let host = |user: Option<Exit>, group: Option<Exit>| {
            let mut fake = Fake::new()
                .meta("/etc/passwd", FILE, 0o644, 0)
                .meta("/bin", FileType::Symlink, 0o777, 0)
                .matching("/bin", &["/bin"]);
            for (command, exit) in [("getent passwd 0", user), ("getent group 0", group)] {
                if let Some(exit) = exit {
                    fake.programs.insert(command.to_string(), exit);
                }
            }
            fake
        };
        let code = |code: i32, out: &str| Some(Exit::Code(code, out.to_string()));
        let failed = "getent failed";
        let line = "getent printed an unexpected line";
        let cases = [
            // Missing, killed, and exits other than 0 and 2.
            (None, code(0, "root:x:0:"), failed),
            (Some(Exit::Signal), code(0, "root:x:0:"), failed),
            (code(1, ""), code(0, "root:x:0:"), failed),
            (code(3, passwd), code(0, "root:x:0:"), failed),
            (code(0, passwd), None, failed),
            (code(0, passwd), Some(Exit::Signal), failed),
            // A line of another form: empty, cut, without a name, of another id, or two lines.
            (code(0, ""), code(0, "root:x:0:"), line),
            (code(0, "root:x:0"), code(0, "root:x:0:"), line),
            (
                code(0, ":x:0:0:root:/root:/bin/sh"),
                code(0, "root:x:0:"),
                line,
            ),
            (
                code(0, "adm:x:3:0:adm:/root:/bin/sh"),
                code(0, "root:x:0:"),
                line,
            ),
            (code(0, &passwd.repeat(2)), code(0, "root:x:0:"), line),
            (code(0, passwd), code(0, "root:x:0"), line),
            (code(0, passwd), code(0, "root:x:1:"), line),
            (code(0, passwd), code(0, "root:x:0:\nadm:x:0:"), line),
        ];
        for (i, (user, group, want)) in cases.into_iter().enumerate() {
            let fake = host(user, group);
            for (fact, id) in [(Fact::FileMeta, "passwd"), (Fact::GlobMeta, "bin_dirs")] {
                assert_eq!(fake.read(fact, Some(id)).unwrap_err(), want, "case {i}");
            }
        }
        let good = host(code(0, passwd), code(0, "root:x:0:\n"));
        assert_eq!(
            good.read(Fact::FileMeta, Some("passwd")).unwrap(),
            "file 0644 root root"
        );
    }

    #[test]
    fn each_id_is_looked_up_once() {
        let fake = Fake::new()
            .matching("/etc/sudoers.d/*", &["/a", "/b", "/c"])
            .meta("/a", FILE, 0o440, 0)
            .meta("/b", FILE, 0o440, 7)
            .meta("/c", FILE, 0o440, 0)
            .named(0, "root")
            .program("getent passwd 7", 2, "")
            .program("getent group 7", 0, "lp:x:7:\n");
        assert_eq!(
            fake.read(Fact::GlobMeta, Some("sudoers_d")).unwrap(),
            "/a file 0440 root root\n/b file 0440 7 lp\n/c file 0440 root root"
        );
        assert_eq!(
            *fake.ran.borrow(),
            [
                "getent passwd 0",
                "getent group 0",
                "getent passwd 7",
                "getent group 7"
            ]
        );
    }

    #[test]
    fn a_path_that_cannot_be_read_is_never_absent() {
        let file = Fake::new().unreadable("/etc/shadow");
        assert_eq!(
            file.read(Fact::FileMeta, Some("shadow")).unwrap_err(),
            "lstat failed"
        );
        let listed = Fake::new()
            .matching("/etc/sudoers.d/*", &["/etc/sudoers.d/x"])
            .unreadable("/etc/sudoers.d/x");
        assert_eq!(
            listed.read(Fact::GlobMeta, Some("sudoers_d")).unwrap_err(),
            "lstat failed"
        );
        // The second pattern fails after the first one matched.
        let mut closed = Fake::new()
            .matching("/etc/ssl/private", &["/etc/ssl/private"])
            .meta("/etc/ssl/private", FileType::Directory, 0o700, 0)
            .named(0, "root");
        closed.closed.insert("/etc/ssl/private/*".to_string());
        assert_eq!(
            closed
                .read(Fact::GlobMeta, Some("ssl_private"))
                .unwrap_err(),
            "a folder or file of the pattern cannot be read"
        );
    }

    #[test]
    fn a_match_that_went_away_is_left_out() {
        let fake = Fake::new()
            .matching("/etc/sudoers.d/*", &["/gone", "/here"])
            .meta("/here", FILE, 0o440, 0)
            .named(0, "root");
        assert_eq!(
            fake.read(Fact::GlobMeta, Some("sudoers_d")).unwrap(),
            "/here file 0440 root root"
        );
        let all = Fake::new().matching("/etc/sudoers.d/*", &["/gone"]);
        assert_eq!(
            all.read(Fact::GlobMeta, Some("sudoers_d")).unwrap(),
            "absent"
        );
    }

    /// No file name forges a field or a line, and no two paths print alike.
    #[test]
    fn a_name_with_other_bytes_is_escaped() {
        use std::ffi::OsStr;
        let names: [(&[u8], &str); 7] = [
            (b"/d/a b", "/d/a\\040b"),
            (b"/d/a\\040b", "/d/a\\134040b"),
            (
                b"/d/x\n/etc/y file 0644 root root",
                "/d/x\\012/etc/y\\040file\\0400644\\040root\\040root",
            ),
            (b"/d/\xff", "/d/\\377"),
            (b"/d/\xfe", "/d/\\376"),
            ("/d/\u{e9}".as_bytes(), "/d/\\303\\251"),
            (b"/d/\x7f\t~!", "/d/\\177\\011~!"),
        ];
        let mut fake = Fake::new().program("getent passwd 5", 0, "a b\\c:x:5:5::/:/bin/sh\n");
        fake = fake.program("getent group 5", 0, "caf\u{e9}:x:5:\n");
        let mut paths = Vec::new();
        let mut want = Vec::new();
        for (raw, printed) in names {
            let path = PathBuf::from(OsStr::from_bytes(raw));
            fake = fake.meta(&path, FILE, 0o600, 5);
            paths.push(path);
            want.push(format!("{printed} file 0600 a\\040b\\134c caf\\303\\251"));
        }
        fake.matches.insert("/etc/sudoers.d/*".to_string(), paths);
        want.sort();
        assert_eq!(
            fake.read(Fact::GlobMeta, Some("sudoers_d")).unwrap(),
            want.join("\n")
        );
    }

    #[test]
    fn the_lines_of_all_patterns_are_sorted_with_no_path_twice() {
        let fake = Fake::new()
            .matching("/etc/audit/*.conf", &["/m", "/z"])
            .matching("/etc/audit/rules.d/*", &["/a", "/m"])
            .meta("/a", FILE, 0o600, 0)
            .meta("/m", FILE, 0o600, 0)
            .meta("/z", FILE, 0o600, 0)
            .named(0, "root");
        assert_eq!(
            fake.read(Fact::GlobMeta, Some("audit_conf")).unwrap(),
            "/a file 0600 root root\n/m file 0600 root root\n/z file 0600 root root"
        );
    }

    /// A host whose `audit_logs` prints `lines` lines of 64 bytes, the line feed included.
    fn many_files(lines: usize) -> Fake {
        let paths: Vec<PathBuf> = (0..lines)
            .map(|i| PathBuf::from(format!("/{i:042}")))
            .collect();
        let mut fake = Fake::new().named(0, "root");
        for path in &paths {
            fake = fake.meta(path, FILE, 0o600, 0);
        }
        fake.matches.insert("/var/log/audit/*".to_string(), paths);
        fake
    }

    #[test]
    fn a_glob_meta_value_over_its_limit_is_unreadable() {
        // 4096 lines of 64 bytes are 256 KiB with the last line feed.
        let fits = many_files(4096);
        let value = fits.read(Fact::GlobMeta, Some("audit_logs")).unwrap();
        assert_eq!(value.len() + 1, 262_144);
        let over = many_files(4097);
        let reason = "the value has an unexpected form";
        assert_eq!(
            over.read(Fact::GlobMeta, Some("audit_logs")).unwrap_err(),
            reason
        );
        // In a batch, the next entry still reads.
        let out = run_batch(
            &over,
            &[
                entry(Fact::GlobMeta, Some("audit_logs")),
                entry(Fact::FileMeta, Some("passwd")),
            ],
            clock(usize::MAX, Duration::ZERO),
        );
        let line = format!("seawall-helper: cannot read glob_meta: {reason}");
        assert_eq!(
            out,
            format!(
                "#seawall 1 1 {}\n{line}\n#seawall 2 0 6\nabsent\n",
                line.len()
            )
        );
    }

    // --- config_value, pam_stack and limits ------------------------------------------------

    const CONFIG_FILE: &str = "a configuration file cannot be read";
    const CONFIG_FOLDER: &str = "a configuration folder cannot be read";
    const MISSING_INCLUDE: &str = "an included file is missing";
    const PATTERN: &str = "an include has a path that the helper does not read";

    fn unset() -> Result<String, String> {
        Ok("unset".to_string())
    }

    fn value(text: &str) -> Result<String, String> {
        Ok(text.to_string())
    }

    fn cannot(text: &str) -> Result<String, String> {
        Err(text.to_string())
    }

    /// For each listed key: no file at all is `unset`, a main file that is a folder or that the
    /// helper may not open is an error.
    #[test]
    fn config_value_tells_a_missing_file_from_an_unreadable_one() {
        for (id, key) in CONFIG_KEYS {
            let read = |fake: Fake| fake.read(Fact::ConfigValue, Some(&format!("{id} {key}")));
            assert_eq!(read(Fake::new()), unset(), "{id} {key}");
            let file = config_file(id).unwrap();
            for main in file.main {
                assert_eq!(
                    read(Fake::new().denied(main)),
                    cannot(CONFIG_FILE),
                    "{main}"
                );
                assert_eq!(
                    read(Fake::new().folder(main, &[])),
                    cannot(CONFIG_FILE),
                    "{main}"
                );
            }
            for folder in file.drop_ins {
                assert_eq!(read(Fake::new().folder(folder, &[])), unset(), "{folder}");
                assert_eq!(
                    read(Fake::new().denied(folder)),
                    cannot(CONFIG_FOLDER),
                    "{folder}"
                );
                // A drop-in that is gone since the listing, which is also a link to nothing.
                assert_eq!(
                    read(Fake::new().folder(folder, &["a.conf"])),
                    cannot(CONFIG_FILE),
                    "{folder}"
                );
                let path = format!("{folder}/a.conf");
                assert_eq!(
                    read(Fake::new().folder(folder, &["a.conf"]).denied(&path)),
                    cannot(CONFIG_FILE),
                    "{path}"
                );
                // A file with another suffix is not read.
                assert_eq!(
                    read(Fake::new().folder(folder, &["a.conf.bak"])),
                    unset(),
                    "{folder}"
                );
            }
        }
    }

    #[test]
    fn the_main_pwquality_file_beats_its_drop_ins() {
        const FOLDER: &str = "/etc/security/pwquality.conf.d";
        let host = Fake::new()
            .folder(FOLDER, &["20.conf", "10.conf"])
            .file(&format!("{FOLDER}/10.conf"), "minlen = 10\ndifok = 1\n")
            .file(&format!("{FOLDER}/20.conf"), "minlen = 20\ndifok = 2\n")
            .file("/etc/security/pwquality.conf", "minlen = 14\n");
        let read = |key: &str| host.read(Fact::ConfigValue, Some(&format!("pwquality {key}")));
        assert_eq!(read("minlen"), value("14"));
        assert_eq!(read("difok"), value("2"));
        assert_eq!(read("minclass"), unset());
    }

    #[test]
    fn systemd_files_of_the_four_folders() {
        const FOLDERS: [&str; 4] = [
            "/etc/systemd",
            "/run/systemd",
            "/usr/local/lib/systemd",
            "/usr/lib/systemd",
        ];
        let storage = |host: &Fake| host.read(Fact::ConfigValue, Some("journald Storage"));
        let text = |value: &str| format!("[Journal]\nStorage={value}\n");
        // The first main file that exists is the only one.
        let mut host = Fake::new();
        for (folder, name) in FOLDERS
            .iter()
            .zip(["auto", "volatile", "none", "persistent"])
            .rev()
        {
            host = host.file(&format!("{folder}/journald.conf"), &text(name));
            assert_eq!(storage(&host), value(name), "{folder}");
        }
        // A main file that is a link to /dev/null is empty, and hides the ones after it.
        let masked = Fake::new()
            .null("/etc/systemd/journald.conf")
            .file("/usr/lib/systemd/journald.conf", &text("none"));
        assert_eq!(storage(&masked), unset());
        // The drop-ins of all folders in the order of their names, the first folder first.
        let host = Fake::new()
            .file("/etc/systemd/journald.conf", &text("auto"))
            .folder("/etc/systemd/journald.conf.d", &["50.conf"])
            .file("/etc/systemd/journald.conf.d/50.conf", &text("volatile"))
            .folder("/usr/lib/systemd/journald.conf.d", &["10.conf", "50.conf"])
            .file(
                "/usr/lib/systemd/journald.conf.d/10.conf",
                &text("persistent"),
            )
            .file("/usr/lib/systemd/journald.conf.d/50.conf", &text("none"));
        assert_eq!(storage(&host), value("volatile"));
        // A drop-in that is a link to /dev/null hides the same name in the later folders.
        let masked = Fake::new()
            .folder("/etc/systemd/journald.conf.d", &["50.conf"])
            .null("/etc/systemd/journald.conf.d/50.conf")
            .folder("/usr/lib/systemd/journald.conf.d", &["10.conf", "50.conf"])
            .file(
                "/usr/lib/systemd/journald.conf.d/10.conf",
                &text("persistent"),
            )
            .file("/usr/lib/systemd/journald.conf.d/50.conf", &text("none"));
        assert_eq!(storage(&masked), value("persistent"));
        // For any other program, the null device is no regular file.
        let host = Fake::new().null("/etc/login.defs");
        assert_eq!(
            host.read(Fact::ConfigValue, Some("login_defs UMASK")),
            cannot(CONFIG_FILE)
        );
    }

    /// The two chrony folders of one line, and the `server` lines of a `sourcedir`.
    #[test]
    fn chrony_folders() {
        let host = Fake::new()
            .file(
                "/etc/chrony/chrony.conf",
                "sourcedir /run/s /etc/s /none\nserver main\n",
            )
            .folder("/run/s", &["a.sources", "b.conf"])
            .folder("/etc/s", &["b.sources", "a.sources"])
            .file("/run/s/a.sources", "server first maxpoll 14\n")
            .file("/etc/s/a.sources", "server hidden maxpoll 20\n")
            .file("/etc/s/b.sources", "pool second\n");
        let read =
            |host: &Fake, key: &str| host.read(Fact::ConfigValue, Some(&format!("chrony {key}")));
        assert_eq!(read(&host, "server"), value("first main second"));
        assert_eq!(read(&host, "maxpoll"), value("14"));
        assert_eq!(
            read(&host.denied("/etc/s"), "server"),
            cannot(CONFIG_FOLDER)
        );
        let relative = Fake::new().file("/etc/chrony/chrony.conf", "confdir conf.d\n");
        assert_eq!(read(&relative, "user"), cannot(PATTERN));
    }

    /// Each case of a missing include: the include line, the main file, the key, and the result
    /// for a pattern with no match in a folder that exists, for a missing folder and for a
    /// missing file.
    #[test]
    fn missing_includes() {
        let missing = || cannot(MISSING_INCLUDE);
        type Case = (
            &'static str,
            &'static str,
            &'static str,
            [Result<String, String>; 2],
        );
        let rsyslog = "/etc/rsyslog.conf";
        let ssh = "/etc/ssh/ssh_config";
        let chrony = "/etc/chrony/chrony.conf";
        let aide = "/etc/aide/aide.conf";
        let cases: [Case; 10] = [
            (
                rsyslog,
                "rsyslog input_imtcp",
                "$IncludeConfig /d/*.conf\n",
                [unset(), unset()],
            ),
            (
                rsyslog,
                "rsyslog input_imtcp",
                "include(file=\"/d/*.conf\")\n",
                [unset(), unset()],
            ),
            (
                ssh,
                "ssh_client Ciphers",
                "Include /d/*.conf\n",
                [unset(), unset()],
            ),
            (
                chrony,
                "chrony user",
                "include /d/*.conf\n",
                [unset(), missing()],
            ),
            (chrony, "chrony user", "confdir /d\n", [unset(), unset()]),
            (
                chrony,
                "chrony server",
                "sourcedir /d\n",
                [unset(), unset()],
            ),
            (
                aide,
                "aide /usr/sbin/auditctl",
                "@@include /d .*\n",
                [unset(), missing()],
            ),
            (
                aide,
                "aide /usr/sbin/auditctl",
                "@@x_include /d .*\n",
                [unset(), missing()],
            ),
            // The folder of a pattern is the one in front of its first metacharacter.
            (
                rsyslog,
                "rsyslog input_imtcp",
                "$IncludeConfig /d/*/x.conf\n",
                [unset(), unset()],
            ),
            (
                chrony,
                "chrony user",
                "include /d/x?/a.conf\n",
                [unset(), missing()],
            ),
        ];
        for (main, key, line, [empty, absent]) in cases {
            let host = || Fake::new().file(main, line);
            let read = |host: Fake| host.read(Fact::ConfigValue, Some(key));
            assert_eq!(read(host().folder("/d", &[])), empty, "{line}");
            assert_eq!(read(host()), absent, "{line}");
            assert_eq!(read(host().denied("/d")), cannot(CONFIG_FOLDER), "{line}");
        }
        let optional = "include(file=\"/d/a.conf\" mode=\"optional\")\n";
        for (main, key, line, want) in [
            (
                rsyslog,
                "rsyslog input_imtcp",
                "$IncludeConfig /d/a.conf\n",
                missing(),
            ),
            (
                rsyslog,
                "rsyslog input_imtcp",
                "include(file=\"/d/a.conf\")\n",
                missing(),
            ),
            (rsyslog, "rsyslog input_imtcp", optional, unset()),
            (ssh, "ssh_client Ciphers", "Include /d/a.conf\n", unset()),
            (chrony, "chrony user", "include /d/a.conf\n", missing()),
            (
                aide,
                "aide /usr/sbin/auditctl",
                "@@include /d/a.conf\n",
                missing(),
            ),
        ] {
            let host = || Fake::new().file(main, line);
            let read = |host: Fake| host.read(Fact::ConfigValue, Some(key));
            assert_eq!(read(host().folder("/d", &[])), want, "{line}");
            assert_eq!(read(host()), want, "{line}");
            assert_eq!(
                read(host().denied("/d/a.conf")),
                cannot(CONFIG_FILE),
                "{line}"
            );
        }
    }

    /// A path that the pattern found and that is gone at the read, also a link to nothing.
    #[test]
    fn an_included_file_that_is_gone() {
        for (main, key, line) in [
            (
                "/etc/rsyslog.conf",
                "rsyslog input_imtcp",
                "$IncludeConfig /d/*.conf",
            ),
            (
                "/etc/ssh/ssh_config",
                "ssh_client Ciphers",
                "Include /d/*.conf",
            ),
            (
                "/etc/chrony/chrony.conf",
                "chrony user",
                "include /d/*.conf",
            ),
            ("/etc/chrony/chrony.conf", "chrony user", "confdir /d"),
            (
                "/etc/aide/aide.conf",
                "aide /usr/sbin/auditctl",
                "@@include /d .*",
            ),
        ] {
            let host = Fake::new()
                .file(main, &format!("{line}\n"))
                .folder("/d", &["a.conf"])
                .glob_to("/d/*.conf", &["/d/a.conf"]);
            assert_eq!(
                host.read(Fact::ConfigValue, Some(key)),
                cannot(CONFIG_FILE),
                "{line}"
            );
        }
        // A file whose name is the pattern itself is a match.
        let host = Fake::new()
            .file("/etc/ssh/ssh_config", "Include /d/*.conf\n")
            .folder("/d", &["*.conf"])
            .file("/d/*.conf", "Ciphers a\n");
        assert_eq!(
            host.read(Fact::ConfigValue, Some("ssh_client Ciphers")),
            value("a")
        );
    }

    #[test]
    fn included_files_are_read() {
        let input = "input(type=\"imtcp\")\n";
        let imtcp = |host: Fake| host.read(Fact::ConfigValue, Some("rsyslog input_imtcp"));
        let main = |line: &str| {
            Fake::new()
                .file("/etc/rsyslog.conf", &format!("{line}\n"))
                .folder("/d", &["a.conf", "sub"])
                .folder("/d/sub", &["b.conf"])
                .folder("/", &["d", "d.old"])
                .folder("/d.old", &["c.conf"])
                .glob_to("/d/*.conf", &["/d/a.conf"])
                .glob_to("/d*", &["/d", "/d.old"])
                .glob_to("/d/*", &["/d/a.conf", "/d/sub"])
                .glob_to("/d/sub/*", &["/d/sub/b.conf"])
                .glob_to("/d.old/*", &["/d.old/c.conf"])
                .file("/d/a.conf", "# nothing\n")
                .file("/d/sub/b.conf", "# nothing\n")
                .file("/d.old/c.conf", "# nothing\n")
        };
        assert_eq!(
            imtcp(main("$IncludeConfig /d/*.conf").file("/d/a.conf", input)),
            value("present")
        );
        // A folder stands for the files in it, and for those of its folders.
        for line in [
            "$IncludeConfig /d",
            "$IncludeConfig /d/",
            "include(file=\"/d\")",
        ] {
            assert_eq!(imtcp(main(line)), unset(), "{line}");
            for path in ["/d/a.conf", "/d/sub/b.conf"] {
                assert_eq!(
                    imtcp(main(line).file(path, input)),
                    value("present"),
                    "{line} {path}"
                );
            }
        }
        // rsyslog puts a * after the path as it is written.
        let old = |line: &str| imtcp(main(line).file("/d.old/c.conf", input));
        assert_eq!(old("$IncludeConfig /d"), value("present"));
        assert_eq!(old("$IncludeConfig /d/"), unset());
        // Folders that hold each other end.
        let circle = Fake::new()
            .file("/etc/rsyslog.conf", "$IncludeConfig /d/\n")
            .folder("/d", &["d"])
            .glob_to("/d/*", &["/d"]);
        assert_eq!(
            imtcp(circle),
            cannot("the included folders are nested too deeply")
        );
        for line in [
            "$IncludeConfig d/*.conf",
            "$IncludeConfig a.conf",
            "$IncludeConfig /d/[[:alpha:]]",
        ] {
            assert_eq!(imtcp(main(line)), cannot(PATTERN), "{line}");
        }
    }

    #[test]
    fn aide_reads_the_matching_files_of_a_folder() {
        let line = "/usr/sbin/auditctl p+i+n\n";
        let host = |include: &str| {
            Fake::new()
                .file("/etc/aide/aide.conf", &format!("{include}\n"))
                .folder("/d", &["b", "a_1", "sub", "null"])
                .folder("/d/sub", &[])
                .null("/d/null")
                .file("/d/a_1", "/bin R\n")
                .file("/d/b", "/bin R\n")
        };
        let read = |host: Fake| host.read(Fact::ConfigValue, Some("aide /usr/sbin/auditctl"));
        // A folder and a device in the folder are no error.
        assert_eq!(read(host("@@include /d .*")), unset());
        assert_eq!(
            read(host("@@include /d .*").file("/d/b", line)),
            value("present")
        );
        assert_eq!(
            read(host("@@include /d ^[a-z_0-9]+$").file("/d/a_1", line)),
            value("present")
        );
        assert_eq!(read(host("@@include /d ^a").file("/d/b", line)), unset());
        assert_eq!(
            read(host("@@include /d/b").file("/d/b", line)),
            value("present")
        );
        // aide runs a file only for @@x_include, and only when its owner can execute it. The helper
        // does not run it. In every other case, a `#!` line is a comment.
        for text in [line.to_string(), format!("#!/bin/sh\n{line}")] {
            for (include, runs) in [
                ("@@x_include /d .*", true),
                ("@@x_include /d/b", true),
                ("@@include /d .*", false),
                ("@@include /d/b", false),
            ] {
                let plain = host(include).file("/d/b", &text);
                assert_eq!(read(plain), value("present"), "{include}: {text:?}");
                let program = host(include).file("/d/b", &text).executable("/d/b");
                let want = if runs { unset() } else { value("present") };
                assert_eq!(read(program), want, "{include}, executable: {text:?}");
            }
        }
        // An error at the read of the mode ends the fact. Only @@x_include reads the mode.
        for (include, want) in [
            ("@@x_include /d .*", cannot(CONFIG_FILE)),
            ("@@x_include /d/b", cannot(CONFIG_FILE)),
            ("@@include /d .*", value("present")),
            ("@@include /d/b", value("present")),
        ] {
            let fake = host(include).file("/d/b", line).no_mode("/d/b");
            assert_eq!(read(fake), want, "{include}, mode not readable");
        }
        // A folder has the execute bit too, and is no file.
        assert_eq!(
            read(host("@@x_include /d").executable("/d")),
            cannot(CONFIG_FILE)
        );
        assert_eq!(read(host("@@include /d (a|b)")), cannot(PATTERN));
        assert_eq!(read(host("@@include d .*")), cannot(PATTERN));
        assert_eq!(read(host("@@include b")), cannot(PATTERN));
    }

    #[test]
    fn limits_reads_the_main_file_then_the_folder() {
        const MAIN: &str = "/etc/security/limits.conf";
        const FOLDER: &str = "/etc/security/limits.d";
        let core = |host: &Fake| host.read(Fact::Limits, Some("core"));
        assert_eq!(core(&Fake::new()), unset());
        let host = Fake::new()
            .file(MAIN, "* hard core 1\n")
            .folder(FOLDER, &["20.conf", "10.conf", "30.txt", ".40.conf"])
            .file(&format!("{FOLDER}/10.conf"), "* hard core 10\n")
            .file(&format!("{FOLDER}/20.conf"), "* hard core unlimited\n");
        assert_eq!(core(&host), value("unlimited"));
        assert_eq!(
            *host.read.borrow(),
            [
                MAIN,
                "/etc/security/limits.d/10.conf",
                "/etc/security/limits.d/20.conf"
            ]
            .map(PathBuf::from)
        );
        assert_eq!(core(&Fake::new().denied(MAIN)), cannot(CONFIG_FILE));
        assert_eq!(core(&Fake::new().folder(MAIN, &[])), cannot(CONFIG_FILE));
        assert_eq!(core(&Fake::new().denied(FOLDER)), cannot(CONFIG_FOLDER));
        assert_eq!(
            core(&Fake::new().folder(FOLDER, &["a.conf"])),
            cannot(CONFIG_FILE)
        );
    }

    #[test]
    fn pam_files_come_from_two_folders() {
        const PAM_FILE: &str = "a PAM file cannot be read";
        const PAM_MISSING: &str = "an included PAM file is missing";
        let rule = |module: &str| format!("auth required {module}\n");
        let login = |host: &Fake| host.read(Fact::PamStack, Some("login"));
        assert_eq!(login(&Fake::new()), value("absent"));
        assert_eq!(
            login(&Fake::new().file("/etc/pam.d/login", "# none\n")),
            value("none")
        );
        // The service: /usr/lib/pam.d counts only without a file in /etc/pam.d.
        let vendor = Fake::new().file("/usr/lib/pam.d/login", &rule("vendor.so"));
        assert_eq!(login(&vendor), value("auth required vendor.so -"));
        let both = vendor.file("/etc/pam.d/login", &rule("etc.so"));
        assert_eq!(login(&both), value("auth required etc.so -"));
        // A file in /etc/pam.d that cannot be read never falls back.
        assert_eq!(
            login(
                &Fake::new()
                    .denied("/etc/pam.d/login")
                    .file("/usr/lib/pam.d/login", &rule("v.so"))
            ),
            cannot(PAM_FILE)
        );
        assert_eq!(
            login(&Fake::new().folder("/etc/pam.d/login", &[])),
            cannot(PAM_FILE)
        );
        for (line, vendor_counts) in [
            ("auth include extra", true),
            ("auth substack extra", true),
            ("@include extra", false),
        ] {
            let host = || Fake::new().file("/etc/pam.d/login", &format!("{line}\n"));
            let in_vendor = host().file("/usr/lib/pam.d/extra", &rule("vendor.so"));
            let want = if vendor_counts {
                value("auth required vendor.so -")
            } else {
                cannot(PAM_MISSING)
            };
            assert_eq!(login(&in_vendor), want, "{line}");
            let in_both = in_vendor.file("/etc/pam.d/extra", &rule("etc.so"));
            assert_eq!(login(&in_both), value("auth required etc.so -"), "{line}");
            assert_eq!(login(&host()), cannot(PAM_MISSING), "{line}");
            assert_eq!(
                login(&host().denied("/etc/pam.d/extra")),
                cannot(PAM_FILE),
                "{line}"
            );
        }
        let path = Fake::new().file("/etc/pam.d/login", "auth include ../shadow\n");
        assert_eq!(login(&path), cannot("a PAM include names a path"));
    }

    /// The stacks of the default machines, and the limits on their size.
    #[test]
    fn pam_stack_reads_the_fixtures() {
        for machine in ["debian-13", "ubuntu-24.04", "debian-12", "ubuntu-22.04"] {
            let mut host = Fake::new();
            for name in fixture_names("pam", &format!("{machine}.")) {
                let service = name.strip_prefix(&format!("{machine}.")).unwrap();
                host = host.file(&format!("/etc/pam.d/{service}"), &fixture("pam", &name));
            }
            for service in PAM_SERVICES {
                let stack = host.read(Fact::PamStack, Some(service)).unwrap();
                assert!(
                    stack.contains("pam_unix.so"),
                    "{machine} {service}: {stack}"
                );
                assert!(!stack.contains("seawall-fixture-secret"), "{stack}");
            }
        }
        let rules = |n: usize, module: &str| {
            let text = format!("auth required {module}\n").repeat(n);
            Fake::new()
                .file("/etc/pam.d/su", &text)
                .read(Fact::PamStack, Some("su"))
        };
        assert!(rules(4096, "pam_unix.so").is_ok());
        assert_eq!(
            rules(4097, "pam_unix.so"),
            cannot("the PAM stack has too many rules")
        );
        // Fewer rules, over the output limit.
        assert_eq!(
            rules(4096, &"m".repeat(64)),
            cannot("the value has an unexpected form")
        );
    }

    /// No value and no reason of the three facts holds a secret of the files.
    #[test]
    fn no_secret_in_a_reason() {
        let secret = "seawall-fixture-secret-0";
        for (id, key) in CONFIG_KEYS {
            let file = config_file(id).unwrap();
            for text in [
                format!("{key} {secret}\n"),
                format!("{key} = \"{secret}\n"),
                format!("{secret}\n"),
                format!(
                    "include /{secret}/*.conf\n$IncludeConfig {secret}\nInclude %{secret}\n@@include {secret}\n"
                ),
            ] {
                let host = Fake::new().file(file.main[0], &text);
                if let Err(reason) = host.read(Fact::ConfigValue, Some(&format!("{id} {key}"))) {
                    assert!(!reason.contains(secret), "{id} {key}: {reason}");
                }
            }
        }
        for line in [
            format!("auth include {secret}"),
            format!("{secret} required pam_unix.so"),
            format!("auth required pam_unix.so password={secret}"),
        ] {
            let host = Fake::new().file("/etc/pam.d/su", &line);
            let (Ok(text) | Err(text)) = host.read(Fact::PamStack, Some("su"));
            assert!(!text.contains(secret), "{text}");
        }
    }

    // --- accounts, groups, shells, root_path and shell_settings --------------------------------

    const DISTRIBUTIONS: [&str; 2] = ["debian-13", "ubuntu-24.04"];

    /// The facts of the account and login files, with the files that each reads: those that must
    /// exist, then those that can be missing.
    const FILE_FACTS: [(Fact, &[&str], &[&str]); 5] = [
        (Fact::Accounts, &[PASSWD, SHADOW, GROUP], &[LOGIN_DEFS]),
        (Fact::Groups, &[GROUP], &[]),
        (Fact::Shells, &[], &[SHELLS]),
        (Fact::RootPath, &[PASSWD, GROUP], &[LOGIN_DEFS, ENVIRONMENT]),
        (
            Fact::ShellSettings,
            &[],
            &[PROFILE, BASH_BASHRC, ROOT_BASHRC, "/root/.profile"],
        ),
    ];

    /// A clean machine with the recorded account and login files.
    fn clean_machine(distribution: &str) -> Fake {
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

    #[test]
    fn the_file_facts_read_the_fixtures() {
        for distribution in DISTRIBUTIONS {
            let fake = clean_machine(distribution);
            let read = |fact: Fact| {
                let value = fake.read(fact, None).unwrap();
                assert!(!value.contains("seawall-fixture-secret"), "{value}");
                value
            };
            let accounts = read(Fact::Accounts);
            assert!(
                accounts.starts_with(
                    "root 0 0 /bin/bash set 0 99999 7 -1 -1 no yes 0700 yes yes\n\
                     daemon 1 1 /usr/sbin/nologin locked 0 99999 7 -1 -1 no yes 0755 yes no\n"
                ),
                "{accounts}"
            );
            assert!(read(Fact::Groups).starts_with("root 0 -\ndaemon 1 -\n"));
            assert!(read(Fact::Shells).starts_with("/bin/sh\n/usr/bin/sh\n"));
            let mut path = "/usr/local/sbin directory 0755 root root\n\
                            /usr/local/bin directory 0755 root root\n\
                            /usr/sbin directory 0755 root root\n\
                            /usr/bin directory 0755 root root\n\
                            /sbin directory 0755 root root\n\
                            /bin directory 0755 root root"
                .to_string();
            if distribution == "ubuntu-24.04" {
                path += "\n/usr/games absent 0755 root root\n\
                         /usr/local/games absent 0755 root root\n\
                         /snap/bin absent 0755 root root";
            }
            assert_eq!(read(Fact::RootPath), path, "{distribution}");
            assert_eq!(
                read(Fact::ShellSettings),
                "umask_system unset -\numask_root unset -\ntmout unset not-readonly"
            );
        }
    }

    /// Each file of each fact: missing, unreadable and not a regular file. No reason holds a text
    /// of a file.
    #[test]
    fn the_file_facts_with_a_file_that_cannot_be_read() {
        for (fact, required, optional) in FILE_FACTS {
            for path in required {
                let mut missing = clean_machine("debian-13");
                missing.files.remove(Path::new(path));
                for fake in [
                    missing,
                    clean_machine("debian-13").denied(path),
                    clean_machine("debian-13").null(path),
                ] {
                    assert_eq!(
                        fake.read(fact, None).unwrap_err(),
                        format!("{path} is missing or unreadable"),
                        "{fact:?}"
                    );
                }
            }
            for path in optional {
                let mut missing = clean_machine("debian-13");
                missing.files.remove(Path::new(path));
                assert!(missing.read(fact, None).is_ok(), "{fact:?} {path}");
                for fake in [
                    clean_machine("debian-13").denied(path),
                    clean_machine("debian-13").null(path),
                ] {
                    assert_eq!(
                        fake.read(fact, None).unwrap_err(),
                        format!("{path} cannot be read"),
                        "{fact:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn the_file_facts_with_no_optional_file() {
        let fake = Fake::new()
            .file(PASSWD, "a:x:999:0::/a:/bin/sh\nb:x:1000:0::/b:/bin/sh\n")
            .file(SHADOW, "")
            .file(GROUP, "root:x:0:\n")
            .directory("/", 0o755, 0, 0);
        let accounts = fake.read(Fact::Accounts, None).unwrap();
        let system: Vec<&str> = accounts
            .lines()
            .map(|l| l.split(' ').nth(13).unwrap())
            .collect();
        assert_eq!(system, ["yes", "no"]);
        assert_eq!(fake.read(Fact::Shells, None).unwrap(), "none");
        // The built-in folders of su and login, which this host does not have.
        assert_eq!(
            fake.read(Fact::RootPath, None).unwrap(),
            [
                "/usr/local/sbin",
                "/usr/local/bin",
                "/usr/sbin",
                "/usr/bin",
                "/sbin",
                "/bin"
            ]
            .map(|folder| format!("{folder} absent 0755 root root"))
            .join("\n")
        );
        assert_eq!(
            fake.read(Fact::ShellSettings, None).unwrap(),
            "umask_system unset -\numask_root unset -\ntmout unset not-readonly"
        );
    }

    #[test]
    fn accounts_homes_and_dates() {
        let machine = |passwd: &str| {
            Fake::new()
                .file(PASSWD, passwd)
                .file(SHADOW, "a:h:20806::::::\nb:h:20807::::::\n")
                .file(GROUP, "g:x:5:\n")
        };
        // The clock of the fake host is on day 20806.
        let fake = machine(
            "a:x:7:5::/home/a:/s\nb:x:8:5::/home/b:/s\nc:x:9:5::/home/c:/s\nd:x:9:5:::/s\ne:x:9:5::e:/s\n",
        )
        .directory("/home/a", 0o750, 7, 5)
        .directory("/home/b", 0o2777, 7, 5);
        assert_eq!(
            fake.read(Fact::Accounts, None).unwrap(),
            "a 7 5 /s set -1 -1 -1 -1 -1 no yes 0750 yes yes\n\
             b 8 5 /s set -1 -1 -1 -1 -1 yes yes 2777 yes no\n\
             c 9 5 /s locked -1 -1 -1 -1 -1 no yes absent yes -\n\
             d 9 5 /s locked -1 -1 -1 -1 -1 no yes absent yes -\n\
             e 9 5 /s locked -1 -1 -1 -1 -1 no yes absent yes -"
        );
        // An empty and a relative home get no stat.
        let homes = ["/home/a", "/home/b", "/home/c"].map(PathBuf::from);
        assert_eq!(*fake.stated.borrow(), homes);
        let mut early = machine("a:x:7:5::/a:/s\n");
        early.now = UNIX_EPOCH - Duration::from_secs(1);
        assert_eq!(early.read(Fact::Accounts, None).unwrap_err(), "date failed");
    }

    #[test]
    fn a_folder_whose_stat_fails_is_not_guessed() {
        for kind in [
            io::ErrorKind::PermissionDenied,
            io::Error::from(rustix::io::Errno::LOOP).kind(),
        ] {
            let fake = clean_machine("debian-13")
                .stat_error("/var/mail", kind)
                .stat_error("/usr/sbin", kind);
            // A home that cannot be read changes the line of its account only.
            let clean = clean_machine("debian-13")
                .read(Fact::Accounts, None)
                .unwrap();
            let value = fake.read(Fact::Accounts, None).unwrap();
            let changed: Vec<(&str, &str)> = clean
                .lines()
                .zip(value.lines())
                .filter(|(before, after)| before != after)
                .collect();
            assert_eq!(value.lines().count(), clean.lines().count());
            assert_eq!(
                changed.iter().map(|(_, after)| *after).collect::<Vec<_>>(),
                [
                    "daemon 1 1 /usr/sbin/nologin locked 0 99999 7 -1 -1 no yes unreadable yes -",
                    "mail 8 8 /usr/sbin/nologin locked 0 99999 7 -1 -1 no yes unreadable yes -",
                ]
            );
            assert_eq!(
                fake.read(Fact::RootPath, None).unwrap_err(),
                "a folder of PATH cannot be read"
            );
            // The other entries of a batch still print.
            let out = run_batch(
                &fake,
                &[entry(Fact::RootPath, None), entry(Fact::Shells, None)],
                clock(usize::MAX, Duration::ZERO),
            );
            let parsed = batch::parse_output(out.as_bytes()).unwrap();
            assert_eq!(parsed[0].status, EntryStatus::Cannot);
            assert_eq!(
                parsed[0].bytes,
                b"seawall-helper: cannot read root_path: a folder of PATH cannot be read"
            );
            assert_eq!(parsed[1].status, EntryStatus::Ok);
            assert!(parsed[1].bytes.starts_with(b"/bin/sh\n"));
        }
    }

    #[test]
    fn root_path_names_and_bad_lines() {
        let machine = || {
            Fake::new()
                .file(
                    PASSWD,
                    "toor:x:0:0::/:/s\nroot:x:0:0::/:/s\nann:x:7:7::/:/s\n",
                )
                .file(GROUP, "staff:x:50:\n")
                .file(LOGIN_DEFS, "ENV_SUPATH PATH=/a\n")
                .file(ENVIRONMENT, "PATH=/a:/b::rel:/gone\n")
                .directory("/", 0o755, 0, 0)
                .directory("/a", 0o755, 0, 0)
                .directory("/b", 0o2775, 7, 50)
        };
        assert_eq!(
            machine().read(Fact::RootPath, None).unwrap(),
            "/a directory 0755 root root\n/b directory 2775 ann staff\n. relative - - -\n\
             rel relative - - -\n/gone absent 0755 root root"
        );
        let unnamed = machine().directory("/a", 0o755, 1234, 4321);
        assert!(
            unnamed
                .read(Fact::RootPath, None)
                .unwrap()
                .starts_with("/a directory 0755 1234 4321\n")
        );
        // A bad line of a name file ends the fact before the first stat.
        for environment in ["PATH=/a\n", ""] {
            for (path, reason) in [
                (PASSWD, "a line of /etc/passwd has an unexpected form"),
                (GROUP, "a line of /etc/group has an unexpected form"),
            ] {
                let fake = machine()
                    .file(ENVIRONMENT, environment)
                    .file(path, "+nis\n");
                assert_eq!(fake.read(Fact::RootPath, None).unwrap_err(), reason);
                assert!(fake.stated.borrow().is_empty());
            }
        }
    }

    #[test]
    fn a_folder_that_does_not_exist_shows_its_nearest_parent() {
        let machine = |path: &str| {
            Fake::new()
                .file(PASSWD, "root:x:0:0::/:/s\nann:x:7:7::/:/s\n")
                .file(GROUP, "root:x:0:\nstaff:x:50:\n")
                .file(LOGIN_DEFS, &format!("ENV_SUPATH {path}\n"))
                .directory("/", 0o755, 0, 0)
                .directory("/open", 0o1777, 0, 0)
                .directory("/opt", 0o755, 0, 0)
                .directory("/opt/ann", 0o755, 7, 50)
        };
        let read = |fake: Fake| fake.read(Fact::RootPath, None);
        let error = Err("a folder of PATH cannot be read".to_string());
        for (path, parent) in [
            ("/gone", "0755 root root"),
            ("/open/bin", "1777 root root"),
            ("/open/tools/bin/", "1777 root root"),
            ("/opt/ann/a/b/c", "0755 ann staff"),
            ("/opt/gone/bin", "0755 root root"),
        ] {
            assert_eq!(read(machine(path)), Ok(format!("{path} absent {parent}")));
        }
        // A link to nothing: the folder that it names is the one that a user can make.
        for (path, link, target, parent) in [
            ("/opt/x", "/opt/x", "/open/x", "1777 root root"),
            ("/opt/x/", "/opt/x", "/open/x", "1777 root root"),
            ("/opt/x/bin", "/opt/x", "/open/x", "1777 root root"),
            ("/opt/x", "/opt/x", "ann/x", "0755 ann staff"),
            ("/open/x", "/open/x", "/opt/gone", "0755 root root"),
        ] {
            let fake = machine(path).link(link, Ok(target));
            assert_eq!(
                read(fake),
                Ok(format!("{path} absent {parent}")),
                "{path} {target}"
            );
        }
        // A chain of 40 links is followed, and one more is refused, as a loop is.
        let chain = |count: usize| {
            (0..count).fold(machine("/opt/0"), |fake, n| {
                let target = if n + 1 == count {
                    "/open/x".to_string()
                } else {
                    format!("/opt/{}", n + 1)
                };
                fake.link(&format!("/opt/{n}"), Ok(&target))
            })
        };
        assert_eq!(
            read(chain(MAX_LINKS)),
            Ok("/opt/0 absent 1777 root root".to_string())
        );
        assert_eq!(read(chain(MAX_LINKS + 1)), error);
        // A link or a parent that cannot be read, and no root folder.
        let denied = io::ErrorKind::PermissionDenied;
        assert_eq!(read(machine("/opt/x").link("/opt/x", Err(denied))), error);
        assert_eq!(read(machine("/opt/x").stat_error("/opt", denied)), error);
        let mut empty = machine("/x");
        empty.stats.clear();
        assert_eq!(read(empty), error);
    }

    #[test]
    fn shell_settings_reads_the_login_files() {
        let machine = || {
            Fake::new()
                .file(PROFILE, "for i in /etc/profile.d/*.sh; do . $i; done\n")
                .file("/etc/profile.d/a.sh", "umask 027\nreadonly TMOUT=600\n")
                .file(ROOT_BASHRC, "umask 077\n")
                .file("/root/.profile", ". ~/.bashrc\n")
        };
        let with_file = machine().glob_to(PROFILE_D, &["/etc/profile.d/a.sh"]);
        let value = with_file.read(Fact::ShellSettings, None).unwrap();
        assert_eq!(
            value,
            "umask_system 027 -\numask_root 077 -\ntmout 600 readonly"
        );
        // With no match, the expansion is the pattern, which is no file.
        let value = machine().read(Fact::ShellSettings, None).unwrap();
        assert_eq!(
            value,
            "umask_system unset -\numask_root 077 -\ntmout unset not-readonly"
        );
        // A link to nothing in the folder counts as no file, and an unreadable file is an error.
        let paths = ["/etc/profile.d/a.sh", "/etc/profile.d/b.sh"];
        let dangling = machine().glob_to(PROFILE_D, &paths);
        assert!(dangling.read(Fact::ShellSettings, None).is_ok());
        let closed = machine().glob_to(PROFILE_D, &paths);
        for fake in [
            closed.denied(paths[1]),
            machine().glob_to(PROFILE_D, &paths).null(paths[1]),
        ] {
            assert_eq!(
                fake.read(Fact::ShellSettings, None).unwrap_err(),
                "a file of /etc/profile.d cannot be read"
            );
        }
        // Only the first of root's profiles counts, also when it sources nothing.
        let first = machine().file("/root/.bash_login", "umask 007\n");
        let value = first.read(Fact::ShellSettings, None).unwrap();
        assert!(value.contains("\numask_root 007 -\n"), "{value}");
        let first = first.file("/root/.bash_profile", "");
        let value = first.read(Fact::ShellSettings, None).unwrap();
        assert!(value.contains("\numask_root unset -\n"), "{value}");
        let closed = machine().denied("/root/.bash_profile");
        assert_eq!(
            closed.read(Fact::ShellSettings, None).unwrap_err(),
            "/root/.bash_profile cannot be read"
        );
    }

    #[test]
    fn the_output_limit_of_accounts_and_groups() {
        // A line of 64 bytes with its line feed.
        let group = |i: usize| format!("g{i:05}:x:1:{}\n", "m".repeat(54));
        let machine = |n: usize| Fake::new().file(GROUP, &(0..n).map(group).collect::<String>());
        let value = machine(4096).read(Fact::Groups, None).unwrap();
        assert_eq!(value.len() + 1, 256 * 1024);
        assert_eq!(
            machine(4097).read(Fact::Groups, None).unwrap_err(),
            "the value has an unexpected form"
        );
        let passwd: String = (0..6000)
            .map(|i| format!("a{i}:x:{i}:0::/:/bin/sh\n"))
            .collect();
        let fake = Fake::new()
            .file(PASSWD, &passwd)
            .file(SHADOW, "")
            .file(GROUP, "g:x:0:\n");
        assert_eq!(
            fake.read(Fact::Accounts, None).unwrap_err(),
            "the value has an unexpected form"
        );
    }

    // --- sudo_defaults and sudo_rules --------------------------------------------------------

    // The empty word after -c leaves two blanks in the key of the fake.
    const PLAIN: &str = "cvtsudoers -c  -f sudoers /etc/sudoers";
    const EXPANDED: &str = "cvtsudoers -c  -e -f sudoers /etc/sudoers";

    fn drop_in_call(name: &str) -> String {
        format!("{PLAIN}.d/{name}")
    }

    /// The recorded outputs of a machine with the drop-ins 10-a and seawall.
    fn sudo_host(distribution: &str) -> Fake {
        let output = |part: &str| fixture("sudoers", &format!("{distribution}-edge.{part}"));
        Fake::new()
            .program(PLAIN, 0, &output("plain"))
            .program(EXPANDED, 0, &output("expanded"))
            .program(&drop_in_call("10-a"), 0, &output("10-a"))
            .program(&drop_in_call("seawall"), 0, &output("seawall"))
            .file("/etc/sudoers.d/10-a", "")
            .file("/etc/sudoers.d/seawall", "")
            .glob_to(
                SUDOERS_DROP_INS,
                &["/etc/sudoers.d/10-a", "/etc/sudoers.d/seawall"],
            )
    }

    #[test]
    fn sudo_facts_run_the_exact_commands() {
        for distribution in ["debian", "ubuntu"] {
            let fake = sudo_host(distribution);
            let value = fake.read(Fact::SudoDefaults, None).unwrap();
            assert!(value.contains("!use_pty - all"), "{value}");
            assert_eq!(*fake.ran.borrow(), [PLAIN]);
            fake.ran.borrow_mut().clear();
            let value = fake.read(Fact::SudoRules, None).unwrap();
            assert!(
                value.contains("/etc/sudoers.d/10-a guest ALL NOPASSWD ALL"),
                "{value}"
            );
            assert!(!value.contains("seawall"), "{value}");
            assert_eq!(
                *fake.ran.borrow(),
                [
                    PLAIN.to_string(),
                    EXPANDED.to_string(),
                    drop_in_call("10-a"),
                    drop_in_call("seawall"),
                ]
            );
        }
    }

    #[test]
    fn sudo_facts_when_cvtsudoers_fails() {
        for fact in [Fact::SudoDefaults, Fact::SudoRules] {
            for fake in [
                Fake::new(),
                Fake::new().program(PLAIN, 1, "Defaults use_pty\n"),
                Fake::new().signal(PLAIN),
            ] {
                assert_eq!(fake.read(fact, None).unwrap_err(), "cvtsudoers failed");
            }
            let empty = Fake::new().program(PLAIN, 0, "").program(EXPANDED, 0, "");
            assert_eq!(empty.read(fact, None).unwrap(), "none");
            let odd = Fake::new()
                .program(PLAIN, 0, "guest\n")
                .program(EXPANDED, 0, "guest\n");
            assert_eq!(
                odd.read(fact, None).unwrap_err(),
                "cvtsudoers printed a line of an unexpected form"
            );
        }
        for fake in [
            Fake::new().program(PLAIN, 0, "guest ALL = ALL\n"),
            Fake::new()
                .program(PLAIN, 0, "guest ALL = ALL\n")
                .program(EXPANDED, 1, ""),
        ] {
            assert_eq!(
                fake.read(Fact::SudoRules, None).unwrap_err(),
                "cvtsudoers failed"
            );
        }
        let differ = Fake::new()
            .program(PLAIN, 0, "guest ALL = ALL\n")
            .program(EXPANDED, 0, "");
        assert_eq!(
            differ.read(Fact::SudoRules, None).unwrap_err(),
            "the plain and the expanded output of cvtsudoers differ in their statements"
        );
    }

    #[test]
    fn a_sudo_drop_in_that_cannot_be_read_loses_no_rule() {
        let all = sudo_host("debian").read(Fact::SudoRules, None).unwrap();
        let failed = sudo_host("debian")
            .program(&drop_in_call("10-a"), 1, "")
            .read(Fact::SudoRules, None)
            .unwrap();
        assert_eq!(failed, all.replace("/etc/sudoers.d/10-a ", "/etc/sudoers "));
        // Seawall's own rules show when its file cannot be read.
        let own = sudo_host("debian")
            .signal(&drop_in_call("seawall"))
            .read(Fact::SudoRules, None)
            .unwrap();
        assert!(own.starts_with(&all));
        assert!(own.contains("\n/etc/sudoers seawall-read root NOPASSWD "));
    }

    #[test]
    fn sudo_rules_skips_the_names_that_sudo_skips() {
        let mut fake = Fake::new().program(PLAIN, 0, "guest ALL = /x\n").program(
            EXPANDED,
            0,
            "guest ALL = /x\n",
        );
        let names = ["a.bak", "a~", "b", "gone"];
        for name in &names[..3] {
            fake = fake.file(&format!("/etc/sudoers.d/{name}"), "").program(
                &drop_in_call(name),
                0,
                "guest ALL = /x\n",
            );
        }
        let paths = names.map(|n| format!("/etc/sudoers.d/{n}"));
        fake = fake.glob_to(SUDOERS_DROP_INS, &paths.each_ref().map(String::as_str));
        assert_eq!(
            fake.read(Fact::SudoRules, None).unwrap(),
            "/etc/sudoers.d/b guest - - /x"
        );
        assert_eq!(
            fake.ran.borrow()[2..],
            [drop_in_call("b")],
            "only b is converted"
        );
        // No drop-in: the pattern comes back as itself and does not exist.
        let none = Fake::new().program(PLAIN, 0, "guest ALL = /x\n").program(
            EXPANDED,
            0,
            "guest ALL = /x\n",
        );
        assert_eq!(
            none.read(Fact::SudoRules, None).unwrap(),
            "/etc/sudoers guest - - /x"
        );
        assert_eq!(none.ran.borrow().len(), 2);
    }

    #[test]
    fn a_sudo_value_over_the_limit_is_not_printed() {
        let rules = |n: usize| {
            (0..n)
                .map(|i| format!("guest ALL = /usr/bin/program-{i:05}\n\n"))
                .collect::<String>()
        };
        for (n, fits) in [(1000, true), (3000, false)] {
            let fake = Fake::new()
                .program(PLAIN, 0, &rules(n))
                .program(EXPANDED, 0, &rules(n));
            let value = fake.read(Fact::SudoRules, None);
            if fits {
                assert_eq!(value.unwrap().lines().count(), n);
            } else {
                assert_eq!(value.unwrap_err(), "the value has an unexpected form");
            }
        }
    }

    // --- package_versions ------------------------------------------------------------------

    /// An entry of the status file, of `n` bytes when that is more than the entry needs.
    fn package(name: &str, version: &str, state: &str, n: usize) -> String {
        let entry = format!(
            "Package: {name}\nStatus: install ok {state}\nArchitecture: all\nVersion: {version}\n"
        );
        let fill = n.saturating_sub(entry.len() + "X: \n\n".len());
        format!("{entry}X: {}\n\n", "x".repeat(fill))
    }

    fn journal_path(name: &str) -> String {
        format!("{DPKG_JOURNAL}/{name}")
    }

    #[test]
    fn package_versions_reads_a_killed_upgrade() {
        for release in ["debian-13", "ubuntu-24.04"] {
            let text = |name: &str| fixture("dpkg_status", &format!("{release}.{name}"));
            let mut fake = Fake::new()
                .file(DPKG_STATUS, &text("status"))
                .file(&journal_path("tmp.i"), "#padding\n")
                .folder(DPKG_JOURNAL, &["tmp.i", "0002", "0000", "0001", "0001x"]);
            for name in ["0000", "0001", "0002"] {
                fake = fake.file(&journal_path(name), &text(&format!("updates.{name}")));
            }
            let value = fake.read(Fact::PackageVersions, None).unwrap();
            assert_eq!(
                value.lines().last(),
                Some("seawall-fixture all 1.0 seawall-fixture-source 0.9 half-installed")
            );
            // The journal in the order of its numbers, and the status file after it.
            let read: Vec<PathBuf> = ["0000", "0001", "0002"]
                .map(journal_path)
                .iter()
                .map(PathBuf::from)
                .chain([PathBuf::from(DPKG_STATUS)])
                .collect();
            assert_eq!(*fake.read.borrow(), read);
            assert!(fake.ran.borrow().is_empty());
        }
    }

    #[test]
    fn package_versions_reasons() {
        let status = package("a", "1", "installed", 0);
        let read = |fake: Fake| fake.read(Fact::PackageVersions, None);
        let missing = "/var/lib/dpkg/status is missing or unreadable";
        let journal = "/var/lib/dpkg/updates cannot be read";
        assert_eq!(read(Fake::new()).unwrap_err(), missing);
        assert_eq!(read(Fake::new().denied(DPKG_STATUS)).unwrap_err(), missing);
        assert_eq!(
            read(Fake::new().folder(DPKG_STATUS, &[])).unwrap_err(),
            missing
        );
        // No journal folder is no journal.
        let fake = || Fake::new().file(DPKG_STATUS, &status);
        assert_eq!(read(fake()).unwrap(), "a all 1 a 1 installed");
        assert_eq!(read(fake().denied(DPKG_JOURNAL)).unwrap_err(), journal);
        let listed = || fake().folder(DPKG_JOURNAL, &["0"]);
        assert_eq!(
            read(listed().denied(&journal_path("0"))).unwrap_err(),
            journal
        );
        assert_eq!(
            read(listed().null(&journal_path("0"))).unwrap_err(),
            journal
        );
        assert_eq!(
            read(listed().file(&journal_path("0"), "#padding\n")).unwrap_err(),
            "a line of the package status has an unexpected form"
        );
        assert_eq!(
            read(Fake::new().file(DPKG_STATUS, "")).unwrap_err(),
            "the package status names no installed package"
        );
    }

    /// dpkg removes a file of the journal once the status file holds all of them. So the status file
    /// alone counts then, also when an older entry of the package was read.
    #[test]
    fn package_versions_with_a_journal_that_goes_away() {
        let status = package("a", "2", "installed", 0);
        let old = package("a", "1", "half-installed", 0);
        let fake = || {
            Fake::new()
                .file(DPKG_STATUS, &status)
                .folder(DPKG_JOURNAL, &["0000", "0001"])
        };
        for (name, text) in [("0001", &old), ("0000", &old)] {
            let fake = fake().file(&journal_path(name), text);
            assert_eq!(
                fake.read(Fact::PackageVersions, None).unwrap(),
                "a all 2 a 2 installed",
                "{name}"
            );
            assert_eq!(
                fake.read.borrow().last(),
                Some(&PathBuf::from(DPKG_STATUS)),
                "{name}"
            );
        }
    }

    #[test]
    fn package_versions_has_limits_on_its_files() {
        let journal = package("a", "1", "unpacked", 1000);
        for (over, want) in [
            (
                0,
                Ok("a all 1 a 1 unpacked\nb all 1 b 1 installed".to_string()),
            ),
            (1, Err("the package status is too large".to_string())),
        ] {
            let status = package("b", "1", "installed", MAX_DPKG_BYTES - 1000 + over);
            let fake = Fake::new()
                .file(DPKG_STATUS, &status)
                .file(&journal_path("0"), &journal)
                .folder(DPKG_JOURNAL, &["0"]);
            assert_eq!(fake.read(Fact::PackageVersions, None), want);
        }
        let status = package("a", "1", "installed", 0);
        for (files, want) in [
            (MAX_LISTED_FILES, Ok("a all 1 a 1 unpacked".to_string())),
            (
                MAX_LISTED_FILES + 1,
                Err("/var/lib/dpkg/updates has too many files".to_string()),
            ),
        ] {
            let names: Vec<String> = (0..files).map(|n| format!("{n:04}")).collect();
            let names: Vec<&str> = names.iter().map(String::as_str).collect();
            let mut fake = Fake::new()
                .file(DPKG_STATUS, &status)
                .folder(DPKG_JOURNAL, &[&names[..], &["tmp.i"]].concat());
            for name in names {
                fake = fake.file(&journal_path(name), &journal);
            }
            assert_eq!(fake.read(Fact::PackageVersions, None), want, "{files}");
        }
    }

    /// The value with its line feed has at most `max_output` bytes.
    #[test]
    fn the_output_limits_of_the_package_facts() {
        for (over, fits) in [(0, true), (1, false)] {
            let max = Fact::PackageVersions.max_output() - 1 + over;
            // The version stands in the line twice, so one of two states gives the exact length.
            let line = |version: &str, state: &str| format!("a all {version} a {version} {state}");
            let state = ["installed", "unpacked"]
                .into_iter()
                .find(|state| (max - line("", state).len()).is_multiple_of(2))
                .unwrap();
            let version = "1".repeat((max - line("", state).len()) / 2);
            let fake = Fake::new().file(DPKG_STATUS, &package("a", &version, state, 0));
            let value = fake.read(Fact::PackageVersions, None);
            if fits {
                assert_eq!(value.unwrap().len(), 4_194_303);
            } else {
                assert_eq!(value.unwrap_err(), "the value has an unexpected form");
            }
            let max = Fact::AptSources.max_output() - 1 + over;
            let line = |suite: &str| format!("deb http://h.example/ {suite} main");
            let suite = "x".repeat(max - line("").len());
            let fake = Fake::new().file(APT_SOURCES, &line(&suite));
            let value = fake.read(Fact::AptSources, None);
            if fits {
                assert_eq!(value.unwrap().len(), 65_535);
            } else {
                assert_eq!(value.unwrap_err(), "the value has an unexpected form");
            }
        }
    }

    // --- apt_sources -----------------------------------------------------------------------

    fn source_path(name: &str) -> String {
        format!("{APT_SOURCES_D}/{name}")
    }

    #[test]
    fn apt_sources_reads_the_file_and_the_folder() {
        let read = |fake: &Fake| fake.read(Fact::AptSources, None);
        let line = |host: &str| format!("deb http://{host}.example/ x main");
        assert_eq!(read(&Fake::new()).unwrap(), "none");
        let main = || Fake::new().file(APT_SOURCES, &line("main"));
        assert_eq!(read(&main()).unwrap(), line("main"));
        let names = [
            "z.list",
            "b.sources",
            "B.list",
            "folder.list",
            "null.list",
            "gone.list",
            "b.list.save",
            ".h.list",
        ];
        let folder = |fake: Fake| {
            fake.folder(APT_SOURCES_D, &names)
                .file(&source_path("z.list"), &line("z"))
                .file(
                    &source_path("b.sources"),
                    "Types: deb\nURIs: http://b.example/\nSuites: x\nComponents: main\n",
                )
                .file(&source_path("B.list"), &line("upper"))
                .folder(&source_path("folder.list"), &[])
                .null(&source_path("null.list"))
                .file(&source_path("b.list.save"), "not read")
                .file(&source_path(".h.list"), "not read")
        };
        let sorted = format!("{}\n{}\n{}", line("upper"), line("b"), line("z"));
        assert_eq!(read(&folder(Fake::new())).unwrap(), sorted);
        let both = folder(main());
        assert_eq!(read(&both).unwrap(), format!("{}\n{sorted}", line("main")));
        assert_eq!(both.read.borrow().len(), 4);
        assert!(both.ran.borrow().is_empty());
        // A main file that is a link to the null device has no source.
        assert_eq!(read(&Fake::new().null(APT_SOURCES)).unwrap(), "none");
    }

    #[test]
    fn apt_sources_reasons() {
        let read = |fake: Fake| fake.read(Fact::AptSources, None).unwrap_err();
        let file = "a file of package sources cannot be read";
        assert_eq!(read(Fake::new().denied(APT_SOURCES)), file);
        assert_eq!(
            read(
                Fake::new()
                    .folder(APT_SOURCES_D, &["a.list"])
                    .denied(&source_path("a.list"))
            ),
            file
        );
        assert_eq!(
            read(Fake::new().denied(APT_SOURCES_D)),
            "/etc/apt/sources.list.d cannot be read"
        );
        let secret = "deb http://u:seawall-fixture-secret-1 x@h.example/ main";
        assert_eq!(
            read(Fake::new().file(APT_SOURCES, secret)),
            "an apt source has a user or password in an unexpected place"
        );
    }

    #[test]
    fn apt_sources_has_limits_on_its_files() {
        for (over, want) in [
            (0, Ok("none".to_string())),
            (
                1,
                Err("the files of package sources are too large".to_string()),
            ),
        ] {
            let fake = Fake::new()
                .file(APT_SOURCES, &"#".repeat(1000))
                .folder(APT_SOURCES_D, &["a.sources"])
                .file(
                    &source_path("a.sources"),
                    &"#".repeat(MAX_APT_BYTES - 1000 + over),
                );
            assert_eq!(fake.read(Fact::AptSources, None), want);
        }
        for (files, want) in [
            (MAX_LISTED_FILES, Ok("none".to_string())),
            (
                MAX_LISTED_FILES + 1,
                Err("/etc/apt/sources.list.d has too many files".to_string()),
            ),
        ] {
            let mut names: Vec<String> = (0..files).map(|n| format!("{n}.list")).collect();
            names.push("README".to_string());
            let names: Vec<&str> = names.iter().map(String::as_str).collect();
            let mut fake = Fake::new().folder(APT_SOURCES_D, &names);
            for name in names {
                fake = fake.file(&source_path(name), "");
            }
            assert_eq!(fake.read(Fact::AptSources, None), want, "{files}");
        }
    }

    // --- the value check -------------------------------------------------------------------

    #[test]
    fn a_value_of_another_form_is_not_printed() {
        // The parser keeps the characters of a version, the value form wants a Debian version.
        let fake = Fake::new().program(&dpkg("vim"), 0, "installed 1.0-\n");
        assert_eq!(
            fake.read(Fact::PackageVersion, Some("vim")).unwrap_err(),
            "the value has an unexpected form"
        );
        // A value longer than the output limit.
        let mut long = Fake::new().program(LIST_UNITS, 0, "");
        long.plans = Some((0..2000).map(|i| format!("p{i:063}")).collect());
        assert_eq!(
            long.read(Fact::Pending, None).unwrap_err(),
            "the value has an unexpected form"
        );
        let mut fits = Fake::new().program(LIST_UNITS, 0, "");
        fits.plans = Some((0..100).map(|i| format!("p{i:063}")).collect());
        assert!(fits.read(Fact::Pending, None).is_ok());
    }

    // --- batch -----------------------------------------------------------------------------

    fn entry(fact: Fact, arguments: Option<&str>) -> BatchEntry {
        BatchEntry::Fact {
            fact,
            arguments: words(arguments),
        }
    }

    /// A host with `os_release` that reads and `pending` that cannot.
    fn batch_host() -> Fake {
        let mut fake = Fake::new().file(
            OS_RELEASE,
            &fixture("os_release", "debian-clean.os-release"),
        );
        fake.plans = None;
        fake
    }

    /// A clock that reads `t0` for its first `early` calls and `t0 + late` after them.
    fn clock(early: usize, late: Duration) -> impl FnMut() -> Instant {
        let t0 = Instant::now();
        let mut calls = 0;
        move || {
            calls += 1;
            if calls <= early { t0 } else { t0 + late }
        }
    }

    fn run_batch(host: &Fake, entries: &[BatchEntry], now: impl FnMut() -> Instant) -> String {
        let mut out = Vec::new();
        batch_on(host, entries, &mut out, now).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn a_batch_prints_each_entry_in_order() {
        let entries = [
            entry(Fact::OsRelease, None),
            BatchEntry::Unknown,
            entry(Fact::Pending, None),
        ];
        let out = run_batch(&batch_host(), &entries, clock(usize::MAX, Duration::ZERO));
        let cannot =
            "seawall-helper: cannot read pending: /var/lib/seawall-target is not a directory";
        let want = format!(
            "#seawall 1 0 9\ndebian 13\n#seawall 2 64 28\nseawall-helper: unknown fact\n#seawall 3 1 {}\n{cannot}\n",
            cannot.len()
        );
        assert_eq!(out, want);
        let parsed = batch::parse_output(out.as_bytes()).unwrap();
        let statuses: Vec<EntryStatus> = parsed.iter().map(|e| e.status).collect();
        assert_eq!(
            statuses,
            [EntryStatus::Ok, EntryStatus::Refused, EntryStatus::Cannot]
        );
    }

    /// An id that a later helper can know costs its own entry only.
    #[test]
    fn an_unknown_id_is_status_64_and_the_batch_goes_on() {
        let entries =
            crate::parse_batch(b"file_meta nologin\nos_release\nglob_meta nologin\nos_release\n")
                .unwrap();
        let out = run_batch(&batch_host(), &entries, clock(usize::MAX, Duration::ZERO));
        let parsed = batch::parse_output(out.as_bytes()).unwrap();
        let got: Vec<(EntryStatus, &[u8])> = parsed.iter().map(|e| (e.status, e.bytes)).collect();
        let want: [(EntryStatus, &[u8]); 4] = [
            (
                EntryStatus::Refused,
                b"seawall-helper: the path id is not valid",
            ),
            (EntryStatus::Ok, b"debian 13"),
            (
                EntryStatus::Refused,
                b"seawall-helper: the glob id is not valid",
            ),
            (EntryStatus::Ok, b"debian 13"),
        ];
        assert_eq!(got, want);
        let entries = crate::parse_batch(
            b"config_value faillock later\nos_release\npam_stack later\nos_release\n",
        )
        .unwrap();
        let out = run_batch(&batch_host(), &entries, clock(usize::MAX, Duration::ZERO));
        let parsed = batch::parse_output(out.as_bytes()).unwrap();
        let got: Vec<(EntryStatus, &[u8])> = parsed.iter().map(|e| (e.status, e.bytes)).collect();
        let want: [(EntryStatus, &[u8]); 4] = [
            (
                EntryStatus::Refused,
                b"seawall-helper: the file id with its key is not valid",
            ),
            (EntryStatus::Ok, b"debian 13"),
            (
                EntryStatus::Refused,
                b"seawall-helper: the PAM service is not valid",
            ),
            (EntryStatus::Ok, b"debian 13"),
        ];
        assert_eq!(got, want);
    }

    #[test]
    fn a_batch_reads_the_unit_facts_next_to_a_fact_that_cannot_be_read() {
        let fake = batch_host()
            .program(
                SHOW_SSH,
                0,
                "LoadState=loaded\nActiveState=active\nUnitFileState=enabled\n",
            )
            .program(
                SHOW_SERVICES,
                0,
                "Id=b.service\nType=simple\nActiveState=active\nSubState=running\nNRestarts=0\n\n\
                 Id=a.service\nType=oneshot\nActiveState=failed\nSubState=failed\nNRestarts=0\n",
            );
        let entries = [
            entry(Fact::Unit, Some("ssh.service")),
            // The fake has no output for this unit, so systemctl cannot be started.
            entry(Fact::Unit, Some("cron.service")),
            entry(Fact::ActiveUnits, None),
        ];
        let out = run_batch(&fake, &entries, clock(usize::MAX, Duration::ZERO));
        let parsed = batch::parse_output(out.as_bytes()).unwrap();
        let read: Vec<(EntryStatus, &str)> = parsed
            .iter()
            .map(|e| (e.status, std::str::from_utf8(e.bytes).unwrap()))
            .collect();
        assert_eq!(
            read,
            [
                (EntryStatus::Ok, "enabled active"),
                (
                    EntryStatus::Cannot,
                    "seawall-helper: cannot read unit: systemctl show failed"
                ),
                (
                    EntryStatus::Ok,
                    "a.service oneshot failed failed 0\nb.service simple active running 0"
                ),
            ]
        );
    }

    /// A fact with two argument words, and an entry that fails between two that are read.
    #[test]
    fn a_batch_of_the_configuration_facts() {
        let host = Fake::new()
            .file("/etc/security/faillock.conf", "deny = 5\n")
            .file("/etc/pam.d/su", "auth include gone\n")
            .file(
                "/etc/pam.d/login",
                "auth required a.so\nauth required b.so\n",
            )
            .file("/etc/security/limits.conf", "* hard core 0\n");
        let entries = [
            entry(Fact::ConfigValue, Some("faillock deny")),
            entry(Fact::PamStack, Some("su")),
            entry(Fact::PamStack, Some("login")),
            entry(Fact::Limits, Some("core")),
        ];
        let out = run_batch(&host, &entries, clock(usize::MAX, Duration::ZERO));
        let cannot = "seawall-helper: cannot read pam_stack: an included PAM file is missing";
        assert_eq!(
            out,
            format!(
                "#seawall 1 0 1\n5\n#seawall 2 1 {}\n{cannot}\n#seawall 3 0 41\nauth required a.so -\nauth required b.so -\n#seawall 4 0 1\n0\n",
                cannot.len()
            )
        );
    }

    #[test]
    fn a_batch_value_is_the_single_inspect_value() {
        let fake = batch_host().program(LIST_UNITS, 0, "");
        let mut multi = fake;
        multi.plans = Some(vec!["p1".to_string(), "p2".to_string()]);
        let out = run_batch(
            &multi,
            &[entry(Fact::Pending, None), entry(Fact::Pending, None)],
            clock(usize::MAX, Duration::ZERO),
        );
        assert_eq!(out, "#seawall 1 0 5\np1\np2\n#seawall 2 0 5\np1\np2\n");
        assert_eq!(multi.read(Fact::Pending, None).unwrap(), "p1\np2");
    }

    #[test]
    fn a_failed_sshd_option_does_not_stop_the_batch() {
        let fake = Fake::new().program("sshd -T", 0, "port 22\nport 2222\nallowgroups unset\n");
        let out = run_batch(
            &fake,
            &[
                entry(Fact::SshdOption, Some("allowgroups")),
                entry(Fact::SshdOption, Some("port")),
            ],
            clock(usize::MAX, Duration::ZERO),
        );
        let cannot = "seawall-helper: cannot read sshd_option: the value of the keyword is a word that reads as not set";
        assert_eq!(
            out,
            format!(
                "#seawall 1 1 {}\n{cannot}\n#seawall 2 0 7\n22\n2222\n",
                cannot.len()
            )
        );
    }

    #[test]
    fn entries_after_the_deadline_are_skipped() {
        let entries = [
            entry(Fact::OsRelease, None),
            BatchEntry::Unknown,
            entry(Fact::OsRelease, None),
            entry(Fact::Pending, None),
        ];
        // The first reading sets the deadline, the second starts entry 1, then the clock is at
        // the deadline.
        let out = run_batch(
            &batch_host(),
            &entries,
            clock(2, Duration::from_secs(DEADLINE_SECONDS)),
        );
        assert_eq!(
            out,
            "#seawall 1 0 9\ndebian 13\n#seawall 2 skipped 0\n\n#seawall 3 skipped 0\n\n#seawall 4 skipped 0\n\n"
        );
        // One second before the deadline, every entry still starts.
        let out = run_batch(
            &batch_host(),
            &entries,
            clock(1, Duration::from_secs(DEADLINE_SECONDS - 1)),
        );
        let parsed = batch::parse_output(out.as_bytes()).unwrap();
        assert_eq!(parsed.len(), 4);
        assert!(parsed.iter().all(|e| e.status != EntryStatus::Skipped));
        // Skipped from the first entry on, the unknown fact included.
        let out = run_batch(
            &batch_host(),
            &[BatchEntry::Unknown],
            clock(1, Duration::from_secs(DEADLINE_SECONDS + 1)),
        );
        assert_eq!(out, "#seawall 1 skipped 0\n\n");
    }

    /// A writer that takes `room` bytes and then fails, as a closed pipe does.
    struct Closed {
        room: usize,
    }

    impl Write for Closed {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.room == 0 {
                return Err(io::Error::from(io::ErrorKind::BrokenPipe));
            }
            let n = buf.len().min(self.room);
            self.room -= n;
            Ok(n)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_failed_write_stops_the_batch() {
        let entries = [entry(Fact::OsRelease, None), entry(Fact::OsRelease, None)];
        for room in [0, 5, 20] {
            let mut out = Closed { room };
            let err = batch_on(
                &batch_host(),
                &entries,
                &mut out,
                clock(usize::MAX, Duration::ZERO),
            )
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::BrokenPipe, "{room}");
        }
    }
}
