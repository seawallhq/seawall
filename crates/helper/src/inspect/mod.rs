//! `inspect`: reads one of the helper's facts, or each fact of a batch ([`batch_on`]). Each file here
//! holds the reads of one fact, or of a group that shares a parser, as `src/facts/` of
//! crates/protocol does for their forms. `crate::files` reads `config_value`, `pam_stack` and
//! `limits`. [`read`] is the one place that goes from a fact to its read. [`service`] is the host of the
//! check service, which runs with no rights.
//!
//! The programs run through [`crate::run`] and the files are read through [`crate::fsops`], behind
//! the [`Host`] trait, so the unit tests drive every branch with a fake host. The parsers of
//! `protocol::parse` turn the outputs into the values.
//!
//! A fact that is only declared needs a read here that opens nothing and gives the error `the fact is
//! not implemented`. [`crate::parse_args`] and [`crate::parse_batch`] refuse the fact before. No fact
//! is only declared now.

use std::cell::{Cell, OnceCell, RefCell};
use std::io::{self, Read, Write};
use std::ops::ControlFlow;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use protocol::args::ArgError;
use protocol::batch::{self, BEFORE_SCAN_SECONDS, DEADLINE_SECONDS, EntryStatus, UNKNOWN_FACT};
use protocol::facts::Fact;
use protocol::parse::approvers::ApproversError;
use protocol::parse::{FileMeta, ParseError, nft_clear};
use protocol::release::Family;
use protocol::tables::Program;
use rustix::fs::FileType;

use crate::family;
use crate::files;
use crate::fsops::{self, FsError, Kind, Loops, Meta};
use crate::mounts::{Mounts, Sight};
use crate::rpmdb::{self, Part, Stamp};
use crate::run::{self, Output, RunError};
use crate::sandbox::SSH_HIDDEN;
use crate::scan;
use crate::signature::{self, APPROVERS_FILE};
use crate::sshd_sight;
use crate::tries::{self, PAUSE, RETRY_TIME, TRIES};
use crate::{BatchEntry, PREFIX, argument_reason};

mod accounts;
mod apparmor;
mod approver_keys;
mod apt_setting;
mod apt_sources;
mod audit;
mod banner;
mod file_meta;
mod firewall;
mod grub_password;
mod helper_checksum;
mod kernel_cmdline;
mod kernel_release;
mod kmod;
mod listening;
mod listening_ports;
mod login_files;
mod mount;
mod nonce;
mod os_release;
mod packages;
mod parts;
mod pending;
pub mod service;
mod sshd;
mod sudo;
mod sysctl;
#[cfg(test)]
pub(crate) mod testing;
mod time_sync;
mod units;

pub use nonce::LOCK_FILE;
pub(crate) use packages::package_version;
pub use pending::{PENDING_DIR, STATE_DIR};
pub use protocol::recipe::{HELPER_PATH, TABLES_DIR};

/// `UID_MIN` and `ENV_SUPATH`.
const LOGIN_DEFS: &str = "/etc/login.defs";

/// The most files that `package_versions` reads of the journal, and `apt_sources` of its folder.
const MAX_LISTED_FILES: usize = 1024;

/// The most bytes that a program of the scan may print.
const MAX_ANSWER: usize = 4 * 1024 * 1024;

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

/// The error for a name that the family of the system does not have, or whose family is not known. The
/// fact opens nothing, because nothing there says that the thing is absent.
pub(crate) fn no_known_name(id: &str) -> Cannot {
    Cannot(format!("this system has no known name for {id}"))
}

/// What a fact needs from the machine.
pub trait Host {
    /// The family of the system, which decides its names of units, programs and files. `None` when it
    /// is not known ([`family::of_this_system`]).
    fn family(&self) -> Option<Family>;
    /// Starts the read of a fact. The value or its error when another service reads the fact.
    fn begin(&self, _fact: Fact, _arguments: &[&str]) -> Option<Result<String, Cannot>> {
        None
    }
    /// Sets how long after the start of the batch the next entry can still ask another service.
    fn set_limit(&self, _limit: Duration) {}
    /// Why another service gave no answer during the read of this fact, or which path is behind an automount
    /// that is not mounted, for the reason of the fact.
    fn trouble(&self) -> Option<String> {
        None
    }
    /// Runs a program: [`run::run`].
    fn run(&self, program: Program, args: &[&str]) -> Result<Output, RunError>;
    /// Runs a program and keeps its standard error too: [`run::run_with_stderr`].
    fn run_with_stderr(
        &self,
        program: Program,
        args: &[&str],
    ) -> Result<(Output, Vec<u8>), RunError>;
    /// Runs a program with a standard input: [`run::run_through`].
    fn run_through(
        &self,
        program: Program,
        args: &[&str],
        input: &[u8],
    ) -> Result<Output, RunError>;
    /// The text of a configuration file: [`fsops::read_config`].
    fn read_config(&self, path: &Path) -> Result<String, FsError>;
    /// The first bytes of a configuration file, `max` and one more: [`fsops::read_config_max`].
    fn read_config_max(&self, path: &Path, max: usize) -> Result<Vec<u8>, FsError>;
    /// The pathname expansion of the shell: [`fsops::glob`], which hides a folder that cannot be read.
    /// In the check service, such a folder is an error.
    fn glob(&self, pattern: &str) -> Result<Vec<PathBuf>, FsError>;
    /// `[ -e ] || [ -L ]`. A path that cannot be looked at is an error.
    fn exists_or_link(&self, path: &Path) -> Result<bool, FsError>;
    /// The metadata of a path, its last link not followed: [`fsops::lstat_meta`].
    fn lstat(&self, path: &Path) -> Result<Option<Meta>, FsError>;
    /// The paths that match a pattern: [`fsops::glob_existing`].
    fn glob_existing(&self, pattern: &str, loops: Loops) -> Result<Vec<PathBuf>, FsError>;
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
    /// Whether a path that gave an error is in a folder that only root may enter. Root enters every
    /// folder, so its own error has another cause.
    fn in_closed_folder(&self, _path: &Path) -> bool {
        false
    }
    /// The target of a link: [`fsops::read_link`].
    fn read_link(&self, path: &Path) -> Result<Option<PathBuf>, FsError>;
    /// The path without links, if that can be told: [`fsops::resolve`].
    fn resolve(&self, path: &Path) -> Option<PathBuf>;
    /// The clock.
    fn now(&self) -> SystemTime;
    /// A steady clock, for the time that something takes.
    fn instant(&self) -> Instant;
    /// Waits before the next try of a read.
    fn pause(&self, time: Duration);
    /// The time that is left for the new tries of [`ruleset`], for all facts read through this host.
    /// The listings of `apply`, `confirm` and `reverse` share it when the host belongs to a
    /// [`crate::runner::RealTarget`]. It starts at [`RETRY_TIME`].
    fn retry_time(&self) -> &Cell<Duration>;
    /// The approvers file after its file checks: [`signature::read_approvers`].
    fn approvers_file(&self) -> Result<Vec<u8>, ApproversError>;
    /// The names in a folder with no link on its path: [`fsops::list_names`].
    fn list_names(&self, dir: &Path) -> Result<Vec<String>, FsError>;
    /// Whether a folder holds an entry of any kind: [`fsops::has_entry`].
    fn has_entry(&self, path: &Path) -> Result<bool, FsError>;
    /// Whether no run holds the lock file: [`fsops::lock_is_free`].
    fn lock_is_free(&self, path: &Path) -> Result<bool, FsError>;
    /// The release of the running kernel: [`fsops::kernel_release`].
    fn kernel_release(&self) -> String;
    /// The walk of the file systems without the excluded paths: [`scan::scan`]. Only the machine itself
    /// has one, because the check service asks the root service for it.
    fn scan(&self, _excluded: &[&str]) -> Result<String, Cannot> {
        Err(Cannot::new("this service does not walk the file systems"))
    }
}

/// Whether an SSH fix sees every file that the configuration of the SSH server names. The reason names the line
/// that it cannot follow. In the `service` of the fix, an `Include` can also go to a folder that the unit
/// replaces.
pub(crate) fn ssh_config_in_sight(service: bool) -> Result<(), String> {
    let hidden = service.then_some(&SSH_HIDDEN[..]);
    before_a_fix(
        &RealHost::limited(),
        &Mounts::of_this_process()?,
        hidden,
        sshd_sight::SSHD_CONFIG,
    )
}

/// The two looks. The fix reads the output of `sshd -T` after its change, and [`RealHost`] refuses that run
/// when a file is behind an automount. So the same look comes first here, before the fix writes anything.
fn before_a_fix(
    host: &dyn Host,
    mounts: &Mounts,
    hidden: Option<&[&str]>,
    main: &str,
) -> Result<(), String> {
    if let Some(hidden) = hidden {
        sshd::in_sight(host, mounts, hidden)?;
    }
    sshd_sight::every_file_from(main, mounts, &[]).map(|_| ())
}

/// The machine the helper runs on, for one call of the helper.
///
/// It looks at no path that goes to an automount with nothing mounted on it: a look starts the mount and
/// waits for it, or on a newer kernel gives "permission denied" in a service. Neither may look like a
/// missing or a closed file, so the read is [`FsError::NotMounted`]. The mounts are read once. An automount
/// that somebody makes later, in a process that sees the mounts of the server, is not known.
pub(crate) struct RealHost {
    retry_time: Cell<Duration>,
    /// The mounts of this process, `None` on a system without `/proc/self/mountinfo`, or why they cannot be
    /// read.
    mounts: OnceCell<Result<Option<Mounts>, String>>,
    /// The first path of this fact that is behind an automount.
    refused: RefCell<Option<String>>,
    /// The answer of the first [`Host::family`].
    family: OnceCell<Option<Family>>,
    /// The longest time of a run of `sshd`, for a host with one.
    pub(crate) sshd_wait: Option<Duration>,
}

impl RealHost {
    pub(crate) fn new() -> Self {
        Self {
            retry_time: Cell::new(RETRY_TIME),
            mounts: OnceCell::new(),
            refused: RefCell::new(None),
            family: OnceCell::new(),
            sshd_wait: None,
        }
    }

    /// The machine with these mounts.
    #[cfg(test)]
    pub(crate) fn with_mounts(text: &str) -> Self {
        Self {
            mounts: OnceCell::from(Mounts::parse(text).map(Some)),
            ..Self::new()
        }
    }

    fn mounts(&self) -> Result<Option<&Mounts>, FsError> {
        let read = || match cfg!(target_os = "linux") {
            true => Mounts::of_this_process().map(Some),
            false => Ok(None),
        };
        match self.mounts.get_or_init(read) {
            Ok(mounts) => Ok(mounts.as_ref()),
            Err(why) => Err(io::Error::other(why.clone()).into()),
        }
    }

    /// Refuses a path that `hides` finds behind an automount. After an error of the look, the read itself runs
    /// and gives its own.
    fn guard(
        &self,
        path: &Path,
        hides: impl FnOnce(&Mounts) -> Result<bool, FsError>,
    ) -> Result<(), FsError> {
        let Some(mounts) = self.mounts()? else {
            return Ok(());
        };
        if !matches!(hides(mounts), Ok(true)) {
            return Ok(());
        }
        let why = || format!("{path:?} is {}", FsError::NotMounted);
        self.refused.borrow_mut().get_or_insert_with(why);
        Err(FsError::NotMounted)
    }

    /// The guard of a read that follows every link of the path.
    fn seen(&self, path: &Path) -> Result<(), FsError> {
        self.guard(path, |mounts| mounts.hides(path))
    }

    /// The guard of a read of the last name itself.
    fn entry_seen(&self, path: &Path) -> Result<(), FsError> {
        self.guard(path, |mounts| mounts.hides_entry(path))
    }

    /// The guard of the folders that a pattern goes through. Its matches come from their lists of names.
    fn folders_seen(&self, pattern: &str) -> Result<(), FsError> {
        let folder = pattern.rsplit_once('/').map_or("", |(folder, _)| folder);
        self.guard(Path::new(pattern), |mounts| {
            let sight = Sight {
                mounts,
                hidden: Vec::new(),
                list: &fsops::list_config,
            };
            sight.misses(folder)
        })
    }

    /// The machine as a fix service with limits or the service of its undo sees it.
    pub(crate) fn limited() -> Self {
        Self {
            family: OnceCell::from(family::of_the_limited_service()),
            ..Self::new()
        }
    }
}

impl Host for RealHost {
    fn family(&self) -> Option<Family> {
        *self.family.get_or_init(family::of_this_system)
    }

    fn begin(&self, _fact: Fact, _arguments: &[&str]) -> Option<Result<String, Cannot>> {
        self.refused.borrow_mut().take();
        None
    }

    fn trouble(&self) -> Option<String> {
        self.refused.borrow().clone()
    }

    fn run(&self, program: Program, args: &[&str]) -> Result<Output, RunError> {
        if program == Program::Sshd && args == ["-T"] {
            let mounts = self.mounts().map_err(|e| e.to_string());
            let seen = mounts.and_then(|m| m.map_or(Ok(()), sshd_sight::every_file));
            // The callers give a fixed reason, so this one goes with it.
            seen.map_err(|why| {
                let first = self.refused.borrow_mut().get_or_insert(why).clone();
                RunError(io::Error::other(first))
            })?;
        }
        match (program, self.sshd_wait) {
            (Program::Sshd, Some(limit)) => {
                run::run_or_leave(Program::Sshd, args, self.family(), limit)
            }
            _ => run::run(program, args, self.family()),
        }
    }

    fn run_with_stderr(
        &self,
        program: Program,
        args: &[&str],
    ) -> Result<(Output, Vec<u8>), RunError> {
        run::run_with_stderr(program, args, self.family())
    }

    fn run_through(
        &self,
        program: Program,
        args: &[&str],
        input: &[u8],
    ) -> Result<Output, RunError> {
        run::run_through(program, args, input, self.family())
    }

    fn read_config(&self, path: &Path) -> Result<String, FsError> {
        self.seen(path)?;
        fsops::read_config(path)
    }

    fn read_config_max(&self, path: &Path, max: usize) -> Result<Vec<u8>, FsError> {
        self.seen(path)?;
        fsops::read_config_max(path, max)
    }

    fn glob(&self, pattern: &str) -> Result<Vec<PathBuf>, FsError> {
        self.folders_seen(pattern)?;
        Ok(fsops::glob(pattern))
    }

    fn exists_or_link(&self, path: &Path) -> Result<bool, FsError> {
        self.entry_seen(path)?;
        Ok(fsops::lstat_meta(path)?.is_some())
    }

    fn lstat(&self, path: &Path) -> Result<Option<Meta>, FsError> {
        self.entry_seen(path)?;
        fsops::lstat_meta(path)
    }

    fn glob_existing(&self, pattern: &str, loops: Loops) -> Result<Vec<PathBuf>, FsError> {
        self.folders_seen(pattern)?;
        fsops::glob_existing(pattern, loops)
    }

    fn kind(&self, path: &Path) -> Result<Option<Kind>, FsError> {
        self.seen(path)?;
        fsops::kind(path)
    }

    fn is_executable(&self, path: &Path) -> Result<bool, FsError> {
        self.seen(path)?;
        fsops::is_executable(path)
    }

    fn list_config(&self, dir: &Path) -> Result<Vec<String>, FsError> {
        self.seen(dir)?;
        fsops::list_config(dir)
    }

    fn read_no_follow(&self, path: &Path, sink: &mut dyn FnMut(&[u8])) -> Result<(), FsError> {
        self.seen(path)?;
        let mut file = reader(fsops::open_no_follow(path)?);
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
        self.seen(path)?;
        fsops::stat_meta(path)
    }

    fn read_link(&self, path: &Path) -> Result<Option<PathBuf>, FsError> {
        self.entry_seen(path)?;
        fsops::read_link(path)
    }

    fn resolve(&self, path: &Path) -> Option<PathBuf> {
        self.seen(path).ok()?;
        fsops::resolve(path)
    }

    fn now(&self) -> SystemTime {
        SystemTime::now()
    }

    fn instant(&self) -> Instant {
        Instant::now()
    }

    fn pause(&self, time: Duration) {
        std::thread::sleep(time);
    }

    fn retry_time(&self) -> &Cell<Duration> {
        &self.retry_time
    }

    fn approvers_file(&self) -> Result<Vec<u8>, ApproversError> {
        signature::read_approvers(Path::new(APPROVERS_FILE), 0)
    }

    fn list_names(&self, dir: &Path) -> Result<Vec<String>, FsError> {
        self.seen(dir)?;
        fsops::list_names(dir)
    }

    fn has_entry(&self, path: &Path) -> Result<bool, FsError> {
        self.entry_seen(path)?;
        fsops::has_entry(path)
    }

    fn lock_is_free(&self, path: &Path) -> Result<bool, FsError> {
        self.seen(path)?;
        fsops::lock_is_free(path)
    }

    fn kernel_release(&self) -> String {
        fsops::kernel_release()
    }

    fn scan(&self, excluded: &[&str]) -> Result<String, Cannot> {
        // The packages of a setuid file come from dpkg.
        let family = Some(Family::Debian);
        if self.family() != family {
            return Err(no_known_name("scan"));
        }
        let programs = |program: Program, args: &[&str], time| {
            run::run_within(program, args, family, time, MAX_ANSWER)
        };
        scan::scan(excluded, &programs, run::lowest_priority())
    }
}

/// An open file as the source of its bytes.
fn reader(fd: OwnedFd) -> impl Read {
    std::fs::File::from(fd)
}

/// The RPM database in a folder of this machine.
struct RpmFiles<'a>(&'a Path);

impl RpmFiles<'_> {
    /// Opens a file with no link on its path. `None` when it is missing.
    fn fd(&self, part: Part) -> Result<Option<OwnedFd>, String> {
        match fsops::open_no_follow(&self.0.join(part.name())) {
            Ok(fd) => Ok(Some(fd)),
            Err(e) if e.is_missing() => Ok(None),
            Err(e) => Err(format!("{} cannot be opened: {e}", part.name())),
        }
    }
}

impl rpmdb::Files for RpmFiles<'_> {
    fn open(&self, part: Part) -> Result<Option<impl Read>, String> {
        Ok(self.fd(part)?.map(reader))
    }

    fn stamp(&self, part: Part) -> Result<Option<Stamp>, String> {
        let stamp = self.fd(part)?.map(|fd| fsops::stamp(&fd)).transpose();
        stamp.map_err(|e| format!("{} cannot be read: {e}", part.name()))
    }

    fn pause(&self) {
        std::thread::sleep(PAUSE);
    }
}

/// Gives the header block of each installed package to `header` and returns what it made of them, on a
/// release of the Red Hat family. No fact uses it yet.
pub fn rpm_packages<T>(
    release: &str,
    header: impl FnMut(&[u8]) -> Result<T, ParseError>,
) -> Result<Vec<T>, Cannot> {
    let folder = rpmdb::folder(release).map_err(Cannot)?;
    rpm_packages_in(folder, header)
}

/// [`rpm_packages`] from the database in this folder.
fn rpm_packages_in<T>(
    folder: &Path,
    header: impl FnMut(&[u8]) -> Result<T, ParseError>,
) -> Result<Vec<T>, Cannot> {
    rpmdb::read(&RpmFiles(folder), header).map_err(Cannot)
}

/// Reads the fact on this machine. The argument words are those that [`crate::parse_args`] checked.
pub fn run<T: AsRef<str>>(fact: Fact, arguments: &[T]) -> Result<String, Cannot> {
    run_on(&RealHost::new(), fact, arguments)
}

/// Reads the fact through `host`. The value must have the fact's form and fit its output limit
/// with its newline, else the fact cannot be read.
pub fn run_on<T: AsRef<str>>(
    host: &dyn Host,
    fact: Fact,
    arguments: &[T],
) -> Result<String, Cannot> {
    let words: Vec<&str> = arguments.iter().map(AsRef::as_ref).collect();
    let value = match host.begin(fact, &words) {
        Some(answer) => answer?,
        None => read(host, fact, &words).map_err(|Cannot(reason)| match host.trouble() {
            Some(why) => Cannot(format!("{reason}: {why}")),
            None => Cannot(reason),
        })?,
    };
    if !fact.can_print(&value) || value.len() + 1 > fact.max_output() {
        return Err(Cannot::new("the value has an unexpected form"));
    }
    Ok(value)
}

/// Goes from a fact to its read.
fn read(host: &dyn Host, fact: Fact, arguments: &[&str]) -> Result<String, Cannot> {
    let word = |i: usize| arguments.get(i).copied().unwrap_or_default();
    let arg = word(0);
    match fact {
        Fact::AccountState => accounts::account_state(host, arg),
        Fact::Accounts => accounts::accounts(host),
        Fact::ActiveUnits => units::active_units(host),
        Fact::Apparmor => apparmor::apparmor(host),
        Fact::ApproverKeys => Ok(approver_keys::approver_keys(host)),
        Fact::AptSetting => apt_setting::apt_setting(host, arg),
        Fact::AptSources => apt_sources::apt_sources(host),
        Fact::AptSourcesUnsigned => apt_sources::apt_sources_unsigned(host),
        Fact::AuditRuleset => audit::audit_ruleset(host, arg),
        Fact::AuditRulesetPersisted => audit::audit_ruleset_persisted(host, arg),
        Fact::AuditStatus => audit::audit_status(host),
        Fact::Banner => banner::banner(host, arg),
        Fact::ConfigValue => files::config_value(host, arg, word(1)),
        Fact::FileMeta => file_meta::file_meta(host, arg),
        Fact::FirewallInput => firewall::firewall_input(host),
        Fact::GlobMeta => file_meta::glob_meta(host, arg),
        Fact::Groups => accounts::groups_value(host),
        Fact::GrubPassword => grub_password::grub_password(host),
        Fact::HelperChecksum => helper_checksum::helper_checksum(host),
        Fact::KernelCmdline => kernel_cmdline::kernel_cmdline(host, arg),
        Fact::KernelRelease => kernel_release::kernel_release(host),
        Fact::Kmod => kmod::kmod(host, arg),
        Fact::Limits => files::hard_limit(host, arg),
        Fact::Listening => listening::listening(host, arg),
        Fact::ListeningPorts => listening_ports::listening_ports(host),
        Fact::Mount => mount::mount(host, arg),
        Fact::MountPersisted => mount::mount_persisted(host, arg),
        Fact::Nonce => nonce::nonce(host, arg),
        Fact::OsRelease => os_release::os_release(host),
        Fact::PackageVersion => packages::package_version(host, arg),
        Fact::PackageVersions => packages::package_versions(host),
        Fact::PamStack => files::pam_stack(host, arg),
        Fact::Parts => parts::parts(host),
        Fact::Pending => pending::pending(host),
        Fact::RootPath => login_files::root_path(host),
        Fact::Scan => host.scan(arguments),
        Fact::SeawallTables => firewall::seawall_tables(host),
        Fact::ShellSettings => login_files::shell_settings(host),
        Fact::Shells => login_files::shells(host),
        Fact::SshPasswordLogin => sshd::ssh_password_login(host),
        Fact::SshdHostKeys => sshd::sshd_host_keys(host),
        Fact::SshdMatchKeywords => sshd::sshd_match_keywords(host),
        Fact::SshdOption => sshd::sshd_option(host, arg),
        Fact::SudoDefaults => sudo::sudo_defaults(host),
        Fact::SudoRules => sudo::sudo_rules(host),
        Fact::Sysctl => sysctl::sysctl(host, arg),
        Fact::SysctlPersisted => sysctl::sysctl_persisted(host, arg),
        Fact::TimeSync => time_sync::time_sync(host),
        Fact::Unit => units::unit(host, arg),
    }
}

/// Reads each entry of a checked batch on this machine and writes it to `out`, with the real
/// clock.
pub fn batch(entries: &[BatchEntry], out: &mut dyn Write) -> io::Result<()> {
    batch_on(&RealHost::new(), entries, out, Instant::now)
}

/// Reads each entry of a checked batch through `host`, in order, and writes each to `out` as
/// soon as it is read: the header line `#seawall <index> <status> <length>`, then the bytes and
/// a line feed. The bytes are the value of a single `inspect` for status 0, and its stderr line
/// for status 1 and for an unknown fact or an unknown id, status 64. All without their line feed.
/// The deadline is [`DEADLINE_SECONDS`] after the first reading of `now`, and for an entry with a
/// `scan` after it [`BEFORE_SCAN_SECONDS`]. An entry not started by then is `skipped`, whatever its
/// fact. An entry that has started runs to its end, but its calls to other services end at the
/// deadline. A failed write stops the batch. Each entry is flushed, because systemd can end the helper
/// in a later one.
pub fn batch_on(
    host: &dyn Host,
    entries: &[BatchEntry],
    out: &mut dyn Write,
    mut now: impl FnMut() -> Instant,
) -> io::Result<()> {
    let start = now();
    let is_scan = |entry: &BatchEntry| {
        matches!(
            entry,
            BatchEntry::Fact {
                fact: Fact::Scan,
                ..
            }
        )
    };
    let last_scan = entries.iter().rposition(is_scan);
    for (i, entry) in entries.iter().enumerate() {
        let limit = Duration::from_secs(match last_scan {
            Some(scan) if i < scan => BEFORE_SCAN_SECONDS,
            _ => DEADLINE_SECONDS,
        });
        host.set_limit(limit);
        let (status, bytes) = if now().saturating_duration_since(start) >= limit {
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
        out.flush()?;
    }
    Ok(())
}

/// Runs a program and keeps its output when it exited 0, else gives `reason`.
fn run_ok_output(
    host: &dyn Host,
    program: Program,
    args: &[&str],
    reason: &str,
) -> Result<Output, Cannot> {
    match host.run(program, args) {
        Ok(out) if out.success() => Ok(out),
        _ => Err(Cannot::new(reason)),
    }
}

/// The text of [`run_ok_output`].
fn run_ok(
    host: &dyn Host,
    program: Program,
    args: &[&str],
    reason: &str,
) -> Result<String, Cannot> {
    Ok(run_ok_output(host, program, args, reason)?.text())
}

/// The bytes of [`run_ok_output`], for an output that can hold bytes that are no UTF-8.
fn run_ok_bytes(
    host: &dyn Host,
    program: Program,
    args: &[&str],
    reason: &str,
) -> Result<Vec<u8>, Cannot> {
    Ok(run_ok_output(host, program, args, reason)?.stdout)
}

/// The exit code of a program that started and exited, else `None`.
fn exit_code(host: &dyn Host, program: Program, args: &[&str]) -> (Option<i32>, String) {
    match host.run(program, args) {
        Ok(out) => (out.code, out.text()),
        Err(_) => (None, String::new()),
    }
}

/// The pause before the first new try of a JSON listing.
const FIRST_PAUSE: Duration = Duration::from_millis(5);

/// The output of `nft list ruleset`, or of `nft -j list ruleset` with `json`. The reason of a failure has
/// the exit code and the first line that `nft` wrote to its standard error, or the system's error when
/// `nft` does not start.
///
/// Another program can change the rules while `nft` lists them, so each failed listing is dropped and
/// tried again ([`tries`]), also after an error text. The facts of a batch share
/// [`Host::retry_time`], so the other facts keep their time.
fn listing(host: &dyn Host, json: bool) -> Result<Output, Cannot> {
    // The JSON comes right after the text, and then a program that changes the rules all the time runs
    // beside it in most tries. A short pause ends that. The later ones wait for a longer change.
    let first = Cell::new(json);
    let args = ["-j", "list", "ruleset"];
    let args = &args[usize::from(!json)..];
    let command = args.join(" ");
    let twice = if json {
        tries::json_lists_a_table_twice
    } else {
        tries::lists_a_table_twice
    };
    let listed = tries::until_answer(
        host.retry_time(),
        || host.instant(),
        |time| host.pause(if first.take() { FIRST_PAUSE } else { time }),
        || {
            let (out, stderr) = match host.run_with_stderr(Program::Nft, args) {
                Ok(ran) => ran,
                Err(e) => {
                    let reason = format!("nft {command} failed: {e}");
                    return ControlFlow::Break(Err(Cannot(reason)));
                }
            };
            // Another program is only a guess, so a reason that `nft` gave stands alone.
            let named = tries::gave_a_reason(out.code, &stderr);
            if !out.success() {
                ControlFlow::Continue((program_failure(out.code, &stderr), named))
            } else if twice(&out.text()) {
                ControlFlow::Continue(("a table is listed twice".to_string(), named))
            } else {
                ControlFlow::Break(Ok(out))
            }
        },
    );
    listed.unwrap_or_else(|((last, named), tries)| {
        let tries = match (tries, named) {
            (1, true) => "1 try".to_string(),
            (n, true) => format!("{n} tries"),
            (1, false) => "1 try, the rules may have changed during it".to_string(),
            (n, false) => format!("{n} tries, the rules may have changed during each of them"),
        };
        Err(Cannot(format!("nft {command} failed: {last} ({tries})")))
    })
}

/// The text of [`listing`].
fn ruleset(host: &dyn Host) -> Result<String, Cannot> {
    Ok(listing(host, false)?.text())
}

/// The value that `read` takes from the ruleset, or `unsure`, which claims nothing.
///
/// The JSON of the same rules is the proof that the text is clear ([`nft_clear`]). When another
/// program changes the rules between the two listings, they do not agree, so both are read again. The
/// answer is `unsure` only when the ruleset stood still from one JSON to the next: the kernel gives each
/// new table, chain and rule a new handle. When the rules change in every try, there is no answer.
///
/// While a transaction replaces the whole ruleset, `nft` can also show a new chain that does not have
/// its drop policy yet. So one read is no proof that a port is open, and the second one counts.
fn from_ruleset<T: PartialEq>(
    host: &dyn Host,
    unsure: T,
    read: impl Fn(&str) -> Result<T, ParseError>,
) -> Result<T, Cannot> {
    let left = host.retry_time();
    let mut before = None;
    let mut tries = 0;
    loop {
        tries += 1;
        let (start, had) = (host.instant(), left.get());
        let mut text = ruleset(host)?;
        let mut value = read(&text)?;
        if value == unsure {
            text = ruleset(host)?;
            value = read(&text)?;
        }
        if value == unsure {
            return Ok(unsure);
        }
        let json = listing(host, true)?;
        if nft_clear::is_clear(&text, &json.stdout) {
            return Ok(value);
        }
        let now = Some(handles(&json.text()));
        if now == before {
            return Ok(unsure);
        }
        before = now;
        // An unclear ruleset needs two tries, so they are free. Any other has its time and its pause in
        // the time for new tries, which has the new tries of its listings already.
        let took = host.instant().duration_since(start);
        if tries > 2 {
            left.set(left.get().min(had.saturating_sub(took)));
        }
        if tries == TRIES || (tries > 1 && took + PAUSE > left.get()) {
            return Err(Cannot(format!(
                "nft list ruleset failed: the rules changed during each of {tries} tries"
            )));
        }
        if left.get() >= PAUSE {
            left.set(left.get() - PAUSE);
            host.pause(PAUSE);
        }
    }
}

/// The handles in the output of `nft -j`, in its order. A quote in a name or a text has a `\` there, so
/// no name looks like one.
fn handles(json: &str) -> Vec<String> {
    json.split("\"handle\": ")
        .skip(1)
        .map(|rest| rest.chars().take_while(char::is_ascii_digit).collect())
        .collect()
}

/// How a program failed: `exit <code>` with its [`tries::error_line`], if any, or `ended by a signal`.
fn program_failure(code: Option<i32>, stderr: &[u8]) -> String {
    let Some(code) = code else {
        return "ended by a signal".to_string();
    };
    match tries::error_line(stderr).as_str() {
        "" => format!("exit {code}"),
        line => format!("exit {code}: {line}"),
    }
}

/// The bytes that the files of one fact may still have.
struct Budget {
    left: usize,
    /// The reason when the files have more.
    over: &'static str,
}

impl Budget {
    /// The bytes of a file. The first error is the file's own, and the second is that the files are too
    /// large.
    fn read_bytes(
        &mut self,
        host: &dyn Host,
        path: &Path,
    ) -> Result<Result<Vec<u8>, FsError>, Cannot> {
        let bytes = match host.read_config_max(path, self.left) {
            Ok(bytes) => bytes,
            Err(e) => return Ok(Err(e)),
        };
        self.left = self
            .left
            .checked_sub(bytes.len())
            .ok_or_else(|| Cannot::new(self.over))?;
        Ok(Ok(bytes))
    }

    /// The text of [`read_bytes`](Self::read_bytes), each invalid UTF-8 byte as U+FFFD.
    fn read(&mut self, host: &dyn Host, path: &Path) -> Result<Result<String, FsError>, Cannot> {
        let bytes = self.read_bytes(host, path)?;
        Ok(bytes.map(|bytes| String::from_utf8_lossy(&bytes).into_owned()))
    }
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

/// The metadata of a path after links, as the parsers read it.
fn stat(host: &dyn Host, path: impl AsRef<Path>) -> Result<Option<FileMeta>, FsError> {
    Ok(host.stat(path.as_ref())?.map(|meta| FileMeta {
        kind: type_word(meta.kind),
        mode: meta.mode,
        uid: meta.uid,
        gid: meta.gid,
    }))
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

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;

    use super::testing::*;
    use super::*;
    use crate::family::OS_RELEASE;
    use crate::tries::lists_a_table_twice;

    /// The mark of a fact and its read change together: only a fact that is not built gives this error.
    #[test]
    fn a_fact_without_a_read_is_not_implemented() {
        for fact in Fact::ALL {
            let unread =
                Fake::new().read(*fact, None) == Err("the fact is not implemented".to_string());
            assert_eq!(unread, !fact.is_implemented(), "{fact:?}");
        }
    }

    /// A system of the Red Hat family, and one that nobody knows, with an answer for each read that
    /// would look clean when the helper asked by a name of Debian.
    fn other_system(os_release: &str) -> Fake {
        let show = |unit: &str| {
            format!("systemctl show --no-pager -p LoadState,UnitFileState,ActiveState -- {unit}")
        };
        let absent = "LoadState=not-found\nUnitFileState=\nActiveState=inactive\n";
        Fake::new()
            .file(OS_RELEASE, os_release)
            .program(&show("cron.service"), 0, absent)
            .program(&show("made-up.service"), 0, absent)
            .program(&dpkg("vim"), 1, "")
            .program("apt-config dump APT::Get::AllowUnauthenticated", 0, "")
            .file(
                "/var/lib/dpkg/status",
                "Package: a\nStatus: install ok installed\nArchitecture: all\nVersion: 1\n",
            )
            .file("/etc/pam.d/common-auth", "auth required pam_unix.so\n")
            .file("/etc/chrony/chrony.conf", "user root\n")
            .file("/etc/chrony.conf", "user chrony\n")
            .file(
                "/boot/grub2/grub.cfg",
                "set superusers=\"root\"\npassword_pbkdf2 root grub.pbkdf2.x\n",
            )
            .meta("/var/log/secure", FileType::RegularFile, 0o600, 0)
            .meta("/etc/passwd", FileType::RegularFile, 0o644, 0)
            .meta("/boot/grub/grub.cfg", FileType::RegularFile, 0o400, 0)
            .matching("/etc/pki/tls/private", &["/etc/pki/tls/private"])
            .meta("/etc/pki/tls/private", FileType::Directory, 0o755, 0)
            .named(0, "root")
    }

    /// The faults: a name that the system does not have reads as clean, the helper reads the path of the
    /// other family, or the family comes from the parser of the fact `os_release`, which needs a version.
    #[test]
    fn a_name_that_the_system_does_not_have_is_never_clean() {
        const RED_HAT: &str = "ID=\"rocky\"\nVERSION_ID=\"9.9\"\n";
        const UNKNOWN: &str = "VERSION_ID=9.9\n";
        // The family of the first is that of Debian when one of two lines counts, and that of the second
        // when a value of another form is one more distribution.
        const REPEATED: &str = "ID=debian\nID=debian\n";
        const MALFORMED: &str = "ID=\"Rocky Linux\"\n";
        let unknown = |id: &str| Err(format!("this system has no known name for {id}"));
        let failed = |why: &str| Err(why.to_string());
        let value = |text: &str| Ok(text.to_string());
        for (system, fact, argument, want) in [
            (RED_HAT, Fact::Unit, "cron.service", unknown("cron.service")),
            (
                RED_HAT,
                Fact::Unit,
                "made-up.service",
                unknown("made-up.service"),
            ),
            (
                RED_HAT,
                Fact::PamStack,
                "common-auth",
                unknown("common-auth"),
            ),
            (RED_HAT, Fact::AptSources, "", unknown("apt_sources")),
            (
                RED_HAT,
                Fact::AptSourcesUnsigned,
                "",
                unknown("apt_sources"),
            ),
            (
                RED_HAT,
                Fact::PackageVersion,
                "vim",
                failed("dpkg-query failed"),
            ),
            (
                RED_HAT,
                Fact::PackageVersions,
                "",
                unknown("package_versions"),
            ),
            (
                RED_HAT,
                Fact::AptSetting,
                "APT::Get::AllowUnauthenticated",
                failed("apt-config dump failed"),
            ),
            (
                RED_HAT,
                Fact::FileMeta,
                "auth_log",
                value("file 0600 root root"),
            ),
            (
                RED_HAT,
                Fact::GlobMeta,
                "ssl_private",
                value("/etc/pki/tls/private directory 0755 root root"),
            ),
            (RED_HAT, Fact::ConfigValue, "chrony user", value("chrony")),
            (RED_HAT, Fact::GrubPassword, "", value("set")),
            (UNKNOWN, Fact::FileMeta, "grub_cfg", unknown("grub_cfg")),
            (UNKNOWN, Fact::Unit, "cron.service", unknown("cron.service")),
            (
                REPEATED,
                Fact::Unit,
                "cron.service",
                unknown("cron.service"),
            ),
            (
                MALFORMED,
                Fact::Unit,
                "cron.service",
                unknown("cron.service"),
            ),
            (
                UNKNOWN,
                Fact::FileMeta,
                "passwd",
                value("file 0644 root root"),
            ),
            (
                "ID=debian\n",
                Fact::FileMeta,
                "grub_cfg",
                value("file 0400 root root"),
            ),
        ] {
            let host = other_system(system);
            let argument = Some(argument).filter(|argument| !argument.is_empty());
            let case = format!("{system:?} {} {argument:?}", fact.name());
            assert_eq!(host.read(fact, argument), want, "{case}");
            if want.is_err() {
                assert!(host.ran.borrow().is_empty(), "{case}: {:?}", host.ran);
                assert!(host.read.borrow().is_empty(), "{case}: {:?}", host.read);
            }
        }
    }

    /// The reason keeps what `nft` gave. An exit 1 with no text is what `nft` 1.0.2 gives when the
    /// rules change during its listing.
    #[test]
    fn a_failed_ruleset_names_its_error() {
        let long = "é".repeat(150);
        for (stderr, want) in [
            (&b""[..], "exit 1"),
            (b"\n \t\r\n", "exit 1"),
            (
                b"\nnetlink: Error: cache initialization failed: Operation not permitted\nmore\n",
                "exit 1: netlink: Error: cache initialization failed: Operation not permitted",
            ),
            (b"a\tb\x1b[31mc\x7f\r\n", "exit 1: a b [31mc"),
            (b"bad \xff byte", "exit 1: bad \u{FFFD} byte"),
            (
                format!("x{long}").as_bytes(),
                &format!("exit 1: x{}", "é".repeat(99)),
            ),
        ] {
            let fake = Fake::new().answers(RULESET, vec![Answer::failed(1, stderr); 10]);
            // With an error text of `nft`, the reason makes no guess.
            let reason = if want == "exit 1" {
                gave_up(want)
            } else {
                Cannot(format!("nft list ruleset failed: {want} (10 tries)"))
            };
            assert_eq!(ruleset(&fake), Err(reason), "{stderr:?}");
        }
        assert_eq!(
            ruleset(&Fake::new().signal(RULESET)),
            Err(gave_up("ended by a signal"))
        );
    }

    /// The reason after the last try.
    fn gave_up(why: &str) -> Cannot {
        Cannot(format!(
            "nft list ruleset failed: {why} (10 tries, the rules may have changed during each of them)"
        ))
    }

    /// A listing of `nft` 1.1.3 beside a replacement of the table: the table twice, and its chain
    /// without rules.
    const TWICE: &str = "table inet seawall-p1 {\n}\ntable inet seawall-p1 {\n\tchain input {\n\t\ttype filter hook input priority filter - 10; policy accept;\n\t}\n}\n";

    #[test]
    fn a_failed_listing_of_the_rules_is_tried_again() {
        let good = "table inet seawall-p1 {\n}";
        // The output of a failed try is never used.
        let part = Answer::exit(1, "table inet part {\n");
        for failures in [
            vec![Answer::failed(1, b"")],
            vec![part.clone()],
            vec![Answer::signal()],
            vec![Answer::exit(0, TWICE)],
            vec![
                Answer::exit(0, TWICE),
                Answer::signal(),
                part,
                Answer::failed(1, b"x"),
                Answer::failed(1, b""),
                Answer::failed(1, b""),
                Answer::failed(1, b""),
                Answer::failed(1, b""),
                Answer::failed(1, b""),
            ],
        ] {
            let tries = failures.len() + 1;
            let mut answers = failures;
            answers.push(Answer::exit(0, good));
            let fake = Fake::new().answers(RULESET, answers);
            assert_eq!(ruleset(&fake).as_deref(), Ok(good));
            assert_eq!(*fake.ran.borrow(), vec![RULESET; tries]);
            assert_eq!(
                *fake.pauses.borrow(),
                vec![Duration::from_millis(200); tries - 1]
            );
        }
    }

    #[test]
    fn a_listing_that_keeps_failing_ends_after_ten_tries() {
        for (answer, why) in [
            (Answer::failed(1, b""), "exit 1"),
            (Answer::signal(), "ended by a signal"),
            (Answer::exit(0, TWICE), "a table is listed twice"),
        ] {
            // An eleventh try would succeed.
            let mut answers = vec![answer; 10];
            answers.push(Answer::exit(0, ""));
            let fake = Fake::new().answers(RULESET, answers);
            assert_eq!(ruleset(&fake), Err(gave_up(why)));
            assert_eq!(fake.ran.borrow().len(), 10);
            assert_eq!(*fake.pauses.borrow(), [Duration::from_millis(200); 9]);
        }
    }

    /// With a listing of 4 seconds, one new try fits into the time, and none for the next fact.
    #[test]
    fn slow_listings_end_the_new_tries() {
        let mut fake = Fake::new().program(RULESET, 1, "");
        fake.run_time = Duration::from_secs(4);
        assert_eq!(
            ruleset(&fake),
            Err(Cannot::new(
                "nft list ruleset failed: exit 1 (2 tries, the rules may have changed during each of them)"
            ))
        );
        assert_eq!(fake.clock.get(), Duration::from_millis(8200));
        assert_eq!(
            ruleset(&fake),
            Err(Cannot::new(
                "nft list ruleset failed: exit 1 (1 try, the rules may have changed during it)"
            ))
        );
        assert_eq!(fake.clock.get(), Duration::from_millis(12_200));
        // A first listing that leaves no room for a second one.
        let mut fake = Fake::new().answers(RULESET, vec![Answer::failed(1, b"no")]);
        fake.run_time = Duration::from_secs(5);
        assert_eq!(
            ruleset(&fake),
            Err(Cannot::new("nft list ruleset failed: exit 1: no (1 try)"))
        );
        assert_eq!(fake.ran.borrow().len(), 1);
    }

    #[test]
    fn the_new_tries_that_succeed_use_up_the_time_too() {
        let pair = [Answer::failed(1, b""), Answer::exit(0, "")];
        let mut fake = Fake::new().answers(RULESET, [pair.clone(), pair.clone(), pair].concat());
        fake.run_time = Duration::from_secs(2);
        assert_eq!(ruleset(&fake).as_deref(), Ok(""));
        assert_eq!(ruleset(&fake).as_deref(), Ok(""));
        assert_eq!(fake.retry_time.get(), Duration::from_millis(600));
        assert!(ruleset(&fake).is_err());
        // One try is always made.
        assert_eq!(ruleset(&fake).as_deref(), Ok(""));
    }

    #[test]
    fn a_listing_without_nft_is_not_tried_again() {
        let fake = Fake::new();
        assert_eq!(
            ruleset(&fake),
            Err(Cannot::new("nft list ruleset failed: entity not found"))
        );
        assert_eq!(fake.ran.borrow().len(), 1);
        assert!(fake.pauses.borrow().is_empty());
    }

    /// A value counts only when the JSON of the same rules says that the text is clear. When they do
    /// not agree, both are read again, and the value is the unsure one when the rules did not change.
    #[test]
    fn a_value_needs_a_clear_text() {
        let fake = || Fake::new().rules("inet", "filter", &["tcp dport 22 accept"]);
        let Some(Exit::Code(_, json)) = fake().programs.remove(RULESET_JSON) else {
            panic!("no JSON");
        };
        let json = String::from_utf8(json).unwrap();
        let good = Answer::exit(0, &json);
        // The rules of a moment before, and the JSON that nft 1.0.9 cuts off, with exit 0.
        let other = Answer::exit(0, "{\"nftables\": []}");
        let cut = Answer::exit(0, &json[..json.len() / 2]);
        let (sure, unsure) = ("nftables drop no no", "mixed accept no no");
        let failed = Answer::exit(1, &json);
        let twice = [RULESET, RULESET_JSON].repeat(2);
        // A table that another program replaces has a new handle, and nft 1.1.3 can list it twice.
        let table =
            |n| format!("{{\"table\": {{\"family\": \"ip\", \"name\": \"x\", \"handle\": {n}}}}}");
        let at = |n| Answer::exit(0, &format!("{{\"nftables\": [{}]}}", table(n)));
        let torn = format!("{{\"nftables\": [{}, {}]}}", table(1), table(2));
        for (answers, want, runs, pauses) in [
            (vec![good.clone()], sure, twice[..2].to_vec(), 0),
            (vec![other.clone(), good.clone()], sure, twice.clone(), 1),
            (
                vec![cut.clone(), cut, good.clone()],
                unsure,
                twice.clone(),
                1,
            ),
            (vec![other.clone(), other, good.clone()], unsure, twice, 1),
            // A listing that fails is tried again, as one of the text is.
            (
                vec![failed.clone(), Answer::exit(0, &torn), good.clone()],
                sure,
                [vec![RULESET], vec![RULESET_JSON; 3]].concat(),
                2,
            ),
            (
                vec![at(1), at(2), at(3), good],
                sure,
                [RULESET, RULESET_JSON].repeat(4),
                3,
            ),
            (
                vec![at(1), at(2), at(2)],
                unsure,
                [RULESET, RULESET_JSON].repeat(3),
                2,
            ),
        ] {
            let fake = fake().answers(RULESET_JSON, answers);
            assert_eq!(fake.read(Fact::FirewallInput, None).unwrap(), want);
            assert_eq!(*fake.ran.borrow(), runs);
            assert_eq!(fake.pauses.borrow().len(), pauses);
        }
        // Without a JSON, or with rules that never stand still, there is no answer.
        for (answers, why) in [
            (
                vec![failed; 10],
                "nft -j list ruleset failed: exit 1 (10 tries, the rules may have changed during each of them)",
            ),
            (
                (1..=10).map(at).collect(),
                "nft list ruleset failed: the rules changed during each of 10 tries",
            ),
        ] {
            let fake = fake().answers(RULESET_JSON, answers);
            assert_eq!(fake.read(Fact::FirewallInput, None).unwrap_err(), why);
        }
        // The second listing of the text is as good as the first, so its failure is the result.
        let first = fake().programs.remove(RULESET);
        let Some(Exit::Code(_, text)) = first else {
            panic!("no ruleset");
        };
        let text = Answer::exit(0, &String::from_utf8(text).unwrap());
        let fake_text = Fake::new()
            .answers(RULESET, vec![text])
            .program(RULESET, 1, "")
            .program(RULESET_JSON, 0, "{\"nftables\": []}");
        assert_eq!(
            fake_text.read(Fact::FirewallInput, None).unwrap_err(),
            gave_up("exit 1").0
        );
        // An `nft` that does not start for the JSON.
        let mut fake = fake();
        fake.programs.remove(RULESET_JSON);
        assert_eq!(
            fake.read(Fact::FirewallInput, None).unwrap_err(),
            "nft -j list ruleset failed: entity not found"
        );
    }

    #[test]
    fn a_table_listed_twice() {
        assert!(lists_a_table_twice(TWICE));
        assert!(lists_a_table_twice(
            "table ip a {\n}\ntable ip b {\n}\ntable ip a { # progname x\n}"
        ));
        for once in [
            "",
            "table ip filter {\n}\ntable ip6 filter {\n}\ntable inet filter {\n}",
            "table ip a {\n}\ntable ip ab {\n}",
            // Only a line that opens a table counts.
            "table ip a {\n\tcomment \"x\"\n\ttable ip a {\n}",
        ] {
            assert!(!lists_a_table_twice(once), "{once:?}");
        }
        for name in fixture_names("nft", "") {
            let listing = fixture("nft", &name);
            assert!(!lists_a_table_twice(&listing), "{name}");
        }
    }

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
        let ids = |count: usize| (0..count).map(|i| format!("p{i:063}")).collect();
        long.pending.insert("ssh".to_string(), Ok(ids(2000)));
        assert_eq!(
            long.read(Fact::Pending, None).unwrap_err(),
            "the value has an unexpected form"
        );
        let mut fits = Fake::new().program(LIST_UNITS, 0, "");
        fits.pending.insert("ssh".to_string(), Ok(ids(100)));
        assert!(fits.read(Fact::Pending, None).is_ok());
    }

    /// The names of the three kinds together have the one limit of the value, alone and in a batch.
    #[test]
    fn the_names_of_every_kind_fill_one_value() {
        // 65 bytes for each id with its newline, and a limit of 65,536 bytes.
        for (count, status) in [(1008, EntryStatus::Ok), (1009, EntryStatus::Cannot)] {
            let mut fake = Fake::new().program(LIST_UNITS, 0, "");
            for (i, kind) in ["ssh", "account", "firewall"].into_iter().enumerate() {
                let ids = (i..count).step_by(3).map(|n| format!("p{n:063}")).collect();
                fake.pending.insert(kind.to_string(), Ok(ids));
            }
            let entries = [entry(Fact::Pending, None), entry(Fact::Pending, None)];
            let out = run_batch(&fake, &entries, clock(usize::MAX, Duration::ZERO));
            let parsed = batch::parse_output(out.as_bytes()).unwrap();
            assert_eq!(parsed.len(), 2);
            for read in parsed {
                assert_eq!(read.status, status, "{count}");
                if status == EntryStatus::Ok {
                    assert_eq!(read.bytes.len(), 65 * count - 1);
                    assert_eq!(read.bytes.split(|c| *c == b'\n').count(), count);
                }
            }
        }
    }

    /// The files of the RPM database on a real disk. The fixture has data in its log.
    #[test]
    fn real_files() {
        use std::os::unix::fs::{MetadataExt, symlink};

        // The write modes set this mask for the whole process, so every test has it.
        crate::fsops::private_umask();
        let base = std::env::temp_dir().join(format!("seawall-rpmdb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir(&base).unwrap();
        let base = base.canonicalize().unwrap();
        let fixtures =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../protocol/tests/fixtures/rpmdb");
        let [main, log] = [Part::Main, Part::Log].map(|part| base.join(part.name()));
        std::fs::copy(fixtures.join("made.sqlite"), &main).unwrap();
        // The length of the third block, which only the log has as 4200.
        let third = || rpm_packages_in(&base, |block| Ok(block.len())).map(|lens| lens[2]);

        assert_eq!(third(), Ok(4056), "a missing log");
        std::fs::copy(fixtures.join("made.sqlite-wal"), &log).unwrap();
        assert_eq!(third(), Ok(4200), "both files");
        for (path, name) in [(&log, "the log"), (&main, "the main file")] {
            let moved = base.join("moved");
            std::fs::rename(path, &moved).unwrap();
            symlink(&moved, path).unwrap();
            assert!(third().is_err(), "{name} is a link");
            std::fs::remove_file(path).unwrap();
            std::fs::rename(&moved, path).unwrap();
        }

        let file = std::fs::File::options().write(true).open(&main).unwrap();
        for nanoseconds in [1, 2] {
            let time = std::time::UNIX_EPOCH + Duration::new(1_000_000_000, nanoseconds);
            file.set_modified(time).unwrap();
            let stamp = fsops::stamp(&fsops::open_no_follow(&main).unwrap()).unwrap();
            let meta = file.metadata().unwrap();
            let want = Stamp {
                device: meta.dev(),
                inode: meta.ino(),
                size: meta.size(),
                modified: (1_000_000_000, nanoseconds.into()),
                changed: (meta.ctime(), meta.ctime_nsec()),
            };
            assert_eq!(stamp, want);
        }

        std::fs::remove_file(&main).unwrap();
        assert!(third().is_err(), "a missing main file");
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// The fault: a fix writes its file, and only then finds that `sshd -T` may not run. An `Include` is not the
    /// only line with a place.
    #[test]
    fn a_fix_looks_at_every_file_before_it_writes() {
        let main = std::env::temp_dir().join(format!("seawall-before-{}", std::process::id()));
        let text = "HostKey /x/key\n";
        std::fs::write(&main, text).unwrap();
        let host = Fake::new()
            .folder("/", &["x"])
            .file(sshd_sight::SSHD_CONFIG, text);
        let root = "1 0 0:1 / / ro - ext4 /dev/vda rw\n";
        let idle = format!("{root}2 1 0:2 / /x rw - autofs x rw\n");
        for hidden in [Some(&SSH_HIDDEN[..]), None] {
            let look = |mounts: &str| {
                let mounts = Mounts::parse(mounts).unwrap();
                before_a_fix(&host, &mounts, hidden, main.to_str().unwrap())
            };
            assert_eq!(look(root), Ok(()));
            let why = look(&idle).unwrap_err();
            assert!(why.starts_with("sshd reads \"/x/key\", which is "), "{why}");
        }
        std::fs::remove_file(&main).unwrap();
    }

    /// The fault: an operation looks at a path behind an automount that is not mounted, so it starts the mount
    /// and waits, or gives the metadata of the automounter, or no match.
    #[test]
    fn the_real_host_looks_at_nothing_behind_an_automount() {
        type Look = fn(&RealHost, &Path) -> Result<(), FsError>;
        let base = std::env::temp_dir().canonicalize().unwrap();
        let base = base.join(format!("seawall-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("auto/sub")).unwrap();
        std::fs::write(base.join("auto/file"), "x").unwrap();
        std::os::unix::fs::symlink("auto", base.join("link")).unwrap();
        let mounts = format!(
            "1 0 0:1 / / ro - ext4 /dev/vda rw\n2 1 0:2 / {}/auto rw - autofs systemd-1 rw\n",
            base.display()
        );
        let follow: [(&str, Look); 9] = [
            ("read_config", |h, p| h.read_config(p).map(drop)),
            ("read_config_max", |h, p| h.read_config_max(p, 9).map(drop)),
            ("kind", |h, p| h.kind(p).map(drop)),
            ("is_executable", |h, p| h.is_executable(p).map(drop)),
            ("list_config", |h, p| h.list_config(p).map(drop)),
            ("read_no_follow", |h, p| h.read_no_follow(p, &mut |_| ())),
            ("stat", |h, p| h.stat(p).map(drop)),
            ("list_names", |h, p| h.list_names(p).map(drop)),
            ("lock_is_free", |h, p| h.lock_is_free(p).map(drop)),
        ];
        let entry: [(&str, Look); 4] = [
            ("exists_or_link", |h, p| h.exists_or_link(p).map(drop)),
            ("lstat", |h, p| h.lstat(p).map(drop)),
            ("read_link", |h, p| h.read_link(p).map(drop)),
            ("has_entry", |h, p| h.has_entry(p).map(drop)),
        ];
        let glob: [(&str, Look); 2] = [
            ("glob", |h, p| h.glob(p.to_str().unwrap()).map(drop)),
            ("glob_existing", |h, p| {
                h.glob_existing(p.to_str().unwrap(), Loops::Skip).map(drop)
            }),
        ];
        let both = [
            "auto",
            "auto/",
            "auto/file",
            "auto/none",
            "auto/sub/..",
            "link/file",
        ];
        let refused = |looks: &[(&str, Look)], paths: &[&str]| {
            for (name, look) in looks {
                for path in paths {
                    let (host, path) = (RealHost::with_mounts(&mounts), base.join(path));
                    let result = look(&host, &path);
                    assert!(
                        matches!(result, Err(FsError::NotMounted)),
                        "{name} {path:?}"
                    );
                    let why = format!("{path:?} is behind an automount that is not mounted");
                    assert_eq!(host.trouble(), Some(why), "{name}");
                    // The next fact starts with no reason.
                    assert!(host.begin(Fact::Shells, &[]).is_none());
                    assert_eq!(host.trouble(), None);
                }
            }
        };
        refused(&follow, &both);
        refused(&follow, &["link"]);
        refused(&entry, &both);
        refused(&entry, &["link/"]);
        refused(
            &glob,
            &["auto/*", "auto/file", "*/file", "li?k/*", "a*/sub/*"],
        );
        let host = RealHost::with_mounts(&mounts);
        assert_eq!(host.resolve(&base.join("link/file")), None);
        assert!(host.trouble().is_some());
        // The link itself is in the folder above, and so are the names there.
        let host = RealHost::with_mounts(&mounts);
        assert!(host.lstat(&base.join("link")).unwrap().is_some());
        assert_eq!(
            host.read_link(&base.join("link")).unwrap(),
            Some("auto".into())
        );
        let names = format!("{}/*", base.display());
        assert_eq!(host.glob_existing(&names, Loops::Skip).unwrap().len(), 2);
        assert_eq!(host.trouble(), None);
        // sshd does not run when it would skip its own files.
        let etc = "1 0 0:1 / / ro - ext4 /dev/vda rw\n2 1 0:2 / /etc rw - autofs x rw\n";
        let host = RealHost::with_mounts(etc);
        assert!(host.run(Program::Sshd, &["-T"]).is_err());
        let why =
            "sshd reads \"/etc/ssh/sshd_config\", which is behind an automount that is not mounted";
        assert_eq!(host.trouble().as_deref(), Some(why));
        // A list of the mounts that cannot be read is an error of the read, and never a value.
        let host = RealHost::with_mounts("odd");
        assert!(host.has_entry(&base.join("none")).is_err());
        assert!(host.glob(&names).is_err());
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// The real folder reads: a link in the place of the tables folder is not followed.
    #[test]
    fn the_real_host_refuses_a_linked_folder() {
        let host = RealHost::new();
        // The write modes set this mask for the whole process, so every test has it.
        crate::fsops::private_umask();
        let base = std::env::temp_dir().join(format!("seawall-tables-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("real")).unwrap();
        let base = base.canonicalize().unwrap();
        std::fs::write(base.join("real/seawall-p1.nft"), "").unwrap();
        std::os::unix::fs::symlink(base.join("real"), base.join("link")).unwrap();
        assert_eq!(
            host.list_names(&base.join("real")).unwrap(),
            ["seawall-p1.nft"]
        );
        for refused in ["link", "real/seawall-p1.nft"] {
            let Err(FsError::Io(e)) = host.list_names(&base.join(refused)) else {
                panic!("{refused} was listed");
            };
            assert_ne!(e.kind(), io::ErrorKind::NotFound, "{refused}");
        }
        let Err(FsError::Io(e)) = host.list_names(&base.join("absent")) else {
            panic!("an absent folder was listed");
        };
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// A host with `os_release` that reads and `pending` that cannot.
    fn batch_host() -> Fake {
        let mut fake = Fake::new().file(
            OS_RELEASE,
            &fixture("os_release", "debian-clean.os-release"),
        );
        fake.pending.insert(
            "ssh".to_string(),
            Err(|| io::ErrorKind::NotADirectory.into()),
        );
        fake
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
            "seawall-helper: cannot read pending: /var/lib/seawall-pending/ssh is not a directory";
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

    /// Each listing takes 4 seconds and fails. Only the first fact tries again, so the batch ends far
    /// before the 120 seconds of the gateway, and the fact after the firewall is read.
    #[test]
    fn failed_listings_leave_time_for_the_rest_of_a_batch() {
        let ss = "tcp LISTEN 0 128 0.0.0.0:8080 0.0.0.0:*\n";
        let mut fake = batch_host()
            .program(RULESET, 1, "")
            .program("ss -Hlntu --cgroup", 0, ss)
            .program("ss -Hltn", 0, "LISTEN 0 128 0.0.0.0:8080 0.0.0.0:*\n");
        fake.tables = Ok(vec!["seawall-p1.nft".to_string()]);
        fake.run_time = Duration::from_secs(4);
        let entries = [
            entry(Fact::FirewallInput, None),
            entry(Fact::SeawallTables, None),
            entry(Fact::ListeningPorts, None),
            entry(Fact::Listening, Some("8080")),
            entry(Fact::OsRelease, None),
        ];
        let out = run_batch(&fake, &entries, clock(usize::MAX, Duration::ZERO));
        let parsed = batch::parse_output(out.as_bytes()).unwrap();
        for (i, tries) in ["(2 tries, ", "(1 try, ", "(1 try, ", "(1 try, "]
            .into_iter()
            .enumerate()
        {
            assert_eq!(parsed[i].status, EntryStatus::Cannot, "{out}");
            assert!(
                String::from_utf8_lossy(parsed[i].bytes).contains(tries),
                "{out}"
            );
        }
        assert_eq!(parsed[4].bytes, b"debian 13");
        assert_eq!(fake.clock.get(), Duration::from_millis(24_200));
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
        // A later ruleset can have a hyphen in its name, which an id of the other tables cannot.
        for (line, reason) in [
            ("audit_ruleset later-2", "the audit ruleset is not valid"),
            (
                "audit_ruleset_persisted later-2",
                "the audit ruleset is not valid",
            ),
            ("mount later_2", "the mount id is not valid"),
            ("mount_persisted later_2", "the mount id is not valid"),
        ] {
            let entries = crate::parse_batch(format!("{line}\nos_release\n").as_bytes()).unwrap();
            let out = run_batch(&batch_host(), &entries, clock(usize::MAX, Duration::ZERO));
            let parsed = batch::parse_output(out.as_bytes()).unwrap();
            let got: Vec<(EntryStatus, &[u8])> =
                parsed.iter().map(|e| (e.status, e.bytes)).collect();
            let refused = format!("seawall-helper: {reason}");
            let want: [(EntryStatus, &[u8]); 2] = [
                (EntryStatus::Refused, refused.as_bytes()),
                (EntryStatus::Ok, b"debian 13"),
            ];
            assert_eq!(got, want, "{line}");
        }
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
        let multi = fake.names("ssh", &["p1", "p2"]);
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

    /// A writer that keeps what was flushed apart from what was only written.
    #[derive(Default)]
    struct Buffered {
        waiting: Vec<u8>,
        sent: Rc<RefCell<Vec<u8>>>,
    }

    impl Write for Buffered {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.waiting.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            self.sent.borrow_mut().append(&mut self.waiting);
            Ok(())
        }
    }

    /// The fault: a finished entry waits in a buffer, and it is lost when systemd ends the helper in a
    /// later entry.
    #[test]
    fn each_entry_leaves_the_helper_before_the_next_one_starts() {
        let entries = [
            entry(Fact::OsRelease, None),
            BatchEntry::Unknown,
            entry(Fact::OsRelease, None),
        ];
        let mut out = Buffered::default();
        let sent = Rc::clone(&out.sent);
        let mut at_start = Vec::new();
        batch_on(&batch_host(), &entries, &mut out, || {
            let sent = sent.borrow();
            at_start.push(batch::parse_output(&sent).unwrap().len());
            Instant::now()
        })
        .unwrap();
        // The first reading of the clock starts the batch.
        assert_eq!(at_start, [0, 0, 1, 2]);
        assert_eq!(batch::parse_output(&sent.borrow()).unwrap().len(), 3);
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
