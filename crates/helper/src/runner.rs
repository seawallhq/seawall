//! Carries out the recipes of `protocol::recipe` on the machine: the only file of the write side
//! that starts a program, reads a fact or changes a file of a fix. [`crate::saved`] changes the
//! folders of the saved states and of their names, and [`crate::write`] makes the two lock files.
//!
//! [`perform`] does one [`Action`], [`perform_all`] a list of them and [`undo`] the second list of
//! a recipe. The program calls are those of the closed list [`Call`], and the paths come from a
//! [`Place`] or a [`Folder`], resolved to the folders of the [`Target`]. `protocol::recipe` judges
//! what a read gave. `tests/runner_only.rs` fails for another file that starts a program or changes
//! a file.
//!
//! [`RealTarget`] is the machine of the binary. The unit tests of [`crate::write`] use a fake one,
//! with a temporary folder, a fake program runner and a fixed clock. Every file change goes through
//! [`crate::fsops`], and every program through [`crate::run`].

use std::cell::Cell;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use protocol::EXIT_CANNOT;
use protocol::facts::Fact;
use protocol::parse::approvers::ApproversError;
use protocol::parse::passwd_shadow::Letter;
use protocol::recipe::{
    self, ACCOUNT_DIR, Account, Action, Call, Check, DROP_IN_DIR, Expiry, Folder, Guard, Keep,
    Place, Ruleset, TABLES_DIR, TABLES_FAILED, Table, TableText, Undo, UndoTimer,
};
use protocol::release::Family;
use protocol::tables::Program;

use crate::family;
use crate::fsops;
use crate::inspect::{self, Host, PENDING_DIR, RealHost, STATE_DIR};
use crate::kind::Kind;
use crate::run::{self, Output, RunError};
use crate::sandbox;
use crate::saved::Saved;
use crate::signature::{RealSigEnv, SigEnv};
use crate::tries;
use crate::way_in::{self, Guarded};
use crate::write::{FirstLock, LOAD_LOCK_WAIT, LOCK_WAIT, RULESET_LOCK_WAIT};

/// The longest time of a run of `sshd` in an undo by the timer or in a run by hand, which no service ends. A
/// lookup on the way to an `Include` can wait for a server on the network, and a host name in the
/// configuration for a DNS server.
const SSHD_WAIT: Duration = Duration::from_secs(120);
/// The same in a fix service, whose `RuntimeMaxSec=` is 300 seconds. An `apply` that fails must put the
/// earlier file back and reload the SSH server in that time. Its longest waits, in seconds:
///
/// | Wait | Each | Runs | Sum |
/// | --- | --- | --- | --- |
/// | The first lock ([`LOCK_WAIT`]) | 60 | 1 | 60 |
/// | The request ([`way_in::REQUEST_WAIT`]) | 10 | 1 | 10 |
/// | The guard ([`way_in::GUARD_WAIT`]): the state of the timer, its start, and two reloads | 30 | 4 | 120 |
/// | The look at the `Include` lines before the change ([`LOOK_WAIT`]) | 15 | 1 | 15 |
/// | `sshd -t`, the read of the setting with `sshd -T`, and `sshd -t` on the earlier file | 25 | 3 | 75 |
/// | Together | | | 280 |
///
/// After that, only the stop of the timer is left. When the service ends there, the timer undoes the plan
/// once more, which changes nothing.
const SSHD_WAIT_IN_A_FIX: Duration = Duration::from_secs(25);
/// The longest time of the look at the `Include` lines, which runs in a process of its own ([`LOOK`]).
const LOOK_WAIT: Duration = Duration::from_secs(15);

/// What the write modes need from the machine, the checks of a signed plan included.
pub trait Target: SigEnv {
    /// The family of the system, `None` when it is not known: [`Host::family`].
    fn family(&self) -> Option<Family>;
    /// Runs a program and captures its standard output: [`run::run`].
    fn capture(&self, program: Program, args: &[&str]) -> Result<Output, RunError>;
    /// Runs a program and keeps its standard error too: [`run::run_with_stderr`].
    fn run_with_stderr(
        &self,
        program: Program,
        args: &[&str],
    ) -> Result<(Output, Vec<u8>), RunError>;
    /// Runs a program with its standard output to `/dev/null`: [`run::status`].
    fn status(&self, program: Program, args: &[&str]) -> Result<Option<i32>, RunError>;
    /// Runs a program with `input` on its standard input: [`run::run_with_input`].
    fn status_with_input(
        &self,
        program: Program,
        args: &[&str],
        input: &[u8],
    ) -> Result<Option<i32>, RunError>;
    /// The folder of the lock and of the folders of the kinds, [`STATE_DIR`].
    fn state_dir(&self) -> PathBuf;
    /// The folder of the names of the waiting plans, [`PENDING_DIR`].
    fn pending_dir(&self) -> PathBuf;
    /// The folder of the sshd drop-ins, [`DROP_IN_DIR`].
    fn drop_in_dir(&self) -> PathBuf;
    /// The folder of the account files that the shadow tools change, [`ACCOUNT_DIR`].
    fn account_dir(&self) -> PathBuf;
    /// The folder of the table files, [`TABLES_DIR`].
    fn tables_dir(&self) -> PathBuf;
    /// The owner and group of the files and folders that a fix of the kind writes: its files on the
    /// target, its saved states and the names of its waiting plans. For the firewall fix this is the
    /// account of its service, else root.
    fn owner(&self, kind: Kind) -> (u32, u32);
    /// The value of an `inspect` fact, or an empty value when it cannot be read: the shell's
    /// `read_fact`, which drops the reason.
    fn read_fact(&self, fact: Fact, argument: Option<&str>) -> String;
    /// The text of `/proc/self/cgroup`, or `None` when it cannot be read.
    fn self_cgroup(&self) -> Option<String>;
    /// Sends a call of systemd to the guard of the service that this process runs in, and gives its
    /// result. `None` for a process that asks systemd itself. In a service with a guard, a call that the
    /// guard does not know is an error, and no program starts.
    fn ask_guard(&self, call: &Call) -> Option<Result<Output, String>>;
    /// The text of `/proc/1/mountinfo`, or `None` when it cannot be read.
    fn mounts(&self) -> Option<String>;
    /// Whether this process sees every file that the configuration of the SSH server names. The service of the
    /// SSH fix has places that it cannot see, and nobody sees a place behind an automount that is not mounted.
    fn ssh_config_in_sight(&self) -> Result<(), String>;
    /// The longest wait for the locks of a mode, the timer's own reverse left out, [`LOCK_WAIT`].
    fn lock_wait(&self) -> Duration;
    /// The locks, when this process asked for them before the write mode ([`FirstLock`]).
    fn first_lock(&self) -> Option<&FirstLock>;
    /// The longest wait of `load-tables` for its lock, [`LOAD_LOCK_WAIT`].
    fn load_lock_wait(&self) -> Duration;
    /// The longest wait of `load-ruleset` for its lock, [`RULESET_LOCK_WAIT`].
    fn ruleset_lock_wait(&self) -> Duration;
    /// Waits before a new round of `load-tables`, or before a new try of a listing or of a delete.
    fn pause(&self, time: Duration);
    /// The clock that the time of the rounds of `load-tables` and of the new tries is measured with.
    fn instant(&self) -> Instant;
    /// The time that is left for the new tries of this call: those of the listings, of
    /// [`Target::read_fact`] and of [`Action::Repeat`]. It starts at [`tries::RETRY_TIME`].
    fn retry_time(&self) -> &Cell<Duration>;
}

/// The machine the helper runs on, for one call of the helper.
pub struct RealTarget {
    /// The machine of the facts. The reads and the listings share its time for new tries.
    host: RealHost,
    /// The kind of the fix when this process runs in a fix service with limits or in the service of its
    /// undo, which cannot reach systemd.
    limited: Option<Kind>,
    /// The locks, when this process had to take them before it read a request.
    first_lock: Option<FirstLock>,
}

impl RealTarget {
    /// The machine for a process that can do everything that root can, or for one in a service that has
    /// the guard of this kind.
    pub fn new(limited: Option<Kind>) -> Self {
        Self {
            host: host_with(limited, SSHD_WAIT),
            limited,
            first_lock: None,
        }
    }

    /// The same machine, for a fix service, which systemd ends after a time.
    pub fn in_a_fix(limited: Option<Kind>) -> Self {
        let mut target = Self::new(limited);
        target.host.sshd_wait = Some(SSHD_WAIT_IN_A_FIX);
        target
    }

    /// The longest time of the read of a fact, or `None` for a read with no limit. The read of the setting
    /// runs `sshd -T` and then reads the files of the configuration itself. Both together have the time of
    /// one run of `sshd`.
    fn time_for(&self, fact: Fact) -> Option<Duration> {
        match fact {
            Fact::SshPasswordLogin => self.host.sshd_wait,
            _ => None,
        }
    }

    /// The same machine, for a process that asked for its locks already.
    pub fn with_first_lock(mut self, lock: FirstLock) -> Self {
        self.first_lock = Some(lock);
        self
    }
}

impl SigEnv for RealTarget {
    fn host_key_files(&self) -> Vec<Vec<u8>> {
        RealSigEnv.host_key_files()
    }

    fn approvers_file(&self) -> Result<Vec<u8>, ApproversError> {
        RealSigEnv.approvers_file()
    }

    fn now(&self) -> u64 {
        RealSigEnv.now()
    }
}

impl Target for RealTarget {
    fn family(&self) -> Option<Family> {
        self.host.family()
    }

    fn capture(&self, program: Program, args: &[&str]) -> Result<Output, RunError> {
        self.host.run(program, args)
    }

    fn run_with_stderr(
        &self,
        program: Program,
        args: &[&str],
    ) -> Result<(Output, Vec<u8>), RunError> {
        run::run_with_stderr(program, args, self.family())
    }

    fn status(&self, program: Program, args: &[&str]) -> Result<Option<i32>, RunError> {
        match program {
            Program::Sshd => self.host.run(program, args).map(|output| output.code),
            _ => run::status(program, args, self.family()),
        }
    }

    fn status_with_input(
        &self,
        program: Program,
        args: &[&str],
        input: &[u8],
    ) -> Result<Option<i32>, RunError> {
        run::run_with_input(program, args, input, self.family())
    }

    fn state_dir(&self) -> PathBuf {
        PathBuf::from(STATE_DIR)
    }

    fn pending_dir(&self) -> PathBuf {
        PathBuf::from(PENDING_DIR)
    }

    fn drop_in_dir(&self) -> PathBuf {
        PathBuf::from(DROP_IN_DIR)
    }

    fn account_dir(&self) -> PathBuf {
        PathBuf::from(ACCOUNT_DIR)
    }

    fn tables_dir(&self) -> PathBuf {
        PathBuf::from(TABLES_DIR)
    }

    fn owner(&self, kind: Kind) -> (u32, u32) {
        match kind {
            Kind::Ssh | Kind::Account => (0, 0),
            Kind::Firewall => sandbox::firewall_owner(),
        }
    }

    fn read_fact(&self, fact: Fact, argument: Option<&str>) -> String {
        let value = match self.time_for(fact) {
            None => inspect::run_on(&self.host, fact, argument.as_slice()).ok(),
            Some(limit) => {
                let mut words = vec!["inspect", fact.name()];
                words.extend(argument);
                let read = run::run_this_or_leave(&words, limit).ok();
                read.filter(Output::success).map(|value| value.text())
            }
        };
        value.unwrap_or_default()
    }

    fn self_cgroup(&self) -> Option<String> {
        fsops::read_self_cgroup().ok()
    }

    fn mounts(&self) -> Option<String> {
        fsops::read_target_mounts().ok()
    }

    fn ssh_config_in_sight(&self) -> Result<(), String> {
        look_words(self.limited).map_or(Ok(()), |words| {
            judge_look(run::run_this_or_leave(words, LOOK_WAIT))
        })
    }

    fn ask_guard(&self, call: &Call) -> Option<Result<Output, String>> {
        self.limited.map(|kind| {
            let sockets = Path::new(way_in::SOCKET_DIR);
            let (code, stdout) = way_in::ask_guard(sockets, kind, call, way_in::GUARD_WAIT)?;
            Ok(Output::new(Some(code), stdout))
        })
    }

    fn lock_wait(&self) -> Duration {
        LOCK_WAIT
    }

    fn first_lock(&self) -> Option<&FirstLock> {
        self.first_lock.as_ref()
    }

    fn load_lock_wait(&self) -> Duration {
        LOAD_LOCK_WAIT
    }

    fn ruleset_lock_wait(&self) -> Duration {
        RULESET_LOCK_WAIT
    }

    fn pause(&self, time: Duration) {
        thread::sleep(time);
    }

    fn instant(&self) -> Instant {
        Instant::now()
    }

    fn retry_time(&self) -> &Cell<Duration> {
        self.host.retry_time()
    }
}

/// The machine of the facts, with the longest time of a run of `sshd`.
fn host_with(limited: Option<Kind>, sshd_wait: Duration) -> RealHost {
    let mut host = if limited.is_some() {
        RealHost::limited()
    } else {
        RealHost::new()
    };
    host.sshd_wait = Some(sshd_wait);
    host
}

/// The mode of the helper with which an SSH fix looks at the files that the configuration of the SSH server
/// names. Only the helper itself uses it.
pub const LOOK: &str = "look";
/// The word after [`LOOK`] when the fix runs in no service.
pub const BY_HAND: &str = "by-hand";

/// The words of the look of an SSH fix, in the service of a kind or by hand. The services of the other kinds have
/// no such fix.
fn look_words(limited: Option<Kind>) -> Option<&'static [&'static str]> {
    match limited {
        Some(Kind::Ssh) => Some(&[LOOK]),
        None => Some(&[LOOK, BY_HAND]),
        Some(Kind::Account | Kind::Firewall) => None,
    }
}

/// Does the work of [`LOOK`], in the process that [`Target::ssh_config_in_sight`] starts.
pub fn look(service: bool) -> Result<(), String> {
    inspect::ssh_config_in_sight(service)
}

/// The result of a run of [`LOOK`], which exits 0, or prints its reason and exits 1.
fn judge_look(run: Result<Output, RunError>) -> Result<(), String> {
    let why = match run {
        Ok(output) if output.success() => return Ok(()),
        Ok(output) if output.code == Some(EXIT_CANNOT) && !output.stdout.is_empty() => {
            return Err(output.text());
        }
        Ok(_) => "the look failed".to_string(),
        Err(RunError(e)) if e.kind() == std::io::ErrorKind::TimedOut => {
            format!("no answer in {} seconds", LOOK_WAIT.as_secs())
        }
        Err(e) => format!("the look did not start: {e}"),
    };
    Err(format!(
        "the configuration of sshd cannot be followed: {why}"
    ))
}

/// Does what a service asked its guard for ([`way_in::guard_call`]), as root with every right. The guard
/// tells the family from the same file as that service, so both take the same name of a unit.
pub fn run_for_guard(asked: &Guarded) -> Result<Output, RunError> {
    let family = family::of_the_limited_service();
    let call = asked.call(family);
    let words = call.words();
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    run::run(call.program(), &words, family)
}

/// The result of a call of systemd that goes through a guard, or `None` for a call that this process
/// makes itself.
fn through_guard(target: &dyn Target, call: &Call) -> Option<Option<Output>> {
    matches!(call.program(), Program::Systemctl | Program::SystemdRun)
        .then(|| target.ask_guard(call))
        .flatten()
        .map(Result::ok)
}

/// The standard output of a call that exited 0, else `None`: the shell's `x=$(...) || ...`.
fn output(target: &dyn Target, call: &Call) -> Option<String> {
    if let Some(answer) = through_guard(target, call) {
        return answer.filter(Output::success).map(|out| out.text());
    }
    let words = call.words();
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    match target.capture(call.program(), &words) {
        Ok(out) if out.success() => Some(out.text()),
        _ => None,
    }
}

/// The exit code of a call, with its input when it has one. `None` when the program did not start,
/// a signal ended it, or its input was not written whole.
fn exit_code(target: &dyn Target, call: &Call) -> Option<i32> {
    if let Some(answer) = through_guard(target, call) {
        return answer?.code;
    }
    let words = call.words();
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    match call.input() {
        Some(input) => target.status_with_input(call.program(), &words, input),
        None => target.status(call.program(), &words),
    }
    .ok()
    .flatten()
}

/// Whether a call started and exited 0.
fn works(target: &dyn Target, call: &Call) -> bool {
    exit_code(target, call) == Some(0)
}

/// One try of a listing of `nft`. A `Break` ends the tries, with the standard output or an error line.
/// A `Continue` is a listing that failed or whose output is `wrong`, with its error line. The line is
/// empty when `nft` gave none. With `text_ends`, an error text of `nft` ends the tries.
fn list_once(
    target: &dyn Target,
    call: &Call,
    wrong: fn(&str) -> bool,
    text_ends: bool,
) -> ControlFlow<Result<String, String>, String> {
    let words = call.words();
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    match target.run_with_stderr(call.program(), &words) {
        Ok((out, _)) if out.success() => {
            let text = out.text();
            if wrong(&text) {
                ControlFlow::Continue(String::new())
            } else {
                ControlFlow::Break(Ok(text))
            }
        }
        Ok((out, stderr)) => {
            let why = tries::error_line(&stderr);
            if text_ends && tries::gave_a_reason(out.code, &stderr) {
                ControlFlow::Break(Err(why))
            } else {
                ControlFlow::Continue(why)
            }
        }
        Err(_) => ControlFlow::Break(Err(String::new())),
    }
}

/// A listing of `nft` with its new tries ([`tries`]): the output, or the error line of the last try.
fn listing(
    target: &dyn Target,
    call: &Call,
    wrong: fn(&str) -> bool,
    text_ends: bool,
) -> Result<String, String> {
    tries::until_answer(
        target.retry_time(),
        || target.instant(),
        |time| target.pause(time),
        || list_once(target, call, wrong, text_ends),
    )
    .unwrap_or_else(|(why, _)| Err(why))
}

/// The reason of a failed `nft list tables`, with its error line.
fn tables_failed(why: &str) -> String {
    if why.is_empty() {
        TABLES_FAILED.to_string()
    } else {
        format!("{TABLES_FAILED}: {why}")
    }
}

/// The names of the loaded tables, or the reason why `nft` does not say. The command names no table,
/// so an error text answers nothing, and the listing is tried again after one.
fn list_tables(target: &dyn Target) -> Result<String, String> {
    listing(target, &Call::ListTables, tries::lists_a_table_twice, false)
        .map_err(|why| tables_failed(&why))
}

/// Whether `nft` finds the table. An error text ends the tries, because a table that is not there
/// gives one. [`load_table`] does not use this, because `load-tables` has rounds of its own.
fn finds_table(target: &dyn Target, table: &Table) -> bool {
    listing(target, &Call::FindTable(table.clone()), |_| false, true).is_ok()
}

/// The path of a folder of a recipe on this machine.
fn folder_path(target: &dyn Target, folder: Folder) -> PathBuf {
    match folder {
        Folder::DropIns => target.drop_in_dir(),
        Folder::Accounts => target.account_dir(),
        Folder::Tables => target.tables_dir(),
    }
}

/// The owner and group of a folder of a recipe and of the files in it.
fn owner_of(target: &dyn Target, folder: Folder) -> (u32, u32) {
    target.owner(match folder {
        Folder::DropIns => Kind::Ssh,
        Folder::Accounts => Kind::Account,
        Folder::Tables => Kind::Firewall,
    })
}

/// The path of a file of a recipe on this machine.
pub fn path_of(target: &dyn Target, place: &Place) -> PathBuf {
    folder_path(target, place.folder()).join(place.name())
}

/// Does each action in order and stops at the first one that fails, with its reason.
pub fn perform_all(target: &dyn Target, saved: &Saved, actions: &[Action]) -> Result<(), String> {
    actions
        .iter()
        .try_for_each(|action| perform(target, saved, action))
}

/// Does one action. `saved` is the saved state of the plan, for [`Action::Keep`] and
/// [`Action::PutBack`].
pub fn perform(target: &dyn Target, saved: &Saved, action: &Action) -> Result<(), String> {
    match action {
        Action::Keep(what) => keep(target, saved, what),
        Action::Write(place, text) => write(target, place, text),
        Action::Remove(place) => remove(target, place),
        Action::PutBack(place) => put_back(target, saved, place)?.map_or(Ok(()), Err),
        Action::Run(call, reason) => {
            if works(target, call) {
                Ok(())
            } else {
                Err((*reason).to_string())
            }
        }
        Action::Repeat(call, what) => tries::until_answer(
            target.retry_time(),
            || target.instant(),
            |time| target.pause(time),
            || {
                let _ = exit_code(target, call);
                match check(target, what) {
                    Ok(()) => ControlFlow::Break(()),
                    Err(why) => ControlFlow::Continue(why),
                }
            },
        )
        .map_err(|(why, _)| why),
        Action::Check(what) => check(target, what),
        Action::MakeFolder(folder) => {
            // This syncs the folder and its parent in every run. An earlier run can have failed or
            // been killed before its own sync, also after the rename of a file in it.
            let dir = folder_path(target, *folder);
            fsops::ensure_owned_dir(&dir, owner_of(target, *folder), 0o755)
                .map_err(|e| format!("{} {e}", dir.display()))
        }
        Action::SyncFolder(folder) => {
            let dir = folder_path(target, *folder);
            fsops::sync_dir(&dir).map_err(|_| format!("cannot sync {}", dir.display()))
        }
        Action::StartTimer(timer, delay) => {
            if works(target, &Call::StartTimer(timer.clone(), *delay)) {
                return Ok(());
            }
            // systemd-run can fail after it created the units, which would block a retry. The answer of
            // a guard can also be lost after the start.
            stop(target, timer, Guard::Timer);
            stop(target, timer, Guard::Service);
            Err("systemd-run failed, so the step did not run".to_string())
        }
        Action::Stop(timer, guard) => {
            if stop(target, timer, *guard) {
                return Ok(());
            }
            let unit = match guard {
                Guard::Timer => "timer",
                Guard::Service => "service",
            };
            Err(format!(
                "cannot stop the reverse {unit} of {}",
                timer.plan()
            ))
        }
        Action::Fail(reason) => Err((*reason).to_string()),
    }
}

/// Does the second list of a recipe, and gives the reason of what is not restored. A sync that
/// fails never stops it: the rest comes first, then the reason names the sync, and a later reverse
/// does it again.
pub fn undo(target: &dyn Target, saved: &Saved, undo: &Undo) -> Result<(), String> {
    if undo.goes_on {
        let (mut files, mut table) = (Vec::new(), None);
        for action in &undo.actions {
            match (perform(target, saved, action), action) {
                (Ok(()), _) => {}
                (Err(why), Action::Remove(_)) => files.push(why),
                (Err(why), _) => table = Some(why),
            }
        }
        return recipe::table_undo_reason(&files, table.as_deref()).map_or(Ok(()), Err);
    }
    let mut not_synced = None;
    for action in &undo.actions {
        match action {
            Action::PutBack(place) => not_synced = put_back(target, saved, place)?,
            action => perform(target, saved, action)?,
        }
    }
    not_synced.map_or(Ok(()), Err)
}

/// Stops a unit of the undo timer: the shell's `stop_unit`. A unit that is not loaded counts as
/// stopped.
fn stop(target: &dyn Target, timer: &UndoTimer, guard: Guard) -> bool {
    works(target, &Call::StopUnit(timer.clone(), guard))
        || output(target, &Call::ReadLoadState(timer.clone(), guard))
            .is_some_and(|state| state == "not-found")
}

/// Whether the undo timer is loaded, or `None` when systemd does not say.
pub fn timer_loaded(target: &dyn Target, timer: &UndoTimer) -> Option<bool> {
    output(target, &Call::ReadLoadState(timer.clone(), Guard::Timer)).map(|state| state == "loaded")
}

/// The main process of the undo service, as systemd prints it. An empty text when it does not say, and
/// in a service with a guard, which has no verb for it.
pub fn main_pid(target: &dyn Target, timer: &UndoTimer) -> String {
    output(target, &Call::ReadMainPid(timer.clone())).unwrap_or_default()
}

/// Whether the table is loaded, or the reason why `nft` does not say.
pub fn table_loaded(target: &dyn Target, table: &Table) -> Result<bool, String> {
    list_tables(target).map(|tables| recipe::lists_table(&tables, table))
}

/// Loads the text of a table file. A table that is loaded stays in place ([`Ruleset::in_place`]).
/// When `nft` refuses that form, for example over a chain with another priority, it gets the text as
/// written. The table must also be there after the load.
pub fn load_table(target: &dyn Target, table: &Table, text: &TableText) -> bool {
    (load_rules(target, Ruleset::in_place(text)) || load_rules(target, Ruleset::as_written(text)))
        && works(target, &Call::FindTable(table.clone()))
}

/// Loads rules as one transaction, and gives whether `nft` took them.
pub fn load_rules(target: &dyn Target, rules: Ruleset) -> bool {
    works(target, &Call::LoadRules(rules))
}

/// Whether `nft` would take the rules. Nothing is loaded.
pub fn test_rules(target: &dyn Target, rules: Ruleset) -> bool {
    works(target, &Call::TestRules(rules))
}

/// The status letter of the account, or `None` when `passwd -S` fails or prints another form.
fn letter(target: &dyn Target, account: &Account) -> Option<Letter> {
    let out = output(target, &Call::ReadPasswordStatus(account.clone()))?;
    recipe::letter_of(&out, account)
}

/// The expiry date of the account, or `None` when `getent` fails or prints another form.
fn expiry(target: &dyn Target, account: &Account) -> Option<Expiry> {
    let out = output(target, &Call::ReadExpiry(account.clone()))?;
    recipe::expiry_of(&out, account)
}

/// Checks the target. A check of two values reads the second one only when the first one fits.
fn check(target: &dyn Target, check: &Check) -> Result<(), String> {
    match check {
        Check::DropInFolder => {
            let dir = folder_path(target, Folder::DropIns);
            if fsops::is_dir_no_follow(&dir) {
                Ok(())
            } else {
                Err(format!("{} is not a directory", dir.display()))
            }
        }
        Check::PasswordLoginOff => {
            recipe::judge_password_login(&target.read_fact(Fact::SshPasswordLogin, None))
        }
        Check::AccountExists(account) => {
            let code = exit_code(target, &Call::FindAccount(account.clone()));
            recipe::judge_account(code, account)
        }
        Check::AccountLocked(account) => {
            let what = "usermod -L -e 1";
            recipe::judge_letter(letter(target, account), Letter::L, what)?;
            recipe::judge_expiry(expiry(target, account).as_ref(), &Expiry::day_one(), what)
        }
        Check::AccountAsSaved(account, saved, date) => {
            let what = "the restore";
            recipe::judge_letter(letter(target, account), *saved, what)?;
            match date {
                Some(date) => recipe::judge_expiry(expiry(target, account).as_ref(), date, what),
                None => Ok(()),
            }
        }
        Check::PortRestricted(port) => {
            let value = target.read_fact(Fact::Listening, Some(&port.to_string()));
            recipe::judge_port(&value, *port)
        }
        Check::TableAbsent(table) => recipe::judge_table_absent(&list_tables(target)?, table),
        Check::TableLoaded(table) => recipe::judge_table_loaded(finds_table(target, table), table),
        Check::TableRemoved(table) => {
            // One listing with no new tries of its own, because [`Action::Repeat`] does the check again.
            let wrong = tries::lists_a_table_twice;
            match list_once(target, &Call::ListTables, wrong, false) {
                ControlFlow::Break(Ok(tables)) => recipe::judge_table_removed(&tables, table),
                ControlFlow::Break(Err(why)) | ControlFlow::Continue(why) => {
                    Err(recipe::removal_unknown(&tables_failed(&why), table))
                }
            }
        }
        Check::TableLasts => {
            recipe::judge_boot_unit(output(target, &Call::ReadBootUnit).as_deref())?;
            recipe::judge_drop_ins(output(target, &Call::ReadDropIns).as_deref())?;
            recipe::judge_mounts(target.mounts().as_deref())
        }
        Check::TableFolder => {
            let dir = folder_path(target, Folder::Tables);
            fsops::check_owned_dir(&dir, owner_of(target, Folder::Tables).0)
                .map_err(|e| format!("{} {e}", dir.display()))
        }
        Check::NoFile(place) => {
            let path = path_of(target, place);
            if fsops::exists_or_link(&path) {
                Err(format!("{} already exists", path.display()))
            } else {
                Ok(())
            }
        }
    }
}

/// Reads what the undo needs and gives it to the saved state, one line in each file.
fn keep(target: &dyn Target, saved: &Saved, what: &Keep) -> Result<(), String> {
    match what {
        Keep::DropIn => {
            let path = path_of(target, &Place::SshDropIn);
            if !fsops::exists_or_link(&path) {
                return Ok(());
            }
            if fsops::is_link(&path) || !fsops::is_file(&path) {
                return Err(format!("{} is not a regular file", path.display()));
            }
            // The undo of the timer cannot give a file to another account, so it could not put this one
            // back.
            let (uid, gid) = owner_of(target, Folder::DropIns);
            let meta = fsops::lstat_meta(&path).ok().flatten();
            if meta.is_none_or(|meta| (meta.uid, meta.gid) != (uid, gid)) {
                return Err(format!(
                    "{} does not belong to root:root, so the undo could not put it back",
                    path.display()
                ));
            }
            saved
                .copy_drop_in(&path)
                .map_err(|_| format!("cp of {} failed", path.display()))
        }
        Keep::Account(account) => {
            let letter =
                letter(target, account).ok_or("passwd -S failed or printed an unexpected form")?;
            let expiry = expiry(target, account).ok_or("cannot read the expiry date")?;
            saved.add("status", format!("{}\n", recipe::letter_word(letter)))?;
            // An empty line for never.
            saved.add("expire", format!("{}\n", expiry.as_str()))
        }
        Keep::Table(table) => saved.add("table", format!("{table}\n")),
    }
}

/// Writes a file, on the disk when it returns. After a failed write, a new drop-in is gone. A table
/// file that already holds the text stays as it is. A failure never removes a table file or a mark:
/// the caller does, when the plan is not confirmed.
fn write(target: &dyn Target, place: &Place, text: &str) -> Result<(), String> {
    let dir = folder_path(target, place.folder());
    let path = path_of(target, place);
    let owner = owner_of(target, place.folder());
    let (name, bytes) = (place.name(), text.as_bytes());
    let written = match place {
        Place::SshDropIn => fsops::write_replace(&dir, &name, bytes, owner, place.mode()),
        Place::TableFile(_)
            if fsops::read_owned_file(&path, owner.0, bytes.len()).is_ok_and(|b| b == bytes) =>
        {
            Ok(())
        }
        Place::TableFile(_) | Place::TableMark(_) => {
            fsops::write_replace_keep(&dir, &name, bytes, owner, place.mode())
        }
    };
    written.map_err(|_| format!("cannot write {}", path.display()))
}

/// Removes a file and syncs its folder, and before that a temporary file that a killed run left.
/// Only the first can fail the removal, because nothing reads the temporary name. The reason of a
/// folder that does not open as a real folder names the folder, because a person must put it back.
fn remove(target: &dyn Target, place: &Place) -> Result<(), String> {
    let path = path_of(target, place);
    let _ = fsops::remove_file(&path.with_file_name(fsops::temporary_name(&place.name())));
    fsops::remove_synced(&path).map_err(|e| match e {
        fsops::OwnedDirError::Missing | fsops::OwnedDirError::NotDirectory => format!(
            "{} can be left, because {} {e}",
            path.display(),
            folder_path(target, place.folder()).display()
        ),
        _ => format!("cannot remove {} or sync its folder", path.display()),
    })
}

/// Puts the kept copy of a file back, or removes the file of the step when none was kept.
/// `Ok(Some)` is the reason of a failed sync: the file is as before, but a power loss can bring the
/// step back.
fn put_back(target: &dyn Target, saved: &Saved, place: &Place) -> Result<Option<String>, String> {
    let dir = folder_path(target, place.folder());
    let path = path_of(target, place);
    let synced = if let Some(copy) = saved.drop_in_copy() {
        fsops::restore_copy(&copy, &dir, &place.name())
            .map_err(|_| format!("cannot put back {}", path.display()))?
    } else {
        if fsops::remove_file(&path).is_err() || fsops::exists(&path) {
            return Err(format!("cannot remove {}", path.display()));
        }
        fsops::sync_dir(&dir).is_ok()
    };
    Ok((!synced).then(|| {
        format!(
            "cannot sync {}, so a power loss can undo the restore",
            path.display()
        )
    }))
}

#[cfg(test)]
mod tests {
    use protocol::recipe::{Prior, Recipe};
    use protocol::steps::StepType;

    use super::*;

    /// The longest wait of one action of an SSH fix.
    fn wait_of(action: &Action) -> Duration {
        match action {
            Action::Run(call, _) if call.program() == Program::Sshd => SSHD_WAIT_IN_A_FIX,
            Action::Run(..) | Action::StartTimer(..) => way_in::GUARD_WAIT,
            Action::Check(Check::PasswordLoginOff) => SSHD_WAIT_IN_A_FIX,
            Action::Write(..) | Action::PutBack(_) => Duration::ZERO,
            other => panic!("the wait of {other:?} is not known"),
        }
    }

    /// The fault: systemd ends a failed `apply` before it has put the earlier file back.
    #[test]
    fn the_waits_of_an_ssh_fix_fit_into_the_time_of_its_service() {
        let unit = include_str!("../../../helper/seawall-fix-ssh@.service");
        let limit = unit
            .lines()
            .find_map(|line| line.strip_prefix("RuntimeMaxSec="));
        let limit = Duration::from_secs(limit.unwrap().parse().unwrap());
        let recipe =
            Recipe::new(StepType::SshDisablePasswordLogin, &[], "p1", Family::Debian).unwrap();
        // The look at the Include lines, the state of the timer and its start come first. Then every action
        // of the step runs, and those of its undo.
        let first = LOCK_WAIT + way_in::REQUEST_WAIT + LOOK_WAIT + way_in::GUARD_WAIT * 2;
        let undo = recipe.undo(&Prior::default()).actions;
        let step: Duration = recipe.change.iter().chain(&undo).map(wait_of).sum();
        assert_eq!(first + step, Duration::from_secs(280));
        assert!(first + step + Duration::from_secs(15) <= limit);
    }

    /// The fault: `sshd -T` waits with no limit, because it goes through the host of the facts.
    #[test]
    fn each_target_limits_sshd() {
        for limited in [None, Some(Kind::Ssh)] {
            let wait = |target: RealTarget| target.host.sshd_wait;
            assert_eq!(wait(RealTarget::new(limited)), Some(SSHD_WAIT));
            assert_eq!(
                wait(RealTarget::in_a_fix(limited)),
                Some(SSHD_WAIT_IN_A_FIX)
            );
        }
        let target = RealTarget::in_a_fix(None);
        let time = target.time_for(Fact::SshPasswordLogin);
        assert_eq!(time, Some(SSHD_WAIT_IN_A_FIX));
        assert_eq!(target.time_for(Fact::Listening), None);
    }

    /// The fault: a call starts `sshd` beside its limit. With no time left, `sshd` does not start, and the
    /// result says so. A start beside the limit gives the end of `sshd`, or that there is none.
    #[test]
    fn no_call_starts_sshd_beside_its_limit() {
        let mut target = RealTarget::new(None);
        target.host.sshd_wait = Some(Duration::ZERO);
        let late = |why: RunError| why.0.kind() == std::io::ErrorKind::TimedOut;
        let status = target.status(Program::Sshd, &["-t"]);
        assert!(late(status.unwrap_err()));
        assert!(late(target.capture(Program::Sshd, &["-T"]).unwrap_err()));
        assert!(late(target.host.run(Program::Sshd, &["-T"]).unwrap_err()));
        let other = target.capture(Program::Getent, &["passwd", "root"]);
        assert!(other.unwrap().success());
    }

    /// The fault: a fix by hand looks at nothing before it writes, or looks for the folders of the unit.
    #[test]
    fn an_ssh_fix_looks_in_its_service_and_by_hand() {
        assert_eq!(look_words(Some(Kind::Ssh)), Some(&["look"][..]));
        assert_eq!(look_words(None), Some(&["look", "by-hand"][..]));
        assert_eq!(look_words(Some(Kind::Firewall)), None);
    }

    /// The fault: `apply` goes on after a look that gave no result.
    #[test]
    fn only_a_look_that_ends_well_lets_apply_go_on() {
        let ended = |code, text: &str| judge_look(Ok(Output::new(code, text.into())));
        let failed = |kind: std::io::ErrorKind| judge_look(Err(RunError(kind.into())));
        let cannot = |why: &str| {
            let start = "the configuration of sshd cannot be followed: ";
            Err(format!("{start}{why}"))
        };
        assert_eq!(ended(Some(0), ""), Ok(()));
        assert_eq!(ended(Some(1), "why\n"), Err("why".to_string()));
        for (code, text) in [(Some(1), ""), (Some(64), "why"), (None, "why")] {
            assert_eq!(ended(code, text), cannot("the look failed"));
        }
        let late = failed(std::io::ErrorKind::TimedOut);
        assert_eq!(late, cannot("no answer in 15 seconds"));
        assert!(failed(std::io::ErrorKind::NotFound).is_err());
    }
}
