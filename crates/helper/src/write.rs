//! `apply`, `confirm` and `reverse` of the helper's 3 step types, `undo` for the timers of the SSH fix
//! and the firewall fix, `load-tables` and `load-ruleset`. The first three work as `apply`, `confirm`,
//! `reverse` and the functions that they call in `helper/seawall-helper` do them: the same order
//! of checks and effects, the same saved state, lock, reverse timer, `reverse-failed` marker,
//! reasons and exit codes.
//!
//! The state of each [`Kind`] of fix is separate: `<state folder>/<kind>/` holds the saved states and
//! the used nonces of one kind, and no run of a step touches the folder of another kind. Only the
//! lock is common. The folder [`Target::pending_dir`] holds an empty file for each saved state, with
//! the plan id as its name, in a folder for each kind. The fact `pending` reads these names, so it
//! needs no look at the saved states. The name comes before the saved state and goes after it, so a
//! run that is cut off can leave a name with no saved state, and never the other way round.
//!
//! The folder of the names of a kind also comes before the folder of its state. So one of the two
//! alone is a fault, such as a file system that is not mounted, and no run hides it: `pending`
//! fails when the names are gone ([`crate::inspect`]), `reverse` keeps a name whose state folder is
//! gone ([`Saved::clear_stale_name`]), and `apply` makes neither folder again
//! ([`Folders::kind_folder`], [`Folders::names_are_there`]).
//!
//! Nothing here reads or moves the state of a helper from before this layout, and such a helper does
//! not read this one. Every plan is reversed before a helper of the other layout is installed.
//!
//! The table of `firewall_restrict_port` also has a file in `TABLES_DIR`, which the boot unit
//! `BOOT_UNIT` and the drop-in of `nftables.service` load through `load-tables`. A second drop-in
//! loads it together with the operator's own rules through `load-ruleset`. A mark beside the file
//! ([`STOPPING`], [`CONFIRMED`]) says that the plan is confirmed, and only then the table loads.
//! With a guard delay, `confirm` writes the file and the mark, because the guard timer does not
//! survive a restart: a restart before `confirm` then removes the table. Without a guard delay,
//! `apply` writes both. The mark always comes last and goes first. `reverse` removes both before
//! the table, and the table also when they cannot be removed. Nothing in the state folder decides
//! what loads, because `/var` can be mounted late or not at all.
//!
//! The two locks, always in this order:
//!
//! 1. [`lock_path`] in the state folder, one for every kind, which `apply`, `confirm` and `reverse`
//!    of every step type hold for their whole run. It keeps these modes apart from each other.
//! 2. [`tables_lock_path`] in the parent of the table folder. The same three modes take it second,
//!    for `firewall_restrict_port` only, before their first look at a table file. `load-tables` and
//!    `load-ruleset` take only this one. It keeps a load apart from the three modes.
//!
//! The services of the SSH fix and the firewall fix, and those of their undo, take their locks before
//! anything else ([`FirstLock`]), because their filter refuses every later one.
//!
//! No run takes the first lock while it holds the second, so no two runs wait for each other.
//! `apply cancel` needs neither lock. Both files are opened for reading, which also works on a
//! read-only file system, so the three modes ask for that themselves ([`writable`]).
//!
//! `undo` is a `reverse` that knows from its name that the timer started it ([`undo`]), so what this
//! file says of `reverse` also holds for it.
//!
//! `apply` first checks the signed plan block of its standard input, when one comes
//! ([`crate::signature`]), and compares the checksum of its own recipe with the one in the block. The
//! recipe is that of the system's family, and a system whose family is not known is refused there.
//! Then it claims the block's nonce as its first change under the first lock. A run by hand as root
//! waits for the second lock after that. The service of the firewall fix has both locks before it reads
//! the block, so there the nonce is unused during both waits. Only two checks under that lock come before the claim and leave the block unused:
//! the folder of the kind is not read-only ([`writable`]), and no folder of the names is lost
//! ([`Folders::names_are_there`]). A check that fails later leaves a used block. `apply cancel`
//! makes the same checks of the block, except the comparison of the recipe, and claims the nonce,
//! and does nothing else.
//!
//! What a step changes, and how it is taken back, is a [`Recipe`] of `protocol`. This file holds
//! the order that every step type shares: the locks, the signed plan, the marks and the exit codes.
//! It starts no program, and the two lock files are the only files that it makes. [`crate::runner`]
//! carries out the actions of the recipe on the [`Target`], and [`crate::saved`] keeps the saved
//! state and its name.

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use protocol::recipe::{
    Action, CONFIRMED, Guard, Place, PlanId, Recipe, Ruleset, STOPPING, Table, TableText, UndoTimer,
};
use protocol::release::Family;
use protocol::steps::StepType;
use protocol::{EXIT_CANNOT, EXIT_CHANGED, EXIT_IN_USE, EXIT_REFUSED};

use crate::fsops;
use crate::inspect::LOCK_FILE;
use crate::kind::Kind;
use crate::runner;
use crate::saved::{BLOCK, Folders, Saved};
use crate::signature::{self, Call, ClaimError, Reason, SIGNED_DIR};
use crate::tries::RESTORE_TIME;
use crate::{Refusal, check_step};

pub use crate::runner::{RealTarget, Target};

/// The most bytes that [`load_tables`] reads of a table file. A file of this helper has under
/// 2 KiB: one port and at most 16 addresses.
const MAX_TABLE_FILE: usize = 64 * 1024;
/// The most table files that a load looks at. Each one takes at least two calls of `nft`, the boot unit
/// comes before the network, and the account of the firewall fix can make any number of files.
const MAX_TABLES: usize = 256;
/// The most tables that [`name_tables`] names. The rest is a number.
const MAX_NAMED: usize = 20;
/// The most rounds of one `load-tables` ([`load_tables`]). Another program can change the rules
/// during a load, and the next round then loads the table.
const LOAD_TRIES: usize = 5;
/// The pause before each new round.
const LOAD_PAUSE: Duration = Duration::from_millis(200);
/// How long after the start of the first round a new round can still start the load of a table. The
/// rounds hold the lock that `load-ruleset` waits for, and every restricted port opens for a moment
/// when that wait ends. So this is well below [`RULESET_LOCK_WAIT`].
const LOAD_TIME: Duration = Duration::from_secs(5);
/// The longest wait of `apply`, `confirm` and a `reverse` that the timer did not start, for both of
/// their locks together. The executor ends its call 30 seconds later.
pub const LOCK_WAIT: Duration = Duration::from_secs(60);
/// The pause of the service of the firewall fix before it asks for both locks again ([`FirstLock`]).
const LOCK_PAUSE: Duration = Duration::from_millis(100);
/// The longest wait of `load-tables` for its lock. A port can be open until the load, and a run that
/// gives up leaves the boot unit failed, so it outlasts a slow run of another mode. It has an end,
/// because `nftables.service` waits for the load. `TimeoutStartSec=` of the boot unit, and the limit
/// of the drop-in for a start or a reload, are longer. At a stop, the drop-in ends the run earlier.
pub const LOAD_LOCK_WAIT: Duration = Duration::from_secs(300);
/// The longest wait of `load-ruleset` for its lock. It is short, because the operator's own rules are
/// missing while a start of `nftables.service` waits. When it ends, the drop-in runs the stock command.
pub const RULESET_LOCK_WAIT: Duration = Duration::from_secs(10);

/// A write mode that failed: exit [`EXIT_CANNOT`] (the target is as before),
/// [`EXIT_CHANGED`] (the target can be changed, the saved state stays) or, for `apply` only,
/// [`EXIT_IN_USE`] (another run holds the plan id or its nonce), with the reason of the one stderr
/// line, without its prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// The exit code, 1, 2 or 3.
    pub code: i32,
    /// The reason.
    pub reason: String,
}

/// The shell's `quit <code> <reason>`.
pub(crate) fn quit<T>(code: i32, reason: impl Into<String>) -> Result<T, Failure> {
    Err(Failure {
        code,
        reason: reason.into(),
    })
}

/// A signed plan refused: exit 64 and the reason after `refused: `.
fn refused<T>(reason: Reason) -> Result<T, Failure> {
    quit(EXIT_REFUSED, format!("refused: {}", reason.name()))
}

/// The plan id [`SIGNED_DIR`] names the folder of the nonce files, so no write mode takes it.
fn reserved_plan_id<T>() -> Result<T, Failure> {
    quit(EXIT_CANNOT, format!("plan {SIGNED_DIR} is a reserved name"))
}

/// The shell's `enter_write_mode`. Standard output and the standard error of the programs go to
/// `/dev/null` through [`crate::run`], so only the mask is left.
fn enter_write_mode() {
    fsops::private_umask();
}

/// The lock file in the state folder, which each write mode takes first.
fn lock_path(target: &dyn Target) -> PathBuf {
    target.state_dir().join(LOCK_FILE)
}

/// The lock file of the table files, beside their folder. It is a file of root that only the group of the
/// firewall fix can also read, and not the folder itself, because every user can open and so lock a
/// folder with mode 0755.
fn tables_lock_path(target: &dyn Target) -> PathBuf {
    target.tables_dir().with_file_name(".lock")
}

/// How long a write mode waits for its locks.
#[derive(Clone, Copy)]
enum LockWait {
    /// The timer's own reverse: no limit, because nothing retries it.
    Timer,
    /// `apply`, `confirm` and every other `reverse`: [`Target::lock_wait`] from this moment on, for
    /// both locks together.
    Mode(Instant),
    /// The service of the SSH fix or of the firewall fix, which has read no request yet: the same time, and
    /// it goes behind every other run. A client that connects and sends nothing holds the locks for the time
    /// of a request, so without this such clients could keep an undo out again and again.
    NothingRead(Instant),
}

/// Takes an exclusive lock on `fd`, the open file `path`. A run whose wait ends exits
/// [`EXIT_CANNOT`], and so does one whose lock fails for another reason, such as on NFS.
fn wait_for_lock(
    target: &dyn Target,
    fd: &OwnedFd,
    path: &Path,
    wait: LockWait,
) -> Result<(), Failure> {
    let locked = match wait {
        LockWait::Timer => fsops::lock(fd).map(|()| true),
        LockWait::Mode(start) => {
            fsops::lock_within(fd, target.lock_wait().saturating_sub(start.elapsed()))
        }
        LockWait::NothingRead(start) => {
            fsops::lock_behind_signs(fd, target.lock_wait().saturating_sub(start.elapsed()))
        }
    };
    match locked {
        Ok(true) => Ok(()),
        Ok(false) => Err(still_held(path)),
        Err(_) => Err(lock_fails(path)),
    }
}

/// The failure of a wait for the lock file `path` that ended.
fn still_held(path: &Path) -> Failure {
    let shown = path.display();
    Failure {
        code: EXIT_CANNOT,
        reason: format!(
            "another run of the helper held {shown} until the 60 seconds of the wait ended"
        ),
    }
}

/// The failure of a lock file `path` that takes no lock.
fn lock_fails(path: &Path) -> Failure {
    Failure {
        code: EXIT_CANNOT,
        reason: format!("cannot take the lock {}", path.display()),
    }
}

/// Fails with `code` when the folder `dir`, which the run must change, is on a read-only file system
/// or cannot be opened with no link on its path.
/// The folder is asked and not the lock file, because the two can be on different mounts.
fn writable(dir: &Path, code: i32) -> Result<(), Failure> {
    if fsops::is_read_only(dir) {
        return quit(
            code,
            format!(
                "{} is on a read-only file system or cannot be opened",
                dir.display()
            ),
        );
    }
    Ok(())
}

/// Takes the first lock ([`lock_path`]), so that a reverse started by the timer and a confirm or a
/// manual reverse never run at the same time: the shell's `take_lock`. The caller keeps the
/// descriptor, and with it the lock, until it returns to `main`, which exits.
///
/// `None` when this process holds the lock already. One that asked for it in vain does not ask again.
fn take_lock(target: &dyn Target, wait: LockWait) -> Result<Option<OwnedFd>, Failure> {
    match target.first_lock() {
        None => new_lock(target, wait).map(Some),
        Some(asked) => asked.first.as_ref().map(|_| None).map_err(Failure::clone),
    }
}

/// The locks of a process that takes them before it reads a request, or why it did not get them. The SSH
/// fix, the firewall fix and their undo do so, because their filter then refuses every lock
/// ([`crate::filter`]).
///
/// The process keeps the locks until it ends, also when it refuses the request.
pub struct FirstLock {
    /// The first lock. For the service of the firewall fix it is also the failure of a wait for the lock of
    /// the tables: that service holds both locks or none.
    first: Result<OwnedFd, Failure>,
    /// The lock of the tables, for the firewall fix that has the first lock.
    tables: Option<Result<OwnedFd, NoTablesLock>>,
}

/// Why a process that has the first lock has no lock of the tables.
enum NoTablesLock {
    /// The file cannot be opened. Each mode has its own exit code for that.
    NotOpened,
    /// The lock failed, such as on NFS.
    Failed(Failure),
}

impl FirstLock {
    /// Asks for the first lock of `target`, and then for the lock of the tables when `kind` is the one of
    /// the firewall fix. With `timer`, no wait has a limit, because nothing starts an undo again.
    ///
    /// Without `timer`, both waits together have the time of [`LockWait::NothingRead`]. A loader can hold the
    /// lock of the tables for minutes, and an undo of another fix must not wait for that behind a client
    /// that sent nothing. So the service gives the first lock back after each try in vain.
    pub fn take(target: &dyn Target, kind: Kind, timer: bool) -> Self {
        let start = Instant::now();
        let wait = if timer {
            LockWait::Timer
        } else {
            LockWait::NothingRead(start)
        };
        loop {
            let first = match new_lock(target, wait) {
                Ok(fd) if kind == Kind::Firewall => fd,
                first => {
                    return Self {
                        first,
                        tables: None,
                    };
                }
            };
            let path = tables_lock_path(target);
            let tables = match fsops::open_lock(&path) {
                Err(_) => Err(NoTablesLock::NotOpened),
                Ok(fd) => {
                    let locked = if timer {
                        fsops::lock(&fd).map(|()| true)
                    } else {
                        // One try. A loader that waits has a sign there, and goes before this service.
                        fsops::lock_behind_signs(&fd, Duration::ZERO)
                    };
                    match locked {
                        Ok(true) => Ok(fd),
                        Ok(false) => {
                            drop(first);
                            if start.elapsed() < target.lock_wait() {
                                std::thread::sleep(LOCK_PAUSE);
                                continue;
                            }
                            return Self {
                                first: Err(still_held(&path)),
                                tables: None,
                            };
                        }
                        Err(_) => Err(NoTablesLock::Failed(lock_fails(&path))),
                    }
                }
            };
            return Self {
                first: Ok(first),
                tables: Some(tables),
            };
        }
    }
}

/// Opens the file of the first lock and waits for the lock. Every run that has its whole request puts a sign on
/// the file for the time of the wait, so the services of the SSH fix and the firewall fix go behind it. No
/// other place of the helper opens and closes this file during the wait, which would take the sign away.
fn new_lock(target: &dyn Target, wait: LockWait) -> Result<OwnedFd, Failure> {
    let path = lock_path(target);
    let Ok(fd) = fsops::open_lock(&path) else {
        return quit(EXIT_CANNOT, format!("cannot open {}", path.display()));
    };
    let sign = !matches!(wait, LockWait::NothingRead(_));
    if sign {
        fsops::put_sign(&fd);
    }
    let held = wait_for_lock(target, &fd, &path, wait);
    if sign {
        fsops::take_sign_away(&fd);
    }
    held?;
    Ok(fd)
}

/// Takes the second lock ([`tables_lock_path`]) of a write mode that holds the first one. It makes
/// the file when it is missing. A file that cannot be opened, or a table folder that is read-only,
/// exits `cannot_code`. The service of the firewall fix can write that folder and not its parent, so the
/// parent is asked only when the folder is not there.
///
/// `None` when this process holds the lock already. One that asked for it in vain does not ask again.
fn take_tables_lock(
    target: &dyn Target,
    wait: LockWait,
    cannot_code: i32,
) -> Result<Option<OwnedFd>, Failure> {
    let path = tables_lock_path(target);
    let cannot_open = || quit(cannot_code, format!("cannot open {}", path.display()));
    let early = target.first_lock().and_then(|asked| asked.tables.as_ref());
    let opened = match early {
        Some(Err(NoTablesLock::NotOpened)) => return cannot_open(),
        Some(_) => None,
        None => match fsops::open_lock(&path) {
            Ok(fd) => Some(fd),
            Err(_) => return cannot_open(),
        },
    };
    let tables = target.tables_dir();
    let dir = if fsops::is_dir_no_follow(&tables) {
        Some(tables.as_path())
    } else {
        tables.parent()
    };
    dir.map_or(Ok(()), |dir| writable(dir, cannot_code))?;
    if let Some(Err(NoTablesLock::Failed(failure))) = early {
        return Err(failure.clone());
    }
    if let Some(fd) = &opened {
        wait_for_lock(target, fd, &path, wait)?;
    }
    Ok(opened)
}

/// An `apply` that did not get the first lock, for the `reason` of [`take_lock`]: the lock file
/// cannot be opened, or the 60-second wait ended. In the service of the firewall fix, that is also the
/// wait for the second lock, which comes before the request ([`FirstLock`]). The lock is per target, so
/// its holder can be a run of another plan. Only a run that claimed this block's nonce can apply this plan's step, so this
/// run ends by claiming the nonce, without the lock (`O_EXCL` decides between two runs). A claim that
/// succeeds exits 1: no run applied the step, and a later copy of the block gets `plan_replayed`.
/// A nonce that another run claimed exits [`EXIT_IN_USE`]: that run can apply the step. An unsigned
/// plan has no nonce and exits 1.
///
/// Never for a second lock that `apply` itself waits for, as a run by hand does: the run has claimed the
/// nonce by then, and a second claim would take its own nonce for the one of another run.
fn no_lock(kind_dir: &Path, signed: Option<&signature::Signed>, reason: String) -> Failure {
    let cannot = |reason| Failure {
        code: EXIT_CANNOT,
        reason,
    };
    let Some(signed) = signed else {
        return cannot(reason);
    };
    match signature::claim_nonce(kind_dir, signed) {
        Ok(()) => cannot(reason),
        Err(ClaimError::Replayed) => Failure {
            code: EXIT_IN_USE,
            reason: format!("{reason}, and the nonce of the plan is used"),
        },
        Err(ClaimError::Cannot(why)) => cannot(why),
    }
}

/// Claims the nonce of a block that passed its checks: exit 64 when the block is used, 1 when the
/// claim cannot be made or cannot reach the disk.
fn claim(kind_dir: &Path, signed: &signature::Signed) -> Result<(), Failure> {
    match signature::claim_nonce(kind_dir, signed) {
        Ok(()) => Ok(()),
        Err(ClaimError::Replayed) => refused(Reason::PlanReplayed),
        Err(ClaimError::Cannot(why)) => quit(EXIT_CANNOT, why),
    }
}

/// The checks of `apply` and `apply cancel` before anything is written: the signed plan block of
/// `input` against the call ([`signature::check`]), and the reserved plan id.
fn checked(
    target: &dyn Target,
    call: &Call<'_>,
    input: &[u8],
) -> Result<Option<signature::Signed>, Failure> {
    let signed = match signature::check(input, call, target) {
        Ok(signed) => signed,
        Err(reason) => return refused(reason),
    };
    if call.plan_id == SIGNED_DIR {
        return reserved_plan_id();
    }
    Ok(signed)
}

/// The folders of the saved states and of their names on this machine.
fn folders(target: &dyn Target) -> Folders {
    Folders {
        state: target.state_dir(),
        pending: target.pending_dir(),
        root: target.owner(Kind::Ssh),
        firewall: target.owner(Kind::Firewall),
    }
}

/// The shell's `fail_reverse`: leaves the marker `reverse-failed` in the saved state, then
/// exits 2.
fn fail_reverse<T>(saved: &Saved, reason: impl Into<String>) -> Result<T, Failure> {
    saved.mark_reverse_failed();
    quit(EXIT_CHANGED, reason)
}

/// The plan id of a call that [`crate::parse_args`] accepted, so another form does not happen.
fn plan_of(plan_id: &str) -> Result<PlanId, Failure> {
    PlanId::new(plan_id).map_or_else(|| quit(EXIT_REFUSED, "the plan id is not valid"), Ok)
}

/// The reason for a step type outside `IMPLEMENTED_STEPS`. [`check_step`] refuses it first, so the
/// places that give it only keep a step type without its code from doing anything.
const NOT_PERFORMED: &str = "the helper does not perform this step type";

/// A step that passed [`check_step`]: its type, its kind, its step line and its recipe.
struct Step {
    step: StepType,
    kind: Kind,
    line: String,
    recipe: Recipe,
}

impl Step {
    fn new(step: StepType, words: &[&str], plan: &PlanId, family: Family) -> Result<Self, Refusal> {
        let line = check_step(step, words)?;
        // check_step refuses every step type and word that has no kind or no recipe.
        let not_performed = || Refusal::new(NOT_PERFORMED);
        Ok(Self {
            step,
            kind: Kind::of(step).ok_or_else(not_performed)?,
            line,
            recipe: Recipe::new(step, words, plan.as_str(), family).ok_or_else(not_performed)?,
        })
    }

    /// Whether the step has a table file, with its mark and its lock.
    fn is_firewall(&self) -> bool {
        self.step == StepType::FirewallRestrictPort
    }
}

/// One plan of one kind on the target, with its saved state.
struct Plan<'a> {
    target: &'a dyn Target,
    id: PlanId,
    table: Table,
    timer: UndoTimer,
    saved: Saved,
}

impl<'a> Plan<'a> {
    fn new(target: &'a dyn Target, kind: Kind, id: &PlanId) -> Self {
        Self {
            target,
            id: id.clone(),
            table: Table::of_plan(id),
            timer: kind.undo_timer(id),
            saved: Saved::new(folders(target), kind, id.clone()),
        }
    }

    /// The plan id in each kind.
    fn of_each_kind(target: &'a dyn Target, id: &PlanId) -> [Self; 3] {
        Kind::ALL.map(|kind| Self::new(target, kind, id))
    }

    /// Does the actions of a list of the recipe, up to the first one that fails.
    fn perform(&self, actions: &[Action]) -> Result<(), String> {
        runner::perform_all(self.target, &self.saved, actions)
    }

    fn mark(&self) -> Mark {
        read_mark(self.target, &self.table)
    }

    /// Writes the mark of the step's table file ([`Recipe::mark`]), on the disk when it returns. A
    /// step with no table file has no mark, and nothing is written.
    fn write_mark(&self, step: &Step, word: &str) -> Result<(), String> {
        self.perform(step.recipe.mark(word).as_slice())
    }

    /// Stops a unit of the undo timer.
    fn stop(&self, guard: Guard) -> Result<(), String> {
        self.perform(&[Action::Stop(self.timer.clone(), guard)])
    }
}

/// What the mark of a table file says.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mark {
    /// No mark: no `confirm` came to the stop of the timer, and no `apply` without a guard ended. The
    /// table does not load, so a restart undoes the step, as it does for a step with no file.
    Missing,
    /// [`STOPPING`]: a `confirm` had passed every check, and it can have stopped the timer. The table
    /// loads, although no guard is left after a restart. Else the step would neither last nor
    /// reverse itself.
    Stopping,
    /// [`CONFIRMED`]. The table loads.
    Confirmed,
    /// Another text, a link, not a regular file, one that another account can change, or one that
    /// cannot be read. It proves no passed check, so the table does not load.
    Other,
}

/// Reads the mark of a table, with no link on its path. Only the exact words count.
fn read_mark(target: &dyn Target, table: &Table) -> Mark {
    let path = runner::path_of(target, &Place::TableMark(table.clone()));
    match fsops::read_owned_file(&path, target.owner(Kind::Firewall).0, STOPPING.len()) {
        Ok(text) if text == CONFIRMED.as_bytes() => Mark::Confirmed,
        Ok(text) if text == STOPPING.as_bytes() => Mark::Stopping,
        Err(fsops::OwnedFileError::Missing) => Mark::Missing,
        _ => Mark::Other,
    }
}

/// Takes back a table file that no `confirm` has confirmed, with its mark, and gives the failure with
/// `reason`. What is left behind is named in the reason, also when the table folder is missing or is
/// not a real folder, because the files can come back with it.
fn take_back_table(plan: &Plan<'_>, step: &Step, reason: String) -> Failure {
    let failed: Vec<String> = step
        .recipe
        .take_back
        .iter()
        .filter_map(|action| plan.perform(std::slice::from_ref(action)).err())
        .collect();
    let reason = if failed.is_empty() {
        reason
    } else {
        format!("{reason}, and {}", failed.join(", and "))
    };
    Failure {
        code: EXIT_CHANGED,
        reason,
    }
}

/// Restores the prior state of the step. A failed sync never stops it.
fn restore(plan: &Plan<'_>, step: &Step) -> Result<(), String> {
    let undo = step.recipe.undo(&plan.saved.prior());
    runner::undo(plan.target, &plan.saved, &undo)
}

/// `apply cancel <step type> <parameter>... <plan id> [<guard delay>]`: uses up the signed block of
/// `input`, so that no `apply` of it can change the target later. It makes the checks of [`apply`]
/// on the block, except the comparison of the recipe, and claims its nonce. A plan that `apply`
/// refused with `recipe_mismatch` can so end before its expiry. It needs no lock, because the claim
/// changes nothing on the target and `O_EXCL` decides between this run and an `apply` of the same
/// block. The services of the SSH fix and the firewall fix take their locks before they read any request, so
/// there a cancel can start up to 60 seconds later ([`FirstLock`]). It runs no program and touches no saved
/// state, no timer and no old nonce file.
pub fn cancel(
    target: &dyn Target,
    step: StepType,
    words: &[String],
    plan_id: &str,
    delay: Option<u32>,
    input: &[u8],
) -> Result<(), Failure> {
    let call = Call {
        step,
        words,
        plan_id,
        delay,
    };
    let Some(signed) = checked(target, &call, input)? else {
        return refused(Reason::SignatureMissing);
    };
    let Some(kind) = Kind::of(step) else {
        return quit(EXIT_REFUSED, NOT_PERFORMED);
    };
    enter_write_mode();
    claim(&folders(target).kind_folder(kind)?, &signed)
}

/// `apply <step type> <parameter>... <plan id> [<guard delay>]`, after [`crate::parse_args`]
/// accepted the words, with `input`, the bytes of its standard input: checks the signed plan block
/// of `input` before any change ([`signature::check`]), compares the checksum of its own recipe
/// with the signed one, saves the prior state, schedules the reverse timer when a guard delay is
/// given, then runs the step. A step that fails is restored at once. A signed block's nonce is
/// claimed as the first change under the first lock, so every check after it that fails leaves a
/// used block. The saved state records the signature in its file `signature`. That of a firewall fix also
/// keeps the signed input in its file `block`, for [`confirm`].
pub fn apply(
    target: &dyn Target,
    step: StepType,
    words: &[String],
    plan_id: &str,
    delay: Option<u32>,
    input: &[u8],
) -> Result<(), Failure> {
    let call = Call {
        step,
        words,
        plan_id,
        delay,
    };
    let signed = checked(target, &call, input)?;
    let id = plan_of(plan_id)?;
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    // The recipe names the units of the system. Nothing is changed yet, and the block stays unused.
    let Some(family) = target.family() else {
        return quit(
            EXIT_CANNOT,
            "the os-release file does not say which system this is",
        );
    };
    let step = match Step::new(step, &words, &id, family) {
        Ok(step) => step,
        // parse_args checked the words, so this does not happen.
        Err(Refusal(reason)) => return quit(EXIT_REFUSED, reason),
    };
    // The approver read another recipe than the one that this run would carry out from here on.
    if let Some(signed) = &signed
        && step.recipe.checksum(&id, delay) != signed.block.recipe
    {
        return refused(Reason::RecipeMismatch);
    }
    enter_write_mode();
    let folders = folders(target);
    let kind_dir = folders.kind_folder(step.kind)?;
    // From here on, a plan id that another run holds exits 3: that run, such as a copy of the same
    // signed block, can change the target.
    // The first lock stays held to the end of this run, also during the wait for the second one. So
    // a used nonce with a free lock says that the run which claimed it has ended.
    let wait = LockWait::Mode(Instant::now());
    let _lock = take_lock(target, wait)
        .map_err(|failure| no_lock(&kind_dir, signed.as_ref(), failure.reason))?;
    // The nonce of a signed block. Two checks come before the claim and leave the block unused: the
    // folder of the kind is on a read-only file system, where nothing can be claimed or changed, or a
    // folder of the names is gone. Every other check under the lock comes after it. The gateway
    // records an exit 1 as a plan that failed, so a copy of the block must not run after it: the block
    // is used from here on, also when a check below or the step fails, or the power is lost. The wait for
    // the lock can outlast the block's `not-after`, so the clock is read again here, and an expired
    // block is not claimed. The result counts only after the checks of the plan id, whose exit 3
    // says more: another run can have changed the target.
    let plan = Plan::new(target, step.kind, &id);
    let claimed = writable(&kind_dir, EXIT_CANNOT)
        .and_then(|()| {
            folders
                .names_are_there()
                .or_else(|why| quit(EXIT_CANNOT, why))
        })
        .and_then(|()| match &signed {
            None => Ok(()),
            Some(signed) => {
                let now = target.now();
                if now > signed.block.not_after {
                    refused(Reason::PlanExpired)
                } else {
                    claim(&kind_dir, signed).inspect(|()| signature::purge(&kind_dir, now))
                }
            }
        });
    // Two kinds cannot share a plan id, because a `reverse` by hand and the timer of the account fix undo
    // it in every kind. The service of an SSH or firewall fix sees only the names of the waiting plans of
    // the other kinds. An SSH or account fix does not look at the firewall kind, whose folders belong to
    // another account.
    let in_use = |plan: &Plan| match (step.kind, plan.saved.kind()) {
        (Kind::Ssh | Kind::Account, Kind::Firewall) => false,
        (Kind::Ssh, Kind::Account) | (Kind::Firewall, Kind::Ssh | Kind::Account) => {
            plan.saved.is_in_use() || plan.saved.may_have_name()
        }
        _ => plan.saved.is_in_use(),
    };
    if Plan::of_each_kind(target, &id).iter().any(in_use) {
        return quit(
            EXIT_IN_USE,
            format!("plan {plan_id} already has a saved state"),
        );
    }
    match runner::timer_loaded(target, &plan.timer) {
        Some(false) => {}
        Some(true) => {
            return quit(
                EXIT_IN_USE,
                format!("plan {plan_id} already has a scheduled reverse"),
            );
        }
        None => return quit(EXIT_CANNOT, "systemctl show failed"),
    }
    claimed?;

    let _tables_lock = if step.is_firewall() {
        let lock = take_tables_lock(target, wait, EXIT_CANNOT)?;
        // The wait of a run by hand can outlast the block's `not-after` too. The nonce stays used.
        if let Some(signed) = &signed
            && target.now() > signed.block.not_after
        {
            return refused(Reason::PlanExpired);
        }
        lock
    } else {
        None
    };

    // The reads and listings before a restore leave it a part of the time for new tries. So a busy
    // `nft` can take back a good step, and the restore still has new tries to show that it worked.
    let retry_time = target.retry_time();
    retry_time.set(retry_time.get().saturating_sub(RESTORE_TIME));
    let recipe = &step.recipe;
    if let Err(why) = plan.perform(&recipe.before) {
        return quit(EXIT_CANNOT, why);
    }
    // Only `apply` accepts a configuration. An undo puts the earlier one back and must not stop here.
    if step.kind == Kind::Ssh
        && let Err(why) = target.ssh_config_in_sight()
    {
        return quit(EXIT_CANNOT, why);
    }
    // The table folder comes before the saved state. So each saved state that this helper makes has a
    // table folder, and an undo that finds none knows that somebody moved it, with the files that it
    // can hold. A saved state of an earlier helper can have none: its undo fails in the same way, until
    // somebody makes an empty folder.
    if let Err(why) = plan.perform(&recipe.first) {
        return quit(EXIT_CANNOT, why);
    }

    // The prior state goes into a temporary folder, renamed when complete. The whole saved state is
    // on the disk before the change starts.
    plan.saved.begin()?;
    let saved = (|| {
        plan.saved.add("step", format!("{}\n", step.line))?;
        if let Some(signed) = &signed {
            plan.saved.add("signature", signed.record())?;
            // The account of the firewall fix owns this folder, so a `confirm` needs more than its word.
            if step.is_firewall() {
                plan.saved.add(BLOCK, input)?;
            }
        }
        plan.perform(&recipe.save)?;
        plan.saved.finish()
    })();
    if let Err(why) = saved {
        // Nothing is changed yet. The plan had no saved state before this run.
        plan.saved.discard();
        return quit(EXIT_CANNOT, why);
    }

    // The guard: the reverse is scheduled before the step, so a step never runs without it.
    if let Some(delay) = delay
        && let Err(why) = plan.perform(&[Action::StartTimer(plan.timer.clone(), delay)])
    {
        plan.saved.discard();
        return quit(EXIT_CANNOT, why);
    }

    let done = plan.perform(&recipe.change).and_then(|()| {
        // With a guard delay, confirm writes the table file and its mark.
        if delay.is_some() || !step.is_firewall() {
            return Ok(());
        }
        plan.perform(&recipe.keep)?;
        plan.write_mark(&step, CONFIRMED)
    });
    let Err(step_why) = done else {
        return Ok(());
    };
    retry_time.set(retry_time.get() + RESTORE_TIME);
    if let Err(why) = restore(&plan, &step) {
        return fail_reverse(
            &plan.saved,
            format!("{step_why}, and the restore failed: {why}. The saved state stays"),
        );
    }
    if delay.is_some() && plan.stop(Guard::Timer).is_err() {
        return quit(
            EXIT_CANNOT,
            format!(
                "{step_why}. The state is restored, and the saved state stays for the reverse timer"
            ),
        );
    }
    plan.saved.discard();
    quit(EXIT_CANNOT, format!("{step_why}. The state is restored"))
}

/// The modes that end a plan.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ending {
    Confirm,
    Reverse,
    /// The [`undo`] that a timer started.
    Undo,
}

/// What `confirm`, `reverse` and `undo` hold after their first checks.
struct WriteMode<'a> {
    /// The plan in each kind that has a saved state of it: at least one. The firewall kind is left out
    /// beside another one, because the account of its fix can put any plan id there. So only a fault or a
    /// person can put one plan id in two kinds.
    plans: Vec<Plan<'a>>,
    /// Whether this is a run that a timer started.
    timer_run: bool,
    /// The wait that is left for the second lock.
    wait: LockWait,
    /// The first lock, unless the process took it before.
    _lock: Option<OwnedFd>,
}

/// The reason of a plan with no saved state in any kind.
fn no_applied_step(plan_id: &str) -> String {
    format!("no applied step for {plan_id}")
}

/// The shell's `write_mode_plan` after the argument checks: tells the timer's own reverse, enters
/// the write mode, takes the first lock and looks for the saved state in each kind, or in `only` when the
/// call names a kind. Every call over a socket names one, and so does `undo`. Then the folders of the other
/// kinds decide nothing, and nothing in them changes.
///
/// A plan with no saved state exits 1. A `reverse` then also clears the name that a run which was
/// cut off left for `pending`, or says why the name stays ([`Saved::clear_stale_name`]). With no
/// state folder there is no lock, so nothing is created and every name stays. `confirm` clears
/// nothing.
fn write_mode_plan<'a>(
    target: &'a dyn Target,
    ending: Ending,
    only: Option<Kind>,
    plan_id: &'a str,
) -> Result<WriteMode<'a>, Failure> {
    if plan_id == SIGNED_DIR {
        return reserved_plan_id();
    }
    let id = plan_of(plan_id)?;
    let reverse = ending != Ending::Confirm;
    let mut timer_run = ending == Ending::Undo;
    let plans = || match only {
        Some(kind) => vec![Plan::new(target, kind, &id)],
        None => Plan::of_each_kind(target, &id).into(),
    };
    // The reverse that the timer of an account fix starts runs in the control group of its transient
    // service. The timer of the other two starts `undo`, which needs no such look. A
    // reverse over SSH runs in an instance of a fix service, whose name starts with seawall-fix-, and
    // the account that asked for it chooses no part of that name but its own uid. A host with the
    // legacy or hybrid hierarchy lists one line per hierarchy, so any line that ends in the service
    // counts.
    let transient = UndoTimer::Transient(id.clone());
    if ending == Ending::Reverse {
        let service = transient.unit(Guard::Service);
        let cgroup = target.self_cgroup().unwrap_or_default();
        if format!("\n{cgroup}\n").contains(&format!(":/system.slice/{service}\n")) {
            timer_run = true;
        }
    }
    enter_write_mode();
    if !fsops::is_directory(&target.state_dir()) {
        let mut reasons = vec![no_applied_step(plan_id)];
        if reverse {
            // A name that cannot be looked up counts as one that stays.
            reasons.extend(
                plans()
                    .iter()
                    .filter(|plan| plan.saved.may_have_name())
                    .map(|plan| plan.saved.name_stays()),
            );
        }
        return quit(EXIT_CANNOT, reasons.join(", and "));
    }
    // The timer runs the helper as the main process of the service, so its PID tells that run
    // also when the control group check above does not. A guard does not answer this, and no timer starts
    // a `reverse` in a service with a guard.
    if !timer_run
        && ending == Ending::Reverse
        && runner::main_pid(target, &transient) == std::process::id().to_string()
    {
        timer_run = true;
    }
    let wait = if timer_run {
        LockWait::Timer
    } else {
        LockWait::Mode(Instant::now())
    };
    let lock = take_lock(target, wait)?;
    let (mut plans, others): (Vec<_>, Vec<_>) =
        plans().into_iter().partition(|plan| plan.saved.is_there());
    // Nothing in the folders of the firewall fix changes the end of an SSH or account fix.
    let of_root = |plan: &Plan| plan.saved.kind() != Kind::Firewall;
    if plans.iter().any(of_root) {
        plans.retain(of_root);
    }
    // Before every other look at the saved state, which the account of the firewall fix can have made up. An
    // undo needs no block: a key that was removed must not stop it.
    if ending == Ending::Confirm
        && let Some(plan) = plans.iter().find(|plan| !of_root(plan))
        && let Err(why) = approved(plan)
    {
        let none = no_applied_step(plan_id);
        let what = "the saved state of the firewall kind does not count";
        let mut reason = format!("{none}, and {what}: {why}");
        // The exit code stays, because the account can make up this marker too.
        if plan.saved.reverse_failed() {
            reason.push_str(&format!(
                ". A reverse of {plan_id} failed, so the target can be changed"
            ));
        }
        // A `confirm` that was cut off can have stopped the timer, and then nothing undoes the step.
        if !runner::timer_loaded(target, &plan.timer).unwrap_or(false) {
            reason.push_str(
                ". systemd shows no loaded timer for it, so only reverse is sure to undo the step",
            );
        }
        return quit(EXIT_CANNOT, reason);
    }
    if plans.is_empty() {
        let mut reasons = vec![no_applied_step(plan_id)];
        if reverse {
            reasons.extend(
                others
                    .iter()
                    .filter_map(|p| p.saved.clear_stale_name().err()),
            );
        }
        return quit(EXIT_CANNOT, reasons.join(", and "));
    }
    Ok(WriteMode {
        plans,
        timer_run,
        wait,
        _lock: lock,
    })
}

/// Whether an approver signed the step of this saved state for this plan id, else the reason. No approver
/// signs a firewall step with the plan id of an SSH or account fix, so a saved state that the account of the
/// firewall fix made up for one does not pass.
fn approved(plan: &Plan<'_>) -> Result<(), String> {
    let step = saved_step(plan)?;
    let words: Vec<String> = step.line.split(' ').skip(1).map(str::to_string).collect();
    let block = plan.saved.block().ok_or("it has no signed block")?;
    signature::check_saved(&block, plan.id.as_str(), step.step, &words, plan.target)
        .map_err(|reason| format!("its signed block is refused: {}", reason.name()))
}

/// The step of a saved state, read and checked again. The words are checked one by one, the line
/// must read back the same, and the step must have the kind of the folder that holds it. The shell
/// splits the line on blanks, tabs and newlines.
fn saved_step(plan: &Plan<'_>) -> Result<Step, String> {
    let line = plan.saved.step_line()?;
    let words: Vec<&str> = line
        .split([' ', '\t', '\n'])
        .filter(|w| !w.is_empty())
        .collect();
    // An undo must run also when nobody can tell the family. The names of Debian are those that it
    // always used, and an undo that fails keeps the saved state.
    let family = plan.target.family().unwrap_or(Family::Debian);
    let step = words
        .split_first()
        .filter(|_| words.len() <= 3)
        .and_then(|(&name, parameters)| {
            Step::new(StepType::implemented(name)?, parameters, &plan.id, family).ok()
        })
        .filter(|s| s.line == line)
        .ok_or_else(|| format!("the step file of {} breaks the input rules", plan.id))?;
    if step.kind != plan.saved.kind() {
        return Err(format!(
            "the step file of {} has a step of another kind than {}",
            plan.id,
            plan.saved.kind().folder()
        ));
    }
    Ok(step)
}

/// `confirm [<kind>] <plan id>`: stops the reverse timer and its service. The saved state stays, so that
/// a later reverse can restore it.
///
/// For `firewall_restrict_port`, it first writes the table file ([`Recipe::keep`]), then the mark
/// [`STOPPING`], so a failed write leaves the timer armed and the target reverses the step by
/// itself. Then it stops the timer and writes the mark [`CONFIRMED`]. The mark tells a `confirm`
/// that fails what it finds:
///
/// - [`Mark::Confirmed`]: a confirmed plan. Nothing is removed, so a lasting fix stays lasting.
/// - [`Mark::Missing`]: no `confirm` came to the stop of the timer. The table file is taken back,
///   whichever run wrote it. A timer does not survive a restart, but without a mark
///   [`load_tables`] leaves the file out.
/// - [`Mark::Stopping`] or [`Mark::Other`]: a `confirm` can have stopped the timer, so the timer
///   decides. While it is loaded, file and mark are taken back. Else both stay: no guard is left, so
///   without them the step would neither last nor reverse itself. A `systemctl` that does not answer
///   counts as a timer that is gone. If it still runs, its reverse removes what stays.
///
/// A failed `confirm` leaves no `reverse-failed` marker, so it can be sent again.
///
/// A saved state of the firewall kind counts only with the block that an approver signed ([`approved`]). So
/// after the key of that approver is gone from the approvers file, `confirm` exits 1, also for a plan whose
/// `reverse` failed. A timer that is loaded then undoes the fix. Without one, such as after a `confirm` that
/// was cut off behind the stop of the timer, only a `reverse` does. The reason names both cases.
pub fn confirm(target: &dyn Target, kind: Option<Kind>, plan_id: &str) -> Result<(), Failure> {
    let mode = write_mode_plan(target, Ending::Confirm, kind, plan_id)?;
    // Without a kind, nothing tells which of the two the person means.
    let [plan] = mode.plans.as_slice() else {
        return quit(
            EXIT_CHANGED,
            format!(
                "plan {plan_id} has a saved state in more than one kind, so only reverse helps"
            ),
        );
    };
    // Before the timer and the table files, so a confirm that cannot keep its result changes nothing.
    writable(&plan.saved.kind_dir(), EXIT_CANNOT)?;
    // After a failed reverse, the units stay as they are, so a loaded timer still runs. Here and
    // for a step file that cannot be read, only a reverse helps, so nothing is taken back.
    if plan.saved.reverse_failed() {
        return quit(
            EXIT_CHANGED,
            format!(
                "a reverse of {plan_id} failed, so the target can be changed. The saved state stays"
            ),
        );
    }
    let step = match saved_step(plan) {
        Ok(step) => step,
        Err(why) => return quit(EXIT_CHANGED, why),
    };
    let firewall = step.is_firewall();
    let _tables_lock = if firewall {
        take_tables_lock(target, mode.wait, EXIT_CHANGED)?
    } else {
        None
    };
    if let Err(failure) = keep_and_stop_timer(plan, &step) {
        // The one place that takes a file back, so no failure above can miss it.
        let mark = if firewall {
            plan.mark()
        } else {
            Mark::Confirmed
        };
        return Err(match mark {
            Mark::Confirmed => failure,
            Mark::Missing
                if !fsops::exists_or_link(&runner::path_of(
                    target,
                    &Place::TableFile(plan.table.clone()),
                )) =>
            {
                failure
            }
            Mark::Missing => take_back_table(plan, &step, failure.reason),
            Mark::Stopping | Mark::Other
                if runner::timer_loaded(target, &plan.timer).unwrap_or(false) =>
            {
                take_back_table(plan, &step, failure.reason)
            }
            Mark::Stopping | Mark::Other => Failure {
                code: failure.code,
                reason: format!(
                    "{}. The timer can be stopped already, so no table file is removed",
                    failure.reason
                ),
            },
        });
    }
    // A mark that cannot be changed does not keep the service: a reverse that waits would undo the
    // step. The table loads with the mark that is there.
    let mark_why = if firewall && plan.mark() != Mark::Confirmed {
        plan.write_mark(&step, CONFIRMED).err()
    } else {
        None
    };
    // Stopping the service ends a reverse that the timer started and that waits for the lock.
    if let Err(mut why) = plan.stop(Guard::Service) {
        if firewall {
            why.push_str(
                ". The timer is stopped and the table file stays, so the step lasts, unless a \
                 reverse that waits already removes both",
            );
        }
        return quit(EXIT_CHANGED, why);
    }
    if let Some(why) = mark_why {
        return quit(
            EXIT_CHANGED,
            format!("{why}. The timer is stopped and the table file stays. Send confirm again"),
        );
    }
    Ok(())
}

/// The part of `confirm` before the guard is gone: for `firewall_restrict_port`, the table is
/// loaded, its file is there ([`Recipe::keep`]), and the mark says that the stop comes
/// ([`STOPPING`]). A plan that is confirmed already keeps its mark. Then the timer is stopped.
fn keep_and_stop_timer(plan: &Plan<'_>, step: &Step) -> Result<(), Failure> {
    if step.is_firewall() {
        let table = &plan.table;
        match runner::table_loaded(plan.target, table) {
            Ok(true) => {}
            Ok(false) => {
                return quit(
                    EXIT_CANNOT,
                    format!("the table inet {table} is not loaded, so there is no fix to confirm"),
                );
            }
            Err(why) => return quit(EXIT_CHANGED, why),
        }
        let marked = plan
            .perform(&step.recipe.keep)
            .and_then(|()| match plan.mark() {
                Mark::Confirmed | Mark::Stopping => Ok(()),
                Mark::Missing | Mark::Other => plan.write_mark(step, STOPPING),
            });
        if let Err(why) = marked {
            return quit(EXIT_CHANGED, why);
        }
    }
    plan.stop(Guard::Timer)
        .or_else(|why| quit(EXIT_CHANGED, why))
}

/// `reverse [<kind>] <plan id>`: restores the prior state from the saved state, stops the timer and its service,
/// then removes the saved state. So a run that is cut off, by the time limit of its service or a kill,
/// leaves the timer that the plan still had, or the restored state. A plan with no timer keeps its
/// saved state, and a second `reverse` restores it. When the timer of an account fix runs this,
/// the reason goes to the journal of `seawall-reverse-<plan id>.service`.
///
/// With a kind, only the plan of this kind is reversed. Without one, when a plan id has a saved state in
/// two kinds, each one is reversed, and a failure of one does not
/// stop the other. The run then gives every reason and the highest exit code, and [`EXIT_CHANGED`]
/// when one kind was reversed, because the target is no longer as before.
pub fn reverse(target: &dyn Target, kind: Option<Kind>, plan_id: &str) -> Result<(), Failure> {
    take_back(write_mode_plan(target, Ending::Reverse, kind, plan_id)?)
}

/// `undo ssh <plan id>` or `undo firewall <plan id>`: the [`reverse`] of a fix of this kind that its undo
/// timer starts, in the service `seawall-undo-<kind>@<plan id>.service`, whose journal gets the reason.
/// Nothing starts it again, so it waits for the locks with no limit. It never stops its own service.
pub fn undo(target: &dyn Target, kind: Kind, plan_id: &str) -> Result<(), Failure> {
    take_back(write_mode_plan(target, Ending::Undo, Some(kind), plan_id)?)
}

/// Reverses each plan of the mode.
fn take_back(mode: WriteMode<'_>) -> Result<(), Failure> {
    let failures: Vec<Failure> = mode
        .plans
        .iter()
        .filter_map(|plan| reverse_kind(plan, mode.timer_run, mode.wait).err())
        .collect();
    let Some(mut code) = failures.iter().map(|failure| failure.code).max() else {
        return Ok(());
    };
    if failures.len() < mode.plans.len() {
        code = code.max(EXIT_CHANGED);
    }
    let reasons: Vec<String> = failures.into_iter().map(|failure| failure.reason).collect();
    quit(code, reasons.join("; "))
}

/// The `reverse` of the plan in one kind, under the first lock.
fn reverse_kind(plan: &Plan<'_>, timer_run: bool, wait: LockWait) -> Result<(), Failure> {
    let target = plan.target;
    let saved = &plan.saved;
    // Before the marker, the timer and the target, because the saved state could not go after the undo.
    writable(&plan.saved.kind_dir(), EXIT_CANNOT)?;
    let step = match saved_step(plan) {
        Ok(step) => step,
        Err(why) => return fail_reverse(saved, why),
    };
    if let Err(why) = saved.check(step.step, plan.table.as_str()) {
        return fail_reverse(saved, why);
    }
    // The undo does not depend on the second lock: without its file, it goes on. Only a wait that
    // ended stops a reverse that can be sent again.
    let _tables_lock = if step.is_firewall() {
        match take_tables_lock(target, wait, EXIT_CHANGED) {
            Err(failure) if failure.code == EXIT_CANNOT && !timer_run => return Err(failure),
            lock => lock.ok().flatten(),
        }
    } else {
        None
    };
    // The restore comes before the stop of the timer. A run that is killed in the restore, or a
    // restore that fails, then still has its guard: the timer fires, waits for the lock and restores
    // again from the saved state. Every restore can run again.
    if let Err(why) = restore(plan, &step) {
        return fail_reverse(saved, format!("{why}. The saved state stays"));
    }
    // Also when the timer started this reverse.
    if plan.stop(Guard::Timer).is_err() {
        return fail_reverse(
            saved,
            format!(
                "the state is restored, but the reverse timer of {} cannot be stopped",
                plan.id
            ),
        );
    }
    // A manual reverse also stops the reverse service, which ends a reverse of the timer that
    // waits for the lock, so that it never acts on a later apply of the same plan id. This run still
    // holds the lock. The timer's own run, told by its mode, its control group or its PID, never stops its
    // service, which would end the run itself.
    if !timer_run && plan.stop(Guard::Service).is_err() {
        return fail_reverse(
            saved,
            format!(
                "the state is restored, but the reverse service of {} cannot be stopped",
                plan.id
            ),
        );
    }
    if saved.remove(true).is_err() {
        return fail_reverse(
            saved,
            "the state is restored, but its saved state cannot be removed",
        );
    }
    Ok(())
}

/// Takes the lock of the table files for a load, waiting for `wait`, which `shown_wait` names. It puts a
/// sign on the file for the time of the wait. So at most one client that connected to the service of the
/// firewall fix and sends nothing goes before it.
///
/// A load makes no lock file, because the root file system can be read-only at boot. Every mode that
/// writes a table file or a mark makes the lock file first, so without a lock file there is nothing
/// to load, or somebody removed it. The tables load then too, because an open port is worse.
fn lock_to_load(
    target: &dyn Target,
    wait: Duration,
    shown_wait: &str,
) -> Result<Option<OwnedFd>, Failure> {
    let path = tables_lock_path(target);
    let shown = path.display();
    match fsops::open_no_follow(&path) {
        Ok(fd) => {
            fsops::put_sign(&fd);
            let held = fsops::lock_within(&fd, wait);
            fsops::take_sign_away(&fd);
            if !matches!(held, Ok(true)) {
                return quit(
                    EXIT_CANNOT,
                    format!(
                        "another run of the helper held {shown} for {shown_wait}, so no table is loaded"
                    ),
                );
            }
            Ok(Some(fd))
        }
        Err(e) if e.is_missing() => Ok(None),
        Err(_) => quit(
            EXIT_CANNOT,
            format!("cannot open {shown}, so no table is loaded"),
        ),
    }
}

/// The table files in [`Target::tables_dir`], sorted by name.
#[derive(Default)]
struct TableFiles {
    /// Each table whose mark says that it is confirmed, with the text of its file, or the reason why
    /// the file is not used: it is too long, cannot be read, someone else can change it, or no recipe
    /// writes its text.
    confirmed: Vec<(Table, Result<TableText, String>)>,
    /// The other tables. They never load ([`Mark`]).
    unconfirmed: Vec<Table>,
    /// The number of the files over [`MAX_TABLES`], the last ones by name. They are not looked at.
    over: usize,
}

/// The tables of Seawall that have a file among these names of the table folder, sorted.
fn tables_in(names: &[String]) -> Vec<Table> {
    let mut tables: Vec<Table> = names
        .iter()
        .filter_map(|name| Table::named(name.strip_suffix(".nft")?))
        .collect();
    tables.sort_unstable_by(|a, b| a.as_str().cmp(b.as_str()));
    tables
}

/// Reads the table files for a load, under the lock of [`lock_to_load`]. A name that is not a table
/// of Seawall is left out. A missing folder is no failure. A folder that someone else can change is
/// one, and then no file is read.
fn table_files(target: &dyn Target) -> Result<TableFiles, Failure> {
    let dir = target.tables_dir();
    let owner = target.owner(Kind::Firewall).0;
    let names = match fsops::list_owned_dir(&dir, owner) {
        Ok(names) => names,
        Err(fsops::OwnedDirError::Missing) => return Ok(TableFiles::default()),
        Err(e) => {
            return quit(
                EXIT_CANNOT,
                format!("{} {e}, so no table is loaded", dir.display()),
            );
        }
    };
    let mut tables = tables_in(&names);
    let mut files = TableFiles {
        over: tables.len().saturating_sub(MAX_TABLES),
        ..TableFiles::default()
    };
    tables.truncate(MAX_TABLES);
    for table in tables {
        match read_mark(target, &table) {
            Mark::Missing | Mark::Other => files.unconfirmed.push(table),
            Mark::Stopping | Mark::Confirmed => {
                let path = runner::path_of(target, &Place::TableFile(table.clone()));
                let text = match fsops::read_owned_file(&path, owner, MAX_TABLE_FILE) {
                    Ok(text) if text.len() <= MAX_TABLE_FILE => TableText::new(&table, &text)
                        .ok_or_else(|| "the file is not one that the fix writes".to_string()),
                    Ok(_) => Err(format!("the file has more than {MAX_TABLE_FILE} bytes")),
                    Err(e) => Err(format!("the file {e}")),
                };
                files.confirmed.push((table, text));
            }
        }
    }
    Ok(files)
}

/// The port that a table file restricts, from the first rule for it that the recipe writes.
/// Only a port as the recipe writes it counts, so one with a sign or a leading zero gives `None`.
fn port_in(text: &[u8]) -> Option<u16> {
    text.split(|c| *c == b'\n').find_map(|line| {
        let rest = line.trim_ascii_start().strip_prefix(b"tcp dport ")?;
        let (port, rest) = rest.split_at(rest.iter().position(|c| *c == b' ')?);
        if !rest.starts_with(b" ip saddr ") && !rest.starts_with(b" ip6 saddr ") {
            return None;
        }
        let number: u16 = std::str::from_utf8(port).ok()?.parse().ok()?;
        (number != 0 && number.to_string().as_bytes() == port).then_some(number)
    })
}

/// The port of a table for a message: `port <n>`, or `port unknown`. It reads the file also when the
/// checks of a load refuse it, and nothing is loaded from this read. Another account can have changed
/// such a file, so the number can be wrong, and only a number gets into the message.
fn shown_port(target: &dyn Target, table: &Table) -> String {
    let path = runner::path_of(target, &Place::TableFile(table.clone()));
    match fsops::read_no_follow_max(&path, MAX_TABLE_FILE) {
        Ok(text) => port_in(&text),
        Err(_) => None,
    }
    .map_or("port unknown".to_string(), |port| format!("port {port}"))
}

/// The reason of a `load-tables` that reads no table file, with the tables that have one behind
/// `lead`, or with the words that they are unknown. A folder without a table file changes nothing.
/// The list is for the message only: the folder can be one that another account can change, or the
/// run has no lock. It says nothing about the marks, which prove nothing in such a folder.
fn name_tables(target: &dyn Target, failure: Failure, lead: &str) -> Failure {
    let names = match fsops::list_names(&target.tables_dir()) {
        Ok(names) => names,
        Err(fsops::FsError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => return failure,
        Err(_) => {
            let reason = format!("{}, and the tables are unknown", failure.reason);
            return Failure { reason, ..failure };
        }
    };
    let tables = tables_in(&names);
    if tables.is_empty() {
        return failure;
    }
    let shown: Vec<String> = tables
        .iter()
        .take(MAX_NAMED)
        .map(|table| format!("{table} ({})", shown_port(target, table)))
        .collect();
    let more = match tables.len() - shown.len() {
        0 => String::new(),
        more => format!(" and {more} more"),
    };
    let reason = format!("{}{lead}{}{more}", failure.reason, shown.join(", "));
    Failure { reason, ..failure }
}

/// `load-tables`: loads the table file of each confirmed plan in [`Target::tables_dir`], sorted by
/// name, as `BOOT_UNIT` and the drop-in of `nftables.service` run it. A name that is not a table of
/// Seawall is left out. A table whose mark does not say that it is confirmed is not loaded
/// ([`Mark`]). Neither such a table nor a file that fails stops the others. The one reason names
/// every table that is not loaded, with its port and its cause, and the mode then exits 1. A file whose
/// text no recipe writes is not loaded ([`TableText`]). Of the files over [`MAX_TABLES`], the reason
/// gives the number.
///
/// Another program can change the rules during the load. So when `nft` did not load a table, a new
/// round loads every table again, because the same change can have removed one that was loaded. There
/// are at most [`LOAD_TRIES`] rounds, and a new round stops between two tables after [`LOAD_TIME`].
/// The first round always runs to its end. Only a whole round clears a table, so a run that is cut
/// short exits 1. A file that cannot be used and an unconfirmed table get no new round: they are the
/// same a moment later.
///
/// A table that is loaded stays in place ([`runner::load_table`]).
///
/// A missing folder, or a folder with no table file, is no failure. A folder or a file that someone
/// else can change is never loaded.
///
/// It takes the lock of the table files only ([`tables_lock_path`]), so that it never loads a table
/// between the removals of a reverse, and holds it through all rounds. It waits longer than the
/// other modes ([`LOAD_LOCK_WAIT`]). When the wait ends, it loads nothing and exits 1. It writes
/// nothing and never looks at the state folder: at boot the root file system can be read-only, and
/// `/var` can be missing. After an exit other than 0, the drop-in of `nftables.service` restarts
/// `BOOT_UNIT`, which runs this mode once more and ends failed when it fails again.
pub fn load_tables(target: &dyn Target) -> Result<(), Failure> {
    enter_write_mode();
    let _lock = lock_to_load(target, target.load_lock_wait(), "5 minutes")
        .map_err(|failure| name_tables(target, failure, ". Not loaded by this run: "))?;
    let files = table_files(target).map_err(|failure| name_tables(target, failure, ": "))?;
    let start = target.instant();
    let mut refused: Vec<&Table> = Vec::new();
    for round in 0..LOAD_TRIES {
        if round > 0 {
            target.pause(LOAD_PAUSE);
        }
        let mut failed: Vec<&Table> = Vec::new();
        let mut cut = false;
        for (table, text) in &files.confirmed {
            let Ok(text) = text else { continue };
            cut = round > 0 && target.instant().duration_since(start) >= LOAD_TIME;
            if cut {
                break;
            }
            if !runner::load_table(target, table, text) {
                failed.push(table);
            }
        }
        if cut {
            // The tables of the round before stay refused: this round did not reach every table.
            refused.append(&mut failed);
            break;
        }
        refused = failed;
        if refused.is_empty() {
            break;
        }
    }
    let failed = files.confirmed.iter().filter_map(|(table, text)| {
        let why = match text {
            Err(why) => why,
            Ok(_) if refused.contains(&table) => "nft did not load it",
            Ok(_) => return None,
        };
        Some(format!("{table} ({}, {why})", shown_port(target, table)))
    });
    let unconfirmed = files
        .unconfirmed
        .iter()
        .map(|table| format!("{table} ({})", shown_port(target, table)));
    let mut reasons: Vec<String> = [
        ("cannot load the tables", failed.collect::<Vec<_>>()),
        (
            "did not load the unconfirmed tables",
            unconfirmed.collect::<Vec<_>>(),
        ),
    ]
    .into_iter()
    .filter(|(_, tables)| !tables.is_empty())
    .map(|(what, tables)| format!("{what} {}", tables.join(", ")))
    .collect();
    if files.over > 0 {
        reasons.push(format!(
            "the folder has {} table files, and only the first {MAX_TABLES} were looked at",
            MAX_TABLES + files.over
        ));
    }
    if reasons.is_empty() {
        return Ok(());
    }
    quit(EXIT_CANNOT, reasons.join(", and "))
}

/// The number of the first line of a ruleset file that has an `include`, or a quote without an end,
/// behind which no `include` can be read. The words are those of the lexer of `nft`: a comment ends
/// with its line, and a quoted string can hold any character but a quote. An `include` can stand
/// wherever a statement can.
fn include_line(text: &[u8]) -> Option<usize> {
    let mut at = 0;
    while let Some(first) = text.get(at) {
        let rest = &text[at..];
        let until = |end: fn(&u8) -> bool| rest.iter().position(end).unwrap_or(rest.len());
        let length = match first {
            b'#' => until(|c| *c == b'\n'),
            b'"' => rest[1..]
                .iter()
                .position(|c| *c == b'"')
                .map_or(0, |end| end + 2),
            b'a'..=b'z' | b'A'..=b'Z' | b'_' | b'.' => {
                until(|c| !(c.is_ascii_alphanumeric() || b"_./-".contains(c)))
            }
            _ => 1,
        };
        if length == 0 || &rest[..length] == b"include" {
            return Some(1 + text[..at].iter().filter(|c| **c == b'\n').count());
        }
        at += length;
    }
    None
}

/// Refuses an operator's file that can load other rules through [`load_ruleset`] than through
/// `nft -f <file>`. `nft` 1.1.3 also looks for a relative `include` in the folder of the file that
/// `-f` names, and the text on the standard input has no such folder. A pattern that matches no file
/// is no error, so the rules can be missing after an exit 0. An included file can have such a line
/// too, so any `include` is refused. Every `nft` looks in `/etc`, so nobody reads a file directly
/// there.
///
/// A path that is no regular file is refused everywhere: `nft -f` fails on a folder, and an `include`
/// of one loads nothing and exits 0. `nft` itself refuses a missing file.
fn check_includes(file: &str) -> Result<(), Failure> {
    let path = Path::new(file);
    if !matches!(fsops::kind(path), Ok(None | Some(fsops::Kind::File))) {
        return quit(
            EXIT_CANNOT,
            format!("{file} is not a regular file, so nothing is loaded"),
        );
    }
    if path.parent() == Some(Path::new("/etc")) {
        return Ok(());
    }
    let Ok(text) = fsops::read_config(path) else {
        return quit(
            EXIT_CANNOT,
            format!("cannot read {file}, so nothing is loaded"),
        );
    };
    match include_line(text.as_bytes()) {
        None => Ok(()),
        Some(line) => quit(
            EXIT_CANNOT,
            format!(
                "line {line} of {file} has an include or a quote without an end, and the file is not directly in /etc, so nothing is loaded"
            ),
        ),
    }
}

/// `load-ruleset`: loads `file`, the operator's own ruleset, and the table of each confirmed plan as
/// one `nft` transaction, as the drop-in of `nftables.service` runs it. So the `flush ruleset` of
/// the file never leaves a moment without the tables. Without a file, the operator's rules go and the
/// tables stay. The file is never changed here: `nft` includes it, with its own `include` lines.
/// [`check_includes`] refuses a file whose rules could go missing that way.
///
/// Each table ends with a rule that drops the rest ([`Ruleset::closed`]). The `load-tables` that
/// follows in the drop-in writes the table again without it.
///
/// It exits 0 only when the transaction is loaded. After any other exit, the ruleset is as before,
/// and the drop-in runs the stock command. So a table that is left out is no failure here, and
/// `load-tables` names it: a table that is not confirmed, a file that cannot be read or
/// whose text no recipe writes, and a table that `nft` refuses by itself. The lock and the folder
/// are as in [`load_tables`], with the shorter wait [`RULESET_LOCK_WAIT`].
pub fn load_ruleset(target: &dyn Target, file: Option<&str>) -> Result<(), Failure> {
    enter_write_mode();
    if let Some(file) = file {
        check_includes(file)?;
    }
    let _lock = lock_to_load(target, target.ruleset_lock_wait(), "10 seconds")?;
    let mut tables: Vec<Ruleset> = table_files(target)?
        .confirmed
        .into_iter()
        .filter_map(|(_, text)| Some(Ruleset::closed(&text.ok()?)))
        .collect();
    let load =
        |tables: &[Ruleset]| runner::load_rules(target, Ruleset::with_operator_file(file, tables));
    if load(&tables) {
        return Ok(());
    }
    // One bad table must not keep the others out.
    let all = tables.len();
    tables.retain(|table| runner::test_rules(target, table.alone()));
    if tables.len() < all && load(&tables) {
        return Ok(());
    }
    quit(
        EXIT_CANNOT,
        "nft did not load the ruleset, so nothing is changed",
    )
}

#[cfg(test)]
mod by_hand_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::collections::{BTreeSet, HashMap, VecDeque};
    use std::fmt::Write as _;
    use std::io;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::sync::atomic::{AtomicU32, Ordering};

    use protocol::facts::Fact;
    use protocol::parse::approvers::ApproversError;
    use protocol::recipe::{
        self, DROP_IN_NAME, DROP_IN_TEXT, NFTABLES_DROP_IN, firewall_rules, table_file_text,
    };
    use protocol::tables::Program;
    use sha2::{Digest, Sha256};

    use crate::run::{Output, RunError};
    use crate::saved::private_folder;
    use crate::signature::{SigEnv, testing};
    use crate::skip::skip;
    use crate::tries::RETRY_TIME;
    use crate::way_in;

    pub(super) const P: &str = "p1";
    const SSH: &str = "ssh_disable_password_login";

    /// How a fake program ends.
    #[derive(Clone)]
    pub(super) enum Reply {
        /// The exit code and the standard output.
        Exit(i32, String),
        /// The exit code and the standard error. The standard output is empty.
        Error(i32, String),
        Missing,
    }

    /// What happens on the machine when a program is called.
    type Hook = fn(&Fake);

    /// Whether the answer of a guard to a call comes back.
    type Answers = fn(&recipe::Call) -> bool;

    /// A machine in a temporary folder with a fake program runner. A program with no reply exits
    /// 0 and prints nothing. A program with several replies gives them in order, the last one
    /// again and again.
    pub(super) struct Fake {
        root: PathBuf,
        replies: RefCell<HashMap<String, VecDeque<Reply>>>,
        facts: RefCell<HashMap<String, VecDeque<String>>>,
        calls: RefCell<Vec<String>>,
        inputs: RefCell<Vec<String>>,
        cgroup: Option<String>,
        /// In a service with a guard: whether the answer of the guard to a call comes back. The call has
        /// its effect all the same.
        guard: Option<(Kind, Answers)>,
        /// Whether the guard makes the next call.
        asked: Cell<bool>,
        wait: Duration,
        first_lock: Option<FirstLock>,
        load_wait: Duration,
        ruleset_wait: Duration,
        /// The pauses that the helper asked for. None of them takes time.
        pauses: RefCell<Vec<Duration>>,
        /// How far a run of `nft` moves the clock of [`Target::instant`] on.
        nft_time: Duration,
        /// The clock of [`Target::instant`]. Only a pause and a run of `nft` move it on.
        clock: Cell<Instant>,
        /// The time that is left for new tries of the listings.
        retry_time: Cell<Duration>,
        mounts: Option<String>,
        /// Why the service cannot see a file of the SSH configuration.
        out_of_sight: Option<String>,
        hosts: Vec<Vec<u8>>,
        approvers: Result<Vec<u8>, ApproversError>,
        now: u64,
        /// The values that the clock gives first, one for each read, before `now`.
        ticks: RefCell<VecDeque<u64>>,
        /// What happens on the machine when a program is called, once for each command.
        hooks: RefCell<HashMap<String, Hook>>,
        /// The machine behind the programs, for [`calls_and_files_are_those_of_the_old_list`].
        live: RefCell<Option<Live>>,
        family: Option<Family>,
        owner: (u32, u32),
    }

    /// A machine whose accounts, tables and units answer as the calls before left them, and which
    /// can make one call fail.
    struct Live {
        /// The letter of `passwd -S` and field 8 of `getent shadow` for the account `admin`.
        letter: String,
        expiry: String,
        /// The loaded tables and units.
        tables: BTreeSet<String>,
        units: BTreeSet<String>,
        /// The number of syncs before each call and each read of a fact.
        syncs: Vec<usize>,
        /// The sshd drop-in at each of them ([`by_hand_tests::file`]).
        drop_ins: Vec<Option<String>>,
        /// The number of the call that fails, and how.
        fault: Option<(usize, Reply)>,
    }

    impl Live {
        fn new(letter: &str, expiry: &str) -> Self {
            Self {
                letter: letter.to_string(),
                expiry: expiry.to_string(),
                tables: BTreeSet::new(),
                units: BTreeSet::new(),
                syncs: Vec::new(),
                drop_ins: Vec::new(),
                fault: None,
            }
        }

        /// Counts a call or a read of a fact, and gives the reply of the one that fails.
        fn turn(&mut self, drop_in: &Path) -> Option<Reply> {
            let number = self.syncs.len();
            self.drop_ins.push(by_hand_tests::file(drop_in));
            self.syncs.push(fsops::sync_log::paths().len());
            let (at, reply) = self.fault.as_ref()?;
            (*at == number).then(|| reply.clone())
        }

        /// The reply of the command after its effect, or `None` for a command with no state.
        fn reply(&mut self, key: &str, input: &str) -> Option<Reply> {
            let done = |ok: bool| Some(Reply::Exit(i32::from(!ok), String::new()));
            let says = |text: String| Some(Reply::Exit(0, text));
            let words: Vec<&str> = key.split(' ').collect();
            match words[..] {
                ["usermod", "-L", "-e", day, _] => {
                    (self.letter, self.expiry) = ("L".to_string(), day.to_string());
                    done(true)
                }
                ["usermod", "-U", _] => {
                    self.letter = "P".to_string();
                    done(true)
                }
                ["passwd", "-d", _] => {
                    self.letter = "NP".to_string();
                    done(true)
                }
                ["chage", "-E", day, _] => {
                    self.expiry = if day == "-1" { "" } else { day }.to_string();
                    done(true)
                }
                ["passwd", "-S", name] => {
                    says(format!("{name} {} 2026-01-01 0 99999 7 -1", self.letter))
                }
                ["getent", "shadow", name] => {
                    says(format!("{name}:x:20000:0:99999:7::{}:", self.expiry))
                }
                ["nft", "-f", "-"] => {
                    for line in input.lines() {
                        if let Some(name) = line.strip_prefix("table inet ") {
                            self.tables.insert(name.trim_end_matches(" {").to_string());
                        }
                    }
                    done(true)
                }
                ["nft", "list", "table", "inet", name] => done(self.tables.contains(name)),
                ["nft", "delete", "table", "inet", name] => done(self.tables.remove(name)),
                ["nft", "list", "tables"] => {
                    let lines: Vec<_> = self
                        .tables
                        .iter()
                        .map(|t| format!("table inet {t}"))
                        .collect();
                    says(lines.join("\n"))
                }
                ["systemd-run", unit, ..] => {
                    let unit = unit.strip_prefix("--unit=").unwrap();
                    let unit = unit.strip_suffix(".service").unwrap_or(unit);
                    self.units.insert(format!("{unit}.timer"));
                    done(true)
                }
                // systemctl exits 5 for a unit that is not loaded.
                ["systemctl", "stop", unit] if !self.units.remove(unit) => {
                    Some(Reply::Exit(5, String::new()))
                }
                ["systemctl", "show", "-p", "LoadState", "--value", unit] => says(
                    if self.units.contains(unit) {
                        "loaded"
                    } else {
                        "not-found"
                    }
                    .to_string(),
                ),
                _ => None,
            }
        }
    }

    impl Fake {
        fn new(name: &str) -> Self {
            // A link on the path of the temporary folder would make the helper refuse every file
            // under it, so the folder is resolved first. The number lets a test run a second time
            // beside itself.
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
                "seawall-helper-write-{name}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            // The write modes set this mask for the whole process, so every test has it.
            fsops::private_umask();
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(root.join("sshd_config.d")).unwrap();
            std::fs::create_dir_all(root.join("accounts")).unwrap();
            Self {
                root,
                replies: RefCell::new(HashMap::from([
                    (
                        ENABLED.to_string(),
                        VecDeque::from([Reply::Exit(0, "enabled".to_string())]),
                    ),
                    (
                        DROP_INS.to_string(),
                        VecDeque::from([Reply::Exit(0, NFTABLES_DROP_IN.to_string())]),
                    ),
                ])),
                facts: RefCell::new(HashMap::new()),
                calls: RefCell::new(Vec::new()),
                inputs: RefCell::new(Vec::new()),
                cgroup: Some("0::/user.slice/user-1000.slice/session-1.scope\n".to_string()),
                guard: None,
                asked: Cell::new(false),
                wait: Duration::from_millis(300),
                first_lock: None,
                load_wait: Duration::from_millis(300),
                ruleset_wait: Duration::from_millis(300),
                pauses: RefCell::new(Vec::new()),
                nft_time: Duration::ZERO,
                clock: Cell::new(Instant::now()),
                retry_time: Cell::new(RETRY_TIME),
                mounts: Some(mounts(&["/", "/proc", "/var"])),
                out_of_sight: None,
                hosts: vec![testing::host_key_file(testing::HOST)],
                approvers: Ok(testing::approvers("alice", testing::APPROVER)),
                now: testing::NOW,
                ticks: RefCell::new(VecDeque::new()),
                hooks: RefCell::new(HashMap::new()),
                live: RefCell::new(None),
                family: Some(Family::Debian),
                owner: (
                    rustix::process::getuid().as_raw(),
                    rustix::process::getgid().as_raw(),
                ),
            }
        }

        /// Runs `hook` at the next call of `command`, before its reply.
        fn on(self, command: &str, hook: Hook) -> Self {
            self.hooks.borrow_mut().insert(command.to_string(), hook);
            self
        }

        fn tables(&self) -> PathBuf {
            self.root.join("nftables")
        }

        pub(super) fn table_file(&self) -> PathBuf {
            self.tables().join("seawall-p1.nft")
        }

        fn mark(&self) -> PathBuf {
            self.tables().join("seawall-p1.mark")
        }

        /// The text of the mark, or `None` without one.
        fn mark_text(&self) -> Option<String> {
            fsops::exists(&self.mark()).then(|| text(&self.mark()))
        }

        fn tables_lock(&self) -> PathBuf {
            self.root.join(".lock")
        }

        /// The folder of the table files with these files.
        fn with_tables(self, files: &[(&str, &str)]) -> Self {
            std::fs::create_dir_all(self.tables()).unwrap();
            chmod(&self.tables(), 0o755);
            for (name, text) in files {
                std::fs::write(self.tables().join(name), text).unwrap();
                chmod(&self.tables().join(name), 0o644);
            }
            self
        }

        /// A mark of a confirmed plan for each plan id.
        fn with_marks(self, plan_ids: &[&str]) -> Self {
            let marks: Vec<_> = plan_ids
                .iter()
                .map(|id| (format!("seawall-{id}.mark"), CONFIRMED))
                .collect();
            let marks: Vec<_> = marks.iter().map(|(n, t)| (n.as_str(), *t)).collect();
            self.with_tables(&marks)
        }

        fn called(&self, command: &str) -> bool {
            self.calls.borrow().iter().any(|c| c == command)
        }

        fn reply(self, command: &str, replies: &[(i32, &str)]) -> Self {
            self.replies.borrow_mut().insert(
                command.to_string(),
                replies
                    .iter()
                    .map(|&(c, o)| Reply::Exit(c, o.to_string()))
                    .collect(),
            );
            self
        }

        fn missing(self, command: &str) -> Self {
            self.replies
                .borrow_mut()
                .insert(command.to_string(), VecDeque::from([Reply::Missing]));
            self
        }

        pub(super) fn fact(self, key: &str, values: &[&str]) -> Self {
            self.facts.borrow_mut().insert(
                key.to_string(),
                values.iter().map(|v| v.to_string()).collect(),
            );
            self
        }

        fn next(&self, key: &str) -> Reply {
            let mut replies = self.replies.borrow_mut();
            match replies.get_mut(key) {
                Some(list) if list.len() > 1 => list.pop_front().unwrap(),
                Some(list) => list[0].clone(),
                None => Reply::Exit(0, String::new()),
            }
        }

        fn call(&self, program: Program, args: &[&str]) -> Reply {
            let key = std::iter::once(program.name())
                .chain(args.iter().copied())
                .collect::<Vec<_>>()
                .join(" ");
            let systemd = matches!(program, Program::Systemctl | Program::SystemdRun);
            assert!(
                self.asked.replace(false) || !systemd || self.guard.is_none(),
                "{key} went past the guard"
            );
            // systemd-run must find the saved state complete.
            if program == Program::SystemdRun {
                let saved = self.saved().join("step").exists();
                self.calls
                    .borrow_mut()
                    .push(format!("{key} [saved={saved}]"));
            } else {
                self.calls.borrow_mut().push(key.clone());
            }
            if program == Program::Nft {
                self.clock.set(self.clock.get() + self.nft_time);
            }
            let hook = self.hooks.borrow_mut().remove(&key);
            if let Some(hook) = hook {
                hook(self);
            }
            if let Some(live) = self.live.borrow_mut().as_mut() {
                let inputs = self.inputs.borrow();
                let input = inputs.last().map_or("", String::as_str);
                if let Some(reply) = live
                    .turn(&self.drop_in())
                    .or_else(|| live.reply(&key, input))
                {
                    return reply;
                }
            }
            self.next(&key)
        }

        fn calls(&self) -> Vec<String> {
            self.calls.borrow().clone()
        }

        fn state(&self) -> PathBuf {
            self.root.join("state")
        }

        /// The folder of the state of a kind.
        fn kind(&self, kind: Kind) -> PathBuf {
            self.state().join(kind.folder())
        }

        /// The path of this name in the first kind that has it, else in the kind `ssh`.
        fn in_a_kind(&self, name: &str) -> PathBuf {
            Kind::ALL
                .map(|kind| self.kind(kind).join(name))
                .into_iter()
                .find(|path| fsops::exists_or_link(path))
                .unwrap_or_else(|| self.kind(Kind::Ssh).join(name))
        }

        /// The saved state of the plan, whatever its kind. It exists when one kind has it.
        fn saved(&self) -> PathBuf {
            self.in_a_kind(P)
        }

        /// The temporary folder of the plan, beside its saved state when there is one.
        fn tmp(&self) -> PathBuf {
            let tmp = self.in_a_kind(".p1.new");
            if tmp.exists() {
                return tmp;
            }
            self.saved().with_file_name(".p1.new")
        }

        /// The folder of the used nonces, whatever its kind.
        fn signed(&self) -> PathBuf {
            self.in_a_kind(SIGNED_DIR)
        }

        fn pending(&self) -> PathBuf {
            self.root.join("pending")
        }

        /// The name of the plan for `pending` in a kind.
        fn name(&self, kind: Kind) -> PathBuf {
            self.pending().join(kind.folder()).join(P)
        }

        /// The kinds that list the plan for `pending`.
        fn listed(&self) -> Vec<Kind> {
            let mut kinds = Kind::ALL.to_vec();
            kinds.retain(|kind| fsops::exists_or_link(&self.name(*kind)));
            kinds
        }

        /// A name of the plan in a kind, as a run that was cut off leaves it.
        fn with_name(self, kind: Kind) -> Self {
            std::fs::create_dir_all(self.name(kind).parent().unwrap()).unwrap();
            std::fs::write(self.name(kind), "").unwrap();
            self
        }

        pub(super) fn drop_in(&self) -> PathBuf {
            self.root.join("sshd_config.d").join(DROP_IN_NAME)
        }

        /// A saved state of the plan with its name, as an apply leaves it, in the kind of its step.
        fn with_saved(self, files: &[(&str, &str)]) -> Self {
            let step = files.iter().find(|(name, _)| *name == "step");
            let kind = match step.map(|(_, line)| line.trim_start()) {
                Some(line) if line.starts_with("account") => Kind::Account,
                Some(line) if line.starts_with("firewall") => Kind::Firewall,
                _ => Kind::Ssh,
            };
            self.with_saved_in(kind, files)
        }

        fn with_saved_in(self, kind: Kind, files: &[(&str, &str)]) -> Self {
            let saved = self.kind(kind).join(P);
            std::fs::create_dir_all(&saved).unwrap();
            for (name, text) in files {
                std::fs::write(saved.join(name), text).unwrap();
            }
            // An apply of the firewall kind also keeps the signed block of its step.
            if kind == Kind::Firewall && files.contains(&FW_SAVED[0]) {
                std::fs::write(saved.join("block"), firewall_block().1).unwrap();
            }
            self.with_name(kind)
        }
    }

    impl Drop for Fake {
        fn drop(&mut self) {
            // A test can have taken the write permission of the folder.
            if self.tables().is_dir() && !fsops::is_link(&self.tables()) {
                chmod(&self.tables(), 0o755);
            }
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    pub(super) fn chmod(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Whether the test runs as root, for which a folder with no write permission takes writes.
    fn is_root() -> bool {
        rustix::process::getuid().is_root()
    }

    impl SigEnv for Fake {
        fn host_key_files(&self) -> Vec<Vec<u8>> {
            self.hosts.clone()
        }

        fn approvers_file(&self) -> Result<Vec<u8>, ApproversError> {
            self.approvers.clone()
        }

        fn now(&self) -> u64 {
            self.ticks.borrow_mut().pop_front().unwrap_or(self.now)
        }
    }

    impl Target for Fake {
        fn family(&self) -> Option<Family> {
            self.family
        }

        fn capture(&self, program: Program, args: &[&str]) -> Result<Output, RunError> {
            match self.call(program, args) {
                Reply::Exit(code, out) => Ok(Output::new(Some(code), out.into_bytes())),
                Reply::Error(code, _) => Ok(Output::new(Some(code), Vec::new())),
                Reply::Missing => Err(RunError(io::Error::from(io::ErrorKind::NotFound))),
            }
        }

        fn run_with_stderr(
            &self,
            program: Program,
            args: &[&str],
        ) -> Result<(Output, Vec<u8>), RunError> {
            match self.call(program, args) {
                Reply::Exit(code, out) => {
                    Ok((Output::new(Some(code), out.into_bytes()), Vec::new()))
                }
                Reply::Error(code, text) => {
                    Ok((Output::new(Some(code), Vec::new()), text.into_bytes()))
                }
                Reply::Missing => Err(RunError(io::Error::from(io::ErrorKind::NotFound))),
            }
        }

        fn status(&self, program: Program, args: &[&str]) -> Result<Option<i32>, RunError> {
            match self.call(program, args) {
                Reply::Exit(code, _) | Reply::Error(code, _) => Ok(Some(code)),
                Reply::Missing => Err(RunError(io::Error::from(io::ErrorKind::NotFound))),
            }
        }

        fn status_with_input(
            &self,
            program: Program,
            args: &[&str],
            input: &[u8],
        ) -> Result<Option<i32>, RunError> {
            self.inputs
                .borrow_mut()
                .push(String::from_utf8(input.to_vec()).unwrap());
            self.status(program, args)
        }

        fn state_dir(&self) -> PathBuf {
            self.state()
        }

        fn pending_dir(&self) -> PathBuf {
            self.pending()
        }

        fn drop_in_dir(&self) -> PathBuf {
            self.root.join("sshd_config.d")
        }

        fn account_dir(&self) -> PathBuf {
            self.root.join("accounts")
        }

        fn tables_dir(&self) -> PathBuf {
            self.tables()
        }

        fn owner(&self, _: Kind) -> (u32, u32) {
            self.owner
        }

        fn read_fact(&self, fact: Fact, argument: Option<&str>) -> String {
            let key = match argument {
                Some(a) => format!("{} {a}", fact.name()),
                None => fact.name().to_string(),
            };
            self.calls.borrow_mut().push(format!("fact {key}"));
            if self
                .live
                .borrow_mut()
                .as_mut()
                .and_then(|live| live.turn(&self.drop_in()))
                .is_some()
            {
                return String::new();
            }
            let mut facts = self.facts.borrow_mut();
            match facts.get_mut(&key) {
                Some(list) if list.len() > 1 => list.pop_front().unwrap(),
                Some(list) => list[0].clone(),
                None => String::new(),
            }
        }

        fn self_cgroup(&self) -> Option<String> {
            self.cgroup.clone()
        }

        fn ask_guard(&self, call: &recipe::Call) -> Option<Result<Output, String>> {
            self.guard.map(|(kind, answers)| {
                way_in::guard_words(kind, call).ok_or("the guard has no such call")?;
                let words = call.words();
                let words: Vec<&str> = words.iter().map(String::as_str).collect();
                self.asked.set(true);
                let result = self.capture(call.program(), &words);
                let result = result.map_err(|e| e.to_string());
                result.and_then(|output| answers(call).then_some(output).ok_or("cut".to_string()))
            })
        }

        fn mounts(&self) -> Option<String> {
            self.mounts.clone()
        }

        fn ssh_config_in_sight(&self) -> Result<(), String> {
            self.out_of_sight.clone().map_or(Ok(()), Err)
        }

        fn lock_wait(&self) -> Duration {
            self.wait
        }

        fn first_lock(&self) -> Option<&FirstLock> {
            self.first_lock.as_ref()
        }

        fn load_lock_wait(&self) -> Duration {
            self.load_wait
        }

        fn ruleset_lock_wait(&self) -> Duration {
            self.ruleset_wait
        }

        fn pause(&self, time: Duration) {
            self.pauses.borrow_mut().push(time);
            self.clock.set(self.clock.get() + time);
        }

        fn instant(&self) -> Instant {
            self.clock.get()
        }

        fn retry_time(&self) -> &Cell<Duration> {
            &self.retry_time
        }
    }

    /// A `/proc/1/mountinfo` with a mount at each of these paths.
    fn mounts(at: &[&str]) -> String {
        at.iter()
            .map(|at| format!("36 35 98:0 / {at} rw,noatime master:1 - ext4 /dev/root rw\n"))
            .collect()
    }

    /// Takes the lock file at `path`, as another run of the helper does.
    fn hold(path: &Path) -> OwnedFd {
        let fd = fsops::open_lock(path).unwrap();
        fsops::lock(&fd).unwrap();
        fd
    }

    fn lock_reason(path: &Path) -> String {
        format!(
            "another run of the helper held {} until the 60 seconds of the wait ended",
            path.display()
        )
    }

    fn words(w: &[&str]) -> Vec<String> {
        w.iter().map(|s| s.to_string()).collect()
    }

    fn fail(code: i32, reason: &str) -> Result<(), Failure> {
        Err(Failure {
            code,
            reason: reason.to_string(),
        })
    }

    /// The standard input of a signed `apply` of the call, with a nonce of its own, so that a
    /// test can apply the same plan id again on one fake.
    fn signed_call(step: StepType, words: &[String], delay: Option<u32>) -> Vec<u8> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let block = testing::with_recipe(protocol::plan_block::PlanBlock {
            step,
            args: words.to_vec(),
            nonce: format!("{:032x}", NEXT.fetch_add(1, Ordering::Relaxed)),
            ..testing::block(delay.map(u64::from))
        });
        testing::input(&block, testing::APPROVER)
    }

    /// `apply` of the call with a signed plan block of its own on standard input.
    fn apply_call(
        fake: &Fake,
        step: StepType,
        words: &[String],
        delay: Option<u32>,
    ) -> Result<(), Failure> {
        let input = signed_call(step, words, delay);
        apply(fake, step, words, P, delay, &input)
    }

    fn apply_ssh(fake: &Fake, delay: Option<u32>) -> Result<(), Failure> {
        apply_call(fake, StepType::SshDisablePasswordLogin, &[], delay)
    }

    fn apply_account(fake: &Fake, delay: Option<u32>) -> Result<(), Failure> {
        apply_call(fake, StepType::AccountLock, &words(&["admin"]), delay)
    }

    fn apply_firewall(fake: &Fake, addresses: &str) -> Result<(), Failure> {
        apply_call(
            fake,
            StepType::FirewallRestrictPort,
            &words(&["22", addresses]),
            None,
        )
    }

    pub(super) fn text(path: &Path) -> String {
        std::fs::read_to_string(path).unwrap()
    }

    const ENABLED: &str = "systemctl is-enabled seawall-firewall.service";
    const DROP_INS: &str = "systemctl show -p DropInPaths --value nftables.service";
    const RELOAD: &str = "systemctl try-reload-or-restart ssh.service";
    const STOP_TIMER: &str = "systemctl stop seawall-reverse-p1.timer";
    const STOP_SERVICE: &str = "systemctl stop seawall-reverse-p1.service";
    const LIST: &str = "nft list tables";
    const FIND: &str = "nft list table inet seawall-p1";
    const DELETE: &str = "nft delete table inet seawall-p1";
    const LOADED: (i32, &str) = (0, "table inet seawall-p1");
    /// The reason of an undo that leaves the table.
    const STAYS: &str = "nft delete table failed, so Seawall's rules are still loaded in the table \
        inet seawall-p1. To remove them, run \"/usr/local/sbin/seawall-helper reverse p1\" as root. \
        The saved state stays";
    /// The reason of an undo that cannot list the tables, from the reason of the listing.
    fn can_stay(why: &str) -> String {
        format!(
            "{why}, so Seawall's rules can still be loaded in the table inet seawall-p1. To remove \
             them, run \"/usr/local/sbin/seawall-helper reverse p1\" as root. The saved state stays"
        )
    }
    const LOAD_TIMER: &str = "systemctl show -p LoadState --value seawall-reverse-p1.timer";
    const MAIN_PID: &str = "systemctl show -p MainPID --value seawall-reverse-p1.service";
    const SYSTEMD_RUN: &str = "systemd-run --unit=seawall-reverse-p1 --on-active=300s \
        --timer-property=AccuracySec=1s --timer-property=RemainAfterElapse=no --collect \
        /usr/local/sbin/seawall-helper reverse p1";
    /// The same calls for the SSH fix, whose undo is an installed service.
    const STOP_SSH_TIMER: &str = "systemctl stop seawall-undo-ssh@p1.timer";
    const STOP_SSH: &str = "systemctl stop seawall-undo-ssh@p1.service";
    const LOAD_SSH_TIMER: &str = "systemctl show -p LoadState --value seawall-undo-ssh@p1.timer";
    const LOAD_SSH: &str = "systemctl show -p LoadState --value seawall-undo-ssh@p1.service";
    const SSH_RUN: &str = "systemd-run --unit=seawall-undo-ssh@p1.service --on-active=300s \
        --timer-property=AccuracySec=1s --timer-property=RemainAfterElapse=no --collect";
    /// The same calls for the firewall fix.
    const STOP_UNDO_TIMER: &str = "systemctl stop seawall-undo-firewall@p1.timer";
    const STOP_UNDO: &str = "systemctl stop seawall-undo-firewall@p1.service";
    const LOAD_UNDO_TIMER: &str =
        "systemctl show -p LoadState --value seawall-undo-firewall@p1.timer";
    const LOAD_UNDO: &str = "systemctl show -p LoadState --value seawall-undo-firewall@p1.service";
    const UNDO_RUN: &str = "systemd-run --unit=seawall-undo-firewall@p1.service --on-active=300s \
        --timer-property=AccuracySec=1s --timer-property=RemainAfterElapse=no --collect";

    /// The calls of [`STOP_TIMER`] and [`LOAD_TIMER`] for a plan of the kind.
    fn timer_calls(kind: Kind) -> [&'static str; 2] {
        match kind {
            Kind::Firewall => [STOP_UNDO_TIMER, LOAD_UNDO_TIMER],
            Kind::Ssh => [STOP_SSH_TIMER, LOAD_SSH_TIMER],
            Kind::Account => [STOP_TIMER, LOAD_TIMER],
        }
    }

    const TIMER_CGROUP: &str = "0::/system.slice/seawall-reverse-p1.service\n";

    /// The call without a kind, as root by hand.
    fn confirm(target: &dyn Target, plan_id: &str) -> Result<(), Failure> {
        super::confirm(target, None, plan_id)
    }

    /// The call without a kind, as root by hand and by the timer of an account fix.
    fn reverse(target: &dyn Target, plan_id: &str) -> Result<(), Failure> {
        super::reverse(target, None, plan_id)
    }

    fn undo_firewall(target: &dyn Target, plan_id: &str) -> Result<(), Failure> {
        undo(target, Kind::Firewall, plan_id)
    }

    /// The undo that the timer of the plan starts.
    fn by_the_timer(fake: &mut Fake) -> Result<(), Failure> {
        for kind in [Kind::Ssh, Kind::Firewall] {
            if fsops::exists_or_link(&fake.kind(kind).join(P)) {
                return undo(fake, kind, P);
            }
        }
        fake.cgroup = Some(TIMER_CGROUP.to_string());
        reverse(fake, P)
    }
    const PASSWD_P: &str = "admin P 2026-01-01 0 99999 7 -1";
    const PASSWD_L: &str = "admin L 2026-01-01 0 99999 7 -1";
    const SHADOW_NEVER: &str = "admin:x:20000:0:99999:7:::";
    const SHADOW_1: &str = "admin:!x:20000:0:99999:7::1:";

    // --- apply ----------------------------------------------------------------------------------

    /// The faults: a fix is accepted for a configuration that the service sees only in part, or its undo
    /// stops there.
    #[test]
    fn an_include_out_of_sight_stops_an_apply_and_no_undo() {
        let why = "sshd reads a place that the service cannot see";
        let mut fake = Fake::new("ssh-sight").fact("ssh_password_login", &["disabled"]);
        fake.out_of_sight = Some(why.to_string());
        assert_eq!(apply_ssh(&fake, Some(300)), fail(1, why));
        assert_eq!(fake.calls(), [LOAD_SSH_TIMER]);
        assert!(!fake.saved().exists() && !fake.drop_in().exists());
        fake.out_of_sight = None;
        assert_eq!(apply_ssh(&fake, Some(300)), Ok(()));
        fake.out_of_sight = Some(why.to_string());
        assert_eq!(undo(&fake, Kind::Ssh, "p1"), Ok(()));
        assert!(!fake.drop_in().exists());
    }

    #[test]
    fn apply_ssh_saves_then_schedules_then_steps() {
        let fake = Fake::new("ssh-ok").fact("ssh_password_login", &["disabled"]);
        assert_eq!(apply_ssh(&fake, Some(300)), Ok(()));
        assert_eq!(
            fake.calls(),
            [
                LOAD_SSH_TIMER.to_string(),
                format!("{SSH_RUN} [saved=true]"),
                "sshd -t".to_string(),
                "fact ssh_password_login".to_string(),
                "systemctl try-reload-or-restart ssh.service".to_string(),
            ]
        );
        assert_eq!(text(&fake.saved().join("step")), format!("{SSH}\n"));
        // No drop-in before the step, so no copy.
        assert!(!fake.saved().join("sshd_conf").exists());
        assert_eq!(
            text(&fake.drop_in()),
            "PasswordAuthentication no\nKbdInteractiveAuthentication no\n\
             ChallengeResponseAuthentication no\n"
        );
        // The check ssh-dropin-perms finds a drop-in with a mode over 0600.
        let meta = std::fs::metadata(fake.drop_in()).unwrap();
        assert_eq!(meta.permissions().mode() & 0o7777, 0o600);
        assert!(
            !fake
                .root
                .join("sshd_config.d")
                .join(fsops::temporary_name(DROP_IN_NAME))
                .exists()
        );
        let state = std::fs::metadata(fake.state()).unwrap();
        assert_eq!(state.permissions().mode() & 0o7777, 0o700);
        let saved = std::fs::metadata(fake.saved()).unwrap();
        assert_eq!(saved.permissions().mode() & 0o7777, 0o700);
        assert!(!fake.tmp().exists());
    }

    #[test]
    fn apply_ssh_copies_a_prior_drop_in_with_its_mode_and_times() {
        let fake = Fake::new("ssh-copy").fact("ssh_password_login", &["disabled"]);
        std::fs::write(fake.drop_in(), "PasswordAuthentication yes\n").unwrap();
        std::fs::set_permissions(fake.drop_in(), std::fs::Permissions::from_mode(0o640)).unwrap();
        let before = std::fs::metadata(fake.drop_in()).unwrap();
        // A stale temporary file from a killed run is replaced.
        std::fs::write(
            fake.root
                .join("sshd_config.d")
                .join(fsops::temporary_name(DROP_IN_NAME)),
            "x",
        )
        .unwrap();
        assert_eq!(apply_ssh(&fake, None), Ok(()));
        let copy = fake.saved().join("sshd_conf");
        assert_eq!(text(&copy), "PasswordAuthentication yes\n");
        let meta = std::fs::metadata(&copy).unwrap();
        assert_eq!(meta.permissions().mode() & 0o7777, 0o640);
        assert_eq!(meta.mtime(), before.mtime());
        assert_eq!(meta.mtime_nsec(), before.mtime_nsec());
        assert_eq!(meta.uid(), before.uid());
        assert!(text(&fake.drop_in()).starts_with("PasswordAuthentication no"));
        // The new file does not take the mode of the file that it replaces.
        let meta = std::fs::metadata(fake.drop_in()).unwrap();
        assert_eq!(meta.permissions().mode() & 0o7777, 0o600);
    }

    #[test]
    fn apply_ssh_refuses_a_drop_in_that_is_a_link() {
        let fake = Fake::new("ssh-link");
        std::fs::write(fake.root.join("elsewhere"), "x").unwrap();
        symlink(fake.root.join("elsewhere"), fake.drop_in()).unwrap();
        let reason = format!("{} is not a regular file", fake.drop_in().display());
        assert_eq!(apply_ssh(&fake, None), fail(1, &reason));
        assert!(!fake.saved().exists());
        assert!(!fake.tmp().exists());
    }

    /// The fault: an `apply` that its timer cannot undo. The service of the undo cannot give a file to
    /// another account, so the drop-in of one would not come back.
    #[test]
    fn a_drop_in_of_another_owner_is_not_kept() {
        let mut fake = Fake::new("ssh-owner");
        std::fs::write(fake.drop_in(), YES).unwrap();
        let (uid, gid) = fake.owner;
        let action = Action::Keep(recipe::Keep::DropIn);
        let id = PlanId::new(P).unwrap();
        for owner in [(uid + 1, gid), (uid, gid + 1)] {
            fake.owner = owner;
            let plan = Plan::new(&fake, Kind::Ssh, &id);
            let why = format!(
                "{} does not belong to root:root, so the undo could not put it back",
                fake.drop_in().display()
            );
            assert_eq!(plan.perform(std::slice::from_ref(&action)), Err(why));
        }
    }

    #[test]
    fn a_failed_ssh_step_is_restored() {
        let fake = Fake::new("ssh-restore").reply("sshd -t", &[(1, ""), (0, "")]);
        std::fs::write(fake.drop_in(), "old\n").unwrap();
        assert_eq!(
            apply_ssh(&fake, Some(300)),
            fail(
                1,
                "sshd -t refused the configuration. The state is restored"
            )
        );
        assert_eq!(text(&fake.drop_in()), "old\n");
        assert!(!fake.saved().exists());
        assert!(
            !fake
                .root
                .join("sshd_config.d")
                .join(fsops::temporary_name(DROP_IN_NAME))
                .exists()
        );
        let calls = fake.calls();
        assert_eq!(
            calls[calls.len() - 3..],
            [
                "sshd -t",
                "systemctl try-reload-or-restart ssh.service",
                "systemctl stop seawall-undo-ssh@p1.timer",
            ]
        );
    }

    #[test]
    fn a_failed_ssh_step_with_no_prior_drop_in_removes_it() {
        let fake = Fake::new("ssh-remove").fact("ssh_password_login", &["enabled"]);
        assert_eq!(
            apply_ssh(&fake, None),
            fail(
                1,
                "ssh_password_login is enabled after the step, not disabled. The state is restored"
            )
        );
        assert!(!fake.drop_in().exists());
        let fake = Fake::new("ssh-unreadable");
        assert_eq!(
            apply_ssh(&fake, None),
            fail(
                1,
                "ssh_password_login is unreadable after the step, not disabled. The state is restored"
            )
        );
    }

    #[test]
    fn apply_account_saves_the_letter_and_the_expiry() {
        let fake = Fake::new("account-ok")
            .reply("passwd -S admin", &[(0, PASSWD_P), (0, PASSWD_L)])
            .reply("getent shadow admin", &[(0, SHADOW_NEVER), (0, SHADOW_1)]);
        assert_eq!(apply_account(&fake, Some(300)), Ok(()));
        assert_eq!(
            fake.calls(),
            [
                LOAD_TIMER.to_string(),
                "getent passwd admin".to_string(),
                "passwd -S admin".to_string(),
                "getent shadow admin".to_string(),
                format!("{SYSTEMD_RUN} [saved=true]"),
                "usermod -L -e 1 admin".to_string(),
                "passwd -S admin".to_string(),
                "getent shadow admin".to_string(),
            ]
        );
        assert_eq!(text(&fake.saved().join("step")), "account_lock admin\n");
        assert_eq!(text(&fake.saved().join("status")), "P\n");
        assert_eq!(text(&fake.saved().join("expire")), "\n");
    }

    #[test]
    fn apply_account_reasons() {
        let fake = Fake::new("account-absent").reply("getent passwd admin", &[(2, "")]);
        assert_eq!(
            apply_account(&fake, None),
            fail(1, "the account admin does not exist")
        );
        let fake = Fake::new("account-getent").reply("getent passwd admin", &[(1, "")]);
        assert_eq!(apply_account(&fake, None), fail(1, "getent failed"));
        let fake = Fake::new("account-passwd").reply("passwd -S admin", &[(0, "admin X")]);
        assert_eq!(
            apply_account(&fake, None),
            fail(1, "passwd -S failed or printed an unexpected form")
        );
        assert!(!fake.saved().exists());
        assert!(!fake.tmp().exists());
        let fake = Fake::new("account-shadow")
            .reply("passwd -S admin", &[(0, PASSWD_P)])
            .reply("getent shadow admin", &[(2, "")]);
        assert_eq!(
            apply_account(&fake, None),
            fail(1, "cannot read the expiry date")
        );
        // The step's own checks, each restored.
        let fake = Fake::new("account-usermod")
            .reply("passwd -S admin", &[(0, PASSWD_P)])
            .reply("getent shadow admin", &[(0, SHADOW_NEVER)])
            .reply("usermod -L -e 1 admin", &[(1, "")]);
        assert_eq!(
            apply_account(&fake, None),
            fail(1, "usermod -L -e 1 failed. The state is restored")
        );
        let fake = Fake::new("account-letter")
            .reply("passwd -S admin", &[(0, PASSWD_P)])
            .reply("getent shadow admin", &[(0, SHADOW_NEVER)]);
        assert_eq!(
            apply_account(&fake, None),
            fail(
                1,
                "passwd -S does not give L after usermod -L -e 1. The state is restored"
            )
        );
        let fake = Fake::new("account-expiry")
            .reply(
                "passwd -S admin",
                &[(0, PASSWD_P), (0, PASSWD_L), (0, PASSWD_P)],
            )
            .reply("getent shadow admin", &[(0, SHADOW_NEVER)]);
        assert_eq!(
            apply_account(&fake, None),
            fail(
                1,
                "the expiry date is not 1 after usermod -L -e 1. The state is restored"
            )
        );
        assert!(fake.calls().contains(&"usermod -U admin".to_string()));
        assert!(fake.calls().contains(&"chage -E -1 admin".to_string()));
    }

    #[test]
    fn apply_firewall_saves_the_table_and_writes_the_rules() {
        let fake = Fake::new("fw-ok").fact("listening 22", &["non-local firewall=restricted"]);
        assert_eq!(apply_firewall(&fake, "10.0.0.1,2001:db8::/32"), Ok(()));
        assert_eq!(
            fake.calls(),
            [
                LOAD_UNDO_TIMER,
                "nft list tables",
                ENABLED,
                DROP_INS,
                "nft -f -",
                "nft list table inet seawall-p1",
                "fact listening 22",
                ENABLED,
                DROP_INS,
            ]
        );
        assert_eq!(
            text(&fake.saved().join("step")),
            "firewall_restrict_port 22 10.0.0.1,2001:db8::/32\n"
        );
        assert_eq!(text(&fake.saved().join("table")), "seawall-p1\n");
        assert_eq!(
            fake.inputs.borrow()[0],
            firewall_rules("seawall-p1", 22, "10.0.0.1,2001:db8::/32")
        );
        let fake = Fake::new("fw-blocked").fact("listening 22", &["non-local firewall=blocked"]);
        assert_eq!(apply_firewall(&fake, "10.0.0.1"), Ok(()));
        let fake = Fake::new("fw-local").fact("listening 22", &["not-listening"]);
        assert_eq!(apply_firewall(&fake, "10.0.0.1"), Ok(()));
    }

    #[test]
    fn apply_firewall_reasons() {
        let tables = "table inet filter\ntable inet seawall-p1\ntable ip nat";
        let fake = Fake::new("fw-exists").reply("nft list tables", &[(0, tables)]);
        assert_eq!(
            apply_firewall(&fake, "10.0.0.1"),
            fail(1, "the table inet seawall-p1 already exists")
        );
        // A table of another family, or one whose name only starts the same, is no match.
        let fake = Fake::new("fw-other")
            .reply(
                "nft list tables",
                &[(0, "table ip seawall-p1\ntable inet seawall-p10")],
            )
            .fact("listening 22", &["non-local firewall=restricted"]);
        assert_eq!(apply_firewall(&fake, "10.0.0.1"), Ok(()));
        let fake = Fake::new("fw-tables").reply("nft list tables", &[(1, "")]);
        assert_eq!(
            apply_firewall(&fake, "10.0.0.1"),
            fail(1, "nft list tables failed")
        );
        let fake = Fake::new("fw-refused").reply("nft -f -", &[(1, "")]);
        assert_eq!(
            apply_firewall(&fake, "10.0.0.1"),
            fail(1, "nft -f refused the table. The state is restored")
        );
        assert!(
            fake.calls()
                .contains(&"nft delete table inet seawall-p1".to_string())
        );
        let fake = Fake::new("fw-unread");
        assert_eq!(
            apply_firewall(&fake, "10.0.0.1"),
            fail(
                1,
                "listening 22 cannot be read after the step. The state is restored"
            )
        );
        let fake = Fake::new("fw-allowed").fact("listening 22", &["non-local firewall=allowed"]);
        assert_eq!(
            apply_firewall(&fake, "10.0.0.1"),
            fail(
                1,
                "listening 22 is non-local firewall=allowed after the step, not non-local \
                 firewall=restricted or blocked. The state is restored"
            )
        );
    }

    #[test]
    fn a_failed_restore_leaves_the_marker_and_exits_2() {
        let fake = Fake::new("fw-restore")
            .reply("nft list table inet seawall-p1", &[(1, "")])
            .reply("nft list tables", &[(0, ""), (0, "table inet seawall-p1")]);
        assert_eq!(
            apply_firewall(&fake, "10.0.0.1"),
            fail(
                2,
                &format!(
                    "nft list table found no table seawall-p1 after the step, and the restore \
                     failed: {STAYS}"
                )
            )
        );
        assert!(fake.saved().join("reverse-failed").exists());
        assert!(fake.saved().join("step").exists());
        let fake = Fake::new("fw-restore-list")
            .reply("nft list table inet seawall-p1", &[(1, "")])
            .reply("nft list tables", &[(0, ""), (1, "")]);
        assert_eq!(
            apply_firewall(&fake, "10.0.0.1"),
            fail(
                2,
                &format!(
                    "nft list table found no table seawall-p1 after the step, and the restore \
                     failed: {}",
                    can_stay("nft list tables failed")
                )
            )
        );
    }

    /// Another program changes the rules while `nft` lists them. One listing that failed ends no mode,
    /// also with an error text of `nft list tables`, and a wrong listing never counts as an answer.
    #[test]
    fn a_failed_listing_is_tried_again() {
        type Mode = fn(&Fake) -> Result<(), Failure>;
        const FAILS: (i32, &str) = (1, "");
        const TEXT: (i32, &str) = (1, "\nError: no\tanswer\n");
        const WRONG: (i32, &str) = (0, "table ip nat\ntable ip nat");
        let apply: Mode = |fake| apply_fw(fake, Some(300));
        let confirm: Mode = |fake| confirm(fake, P);
        let reverse: Mode = |fake| reverse(fake, P);
        let applied = || {
            Fake::new("list-again")
                .with_saved(&FW_SAVED)
                .with_tables(&[])
        };
        let ok = Ok(());
        // The last column is whether the saved state stays.
        let rows = [
            (
                apply,
                fw("list-again"),
                LIST,
                vec![FAILS, (0, "")],
                &ok,
                true,
            ),
            (
                apply,
                fw("list-again"),
                FIND,
                vec![FAILS, (0, "")],
                &ok,
                true,
            ),
            (confirm, applied(), LIST, vec![FAILS, LOADED], &ok, true),
            (confirm, applied(), LIST, vec![TEXT, LOADED], &ok, true),
            (reverse, applied(), LIST, vec![FAILS, (0, "")], &ok, false),
            (
                reverse,
                applied(),
                LIST,
                vec![WRONG, LOADED],
                &fail(2, STAYS),
                true,
            ),
            (
                reverse,
                applied(),
                LIST,
                vec![WRONG],
                &fail(2, &can_stay("nft list tables failed")),
                true,
            ),
            (
                reverse,
                applied(),
                LIST,
                vec![FAILS, TEXT],
                &fail(2, &can_stay("nft list tables failed: Error: no answer")),
                true,
            ),
        ];
        let (mut got, mut want) = (Vec::new(), Vec::new());
        for (row, (mode, fake, command, replies, result, stays)) in rows.into_iter().enumerate() {
            let replies = replies.into_iter().map(|(code, text)| match code {
                0 => Reply::Exit(0, text.to_string()),
                _ => Reply::Error(code, text.to_string()),
            });
            fake.replies
                .borrow_mut()
                .insert(command.to_string(), replies.collect());
            got.push((row, mode(&fake), fake.saved().exists()));
            want.push((row, result.clone(), stays));
        }
        assert_eq!(got, want);
    }

    /// The listings of one `apply` have one time for their new tries, because the run holds the lock
    /// that `load-ruleset` waits for. The restore still gets new tries when the listings before it
    /// used up their part.
    #[test]
    fn the_listings_of_one_run_share_their_time() {
        let mut fake = fw("list-time")
            .reply(LIST, &[(1, ""), (0, ""), (1, "")])
            .reply(FIND, &[(1, "")]);
        fake.nft_time = Duration::from_secs(1);
        assert_eq!(
            apply_fw(&fake, Some(300)),
            fail(
                2,
                &format!(
                    "nft list table found no table seawall-p1 after the step, and the restore \
                     failed: {}",
                    can_stay("nft list tables failed")
                )
            )
        );
        let runs = |command| fake.calls().iter().filter(|call| *call == command).count();
        // The restore deletes and lists 2 times. With a time for each listing, these are 5 and 5, and
        // with no part for the restore 4 and 3.
        assert_eq!((runs(FIND), runs(LIST)), (2, 4));
    }

    #[test]
    fn a_stuck_timer_after_a_restore_keeps_the_saved_state() {
        let fake = Fake::new("stuck")
            .reply("sshd -t", &[(1, "")])
            .reply("systemctl stop seawall-undo-ssh@p1.timer", &[(1, "")])
            .reply(LOAD_SSH_TIMER, &[(0, ""), (0, "loaded")]);
        assert_eq!(
            apply_ssh(&fake, Some(300)),
            fail(
                2,
                "sshd -t refused the configuration, and the restore failed: sshd -t refused the \
                 restored configuration. The saved state stays"
            )
        );
        let fake = Fake::new("stuck-timer")
            .reply("sshd -t", &[(1, ""), (0, "")])
            .reply("systemctl stop seawall-undo-ssh@p1.timer", &[(1, "")])
            .reply(LOAD_SSH_TIMER, &[(0, ""), (0, "loaded")]);
        assert_eq!(
            apply_ssh(&fake, Some(300)),
            fail(
                1,
                "sshd -t refused the configuration. The state is restored, and the saved state \
                 stays for the reverse timer"
            )
        );
        assert!(fake.saved().exists());
    }

    #[test]
    fn a_failed_systemd_run_runs_no_step() {
        let fake = Fake::new("systemd-run")
            .reply("passwd -S admin", &[(0, PASSWD_P)])
            .reply("getent shadow admin", &[(0, SHADOW_NEVER)])
            .reply(SYSTEMD_RUN, &[(1, "")])
            .reply("systemctl stop seawall-reverse-p1.timer", &[(5, "")])
            .reply(LOAD_TIMER, &[(0, ""), (0, "not-found")]);
        assert_eq!(
            apply_account(&fake, Some(300)),
            fail(1, "systemd-run failed, so the step did not run")
        );
        let calls = fake.calls();
        assert!(!calls.iter().any(|c| c.starts_with("usermod")), "{calls:?}");
        assert_eq!(
            calls[calls.len() - 3..],
            [
                "systemctl stop seawall-reverse-p1.timer",
                LOAD_TIMER,
                "systemctl stop seawall-reverse-p1.service",
            ]
        );
        assert!(!fake.saved().exists());
        let fake = Fake::new("systemd-run-missing").missing(SSH_RUN);
        assert_eq!(
            apply_ssh(&fake, Some(300)),
            fail(1, "systemd-run failed, so the step did not run")
        );
        assert!(!fake.drop_in().exists());
    }

    #[test]
    fn apply_preconditions() {
        let fake = Fake::new("saved").with_saved(&[]);
        assert_eq!(
            apply_ssh(&fake, None),
            fail(3, "plan p1 already has a saved state")
        );
        let fake = Fake::new("saved-link");
        std::fs::create_dir_all(fake.kind(Kind::Ssh)).unwrap();
        symlink("/nowhere", fake.saved()).unwrap();
        assert_eq!(
            apply_ssh(&fake, None),
            fail(3, "plan p1 already has a saved state")
        );
        let fake = Fake::new("timer").reply(LOAD_SSH_TIMER, &[(0, "loaded")]);
        assert_eq!(
            apply_ssh(&fake, None),
            fail(3, "plan p1 already has a scheduled reverse")
        );
        let fake = Fake::new("show").reply(LOAD_SSH_TIMER, &[(1, "")]);
        assert_eq!(apply_ssh(&fake, None), fail(1, "systemctl show failed"));
        let fake = Fake::new("dropin-dir");
        std::fs::remove_dir(fake.root.join("sshd_config.d")).unwrap();
        let reason = format!(
            "{} is not a directory",
            fake.root.join("sshd_config.d").display()
        );
        assert_eq!(apply_ssh(&fake, None), fail(1, &reason));
        // A drop-in folder that is a link to a folder: the shell's `[ -d ]` passes, but the
        // write and its restore cannot open it, so the precondition refuses it.
        let fake = Fake::new("dropin-link");
        let dir = fake.root.join("sshd_config.d");
        let real = fake.root.join("conf.d");
        std::fs::rename(&dir, &real).unwrap();
        symlink(&real, &dir).unwrap();
        let reason = format!("{} is not a directory", dir.display());
        assert_eq!(apply_ssh(&fake, None), fail(1, &reason));
        assert!(!fsops::exists_or_link(&fake.saved()));
        assert!(!real.join(DROP_IN_NAME).exists());
        let fake = Fake::new("state-file");
        std::fs::write(fake.state(), "").unwrap();
        let reason = format!("{} is not a directory", fake.state().display());
        assert_eq!(apply_ssh(&fake, None), fail(1, &reason));
        assert!(fake.calls().is_empty());
        let fake = Fake::new("state-parent");
        std::fs::remove_dir_all(&fake.root).unwrap();
        let reason = format!("cannot create {}", fake.pending().display());
        assert_eq!(apply_ssh(&fake, None), fail(1, &reason));
    }

    type Apply = fn(&Fake, Option<u32>) -> Result<(), Failure>;

    /// One apply of each step type that works, with a prior state to save, the number of syncs before
    /// its saved state, and the number of files in its saved state.
    fn each_step(name: &str) -> [(Fake, Apply, usize, usize); 3] {
        let ssh = Fake::new(&format!("{name}-ssh")).fact("ssh_password_login", &["disabled"]);
        std::fs::write(ssh.drop_in(), "PasswordAuthentication yes\n").unwrap();
        let account = Fake::new(&format!("{name}-account"))
            .reply("passwd -S admin", &[(0, PASSWD_P), (0, PASSWD_L)])
            .reply("getent shadow admin", &[(0, SHADOW_NEVER), (0, SHADOW_1)]);
        let firewall = Fake::new(&format!("{name}-fw"))
            .fact("listening 22", &["non-local firewall=restricted"]);
        [
            (ssh, apply_ssh, CLAIM, 3),
            (account, apply_account, CLAIM, 4),
            (firewall, apply_fw, CLAIM + TABLES, 4),
        ]
    }

    /// The syncs before the first folder of a kind is made: the folder of its names, the parent of that
    /// and `/var/lib`.
    const FOLDERS: usize = 3;

    /// The syncs of a first claim: [`FOLDERS`], then the nonce file, the folder `signed`, the kind
    /// folder, the state folder and its parent.
    const CLAIM: usize = FOLDERS + 5;

    /// The syncs of the table folder and its parent, which a firewall step has between the claim and
    /// the saved state.
    const TABLES: usize = 2;

    /// The syncs of the saved state after its files: its folder, the name with its two folders and the
    /// parent of those, the kind folder, the state folder and its parent.
    const PLACE: usize = 8;

    /// The nonce file is on the disk with its whole text and each name on its path. For a firewall
    /// step, the table folder and its parent come next. Then comes each file of the saved state with
    /// its whole text, then its folder, the whole chain of the name, and the whole chain of the saved
    /// state.
    fn assert_saved_on_the_disk(fake: &Fake) {
        let id = |path: &Path| {
            let meta = std::fs::metadata(path).unwrap();
            (meta.ino(), meta.len())
        };
        let mut files: Vec<_> = std::fs::read_dir(fake.saved())
            .unwrap()
            .map(|entry| id(&entry.unwrap().path()))
            .collect();
        files.sort_unstable();
        assert!(files.len() >= 3, "{files:?}");
        assert!(files.iter().all(|&(_, size)| size > 0), "{files:?}");
        let mut synced = fsops::sync_log::synced();
        let mut paths = fsops::sync_log::paths();
        if paths[0].starts_with(fake.pending()) {
            synced.drain(..FOLDERS);
            paths.drain(..FOLDERS);
        }
        let signed = fake.saved().with_file_name(SIGNED_DIR);
        let nonces = fsops::list_names(&signed).unwrap();
        assert_eq!(nonces.len(), 1);
        let nonce = signed.join(&nonces[0]);
        assert!(text(&nonce).starts_with("not-after "));
        assert_eq!(synced[0], id(&nonce));
        let saved = fake.saved();
        let kind = saved.parent().unwrap();
        let chain = [&signed, kind, &fake.state(), &fake.root].map(|p| id(p).0);
        assert_eq!([1, 2, 3, 4].map(|i| synced[i].0), chain);
        synced.drain(..CLAIM - FOLDERS);
        let mut paths = paths.split_off(CLAIM - FOLDERS);
        if kind.ends_with(Kind::Firewall.folder()) {
            assert_eq!(paths[..TABLES], [fake.tables(), fake.root.clone()]);
            synced.drain(..TABLES);
            paths.drain(..TABLES);
        }
        let mut first = synced[..files.len()].to_vec();
        first.sort_unstable();
        assert_eq!(first, files);
        // All that comes before the rename has the temporary name at its sync.
        let tmp = fake.tmp();
        assert!(
            paths[..files.len()]
                .iter()
                .all(|p| p.parent() == Some(&tmp))
        );
        assert_eq!(paths[files.len()], tmp);
        let placed: Vec<u64> = synced[files.len()..]
            .iter()
            .map(|s| s.0)
            .take(PLACE)
            .collect();
        let name = fake.pending().join(kind.file_name().unwrap()).join(P);
        let expected = [
            &saved,
            &name,
            name.parent().unwrap(),
            &fake.pending(),
            &fake.root,
            kind,
            &fake.state(),
            &fake.root,
        ]
        .map(|p| id(p).0);
        assert_eq!(placed, expected);
    }

    #[test]
    fn the_saved_state_is_on_the_disk_before_the_change() {
        // The first program after the save: the guard, or without one the first call of the step.
        // The step of SSH writes its file before that call.
        let first = ["sshd -t", "usermod -L -e 1 admin", "nft -f -"];
        // Every folder can be there already, as after a run that was cut off between the creation of
        // a folder and its sync. The syncs are the same.
        for (guard, folders) in [
            (Some(300), false),
            (None, false),
            (Some(300), true),
            (None, true),
        ] {
            for ((fake, apply, ..), command) in each_step("disk").into_iter().zip(first) {
                if folders {
                    for kind in Kind::ALL {
                        std::fs::create_dir_all(fake.kind(kind).join(SIGNED_DIR)).unwrap();
                        std::fs::create_dir_all(fake.pending().join(kind.folder())).unwrap();
                    }
                }
                let command = match guard {
                    Some(_) if command.starts_with("nft") => UNDO_RUN,
                    Some(_) if command.starts_with("sshd") => SSH_RUN,
                    Some(_) => SYSTEMD_RUN,
                    None => command,
                };
                let fake = fake.on(command, |f| {
                    assert_saved_on_the_disk(f);
                    std::fs::write(f.root.join("seen"), "").unwrap();
                });
                fsops::sync_log::start(0..0);
                assert_eq!(apply(&fake, guard), Ok(()), "{command}");
                assert!(fake.root.join("seen").exists(), "{command}");
            }
        }
    }

    #[test]
    fn a_saved_state_that_cannot_reach_the_disk_stops_the_apply() {
        for fail_at in CLAIM..CLAIM + TABLES + 4 + PLACE {
            for (fake, apply, save, files) in each_step("no-disk") {
                // The files with their folder, the name, and the folders of the saved state.
                if fail_at >= save + files + PLACE {
                    continue;
                }
                let kind = match files {
                    3 => Kind::Ssh,
                    _ if save == CLAIM => Kind::Account,
                    _ => Kind::Firewall,
                };
                let of_the_name = save + files + 1..save + files + 5;
                let reason = if fail_at < save {
                    let e = std::io::Error::from(rustix::io::Errno::IO);
                    format!("{} cannot be synced: {e}", fake.tables().display())
                } else if of_the_name.contains(&fail_at) {
                    format!("cannot sync {}", fake.name(kind).display())
                } else {
                    "cannot write the saved state".to_string()
                };
                // One sync that fails, or each one from there on.
                for end in [fail_at + 1, usize::MAX] {
                    // The first run made the folders, so the second one has fewer syncs.
                    let made = if end == usize::MAX { FOLDERS } else { 0 };
                    fsops::sync_log::start(fail_at - made..end);
                    let result = apply(&fake, Some(300));
                    fsops::sync_log::start(0..0);
                    assert_eq!(result, fail(1, &reason), "{fail_at}");
                    assert!(!fake.saved().exists(), "{fail_at} {end}");
                    if end == fail_at + 1 {
                        assert_eq!(fake.listed(), [], "{fail_at}");
                    }
                }
                assert!(!fake.saved().exists(), "{fail_at}");
                assert!(!fake.tmp().exists(), "{fail_at}");
                assert!(!fake.calls().iter().any(|call| {
                    ["systemd-run", "usermod", "nft -f", "sshd"]
                        .iter()
                        .any(|change| call.starts_with(change))
                }));
            }
        }
    }

    // --- each sync that fails ---------------------------------------------------------------------

    /// The syncs of the undo of each step type, by the path that is written. The tests compare them
    /// with the syncs that really come, so a new sync needs a line here, and with it the runs below.
    const UNDO: [(&str, &[&str]); 4] = [
        // The drop-in that is put back and its folder. The last two of each are the removal of the
        // saved state and the removal of its name.
        (
            "ssh-copy",
            &[
                "sshd_config.d/<new>",
                "sshd_config.d",
                "state/<kind>",
                "pending/<kind>",
            ],
        ),
        (
            "ssh-none",
            &["sshd_config.d", "state/<kind>", "pending/<kind>"],
        ),
        ("account", &["accounts", "state/<kind>", "pending/<kind>"]),
        // The mark, the table file and the saved state.
        (
            "firewall",
            &["nftables", "nftables", "state/<kind>", "pending/<kind>"],
        ),
    ];

    /// The syncs of a first `apply` before its step: the folders of the names, the claim, the saved
    /// files with their folder, the chain of the name, and the chain of the saved state.
    const SAVE: [&str; 17] = [
        "pending/<kind>",
        "pending",
        "",
        "state/<kind>/signed/<nonce>",
        "state/<kind>/signed",
        "state/<kind>",
        "state",
        "",
        "state/<kind>/.p1.new/<file>",
        "state/<kind>/.p1.new",
        "pending/<kind>/p1",
        "pending/<kind>",
        "pending",
        "",
        "state/<kind>",
        "state",
        "",
    ];

    /// [`SAVE`] for one step type. A firewall step makes its table folder after the claim.
    fn save_syncs(kind: &str) -> Vec<&'static str> {
        let mut syncs = SAVE.to_vec();
        if kind == "firewall" {
            syncs.splice(CLAIM..CLAIM, ["nftables", ""]);
        }
        syncs
    }

    /// The syncs of the step of each step type. "firewall" has no guard, so it writes its file and
    /// its mark.
    const STEP: [(&str, &[&str]); 4] = [
        ("ssh-copy", &["sshd_config.d/<new>", "sshd_config.d"]),
        ("ssh-none", &["sshd_config.d/<new>", "sshd_config.d"]),
        ("account", &["accounts"]),
        (
            "firewall",
            &[
                "nftables",
                "",
                "nftables/<new>",
                "nftables",
                "nftables/<new>",
                "nftables",
            ],
        ),
    ];

    /// The syncs of the first `confirm` of a firewall step: the folder and its parent, the table file,
    /// the mark before the stop of the timer, and the mark after it.
    const CONFIRM: [&str; 8] = [
        "nftables",
        "",
        "nftables/<new>",
        "nftables",
        "nftables/<new>",
        "nftables",
        "nftables/<new>",
        "nftables",
    ];

    /// The name of one sync: its path, with one name for each nonce file, each file of a new saved
    /// state and each temporary file.
    fn sync_name(fake: &Fake, path: &Path) -> String {
        let path = path.strip_prefix(&fake.root).unwrap().to_str().unwrap();
        match path.rsplit_once('/') {
            Some((dir, _)) if dir.ends_with("/signed") => format!("{dir}/<nonce>"),
            Some((dir, _)) if dir.ends_with("/.p1.new") => format!("{dir}/<file>"),
            Some((dir, name)) if name.starts_with('.') && !dir.starts_with("state/") => {
                format!("{dir}/<new>")
            }
            _ => path.to_string(),
        }
    }

    /// The syncs since the last start, as the lists above name them. The saved files come in the
    /// order of the folder, so they count as one name.
    fn sync_names(fake: &Fake) -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        for path in fsops::sync_log::paths() {
            let name = sync_name(fake, &path);
            let mut parts: Vec<&str> = name.split('/').collect();
            if parts.len() > 1 && ["state", "pending"].contains(&parts[0]) {
                parts[1] = "<kind>";
            }
            let name = parts.join("/");
            if !name.ends_with("/<file>") || names.last() != Some(&name) {
                names.push(name);
            }
        }
        names
    }

    fn syncs_of(list: &[(&str, &'static [&'static str])], kind: &str) -> &'static [&'static str] {
        list.iter().find(|(k, _)| *k == kind).unwrap().1
    }

    pub(super) const YES: &str = "PasswordAuthentication yes\n";

    /// sshd reads its drop-in.
    fn sshd_reloads(fake: &Fake) {
        let text = std::fs::read_to_string(fake.drop_in()).unwrap_or_default();
        std::fs::write(fake.root.join("running"), text).unwrap();
    }

    /// A machine for the undo of `kind`. With `changed`, the step is done and its saved state is
    /// there. Without it, an `apply` changes the machine and its last check fails.
    fn undo_machine(kind: &str, changed: bool) -> Fake {
        let fake = Fake::new(&format!("undo-{kind}")).on(RELOAD, sshd_reloads);
        let ssh = format!("{SSH}\n");
        // The running sshd has the change, so that only a reload can take it away.
        std::fs::write(fake.root.join("running"), DROP_IN_TEXT).unwrap();
        match (kind, changed) {
            ("ssh-copy", true) => {
                std::fs::write(fake.drop_in(), DROP_IN_TEXT).unwrap();
                fake.with_saved(&[("step", &ssh), ("sshd_conf", YES)])
            }
            ("ssh-none", true) => {
                std::fs::write(fake.drop_in(), DROP_IN_TEXT).unwrap();
                fake.with_saved(&[("step", &ssh)])
            }
            ("ssh-copy", false) => {
                std::fs::write(fake.drop_in(), YES).unwrap();
                fake
            }
            ("ssh-none", false) => fake,
            ("account", _) => {
                let fake = fake
                    .reply("getent shadow admin", &[(0, SHADOW_NEVER)])
                    .reply(
                        "passwd -S admin",
                        if changed {
                            &[(0, PASSWD_P)]
                        } else {
                            &[(0, PASSWD_P), (0, PASSWD_L), (0, PASSWD_P)]
                        },
                    );
                if changed {
                    fake.with_saved(&[
                        ("step", "account_lock admin\n"),
                        ("status", "P\n"),
                        ("expire", "\n"),
                    ])
                } else {
                    fake
                }
            }
            (_, true) => fake
                .with_saved(&FW_SAVED)
                .with_tables(&[("seawall-p1.nft", &file_text())])
                .with_marks(&[P]),
            (_, false) => fake
                .with_tables(&[])
                .fact("listening 22", &["non-local firewall=allowed"]),
        }
    }

    /// Fails unless the machine is as before the step: the drop-in and what sshd runs with, the
    /// account, the table and its file.
    fn assert_undone(fake: &Fake, kind: &str, why: &str) {
        let calls = fake.calls();
        let last = |command: &str| calls.iter().rposition(|c| c == command);
        match kind {
            "ssh-copy" | "ssh-none" => {
                let prior = if kind == "ssh-copy" { YES } else { "" };
                assert_eq!(fake.drop_in().exists(), !prior.is_empty(), "{why}");
                assert_eq!(text(&fake.root.join("running")), prior, "{why}");
            }
            "account" => {
                let lock = last("usermod -L -e 1 admin");
                assert!(last("usermod -U admin") > lock, "{why}");
                assert!(last("chage -E -1 admin") > lock, "{why}");
            }
            _ => {
                assert!(last(DELETE) > last("nft -f -"), "{why}");
                assert!(!fake.table_file().exists(), "{why}");
                assert!(!fake.mark().exists(), "{why}");
            }
        }
    }

    fn undo_apply(fake: &Fake, kind: &str) -> Result<(), Failure> {
        match kind {
            "account" => apply_account(fake, Some(300)),
            "firewall" => apply_fw(fake, Some(300)),
            _ => apply_ssh(fake, Some(300)),
        }
    }

    /// A sync that fails never stops an undo. Each sync of each undo fails, alone and with every one
    /// after it: in a reverse by hand, in the reverse of the timer, and in the restore of an `apply`
    /// whose step failed. The machine is then as after an undo with no fault, which is what a
    /// helper with no such sync leaves. Only the exit code, the saved state and its name tell the
    /// fault. The last sync, after the removal of the name, tells nothing: a power loss can then bring
    /// back only a name.
    #[test]
    fn a_failed_sync_never_stops_an_undo() {
        for (kind, undo) in UNDO {
            for mode in ["hand", "timer", "apply"] {
                let run = |fail: std::ops::Range<usize>| {
                    let mut fake = undo_machine(kind, mode != "apply");
                    fsops::sync_log::start(fail);
                    let result = match mode {
                        "apply" => undo_apply(&fake, kind),
                        "timer" => by_the_timer(&mut fake),
                        _ => reverse(&fake, P),
                    };
                    let names = sync_names(&fake);
                    let count = fsops::sync_log::paths().len();
                    fsops::sync_log::start(0..0);
                    (fake, result, names, count)
                };
                let (fake, result, names, count) = run(0..0);
                let mut expected: Vec<&str> = Vec::new();
                if mode == "apply" {
                    expected.extend(save_syncs(kind));
                    if kind != "firewall" {
                        // The check of the account fails before the sync of its step.
                        expected.extend(syncs_of(&STEP, kind).iter().filter(|_| kind != "account"));
                    }
                }
                expected.extend(undo);
                assert_eq!(names, expected, "{kind} {mode}");
                assert_undone(&fake, kind, &format!("{kind} {mode}"));
                assert_eq!(result.is_ok(), mode != "apply", "{kind} {mode}");
                for at in 0..undo.len() {
                    let first = count - undo.len() + at;
                    for end in [first + 1, usize::MAX] {
                        let why = format!("{kind} {mode} {}, to {end}", undo[at]);
                        let (fake, result, ..) = run(first..end);
                        assert_undone(&fake, kind, &why);
                        let of_the_name = at == undo.len() - 1;
                        if of_the_name && mode != "apply" {
                            assert_eq!(result, Ok(()), "{why}");
                            assert!(!fake.saved().exists(), "{why}");
                            assert_eq!(fake.listed(), [], "{why}");
                            continue;
                        }
                        let failure = result.unwrap_err();
                        // An apply that is undone needs no saved state, also when its removal is
                        // not on the disk.
                        let done = mode == "apply" && at >= undo.len() - 2;
                        assert_eq!(failure.code, if done { 1 } else { 2 }, "{why}");
                        // The saved state can come back as long as its removal is not on the disk,
                        // so its name stays.
                        assert_eq!(fake.listed().is_empty(), of_the_name, "{why}");
                        assert_eq!(fake.saved().join("step").exists(), !done, "{why}");
                        assert_eq!(fake.saved().join("reverse-failed").exists(), !done, "{why}");
                        if at < undo.len() - 2 {
                            assert!(failure.reason.contains("sync"), "{}", failure.reason);
                            // The guard runs its reverse again.
                            assert!(guard_stays(&fake), "{why}");
                        }
                        let fake = fake.on(RELOAD, sshd_reloads);
                        let again = if done {
                            fail(1, "no applied step for p1")
                        } else {
                            Ok(())
                        };
                        assert_eq!(reverse(&fake, P), again, "{why}");
                        assert_undone(&fake, kind, &why);
                        assert!(!fake.saved().exists(), "{why}");
                        assert_eq!(fake.listed(), [], "{why}");
                    }
                }
            }
        }
    }

    /// Each sync of an `apply` whose step works fails once: exit 1, the machine is as before, and
    /// neither a saved state nor its name is left.
    #[test]
    fn a_failed_sync_of_an_apply_leaves_the_machine_as_before() {
        for (kind, step) in STEP {
            let run = |fail: std::ops::Range<usize>| {
                let fake = undo_machine(kind, false)
                    .fact("ssh_password_login", &["disabled"])
                    .fact("listening 22", &["non-local firewall=restricted"])
                    .reply(
                        "getent shadow admin",
                        &[(0, SHADOW_NEVER), (0, SHADOW_1), (0, SHADOW_NEVER)],
                    );
                if kind == "firewall" {
                    std::fs::remove_dir(fake.tables()).unwrap();
                }
                let prior = std::fs::read_to_string(fake.drop_in()).unwrap_or_default();
                std::fs::write(fake.root.join("running"), prior).unwrap();
                fsops::sync_log::start(fail);
                let guard = (kind != "firewall").then_some(300);
                let result = match kind {
                    "account" => apply_account(&fake, guard),
                    "firewall" => apply_fw(&fake, guard),
                    _ => apply_ssh(&fake, guard),
                };
                let names = sync_names(&fake);
                let count = fsops::sync_log::paths().len();
                fsops::sync_log::start(0..0);
                (fake, result, names, count)
            };
            let (_, result, names, count) = run(0..0);
            assert_eq!(result, Ok(()), "{kind}");
            assert_eq!(names, [&save_syncs(kind), step].concat(), "{kind}");
            for at in 0..count {
                let why = format!("{kind} {at}");
                let (fake, result, ..) = run(at..at + 1);
                assert_eq!(result.unwrap_err().code, 1, "{why}");
                assert!(!fake.saved().exists(), "{why}");
                assert_eq!(fake.listed(), [], "{why}");
                if at < count - step.len() {
                    // Nothing ran that changes the machine, and no guard.
                    assert!(!fake.calls().iter().any(|c| {
                        ["systemd-run", "usermod", "nft -f", "sshd"]
                            .iter()
                            .any(|change| c.starts_with(change))
                    }));
                } else {
                    assert_undone(&fake, kind, &why);
                }
            }
        }
    }

    /// Each sync of a `confirm` fails once. Before the stop of the timer, the guard stays and the
    /// table file goes, so the target reverses the step. After it, the step lasts and no reverse is
    /// left. The next `confirm` succeeds in both cases.
    #[test]
    fn a_failed_sync_of_a_confirm_leaves_a_guard_or_a_lasting_step() {
        for kind in ["ssh-copy", "ssh-none", "account"] {
            let fake = undo_machine(kind, true);
            fsops::sync_log::start(0..0);
            assert_eq!(confirm(&fake, P), Ok(()));
            assert_eq!(sync_names(&fake), [""; 0], "{kind}");
        }
        let run = |fail: std::ops::Range<usize>| {
            let fake = guarded("confirm-sync").reply(LOAD_UNDO_TIMER, &[(0, "loaded")]);
            fsops::sync_log::start(fail);
            let result = confirm(&fake, P);
            let names = sync_names(&fake);
            fsops::sync_log::start(0..0);
            (fake, result, names)
        };
        let (_, result, names) = run(0..0);
        assert_eq!(result, Ok(()));
        assert_eq!(names, CONFIRM);
        for at in 0..CONFIRM.len() {
            let (fake, result, _) = run(at..at + 1);
            assert_eq!(result.unwrap_err().code, 2, "{at}");
            let stopped = at >= CONFIRM.len() - 2;
            assert_eq!(fake.called(STOP_UNDO_TIMER), stopped, "{at}");
            assert_eq!(fake.called(STOP_UNDO), stopped, "{at}");
            assert_eq!(fake.table_file().exists(), stopped, "{at}");
            assert!(!fake.called(DELETE), "{at}");
            assert_eq!(confirm(&fake, P), Ok(()), "{at}");
            assert_eq!(text(&fake.table_file()), file_text(), "{at}");
            assert_eq!(fake.mark_text().as_deref(), Some(CONFIRMED), "{at}");
        }
    }

    /// A plan of each step type that a reverse can restore, the names of its saved files, and the
    /// folder that its restore changes.
    fn each_saved(name: &str) -> [(Fake, Vec<&'static str>, &'static str); 4] {
        let step = format!("{SSH}\n");
        let copy = Fake::new(&format!("{name}-copy")).with_saved(&[
            ("step", &step),
            ("sshd_conf", "PasswordAuthentication yes\n"),
        ]);
        let none = Fake::new(&format!("{name}-none")).with_saved(&[("step", &step)]);
        for fake in [&copy, &none] {
            std::fs::write(fake.drop_in(), DROP_IN_TEXT).unwrap();
        }
        let account = Fake::new(&format!("{name}-account"))
            .with_saved(&[
                ("step", "account_lock admin\n"),
                ("status", "P\n"),
                ("expire", "\n"),
            ])
            .reply("passwd -S admin", &[(0, PASSWD_P)])
            .reply("getent shadow admin", &[(0, SHADOW_NEVER)]);
        let firewall = Fake::new(&format!("{name}-fw"))
            .with_saved(&FW_SAVED)
            .with_tables(&[("seawall-p1.nft", "x")])
            .with_marks(&[P]);
        [
            (copy, vec!["sshd_conf", "step"], "sshd_config.d"),
            (none, vec!["step"], "sshd_config.d"),
            (account, vec!["expire", "status", "step"], "accounts"),
            (firewall, vec!["block", "step", "table"], "nftables"),
        ]
    }

    fn inode(path: &Path) -> u64 {
        std::fs::metadata(path).unwrap().ino()
    }

    #[test]
    fn a_reverse_reaches_the_disk_before_the_saved_state_goes() {
        for (fake, _, changed) in each_saved("rev-disk") {
            // A temporary folder that an earlier run left does not block the removal.
            std::fs::create_dir_all(fake.tmp().join("inner")).unwrap();
            let kind = fake.saved().parent().unwrap().to_path_buf();
            let names = fake.pending().join(kind.file_name().unwrap());
            fsops::sync_log::start(0..0);
            assert_eq!(reverse(&fake, P), Ok(()), "{changed}");
            let folders: Vec<u64> = fsops::sync_log::synced().iter().map(|s| s.0).collect();
            let expected = [fake.root.join(changed), kind, names].map(|p| inode(&p));
            assert!(folders.ends_with(&expected), "{changed}");
            assert!(!fake.saved().exists());
            assert!(!fake.tmp().exists());
        }
        // The file that is put back is synced too, with its whole text.
        let [(fake, ..), ..] = each_saved("rev-disk-copy");
        fsops::sync_log::start(0..0);
        assert_eq!(reverse(&fake, P), Ok(()));
        let meta = std::fs::metadata(fake.drop_in()).unwrap();
        assert_eq!(fsops::sync_log::synced()[0], (meta.ino(), meta.len()));
        assert_eq!(text(&fake.drop_in()), "PasswordAuthentication yes\n");
    }

    #[test]
    fn a_reverse_that_cannot_reach_the_disk_keeps_the_whole_saved_state() {
        // The file that is put back, the folder of the change, and the kind folder.
        // The firewall has two removals in its folder.
        for (at, syncs) in [3, 2, 2, 3].into_iter().enumerate() {
            for fail_at in 0..syncs {
                let (fake, mut names, _) = each_saved("rev-no-disk").into_iter().nth(at).unwrap();
                names.push("reverse-failed");
                names.sort_unstable();
                // The repeated reverse finds the change undone already, and its first sync fails.
                for fail in [fail_at..fail_at + 1, 0..1] {
                    fsops::sync_log::start(fail);
                    let result = reverse(&fake, P);
                    fsops::sync_log::start(0..0);
                    assert_eq!(result.unwrap_err().code, 2, "{at} {fail_at}");
                    let mut left = fsops::list_names(&fake.saved()).unwrap();
                    left.sort_unstable();
                    assert_eq!(left, names, "{at} {fail_at}");
                }
                assert_eq!(reverse(&fake, P), Ok(()), "{at} {fail_at}");
                assert!(!fake.saved().exists());
            }
        }
    }

    #[test]
    fn an_account_lock_reaches_the_disk() {
        let [_, (fake, apply, ..), _] = each_step("lock-disk");
        fsops::sync_log::start(0..0);
        assert_eq!(apply(&fake, Some(300)), Ok(()));
        let last = fsops::sync_log::synced().last().unwrap().0;
        assert_eq!(last, inode(&fake.root.join("accounts")));
        // The four files of the saved state and the syncs of its place come first.
        let [_, (fake, apply, ..), _] = each_step("lock-no-disk");
        let fake = fake
            .reply(
                "passwd -S admin",
                &[(0, PASSWD_P), (0, PASSWD_L), (0, PASSWD_P)],
            )
            .reply(
                "getent shadow admin",
                &[(0, SHADOW_NEVER), (0, SHADOW_1), (0, SHADOW_NEVER)],
            );
        fsops::sync_log::start(CLAIM + 4 + PLACE..CLAIM + 5 + PLACE);
        let result = apply(&fake, Some(300));
        fsops::sync_log::start(0..0);
        let dir = fake.root.join("accounts");
        let reason = format!("cannot sync {}. The state is restored", dir.display());
        assert_eq!(result, fail(1, &reason));
        assert!(fake.called("usermod -U admin"));
        assert!(!fake.saved().exists());
    }

    #[test]
    fn a_stale_temporary_saved_state_is_replaced() {
        let fake = Fake::new("stale").fact("ssh_password_login", &["disabled"]);
        let tmp = fake.tmp();
        std::fs::create_dir_all(tmp.join("inner")).unwrap();
        std::fs::write(tmp.join("inner/file"), "x").unwrap();
        symlink("/", tmp.join("root-link")).unwrap();
        assert_eq!(apply_ssh(&fake, None), Ok(()));
        assert!(!tmp.exists());
        assert_eq!(text(&fake.saved().join("step")), format!("{SSH}\n"));
    }

    #[test]
    fn a_held_lock_ends_the_wait_with_the_60_second_reason() {
        let fake = Fake::new("lock");
        std::fs::create_dir(fake.state()).unwrap();
        let held = hold(&fake.state().join(".lock"));
        let start = Instant::now();
        let reason = lock_reason(&fake.state().join(".lock"));
        // Another plan's run can hold the lock: this run claims its nonce and exits 1.
        assert_eq!(apply_ssh(&fake, None), fail(1, &reason));
        assert!(start.elapsed() >= Duration::from_millis(300));
        drop(held);
        // The lock is free again: the run goes on to the next check.
        assert_eq!(confirm(&fake, P), fail(1, "no applied step for p1"));
    }

    /// The fault: the service of the SSH fix, whose filter refuses every new lock, asks for one more. Its
    /// own lock keeps every other run out, also one of the same process.
    #[test]
    fn a_mode_uses_the_lock_that_its_process_took_first() {
        let mut fake = Fake::new("lock-first").fact("ssh_password_login", &["disabled"]);
        std::fs::create_dir(fake.state()).unwrap();
        let path = lock_path(&fake);
        fake.first_lock = Some(FirstLock::take(&fake, Kind::Ssh, false));
        assert_eq!(fsops::lock_is_free(&path).ok(), Some(false));
        assert_eq!(apply_ssh(&fake, Some(300)), Ok(()));
        assert_eq!(undo(&fake, Kind::Ssh, P), Ok(()));
        // The lock lasts longer than the mode.
        assert_eq!(fsops::lock_is_free(&path).ok(), Some(false));
        fake.first_lock = None;
        // A program that another test starts at this moment has a copy of the descriptor for a short time.
        let next = fsops::open_lock(&path).unwrap();
        assert!(fsops::lock_within(&next, Duration::from_secs(20)).unwrap());
    }

    /// The fault: a mode of the firewall fix asks for the lock of the tables after the filter, which refuses
    /// it. The process holds both locks already, so a mode that asks again here waits for its own process.
    #[test]
    fn a_firewall_process_takes_both_locks_first() {
        for timer in [false, true] {
            let mut fake = fw("locks-first").reply(LIST, &[(0, ""), LOADED, (0, "")]);
            std::fs::create_dir(fake.state()).unwrap();
            let paths = [lock_path(&fake), tables_lock_path(&fake)];
            let free = || paths.each_ref().map(|path| fsops::lock_is_free(path).ok());
            fake.first_lock = Some(FirstLock::take(&fake, Kind::Firewall, timer));
            assert_eq!(free(), [Some(false); 2]);
            assert_eq!(apply_fw_block(&fake), Ok(()));
            assert_eq!(confirm(&fake, P), Ok(()));
            assert_eq!(undo(&fake, Kind::Firewall, P), Ok(()));
            assert_eq!(free(), [Some(false); 2]);
        }
    }

    /// The fault: a service that did not get its locks changes something, asks again, keeps the one that it
    /// got, or leaves the plan usable. A `cancel` needs no lock, so it must still work.
    #[test]
    fn a_process_without_its_first_lock_only_uses_plans_up() {
        type Path = fn(&dyn Target) -> PathBuf;
        for (kind, path) in [
            (Kind::Ssh, lock_path as Path),
            (Kind::Firewall, lock_path),
            (Kind::Firewall, tables_lock_path),
        ] {
            let mut fake = Fake::new("lock-first-held");
            std::fs::create_dir(fake.state()).unwrap();
            let path = path(&fake);
            let held = hold(&path);
            fake.first_lock = Some(FirstLock::take(&fake, kind, false));
            drop(held);
            for path in [lock_path(&fake), tables_lock_path(&fake)] {
                let next = fsops::open_lock(&path).unwrap();
                assert!(fsops::lock_within(&next, Duration::from_secs(20)).unwrap());
            }
            let held = fail(1, &lock_reason(&path));
            assert_eq!(confirm(&fake, P), held);
            assert_eq!(reverse(&fake, P), held);
            let (step, args) = call_of(kind);
            let input = match kind {
                Kind::Firewall => firewall_block().1,
                _ => signed(Some(300)),
            };
            assert_eq!(cancel(&fake, step, &args, P, Some(300), &input), Ok(()));
            assert!(nonce_file(&fake).exists());
            std::fs::remove_file(nonce_file(&fake)).unwrap();
            assert_eq!(apply(&fake, step, &args, P, Some(300), &input), held);
            assert!(nonce_file(&fake).exists());
            assert!(!fake.saved().exists());
        }
    }

    /// The fault: a service of the firewall fix keeps the first lock while it waits for the one of the
    /// tables, so an undo of another fix waits behind a loader and a client that sent nothing.
    #[test]
    fn a_service_that_waits_for_the_tables_leaves_the_first_lock_free() {
        let mut fake = Fake::new("locks-both-or-none");
        fake.wait = Duration::from_secs(60);
        std::fs::create_dir(fake.state()).unwrap();
        let (first, loader) = (lock_path(&fake), hold(&fake.tables_lock()));
        let undo = std::thread::spawn(move || {
            // The service has tried by now.
            std::thread::sleep(Duration::from_millis(300));
            let fd = fsops::open_lock(&first).unwrap();
            let got = fsops::lock_within(&fd, Duration::from_secs(5)).unwrap();
            drop(loader);
            got
        });
        let locks = FirstLock::take(&fake, Kind::Firewall, false);
        assert!(undo.join().unwrap());
        // The service gets both in the end.
        assert!(locks.first.is_ok() && matches!(locks.tables, Some(Ok(_))));
    }

    /// The variable that makes [`silent_clients_let_one_wait_pass_at_most`] one of the other processes, and
    /// the folder of the lock file. A process does not see its own sign, so the test needs others.
    const PART: &str = "SEAWALL_TEST_LOCK_PART";
    const FOLDER: &str = "SEAWALL_TEST_LOCK_FOLDER";

    /// Starts this test again as another process with one part.
    fn other(part: &str, folder: &Path) -> std::process::Child {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "write::tests::silent_clients_let_one_wait_pass_at_most",
            ])
            .env(PART, part)
            .env(FOLDER, folder)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap()
    }

    /// What another process does until its standard input ends or its part is over.
    fn play(part: &str, folder: &Path) {
        let path = folder.join(".lock");
        let fd = fsops::open_lock(&path).unwrap();
        let long = Duration::from_secs(60);
        let count = || {
            let mut file = std::fs::OpenOptions::new();
            let file = file.append(true).create(true).open(folder.join("holds"));
            let mut file = file.unwrap();
            std::io::Write::write_all(&mut file, b"x").unwrap();
        };
        // A test that failed leaves no process for long.
        let start = Instant::now();
        let over = || folder.join("over").exists() || start.elapsed() >= long;
        match part {
            // Connects again and again and sends nothing.
            "client" => {
                while !over() {
                    if fsops::lock_behind_signs(&fd, Duration::from_millis(200)).unwrap() {
                        count();
                        std::thread::sleep(Duration::from_millis(10));
                        rustix::fs::flock(&fd, rustix::fs::FlockOperation::Unlock).unwrap();
                    }
                }
            }
            // Holds the lock until some time after it sees a sign, and looks whether the sign goes away.
            "holder" => {
                assert!(fsops::lock_within(&fd, long).unwrap());
                count();
                while !fsops::has_sign(&fd) {
                    assert!(start.elapsed() < Duration::from_secs(20), "no sign");
                    std::thread::sleep(Duration::from_millis(5));
                }
                std::thread::sleep(Duration::from_millis(400));
                rustix::fs::flock(&fd, rustix::fs::FlockOperation::Unlock).unwrap();
                while !over() {
                    std::thread::sleep(Duration::from_millis(5));
                }
                assert!(!fsops::has_sign(&fd));
                assert!(!fsops::lock_within(&fd, Duration::ZERO).unwrap());
            }
            _ => {
                fsops::put_sign(&fd);
                count();
                let _ = std::io::Read::read(&mut std::io::stdin(), &mut [0]);
            }
        }
    }

    /// The fault: clients that connect to the socket of the SSH fix and send nothing keep an undo out. After
    /// an undo has put its sign, at most the one client that holds the lock already goes before it. Also a
    /// sign that a run does not put, that stays, or that makes a service wait for ever, and a wrong choice of the
    /// wait for the service or for its undo.
    #[test]
    fn silent_clients_let_one_wait_pass_at_most() {
        if let (Ok(part), Some(folder)) = (std::env::var(PART), std::env::var_os(FOLDER)) {
            return play(&part, Path::new(&folder));
        }
        let mut fake = Fake::new("lock-signs");
        fake.wait = Duration::from_secs(60);
        let folder = fake.state();
        std::fs::create_dir(&folder).unwrap();
        let path = lock_path(&fake);
        let holds = || std::fs::read(folder.join("holds")).map_or(0, |x| x.len());
        let until = |many: usize| {
            while holds() < many {
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        let clean = || {
            let _ = std::fs::remove_file(folder.join("holds"));
            let _ = std::fs::remove_file(folder.join("over"));
        };
        let end = |mut others: Vec<std::process::Child>| {
            std::fs::write(folder.join("over"), "").unwrap();
            for other in &mut others {
                assert!(other.wait().unwrap().success());
            }
            clean();
        };

        let clients: Vec<_> = (0..4).map(|_| other("client", &folder)).collect();
        until(4);
        for _ in 0..20 {
            let fd = fsops::open_lock(&path).unwrap();
            fsops::put_sign(&fd);
            let before = holds();
            fsops::lock(&fd).unwrap();
            let more = holds() - before;
            assert!(more <= 1, "{more} clients came first");
            fsops::take_sign_away(&fd);
            drop(fd);
            until(before + more + 1);
        }
        end(clients);

        // An undo and every other run that has its request put a sign for the time of their wait. The wait of an
        // undo has no limit.
        for undo in [true, false] {
            let holder = other("holder", &folder);
            until(1);
            let held = if undo {
                fake.wait = Duration::from_millis(50);
                FirstLock::take(&fake, Kind::Ssh, true).first
            } else {
                fake.wait = Duration::from_secs(60);
                new_lock(&fake, LockWait::Mode(Instant::now()))
            };
            let held = held.unwrap();
            end(vec![holder]);
            drop(held);
        }

        // A service that has read nothing goes behind a sign, and its wait still ends. Two signs do not wait
        // for each other.
        let signer = other("signer", &folder);
        until(1);
        fake.wait = Duration::from_millis(300);
        assert!(FirstLock::take(&fake, Kind::Ssh, false).first.is_err());
        fake.wait = Duration::from_secs(20);
        assert!(new_lock(&fake, LockWait::Mode(Instant::now())).is_ok());
        end(vec![signer]);
    }

    /// The fault: clients that connect to the socket of the firewall fix and send nothing keep a loader out
    /// until its wait ends, and the stock command then opens every restricted port for a moment. A loader
    /// puts no sign, or the service does not go behind it. An undo reads no request, so it goes behind none.
    #[test]
    fn a_loader_goes_before_a_service_that_has_read_nothing() {
        let mut fake = Fake::new("lock-signs-load");
        std::fs::create_dir(fake.state()).unwrap();
        let folder = fake.root.clone();
        let started = |part: &str| {
            let other = other(part, &folder);
            while !folder.join("holds").exists() {
                std::thread::sleep(Duration::from_millis(5));
            }
            other
        };
        let end = |mut other: std::process::Child| {
            std::fs::write(folder.join("over"), "").unwrap();
            assert!(other.wait().unwrap().success());
            std::fs::remove_file(folder.join("holds")).unwrap();
            std::fs::remove_file(folder.join("over")).unwrap();
        };

        // This process sees no sign: it stops when the loader puts none or keeps it.
        let holder = started("holder");
        let held = lock_to_load(&fake, Duration::from_secs(60), "").unwrap();
        end(holder);
        drop(held);

        let signer = started("signer");
        let service = FirstLock::take(&fake, Kind::Firewall, false);
        let reason = lock_reason(&fake.tables_lock());
        assert_eq!(service.first.unwrap_err(), fail(1, &reason).unwrap_err());
        fake.wait = Duration::ZERO;
        let undo = FirstLock::take(&fake, Kind::Firewall, true);
        assert!(undo.first.is_ok() && matches!(undo.tables, Some(Ok(_))));
        end(signer);
    }

    #[test]
    fn confirm_and_reverse_end_the_lock_wait_with_exit_1() {
        let fake = Fake::new("lock-modes").with_saved(&[("step", &format!("{SSH}\n"))]);
        let held = hold(&fake.state().join(".lock"));
        let reason = lock_reason(&fake.state().join(".lock"));
        assert_eq!(confirm(&fake, P), fail(1, &reason));
        assert_eq!(reverse(&fake, P), fail(1, &reason));
        assert!(fake.saved().join("step").exists());
        drop(held);
    }

    #[test]
    fn the_firewall_rules_of_each_port_and_family() {
        let head = |table: &str, other: &str| {
            format!(
                "table inet {table} {{\n\tchain input {{\n\t\ttype filter hook input priority -10; \
                 policy drop;\n\t\tiif \"lo\" accept\n\t\tct state established,related accept\n\
                 \t\tmeta l4proto {{ 0-5, 7-255 }} accept\n\t\ttcp dport {{ {other} }} accept"
            )
        };
        let tail = "\n\t}\n}\n";
        assert_eq!(
            firewall_rules("seawall-p1", 1, "10.0.0.1"),
            format!(
                "{}\n\t\ttcp dport 1 ip saddr {{ 10.0.0.1 }} accept{tail}",
                head("seawall-p1", "0, 2-65535")
            )
        );
        assert_eq!(
            firewall_rules("seawall-p1", 65535, "2001:db8::/32,::1"),
            format!(
                "{}\n\t\ttcp dport 65535 ip6 saddr {{ 2001:db8::/32, ::1 }} accept{tail}",
                head("seawall-p1", "0-65534")
            )
        );
        assert_eq!(
            firewall_rules("seawall-x", 22, "::1,10.0.0.0/8,fe80::/10,192.168.1.0/24"),
            format!(
                "{}\n\t\ttcp dport 22 ip saddr {{ 10.0.0.0/8, 192.168.1.0/24 }} accept\
                 \n\t\ttcp dport 22 ip6 saddr {{ ::1, fe80::/10 }} accept{tail}",
                head("seawall-x", "0-21, 23-65535")
            )
        );
    }

    // --- confirm --------------------------------------------------------------------------------

    #[test]
    fn confirm_stops_the_timer_and_the_service() {
        let fake = Fake::new("confirm").with_saved(&[("step", "ssh_disable_password_login\n")]);
        assert_eq!(confirm(&fake, P), Ok(()));
        assert_eq!(
            fake.calls(),
            [
                "systemctl stop seawall-undo-ssh@p1.timer",
                "systemctl stop seawall-undo-ssh@p1.service",
            ]
        );
        assert!(fake.saved().join("step").exists());
    }

    #[test]
    fn confirm_reasons() {
        let fake = Fake::new("confirm-none");
        assert_eq!(confirm(&fake, P), fail(1, "no applied step for p1"));
        assert!(!fake.state().exists());
        let fake = Fake::new("confirm-noplan");
        std::fs::create_dir(fake.state()).unwrap();
        assert_eq!(confirm(&fake, P), fail(1, "no applied step for p1"));
        let fake = Fake::new("confirm-marker").with_saved(&[("reverse-failed", "")]);
        assert_eq!(
            confirm(&fake, P),
            fail(
                2,
                "a reverse of p1 failed, so the target can be changed. The saved state stays"
            )
        );
        assert!(fake.calls().is_empty());
        let fake = Fake::new("confirm-timer")
            .with_saved(&[("step", "ssh_disable_password_login\n")])
            .reply("systemctl stop seawall-undo-ssh@p1.timer", &[(1, "")])
            .reply(LOAD_SSH_TIMER, &[(0, "loaded")]);
        assert_eq!(
            confirm(&fake, P),
            fail(2, "cannot stop the reverse timer of p1")
        );
        let fake = Fake::new("confirm-service")
            .with_saved(&[("step", "ssh_disable_password_login\n")])
            .reply("systemctl stop seawall-undo-ssh@p1.service", &[(1, "")])
            .reply(LOAD_SSH, &[(1, "")]);
        assert_eq!(
            confirm(&fake, P),
            fail(2, "cannot stop the reverse service of p1")
        );
        // A unit that is not loaded counts as stopped.
        let fake = Fake::new("confirm-gone")
            .with_saved(&[("step", "ssh_disable_password_login\n")])
            .reply("systemctl stop seawall-undo-ssh@p1.timer", &[(5, "")])
            .reply(LOAD_SSH_TIMER, &[(0, "not-found")]);
        assert_eq!(confirm(&fake, P), Ok(()));
    }

    // --- reverse --------------------------------------------------------------------------------

    #[test]
    fn reverse_restores_and_removes_the_saved_state() {
        let fake = Fake::new("reverse-ssh").with_saved(&[("step", "ssh_disable_password_login\n")]);
        std::fs::write(fake.drop_in(), "PasswordAuthentication no\n").unwrap();
        assert_eq!(reverse(&fake, P), Ok(()));
        assert!(!fake.drop_in().exists());
        assert!(!fake.saved().exists());
        assert_eq!(
            fake.calls(),
            [
                MAIN_PID,
                "sshd -t",
                "systemctl try-reload-or-restart ssh.service",
                "systemctl stop seawall-undo-ssh@p1.timer",
                "systemctl stop seawall-undo-ssh@p1.service",
            ]
        );
    }

    #[test]
    fn reverse_puts_back_a_saved_drop_in() {
        let fake = Fake::new("reverse-copy").with_saved(&[
            ("step", "ssh_disable_password_login\n"),
            ("sshd_conf", "PasswordAuthentication yes\n"),
        ]);
        let copy = fake.saved().join("sshd_conf");
        std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o640)).unwrap();
        let before = std::fs::metadata(&copy).unwrap();
        std::fs::write(fake.drop_in(), "PasswordAuthentication no\n").unwrap();
        assert_eq!(reverse(&fake, P), Ok(()));
        assert_eq!(text(&fake.drop_in()), "PasswordAuthentication yes\n");
        let meta = std::fs::metadata(fake.drop_in()).unwrap();
        assert_eq!(meta.permissions().mode() & 0o7777, 0o640);
        assert_eq!(meta.mtime(), before.mtime());
        assert_eq!(meta.mtime_nsec(), before.mtime_nsec());
        assert!(!fake.saved().exists());
        // A drop-in folder that is a link cannot take the copy back.
        let fake = Fake::new("reverse-copy-link").with_saved(&[
            ("step", "ssh_disable_password_login\n"),
            ("sshd_conf", "PasswordAuthentication yes\n"),
        ]);
        let dir = fake.root.join("sshd_config.d");
        std::fs::rename(&dir, fake.root.join("real.d")).unwrap();
        symlink(fake.root.join("real.d"), &dir).unwrap();
        let reason = format!(
            "cannot put back {}. The saved state stays",
            fake.drop_in().display()
        );
        assert_eq!(reverse(&fake, P), fail(2, &reason));
        assert!(fake.saved().join("reverse-failed").exists());
    }

    /// A drop-in with the two lines that an earlier helper wrote.
    #[test]
    fn a_drop_in_of_two_lines_is_put_back() {
        let old = "PasswordAuthentication no\nKbdInteractiveAuthentication no\n";
        let fake = Fake::new("two-lines").fact("ssh_password_login", &["disabled"]);
        std::fs::write(fake.drop_in(), old).unwrap();
        assert_eq!(apply_ssh(&fake, None), Ok(()));
        assert_eq!(text(&fake.drop_in()), DROP_IN_TEXT);
        assert_eq!(reverse(&fake, P), Ok(()));
        assert_eq!(text(&fake.drop_in()), old);
        assert!(!fake.saved().exists());
    }

    /// The write modes on a kernel with no `openat2`: the same calls, files and modes.
    #[test]
    fn the_write_modes_work_with_the_second_way() {
        let _fails = fsops::first_way::fails_with(rustix::io::Errno::NOSYS);
        apply_ssh_saves_then_schedules_then_steps();
        apply_ssh_copies_a_prior_drop_in_with_its_mode_and_times();
        apply_ssh_refuses_a_drop_in_that_is_a_link();
        a_failed_ssh_step_is_restored();
        a_drop_in_of_two_lines_is_put_back();
        apply_firewall_saves_the_table_and_writes_the_rules();
        apply_firewall_refuses_what_would_not_last();
        an_apply_with_no_guard_writes_the_file();
        confirm_stops_the_timer_and_the_service();
        confirm_writes_the_file_before_it_stops_the_timer();
        reverse_restores_and_removes_the_saved_state();
        reverse_puts_back_a_saved_drop_in();
        reverse_firewall_removes_the_table();
        reverse_removes_the_file_before_the_table();
        load_tables_loads_each_file_in_order();
        load_tables_loads_no_file_that_another_can_change();
        load_tables_leaves_out_an_unconfirmed_table();
        load_tables_never_looks_at_the_state_folder();
        load_tables_waits_for_its_own_lock_only();
        each_mode_waits_for_the_lock_of_the_tables();
        a_signed_apply_runs_and_records_its_signature();
        a_lock_wait_that_ends_claims_the_nonce();
    }

    #[test]
    fn a_step_file_that_ends_in_two_newlines_is_accepted() {
        let fake =
            Fake::new("two-newlines").with_saved(&[("step", "ssh_disable_password_login\n\n")]);
        assert_eq!(reverse(&fake, P), Ok(()));
    }

    #[test]
    fn the_timers_own_run_does_not_stop_its_service() {
        let mut fake = undo_machine("account", true);
        fake.cgroup = Some(
            "12:pids:/system.slice/seawall-reverse-p1.service\n\
             0::/system.slice/seawall-reverse-p1.service\n"
                .to_string(),
        );
        assert_eq!(reverse(&fake, P), Ok(()));
        let calls = fake.calls();
        assert!(!calls.iter().any(|c| c.contains("MainPID")), "{calls:?}");
        assert!(calls.contains(&"systemctl stop seawall-reverse-p1.timer".to_string()));
        assert!(!calls.contains(&"systemctl stop seawall-reverse-p1.service".to_string()));

        // Another plan's service, or a name that only starts the same, is not this plan's.
        let mut fake = undo_machine("account", true);
        fake.cgroup = Some("0::/system.slice/seawall-reverse-p10.service\n".to_string());
        assert_eq!(reverse(&fake, P), Ok(()));
        assert!(
            fake.calls()
                .contains(&"systemctl stop seawall-reverse-p1.service".to_string())
        );

        // The PID of the service's main process tells the run when the control group does not.
        let pid = std::process::id().to_string();
        let fake = undo_machine("account", true).reply(MAIN_PID, &[(0, &pid)]);
        assert_eq!(reverse(&fake, P), Ok(()));
        assert!(
            !fake
                .calls()
                .contains(&"systemctl stop seawall-reverse-p1.service".to_string())
        );

        // The mode tells the run of the other two kinds. It stops its timer, and ends neither its own
        // service nor a plan of another kind.
        for (kind, timer, service) in [
            (Kind::Ssh, STOP_SSH_TIMER, STOP_SSH),
            (Kind::Firewall, STOP_UNDO_TIMER, STOP_UNDO),
        ] {
            let fake = undo_machine(undo_name(kind), true);
            assert_eq!(undo(&fake, kind, P), Ok(()));
            assert!(fake.called(timer) && !fake.called(service), "{kind:?}");
            assert_undone(&fake, undo_name(kind), "undo");
            for other in Kind::ALL.into_iter().filter(|other| *other != kind) {
                let fake = undo_machine(undo_name(other), true);
                assert_eq!(undo(&fake, kind, P), fail(1, "no applied step for p1"));
                assert!(fake.calls().is_empty() && fake.saved().exists());
            }
        }
    }

    /// The faults: a firewall fix in its service calls systemd itself, which it cannot reach, or it
    /// changes the rules although no answer says that the undo timer runs.
    #[test]
    fn a_fix_with_a_guard_never_changes_the_rules_without_a_timer() {
        let machine = |answers: Answers| {
            let mut fake = fw("guard");
            fake.guard = Some((Kind::Firewall, answers));
            fake
        };
        // Every mode works through the guard, and a call that goes past it panics.
        let applied = || {
            let fake = machine(|_| true).reply(LIST, &[(0, ""), LOADED]);
            assert_eq!(apply_fw(&fake, Some(300)), Ok(()));
            assert!(fake.called(&format!("{UNDO_RUN} [saved=true]")));
            fake
        };
        let fake = applied();
        assert_eq!(confirm(&fake, P), Ok(()));
        assert!(fake.called(STOP_UNDO_TIMER) && fake.called(STOP_UNDO));
        for end in [reverse, undo_firewall] {
            let fake = applied().reply(LIST, &[(0, "")]);
            assert_eq!(end(&fake, P), Ok(()));
            assert!(fake.called(DELETE) && !fake.saved().exists());
        }
        // The answer to the start is lost, or the start fails. The timer can run, so it is stopped.
        let lost = machine(|call| !matches!(call, recipe::Call::StartTimer(..)));
        for fake in [lost, machine(|_| true).reply(UNDO_RUN, &[(1, "")])] {
            let failed = fail(1, "systemd-run failed, so the step did not run");
            assert_eq!(apply_fw(&fake, Some(300)), failed);
            assert!(fake.called(STOP_UNDO_TIMER) && fake.called(STOP_UNDO));
            assert!(!fake.called("nft -f -") && !fake.saved().exists());
        }
        // The guard does not answer at all.
        let fake = machine(|_| false);
        assert_eq!(apply_fw(&fake, Some(300)), fail(1, "systemctl show failed"));
        assert!(!fake.called("nft -f -") && !fake.saved().exists());
    }

    /// The faults: an SSH fix in its service reloads the server past its guard, or a reload that the guard
    /// refuses loses the way back.
    #[test]
    fn a_reload_that_the_guard_refuses_keeps_the_way_back() {
        let no_reload: Answers = |call| !matches!(call, recipe::Call::ReloadSsh(_));
        let failed = "systemctl try-reload-or-restart ssh.service failed";
        let machine = |applied: bool, answers: Answers| {
            let mut fake = undo_machine("ssh-copy", applied);
            fake.guard = Some((Kind::Ssh, answers));
            fake.fact("ssh_password_login", &["disabled"])
        };
        // One reload that fails: the earlier file is back, and the server reads it.
        let fake = machine(false, |_| true).reply(RELOAD, &[(1, ""), (0, "")]);
        let why = format!("{failed}. The state is restored");
        assert_eq!(apply_ssh(&fake, Some(300)), fail(1, &why));
        assert_eq!(text(&fake.drop_in()), YES);
        assert_eq!(fake.calls().iter().filter(|c| *c == RELOAD).count(), 2);
        assert!(fake.called(STOP_SSH_TIMER) && !fake.saved().exists());
        // No reload is answered. The timer and the saved state stay.
        let fake = machine(false, no_reload);
        let why = format!("{failed}, and the restore failed: {failed}. The saved state stays");
        assert_eq!(apply_ssh(&fake, Some(300)), fail(2, &why));
        assert_eq!(text(&fake.drop_in()), YES);
        assert!(guard_stays(&fake) && fake.saved().join("step").exists());
        let mut fake = machine(true, no_reload);
        let why = format!("{failed}. The saved state stays");
        assert_eq!(undo(&fake, Kind::Ssh, P), fail(2, &why));
        assert_eq!(text(&fake.drop_in()), YES);
        assert!(guard_stays(&fake) && fake.saved().join("reverse-failed").exists());
        fake.guard = Some((Kind::Ssh, |_| true));
        assert_eq!(reverse(&fake, P), Ok(()));
        assert_undone(&fake, "ssh-copy", "second");
        assert!(!fake.saved().exists());
    }

    #[test]
    fn reverse_of_a_broken_saved_state_leaves_the_marker() {
        let cases: [(&[(&str, &str)], &str); 15] = [
            (&[], "the saved state of p1 has no step file"),
            (
                &[("step", "ssh_disable_password_login\nx\n")],
                "the step file of p1 has more than one line",
            ),
            (
                &[("step", "")],
                "the step file of p1 breaks the input rules",
            ),
            (
                &[("step", "account_lock root\n")],
                "the step file of p1 breaks the input rules",
            ),
            (
                &[("step", "account_lock  admin\n")],
                "the step file of p1 breaks the input rules",
            ),
            (
                &[("step", " ssh_disable_password_login\n")],
                "the step file of p1 breaks the input rules",
            ),
            (
                &[("step", "firewall_restrict_port 22 10.0.0.1 extra\n")],
                "the step file of p1 breaks the input rules",
            ),
            (
                &[("step", "unknown_step\n")],
                "the step file of p1 breaks the input rules",
            ),
            // A step type that the helper does not perform, with words that fit it.
            (
                &[("step", "sshd_set permitrootlogin-no\n")],
                "the step file of p1 breaks the input rules",
            ),
            (
                &[("step", "account_lock admin\n"), ("status", "X\n")],
                "the saved status letter of p1 is not L, P or NP",
            ),
            (
                &[("step", "account_lock admin\n")],
                "the saved status letter of p1 is not L, P or NP",
            ),
            (
                &[
                    ("step", "account_lock admin\n"),
                    ("status", "P\n"),
                    ("expire", "-1\n"),
                ],
                "the saved expiry date of p1 is not valid",
            ),
            (
                &[
                    ("step", "account_lock admin\n"),
                    ("status", "P\n"),
                    ("expire", "12 3\n"),
                ],
                "the saved expiry date of p1 is not valid",
            ),
            (
                &[
                    ("step", "firewall_restrict_port 22 10.0.0.1\n"),
                    ("table", "seawall-p2\n"),
                ],
                "the saved table name of p1 is not seawall-p1",
            ),
            (
                &[("step", "firewall_restrict_port 22 10.0.0.1\n")],
                "the saved table name of p1 is not seawall-p1",
            ),
        ];
        for (i, (files, reason)) in cases.iter().enumerate() {
            let fake = Fake::new(&format!("broken-{i}")).with_saved(files);
            assert_eq!(reverse(&fake, P), fail(2, reason), "{files:?}");
            assert!(fake.saved().join("reverse-failed").exists(), "{files:?}");
            assert!(
                !fake.calls().iter().any(|c| c.starts_with("systemctl stop")),
                "{files:?}"
            );
        }
        // A step file that is a link, and an expire file that is a folder.
        let fake =
            Fake::new("broken-link").with_saved(&[("elsewhere", "ssh_disable_password_login\n")]);
        symlink(fake.saved().join("elsewhere"), fake.saved().join("step")).unwrap();
        assert_eq!(
            reverse(&fake, P),
            fail(2, "the saved state of p1 has no step file")
        );
        let fake = Fake::new("broken-expire")
            .with_saved(&[("step", "account_lock admin\n"), ("status", "L\n")]);
        std::fs::create_dir(fake.saved().join("expire")).unwrap();
        assert_eq!(
            reverse(&fake, P),
            fail(2, "the saved expiry date of p1 is not valid")
        );
    }

    #[test]
    fn reverse_reasons_after_the_checks() {
        let fake = Fake::new("rev-timer")
            .with_saved(&[("step", "ssh_disable_password_login\n")])
            .reply("systemctl stop seawall-undo-ssh@p1.timer", &[(1, "")])
            .reply(LOAD_SSH_TIMER, &[(0, "loaded")]);
        assert_eq!(
            reverse(&fake, P),
            fail(
                2,
                "the state is restored, but the reverse timer of p1 cannot be stopped"
            )
        );
        let fake = Fake::new("rev-service")
            .with_saved(&[("step", "ssh_disable_password_login\n")])
            .reply("systemctl stop seawall-undo-ssh@p1.service", &[(1, "")])
            .reply(LOAD_SSH, &[(0, "loaded")]);
        assert_eq!(
            reverse(&fake, P),
            fail(
                2,
                "the state is restored, but the reverse service of p1 cannot be stopped"
            )
        );
        let fake = Fake::new("rev-restore")
            .with_saved(&[("step", "ssh_disable_password_login\n")])
            .reply("sshd -t", &[(1, "")]);
        assert_eq!(
            reverse(&fake, P),
            fail(
                2,
                "sshd -t refused the restored configuration. The saved state stays"
            )
        );
        assert!(fake.saved().join("reverse-failed").exists());
        let fake = Fake::new("rev-none");
        assert_eq!(reverse(&fake, P), fail(1, "no applied step for p1"));
    }

    /// The restore of account_lock for each saved letter, with an empty, a numeric and no expiry.
    #[test]
    fn reverse_restores_an_account() {
        for letter in ["L", "P", "NP"] {
            for expire in [Some(""), Some("19500"), None] {
                let mut files = vec![
                    ("step", "account_lock admin\n".to_string()),
                    ("status", format!("{letter}\n")),
                ];
                if let Some(e) = expire {
                    files.push(("expire", format!("{e}\n")));
                }
                let files: Vec<(&str, &str)> =
                    files.iter().map(|(n, t)| (*n, t.as_str())).collect();
                let status = format!("admin {letter} 2026-01-01 0 99999 7 -1");
                let field = expire.unwrap_or("1");
                let shadow = format!("admin:x:20000:0:99999:7::{field}:");
                let fake = Fake::new(&format!("account-{letter}-{}", expire.unwrap_or("none")))
                    .with_saved(&files)
                    .reply("passwd -S admin", &[(0, &status)])
                    .reply("getent shadow admin", &[(0, &shadow)]);
                assert_eq!(reverse(&fake, P), Ok(()), "{letter} {expire:?}");
                let calls = fake.calls();
                let unlock = match letter {
                    "P" => Some("usermod -U admin"),
                    "NP" => Some("passwd -d admin"),
                    _ => None,
                };
                for command in ["usermod -U admin", "passwd -d admin"] {
                    assert_eq!(
                        calls.contains(&command.to_string()),
                        unlock == Some(command),
                        "{letter} {expire:?} {calls:?}"
                    );
                }
                let chage = match expire {
                    Some("") => Some("chage -E -1 admin"),
                    Some(_) => Some("chage -E 19500 admin"),
                    None => None,
                };
                assert_eq!(
                    calls
                        .iter()
                        .find(|c| c.starts_with("chage"))
                        .map(String::as_str),
                    chage,
                    "{letter} {expire:?}"
                );
                assert!(!fake.saved().exists());
            }
        }
    }

    #[test]
    fn reverse_account_reasons() {
        let saved = [
            ("step", "account_lock admin\n"),
            ("status", "P\n"),
            ("expire", "\n"),
        ];
        let fake = Fake::new("acc-usermod")
            .with_saved(&saved)
            .reply("usermod -U admin", &[(1, "")]);
        assert_eq!(
            reverse(&fake, P),
            fail(2, "usermod -U failed. The saved state stays")
        );
        let fake = Fake::new("acc-chage")
            .with_saved(&saved)
            .reply("chage -E -1 admin", &[(1, "")]);
        assert_eq!(
            reverse(&fake, P),
            fail(2, "chage -E failed. The saved state stays")
        );
        let fake = Fake::new("acc-letter")
            .with_saved(&saved)
            .reply("passwd -S admin", &[(0, PASSWD_L)]);
        assert_eq!(
            reverse(&fake, P),
            fail(
                2,
                "passwd -S does not give P after the restore. The saved state stays"
            )
        );
        let fake = Fake::new("acc-expiry")
            .with_saved(&saved)
            .reply("passwd -S admin", &[(0, PASSWD_P)])
            .reply("getent shadow admin", &[(0, SHADOW_1)]);
        assert_eq!(
            reverse(&fake, P),
            fail(
                2,
                "the expiry date is not never after the restore. The saved state stays"
            )
        );
        let fake = Fake::new("acc-np")
            .with_saved(&[("step", "account_lock admin\n"), ("status", "NP\n")])
            .reply("passwd -d admin", &[(1, "")]);
        assert_eq!(
            reverse(&fake, P),
            fail(2, "passwd -d failed. The saved state stays")
        );
    }

    #[test]
    fn reverse_firewall_removes_the_table() {
        let fake = Fake::new("rev-fw").with_saved(&FW_SAVED).with_tables(&[]);
        assert_eq!(reverse(&fake, P), Ok(()));
        let calls = fake.calls();
        assert_eq!(
            calls[calls.len() - 4..],
            [DELETE, LIST, STOP_UNDO_TIMER, STOP_UNDO]
        );
        assert!(!fake.saved().exists());
    }

    // --- the table file -------------------------------------------------------------------------

    /// The saved state of an applied step, as the helper before the table file left it too.
    const FW_SAVED: [(&str, &str); 2] = [
        ("step", "firewall_restrict_port 22 10.0.0.1\n"),
        ("table", "seawall-p1\n"),
    ];

    /// The exact text of the table file of [`FW_SAVED`].
    fn file_text() -> String {
        format!(
            "table inet seawall-p1\ndelete table inet seawall-p1\n{}",
            firewall_rules("seawall-p1", 22, "10.0.0.1")
        )
    }

    /// The file text of a table of its own.
    fn text_of(table: &str) -> String {
        table_file_text(table, &firewall_rules(table, 22, "10.0.0.1"))
    }

    /// The text that a load gives `nft` for a table file that is whole.
    fn flush_form(text: &str) -> String {
        text.replacen("\ndelete table ", "\nflush table ", 1)
    }

    fn apply_fw(fake: &Fake, delay: Option<u32>) -> Result<(), Failure> {
        apply_call(
            fake,
            StepType::FirewallRestrictPort,
            &words(&["22", "10.0.0.1"]),
            delay,
        )
    }

    /// A machine on which the step works.
    fn fw(name: &str) -> Fake {
        Fake::new(name).fact("listening 22", &["non-local firewall=restricted"])
    }

    /// The end of the reason of a `confirm` that refuses a firewall state when no timer is loaded.
    const NO_TIMER: &str =
        ". systemd shows no loaded timer for it, so only reverse is sure to undo the step";

    /// A machine with the step applied under a guard and its table loaded.
    fn guarded(name: &str) -> Fake {
        Fake::new(name)
            .with_saved(&FW_SAVED)
            .with_tables(&[])
            .reply(LIST, &[LOADED])
    }

    /// The reason of a target whose `nftables.service` has no drop-in of Seawall.
    const NO_DROP_IN: &str = "the drop-in /etc/systemd/system/nftables.service.d/seawall.conf is \
        not loaded, so a start or reload of nftables.service would remove the table";

    /// A machine with the step applied and its table loaded, whose table file has the text of the
    /// step, with this text in its mark or with no mark.
    fn kept(name: &str, mark: Option<&str>) -> Fake {
        let fake = guarded(name).with_tables(&[("seawall-p1.nft", &file_text())]);
        match mark {
            Some(mark) => fake.with_tables(&[("seawall-p1.mark", mark)]),
            None => fake,
        }
    }

    /// Puts a link to a folder in the place of the table folder.
    fn link_tables(fake: &Fake) {
        let real = fake.root.join("elsewhere");
        std::fs::create_dir(&real).unwrap();
        chmod(&real, 0o755);
        let _ = std::fs::remove_dir_all(fake.tables());
        symlink(&real, fake.tables()).unwrap();
    }

    /// The reasons of the mark and the table file that a removal cannot see, because the table folder is
    /// a link.
    fn behind_a_link(fake: &Fake) -> String {
        let dir = fake.tables();
        [fake.mark(), fake.table_file()]
            .map(|file| {
                format!(
                    "{} can be left, because {} is not a folder, or has a link on its path",
                    file.display(),
                    dir.display()
                )
            })
            .join(", and ")
    }

    fn no_marker(fake: &Fake) {
        assert!(!fake.saved().join("reverse-failed").exists());
    }

    fn entries(dir: &Path) -> usize {
        std::fs::read_dir(dir).unwrap().count()
    }

    #[test]
    fn a_guarded_apply_leaves_the_file_to_confirm() {
        let fake = fw("file-guard");
        assert_eq!(apply_fw(&fake, Some(300)), Ok(()));
        // The folder is there, so a reverse that finds none knows that it was moved.
        assert_eq!(entries(&fake.tables()), 0);
    }

    #[test]
    fn an_apply_with_no_guard_writes_the_file() {
        let fake = fw("file-apply");
        assert_eq!(apply_fw(&fake, None), Ok(()));
        assert_eq!(text(&fake.table_file()), file_text());
        assert_eq!(fake.mark_text().as_deref(), Some(CONFIRMED));
        // The file holds the text that nft loaded, after its two lines.
        assert!(file_text().ends_with(&fake.inputs.borrow()[0]));
        let owner = fake.owner(Kind::Firewall);
        for (path, mode) in [
            (fake.table_file(), 0o644),
            (fake.mark(), 0o644),
            (fake.tables(), 0o755),
            (fake.tables_lock(), 0o600),
        ] {
            let meta = std::fs::metadata(&path).unwrap();
            assert_eq!(meta.permissions().mode() & 0o7777, mode, "{path:?}");
            assert_eq!((meta.uid(), meta.gid()), owner, "{path:?}");
        }
        assert_eq!(entries(&fake.tables()), 2);
    }

    #[test]
    fn a_failed_apply_leaves_neither_file_nor_table() {
        let fake = fw("file-step-fails").reply("nft -f -", &[(1, "")]);
        assert_eq!(
            apply_fw(&fake, None),
            fail(1, "nft -f refused the table. The state is restored")
        );
        assert!(!fake.table_file().exists());
        assert!(fake.called(DELETE));

        // The folder turns into a link after the precondition, so the write fails. The undo cannot
        // see the files in the folder, so the saved state stays.
        let fake = fw("file-late-link").on("nft -f -", link_tables);
        let reason = format!(
            "{} is not a folder, or has a link on its path, and the restore failed: {}, so a restart \
             can load the table again. The table is removed. The saved state stays",
            fake.tables().display(),
            behind_a_link(&fake)
        );
        assert_eq!(apply_fw(&fake, None), fail(2, &reason));
        assert!(fake.called(DELETE));
        assert_eq!(entries(&fake.root.join("elsewhere")), 0);
        assert!(fake.saved().join("reverse-failed").exists());

        // The unit is disabled after the precondition.
        let fake = fw("file-late-unit").reply(ENABLED, &[(0, "enabled"), (1, "disabled")]);
        assert_eq!(
            apply_fw(&fake, None),
            fail(
                1,
                "seawall-firewall.service is not enabled, so the table would not survive a \
                 restart. The state is restored"
            )
        );
        assert!(fake.called(DELETE));
    }

    #[test]
    fn apply_firewall_refuses_what_would_not_last() {
        let refused = |fake: &Fake, reason: &str| {
            for delay in [None, Some(300)] {
                assert_eq!(apply_fw(fake, delay), fail(1, reason));
            }
            // Each block is used, and no saved state, timer or step follows.
            assert_eq!(entries(&fake.signed()), 2, "{reason}");
            assert!(!fake.saved().exists(), "{reason}");
            let calls = fake.calls();
            assert!(
                !calls
                    .iter()
                    .any(|c| c.starts_with("systemd-run") || c == "nft -f -"),
                "{calls:?}"
            );
        };
        let unit = "seawall-firewall.service is not enabled, so the table would not survive a \
                    restart";
        for (i, reply) in [
            (1, "disabled"),
            (0, "enabled-runtime"),
            (4, "not-found"),
            (1, "enabled"),
        ]
        .into_iter()
        .enumerate()
        {
            let fake = fw(&format!("unit-{i}")).reply(ENABLED, &[reply]);
            refused(&fake, unit);
            assert!(!fake.tables().exists());
        }
        refused(&fw("unit-missing").missing(ENABLED), unit);

        let other = "/etc/systemd/system/nftables.service.d/other.conf";
        for (i, reply) in [
            (0, ""),
            (0, other),
            (0, "/etc/systemd/system/nftables.service.d/seawall.conf.bak"),
            (1, NFTABLES_DROP_IN),
        ]
        .into_iter()
        .enumerate()
        {
            let fake = fw(&format!("drop-in-{i}")).reply(DROP_INS, &[reply]);
            refused(&fake, NO_DROP_IN);
            assert!(!fake.tables().exists());
        }
        refused(&fw("drop-in-missing").missing(DROP_INS), NO_DROP_IN);
        // One of two drop-ins.
        let both = format!("{other} {NFTABLES_DROP_IN}");
        let fake = fw("drop-in-two").reply(DROP_INS, &[(0, &both)]);
        assert_eq!(apply_fw(&fake, Some(300)), Ok(()));

        let fake = fw("old-file").with_tables(&[("seawall-p1.nft", "old")]);
        refused(
            &fake,
            &format!("{} already exists", fake.table_file().display()),
        );
        assert_eq!(text(&fake.table_file()), "old");
        // An old mark would confirm the new file before its confirm.
        let fake = fw("old-mark").with_marks(&[P]);
        refused(&fake, &format!("{} already exists", fake.mark().display()));
        assert_eq!(fake.mark_text().as_deref(), Some(CONFIRMED));

        let not_folder = "is not a folder, or has a link on its path";
        let fake = fw("folder-link");
        link_tables(&fake);
        refused(&fake, &format!("{} {not_folder}", fake.tables().display()));
        let fake = fw("folder-file");
        std::fs::write(fake.tables(), "").unwrap();
        refused(&fake, &format!("{} {not_folder}", fake.tables().display()));
        for mode in [0o775, 0o757] {
            let fake = fw(&format!("folder-{mode:o}")).with_tables(&[]);
            chmod(&fake.tables(), mode);
            refused(
                &fake,
                &format!(
                    "{} is writable by its group or by others",
                    fake.tables().display()
                ),
            );
        }
    }

    /// The boot unit waits for no mount, so the helper and the table files must be there without one.
    #[test]
    fn a_mount_that_the_boot_unit_does_not_wait_for_is_refused() {
        let reason = |at: &str| {
            format!(
                "{at} is a mount of its own and seawall-firewall.service waits for no mount, so the \
                 table would not survive a restart. Move {at} to the root file system, or restrict \
                 the port by hand"
            )
        };
        let mut cases: Vec<(Option<String>, String)> = [
            "/usr/local",
            "/usr/local/sbin",
            "/etc/seawall-target",
            "/etc/seawall-target/nftables",
        ]
        .map(|at| (Some(mounts(&["/", "/usr", "/etc", at, "/var"])), reason(at)))
        .into();
        // The inner one of two mounts.
        cases.push((
            Some(mounts(&["/", "/usr/local", "/usr/local/sbin"])),
            reason("/usr/local/sbin"),
        ));
        cases.push((None, "cannot read /proc/1/mountinfo".to_string()));
        for (mounts, reason) in cases {
            let mut fake = fw("mount-apply");
            fake.mounts = mounts.clone();
            for delay in [None, Some(300)] {
                assert_eq!(apply_fw(&fake, delay), fail(1, &reason));
            }
            assert!(!fake.saved().exists(), "{reason}");
            assert!(!fake.called("nft -f -"), "{reason}");
            let mut fake = guarded("mount-confirm");
            fake.mounts = mounts;
            assert_eq!(confirm(&fake, P), fail(2, &reason));
            assert!(!fake.called(STOP_UNDO_TIMER), "{reason}");
            assert!(!fake.table_file().exists(), "{reason}");
        }
        let mut fake = fw("mount-other");
        fake.mounts = Some(mounts(&[
            "/",
            "/usr",
            "/etc",
            "/var",
            "/usr/local/share",
            "/usr/local/sbin2",
            "/etc/seawall",
        ]));
        assert_eq!(apply_fw(&fake, None), Ok(()));
    }

    #[test]
    fn confirm_writes_the_file_before_it_stops_the_timer() {
        let fake = guarded("keep")
            .on(STOP_UNDO_TIMER, |f| {
                assert_eq!(text(&f.table_file()), file_text());
                assert_eq!(f.mark_text().as_deref(), Some(STOPPING));
            })
            .on(STOP_UNDO, |f| {
                assert_eq!(f.mark_text().as_deref(), Some(CONFIRMED))
            });
        assert_eq!(confirm(&fake, P), Ok(()));
        assert_eq!(
            fake.calls(),
            [LIST, ENABLED, DROP_INS, STOP_UNDO_TIMER, STOP_UNDO]
        );
        assert_eq!(text(&fake.table_file()), file_text());
        let meta = std::fs::metadata(fake.table_file()).unwrap();
        assert_eq!(meta.permissions().mode() & 0o7777, 0o644);
        // The file has the text of the apply.
        let applied = fw("keep-apply");
        assert_eq!(apply_fw(&applied, Some(300)), Ok(()));
        assert!(file_text().ends_with(&applied.inputs.borrow()[0]));
        assert!(fake.saved().join("step").exists());
    }

    #[test]
    fn confirm_of_a_table_that_is_gone_exits_1() {
        let fake = guarded("gone").reply(LIST, &[(0, "table inet seawall-p10")]);
        assert_eq!(
            confirm(&fake, P),
            fail(
                1,
                "the table inet seawall-p1 is not loaded, so there is no fix to confirm"
            )
        );
        assert_eq!(fake.calls(), [LIST]);
        assert_eq!(entries(&fake.tables()), 0);
        no_marker(&fake);
    }

    #[test]
    fn a_confirm_that_cannot_keep_the_table_leaves_the_timer_armed() {
        let check = |fake: &Fake, reason: &str| {
            assert_eq!(confirm(fake, P), fail(2, reason));
            let calls = fake.calls();
            assert!(!calls.iter().any(|c| c.contains(" stop ")), "{calls:?}");
            assert!(!fake.table_file().exists(), "{reason}");
            assert!(!fake.mark().exists(), "{reason}");
            no_marker(fake);
        };
        check(
            &guarded("keep-nft").reply(LIST, &[(1, "")]),
            "nft list tables failed",
        );
        check(
            &guarded("keep-unit").reply(ENABLED, &[(1, "disabled")]),
            "seawall-firewall.service is not enabled, so the table would not survive a restart",
        );
        check(
            &guarded("keep-drop-in").reply(DROP_INS, &[(0, "")]),
            NO_DROP_IN,
        );
        let fake = guarded("keep-mode").with_tables(&[]);
        chmod(&fake.tables(), 0o777);
        check(
            &fake,
            &format!(
                "{} is writable by its group or by others",
                fake.tables().display()
            ),
        );
        // A folder at the name of the file: the rename fails.
        let fake = guarded("keep-rename").with_tables(&[]);
        std::fs::create_dir(fake.table_file()).unwrap();
        assert_eq!(
            confirm(&fake, P),
            fail(2, &format!("cannot write {}", fake.table_file().display()))
        );
        assert!(!fake.called(STOP_UNDO_TIMER));
        assert_eq!(entries(&fake.tables()), 1);
        no_marker(&fake);
        // Sent again after the cause is gone, it succeeds.
        std::fs::remove_dir(fake.table_file()).unwrap();
        assert_eq!(confirm(&fake, P), Ok(()));
        assert_eq!(text(&fake.table_file()), file_text());

        // The folder is a link: the reverse of the timer still removes the rule, and it fails, because
        // it cannot see the files.
        let fake = guarded("keep-link").reply(LIST, &[LOADED, (0, "")]);
        link_tables(&fake);
        check(
            &fake,
            &format!(
                "{} is not a folder, or has a link on its path{KEPT}",
                fake.tables().display()
            ),
        );
        assert_eq!(reverse(&fake, P).unwrap_err().code, 2);
        assert!(fake.called(DELETE));
        assert!(fake.saved().join("reverse-failed").exists());
    }

    #[test]
    fn a_confirm_that_cannot_stop_the_timer_takes_the_file_back() {
        let fake = guarded("stop-timer")
            .reply(STOP_UNDO_TIMER, &[(1, ""), (0, "")])
            .reply(LOAD_UNDO_TIMER, &[(0, "loaded")]);
        assert_eq!(
            confirm(&fake, P),
            fail(2, "cannot stop the reverse timer of p1")
        );
        assert_eq!(entries(&fake.tables()), 0);
        no_marker(&fake);
        assert_eq!(confirm(&fake, P), Ok(()));
        assert_eq!(text(&fake.table_file()), file_text());
    }

    /// The timer is gone by then, so a step without its file would neither last nor reverse.
    #[test]
    fn a_confirm_that_cannot_stop_the_service_keeps_the_file() {
        let stuck = |name: &str| {
            let fake = guarded(name)
                .reply(LIST, &[LOADED, (0, "")])
                .reply(STOP_UNDO, &[(1, ""), (0, "")])
                .reply(LOAD_UNDO, &[(0, "loaded")]);
            assert_eq!(
                confirm(&fake, P),
                fail(
                    2,
                    "cannot stop the reverse service of p1. The timer is stopped and the table \
                     file stays, so the step lasts, unless a reverse that waits already removes both"
                )
            );
            assert!(fake.called(STOP_UNDO_TIMER));
            assert_eq!(text(&fake.table_file()), file_text());
            no_marker(&fake);
            fake
        };
        // Sent again, it succeeds with the same file.
        let fake = stuck("stop-service").reply(LIST, &[LOADED]);
        assert_eq!(confirm(&fake, P), Ok(()));
        assert_eq!(text(&fake.table_file()), file_text());
        // A reverse of the timer that waited for the lock removes both.
        let mut fake = stuck("stop-service-waiting");
        assert_eq!(by_the_timer(&mut fake), Ok(()));
        assert!(!fake.table_file().exists());
        assert!(fake.called(DELETE));
        assert!(!fake.saved().exists());
        // Another step type has no file to name.
        let fake = Fake::new("stop-service-ssh")
            .with_saved(&[("step", "ssh_disable_password_login\n")])
            .reply(STOP_SSH, &[(1, "")])
            .reply(LOAD_SSH, &[(0, "loaded")]);
        assert_eq!(
            confirm(&fake, P),
            fail(2, "cannot stop the reverse service of p1")
        );
    }

    /// What the reason of a failed `confirm` says when the timer can be gone.
    const KEPT: &str = ". The timer can be stopped already, so no table file is removed";

    /// A `confirm` that is killed at each step, then a restart: which table the boot loads, and what
    /// a later `confirm` and a `reverse` make of the files that are left.
    #[test]
    fn a_confirm_that_is_killed_then_a_restart() {
        // Runs confirm and ends it at the call of `command`, as a power loss does.
        fn killed_at(name: &str, command: &str) -> Fake {
            let fake = guarded(name).on(command, |_| std::panic::resume_unwind(Box::new(())));
            let run = std::panic::AssertUnwindSafe(|| confirm(&fake, P));
            assert!(std::panic::catch_unwind(run).is_err(), "{name}");
            fake
        }
        type Start = fn() -> Fake;
        // The mark that is left, whether the file is, and whether the boot loads the table. No
        // program runs between the writes, so the states between them are made by hand.
        let steps: [(&str, Start, Option<&str>, bool, bool); 7] = [
            (
                "before the file",
                || killed_at("kill-drop-in", DROP_INS),
                None,
                false,
                false,
            ),
            (
                "in the write of the file",
                || guarded("kill-new-file").with_tables(&[(".seawall-p1.nft.new", "table")]),
                None,
                false,
                false,
            ),
            (
                "after the file",
                || kept("kill-file", None),
                None,
                true,
                false,
            ),
            (
                "in the write of stopping-timer",
                || kept("kill-mark", None).with_tables(&[(".seawall-p1.mark.new", "stop")]),
                None,
                true,
                false,
            ),
            (
                "at the stop of the timer",
                || killed_at("kill-stop", STOP_UNDO_TIMER),
                Some(STOPPING),
                true,
                true,
            ),
            (
                "in the write of confirmed",
                || {
                    kept("kill-mark-2", Some(STOPPING))
                        .with_tables(&[(".seawall-p1.mark.new", "conf")])
                },
                Some(STOPPING),
                true,
                true,
            ),
            (
                "at the stop of the service",
                || killed_at("kill-service", STOP_UNDO),
                Some(CONFIRMED),
                true,
                true,
            ),
        ];
        for (name, start, mark, file, loads) in steps {
            // The transient timer is gone after the restart, and so is the table until the load.
            let restarted = || {
                let fake = start()
                    .reply(LOAD_UNDO_TIMER, &[(0, "not-found")])
                    .reply(LIST, &[if loads { LOADED } else { (0, "") }]);
                fake.calls.borrow_mut().clear();
                fake
            };
            let fake = restarted();
            assert_eq!(fake.mark_text().as_deref(), mark, "{name}");
            assert_eq!(fake.table_file().exists(), file, "{name}");
            let skipped = fail(
                1,
                "did not load the unconfirmed tables seawall-p1 (port 22)",
            );
            let expected = if file && !loads { skipped } else { Ok(()) };
            assert_eq!(load_tables(&fake), expected, "{name}");
            assert_eq!(fake.called("nft -f -"), loads, "{name}");

            // confirm ends with a table that lasts, or takes the file back, so that no later start
            // names it and no check finds its table missing.
            let gone = "the table inet seawall-p1 is not loaded, so there is no fix to confirm";
            let expected = match (loads, file) {
                (true, _) => Ok(()),
                (false, true) => fail(2, gone),
                (false, false) => fail(1, gone),
            };
            assert_eq!(confirm(&fake, P), expected, "{name}");
            assert_eq!(fake.table_file().exists(), loads, "{name}");
            let mark = loads.then_some(CONFIRMED);
            assert_eq!(fake.mark_text().as_deref(), mark, "{name}");
            assert_eq!(load_tables(&fake), Ok(()), "{name}");

            // reverse clears each state.
            let fake = restarted().reply(LIST, &[(0, "")]);
            assert_eq!(reverse(&fake, P), Ok(()), "{name}");
            assert_eq!(entries(&fake.tables()), 0, "{name}");
            assert!(!fake.saved().exists(), "{name}");
        }
    }

    /// Ends the run at the call of `command`, as a kill does.
    fn killed(
        fake: Fake,
        command: &str,
        run: fn(&dyn Target, &str) -> Result<(), Failure>,
    ) -> Fake {
        let fake = fake.on(command, |_| std::panic::resume_unwind(Box::new(())));
        let run = std::panic::AssertUnwindSafe(|| run(&fake, P));
        assert!(std::panic::catch_unwind(run).is_err(), "{command}");
        fake
    }

    /// The fault: a `reverse` that is killed leaves a change with no guard and no way back. Until the
    /// state is restored, the timer is armed. The timer, or a person, then does the whole undo.
    #[test]
    fn a_reverse_that_is_killed_keeps_its_guard() {
        let restores: [(&str, &[&str]); 3] = [
            ("ssh-copy", &["sshd -t", RELOAD]),
            (
                "account",
                &[
                    "usermod -U admin",
                    "chage -E -1 admin",
                    "passwd -S admin",
                    "getent shadow admin",
                ],
            ),
            ("firewall", &[DELETE, LIST]),
        ];
        for (kind, restore) in restores {
            // The kill at the stop of the timer comes right after the restore, before the stop acts.
            let stop = match kind {
                "firewall" => STOP_UNDO_TIMER,
                "account" => STOP_TIMER,
                _ => STOP_SSH_TIMER,
            };
            for command in restore.iter().chain(&[stop]) {
                for again in [by_the_timer, |fake: &mut Fake| reverse(fake, P)] {
                    let why = format!("{kind} {command}");
                    let fake = killed(undo_machine(kind, true), command, reverse);
                    assert_eq!(fake.calls().last().unwrap(), command, "{why}");
                    assert_eq!(fake.called(stop), *command == stop, "{why}");
                    assert!(
                        ![STOP_SSH, STOP_SERVICE, STOP_UNDO]
                            .map(|c| fake.called(c))
                            .contains(&true),
                        "{why}"
                    );
                    assert!(fake.saved().join("step").exists(), "{why}");
                    assert_eq!(fake.listed().len(), 1, "{why}");
                    let mut fake = fake.on(RELOAD, sshd_reloads);
                    assert_eq!(again(&mut fake), Ok(()), "{why}");
                    assert_undone(&fake, kind, &why);
                    assert!(!fake.saved().exists(), "{why}");
                    assert_eq!(fake.listed(), [], "{why}");
                }
            }
        }
    }

    /// The fault: a `confirm` that is killed leaves a step that nobody can keep or undo. At the stop of
    /// the timer, the timer can still fire. At the stop of the service, a reverse that waited for the
    /// lock gets it.
    #[test]
    fn a_confirm_that_is_killed_can_be_ended_both_ways() {
        for kind in ["ssh-copy", "account", "firewall"] {
            let stops = match kind {
                "firewall" => [STOP_UNDO_TIMER, STOP_UNDO],
                "account" => [STOP_TIMER, STOP_SERVICE],
                _ => [STOP_SSH_TIMER, STOP_SSH],
            };
            for command in stops {
                let why = format!("{kind} {command}");
                let cut = || {
                    let fake = if kind == "firewall" {
                        guarded("kill-confirm")
                    } else {
                        undo_machine(kind, true)
                    };
                    let fake = killed(fake, command, confirm);
                    assert!(fake.saved().join("step").exists(), "{why}");
                    assert_eq!(fake.listed().len(), 1, "{why}");
                    fake
                };
                assert_eq!(confirm(&cut(), P), Ok(()), "{why}");
                for end in [by_the_timer, |fake: &mut Fake| reverse(fake, P)] {
                    let mut fake = cut().reply(LIST, &[(0, "")]);
                    assert_eq!(end(&mut fake), Ok(()), "{why}");
                    assert_undone(&fake, kind, &why);
                    assert!(!fake.saved().exists(), "{why}");
                    assert_eq!(fake.listed(), [], "{why}");
                }
            }
        }
    }

    /// The states that a killed `reverse`, take-back or restore leaves, then a restart: the table
    /// loads only while both files are there, and a later `reverse` clears the rest.
    #[test]
    fn a_reverse_that_is_killed_then_a_restart() {
        for (mark, file, saved) in [
            (true, true, true),
            (false, true, true),
            (true, false, true),
            (false, false, true),
            (false, false, false),
        ] {
            let case = format!("{mark} {file} {saved}");
            let fake = kept("kill-reverse", mark.then_some(CONFIRMED)).reply(LIST, &[(0, "")]);
            if !file {
                std::fs::remove_file(fake.table_file()).unwrap();
            }
            if !saved {
                std::fs::remove_dir_all(fake.saved()).unwrap();
            }
            let expected = if file && !mark {
                fail(
                    1,
                    "did not load the unconfirmed tables seawall-p1 (port 22)",
                )
            } else {
                Ok(())
            };
            assert_eq!(load_tables(&fake), expected, "{case}");
            assert_eq!(fake.called("nft -f -"), file && mark, "{case}");
            let expected = if saved {
                Ok(())
            } else {
                fail(1, "no applied step for p1")
            };
            assert_eq!(reverse(&fake, P), expected, "{case}");
            assert_eq!(entries(&fake.tables()), 0, "{case}");
        }
        // The program calls of a reverse: the files are gone before the first change of the kernel.
        let fake = kept("kill-reverse-nft", Some(CONFIRMED)).on(DELETE, |f| {
            assert_eq!(entries(&f.tables()), 0);
            assert!(f.saved().join("step").exists());
            std::panic::resume_unwind(Box::new(()))
        });
        let run = std::panic::AssertUnwindSafe(|| reverse(&fake, P));
        assert!(std::panic::catch_unwind(run).is_err());
        let fake = fake.reply(LIST, &[(0, "")]);
        assert_eq!(load_tables(&fake), Ok(()));
        assert!(!fake.called("nft -f -"));
        assert_eq!(reverse(&fake, P), Ok(()));
        assert!(!fake.saved().exists());
    }

    /// `/var` is another disk than `/etc`, and its last writes are lost: a confirmed table loads all
    /// the same, and the files need a removal by hand.
    #[test]
    fn a_confirmed_table_whose_saved_state_is_lost_loads() {
        let fake = guarded("lost-state");
        assert_eq!(confirm(&fake, P), Ok(()));
        std::fs::remove_dir_all(fake.saved()).unwrap();
        assert_eq!(load_tables(&fake), Ok(()));
        assert_eq!(*fake.inputs.borrow(), [flush_form(&file_text())]);
        for mode in [confirm, reverse] {
            assert_eq!(mode(&fake, P), fail(1, "no applied step for p1"));
        }
        assert_eq!(text(&fake.table_file()), file_text());
        assert_eq!(fake.mark_text().as_deref(), Some(CONFIRMED));
    }

    /// A mark that cannot be read: the restart does not load the table, `confirm` cannot tell
    /// whether the timer was stopped, so it keeps the file, and only `reverse` clears it.
    #[test]
    fn a_mark_that_cannot_be_read_then_a_restart() {
        let fake = kept("mark-unreadable", None)
            .reply(LOAD_UNDO_TIMER, &[(0, "not-found")])
            .reply(LIST, &[(0, "")]);
        std::fs::create_dir(fake.mark()).unwrap();
        for _ in 0..2 {
            assert_eq!(
                load_tables(&fake),
                fail(
                    1,
                    "did not load the unconfirmed tables seawall-p1 (port 22)"
                )
            );
            let gone = "the table inet seawall-p1 is not loaded, so there is no fix to confirm";
            assert_eq!(confirm(&fake, P), fail(1, &format!("{gone}{KEPT}")));
            assert!(fake.table_file().exists());
        }
        assert_eq!(reverse(&fake, P), Ok(()));
        assert!(!fake.table_file().exists());
        assert!(!fake.saved().exists());
        assert_eq!(load_tables(&fake), Ok(()));
    }

    /// A confirmed file with another text is replaced. When only the sync of the folder fails, the
    /// new file stays, because without a file a reboot would drop the confirmed rule.
    #[test]
    fn a_confirmed_file_stays_when_the_sync_of_its_replacement_fails() {
        let fake = guarded("replace-sync")
            .with_tables(&[("seawall-p1.nft", "old")])
            .with_marks(&[P]);
        // The folder and its parent, then the new file, then the folder again.
        fsops::sync_log::start(3..4);
        let result = confirm(&fake, P);
        let synced = fsops::sync_log::paths();
        fsops::sync_log::start(0..0);
        assert_eq!(synced.len(), 4);
        assert_eq!(synced[3], fake.tables().canonicalize().unwrap());
        let reason = format!("cannot write {}", fake.table_file().display());
        assert_eq!(result, fail(2, &reason));
        assert!(!fake.called(STOP_UNDO_TIMER));
        assert_eq!(text(&fake.table_file()), file_text());
    }

    /// A repeated confirm waits until the name of its file is on the disk.
    #[test]
    fn a_repeated_confirm_syncs_the_folder_of_its_file() {
        let fake = guarded("repeat-sync");
        assert_eq!(confirm(&fake, P), Ok(()));
        let stops = |f: &Fake| f.calls().iter().filter(|c| *c == STOP_UNDO_TIMER).count();
        assert_eq!(stops(&fake), 1);
        // An earlier run can have been killed between the rename of the file and the sync.
        fsops::sync_log::start(0..1);
        let result = confirm(&fake, P);
        fsops::sync_log::start(0..0);
        assert_eq!(result, not_synced(&fake));
        assert_eq!(stops(&fake), 1);
        assert_eq!(text(&fake.table_file()), file_text());
        assert_eq!(confirm(&fake, P), Ok(()));
    }

    /// The reason of a table folder that cannot be synced, with the error of the sync log.
    fn not_synced(fake: &Fake) -> Result<(), Failure> {
        let error = io::Error::from(rustix::io::Errno::IO);
        fail(
            2,
            &format!("{} cannot be synced: {error}", fake.tables().display()),
        )
    }

    /// The first confirm makes the table folder, and its sync fails. The folder is there for the
    /// next run, which must not take it for a folder that is on the disk.
    #[test]
    fn a_folder_that_was_not_synced_is_synced_by_the_next_confirm() {
        let fake = guarded("folder-sync").reply(LOAD_UNDO_TIMER, &[(0, "loaded")]);
        let confirm_with = |fail: std::ops::Range<usize>| {
            fsops::sync_log::start(fail);
            let result = confirm(&fake, P);
            let names = sync_names(&fake);
            fsops::sync_log::start(0..0);
            (result, names)
        };
        // The run that makes the folder fails at the folder, and later runs fail at its parent and at
        // the folder again.
        for (at, synced) in [
            (0, &["nftables"][..]),
            (1, &["nftables", ""]),
            (0, &["nftables"]),
            (1, &["nftables", ""]),
        ] {
            assert_eq!(
                confirm_with(at..at + 1),
                (
                    not_synced(&fake),
                    synced.iter().map(|s| s.to_string()).collect()
                )
            );
            assert!(fake.tables().is_dir());
            assert_eq!(entries(&fake.tables()), 0);
            assert!(!fake.called(STOP_UNDO_TIMER));
            no_marker(&fake);
        }
        let (result, names) = confirm_with(0..0);
        assert_eq!(result, Ok(()));
        assert_eq!(names, CONFIRM);
        assert!(fake.called(STOP_UNDO_TIMER));
        assert_eq!(text(&fake.table_file()), file_text());
    }

    /// A repeated confirm that fails keeps the file of the first one, whose fix was lasting.
    #[test]
    fn a_repeated_confirm_that_fails_keeps_the_file() {
        let fake = guarded("repeat")
            .reply(STOP_UNDO_TIMER, &[(0, ""), (1, "")])
            .reply(LOAD_UNDO_TIMER, &[(1, "")]);
        assert_eq!(confirm(&fake, P), Ok(()));
        let inode = std::fs::metadata(fake.table_file()).unwrap().ino();
        assert_eq!(
            confirm(&fake, P),
            fail(2, "cannot stop the reverse timer of p1")
        );
        assert_eq!(text(&fake.table_file()), file_text());
        assert_eq!(std::fs::metadata(fake.table_file()).unwrap().ino(), inode);
        no_marker(&fake);
    }

    /// Each failure before the timer is stopped, for a file with no mark and for a confirmed one. Only
    /// the mark tells a file of a confirm that failed from the file of a confirmed plan.
    #[test]
    fn a_failed_confirm_takes_back_only_an_unconfirmed_file() {
        type Break = fn(Fake) -> Fake;
        let gone = "the table inet seawall-p1 is not loaded, so there is no fix to confirm";
        let cases: [(&str, Break, i32, &str); 6] = [
            ("gone", |f| f.reply(LIST, &[(0, "")]), 1, gone),
            (
                "nft",
                |f| f.reply(LIST, &[(1, "")]),
                2,
                "nft list tables failed",
            ),
            (
                "unit",
                |f| f.reply(ENABLED, &[(1, "disabled")]),
                2,
                "seawall-firewall.service is not enabled, so the table would not survive a restart",
            ),
            ("drop-in", |f| f.reply(DROP_INS, &[(0, "")]), 2, NO_DROP_IN),
            (
                "folder",
                |f| {
                    chmod(&f.tables(), 0o777);
                    f
                },
                2,
                "is writable by its group or by others",
            ),
            (
                "timer",
                |f| {
                    f.reply(STOP_UNDO_TIMER, &[(1, "")])
                        .reply(LOAD_UNDO_TIMER, &[(0, "loaded")])
                },
                2,
                "cannot stop the reverse timer of p1",
            ),
        ];
        for (name, damage, code, reason) in cases {
            for confirmed in [true, false] {
                let mark = confirmed.then_some(CONFIRMED);
                let fake = damage(kept(&format!("back-{name}-{confirmed}"), mark));
                let reason = if name == "folder" {
                    format!("{} {reason}", fake.tables().display())
                } else {
                    reason.to_string()
                };
                // Without the mark, the call removes a file, so it never exits 1.
                let code = if confirmed { code } else { 2 };
                assert_eq!(confirm(&fake, P), fail(code, &reason), "{name} {confirmed}");
                assert_eq!(fake.table_file().exists(), confirmed, "{name} {confirmed}");
                assert_eq!(fake.mark_text().as_deref(), mark, "{name} {confirmed}");
                assert_eq!(fake.called(STOP_UNDO_TIMER), name == "timer");
                assert!(!fake.called(STOP_UNDO));
                assert!(fake.saved().join("step").exists());
                no_marker(&fake);
            }
        }
    }

    /// Nothing is removed behind a link, and the files can come back with the folder.
    #[test]
    fn a_table_folder_that_is_a_link_keeps_the_mark() {
        let aside = |fake: &Fake| {
            let real = fake.root.join("aside");
            std::fs::rename(fake.tables(), &real).unwrap();
            symlink(&real, fake.tables()).unwrap();
            real
        };
        for (timer, mark) in [
            ("loaded", STOPPING),
            ("not-found", STOPPING),
            ("not-found", CONFIRMED),
        ] {
            let fake = kept("link-mark", Some(mark)).reply(LOAD_UNDO_TIMER, &[(0, timer)]);
            let real = aside(&fake);
            let dir = fake.tables().display().to_string();
            let left = if timer == "loaded" {
                format!(", and {}", behind_a_link(&fake))
            } else {
                KEPT.to_string()
            };
            let reason = format!("{dir} is not a folder, or has a link on its path{left}");
            assert_eq!(confirm(&fake, P), fail(2, &reason), "{timer} {mark}");
            assert_eq!(text(&real.join("seawall-p1.nft")), file_text());
            assert_eq!(text(&real.join("seawall-p1.mark")), mark);
            // The folder is put back: the mark and the timer decide again.
            std::fs::remove_file(fake.tables()).unwrap();
            std::fs::rename(&real, fake.tables()).unwrap();
            let fake = fake.reply(ENABLED, &[(1, "disabled")]);
            assert_eq!(confirm(&fake, P).unwrap_err().code, 2);
            assert_eq!(fake.table_file().exists(), timer != "loaded");
            assert_eq!(fake.mark().exists(), timer != "loaded");
        }
    }

    #[test]
    fn a_confirm_that_succeeds_leaves_the_confirmed_mark() {
        for mark in [None, Some(STOPPING), Some(CONFIRMED), Some("")] {
            let fake = kept("mark-ok", mark);
            let file = inode(&fake.table_file());
            let before = mark.map(|_| inode(&fake.mark()));
            assert_eq!(confirm(&fake, P), Ok(()), "{mark:?}");
            assert_eq!(fake.mark_text().as_deref(), Some(CONFIRMED), "{mark:?}");
            assert_eq!(inode(&fake.table_file()), file, "{mark:?}");
            // The mark of a confirmed plan is not written again.
            if mark == Some(CONFIRMED) {
                assert_eq!(before, Some(inode(&fake.mark())));
            }
        }
    }

    /// The file of a confirmed plan with the rules of another helper version.
    #[test]
    fn a_confirmed_file_with_another_text_is_replaced_and_never_removed() {
        let old = |name: &str| {
            guarded(name)
                .with_tables(&[("seawall-p1.nft", "old")])
                .with_marks(&[P])
        };
        let fake = old("text-ok").on(STOP_UNDO_TIMER, |f| {
            assert_eq!(f.mark_text().as_deref(), Some(CONFIRMED))
        });
        assert_eq!(confirm(&fake, P), Ok(()));
        assert_eq!(text(&fake.table_file()), file_text());

        // A folder at the temporary name fails the write, also for root.
        let fake = old("text-write");
        std::fs::create_dir(fake.tables().join(".seawall-p1.nft.new")).unwrap();
        assert_eq!(
            confirm(&fake, P),
            fail(2, &format!("cannot write {}", fake.table_file().display()))
        );
        assert_eq!(text(&fake.table_file()), "old");
        assert!(!fake.called(STOP_UNDO_TIMER));

        let fake = old("text-timer")
            .reply(STOP_UNDO_TIMER, &[(1, "")])
            .reply(LOAD_UNDO_TIMER, &[(0, "loaded")]);
        assert_eq!(
            confirm(&fake, P),
            fail(2, "cannot stop the reverse timer of p1")
        );
        assert_eq!(text(&fake.table_file()), file_text());
        assert_eq!(fake.mark_text().as_deref(), Some(CONFIRMED));
    }

    /// The timer is not touched, and the target reverses the step by itself.
    #[test]
    fn a_mark_that_cannot_be_written_stops_the_confirm() {
        for mark in [None, Some("")] {
            let fake = kept("mark-write", mark).reply(LOAD_UNDO_TIMER, &[(0, "loaded")]);
            // A folder at the temporary name fails the write, also for root.
            let temporary = fake.tables().join(".seawall-p1.mark.new");
            std::fs::create_dir(&temporary).unwrap();
            let reason = format!("cannot write {}", fake.mark().display());
            assert_eq!(confirm(&fake, P), fail(2, &reason));
            assert!(!fake.table_file().exists());
            assert!(!fake.mark().exists());
            assert!(!fake.called(STOP_UNDO_TIMER));
            no_marker(&fake);
            std::fs::remove_dir(&temporary).unwrap();
            assert_eq!(confirm(&fake, P), Ok(()));
        }
    }

    /// The timer is stopped, so the step lasts with the mark that is there.
    #[test]
    fn a_mark_that_cannot_be_changed_keeps_the_file() {
        let fake = guarded("mark-stuck").on(STOP_UNDO_TIMER, |f| {
            std::fs::create_dir(f.tables().join(".seawall-p1.mark.new")).unwrap()
        });
        let reason = format!(
            "cannot write {}. The timer is stopped and the table file stays. Send confirm again",
            fake.mark().display()
        );
        assert_eq!(confirm(&fake, P), fail(2, &reason));
        assert_eq!(text(&fake.table_file()), file_text());
        assert_eq!(fake.mark_text().as_deref(), Some(STOPPING));
        // A reverse that waits for the lock ends all the same.
        assert!(fake.called(STOP_UNDO));
        assert_eq!(load_tables(&fake), Ok(()));
        // A second confirm that fails keeps the file: the first one stopped the timer.
        let fake = fake
            .reply(ENABLED, &[(1, "disabled"), (0, "enabled")])
            .reply(LOAD_UNDO_TIMER, &[(0, "not-found")]);
        assert_eq!(confirm(&fake, P).unwrap_err().code, 2);
        assert_eq!(text(&fake.table_file()), file_text());
        std::fs::remove_dir(fake.tables().join(".seawall-p1.mark.new")).unwrap();
        assert_eq!(confirm(&fake, P), Ok(()));
        assert_eq!(fake.mark_text().as_deref(), Some(CONFIRMED));
        assert_eq!(text(&fake.table_file()), file_text());
    }

    /// Each mark, for each state of the timer and each failure. A file with no mark goes whatever the
    /// timer says: a restart ended it, and no confirm stopped it.
    #[test]
    fn a_failed_confirm_keeps_the_file_of_a_stopped_timer() {
        type Break = fn(Fake) -> Fake;
        let gone = "the table inet seawall-p1 is not loaded, so there is no fix to confirm";
        let failures: [(&str, Break, i32, &str); 3] = [
            ("gone", |f| f.reply(LIST, &[(0, "")]), 1, gone),
            (
                "unit",
                |f| f.reply(ENABLED, &[(1, "disabled")]),
                2,
                "seawall-firewall.service is not enabled, so the table would not survive a restart",
            ),
            ("drop-in", |f| f.reply(DROP_INS, &[(0, "")]), 2, NO_DROP_IN),
        ];
        // The mark, the answer of systemctl for the timer, and whether the file stays.
        let starts = [
            (Some(STOPPING), (0, "not-found"), true),
            (Some(STOPPING), (1, ""), true),
            (Some(STOPPING), (0, "loaded"), false),
            (Some("other"), (0, "not-found"), true),
            (Some("other"), (0, "loaded"), false),
            (None, (0, "not-found"), false),
            (None, (1, ""), false),
            (None, (0, "loaded"), false),
        ];
        for (name, damage, code, reason) in failures {
            for (mark, timer, stays) in starts {
                let case = format!("{name} {mark:?} {timer:?}");
                let fake =
                    damage(kept(&format!("stopped-{name}"), mark)).reply(LOAD_UNDO_TIMER, &[timer]);
                let expected = if stays {
                    fail(code, &format!("{reason}{KEPT}"))
                } else {
                    fail(2, reason)
                };
                assert_eq!(confirm(&fake, P), expected, "{case}");
                assert_eq!(fake.table_file().exists(), stays, "{case}");
                assert_eq!(fake.mark().exists(), stays, "{case}");
                assert!(!fake.called(STOP_UNDO_TIMER), "{case}");
                no_marker(&fake);
                if stays {
                    // Sent again after the cause is gone, it succeeds with the same file.
                    let fake = fake
                        .reply(LIST, &[LOADED])
                        .reply(ENABLED, &[(0, "enabled")])
                        .reply(DROP_INS, &[(0, NFTABLES_DROP_IN)]);
                    assert_eq!(confirm(&fake, P), Ok(()), "{case}");
                    assert_eq!(text(&fake.table_file()), file_text(), "{case}");
                    assert_eq!(fake.mark_text().as_deref(), Some(CONFIRMED), "{case}");
                }
            }
        }
    }

    /// The stop of the timer can have worked when systemctl gives no answer.
    #[test]
    fn a_stop_of_the_timer_with_no_answer_keeps_the_file() {
        let fake = guarded("stop-unknown")
            .reply(STOP_UNDO_TIMER, &[(1, ""), (0, "")])
            .reply(LOAD_UNDO_TIMER, &[(1, "")]);
        assert_eq!(
            confirm(&fake, P),
            fail(
                2,
                "cannot stop the reverse timer of p1. The timer can be stopped already, so no \
                 table file is removed"
            )
        );
        assert_eq!(text(&fake.table_file()), file_text());
        assert_eq!(fake.mark_text().as_deref(), Some(STOPPING));
        no_marker(&fake);
        assert_eq!(confirm(&fake, P), Ok(()));
        assert_eq!(text(&fake.table_file()), file_text());
        assert_eq!(fake.mark_text().as_deref(), Some(CONFIRMED));
    }

    #[test]
    fn a_confirm_that_cannot_take_the_file_back_names_it() {
        if is_root() {
            skip("root writes to a folder with no write permission");
            return;
        }
        let fake = guarded("stuck-file")
            .reply(LIST, &[LOADED, (0, "")])
            .reply(LOAD_UNDO_TIMER, &[(0, "loaded")])
            .reply(STOP_UNDO_TIMER, &[(1, "")])
            .on(STOP_UNDO_TIMER, |f| chmod(&f.tables(), 0o555));
        let reason = format!(
            "cannot stop the reverse timer of p1, and cannot remove {} or sync its folder, and \
             cannot remove {} or sync its folder",
            fake.mark().display(),
            fake.table_file().display()
        );
        assert_eq!(confirm(&fake, P), fail(2, &reason));
        no_marker(&fake);
        assert_eq!(
            fake.calls(),
            [
                LIST,
                ENABLED,
                DROP_INS,
                STOP_UNDO_TIMER,
                LOAD_UNDO_TIMER,
                LOAD_UNDO_TIMER
            ]
            .map(String::from)
        );
        // Both stay, and the timer is still there: a later confirm that fails takes both back.
        assert!(fake.table_file().exists());
        assert_eq!(fake.mark_text().as_deref(), Some(STOPPING));
        chmod(&fake.tables(), 0o755);
        let fake = fake.reply(LIST, &[(1, "")]);
        assert_eq!(confirm(&fake, P), fail(2, "nft list tables failed"));
        assert_eq!(entries(&fake.tables()), 0);
    }

    #[test]
    fn confirm_reads_the_step_file() {
        let fake = Fake::new("confirm-nostep").with_saved(&[]);
        assert_eq!(
            confirm(&fake, P),
            fail(2, "the saved state of p1 has no step file")
        );
        assert!(fake.calls().is_empty());
        no_marker(&fake);
        let fake = Fake::new("confirm-broken").with_saved(&[("step", "account_lock  admin\n")]);
        assert_eq!(
            confirm(&fake, P),
            fail(2, "the step file of p1 breaks the input rules")
        );
        assert!(fake.calls().is_empty());
        no_marker(&fake);
    }

    #[test]
    fn the_other_steps_never_touch_the_table_folder() {
        for (i, (step, stops)) in [
            ("ssh_disable_password_login\n", [STOP_SSH_TIMER, STOP_SSH]),
            ("account_lock admin\n", [STOP_TIMER, STOP_SERVICE]),
        ]
        .into_iter()
        .enumerate()
        {
            let fake = Fake::new(&format!("other-{i}"))
                .with_saved(&[("step", step), ("status", "L\n")])
                .reply("passwd -S admin", &[(0, PASSWD_L)])
                .with_tables(&[("seawall-p1.nft", "x")]);
            assert_eq!(confirm(&fake, P), Ok(()));
            assert_eq!(fake.calls(), stops);
            assert_eq!(reverse(&fake, P), Ok(()));
            assert_eq!(text(&fake.table_file()), "x");
            assert!(!fake.tables_lock().exists());
        }
    }

    #[test]
    fn reverse_removes_the_file_before_the_table() {
        let fake = Fake::new("rev-both")
            .with_saved(&FW_SAVED)
            .with_tables(&[
                ("seawall-p1.nft", "x"),
                (".seawall-p1.nft.new", "x"),
                (".seawall-p1.mark.new", "x"),
                ("seawall-p2.nft", "x"),
            ])
            .with_marks(&[P])
            .on(DELETE, |f| {
                assert!(!f.table_file().exists());
                assert!(!f.mark().exists());
            });
        assert_eq!(reverse(&fake, P), Ok(()));
        assert!(fake.called(DELETE));
        assert!(!fake.saved().exists());
        // Only the other plan's file is left.
        assert_eq!(entries(&fake.tables()), 1);
        assert!(fake.tables().join("seawall-p2.nft").exists());
        // No file: an empty folder, as after an apply with a guard.
        let fake = Fake::new("rev-nofile")
            .with_saved(&FW_SAVED)
            .with_tables(&[]);
        assert_eq!(reverse(&fake, P), Ok(()));
        // No table: nft delete fails, and the list does not have it.
        let fake = Fake::new("rev-notable")
            .with_saved(&FW_SAVED)
            .with_tables(&[("seawall-p1.nft", "x")])
            .reply(DELETE, &[(1, "")]);
        assert_eq!(reverse(&fake, P), Ok(()));
        assert!(!fake.table_file().exists());
        // Neither.
        let fake = Fake::new("rev-neither")
            .with_saved(&FW_SAVED)
            .with_tables(&[])
            .reply(DELETE, &[(1, "")]);
        assert_eq!(reverse(&fake, P), Ok(()));
    }

    /// The delete is tried again for as long as the table is there. A later reverse removes it.
    #[test]
    fn a_reverse_whose_nft_fails_has_removed_the_file() {
        let mut lists = vec![LOADED; 10];
        lists.push((0, ""));
        let fake = Fake::new("rev-nft")
            .with_saved(&FW_SAVED)
            .with_tables(&[("seawall-p1.nft", "x")])
            .reply(DELETE, &[(1, "")])
            .reply(LIST, &lists);
        assert_eq!(reverse(&fake, P), fail(2, STAYS));
        let deletes = fake.calls().iter().filter(|call| *call == DELETE).count();
        assert_eq!(deletes, 10);
        assert_eq!(*fake.pauses.borrow(), [Duration::from_millis(200); 9]);
        assert!(!fake.table_file().exists());
        assert!(fake.saved().join("reverse-failed").exists());
        assert_eq!(reverse(&fake, P), Ok(()));
        assert!(!fake.saved().exists());
    }

    /// The timer runs its reverse once, so a file that stays must not keep a client locked out.
    #[test]
    fn a_reverse_that_cannot_remove_the_file_still_removes_the_table() {
        if is_root() {
            skip("root writes to a folder with no write permission");
            return;
        }
        for (timer, marked) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut fake = Fake::new(&format!("rev-stuck-{timer}-{marked}"))
                .with_saved(&FW_SAVED)
                .with_tables(&[("seawall-p1.nft", "x")]);
            if marked {
                fake = fake.with_marks(&[P]);
            }
            let end = if timer { undo_firewall } else { reverse };
            chmod(&fake.tables(), 0o555);
            let file = fake.table_file().display().to_string();
            let reason = if marked {
                format!(
                    "cannot remove {} or sync its folder, and cannot remove {file} or sync its \
                     folder, so a restart can load the table again. The table is removed. The saved \
                     state stays",
                    fake.mark().display()
                )
            } else {
                format!(
                    "cannot remove {file} or sync its folder. The table is removed, and no restart \
                     loads it. The saved state stays"
                )
            };
            assert_eq!(end(&fake, P), fail(2, &reason), "{timer}");
            assert!(fake.saved().join("reverse-failed").exists());
            assert!(fake.called(DELETE));
            assert!(fake.table_file().exists());
            // A later reverse that can remove the file clears the rest.
            chmod(&fake.tables(), 0o755);
            assert_eq!(reverse(&fake, P), Ok(()));
            assert_eq!(entries(&fake.tables()), 0);
            assert!(!fake.saved().exists());
        }
        // The table stays too: the reason names both.
        let fake = Fake::new("rev-stuck-both")
            .with_saved(&FW_SAVED)
            .with_tables(&[("seawall-p1.nft", "x")])
            .reply(LIST, &[LOADED]);
        chmod(&fake.tables(), 0o555);
        let reason = format!(
            "cannot remove {} or sync its folder, and {STAYS}",
            fake.table_file().display()
        );
        assert_eq!(reverse(&fake, P), fail(2, &reason));
        // An absent name in the same folder is no failure.
        let fake = Fake::new("rev-stuck-absent")
            .with_saved(&FW_SAVED)
            .with_tables(&[]);
        chmod(&fake.tables(), 0o555);
        assert_eq!(reverse(&fake, P), Ok(()));
        assert!(fake.called(DELETE));
    }

    /// The files of a confirmed step are out of sight, and they load again when the folder is back.
    /// So the reverse removes the table, and it fails and keeps the saved state until it has removed
    /// the files too.
    #[test]
    fn a_reverse_without_the_table_folder_fails_until_it_is_back() {
        let missing = "does not exist";
        let no_folder = "is not a folder, or has a link on its path";
        let places: [(Hook, &str); 3] = [
            (|_| {}, missing),
            (|f| std::fs::write(f.tables(), "").unwrap(), no_folder),
            (
                |f| symlink(f.root.join("aside"), f.tables()).unwrap(),
                no_folder,
            ),
        ];
        for (i, (place, why)) in places.into_iter().enumerate() {
            for timer in [false, true] {
                let name = format!("rev-place-{i}-{timer}");
                let fake = kept(&name, Some(CONFIRMED)).reply(LIST, &[(0, "")]);
                let end = if timer { undo_firewall } else { reverse };
                let aside = fake.root.join("aside");
                std::fs::rename(fake.tables(), &aside).unwrap();
                place(&fake);
                let left = |file: PathBuf| {
                    let (file, dir) = (file.display(), fake.tables());
                    format!("{file} can be left, because {} {why}", dir.display())
                };
                let reason = format!(
                    "{}, and {}, so a restart can load the table again. The table is removed. The \
                     saved state stays",
                    left(fake.mark()),
                    left(fake.table_file())
                );
                assert_eq!(end(&fake, P), fail(2, &reason), "{name}");
                assert!(fake.called(DELETE), "{name}");
                assert!(fake.saved().join("reverse-failed").exists(), "{name}");
                assert_eq!(entries(&aside), 2, "{name}");

                let _ = std::fs::remove_file(fake.tables());
                std::fs::rename(&aside, fake.tables()).unwrap();
                assert_eq!(reverse(&fake, P), Ok(()), "{name}");
                assert_eq!(entries(&fake.tables()), 0, "{name}");
                assert!(!fake.saved().exists(), "{name}");
            }
        }
        // No start loads a folder at the name of the file.
        let fake = guarded("rev-place-name").reply(LIST, &[(0, "")]);
        std::fs::create_dir_all(fake.table_file()).unwrap();
        assert_eq!(reverse(&fake, P), Ok(()));
        assert!(fake.called(DELETE));
        assert!(!fake.saved().exists());
    }

    // --- load-tables ----------------------------------------------------------------------------

    #[test]
    fn load_tables_with_nothing_to_load() {
        let fake = Fake::new("load-none");
        assert_eq!(load_tables(&fake), Ok(()));
        assert!(!fake.state().exists());
        let fake = Fake::new("load-empty").with_tables(&[]);
        assert_eq!(load_tables(&fake), Ok(()));
        let fake = Fake::new("load-names").with_tables(&[
            ("other.nft", "x"),
            ("seawall-1p.nft", "x"),
            ("seawall-p1.nft.bak", "x"),
            (".seawall-p1.nft.new", "x"),
            ("seawall-p1", "x"),
            ("seawall-p1.mark", CONFIRMED),
            (".seawall-p1.mark.new", CONFIRMED),
        ]);
        assert_eq!(load_tables(&fake), Ok(()));
        assert!(fake.calls().is_empty());
    }

    #[test]
    fn load_tables_loads_each_file_in_order() {
        let [a, b] = ["seawall-a", "seawall-b"].map(text_of);
        let fake = Fake::new("load-two")
            .with_tables(&[("seawall-b.nft", &b), ("seawall-a.nft", &a)])
            .with_marks(&["a", "b"]);
        for _ in 0..2 {
            fake.calls.borrow_mut().clear();
            fake.inputs.borrow_mut().clear();
            assert_eq!(load_tables(&fake), Ok(()));
            assert_eq!(
                fake.calls(),
                [
                    "nft -f -",
                    "nft list table inet seawall-a",
                    "nft -f -",
                    "nft list table inet seawall-b",
                ]
            );
            assert_eq!(*fake.inputs.borrow(), [&a, &b].map(|text| flush_form(text)));
        }
        // The lock is free again after the run.
        assert_eq!(confirm(&fake, P), fail(1, "no applied step for p1"));
    }

    #[test]
    fn a_bad_file_does_not_stop_the_others() {
        // nft refuses both forms of the text.
        let fake = with_plans("load-bad", &["a", "b", "c"]).reply(
            NFT,
            &[(0, ""), (1, ""), (1, ""), (0, "")].repeat(LOAD_TRIES),
        );
        assert_eq!(
            load_tables(&fake),
            fail(
                1,
                "cannot load the tables seawall-b (port 22, nft did not load it)"
            )
        );
        assert!(fake.called("nft list table inet seawall-a"));
        assert!(fake.called("nft list table inet seawall-c"));
        // nft exits 0 and the table is not there.
        let fake = with_plans("load-nothing", &["a", "b", "c"])
            .reply("nft list table inet seawall-a", &[(1, "")])
            .reply("nft list table inet seawall-c", &[(1, "")]);
        assert_eq!(
            load_tables(&fake),
            fail(
                1,
                "cannot load the tables seawall-a (port 22, nft did not load it), \
                 seawall-c (port 22, nft did not load it)"
            )
        );
        let fake = with_plans("load-nonft", &["a"]).missing("nft -f -");
        assert_eq!(
            load_tables(&fake),
            fail(
                1,
                "cannot load the tables seawall-a (port 22, nft did not load it)"
            )
        );
    }

    /// The account of the firewall fix can make any number of files, and the network waits for the load.
    #[test]
    fn a_load_looks_at_no_more_than_the_first_tables() {
        let ids: Vec<String> = (0..=MAX_TABLES).map(|n| format!("p{n:03}")).collect();
        let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
        let fake = with_plans("load-many", &ids);
        assert_eq!(
            load_tables(&fake),
            fail(
                1,
                "the folder has 257 table files, and only the first 256 were looked at"
            )
        );
        assert_eq!(fake.inputs.borrow().len(), MAX_TABLES);
        assert!(!fake.called("nft list table inet seawall-p256"));
    }

    /// Another program changes the rules during the load, once. The next round loads every table
    /// again, because the change can have removed one that was loaded already.
    #[test]
    fn load_tables_tries_again_after_a_load_that_failed_once() {
        let [a, b] = ["seawall-a", "seawall-b"].map(text_of);
        let [in_a, in_b] = [&a, &b].map(|text| flush_form(text));
        let rows = [
            (
                "nft list table inet seawall-a",
                vec![(1, ""), (0, "")],
                vec![&in_a, &in_b, &in_a, &in_b],
            ),
            (
                NFT,
                vec![(1, ""), (1, ""), (0, "")],
                vec![&in_a, &a, &in_b, &in_a, &in_b],
            ),
        ];
        for (command, replies, inputs) in rows {
            let fake = with_plans("load-once", &["a", "b"]).reply(command, &replies);
            assert_eq!(load_tables(&fake), Ok(()), "{command}");
            assert_eq!(fake.inputs.borrow().iter().collect::<Vec<_>>(), inputs);
            assert_eq!(*fake.pauses.borrow(), [LOAD_PAUSE], "{command}");
        }
    }

    /// The rounds end, and they end long before another run gives up on the lock.
    #[test]
    fn load_tables_ends_its_rounds() {
        let fake = with_plans("load-never", &["a", "b"])
            .reply("nft list table inet seawall-b", &[(1, "")]);
        assert_eq!(
            load_tables(&fake),
            fail(
                1,
                "cannot load the tables seawall-b (port 22, nft did not load it)"
            )
        );
        let loads = |fake: &Fake| fake.calls().iter().filter(|c| *c == NFT).count();
        // Each round loads both tables. The check after the load of b fails.
        assert_eq!(loads(&fake), 2 * LOAD_TRIES);
        assert_eq!(*fake.pauses.borrow(), vec![LOAD_PAUSE; LOAD_TRIES - 1]);
        assert!(fake.pauses.borrow().iter().sum::<Duration>() < RULESET_LOCK_WAIT / 2);

        // Another try gives the same answer for these two, so there is none.
        let fake = with_plans("load-no-retry", &["a", "b", "c"]);
        chmod(&fake.tables().join("seawall-b.nft"), 0o664);
        std::fs::remove_file(fake.tables().join("seawall-c.mark")).unwrap();
        assert_eq!(
            load_tables(&fake),
            fail(
                1,
                "cannot load the tables seawall-b (port 22, the file is writable by its group or by \
                 others), and did not load the unconfirmed tables seawall-c (port 22)"
            )
        );
        assert_eq!(loads(&fake), 1);
        assert!(fake.pauses.borrow().is_empty());
    }

    /// One table that `nft` never loads must not hold the lock for all rounds when `nft` is slow.
    /// `load-ruleset` would give up on the lock, and the stock command would open every port.
    #[test]
    fn load_tables_starts_no_new_try_late() {
        const FAILS: (i32, &str) = (1, "");
        const LOADS: (i32, &str) = (0, "");
        let no_more = "port 22, nft did not load it";
        let b = format!("seawall-b ({no_more})");
        let both = format!("seawall-a ({no_more}), {b}");
        // With 300 ms for each run, the first two rounds end after 3.8 seconds, and the third one
        // reaches the limit after its second table.
        let cut = ["a", "b", "c", "a", "b", "c", "a", "b"];
        for (name, millis, list_a, list_b, loaded, named) in [
            ("cut", 300, vec![LOADS], vec![FAILS], &cut[..], &b),
            // The round that is cut short does not clear a table, and it can add one.
            (
                "cleared",
                300,
                vec![LOADS],
                vec![FAILS, FAILS, LOADS],
                &cut,
                &b,
            ),
            (
                "added",
                300,
                vec![LOADS, LOADS, FAILS],
                vec![FAILS],
                &cut,
                &both,
            ),
            // The first round loads every table, however long it takes.
            ("slow", 2000, vec![LOADS], vec![FAILS], &cut[..3], &b),
        ] {
            let mut fake = with_plans("load-late", &["a", "b", "c"])
                .reply("nft list table inet seawall-a", &list_a)
                .reply("nft list table inet seawall-b", &list_b);
            fake.nft_time = Duration::from_millis(millis);
            let reason = format!("cannot load the tables {named}");
            assert_eq!(load_tables(&fake), fail(1, &reason), "{name}");
            let loaded: Vec<String> = loaded
                .iter()
                .map(|id| flush_form(&text_of(&format!("seawall-{id}"))))
                .collect();
            assert_eq!(*fake.inputs.borrow(), loaded, "{name}");
        }
    }

    /// The port in the message, also from a text that another account wrote.
    #[test]
    fn load_tables_names_the_port_of_a_table() {
        let rule = |port: &str| format!("\t\ttcp dport {port} ip saddr {{ 10.0.0.1 }} accept\n");
        for (text, shown) in [
            (firewall_rules("seawall-a", 8080, "10.0.0.1"), "port 8080"),
            (firewall_rules("seawall-a", 65535, "fd00::1"), "port 65535"),
            (firewall_rules("seawall-a", 1, "fd00::1,10.0.0.1"), "port 1"),
            (rule("8080"), "port 8080"),
            (rule("0"), "port unknown"),
            (rule("65536"), "port unknown"),
            (rule("8080x"), "port unknown"),
            (rule("+8080"), "port unknown"),
            (rule("08080"), "port unknown"),
            (rule("80\u{1b}[31m"), "port unknown"),
            ("tcp dport 8080 accept\n".to_string(), "port unknown"),
            ("tcp dport 8080".to_string(), "port unknown"),
            (String::new(), "port unknown"),
        ] {
            let fake = Fake::new("load-port").with_tables(&[("seawall-a.nft", &text)]);
            let reason = format!("did not load the unconfirmed tables seawall-a ({shown})");
            assert_eq!(load_tables(&fake), fail(1, &reason), "{text:?}");
        }
    }

    /// What a mark holds, and whether the table loads.
    #[test]
    fn load_tables_leaves_out_an_unconfirmed_table() {
        type Change = fn(&Fake);
        let words: [(Option<&str>, bool); 9] = [
            (Some(CONFIRMED), true),
            (Some(STOPPING), true),
            (None, false),
            (Some(""), false),
            (Some("\n"), false),
            (Some("stop"), false),
            (Some("stopping-timer\n"), false),
            (Some("confirmed\n"), false),
            (Some("confirmed stopping-timer"), false),
        ];
        let changes: [(&str, Change); 6] = [
            ("bytes", |f| std::fs::write(f.mark(), b"\xff\0").unwrap()),
            ("folder", |f| std::fs::create_dir(f.mark()).unwrap()),
            ("link to nothing", |f| symlink("nothing", f.mark()).unwrap()),
            ("link to the text", |f| {
                std::fs::write(f.root.join("real"), CONFIRMED).unwrap();
                symlink(f.root.join("real"), f.mark()).unwrap();
            }),
            ("writable by its group", |f| {
                std::fs::write(f.mark(), CONFIRMED).unwrap();
                chmod(&f.mark(), 0o664);
            }),
            ("writable by others", |f| {
                std::fs::write(f.mark(), CONFIRMED).unwrap();
                chmod(&f.mark(), 0o646);
            }),
        ];
        let words =
            words.map(|(mark, loads)| (kept("load-mark", mark), loads, format!("{mark:?}")));
        let changes = changes.map(|(name, change)| {
            let fake = kept("load-change", None);
            change(&fake);
            (fake, false, name.to_string())
        });
        for (fake, loads, name) in words.into_iter().chain(changes) {
            let expected = if loads {
                Ok(())
            } else {
                fail(
                    1,
                    "did not load the unconfirmed tables seawall-p1 (port 22)",
                )
            };
            assert_eq!(load_tables(&fake), expected, "{name}");
            assert_eq!(fake.called("nft -f -"), loads, "{name}");
            // The load changes no file.
            assert_eq!(text(&fake.table_file()), file_text(), "{name}");
        }
        // The other tables load, and the one line names each kind.
        let [a, b, z] = ["seawall-a", "seawall-b", "seawall-z"].map(text_of);
        let fake = kept("load-all-kinds", None)
            .with_tables(&[
                ("seawall-a.nft", &a),
                ("seawall-b.nft", &b),
                ("seawall-z.nft", &z),
            ])
            .with_marks(&["a", "b", "z"])
            .reply(
                NFT,
                &[(0, ""), (1, ""), (1, ""), (0, "")].repeat(LOAD_TRIES),
            );
        assert_eq!(
            load_tables(&fake),
            fail(
                1,
                "cannot load the tables seawall-b (port 22, nft did not load it), and did not \
                 load the unconfirmed tables seawall-p1 (port 22)"
            )
        );
        let round = [flush_form(&a), flush_form(&b), b, flush_form(&z)];
        assert_eq!(*fake.inputs.borrow(), vec![round; LOAD_TRIES].concat());
    }

    /// `/var` is not mounted yet, or somebody removed the state folder: the load does not differ.
    #[test]
    fn load_tables_never_looks_at_the_state_folder() {
        let places: [Hook; 4] = [
            |_| {},
            |f| std::fs::create_dir(f.state()).unwrap(),
            |f| std::fs::write(f.state(), "").unwrap(),
            |f| symlink("nothing", f.state()).unwrap(),
        ];
        let a = text_of("seawall-a");
        for (i, place) in places.into_iter().enumerate() {
            let fake = Fake::new("load-no-state")
                .with_tables(&[("seawall-a.nft", &a), ("seawall-b.nft", "b")])
                .with_marks(&["a"]);
            place(&fake);
            let before = std::fs::symlink_metadata(fake.state())
                .ok()
                .map(|m| m.ino());
            assert_eq!(
                load_tables(&fake),
                fail(
                    1,
                    "did not load the unconfirmed tables seawall-b (port unknown)"
                ),
                "{i}"
            );
            assert_eq!(*fake.inputs.borrow(), [flush_form(&a)], "{i}");
            let after = std::fs::symlink_metadata(fake.state())
                .ok()
                .map(|m| m.ino());
            assert_eq!(after, before, "{i}");
            if fake.state().is_dir() {
                assert_eq!(entries(&fake.state()), 0, "{i}");
            }
        }
    }

    #[test]
    fn load_tables_loads_no_file_that_another_can_change() {
        let fake = Fake::new("load-files")
            .with_tables(&[
                ("seawall-mode.nft", &text_of("seawall-mode")),
                ("seawall-long.nft", &"#".repeat(MAX_TABLE_FILE + 1)),
            ])
            .with_marks(&["mode", "long", "link", "folder"]);
        std::fs::create_dir(fake.tables().join("seawall-folder.nft")).unwrap();
        chmod(&fake.tables().join("seawall-mode.nft"), 0o664);
        // The port of a file behind a link never gets into the message.
        std::fs::write(fake.root.join("real"), text_of("seawall-link")).unwrap();
        symlink(
            fake.root.join("real"),
            fake.tables().join("seawall-link.nft"),
        )
        .unwrap();
        assert_eq!(
            load_tables(&fake),
            fail(
                1,
                "cannot load the tables \
                 seawall-folder (port unknown, the file is not a regular file, or has a link on its path), \
                 seawall-link (port unknown, the file is not a regular file, or has a link on its path), \
                 seawall-long (port unknown, the file has more than 65536 bytes), \
                 seawall-mode (port 22, the file is writable by its group or by others)"
            )
        );
        assert!(fake.calls().is_empty());

        // A folder that another account can change: the message names what is in it.
        let ids: Vec<String> = (10..31).map(|n| format!("p{n}")).collect();
        let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
        let first = ids[..MAX_NAMED]
            .iter()
            .map(|id| format!("seawall-{id} (port 22)"));
        let first = first.collect::<Vec<_>>().join(", ");
        for (plans, named) in [
            (
                &["b", "a"][..],
                ": seawall-a (port 22), seawall-b (port 22)",
            ),
            (&ids[..MAX_NAMED], &format!(": {first}")),
            (&ids[..], &format!(": {first} and 1 more")),
            (&[], ""),
        ] {
            let fake = with_plans("load-folder-mode", plans)
                .with_tables(&[("other.nft", "x"), ("seawall-1p.nft", "x")]);
            chmod(&fake.tables(), 0o775);
            let reason = format!(
                "{} is writable by its group or by others, so no table is loaded{named}",
                fake.tables().display()
            );
            assert_eq!(load_tables(&fake), fail(1, &reason));
            assert!(fake.calls().is_empty());
        }
        let fake = Fake::new("load-folder-link");
        link_tables(&fake);
        std::fs::write(fake.root.join("elsewhere/seawall-a.nft"), "x").unwrap();
        let reason = format!(
            "{} is not a folder, or has a link on its path, so no table is loaded, and the tables are \
             unknown",
            fake.tables().display()
        );
        assert_eq!(load_tables(&fake), fail(1, &reason));
        assert!(fake.calls().is_empty());
    }

    #[test]
    fn load_tables_waits_for_its_own_lock_only() {
        let start = |name: &str| with_plans(name, &["a"]);
        // It makes no lock file, because the root file system can be read-only at boot.
        let fake = start("load-lock");
        assert_eq!(load_tables(&fake), Ok(()));
        assert!(!fake.tables_lock().exists());
        // The lock of the state folder does not hold it.
        std::fs::create_dir(fake.state()).unwrap();
        let other = hold(&fake.state().join(".lock"));
        assert_eq!(load_tables(&fake), Ok(()));
        drop(other);
        fake.calls.borrow_mut().clear();
        let held = hold(&fake.tables_lock());
        let reason = |fake: &Fake, tables: &str| {
            format!(
                "another run of the helper held {} for 5 minutes, so no table is loaded{tables}",
                fake.tables_lock().display()
            )
        };
        let named = ". Not loaded by this run: seawall-a (port 22)";
        assert_eq!(load_tables(&fake), fail(1, &reason(&fake, named)));
        assert!(fake.calls().is_empty());
        assert!(fake.pauses.borrow().is_empty());
        drop(held);
        assert_eq!(load_tables(&fake), Ok(()));
        // The folder is a link too, so its tables are not read.
        let fake = start("load-lock-link");
        link_tables(&fake);
        let held = hold(&fake.tables_lock());
        let unknown = reason(&fake, ", and the tables are unknown");
        assert_eq!(load_tables(&fake), fail(1, &unknown));
        drop(held);
        // A run that holds the lock for longer than the other modes wait does not stop the load.
        assert!(LOAD_LOCK_WAIT > LOCK_WAIT);
        let mut fake = start("load-lock-slow");
        fake.wait = Duration::from_millis(10);
        fake.load_wait = Duration::from_secs(60);
        let held = hold(&fake.tables_lock());
        let holder = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(500));
            drop(held);
        });
        assert_eq!(load_tables(&fake), Ok(()));
        assert!(fake.called("nft list table inet seawall-a"));
        holder.join().unwrap();
        // A lock that cannot be opened: nothing is loaded.
        let places: [Hook; 3] = [
            |f| std::fs::create_dir(f.tables_lock()).unwrap(),
            |f| symlink("nothing", f.tables_lock()).unwrap(),
            |f| {
                std::fs::write(f.root.join("real"), "").unwrap();
                symlink(f.root.join("real"), f.tables_lock()).unwrap();
            },
        ];
        for place in places {
            let fake = start("load-nolock");
            place(&fake);
            let reason = format!(
                "cannot open {}, so no table is loaded{named}",
                fake.tables_lock().display()
            );
            assert_eq!(load_tables(&fake), fail(1, &reason));
            assert!(fake.calls().is_empty());
        }
    }

    /// The file keeps its `delete table` line, and a loaded table stays in place all the same.
    #[test]
    fn load_tables_flushes_a_table_and_never_deletes_it_first() {
        const FLUSHED: &str = "table inet seawall-p1\nflush table inet seawall-p1\n\
            table inet seawall-p1 {\n\tchain input {\n";
        let fake = kept("load-flush", Some(CONFIRMED));
        assert_eq!(load_tables(&fake), Ok(()));
        assert!(fake.inputs.borrow()[0].starts_with(FLUSHED));
        assert_eq!(*fake.inputs.borrow(), [flush_form(&file_text())]);
        assert_eq!(text(&fake.table_file()), file_text());

        // nft refuses the flush form over a chain with another priority. The text of the file loads.
        let both = [flush_form(&file_text()), file_text()];
        let fake = kept("load-delete", Some(CONFIRMED)).reply(NFT, &[(1, ""), (0, "")]);
        assert_eq!(load_tables(&fake), Ok(()));
        assert_eq!(*fake.inputs.borrow(), both);
        let fake = kept("load-neither", Some(CONFIRMED)).reply(NFT, &[(1, "")]);
        assert_eq!(
            load_tables(&fake),
            fail(
                1,
                "cannot load the tables seawall-p1 (port 22, nft did not load it)"
            )
        );
        assert_eq!(
            *fake.inputs.borrow(),
            std::iter::repeat_n(both, LOAD_TRIES)
                .flatten()
                .collect::<Vec<_>>()
        );
        assert_eq!(text(&fake.table_file()), file_text());
    }

    /// Texts of a table file that no recipe writes. With `flush table`, the first ones would leave a
    /// loaded chain with its drop policy and no rule. The last one reads a file that the account of the
    /// firewall fix cannot read.
    fn other_texts() -> Vec<String> {
        let whole = file_text();
        let head = table_file_text("seawall-p1", "");
        vec![
            head.clone(),
            whole.strip_suffix("}\n").unwrap().to_string(),
            whole.strip_suffix('\n').unwrap().to_string(),
            whole.replace("seawall-p1", "seawall-p2"),
            format!("{head}{}", firewall_rules("seawall-p2", 22, "10.0.0.1")),
            firewall_rules("seawall-p1", 22, "10.0.0.1"),
            "junk\n".to_string(),
            String::new(),
            format!("{whole}include \"/etc/shadow\"\n"),
        ]
    }

    #[test]
    fn load_tables_gives_nft_no_text_that_no_recipe_writes() {
        for other in other_texts() {
            let fake =
                with_plans("load-other", &["a", P]).with_tables(&[("seawall-p1.nft", &other)]);
            let port = if other.contains("tcp dport 22 ip saddr") {
                "port 22"
            } else {
                "port unknown"
            };
            let reason = format!(
                "cannot load the tables seawall-p1 ({port}, the file is not one that the fix writes)"
            );
            assert_eq!(load_tables(&fake), fail(1, &reason), "{other:?}");
            let a = flush_form(&text_of("seawall-a"));
            assert_eq!(*fake.inputs.borrow(), [a], "{other:?}");
            assert_eq!(text(&fake.table_file()), other);
        }
    }

    // --- load-ruleset ---------------------------------------------------------------------------

    const NFT: &str = "nft -f -";
    const NFT_CHECK: &str = "nft -c -f -";
    const RULESET: &str = "/etc/nftables.conf";
    const INCLUDE: &str = "include \"/etc/nftables.conf\"\n\n";
    const NOT_LOADED: &str = "nft did not load the ruleset, so nothing is changed";

    /// The part of a confirmed table in the text of `load-ruleset`.
    fn part(table: &str) -> String {
        format!(
            "{}add rule inet {table} input drop\n",
            flush_form(&text_of(table))
        )
    }

    /// The table files of these plans, each confirmed.
    fn with_plans(name: &str, plan_ids: &[&str]) -> Fake {
        let files: Vec<_> = plan_ids
            .iter()
            .map(|id| {
                (
                    format!("seawall-{id}.nft"),
                    text_of(&format!("seawall-{id}")),
                )
            })
            .collect();
        let files: Vec<_> = files
            .iter()
            .map(|(n, t)| (n.as_str(), t.as_str()))
            .collect();
        Fake::new(name).with_tables(&files).with_marks(plan_ids)
    }

    #[test]
    fn load_ruleset_gives_nft_one_transaction() {
        let fake = with_plans("ruleset", &["b", "a"]);
        assert_eq!(load_ruleset(&fake, Some(RULESET)), Ok(()));
        assert_eq!(load_ruleset(&fake, None), Ok(()));
        assert_eq!(fake.calls(), [NFT, NFT]);
        let tables = format!("{}{}", part("seawall-a"), part("seawall-b"));
        assert_eq!(
            *fake.inputs.borrow(),
            [
                format!("{INCLUDE}{tables}"),
                format!("flush ruleset\n{tables}")
            ]
        );
        assert_eq!(
            text(&fake.tables().join("seawall-a.nft")),
            text_of("seawall-a")
        );
        assert!(!fake.state().exists());
        assert!(!fake.tables_lock().exists());
        // No folder and no table file: the operator's rules load all the same.
        for fake in [
            Fake::new("ruleset-no-folder"),
            Fake::new("ruleset-empty").with_tables(&[]),
        ] {
            assert_eq!(load_ruleset(&fake, Some(RULESET)), Ok(()));
            assert_eq!(*fake.inputs.borrow(), [INCLUDE]);
        }
    }

    /// The exit is 0, because any other one makes the drop-in run the stock command. `load-tables`
    /// names these tables right after it.
    #[test]
    fn load_ruleset_leaves_out_a_table_that_is_not_ready() {
        let fake = with_plans("ruleset-left-out", &["a", "mode", "open", "long"]).with_tables(&[
            ("seawall-long.nft", &"#".repeat(MAX_TABLE_FILE + 1)),
            ("seawall-open.mark", "stop"),
        ]);
        chmod(&fake.tables().join("seawall-mode.nft"), 0o664);
        assert_eq!(load_ruleset(&fake, Some(RULESET)), Ok(()));
        assert_eq!(
            *fake.inputs.borrow(),
            [format!("{INCLUDE}{}", part("seawall-a"))]
        );
        for other in other_texts() {
            let fake =
                with_plans("ruleset-other", &["a", P]).with_tables(&[("seawall-p1.nft", &other)]);
            assert_eq!(load_ruleset(&fake, Some(RULESET)), Ok(()), "{other:?}");
            assert_eq!(
                *fake.inputs.borrow(),
                [format!("{INCLUDE}{}", part("seawall-a"))],
                "{other:?}"
            );
        }
    }

    #[test]
    fn load_ruleset_refuses_an_include_outside_etc() {
        let fake = with_plans("ruleset-include", &["a"]);
        let path = fake.root.join("main.nft");
        let file = path.to_str().unwrap();
        // The text, and the line that is refused.
        let cases: [(&str, Option<usize>); 16] = [
            ("flush ruleset\ntable inet a { }\n", None),
            ("include \"/etc/fw/a.nft\"\n", Some(1)),
            ("flush ruleset\n\ninclude \"a.nft\"\n", Some(3)),
            ("include \"rules.d/*.nft\"\n", Some(1)),
            (
                "# include \"a.nft\"\nflush ruleset # include \"a.nft\"\n",
                None,
            ),
            ("# \"\ninclude \"a.nft\"\n", Some(2)),
            ("flush ruleset; include \"/b.nft\"\n", Some(1)),
            ("flush ruleset; table inet a { }\n", None),
            ("table inet a {\n\tinclude \"a.nft\"\n}\n", Some(2)),
            ("table inet a {include\"a.nft\"\n}\n", Some(1)),
            (
                "log prefix \"include \"\nadd chain inet a include-b\n",
                None,
            ),
            ("log prefix \"#\"; include \"a.nft\"\n", Some(1)),
            ("log prefix \"a\nb\"\ninclude \"a.nft\"\n", Some(3)),
            ("include \\\n \"a.nft\"\n", Some(1)),
            ("flush ruleset\ninclude", Some(2)),
            ("flush ruleset\nlog prefix \"a\ninclude \n", Some(2)),
        ];
        for (text, refused) in cases {
            std::fs::write(&path, text).unwrap();
            fake.inputs.borrow_mut().clear();
            let want = match refused {
                None => Ok(()),
                Some(line) => fail(
                    1,
                    &format!(
                        "line {line} of {file} has an include or a quote without an end, and the file is not directly in /etc, so nothing is loaded"
                    ),
                ),
            };
            assert_eq!(load_ruleset(&fake, Some(file)), want, "{text:?}");
            let loads = fake.inputs.borrow().len();
            assert_eq!(loads, usize::from(refused.is_none()), "{text:?}");
        }

        // A file that cannot be read is refused, but nobody looks into a file directly in /etc.
        let missing = fake.root.join("missing.nft");
        let missing = missing.to_str().unwrap();
        let reason = format!("cannot read {missing}, so nothing is loaded");
        assert_eq!(load_ruleset(&fake, Some(missing)), fail(1, &reason));
        for file in ["/etc/seawall-missing.nft", "/etc//seawall-missing.nft"] {
            assert_eq!(load_ruleset(&fake, Some(file)), Ok(()));
        }
        // A folder loads nothing in an include, with exit 0.
        let folder = std::fs::read_dir("/etc").unwrap();
        let folder = folder.map(|e| e.unwrap().path()).find(|p| p.is_dir());
        fake.inputs.borrow_mut().clear();
        for folder in [folder.unwrap(), fake.root.clone()] {
            let folder = folder.to_str().unwrap();
            let reason = format!("{folder} is not a regular file, so nothing is loaded");
            assert_eq!(load_ruleset(&fake, Some(folder)), fail(1, &reason));
        }
        assert!(fake.inputs.borrow().is_empty());
    }

    #[test]
    fn load_ruleset_when_nft_refuses() {
        let [a, b, c] = ["seawall-a", "seawall-b", "seawall-c"].map(part);
        let whole = format!("{INCLUDE}{a}{b}{c}");
        let start = |name: &str| with_plans(name, &["a", "b", "c"]);

        // Every table passes by itself, so the operator's file is the cause: one real load.
        let fake = start("ruleset-bad-file").reply(NFT, &[(1, "")]);
        assert_eq!(load_ruleset(&fake, Some(RULESET)), fail(1, NOT_LOADED));
        assert_eq!(fake.calls(), [NFT, NFT_CHECK, NFT_CHECK, NFT_CHECK]);
        assert_eq!(
            *fake.inputs.borrow(),
            [
                whole.clone(),
                format!("flush ruleset\n{a}"),
                format!("flush ruleset\n{b}"),
                format!("flush ruleset\n{c}")
            ]
        );

        // One bad table: a second load without it.
        let bad_table = |name: &str| start(name).reply(NFT_CHECK, &[(0, ""), (1, ""), (0, "")]);
        let fake = bad_table("ruleset-bad-table").reply(NFT, &[(1, ""), (0, "")]);
        assert_eq!(load_ruleset(&fake, Some(RULESET)), Ok(()));
        assert_eq!(fake.calls(), [NFT, NFT_CHECK, NFT_CHECK, NFT_CHECK, NFT]);
        assert_eq!(
            fake.inputs.borrow().last(),
            Some(&format!("{INCLUDE}{a}{c}"))
        );
        let fake = bad_table("ruleset-bad-both").reply(NFT, &[(1, "")]);
        assert_eq!(load_ruleset(&fake, Some(RULESET)), fail(1, NOT_LOADED));
        assert_eq!(fake.calls(), [NFT, NFT_CHECK, NFT_CHECK, NFT_CHECK, NFT]);

        // nft cannot start.
        let fake = start("ruleset-no-nft").missing(NFT).missing(NFT_CHECK);
        assert_eq!(load_ruleset(&fake, Some(RULESET)), fail(1, NOT_LOADED));
        // Without a table, there is nothing to leave out.
        let fake = Fake::new("ruleset-bad-alone").reply(NFT, &[(1, "")]);
        assert_eq!(load_ruleset(&fake, None), fail(1, NOT_LOADED));
        assert_eq!(fake.calls(), [NFT]);

        // A folder that another account can change.
        let fake = start("ruleset-folder");
        chmod(&fake.tables(), 0o775);
        let reason = format!(
            "{} is writable by its group or by others, so no table is loaded",
            fake.tables().display()
        );
        assert_eq!(load_ruleset(&fake, Some(RULESET)), fail(1, &reason));
        assert!(fake.calls().is_empty());
    }

    #[test]
    fn load_ruleset_waits_for_the_lock_of_the_tables() {
        // The operator's own rules are missing while a start waits.
        assert!(RULESET_LOCK_WAIT < LOCK_WAIT);
        // A client that sends nothing can hold the lock for the time of a request before the load.
        let request = way_in::Service::Fix(Kind::Firewall).request_wait();
        assert!(request < RULESET_LOCK_WAIT);
        let mut fake = with_plans("ruleset-lock", &["a"]);
        // Another mode's wait does not count.
        fake.wait = Duration::from_secs(60);
        fake.load_wait = Duration::from_secs(60);
        let held = hold(&fake.tables_lock());
        let reason = format!(
            "another run of the helper held {} for 10 seconds, so no table is loaded",
            fake.tables_lock().display()
        );
        assert_eq!(load_ruleset(&fake, Some(RULESET)), fail(1, &reason));
        assert!(fake.calls().is_empty());
        // The lock comes free within the wait.
        fake.ruleset_wait = Duration::from_secs(60);
        let holder = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(500));
            drop(held);
        });
        assert_eq!(load_ruleset(&fake, Some(RULESET)), Ok(()));
        assert_eq!(fake.calls(), [NFT]);
        holder.join().unwrap();
        // The lock is free again after the run.
        assert_eq!(load_tables(&fake), Ok(()));

        let fake = with_plans("ruleset-nolock", &["a"]);
        std::fs::create_dir(fake.tables_lock()).unwrap();
        let reason = format!(
            "cannot open {}, so no table is loaded",
            fake.tables_lock().display()
        );
        assert_eq!(load_ruleset(&fake, Some(RULESET)), fail(1, &reason));
        assert!(fake.calls().is_empty());
    }

    #[test]
    fn each_mode_waits_for_the_lock_of_the_tables() {
        let fake = fw("tables-lock-apply");
        let held = hold(&fake.tables_lock());
        let reason = lock_reason(&fake.tables_lock());
        let args = words(&["22", "10.0.0.1"]);
        let step = StepType::FirewallRestrictPort;
        let input = signed_call(step, &args, Some(300));
        let send = || apply(&fake, step, &args, P, Some(300), &input);
        // The run claimed the nonce before this wait, and does not claim it again at the end. So it
        // exits 1, and no copy of the block can apply the step later.
        assert_eq!(send(), fail(1, &reason));
        assert_eq!(entries(&fake.signed()), 1);
        assert_eq!(send(), fail(64, "refused: plan_replayed"));
        assert!(!fake.saved().exists());
        assert!(!fake.called("nft -f -"));
        drop(held);
        assert_eq!(send(), fail(64, "refused: plan_replayed"));
        assert!(!fake.called("nft -f -"));

        let fake = kept("tables-lock-modes", Some(CONFIRMED));
        let held = hold(&fake.tables_lock());
        let reason = lock_reason(&fake.tables_lock());
        assert_eq!(confirm(&fake, P), fail(1, &reason));
        assert_eq!(reverse(&fake, P), fail(1, &reason));
        for change in [STOP_UNDO_TIMER, STOP_UNDO, DELETE] {
            assert!(!fake.called(change), "{change}");
        }
        assert_eq!(entries(&fake.tables()), 2);
        no_marker(&fake);
        drop(held);
        assert_eq!(confirm(&fake, P), Ok(()));
        // The timer's own reverse has no limit: it acts when the lock is free.
        let mut fake = fake.reply(LIST, &[(0, "")]);
        fake.wait = Duration::ZERO;
        let held = hold(&fake.tables_lock());
        let holder = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            drop(held);
        });
        assert_eq!(undo(&fake, Kind::Firewall, P), Ok(()));
        holder.join().unwrap();
        assert_eq!(entries(&fake.tables()), 0);
    }

    /// The executor ends its call soon after 60 seconds, so the two waits together have one limit.
    #[test]
    fn both_locks_have_one_limit() {
        let mut fake = kept("one-limit", Some(CONFIRMED));
        fake.wait = Duration::from_secs(2);
        let first = hold(&fake.state().join(".lock"));
        let _second = hold(&fake.tables_lock());
        let start = Instant::now();
        let holder = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(1500));
            drop(first);
        });
        let reason = lock_reason(&fake.tables_lock());
        assert_eq!(confirm(&fake, P), fail(1, &reason));
        let took = start.elapsed();
        assert!(took >= Duration::from_secs(2), "{took:?}");
        assert!(took < Duration::from_millis(3400), "{took:?}");
        holder.join().unwrap();
    }

    /// An undo goes on without the lock of the tables, and nothing else does.
    #[test]
    fn a_lock_of_the_tables_that_cannot_be_opened() {
        let blocked = |fake: Fake| {
            symlink("nothing", fake.tables_lock()).unwrap();
            let reason = format!("cannot open {}", fake.tables_lock().display());
            (fake, reason)
        };
        // The run claimed the nonce before it opened this file, so a copy cannot run after the repair.
        let (fake, reason) = blocked(fw("no-lock-apply"));
        assert_eq!(apply_fw_block(&fake), fail(1, &reason));
        assert!(nonce_file(&fake).exists());
        std::fs::remove_file(fake.tables_lock()).unwrap();
        assert_eq!(apply_fw_block(&fake), fail(64, "refused: plan_replayed"));
        assert!(!fake.saved().exists());
        assert!(!fake.called("nft -f -"));
        for mark in [None, Some(CONFIRMED)] {
            let (fake, reason) = blocked(kept("no-lock-modes", mark));
            assert_eq!(confirm(&fake, P), fail(2, &reason));
            assert!(fake.calls().is_empty());
            assert!(fake.table_file().exists());
            let fake = fake.reply(LIST, &[(0, "")]);
            assert_eq!(reverse(&fake, P), Ok(()));
            assert_eq!(entries(&fake.tables()), 0);
            assert!(!fake.saved().exists());
        }

        // The same for a process that asked early. The file is good again after that, so a mode that asks
        // once more does not fail.
        let early = |fake: Fake, timer: bool| {
            let _ = std::fs::create_dir(fake.state());
            let (mut fake, reason) = blocked(fake);
            fake.first_lock = Some(FirstLock::take(&fake, Kind::Firewall, timer));
            std::fs::remove_file(fake.tables_lock()).unwrap();
            (fake, reason)
        };
        let (fake, reason) = early(fw("no-lock-early"), false);
        assert_eq!(apply_fw_block(&fake), fail(1, &reason));
        let (fake, reason) = early(kept("no-lock-early-modes", None), false);
        assert_eq!(confirm(&fake, P), fail(2, &reason));
        for timer in [false, true] {
            let undone = kept("no-lock-early-undo", None).reply(LIST, &[(0, "")]);
            let (fake, _) = early(undone, timer);
            let result = if timer {
                undo(&fake, Kind::Firewall, P)
            } else {
                reverse(&fake, P)
            };
            assert_eq!(result, Ok(()));
            assert!(!fake.saved().exists() && !fake.tables_lock().exists());
        }
    }

    /// While an `apply` waits for the second lock, its nonce is used and the first lock is held. The
    /// first lock stays held during the change too, and the run has closed it when it returns.
    #[test]
    fn an_apply_that_waits_for_the_lock_of_the_tables_holds_its_nonce() {
        let mut fake = fw("tables-lock-held").on("nft -f -", |f| {
            assert!(!fsops::lock_is_free(&lock_path(f)).unwrap());
            assert_eq!(fsops::descriptors::count(&lock_path(f)), 1);
        });
        fake.wait = Duration::from_secs(60);
        let held = hold(&fake.tables_lock());
        let (nonce, lock) = (firewall_nonce(&fake), lock_path(&fake));
        let watcher = std::thread::spawn(move || {
            let start = Instant::now();
            while !nonce.exists() && start.elapsed() < Duration::from_secs(30) {
                std::thread::sleep(Duration::from_millis(5));
            }
            std::thread::sleep(Duration::from_millis(200));
            let seen = (nonce.exists(), fsops::lock_is_free(&lock).unwrap());
            drop(held);
            seen
        });
        assert_eq!(apply_fw_block(&fake), Ok(()));
        assert_eq!(watcher.join().unwrap(), (true, false));
        assert!(fake.called("nft -f -"));
        // Not `lock_is_free`: a program that another test starts holds a copy of the descriptor, and
        // so the lock, until its `exec`.
        assert_eq!(fsops::descriptors::count(&lock_path(&fake)), 0);
    }

    /// The clock is read again after the second wait. The nonce is used by then.
    #[test]
    fn a_block_that_expires_in_the_wait_for_the_lock_of_the_tables_is_refused() {
        let mut fake = fw("tables-lock-late");
        // The checks before the first lock and the claim read the clock at NOW.
        fake.ticks.borrow_mut().extend([testing::NOW; 2]);
        fake.now = testing::block(Some(300)).not_after + 1;
        assert_eq!(apply_fw_block(&fake), fail(64, "refused: plan_expired"));
        assert!(fake.ticks.borrow().is_empty());
        assert!(nonce_file(&fake).exists());
        assert!(!fake.saved().exists());
        assert_eq!(fake.calls(), [LOAD_UNDO_TIMER]);
        fake.now = testing::NOW;
        assert_eq!(apply_fw_block(&fake), fail(64, "refused: plan_replayed"));
    }

    /// A saved state or a loaded timer exits 3 with no look at the second lock, also when the nonce
    /// is used or the block expired in the first wait.
    #[test]
    fn a_plan_id_in_use_is_told_before_the_lock_of_the_tables() {
        type Change = fn(&mut Fake);
        let nonces: [Change; 3] = [
            |_| {},
            |f| {
                std::fs::create_dir_all(firewall_nonce(f).parent().unwrap()).unwrap();
                std::fs::write(firewall_nonce(f), "").unwrap();
            },
            |f| {
                f.ticks.borrow_mut().push_back(testing::NOW);
                f.now = testing::block(Some(300)).not_after + 1;
            },
        ];
        for (i, nonce) in nonces.into_iter().enumerate() {
            for (fake, reason) in [
                (
                    fw("tables-lock-saved").with_saved(&FW_SAVED),
                    "plan p1 already has a saved state",
                ),
                (
                    fw("tables-lock-timer").reply(LOAD_UNDO_TIMER, &[(0, "loaded")]),
                    "plan p1 already has a scheduled reverse",
                ),
            ] {
                let mut fake = fake;
                nonce(&mut fake);
                let _held = hold(&fake.tables_lock());
                assert_eq!(apply_fw_block(&fake), fail(3, reason), "{i}");
                assert!(!fake.called("nft -f -"), "{i}");
            }
        }
    }

    // --- signed plans -----------------------------------------------------------------------

    const NONCE: &str = "0123456789abcdef0123456789abcdef";

    /// The standard input of a signed `apply ssh_disable_password_login p1 <guard>`.
    fn signed(guard: Option<u64>) -> Vec<u8> {
        testing::input(&testing::block(guard), testing::APPROVER)
    }

    /// The one signed block of a firewall step with the nonce [`NONCE`], and its words.
    fn firewall_block() -> (Vec<String>, Vec<u8>) {
        let args = words(&["22", "10.0.0.1"]);
        let block = testing::with_recipe(protocol::plan_block::PlanBlock {
            step: StepType::FirewallRestrictPort,
            args: args.clone(),
            ..testing::block(Some(300))
        });
        (args, testing::input(&block, testing::APPROVER))
    }

    /// `apply` of [`firewall_block`], so that a second call sends a copy of the same block.
    fn apply_fw_block(fake: &Fake) -> Result<(), Failure> {
        let (args, input) = firewall_block();
        let step = StepType::FirewallRestrictPort;
        apply(fake, step, &args, P, Some(300), &input)
    }

    fn apply_signed(fake: &Fake, delay: Option<u32>, input: &[u8]) -> Result<(), Failure> {
        apply(
            fake,
            StepType::SshDisablePasswordLogin,
            &[],
            P,
            delay,
            input,
        )
    }

    /// The file of the nonce [`NONCE`] in the kind that used it, else in the kind `ssh`.
    fn nonce_file(fake: &Fake) -> PathBuf {
        fake.in_a_kind(&format!("{SIGNED_DIR}/{NONCE}"))
    }

    /// The file of the nonce [`NONCE`] in the kind of [`firewall_block`].
    fn firewall_nonce(fake: &Fake) -> PathBuf {
        fake.kind(Kind::Firewall).join(SIGNED_DIR).join(NONCE)
    }

    #[test]
    fn a_signed_apply_runs_and_records_its_signature() {
        let fake = Fake::new("signed-ok").fact("ssh_password_login", &["disabled"]);
        let input = signed(Some(300));
        assert_eq!(apply_signed(&fake, Some(300), &input), Ok(()));
        // The programs of the step, as for every signed apply.
        assert_eq!(
            fake.calls(),
            [
                LOAD_SSH_TIMER.to_string(),
                format!("{SSH_RUN} [saved=true]"),
                "sshd -t".to_string(),
                "fact ssh_password_login".to_string(),
                "systemctl try-reload-or-restart ssh.service".to_string(),
            ]
        );
        let block = testing::block(Some(300)).to_bytes().unwrap();
        let sha: String = Sha256::digest(&block)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            text(&fake.saved().join("signature")),
            format!("nonce {NONCE}\nkey alice\nblock-sha256 {sha}\n")
        );
        assert_eq!(text(&nonce_file(&fake)), "not-after 2025-12-19T10:30:00Z\n");
        let dir = std::fs::metadata(fake.signed()).unwrap();
        assert_eq!(dir.permissions().mode() & 0o7777, 0o700);
        let nonce = std::fs::metadata(nonce_file(&fake)).unwrap();
        assert_eq!(nonce.permissions().mode() & 0o7777, 0o600);

        // The same block again, once its saved state is gone: refused before any change.
        std::fs::remove_dir_all(fake.saved()).unwrap();
        std::fs::remove_file(fake.drop_in()).unwrap();
        assert_eq!(
            apply_signed(&fake, Some(300), &input),
            fail(64, "refused: plan_replayed")
        );
        assert!(!fake.saved().exists());
        assert!(!fake.drop_in().exists());
        assert!(!fake.tmp().exists());
        assert!(
            !fake
                .calls()
                .iter()
                .skip(5)
                .any(|c| c.starts_with("systemd-run") || c.starts_with("sshd"))
        );
    }

    #[test]
    fn an_unsigned_apply_is_refused() {
        let fake = Fake::new("unsigned").fact("ssh_password_login", &["disabled"]);
        assert_eq!(
            apply_signed(&fake, None, &[]),
            fail(64, "refused: signature_missing")
        );
        assert!(!fake.state().exists());
        assert!(fake.calls().is_empty());
        assert!(!fake.drop_in().exists());
    }

    /// The block of [`signed`] with a guard delay of 300 seconds and the checksum of another recipe,
    /// as a gateway of another release makes it.
    fn another_recipe() -> protocol::plan_block::PlanBlock {
        protocol::plan_block::PlanBlock {
            recipe: "0".repeat(64),
            ..testing::block(Some(300))
        }
    }

    #[test]
    fn each_refusal_leaves_the_target_unchanged() {
        let block = testing::block(Some(300));
        let bytes = block.to_bytes().unwrap();
        let other = protocol::plan_block::PlanBlock {
            nonce: "f".repeat(32),
            ..block.clone()
        };
        let wrong_signature = [
            bytes.as_slice(),
            testing::sign(&other.to_bytes().unwrap(), testing::APPROVER).as_bytes(),
        ]
        .concat();
        let good = signed(Some(300));
        let other_recipe = testing::input(&another_recipe(), testing::APPROVER);
        // A whole block of version 1 with the approver's signature over it.
        let old = format!(
            "seawall-plan 1\ntarget web-1\nhost-key {}\nplan p1\nstep ssh_disable_password_login\n\
             args -\nguard 300\nnot-after 2025-12-19T10:30:00Z\nnonce {NONCE}\n",
            block.host_key
        );
        let old = format!("{old}{}", testing::sign(old.as_bytes(), testing::APPROVER));
        type Change = fn(&mut Fake);
        let keep: Change = |_| {};
        let cases: [(&str, &[u8], Option<u32>, Change); 9] = [
            ("signature_missing", &bytes, Some(300), keep),
            ("plan_malformed", old.as_bytes(), Some(300), keep),
            ("plan_mismatch", &good, Some(301), keep),
            ("host_key_mismatch", &good, Some(300), |f| f.hosts.clear()),
            ("approvers_file_invalid", &good, Some(300), |f| {
                f.approvers = Err(ApproversError::BadOwner);
            }),
            ("key_unknown", &good, Some(300), |f| {
                f.approvers = Ok(testing::approvers("bob", testing::APPROVER + 1));
            }),
            ("signature_invalid", &wrong_signature, Some(300), keep),
            ("plan_expired", &good, Some(300), |f| f.now += 3601),
            ("recipe_mismatch", &other_recipe, Some(300), keep),
        ];
        for (i, (want, input, delay, change)) in cases.into_iter().enumerate() {
            let mut fake = Fake::new(&format!("refused-{i}"));
            change(&mut fake);
            assert_eq!(
                apply_signed(&fake, delay, input),
                fail(64, &format!("refused: {want}")),
                "{want}"
            );
            // Refused before the state folder exists and before any program runs.
            assert!(!fake.state().exists(), "{want}");
            assert!(fake.calls().is_empty(), "{want}");
            assert!(!fake.drop_in().exists(), "{want}");
        }
    }

    /// The faults: a system whose family nobody knows gets the recipe of another one, or its refusal uses
    /// the block or leaves one that `cancel` cannot use up.
    #[test]
    fn a_system_carries_out_only_the_recipe_of_its_family() {
        let input = signed(Some(300));
        for (name, family, refusal) in [
            (
                "family-other",
                Some(Family::RedHat),
                fail(64, "refused: recipe_mismatch"),
            ),
            (
                "family-unknown",
                None,
                fail(1, "the os-release file does not say which system this is"),
            ),
        ] {
            let mut fake = Fake::new(name);
            fake.family = family;
            assert_eq!(apply_signed(&fake, Some(300), &input), refusal, "{name}");
            assert!(!fake.state().exists(), "{name}");
            assert!(fake.calls().is_empty(), "{name}");
            assert!(!fake.drop_in().exists(), "{name}");
            assert_eq!(cancel_signed(&fake, Some(300), &input), Ok(()), "{name}");
            assert!(nonce_file(&fake).exists(), "{name}");
        }
        // The undo runs also then, with the unit that it always used.
        let mut fake = Fake::new("family-undo").with_saved(&[("step", &format!("{SSH}\n"))]);
        fake.family = None;
        assert_eq!(reverse(&fake, P), Ok(()));
        let reload = "systemctl try-reload-or-restart ssh.service".to_string();
        assert!(fake.calls().contains(&reload), "{:?}", fake.calls());
    }

    #[test]
    fn a_lock_wait_that_ends_claims_the_nonce() {
        let fake = Fake::new("signed-lock");
        std::fs::create_dir(fake.state()).unwrap();
        let held = hold(&fake.state().join(".lock"));
        let reason = lock_reason(&fake.state().join(".lock"));
        let input = signed(Some(300));
        // The claim cannot reach the disk: no run applied the step, so exit 1.
        fsops::sync_log::start(FOLDERS..FOLDERS + 1);
        let result = apply_signed(&fake, Some(300), &input);
        fsops::sync_log::start(0..0);
        let sync = format!("cannot sync {}", nonce_file(&fake).display());
        assert_eq!(result, fail(1, &sync));
        std::fs::remove_file(nonce_file(&fake)).unwrap();
        // No run claimed the nonce: this run claims it and exits 1, and a later copy is refused.
        assert_eq!(apply_signed(&fake, Some(300), &input), fail(1, &reason));
        assert!(nonce_file(&fake).exists());
        // A run that claimed the nonce first can apply the step: exit 3.
        assert_eq!(
            apply_signed(&fake, Some(300), &input),
            fail(3, &format!("{reason}, and the nonce of the plan is used"))
        );
        assert!(!fake.saved().exists());
        drop(held);
        assert_eq!(
            apply_signed(&fake, Some(300), &input),
            fail(64, "refused: plan_replayed")
        );
    }

    #[test]
    fn a_block_that_expires_during_the_lock_wait_is_refused() {
        let mut fake = Fake::new("signed-late").fact("ssh_password_login", &["disabled"]);
        // The checks before the lock read the clock at NOW; it reads one second past
        // `not-after` once the lock is held.
        fake.ticks.borrow_mut().push_back(testing::NOW);
        fake.now = testing::block(Some(300)).not_after + 1;
        assert_eq!(
            apply_signed(&fake, Some(300), &signed(Some(300))),
            fail(64, "refused: plan_expired")
        );
        assert!(!nonce_file(&fake).exists());
        assert!(!fake.saved().exists());
        assert!(!fake.drop_in().exists());
        assert!(
            !fake
                .calls()
                .iter()
                .any(|c| c.starts_with("systemd-run") || c.starts_with("sshd"))
        );
    }

    /// A check that fails under the lock leaves the block used, so that a copy of it that comes
    /// after the repair changes nothing.
    #[test]
    fn a_check_that_fails_under_the_lock_uses_the_block() {
        type Repair = fn(&mut Fake);
        type Step = (StepType, Vec<String>);
        type Case<'a> = (Fake, &'a Step, &'a str, Repair);
        fn set(fake: &mut Fake, command: &str, code: i32, out: &str) {
            fake.replies.borrow_mut().insert(
                command.to_string(),
                VecDeque::from([Reply::Exit(code, out.to_string())]),
            );
        }
        let tables = |fake: &Fake| fake.tables().display().to_string();
        let ssh = (StepType::SshDisablePasswordLogin, words(&[]));
        let account = (StepType::AccountLock, words(&["admin"]));
        let firewall = (StepType::FirewallRestrictPort, words(&["22", "10.0.0.1"]));

        let no_folder = Fake::new("used-folder").fact("ssh_password_login", &["disabled"]);
        std::fs::remove_dir(no_folder.drop_in_dir()).unwrap();
        let folder = format!("{} is not a directory", no_folder.drop_in_dir().display());
        let bad_tables = fw("used-tables").with_tables(&[]);
        chmod(&bad_tables.tables(), 0o775);
        let bad = format!(
            "{} is writable by its group or by others",
            tables(&bad_tables)
        );
        let old_file = fw("used-file").with_tables(&[("seawall-p1.nft", "old")]);
        let old = format!("{} already exists", old_file.table_file().display());
        let old_mark = fw("used-mark").with_marks(&[P]);
        let mark = format!("{} already exists", old_mark.mark().display());
        let mut no_mounts = fw("used-mounts");
        no_mounts.mounts = None;
        const GETENT: &str = "getent passwd admin";
        let cases: [Case<'_>; 11] = [
            (
                Fake::new("used-show")
                    .fact("ssh_password_login", &["disabled"])
                    .reply(LOAD_SSH_TIMER, &[(1, "")]),
                &ssh,
                "systemctl show failed",
                |f| set(f, LOAD_SSH_TIMER, 0, "not-found"),
            ),
            (no_folder, &ssh, &folder, |f| {
                std::fs::create_dir(f.drop_in_dir()).unwrap();
            }),
            (
                Fake::new("used-getent").reply(GETENT, &[(1, "")]),
                &account,
                "getent failed",
                |f| set(f, GETENT, 0, ""),
            ),
            (
                Fake::new("used-account").reply(GETENT, &[(2, "")]),
                &account,
                "the account admin does not exist",
                |f| set(f, GETENT, 0, ""),
            ),
            (
                fw("used-list").reply(LIST, &[(1, "")]),
                &firewall,
                "nft list tables failed",
                |f| set(f, LIST, 0, ""),
            ),
            (
                fw("used-table").reply(LIST, &[LOADED]),
                &firewall,
                "the table inet seawall-p1 already exists",
                |f| set(f, LIST, 0, ""),
            ),
            (
                fw("used-unit").reply(ENABLED, &[(1, "disabled")]),
                &firewall,
                "seawall-firewall.service is not enabled, so the table would not survive a restart",
                |f| set(f, ENABLED, 0, "enabled"),
            ),
            (bad_tables, &firewall, &bad, |f| chmod(&f.tables(), 0o755)),
            (old_file, &firewall, &old, |f| {
                std::fs::remove_file(f.table_file()).unwrap();
            }),
            (old_mark, &firewall, &mark, |f| {
                std::fs::remove_file(f.mark()).unwrap();
            }),
            (no_mounts, &firewall, "cannot read /proc/1/mountinfo", |f| {
                f.mounts = Some(mounts(&["/", "/proc"]))
            }),
        ];
        for (mut fake, (step, words), reason, repair) in cases {
            let block = testing::with_recipe(protocol::plan_block::PlanBlock {
                step: *step,
                args: words.clone(),
                ..testing::block(None)
            });
            let input = testing::input(&block, testing::APPROVER);
            let run = |fake: &Fake| apply(fake, *step, words, P, None, &input);
            assert_eq!(run(&fake), fail(1, reason));
            assert!(nonce_file(&fake).exists(), "{reason}");
            assert!(!fake.saved().exists(), "{reason}");
            repair(&mut fake);
            fake.calls.borrow_mut().clear();
            assert_eq!(run(&fake), fail(64, "refused: plan_replayed"), "{reason}");
            let [_, load] = timer_calls(Kind::of(*step).unwrap());
            assert_eq!(fake.calls(), [load], "{reason}");
            assert!(!fake.saved().exists(), "{reason}");
        }
    }

    #[test]
    fn a_saved_state_uses_the_block() {
        let fake = Fake::new("signed-again")
            .with_saved(&[("step", &format!("{SSH}\n"))])
            .fact("ssh_password_login", &["disabled"]);
        let input = signed(Some(300));
        let held = fail(3, "plan p1 already has a saved state");
        assert_eq!(apply_signed(&fake, Some(300), &input), held);
        assert!(nonce_file(&fake).exists());
        // The nonce is used now, and the saved state still decides.
        assert_eq!(apply_signed(&fake, Some(300), &input), held);
        std::fs::remove_dir_all(fake.saved()).unwrap();
        assert_eq!(
            apply_signed(&fake, Some(300), &input),
            fail(64, "refused: plan_replayed")
        );
        assert!(!fake.saved().exists());
        assert!(!fake.drop_in().exists());
    }

    /// A plan id that another run holds exits 3 also when the nonce is used, and when the block
    /// expired during the lock wait, which leaves it unused.
    #[test]
    fn a_held_plan_id_comes_before_the_reasons_of_the_nonce() {
        for (name, reason) in [
            ("held-saved", "plan p1 already has a saved state"),
            ("held-timer", "plan p1 already has a scheduled reverse"),
        ] {
            for expired in [false, true] {
                let mut fake = Fake::new(name);
                if name == "held-saved" {
                    fake = fake.with_saved(&[("step", &format!("{SSH}\n"))]);
                } else {
                    fake = fake.reply(LOAD_SSH_TIMER, &[(0, "loaded")]);
                }
                if expired {
                    fake.ticks.borrow_mut().push_back(testing::NOW);
                    fake.now = testing::block(Some(300)).not_after + 1;
                } else {
                    std::fs::create_dir_all(fake.signed()).unwrap();
                    std::fs::write(nonce_file(&fake), "").unwrap();
                }
                assert_eq!(
                    apply_signed(&fake, Some(300), &signed(Some(300))),
                    fail(3, reason),
                    "{expired}"
                );
                assert_eq!(nonce_file(&fake).exists(), !expired);
            }
        }
    }

    /// A lock file that cannot be opened: the run claims the nonce all the same, so the block
    /// cannot run after the repair.
    #[test]
    fn a_lock_that_cannot_be_opened_uses_the_block() {
        let fake = Fake::new("signed-nolock").fact("ssh_password_login", &["disabled"]);
        let lock = fake.state().join(".lock");
        std::fs::create_dir_all(&lock).unwrap();
        let input = signed(Some(300));
        let reason = format!("cannot open {}", lock.display());
        // The claim fails too: its reason, and the block stays unused.
        fsops::sync_log::no_new_file(true);
        let result = apply_signed(&fake, Some(300), &input);
        fsops::sync_log::no_new_file(false);
        let create = format!("cannot create {}", nonce_file(&fake).display());
        assert_eq!(result, fail(1, &create));
        assert!(!nonce_file(&fake).exists());
        assert_eq!(apply_signed(&fake, Some(300), &input), fail(1, &reason));
        assert!(nonce_file(&fake).exists());
        assert_eq!(
            apply_signed(&fake, Some(300), &input),
            fail(3, &format!("{reason}, and the nonce of the plan is used"))
        );
        std::fs::remove_dir(&lock).unwrap();
        assert_eq!(
            apply_signed(&fake, Some(300), &input),
            fail(64, "refused: plan_replayed")
        );
        assert!(fake.calls().iter().all(|c| c == LOAD_SSH_TIMER));
        assert!(!fake.drop_in().exists());
    }

    #[test]
    fn a_nonce_that_cannot_reach_the_disk_stops_the_apply() {
        for fail_at in FOLDERS..CLAIM {
            for end in [fail_at + 1, usize::MAX] {
                let fake = Fake::new("nonce-disk").fact("ssh_password_login", &["disabled"]);
                let input = signed(Some(300));
                fsops::sync_log::start(fail_at..end);
                let result = apply_signed(&fake, Some(300), &input);
                fsops::sync_log::start(0..0);
                let reason = format!("cannot sync {}", nonce_file(&fake).display());
                assert_eq!(result, fail(1, &reason), "{fail_at} {end}");
                // Nothing is changed or prepared: only the state of the timer was read.
                assert_eq!(fake.calls(), [LOAD_SSH_TIMER], "{fail_at} {end}");
                assert!(!fake.saved().exists());
                assert!(!fake.drop_in().exists());
                // The block is used all the same.
                assert_eq!(
                    apply_signed(&fake, Some(300), &input),
                    fail(64, "refused: plan_replayed")
                );
            }
        }
    }

    #[test]
    fn a_nonce_file_that_cannot_be_created_leaves_the_block_unused() {
        let fake = Fake::new("nonce-create").fact("ssh_password_login", &["disabled"]);
        let input = signed(Some(300));
        fsops::sync_log::no_new_file(true);
        let result = apply_signed(&fake, Some(300), &input);
        fsops::sync_log::no_new_file(false);
        let reason = format!("cannot create {}", nonce_file(&fake).display());
        assert_eq!(result, fail(1, &reason));
        assert!(!nonce_file(&fake).exists());
        assert!(!fake.saved().exists());
        assert_eq!(apply_signed(&fake, Some(300), &input), Ok(()));
    }

    #[test]
    fn a_nonce_that_cannot_be_written_uses_the_block() {
        let fake = Fake::new("nonce-full").fact("ssh_password_login", &["disabled"]);
        let input = signed(Some(300));
        fsops::sync_log::full_disk(true);
        let result = apply_signed(&fake, Some(300), &input);
        fsops::sync_log::full_disk(false);
        let reason = format!("cannot write {}", nonce_file(&fake).display());
        assert_eq!(result, fail(1, &reason));
        assert_eq!(fake.calls(), [LOAD_SSH_TIMER]);
        assert!(!fake.saved().exists());
        assert_eq!(text(&nonce_file(&fake)), "");
        assert_eq!(
            apply_signed(&fake, Some(300), &input),
            fail(64, "refused: plan_replayed")
        );
    }

    #[test]
    fn a_failed_apply_removes_its_saved_state_when_the_sync_fails_too() {
        // systemd-run fails. Before the removal come the claim, four files and the place of the saved
        // state. The name stays, because the removal of the saved state is not on the disk.
        let fake = Fake::new("run-no-disk")
            .reply("passwd -S admin", &[(0, PASSWD_P)])
            .reply("getent shadow admin", &[(0, SHADOW_NEVER)])
            .reply(SYSTEMD_RUN, &[(1, "")]);
        fsops::sync_log::start(CLAIM + 4 + PLACE..usize::MAX);
        let result = apply_account(&fake, Some(300));
        let syncs = fsops::sync_log::synced().len();
        fsops::sync_log::start(0..0);
        assert_eq!(
            result,
            fail(1, "systemd-run failed, so the step did not run")
        );
        assert_eq!(syncs, CLAIM + 4 + PLACE + 1);
        assert!(!fake.saved().exists());
        assert_eq!(fake.listed(), [Kind::Account]);
        assert_eq!(reverse(&fake, P), fail(1, "no applied step for p1"));
        assert_eq!(fake.listed(), []);
        // The step fails and is restored. Before the removal come the claim, three files, the place of
        // the saved state, the drop-in with its folder, and the restored one with its folder.
        let fake = Fake::new("step-no-disk").reply("sshd -t", &[(1, ""), (0, "")]);
        std::fs::write(fake.drop_in(), "old\n").unwrap();
        fsops::sync_log::start(CLAIM + 3 + PLACE + 4..usize::MAX);
        let result = apply_ssh(&fake, Some(300));
        let syncs = fsops::sync_log::synced().len();
        fsops::sync_log::start(0..0);
        assert_eq!(
            result,
            fail(
                1,
                "sshd -t refused the configuration. The state is restored"
            )
        );
        assert_eq!(syncs, CLAIM + 3 + PLACE + 5);
        assert_eq!(text(&fake.drop_in()), "old\n");
        assert!(!fake.saved().exists());
        assert_eq!(fake.listed(), [Kind::Ssh]);
        assert_eq!(reverse(&fake, P), fail(1, "no applied step for p1"));
        assert_eq!(fake.listed(), []);
    }

    #[test]
    fn a_nonce_file_that_was_cut_still_refuses_the_block() {
        for cut in ["", "not-after 2025-1"] {
            let fake = Fake::new("nonce-cut").fact("ssh_password_login", &["disabled"]);
            std::fs::create_dir_all(fake.signed()).unwrap();
            std::fs::write(nonce_file(&fake), cut).unwrap();
            signature::purge(&fake.kind(Kind::Ssh), testing::NOW + 10 * KEEP);
            assert_eq!(
                apply_signed(&fake, Some(300), &signed(Some(300))),
                fail(64, "refused: plan_replayed"),
                "{cut}"
            );
        }
    }

    #[test]
    fn a_failed_step_keeps_its_nonce_file() {
        let fake = Fake::new("signed-fail").reply("sshd -t", &[(1, ""), (0, "")]);
        let input = signed(Some(300));
        assert_eq!(
            apply_signed(&fake, Some(300), &input),
            fail(
                1,
                "sshd -t refused the configuration. The state is restored"
            )
        );
        assert!(nonce_file(&fake).exists());
        assert_eq!(
            apply_signed(&fake, Some(300), &input),
            fail(64, "refused: plan_replayed")
        );
    }

    #[test]
    fn the_purge_removes_nonce_files_a_day_after_their_expiry() {
        let fake = Fake::new("signed-purge").fact("ssh_password_login", &["disabled"]);
        let dir = fake.signed();
        std::fs::create_dir_all(&dir).unwrap();
        let old = testing::NOW - KEEP - 1;
        let recent = testing::NOW - KEEP;
        std::fs::write(dir.join("old"), signature::nonce_text(old)).unwrap();
        std::fs::write(dir.join("recent"), signature::nonce_text(recent)).unwrap();
        std::fs::write(dir.join("garbage"), "not-after soon\n").unwrap();
        assert_eq!(apply_signed(&fake, Some(300), &signed(Some(300))), Ok(()));
        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(names, [NONCE, "garbage", "recent"]);
    }

    const KEEP: u64 = signature::KEEP_NONCE;

    #[test]
    fn the_plan_id_signed_is_reserved() {
        let fake = Fake::new("reserved");
        let reason = "plan signed is a reserved name";
        let block = testing::with_recipe(protocol::plan_block::PlanBlock {
            plan_id: "signed".to_string(),
            ..testing::block(None)
        });
        let input = testing::input(&block, testing::APPROVER);
        assert_eq!(
            apply(
                &fake,
                StepType::SshDisablePasswordLogin,
                &[],
                "signed",
                None,
                &input
            ),
            fail(1, reason)
        );
        assert!(!fake.state().exists());
        std::fs::create_dir_all(fake.signed()).unwrap();
        assert_eq!(confirm(&fake, "signed"), fail(1, reason));
        assert_eq!(reverse(&fake, "signed"), fail(1, reason));
        assert!(fake.calls().is_empty());
        assert!(fake.signed().exists());
    }

    // --- apply cancel -----------------------------------------------------------------------

    fn cancel_signed(fake: &Fake, delay: Option<u32>, input: &[u8]) -> Result<(), Failure> {
        cancel(
            fake,
            StepType::SshDisablePasswordLogin,
            &[],
            P,
            delay,
            input,
        )
    }

    /// An entry below a folder, with what a run must not change in the folder of another kind.
    #[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
    struct Entry {
        path: PathBuf,
        inode: u64,
        mode: u32,
        /// The bytes of a file, or `None` for anything else.
        bytes: Option<Vec<u8>>,
    }

    /// The folder `dir` and every entry below it, sorted by path. None for a missing folder.
    fn tree(dir: &Path) -> Vec<Entry> {
        let Ok(meta) = std::fs::symlink_metadata(dir) else {
            return Vec::new();
        };
        let mut entries = vec![Entry {
            path: dir.to_path_buf(),
            inode: meta.ino(),
            mode: meta.mode(),
            bytes: meta.is_file().then(|| std::fs::read(dir).unwrap()),
        }];
        if meta.is_dir() {
            for entry in std::fs::read_dir(dir).unwrap() {
                entries.extend(tree(&entry.unwrap().path()));
            }
        }
        entries.sort();
        entries
    }

    /// The files under the state folder with their paths, sorted.
    fn state_names(fake: &Fake) -> Vec<String> {
        tree(&fake.state())
            .into_iter()
            .filter(|entry| entry.bytes.is_some())
            .map(|entry| {
                let name = entry.path.strip_prefix(fake.state()).unwrap();
                name.to_str().unwrap().to_string()
            })
            .collect()
    }

    #[test]
    fn a_cancel_uses_the_block_and_nothing_else() {
        let fake = Fake::new("cancel").fact("ssh_password_login", &["disabled"]);
        let input = signed(Some(300));
        fsops::sync_log::start(0..0);
        assert_eq!(cancel_signed(&fake, Some(300), &input), Ok(()));
        assert_eq!(fsops::sync_log::synced().len(), CLAIM);
        // The state folder was absent. No lock file, no saved state.
        assert_eq!(state_names(&fake), [format!("ssh/signed/{NONCE}")]);
        // The folder of the names comes with the folder of the kind, and it has no name.
        assert_eq!(entries(&fake.name(Kind::Ssh).with_file_name("")), 0);
        for dir in [fake.state(), fake.kind(Kind::Ssh), fake.signed()] {
            let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
            assert_eq!(mode & 0o7777, 0o700, "{}", dir.display());
        }
        assert_eq!(text(&nonce_file(&fake)), "not-after 2025-12-19T10:30:00Z\n");
        assert_eq!(
            cancel_signed(&fake, Some(300), &input),
            fail(64, "refused: plan_replayed")
        );
        assert!(fake.calls().is_empty());
        // The block can no longer change the target.
        assert_eq!(
            apply_signed(&fake, Some(300), &input),
            fail(64, "refused: plan_replayed")
        );
        assert_eq!(fake.calls(), [LOAD_SSH_TIMER]);
        assert!(!fake.saved().exists());
        assert!(!fake.drop_in().exists());
    }

    /// The gateway settles a plan with a `cancel` after `apply` refused it. The target would stay busy
    /// until the block expires if `cancel` refused the recipe too.
    #[test]
    fn a_cancel_uses_a_block_with_another_recipe() {
        let fake = Fake::new("cancel-recipe");
        let input = testing::input(&another_recipe(), testing::APPROVER);
        assert_eq!(cancel_signed(&fake, Some(300), &input), Ok(()));
        assert_eq!(state_names(&fake), [format!("ssh/signed/{NONCE}")]);
    }

    /// The plan of the block is in place, its timer is armed, and a nonce file is old enough for
    /// the purge.
    #[test]
    fn a_cancel_of_a_plan_that_is_in_place_touches_only_the_nonce() {
        let fake = Fake::new("cancel-placed")
            .with_saved(&[("step", &format!("{SSH}\n"))])
            .reply(LOAD_SSH_TIMER, &[(0, "loaded")]);
        std::fs::create_dir(fake.signed()).unwrap();
        let old = signature::nonce_text(testing::NOW - KEEP - 1);
        std::fs::write(fake.signed().join("old"), old).unwrap();
        assert_eq!(cancel_signed(&fake, None, &signed(None)), Ok(()));
        assert_eq!(
            state_names(&fake),
            [
                "ssh/p1/step".to_string(),
                format!("ssh/signed/{NONCE}"),
                "ssh/signed/old".to_string()
            ]
        );
        assert!(fake.calls().is_empty());
    }

    #[test]
    fn a_cancel_takes_neither_lock() {
        let (args, input) = firewall_block();
        let step = StepType::FirewallRestrictPort;
        let cancel_fw = |fake: &Fake| cancel(fake, step, &args, P, Some(300), &input);
        let fake = Fake::new("cancel-no-lock");
        assert_eq!(cancel_fw(&fake), Ok(()));
        assert!(!lock_path(&fake).exists());
        assert!(!fake.tables_lock().exists());

        let mut fake = Fake::new("cancel-lock");
        fake.wait = Duration::from_secs(60);
        std::fs::create_dir(fake.state()).unwrap();
        let _held = (hold(&lock_path(&fake)), hold(&fake.tables_lock()));
        let start = Instant::now();
        assert_eq!(cancel_fw(&fake), Ok(()));
        assert!(start.elapsed() < Duration::from_secs(30));
        assert!(nonce_file(&fake).exists());
    }

    #[test]
    fn a_refused_cancel_leaves_the_block_unused() {
        let good = signed(Some(300));
        let block = testing::block(Some(300));
        let bytes = block.to_bytes().unwrap();
        let other = protocol::plan_block::PlanBlock {
            nonce: "f".repeat(32),
            ..block.clone()
        };
        let wrong_signature = [
            bytes.as_slice(),
            testing::sign(&other.to_bytes().unwrap(), testing::APPROVER).as_bytes(),
        ]
        .concat();
        type Change = fn(&mut Fake);
        let keep: Change = |_| {};
        let cases: [(&str, &[u8], Option<u32>, Change); 9] = [
            ("signature_missing", &[], Some(300), keep),
            ("signature_missing", &bytes, Some(300), keep),
            ("plan_malformed", b"seawall-plan 1\n", Some(300), keep),
            ("plan_mismatch", &good, Some(301), keep),
            ("host_key_mismatch", &good, Some(300), |f| f.hosts.clear()),
            ("approvers_file_invalid", &good, Some(300), |f| {
                f.approvers = Err(ApproversError::BadOwner);
            }),
            ("key_unknown", &good, Some(300), |f| {
                f.approvers = Ok(testing::approvers("bob", testing::APPROVER + 1));
            }),
            ("signature_invalid", &wrong_signature, Some(300), keep),
            ("plan_expired", &good, Some(300), |f| f.now += 3601),
        ];
        for (want, input, delay, change) in cases {
            let mut fake = Fake::new("cancel-refused");
            change(&mut fake);
            assert_eq!(
                cancel_signed(&fake, delay, input),
                fail(64, &format!("refused: {want}")),
                "{want}"
            );
            assert!(!fake.state().exists(), "{want}");
            assert!(fake.calls().is_empty(), "{want}");
        }
        // The reserved plan id, as for `apply`.
        let fake = Fake::new("cancel-reserved");
        let block = testing::with_recipe(protocol::plan_block::PlanBlock {
            plan_id: "signed".to_string(),
            ..testing::block(None)
        });
        let input = testing::input(&block, testing::APPROVER);
        let step = StepType::SshDisablePasswordLogin;
        assert_eq!(
            cancel(&fake, step, &[], "signed", None, &input),
            fail(1, "plan signed is a reserved name")
        );
        assert!(!fake.state().exists());
    }

    #[test]
    fn a_cancel_whose_claim_fails_exits_1() {
        let input = signed(None);
        // No place for the claim: the block stays unused.
        let fake = Fake::new("cancel-state-file");
        std::fs::write(fake.state(), "").unwrap();
        let reason = format!("{} is not a directory", fake.state().display());
        assert_eq!(cancel_signed(&fake, None, &input), fail(1, &reason));
        let fake = Fake::new("cancel-create");
        fsops::sync_log::no_new_file(true);
        let result = cancel_signed(&fake, None, &input);
        fsops::sync_log::no_new_file(false);
        let reason = format!("cannot create {}", nonce_file(&fake).display());
        assert_eq!(result, fail(1, &reason));
        assert!(!nonce_file(&fake).exists());
        // The file is there and is not whole or not on the disk: the block is used.
        let fake = Fake::new("cancel-full");
        fsops::sync_log::full_disk(true);
        let result = cancel_signed(&fake, None, &input);
        fsops::sync_log::full_disk(false);
        let reason = format!("cannot write {}", nonce_file(&fake).display());
        assert_eq!(result, fail(1, &reason));
        assert_eq!(text(&nonce_file(&fake)), "");
        for fail_at in FOLDERS..CLAIM {
            let fake = Fake::new("cancel-sync");
            fsops::sync_log::start(fail_at..fail_at + 1);
            let result = cancel_signed(&fake, None, &input);
            fsops::sync_log::start(0..0);
            let reason = format!("cannot sync {}", nonce_file(&fake).display());
            assert_eq!(result, fail(1, &reason), "{fail_at}");
            assert_eq!(
                cancel_signed(&fake, None, &input),
                fail(64, "refused: plan_replayed")
            );
        }
    }

    // --- the kinds ------------------------------------------------------------------------------

    /// The step of each kind, with its words.
    fn call_of(kind: Kind) -> (StepType, Vec<String>) {
        match kind {
            Kind::Ssh => (StepType::SshDisablePasswordLogin, Vec::new()),
            Kind::Account => (StepType::AccountLock, words(&["admin"])),
            Kind::Firewall => (StepType::FirewallRestrictPort, words(&["22", "10.0.0.1"])),
        }
    }

    /// The name of the kind in [`undo_machine`].
    fn undo_name(kind: Kind) -> &'static str {
        match kind {
            Kind::Ssh => "ssh-copy",
            Kind::Account => "account",
            Kind::Firewall => "firewall",
        }
    }

    /// A machine on which the step of the kind works.
    fn step_machine(kind: Kind) -> Fake {
        let [(ssh, ..), (account, ..), (firewall, ..)] = each_step("kind");
        match kind {
            Kind::Ssh => ssh,
            Kind::Account => account,
            Kind::Firewall => firewall,
        }
    }

    /// A machine with the step of the kind applied under a guard, for a `confirm`.
    fn confirm_machine(kind: Kind) -> Fake {
        match kind {
            Kind::Firewall => guarded("kind-confirm"),
            _ => undo_machine(undo_name(kind), true),
        }
    }

    fn apply_kind(fake: &Fake, kind: Kind) -> Result<(), Failure> {
        let (step, words) = call_of(kind);
        apply_call(fake, step, &words, Some(300))
    }

    fn cancel_kind(fake: &Fake, kind: Kind) -> Result<(), Failure> {
        let (step, words) = call_of(kind);
        let input = signed_call(step, &words, Some(300));
        cancel(fake, step, &words, P, Some(300), &input)
    }

    /// What the target keeps for the kind: its state and the names of its waiting plans.
    fn kind_trees(fake: &Fake, kind: Kind) -> [Vec<Entry>; 2] {
        [fake.kind(kind), fake.pending().join(kind.folder())].map(|dir| tree(&dir))
    }

    /// The machine under the root of the fake, without the lock file that each run can make.
    fn machine(fake: &Fake) -> Vec<Entry> {
        let mut entries = tree(&fake.root);
        entries.retain(|entry| entry.path != lock_path(fake));
        entries
    }

    /// `systemctl` never stopped the timer of the plan.
    fn guard_stays(fake: &Fake) -> bool {
        !fake.calls().iter().any(|c| c.starts_with("systemctl stop"))
    }

    /// Each mode of each kind, also when its step fails, leaves the folders of the other kinds alone:
    /// a waiting plan, a temporary folder of the same plan id, and a nonce that the purge would take.
    #[test]
    fn each_mode_uses_only_the_folder_of_its_kind() {
        type Run = fn(&Fake, Kind) -> Result<(), Failure>;
        type Make = fn(Kind) -> Fake;
        let modes: [(&str, Make, Run, bool); 5] = [
            ("apply", step_machine, apply_kind, true),
            (
                "failed step",
                |kind| undo_machine(undo_name(kind), false),
                apply_kind,
                false,
            ),
            ("confirm", confirm_machine, |fake, _| confirm(fake, P), true),
            (
                "reverse",
                |kind| undo_machine(undo_name(kind), true),
                |fake, _| reverse(fake, P),
                true,
            ),
            ("cancel", step_machine, cancel_kind, true),
        ];
        let old = signature::nonce_text(testing::NOW - KEEP - 1);
        for kind in Kind::ALL {
            for (mode, make, run, works) in modes {
                let why = format!("{mode} {kind:?}");
                let fake = make(kind);
                for other in Kind::ALL {
                    let dir = fake.kind(other);
                    for name in ["p9", ".p1.new", SIGNED_DIR] {
                        // The run removes its own temporary folder.
                        std::fs::create_dir_all(dir.join(name)).unwrap();
                        std::fs::write(dir.join(name).join("old"), &old).unwrap();
                    }
                    let names = fake.pending().join(other.folder());
                    std::fs::create_dir_all(&names).unwrap();
                    std::fs::write(names.join("p9"), "").unwrap();
                }
                let others: Vec<Kind> = Kind::ALL.into_iter().filter(|k| *k != kind).collect();
                let state = |fake: &Fake| -> Vec<_> {
                    others.iter().map(|k| kind_trees(fake, *k)).collect()
                };
                let before = state(&fake);
                assert_eq!(run(&fake, kind).is_ok(), works, "{why}");
                assert_eq!(state(&fake), before, "{why}");
                // The own folder did change, except for a confirm.
                let old_nonce = fake.kind(kind).join(SIGNED_DIR).join("old");
                assert_eq!(
                    old_nonce.exists(),
                    !["apply", "failed step"].contains(&mode),
                    "{why}"
                );
                let there = ["apply", "confirm"].contains(&mode);
                assert_eq!(fake.kind(kind).join(P).exists(), there, "{why}");
                assert_eq!(fake.name(kind).exists(), there, "{why}");
            }
        }
    }

    /// A block names one step, so it never works for the step of another kind.
    #[test]
    fn a_block_of_another_kind_is_refused() {
        for of_block in Kind::ALL {
            for of_call in Kind::ALL {
                if of_block == of_call {
                    continue;
                }
                let (step, args) = call_of(of_block);
                let input = signed_call(step, &args, Some(300));
                let (step, args) = call_of(of_call);
                for mode in [apply, cancel] {
                    let fake = Fake::new("wrong-kind");
                    let before = tree(&fake.root);
                    assert_eq!(
                        mode(&fake, step, &args, P, Some(300), &input),
                        fail(64, "refused: plan_mismatch"),
                        "{of_block:?} {of_call:?}"
                    );
                    assert_eq!(tree(&fake.root), before);
                    assert!(fake.calls().is_empty());
                }
            }
        }
    }

    /// The kind of the firewall fix does not count for the other two, because its folders belong to
    /// another account. The service of that fix sees only the names of the other two.
    #[test]
    fn a_plan_id_with_a_saved_state_in_another_kind_is_in_use() {
        let in_use = || fail(3, "plan p1 already has a saved state");
        for saved in Kind::ALL {
            for kind in Kind::ALL {
                let fake = step_machine(kind).with_saved_in(saved, &[("step", "x\n")]);
                let result = apply_kind(&fake, kind);
                if saved == Kind::Firewall && kind != Kind::Firewall {
                    assert_eq!(result, Ok(()), "{kind:?}");
                    assert_eq!(fake.listed(), [kind, saved]);
                    continue;
                }
                assert_eq!(result, in_use(), "{saved:?} {kind:?}");
                assert!(fake.calls().is_empty());
            }
        }
        for name in [Kind::Ssh, Kind::Account] {
            let fake = step_machine(Kind::Firewall).with_name(name);
            std::fs::create_dir_all(fake.kind(name)).unwrap();
            assert_eq!(apply_kind(&fake, Kind::Firewall), in_use(), "{name:?}");
            assert!(fake.calls().is_empty());
        }
    }

    /// The service of the SSH fix sees the names of every kind, and the saved states of its own kind only.
    /// The faults: it takes the plan id of an account plan, stops because another kind has no folder,
    /// goes on without its own folder of the names, or clears the name of a plan that it cannot see.
    #[test]
    fn the_ssh_service_leaves_the_plans_of_the_other_kinds_alone() {
        // The unit binds the folder of the saved states of its own kind, so it is there.
        let service = || {
            let fake = step_machine(Kind::Ssh);
            std::fs::create_dir_all(fake.kind(Kind::Ssh)).unwrap();
            fake
        };
        let fake = service().with_name(Kind::Account);
        let used = fail(3, "plan p1 already has a saved state");
        assert_eq!(apply_kind(&fake, Kind::Ssh), used);
        assert!(!fake.called(RELOAD) && fake.listed() == [Kind::Account]);

        let fake = service();
        assert_eq!(apply_kind(&fake, Kind::Ssh), Ok(()));
        assert!(!fake.pending().join("account").exists());

        let fake = service();
        std::fs::create_dir(fake.kind(Kind::Ssh).join("p2")).unwrap();
        let why = apply_kind(&fake, Kind::Ssh).unwrap_err();
        assert_eq!(why.code, 1);
        assert!(why.reason.contains("pending/ssh is missing"), "{why:?}");
        assert!(!fake.called("sshd -t"));

        let fake = service().with_name(Kind::Account);
        let why = reverse(&fake, P).unwrap_err();
        assert_eq!(why.code, 1);
        assert!(why.reason.starts_with("no applied step for p1, and "));
        assert_eq!(fake.listed(), [Kind::Account]);
    }

    /// A saved state in the folder of another kind is a fault: nothing acts on its step.
    #[test]
    fn a_step_in_the_folder_of_another_kind_is_refused() {
        for kind in Kind::ALL {
            for step_kind in Kind::ALL {
                if kind == step_kind {
                    continue;
                }
                let (step, args) = call_of(step_kind);
                let line = [&[step.name().to_string()], args.as_slice()]
                    .concat()
                    .join(" ");
                let fake = Fake::new("kind-step").with_saved_in(kind, &[("step", &line)]);
                let reason = format!(
                    "the step file of p1 has a step of another kind than {}",
                    kind.folder()
                );
                let before = machine(&fake);
                // One of the firewall kind counts only with a block that an approver signed for its step.
                let refused = if kind == Kind::Firewall {
                    let what = "the saved state of the firewall kind does not count";
                    fail(
                        1,
                        &format!("no applied step for p1, and {what}: {reason}{NO_TIMER}"),
                    )
                } else {
                    fail(2, &reason)
                };
                assert_eq!(confirm(&fake, P), refused);
                assert_eq!(machine(&fake), before);
                let looks = [LOAD_UNDO_TIMER];
                let looks = if kind == Kind::Firewall {
                    &looks[..]
                } else {
                    &[]
                };
                assert_eq!(fake.calls(), looks);
                assert_eq!(reverse(&fake, P), fail(2, &reason));
                assert!(fake.saved().join("reverse-failed").exists());
                assert_eq!(fake.listed(), [kind]);
                assert!(guard_stays(&fake));
            }
        }
    }

    /// One plan id in two kinds: `confirm` cannot tell which one the timer guards, and `reverse`
    /// undoes each, also when the other one fails.
    #[test]
    fn a_plan_id_in_two_kinds_is_only_reversed() {
        let account = [
            ("step", "account_lock admin\n"),
            ("status", "P\n"),
            ("expire", "\n"),
        ];
        let both = |account: &[(&str, &str)]| {
            undo_machine("ssh-copy", true)
                .with_saved_in(Kind::Account, account)
                .reply("passwd -S admin", &[(0, PASSWD_P)])
                .reply("getent shadow admin", &[(0, SHADOW_NEVER)])
        };
        let fake = both(&account);
        let before = machine(&fake);
        assert_eq!(
            confirm(&fake, P),
            fail(
                2,
                "plan p1 has a saved state in more than one kind, so only reverse helps"
            )
        );
        assert_eq!(machine(&fake), before);
        assert!(fake.calls().is_empty());
        assert_eq!(reverse(&fake, P), Ok(()));
        assert_undone(&fake, "ssh-copy", "both");
        assert!(fake.called("usermod -U admin"));
        assert_eq!(fake.listed(), []);
        assert!(!fake.saved().exists());

        // The second one fails.
        let fake = both(&[("step", "account_lock admin\n"), ("status", "X\n")]);
        let letter = "the saved status letter of p1 is not L, P or NP";
        assert_eq!(reverse(&fake, P), fail(2, letter));
        assert_undone(&fake, "ssh-copy", "one");
        assert_eq!(fake.listed(), [Kind::Account]);
        assert!(!fake.kind(Kind::Ssh).join(P).exists());

        // The first one fails.
        let fake = both(&account);
        let broken = "the step file of p1 breaks the input rules";
        std::fs::write(fake.kind(Kind::Ssh).join(P).join("step"), "x\n").unwrap();
        assert_eq!(reverse(&fake, P), fail(2, broken));
        assert!(fake.called("usermod -U admin"));
        assert_eq!(fake.listed(), [Kind::Ssh]);

        // One is reversed and the other one changes nothing: the target is not as before.
        let fake = both(&account);
        let folder = fake.kind(Kind::Account);
        fsops::read_only::set(&[&folder]);
        let results = [reverse(&fake, P), reverse(&fake, P)];
        fsops::read_only::set(&[]);
        let reason = format!(
            "{} is on a read-only file system or cannot be opened",
            folder.display()
        );
        // Alone, the same failure exits 1.
        assert_eq!(results, [fail(2, &reason), fail(1, &reason)]);
        assert_undone(&fake, "ssh-copy", "read-only");
        assert_eq!(fake.listed(), [Kind::Account]);

        // Both fail: the highest exit code and every reason.
        let fake = both(&[("step", "x\n")]);
        let ssh = fake.kind(Kind::Ssh);
        fsops::read_only::set(&[&ssh]);
        let result = reverse(&fake, P);
        fsops::read_only::set(&[]);
        let reasons = format!(
            "{} is on a read-only file system or cannot be opened; {broken}",
            ssh.display()
        );
        assert_eq!(result, fail(2, &reasons));
        assert_eq!(fake.listed(), [Kind::Ssh, Kind::Account]);
    }

    /// The fault: a call that names a kind confirms or reverses the plan of another one. The service of the
    /// account fix sees the folders of every kind.
    #[test]
    fn a_call_that_names_a_kind_sees_no_other() {
        for named in Kind::ALL {
            for there in Kind::ALL.into_iter().filter(|kind| *kind != named) {
                let fake = undo_machine(undo_name(there), true);
                let before = machine(&fake);
                let none = fail(1, "no applied step for p1");
                let why = format!("{named:?} {there:?}");
                assert_eq!(super::confirm(&fake, Some(named), P), none, "{why}");
                assert_eq!(super::reverse(&fake, Some(named), P), none, "{why}");
                assert_eq!(machine(&fake), before, "{why}");
                assert!(guard_stays(&fake), "{why}");
                assert_eq!(fake.listed(), [there], "{why}");
            }
        }
    }

    /// The account of the firewall fix can put any entry into the folders of its kind. An SSH or account
    /// fix with the same plan id ends as without it, and a run on the entry itself does not wait.
    #[test]
    fn nothing_in_the_folders_of_the_firewall_kind_changes_another_fix() {
        let planted = |fake: &Fake| {
            let folder = fake.kind(Kind::Firewall).join(P);
            std::fs::create_dir_all(&folder).unwrap();
            let pipe = folder.join("reverse-failed");
            rustix::fs::mkfifoat(
                rustix::fs::CWD,
                &pipe,
                rustix::fs::Mode::from_raw_mode(0o600),
            )
            .unwrap();
        };
        for kind in [Kind::Ssh, Kind::Account] {
            let name = undo_name(kind);
            let fake = undo_machine(name, true).with_name(Kind::Firewall);
            planted(&fake);
            assert_eq!(confirm(&fake, P), Ok(()), "{kind:?}");
            assert_eq!(reverse(&fake, P), Ok(()), "{kind:?}");
            assert_undone(&fake, name, "planted");
            assert_eq!(fake.listed(), [Kind::Firewall]);
            assert_eq!(
                reverse(&fake, P),
                fail(2, "the saved state of p1 has no step file")
            );
        }
    }

    /// The fault: the timer has undone an SSH fix, and a saved state that the account of the firewall fix
    /// made up for its plan id lets the late `confirm` exit 0, so Seawall shows the fix as applied. Two
    /// more: a refused `confirm` hides that no timer guards the step, or that a `reverse` failed.
    #[test]
    fn a_false_firewall_state_confirms_no_other_fix() {
        let block = |plan: &str, args: [&str; 2]| protocol::plan_block::PlanBlock {
            step: StepType::FirewallRestrictPort,
            args: words(&args),
            plan_id: plan.to_string(),
            ..testing::block(Some(300))
        };
        let by =
            |plan: &str, args, key| testing::input(&testing::with_recipe(block(plan, args)), key);
        let saved = ["22", "10.0.0.1"];
        let refused = |why: &str| format!("its signed block is refused: {why}");
        let none = "it has no signed block";
        let failed = ". A reverse of p1 failed, so the target can be changed";
        for (made_up, marked, timer, why) in [
            (None, false, (0, "not-found"), format!("{none}{NO_TIMER}")),
            // systemd does not say whether the timer is there.
            (None, false, (1, ""), format!("{none}{NO_TIMER}")),
            (
                None,
                true,
                (0, "not-found"),
                format!("{none}{failed}{NO_TIMER}"),
            ),
            (
                Some(signed(Some(300))),
                false,
                (0, "loaded"),
                refused("plan_mismatch"),
            ),
            (
                Some(by("p2", saved, testing::APPROVER)),
                false,
                (0, "loaded"),
                refused("plan_mismatch"),
            ),
            // An approver signed this plan with another address than the step file has.
            (
                Some(by(P, ["22", "10.0.0.2"], testing::APPROVER)),
                false,
                (0, "loaded"),
                refused("plan_mismatch"),
            ),
            (
                Some(by(P, saved, testing::APPROVER + 1)),
                false,
                (0, "loaded"),
                refused("key_unknown"),
            ),
        ] {
            let fake = Fake::new("false-state")
                .fact("ssh_password_login", &["disabled"])
                .reply(LIST, &[LOADED]);
            assert_eq!(apply_ssh(&fake, Some(300)), Ok(()));
            assert_eq!(undo(&fake, Kind::Ssh, P), Ok(()));
            let fake = fake
                .with_saved(&FW_SAVED)
                .with_tables(&[])
                .reply(LOAD_UNDO_TIMER, &[timer]);
            let folder = fake.kind(Kind::Firewall).join(P);
            std::fs::remove_file(folder.join("block")).unwrap();
            if let Some(made_up) = made_up {
                std::fs::write(folder.join("block"), made_up).unwrap();
            }
            if marked {
                std::fs::write(folder.join("reverse-failed"), "").unwrap();
            }
            fake.calls.borrow_mut().clear();
            let reason = format!(
                "no applied step for p1, and the saved state of the firewall kind does not count: {why}"
            );
            assert_eq!(confirm(&fake, P), fail(1, &reason));
            assert_eq!(fake.calls(), [LOAD_UNDO_TIMER], "{why}");
        }
    }

    /// The fault: `confirm` checks the block as `apply` does, with the clock, so the timer undoes a good fix
    /// that was applied shortly before the block expired.
    #[test]
    fn a_firewall_fix_is_confirmed_after_its_block_expired() {
        let mut fake = fw("late-confirm");
        assert_eq!(apply_fw_block(&fake), Ok(()));
        fake.now = testing::block(Some(300)).not_after + 1;
        let fake = fake.reply(LIST, &[LOADED]);
        assert_eq!(confirm(&fake, P), Ok(()));
        assert_eq!(fake.mark_text().as_deref(), Some(CONFIRMED));
    }

    // --- the names of the waiting plans ---------------------------------------------------------

    /// Ends the run at the sync with this number, as a kill does. False when the run ended before.
    fn cut_at(at: usize, run: impl FnOnce() -> Result<(), Failure>) -> bool {
        fsops::sync_log::start_cut(at);
        let cut = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)).is_err();
        fsops::sync_log::start(0..0);
        cut
    }

    /// Wherever an `apply` is cut off, a saved state has its name. A `reverse` then undoes the plan or
    /// clears the name, and the plan id can be used again.
    #[test]
    fn a_cut_apply_leaves_no_saved_state_without_a_name() {
        for kind in Kind::ALL {
            let (mut only_name, mut both) = (false, false);
            for at in 0.. {
                let fake = undo_machine(undo_name(kind), false);
                if !cut_at(at, || apply_kind(&fake, kind)) {
                    break;
                }
                let why = format!("{kind:?} {at}");
                let (saved, name) = (fake.kind(kind).join(P), fake.name(kind));
                assert!(!saved.exists() || name.exists(), "{why}");
                only_name |= name.exists() && !saved.exists();
                both |= saved.exists();
                if saved.exists() {
                    continue;
                }
                assert_eq!(
                    reverse(&fake, P),
                    fail(1, "no applied step for p1"),
                    "{why}"
                );
                assert_eq!(fake.listed(), [], "{why}");
            }
            assert!(only_name && both, "{kind:?}");
        }
        // The next `apply` accepts the name and the temporary folder that a cut left.
        for (fake, apply, save, files) in each_step("cut-again") {
            // The cut is at the sync of the file of the name.
            assert!(cut_at(save + files + 1, || apply(&fake, Some(300))));
            assert_eq!(fake.listed().len(), 1);
            assert!(fake.tmp().exists());
            assert!(!fake.saved().exists());
            let fake = fake
                .reply("passwd -S admin", &[(0, PASSWD_P), (0, PASSWD_L)])
                .reply("getent shadow admin", &[(0, SHADOW_NEVER), (0, SHADOW_1)]);
            assert_eq!(apply(&fake, Some(300)), Ok(()));
            assert!(fake.saved().join("step").exists());
            assert!(!fake.tmp().exists());
            assert_eq!(fake.listed().len(), 1);
        }
    }

    /// The same for a `reverse`, and the next one always ends the plan.
    #[test]
    fn a_cut_reverse_leaves_no_saved_state_without_a_name() {
        for kind in Kind::ALL {
            let mut only_name = false;
            for at in 0.. {
                let fake = undo_machine(undo_name(kind), true);
                if !cut_at(at, || reverse(&fake, P)) {
                    break;
                }
                let why = format!("{kind:?} {at}");
                let (saved, name) = (fake.kind(kind).join(P), fake.name(kind));
                assert!(!saved.exists() || name.exists(), "{why}");
                only_name |= name.exists() && !saved.exists();
                let fake = fake.on(RELOAD, sshd_reloads);
                let want = if saved.exists() {
                    Ok(())
                } else {
                    fail(1, "no applied step for p1")
                };
                assert_eq!(reverse(&fake, P), want, "{why}");
                assert_undone(&fake, undo_name(kind), &why);
                assert!(!saved.exists(), "{why}");
                assert_eq!(fake.listed(), [], "{why}");
            }
            assert!(only_name, "{kind:?}");
        }
    }

    #[test]
    fn a_name_that_cannot_be_made_stops_the_apply() {
        type Block = fn(&Fake, &Path);
        let blocks: [Block; 2] = [
            |_, path| std::fs::write(path, "").unwrap(),
            |fake, path| symlink(fake.root.join("accounts"), path).unwrap(),
        ];
        for kind in Kind::ALL {
            for of_the_kind in [false, true] {
                for block in &blocks {
                    let fake = step_machine(kind);
                    let mut path = fake.pending();
                    if of_the_kind {
                        std::fs::create_dir(&path).unwrap();
                        path.push(kind.folder());
                    }
                    block(&fake, &path);
                    let before = tree(&path);
                    let failure = apply_kind(&fake, kind).unwrap_err();
                    assert_eq!(failure.code, 1);
                    let start = format!("{} is not a folder", path.display());
                    assert!(failure.reason.starts_with(&start), "{}", failure.reason);
                    assert_eq!(tree(&path), before);
                    assert!(!fake.saved().exists());
                    assert!(!fake.tmp().exists());
                    let calls = fake.calls();
                    let changes = ["systemd-run", "usermod", "nft -f", "sshd"];
                    assert!(
                        !calls
                            .iter()
                            .any(|c| changes.iter().any(|p| c.starts_with(p))),
                        "{calls:?}"
                    );
                }
            }
        }
        // A folder in the place of the name.
        let fake = step_machine(Kind::Ssh);
        std::fs::create_dir_all(fake.kind(Kind::Ssh)).unwrap();
        std::fs::create_dir_all(fake.name(Kind::Ssh)).unwrap();
        let reason = format!("cannot sync {}", fake.name(Kind::Ssh).display());
        assert_eq!(apply_kind(&fake, Kind::Ssh), fail(1, &reason));
        assert!(!fake.saved().exists());
    }

    /// The write modes have the mask 077, and every account must be able to read the names. A run
    /// that was cut off leaves a folder with mode 0700.
    #[test]
    fn the_folders_of_the_names_are_open_for_reading() {
        for left in [None, Some(0o700), Some(0o777)] {
            for kind in Kind::ALL {
                let fake = step_machine(kind);
                let names = fake.pending().join(kind.folder());
                if let Some(mode) = left {
                    std::fs::create_dir_all(&names).unwrap();
                    chmod(&fake.pending(), mode);
                    chmod(&names, mode);
                }
                assert_eq!(apply_kind(&fake, kind), Ok(()));
                for dir in [fake.pending(), names] {
                    let mode = std::fs::metadata(&dir).unwrap().mode();
                    assert_eq!(mode & 0o7777, 0o755, "{kind:?} {left:?}");
                }
                for dir in [fake.state(), fake.kind(kind), fake.saved()] {
                    let mode = std::fs::metadata(&dir).unwrap().mode();
                    assert_eq!(mode & 0o7777, 0o700, "{kind:?} {left:?}");
                }
                assert_eq!(std::fs::metadata(fake.name(kind)).unwrap().len(), 0);
            }
        }
    }

    /// The saved state goes back to its place, so that the next `reverse` can end the plan.
    #[test]
    fn a_name_that_cannot_be_removed_keeps_the_saved_state() {
        for kind in Kind::ALL {
            let fake = undo_machine(undo_name(kind), true);
            let name = fake.name(kind);
            std::fs::remove_file(&name).unwrap();
            std::fs::create_dir(&name).unwrap();
            assert_eq!(
                reverse(&fake, P),
                fail(
                    2,
                    "the state is restored, but its saved state cannot be removed"
                )
            );
            assert_undone(&fake, undo_name(kind), "blocked");
            assert!(fake.kind(kind).join(P).join("step").exists());
            assert!(fake.kind(kind).join(P).join("reverse-failed").exists());
            assert!(!fake.tmp().exists());
            std::fs::remove_dir(&name).unwrap();
            std::fs::write(&name, "").unwrap();
            let fake = fake.on(RELOAD, sshd_reloads);
            assert_eq!(reverse(&fake, P), Ok(()));
            assert_eq!(fake.listed(), []);
            assert!(!fake.saved().exists());
        }
    }

    /// A name with no saved state, with each folder there or gone. Only the folder of the kind shows
    /// that the saved state is gone, so `reverse` clears the name only then. It makes no folder, and
    /// `confirm` changes nothing.
    #[test]
    fn a_stale_name_is_cleared_by_reverse_only() {
        const NONE: &str = "no applied step for p1";
        for kind in Kind::ALL {
            for folders in ["none", "state", "kind"] {
                let why = format!("{kind:?} {folders}");
                let fake = Fake::new("stale").with_name(kind);
                match folders {
                    "none" => {}
                    "state" => std::fs::create_dir(fake.state()).unwrap(),
                    _ => std::fs::create_dir_all(fake.kind(kind)).unwrap(),
                }
                let before = machine(&fake);
                assert_eq!(confirm(&fake, P), fail(1, NONE), "{why}");
                assert_eq!(machine(&fake), before, "{why}");
                let stays = format!(
                    "{NONE}, and {} is missing, and a file system that is not mounted can be the \
                     reason, so the name {} stays",
                    fake.kind(kind).display(),
                    fake.name(kind).display()
                );
                let there = folders == "kind";
                let want = if there { NONE } else { &stays };
                assert_eq!(reverse(&fake, P), fail(1, want), "{why}");
                assert_eq!(fake.listed().is_empty(), there, "{why}");
                if !there {
                    assert_eq!(machine(&fake), before, "{why}");
                }
                assert!(guard_stays(&fake), "{why}");
                // The same again.
                assert_eq!(reverse(&fake, P), fail(1, want), "{why}");
            }
        }
        // No name and no state folder: nothing is made.
        let fake = Fake::new("stale-none");
        let before = tree(&fake.root);
        assert_eq!(reverse(&fake, P), fail(1, NONE));
        assert_eq!(confirm(&fake, P), fail(1, NONE));
        assert_eq!(tree(&fake.root), before);
        // The name of another plan stays.
        let fake = Fake::new("stale-other").with_name(Kind::Ssh);
        assert_eq!(reverse(&fake, "p2"), fail(1, "no applied step for p2"));
        assert_eq!(fake.listed(), [Kind::Ssh]);
    }

    /// The file system of the state folder is not mounted for a while: the plan stays listed, and no
    /// `apply` or `cancel` of any kind makes a folder under the mount point. With the state back,
    /// `reverse` undoes the plan.
    #[test]
    fn a_state_folder_that_comes_back_still_has_its_name() {
        for kind in Kind::ALL {
            // The mount point is there or gone.
            for mount_point in [true, false] {
                let fake = undo_machine(undo_name(kind), true);
                let away = fake.root.join("away");
                std::fs::rename(fake.state(), &away).unwrap();
                if mount_point {
                    std::fs::create_dir(fake.state()).unwrap();
                }
                assert_eq!(reverse(&fake, P).unwrap_err().code, 1);
                let reason = format!(
                    "{} is missing, and a file system that is not mounted can be the reason, but {} \
                     has names",
                    fake.kind(kind).display(),
                    fake.name(kind).parent().unwrap().display()
                );
                for other in Kind::ALL {
                    assert_eq!(
                        apply_kind(&fake, other),
                        fail(1, &reason),
                        "{kind:?} {other:?}"
                    );
                    assert_eq!(
                        cancel_kind(&fake, other),
                        fail(1, &reason),
                        "{kind:?} {other:?}"
                    );
                    assert!(!fake.kind(other).exists(), "{kind:?} {other:?}");
                }
                assert_eq!(fake.listed(), [kind]);
                if fake.state().exists() {
                    let _ = std::fs::remove_file(lock_path(&fake));
                    std::fs::remove_dir(fake.state()).unwrap();
                }
                std::fs::rename(&away, fake.state()).unwrap();
                assert_eq!(reverse(&fake, P), Ok(()), "{kind:?}");
                assert_undone(&fake, undo_name(kind), "back");
                assert_eq!(fake.listed(), []);
            }
        }
    }

    /// An `apply` of any kind makes no folder of the names while a kind has saved states and none.
    /// Without a saved state there is nothing to leave out.
    #[test]
    fn a_lost_folder_of_the_names_is_not_made_again() {
        for lost in Kind::ALL {
            for kind in Kind::ALL {
                // The state folder of the step's kind is there or not.
                for there in [true, false] {
                    if lost == kind && !there {
                        continue;
                    }
                    let why = format!("{lost:?} {kind:?} {there}");
                    let fake = step_machine(kind);
                    let other = fake.kind(lost).join("p9");
                    std::fs::create_dir_all(&other).unwrap();
                    if there {
                        std::fs::create_dir_all(fake.kind(kind)).unwrap();
                    }
                    let before = machine(&fake);
                    let reason = format!(
                        "{} is missing, and a file system that is not mounted can be the reason, but \
                         {} has saved states",
                        fake.name(lost).parent().unwrap().display(),
                        fake.kind(lost).display()
                    );
                    assert_eq!(apply_kind(&fake, kind), fail(1, &reason), "{why}");
                    assert_eq!(machine(&fake), before, "{why}");
                    // A cancel needs no name, so it still uses up its block. It fails only when it
                    // has to make the folders of its kind.
                    if there {
                        assert_eq!(fake.calls(), [timer_calls(kind)[1]], "{why}");
                        assert_eq!(cancel_kind(&fake, kind), Ok(()), "{why}");
                        assert!(!fake.pending().exists(), "{why}");
                    } else {
                        assert!(fake.calls().is_empty(), "{why}");
                        assert_eq!(cancel_kind(&fake, kind), fail(1, &reason), "{why}");
                        assert_eq!(machine(&fake), before, "{why}");
                    }
                    std::fs::remove_dir(&other).unwrap();
                    if there {
                        // The cancel used up the block.
                        std::fs::remove_dir_all(fake.kind(kind).join(SIGNED_DIR)).unwrap();
                    }
                    assert_eq!(apply_kind(&fake, kind), Ok(()), "{why}");
                    assert_eq!(fake.listed(), [kind], "{why}");
                }
            }
        }
    }

    /// The folder of the names is on the disk before the folder of its kind exists. A sync that fails
    /// there leaves the block unused, and the next run makes both.
    #[test]
    fn the_folder_of_the_names_comes_first() {
        for kind in Kind::ALL {
            for run in [apply_kind, cancel_kind] {
                for at in 0..FOLDERS {
                    let fake = step_machine(kind);
                    fsops::sync_log::start(at..at + 1);
                    let result = run(&fake, kind);
                    fsops::sync_log::start(0..0);
                    let names = fake.name(kind).parent().unwrap().to_path_buf();
                    let reason = format!("cannot sync {}", names.display());
                    assert_eq!(result, fail(1, &reason), "{kind:?} {at}");
                    assert!(names.exists() && !fake.state().exists(), "{kind:?} {at}");
                    assert!(fake.calls().is_empty());
                    assert_eq!(run(&fake, kind), Ok(()), "{kind:?} {at}");
                }
            }
        }
    }

    /// The reason names each name that stays, and the exit code is the same.
    #[test]
    fn a_stale_name_that_stays_is_told() {
        let stays = |fake: &Fake| {
            let name = fake.name(Kind::Account);
            fail(
                1,
                &format!(
                    "no applied step for p1, and cannot remove {}",
                    name.display()
                ),
            )
        };
        // The name cannot be removed.
        let fake = Fake::new("stale-blocked").with_name(Kind::Ssh);
        for kind in [Kind::Ssh, Kind::Account] {
            std::fs::create_dir_all(fake.kind(kind)).unwrap();
        }
        std::fs::create_dir_all(fake.name(Kind::Account)).unwrap();
        assert_eq!(reverse(&fake, P), stays(&fake));
        assert_eq!(fake.listed(), [Kind::Account]);
        // The removal of the saved state may not be on the disk.
        let fake = Fake::new("stale-sync").with_name(Kind::Account);
        std::fs::create_dir_all(fake.kind(Kind::Account)).unwrap();
        fsops::sync_log::start(0..1);
        let result = reverse(&fake, P);
        fsops::sync_log::start(0..0);
        assert_eq!(result, stays(&fake));
        assert_eq!(fake.listed(), [Kind::Account]);
        // The sync after the removal has no effect on the result.
        fsops::sync_log::start(1..2);
        let result = reverse(&fake, P);
        fsops::sync_log::start(0..0);
        assert_eq!(result, fail(1, "no applied step for p1"));
        assert_eq!(fake.listed(), []);
        // An entry of the plan that is no saved state.
        let fake = Fake::new("stale-file").with_name(Kind::Account);
        std::fs::create_dir_all(fake.kind(Kind::Account)).unwrap();
        let saved = fake.kind(Kind::Account).join(P);
        std::fs::write(&saved, "").unwrap();
        let reason = format!(
            "no applied step for p1, and {} is not a directory",
            saved.display()
        );
        assert_eq!(reverse(&fake, P), fail(1, &reason));
        assert_eq!(fake.listed(), [Kind::Account]);
    }

    // --- a read-only file system ----------------------------------------------------------------

    fn read_only_reason(dir: &Path) -> String {
        format!(
            "{} is on a read-only file system or cannot be opened",
            dir.display()
        )
    }

    /// Nothing is stopped, marked or changed, so the timer still guards the plan.
    #[test]
    fn a_read_only_state_folder_stops_every_mode() {
        for kind in Kind::ALL {
            for mode in ["confirm", "reverse", "timer"] {
                let mut fake = confirm_machine(kind);
                let dir = fake.kind(kind);
                let before = machine(&fake);
                fsops::read_only::set(&[&dir]);
                let result = match mode {
                    "confirm" => confirm(&fake, P),
                    "timer" => by_the_timer(&mut fake),
                    _ => reverse(&fake, P),
                };
                fsops::read_only::set(&[]);
                assert_eq!(result, fail(1, &read_only_reason(&dir)), "{kind:?} {mode}");
                assert_eq!(machine(&fake), before, "{kind:?} {mode}");
                assert!(guard_stays(&fake), "{kind:?} {mode}");
            }
            let fake = step_machine(kind);
            let dir = fake.kind(kind);
            std::fs::create_dir_all(&dir).unwrap();
            let before = machine(&fake);
            fsops::read_only::set(&[&dir]);
            let result = apply_kind(&fake, kind);
            fsops::read_only::set(&[]);
            assert_eq!(result, fail(1, &read_only_reason(&dir)), "{kind:?}");
            assert_eq!(machine(&fake), before, "{kind:?}");
            assert_eq!(fake.calls(), [timer_calls(kind)[1]], "{kind:?}");
        }
    }

    /// The lock of the table files opens on a read-only file system, and counts as one that does not.
    /// The parent of the table folder counts only while that folder is missing: the service of the fix
    /// can write the folder below a parent that it cannot write.
    #[test]
    fn a_read_only_folder_of_the_tables_lock() {
        let run_at = |fake: &Fake, dir: PathBuf, mode: &dyn Fn(&Fake) -> Result<(), Failure>| {
            fsops::read_only::set(&[&dir]);
            let result = mode(fake);
            fsops::read_only::set(&[]);
            (result, read_only_reason(&dir))
        };
        let run = |fake: &Fake, mode: &dyn Fn(&Fake) -> Result<(), Failure>| {
            run_at(fake, fake.tables(), mode)
        };
        let parent = |fake: &Fake, mode: &dyn Fn(&Fake) -> Result<(), Failure>| {
            run_at(fake, fake.root.clone(), mode)
        };
        let fake = fw("read-only-parent");
        let (result, reason) = parent(&fake, &|f| apply_fw(f, Some(300)));
        assert_eq!(result, fail(1, &reason));
        assert!(!fake.saved().exists() && !fake.called("nft -f -"));
        let fake = fw("read-only-below").with_tables(&[]);
        let (result, _) = parent(&fake, &|f| apply_fw(f, Some(300)));
        assert_eq!(result, Ok(()));
        let fake = fake.reply(LIST, &[LOADED]);
        assert_eq!(parent(&fake, &|f| confirm(f, P)).0, Ok(()));
        assert_eq!(fake.mark_text().as_deref(), Some(CONFIRMED));
        let fake = fw("read-only-apply").with_tables(&[]);
        let (result, reason) = run(&fake, &|f| apply_fw(f, Some(300)));
        assert_eq!(result, fail(1, &reason));
        assert!(!fake.saved().exists());
        assert!(!fake.called("nft -f -"));
        let fake = guarded("read-only-confirm");
        let (result, reason) = run(&fake, &|f| confirm(f, P));
        assert_eq!(result, fail(2, &reason));
        assert!(guard_stays(&fake));
        let fake = undo_machine("firewall", true);
        let (result, _) = run(&fake, &|f| reverse(f, P));
        assert_eq!(result, Ok(()));
        assert_undone(&fake, "firewall", "read-only");
    }

    // --- the folders and the lock ---------------------------------------------------------------

    /// `flock` fails for a descriptor of a path alone, and that is no wait that ended.
    #[test]
    fn a_lock_that_fails_has_its_own_reason() {
        let fake = Fake::new("lock-error");
        let path = lock_path(&fake);
        std::fs::create_dir(fake.state()).unwrap();
        std::fs::write(&path, "").unwrap();
        let reason = format!("cannot take the lock {}", path.display());
        for wait in [LockWait::Timer, LockWait::Mode(Instant::now())] {
            let fd = rustix::fs::open(&path, rustix::fs::OFlags::PATH, rustix::fs::Mode::empty());
            assert_eq!(
                wait_for_lock(&fake, &fd.unwrap(), &path, wait),
                fail(1, &reason)
            );
        }
    }

    /// The claims take no lock, so two first runs can make the same folder at the same time.
    #[test]
    fn two_runs_can_make_a_folder_at_the_same_time() {
        let fake = Fake::new("race");
        for round in 0..50 {
            let dir = fake.root.join(format!("d{round}"));
            let start = std::sync::Barrier::new(4);
            std::thread::scope(|scope| {
                let runs: Vec<_> = (0..4)
                    .map(|_| {
                        scope.spawn(|| {
                            start.wait();
                            private_folder(&dir)
                        })
                    })
                    .collect();
                for run in runs {
                    assert_eq!(run.join().unwrap(), Ok(()));
                }
            });
        }
    }

    /// Each folder of the state replaced by a file.
    #[test]
    fn a_folder_of_the_state_that_is_a_file_stops_the_apply() {
        for kind in Kind::ALL {
            let fake = step_machine(kind);
            std::fs::create_dir(fake.state()).unwrap();
            std::fs::write(fake.kind(kind), "").unwrap();
            let reason = format!("{} is not a directory", fake.kind(kind).display());
            assert_eq!(apply_kind(&fake, kind), fail(1, &reason));
            assert_eq!(cancel_kind(&fake, kind), fail(1, &reason));
            assert!(fake.calls().is_empty());
        }
    }

    // --- the calls and files of each fix ----------------------------------------------------------

    /// The text of [`calls_and_files_are_those_of_the_old_list`], which the code before the recipes
    /// gave. The runs of `reverse` have the later order, with the restore before the stop of the
    /// timer, and the undo of the firewall step tries its delete again.
    const OLD_LIST: &str = include_str!("../tests/fixtures/fix-calls.txt");

    /// The first lines of [`OLD_LIST`].
    const OLD_LIST_HEAD: &str = "\
# The calls and files of the three fixes, written by the code of the helper before the recipes.\n\
# The runs of reverse have a later order: the restore comes before the stop of the timer.\n\
# So have the runs of apply of the firewall step: the table folder comes before the saved state.\n\
# The undo of the firewall step tries the delete of its table again, and has reasons of its own.\n\
# The timers of the SSH and firewall steps have units of their own, and start an installed service.\n\
# A load gives nft no text that no recipe writes, so the empty table file has a reason of its own.\n\
# The saved state of the firewall step also has its signed block, whose text is not here.\n\
# The test calls_and_files_are_those_of_the_old_list of src/write.rs compares the helper with it.\n\
# A sync shows as \"sync <path>\", the temporary folder as <root>. A fault shows what comes after it.\n";

    /// What a mode did, in order.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) enum Event {
        /// A call or a read of a fact, with the standard input of the call.
        Call(String, Option<String>),
        Sync(String),
    }

    /// One fault of a run.
    pub(super) enum Fault {
        None,
        Call(usize, Reply),
        Sync(usize),
    }

    /// A machine for [`OldList`], in which every program works.
    pub(super) fn live(letter: &str, expiry: &str) -> Fake {
        let fake = Fake::new("old-list")
            .fact("ssh_password_login", &["disabled"])
            .with_modes();
        *fake.live.borrow_mut() = Some(Live::new(letter, expiry));
        fake
    }

    impl Fake {
        /// Gives the folders of the machine a mode that does not depend on the mask.
        fn with_modes(self) -> Self {
            for dir in ["sshd_config.d", "accounts"] {
                chmod(&self.root.join(dir), 0o755);
            }
            self
        }

        /// [`Fake::with_saved`] with the modes that an apply gives.
        fn with_private_saved(self, files: &[(&str, &str)]) -> Self {
            let fake = self.with_saved(files);
            chmod(&fake.state(), 0o700);
            chmod(fake.saved().parent().unwrap(), 0o700);
            chmod(&fake.saved(), 0o700);
            for (name, _) in files {
                chmod(&fake.saved().join(name), 0o600);
            }
            fake
        }

        /// Forgets the calls so far, and makes the fault of the next run.
        pub(super) fn start(&self, fault: &Fault) {
            self.calls.borrow_mut().clear();
            self.inputs.borrow_mut().clear();
            let mut live = self.live.borrow_mut();
            let live = live.as_mut().unwrap();
            live.syncs.clear();
            live.drop_ins.clear();
            live.fault = match fault {
                Fault::Call(at, reply) => Some((*at, reply.clone())),
                _ => None,
            };
            fsops::sync_log::start(match fault {
                Fault::Sync(at) => *at..at + 1,
                _ => 0..0,
            });
        }

        /// The calls, the reads of facts and the syncs since [`Fake::start`], in order.
        pub(super) fn events(&self) -> Vec<Event> {
            let syncs = fsops::sync_log::paths();
            let mut syncs = syncs.iter().enumerate().peekable();
            let mut inputs = self.inputs.borrow().clone().into_iter();
            let mut events = Vec::new();
            let live = self.live.borrow();
            let at = &live.as_ref().unwrap().syncs;
            assert_eq!(at.len(), self.calls().len());
            for (call, before) in self.calls().into_iter().zip(at) {
                while let Some((_, path)) = syncs.next_if(|(n, _)| n < before) {
                    events.push(Event::Sync(sync_name(self, path)));
                }
                let input = (call == "nft -f -").then(|| inputs.next().unwrap());
                events.push(Event::Call(call, input));
            }
            events.extend(syncs.map(|(_, path)| Event::Sync(sync_name(self, path))));
            events
        }

        /// The sshd drop-in at each call and each read of a fact since [`Fake::start`].
        pub(super) fn drop_ins(&self) -> Vec<Option<String>> {
            self.live.borrow().as_ref().unwrap().drop_ins.clone()
        }

        /// Every folder and file with its mode, and the text of each file. The nonce file has no
        /// name and no text here, and the files `signature` and `block` no text.
        fn left(&self) -> String {
            let mut out = String::new();
            let mut folders = vec![self.root.clone()];
            while let Some(folder) = folders.pop() {
                let mut paths: Vec<_> = std::fs::read_dir(&folder)
                    .unwrap()
                    .map(|entry| entry.unwrap().path())
                    .collect();
                paths.sort_unstable();
                for path in paths {
                    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
                    let name = path.strip_prefix(&self.root).unwrap().to_str().unwrap();
                    if path.is_dir() {
                        writeln!(out, "    {mode:04o} {name}/").unwrap();
                        folders.push(path);
                    } else if let Some((dir, _)) = name.rsplit_once("/signed/") {
                        writeln!(out, "    {mode:04o} {dir}/signed/<nonce>").unwrap();
                    } else if name.ends_with("/signature") || name.ends_with("/block") {
                        writeln!(out, "    {mode:04o} {name}").unwrap();
                    } else {
                        writeln!(out, "    {mode:04o} {name} {:?}", text(&path)).unwrap();
                    }
                }
            }
            out
        }
    }

    /// The text of the runs. A list of files that came before shows as its number only.
    struct OldList {
        out: String,
        lists: Vec<String>,
    }

    impl OldList {
        /// What came from the event `from` on, how the mode ended and what it left.
        fn body(&mut self, fake: &Fake, from: usize, result: &Result<(), Failure>) -> String {
            let mut out = String::new();
            let mut last = None;
            for event in &fake.events()[from..] {
                // The saved files come in the order of their folder, so they count as one.
                if last == Some(event) && matches!(event, Event::Sync(n) if n.ends_with("/<file>"))
                {
                    continue;
                }
                last = Some(event);
                match event {
                    Event::Call(call, None) => writeln!(out, "  {call}"),
                    Event::Call(call, Some(input)) => writeln!(out, "  {call} < {input:?}"),
                    Event::Sync(name) => writeln!(out, "  sync <root>/{name}"),
                }
                .unwrap();
            }
            match result {
                Ok(()) => writeln!(out, "  exit 0"),
                Err(Failure { code, reason }) => {
                    let nonce = testing::block(None).nonce;
                    // The C library of the build words an error code. The list has the words of musl,
                    // which the helper is built with.
                    let io_error = std::io::Error::from_raw_os_error(5).to_string();
                    let reason = reason
                        .replace(fake.root.to_str().unwrap(), "<root>")
                        .replace(&nonce, "<nonce>")
                        .replace(&io_error, "I/O error (os error 5)");
                    writeln!(out, "  exit {code}: {reason}")
                }
            }
            .unwrap();
            let left = fake.left();
            match self.lists.iter().position(|l| *l == left) {
                Some(at) => writeln!(out, "  files {}", at + 1).unwrap(),
                None => {
                    self.lists.push(left.clone());
                    write!(out, "  files {}:\n{left}", self.lists.len()).unwrap();
                }
            }
            out
        }

        /// One run of `mode` on the machine of `machine`. With `faults`, also one more run for each
        /// call that exits 1 with an error text (not `nft list tables`), that has no program, and for
        /// each sync that fails.
        fn run(
            &mut self,
            name: &str,
            faults: bool,
            machine: impl Fn() -> Fake,
            mode: impl Fn(&Fake) -> Result<(), Failure>,
        ) {
            let go = |fault: &Fault| {
                let fake = machine();
                fake.start(fault);
                let result = mode(&fake);
                (fake, result)
            };
            let (fake, result) = go(&Fault::None);
            let events = fake.events();
            let body = self.body(&fake, 0, &result);
            write!(self.out, "\nrun: {name}\n{body}").unwrap();
            fsops::sync_log::start(0..0);
            if !faults {
                return;
            }
            let (mut calls, mut syncs) = (0, 0);
            for (at, event) in events.iter().enumerate() {
                let mut fault = |fault: &Fault| {
                    let (fake, result) = go(fault);
                    assert_eq!(fake.events()[..=at], events[..=at], "{name}");
                    let body = self.body(&fake, at + 1, &result);
                    fsops::sync_log::start(0..0);
                    body
                };
                let (what, body) = match event {
                    Event::Sync(sync) => {
                        syncs += 1;
                        let body = fault(&Fault::Sync(syncs - 1));
                        (format!("sync {syncs}, <root>/{sync}, fails"), body)
                    }
                    Event::Call(call, _) => {
                        calls += 1;
                        // One exit 1 of this listing ends nothing: a_failed_listing_is_tried_again.
                        let first = if call == LIST {
                            Reply::Missing
                        } else {
                            Reply::Error(1, "Error: planted\n".to_string())
                        };
                        let exits = fault(&Fault::Call(calls - 1, first));
                        let missing = fault(&Fault::Call(calls - 1, Reply::Missing));
                        // A second list of the same files has its number only.
                        let last = exits.rfind("  files ").unwrap();
                        assert_eq!(missing[..last], exits[..last], "{name}: {call}");
                        let end = if call.starts_with("fact ") {
                            "cannot be read"
                        } else {
                            "exits 1 or has no program"
                        };
                        (format!("call {calls}, {call}, {end}"), exits)
                    }
                };
                write!(self.out, "fault: {what}\n{body}").unwrap();
            }
        }
    }

    /// `apply` with a nonce that is always the same.
    pub(super) fn apply_old(
        fake: &Fake,
        step: StepType,
        args: &[&str],
        delay: Option<u32>,
    ) -> Result<(), Failure> {
        let block = testing::with_recipe(protocol::plan_block::PlanBlock {
            step,
            args: words(args),
            ..testing::block(delay.map(u64::from))
        });
        let input = testing::input(&block, testing::APPROVER);
        apply(fake, step, &words(args), P, delay, &input)
    }

    /// The machine after a mode that worked.
    fn after(fake: Fake, mode: impl Fn(&Fake) -> Result<(), Failure>) -> Fake {
        fake.start(&Fault::None);
        assert_eq!(mode(&fake), Ok(()));
        fake
    }

    fn old_ssh(list: &mut OldList) {
        let step = StepType::SshDisablePasswordLogin;
        for prior in [false, true] {
            let what = if prior {
                "a drop-in before"
            } else {
                "no drop-in before"
            };
            let machine = || {
                let fake = live("P", "");
                if prior {
                    std::fs::write(fake.drop_in(), YES).unwrap();
                    chmod(&fake.drop_in(), 0o640);
                }
                fake
            };
            for delay in [None, Some(300)] {
                let name = format!("ssh, {what}, guard {delay:?}");
                let applied = || after(machine(), |f| apply_old(f, step, &[], delay));
                list.run(&format!("{name}: apply"), true, machine, |f| {
                    apply_old(f, step, &[], delay)
                });
                list.run(&format!("{name}: confirm"), true, applied, |f| {
                    confirm(f, P)
                });
                list.run(&format!("{name}: reverse"), true, applied, |f| {
                    reverse(f, P)
                });
            }
        }
        let ssh = format!("{SSH}\n");
        list.run(
            "ssh, the step never ran: reverse of the timer",
            true,
            || live("P", "").with_private_saved(&[("step", &ssh)]),
            |f| undo(f, Kind::Ssh, P),
        );
    }

    fn old_account(list: &mut OldList) {
        let step = StepType::AccountLock;
        for letter in ["L", "P", "NP"] {
            for expiry in ["", "19500"] {
                let name = format!("account, letter {letter}, expiry date {expiry:?}");
                let machine = || live(letter, expiry);
                let applied = || after(machine(), |f| apply_old(f, step, &["admin"], None));
                list.run(&format!("{name}: apply"), true, machine, |f| {
                    apply_old(f, step, &["admin"], None)
                });
                list.run(&format!("{name}: reverse"), true, applied, |f| {
                    reverse(f, P)
                });
            }
            let name = format!("account, letter {letter}, no expire file");
            let saved = || {
                let status = format!("{letter}\n");
                live("L", "")
                    .with_private_saved(&[("step", "account_lock admin\n"), ("status", &status)])
            };
            list.run(&format!("{name}: reverse"), true, saved, |f| reverse(f, P));
        }
        let machine = || live("P", "");
        let guarded = |f: &Fake| apply_old(f, step, &["admin"], Some(300));
        let applied = || after(machine(), guarded);
        list.run("account, guard: apply", true, machine, guarded);
        list.run("account, guard: confirm", true, applied, |f| confirm(f, P));
        list.run("account, guard: reverse", true, applied, |f| reverse(f, P));
        list.run(
            "account, the step never ran: reverse of the timer",
            true,
            || {
                let mut fake = live("P", "").with_private_saved(&[
                    ("step", "account_lock admin\n"),
                    ("status", "P\n"),
                    ("expire", "\n"),
                ]);
                fake.cgroup = Some(TIMER_CGROUP.to_string());
                fake
            },
            |f| reverse(f, P),
        );
        // The restore unlocks the password before it finds the damaged file.
        list.run(
            "account, the step fails and the expire file is damaged: apply",
            false,
            || {
                machine().on("usermod -L -e 1 admin", |f| {
                    std::fs::write(f.saved().join("expire"), "x\n").unwrap();
                    let mut live = f.live.borrow_mut();
                    let live = live.as_mut().unwrap();
                    live.fault = Some((live.syncs.len(), Reply::Exit(1, String::new())));
                })
            },
            |f| apply_old(f, step, &["admin"], None),
        );
    }

    fn old_firewall(list: &mut OldList) {
        let step = StepType::FirewallRestrictPort;
        for port in ["1", "22", "65535"] {
            for addresses in [
                "10.0.0.0/8,192.0.2.1",
                "2001:db8::/32",
                "2001:db8::/32,192.0.2.1",
            ] {
                let faults = port == "22" && addresses.contains(':') && addresses.contains('.');
                let args = [port, addresses];
                let machine = || {
                    live("P", "").fact(
                        &format!("listening {port}"),
                        &["non-local firewall=restricted"],
                    )
                };
                for delay in [None, Some(300)] {
                    let name = format!("firewall, port {port} for {addresses}, guard {delay:?}");
                    let applied = || after(machine(), |f| apply_old(f, step, &args, delay));
                    let confirmed = || after(applied(), |f| confirm(f, P));
                    list.run(&format!("{name}: apply"), faults, machine, |f| {
                        apply_old(f, step, &args, delay)
                    });
                    list.run(&format!("{name}: confirm"), faults, applied, |f| {
                        confirm(f, P)
                    });
                    list.run(&format!("{name}: second confirm"), faults, confirmed, |f| {
                        confirm(f, P)
                    });
                    list.run(&format!("{name}: reverse"), faults, confirmed, |f| {
                        reverse(f, P)
                    });
                }
            }
        }
        list.run(
            "firewall, the step never ran: reverse of the timer",
            true,
            || live("P", "").with_private_saved(&FW_SAVED).with_tables(&[]),
            |f| undo(f, Kind::Firewall, P),
        );
        for (name, file, mark) in [
            ("a confirmed file", file_text(), Some(CONFIRMED)),
            ("an unconfirmed file", file_text(), None),
            ("an empty file", String::new(), Some(CONFIRMED)),
        ] {
            let machine = || {
                let fake = live("P", "").with_tables(&[("seawall-p1.nft", &file)]);
                match mark {
                    Some(mark) => fake.with_tables(&[("seawall-p1.mark", mark)]),
                    None => fake,
                }
            };
            list.run(&format!("load-tables with {name}"), true, machine, |f| {
                load_tables(f)
            });
        }
    }

    /// The program calls, reads, standard inputs, syncs, reasons, exit codes and files of the three
    /// fixes are those of [`OLD_LIST`]. The test never writes that file. With
    /// `SEAWALL_PRINT_FIX_CALLS` in the environment and `--nocapture`, it prints the text.
    #[test]
    fn calls_and_files_are_those_of_the_old_list() {
        let mut list = OldList {
            out: OLD_LIST_HEAD.to_string(),
            lists: Vec::new(),
        };
        old_ssh(&mut list);
        old_account(&mut list);
        old_firewall(&mut list);
        if std::env::var_os("SEAWALL_PRINT_FIX_CALLS").is_some() {
            println!("{}", list.out);
        }
        let blocks =
            |text: &str| -> Vec<String> { text.split("\n\n").map(str::to_string).collect() };
        let (got, want) = (blocks(&list.out), blocks(OLD_LIST));
        for (got, want) in got.iter().zip(&want) {
            assert!(
                got == want,
                "the helper gives\n{got}\nand the old list has\n{want}"
            );
        }
        assert_eq!(got.len(), want.len(), "the number of runs");
        assert_eq!(list.out, OLD_LIST);
    }
}
