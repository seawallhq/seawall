//! `seawall-gatewayd`: the gateway service of Seawall.
//!
//! It listens on a Unix socket and answers one JSON object per line. It reads the caller's user
//! from the socket and maps it to the role operator or approver by group. It is the only writer
//! of the record, and every request but an answered `plan_show`, `status`, `report` or
//! `advisories_status` writes one or more record lines through the `evidence` crate. An
//! `advisories_import` that finds no new data and refuses none writes none either. Nor does a
//! `fix_settle` that finds nothing to settle, or that comes while the target is busy or before the wait
//! after the last attempt is over: the next attempt records the number of these refusals.
//!
//! The requests of a user without a role are the other exception, so that no such user fills the
//! record. The line of such a request keeps only its length and checksum. A user has at most one
//! line in a minute, and the gateway counts the other requests (`no_role.rs`). It also counts the
//! connections that it closed for lack of a place, when their user has no role or the role was not
//! read. A thread writes each count at the end of its minute. SIGTERM and SIGINT write the open
//! counts and end the gateway with code 0.
//!
//! Each role has places of its own for its connections (`places.rs`). A connection of a user with a
//! role that finds no ordinary place can still send one `stop`. The gateway closes it without an
//! answer or a record line when it sends anything else.
//!
//! Every operation that the gateway knows is built, but `evidence_export`. `scope_check` reads
//! the scope file, connects to each target over SSH as `seawall-read` with the read key, accepts
//! only the pinned host key and compares the checksum of the installed helper with the helper that
//! ships with the tool. On each target that passes, it then reads `approver_keys` and compares it
//! with the approvers files (`scope::approver_report`).
//! `check` starts a run and answers at once with its `corr`: a thread of the run checks the
//! targets one after the other, each with one `inspect batch` call that holds the gate's read and
//! the reads of the checks of the target's profile (`check_flow.rs`), and writes `run`, `read`
//! and `check` lines with the run's `corr`. `status` with a `corr` answers with the state of that
//! run from the record, and with the lines of one target in pages, and writes no line. A `status`
//! without a `corr` is still refused as `not_available`. `report` answers with the current state of
//! each target of the scope file, from its latest complete run in the record with the profile that
//! the scope file gives it: counts by area and exposure, and the findings by rank (`report.rs`).
//! It writes no line.
//! `fix_plan` runs the gate and one check on one target and keeps a plan of the finding,
//! with its plan block. `plan_show` gives the block and the state of a plan with values for its fix
//! card, and writes no record line. `fix_approve` checks the approver's signature of the block
//! against the approvers files (`gateway::approvers`), sends the plan with the block and the
//! signature to the executor and runs its health checks. `fix_decline`, by an approver, ends a pending
//! plan with one `decline` line and sends nothing to a target, and the gateway keeps the declined
//! findings for the texts of later plans and checks (`declines.rs`). `fix_reverse` reverses an applied plan
//! (`fix_flow.rs`). `fix_settle` takes the steps of the recovery at start for the plans of one
//! target whose end is unknown, after a person repaired the cause. `stop` makes the gateway refuse
//! new plans and finish no further steps of running ones, and stops the runs
//! that are going between two targets, and `resume`, by an approver, clears it. Each writes one
//! `control` line. `retest` reads the record and starts a run too, with action
//! `retest`: it runs again the checks behind closed findings, open findings that only a person
//! can fix and open findings with a declined plan (`retest.rs`), and every check with
//! `retest = "always"` on every target of the scope file
//! (`check_flow::retest_checks`). One run of `check` and one of `retest` go at a time.
//! `advisories_import` reads the security data that `seawall-fetch` wrote, and
//! `advisories_status` tells which data is in use and how old it is (`advisories.rs`). A run
//! imports the data too, before its first target, and keeps that one set to its end.
//! `draft_add` stores a draft check file under the digest of its bytes (`content.rs`) and says
//! whether it is valid. `check_approve`, by an approver, approves the exact bytes of a draft, and
//! `check_withdraw`, by an approver, withdraws them (`drafts.rs`). Each writes one `draft`,
//! `approval` or `withdrawal` line. An approved file does not run yet. The start removes the
//! unfinished files that a stopped gateway left in the content folder.
//! `domain_add` makes the proof token of a domain of the scope file, and `domain_prove` checks its
//! proof by DNS through the lookup service (`domain_flow.rs`). `discover` starts a run that checks
//! the proof of one domain and then its mail and DNS settings (`passive.rs`). `domain_daily` starts a
//! run that checks the proof of every domain of the scope file. One run of the two goes at a time, a
//! daily one can wait behind it, and a `stop` ends both (`runs.rs`).
//! The gateway refuses every other operation with a reason, records the refusal and answers with
//! the fingerprint of the new record line.
//!
//! At start, after it locks and opens the record and before it binds the socket, the gateway
//! reads the whole record once (`startup.rs`). It takes from it the drafts, the approved files,
//! the taken ids, the imports of security data, the state of the domains and the stop state of the
//! last `control` line. It settles the open runs of domains and the unfinished fix actions
//! (`recover.rs`), for which it asks the executor to use up their signed blocks and reads the
//! target. Then it takes its kept copy of the security data into use and imports the current data.
//! Last, it looks up the roles of the members of the two groups, so that a flood of connections
//! right after the start does not keep them out.
//! A record that cannot be read, a `proof` line that the gateway does not know, or a line of the
//! recovery or of the import that cannot be written, ends the start with code 1.

mod advisories;
#[cfg(test)]
#[path = "../tests/support/backlog.rs"]
mod backlog;
mod check_flow;
mod clock;
mod content;
mod declines;
mod discovery;
mod domain_flow;
mod drafts;
mod fix_flow;
#[cfg(test)]
#[path = "../tests/support/full_pipe.rs"]
mod full_pipe;
mod health;
mod log;
mod no_role;
mod passive;
mod places;
mod recover;
mod retest;
mod runs;
#[cfg(test)]
#[allow(dead_code)] // The tests here use only a part of it.
#[path = "../tests/support/signing.rs"]
mod signing;
#[cfg(test)]
#[path = "../../cli/tests/support/skip.rs"]
mod skip;
mod startup;
mod unchanged;
#[cfg(test)]
#[path = "../tests/support/whole_lines.rs"]
mod whole_lines;

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use checks::outside::OutsideLibrary;
use checks::{
    Check, CheckLine, Covers, Fact, FindingItem, HealthSpec, Library, NoPlan, PlanInputs, PlanSpec,
    ReadKey, counts_as_accepted,
};
use domain::state::Domains;
use evidence::{Event, Kind, State, VERSION, Writer};
use gateway::approvers::Approvers;
use gateway::config::CheckSettings;
use gateway::limits::{PAGE_BYTES, valid_reason};
use gateway::lookup_client::LookupClient;
use gateway::read::{self, ReadError};
use gateway::report;
use gateway::role::{self, Role, role_for};
use gateway::run_line::{ListedTarget, RunLine, RunLineBody, Subject};
use gateway::scope;
use nix::errno::Errno;
use nix::fcntl::{Flock, FlockArg, OFlag, openat};
use nix::sys::signal::{SigSet, Signal};
use nix::sys::socket::{Backlog, listen};
use nix::sys::stat::Mode;
use nix::unistd::{Group, Uid, User};
use protocol::plan_block::{PlanBlock, PlanError};
use protocol::release::Family;
use protocol::sums::{Arch, HelperSums, SumMatch};
use russh::keys::PrivateKey;
use serde_json::{Map, Value, json};
use tokio::runtime::Runtime;

use crate::advisories::NotWritten;
use crate::clock::unix_secs;
use crate::content::Stored;
use crate::declines::Declines;
use crate::drafts::{Approvals, Draft, DraftFile, Refused};
use crate::fix_flow::SettleStart;
use crate::no_role::{Answer, Count, Refusals};
use crate::places::Places;

/// How long the end of the gateway, and a panic, wait for standard error to take the last messages.
const LOG_WAIT: Duration = Duration::from_secs(2);
/// The most bytes of one line of the recovery, before its prefix. The journal of systemd cuts a line
/// at 48 KiB (`LineMax=` of journald.conf), and the answer of an executor can be longer.
const RECOVERY_LINE: usize = 40 * 1024;
/// The longest request line, without its line feed.
const MAX_LINE: usize = 64 * 1024;
/// The size at which the record starts a new file.
const RECORD_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// How long a request line may take to arrive whole, counted from the connect or from the
/// previous response. A peer that sends a line one byte at a time cannot keep its connection
/// longer than this.
const LINE_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a response may wait for a peer that does not read before the gateway closes it.
const WRITE_TIMEOUT: Duration = Duration::from_secs(60);
/// How long the one line of a connection on a stop place may take to arrive whole.
const STOP_LINE_TIMEOUT: Duration = Duration::from_secs(5);
/// The most connections that wait for the accept loop, which takes them in their order. So a short
/// queue keeps the wait short while other users connect again and again.
const BACKLOG: i32 = 128;
/// The most members of one group that the start looks up at the same time.
const MEMBER_LOOKUPS: usize = 8;
/// How long the start waits for the roles of the members of the two groups.
const MEMBERS_WAIT: Duration = Duration::from_secs(5);
/// The pause after a failed accept, so an error such as EMFILE does not spin the loop.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

const USAGE: &str = "usage: seawall-gatewayd --socket <path> --record <dir> --installation <id> \
                     --scope <file> --approvers <file> --approvers-revoked <file> \
                     --read-key <file> \
                     [--operators-group <name>] [--approvers-group <name>] \
                     [--config <file>] [--executor-socket <path>] \
                     [--lookup-socket <path>] [--advisories-dir <dir>] [--content <dir>]";

/// The gateway operations of the designs, in their order.
const OPERATIONS: [&str; 23] = [
    "scope_check",
    "check",
    "status",
    "report",
    "fix_plan",
    "plan_show",
    "fix_approve",
    "fix_decline",
    "fix_reverse",
    "fix_settle",
    "retest",
    "stop",
    "resume",
    "evidence_export",
    "advisories_import",
    "advisories_status",
    "draft_add",
    "check_approve",
    "check_withdraw",
    "domain_add",
    "domain_prove",
    "discover",
    "domain_daily",
];

/// The operations that only an approver can run.
const APPROVER_ONLY: [&str; 6] = [
    "fix_approve",
    "fix_decline",
    "fix_reverse",
    "resume",
    "check_approve",
    "check_withdraw",
];

/// The arguments of the service.
#[derive(Debug, PartialEq)]
struct Config {
    socket: PathBuf,
    record: PathBuf,
    installation: String,
    /// The scope file, read at each `scope_check`, `check`, `report`, `retest`, `domain_add`,
    /// `domain_prove`, `discover` and `domain_daily` request.
    scope: PathBuf,
    /// The private key of `seawall-read`, read at each `scope_check`, `check` and `retest`
    /// request.
    read_key: PathBuf,
    /// The tool-side approvers file, read at each `fix_approve` and `scope_check` request, and before
    /// each `cancel`, at a start, after a failed `apply` and for a `fix_settle`.
    approvers: PathBuf,
    /// The fingerprints of the revoked approver keys, read when `approvers` is.
    approvers_revoked: PathBuf,
    operators_group: String,
    approvers_group: String,
    /// The configuration file, read at the start and at each `check`, `retest`, `fix_plan`,
    /// `advisories_import` and `advisories_status` request.
    config_file: PathBuf,
    /// The socket of the executor.
    executor_socket: PathBuf,
    /// The socket of the lookup service, which `domain_prove`, `discover` and `domain_daily` ask.
    lookup_socket: PathBuf,
    /// The folder of the kept copy of the security data.
    advisories_dir: PathBuf,
    /// The folder of the stored content, written at `draft_add` and read at `check_approve`.
    content: PathBuf,
    /// The lapse interval in place of the built-in one.
    #[cfg(feature = "test-ranges")]
    lapse: Option<Duration>,
}

impl Config {
    /// No domain, with the lapse interval of this gateway.
    #[cfg(not(feature = "test-ranges"))]
    fn no_domains(&self) -> Domains {
        Domains::default()
    }

    #[cfg(feature = "test-ranges")]
    fn no_domains(&self) -> Domains {
        self.lapse
            .map_or_else(Domains::default, Domains::with_lapse)
    }
}

/// The value of `--lapse-seconds`: 1 to 3600.
#[cfg(feature = "test-ranges")]
fn parse_lapse(value: &str) -> Result<Duration, String> {
    value
        .parse()
        .ok()
        .filter(|seconds| (1..=3600).contains(seconds))
        .map(Duration::from_secs)
        .ok_or_else(|| "--lapse-seconds is not a number from 1 to 3600".into())
}

/// Parses the arguments after the program name. An unknown, repeated or missing argument is an
/// error.
fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Config, String> {
    let mut socket = None;
    let mut record = None;
    let mut installation = None;
    let mut scope = None;
    let mut read_key = None;
    let mut approvers = None;
    let mut approvers_revoked = None;
    let mut operators_group = None;
    let mut approvers_group = None;
    let mut config_file = None;
    let mut executor_socket = None;
    let mut lookup_socket = None;
    let mut advisories_dir = None;
    let mut content = None;
    #[cfg(feature = "test-ranges")]
    let mut lapse: Option<String> = None;
    let mut args = args.into_iter();
    while let Some(name) = args.next() {
        let slot = match name.as_str() {
            "--socket" => &mut socket,
            "--record" => &mut record,
            "--installation" => &mut installation,
            "--scope" => &mut scope,
            "--read-key" => &mut read_key,
            "--approvers" => &mut approvers,
            "--approvers-revoked" => &mut approvers_revoked,
            "--operators-group" => &mut operators_group,
            "--approvers-group" => &mut approvers_group,
            "--config" => &mut config_file,
            "--executor-socket" => &mut executor_socket,
            "--lookup-socket" => &mut lookup_socket,
            "--advisories-dir" => &mut advisories_dir,
            "--content" => &mut content,
            #[cfg(feature = "test-ranges")]
            "--lapse-seconds" => &mut lapse,
            _ => return Err(format!("unknown argument {name}")),
        };
        let value = args.next().ok_or_else(|| format!("{name} needs a value"))?;
        if slot.replace(value).is_some() {
            return Err(format!("{name} given twice"));
        }
    }
    Ok(Config {
        socket: socket.ok_or("--socket is required")?.into(),
        record: record.ok_or("--record is required")?.into(),
        installation: installation.ok_or("--installation is required")?,
        scope: scope.ok_or("--scope is required")?.into(),
        read_key: read_key.ok_or("--read-key is required")?.into(),
        approvers: approvers.ok_or("--approvers is required")?.into(),
        approvers_revoked: approvers_revoked
            .ok_or("--approvers-revoked is required")?
            .into(),
        operators_group: operators_group.unwrap_or_else(|| role::OPERATORS_GROUP.into()),
        approvers_group: approvers_group.unwrap_or_else(|| role::APPROVERS_GROUP.into()),
        config_file: config_file
            .unwrap_or_else(|| "/etc/seawall/config.toml".into())
            .into(),
        executor_socket: executor_socket
            .unwrap_or_else(|| "/run/seawall-executor/executor.sock".into())
            .into(),
        lookup_socket: lookup_socket
            .unwrap_or_else(|| "/run/seawall-lookup/lookup.sock".into())
            .into(),
        advisories_dir: advisories_dir
            .unwrap_or_else(|| "/var/lib/seawall/advisories".into())
            .into(),
        content: content
            .unwrap_or_else(|| "/var/lib/seawall/content".into())
            .into(),
        #[cfg(feature = "test-ranges")]
        lapse: lapse.as_deref().map(parse_lapse).transpose()?,
    })
}

/// Whether `role` may run the known operation `op`.
fn allows(role: Role, op: &str) -> bool {
    match role {
        Role::Approver => true,
        Role::Operator => !APPROVER_ONLY.contains(&op),
    }
}

/// The role from the two memberships, by the rule of `role_for`. A membership that could not be
/// looked up is `None` and gives no role. The second value is false when such a membership could
/// change the role.
fn role_read(in_operators: Option<bool>, in_approvers: Option<bool>) -> (Option<Role>, bool) {
    let role = role_for(in_operators == Some(true), in_approvers == Some(true));
    let certain = match role {
        Some(Role::Approver) => true,
        Some(Role::Operator) => in_approvers.is_some(),
        None => in_operators.is_some() && in_approvers.is_some(),
    };
    (role, certain)
}

/// The caller of one connection, as the record shows it.
#[derive(Debug, Clone)]
struct Caller {
    uid: u32,
    user: Option<String>,
    role: Option<Role>,
}

/// What the lookup of a user gave.
struct Found {
    caller: Caller,
    /// False when an error of the lookup could have changed the role.
    certain: bool,
}

/// The user id of the process at the other end of the socket.
#[cfg(target_os = "linux")]
fn peer_uid(stream: &UnixStream) -> nix::Result<u32> {
    use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
    Ok(getsockopt(stream, PeerCredentials)?.uid())
}

/// The user id of the process at the other end of the socket.
#[cfg(not(target_os = "linux"))]
fn peer_uid(stream: &UnixStream) -> nix::Result<u32> {
    Ok(nix::unistd::getpeereid(stream)?.0.as_raw())
}

/// Whether `user` is in the group `group`. A failed lookup is logged and gives `None`.
fn is_member(user: &User, group: &str) -> Option<bool> {
    let member = role::in_group(user, group);
    if let Err(e) = &member {
        log::error(format_args!("looking up group {group}: {e}"));
    }
    member.ok()
}

/// Looks up the user of `uid` and its role. An unknown user has no role.
fn identify(uid: u32, config: &Config) -> Found {
    let (user, found) = match User::from_uid(Uid::from_raw(uid)) {
        Ok(user) => (user, true),
        Err(e) => {
            log::error(format_args!("looking up uid {uid}: {e}"));
            (None, false)
        }
    };
    let (role, certain) = user.as_ref().map_or((None, found), |u| {
        role_read(
            is_member(u, &config.operators_group),
            is_member(u, &config.approvers_group),
        )
    });
    Found {
        caller: Caller {
            uid,
            user: user.map(|u| u.name),
            role,
        },
        certain,
    }
}

/// The names in the member list of the group. The list does not name a user who has the group only
/// as the primary group. A group that is missing or cannot be looked up gives no name.
fn member_names(group: &str) -> Vec<String> {
    match Group::from_name(group) {
        Ok(found) => found.map_or_else(Vec::new, |g| g.mem),
        Err(e) => {
            log::error(format_args!("looking up group {group}: {e}"));
            Vec::new()
        }
    }
}

/// Looks up the user with this name and its role, as `identify` does for a connection of the user.
fn identify_member(name: &str, config: &Config) -> Option<Found> {
    match User::from_name(name) {
        Ok(user) => user.map(|u| identify(u.uid.as_raw(), config)),
        Err(e) => {
            log::error(format_args!("looking up user {name}: {e}"));
            None
        }
    }
}

/// Enters the role of each member of these groups into the table of the places, so that a flood of
/// other users right after the start does not keep them out.
///
/// Any lookup can hang. So each group has a thread for its member list and `MEMBER_LOOKUPS` threads
/// for its members, and one lookup that hangs delays only its own member. The start waits for all of
/// them for at most `limit`, and they then go on alone.
fn enter_members<G: Send + 'static, M: Send + 'static>(
    places: &Places,
    groups: impl IntoIterator<Item = G>,
    members_of: impl Fn(G) -> Vec<M> + Send + Sync + 'static,
    identify: impl Fn(M) -> Option<Found> + Send + Sync + 'static,
    limit: Duration,
) {
    let (members_of, identify) = (Arc::new(members_of), Arc::new(identify));
    // Nothing is sent. The channel closes when the last thread ends, also after a panic.
    let (running, ended) = mpsc::channel::<()>();
    let start = |work: Box<dyn FnOnce() + Send>| {
        let running = running.clone();
        let spawned = thread::Builder::new().spawn(move || {
            let _running = running;
            work();
        });
        if let Err(e) = spawned {
            log::error(format_args!("starting a thread of the members: {e}"));
        }
    };
    for group in groups {
        let (sender, members) = mpsc::channel();
        let members_of = Arc::clone(&members_of);
        start(Box::new(move || {
            for member in members_of(group) {
                // It fails only when no thread for the members could start.
                let _ = sender.send(member);
            }
        }));
        let members = Arc::new(Mutex::new(members));
        for _ in 0..MEMBER_LOOKUPS {
            let (places, identify) = (places.clone(), Arc::clone(&identify));
            let members = Arc::clone(&members);
            start(Box::new(move || {
                loop {
                    // The lock is free again before the lookup.
                    let next = members
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .recv();
                    let Ok(member) = next else { break };
                    if let Some(found) = identify(member)
                        && let Some(role) = found.caller.role
                    {
                        places.enter(found.caller.uid, role, found.certain);
                    }
                }
            }));
        }
    }
    drop(running);
    if ended.recv_timeout(limit) == Err(mpsc::RecvTimeoutError::Timeout) {
        log::error("the lookup of the members of the groups goes on after the start");
    }
}

/// One request line read from a connection.
#[derive(Debug, PartialEq)]
enum Line {
    /// A line of at most `MAX_LINE` bytes, without its line feed.
    Complete(Vec<u8>),
    /// A line longer than `MAX_LINE`: the first `MAX_LINE + 1` bytes of it.
    TooLong(Vec<u8>),
}

/// Reads the next line. It returns `None` at the end of the stream before any byte of a line.
/// A last line without a line feed counts as a line.
fn read_line(reader: &mut impl BufRead) -> io::Result<Option<Line>> {
    let mut line = Vec::new();
    loop {
        let buf = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if buf.is_empty() {
            return Ok((!line.is_empty()).then_some(Line::Complete(line)));
        }
        let room = MAX_LINE + 1 - line.len();
        match buf.iter().take(room).position(|&b| b == b'\n') {
            Some(i) => {
                line.extend_from_slice(&buf[..i]);
                reader.consume(i + 1);
                return Ok(Some(Line::Complete(line)));
            }
            None => {
                let n = buf.len().min(room);
                line.extend_from_slice(&buf[..n]);
                reader.consume(n);
                if line.len() > MAX_LINE {
                    return Ok(Some(Line::TooLong(line)));
                }
            }
        }
    }
}

/// What the gateway does with one request.
#[derive(Debug, PartialEq)]
enum Verdict {
    /// Refuse it with this reason.
    Refuse(&'static str),
    /// Run `scope_check` for one named target, or for every target when `None`.
    ScopeCheck(Option<String>),
    /// Start a run of `check` for one named target, or for every target when `None`, with the
    /// profile of the request, or the profile of each target when `None`.
    Check {
        target: Option<String>,
        profile: Option<String>,
    },
    /// Answer `status` of the run `corr`, with a page of the results of one target when
    /// `results`: its lines from the index `from` on.
    Status {
        corr: String,
        results: bool,
        target: Option<String>,
        from: usize,
    },
    /// Answer `report` for one named target, or for every target when `None`.
    Report(Option<String>),
    /// Run `fix_plan` for this target, check id and argument.
    FixPlan {
        target: String,
        check: String,
        argument: Option<String>,
    },
    /// Run `plan_show` for this plan id.
    PlanShow(String),
    /// Run `fix_approve` for this plan id, with the signature when the request has a string
    /// that is not empty.
    FixApprove {
        plan_id: String,
        signature: Option<String>,
    },
    /// Run `fix_decline` for this plan id, with the digest of the commands by hand. The reason stays
    /// in the request, which the record line holds.
    FixDecline {
        plan_id: String,
        commands_sha256: String,
    },
    /// Run `fix_reverse` for this plan id.
    FixReverse(String),
    /// Run `fix_settle` for this target.
    FixSettle(String),
    /// Run `stop`.
    Stop,
    /// Run `resume`.
    Resume,
    /// Start a run of `retest`.
    Retest,
    /// Run `advisories_import`.
    AdvisoriesImport,
    /// Answer `advisories_status`.
    AdvisoriesStatus,
    /// Run `draft_add` for this text, with the `source` of an import as the caller states it.
    DraftAdd { text: String, source: Option<Value> },
    /// Run `check_approve` for the draft with this digest.
    CheckApprove(String),
    /// Run `check_withdraw` for this check id.
    CheckWithdraw(String),
    /// Run `domain_add` for this domain, with the proof by DNS.
    DomainAdd(String),
    /// Run `domain_prove` for this domain.
    DomainProve(String),
    /// Start a run of `discover` for this domain.
    Discover(String),
    /// Start a run of `domain_daily`.
    DomainDaily,
}

/// What the gateway decided about one request.
#[derive(Debug, PartialEq)]
struct Decision {
    verdict: Verdict,
    /// The `op` string of the request, when it has one and the record keeps the request.
    action: Option<String>,
    /// The request as the record keeps it: the object without its field `text`, or `null` for a
    /// line that is not an object and for every line of a caller without a role.
    request: Value,
    /// What the record keeps of a line whose `request` is `null`: the number of bytes that were
    /// read and their SHA-256. A line that is not an object can be a broken `draft_add` with a
    /// secret, and a caller without a role must not choose what the record holds.
    unread: Option<Value>,
}

impl Decision {
    /// The refusal of a line of which the record keeps no content: one that is too long or not a
    /// JSON object, or any line of a caller without a role.
    fn unread(reason: &'static str, bytes: &[u8]) -> Decision {
        Decision {
            verdict: Verdict::Refuse(reason),
            action: None,
            request: Value::Null,
            unread: Some(json!({ "bytes": bytes.len(), "sha256": content::digest(bytes) })),
        }
    }
}

/// Whether the `source` of a `draft_add` has the form of an import: exactly the keys `kind`, which
/// is `osv`, `sha256`, the digest of the imported record, `osv_id`, its id, and `map`, the binary
/// packages of each source package. Nothing checks the values further: an operator can also add any
/// file as a person.
fn valid_source(source: &Value) -> bool {
    let Some(fields) = source.as_object() else {
        return false;
    };
    let text = |key: &str| fields.get(key).and_then(Value::as_str);
    let strings = |v: &Value| {
        v.as_array()
            .is_some_and(|items| items.iter().all(Value::is_string))
    };
    fields.len() == 4
        && text("kind") == Some("osv")
        && text("sha256").is_some_and(drafts::valid_digest)
        && text("osv_id").is_some_and(|id| !id.is_empty())
        && fields
            .get("map")
            .and_then(Value::as_object)
            .is_some_and(|map| map.values().all(strings))
}

/// Checks one request. The reasons come in this order: `line_too_long`, `no_role`,
/// `malformed_request`, `unknown_operation`, `not_allowed` and `not_available`. A
/// `scope_check`, `check` or `report` whose `target` is there but not a string is
/// `malformed_request`, and so is a `check` whose `profile` is there but not a string, a `status`
/// whose `corr` or `target` is not a string or whose `results` is not a bool, a `status` with
/// `results` true and no `target`, a `status` whose `from` is not a non-negative integer or comes
/// without `results`, and a `fix_plan` without a `target` and a `check` string or with an
/// `argument` that is not a string or `null`, a `fix_settle` without a `target` string, and a
/// `plan_show`, `fix_approve`, `fix_decline` or `fix_reverse` without a `plan_id` string. So is a
/// `fix_decline` whose `reason` is neither `null` nor a text that `limits::valid_reason` accepts, or
/// whose `commands_sha256` is not 64 lower-case hex digits. A `fix_approve` without a `signature` string
/// that is not empty is refused later, with `signature_missing`. `stop`, `resume`, `retest`, `advisories_import`,
/// `advisories_status` and `domain_daily` take no field, and other fields are ignored. A
/// `draft_add` without a `text` string or with a `source` that is neither `null` nor of the form of
/// [`valid_source`], a `check_approve` without a `digest` string and a `check_withdraw` without an
/// `id` string are `malformed_request` too. So are a `domain_add`, `domain_prove` or `discover`
/// without a `domain` string and a `domain_add` whose `proof` is neither `dns` nor `file`. The proof
/// by `file` is not built yet. A `status` without `corr` asks for the current state of a target, which
/// is not built yet. They and every other operation that is not built yet are refused as `not_available`.
///
/// The text of a draft can hold a secret, so the record never keeps it, whatever the verdict. The
/// field `text` is left out for every `op`, because a misspelled one can be a `draft_add`, and a
/// line that is not an object leaves only its length and its digest. A line of a caller without a
/// role leaves only these too, and is not parsed.
fn decide(line: &Line, role: Option<Role>) -> Decision {
    let bytes = match line {
        Line::TooLong(bytes) => return Decision::unread("line_too_long", bytes),
        Line::Complete(bytes) => bytes,
    };
    let Some(role) = role else {
        return Decision::unread("no_role", bytes);
    };
    let parsed = std::str::from_utf8(bytes)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .filter(Value::is_object);
    let Some(mut request) = parsed else {
        return Decision::unread("malformed_request", bytes);
    };
    let action = request.get("op").and_then(Value::as_str).map(str::to_owned);
    let verdict = match &action {
        None => Verdict::Refuse("malformed_request"),
        Some(op) if !OPERATIONS.contains(&op.as_str()) => Verdict::Refuse("unknown_operation"),
        Some(op) if !allows(role, op) => Verdict::Refuse("not_allowed"),
        Some(op) if matches!(op.as_str(), "scope_check" | "check" | "report") => {
            let string = |name: &str| match request.get(name) {
                None => Ok(None),
                Some(Value::String(s)) => Ok(Some(s.clone())),
                Some(_) => Err(()),
            };
            match (string("target"), string("profile")) {
                (Err(()), _) => Verdict::Refuse("malformed_request"),
                (Ok(target), profile) if op == "check" => match profile {
                    Ok(profile) => Verdict::Check { target, profile },
                    Err(()) => Verdict::Refuse("malformed_request"),
                },
                (Ok(name), _) if op == "report" => Verdict::Report(name),
                (Ok(name), _) => Verdict::ScopeCheck(name),
            }
        }
        Some(op) if op == "status" => {
            let field = |name: &str| request.get(name);
            let results = match field("results") {
                None => Ok(false),
                Some(Value::Bool(b)) => Ok(*b),
                Some(_) => Err(()),
            };
            let target = match field("target") {
                None => Ok(None),
                Some(Value::String(name)) => Ok(Some(name.clone())),
                Some(_) => Err(()),
            };
            let from = match (field("from"), &results) {
                (None, _) => Ok(0),
                (Some(from), Ok(true)) => from
                    .as_u64()
                    .and_then(|from| usize::try_from(from).ok())
                    .ok_or(()),
                (Some(_), _) => Err(()),
            };
            match (field("corr"), results, target) {
                // The current state of a target, without a run, is not built yet.
                (None, ..) => Verdict::Refuse("not_available"),
                (Some(Value::String(corr)), Ok(results), Ok(target)) => {
                    match (results, target, from) {
                        (true, None, _) | (_, _, Err(())) => Verdict::Refuse("malformed_request"),
                        (results, target, Ok(from)) => Verdict::Status {
                            corr: corr.clone(),
                            results,
                            target: target.filter(|_| results),
                            from,
                        },
                    }
                }
                _ => Verdict::Refuse("malformed_request"),
            }
        }
        Some(op)
            if matches!(
                op.as_str(),
                "fix_plan"
                    | "plan_show"
                    | "fix_approve"
                    | "fix_decline"
                    | "fix_reverse"
                    | "fix_settle"
            ) =>
        {
            let field = |name: &str| request.get(name);
            let string = |name: &str| field(name).and_then(Value::as_str).map(str::to_owned);
            let argument = match field("argument") {
                None | Some(Value::Null) => Ok(None),
                Some(Value::String(a)) => Ok(Some(a.clone())),
                Some(_) => Err(()),
            };
            match (op.as_str(), string("target"), string("check"), argument) {
                ("fix_plan", Some(target), Some(check), Ok(argument)) => Verdict::FixPlan {
                    target,
                    check,
                    argument,
                },
                ("fix_settle", Some(target), ..) => Verdict::FixSettle(target),
                ("fix_plan" | "fix_settle", ..) => Verdict::Refuse("malformed_request"),
                (op, ..) => match string("plan_id") {
                    None => Verdict::Refuse("malformed_request"),
                    Some(id) if op == "plan_show" => Verdict::PlanShow(id),
                    Some(plan_id) if op == "fix_approve" => Verdict::FixApprove {
                        plan_id,
                        signature: string("signature").filter(|s| !s.is_empty()),
                    },
                    Some(plan_id) if op == "fix_decline" => {
                        let reason = match field("reason") {
                            None | Some(Value::Null) => true,
                            Some(reason) => reason.as_str().is_some_and(valid_reason),
                        };
                        match string("commands_sha256").filter(|s| drafts::valid_digest(s)) {
                            Some(commands_sha256) if reason => Verdict::FixDecline {
                                plan_id,
                                commands_sha256,
                            },
                            _ => Verdict::Refuse("malformed_request"),
                        }
                    }
                    Some(id) => Verdict::FixReverse(id),
                },
            }
        }
        Some(op) if op == "stop" => Verdict::Stop,
        Some(op) if op == "resume" => Verdict::Resume,
        Some(op) if op == "retest" => Verdict::Retest,
        Some(op) if op == "advisories_import" => Verdict::AdvisoriesImport,
        Some(op) if op == "advisories_status" => Verdict::AdvisoriesStatus,
        Some(op)
            if matches!(
                op.as_str(),
                "draft_add" | "check_approve" | "check_withdraw"
            ) =>
        {
            let field = |name: &str| request.get(name);
            let string = |name: &str| field(name).and_then(Value::as_str).map(str::to_owned);
            let source = field("source").filter(|source| !source.is_null());
            let verdict = match op.as_str() {
                "draft_add" if !source.is_none_or(valid_source) => None,
                "draft_add" => string("text").map(|text| Verdict::DraftAdd {
                    text,
                    source: source.cloned(),
                }),
                "check_approve" => string("digest").map(Verdict::CheckApprove),
                _ => string("id").map(Verdict::CheckWithdraw),
            };
            verdict.unwrap_or(Verdict::Refuse("malformed_request"))
        }
        Some(op) if matches!(op.as_str(), "domain_add" | "domain_prove" | "discover") => {
            let string = |name: &str| request.get(name).and_then(Value::as_str);
            match (op.as_str(), string("domain"), string("proof")) {
                ("domain_prove", Some(domain), _) => Verdict::DomainProve(domain.to_owned()),
                ("discover", Some(domain), _) => Verdict::Discover(domain.to_owned()),
                ("domain_add", Some(domain), Some("dns")) => Verdict::DomainAdd(domain.to_owned()),
                ("domain_add", Some(_), Some("file")) => Verdict::Refuse("not_available"),
                _ => Verdict::Refuse("malformed_request"),
            }
        }
        Some(op) if op == "domain_daily" => Verdict::DomainDaily,
        _ => Verdict::Refuse("not_available"),
    };
    if let Some(fields) = request.as_object_mut() {
        fields.remove("text");
    }
    Decision {
        verdict,
        action,
        request,
        unread: None,
    }
}

/// Seconds since 1970-01-01T00:00:00Z as RFC 3339 in UTC with whole seconds.
fn rfc3339(secs: u64) -> String {
    let rem = secs % 86_400;
    format!(
        "{}T{:02}:{:02}:{:02}Z",
        clock::Date::of(secs),
        rem / 3_600,
        rem / 60 % 60,
        rem % 60
    )
}

/// The current time as RFC 3339 in UTC.
fn now() -> String {
    rfc3339(unix_secs())
}

/// Reads a connection until a deadline, which the gateway sets again for each request line.
struct LineReader<'a> {
    stream: &'a UnixStream,
    deadline: Instant,
}

impl Read for LineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(
                ErrorKind::TimedOut,
                "the request line did not arrive in time",
            ));
        }
        self.stream.set_read_timeout(Some(left))?;
        self.stream.read(buf)
    }
}

/// One record line of a request, apart from the caller and the request.
struct Entry {
    kind: Kind,
    target: Option<String>,
    outputs: Value,
    state: Option<State>,
}

/// The run line of an entry with this fingerprint. `None` for a kind that a run does not write.
fn run_line_of(entry: &Entry, fingerprint: String) -> Option<RunLine> {
    RunLine::new(
        entry.kind.name(),
        entry.target.as_deref(),
        &entry.outputs,
        entry.state.map(State::name),
        fingerprint,
    )
}

/// The operation that a run belongs to. One run of each goes at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RunKind {
    Check,
    Retest,
}

impl RunKind {
    /// The `action` of the record lines of the run.
    fn action(self) -> &'static str {
        match self {
            RunKind::Check => "check",
            RunKind::Retest => "retest",
        }
    }
}

/// A target of a run and what the run checks on it.
struct RunTarget {
    target: scope::Target,
    work: Work,
}

/// What a run checks on one target.
enum Work {
    /// The checks of this profile, in a run of `check`.
    Profile(String),
    /// The checks of these ids, in a run of `retest`.
    Checks(Vec<String>),
}

impl RunTarget {
    /// The profile, or `None` in a run of `retest`.
    fn profile(&self) -> Option<&str> {
        match &self.work {
            Work::Profile(name) => Some(name),
            Work::Checks(_) => None,
        }
    }
}

/// What every record line of a run carries.
struct RunContext<'a> {
    kind: RunKind,
    caller: &'a Caller,
    request: &'a Value,
    corr: &'a str,
}

/// The `outputs` of a `run` line: the phase, the targets in run order and, for a run of `check`,
/// the profile of each. `report` counts a run only for the profile that it holds. The `started`
/// line also holds the identity of each target under `hosts`, so that `report` never takes the run
/// of one machine for the state of another under the same name. In a run of `retest` it holds the
/// ids of the checks of each target under `checks`, so that `status` can tell whether an
/// interrupted run wrote every line of a target.
fn run_outputs(phase: &str, runs: &[RunTarget]) -> Value {
    let targets: Vec<&str> = runs.iter().map(|r| r.target.name.as_str()).collect();
    let mut outputs = json!({ "phase": phase, "targets": targets });
    let mut profiles = Map::new();
    let mut checks = Map::new();
    for run in runs {
        let name = run.target.name.clone();
        match &run.work {
            Work::Profile(profile) => profiles.insert(name, json!(profile)),
            Work::Checks(ids) => checks.insert(name, json!(ids)),
        };
    }
    // A run of `check` with no target has `profiles` too, and it is empty.
    if checks.is_empty() {
        outputs["profiles"] = Value::Object(profiles);
    }
    if phase == "started" {
        let hosts: Map<String, Value> = runs
            .iter()
            .map(|r| (r.target.name.clone(), r.target.identity()))
            .collect();
        outputs["hosts"] = Value::Object(hosts);
        if !checks.is_empty() {
            outputs["checks"] = Value::Object(checks);
        }
    }
    outputs
}

/// The `outputs` of the `run` line that ends a run: those of `run_outputs`, and under
/// `advisories` the SHA-256 of the security data of each release that the run used.
fn end_outputs(phase: &str, runs: &[RunTarget], data: &advisories::Data) -> Value {
    let mut outputs = run_outputs(phase, runs);
    outputs["advisories"] = data.checksums();
    outputs
}

/// The `inputs` of a record line of a request.
fn request_inputs(caller: &Caller, request: &Value) -> Value {
    json!({
        "caller": {
            "uid": caller.uid,
            "user": caller.user,
            "role": caller.role.map(Role::name),
        },
        "request": request,
    })
}

/// The response of a refusal: the reason and the fingerprint of its line, or `record_failed` when the
/// line could not be written.
fn refused(reason: &str, fingerprint: Option<String>) -> Value {
    match fingerprint {
        Some(fingerprint) => json!({ "ok": false, "error": reason, "fingerprint": fingerprint }),
        None => record_failed(),
    }
}

/// The response of a `fix_settle` of the target `name` when a line of it could not be written, with the
/// plans as it left them.
fn settle_not_written(name: &str, plans: Vec<Value>) -> Value {
    let mut response = record_failed();
    response["target"] = json!(name);
    response["plans"] = Value::Array(plans);
    response
}

/// The response when a record line could not be written.
fn record_failed() -> Value {
    json!({ "ok": false, "error": "record_failed" })
}

/// The read key and the SSH runtime of one request, or why there are none.
type Ssh = Result<(Arc<PrivateKey>, Runtime), ReadError>;

/// Runs `f` with one key and one runtime that serve every target of the request. No runtime
/// lives beyond the request, and none starts when the key cannot be read.
fn with_ssh<T>(read_key: &Path, f: impl FnOnce(&Ssh) -> T) -> T {
    let ssh = read::load_key(read_key).and_then(|key| {
        tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .map(|runtime| (key, runtime))
            .map_err(|e| ReadError::Unreachable(format!("starting the SSH runtime: {e}")))
    });
    let result = f(&ssh);
    // A DNS lookup can still run in a blocking task after a timeout, so the runtime ends
    // without waiting for it.
    if let Ok((_, runtime)) = ssh {
        runtime.shutdown_background();
    }
    result
}

/// What the gate of one target gave.
enum Gate {
    /// The host key and the helper checksum match. The line is the one `scope_check` writes.
    /// `previous` is true when the installed helper is the one of the previous release, which
    /// passes a read.
    Passed { entry: Entry, previous: bool },
    /// The target is refused or its read failed: the line to write, and the state and reason
    /// of the response.
    Stopped {
        entry: Entry,
        state: &'static str,
        reason: &'static str,
    },
}

/// What the gate runs for. A read passes a target on the previous helper. `fix_plan` refuses
/// it, because the executor applies a kept plan only with the current helper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GateUse {
    /// `scope_check`, `check`, `retest`, and the reads of `nonce` and `pending` in the recovery at
    /// start and after a failed apply.
    Read,
    /// `fix_plan`, before any plan is kept.
    FixPlan,
}

/// What the gate decides from the installed helper checksum. Each decision keeps the line that the
/// checksum matched, for the gate fields of the record line.
#[derive(Debug, PartialEq, Eq)]
enum HelperDecision {
    /// The target passes. `previous` is true when the helper is the one of the previous release.
    Pass { previous: bool, matched: SumMatch },
    /// The target is refused with this reason.
    Refuse {
        reason: &'static str,
        matched: SumMatch,
    },
}

/// The gate's decision on the installed checksum: a current line passes every use, a previous
/// line passes a read and refuses `fix_plan` with `helper_too_old`, and any other checksum is
/// refused with `helper_checksum_mismatch`.
fn helper_decision(sums: &HelperSums, installed: &str, use_: GateUse) -> HelperDecision {
    let matched = sums.matches(installed);
    match (matched, use_) {
        (SumMatch::Current(_), _) => HelperDecision::Pass {
            previous: false,
            matched,
        },
        (SumMatch::Previous(_), GateUse::Read) => HelperDecision::Pass {
            previous: true,
            matched,
        },
        (SumMatch::Previous(_), GateUse::FixPlan) => HelperDecision::Refuse {
            reason: "helper_too_old",
            matched,
        },
        (SumMatch::Unknown, _) => HelperDecision::Refuse {
            reason: "helper_checksum_mismatch",
            matched,
        },
    }
}

/// The gate fields of a record line from version 2 on, as docs/designs/check_library.md "Record"
/// gives them: `expected`, the lines of both files by architecture
/// (`{"current":{"x86_64":<hex>,"aarch64":<hex>},"previous":{...}}`, with `previous` `{}` while
/// `helper/SHA256SUMS.previous` is empty), `helper_arch`, the architecture of the matched line or
/// `none`, and `helper_version`, `current`, `previous` or `none`.
fn gate_fields(sums: &HelperSums, matched: SumMatch) -> Map<String, Value> {
    let lines = |file: &std::collections::BTreeMap<Arch, [u8; 32]>| -> Map<String, Value> {
        file.iter()
            .map(|(arch, sum)| (arch.name().to_owned(), Value::from(scope::sum_hex(sum))))
            .collect()
    };
    let (arch, version) = match matched {
        SumMatch::Current(arch) => (arch.name(), "current"),
        SumMatch::Previous(arch) => (arch.name(), "previous"),
        SumMatch::Unknown => ("none", "none"),
    };
    let mut fields = Map::new();
    fields.insert(
        "expected".into(),
        json!({ "current": lines(&sums.current), "previous": lines(&sums.previous) }),
    );
    fields.insert("helper_arch".into(), Value::from(arch));
    fields.insert("helper_version".into(), Value::from(version));
    fields
}

/// The gate of one target: it reads `helper_checksum` with the pinned host key and compares it
/// with the checksums of the helper that ships with the tool. `scope_check`, `check`,
/// `retest`, `fix_plan`, `fix_approve` after a failed apply and the recovery all use it, so they
/// never differ. The read ends after
/// `limit`.
fn gate(target: &scope::Target, ssh: &Ssh, use_: GateUse, limit: Duration) -> Gate {
    let result = match ssh {
        Err(e) => Err(e.clone()),
        Ok((key, runtime)) => runtime.block_on(read::inspect(
            target,
            Arc::clone(key),
            "helper_checksum",
            None,
            limit,
        )),
    };
    gate_outcome(target, result, use_, scope::expected_helper_checksums())
}

/// The `approver_keys` object of a target that passed the gate: a second read as
/// `seawall-read`, with the call bound of `inspect`, compared with the approvers files. When
/// the files did not load, no read is made.
fn approver_keys(target: &scope::Target, ssh: &Ssh, tool: &Result<Approvers, String>) -> Value {
    let tool = tool.as_ref().map_err(String::as_str);
    let value = match (&tool, ssh) {
        (Err(_), _) => Err(("", String::new())),
        (Ok(_), Err(e)) => Err((e.reason(), e.detail())),
        (Ok(_), Ok((key, runtime))) => runtime
            .block_on(read::inspect(
                target,
                Arc::clone(key),
                protocol::facts::APPROVER_KEYS,
                None,
                read::CALL_TIMEOUT,
            ))
            .map_err(|e| (e.reason(), e.detail())),
    };
    let value = match &value {
        Ok(value) => Ok(value.as_str()),
        Err((reason, detail)) => Err((*reason, detail.as_str())),
    };
    scope::approver_report(value, tool)
}

/// The gate's result for the outcome of the `helper_checksum` read, against these checksums.
fn gate_outcome(
    target: &scope::Target,
    result: Result<String, ReadError>,
    use_: GateUse,
    sums: &HelperSums,
) -> Gate {
    let stopped = |kind, outputs, state, reason| Gate::Stopped {
        entry: Entry {
            kind,
            target: Some(target.name.clone()),
            outputs,
            state: match kind {
                Kind::Refusal => None,
                _ => Some(State::CheckFailed),
            },
        },
        state,
        reason,
    };
    match result {
        Ok(installed) => match helper_decision(sums, &installed, use_) {
            HelperDecision::Pass { previous, matched } => {
                let mut outputs = gate_fields(sums, matched);
                outputs.insert(
                    "host_key".into(),
                    Value::from(scope::fingerprint(&target.host_key)),
                );
                outputs.insert("helper_checksum".into(), Value::from(installed));
                Gate::Passed {
                    entry: Entry {
                        kind: Kind::Check,
                        target: Some(target.name.clone()),
                        outputs: Value::Object(outputs),
                        state: Some(State::Clean),
                    },
                    previous,
                }
            }
            HelperDecision::Refuse { reason, matched } => {
                let mut outputs = gate_fields(sums, matched);
                outputs.insert("reason".into(), Value::from(reason));
                outputs.insert("installed".into(), Value::from(installed));
                stopped(Kind::Refusal, Value::Object(outputs), "refused", reason)
            }
        },
        Err(ReadError::HostKeyMismatch { pinned, offered }) => stopped(
            Kind::Refusal,
            json!({
                "reason": "host_key_mismatch",
                "pinned": pinned,
                "offered": offered,
            }),
            "refused",
            "host_key_mismatch",
        ),
        Err(e) => {
            let mut outputs = json!({ "reason": e.reason(), "detail": e.detail() });
            // The reason `unreachable` also stands for a server that did answer.
            if matches!(e, ReadError::NoAnswer(_)) {
                outputs["no_answer"] = json!(true);
            }
            stopped(Kind::Check, outputs, "check_failed", e.reason())
        }
    }
}

/// The built-in outside checks of a domain. An outside check can name a check of the library.
fn outside_checks(library: &Library) -> Result<passive::Checks, String> {
    let ids = library.ids().collect();
    let outside = OutsideLibrary::built_in(&ids).map_err(|e| e.to_string())?;
    passive::Checks::new(&outside)
}

/// The state that all connections share.
struct Gateway {
    config: Config,
    /// The built-in check library, loaded once at start.
    library: Library,
    /// The outside checks of a domain, loaded once at start.
    outside: passive::Checks,
    /// The record writer. It lives as long as the gateway, and it writes only to the record that it
    /// opened at start. So every state of the gateway belongs to this one record.
    record: Mutex<Writer>,
    /// The fix plans and the stop flag.
    plans: fix_flow::Table,
    /// Held by `stop` and `resume` from the write of their line through the change of the
    /// flag, so the order of the lines is the order of the changes.
    control: Mutex<()>,
    /// The runs that are going, at most one of each [`RunKind`]. A run enters the table before its
    /// thread starts and leaves it after its last line.
    runs: Mutex<Vec<ActiveRun>>,
    /// The security data in use and its kept copy.
    advisories: advisories::Store,
    /// The drafts and the approved check files. An operation on them holds the lock from its first
    /// look at the state to the change of it, so the order of the lines is the order of the
    /// decisions. It takes the writer lock inside this one, and nothing takes them the other way
    /// round.
    approvals: Mutex<Approvals>,
    /// The declined findings of the record, for the texts of later plans and checks. `append` changes
    /// it with the writer lock held. Nobody takes another lock, writes or reads a target while holding
    /// this one.
    declines: Mutex<Declines>,
    /// The client of the lookup service. Every request and run shares its connection limit.
    lookup: LookupClient,
    /// The proof state of the domains, as the `proof` lines of the record give it. The writer lock is
    /// taken inside this one, and nothing takes them the other way round.
    domains: Mutex<Domains>,
    /// The runs of `discover` and `domain_daily`.
    domain_runs: runs::RunTable,
    /// The refused requests of the callers without a role. The lock is held over the write of
    /// their lines. The writer lock is taken inside this one, and nothing takes them the other way
    /// round. A caller with a role never takes it.
    refusals: Mutex<Refusals>,
    /// Told when the next end of a window of `refusals` changes.
    refusals_changed: Condvar,
    /// The connections closed for lack of a place that `refusals` does not hold yet. The accept loop
    /// adds to it, and must not wait for the lock of `refusals`.
    closed: AtomicU64,
}

impl Gateway {
    /// A gateway with no run, over the state that recovery found in the record. It knows no declined
    /// finding until the start sets `declines`.
    fn new(
        config: Config,
        library: Library,
        outside: passive::Checks,
        writer: Writer,
        plans: fix_flow::Table,
        approvals: Approvals,
        domains: Domains,
    ) -> Gateway {
        Gateway {
            advisories: advisories::Store::new(config.advisories_dir.clone()),
            lookup: LookupClient::new(&config.lookup_socket),
            config,
            library,
            outside,
            record: Mutex::new(writer),
            plans,
            control: Mutex::new(()),
            runs: Mutex::new(Vec::new()),
            approvals: Mutex::new(approvals),
            declines: Mutex::default(),
            domains: Mutex::new(domains),
            domain_runs: runs::RunTable::default(),
            refusals: Mutex::new(Refusals::new(no_role::WINDOW)),
            refusals_changed: Condvar::new(),
            closed: AtomicU64::new(0),
        }
    }
}

/// The lock on a state that the gateway keeps from the record. A panic with the lock held can come
/// between a line and the change of the state, so the state is then read from the record again with
/// `read`. The poison of the lock goes only when that worked. Otherwise the answer is `None`: the
/// operation decides nothing, and the next one tries again.
fn current<T>(
    lock: &Mutex<T>,
    read: impl FnOnce() -> Result<T, String>,
) -> Option<MutexGuard<'_, T>> {
    let mut held = match lock.lock() {
        Ok(held) => return Some(held),
        Err(poisoned) => poisoned.into_inner(),
    };
    match read() {
        Ok(state) => {
            *held = state;
            lock.clear_poison();
            Some(held)
        }
        Err(e) => {
            log::error(format_args!("reading a state from the record again: {e}"));
            None
        }
    }
}

/// A run that is going.
struct ActiveRun {
    kind: RunKind,
    /// The run's id, the `corr` of its lines.
    corr: String,
    /// The target that the run is checking, or `None` before the first.
    current: Option<String>,
    /// Set by a `stop` during the run. The run checks it before each target.
    stop: bool,
    /// The run's `run`, `check` and `refusal` lines written so far, so `status` of a running
    /// run reads no record. `read` lines are left out: only an interrupted run needs them.
    lines: Vec<RunLine>,
}

/// What `status` reads of a run from the record.
struct RunRead {
    /// Every line of the run.
    lines: Vec<RunLine>,
    /// The last fingerprint of the record.
    fingerprint: String,
}

/// A page of the results of one target of a run: whole entries in write order, from the index
/// `from` on. The page ends before the entry that would take it over `limit` bytes, and an entry
/// that is over the limit alone is a page of its own. The lines of a run are only appended, so an
/// index always names the same line.
struct Page {
    from: usize,
    limit: usize,
    entries: Vec<Value>,
    /// The size of the entries and the commas between them.
    bytes: usize,
    /// The number of lines of the target so far, on this page or not.
    lines: usize,
    full: bool,
}

impl Page {
    fn new(from: usize, limit: usize) -> Page {
        Page {
            from,
            limit,
            entries: Vec::new(),
            bytes: 0,
            lines: 0,
            full: false,
        }
    }

    /// Whether the next line can be on the page. When it cannot, it needs no entry.
    fn is_open(&self) -> bool {
        !self.full && self.lines >= self.from
    }

    /// Counts the next line of the target, and adds its entry when there is one and it fits.
    fn add(&mut self, entry: Option<Value>) {
        self.lines += 1;
        let Some(entry) = entry else {
            return;
        };
        let comma = usize::from(!self.entries.is_empty());
        let bytes = self.bytes + comma + entry.to_string().len();
        if bytes > self.limit && !self.entries.is_empty() {
            self.full = true;
        } else {
            self.bytes = bytes;
            self.entries.push(entry);
        }
    }

    /// Whether the target has the line `from`. A page from 0 is always there, also with no line.
    fn is_there(&self) -> bool {
        self.from == 0 || self.from < self.lines
    }

    /// The index of the line after the page, or `None` when there is none now.
    fn next(&self) -> Option<usize> {
        let end = self.from + self.entries.len();
        (end < self.lines).then_some(end)
    }
}

/// Removes a run from the run table when its thread ends, by a return or by a panic, so a
/// failed run never blocks the next one of its operation.
struct RunEnd<'a> {
    gateway: &'a Gateway,
    corr: &'a str,
}

impl Drop for RunEnd<'_> {
    fn drop(&mut self) {
        self.gateway.end_run(self.corr);
    }
}

/// The `outputs` of the `read` line of one read of a batch, which is also the form of the reads that
/// a health check compares: `fact`, `argument`, `status`
/// (`complete`, or the reason of a read that gave no value, with its `detail`), and the value as
/// [`check_flow::add_value`] writes it.
fn read_outputs(key: &ReadKey, result: Result<&str, &ReadError>) -> Value {
    let argument = (!key.words.is_empty()).then(|| key.words.join(" "));
    let mut outputs = json!({ "fact": key.fact.name(), "argument": argument });
    match result {
        Ok(value) => {
            outputs["status"] = json!("complete");
            check_flow::add_value(&mut outputs, value);
        }
        Err(e) => {
            outputs["status"] = json!(e.reason());
            outputs["value"] = Value::Null;
            outputs["detail"] = json!(e.detail());
        }
    }
    outputs
}

/// The entry of a `status` answer's `lines` for one `check` or `refusal` line of a run, in the
/// form of the entries of a `check` answer: a gate line and the target line have `check`
/// null, a gate refusal has state `refused`, and only a check line has `items` and `results`. The
/// marks of a declined finding that is gone (`declines.rs`) are there when the line has them.
fn run_entry(line: &Value, fingerprint: &str) -> Value {
    let outputs = &line["outputs"];
    let list = |key: &str| outputs.get(key).cloned().unwrap_or_else(|| json!([]));
    let state = if line["kind"] == "refusal" {
        json!("refused")
    } else {
        line["state"].clone()
    };
    let mut entry = json!({
        "target": line["target"],
        "check": outputs.get("check").cloned().unwrap_or(Value::Null),
        "state": state,
        "reason": outputs.get("reason").cloned().unwrap_or(Value::Null),
        "items": list("items"),
        "results": list("results"),
        "fingerprint": fingerprint,
    });
    for key in ["not_changed_by_seawall", "not_changed_by_seawall_more"] {
        if let Some(value) = outputs.get(key) {
            entry[key] = value.clone();
        }
    }
    entry
}

impl Gateway {
    /// Runs one request, writes its record lines and returns the response.
    fn answer(self: &Arc<Self>, caller: &Caller, decision: Decision) -> Value {
        let Decision {
            verdict,
            action,
            request,
            unread,
        } = decision;
        match verdict {
            Verdict::Refuse(reason) => {
                let mut inputs = request_inputs(caller, &request);
                if let Some(unread) = unread {
                    inputs["unread"] = unread;
                }
                let entry = Entry {
                    kind: Kind::Refusal,
                    target: None,
                    outputs: json!({ "reason": reason }),
                    state: None,
                };
                if caller.role.is_none() {
                    return self.refuse_no_role(caller, reason, inputs, entry);
                }
                let line = self.write_inputs(action.as_deref(), inputs, None, entry);
                refused(reason, line.map(|(fingerprint, _)| fingerprint))
            }
            Verdict::ScopeCheck(name) => self.scope_check(caller, &request, name),
            Verdict::Check { target, profile } => self.check(caller, &request, target, profile),
            Verdict::Status {
                corr,
                results,
                target,
                from,
            } => {
                let mut page = results.then(|| Page::new(from, PAGE_BYTES as usize));
                self.status(&corr, target.as_deref(), page.as_mut())
            }
            Verdict::Report(name) => self.report(caller, &request, name),
            Verdict::FixPlan {
                target,
                check,
                argument,
            } => {
                let fix = Fix::new(self, caller, "fix_plan", &request);
                fix.plan(&target, &check, argument.as_deref())
            }
            Verdict::PlanShow(id) => self.plan_show(&id),
            Verdict::FixApprove { plan_id, signature } => {
                Fix::new(self, caller, "fix_approve", &request)
                    .approve(&plan_id, signature.as_deref())
            }
            Verdict::FixDecline {
                plan_id,
                commands_sha256,
            } => {
                Fix::new(self, caller, "fix_decline", &request).decline(&plan_id, &commands_sha256)
            }
            Verdict::FixReverse(id) => Fix::new(self, caller, "fix_reverse", &request).reverse(&id),
            Verdict::FixSettle(target) => {
                Fix::new(self, caller, "fix_settle", &request).settle(&target, Instant::now())
            }
            Verdict::Stop => self.control(caller, &request, "stop", true),
            Verdict::Resume => self.control(caller, &request, "resume", false),
            Verdict::Retest => self.retest(caller, &request),
            Verdict::AdvisoriesImport => self.advisories_import(caller, &request),
            Verdict::AdvisoriesStatus => {
                match self.check_settings(caller, Some("advisories_status"), &request) {
                    Ok(settings) => self.advisories.status(&settings.advisories, unix_secs()),
                    Err(response) => response,
                }
            }
            Verdict::DraftAdd { text, source } => self.draft_add(caller, &request, &text, source),
            Verdict::CheckApprove(digest) => self.check_approve(caller, &request, &digest),
            Verdict::CheckWithdraw(id) => self.check_withdraw(caller, &request, &id),
            Verdict::DomainAdd(domain) => self.domain_add(caller, &request, &domain),
            Verdict::DomainProve(domain) => self.domain_prove(caller, &request, &domain),
            Verdict::Discover(domain) => self.discover(caller, &request, &domain),
            Verdict::DomainDaily => self.domain_daily(caller, &request),
        }
    }

    /// Refuses a request of a caller without a role. It writes the line only when the limits of
    /// [`Refusals`] allow one. Otherwise it counts the request, and the answer has no fingerprint.
    fn refuse_no_role(&self, caller: &Caller, reason: &str, inputs: Value, entry: Entry) -> Value {
        let mut refusals = self.lock_refusals();
        let next_end = refusals.next_end();
        let answer = refusals.refuse(caller, Instant::now());
        if refusals.next_end() != next_end {
            self.refusals_changed.notify_one();
        }
        match answer {
            Answer::Counted => json!({ "ok": false, "error": reason }),
            Answer::Write => {
                let line = self.write_inputs(None, inputs, None, entry);
                if line.is_none() {
                    refusals.not_written(caller.uid);
                }
                refused(reason, line.map(|(fingerprint, _)| fingerprint))
            }
        }
    }

    /// The lock of the refused requests of the callers without a role. No step of [`Refusals`]
    /// leaves it half changed, so a poisoned lock is taken all the same.
    fn lock_refusals(&self) -> MutexGuard<'_, Refusals> {
        self.refusals.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Writes the line of one count, and says whether it is in the record. A panic is a failed write
    /// too: it must end neither the thread of the counts nor the one that stops the gateway.
    fn write_count(&self, count: &Count) -> bool {
        let inputs = match &count.caller {
            Some(caller) => request_inputs(caller, &Value::Null),
            None => json!({
                "caller": { "uid": null, "user": null, "role": null },
                "request": null,
            }),
        };
        let entry = Entry {
            kind: Kind::Refusal,
            target: None,
            outputs: json!({ "reason": "no_role", "counted": count.counted }),
            state: None,
        };
        let write = || self.write_inputs(None, inputs, None, entry).is_some();
        // The writer takes back what a panic left of the line before it writes the next one.
        panic::catch_unwind(AssertUnwindSafe(write)).unwrap_or(false)
    }

    /// Counts a connection that the gateway closes for lack of a place, of a user without a role or
    /// whose role was not read. It never waits.
    fn count_closed(&self) {
        self.closed.fetch_add(1, Ordering::Relaxed);
    }

    /// Moves the number of closed connections into the shared count.
    fn take_closed(&self, refusals: &mut Refusals, now: Instant) {
        refusals.share(self.closed.swap(0, Ordering::Relaxed), now);
    }

    /// Writes the counts of the windows that ended by `now`. A count whose line cannot be written
    /// stays for one more window.
    fn write_ended_counts(&self, refusals: &mut Refusals, now: Instant) {
        self.take_closed(refusals, now);
        for count in refusals.due(now) {
            if self.write_count(&count) {
                refusals.written(count.uid(), now);
            } else {
                refusals.failed(count.uid(), now);
            }
        }
    }

    /// Writes each count when its window ends. It wakes at least once in each window length, because
    /// a closed connection does not wake it. It never returns.
    fn write_counts(&self) -> ! {
        let mut refusals = self.lock_refusals();
        loop {
            self.write_ended_counts(&mut refusals, Instant::now());
            let left = refusals.wait(Instant::now());
            let waited = self.refusals_changed.wait_timeout(refusals, left);
            refusals = waited.unwrap_or_else(PoisonError::into_inner).0;
        }
    }

    /// Every open count, with the closed connections up to now.
    fn open_counts(&self, refusals: &mut Refusals) -> Vec<Count> {
        self.take_closed(refusals, Instant::now());
        refusals.all()
    }

    /// Writes every open count and ends the process with code 0. It holds the lock of the counts to
    /// the end, so no request is counted after the last line. A count that cannot be written goes
    /// to standard error, which has the time `wait` to take it.
    fn stop(&self, wait: Duration) -> ! {
        let mut refusals = self.lock_refusals();
        for count in self.open_counts(&mut refusals) {
            if !self.write_count(&count) {
                log::error(format_args!("not in the record: {count}"));
            }
        }
        log::wait(wait);
        process::exit(0);
    }

    /// Runs `draft_add`: it stores the text under its digest, valid or not, and writes one `draft`
    /// line that says which. The line comes after the file is on disk, so a line never names a
    /// file that was not written.
    ///
    /// The bytes of a file that is approved now are not refused as `id_taken`: they can replace a
    /// lost or damaged file, and the approval stays as it is.
    fn draft_add(
        &self,
        caller: &Caller,
        request: &Value,
        text: &str,
        source: Option<Value>,
    ) -> Value {
        let action = "draft_add";
        if text.len() > drafts::MAX_TEXT {
            return self.refuse_file(caller, action, request, "input_too_large", None);
        }
        if !drafts::is_text(text) {
            return self.refuse_file(caller, action, request, "input_not_text", None);
        }
        let DraftFile { id, check } = drafts::read_draft(text);
        let Some(mut approvals) = self.current_approvals() else {
            return record_failed();
        };
        let approved = approvals.is_approved(&content::digest(text.as_bytes()));
        if let Some(id) = &id
            && !approved
            && approvals.is_taken(id, &self.library)
        {
            return self.refuse_file(caller, action, request, "id_taken", Some(id));
        }
        let Stored { digest, written } = match content::write(&self.config.content, text.as_bytes())
        {
            Ok(stored) => stored,
            Err(e) => {
                log::error(format_args!("storing a draft: {e}"));
                return self.refuse_file(caller, action, request, "content_failed", id.as_deref());
            }
        };
        let origin = if source.is_some() { "osv" } else { "person" };
        let (valid, invalid) = (check.is_ok(), check.as_ref().err());
        let packages: Vec<Value> = check
            .iter()
            .flat_map(checks::draft::triples)
            .map(|triple| {
                json!({
                    "package": triple.package,
                    "distribution": triple.distribution,
                    "fixed_version": triple.fixed_version,
                })
            })
            .collect();
        let inputs = json!({ "id": id, "origin": origin, "source": source });
        let outputs = json!({
            "digest": digest,
            "valid": valid,
            "reason": invalid.map(|invalid| &invalid.recorded),
            "packages": packages,
            // Only a draft of a model has marks.
            "marks": null,
        });
        let line = self.write_file_line(caller, action, request, Kind::Draft, inputs, outputs);
        let Some(fingerprint) = line else {
            return record_failed();
        };
        let origin = origin.to_owned();
        let draft = approvals.drafted(digest.clone(), Draft { id, origin, valid });
        json!({
            "ok": true,
            "digest": digest,
            "id": draft.id,
            "valid": valid,
            "reason": invalid.map(|invalid| &invalid.message),
            // The one that counts, which an earlier draft of the same bytes can have set.
            "origin": draft.origin,
            "approved": approved,
            "repaired": approved && written,
            "fingerprint": fingerprint,
        })
    }

    /// Runs `check_approve`: one `approval` line, which approves the exact bytes that the digest
    /// names. It needs the approver role and no signature, because an approved file can only report
    /// and never changes a target.
    fn check_approve(&self, caller: &Caller, request: &Value, digest: &str) -> Value {
        let action = "check_approve";
        let Some(mut approvals) = self.current_approvals() else {
            return record_failed();
        };
        let content = |digest: &str| content::read(&self.config.content, digest);
        let approval = match approvals.approve(digest, &self.library, content) {
            Ok(approval) => approval,
            Err(Refused { reason, id }) => {
                return self.refuse_file(caller, action, request, reason, id.as_deref());
            }
        };
        let id = approval.id;
        let inputs = json!({ "digest": digest });
        let outputs = json!({
            "id": id,
            "class": drafts::APPROVED_CLASS,
            "origin": approval.origin,
        });
        let line = self.write_file_line(caller, action, request, Kind::Approval, inputs, outputs);
        let Some(fingerprint) = line else {
            return record_failed();
        };
        let response =
            json!({ "ok": true, "id": id, "digest": digest, "fingerprint": fingerprint });
        approvals.approved(id, Some(digest.to_owned()));
        response
    }

    /// Runs `check_withdraw`: one `withdrawal` line. The id stays taken, so it never names other
    /// bytes.
    fn check_withdraw(&self, caller: &Caller, request: &Value, id: &str) -> Value {
        let action = "check_withdraw";
        let Some(mut approvals) = self.current_approvals() else {
            return record_failed();
        };
        let digest = match approvals.withdraw(id) {
            Ok(digest) => digest,
            Err(Refused { reason, id }) => {
                return self.refuse_file(caller, action, request, reason, id.as_deref());
            }
        };
        let inputs = json!({ "id": id });
        let outputs = json!({ "digest": digest });
        let line = self.write_file_line(caller, action, request, Kind::Withdrawal, inputs, outputs);
        let Some(fingerprint) = line else {
            return record_failed();
        };
        approvals.withdrawn(id);
        json!({ "ok": true, "id": id, "digest": digest, "fingerprint": fingerprint })
    }

    /// Writes the line of a check file, with these `fields` beside the caller and the request in its
    /// `inputs`. It returns the fingerprint of the line, or `None` when the write failed.
    fn write_file_line(
        &self,
        caller: &Caller,
        action: &str,
        request: &Value,
        kind: Kind,
        fields: Value,
        outputs: Value,
    ) -> Option<String> {
        let mut inputs = request_inputs(caller, request);
        if let (Value::Object(inputs), Value::Object(fields)) = (&mut inputs, fields) {
            inputs.extend(fields);
        }
        let entry = Entry {
            kind,
            target: None,
            outputs,
            state: None,
        };
        self.write_inputs(Some(action), inputs, None, entry)
            .map(|(fingerprint, _)| fingerprint)
    }

    /// Refuses an operation on a check file. The line names the id of the file when it is known.
    fn refuse_file(
        &self,
        caller: &Caller,
        action: &str,
        request: &Value,
        reason: &str,
        id: Option<&str>,
    ) -> Value {
        let mut outputs = json!({ "reason": reason });
        if let Some(id) = id {
            outputs["id"] = Value::from(id);
        }
        self.refuse(caller, Some(action), request, None, reason, outputs)
    }

    /// The lock on the state of the check files, as [`current`] gives it.
    fn current_approvals(&self) -> Option<MutexGuard<'_, Approvals>> {
        current(&self.approvals, || {
            let mut approvals = Approvals::default();
            self.read_record(|line| approvals.line(&line))
                .map_err(|e| e.to_string())?;
            Ok(approvals)
        })
    }

    /// Runs `stop` or `resume`: one `control` line, then the flag. A `stop` also stops each run
    /// that is going: a run of `check` or `retest` between two targets, and a run of `discover` or
    /// `domain_daily` at once, with the one that waits. A failed write is `record_failed` and leaves
    /// the flag as it was.
    fn control(&self, caller: &Caller, request: &Value, action: &str, stop: bool) -> Value {
        let _control = self.control.lock().unwrap_or_else(PoisonError::into_inner);
        let was = self.plans.stopped();
        let entry = Entry {
            kind: Kind::Control,
            target: None,
            outputs: json!({ "stopped": stop, "was_stopped": was }),
            state: None,
        };
        let Some(fingerprint) = self.write(caller, Some(action), request, entry) else {
            return record_failed();
        };
        if stop {
            self.plans.stop();
            for run in self.lock_runs().iter_mut() {
                run.stop = true;
            }
            self.domain_runs.stop();
        } else {
            self.plans.resume();
        }
        json!({ "ok": true, "stopped": stop, "fingerprint": fingerprint })
    }

    /// Runs `plan_show`: the block of a plan, its state now, and the values that the command line
    /// needs beside the block for the fix card. It writes no record line, because it changes nothing
    /// and reads no target. A plan that the table does not hold, or a plan that recovery restored
    /// without a block, is `unknown_plan`.
    fn plan_show(&self, id: &str) -> Value {
        let Some(plan) = self.plans.get(id) else {
            return json!({ "ok": false, "error": "unknown_plan" });
        };
        let Some(block) = plan.block_text() else {
            return json!({ "ok": false, "error": "unknown_plan" });
        };
        let health: Vec<String> = plan
            .health
            .iter()
            .map(|check| match fix_flow::health_name(check) {
                (name, Some(argument)) => format!("{name} {argument}"),
                (name, None) => name.to_string(),
            })
            .collect();
        let words: Vec<&str> = plan.params.iter().map(String::as_str).collect();
        json!({
            "ok": true,
            "plan_id": plan.id,
            "target": plan.target,
            "block": block,
            "block_sha256": plan.block_sha256(),
            "card": {
                "check": plan.check,
                "step": plan.step.name(),
                "words": plan.params,
                "health": health,
                "worst_effect": plan.step.worst_effect(&words),
            },
            "not_after": rfc3339(plan.expires),
            "found_at": plan.found.map(rfc3339),
            "state": plan.state.name(),
            "declined_before": self.declined_before(&plan),
        })
    }

    /// The memory of the declined findings. No step of [`Declines`] leaves it half changed, so a
    /// poisoned lock is taken all the same.
    fn lock_declines(&self) -> MutexGuard<'_, Declines> {
        self.declines.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The last decline of the finding of the plan, as [`Declines::before`] gives it.
    fn declined_before(&self, plan: &fix_flow::Plan) -> Value {
        PlanBlock::parse(&plan.block)
            .map_or(Value::Null, |block| self.lock_declines().before(&block))
    }

    /// Writes one record line of a request. It returns the fingerprint of the line, or `None`
    /// when the write failed.
    fn write(
        &self,
        caller: &Caller,
        action: Option<&str>,
        request: &Value,
        entry: Entry,
    ) -> Option<String> {
        self.write_corr(caller, action, request, None, entry)
    }

    /// Writes one record line of a request with this `corr`. It returns the fingerprint of the
    /// line, or `None` when the write failed.
    fn write_corr(
        &self,
        caller: &Caller,
        action: Option<&str>,
        request: &Value,
        corr: Option<&str>,
        entry: Entry,
    ) -> Option<String> {
        self.write_seq(caller, action, request, corr, entry)
            .map(|(fingerprint, _)| fingerprint)
    }

    /// Writes one record line of a request with this `corr`. It returns the fingerprint and the
    /// `seq` of the line, or `None` when the write failed.
    fn write_seq(
        &self,
        caller: &Caller,
        action: Option<&str>,
        request: &Value,
        corr: Option<&str>,
        entry: Entry,
    ) -> Option<(String, u64)> {
        self.write_inputs(action, request_inputs(caller, request), corr, entry)
    }

    /// Writes one record line with these `inputs` and this `corr`. It returns the fingerprint and
    /// the `seq` of the line, or `None` when the write failed.
    fn write_inputs(
        &self,
        action: Option<&str>,
        inputs: Value,
        corr: Option<&str>,
        entry: Entry,
    ) -> Option<(String, u64)> {
        self.write_event(action, corr, inputs, entry, |_| Ok(()))
    }

    /// Writes one record line with these `inputs`. `prepare` can still change the event, or refuse
    /// it, once its time is known. It returns the fingerprint and the `seq` of the line, or `None`
    /// when the write failed.
    fn write_event(
        &self,
        action: Option<&str>,
        corr: Option<&str>,
        inputs: Value,
        entry: Entry,
        prepare: impl FnOnce(&mut Event) -> Result<(), String>,
    ) -> Option<(String, u64)> {
        let mut event = Event {
            version: VERSION,
            installation: self.config.installation.clone(),
            time: String::new(),
            corr: corr.map(str::to_owned),
            kind: entry.kind,
            component: Some("gateway".into()),
            target: entry.target,
            action: action.map(str::to_owned),
            inputs,
            outputs: entry.outputs,
            state: entry.state,
        };
        match self.append(&mut event, prepare) {
            Ok(fingerprint) => Some(fingerprint),
            Err(e) => {
                log::error(format_args!("writing the record: {e}"));
                None
            }
        }
    }

    /// Refuses the whole request: it writes one `refusal` line and answers with the reason.
    fn refuse(
        &self,
        caller: &Caller,
        action: Option<&str>,
        request: &Value,
        target: Option<String>,
        reason: &str,
        outputs: Value,
    ) -> Value {
        let entry = Entry {
            kind: Kind::Refusal,
            target,
            outputs,
            state: None,
        };
        refused(reason, self.write(caller, action, request, entry))
    }

    /// The targets of a request: the named target, or every target of the scope file in file
    /// order. The scope file is read again for each request. A scope file that does not load
    /// and a name that it does not hold each give the refusal response.
    fn targets(
        &self,
        caller: &Caller,
        action: Option<&str>,
        request: &Value,
        name: Option<String>,
    ) -> Result<Vec<scope::Target>, Value> {
        let scope = match scope::load(&self.config.scope) {
            Ok(scope) => scope,
            Err(detail) => {
                let reason = "scope_file_invalid";
                let outputs = json!({ "reason": reason, "detail": detail });
                return Err(self.refuse(caller, action, request, None, reason, outputs));
            }
        };
        match name {
            Some(name) => match scope.get(&name) {
                Some(target) => Ok(vec![target.clone()]),
                None => {
                    let reason = "not_in_scope";
                    let outputs = json!({ "reason": reason });
                    Err(self.refuse(caller, action, request, Some(name), reason, outputs))
                }
            },
            None => Ok(scope.targets),
        }
    }

    /// Writes the one line of a scope file with no target, and answers with an empty list under
    /// `list`.
    fn no_target(
        &self,
        caller: &Caller,
        action: Option<&str>,
        request: &Value,
        list: &str,
    ) -> Value {
        let entry = Entry {
            kind: Kind::Check,
            target: None,
            outputs: json!({ "targets": 0 }),
            state: Some(State::Clean),
        };
        match self.write(caller, action, request, entry) {
            Some(fingerprint) => json!({ "ok": true, list: [], "fingerprint": fingerprint }),
            None => record_failed(),
        }
    }

    /// Runs `scope_check` for the named target, or for every target of the scope file in file
    /// order. It loads the approvers files once, after the scope file and before any connection.
    /// A load error does not refuse the request: each target that passes the gate reports it.
    fn scope_check(&self, caller: &Caller, request: &Value, name: Option<String>) -> Value {
        let action = Some("scope_check");
        let targets = match self.targets(caller, action, request, name) {
            Ok(targets) => targets,
            Err(response) => return response,
        };
        if targets.is_empty() {
            return self.no_target(caller, action, request, "targets");
        }
        let tool = Approvers::load(&self.config.approvers, &self.config.approvers_revoked);
        with_ssh(&self.config.read_key, |ssh| {
            self.check_targets(caller, request, &targets, ssh, &tool)
        })
    }

    /// Checks the host key and the helper of each target, one after the other, reads
    /// `approver_keys` on each target that passed, and writes one record line for each. A failed
    /// record write ends the request.
    fn check_targets(
        &self,
        caller: &Caller,
        request: &Value,
        targets: &[scope::Target],
        ssh: &Ssh,
        tool: &Result<Approvers, String>,
    ) -> Value {
        let mut results = Vec::with_capacity(targets.len());
        let mut last = None;
        for target in targets {
            // A profile that the library does not have refuses this target before it connects.
            let gated = if self.library.profile(&target.profile).is_none() {
                let reason = "profile_unknown";
                Gate::Stopped {
                    entry: Entry {
                        kind: Kind::Refusal,
                        target: Some(target.name.clone()),
                        outputs: json!({ "reason": reason, "profile": target.profile }),
                        state: None,
                    },
                    state: "refused",
                    reason,
                }
            } else {
                gate(target, ssh, GateUse::Read, read::CALL_TIMEOUT)
            };
            let (entry, state, reason, keys) = match gated {
                Gate::Passed {
                    mut entry,
                    previous,
                } => {
                    let keys = approver_keys(target, ssh, tool);
                    if let Value::Object(outputs) = &mut entry.outputs {
                        outputs.insert("approver_keys".into(), keys.clone());
                    }
                    let reason = previous.then_some("previous_helper");
                    (entry, "clean", reason, keys)
                }
                Gate::Stopped {
                    entry,
                    state,
                    reason,
                } => (entry, state, Some(reason), Value::Null),
            };
            let Some(fingerprint) = self.write(caller, Some("scope_check"), request, entry) else {
                return record_failed();
            };
            results.push(json!({
                "target": target.name,
                "state": state,
                "reason": reason,
                "approver_keys": keys,
                "fingerprint": fingerprint,
            }));
            last = Some(fingerprint);
        }
        json!({ "ok": true, "targets": results, "fingerprint": last })
    }

    /// Starts a run of `check` for the named target, or for every target of the scope file in
    /// file order, and answers at once with its `corr`. The refusals come in this order, each
    /// before any line of the run: `scope_file_invalid`, `not_in_scope`, `config_invalid`,
    /// `profile_unknown`, and those of `start_run`. A scope file with no target writes `started`
    /// and `complete` at once.
    fn check(
        self: &Arc<Self>,
        caller: &Caller,
        request: &Value,
        name: Option<String>,
        profile: Option<String>,
    ) -> Value {
        let action = Some("check");
        let targets = match self.targets(caller, action, request, name) {
            Ok(targets) => targets,
            Err(response) => return response,
        };
        let settings = match self.check_settings(caller, action, request) {
            Ok(settings) => settings,
            Err(response) => return response,
        };
        let mut runs = Vec::with_capacity(targets.len());
        for target in targets {
            let name = profile.clone().unwrap_or_else(|| target.profile.clone());
            if self.library.profile(&name).is_none() {
                let reason = "profile_unknown";
                let outputs = json!({ "reason": reason, "profile": name });
                // A profile of the scope file names its target; the request's names none.
                let named = profile.is_none().then(|| target.name.clone());
                return self.refuse(caller, action, request, named, reason, outputs);
            }
            let work = Work::Profile(name);
            runs.push(RunTarget { target, work });
        }
        self.start_run(RunKind::Check, caller, request, runs, Map::new(), settings)
    }

    /// What the runs and the imports read of the configuration file, or the refusal response
    /// `config_invalid`.
    fn check_settings(
        &self,
        caller: &Caller,
        action: Option<&str>,
        request: &Value,
    ) -> Result<CheckSettings, Value> {
        gateway::config::load_check_settings(&self.config.config_file).map_err(|detail| {
            let reason = "config_invalid";
            let outputs = json!({ "reason": reason, "detail": detail });
            self.refuse(caller, action, request, None, reason, outputs)
        })
    }

    /// Runs `advisories_import`: it imports the current security data and answers with what
    /// changed for each release of the configuration, and with the last fingerprint when it wrote a
    /// line. Its lines have a new `corr`. It changes no target, so it needs no approver and runs
    /// while the gateway is stopped.
    fn advisories_import(&self, caller: &Caller, request: &Value) -> Value {
        let action = Some("advisories_import");
        let settings = match self.check_settings(caller, action, request) {
            Ok(settings) => settings,
            Err(response) => return response,
        };
        let corr = match check_flow::new_run_id() {
            Ok(corr) => corr,
            Err(e) => {
                let reason = "run_id_failed";
                let outputs =
                    json!({ "reason": reason, "detail": format!("reading /dev/urandom: {e}") });
                return self.refuse(caller, action, request, None, reason, outputs);
            }
        };
        let inputs = request_inputs(caller, request);
        let mut last = None;
        let write = &mut |line| {
            last = Some(self.write_import(&inputs, &corr, line)?);
            Ok(())
        };
        match self.advisories.import(&settings.advisories, write) {
            Ok((mut answer, _)) => {
                if let Some(fingerprint) = last {
                    answer["fingerprint"] = json!(fingerprint);
                }
                answer
            }
            Err(NotWritten) => record_failed(),
        }
    }

    /// Imports the security data for a run and gives the set that the run uses to its end, or
    /// `None` when a record line could not be written. The lines have the `corr` of the run and
    /// action `import`, so `status` and `report` do not count them as lines of a target. That is
    /// why they do not go through `write_run`.
    fn import_for_run(
        &self,
        run: &RunContext,
        settings: &CheckSettings,
    ) -> Option<Arc<advisories::Data>> {
        let inputs = request_inputs(run.caller, run.request);
        let write = &mut |line| self.write_import(&inputs, run.corr, line).map(drop);
        let imported = self.advisories.import(&settings.advisories, write);
        imported.ok().map(|(_, data)| data)
    }

    /// Takes the kept copy of the security data into use and imports the current data, before the
    /// socket binds. An invalid configuration file leaves the kept copy in use. The error is the
    /// reason why the gateway cannot start.
    fn import_at_start(&self, recorded: advisories::Recorded) -> Result<(), String> {
        let settings = gateway::config::load_check_settings(&self.config.config_file)
            .inspect_err(|e| {
                log::error(format_args!("no import of security data at start: {e}"));
            })
            .ok();
        let corr = check_flow::new_run_id().map_err(|e| format!("reading /dev/urandom: {e}"))?;
        // No caller asked for these lines.
        let inputs = json!({ "op": "import" });
        let config = settings.as_ref().map(|settings| &settings.advisories);
        let write = &mut |line| self.write_import(&inputs, &corr, line).map(drop);
        self.advisories
            .start(recorded, config, write)
            .map_err(|NotWritten| "cannot write the import to the record".to_string())
    }

    /// Writes one record line of an import with these `inputs` and this `corr`, and gives its
    /// fingerprint.
    fn write_import(
        &self,
        inputs: &Value,
        corr: &str,
        line: advisories::Line,
    ) -> Result<String, NotWritten> {
        let mut inputs = inputs.clone();
        if let Some(generation) = line.generation {
            inputs["generation"] = json!(generation);
        }
        let entry = Entry {
            kind: line.kind,
            target: line.release,
            outputs: line.outputs,
            state: None,
        };
        self.write_inputs(Some("import"), inputs, Some(corr), entry)
            .map(|(fingerprint, _)| fingerprint)
            .ok_or(NotWritten)
    }

    /// Starts a run over these targets and answers at once with its `corr`. The refusals are
    /// `run_in_progress`, when a run of the same operation is going, and `run_id_failed`. The run
    /// writes its `started` line, then checks the targets one after the other in a thread of its
    /// own (`run_targets`). A run with no target writes `started` and `complete` at once. The
    /// fields of `extra` go into the `started` line and into the answer.
    fn start_run(
        self: &Arc<Self>,
        kind: RunKind,
        caller: &Caller,
        request: &Value,
        runs: Vec<RunTarget>,
        extra: Map<String, Value>,
        settings: CheckSettings,
    ) -> Value {
        let action = Some(kind.action());
        // The lock is held from the test to the entry of the new run, so two requests cannot
        // both start one.
        let mut active = self.lock_runs();
        if let Some(run) = active.iter().find(|run| run.kind == kind) {
            let corr = run.corr.clone();
            let reason = "run_in_progress";
            let entry = Entry {
                kind: Kind::Refusal,
                target: None,
                outputs: json!({ "reason": reason, "corr": corr }),
                state: None,
            };
            return match self.write_corr(caller, action, request, Some(&corr), entry) {
                Some(fingerprint) => json!({
                    "ok": false,
                    "error": reason,
                    "corr": corr,
                    "fingerprint": fingerprint,
                }),
                None => record_failed(),
            };
        }
        let corr = match check_flow::new_run_id() {
            Ok(corr) => corr,
            Err(e) => {
                let reason = "run_id_failed";
                let outputs =
                    json!({ "reason": reason, "detail": format!("reading /dev/urandom: {e}") });
                return self.refuse(caller, action, request, None, reason, outputs);
            }
        };
        let run_line = |outputs: Value| Entry {
            kind: Kind::Run,
            target: None,
            outputs,
            state: None,
        };
        let mut outputs = run_outputs("started", &runs);
        for (key, value) in &extra {
            outputs[key] = value.clone();
        }
        let started = run_line(outputs);
        // The write below gives the fingerprint.
        let mut line = run_line_of(&started, String::new());
        let Some(mut fingerprint) = self.write_corr(caller, action, request, Some(&corr), started)
        else {
            return record_failed();
        };
        if let Some(line) = &mut line {
            line.fingerprint.clone_from(&fingerprint);
        }
        let answered: Vec<Value> = runs
            .iter()
            .map(|run| json!({ "target": run.target.name, "profile": run.profile() }))
            .collect();
        if runs.is_empty() {
            // The run has no target, so it imports nothing and uses no data.
            let complete = run_line(end_outputs("complete", &runs, &Default::default()));
            let Some(last) = self.write_corr(caller, action, request, Some(&corr), complete) else {
                return record_failed();
            };
            fingerprint = last;
        } else {
            active.push(ActiveRun {
                kind,
                corr: corr.clone(),
                current: None,
                stop: false,
                lines: line.into_iter().collect(),
            });
            drop(active);
            let gateway = Arc::clone(self);
            let (caller, request, id) = (caller.clone(), request.clone(), corr.clone());
            let spawned = thread::Builder::new().spawn(move || {
                let _end = RunEnd {
                    gateway: &gateway,
                    corr: &id,
                };
                let run = RunContext {
                    kind,
                    caller: &caller,
                    request: &request,
                    corr: &id,
                };
                gateway.run_targets(&run, &runs, &settings);
            });
            if let Err(e) = spawned {
                // The run has no end line, so `status` answers `interrupted`.
                log::error(format_args!("starting the thread of run {corr}: {e}"));
                self.end_run(&corr);
            }
        }
        let mut answer =
            json!({ "ok": true, "corr": corr, "targets": answered, "fingerprint": fingerprint });
        for (key, value) in extra {
            answer[key] = value;
        }
        answer
    }

    /// Imports the security data, then checks the targets of a run one after the other, then writes
    /// its `run` line `complete`, or `stopped` when a `stop` came during the run: the run looks for it before each target,
    /// so the target in progress ends first. A failed record write ends the run with no further
    /// line. The thread's `RunEnd` then removes the run from the run table.
    fn run_targets(&self, run: &RunContext, runs: &[RunTarget], settings: &CheckSettings) {
        // This set stays the one of the run, whatever another import does meanwhile.
        let Some(data) = self.import_for_run(run, settings) else {
            return;
        };
        let deadline = Duration::from_secs(settings.check_deadline);
        let ended = with_ssh(&self.config.read_key, |ssh| {
            for target in runs {
                {
                    let mut active = self.lock_runs();
                    let entry = active.iter_mut().find(|r| r.corr == run.corr)?;
                    if entry.stop {
                        return Some("stopped");
                    }
                    entry.current = Some(target.target.name.clone());
                }
                if !self.check_target(run, target, ssh, Instant::now() + deadline) {
                    return None;
                }
            }
            Some("complete")
        });
        if let Some(phase) = ended {
            let entry = Entry {
                kind: Kind::Run,
                target: None,
                outputs: end_outputs(phase, runs, &data),
                state: None,
            };
            self.write_run(run, entry);
        }
    }

    /// Writes one record line of a run, and keeps its [`RunLine`] in the run table for
    /// `status`, except for a `read` line. It returns the fingerprint and the `seq` of the line,
    /// or `None` when the write failed.
    fn write_run(&self, run: &RunContext, entry: Entry) -> Option<(String, u64)> {
        self.write_run_event(run, entry, |_| Ok(()))
    }

    /// Writes one record line of a run as `write_run` does, with `prepare` as in `write_event`. The
    /// [`RunLine`] in the run table does not have what `prepare` adds: `status` takes only counts and
    /// states from it, and reads the lines of a page from the record.
    fn write_run_event(
        &self,
        run: &RunContext,
        entry: Entry,
        prepare: impl FnOnce(&mut Event) -> Result<(), String>,
    ) -> Option<(String, u64)> {
        let line = match entry.kind {
            Kind::Read => None,
            // The write below gives the fingerprint.
            _ => run_line_of(&entry, String::new()),
        };
        let action = Some(run.kind.action());
        let inputs = request_inputs(run.caller, run.request);
        let written = self.write_event(action, Some(run.corr), inputs, entry, prepare)?;
        if let Some(mut line) = line
            && let Some(active) = self.lock_runs().iter_mut().find(|r| r.corr == run.corr)
        {
            line.fingerprint.clone_from(&written.0);
            active.lines.push(line);
        }
        Some(written)
    }

    /// Removes the run from the run table.
    fn end_run(&self, corr: &str) {
        self.lock_runs().retain(|run| run.corr != corr);
    }

    /// Checks one target of a run with one connection and one `inspect batch` call, which ends at
    /// `deadline`: `helper_checksum`, then the reads of the checks. The gate decides from the
    /// first entry before any other value is used. A target stopped at the gate, or whose whole
    /// batch failed, gets only its gate line. A target that passed gets the lines of
    /// `check_flow::run_batch`. In a run of `check`, one `read` line per read comes before them,
    /// and each has the `seq` of the read lines it used in `reads`. A check line that shows a declined
    /// finding gone gets the marks of [`Declines::add_marks`]. False when a record write failed.
    fn check_target(
        &self,
        run: &RunContext,
        run_target: &RunTarget,
        ssh: &Ssh,
        deadline: Instant,
    ) -> bool {
        let write = |entry: Entry| self.write_run(run, entry);
        let target = &run_target.target;
        let profile = run_target.profile();
        let checks: Vec<&Check> = match &run_target.work {
            Work::Profile(name) => self.library.profile(name).unwrap_or_default(),
            Work::Checks(ids) => ids.iter().filter_map(|id| self.library.check(id)).collect(),
        };
        let reads = check_flow::batch_reads(&self.library, &checks, &target.scan_exclude);
        let mut batch = vec![ReadKey {
            fact: Fact::HelperChecksum,
            words: Vec::new(),
        }];
        batch.extend(reads.iter().cloned());
        let result = match ssh {
            Err(e) => Err(e.clone()),
            Ok((key, runtime)) => runtime.block_on(read::inspect_batch(
                target,
                Arc::clone(key),
                &batch,
                deadline,
            )),
        };
        let (checksum, results) = match result {
            Ok(mut results) if results.len() == batch.len() => {
                let rest = results.split_off(1);
                (results.remove(0), rest)
            }
            Ok(_) => (
                Err(ReadError::HelperFailed(
                    "the batch gave another number of results than reads".into(),
                )),
                Vec::new(),
            ),
            Err(e) => (Err(e), Vec::new()),
        };
        let sums = scope::expected_helper_checksums();
        if let Gate::Stopped { entry, .. } = gate_outcome(target, checksum, GateUse::Read, sums) {
            return write(entry).is_some();
        }
        let mut seqs: BTreeMap<&ReadKey, u64> = BTreeMap::new();
        let recorded = if profile.is_some() { &reads[..] } else { &[] };
        for (key, result) in recorded.iter().zip(&results) {
            let entry = Entry {
                kind: Kind::Read,
                target: Some(target.name.clone()),
                outputs: read_outputs(key, result.as_deref()),
                state: None,
            };
            let Some((_, seq)) = write(entry) else {
                return false;
            };
            seqs.insert(key, seq);
        }
        let today = clock::today_utc().to_string();
        let library = &self.library;
        for line in check_flow::run_batch(library, &checks, profile, &reads, results, &today) {
            let mut outputs = line.outputs;
            if profile.is_some() {
                let used: Vec<u64> = line
                    .reads
                    .iter()
                    .filter_map(|k| seqs.get(k).copied())
                    .collect();
                outputs["reads"] = json!(used);
            }
            let entry = Entry {
                kind: Kind::Check,
                target: Some(target.name.clone()),
                outputs,
                state: Some(record_state(line.state)),
            };
            let host_key = scope::fingerprint(&target.host_key);
            let read_failed = line.read_failed;
            // The marks need the time of the line, and the order of the record.
            let written = self.write_run_event(run, entry, |event| {
                self.lock_declines()
                    .add_marks(event, &host_key, read_failed);
                Ok(())
            });
            if written.is_none() {
                return false;
            }
        }
        true
    }

    /// Answers `status` of a run: its state, each target's progress and counts, `exit` by the
    /// rule of "Exit codes" over the run's lines so far, and the last fingerprint of the record.
    /// The `exit` of a re-test is 0 only when every line is `clean`. With a `page`, the answer also
    /// has the entries of that page of the lines of `target` under `lines`, its first index
    /// `from` and the index `next` of the line after it, or null when the target has no further
    /// line now. A `from` above 0 that names no line is `no_such_line`. It writes no line.
    /// A run that goes in this gateway is read from the run table, and its `fingerprint` is that
    /// of its last line. An ended run, and the results of a target, are read from the record. A
    /// `corr` with no `started` line of a run is `unknown_run`.
    ///
    /// The progress of a target is `checking`, `waiting`, `done`, `partial` or `not_run`. In an
    /// interrupted run, the last target with a line is `partial` when a line of it is missing: it
    /// has no gate line, and not every check line and target line of its profile, or in a re-test of
    /// the checks of its `started` line, on its distribution (`check_flow::has_every_line`).
    /// `no_checks` of a target is the state and the reason of its target line, or null, and
    /// `checks_without_rule` the number of its lines, absent when they have none.
    /// `clean_with_left_out` is the number of its clean checks whose scan left out folders, absent when
    /// it is 0. A target
    /// gets its first line after its whole batch, so one that was cut off during the batch is
    /// `not_run`.
    fn status(&self, corr: &str, target: Option<&str>, mut page: Option<&mut Page>) -> Value {
        // The table before the record: a run that left the table has written its end line by
        // then, so a run in neither is interrupted.
        let (running, kept) = match self.lock_runs().iter().find(|r| r.corr == corr) {
            Some(run) => (
                Some(run.current.clone()),
                page.is_none().then(|| run.lines.clone()),
            ),
            None => (None, None),
        };
        let RunRead { lines, fingerprint } = match kept {
            Some(lines) => RunRead {
                fingerprint: lines
                    .last()
                    .map(|l| l.fingerprint.clone())
                    .unwrap_or_default(),
                lines,
            },
            None => match self.run_lines(corr, target, page.as_deref_mut()) {
                Ok(read) => read,
                Err(e) => {
                    return json!({ "ok": false, "error": "record_unreadable", "detail": e.to_string() });
                }
            },
        };
        let started = lines.iter().find_map(|line| match &line.body {
            RunLineBody::Run { phase, targets } if phase == "started" => Some(targets),
            _ => None,
        });
        let Some(started) = started else {
            return json!({ "ok": false, "error": "unknown_run" });
        };
        let ended = lines
            .iter()
            .filter_map(RunLine::phase)
            .find(|p| *p == "complete" || *p == "stopped");
        let state = match (ended, &running) {
            (Some(phase), _) => phase,
            (None, Some(_)) => "running",
            (None, None) => "interrupted",
        };
        // A run whose end line is written can still be in the table for a moment.
        let current = running.flatten().filter(|_| state == "running");
        if let Some(wanted) = target
            && !started.iter().any(|listed| listed.name == wanted)
        {
            return json!({ "ok": false, "error": "not_in_run" });
        }
        if page.as_ref().is_some_and(|page| !page.is_there()) {
            return json!({ "ok": false, "error": "no_such_line" });
        }
        let lines_of = |name: &str| {
            lines
                .iter()
                .filter(|l| l.target.as_deref() == Some(name))
                .collect::<Vec<_>>()
        };
        // The only target of an interrupted run whose lines can be incomplete: the run checks one
        // target after the other.
        let last = started
            .iter()
            .rev()
            .map(|listed| &listed.name)
            .find(|name| state == "interrupted" && !lines_of(name).is_empty());
        let mut accepted = matches!(state, "complete" | "running");
        let mut targets = Vec::with_capacity(started.len());
        for ListedTarget {
            name,
            profile,
            checks,
        } in started
        {
            let own = lines_of(name);
            let checked: BTreeMap<String, CheckLine> = own
                .iter()
                .filter_map(|line| line.check_line())
                .map(|l| (l.check.clone(), l))
                .collect();
            let mut counts: BTreeMap<&str, u64> =
                ["clean", "finding", "check_failed", "not_checked", "refused"]
                    .into_iter()
                    .map(|s| (s, 0))
                    .collect();
            let mut gate = Value::Null;
            let mut no_checks = Value::Null;
            let mut target_distribution = None;
            let mut without_rule = None;
            let mut clean_with_left_out = 0u64;
            for line in &own {
                let RunLineBody::Result {
                    subject,
                    state,
                    reason,
                    distribution,
                    checks_without_rule,
                    left_out,
                    ..
                } = &line.body
                else {
                    continue;
                };
                clean_with_left_out += u64::from(!left_out.is_empty());
                if let Some(n) = counts.get_mut(state.as_str()) {
                    *n += 1;
                }
                accepted &= match checks {
                    Some(_) => state == "clean",
                    None => line
                        .check_line()
                        .is_some_and(|l| counts_as_accepted(&l, &checked, &Covers::default())),
                };
                match subject {
                    Subject::Gate => gate = json!({ "state": state, "reason": reason }),
                    Subject::Target => no_checks = json!({ "state": state, "reason": reason }),
                    Subject::Check(_) => {}
                }
                target_distribution = distribution.as_deref();
                without_rule = without_rule.or(*checks_without_rule);
            }
            let cut_off = || {
                let written = checked.keys().map(String::as_str).collect();
                // A re-test of a check that this library does not have was written by another
                // version, so nothing shows that every line is there.
                let expected: Option<Vec<&Check>> = match checks {
                    Some(ids) => ids.iter().map(|id| self.library.check(id)).collect(),
                    None => self.library.profile(profile.as_deref().unwrap_or_default()),
                };
                // A gate line is all that its target gets.
                gate.is_null()
                    && !expected.is_some_and(|expected| {
                        check_flow::has_every_line(
                            &self.library,
                            &expected,
                            target_distribution,
                            &written,
                            !no_checks.is_null(),
                        )
                    })
            };
            let progress = if current.as_deref() == Some(name.as_str()) {
                "checking"
            } else if last == Some(name) && cut_off() {
                "partial"
            } else if !own.is_empty() {
                "done"
            } else if state == "running" {
                "waiting"
            } else {
                "not_run"
            };
            let mut entry = json!({
                "target": name,
                "profile": profile,
                "progress": progress,
                "counts": counts,
                "gate": gate,
                "no_checks": no_checks,
            });
            if let Some(number) = without_rule {
                entry["checks_without_rule"] = json!(number);
            }
            if clean_with_left_out > 0 {
                entry["clean_with_left_out"] = json!(clean_with_left_out);
            }
            targets.push(entry);
        }
        let mut answer = json!({
            "ok": true,
            "corr": corr,
            "state": state,
            "exit": if accepted { 0 } else { 1 },
            "targets": targets,
            "fingerprint": fingerprint,
        });
        if let Some(page) = page {
            answer["target"] = json!(target);
            answer["from"] = json!(page.from);
            answer["next"] = json!(page.next());
            answer["lines"] = Value::Array(std::mem::take(&mut page.entries));
        }
        answer
    }

    /// Answers `report` for the named target, or for every target of the scope file in file
    /// order: the current state of each target from its latest complete run with the profile
    /// that the scope file gives it (`report.rs`), `exit` by the rule of "Exit codes", and the last fingerprint of the record. It writes no
    /// line, except for a scope file that does not load and a name that it does not hold, which
    /// are refused as in `check`.
    fn report(&self, caller: &Caller, request: &Value, name: Option<String>) -> Value {
        let targets = match self.targets(caller, Some("report"), request, name) {
            Ok(targets) => targets,
            Err(response) => return response,
        };
        let mut scanner = report::Scanner::default();
        let fingerprint = match self.read_record(|line| scanner.line(&line)) {
            Ok(fingerprint) => fingerprint,
            Err(e) => {
                return json!({ "ok": false, "error": "record_unreadable", "detail": e.to_string() });
            }
        };
        let wanted = targets
            .iter()
            .map(|t| (t.name.as_str(), t.profile.as_str(), t.identity()));
        let (targets, accepted) = scanner.finish(wanted, &self.library);
        json!({
            "ok": true,
            "targets": targets,
            "exit": if accepted { 0 } else { 1 },
            "fingerprint": fingerprint,
        })
    }

    /// Reads the lines of the run with this `corr` from the record, with the fingerprint of each
    /// line, and the last fingerprint of the record. It adds the result lines of the target
    /// `wanted` to the page, and keeps the whole `outputs` of a line only for an entry of the page.
    fn run_lines(
        &self,
        corr: &str,
        wanted: Option<&str>,
        mut page: Option<&mut Page>,
    ) -> Result<RunRead, evidence::Error> {
        let mut lines: Vec<RunLine> = Vec::new();
        // The last line read, when it is of the run: the kept line, and the whole line when the
        // page can take its entry. They wait for their fingerprint, the `prev` of the line after.
        let mut waiting: Option<(RunLine, Option<Value>)> = None;
        let mut keep = |waiting: Option<(RunLine, Option<Value>)>, fingerprint: &str| -> bool {
            if let Some((mut kept, whole)) = waiting {
                kept.fingerprint = fingerprint.to_owned();
                if let Some(page) = page.as_deref_mut()
                    && kept.target.as_deref() == wanted
                    && matches!(kept.body, RunLineBody::Result { .. })
                {
                    page.add(whole.map(|line| run_entry(&line, fingerprint)));
                }
                lines.push(kept);
            }
            page.as_deref().is_some_and(Page::is_open)
        };
        let fingerprint = self.read_record(|line| {
            let open = keep(waiting.take(), line["prev"].as_str().unwrap_or_default());
            if line["corr"] == corr
                && (line["action"] == "check" || line["action"] == "retest")
                && let Some(kept) = RunLine::of_record(&line)
            {
                let whole = open && kept.target.as_deref() == wanted;
                waiting = Some((kept, whole.then_some(line)));
            }
        })?;
        keep(waiting, &fingerprint);
        Ok(RunRead { lines, fingerprint })
    }

    /// The run table. A poisoned lock keeps its value: the table holds no state that a panic
    /// can leave half changed.
    fn lock_runs(&self) -> MutexGuard<'_, Vec<ActiveRun>> {
        self.runs.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Starts a run of `retest` and answers at once with its `corr`, as `check` does. It reads the
    /// record up to its last line, picks the closed pairs and the open pairs that only a person can
    /// fix or that have a declined plan (`retest.rs`), and loads the scope file. The run goes over the targets in scope-file
    /// order, each with the checks of its pairs and every check with `retest = "always"`
    /// (`check_flow::retest_checks`). A target that the scope file does not hold goes to
    /// `skipped`, and a pair whose check id names no built-in check goes to `skipped_checks`. The
    /// refusals come in this order: `record_unreadable`, `scope_file_invalid`, `config_invalid`,
    /// and those of `start_run`. With nothing to check on any target, it writes one `check` line,
    /// starts no run and answers with a null `corr`.
    fn retest(self: &Arc<Self>, caller: &Caller, request: &Value) -> Value {
        let action = Some("retest");
        let mut scanner = retest::Scanner::default();
        if let Err(e) = self.read_record(|line| scanner.line(&line)) {
            let reason = "record_unreadable";
            let outputs = json!({ "reason": reason, "detail": e.to_string() });
            return self.refuse(caller, action, request, None, reason, outputs);
        }
        let mut selection = scanner.finish(&self.library);
        let targets = match self.targets(caller, action, request, None) {
            Ok(targets) => targets,
            Err(response) => return response,
        };
        let mut runs = Vec::new();
        for target in targets {
            let ids = selection.run.remove(&target.name).unwrap_or_default();
            let checks = check_flow::retest_checks(&self.library, &ids);
            if !checks.is_empty() {
                let work = Work::Checks(checks.iter().map(|c| c.id().to_owned()).collect());
                runs.push(RunTarget { target, work });
            }
        }
        // What is left names targets that the scope file does not hold.
        let skipped: Vec<String> = selection.run.into_keys().collect();
        let skipped_checks: Vec<Value> = selection
            .skipped_checks
            .iter()
            .map(|(target, check)| json!({ "target": target, "check": check }))
            .collect();
        let mut extra = Map::new();
        extra.insert("skipped".into(), json!(skipped));
        extra.insert("skipped_checks".into(), json!(skipped_checks));
        if !runs.is_empty() {
            let settings = match self.check_settings(caller, action, request) {
                Ok(settings) => settings,
                Err(response) => return response,
            };
            return self.start_run(RunKind::Retest, caller, request, runs, extra, settings);
        }
        let mut outputs = extra.clone();
        outputs.insert("targets".into(), json!(0));
        let entry = Entry {
            kind: Kind::Check,
            target: None,
            outputs: Value::Object(outputs),
            state: Some(State::Clean),
        };
        let Some(fingerprint) = self.write(caller, action, request, entry) else {
            return record_failed();
        };
        extra.insert("ok".into(), Value::Bool(true));
        extra.insert("corr".into(), Value::Null);
        extra.insert("targets".into(), json!([]));
        extra.insert("fingerprint".into(), Value::from(fingerprint));
        Value::Object(extra)
    }

    /// Reads the record up to the line that is its last when the read starts, and gives the
    /// fingerprint of that line. It holds the writer lock only to fix that end, so no append is cut
    /// in the middle, and a long read never delays a line, such as that of `stop`.
    ///
    /// It is an error when the record at the path is not the one that the gateway writes to, at the
    /// start of the read or during it. The caller then uses nothing that `f` got.
    fn read_record(&self, f: impl FnMut(Value)) -> Result<String, evidence::Error> {
        let (snapshot, last) = {
            let mut writer = self.lock_record();
            writer.check_for_read()?;
            let snapshot = evidence::Snapshot::take(&self.config.record)?;
            (snapshot, writer.fingerprint().to_owned())
        };
        let read = snapshot.read_chain(f)?;
        // An older copy is a whole chain too, so only its end shows that it is another record.
        if read != last {
            let text = "another record came into its place during the read";
            return Err(evidence::Error::Io(io::Error::other(text)));
        }
        Ok(read)
    }

    /// The writer lock. The writer takes back what a panic with the lock held left of a line, so the
    /// poison means nothing more and goes.
    fn lock_record(&self) -> MutexGuard<'_, Writer> {
        self.record.lock().unwrap_or_else(|poisoned| {
            self.record.clear_poison();
            poisoned.into_inner()
        })
    }

    /// Appends the event with the writer lock held and gives the fingerprint and the `seq` of its
    /// line. `prepare` runs on the event once it has its time. A line that was written goes into the
    /// memory of the declined findings before the lock ends, so that memory has the order of the record. After an error, the record is as it
    /// was, and the next request tries again.
    fn append(
        &self,
        event: &mut Event,
        prepare: impl FnOnce(&mut Event) -> Result<(), String>,
    ) -> Result<(String, u64), String> {
        let mut writer = self.lock_record();
        // The time is read with the lock held, so it never goes back as `seq` goes up.
        event.time = now();
        prepare(event)?;
        let fingerprint = writer.append(event).map_err(|e| e.to_string())?;
        self.lock_declines().event(event, &self.library);
        Ok((fingerprint, writer.seq()))
    }

    /// Serves one connection of the caller until its end, a read error, a request line that does
    /// not arrive whole in time, a response that the peer does not take in time or a line that is too
    /// long.
    fn serve(self: &Arc<Self>, stream: UnixStream, caller: &Caller) {
        if !limit_writes(&stream) {
            return;
        }
        let mut reader = BufReader::new(LineReader {
            stream: &stream,
            deadline: Instant::now() + LINE_TIMEOUT,
        });
        loop {
            reader.get_mut().deadline = Instant::now() + LINE_TIMEOUT;
            let Ok(Some(line)) = read_line(&mut reader) else {
                break;
            };
            let too_long = matches!(line, Line::TooLong(_));
            let response = self.answer(caller, decide(&line, caller.role));
            let sent = send_response(&stream, &response);
            // A run of `discover` waits until the write of its answer came back, whatever its result.
            if let Some(run) = response["run"].as_str() {
                self.domain_runs.answered(run);
            }
            if sent.is_err() || too_long {
                break;
            }
        }
    }

    /// Serves one connection on a stop place: it reads one line and answers it only when it is a
    /// `stop`. Any other line gets no answer and no record line, as a connection without a place.
    fn serve_stop(self: &Arc<Self>, stream: UnixStream, caller: &Caller) {
        if !limit_writes(&stream) {
            return;
        }
        let mut reader = BufReader::new(LineReader {
            stream: &stream,
            deadline: Instant::now() + STOP_LINE_TIMEOUT,
        });
        let Ok(Some(line)) = read_line(&mut reader) else {
            return;
        };
        let decision = decide(&line, caller.role);
        if decision.verdict == Verdict::Stop {
            let response = self.answer(caller, decision);
            // A recorded stop is in force, also when the peer is gone.
            let _ = send_response(&stream, &response);
        }
    }
}

/// Sets the time limit of the responses on the connection, and says whether that worked.
fn limit_writes(stream: &UnixStream) -> bool {
    let set = stream.set_write_timeout(Some(WRITE_TIMEOUT));
    if let Err(e) = &set {
        log::error(format_args!("setting the write timeout: {e}"));
    }
    set.is_ok()
}

fn send_response(mut stream: &UnixStream, response: &Value) -> io::Result<()> {
    let mut text = response.to_string();
    text.push('\n');
    stream.write_all(text.as_bytes())
}

/// One fix request: the gateway, the caller, the operation and the request, which every record
/// line of the request carries.
struct Fix<'a> {
    gateway: &'a Gateway,
    caller: &'a Caller,
    action: &'static str,
    request: &'a Value,
}

impl<'a> Fix<'a> {
    fn new(
        gateway: &'a Gateway,
        caller: &'a Caller,
        action: &'static str,
        request: &'a Value,
    ) -> Self {
        Fix {
            gateway,
            caller,
            action,
            request,
        }
    }

    /// Writes one line of the request under its own action, with `corr` the plan id when
    /// there is one.
    fn write(&self, action: &str, corr: Option<&str>, entry: Entry) -> Option<String> {
        self.gateway
            .write_corr(self.caller, Some(action), self.request, corr, entry)
    }

    /// Writes one `refusal` line and answers with the reason. `detail` goes to the line's
    /// `outputs` when there is one.
    fn refuse(
        &self,
        target: Option<&str>,
        corr: Option<&str>,
        reason: &str,
        detail: Option<String>,
    ) -> Value {
        let mut outputs = json!({ "reason": reason });
        if let Some(detail) = detail {
            outputs["detail"] = json!(detail);
        }
        let entry = Entry {
            kind: Kind::Refusal,
            target: target.map(str::to_owned),
            outputs,
            state: None,
        };
        match self.write(self.action, corr, entry) {
            Some(fingerprint) => {
                json!({ "ok": false, "error": reason, "fingerprint": fingerprint })
            }
            None => record_failed(),
        }
    }

    /// The target of a plan in the scope file, read again for this request, or the refusal
    /// response `scope_file_invalid` or `not_in_scope`.
    fn scope_target(&self, plan: &fix_flow::Plan) -> Result<scope::Target, Value> {
        let corr = Some(plan.id.as_str());
        let target = Some(plan.target.as_str());
        let scope = scope::load(&self.gateway.config.scope)
            .map_err(|detail| self.refuse(target, corr, "scope_file_invalid", Some(detail)))?;
        scope
            .get(&plan.target)
            .cloned()
            .ok_or_else(|| self.refuse(target, corr, "not_in_scope", None))
    }

    /// Runs `fix_plan`: the refusals before any connection, the reservation of the target, then
    /// the gate and the one check on the target, as `check` runs them. A finding item for the
    /// argument becomes a pending plan. A human-only check, and a check whose step type the helper
    /// does not perform yet, take the path of `advise` after the refusals before any connection.
    fn plan(&self, name: &str, check: &str, argument: Option<&str>) -> Value {
        let gateway = self.gateway;
        if gateway.plans.stopped() {
            return self.refuse(None, None, "stopped", None);
        }
        let settings = match gateway::config::load_settings(&gateway.config.config_file) {
            Ok(settings) => settings,
            Err(detail) => return self.refuse(None, None, "config_invalid", Some(detail)),
        };
        let scope = match scope::load(&gateway.config.scope) {
            Ok(scope) => scope,
            Err(detail) => return self.refuse(None, None, "scope_file_invalid", Some(detail)),
        };
        let Some(target) = scope.get(name) else {
            return self.refuse(Some(name), None, "not_in_scope", None);
        };
        let Some(found) = gateway.library.check(check) else {
            return self.refuse(Some(name), None, "unknown_check", None);
        };
        if !check_flow::fits(found, argument) {
            return self.refuse(Some(name), None, "argument_not_in_file", None);
        }
        if let Some(why) = found.no_plan() {
            return self.advise(name, target, found, argument, why);
        }
        let reservation = match gateway.plans.reserve(name, unix_secs()) {
            Ok(reservation) => reservation,
            Err(reason) => return self.refuse(Some(name), None, reason, None),
        };
        let (id, nonce) =
            match fix_flow::new_plan_id().and_then(|id| Ok((id, fix_flow::new_nonce()?))) {
                Ok(both) => both,
                Err(e) => {
                    let detail = format!("reading /dev/urandom: {e}");
                    return self.refuse(Some(name), None, "plan_id_failed", Some(detail));
                }
            };
        let seal = fix_flow::Seal {
            host_key: scope::fingerprint(&target.host_key),
            nonce,
        };
        with_ssh(&gateway.config.read_key, |ssh| {
            let lines = match self.gate_and_check(name, target, found, ssh) {
                Ok(lines) => lines,
                Err(response) => return response,
            };
            let item = finding_items(found, &lines, argument).into_iter().next();
            let item = item.map(|item| {
                let spec = found.plan(&item, &PlanInputs::default());
                (item, spec)
            });
            // A finding comes from a check that ran, so the value is there.
            let os_release = lines.iter().find_map(check_flow::Line::os_release);
            let os_release = os_release.map(str::to_owned);
            let make = |spec| {
                let now = unix_secs();
                let system = os_release.as_deref().ok_or(PlanError)?;
                fix_flow::Plan::new(
                    id, name, system, check, spec, argument, settings, now, &seal,
                )
            };
            self.answer_lines(name, found, lines, item, make, reservation)
        })
    }

    /// The answer of a `fix_plan` of a reversible check after its reads. `item` is the finding
    /// item of the argument with the result of `Check::plan` for it, `make` makes the plan with its
    /// block, and `reservation` keeps it. The check lines are written in every case, before the
    /// refusal when there is no plan.
    fn answer_lines(
        &self,
        name: &str,
        check: &Check,
        lines: Vec<check_flow::Line>,
        item: Option<(FindingItem, Result<PlanSpec, NoPlan>)>,
        make: impl FnOnce(PlanSpec) -> Result<fix_flow::Plan, PlanError>,
        reservation: fix_flow::Reservation<'_>,
    ) -> Value {
        let made = match item {
            None => None,
            Some((item, Err(why))) => return self.no_plan(name, check, lines, &[item], why),
            Some((_, Ok(spec))) => Some(make(spec)),
        };
        let plan = match made {
            None => None,
            Some(Ok(plan)) => Some(plan),
            Some(Err(e)) => {
                let detail = format!("the plan block: {e}");
                return self.refuse_lines(name, check, lines, "plan_id_failed", Some(detail));
            }
        };
        let Some((entries, fingerprint)) = self.write_lines(name, check.id(), lines, plan.as_ref())
        else {
            return record_failed();
        };
        let Some(plan) = plan else {
            return not_a_finding(entries);
        };
        let shown = plan.json();
        let found_at = plan.found.map(rfc3339);
        let declined_before = self.gateway.declined_before(&plan);
        let id = plan.id.clone();
        // A stop that came while the gate and the check ran keeps no plan.
        if let Err(reason) = reservation.insert(plan) {
            return self.refuse(Some(name), Some(&id), reason, None);
        }
        json!({
            "ok": true,
            "plan": shown,
            "found_at": found_at,
            "declined_before": declined_before,
            "lines": entries,
            "fingerprint": fingerprint,
        })
    }

    /// The answer for finding items that have no plan: the check lines, then the refusal. A step
    /// that this version does not perform is `fix_not_yet_available` and a human-only check
    /// `not_reversible`, each with the advice of the items as `detail`. Words that the step type
    /// refuses are `argument_not_in_file`.
    fn no_plan(
        &self,
        name: &str,
        check: &Check,
        lines: Vec<check_flow::Line>,
        items: &[FindingItem],
        why: NoPlan,
    ) -> Value {
        let reason = match why {
            NoPlan::NotYetAvailable => "fix_not_yet_available",
            NoPlan::HumanOnly => "not_reversible",
            NoPlan::ArgumentRefused => {
                return self.refuse_lines(name, check, lines, "argument_not_in_file", None);
            }
        };
        let advice = check_flow::advice(check, &items.iter().collect::<Vec<_>>());
        let mut response = self.refuse_lines(name, check, lines, reason, Some(advice.clone()));
        if response["error"] == reason {
            response["detail"] = json!(advice);
        }
        response
    }

    /// Writes the check lines of a `fix_plan` and then its refusal. The answer has the entries of
    /// the check lines in `lines`.
    fn refuse_lines(
        &self,
        name: &str,
        check: &Check,
        lines: Vec<check_flow::Line>,
        reason: &str,
        detail: Option<String>,
    ) -> Value {
        let Some((entries, _)) = self.write_lines(name, check.id(), lines, None) else {
            return record_failed();
        };
        let mut response = self.refuse(Some(name), None, reason, detail);
        if response["error"] == reason {
            response["lines"] = json!(entries);
        }
        response
    }

    /// The `fix_plan` of a check whose findings get no plan: the gate and the one check on the
    /// target, as `check` runs them, with no reservation and no plan id. A finding with items for
    /// the argument is refused as `no_plan` says for `why`, with the advice of those items as
    /// `detail` and the check line in `lines`.
    fn advise(
        &self,
        name: &str,
        target: &scope::Target,
        check: &Check,
        argument: Option<&str>,
        why: NoPlan,
    ) -> Value {
        with_ssh(&self.gateway.config.read_key, |ssh| {
            let lines = match self.gate_and_check(name, target, check, ssh) {
                Ok(lines) => lines,
                Err(response) => return response,
            };
            let items = finding_items(check, &lines, argument);
            if !items.is_empty() {
                return self.no_plan(name, check, lines, &items, why);
            }
            match self.write_lines(name, check.id(), lines, None) {
                Some((entries, _)) => not_a_finding(entries),
                None => record_failed(),
            }
        })
    }

    /// The gate and one check on the target, as `check` runs them: the lines of
    /// `check_flow::run`. `Err` is the response when the gate stopped the target: `not_a_finding`
    /// with the gate's line, which is written here.
    fn gate_and_check(
        &self,
        name: &str,
        target: &scope::Target,
        check: &Check,
        ssh: &Ssh,
    ) -> Result<Vec<check_flow::Line>, Value> {
        let (key, runtime) = match (gate(target, ssh, GateUse::FixPlan, read::CALL_TIMEOUT), ssh) {
            (Gate::Passed { .. }, Ok((key, runtime))) => (key, runtime),
            (Gate::Passed { .. }, Err(_)) => unreachable!("a gate that passed read the target"),
            (
                Gate::Stopped {
                    entry,
                    state,
                    reason,
                },
                _,
            ) => {
                let Some(fingerprint) = self.write(self.action, None, entry) else {
                    return Err(record_failed());
                };
                return Err(gate_stopped_response(name, state, reason, &fingerprint));
            }
        };
        let read = |fact: &str, argument: Option<&str>| {
            runtime.block_on(read::inspect(
                target,
                Arc::clone(key),
                fact,
                argument,
                read::call_timeout(fact),
            ))
        };
        let today = clock::today_utc().to_string();
        Ok(check_flow::run(
            &self.gateway.library,
            &[check],
            &target.scan_exclude,
            read,
            &today,
        ))
    }

    /// Writes the lines of a `fix_plan`, with the plan in the `outputs` of the line of the check
    /// `check` and its id as that line's `corr` when there is one. Gives the entries of the
    /// response's `lines` and the fingerprint of the last line, or `None` when a record write
    /// failed.
    fn write_lines(
        &self,
        name: &str,
        check: &str,
        lines: Vec<check_flow::Line>,
        plan: Option<&fix_flow::Plan>,
    ) -> Option<(Vec<Value>, String)> {
        let mut entries = Vec::new();
        let mut last = String::new();
        for line in lines {
            let mut outputs = line.outputs.clone();
            let own = line.check.as_deref() == Some(check);
            let plan = plan.filter(|_| own);
            if let Some(plan) = plan {
                outputs["plan"] = plan.json();
            }
            let entry = Entry {
                kind: Kind::Check,
                target: Some(name.to_string()),
                outputs,
                state: Some(record_state(line.state)),
            };
            let corr = plan.map(|p| p.id.as_str());
            last = self.write(self.action, corr, entry)?;
            entries.push(line.entry(name, &last));
        }
        Some((entries, last))
    }

    /// Runs `fix_approve`: the refusals, the check of the approver's signature over the plan
    /// block, the state of the target before the step, the move of the plan to running, then the run
    /// of `fix_flow::approve`.
    ///
    /// The refusals come in this order: `stopped`, `signature_missing`, the plan's `unknown_plan`,
    /// `plan_expired` and `plan_not_pending`, `approvers_file_invalid`, then `key_unknown`,
    /// `signature_invalid`, `key_revoked` and `key_not_yours` from `approvers::Approvers::check`,
    /// then the scope file and the read key, all before any target call, and last those of `start`.
    /// The tool-side approver files are read at each request, so a revocation takes effect at once.
    fn approve(&self, id: &str, signature: Option<&str>) -> Value {
        let gateway = self.gateway;
        // Read first, because `plan_expired` removes the plan.
        let target = gateway.plans.get(id).map(|p| p.target);
        let refused = |reason| self.refuse(target.as_deref(), Some(id), reason, None);
        if gateway.plans.stopped() {
            return refused("stopped");
        }
        let Some(signature) = signature else {
            return refused("signature_missing");
        };
        if let Err(reason) = gateway.plans.check_approve(id, unix_secs()) {
            return refused(reason);
        }
        let Some(plan) = gateway.plans.get(id) else {
            return refused("unknown_plan");
        };
        if plan.block.is_empty() {
            // A second guard: only a plan that recovery kept has no block, and it is never pending.
            return refused("signature_invalid");
        }
        let approvers =
            match Approvers::load(&gateway.config.approvers, &gateway.config.approvers_revoked) {
                Ok(approvers) => approvers,
                Err(detail) => {
                    let reason = "approvers_file_invalid";
                    return self.refuse(Some(&plan.target), Some(id), reason, Some(detail));
                }
            };
        let signer = match approvers.check(&plan.block, signature, self.caller.user.as_deref()) {
            Ok(signer) => signer,
            Err(reason) => return refused(reason),
        };
        let target = match self.scope_target(&plan) {
            Ok(target) => target,
            Err(response) => return response,
        };
        let key = match read::load_key(&gateway.config.read_key) {
            Ok(key) => key,
            Err(e) => {
                let reason = "read_key_invalid";
                return self.refuse(Some(&plan.target), Some(id), reason, Some(e.detail()));
            }
        };
        let mut checks = LiveHealth {
            target: target.clone(),
            key,
            runtime: None,
            comparison: None,
        };
        let plan = match self.start(&plan, |health| checks.read_before(plan.family, health)) {
            Ok(plan) => plan,
            Err(response) => return response,
        };
        if let Some(before) = &plan.before {
            let health = plan.health.clone();
            checks.comparison = Some(health::Comparison::new(
                health,
                before.clone(),
                health::TIMES,
            ));
        }
        let mut executor = fix_flow::SocketExecutor::new(&gateway.config.executor_socket);
        let approval = fix_flow::Approval {
            signer,
            signature: signature.to_string(),
        };
        // The files are read again: the apply can have taken minutes, and a key can be revoked since.
        // The target stays the one of the apply: a changed entry can name another machine.
        let mut settle = |plan: &fix_flow::Plan, signature: &str| {
            with_ssh(&gateway.config.read_key, |ssh| {
                let mut live = LiveRecovery {
                    config: &gateway.config,
                    scope: scope::load(&gateway.config.scope),
                    machine: Machine::Applied(&target),
                    ssh,
                    executor_wait: Duration::ZERO,
                    start: Instant::now(),
                    file_errors: Vec::new(),
                    tell: &mut |message| {
                        log::error(format_args!("fix_approve: {}", recovery_line(&message)));
                    },
                };
                recover::settle(plan, signature, &mut live, RECOVERY_LIMITS)
            })
        };
        let mut write = |line: fix_flow::Line| self.write_line(&plan, line);
        fix_flow::approve(
            &gateway.plans,
            &plan,
            &approval,
            &mut executor,
            &mut checks,
            &mut settle,
            &mut write,
        )
    }

    /// Moves the approved plan to running, or gives the response of the refusal.
    ///
    /// For a plan with a health check that compares the target before and after the step,
    /// `read_before` reads the state of the target first, because a plan can wait for days. Nothing
    /// has changed yet, so a read that fails refuses the approval with `read_failed` and leaves the
    /// plan pending. When `MAX_RUNNING` plans run, the refusal `executor_busy` comes before the
    /// read. The plan can also expire, start or meet a stop during the read, and the last place can
    /// go to another plan. So `plan_expired`, `plan_not_pending`, `stopped` and `executor_busy` of
    /// the move can come after it.
    fn start(
        &self,
        plan: &fix_flow::Plan,
        read_before: impl FnOnce(&[HealthSpec]) -> Result<health::Before, String>,
    ) -> Result<fix_flow::Plan, Value> {
        let plans = &self.gateway.plans;
        let refused =
            |reason, detail| self.refuse(Some(&plan.target), Some(&plan.id), reason, detail);
        let mut before = None;
        if health::compares(&plan.health) {
            plans
                .room_to_run()
                .map_err(|reason| refused(reason, None))?;
            let read = read_before(&plan.health);
            before = Some(read.map_err(|detail| refused("read_failed", Some(detail)))?);
        }
        plans
            .start_approve(&plan.id, unix_secs(), before)
            .map_err(|reason| refused(reason, None))
    }

    /// Runs `fix_decline`: `unknown_plan`, `plan_expired` or `plan_not_pending`, or the move of the plan
    /// to `declining` and then the run of `fix_flow::decline`. It reads no file and no target, and it
    /// works while the gateway is stopped, because it starts nothing.
    fn decline(&self, id: &str, commands_sha256: &str) -> Value {
        let plans = &self.gateway.plans;
        // Read first, because `plan_expired` removes the plan.
        let target = plans.get(id).map(|p| p.target);
        let plan = match plans.start_decline(id, unix_secs()) {
            Ok(plan) => plan,
            Err(reason) => return self.refuse(target.as_deref(), Some(id), reason, None),
        };
        let mut write = |line: fix_flow::Line| self.write_line(&plan, line);
        fix_flow::decline(plans, &plan, commands_sha256, &mut write)
    }

    /// Runs `fix_reverse`: the refusals, the move of the plan to running, then the run of
    /// `fix_flow::reverse`.
    fn reverse(&self, id: &str) -> Value {
        let gateway = self.gateway;
        let target = gateway.plans.get(id).map(|p| p.target);
        let refused = |reason| self.refuse(target.as_deref(), Some(id), reason, None);
        let plan = match gateway.plans.check_reverse(id, unix_secs()) {
            Ok(plan) => plan,
            Err(reason) => return refused(reason),
        };
        if let Err(response) = self.scope_target(&plan) {
            return response;
        }
        let plan = match gateway.plans.start_reverse(id, unix_secs()) {
            Ok(plan) => plan,
            Err(reason) => return refused(reason),
        };
        let mut executor = fix_flow::SocketExecutor::new(&gateway.config.executor_socket);
        let mut write = |line: fix_flow::Line| self.write_line(&plan, line);
        fix_flow::reverse(&gateway.plans, &plan, &mut executor, &mut write)
    }

    /// Runs `fix_settle` for the target `name` at the time `at`: the steps of the recovery at start for
    /// every plan of the target in state `unknown`. It sends the executor only `cancel`, whose answer
    /// decides nothing.
    ///
    /// The refusals of `Table::start_settle` contact nothing, write no line and have no fingerprint, so
    /// that a repeated request cannot fill the record. The next line of an attempt has their number.
    /// With nothing to settle, the answer has no plan and no line, unless neither the table nor the
    /// scope file has the target: a mistyped name must not look like a free target. For the same reason,
    /// an accepted answer names the plans of the target whose reverse failed, which keep it busy.
    ///
    /// The scope entry can name another machine than the one that got a plan. Such a plan stays
    /// `unknown` with `target_changed`, because that machine says nothing about it, and the steps run
    /// for the other plans. A new address with the same host key is the same machine.
    ///
    /// Each plan keeps its target busy until its line is written. A record that cannot be read ends
    /// the attempt with one `refusal` line that has no plan id, because it can speak of several plans.
    fn settle(&self, name: &str, at: Instant) -> Value {
        let gateway = self.gateway;
        let accepted = |plans: Vec<Value>| {
            let mut response = json!({ "ok": true, "target": name, "plans": plans });
            let failed = gateway.plans.reverse_failed(name);
            if !failed.is_empty() {
                response["reverse_failed"] = json!(failed);
            }
            response
        };
        let mut claim = match gateway.plans.start_settle(name, unix_secs(), at) {
            SettleStart::Claimed(claim) => claim,
            SettleStart::Nothing => return accepted(Vec::new()),
            SettleStart::NoPlan => {
                return match scope::load(&gateway.config.scope) {
                    Err(detail) => self.refuse(None, None, "scope_file_invalid", Some(detail)),
                    Ok(scope) if scope.get(name).is_none() => {
                        self.refuse(Some(name), None, "not_in_scope", None)
                    }
                    Ok(_) => accepted(Vec::new()),
                };
            }
            SettleStart::Refused(reason, wait) => {
                let mut response = json!({ "ok": false, "error": reason });
                if let Some(wait) = wait {
                    // Whole seconds, never before the end of the wait.
                    let seconds = wait.as_secs() + 2;
                    response["next_try"] = json!(rfc3339(unix_secs().saturating_add(seconds)));
                }
                return response;
            }
        };
        let mut scanner = recover::Scanner::default();
        if let Err(e) = gateway.read_record(|line| scanner.line(&line)) {
            let reason = "record_unreadable";
            let outputs = json!({ "reason": reason, "detail": e.to_string() });
            let line = claim.write(outputs, |outputs| {
                let entry = Entry {
                    kind: Kind::Refusal,
                    target: Some(name.to_owned()),
                    outputs,
                    state: None,
                };
                self.write(self.action, None, entry)
            });
            if line.is_none() {
                let unknown = fix_flow::PlanState::Unknown.name();
                let plan = |p: &fix_flow::Plan| json!({ "plan_id": p.id, "state": unknown });
                return settle_not_written(name, claim.plans().iter().map(plan).collect());
            }
            return refused(reason, line);
        }
        let open = recover::claimed(scanner.finish().open, claim.plans());
        let sealed: HashMap<String, _> = open
            .iter()
            .map(|plan| (plan.plan_id.clone(), recover::sealed(plan)))
            .collect();
        let scope = scope::load(&gateway.config.scope);
        let entry = scope.as_ref().ok().and_then(|scope| scope.get(name));
        let pinned = entry.map(|entry| scope::fingerprint(&entry.host_key));
        let (changed, open): (Vec<_>, Vec<_>) = open.into_iter().partition(|plan| {
            let key = sealed.get(&plan.plan_id).and_then(|s| s.1.as_ref());
            key.is_some() && pinned.is_some() && key != pinned.as_ref()
        });
        let resolution = with_ssh(&gateway.config.read_key, |ssh| {
            let mut live = LiveRecovery {
                config: &gateway.config,
                scope,
                machine: Machine::Named,
                ssh,
                executor_wait: Duration::ZERO,
                start: Instant::now(),
                file_errors: Vec::new(),
                tell: &mut |message| {
                    log::error(format_args!("fix_settle: {}", recovery_line(&message)));
                },
            };
            let mut resolution = recover::resolve(&open, &mut live, RECOVERY_LIMITS);
            let changed = recover::left_open(&changed, "target_changed", &mut live);
            resolution.lines.extend(changed);
            resolution
        });
        let mut plans = Vec::new();
        let mut last = None;
        let mut failed = false;
        for line in resolution.lines {
            let expires = sealed.get(&line.plan_id).and_then(|s| s.0);
            let written = claim.write(line.outputs.clone(), |outputs| {
                let entry = Entry {
                    kind: Kind::Outcome,
                    target: Some(name.to_owned()),
                    outputs,
                    state: Some(line.state),
                };
                self.write(line.action, Some(&line.plan_id), entry)
            });
            let end = match (&written, line.state) {
                (Some(_), State::Failed) => fix_flow::PlanState::Failed,
                (Some(_), State::Reversed) => fix_flow::PlanState::Reversed,
                // Without its line, the plan has no end that a later start knows.
                _ => fix_flow::PlanState::Unknown,
            };
            claim.end(&line.plan_id, end);
            let mut plan = json!({ "plan_id": line.plan_id, "state": end.name() });
            if end == fix_flow::PlanState::Unknown {
                fix_flow::add_unknown(&mut plan, &line.outputs, expires);
                if line.listed() {
                    plan["listed"] = json!(true);
                }
            }
            plans.push(plan);
            match written {
                Some(fingerprint) => last = Some(fingerprint),
                None => failed = true,
            }
        }
        if failed {
            return settle_not_written(name, plans);
        }
        let mut response = accepted(plans);
        response["fingerprint"] = json!(last);
        response
    }

    /// Writes one line of the run of a plan, on the plan's target with `corr` the plan id.
    fn write_line(&self, plan: &fix_flow::Plan, line: fix_flow::Line) -> Option<String> {
        let entry = Entry {
            kind: line.kind,
            target: Some(plan.target.clone()),
            outputs: line.outputs,
            state: line.state,
        };
        self.write(line.action, Some(&plan.id), entry)
    }
}

/// The response of `fix_plan` for a target that the gate stopped: `not_a_finding` with one
/// response line that has no check, no items and no results.
fn gate_stopped_response(name: &str, state: &str, reason: &str, fingerprint: &str) -> Value {
    not_a_finding(vec![json!({
        "target": name,
        "check": null,
        "state": state,
        "reason": reason,
        "items": [],
        "results": [],
        "fingerprint": fingerprint,
    })])
}

/// The response of a `fix_plan` that found no finding for the argument, with the fingerprint of
/// the last line.
fn not_a_finding(lines: Vec<Value>) -> Value {
    let fingerprint = lines
        .last()
        .map_or(Value::Null, |line| line["fingerprint"].clone());
    json!({
        "ok": false,
        "error": "not_a_finding",
        "lines": lines,
        "fingerprint": fingerprint,
    })
}

/// The finding items for the argument of a `fix_plan` in the line of the check. A check of another
/// distribution has no line: the run gives the target line instead.
fn finding_items(
    check: &Check,
    lines: &[check_flow::Line],
    argument: Option<&str>,
) -> Vec<FindingItem> {
    lines
        .iter()
        .find(|l| l.check.as_deref() == Some(check.id()))
        .map(|line| check_flow::finding_items(check, line, argument))
        .unwrap_or_default()
        .into_iter()
        .cloned()
        .collect()
}

/// The record state of a line state of `check_flow`.
fn record_state(state: &str) -> State {
    match state {
        "finding" => State::Finding,
        "check_failed" => State::CheckFailed,
        "not_checked" => State::NotChecked,
        _ => State::Clean,
    }
}

/// The health checks of a plan against the target of the scope file, with the read key. The
/// runtime starts at the first use and ends with the value.
struct LiveHealth {
    target: scope::Target,
    key: Arc<PrivateKey>,
    runtime: Option<Runtime>,
    /// The checks that compare the target with its state before the step, for a plan that has them.
    comparison: Option<health::Comparison>,
}

/// The runtime in `slot`, which starts here when there is none.
fn started(slot: &mut Option<Runtime>) -> Result<&Runtime, String> {
    match slot {
        Some(runtime) => Ok(runtime),
        none => {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
                .map_err(|e| format!("starting the SSH runtime: {e}"))?;
            Ok(none.insert(runtime))
        }
    }
}

impl LiveHealth {
    /// The state of the target that the checks compare, read now.
    fn read_before(
        &mut self,
        family: Family,
        checks: &[HealthSpec],
    ) -> Result<health::Before, String> {
        let key = Arc::clone(&self.key);
        let read = health::read_before(&self.target, family, key, checks, &health::TIMES);
        started(&mut self.runtime)?.block_on(read)
    }
}

impl fix_flow::HealthChecks for LiveHealth {
    fn run(&mut self, check: &HealthSpec) -> health::Outcome {
        let runtime = match started(&mut self.runtime) {
            Ok(runtime) => runtime,
            Err(detail) => return health::Outcome::fail("unreachable", detail),
        };
        match check {
            HealthSpec::SshReconnect => runtime.block_on(health::ssh_reconnect(
                &self.target,
                Arc::clone(&self.key),
                health::SSH_RECONNECT_TIMEOUT,
            )),
            HealthSpec::TcpConnect { port } => runtime.block_on(health::tcp_connect(
                &self.target,
                *port,
                health::TCP_CONNECT_TIMEOUT,
            )),
            compared => match &mut self.comparison {
                Some(comparison) => {
                    let key = Arc::clone(&self.key);
                    runtime.block_on(comparison.run(&self.target, key, compared))
                }
                // `Fix::start` reads the state before it moves a plan with such a check.
                None => {
                    health::Outcome::fail("read_failed", "no state from before the step".into())
                }
            },
        }
    }
}

impl Drop for LiveHealth {
    fn drop(&mut self) {
        // A DNS lookup can still run in a blocking task after a timeout, so the runtime ends
        // without waiting for it.
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

/// Prints the error, after the messages before it, and exits with code 1.
fn fail(message: impl std::fmt::Display) -> ! {
    log::error(message);
    log::wait(LOG_WAIT);
    process::exit(1);
}

/// Takes the exclusive lock on the open record folder, so only one gateway writes it. The lock
/// lasts as long as the returned value. `dir` is the path of the folder, for the error texts.
fn lock_record(dir: &Path, folder: &File) -> Result<Flock<File>, String> {
    let path = dir.join("gateway.lock");
    let flags = OFlag::O_RDWR | OFlag::O_CREAT | OFlag::O_CLOEXEC;
    let mode = Mode::from_bits_truncate(0o600);
    let file = openat(folder, "gateway.lock", flags, mode)
        .map(File::from)
        .map_err(|e| format!("opening {}: {e}", path.display()))?;
    match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
        Ok(lock) => Ok(lock),
        Err((_, Errno::EWOULDBLOCK)) => Err("record in use".into()),
        Err((_, e)) => Err(format!("locking {}: {e}", path.display())),
    }
}

/// Connects to the socket and closes the connection. It never waits: tokio connects without
/// blocking, so a full backlog of a process that accepts nothing is `WouldBlock` at once. A connect
/// of the standard library waits there with no limit.
fn probe(socket: &Path) -> io::Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()?
        .block_on(tokio::net::UnixStream::connect(socket))
        .map(drop)
}

/// Binds the socket. A socket at the path that another process listens on stops the start, and
/// one that refuses connections is stale and removed. Any other file at the path stops the start.
fn bind(socket: &Path) -> UnixListener {
    match fs::symlink_metadata(socket) {
        Ok(meta) if meta.file_type().is_socket() => match probe(socket) {
            Ok(()) => fail("socket in use"),
            // The backlog of the other process is full.
            Err(e) if e.kind() == ErrorKind::WouldBlock => fail("socket in use"),
            Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                if let Err(e) = fs::remove_file(socket) {
                    fail(format_args!(
                        "removing the stale socket {}: {e}",
                        socket.display()
                    ));
                }
            }
            Err(e) => fail(format_args!("connecting to {}: {e}", socket.display())),
        },
        Ok(_) => fail(format_args!(
            "{} exists and is not a socket",
            socket.display()
        )),
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => fail(format_args!("reading {}: {e}", socket.display())),
    }
    let listener = UnixListener::bind(socket)
        .unwrap_or_else(|e| fail(format_args!("binding {}: {e}", socket.display())));
    // The standard library asks for the longest queue that the system allows. A second call only
    // changes the length.
    if let Err(e) = Backlog::new(BACKLOG).and_then(|backlog| listen(&listener, backlog)) {
        fail(format_args!(
            "setting the backlog of {}: {e}",
            socket.display()
        ));
    }
    // Every local user may connect: the group check in the gateway is the one gate.
    if let Err(e) = fs::set_permissions(socket, fs::Permissions::from_mode(0o666)) {
        fail(format_args!(
            "setting the mode of {}: {e}",
            socket.display()
        ));
    }
    listener
}

/// What a target of the scope file must be, so that an answer of it speaks of the plans to settle.
enum Machine<'a> {
    /// The entry with the name. The recovery at start takes it: the record does not keep the address
    /// of a plan's target. So does a `fix_settle`, which first leaves out each plan whose signed block
    /// names another host key.
    Named,
    /// The target that the failed apply was for, as `fix_approve` resolved it: an entry with the same
    /// host, port and host key.
    Applied(&'a scope::Target),
}

/// The steps of the recovery at start, of the settlement of a failed apply and of `fix_settle` on the
/// targets of the scope file: the gate of `scope_check` and the reads as `seawall-read`, and the `cancel`
/// through the executor.
struct LiveRecovery<'a> {
    config: &'a Config,
    scope: Result<scope::Scope, String>,
    machine: Machine<'a>,
    ssh: &'a Ssh,
    /// What is left of the time to wait for the executor's socket.
    executor_wait: Duration,
    start: Instant,
    /// The errors of the scope file and the approvers files that `tell` has. Each is told once and
    /// not for each plan.
    file_errors: Vec<String>,
    /// Takes each message for standard error. The caller decides when it is sent.
    tell: &'a mut dyn FnMut(String),
}

impl LiveRecovery<'_> {
    /// The target with this name. An entry that is not the [`Machine`] of the plans gives
    /// `target_changed`: another machine says nothing about them.
    fn target(&self, name: &str) -> Result<&scope::Target, &'static str> {
        let scope = self.scope.as_ref().map_err(|_| "scope_file_invalid")?;
        let entry = scope.get(name).ok_or("not_in_scope")?;
        let same = match &self.machine {
            Machine::Named => true,
            Machine::Applied(applied) => applied.identity() == entry.identity(),
        };
        same.then_some(entry).ok_or("target_changed")
    }

    /// Tells the error of a file, unless it was told before.
    fn tell_file(&mut self, file: &str, error: &str) {
        let message = format!("{file}: {error}");
        if !self.file_errors.contains(&message) {
            (self.tell)(message.clone());
            self.file_errors.push(message);
        }
    }

    /// Reads a fact on a target that passed the gate.
    fn read(
        &mut self,
        name: &str,
        fact: &str,
        argument: Option<&str>,
        limit: Duration,
    ) -> Result<String, &'static str> {
        let target = self.target(name)?;
        // A gate that passed read the target, so the key and the runtime are there.
        let Ok((key, runtime)) = self.ssh else {
            return Err("read_key_invalid");
        };
        let call = read::inspect(target, Arc::clone(key), fact, argument, limit);
        runtime.block_on(call).map_err(|e| {
            // The target can choose this text. In quotes it cannot look like another entry.
            (self.tell)(format!("reading {fact} on {name}: {:?}", e.detail()));
            e.reason()
        })
    }
}

impl recover::Live for LiveRecovery<'_> {
    fn gate(&mut self, name: &str, limit: Duration) -> Result<(), &'static str> {
        if let Err(error) = &self.scope {
            let error = error.clone();
            self.tell_file("the scope file", &error);
        }
        let gated = match self.target(name) {
            Ok(target) => match gate(target, self.ssh, GateUse::Read, limit) {
                Gate::Passed { .. } => Ok(()),
                Gate::Stopped { reason, .. } => Err(reason),
            },
            Err(reason) => Err(reason),
        };
        gated.inspect_err(|reason| (self.tell)(format!("the gate of {name}: {reason}")))
    }

    fn key(
        &mut self,
        _: &PlanBlock,
        text: &str,
        signature: &str,
    ) -> Result<(), recover::KeyRefusal> {
        match Approvers::load(&self.config.approvers, &self.config.approvers_revoked) {
            Ok(approvers) => approvers
                .valid_key(text.as_bytes(), signature)
                .map(|_| ())
                .map_err(|reason| (reason, None)),
            Err(detail) => {
                self.tell_file("the approvers files", &detail);
                Err(("approvers_file_invalid", Some(detail)))
            }
        }
    }

    fn cancel(&mut self, request: &Value, limit: Duration) -> fix_flow::Reply {
        let reply = fix_flow::call(
            &self.config.executor_socket,
            request,
            limit,
            fix_flow::Retry::Start(&mut self.executor_wait),
        );
        if fix_flow::effect(&reply) != fix_flow::Effect::Done {
            let outputs = reply.outputs();
            (self.tell)(format!(
                "the cancel of plan {} on {}: {}: {}",
                request["plan_id"], request["target"], outputs["error"], outputs["detail"]
            ));
        }
        reply
    }

    fn nonce(
        &mut self,
        name: &str,
        nonce: &str,
        limit: Duration,
    ) -> Result<&'static str, &'static str> {
        let value = self.read(name, "nonce", Some(nonce), limit)?;
        recover::parse_nonce(&value).ok_or_else(|| {
            (self.tell)(format!(
                "reading nonce on {name}: {value:?} is not a value of it"
            ));
            "helper_failed"
        })
    }

    fn pending(&mut self, name: &str, limit: Duration) -> Result<Vec<String>, &'static str> {
        let value = self.read(name, "pending", None, limit)?;
        Ok(recover::parse_pending(&value))
    }

    fn tell(&mut self, message: String) {
        (self.tell)(message);
    }

    fn now(&mut self) -> u64 {
        unix_secs()
    }

    fn elapsed(&mut self) -> Duration {
        self.start.elapsed()
    }
}

/// What the recovery at start has to say and has not sent yet. The recovery and the thread of the
/// stop signals share it.
#[derive(Default)]
struct RecoveryMessages(Mutex<Vec<String>>);

impl RecoveryMessages {
    fn lock(&self) -> MutexGuard<'_, Vec<String>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One entry of the recovery or of a settlement as one line of at most [`RECOVERY_LINE`] bytes and a mark of the cut.
fn recovery_line(message: &str) -> String {
    let mut line = String::new();
    for c in message.chars() {
        if c.is_control() {
            line.extend(c.escape_default());
        } else {
            line.push(c);
        }
    }
    if line.len() > RECOVERY_LINE {
        line.truncate(line.floor_char_boundary(RECOVERY_LINE));
        line.push_str(" (cut)");
    }
    line
}

/// Sends one message for all targets and plans, because the queue of the log has few places. Each
/// entry is a line of its own with the whole prefix.
fn send_recovery(messages: &mut Vec<String>) {
    if !messages.is_empty() {
        let lines: Vec<String> = messages.drain(..).map(|m| recovery_line(&m)).collect();
        let text = lines.join("\nseawall-gatewayd: recovery: ");
        log::error(format_args!("recovery: {text}"));
    }
}

/// Sets the stop state that the scan of the record found. It writes one `outcome` line `unknown`
/// for each run of domains without one. Then it settles the unfinished fix actions, writes one
/// `outcome` line for each, and keeps the plans that stay open in the plan table. A line that cannot
/// be written ends the start: a gateway that started anyway would forget the unfinished actions.
fn recover(
    config: &Config,
    scan: recover::Scan,
    writer: &mut Writer,
    plans: &fix_flow::Table,
    messages: &RecoveryMessages,
) {
    if scan.stopped {
        plans.stop();
    }
    let mut write = |event: Event| {
        if let Err(e) = writer.append(&event) {
            fail(format_args!("cannot write the recovery to the record: {e}"));
        }
    };
    for run in scan.runs {
        let outputs = runs::unknown_outputs(&run);
        write(Event {
            version: VERSION,
            installation: config.installation.clone(),
            time: now(),
            corr: Some(run.id),
            kind: Kind::Outcome,
            component: Some("gateway".into()),
            target: run.target,
            action: Some(runs::RUN.into()),
            inputs: json!({}),
            outputs,
            state: Some(State::Unknown),
        });
    }
    if scan.open.is_empty() {
        return;
    }
    let resolution = with_ssh(&config.read_key, |ssh| {
        let mut live = LiveRecovery {
            config,
            scope: scope::load(&config.scope),
            machine: Machine::Named,
            ssh,
            executor_wait: EXECUTOR_START_WAIT,
            start: Instant::now(),
            file_errors: Vec::new(),
            tell: &mut |message| messages.lock().push(message),
        };
        recover::resolve(&scan.open, &mut live, RECOVERY_LIMITS)
    });
    // Before the lines: a line that cannot be written ends the start, and the reasons are then
    // printed first. One lock for the last entries and the send, so that a stop signal sends all of
    // them or none.
    let mut messages = messages.lock();
    messages.extend(
        resolution.unparsed.iter().map(|id| {
            format!("plan {id} is not kept: the gateway cannot restore it from the record")
        }),
    );
    send_recovery(&mut messages);
    drop(messages);
    for line in resolution.lines {
        write(Event {
            version: VERSION,
            installation: config.installation.clone(),
            time: now(),
            corr: Some(line.plan_id),
            kind: Kind::Outcome,
            component: Some("gateway".into()),
            target: line.target,
            action: Some(line.action.into()),
            // No caller asked for these lines.
            inputs: json!({ "op": "recover" }),
            outputs: line.outputs,
            state: Some(line.state),
        });
    }
    for (plan, state) in resolution.restore {
        plans.restore(plan, state);
    }
}

/// The limits of the recovery at start, of the steps after a failed apply in `fix_approve` and of
/// `fix_settle`. The
/// start of the gateway waits for the recovery, so a target or an executor that does not answer
/// holds the start for the time of one target at most, and never the next target.
///
/// The time of one target is the sum of the steps of one plan: the gate, the `cancel` and the reads
/// of `nonce` and `pending`. So a slow gate never cuts the time of the `cancel` below that of every
/// other request to the executor ([`EXECUTOR_SECONDS`](gateway::limits::EXECUTOR_SECONDS)). At a
/// start and in a `fix_settle`, a second plan of the same target gets what the first one left.
const RECOVERY_LIMITS: recover::Limits = recover::Limits {
    target: Duration::from_secs(gateway::limits::SETTLE_SECONDS),
    read: read::CALL_TIMEOUT,
    cancel: Duration::from_secs(gateway::limits::EXECUTOR_SECONDS),
};
/// How long one start of the gateway waits for the socket of the executor, all targets together.
/// At boot the executor can start listening after the gateway starts.
const EXECUTOR_START_WAIT: Duration = Duration::from_secs(10);

/// Checks that the library has checks in the profile `strict`, which holds every check. Without
/// one, a run and a `retest` would check nothing, and an empty `retest` reads as clean.
fn strict_profile(library: &Library) -> Result<(), String> {
    match library.profile("strict") {
        Some(checks) if !checks.is_empty() => Ok(()),
        _ => Err("the profile strict has no check".into()),
    }
}

/// Waits for one of the signals, which every thread blocks, and stops the gateway. Before the
/// gateway is ready there is nothing to write to the record, but the log gets what the recovery has
/// to say so far.
fn stop_on_signal(
    signals: &SigSet,
    gateway: &OnceLock<Arc<Gateway>>,
    recovery: &RecoveryMessages,
) -> ! {
    // There is no error to handle. `sigwait` returns its error number, and `SigSet::wait` looks for
    // -1 only, so it never gives an `Err`. The set is fixed and valid, so `sigwait` has no error.
    let _ = signals.wait();
    // What is left for the waits for standard error. The writes of the counts do not use it up.
    let mut wait = LOG_WAIT;
    // Held to the end of the process, so a recovery that still runs cannot end during the wait.
    let mut messages = recovery.lock();
    if gateway.get().is_none() {
        send_recovery(&mut messages);
        let start = Instant::now();
        log::wait(wait);
        wait = wait.saturating_sub(start.elapsed());
    }
    // A start whose recovery had ended can be ready by now.
    match gateway.get() {
        Some(gateway) => gateway.stop(wait),
        None => process::exit(0),
    }
}

/// Accepts the connections and serves each in a thread of its own. It never returns.
///
/// The loop itself only reads the user id with `uid_of` and takes a lookup place. `identify` can take
/// long, so it runs in the thread of the connection. Every connection gets a fresh lookup.
fn accept(
    gateway: &Arc<Gateway>,
    places: &Places,
    listener: &UnixListener,
    uid_of: impl Fn(&UnixStream) -> nix::Result<u32>,
    identify: impl Fn(u32) -> Found + Send + Sync + 'static,
) -> ! {
    let identify = Arc::new(identify);
    loop {
        let stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(e) => {
                log::error(format_args!("accepting a connection: {e}"));
                thread::sleep(ACCEPT_PAUSE);
                continue;
            }
        };
        let uid = match uid_of(&stream) {
            Ok(uid) => uid,
            Err(e) => {
                log::error(format_args!(
                    "reading the caller's user from the socket: {e}"
                ));
                continue;
            }
        };
        let place = match places.arrive(uid) {
            Ok(place) => place,
            Err(last_role) => {
                if last_role.is_none() {
                    gateway.count_closed();
                }
                continue;
            }
        };
        let (gateway, identify) = (Arc::clone(gateway), Arc::clone(&identify));
        let spawned = thread::Builder::new().spawn(move || {
            let Found { caller, certain } = identify(uid);
            let Some(place) = place.with_role(caller.role, certain) else {
                if caller.role.is_none() {
                    gateway.count_closed();
                }
                // Moved here, so the connection closes after it is counted.
                drop(stream);
                return;
            };
            if place.is_stop() {
                gateway.serve_stop(stream, &caller);
            } else {
                gateway.serve(stream, &caller);
            }
        });
        // On an error the closure is dropped, with the stream and the place, so the connection
        // closes and the place is free again.
        if let Err(e) = spawned {
            log::error(format_args!("starting a connection thread: {e}"));
        }
    }
}

fn main() {
    let config = match parse_args(std::env::args().skip(1)) {
        Ok(config) => config,
        Err(e) => {
            log::error(format_args!("{e}\n{USAGE}"));
            log::wait(LOG_WAIT);
            process::exit(2);
        }
    };
    // A wrong value ends the start before the gateway makes a file or reads the time.
    #[cfg(feature = "test-faults")]
    if let Err(e) = clock::set_from_env() {
        fail(e);
    }
    // The threads that start from here on inherit the mask, so only the thread that waits for the
    // two signals takes them.
    let signals = SigSet::from_iter([Signal::SIGTERM, Signal::SIGINT]);
    if let Err(e) = signals.thread_block() {
        fail(format_args!("blocking the stop signals: {e}"));
    }
    if let Err(e) = log::start() {
        fail(format_args!("starting the thread of the log: {e}"));
    }
    let ready = Arc::new(OnceLock::new());
    let recovery = Arc::new(RecoveryMessages::default());
    let (for_stop, to_say) = (Arc::clone(&ready), Arc::clone(&recovery));
    let spawned =
        thread::Builder::new().spawn(move || stop_on_signal(&signals, &for_stop, &to_say));
    if let Err(e) = spawned {
        fail(format_args!("starting the thread of the stop signals: {e}"));
    }
    // The lock comes before the open, so a second gateway never truncates a line that the first
    // one is writing, and the record opens before the socket binds. Both use the same open folder,
    // so another folder that comes to the path cannot part them.
    let folder = evidence::open_folder(&config.record)
        .unwrap_or_else(|e| fail(format_args!("opening the record: {e}")));
    let _lock = lock_record(&config.record, &folder).unwrap_or_else(|e| fail(e));
    let mut writer = Writer::open_in(&config.record, folder, RECORD_FILE_BYTES)
        .unwrap_or_else(|e| fail(format_args!("opening the record: {e}")));
    let library = Library::built_in()
        .unwrap_or_else(|e| fail(format_args!("the built-in check library: {e}")));
    if let Err(e) = strict_profile(&library) {
        fail(format_args!("the built-in check library: {e}"));
    }
    let outside = outside_checks(&library)
        .unwrap_or_else(|e| fail(format_args!("the built-in outside checks: {e}")));
    let found = startup::read(&config.record, config.no_domains(), &library)
        .unwrap_or_else(|e| fail(format_args!("cannot read the record: {e}")));
    if found.last != writer.fingerprint() {
        fail("cannot read the record: another record came into its place during the start");
    }
    content::sweep(&config.content);
    // Recovery ends before the socket binds, so no request runs before it.
    let plans = fix_flow::Table::default();
    recover(&config, found.scan, &mut writer, &plans, &recovery);
    let mut gateway = Gateway::new(
        config,
        library,
        outside,
        writer,
        plans,
        found.approvals,
        found.domains,
    );
    gateway.declines = Mutex::new(found.declines);
    let gateway = Arc::new(gateway);
    // The import ends before the socket binds too, so the first request finds the data.
    if let Err(e) = gateway.import_at_start(found.recorded) {
        fail(e);
    }
    // Both come before the socket binds, so no request is counted that they would miss.
    let for_counts = Arc::clone(&gateway);
    if let Err(e) = thread::Builder::new().spawn(move || for_counts.write_counts()) {
        fail(format_args!("starting the thread of the counts: {e}"));
    }
    let _ = ready.set(Arc::clone(&gateway));
    let places = Places::default();
    let for_members = Arc::clone(&gateway);
    enter_members(
        &places,
        [
            gateway.config.operators_group.clone(),
            gateway.config.approvers_group.clone(),
        ],
        |group| member_names(&group),
        move |name| identify_member(&name, &for_members.config),
        MEMBERS_WAIT,
    );
    let listener = bind(&gateway.config.socket);
    let for_callers = Arc::clone(&gateway);
    accept(&gateway, &places, &listener, peer_uid, move |uid| {
        identify(uid, &for_callers.config)
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::{HashMap, HashSet};
    use std::os::fd::AsRawFd;
    use std::sync::atomic::{AtomicBool, AtomicU32};

    use nix::fcntl::{FcntlArg, FdFlag, fcntl};
    use nix::sys::socket::{AddressFamily, SockFlag, SockType, UnixAddr, connect, socket};
    use russh::keys::ssh_key::LineEnding;

    use super::*;
    use crate::health::clock;
    use crate::health::ssh_server::{Replies, Reply, SshServer, helper_checksum, random_key};
    use crate::places::Kind as PlaceKind;

    /// The gate and both reads can take their whole time, and the `cancel` still has all of its own.
    #[test]
    fn the_recovery_and_the_settlement_leave_the_cancel_its_whole_time() {
        let limits = RECOVERY_LIMITS;
        assert!(limits.target >= limits.read * 3 + limits.cancel);
    }

    const CUR_X86: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const CUR_ARM: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const PREV_X86: &str = "3333333333333333333333333333333333333333333333333333333333333333";
    const PREV_ARM: &str = "4444444444444444444444444444444444444444444444444444444444444444";
    const OTHER: &str = "5555555555555555555555555555555555555555555555555555555555555555";

    fn test_sums() -> HelperSums {
        HelperSums::parse(
            &format!("{CUR_X86}  seawall-helper-x86_64\n{CUR_ARM}  seawall-helper-aarch64\n"),
            &format!("{PREV_X86}  seawall-helper-x86_64\n{PREV_ARM}  seawall-helper-aarch64\n"),
        )
        .unwrap()
    }

    fn test_target() -> scope::Target {
        scope::Target {
            name: "web-1".into(),
            host: "192.0.2.1".into(),
            port: 22,
            host_key: russh::keys::PublicKey::from_openssh(
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJJMxwkNMB5ymiGms7byjP5enLOf1/+LHWnDXBMI/E8S",
            )
            .unwrap(),
            profile: "baseline".into(),
            scan_exclude: Vec::new(),
        }
    }

    #[test]
    fn the_lock_is_in_the_folder_that_is_open() {
        let tmp = std::env::temp_dir().join(format!("gwu-{}-lock", process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let (dir, moved) = (tmp.join("record"), tmp.join("moved"));
        let folder = evidence::open_folder(&dir).unwrap();
        fs::rename(&dir, &moved).unwrap();
        fs::create_dir(&dir).unwrap();

        let lock = lock_record(&dir, &folder).unwrap();
        assert!(moved.join("gateway.lock").exists());
        assert!(!dir.join("gateway.lock").exists());
        // A child process that inherits the file keeps the lock after the gateway ended.
        let flags = fcntl(&*lock, FcntlArg::F_GETFD).unwrap();
        assert!(FdFlag::from_bits_retain(flags).contains(FdFlag::FD_CLOEXEC));

        assert_eq!(lock_record(&dir, &folder).unwrap_err(), "record in use");
        drop(lock);
        lock_record(&dir, &folder).unwrap();
        fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn a_current_helper_passes_every_use() {
        let sums = test_sums();
        for installed in [CUR_X86, CUR_ARM] {
            for use_ in [GateUse::Read, GateUse::FixPlan] {
                assert_eq!(
                    helper_decision(&sums, installed, use_),
                    HelperDecision::Pass {
                        previous: false,
                        matched: sums.matches(installed),
                    },
                    "{installed} {use_:?}"
                );
            }
        }
    }

    #[test]
    fn a_previous_helper_passes_reads_and_refuses_fix_plan() {
        let sums = test_sums();
        // `scope_check`, `check`, `retest` and the recovery read of `pending` all run the gate
        // as a read.
        for installed in [PREV_X86, PREV_ARM] {
            assert_eq!(
                helper_decision(&sums, installed, GateUse::Read),
                HelperDecision::Pass {
                    previous: true,
                    matched: sums.matches(installed),
                }
            );
        }
        assert_eq!(
            helper_decision(&sums, PREV_ARM, GateUse::FixPlan),
            HelperDecision::Refuse {
                reason: "helper_too_old",
                matched: SumMatch::Previous(Arch::Aarch64),
            }
        );
    }

    #[test]
    fn an_unknown_helper_is_refused_with_no_matched_line() {
        let sums = test_sums();
        for use_ in [GateUse::Read, GateUse::FixPlan] {
            for installed in [OTHER, "not hex", ""] {
                assert_eq!(
                    helper_decision(&sums, installed, use_),
                    HelperDecision::Refuse {
                        reason: "helper_checksum_mismatch",
                        matched: SumMatch::Unknown,
                    }
                );
            }
        }
        // With no previous line, as before the first release, a previous checksum is unknown.
        let no_previous = HelperSums {
            previous: Default::default(),
            ..test_sums()
        };
        assert_eq!(
            helper_decision(&no_previous, PREV_X86, GateUse::Read),
            HelperDecision::Refuse {
                reason: "helper_checksum_mismatch",
                matched: SumMatch::Unknown,
            }
        );
    }

    #[test]
    fn the_gate_marks_a_previous_helper_for_a_read() {
        let target = test_target();
        let gate = gate_outcome(&target, Ok(PREV_X86.into()), GateUse::Read, &test_sums());
        let Gate::Passed { entry, previous } = gate else {
            panic!("the read did not pass");
        };
        assert!(previous);
        assert!(matches!(entry.kind, Kind::Check));
        assert_eq!(
            entry.outputs,
            json!({
                "host_key": scope::fingerprint(&target.host_key),
                "helper_checksum": PREV_X86,
                "expected": expected_sums(),
                "helper_arch": "x86_64",
                "helper_version": "previous",
            })
        );
        let gate = gate_outcome(&target, Ok(CUR_ARM.into()), GateUse::Read, &test_sums());
        let Gate::Passed { entry, previous } = gate else {
            panic!("the read did not pass");
        };
        assert!(!previous);
        assert_eq!(entry.outputs["helper_arch"], "aarch64");
        assert_eq!(entry.outputs["helper_version"], "current");
    }

    #[test]
    fn fix_plan_on_a_previous_helper_is_refused_with_helper_too_old() {
        let target = test_target();
        let gate = gate_outcome(&target, Ok(PREV_X86.into()), GateUse::FixPlan, &test_sums());
        let Gate::Stopped {
            entry,
            state,
            reason,
        } = gate
        else {
            panic!("fix_plan passed a previous helper");
        };
        assert!(matches!(entry.kind, Kind::Refusal));
        assert_eq!(entry.target.as_deref(), Some("web-1"));
        assert!(entry.state.is_none());
        assert_eq!(
            entry.outputs,
            json!({
                "reason": "helper_too_old",
                "expected": expected_sums(),
                "helper_arch": "x86_64",
                "helper_version": "previous",
                "installed": PREV_X86,
            })
        );
        assert_eq!((state, reason), ("refused", "helper_too_old"));
        let response = gate_stopped_response("web-1", state, reason, "fp");
        assert_eq!(
            response,
            json!({
                "ok": false,
                "error": "not_a_finding",
                "lines": [{
                    "target": "web-1",
                    "check": null,
                    "state": "refused",
                    "reason": "helper_too_old",
                    "items": [],
                    "results": [],
                    "fingerprint": "fp",
                }],
                "fingerprint": "fp",
            })
        );
    }

    #[test]
    fn the_gate_refuses_an_unknown_helper_with_every_line() {
        let target = test_target();
        let gate = gate_outcome(&target, Ok(OTHER.into()), GateUse::FixPlan, &test_sums());
        let Gate::Stopped { entry, reason, .. } = gate else {
            panic!("an unknown helper passed");
        };
        assert_eq!(reason, "helper_checksum_mismatch");
        assert_eq!(
            entry.outputs,
            json!({
                "reason": "helper_checksum_mismatch",
                "expected": expected_sums(),
                "helper_arch": "none",
                "helper_version": "none",
                "installed": OTHER,
            })
        );
        // With no previous line, as before the first release, `previous` is an empty object.
        let no_previous = HelperSums {
            previous: Default::default(),
            ..test_sums()
        };
        let gate = gate_outcome(&target, Ok(OTHER.into()), GateUse::Read, &no_previous);
        let Gate::Stopped { entry, .. } = gate else {
            panic!("an unknown helper passed");
        };
        assert_eq!(
            entry.outputs["expected"],
            json!({"current": {"x86_64": CUR_X86, "aarch64": CUR_ARM}, "previous": {}})
        );
    }

    /// The two errors have one reason, and the page may say that a server gives no answer only for the
    /// first.
    #[test]
    fn only_a_server_that_sent_nothing_back_has_no_answer_in_its_line() {
        let target = test_target();
        let detail = || "no connection within 10 seconds".to_string();
        let mut expected = json!({"reason": "unreachable", "detail": detail(), "no_answer": true});
        for error in [
            ReadError::NoAnswer(detail()),
            ReadError::Unreachable(detail()),
        ] {
            let gate = gate_outcome(&target, Err(error), GateUse::Read, &test_sums());
            let Gate::Stopped { entry, .. } = gate else {
                panic!("a failed read passed");
            };
            assert_eq!(entry.outputs, expected);
            expected.as_object_mut().unwrap().remove("no_answer");
        }
    }

    /// The `expected` gate field of `test_sums`.
    fn expected_sums() -> Value {
        json!({
            "current": {"x86_64": CUR_X86, "aarch64": CUR_ARM},
            "previous": {"x86_64": PREV_X86, "aarch64": PREV_ARM},
        })
    }

    #[test]
    fn a_failed_lookup_that_could_change_the_role_makes_it_uncertain() {
        let (operator, approver) = (Some(Role::Operator), Some(Role::Approver));
        // `None` is a group whose lookup failed.
        for (in_operators, in_approvers, role, certain) in [
            (Some(false), Some(false), None, true),
            (Some(true), Some(false), operator, true),
            (None, Some(true), approver, true),
            (Some(true), None, operator, false),
            (Some(false), None, None, false),
            (None, Some(false), None, false),
            (None, None, None, false),
        ] {
            assert_eq!(
                role_read(in_operators, in_approvers),
                (role, certain),
                "{in_operators:?} {in_approvers:?}"
            );
        }
    }

    #[test]
    fn roles_allow_their_operations() {
        for op in OPERATIONS {
            assert!(allows(Role::Approver, op), "{op}");
            let approver_only = matches!(
                op,
                "fix_approve"
                    | "fix_decline"
                    | "fix_reverse"
                    | "resume"
                    | "check_approve"
                    | "check_withdraw"
            );
            assert_eq!(allows(Role::Operator, op), !approver_only, "{op}");
        }
    }

    fn complete(s: &str) -> Line {
        Line::Complete(s.as_bytes().to_vec())
    }

    #[test]
    fn refusal_reasons_come_in_order() {
        let long = Line::TooLong(vec![b'{'; MAX_LINE + 1]);
        let op = Some(Role::Operator);
        let ap = Some(Role::Approver);
        let digest = "a".repeat(64);
        let decline = |reason: Value, digest: &str| {
            let request = json!({
                "op": "fix_decline",
                "plan_id": "p1",
                "reason": reason,
                "commands_sha256": digest,
            });
            complete(&request.to_string())
        };
        let cases = [
            (&long, ap, "line_too_long"),
            (&long, None, "line_too_long"),
            (&complete("not json"), None, "no_role"),
            (&complete(r#"{"op":"status"}"#), None, "no_role"),
            (&complete("not json"), op, "malformed_request"),
            (&complete("[1]"), op, "malformed_request"),
            (&complete(r#"{"op":1}"#), op, "malformed_request"),
            (&complete(""), op, "malformed_request"),
            (&Line::Complete(vec![0xff, b'{']), op, "malformed_request"),
            (&complete(r#"{"op":"fly"}"#), op, "unknown_operation"),
            (&complete(r#"{"op":"fly"}"#), ap, "unknown_operation"),
            (&complete(r#"{"op":"fix_approve"}"#), op, "not_allowed"),
            (&complete(r#"{"op":"fix_reverse"}"#), op, "not_allowed"),
            (&complete(r#"{"op":"resume"}"#), op, "not_allowed"),
            (&complete(r#"{"op":"fix_settle"}"#), op, "malformed_request"),
            (
                &complete(r#"{"op":"fix_settle","target":null}"#),
                ap,
                "malformed_request",
            ),
            (&complete(r#"{"op":"fix_settle"}"#), None, "no_role"),
            (
                &complete(r#"{"op":"evidence_export"}"#),
                op,
                "not_available",
            ),
            (&complete(r#"{"op":"domain_add"}"#), None, "no_role"),
            (&complete(r#"{"op":"domain_prove"}"#), None, "no_role"),
            (&complete(r#"{"op":"domain_daily"}"#), None, "no_role"),
            (&complete(r#"{"op":"discover"}"#), None, "no_role"),
            (&complete(r#"{"op":"domain_add"}"#), op, "malformed_request"),
            (
                &complete(r#"{"op":"domain_add","domain":"example.org"}"#),
                op,
                "malformed_request",
            ),
            (
                &complete(r#"{"op":"domain_add","domain":"example.org","proof":"http"}"#),
                op,
                "malformed_request",
            ),
            (
                &complete(r#"{"op":"domain_add","domain":1,"proof":"file"}"#),
                op,
                "malformed_request",
            ),
            (
                &complete(r#"{"op":"domain_add","domain":"example.org","proof":"file"}"#),
                op,
                "not_available",
            ),
            (
                &complete(r#"{"op":"domain_prove","proof":"dns"}"#),
                op,
                "malformed_request",
            ),
            (
                &complete(r#"{"op":"domain_prove","domain":null}"#),
                ap,
                "malformed_request",
            ),
            (&complete(r#"{"op":"discover"}"#), op, "malformed_request"),
            (
                &complete(r#"{"op":"discover","domain":1}"#),
                ap,
                "malformed_request",
            ),
            // The other operations on a domain are not built yet.
            (
                &complete(r#"{"op":"domain_authorise","domain":"example.org"}"#),
                ap,
                "unknown_operation",
            ),
            (
                &complete(r#"{"op":"fix_approve"}"#),
                ap,
                "malformed_request",
            ),
            (
                &complete(r#"{"op":"fix_approve","plan_id":5}"#),
                ap,
                "malformed_request",
            ),
            (
                &complete(r#"{"op":"fix_reverse"}"#),
                ap,
                "malformed_request",
            ),
            (
                &decline(json!("a".repeat(601)), &digest),
                ap,
                "malformed_request",
            ),
            (
                &decline(json!("a\u{1b}[2K"), &digest),
                ap,
                "malformed_request",
            ),
            (
                &decline(json!("a\u{202e}b"), &digest),
                ap,
                "malformed_request",
            ),
            (
                &decline(json!("a\u{a0}b"), &digest),
                ap,
                "malformed_request",
            ),
            (
                &decline(json!("a\u{2800}b"), &digest),
                ap,
                "malformed_request",
            ),
            (&decline(Value::Null, "abc"), ap, "malformed_request"),
            (&complete(r#"{"op":"plan_show"}"#), op, "malformed_request"),
            (
                &complete(r#"{"op":"plan_show","plan_id":1}"#),
                ap,
                "malformed_request",
            ),
            (
                &complete(r#"{"op":"plan_show","plan_id":"p1"}"#),
                None,
                "no_role",
            ),
            (&complete(r#"{"op":"fix_plan"}"#), op, "malformed_request"),
            (
                &complete(r#"{"op":"fix_plan","target":"web-1"}"#),
                op,
                "malformed_request",
            ),
            (
                &complete(r#"{"op":"fix_plan","check":"ssh-password-login"}"#),
                op,
                "malformed_request",
            ),
            (
                &complete(r#"{"op":"fix_plan","target":"web-1","check":1}"#),
                ap,
                "malformed_request",
            ),
            (
                &complete(r#"{"op":"fix_plan","target":"web-1","check":"c","argument":8080}"#),
                op,
                "malformed_request",
            ),
            (&complete(r#"{"op":"fix_plan"}"#), None, "no_role"),
            (&complete(r#"{"op":"stop"}"#), None, "no_role"),
            (&complete(r#"{"op":"resume"}"#), None, "no_role"),
            (&complete(r#"{"op":"status"}"#), ap, "not_available"),
            (
                &complete(r#"{"op":"status","target":"web-1"}"#),
                op,
                "not_available",
            ),
            (
                &complete(r#"{"op":"status","corr":5}"#),
                op,
                "malformed_request",
            ),
            (
                &complete(r#"{"op":"status","corr":null}"#),
                ap,
                "malformed_request",
            ),
            (
                &complete(r#"{"op":"status","corr":"r1","results":"yes"}"#),
                op,
                "malformed_request",
            ),
            (
                &complete(r#"{"op":"status","corr":"r1","results":true}"#),
                op,
                "malformed_request",
            ),
            (
                &complete(r#"{"op":"status","corr":"r1","results":true,"target":3}"#),
                op,
                "malformed_request",
            ),
            (&complete(r#"{"op":"status","corr":"r1"}"#), None, "no_role"),
            (
                &complete(r#"{"op":"check","profile":5}"#),
                op,
                "malformed_request",
            ),
            (
                &complete(r#"{"op":"check","target":"web-1","profile":null}"#),
                ap,
                "malformed_request",
            ),
            (&complete(r#"{"op":"scope_check"}"#), None, "no_role"),
            (
                &complete(r#"{"op":"scope_check","target":5}"#),
                op,
                "malformed_request",
            ),
            (
                &complete(r#"{"op":"scope_check","target":null}"#),
                ap,
                "malformed_request",
            ),
            (&complete(r#"{"op":"report"}"#), None, "no_role"),
            (
                &complete(r#"{"op":"report","target":5}"#),
                op,
                "malformed_request",
            ),
            (
                &complete(r#"{"op":"report","target":null}"#),
                ap,
                "malformed_request",
            ),
            (&complete(r#"{"op":"check"}"#), None, "no_role"),
            (&complete(r#"{"op":"draft_add"}"#), None, "no_role"),
            (&complete(r#"{"op":"draft_add"}"#), op, "malformed_request"),
            (
                &complete(r#"{"op":"draft_add","text":5}"#),
                ap,
                "malformed_request",
            ),
            (&complete(r#"{"op":"check_approve"}"#), op, "not_allowed"),
            (
                &complete(r#"{"op":"check_approve"}"#),
                ap,
                "malformed_request",
            ),
            (
                &complete(r#"{"op":"check_approve","digest":5}"#),
                ap,
                "malformed_request",
            ),
            (&complete(r#"{"op":"check_withdraw"}"#), op, "not_allowed"),
            (
                &complete(r#"{"op":"check_withdraw"}"#),
                ap,
                "malformed_request",
            ),
            (
                &complete(r#"{"op":"check_withdraw","id":null}"#),
                ap,
                "malformed_request",
            ),
            (
                &complete(r#"{"op":"check","target":5}"#),
                op,
                "malformed_request",
            ),
            (
                &complete(r#"{"op":"check","target":null}"#),
                ap,
                "malformed_request",
            ),
        ];
        for (line, role, reason) in cases {
            assert_eq!(
                decide(line, role).verdict,
                Verdict::Refuse(reason),
                "{line:?} {role:?}"
            );
        }
    }

    #[test]
    fn a_draft_add_carries_its_text_and_source() {
        let source = json!({
            "kind": "osv",
            "sha256": "a".repeat(64),
            "osv_id": "DSA-1-1",
            "map": { "src": ["bin-1", "bin-2"], "other": [] },
        });
        for role in [Role::Operator, Role::Approver] {
            for (sent, kept) in [
                (None, None),
                (Some(Value::Null), None),
                (Some(source.clone()), Some(source.clone())),
            ] {
                let mut request = json!({ "op": "draft_add", "text": "a secret", "x": 1 });
                if let Some(sent) = sent {
                    request["source"] = sent;
                }
                let decision = decide(&complete(&request.to_string()), Some(role));
                assert_eq!(
                    decision.verdict,
                    Verdict::DraftAdd {
                        text: "a secret".into(),
                        source: kept,
                    }
                );
                request.as_object_mut().unwrap().remove("text");
                assert_eq!(decision.request, request);
            }
        }
        // Each other form of the source is refused.
        let mut bad = vec![json!("osv"), json!([]), json!({}), json!(false)];
        for (key, value) in [
            ("kind", json!("cve")),
            ("sha256", json!("A".repeat(64))),
            ("sha256", json!("a".repeat(63))),
            ("osv_id", json!("")),
            ("osv_id", json!(5)),
            ("map", json!([])),
            ("map", json!({ "src": "bin" })),
            ("map", json!({ "src": [5] })),
            ("extra", json!(null)),
        ] {
            let mut source = source.clone();
            source[key] = value;
            bad.push(source);
        }
        for key in ["kind", "sha256", "osv_id", "map"] {
            let mut source = source.clone();
            source.as_object_mut().unwrap().remove(key);
            bad.push(source);
        }
        for source in bad {
            let request = json!({ "op": "draft_add", "text": "a", "source": source });
            assert_eq!(
                decide(&complete(&request.to_string()), Some(Role::Operator)).verdict,
                Verdict::Refuse("malformed_request"),
                "{source}"
            );
        }
    }

    #[test]
    fn no_decision_keeps_the_text_of_an_object() {
        for (request, role) in [
            // A misspelled operation, one of another type and one that takes no text.
            (
                r#"{"op":"draft_ad","text":"a secret"}"#,
                Some(Role::Operator),
            ),
            (
                r#"{"op":["draft_add"],"text":"a secret"}"#,
                Some(Role::Operator),
            ),
            (r#"{"text":"a secret"}"#, Some(Role::Operator)),
            (r#"{"op":"resume","text":"a secret"}"#, Some(Role::Operator)),
            (
                r#"{"op":"draft_add","text":["a secret"]}"#,
                Some(Role::Operator),
            ),
            (
                r#"{"op":"draft_add","text":"a secret","source":5}"#,
                Some(Role::Operator),
            ),
        ] {
            let decision = decide(&complete(request), role);
            assert!(matches!(decision.verdict, Verdict::Refuse(_)));
            let mut kept: Value = serde_json::from_str(request).unwrap();
            kept.as_object_mut().unwrap().remove("text");
            assert_eq!(decision.request, kept);
            assert_eq!(decision.unread, None);
        }
    }

    #[test]
    fn a_request_without_a_role_keeps_only_its_length_and_digest() {
        for request in [
            r#"{"op":"draft_add","text":"a secret"}"#,
            r#"{"op":"status","x":"a marker"}"#,
            r#"{"op":"a marker"}"#,
            "{}",
        ] {
            let decision = decide(&complete(request), None);
            assert_eq!(decision, Decision::unread("no_role", request.as_bytes()));
            assert_eq!(decision.action, None);
            assert_eq!(decision.request, Value::Null);
            let digest = content::digest(request.as_bytes());
            let unread = json!({ "bytes": request.len(), "sha256": digest });
            assert_eq!(decision.unread, Some(unread));
        }
    }

    #[test]
    fn a_line_that_is_not_an_object_keeps_its_length_and_digest() {
        let mut lines: Vec<Line> = [
            r#"{"op":"draft_add","text":"a secret""#,
            r#"{"op":"draft_add","text":"a secret \q"}"#,
            r#"["draft_add","a secret"]"#,
            r#""a secret""#,
            "null",
            "",
        ]
        .map(complete)
        .into();
        lines.push(Line::Complete(
            b"{\"op\":\"draft_add\",\"text\":\"a secret \xff\"}".to_vec(),
        ));
        lines.push(Line::TooLong(vec![b'a'; MAX_LINE + 1]));
        for line in lines {
            let (Line::Complete(bytes) | Line::TooLong(bytes)) = &line;
            let unread = json!({ "bytes": bytes.len(), "sha256": content::digest(bytes) });
            for role in [None, Some(Role::Operator)] {
                let decision = decide(&line, role);
                assert!(matches!(decision.verdict, Verdict::Refuse(_)));
                assert_eq!(decision.action, None);
                assert_eq!(decision.request, Value::Null);
                assert_eq!(decision.unread.as_ref(), Some(&unread), "{line:?}");
            }
        }
    }

    #[test]
    fn check_approve_and_check_withdraw_carry_their_field() {
        let verdict = |request: &str| decide(&complete(request), Some(Role::Approver)).verdict;
        assert_eq!(
            verdict(r#"{"op":"check_approve","digest":"any text"}"#),
            Verdict::CheckApprove("any text".into())
        );
        assert_eq!(
            verdict(r#"{"op":"check_withdraw","id":"a"}"#),
            Verdict::CheckWithdraw("a".into())
        );
    }

    #[test]
    fn scope_check_runs_for_both_roles() {
        for role in [Role::Operator, Role::Approver] {
            assert_eq!(
                decide(&complete(r#"{"op":"scope_check"}"#), Some(role)).verdict,
                Verdict::ScopeCheck(None)
            );
            assert_eq!(
                decide(
                    &complete(r#"{"op":"scope_check","target":"web-1"}"#),
                    Some(role)
                )
                .verdict,
                Verdict::ScopeCheck(Some("web-1".into()))
            );
        }
    }

    #[test]
    fn report_runs_for_both_roles() {
        for role in [Role::Operator, Role::Approver] {
            for (line, name) in [
                (r#"{"op":"report"}"#, None),
                (r#"{"op":"report","target":"web-1"}"#, Some("web-1".into())),
            ] {
                assert_eq!(
                    decide(&complete(line), Some(role)).verdict,
                    Verdict::Report(name)
                );
            }
        }
    }

    #[test]
    fn check_runs_for_both_roles() {
        for role in [Role::Operator, Role::Approver] {
            assert_eq!(
                decide(&complete(r#"{"op":"check"}"#), Some(role)).verdict,
                Verdict::Check {
                    target: None,
                    profile: None
                }
            );
            assert_eq!(
                decide(&complete(r#"{"op":"check","target":"web-1"}"#), Some(role)).verdict,
                Verdict::Check {
                    target: Some("web-1".into()),
                    profile: None
                }
            );
            assert_eq!(
                decide(
                    &complete(r#"{"op":"check","target":"web-1","profile":"strict"}"#),
                    Some(role)
                )
                .verdict,
                Verdict::Check {
                    target: Some("web-1".into()),
                    profile: Some("strict".into())
                }
            );
            // A profile name that no profile has is the gateway's refusal, after the scope file.
            assert_eq!(
                decide(
                    &complete(r#"{"op":"check","profile":"custom"}"#),
                    Some(role)
                )
                .verdict,
                Verdict::Check {
                    target: None,
                    profile: Some("custom".into())
                }
            );
        }
    }

    #[test]
    fn status_of_a_run_carries_its_fields() {
        let status = |line: &str| decide(&complete(line), Some(Role::Operator)).verdict;
        assert_eq!(
            status(r#"{"op":"status","corr":"r0123456789abcdef"}"#),
            Verdict::Status {
                corr: "r0123456789abcdef".into(),
                results: false,
                target: None,
                from: 0,
            }
        );
        assert_eq!(
            status(r#"{"op":"status","corr":"r1","results":true,"target":"web-1"}"#),
            Verdict::Status {
                corr: "r1".into(),
                results: true,
                target: Some("web-1".into()),
                from: 0,
            }
        );
        // A target without results asks for no lines.
        assert_eq!(
            status(r#"{"op":"status","corr":"r1","results":false,"target":"web-1"}"#),
            Verdict::Status {
                corr: "r1".into(),
                results: false,
                target: None,
                from: 0,
            }
        );
        assert_eq!(
            decide(
                &complete(r#"{"op":"status","corr":"r1"}"#),
                Some(Role::Approver)
            )
            .verdict,
            Verdict::Status {
                corr: "r1".into(),
                results: false,
                target: None,
                from: 0,
            }
        );
        let from = |from: usize| Verdict::Status {
            corr: "r1".into(),
            results: true,
            target: Some("web-1".into()),
            from,
        };
        for (text, index) in [("0", 0), ("12", 12)] {
            let line = format!(
                r#"{{"op":"status","corr":"r1","results":true,"target":"web-1","from":{text}}}"#
            );
            assert_eq!(status(&line), from(index));
        }
        for bad in ["-1", "1.5", "\"1\"", "null", "99999999999999999999"] {
            let line = format!(
                r#"{{"op":"status","corr":"r1","results":true,"target":"web-1","from":{bad}}}"#
            );
            assert_eq!(status(&line), Verdict::Refuse("malformed_request"), "{bad}");
        }
        // An index without results.
        for line in [
            r#"{"op":"status","corr":"r1","from":0}"#,
            r#"{"op":"status","corr":"r1","results":false,"target":"web-1","from":1}"#,
        ] {
            assert_eq!(status(line), Verdict::Refuse("malformed_request"), "{line}");
        }
    }

    /// The entries on the page from `from` on with this limit, and its `next`.
    fn page_of(entries: &[Value], from: usize, limit: usize) -> (Vec<Value>, Option<usize>) {
        let mut page = Page::new(from, limit);
        for entry in entries {
            // The gateway builds an entry only for a page that is open.
            page.add(page.is_open().then(|| entry.clone()));
        }
        assert_eq!(page.lines, entries.len());
        let next = page.next();
        (page.entries, next)
    }

    #[test]
    fn a_page_ends_before_the_line_that_would_take_it_over_the_limit() {
        // An entry of `n` bytes in JSON.
        let entry = |n: usize| json!("x".repeat(n - 2));
        let entries = [entry(10), entry(20), entry(30), entry(5)];
        // Three entries and two commas take 62 bytes: the exact size, one byte less and one more.
        assert_eq!(page_of(&entries, 0, 62), (entries[..3].to_vec(), Some(3)));
        assert_eq!(page_of(&entries, 0, 61), (entries[..2].to_vec(), Some(2)));
        assert_eq!(page_of(&entries, 0, 63), (entries[..3].to_vec(), Some(3)));
        assert_eq!(page_of(&entries, 0, 67), (entries[..3].to_vec(), Some(3)));
        assert_eq!(page_of(&entries, 0, 68), (entries.to_vec(), None));
        // The later entry of 5 bytes would fit on the first page, and does not jump the queue.
        assert_eq!(page_of(&entries, 0, 40), (entries[..2].to_vec(), Some(2)));
        // An entry over the limit alone is a page of its own, at each place.
        assert_eq!(page_of(&entries, 2, 29), (entries[2..3].to_vec(), Some(3)));
        assert_eq!(page_of(&entries, 0, 9), (entries[..1].to_vec(), Some(1)));
        // The last line ends the pages.
        assert_eq!(page_of(&entries, 3, 9), (entries[3..].to_vec(), None));
        // A target with no line has an empty first page and no other.
        assert_eq!(page_of(&[], 0, 9), (Vec::new(), None));
        assert!(Page::new(0, 9).is_there());
        assert!(!Page::new(1, 9).is_there());
        // The pages give every entry once, whatever the limit is.
        for limit in 1..80 {
            let (mut all, mut from) = (Vec::new(), Some(0));
            while let Some(index) = from {
                let (page, next) = page_of(&entries, index, limit);
                all.extend(page);
                from = next;
            }
            assert_eq!(all, entries, "{limit}");
        }
    }

    #[test]
    fn a_read_line_keeps_a_value_up_to_16_kib() {
        let key = ReadKey {
            fact: Fact::PackageVersion,
            words: vec!["openssl".into()],
        };
        let short = read_outputs(&key, Ok("3.0.0"));
        assert_eq!(
            short,
            json!({"fact": "package_version", "argument": "openssl", "status": "complete", "value": "3.0.0"})
        );
        let exact = "x".repeat(check_flow::WHOLE_VALUE_BYTES);
        assert_eq!(read_outputs(&key, Ok(&exact))["value"], exact);
        // A value over 16 KiB keeps its head, cut at a character boundary, its size and hash.
        let long = format!(
            "{}é{}",
            "a".repeat(check_flow::WHOLE_VALUE_BYTES - 1),
            "b".repeat(10)
        );
        let outputs = read_outputs(&key, Ok(&long));
        assert!(outputs.get("value").is_none(), "{outputs}");
        assert_eq!(outputs["status"], "complete");
        assert_eq!(
            outputs["value_head"],
            "a".repeat(check_flow::WHOLE_VALUE_BYTES - 1)
        );
        assert_eq!(outputs["bytes"], long.len());
        assert_eq!(outputs["sha256"], fix_flow::sha256_hex(long.as_bytes()));
        let key = ReadKey {
            fact: Fact::SshPasswordLogin,
            words: Vec::new(),
        };
        let failed = read_outputs(
            &key,
            Err(&ReadError::Deadline("the deadline passed".into())),
        );
        assert_eq!(
            failed,
            json!({"fact": "ssh_password_login", "argument": null, "status": "deadline", "value": null, "detail": "the deadline passed"})
        );
    }

    #[test]
    fn an_entry_of_status_has_the_form_of_a_check_entry() {
        let gate = json!({"kind": "refusal", "target": "web-1", "state": null, "outputs": {"reason": "host_key_mismatch", "pinned": "a"}});
        assert_eq!(
            run_entry(&gate, "fp"),
            json!({"target": "web-1", "check": null, "state": "refused", "reason": "host_key_mismatch", "items": [], "results": [], "fingerprint": "fp"})
        );
        let kept = |line: &Value| RunLine::of_record(line).unwrap();
        assert_eq!(kept(&gate).check_line(), None);
        let failed = json!({"kind": "check", "target": "web-1", "state": "check_failed", "outputs": {"reason": "unreachable", "detail": "x"}});
        assert_eq!(run_entry(&failed, "fp")["check"], Value::Null);
        assert_eq!(run_entry(&failed, "fp")["state"], "check_failed");
        assert_eq!(kept(&failed).check_line(), None);
        let line = json!({"kind": "check", "target": "web-1", "state": "not_checked", "outputs": {
            "check": "b", "reason": "requirement_not_met", "requirement": "a",
            "items": [], "results": [{"fact": "x"}], "profile": "baseline", "reads": [3]}});
        assert_eq!(
            run_entry(&line, "fp"),
            json!({"target": "web-1", "check": "b", "state": "not_checked", "reason": "requirement_not_met", "items": [], "results": [{"fact": "x"}], "fingerprint": "fp"})
        );
        let finding = json!({"kind": "check", "target": "web-1", "state": "finding", "outputs": {
            "check": "a", "reason": null, "items": [{"key": "guest", "fields": ["unlocked"]}]}});
        assert_eq!(
            kept(&finding).check_line(),
            Some(CheckLine {
                check: "a".into(),
                state: checks::State::Finding,
                reason: None,
                items: vec!["guest".into()],
                requirement: None,
                outside_profile: false,
                left_out: checks::LeftOut::default(),
            })
        );
        assert_eq!(
            kept(&line).check_line().unwrap().requirement.as_deref(),
            Some("a")
        );
    }

    #[test]
    fn fix_operations_carry_their_fields() {
        for role in [Role::Operator, Role::Approver] {
            let line = r#"{"op":"fix_plan","target":"web-1","check":"ssh-password-login"}"#;
            let expected = Verdict::FixPlan {
                target: "web-1".into(),
                check: "ssh-password-login".into(),
                argument: None,
            };
            assert_eq!(decide(&complete(line), Some(role)).verdict, expected);
            let line = r#"{"op":"fix_plan","target":"web-1","check":"c","argument":null}"#;
            assert!(matches!(
                decide(&complete(line), Some(role)).verdict,
                Verdict::FixPlan { argument: None, .. }
            ));
            let line = r#"{"op":"fix_plan","target":"web-1","check":"c","argument":"8080"}"#;
            assert!(matches!(
                decide(&complete(line), Some(role)).verdict,
                Verdict::FixPlan { argument: Some(a), .. } if a == "8080"
            ));
        }
        let ap = Some(Role::Approver);
        assert_eq!(
            decide(&complete(r#"{"op":"fix_approve","plan_id":"p1"}"#), ap).verdict,
            Verdict::FixApprove {
                plan_id: "p1".into(),
                signature: None,
            }
        );
        // A signature that is not a string that is not empty is refused later, with the plan id.
        for signature in [r#""""#, "5", "null"] {
            let line = format!(r#"{{"op":"fix_approve","plan_id":"p1","signature":{signature}}}"#);
            assert_eq!(
                decide(&complete(&line), ap).verdict,
                Verdict::FixApprove {
                    plan_id: "p1".into(),
                    signature: None,
                }
            );
        }
        assert_eq!(
            decide(
                &complete(r#"{"op":"fix_approve","plan_id":"p1","signature":"sig"}"#),
                ap
            )
            .verdict,
            Verdict::FixApprove {
                plan_id: "p1".into(),
                signature: Some("sig".into()),
            }
        );
        for role in [Role::Operator, Role::Approver] {
            assert_eq!(
                decide(
                    &complete(r#"{"op":"plan_show","plan_id":"p1"}"#),
                    Some(role)
                )
                .verdict,
                Verdict::PlanShow("p1".into())
            );
        }
        assert_eq!(
            decide(&complete(r#"{"op":"fix_reverse","plan_id":"p1"}"#), ap).verdict,
            Verdict::FixReverse("p1".into())
        );
        for role in [Role::Operator, Role::Approver] {
            let line = complete(r#"{"op":"fix_settle","target":"web-1"}"#);
            assert_eq!(
                decide(&line, Some(role)).verdict,
                Verdict::FixSettle("web-1".into())
            );
        }
    }

    #[test]
    fn retest_runs_for_both_roles() {
        for role in [Role::Operator, Role::Approver] {
            assert_eq!(
                decide(&complete(r#"{"op":"retest"}"#), Some(role)).verdict,
                Verdict::Retest
            );
        }
        // Other fields are ignored.
        assert_eq!(
            decide(
                &complete(r#"{"op":"retest","target":5}"#),
                Some(Role::Operator)
            )
            .verdict,
            Verdict::Retest
        );
        assert_eq!(
            decide(&complete(r#"{"op":"retest"}"#), None).verdict,
            Verdict::Refuse("no_role")
        );
    }

    #[test]
    fn the_advisories_operations_run_for_both_roles() {
        for (op, verdict) in [
            ("advisories_import", Verdict::AdvisoriesImport),
            ("advisories_status", Verdict::AdvisoriesStatus),
        ] {
            let line = complete(&json!({ "op": op, "release": 5 }).to_string());
            for role in [Role::Operator, Role::Approver] {
                assert_eq!(decide(&line, Some(role)).verdict, verdict);
            }
            assert_eq!(decide(&line, None).verdict, Verdict::Refuse("no_role"));
        }
    }

    #[test]
    fn stop_runs_for_both_roles_and_resume_for_an_approver() {
        for role in [Role::Operator, Role::Approver] {
            assert_eq!(
                decide(&complete(r#"{"op":"stop"}"#), Some(role)).verdict,
                Verdict::Stop
            );
        }
        // Other fields are ignored.
        assert_eq!(
            decide(&complete(r#"{"op":"resume","x":1}"#), Some(Role::Approver)).verdict,
            Verdict::Resume
        );
    }

    #[test]
    fn decision_keeps_the_request() {
        let request = complete(r#"{"op":"status","x":1.5}"#);
        let d = decide(&request, Some(Role::Operator));
        assert_eq!(d.action.as_deref(), Some("status"));
        assert_eq!(d.request, json!({"op": "status", "x": 1.5}));
    }

    #[test]
    fn read_line_frames_requests() {
        let mut input = io::Cursor::new(b"a\n\nb".to_vec());
        assert_eq!(read_line(&mut input).unwrap(), Some(complete("a")));
        assert_eq!(read_line(&mut input).unwrap(), Some(complete("")));
        assert_eq!(read_line(&mut input).unwrap(), Some(complete("b")));
        assert_eq!(read_line(&mut input).unwrap(), None);

        let mut exact = vec![b'a'; MAX_LINE];
        exact.push(b'\n');
        let mut input = BufReader::with_capacity(1000, io::Cursor::new(exact));
        assert!(
            matches!(read_line(&mut input).unwrap(), Some(Line::Complete(l)) if l.len() == MAX_LINE)
        );

        let mut input = BufReader::with_capacity(1000, io::Cursor::new(vec![b'a'; MAX_LINE + 5]));
        assert!(
            matches!(read_line(&mut input).unwrap(), Some(Line::TooLong(l)) if l.len() == MAX_LINE + 1)
        );
    }

    #[test]
    fn time_is_rfc3339_utc() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_868_799), "2000-02-29T23:59:59Z");
        assert_eq!(rfc3339(1_797_508_800), "2026-12-17T12:00:00Z");
    }

    #[test]
    fn arguments_parse() {
        let args = |s: &str| s.split(' ').map(String::from).collect::<Vec<_>>();
        let base = "--socket s --record r --installation i --scope c --approvers a \
                    --approvers-revoked v --read-key k";
        let config = parse_args(args(base)).unwrap();
        assert_eq!(config.approvers, PathBuf::from("a"));
        assert_eq!(config.approvers_revoked, PathBuf::from("v"));
        assert_eq!(config.operators_group, "seawall-operators");
        assert_eq!(config.approvers_group, "seawall-approvers");
        assert_eq!(config.scope, PathBuf::from("c"));
        assert_eq!(config.read_key, PathBuf::from("k"));
        assert_eq!(
            config.config_file,
            PathBuf::from("/etc/seawall/config.toml")
        );
        assert_eq!(
            config.executor_socket,
            PathBuf::from("/run/seawall-executor/executor.sock")
        );
        assert_eq!(
            config.lookup_socket,
            PathBuf::from("/run/seawall-lookup/lookup.sock")
        );
        assert_eq!(
            config.advisories_dir,
            PathBuf::from("/var/lib/seawall/advisories")
        );
        assert_eq!(config.content, PathBuf::from("/var/lib/seawall/content"));
        let config = parse_args(args(&format!(
            "{base} --config f.toml --executor-socket x.sock --lookup-socket l.sock \
             --advisories-dir a --content d"
        )))
        .unwrap();
        assert_eq!(config.config_file, PathBuf::from("f.toml"));
        assert_eq!(config.executor_socket, PathBuf::from("x.sock"));
        assert_eq!(config.lookup_socket, PathBuf::from("l.sock"));
        assert_eq!(config.advisories_dir, PathBuf::from("a"));
        assert!(
            parse_args(args(&format!(
                "{base} --advisories-dir a --advisories-dir b"
            )))
            .is_err()
        );
        assert_eq!(config.content, PathBuf::from("d"));
        assert!(parse_args(args(&format!("{base} --content a --content b"))).is_err());
        assert!(parse_args(args(&format!("{base} --lookup-socket a --lookup-socket b"))).is_err());
        assert!(parse_args(args(&format!("{base} --config a --config b"))).is_err());
        assert!(parse_args(args(&format!("{base} --executor-socket"))).is_err());
        assert!(parse_args(args("--socket s --record r")).is_err());
        // Each required argument is required.
        for left_out in [
            "--socket s ",
            "--record r ",
            "--installation i ",
            "--scope c ",
            "--approvers a ",
            "--approvers-revoked v ",
            " --read-key k",
        ] {
            let without = base.replacen(left_out, "", 1);
            assert_ne!(without, base, "{left_out}");
            let error = parse_args(args(without.trim())).unwrap_err();
            assert!(error.ends_with("is required"), "{left_out}: {error}");
        }
        assert!(parse_args(args(&format!("{base} --approvers b"))).is_err());
        assert!(parse_args(args(&format!("{base} --approvers-revoked"))).is_err());
        assert!(parse_args(args(&format!("{base} --scope d"))).is_err());
        assert!(parse_args(args(&format!("{base} --read-key"))).is_err());
        assert!(parse_args(args(&format!("{base} --x y"))).is_err());
        assert!(parse_args(args("--socket s --record r --installation")).is_err());
        assert!(parse_args(args(&format!("--socket t {base}"))).is_err());
    }

    /// The verdict of a good domain request, for each role.
    #[test]
    fn domain_requests_parse() {
        for role in [Role::Operator, Role::Approver] {
            for (line, verdict) in [
                (
                    r#"{"op":"domain_add","domain":"a.example","proof":"dns","x":1}"#,
                    Verdict::DomainAdd("a.example".into()),
                ),
                (
                    r#"{"op":"domain_prove","domain":"a.example"}"#,
                    Verdict::DomainProve("a.example".into()),
                ),
                (
                    r#"{"op":"discover","domain":"a.example"}"#,
                    Verdict::Discover("a.example".into()),
                ),
                (r#"{"op":"domain_daily","x":1}"#, Verdict::DomainDaily),
            ] {
                assert_eq!(decide(&complete(line), Some(role)).verdict, verdict);
            }
        }
    }

    #[test]
    fn a_slow_line_ends_at_its_deadline() {
        let (client, server) = UnixStream::pair().unwrap();
        // One byte every 50 ms never completes a line, so each read alone would not time out.
        let sender = thread::spawn(move || {
            let mut client = &client;
            for _ in 0..400 {
                if client.write_all(b"{").is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
        });
        let start = Instant::now();
        let mut reader = BufReader::new(LineReader {
            stream: &server,
            deadline: start + Duration::from_millis(300),
        });
        assert!(read_line(&mut reader).is_err());
        let took = start.elapsed();
        assert!(took >= Duration::from_millis(300), "{took:?}");
        // The sender goes on for 20 seconds.
        assert!(took < Duration::from_secs(10), "{took:?}");
        drop(reader);
        // The next write of the sender fails.
        drop(server);
        sender.join().unwrap();
    }

    #[test]
    fn a_line_inside_its_deadline_is_read() {
        let (client, server) = UnixStream::pair().unwrap();
        (&client).write_all(b"{\"op\":\"status\"}\nnext").unwrap();
        let mut reader = BufReader::new(LineReader {
            stream: &server,
            deadline: Instant::now() + Duration::from_secs(5),
        });
        assert_eq!(
            read_line(&mut reader).unwrap(),
            Some(complete(r#"{"op":"status"}"#))
        );
    }

    /// A gateway with a record in a new temporary folder, which the caller removes.
    pub(crate) fn test_gateway(name: &str) -> (Arc<Gateway>, PathBuf) {
        test_gateway_with(name, RECORD_FILE_BYTES)
    }

    /// The same with record files of at most `max_bytes`.
    pub(crate) fn test_gateway_with(name: &str, max_bytes: u64) -> (Arc<Gateway>, PathBuf) {
        let dir = std::env::temp_dir().join(format!("gwu-{}-{name}", process::id()));
        let _ = fs::remove_dir_all(&dir);
        let record = dir.join("record");
        let writer = Writer::open(&record, max_bytes).unwrap();
        let config = Config {
            socket: dir.join("s.sock"),
            record,
            installation: "test-install".into(),
            scope: dir.join("scope.toml"),
            read_key: dir.join("read-key"),
            approvers: dir.join("approvers"),
            approvers_revoked: dir.join("approvers-revoked"),
            operators_group: "seawall-operators".into(),
            approvers_group: "seawall-approvers".into(),
            config_file: dir.join("config.toml"),
            executor_socket: dir.join("x.sock"),
            lookup_socket: dir.join("l.sock"),
            advisories_dir: dir.join("kept"),
            content: dir.join("content"),
            #[cfg(feature = "test-ranges")]
            lapse: None,
        };
        let domains = config.no_domains();
        let library = Library::built_in().unwrap();
        let outside = outside_checks(&library).unwrap();
        let plans = fix_flow::Table::default();
        let gateway = Gateway::new(
            config,
            library,
            outside,
            writer,
            plans,
            Approvals::default(),
            domains,
        );
        (Arc::new(gateway), dir)
    }

    /// Panics in another thread with the lock held.
    pub(crate) fn poison<T: Send>(lock: &Mutex<T>) {
        thread::scope(|s| {
            let holder = s.spawn(|| {
                let _held = lock.lock().unwrap();
                panic!("poison a lock for the test");
            });
            assert!(holder.join().is_err());
        });
        assert!(lock.is_poisoned());
    }

    /// Writes the configuration file of a [`test_gateway`] with the feed folder `feed` beside it,
    /// and loads it.
    fn check_settings(dir: &Path) -> CheckSettings {
        let file = dir.join("config.toml");
        let feed = dir.join("feed");
        let text = format!("advisories.feed_dir = \"{}\"\n", feed.display());
        fs::write(&file, text).unwrap();
        gateway::config::load_check_settings(&file).unwrap()
    }

    /// The import of a run and the one at start stop when their record line cannot be written.
    #[test]
    fn an_import_whose_line_cannot_be_written_ends_the_run_and_the_start() {
        let (gateway, dir) = test_gateway("import-write");
        let settings = check_settings(&dir);
        // A link that names no generation gives a refusal line.
        fs::create_dir(&settings.advisories.feed_dir).unwrap();
        std::os::unix::fs::symlink("elsewhere", settings.advisories.feed_dir.join("current"))
            .unwrap();
        let saved = dir.join("saved");
        fs::rename(&gateway.config.record, &saved).unwrap();

        let caller = Caller {
            uid: 0,
            user: None,
            role: Some(Role::Operator),
        };
        let run = RunContext {
            kind: RunKind::Check,
            caller: &caller,
            request: &json!({ "op": "check" }),
            corr: "r1",
        };
        assert!(gateway.import_for_run(&run, &settings).is_none());
        assert_eq!(
            gateway.import_at_start(advisories::Recorded::default()),
            Err("cannot write the import to the record".to_string())
        );

        // The run ends there: with the record back, it has no end line.
        gateway.run_targets(&run, &[], &settings);
        fs::rename(&saved, &gateway.config.record).unwrap();
        assert!(
            evidence::read_all(&gateway.config.record)
                .unwrap()
                .is_empty()
        );
        // With the record, the same run imports and ends.
        gateway.run_targets(&run, &[], &settings);
        let lines = evidence::read_all(&gateway.config.record).unwrap();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["kind"], "refusal");
        assert_eq!(lines[0]["action"], "import");
        assert_eq!(lines[0]["corr"], "r1");
        assert_eq!(lines[1]["outputs"]["advisories"], json!({}));
        fs::remove_dir_all(dir).unwrap();
    }

    fn status(gateway: &Arc<Gateway>) -> Value {
        let caller = Caller {
            uid: 0,
            user: None,
            role: Some(Role::Approver),
        };
        gateway.answer(
            &caller,
            decide(&complete(r#"{"op":"status"}"#), caller.role),
        )
    }

    /// The lines of the record of a [`test_gateway`].
    fn record_lines(gateway: &Gateway) -> Vec<Value> {
        evidence::read_all(&gateway.config.record).unwrap()
    }

    /// A plan with this id on `target`, made at `now` for a machine with this host key.
    fn plan_for(
        id: &str,
        target: &str,
        host_key: String,
        now: u64,
        health: Vec<HealthSpec>,
    ) -> fix_flow::Plan {
        let spec = PlanSpec {
            step: checks::StepType::AccountLock,
            words: vec!["guest".into()],
            health,
            expected_closed_ports: Vec::new(),
            expected_stopped_units: Vec::new(),
        };
        let settings = gateway::config::Settings {
            guard_delay: 300,
            plan_expiry: 3600,
            check_deadline: 900,
        };
        let seal = fix_flow::Seal {
            host_key,
            nonce: NONCE.into(),
        };
        let check = "default-account-unlocked";
        fix_flow::Plan::new(
            id.into(),
            target,
            "debian 13",
            check,
            spec,
            Some("guest"),
            settings,
            now,
            &seal,
        )
        .unwrap()
    }

    /// The nonce of the block of [`plan_for`].
    const NONCE: &str = "0123456789abcdef0123456789abcdef";

    /// A pending plan with this id and these health checks in the table of the gateway.
    fn pending_plan(gateway: &Gateway, id: &str, health: Vec<HealthSpec>) -> fix_flow::Plan {
        let now = unix_secs();
        let host_key = format!("SHA256:{}", "A".repeat(43));
        let plan = plan_for(id, id, host_key, now, health);
        let place = gateway.plans.reserve(id, now).unwrap();
        place.insert(plan.clone()).unwrap();
        plan
    }

    #[test]
    fn a_state_that_cannot_be_read_refuses_the_approval() {
        let (gateway, dir) = test_gateway("before-read");
        let caller = Caller {
            uid: 0,
            user: None,
            role: Some(Role::Approver),
        };
        let request = json!({ "op": "fix_approve" });
        let fix = Fix::new(&gateway, &caller, "fix_approve", &request);
        let comparing = vec![HealthSpec::UnitsUnchanged {
            expected_stopped: Vec::new(),
        }];
        let plan = pending_plan(&gateway, "p1", comparing);
        let state = |id: &str| gateway.plans.get(id).unwrap().state;

        let detail = "active_units: unreachable: connecting: x";
        let answer = fix.start(&plan, |_| Err(detail.to_string())).unwrap_err();
        assert_eq!(answer["ok"], false);
        assert_eq!(answer["error"], "read_failed");
        assert_eq!(state("p1"), fix_flow::PlanState::Pending);
        // One line, and no approval or intent, so nothing can have gone to the executor.
        let lines = record_lines(&gateway);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["kind"], "refusal");
        assert_eq!(lines[0]["action"], "fix_approve");
        assert_eq!(lines[0]["corr"], "p1");
        assert_eq!(lines[0]["target"], "p1");
        assert_eq!(
            lines[0]["outputs"],
            json!({ "reason": "read_failed", "detail": detail })
        );

        // A stop that comes during the read refuses the move, and the plan waits.
        let read = |checks: &[HealthSpec]| {
            assert_eq!(checks, plan.health);
            Ok(health::Before::of(&[], &[80]))
        };
        let stopped = fix.start(&plan, |checks| {
            gateway.plans.stop();
            read(checks)
        });
        assert_eq!(stopped.unwrap_err()["error"], "stopped");
        assert_eq!(state("p1"), fix_flow::PlanState::Pending);
        gateway.plans.resume();

        // The next approval reads the state again and starts the plan with it.
        let running = fix.start(&plan, read).unwrap();
        assert_eq!(running.state, fix_flow::PlanState::Running);
        assert_eq!(running.before, Some(health::Before::of(&[], &[80])));
        assert_eq!(record_lines(&gateway).len(), 2);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_plan_reads_the_target_before_its_step_only_when_it_has_room_and_needs_the_state() {
        let (gateway, dir) = test_gateway("before-room");
        let caller = Caller {
            uid: 0,
            user: None,
            role: Some(Role::Approver),
        };
        let request = json!({ "op": "fix_approve" });
        let fix = Fix::new(&gateway, &caller, "fix_approve", &request);
        let never = |_: &[HealthSpec]| -> Result<health::Before, String> {
            panic!("the target was read");
        };
        // The plans of today's steps read nothing before the step.
        for n in 0..8 {
            let plan = pending_plan(&gateway, &format!("r{n}"), vec![HealthSpec::SshReconnect]);
            assert_eq!(fix.start(&plan, never).unwrap().before, None);
        }
        let comparing = vec![HealthSpec::PortsUnchanged {
            expected_closed: Vec::new(),
        }];
        let plan = pending_plan(&gateway, "p1", comparing);
        let answer = fix.start(&plan, never).unwrap_err();
        assert_eq!(answer["error"], "executor_busy");
        let state = gateway.plans.get("p1").unwrap().state;
        assert_eq!(state, fix_flow::PlanState::Pending);
        let lines = record_lines(&gateway);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["outputs"], json!({ "reason": "executor_busy" }));

        // A `fix_settle` needs room too. Its refusal writes no line.
        gateway.plans.restore(plan, fix_flow::PlanState::Unknown);
        assert_eq!(
            fix.settle("p1", Instant::now()),
            json!({ "ok": false, "error": "executor_busy" })
        );
        assert_eq!(record_lines(&gateway).len(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    /// The time of the plans of [`settling_gateway`], so that their blocks are expired.
    const PLANNED: u64 = 1_000_000;

    /// A gateway with record files of at most `max_bytes` whose target `web-1` answers that the block
    /// of [`plan_for`] is used and that no plan is pending.
    fn settling_gateway(name: &str, max_bytes: u64) -> (Arc<Gateway>, PathBuf, SshServer) {
        let (gateway, dir) = test_gateway_with(name, max_bytes);
        let key = random_key();
        let server = SshServer::start(&key, Reply::checksum(&helper_checksum()));
        server.set_reply(&format!("inspect nonce {NONCE}"), Reply::value("used"));
        server.set_reply("inspect pending", Reply::value("none"));
        fs::write(
            &gateway.config.scope,
            server.target("web-1", &server.host_key),
        )
        .unwrap();
        let text = key
            .to_openssh(russh::keys::ssh_key::LineEnding::LF)
            .unwrap();
        fs::write(&gateway.config.read_key, text.as_bytes()).unwrap();
        fs::set_permissions(&gateway.config.read_key, fs::Permissions::from_mode(0o600)).unwrap();
        (gateway, dir, server)
    }

    /// Puts an unknown plan of `web-1` with this id and the host key of the server into the table.
    fn unknown_plan(gateway: &Gateway, id: &str, server: &SshServer) {
        let host_key = scope::fingerprint(&server.host_key);
        let plan = plan_for(id, "web-1", host_key, PLANNED, Vec::new());
        gateway.plans.restore(plan, fix_flow::PlanState::Unknown);
    }

    /// Runs `fix_settle` of `web-1` for an operator at the time `at`.
    fn settle_at(gateway: &Gateway, at: Instant) -> Value {
        let caller = Caller {
            uid: 0,
            user: None,
            role: Some(Role::Operator),
        };
        let request = json!({ "op": "fix_settle", "target": "web-1" });
        Fix::new(gateway, &caller, "fix_settle", &request).settle("web-1", at)
    }

    /// Asserts the refusal `settle_wait` right after an attempt.
    fn assert_waits(gateway: &Gateway) {
        let answer = settle_at(gateway, Instant::now());
        assert_eq!(answer["error"], "settle_wait", "{answer}");
        assert!(answer["next_try"].is_string(), "{answer}");
        assert!(answer.get("fingerprint").is_none(), "{answer}");
    }

    /// The target says that both plans are settled. The record takes the line of the first one, and
    /// no other until its folder can be written again.
    #[test]
    fn a_settlement_whose_line_cannot_be_written_leaves_the_plan_unknown() {
        if nix::unistd::geteuid().is_root() {
            crate::skip::skip("root writes to a folder of any mode");
            return;
        }
        // The line of `status` and one outcome line fit into the first file, and a second does not.
        let (gateway, dir, server) = settling_gateway("settle-write", 1200);
        assert!(status(&gateway)["fingerprint"].is_string());
        unknown_plan(&gateway, "p1", &server);
        unknown_plan(&gateway, "p2", &server);
        let state = |id: &str| gateway.plans.get(id).unwrap().state;
        let record = &gateway.config.record;
        let mode = |mode| fs::set_permissions(record, fs::Permissions::from_mode(mode)).unwrap();
        let hour = Duration::from_secs(3600);
        let start = Instant::now();

        mode(0o500);
        let answer = settle_at(&gateway, start);
        assert_eq!(answer["error"], "record_failed", "{answer}");
        assert_eq!(answer["target"], "web-1");
        assert_eq!(
            answer["plans"][0],
            json!({ "plan_id": "p1", "state": "reversed" })
        );
        assert_eq!(answer["plans"][1]["plan_id"], "p2");
        assert_eq!(answer["plans"][1]["state"], "unknown");
        assert_eq!(answer["plans"].as_array().unwrap().len(), 2);
        assert_eq!(state("p1"), fix_flow::PlanState::Reversed);
        assert_eq!(state("p2"), fix_flow::PlanState::Unknown);
        assert_waits(&gateway);
        // The failed line had the number of the refusals, which stays for the next one.
        let answer = settle_at(&gateway, start + hour);
        assert_eq!(answer["error"], "record_failed", "{answer}");
        assert_eq!(record_lines(&gateway).len(), 2);

        mode(0o700);
        let answer = settle_at(&gateway, start + 2 * hour);
        assert_eq!(answer["ok"], true, "{answer}");
        assert_eq!(
            answer["plans"],
            json!([{ "plan_id": "p2", "state": "reversed" }])
        );
        let lines = record_lines(&gateway);
        assert_eq!(lines.len(), 3);
        for (line, id) in lines[1..].iter().zip(["p1", "p2"]) {
            assert_eq!(line["kind"], "outcome");
            assert_eq!(line["corr"], id);
            assert_eq!(line["state"], "reversed");
            assert_eq!(line["inputs"]["request"]["op"], "fix_settle");
            assert_eq!(line["outputs"]["recovered"], true);
        }
        assert!(lines[1]["outputs"].get("refused_before").is_none());
        assert_eq!(lines[2]["outputs"]["refused_before"], 1);
        fs::remove_dir_all(dir).unwrap();
    }

    /// The key of the target changed after the apply of `p1`, and `p2` is a plan of the machine that is
    /// there now. The one plan does not keep the other from its end.
    #[test]
    fn a_settlement_compares_the_host_key_of_each_plan() {
        let (gateway, dir, server) = settling_gateway("settle-keys", RECORD_FILE_BYTES);
        let earlier = format!("SHA256:{}", "A".repeat(43));
        let plan = plan_for("p1", "web-1", earlier, PLANNED, Vec::new());
        gateway.plans.restore(plan, fix_flow::PlanState::Unknown);
        unknown_plan(&gateway, "p2", &server);
        let answer = settle_at(&gateway, Instant::now());
        assert_eq!(answer["ok"], true, "{answer}");
        let ends: HashMap<&str, (&Value, &Value)> = answer["plans"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| (p["plan_id"].as_str().unwrap(), (&p["state"], &p["reason"])))
            .collect();
        assert_eq!(ends.len(), 2, "{answer}");
        assert_eq!(ends["p1"], (&json!("unknown"), &json!("target_changed")));
        assert_eq!(ends["p2"], (&json!("reversed"), &Value::Null));
        assert_eq!(record_lines(&gateway).len(), 2);
        fs::remove_dir_all(dir).unwrap();
    }

    /// A plan whose reverse failed keeps the target busy, and a settlement does not take it.
    #[test]
    fn a_settlement_names_the_plans_whose_reverse_failed() {
        let (gateway, dir, server) = settling_gateway("settle-reverse", RECORD_FILE_BYTES);
        let host_key = scope::fingerprint(&server.host_key);
        let plan = plan_for("p1", "web-1", host_key, PLANNED, Vec::new());
        gateway
            .plans
            .restore(plan, fix_flow::PlanState::ReverseFailed);
        let answer = settle_at(&gateway, Instant::now());
        assert_eq!(
            answer,
            json!({ "ok": true, "target": "web-1", "plans": [], "reverse_failed": ["p1"] })
        );
        unknown_plan(&gateway, "p2", &server);
        let answer = settle_at(&gateway, Instant::now());
        assert_eq!(
            answer["plans"],
            json!([{ "plan_id": "p2", "state": "reversed" }])
        );
        assert_eq!(answer["reverse_failed"], json!(["p1"]));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_settlement_with_a_record_that_cannot_be_read_writes_one_line_and_waits() {
        let (gateway, dir, server) = settling_gateway("settle-read", RECORD_FILE_BYTES);
        assert!(status(&gateway)["fingerprint"].is_string());
        unknown_plan(&gateway, "p1", &server);
        let executor = UnixListener::bind(&gateway.config.executor_socket).unwrap();
        executor.set_nonblocking(true).unwrap();
        let file = evidence::record_files(&gateway.config.record)
            .unwrap()
            .remove(0);
        // The first line is no JSON any more, and the file keeps its length.
        let text = fs::read_to_string(&file).unwrap();
        fs::write(&file, text.replacen('{', "x", 1)).unwrap();

        let answer = settle_at(&gateway, Instant::now());
        assert_eq!(answer["error"], "record_unreadable", "{answer}");
        assert!(answer["fingerprint"].is_string(), "{answer}");
        let state = gateway.plans.get("p1").unwrap().state;
        assert_eq!(state, fix_flow::PlanState::Unknown);
        assert_waits(&gateway);
        let text = fs::read_to_string(&file).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        let line: Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(line["kind"], "refusal");
        assert_eq!(line["action"], "fix_settle");
        assert_eq!(line["target"], "web-1");
        assert_eq!(line["corr"], Value::Null);
        assert_eq!(line["outputs"]["reason"], "record_unreadable");
        assert_eq!(server.connections(), 0);
        let request = executor.accept().map(|_| ());
        assert_eq!(request.unwrap_err().kind(), ErrorKind::WouldBlock);
        fs::remove_dir_all(dir).unwrap();
    }

    /// The command line reads the same file in its own test, so both sides use one form.
    #[test]
    fn the_response_of_a_settlement_is_the_one_that_the_command_line_reads() {
        let file = include_str!("../tests/support/fix_settle.json");
        let expected: Value = serde_json::from_str(file).unwrap();
        let (gateway, dir, server) = settling_gateway("settle-form", RECORD_FILE_BYTES);
        unknown_plan(&gateway, "p0123456789abcdef", &server);
        server.reset_always();
        let mut response = settle_at(&gateway, Instant::now());
        assert!(response["fingerprint"].is_string(), "{response}");
        response["fingerprint"] = expected["fingerprint"].clone();
        assert_eq!(response, expected);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_run_thread_that_panics_leaves_the_run_table() {
        let (gateway, dir) = test_gateway("run-panic");
        for (kind, corr) in [(RunKind::Check, "r1"), (RunKind::Retest, "r2")] {
            gateway.lock_runs().push(ActiveRun {
                kind,
                corr: corr.into(),
                current: None,
                stop: false,
                lines: Vec::new(),
            });
        }
        let run = Arc::clone(&gateway);
        let joined = thread::spawn(move || {
            let _end = RunEnd {
                gateway: &run,
                corr: "r2",
            };
            panic!("a run thread that fails, for the test");
        })
        .join();
        assert!(joined.is_err());
        // Only the run of the thread left the table.
        let left: Vec<String> = gateway.lock_runs().iter().map(|r| r.corr.clone()).collect();
        assert_eq!(left, ["r1"]);
        gateway.end_run("r1");
        assert!(gateway.lock_runs().is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_retest_whose_started_line_cannot_be_written_does_not_start() {
        let (gateway, dir) = test_gateway("retest-write");
        fs::remove_dir_all(&gateway.config.record).unwrap();
        let caller = Caller {
            uid: 0,
            user: None,
            role: Some(Role::Operator),
        };
        let run = RunTarget {
            target: test_target(),
            work: Work::Checks(vec!["ssh-password-login".into()]),
        };
        let answer = gateway.start_run(
            RunKind::Retest,
            &caller,
            &json!({ "op": "retest" }),
            vec![run],
            Map::new(),
            check_settings(&dir),
        );
        assert_eq!(answer, record_failed());
        assert!(gateway.lock_runs().is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_library_with_no_strict_check_fails_the_start() {
        assert_eq!(strict_profile(&Library::built_in().unwrap()), Ok(()));
        let empty = Library::parse_area("ssh", "").unwrap();
        assert_eq!(
            strict_profile(&empty),
            Err("the profile strict has no check".to_string())
        );
    }

    /// The entry of a `run` line of `web-1` with this phase.
    fn run_entry_of(phase: &str) -> Entry {
        Entry {
            kind: Kind::Run,
            target: None,
            outputs: run_outputs(
                phase,
                &[RunTarget {
                    target: test_target(),
                    work: Work::Profile("baseline".into()),
                }],
            ),
            state: None,
        }
    }

    #[test]
    fn the_status_of_a_running_run_reads_no_record_and_keeps_no_result() {
        let (gateway, dir) = test_gateway("run-table");
        let value = "x".repeat(64 * 1024);
        let finding = Entry {
            kind: Kind::Check,
            target: Some("web-1".into()),
            outputs: json!({
                "check": "a",
                "reason": null,
                "items": [{"key": "guest", "fields": [value]}],
                "results": [{"fact": "account_state", "argument": "guest", "value": value}],
            }),
            state: Some(State::Finding),
        };
        let line = run_line_of(&finding, "fp".into()).unwrap();
        assert!(format!("{line:?}").len() < 1024);
        assert_eq!(line.check_line().unwrap().items, ["guest"]);
        let clean = Entry {
            outputs: json!({"check": "b", "reason": null, "items": [],
                "results": [{"fact": "scan", "argument": "/srv/data", "scan": {}}]}),
            state: Some(State::Clean),
            ..finding
        };

        gateway.lock_runs().push(ActiveRun {
            kind: RunKind::Check,
            corr: "r1".into(),
            current: Some("web-1".into()),
            stop: false,
            lines: vec![
                run_line_of(&run_entry_of("started"), "first".into()).unwrap(),
                run_line_of(&clean, "second".into()).unwrap(),
                line,
            ],
        });
        // The record is empty, so the answer comes from the run table alone.
        let answer = gateway.status("r1", None, None);
        assert_eq!(answer["ok"], true, "{answer}");
        assert_eq!(answer["state"], "running");
        assert_eq!(answer["exit"], 1);
        assert_eq!(answer["fingerprint"], "fp");
        assert_eq!(answer["targets"][0]["progress"], "checking");
        assert_eq!(answer["targets"][0]["profile"], "baseline");
        assert_eq!(answer["targets"][0]["counts"]["finding"], 1);
        assert_eq!(answer["targets"][0]["clean_with_left_out"], 1);
        // The results come from the record, which has no line of the run.
        let results = gateway.status("r1", Some("web-1"), Some(&mut Page::new(0, 1024)));
        assert_eq!(results["error"], "unknown_run", "{results}");
        fs::remove_dir_all(dir).unwrap();
    }

    const EXCLUDED: &str = "/srv/data /home/x";

    /// A gateway whose library is that of `check_flow::tests::scan_area` with every file that everyone
    /// can write, and its target `web-1`, which leaves out the [`EXCLUDED`] paths.
    fn scanning_gateway(name: &str) -> (Arc<Gateway>, PathBuf, SshServer, scope::Target) {
        let (mut gateway, dir, server) = settling_gateway(name, RECORD_FILE_BYTES);
        let area = check_flow::tests::scan_area("world_writable", "not_empty = true");
        let library = Library::parse_area("files", &area).unwrap();
        Arc::get_mut(&mut gateway).unwrap().library = library;
        server.set_reply("inspect os_release", Reply::value("debian 13"));
        server.set_reply("inspect ssh_password_login", Reply::value("enabled"));
        let line = ["world_writable 0666 root root /srv/f".to_string()];
        let value = check_flow::tests::scan_value(&line, ("", 0), "complete");
        for command in [format!("inspect scan {EXCLUDED}"), "inspect scan".into()] {
            server.set_reply(&command, Reply::value(&value));
        }
        let target = scope::Target {
            host: "127.0.0.1".into(),
            port: server.port,
            host_key: server.host_key.clone(),
            scan_exclude: EXCLUDED.split(' ').map(str::to_string).collect(),
            ..test_target()
        };
        (gateway, dir, server, target)
    }

    #[test]
    fn a_check_leaves_out_the_excluded_paths_of_its_target_and_records_them() {
        let (gateway, dir, server, target) = scanning_gateway("scan-paths");
        let caller = Caller {
            uid: 0,
            user: None,
            role: Some(Role::Operator),
        };
        let run = RunContext {
            kind: RunKind::Check,
            caller: &caller,
            request: &json!({"op": "check"}),
            corr: "r1",
        };
        let plain = scope::Target {
            name: "web-2".into(),
            scan_exclude: Vec::new(),
            ..target.clone()
        };
        with_ssh(&gateway.config.read_key, |ssh| {
            for target in [target, plain] {
                let work = Work::Profile("strict".into());
                let deadline = Instant::now() + Duration::from_secs(60);
                assert!(gateway.check_target(&run, &RunTarget { target, work }, ssh, deadline));
            }
        });
        // The setting of one target does not reach the other.
        let input =
            |scan: &str| format!("helper_checksum\nos_release\nssh_password_login\n{scan}\n");
        let inputs = [input(&format!("scan {EXCLUDED}")), input("scan")];
        assert_eq!(server.inputs(), inputs);
        let record = &gateway.config.record;
        evidence::verify_chain(record).unwrap();
        let lines = evidence::read_all(record).unwrap();
        for (target, argument) in [("web-1", json!(EXCLUDED)), ("web-2", Value::Null)] {
            let of_scan = |kind: &str| {
                let of = |line: &&Value| {
                    let outputs = &line["outputs"];
                    line["target"] == target
                        && line["kind"] == kind
                        && (outputs["fact"] == "scan" || outputs["check"] == "a-scan")
                };
                lines.iter().find(of).unwrap()
            };
            let (read, check) = (of_scan("read"), of_scan("check"));
            assert_eq!(read["outputs"]["argument"], argument, "{target}");
            let result = &check["outputs"]["results"][0];
            assert_eq!(result["argument"], argument, "{target}");
            assert_eq!(
                result["scan"],
                json!({"class": "world_writable", "end": "complete", "lines": 1, "count": 1, "left_out": []})
            );
            assert_eq!(check["state"], "finding");
            let reads = check["outputs"]["reads"].as_array().unwrap();
            assert!(reads.contains(&read["seq"]), "{check}");
        }
        fs::remove_dir_all(dir).unwrap();
    }

    /// The batch ends during the scan. The check before it in the order of the ids is the one of the
    /// scan, and the other one keeps its finding.
    #[test]
    fn a_scan_past_its_limit_costs_no_other_check_its_result() {
        let (gateway, dir, server, target) = scanning_gateway("scan-late");
        let library = &gateway.library;
        let checks = library.profile("strict").unwrap();
        let reads = check_flow::batch_reads(library, &checks, &target.scan_exclude);
        assert_eq!(reads.len(), 3);
        server.stall_batch_after(2);
        const LIMIT: Duration = Duration::from_secs(20);
        let results = with_ssh(&gateway.config.read_key, |ssh| {
            let (key, runtime) = ssh.as_ref().unwrap();
            runtime.block_on(async {
                let deadline = Instant::now() + Duration::from_secs(600);
                let key = Arc::clone(key);
                let call = read::inspect_batch_within(&target, key, &reads, deadline, LIMIT);
                let steps = async {
                    let arrived = || server.batches_arrived() == 1;
                    clock::wait_until("the entries did not arrive", arrived).await;
                    clock::pass(LIMIT).await;
                };
                clock::beside(call, steps).await.unwrap()
            })
        });
        let lines = check_flow::run_batch(library, &checks, None, &reads, results, "2026-12-22");
        let states: Vec<_> = lines
            .iter()
            .map(|line| {
                (
                    line.check.as_deref().unwrap(),
                    line.state,
                    line.reason.as_deref(),
                )
            })
            .collect();
        let wanted = [
            ("a-scan", "check_failed", Some("read_failed")),
            ("b-ssh", "finding", None),
        ];
        assert_eq!(states, wanted);
        fs::remove_dir_all(dir).unwrap();
    }

    /// A scan takes up to 240 seconds, longer than any other single read. The plan of its finding is the
    /// advice for the path.
    #[test]
    fn a_fix_plan_waits_for_a_slow_scan() {
        let (gateway, dir, server, target) = scanning_gateway("scan-plan");
        let caller = Caller {
            uid: 0,
            user: None,
            role: Some(Role::Approver),
        };
        let request = json!({"op": "fix_plan"});
        let fix = Fix::new(&gateway, &caller, "fix_plan", &request);
        let check = gateway.library.check("a-scan").unwrap();
        let scan = format!("inspect scan {EXCLUDED}");
        server.hold_command(&scan);
        let server = Arc::new(server);
        let lines = with_ssh(&gateway.config.read_key, |ssh| {
            let (_, runtime) = ssh.as_ref().unwrap();
            let server = Arc::clone(&server);
            runtime.spawn(async move {
                let came = || server.commands().contains(&scan);
                clock::wait_until("the scan did not come", came).await;
                clock::pass(Duration::from_secs(245)).await;
                server.release_command(&scan);
            });
            fix.gate_and_check("web-1", &target, check, ssh)
        });
        let lines = lines.unwrap_or_else(|response| panic!("{response}"));
        assert_eq!(lines[0].reason, None, "{}", lines[0].outputs["results"][0]);
        assert!(check_flow::fits(check, Some("/srv/f")));
        let items = finding_items(check, &lines, Some("/srv/f"));
        let response = fix.no_plan("web-1", check, lines, &items, NoPlan::HumanOnly);
        assert_eq!(response["error"], "not_reversible");
        assert_eq!(response["detail"], "/srv/f 0666 root root: Some advice.");
        fs::remove_dir_all(dir).unwrap();
    }

    /// The check line of a finding of `package-below-fixed`, as `check_flow::run` gives it.
    fn package_finding(library: &Library) -> (Vec<check_flow::Line>, FindingItem) {
        let check = library.check("package-below-fixed").unwrap();
        let lines = check_flow::run(
            library,
            &[check],
            &[],
            |fact: &str, _: Option<&str>| {
                Ok(match fact {
                    "os_release" => "debian 13".to_string(),
                    _ => "1.0.11-1".to_string(),
                })
            },
            "2026-12-22",
        );
        let mut items = finding_items(check, &lines, Some("libde265-0"));
        assert_eq!(items.len(), 1);
        (lines, items.remove(0))
    }

    /// `advise` answers a human-only check and a step that the helper does not perform before a
    /// reservation. So no request reaches those two here, and the test gives each `NoPlan` itself.
    #[test]
    fn a_finding_without_a_plan_writes_its_check_line_and_then_the_refusal() {
        let caller = Caller {
            uid: 0,
            user: None,
            role: Some(Role::Approver),
        };
        let request = json!({"op": "fix_plan"});
        for (why, reason, advised) in [
            (NoPlan::NotYetAvailable, "fix_not_yet_available", true),
            (NoPlan::HumanOnly, "not_reversible", true),
            (NoPlan::ArgumentRefused, "argument_not_in_file", false),
        ] {
            let (gateway, dir) = test_gateway(reason);
            let check = gateway.library.check("package-below-fixed").unwrap();
            let advice = format!("libde265-0 1.0.11-1: {}", check.advice());
            let fix = Fix::new(&gateway, &caller, "fix_plan", &request);
            let answer = || {
                let (lines, item) = package_finding(&gateway.library);
                let reservation = gateway.plans.reserve("web-1", 0).unwrap();
                fix.answer_lines(
                    "web-1",
                    check,
                    lines,
                    Some((item, Err(why))),
                    |_| panic!("a plan is made without a step"),
                    reservation,
                )
            };
            let response = answer();
            assert_eq!(response["ok"], false, "{response}");
            assert_eq!(response["error"], reason);
            assert_eq!(response["lines"].as_array().unwrap().len(), 1);
            assert_eq!(response["lines"][0]["check"], "package-below-fixed");
            assert_eq!(response["lines"][0]["state"], "finding");

            let record = gateway.config.record.clone();
            let lines = evidence::read_all(&record).unwrap();
            assert_eq!(lines.len(), 2);
            assert_eq!(lines[0]["kind"], "check");
            assert_eq!(lines[0]["state"], "finding");
            assert_eq!(lines[0]["corr"], Value::Null);
            assert_eq!(lines[1]["kind"], "refusal");
            assert_eq!(lines[1]["action"], "fix_plan");
            assert_eq!(lines[1]["target"], "web-1");
            let mut outputs = json!({"reason": reason});
            if advised {
                assert_eq!(response["detail"], advice);
                outputs["detail"] = json!(advice);
            } else {
                assert!(response.get("detail").is_none(), "{response}");
            }
            assert_eq!(lines[1]["outputs"], outputs);
            assert_eq!(
                response["fingerprint"],
                evidence::verify_chain(&record).unwrap()
            );

            // The reservation ended with the answer. A failed write says so and refuses nothing.
            fs::remove_dir_all(&record).unwrap();
            assert_eq!(answer(), record_failed());
            fs::remove_dir_all(dir).unwrap();
        }
    }

    /// A finding whose plan block cannot be made also keeps its check line.
    #[test]
    fn a_plan_that_cannot_be_made_writes_its_check_line_and_then_the_refusal() {
        let caller = Caller {
            uid: 0,
            user: None,
            role: Some(Role::Approver),
        };
        let request = json!({"op": "fix_plan"});
        let (gateway, dir) = test_gateway("plan-error");
        let check = gateway.library.check("package-below-fixed").unwrap();
        let (lines, item) = package_finding(&gateway.library);
        let spec = PlanSpec {
            step: protocol::steps::StepType::SshDisablePasswordLogin,
            words: Vec::new(),
            health: Vec::new(),
            expected_closed_ports: Vec::new(),
            expected_stopped_units: Vec::new(),
        };
        let response = Fix::new(&gateway, &caller, "fix_plan", &request).answer_lines(
            "web-1",
            check,
            lines,
            Some((item, Ok(spec))),
            |_| Err(PlanError),
            gateway.plans.reserve("web-1", 0).unwrap(),
        );
        assert_eq!(response["error"], "plan_id_failed", "{response}");
        assert_eq!(response["lines"][0]["state"], "finding");
        let lines = evidence::read_all(&gateway.config.record).unwrap();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["kind"], "check");
        assert_eq!(lines[1]["outputs"]["reason"], "plan_id_failed");
        assert!(lines[1]["outputs"]["detail"].is_string());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_line_is_written_during_a_read_of_the_record() {
        let (gateway, dir) = test_gateway("read");
        let first = status(&gateway)["fingerprint"].clone();
        let mut seen = 0;
        let read = gateway.read_record(|_| {
            seen += 1;
            // A read that held the writer lock would block here. `try_lock` fails instead.
            assert!(gateway.record.try_lock().is_ok());
            assert!(status(&gateway)["fingerprint"].is_string());
        });
        // The read ends at the line that was the last when it started.
        assert_eq!(seen, 1);
        assert_eq!(json!(read.unwrap()), first);
        assert_eq!(evidence::read_all(&gateway.config.record).unwrap().len(), 2);
        fs::remove_dir_all(dir).unwrap();
    }

    /// An older copy of the record is a whole chain that ends earlier. Only the last fingerprint
    /// shows that the read is not of the gateway's record.
    #[test]
    fn a_record_that_is_replaced_during_a_read_is_an_error() {
        let (gateway, dir) = test_gateway_with("read-swap", 2000);
        let record = gateway.config.record.clone();
        let files = || evidence::record_files(&record).unwrap().len();
        while files() < 2 {
            assert!(status(&gateway)["fingerprint"].is_string());
        }
        // The copy has the same files, and its last file has one line less.
        let older = dir.join("older");
        copy_record(&record, &older);
        let last = status(&gateway)["fingerprint"].clone();
        assert_eq!(files(), 2);

        // The read takes a file whole before its first line comes here, so the second file is not
        // read yet.
        let whole = dir.join("whole");
        let mut seen = 0;
        let read = gateway.read_record(|_| {
            if seen == 0 {
                fs::rename(&record, &whole).unwrap();
                fs::rename(&older, &record).unwrap();
            }
            seen += 1;
        });
        let error = read.unwrap_err().to_string();
        assert!(error.contains("another record"), "{error}");
        assert_eq!(seen, evidence::read_all(&record).unwrap().len());
        // The next read finds it before the first line.
        let error = gateway.read_record(|_| panic!("a line")).unwrap_err();
        assert!(error.to_string().contains("another folder"), "{error}");

        fs::rename(&record, &older).unwrap();
        fs::rename(&whole, &record).unwrap();
        assert_eq!(json!(gateway.read_record(|_| {}).unwrap()), last);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_poisoned_writer_lock_keeps_the_writer() {
        let (gateway, dir) = test_gateway("poison");
        assert!(status(&gateway)["fingerprint"].is_string());
        poison(&gateway.record);
        let response = status(&gateway);
        let fingerprint = response["fingerprint"].as_str().unwrap_or_else(|| {
            panic!("no fingerprint in {response}");
        });
        assert!(!gateway.record.is_poisoned());
        let lines = evidence::read_all(&gateway.config.record).unwrap();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[1]["seq"], 2);
        assert_eq!(
            evidence::verify_chain(&gateway.config.record).unwrap(),
            fingerprint
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_writer_goes_on_when_its_folder_is_back() {
        let (gateway, dir) = test_gateway("folder-back");
        let record = gateway.config.record.clone();
        assert!(status(&gateway)["fingerprint"].is_string());
        let saved = dir.join("saved");
        fs::rename(&record, &saved).unwrap();
        fs::write(&record, b"not a folder").unwrap();
        assert_eq!(status(&gateway)["error"], "record_failed");
        // While the record folder is missing, the gateway does not start a new record.
        fs::remove_file(&record).unwrap();
        assert_eq!(status(&gateway)["error"], "record_failed");
        assert!(!record.exists());
        fs::rename(&saved, &record).unwrap();
        let response = status(&gateway);
        let fingerprint = response["fingerprint"].as_str().unwrap_or_else(|| {
            panic!("no fingerprint in {response}");
        });
        let lines = evidence::read_all(&record).unwrap();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[1]["seq"], 2);
        assert_eq!(evidence::verify_chain(&record).unwrap(), fingerprint);
        fs::remove_dir_all(dir).unwrap();
    }

    /// Two user ids that no machine has, so they have no role.
    const NO_ROLE: [u32; 2] = [4_000_000_001, 4_000_000_002];

    /// A caller of a machine whose user file does not name it.
    fn caller(uid: u32, role: Option<Role>) -> Caller {
        Caller {
            uid,
            user: None,
            role,
        }
    }

    /// One connection of a user.
    struct Peer {
        stream: BufReader<UnixStream>,
    }

    impl Peer {
        /// A connection of a user without a role that has its place, served by a thread of its own.
        fn new(gateway: &Arc<Gateway>, uid: u32) -> Peer {
            Peer::of(gateway, caller(uid, None))
        }

        /// The same for any caller.
        fn of(gateway: &Arc<Gateway>, caller: Caller) -> Peer {
            let (client, server) = UnixStream::pair().unwrap();
            let gateway = Arc::clone(gateway);
            thread::spawn(move || gateway.serve(server, &caller));
            Peer::over(client)
        }

        fn over(client: UnixStream) -> Peer {
            // macOS refuses the option when the gateway has already closed the connection. A read
            // then ends at once.
            if let Err(e) = client.set_read_timeout(Some(Duration::from_secs(20))) {
                assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e}");
            }
            Peer {
                stream: BufReader::new(client),
            }
        }

        /// Sends these bytes and gives the answer, or `None` when the gateway closes the connection
        /// without one.
        fn try_send(&mut self, bytes: &[u8]) -> Option<Value> {
            // The gateway can have closed the connection already.
            let _ = self.stream.get_mut().write_all(bytes);
            self.read()
        }

        /// The next answer, or `None` at the end of the connection. Linux gives an error in place of
        /// the end when the gateway left bytes unread.
        fn read(&mut self) -> Option<Value> {
            let mut line = String::new();
            match self.stream.read_line(&mut line) {
                Ok(0) => None,
                Ok(_) => Some(serde_json::from_str(&line).unwrap()),
                Err(e) if e.kind() == ErrorKind::ConnectionReset => None,
                Err(e) => panic!("no answer and no end of the connection: {e}"),
            }
        }

        /// Sends these bytes and gives the answer.
        fn send(&mut self, bytes: &[u8]) -> Value {
            self.stream.get_mut().write_all(bytes).unwrap();
            let mut line = String::new();
            self.stream.read_line(&mut line).unwrap();
            serde_json::from_str(&line).unwrap()
        }
    }

    /// The first operator and the first approver of [`Door`].
    const OPERATOR: u32 = 1_000;
    const APPROVER: u32 = 2_000;
    /// The first user without a role of [`Door`].
    const GUEST: u32 = 4_000_000_000;

    /// The user of a uid of the tests: 1000 to 1999 are operators, 2000 to 2999 approvers.
    fn test_user(uid: u32) -> Caller {
        let role = match uid {
            1_000..2_000 => Some(Role::Operator),
            2_000..3_000 => Some(Role::Approver),
            _ => None,
        };
        Caller {
            uid,
            user: Some(format!("user-{uid}")),
            role,
        }
    }

    /// What the lookups of a test do.
    #[derive(Default)]
    struct Lookups {
        /// The users whose lookup does not end.
        held: Mutex<HashSet<u32>>,
        released: Condvar,
        /// The users who have no role any more.
        lost: Mutex<HashSet<u32>>,
        /// The users whose lookup fails, with the role that is left.
        failing: Mutex<HashMap<u32, Option<Role>>>,
    }

    impl Lookups {
        fn identify(&self, uid: u32) -> Found {
            let held = self.held.lock().unwrap();
            let held = self.released.wait_while(held, |held| held.contains(&uid));
            drop(held.unwrap());
            let mut caller = test_user(uid);
            if self.lost.lock().unwrap().contains(&uid) {
                caller.role = None;
            }
            let failed = self.failing.lock().unwrap().get(&uid).copied();
            if let Some(left) = failed {
                caller.role = left;
            }
            Found {
                caller,
                certain: failed.is_none(),
            }
        }

        fn hold(&self, uids: impl IntoIterator<Item = u32>) {
            self.held.lock().unwrap().extend(uids);
        }

        fn release(&self) {
            self.held.lock().unwrap().clear();
            self.released.notify_all();
        }
    }

    /// The user of a test client, from the name of its own socket, `<uid>-<number>`. A client that is
    /// already gone has no name on macOS. It counts as a new user without a role each time.
    fn test_uid(stream: &UnixStream) -> nix::Result<u32> {
        static GONE: AtomicU32 = AtomicU32::new(3_000_000_000);
        let address = stream.peer_addr().ok();
        let path = address.as_ref().and_then(|a| a.as_pathname());
        let name = path.and_then(|p| p.file_name()?.to_str());
        Ok(name.map_or_else(
            || GONE.fetch_add(1, Ordering::Relaxed),
            |name| name.split_once('-').unwrap().0.parse().unwrap(),
        ))
    }

    /// A test gateway behind the accept loop, on a real socket. All clients belong to the user of
    /// the test process, so the gateway takes the user from the name of the client's socket.
    struct Door {
        gateway: Arc<Gateway>,
        places: Places,
        lookups: Arc<Lookups>,
        dir: PathBuf,
    }

    impl Door {
        /// Opens the door. The thread of the accept loop ends with the test process.
        fn open(name: &str) -> Door {
            let (gateway, dir) = test_gateway(name);
            fs::create_dir(dir.join("c")).unwrap();
            let door = Door {
                gateway,
                places: Places::default(),
                lookups: Arc::default(),
                dir,
            };
            let listener = bind(&door.gateway.config.socket);
            let (gateway, places) = (Arc::clone(&door.gateway), door.places.clone());
            let lookups = Arc::clone(&door.lookups);
            thread::spawn(move || {
                accept(&gateway, &places, &listener, test_uid, move |uid| {
                    lookups.identify(uid)
                })
            });
            door
        }

        fn try_connect(&self, uid: u32) -> nix::Result<UnixStream> {
            static NUMBER: AtomicU32 = AtomicU32::new(0);
            let number = NUMBER.fetch_add(1, Ordering::Relaxed);
            let own = self.dir.join("c").join(format!("{uid}-{number}"));
            let flags = SockFlag::empty();
            let client = socket(AddressFamily::Unix, SockType::Stream, flags, None)?;
            // A child process of another test must not keep the connection open.
            fcntl(&client, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
            nix::sys::socket::bind(client.as_raw_fd(), &UnixAddr::new(&own)?)?;
            let to = UnixAddr::new(&self.gateway.config.socket)?;
            let connected = connect(client.as_raw_fd(), &to);
            fs::remove_file(own).unwrap();
            connected.map(|()| client.into())
        }

        fn connect(&self, uid: u32) -> Peer {
            Peer::over(self.try_connect(uid).unwrap())
        }

        /// Sends one request on a connection of its own.
        fn ask(&self, uid: u32, request: &Value) -> Option<Value> {
            self.connect(uid)
                .try_send(format!("{request}\n").as_bytes())
        }

        /// Asks for `status`. An operator and an approver get `not_available`.
        fn status(&self, uid: u32) -> Option<Value> {
            let answer = self.ask(uid, &json!({ "op": "status" }))?;
            let role = test_user(uid).role;
            let expected = if role.is_some() {
                "not_available"
            } else {
                "no_role"
            };
            assert_eq!(answer["error"], expected, "{answer}");
            Some(answer)
        }

        /// Asserts that a `stop` of the user gets through.
        fn stop(&self, uid: u32) {
            let answer = self.ask(uid, &json!({ "op": "stop" }));
            let answer = answer.unwrap_or_else(|| panic!("no answer to the stop of {uid}"));
            assert_eq!(answer["ok"], true, "{answer}");
            assert_eq!(answer["stopped"], true, "{answer}");
        }

        /// Four idle connections of the user, each with its ordinary place.
        fn hold_four(&self, uid: u32) -> Vec<Peer> {
            let peers = (0..4).map(|_| {
                let mut peer = self.connect(uid);
                peer.try_send(b"{\"op\":\"status\"}\n").unwrap();
                peer
            });
            peers.collect()
        }

        fn wait_taken(&self, kind: PlaceKind, role: Option<Role>, count: usize) {
            wait_until(
                &format!("not {count} places of {kind:?} for {role:?}"),
                || self.places.taken(kind, role) == count,
            );
        }

        fn closed(&self) -> u64 {
            self.gateway.closed.load(Ordering::Relaxed)
        }

        fn remove(self) {
            fs::remove_dir_all(self.dir).unwrap();
        }
    }

    /// The answers of a target with password login and no other known value.
    fn password_target(key: &PrivateKey) -> SshServer {
        let value = |name: &str, value: &str| (format!("inspect {name}"), Reply::value(value));
        SshServer::start_with(
            key,
            Replies {
                by_command: HashMap::from([
                    value("helper_checksum", &helper_checksum()),
                    value("os_release", "debian 13"),
                    value("ssh_password_login", "enabled"),
                ]),
                default: Reply {
                    exit: 1,
                    stdout: String::new(),
                    stderr: "no reply for this command\n".into(),
                },
            },
        )
    }

    /// An executor that answers every request with `ok`.
    fn fake_executor(socket: &Path) {
        let listener = UnixListener::bind(socket).unwrap();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let stream = stream.unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                let request: Value = serde_json::from_str(&line).unwrap();
                let answer = json!({
                    "ok": true,
                    "error": null,
                    "detail": null,
                    "op": request["op"],
                    "target": request["target"],
                    "plan_id": request["plan_id"],
                });
                send_response(&stream, &answer).unwrap();
            }
        });
    }

    /// Users without a role hold every place they can get and try again all the time. An operator
    /// still checks and plans, an approver approves, and a stop gets through.
    #[test]
    fn users_without_a_role_keep_nobody_out() {
        let door = Door::open("flood");
        let key = random_key();
        let server = password_target(&key);
        let write = |name: &str, text: &str| fs::write(door.dir.join(name), text).unwrap();
        write("scope.toml", &server.target("web-1", &server.host_key));
        write("read-key", &key.to_openssh(LineEnding::LF).unwrap());
        let mode = fs::Permissions::from_mode(0o600);
        fs::set_permissions(door.dir.join("read-key"), mode).unwrap();
        let approver = test_user(APPROVER).user.unwrap();
        write("approvers", &signing::approvers_line("key-1", &approver, 7));
        write("approvers-revoked", "");
        let feed = door.dir.join("feed");
        let config = format!(
            "guard_delay_seconds = 30\nplan_expiry_seconds = 3600\nadvisories.feed_dir = \"{}\"\n",
            feed.display()
        );
        write("config.toml", &config);
        fake_executor(&door.gateway.config.executor_socket);

        let stop = AtomicBool::new(false);
        let (held, tries, closed) = (AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0));
        thread::scope(|s| {
            let _stop = StopOnDrop(&stop);
            for uid in GUEST..GUEST + 16 {
                let (door, stop, held, tries, closed) = (&door, &stop, &held, &tries, &closed);
                s.spawn(move || {
                    let mut mine = Vec::new();
                    while !stop.load(Ordering::Relaxed) {
                        if mine.len() == 4 {
                            thread::sleep(Duration::from_millis(5));
                            continue;
                        }
                        let mut peer = door.connect(uid);
                        tries.fetch_add(1, Ordering::Relaxed);
                        match peer.try_send(b"{}\n") {
                            Some(answer) => {
                                assert_eq!(answer["error"], "no_role");
                                held.fetch_add(1, Ordering::Relaxed);
                                mine.push(peer);
                            }
                            None => {
                                closed.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                });
            }
            wait_until("the users without a role hold no 8 places", || {
                held.load(Ordering::Relaxed) == 8
            });
            wait_until("no connection was closed", || {
                closed.load(Ordering::Relaxed) > 0
            });

            let ask = |uid, request: Value| {
                let answer = door.ask(uid, &request);
                let answer = answer.unwrap_or_else(|| panic!("no answer to {request}"));
                assert_eq!(answer["ok"], true, "{answer}");
                answer
            };
            let check = ask(OPERATOR, json!({ "op": "check" }));
            let start = Instant::now();
            loop {
                let status = ask(OPERATOR, json!({ "op": "status", "corr": check["corr"] }));
                if status["state"] != "running" {
                    assert_eq!(status["state"], "complete", "{status}");
                    break;
                }
                assert!(start.elapsed() < Duration::from_secs(60), "{status}");
                thread::sleep(Duration::from_millis(20));
            }
            let request =
                json!({ "op": "fix_plan", "target": "web-1", "check": "ssh-password-login" });
            let plan = ask(OPERATOR, request)["plan"].clone();
            let signature = signing::sign(plan["block"].as_str().unwrap().as_bytes(), 7);
            let request = json!({
                "op": "fix_approve",
                "plan_id": plan["plan_id"],
                "signature": signature,
            });
            assert_eq!(ask(APPROVER, request)["state"], "applied");
            door.stop(OPERATOR);
        });

        // The lines of the users without a role, first without a count.
        let of_guests = || -> Vec<Value> {
            let lines = lines(&door.gateway).into_iter();
            lines
                .filter(|line| line["outputs"]["reason"] == "no_role")
                .collect()
        };
        let mut before = of_guests().len();
        assert!(before <= 4, "{before} lines");
        for windows in [1, 3, 5] {
            write_counts_after(&door.gateway, windows);
            let now = of_guests().len();
            assert!(now - before <= 5, "{} lines in one window", now - before);
            before = now;
        }
        assert!(door.gateway.lock_refusals().all().is_empty());
        let recorded: u64 = of_guests()
            .iter()
            .map(|line| line["outputs"]["counted"].as_u64().unwrap_or(1))
            .sum();
        assert_eq!(recorded, tries.load(Ordering::Relaxed));
        evidence::verify_chain(&door.gateway.config.record).unwrap();
        door.remove();
    }

    /// Ends the other threads of a test, also when its assertion fails.
    struct StopOnDrop<'a>(&'a AtomicBool);

    impl Drop for StopOnDrop<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    #[test]
    fn a_fifth_connection_takes_one_stop() {
        let door = Door::open("fifth");
        let operator = Some(Role::Operator);
        let held = door.hold_four(OPERATOR);
        let before = lines(&door.gateway).len();
        let mut fifth = door.connect(OPERATOR);
        let answer = fifth.try_send(b"{\"op\":\"stop\"}\n").unwrap();
        assert_eq!(answer["stopped"], true, "{answer}");
        assert_eq!(fifth.read(), None);
        assert!(door.gateway.plans.stopped());
        assert_eq!(lines(&door.gateway).len(), before + 1);

        let mut long = vec![b'a'; MAX_LINE + 1];
        long.push(b'\n');
        let others: [&[u8]; 4] = [
            b"{\"op\":\"status\"}\n",
            b"{\"op\":\"evidence_export\"}\n{\"op\":\"stop\"}\n",
            &long,
            b"stop\n",
        ];
        for bytes in others {
            // The place of the last connection comes back shortly after its end.
            door.wait_taken(PlaceKind::Stop, operator, 0);
            assert_eq!(door.connect(OPERATOR).try_send(bytes), None);
        }
        assert_eq!(lines(&door.gateway).len(), before + 1);
        assert_eq!(door.closed(), 0);
        drop(held);
        door.wait_taken(PlaceKind::Ordinary, operator, 0);
        door.remove();
    }

    #[test]
    fn a_stop_place_waits_five_seconds_for_its_line() {
        let door = Door::open("slow-stop");
        let ended = |slow: bool| {
            let uid = OPERATOR + u32::from(slow);
            let _held = door.hold_four(uid);
            let start = Instant::now();
            let mut peer = door.connect(uid);
            let mut writer = peer.stream.get_ref().try_clone().unwrap();
            thread::scope(|s| {
                if slow {
                    s.spawn(move || {
                        // It fails once the gateway closed the connection.
                        for _ in 0..20 {
                            if writer.write_all(b"{").is_err() {
                                break;
                            }
                            thread::sleep(Duration::from_secs(1));
                        }
                    });
                }
                assert_eq!(peer.read(), None);
                let took = start.elapsed();
                assert!(took >= STOP_LINE_TIMEOUT, "{took:?}");
                assert!(took < Duration::from_secs(15), "{took:?}");
            });
        };
        thread::scope(|s| {
            s.spawn(|| ended(false));
            s.spawn(|| ended(true));
        });
        door.wait_taken(PlaceKind::Stop, Some(Role::Operator), 0);
        door.remove();
    }

    #[test]
    fn one_role_leaves_the_other_its_places() {
        let roles = [(OPERATOR, Role::Operator), (APPROVER, Role::Approver)];
        for (name, (full, full_role), (free, _)) in [
            ("full-operators", roles[0], roles[1]),
            ("full-approvers", roles[1], roles[0]),
        ] {
            let door = Door::open(name);
            let digest = add_draft(&door.gateway, "a-draft")["digest"].clone();
            let held: Vec<Vec<Peer>> = (full..full + 6).map(|uid| door.hold_four(uid)).collect();
            assert_eq!(door.places.taken(PlaceKind::Ordinary, Some(full_role)), 24);
            assert_eq!(door.status(full + 6), None);
            door.wait_taken(PlaceKind::Stop, Some(full_role), 0);
            door.stop(full + 6);
            door.wait_taken(PlaceKind::Stop, Some(full_role), 0);

            let stops: Vec<Peer> = (full..full + 4).map(|uid| door.connect(uid)).collect();
            door.wait_taken(PlaceKind::Stop, Some(full_role), 4);
            door.status(free).unwrap();
            if free == APPROVER {
                let approve = json!({ "op": "check_approve", "digest": digest });
                for request in [approve, json!({ "op": "resume" })] {
                    let answer = door.ask(free, &request).unwrap();
                    assert_eq!(answer["ok"], true, "{answer}");
                }
            }
            door.stop(free);
            assert_eq!(door.closed(), 0);
            drop((held, stops));
            door.wait_taken(PlaceKind::Ordinary, Some(full_role), 0);
            door.remove();
        }
    }

    /// Other users connect and close without a pause. An operator whom the gateway has seen gets
    /// each answer soon.
    #[test]
    fn a_flood_of_connects_does_not_keep_an_operator_out() {
        let door = Door::open("connects");
        door.status(OPERATOR).unwrap();
        let stop = AtomicBool::new(false);
        let next = AtomicU32::new(GUEST);
        thread::scope(|s| {
            let _stop = StopOnDrop(&stop);
            for _ in 0..4 {
                s.spawn(|| {
                    while !stop.load(Ordering::Relaxed) {
                        // macOS refuses a connect when the queue is full.
                        let _ = door.try_connect(next.fetch_add(1, Ordering::Relaxed));
                    }
                });
            }
            for _ in 0..20 {
                let start = Instant::now();
                let stream = loop {
                    match door.try_connect(OPERATOR) {
                        Ok(stream) => break stream,
                        Err(Errno::ECONNREFUSED) if cfg!(target_os = "macos") => {}
                        Err(e) => panic!("connecting: {e}"),
                    }
                    assert!(start.elapsed() < Duration::from_secs(10), "no connection");
                };
                let answer = Peer::over(stream).try_send(b"{\"op\":\"status\"}\n");
                assert_eq!(answer.unwrap()["error"], "not_available");
                let took = start.elapsed();
                assert!(took < Duration::from_secs(10), "{took:?}");
            }
        });
        door.remove();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_socket_has_a_short_backlog() {
        let (gateway, dir) = test_gateway("backlog");
        let socket = &gateway.config.socket;
        let _listener = bind(socket);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        runtime.block_on(async {
            let mut waiting = Vec::new();
            // Linux takes one more than the backlog.
            for _ in 0..=BACKLOG {
                waiting.push(tokio::net::UnixStream::connect(socket).await.unwrap());
            }
            let error = tokio::net::UnixStream::connect(socket).await.unwrap_err();
            assert_eq!(error.kind(), ErrorKind::WouldBlock);
        });
        fs::remove_dir_all(dir).unwrap();
    }

    /// Asserts that the record has one line, the shared count with this number.
    fn assert_shared_count(gateway: &Gateway, counted: u64) {
        let lines = lines(gateway);
        assert_eq!(lines.len(), 1);
        assert_eq!(
            lines[0]["inputs"],
            json!({ "caller": { "uid": null, "user": null, "role": null }, "request": null })
        );
        assert_eq!(
            lines[0]["outputs"],
            json!({ "reason": "no_role", "counted": counted })
        );
    }

    #[test]
    fn the_thread_writes_the_closed_connections() {
        let (gateway, dir) = test_gateway("closed-thread");
        *gateway.lock_refusals() = Refusals::new(Duration::from_millis(100));
        let writer = Arc::clone(&gateway);
        thread::spawn(move || writer.write_counts());
        // The thread waits with no open window when they come.
        thread::sleep(Duration::from_millis(50));
        for _ in 0..3 {
            gateway.count_closed();
        }
        let counted = || -> u64 {
            let lines = lines_so_far(&gateway).into_iter();
            lines
                .map(|line| line["outputs"]["counted"].as_u64().unwrap())
                .sum()
        };
        wait_until("no line with every closed connection", || counted() >= 3);
        assert_eq!(counted(), 3);
        // The number was taken, so no later line has it again.
        assert_eq!(gateway.closed.load(Ordering::Relaxed), 0);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_stop_writes_the_closed_connections() {
        let (gateway, dir) = test_gateway("closed-stop");
        for _ in 0..3 {
            gateway.count_closed();
        }
        let mut refusals = gateway.lock_refusals();
        assert!(refusals.all().is_empty());
        let counts = gateway.open_counts(&mut refusals);
        assert_eq!(counts.len(), 1);
        assert!(gateway.write_count(&counts[0]));
        assert_shared_count(&gateway, 3);
        assert_eq!(gateway.closed.load(Ordering::Relaxed), 0);
        drop(refusals);
        fs::remove_dir_all(dir).unwrap();
    }

    /// Lookups that do not end keep only their own lookup places.
    #[test]
    fn a_lookup_that_hangs_leaves_the_others_their_places() {
        let door = Door::open("hanging");
        door.lookups.hold(GUEST..GUEST + 8);
        let mut held: Vec<Peer> = (0..5).map(|_| door.connect(GUEST)).collect();
        door.wait_taken(PlaceKind::Lookup, None, 5);
        assert_eq!(door.places.last_role(OPERATOR), None);
        door.status(OPERATOR).unwrap();
        door.stop(OPERATOR);
        assert_eq!(door.status(GUEST), None);
        assert_eq!(door.closed(), 1);

        door.status(APPROVER).unwrap();
        for uid in GUEST + 1..GUEST + 8 {
            held.extend((0..5).map(|_| door.connect(uid)));
        }
        door.wait_taken(PlaceKind::Lookup, None, 40);
        for uid in [OPERATOR, APPROVER] {
            door.status(uid).unwrap();
            door.stop(uid);
        }
        let new = OPERATOR + 1;
        assert_eq!(door.status(new), None);
        assert_eq!(door.closed(), 2);

        door.lookups.release();
        door.wait_taken(PlaceKind::Lookup, None, 0);
        // 8 of them got a place without a role. A thread counts a closed connection after it gave
        // the lookup place back.
        wait_until("not every closed connection is counted", || {
            door.closed() == 2 + 32
        });
        drop(held);
        door.wait_taken(PlaceKind::Ordinary, None, 0);
        door.status(new).unwrap();

        door.lookups.lost.lock().unwrap().insert(OPERATOR);
        let answer = door.ask(OPERATOR, &json!({ "op": "stop" })).unwrap();
        assert_eq!(answer["error"], "no_role");
        assert_eq!(door.places.last_role(OPERATOR), None);
        door.remove();
    }

    /// An error of the lookup does not make the gateway forget a user whom it has seen.
    #[test]
    fn a_failed_lookup_keeps_the_last_role() {
        let door = Door::open("failing");
        for uid in [OPERATOR, APPROVER] {
            door.status(uid).unwrap();
        }
        // The user lookup of the operator fails, and for the approver only that of the approvers group.
        let left = [(OPERATOR, None), (APPROVER, Some(Role::Operator))];
        door.lookups.failing.lock().unwrap().extend(left);
        let status = json!({ "op": "status" });
        assert_eq!(door.ask(OPERATOR, &status).unwrap()["error"], "no_role");
        let resume = door.ask(APPROVER, &json!({ "op": "resume" })).unwrap();
        assert_eq!(resume["ok"], false, "{resume}");
        assert_eq!(door.places.last_role(OPERATOR), Some(Role::Operator));
        assert_eq!(door.places.last_role(APPROVER), Some(Role::Approver));

        door.lookups.failing.lock().unwrap().clear();
        let others = GUEST..GUEST + 8;
        door.lookups.hold(others.clone());
        let held: Vec<Peer> = others
            .flat_map(|uid| [uid; 5])
            .map(|uid| door.connect(uid))
            .collect();
        door.wait_taken(PlaceKind::Lookup, None, 40);
        for uid in [OPERATOR, APPROVER] {
            door.status(uid).unwrap();
            door.stop(uid);
        }
        door.lookups.release();
        drop(held);
        door.wait_taken(PlaceKind::Lookup, None, 0);
        door.remove();
    }

    /// Enters the members of these groups with the lookups of the test.
    fn enter_test_members(
        places: &Places,
        lookups: &Arc<Lookups>,
        groups: [Vec<u32>; 2],
        limit: Duration,
    ) {
        let lookups = Arc::clone(lookups);
        let identify = move |uid| Some(lookups.identify(uid));
        enter_members(places, groups, |group| group, identify, limit);
    }

    #[test]
    fn the_members_have_their_lookup_places_from_the_start() {
        let door = Door::open("members");
        // One member has lost the role. The lookup of two others fails, and gives a role for one.
        door.lookups.lost.lock().unwrap().insert(OPERATOR + 1);
        let failing = [(APPROVER + 1, Some(Role::Operator)), (APPROVER + 2, None)];
        door.lookups.failing.lock().unwrap().extend(failing);
        enter_test_members(
            &door.places,
            &door.lookups,
            [
                vec![GUEST, OPERATOR + 1, OPERATOR],
                vec![APPROVER + 1, APPROVER + 2, APPROVER],
            ],
            Duration::from_secs(60),
        );
        for uid in [GUEST, OPERATOR + 1, APPROVER + 2] {
            assert_eq!(door.places.last_role(uid), None);
        }
        // The role that was read counts, also when an error left it uncertain.
        assert_eq!(door.places.last_role(APPROVER + 1), Some(Role::Operator));

        let others = GUEST + 1..GUEST + 9;
        door.lookups.hold(others.clone());
        let held: Vec<Peer> = others
            .flat_map(|uid| [uid; 5])
            .map(|uid| door.connect(uid))
            .collect();
        door.wait_taken(PlaceKind::Lookup, None, 40);
        for uid in [OPERATOR, APPROVER] {
            door.status(uid).unwrap();
            door.stop(uid);
        }
        door.lookups.release();
        drop(held);
        door.wait_taken(PlaceKind::Lookup, None, 0);
        door.remove();
    }

    #[test]
    fn a_member_whose_lookup_hangs_delays_only_itself() {
        let places = Places::default();
        let lookups = Arc::new(Lookups::default());
        lookups.hold([OPERATOR]);
        let start = Instant::now();
        enter_test_members(
            &places,
            &lookups,
            [vec![OPERATOR, OPERATOR + 1], vec![APPROVER]],
            Duration::from_millis(200),
        );
        let took = start.elapsed();
        assert!(took >= Duration::from_millis(200), "{took:?}");
        assert!(took < Duration::from_secs(10), "{took:?}");
        wait_until("the other members are not in the table", || {
            places.last_role(OPERATOR + 1).is_some() && places.last_role(APPROVER).is_some()
        });
        assert_eq!(places.last_role(OPERATOR), None);
        lookups.release();
        wait_until("the late member is not in the table", || {
            places.last_role(OPERATOR).is_some()
        });
    }

    #[test]
    fn a_group_whose_lookups_hang_leaves_the_other_group_its_threads() {
        let places = Places::default();
        let lookups = Arc::new(Lookups::default());
        let last = OPERATOR + u32::try_from(MEMBER_LOOKUPS).unwrap();
        lookups.hold(OPERATOR..last);
        enter_test_members(
            &places,
            &lookups,
            [(OPERATOR..=last).collect(), vec![APPROVER]],
            Duration::from_millis(200),
        );
        wait_until("the other group is not in the table", || {
            places.last_role(APPROVER).is_some()
        });
        assert_eq!(places.last_role(last), None, "more lookups than the limit");
        lookups.release();
        wait_until("the late members are not in the table", || {
            (OPERATOR..=last).all(|uid| places.last_role(uid).is_some())
        });
    }

    #[test]
    fn a_member_list_that_hangs_leaves_the_other_group() {
        let places = Places::default();
        let lookups = Arc::new(Lookups::default());
        lookups.hold([GUEST]);
        let (for_lists, for_members) = (Arc::clone(&lookups), Arc::clone(&lookups));
        enter_members(
            &places,
            [(GUEST, OPERATOR), (GUEST + 1, APPROVER)],
            move |(list, member)| {
                for_lists.identify(list);
                vec![member]
            },
            move |uid| Some(for_members.identify(uid)),
            Duration::from_millis(200),
        );
        wait_until("the other group is not in the table", || {
            places.last_role(APPROVER).is_some()
        });
        assert_eq!(places.last_role(OPERATOR), None);
        lookups.release();
        wait_until("the late group is not in the table", || {
            places.last_role(OPERATOR).is_some()
        });
    }

    #[test]
    fn a_group_that_does_not_exist_has_no_members() {
        assert!(member_names("seawall-test-no-such-group").is_empty());
    }

    /// Writes the counts whose window ends in the next `windows` windows.
    fn write_counts_after(gateway: &Gateway, windows: u32) {
        let now = Instant::now() + no_role::WINDOW * windows;
        gateway.write_ended_counts(&mut gateway.lock_refusals(), now);
    }

    fn lines(gateway: &Gateway) -> Vec<Value> {
        evidence::read_all(&gateway.config.record).unwrap()
    }

    /// The same while the thread of the counts can be writing a line.
    fn lines_so_far(gateway: &Gateway) -> Vec<Value> {
        let read = || evidence::read_all(&gateway.config.record);
        crate::whole_lines::whole_lines(Duration::from_secs(10), read).unwrap()
    }

    #[test]
    fn two_users_without_a_role_leave_few_lines() {
        let (gateway, dir) = test_gateway("no-role");
        let marker = "marker-in-a-request";
        let mut long = format!("{{\"op\":\"{marker}");
        long.push_str(&"a".repeat(MAX_LINE - long.len() - 2));
        long.push_str("\"}\n");
        assert_eq!(long.len(), MAX_LINE + 1);
        let short = format!("{{\"op\":\"status\",\"x\":\"{marker}\"}}\n");
        thread::scope(|s| {
            for uid in NO_ROLE {
                let (gateway, long, short) = (&gateway, &long, &short);
                s.spawn(move || {
                    let mut peer = Peer::new(gateway, uid);
                    for i in 0..500 {
                        let request = if i % 50 == 0 { long } else { short };
                        let answer = peer.send(request.as_bytes());
                        assert_eq!(answer["error"], "no_role");
                        assert_eq!(answer.get("fingerprint").is_some(), i == 0, "{answer}");
                    }
                });
            }
        });
        write_counts_after(&gateway, 1);

        let lines = lines(&gateway);
        assert_eq!(lines.len(), 4);
        for uid in NO_ROLE {
            let caller = json!({ "uid": uid, "user": null, "role": null });
            let mine: Vec<&Value> = lines
                .iter()
                .filter(|line| line["inputs"]["caller"] == caller)
                .collect();
            assert_eq!(mine.len(), 2);
            for line in &mine {
                assert_eq!(line["kind"], "refusal");
                for key in ["action", "target", "corr", "state"] {
                    assert_eq!(line[key], Value::Null, "{key}");
                }
            }
            let unread =
                json!({ "bytes": MAX_LINE, "sha256": content::digest(long.trim_end().as_bytes()) });
            assert_eq!(
                mine[0]["inputs"],
                json!({ "caller": caller, "request": null, "unread": unread })
            );
            assert_eq!(mine[0]["outputs"], json!({ "reason": "no_role" }));
            assert_eq!(
                mine[1]["inputs"],
                json!({ "caller": caller, "request": null })
            );
            assert_eq!(
                mine[1]["outputs"],
                json!({ "reason": "no_role", "counted": 499 })
            );
        }
        for file in fs::read_dir(&gateway.config.record).unwrap() {
            let text = fs::read_to_string(file.unwrap().path()).unwrap();
            assert!(!text.contains(marker));
            assert!(text.lines().all(|line| line.len() < 1024));
        }
        evidence::verify_chain(&gateway.config.record).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_shared_count_names_no_user() {
        let (gateway, dir) = test_gateway("no-role-shared");
        for uid in 0..6 {
            let caller = Caller {
                uid: NO_ROLE[0] + uid,
                user: None,
                role: None,
            };
            let answer = gateway.answer(&caller, decide(&complete("{}"), None));
            assert_eq!(answer.get("fingerprint").is_some(), uid < 4, "{answer}");
        }
        write_counts_after(&gateway, 1);
        let lines = lines(&gateway);
        assert_eq!(lines.len(), 5);
        assert_eq!(
            lines[4]["inputs"],
            json!({ "caller": { "uid": null, "user": null, "role": null }, "request": null })
        );
        assert_eq!(
            lines[4]["outputs"],
            json!({ "reason": "no_role", "counted": 2 })
        );
        evidence::verify_chain(&gateway.config.record).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_operator_is_served_while_others_send() {
        let (gateway, dir) = test_gateway("no-role-operator");
        let stop = AtomicBool::new(false);
        // Every connection of the other user has its first answer before the operator starts.
        let started = std::sync::Barrier::new(4 + 1);
        thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    let mut peer = Peer::new(&gateway, NO_ROLE[0]);
                    peer.send(b"{}\n");
                    started.wait();
                    while !stop.load(Ordering::Relaxed) {
                        assert_eq!(peer.send(b"{}\n")["error"], "no_role");
                    }
                });
            }
            started.wait();
            let mut operator = Peer::of(&gateway, caller(OPERATOR, Some(Role::Operator)));
            let answers: Vec<Value> = (0..20)
                .map(|_| operator.send(b"{\"op\":\"evidence_export\"}\n"))
                .collect();
            stop.store(true, Ordering::Relaxed);
            for answer in answers {
                assert_eq!(answer["error"], "not_available", "{answer}");
                assert!(answer["fingerprint"].is_string(), "{answer}");
            }
        });
        let lines = lines(&gateway);
        let operator = lines
            .iter()
            .filter(|line| line["inputs"]["caller"]["role"] == "operator");
        assert_eq!(operator.count(), 20);
        assert_eq!(lines.len(), 21);
        evidence::verify_chain(&gateway.config.record).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_long_line_without_a_role_counts_too() {
        let (gateway, dir) = test_gateway("no-role-long");
        for first in [true, false] {
            let answer = Peer::new(&gateway, NO_ROLE[0]).send(&[b'a'; MAX_LINE + 1]);
            assert_eq!(answer["error"], "line_too_long");
            assert_eq!(answer.get("fingerprint").is_some(), first, "{answer}");
        }
        let lines = lines(&gateway);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["outputs"], json!({ "reason": "line_too_long" }));
        fs::remove_dir_all(dir).unwrap();
    }

    /// With the folder closed, the record opens and the create of its first file fails.
    #[test]
    fn a_refused_line_that_cannot_be_written_is_tried_once_a_minute() {
        if nix::unistd::geteuid().is_root() {
            crate::skip::skip("root writes to a folder of any mode");
            return;
        }
        let (gateway, dir) = test_gateway("no-role-failed");
        let record = &gateway.config.record;
        let mode = |mode| fs::set_permissions(record, fs::Permissions::from_mode(mode)).unwrap();
        mode(0o500);
        let mut peer = Peer::new(&gateway, NO_ROLE[0]);
        assert_eq!(
            peer.send(b"{}\n"),
            json!({ "ok": false, "error": "record_failed" })
        );
        // A request that tried to write would get `record_failed` too.
        for _ in 0..10 {
            assert_eq!(
                peer.send(b"{}\n"),
                json!({ "ok": false, "error": "no_role" })
            );
        }
        write_counts_after(&gateway, 1);
        mode(0o700);
        // The failed try used up its window.
        write_counts_after(&gateway, 1);
        assert!(lines(&gateway).is_empty());
        write_counts_after(&gateway, 3);
        let lines = lines(&gateway);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["outputs"]["counted"], 11);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_thread_writes_the_counts() {
        let (gateway, dir) = test_gateway("no-role-thread");
        *gateway.lock_refusals() = Refusals::new(Duration::from_millis(100));
        let writer = Arc::clone(&gateway);
        thread::spawn(move || writer.write_counts());
        let mut peer = Peer::new(&gateway, NO_ROLE[0]);
        // A slow disk can end a window before its second request, so this sends until one request is
        // only counted. No request comes after that one.
        while peer.send(b"{}\n").get("fingerprint").is_some() {}
        let start = Instant::now();
        loop {
            if let Some(line) = lines_so_far(&gateway).last()
                && line["outputs"].get("counted").is_some()
            {
                assert_eq!(line["outputs"]["counted"], 1);
                break;
            }
            assert!(start.elapsed() < Duration::from_secs(10), "no count line");
            thread::sleep(Duration::from_millis(20));
        }
        fs::remove_dir_all(dir).unwrap();
    }

    /// Asserts that the condition holds within 10 seconds.
    fn wait_until(what: &str, condition: impl Fn() -> bool) {
        let start = Instant::now();
        while !condition() {
            assert!(start.elapsed() < Duration::from_secs(10), "{what}");
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// Set in the child process of a test that runs itself again.
    const CHILD: &str = "SEAWALL_TEST_CHILD";

    /// Runs the test of this name again in a child process with this standard error, because the
    /// one of this process belongs to every test. The child finds `part` in [`CHILD`]. A child whose
    /// standard error is full cannot print a failed assertion and hangs, so it has a time limit.
    fn run_again(name: &str, part: &str, stderr: io::PipeWriter) {
        let mut child = process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("tests::{name}"), "--nocapture"])
            .env(CHILD, part)
            .stdout(process::Stdio::piped())
            .stderr(stderr)
            .spawn()
            .unwrap();
        let start = Instant::now();
        let mut in_time = true;
        while child.try_wait().unwrap().is_none() {
            if start.elapsed() > Duration::from_secs(60) {
                in_time = false;
                child.kill().unwrap();
            }
            thread::sleep(Duration::from_millis(20));
        }
        let output = child.wait_with_output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(in_time, "the child process did not end: {stdout}");
        assert!(output.status.success(), "{stdout}");
        assert!(stdout.contains("1 passed"), "{stdout}");
    }

    /// Ends a child process whose standard error cannot show a failed assertion.
    fn child_fails(why: &str) -> ! {
        println!("{why}");
        process::exit(1);
    }

    #[test]
    fn the_counts_go_on_with_a_broken_standard_error() {
        if std::env::var_os(CHILD).is_none() {
            let (reader, stderr) = io::pipe().unwrap();
            drop(reader);
            let name = "the_counts_go_on_with_a_broken_standard_error";
            run_again(name, "counts", stderr);
            return;
        }
        assert!(writeln!(io::stderr(), "no reader").is_err());
        the_counts_go_on("no-role-broken-stderr");
    }

    #[test]
    fn the_counts_go_on_with_a_full_standard_error() {
        let Some(part) = std::env::var_os(CHILD) else {
            // A message that waits makes `log::wait` false for the rest of a process, so each part
            // has a process of its own.
            for part in ["counts", "panic"] {
                let (_reader, stderr) = full_pipe::full_pipe();
                run_again("the_counts_go_on_with_a_full_standard_error", part, stderr);
            }
            return;
        };
        if part == "panic" {
            a_panic_ends_its_thread();
            return;
        }
        the_counts_go_on("no-role-full-stderr");
        // The messages about the failed writes still wait for the reader.
        assert!(!log::wait(Duration::from_millis(10)));
    }

    /// A thread that panics ends, although its message still waits for the reader. It first gives
    /// the message [`LOG_WAIT`], so that an end of the process right after a panic does not lose it.
    fn a_panic_ends_its_thread() {
        log::start().unwrap();
        let start = Instant::now();
        let panicking = thread::spawn(|| panic!("a test panic"));
        while !panicking.is_finished() {
            if start.elapsed() > Duration::from_secs(10) {
                child_fails("the thread that panicked still waits for standard error");
            }
            thread::sleep(Duration::from_millis(20));
        }
        if start.elapsed() < LOG_WAIT {
            child_fails("the thread that panicked did not wait for its message");
        }
        assert!(panicking.join().is_err());
        assert!(!log::wait(Duration::ZERO));
    }

    /// The thread of the counts writes a count once the record is back, after a try that failed. A
    /// proof check that fails in the meantime does not hold it up either.
    fn the_counts_go_on(name: &str) {
        let (gateway, dir) = test_gateway(name);
        assert_eq!(domain_flow::tests::add(&gateway)["ok"], true);
        *gateway.lock_refusals() = Refusals::new(Duration::from_millis(100));
        let record = &gateway.config.record;
        let saved = dir.join("saved");
        fs::rename(record, &saved).unwrap();
        fs::write(record, b"not a folder").unwrap();
        let answer = Peer::new(&gateway, NO_ROLE[0]).send(b"{}\n");
        assert_eq!(answer["error"], "record_failed");
        let prover = Arc::clone(&gateway);
        let proof = thread::spawn(move || prover.token(domain_flow::tests::A).is_err());
        wait_until("the proof check does not end", || proof.is_finished());
        assert!(proof.join().unwrap());
        // A failed try of the thread moves the end of the window.
        let end = gateway.lock_refusals().next_end();
        assert!(end.is_some());
        let writer = Arc::clone(&gateway);
        thread::spawn(move || writer.write_counts());
        wait_until("no try to write the count", || {
            gateway.lock_refusals().next_end() != end
        });
        fs::remove_file(record).unwrap();
        fs::rename(&saved, record).unwrap();
        // The first line is the one of the domain.
        wait_until("no count line", || lines_so_far(&gateway).len() > 1);
        assert_eq!(lines(&gateway)[1]["outputs"]["counted"], 1);
        fs::remove_dir_all(dir).unwrap();
    }

    /// Sends a request as an approver.
    fn send(gateway: &Arc<Gateway>, request: Value) -> Value {
        let caller = Caller {
            uid: 0,
            user: None,
            role: Some(Role::Approver),
        };
        gateway.answer(
            &caller,
            decide(&complete(&request.to_string()), caller.role),
        )
    }

    /// Adds a valid draft with this id.
    fn add_draft(gateway: &Arc<Gateway>, id: &str) -> Value {
        let text = format!(
            r#"[[check]]
id = "{id}"
title = "A title"
area = "packages"
class = "human-only"
exposure = "initial-access"
distributions = ["debian 13"]
profiles = ["baseline", "strict"]
retest = "always"
read = [{{ fact = "package_version", argument = "curl", finding_when = {{ version_below = "1.0" }} }}]
advice = "Upgrade it."
"#
        );
        send(gateway, json!({ "op": "draft_add", "text": text }))
    }

    /// Adds a draft with this id, approves it and gives its digest.
    fn approve_draft(gateway: &Arc<Gateway>, id: &str) -> Value {
        let digest = add_draft(gateway, id)["digest"].clone();
        let approved = send(gateway, json!({ "op": "check_approve", "digest": digest }));
        assert_eq!(approved["ok"], true, "{approved}");
        digest
    }

    fn copy_record(from: &Path, to: &Path) {
        fs::create_dir(to).unwrap();
        for file in evidence::record_files(from).unwrap() {
            fs::copy(&file, to.join(file.file_name().unwrap())).unwrap();
        }
    }

    #[test]
    fn check_files_wait_for_the_record_after_a_panic() {
        let (gateway, dir) = test_gateway("files-wait");
        let record = gateway.config.record.clone();
        let saved = dir.join("saved");
        approve_draft(&gateway, "a");
        let b = add_draft(&gateway, "b")["digest"].clone();
        poison(&gateway.approvals);
        fs::rename(&record, &saved).unwrap();
        // The read of the record fails, so nothing is decided and the state is still not trusted.
        let approve_b = json!({ "op": "check_approve", "digest": b });
        let withdraw_a = json!({ "op": "check_withdraw", "id": "a" });
        assert_eq!(send(&gateway, approve_b.clone()), record_failed());
        assert_eq!(send(&gateway, withdraw_a.clone()), record_failed());
        assert_eq!(add_draft(&gateway, "c"), record_failed());
        assert!(!record.exists());
        assert!(gateway.approvals.is_poisoned());

        // An empty folder in its place is not the record.
        fs::create_dir(&record).unwrap();
        assert_eq!(send(&gateway, approve_b.clone()), record_failed());
        assert!(gateway.approvals.is_poisoned());
        assert!(evidence::record_files(&record).unwrap().is_empty());
        fs::remove_dir(&record).unwrap();

        // The record is back, and the next operation decides from it.
        fs::rename(&saved, &record).unwrap();
        assert_eq!(add_draft(&gateway, "a")["approved"], true);
        assert!(!gateway.approvals.is_poisoned());
        assert_eq!(send(&gateway, approve_b)["ok"], true);
        assert_eq!(send(&gateway, withdraw_a)["ok"], true);
        evidence::verify_chain(&record).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_older_copy_of_the_record_does_not_bring_a_withdrawn_file_back() {
        let (gateway, dir) = test_gateway("files-older");
        let record = gateway.config.record.clone();
        approve_draft(&gateway, "a");
        let older = dir.join("older");
        copy_record(&record, &older);
        let withdraw = json!({ "op": "check_withdraw", "id": "a" });
        assert_eq!(send(&gateway, withdraw.clone())["ok"], true);
        let whole = dir.join("whole");
        fs::rename(&record, &whole).unwrap();
        fs::rename(&older, &record).unwrap();
        poison(&gateway.approvals);
        assert_eq!(send(&gateway, withdraw.clone()), record_failed());
        assert!(gateway.approvals.is_poisoned());
        // The older copy got no line.
        assert_eq!(evidence::read_all(&record).unwrap().len(), 2);
        fs::remove_dir_all(&record).unwrap();
        fs::rename(&whole, &record).unwrap();
        assert_eq!(send(&gateway, withdraw)["error"], "not_approved");
        assert_eq!(add_draft(&gateway, "a")["error"], "id_taken");
        evidence::verify_chain(&record).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    /// A panic can come between the line and the change of the state.
    #[test]
    fn a_line_that_the_state_missed_counts_after_a_panic() {
        let (gateway, dir) = test_gateway("files-missed");
        let record = gateway.config.record.clone();
        let digest = add_draft(&gateway, "a")["digest"].clone();
        let caller = Caller {
            uid: 0,
            user: None,
            role: Some(Role::Approver),
        };
        let line = gateway.write_file_line(
            &caller,
            "check_approve",
            &json!({}),
            Kind::Approval,
            json!({ "digest": digest }),
            json!({ "id": "a", "class": "human-only", "origin": "person" }),
        );
        assert!(line.is_some());
        poison(&gateway.approvals);
        let again = send(&gateway, json!({ "op": "check_approve", "digest": digest }));
        assert_eq!(again["error"], "id_taken", "{again}");
        let withdrawn = send(&gateway, json!({ "op": "check_withdraw", "id": "a" }));
        assert_eq!(withdrawn["digest"], digest, "{withdrawn}");
        evidence::verify_chain(&record).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_panic_with_the_check_files_held_causes_one_read_of_the_record() {
        let (gateway, dir) = test_gateway("files-panic");
        // A draft that only the state has shows whether the state was read again.
        let mark = "f".repeat(64);
        let approve = json!({ "op": "check_approve", "digest": mark });
        let plant = || {
            let draft = Draft {
                id: None,
                origin: "person".into(),
                valid: false,
            };
            let mut approvals = gateway.approvals.lock().unwrap();
            approvals.drafted(mark.clone(), draft);
        };
        // No content is stored under the digest, so both operations refuse it.
        let known = || *gateway.approvals.lock().unwrap() != Approvals::default();
        plant();
        poison(&gateway.approvals);
        assert_eq!(send(&gateway, approve.clone())["error"], "draft_unknown");
        assert!(!gateway.approvals.is_poisoned());
        assert!(!known());
        plant();
        assert_eq!(send(&gateway, approve)["error"], "draft_unknown");
        assert!(known());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_draft_that_cannot_be_stored_writes_one_refusal() {
        let (gateway, dir) = test_gateway("files-content");
        fs::write(&gateway.config.content, b"a file").unwrap();
        assert_eq!(add_draft(&gateway, "a")["error"], "content_failed");
        let lines = evidence::read_all(&gateway.config.record).unwrap();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["kind"], "refusal");
        assert_eq!(
            lines[0]["outputs"],
            json!({ "reason": "content_failed", "id": "a" })
        );
        // The id is free, and the draft can be added once the folder can be used.
        fs::remove_file(&gateway.config.content).unwrap();
        assert_eq!(add_draft(&gateway, "a")["valid"], true);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_entry_of_the_recovery_stays_one_line_that_the_journal_does_not_cut() {
        // The limit is in the middle of a character.
        let line = recovery_line(&format!("a\n{}", "é".repeat(RECOVERY_LINE)));
        let kept = "é".repeat((RECOVERY_LINE - 3) / 2);
        assert!(line == format!("a\\n{kept} (cut)"), "{} bytes", line.len());
        assert!("seawall-gatewayd: recovery: ".len() + line.len() < 48 * 1024);
    }
}
