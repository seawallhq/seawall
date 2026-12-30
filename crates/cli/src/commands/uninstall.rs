//! `seawall uninstall`: removes the tool's own files from the tool's machine and prints the
//! commands that remove what the tool places on a target.
//!
//! It runs as root. `--root <dir>`, default `/`, goes before every path and to `userdel --root`
//! and `groupdel --root`, so the tests run in a temporary folder. `--root` is for tests only:
//! `systemctl` and `chown` still act on the live host. The steps, in order:
//!
//! 1.  It reads the record and the scope file, when they exist, before it removes anything: the
//!     `placed` lines with no `removed` line of the same `target` and `corr`, the plans that are
//!     not settled, and the target names. A record or a scope file that cannot be read is named in
//!     the output and does not stop the run.
//! 2.  It stops the timer of the download and a download that is running, so none writes its folder
//!     again. It clears the failed state of the download, which systemd lists until the next start of
//!     the machine. Then `systemctl disable --now` each of the retest timer, the gateway, the lookup
//!     service and the executor whose unit file exists, and `systemctl stop seawall-retest.service`, so
//!     a retest that is running keeps no process of `seawall-retest` for `userdel`.
//! 3.  It removes, when they exist: the seven unit files (then `systemctl daemon-reload`),
//!     `/etc/seawall/`, the two files of the probe key, `/var/lib/seawall/keys/`, the two folders of
//!     the security data, which is public, `/etc/sysusers.d/seawall.conf`, the five users (`userdel`),
//!     the groups of their names that `/etc/group` still lists and the two role groups (`groupdel`),
//!     and the five programs, `seawall` last. A `feed_dir` that the operator chose stays.
//! 4.  It keeps the record folder, because the record must stay checkable without the tool (CUJ
//!     6), and the content folder, when it exists, because the record names its files. Before
//!     `userdel` and `groupdel`, while one of the tool's users or groups still exists, it gives
//!     each folder to root with `chown -R 0:0`, so a user or group that later gets a freed id
//!     cannot read it. A second run finds no user or group, so it runs no `chown`.
//! 5.  It reads the record again, also after a failed step, because the gateway can start a plan
//!     until step 2 stops it. When this read fails, the first one still counts.
//! 6.  It prints a warning for each plan that is not settled, then the commands that remove the
//!     items on each target. It reverses nothing: a step that stays applied stays.
//!
//! A failed command or removal stops the run with `uninstall_failed`, after the lines of what it
//! removed so far, the `placed` lines, the target names, the warnings and the target commands. The
//! scope file may be gone by then, so a second run may not name the targets. A second run goes on
//! from there, and after a whole run it removes nothing.
//!
//! See docs/designs/seawall.md, "What the tool places on a target", "Non-Functional
//! Requirements" (Uninstall), "CUJ 6: Verify the record without the tool" and "Detailed
//! Implementation Plan", "7. `crates/cli/`" and "8. `packaging/`".

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;

use nix::unistd::Uid;
use serde_json::{Value, json};
use web::{Fold, PlanState};

use crate::output::Outcome;
use crate::record::RETRY_DELAY;

/// The unit files, in the order of their removal.
const UNITS: [&str; 7] = [
    "seawall-fetch.timer",
    "seawall-fetch.service",
    "seawall-retest.timer",
    "seawall-retest.service",
    "seawall-gatewayd.service",
    "seawall-lookupd.service",
    "seawall-executord.service",
];
/// The units that `systemctl disable --now` stops, in order, after those of the download.
const ENABLED_UNITS: [&str; 4] = [
    "seawall-retest.timer",
    "seawall-gatewayd.service",
    "seawall-lookupd.service",
    "seawall-executord.service",
];
/// The service users, in the order of their removal. Each has a group of its name. `seawall-gw` is
/// a member of the groups `seawall-lookup` and `seawall-feed`, so it goes before them.
const USERS: [&str; 5] = [
    "seawall-retest",
    "seawall-exec",
    "seawall-gw",
    "seawall-lookup",
    "seawall-feed",
];
/// The role groups.
const ROLE_GROUPS: [&str; 2] = ["seawall-operators", "seawall-approvers"];
/// The programs, in the order of their removal: `seawall` last.
const PROGRAMS: [&str; 5] = [
    "/usr/local/bin/seawall-fetch",
    "/usr/local/bin/seawall-gatewayd",
    "/usr/local/bin/seawall-lookupd",
    "/usr/local/bin/seawall-executord",
    "/usr/local/bin/seawall",
];
const RECORD: &str = "/var/lib/seawall/record";
/// The files that the record names by digest, such as draft check files.
const CONTENT: &str = "/var/lib/seawall/content";
/// The security data that `seawall-fetch.service` wrote, and the gateway's own copy of it.
const ADVISORIES: [&str; 2] = ["/var/lib/seawall-feed", "/var/lib/seawall/advisories"];
const SCOPE: &str = "/etc/seawall/scope.toml";
/// The files of `seawall probe key`, removed by name before their folder, so the output names them.
const PROBE_KEY: [&str; 2] = [
    "/var/lib/seawall/keys/gw/probe",
    "/var/lib/seawall/keys/probe.pub",
];

/// The commands that remove the items of "What the tool places on a target", the same on every
/// target. The order keeps the undo of a fix that runs when they start:
///
/// 1.  The sockets close, so no new call starts, those of the fixes first. Those of the two
///     guards stay, because an SSH fix or a firewall fix that runs, and its undo, stop their timer through
///     one. Each one has a call of
///     `systemctl` of its own, because a target of an earlier version lacks some of them. With one unit
///     missing, `systemctl disable` of Ubuntu 24.04 closes none of the others in the same call.
/// 2.  The loop waits for the fixes that run. `RuntimeMaxSec=300` of their units ends the wait.
/// 3.  Each fix has its name in `pending` by now, and the timer list names the ones whose guard
///     timer still runs. A plan with a timer has no confirm yet. A plan without one can be
///     unconfirmed too, because a restart of the target ends the timers and `account_lock` can have
///     none. A person undoes what must not stay. The two lines that say so are comments of the shell.
///     The second one also warns when the record of the tool's machine names no open plan.
/// 4.  The guard timers stop, so none fires later and runs a helper that is gone. The next loop
///     waits for a reverse that has started. Then nothing needs the sockets of the guards any more. The
///     timers and the undo services of an SSH fix and of a firewall fix have names of their own.
/// 5.  The rest goes, the state folders last. The boot unit is disabled while its file still
///     exists. The table files go, so a firewall fix that is still applied lasts until the next
///     restart of the target. systemd leaves empty folders and files in the root folder of the firewall
///     fix, so that folder goes with all that is in it. `userdel` has no `-r`, because it refuses a home folder that root
///     owns. `/etc/sudoers.d/seawall` and the two folders in `/var/lib` are from an earlier
///     version.
pub(crate) const TARGET_COMMANDS: [&str; 24] = [
    "for name in fix-ssh fix-account fix-firewall check files check-root read-ssh read-firewall; do systemctl disable --now seawall-$name.socket; done",
    "while systemctl list-units --plain --no-legend --state=activating,active,deactivating 'seawall-fix-*@*.service' | grep -q .; do sleep 1; done",
    "/usr/local/sbin/seawall-helper inspect pending",
    "systemctl --no-pager --full list-timers 'seawall-reverse-*' 'seawall-undo-ssh@*' 'seawall-undo-firewall@*'",
    "# Undo each listed plan that must not stay: /usr/local/sbin/seawall-helper reverse <plan id>",
    "# WARNING: a plan with a timer still waits for its confirm. The next command stops its automatic undo, so its step then stays",
    "systemctl stop 'seawall-reverse-*.timer' 'seawall-undo-ssh@*.timer' 'seawall-undo-firewall@*.timer'",
    "while systemctl list-units --plain --no-legend --state=activating,active,deactivating 'seawall-reverse-*.service' 'seawall-undo-ssh@*.service' 'seawall-undo-firewall@*.service' | grep -q .; do sleep 1; done",
    "for name in guard-ssh guard-firewall; do systemctl disable --now seawall-$name.socket; done",
    "systemctl stop 'seawall-check@*.service' 'seawall-files@*.service' 'seawall-check-root@*.service' 'seawall-read-ssh@*.service' 'seawall-read-firewall@*.service' 'seawall-guard-ssh@*.service' 'seawall-guard-firewall@*.service'",
    "systemctl disable seawall-firewall.service",
    "userdel seawall-read",
    "userdel seawall-write",
    "userdel seawall-check",
    "userdel seawall-files",
    "userdel seawall-read-ssh",
    "userdel seawall-read-firewall",
    "userdel seawall-fix-firewall",
    "rm -f /usr/local/sbin/seawall-helper /etc/sudoers.d/seawall /etc/systemd/system/seawall-check.socket /etc/systemd/system/seawall-check@.service /etc/systemd/system/seawall-files.socket /etc/systemd/system/seawall-files@.service /etc/systemd/system/seawall-check-root.socket /etc/systemd/system/seawall-check-root@.service /etc/systemd/system/seawall-read-ssh.socket /etc/systemd/system/seawall-read-ssh@.service /etc/systemd/system/seawall-read-firewall.socket /etc/systemd/system/seawall-read-firewall@.service /etc/systemd/system/seawall-fix-ssh.socket /etc/systemd/system/seawall-fix-ssh@.service /etc/systemd/system/seawall-fix-account.socket /etc/systemd/system/seawall-fix-account@.service /etc/systemd/system/seawall-fix-firewall.socket /etc/systemd/system/seawall-fix-firewall@.service /etc/systemd/system/seawall-guard-ssh.socket /etc/systemd/system/seawall-guard-ssh@.service /etc/systemd/system/seawall-undo-ssh@.service /etc/systemd/system/seawall-guard-firewall.socket /etc/systemd/system/seawall-guard-firewall@.service /etc/systemd/system/seawall-undo-firewall@.service /etc/systemd/system/seawall-firewall.service /etc/systemd/system/nftables.service.d/00-seawall.conf /etc/systemd/system/nftables.service.d/seawall.conf /etc/systemd/system/nftables.service.d/seawall-path.conf /etc/seawall-target/.lock",
    "systemctl daemon-reload",
    "rm -rf /run/seawall-target /etc/seawall-target/login /var/lib/seawall-read /var/lib/seawall-write",
    "rm -rf /etc/seawall-target/nftables /etc/seawall-target/root",
    "rm -rf /var/lib/seawall-target",
    "rm -rf /var/lib/seawall-pending",
];

/// `path`, an absolute path of the live host, under `root`.
fn under(root: &Path, path: &str) -> PathBuf {
    root.join(path.trim_start_matches('/'))
}

/// Whether the run must refuse with `not_root`: on the live host, as a user that is not root.
fn refuses(root: &Path, euid_is_root: bool) -> bool {
    root == Path::new("/") && !euid_is_root
}

/// The names in the first field of a file in the form of `/etc/passwd` or `/etc/group`. A
/// missing file names nobody.
fn names(file: &Path) -> io::Result<BTreeSet<String>> {
    let text = match fs::read_to_string(file) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(e) => return Err(e),
    };
    Ok(text
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split(':').next())
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .collect())
}

/// The `placed` lines of the record with no later `removed` line of the same `target` and
/// `corr`.
#[derive(Debug, Default)]
struct Placed(Vec<Value>);

impl Placed {
    fn line(&mut self, line: Value) {
        match line.get("kind").and_then(Value::as_str) {
            Some("placed") => self.0.push(line),
            Some("removed") => self.0.retain(|p| {
                p.get("target") != line.get("target") || p.get("corr") != line.get("corr")
            }),
            _ => {}
        }
    }
}

/// A plan that the record does not settle: its step can be in force on the target.
struct OpenPlan {
    id: String,
    target: String,
}

/// The open plans, in the order of their first lines. These are the plans that the recovery of the
/// gateway calls open. In the state `Applied`, a plan has its confirm.
fn open_plans(fold: &Fold) -> Vec<OpenPlan> {
    fold.plans()
        .iter()
        .filter(|plan| match plan.state {
            PlanState::Applying
            | PlanState::ReverseDue
            | PlanState::Reversing
            | PlanState::ReverseFailed
            | PlanState::Unknown => true,
            PlanState::Planned
            | PlanState::NotKept
            | PlanState::Expired
            | PlanState::Declined
            | PlanState::Approved
            | PlanState::Applied
            | PlanState::Failed
            | PlanState::Reversed => false,
        })
        .map(|plan| OpenPlan {
            id: plan.id.clone(),
            target: plan.server.clone(),
        })
        .collect()
}

/// What a read of the record gave: the fingerprint, the `placed` lines and the open plans, or why it
/// failed.
#[derive(Default)]
struct Record {
    fingerprint: Option<String>,
    placed: Vec<Value>,
    open: Vec<OpenPlan>,
    error: Option<String>,
}

/// Reads the record with `read_chain`, once more after a short wait when it fails, since the
/// gateway can still be in the middle of an append. A missing folder is no record. A failed read
/// keeps only the plans that are open in the lines before the failure, each of which passed its
/// checks: a warning too many is safe, and a missing one is not.
fn read_record(record: &Path) -> Record {
    if let Err(e) = fs::symlink_metadata(record)
        && e.kind() == io::ErrorKind::NotFound
    {
        return Record::default();
    }
    let read = || {
        let (mut placed, mut fold) = (Placed::default(), Fold::default());
        let end = evidence::read_chain(record, |line| {
            fold.line(&line);
            placed.line(line);
        });
        let open = open_plans(&fold);
        match end {
            Ok(fp) => Ok((fp, placed.0, open)),
            Err(e) => Err((e, open)),
        }
    };
    match read().or_else(|_| {
        thread::sleep(RETRY_DELAY);
        read()
    }) {
        Ok((fp, placed, open)) => Record {
            fingerprint: Some(fp),
            placed,
            open,
            error: None,
        },
        Err((e, open)) => Record {
            open,
            error: Some(e.to_string()),
            ..Record::default()
        },
    }
}

/// Reads the record again after the units have stopped. `first` is the read from before, which
/// misses a plan that started in between. When this read fails, the `placed` lines and the open
/// plans of `first` stay.
fn read_again(record: &Path, first: Record) -> Record {
    let mut later = read_record(record);
    let had_none = first.fingerprint.is_none() && first.error.is_none();
    if later.fingerprint.is_some() || had_none {
        return later;
    }
    later
        .error
        .get_or_insert_with(|| "the record folder is gone".into());
    later.placed = first.placed;
    let mut open = first.open;
    for plan in later.open {
        if open.iter().all(|known| known.id != plan.id) {
            open.push(plan);
        }
    }
    later.open = open;
    later
}

/// The target names of the scope file, or why it could not be read. A missing file names none.
fn scope_targets(scope: &Path) -> (Vec<String>, Option<String>) {
    if let Err(e) = fs::symlink_metadata(scope)
        && e.kind() == io::ErrorKind::NotFound
    {
        return (Vec::new(), None);
    }
    match gateway::scope::load(scope) {
        Ok(scope) => (scope.targets.into_iter().map(|t| t.name).collect(), None),
        Err(detail) => (Vec::new(), Some(detail)),
    }
}

/// Runs one command and waits for it. Its output is kept, so it never mixes with the output of
/// `seawall`. A failure is the text of `uninstall_failed`.
fn command(program: &str, args: &[&OsStr]) -> Result<(), String> {
    let shown = std::iter::once(program.to_string())
        .chain(args.iter().map(|a| a.to_string_lossy().into_owned()))
        .collect::<Vec<_>>()
        .join(" ");
    let out = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("{shown}: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    Err(format!("{shown}: {}: {}", out.status, stderr.trim()))
}

/// Whether a run gave each kept folder to root.
struct Given {
    record: bool,
    content: bool,
}

/// One run of the removal steps 2 to 4.
struct Removal<'a> {
    root: &'a Path,
    /// What the run removed, in order: a path, `user <name>` or `group <name>`.
    removed: Vec<String>,
}

impl Removal<'_> {
    fn path(&self, path: &str) -> PathBuf {
        under(self.root, path)
    }

    /// Removes a file when it exists. Returns whether it did.
    fn remove_file(&mut self, path: &Path) -> Result<bool, String> {
        match fs::remove_file(path) {
            Ok(()) => {
                self.removed.push(path.display().to_string());
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    /// Removes a folder and all it holds when it exists.
    fn remove_dir(&mut self, path: &Path) -> Result<(), String> {
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(format!("{}: {e}", path.display())),
            Ok(_) => {}
        }
        fs::remove_dir_all(path).map_err(|e| format!("{}: {e}", path.display()))?;
        self.removed.push(path.display().to_string());
        Ok(())
    }

    /// The names that `etc/passwd` or `etc/group` under the root lists.
    fn names(&self, file: &str) -> Result<BTreeSet<String>, String> {
        let path = self.path(file);
        names(&path).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Gives a kept folder to root when it exists. Returns whether it did.
    fn give_to_root(&self, folder: &Path) -> Result<bool, String> {
        if fs::symlink_metadata(folder).is_err() {
            return Ok(false);
        }
        command(
            "chown",
            &["-R".as_ref(), "0:0".as_ref(), folder.as_os_str()],
        )?;
        Ok(true)
    }

    /// Steps 2 to 4. Returns whether the run gave the record folder and the content folder to root.
    fn run(&mut self, record: &Path, content: &Path) -> Result<Given, String> {
        let units = self.path("/etc/systemd/system");
        // Runs `systemctl` with the words and the unit, when its file exists.
        let systemctl = |words: &[&str], unit: &str| {
            if fs::symlink_metadata(units.join(unit)).is_err() {
                return Ok(());
            }
            let args: Vec<&OsStr> = words.iter().chain([&unit]).map(OsStr::new).collect();
            command("systemctl", &args)
        };
        systemctl(&["disable", "--now"], "seawall-fetch.timer")?;
        systemctl(&["stop"], "seawall-fetch.service")?;
        // systemd refuses this for a unit that it has not loaded, such as one that is not failed.
        let _ = systemctl(&["reset-failed"], "seawall-fetch.service");
        for unit in ENABLED_UNITS {
            systemctl(&["disable", "--now"], unit)?;
        }
        systemctl(&["stop"], "seawall-retest.service")?;
        let mut reload = false;
        for unit in UNITS {
            reload |= self.remove_file(&units.join(unit))?;
        }
        if reload {
            command("systemctl", &["daemon-reload".as_ref()])?;
        }
        self.remove_dir(&self.path("/etc/seawall"))?;
        for file in PROBE_KEY {
            let path = self.path(file);
            // Anything else at the name goes with the key folder.
            if fs::symlink_metadata(&path).is_ok_and(|m| m.is_file() || m.is_symlink()) {
                self.remove_file(&path)?;
            }
        }
        self.remove_dir(&self.path("/var/lib/seawall/keys"))?;
        for folder in ADVISORIES {
            self.remove_dir(&self.path(folder))?;
        }
        self.remove_file(&self.path("/etc/sysusers.d/seawall.conf"))?;

        let users = self.names("/etc/passwd")?;
        let groups = self.names("/etc/group")?;
        let ids_to_free = USERS.iter().any(|u| users.contains(*u))
            || USERS
                .iter()
                .chain(&ROLE_GROUPS)
                .any(|g| groups.contains(*g));
        let given = Given {
            record: ids_to_free && self.give_to_root(record)?,
            content: ids_to_free && self.give_to_root(content)?,
        };
        let root = self.root.as_os_str();
        for user in USERS.into_iter().filter(|u| users.contains(*u)) {
            command("userdel", &["--root".as_ref(), root, user.as_ref()])?;
            self.removed.push(format!("user {user}"));
        }
        // `userdel` removes the group of the user's name only when `USERGROUPS_ENAB` is yes.
        let groups = self.names("/etc/group")?;
        for group in USERS.iter().chain(&ROLE_GROUPS) {
            if groups.contains(*group) {
                command("groupdel", &["--root".as_ref(), root, group.as_ref()])?;
                self.removed.push(format!("group {group}"));
            }
        }
        for program in PROGRAMS {
            self.remove_file(&self.path(program))?;
        }
        Ok(given)
    }
}

/// The text line of a kept folder.
fn kept_text(folder: &Path, owner_root: bool) -> String {
    let owner = if owner_root { " owner root" } else { "" };
    format!("kept {}{owner}", folder.display())
}

/// The JSON field of a kept folder.
fn kept_json(folder: &Path, owner_root: bool) -> Value {
    json!({ "path": folder.display().to_string(), "owner_root": owner_root })
}

/// The text line of a `placed` line: `placed <target> <corr> <outputs>`, with `-` for a
/// missing `target` or `corr`.
fn placed_text(line: &Value) -> String {
    let text = |key: &str| line.get(key).and_then(Value::as_str).unwrap_or("-");
    let outputs = line.get("outputs").cloned().unwrap_or(Value::Null);
    format!("placed {} {} {outputs}", text("target"), text("corr"))
}

/// The warning about an open plan, for the lines before the target commands.
fn open_text(plan: &OpenPlan) -> String {
    format!(
        "warning: plan {} on {} is not settled. Its step can still be in force, and the commands \
         below remove its undo",
        plan.id, plan.target
    )
}

/// The warning about a record that cannot be read, after those of the open plans.
const UNREAD_WARNING: &str = "warning: the record cannot be read to its end, so it can hide an open \
                              plan. Look for open plans on each target";

/// What the operator still needs after a run, whole or failed: the lines and the JSON fields of
/// the unreadable record, the `placed` lines, the unreadable scope file, the target names, the
/// open plans and the commands to run on each target. A failed run prints them too, because it may
/// have removed the scope file already, and a second run can no longer name the targets.
fn target_part(
    record: &Record,
    targets: Vec<String>,
    scope_error: Option<String>,
) -> (Vec<String>, Vec<(&'static str, Value)>) {
    let mut lines = Vec::new();
    if let Some(error) = &record.error {
        lines.push(format!("record unreadable: {error}"));
    }
    lines.extend(record.placed.iter().map(placed_text));
    if let Some(detail) = &scope_error {
        lines.push(format!("scope file unreadable: {detail}"));
    }
    lines.extend(targets.iter().map(|name| format!("target: {name}")));
    lines.extend(record.open.iter().map(open_text));
    if record.error.is_some() {
        lines.push(UNREAD_WARNING.into());
    }
    lines.extend(
        TARGET_COMMANDS
            .iter()
            .map(|command| format!("on each target: {command}")),
    );
    let open: Vec<Value> = record
        .open
        .iter()
        .map(|plan| json!({ "plan_id": plan.id, "target": plan.target }))
        .collect();
    let fields = vec![
        ("placed", json!(record.placed)),
        ("targets", json!(targets)),
        ("open_plans", Value::from(open)),
        ("target_commands", json!(TARGET_COMMANDS)),
        ("record_error", json!(record.error)),
        ("scope_error", json!(scope_error)),
    ];
    (lines, fields)
}

pub(crate) fn uninstall(root: &Path) -> Outcome {
    if refuses(root, Uid::effective().is_root()) {
        return Outcome::failure(
            "not_root",
            "seawall uninstall changes system files and users: run it as root".into(),
            None,
        );
    }
    let record_dir = under(root, RECORD);
    let record = read_record(&record_dir);
    let (targets, scope_error) = scope_targets(&under(root, SCOPE));
    let mut removal = Removal {
        root,
        removed: Vec::new(),
    };
    let content_dir = under(root, CONTENT);
    let result = removal.run(&record_dir, &content_dir);
    let record = read_again(&record_dir, record);
    let removed_lines: Vec<String> = removal
        .removed
        .iter()
        .map(|item| format!("removed {item}"))
        .collect();
    let removed = Value::from(removal.removed.clone());
    let given = match result {
        Ok(given) => given,
        Err(detail) => {
            let (target_lines, target_json) = target_part(&record, targets, scope_error);
            let mut outcome = Outcome::failure("uninstall_failed", detail, record.fingerprint);
            outcome.json.insert("removed".into(), removed);
            for (key, value) in target_json {
                outcome.json.insert(key.into(), value);
            }
            outcome.lines = removed_lines;
            outcome.lines.extend(target_lines);
            return outcome;
        }
    };

    let mut lines = removed_lines;
    if lines.is_empty() {
        lines.push("nothing to remove".into());
    }
    lines.push(kept_text(&record_dir, given.record));
    lines.push(format!(
        "the record stays so that it can be checked without the tool: copy it off this \
         machine first, then remove it by hand with rm -rf {}",
        record_dir.display()
    ));
    let kept_content = fs::symlink_metadata(&content_dir).is_ok();
    if kept_content {
        lines.push(kept_text(&content_dir, given.content));
        lines.push(format!(
            "the content folder stays because the record names its files: copy it with the \
             record, then remove it by hand with rm -rf {}",
            content_dir.display()
        ));
    }
    let (target_lines, target_json) = target_part(&record, targets, scope_error);
    lines.extend(target_lines);

    let content_json = kept_content.then(|| kept_json(&content_dir, given.content));
    let mut fields = vec![
        ("removed", removed),
        ("kept", kept_json(&record_dir, given.record)),
        ("kept_content", json!(content_json)),
    ];
    fields.extend(target_json);
    Outcome::success(fields, lines, record.fingerprint)
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn paths_go_under_the_root() {
        assert_eq!(
            under(Path::new("/"), "/etc/seawall"),
            PathBuf::from("/etc/seawall")
        );
        assert_eq!(
            under(Path::new("/tmp/t"), "/var/lib/seawall/record"),
            PathBuf::from("/tmp/t/var/lib/seawall/record")
        );
        assert_eq!(
            under(Path::new("t"), "/usr/local/bin/seawall"),
            PathBuf::from("t/usr/local/bin/seawall")
        );
    }

    #[test]
    fn only_the_live_host_needs_root() {
        assert!(refuses(Path::new("/"), false));
        assert!(!refuses(Path::new("/"), true));
        assert!(!refuses(Path::new("/tmp/t"), false));
    }

    fn temp_file(text: &str) -> PathBuf {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!("uninstall-{}-{n}", std::process::id()));
        fs::write(&path, text).unwrap();
        path
    }

    #[test]
    fn users_and_groups_come_from_the_first_field() {
        let passwd = temp_file(
            "root:x:0:0:root:/root:/bin/sh
# a comment

seawall-gw:x:990:990::/var/lib/seawall:/usr/sbin/nologin
",
        );
        let group = temp_file(
            "root:x:0:
seawall-operators:x:991:alice,bob
",
        );
        assert_eq!(
            names(&passwd).unwrap(),
            BTreeSet::from(["root".to_string(), "seawall-gw".to_string()])
        );
        assert_eq!(
            names(&group).unwrap(),
            BTreeSet::from(["root".to_string(), "seawall-operators".to_string()])
        );
        // A user named only in a member list is no group.
        assert!(!names(&group).unwrap().contains("alice"));
        let _ = fs::remove_file(&passwd);
        let _ = fs::remove_file(&group);
        assert_eq!(names(&passwd).unwrap(), BTreeSet::new());
    }

    fn line(kind: &str, target: &str, corr: &str) -> Value {
        json!({ "kind": kind, "target": target, "corr": corr, "outputs": { "path": corr } })
    }

    #[test]
    fn placed_lines_without_a_removed_line_are_listed() {
        let mut placed = Placed::default();
        for l in [
            line("placed", "web-1", "p1"),
            line("placed", "web-1", "p2"),
            line("placed", "db-1", "p1"),
            line("check", "web-1", "p3"),
            line("removed", "web-1", "p1"),
            // A removed line of another target or corr removes nothing.
            line("removed", "web-2", "p2"),
            line("removed", "db-1", "p9"),
            // A line placed again after its removal is listed.
            line("removed", "db-1", "p4"),
            line("placed", "db-1", "p4"),
        ] {
            placed.line(l);
        }
        assert_eq!(
            placed.0,
            [
                line("placed", "web-1", "p2"),
                line("placed", "db-1", "p1"),
                line("placed", "db-1", "p4"),
            ]
        );
        assert_eq!(
            placed_text(&placed.0[0]),
            r#"placed web-1 p2 {"path":"p2"}"#
        );
        assert_eq!(placed_text(&json!({ "kind": "placed" })), "placed - - null");
    }
}
