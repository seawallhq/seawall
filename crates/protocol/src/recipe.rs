//! The recipe of each fix: one description of what a step type of the helper changes on a target
//! and how it takes the change back, as a list of typed actions. The runner of the helper
//! (`crates/helper/src/runner.rs`) carries out this recipe and has no other description of a fix.
//!
//! A recipe is data. Nothing here runs a program, opens a file or asks a clock. [`Call`] is the
//! closed list of the program calls of the write side, reads included, and no part of a call takes
//! a free word: a plan id, an account, a table and an expiry date have types that check their form.
//! The input of `nft` can also hold the path of the operator's own ruleset, which the caller has
//! checked ([`Ruleset`]). Of a table file it holds only a text that a recipe writes ([`TableText`]).
//! A path names the place on a target ([`Place`], [`Folder`]), and the runner finds the place on the
//! machine that it works on. What a read must say is judged here too, by the `judge_` functions, with
//! the reason of a value that does not fit.
//!
//! [`Recipe::text`] writes down everything that a recipe says, and [`Recipe::checksum`] is the
//! SHA-256 of that text. A signed plan holds the checksum, so a helper with another recipe refuses
//! the plan.
//!
//! The order of the lists, the locks, the signed plan, the saved state and the exit codes are the
//! same for each fix, so they are not in a recipe. `crates/helper/src/write.rs` holds them.

use std::fmt;
use std::path::Path;

use crate::args::{valid_plan_id, valid_seawall_table};
use crate::names::{self, SshNames};
use crate::parse::passwd_shadow::{self, Letter};
use crate::plan_block::PlanBlock;
use crate::release::Family;
use crate::steps::{IMPLEMENTED_STEPS, StepType, WordForm};
use crate::sums::sha256_hex;
use crate::tables::{FIX_FIREWALL_ACCOUNT, Program};

/// The folder of the sshd drop-ins.
pub const DROP_IN_DIR: &str = "/etc/ssh/sshd_config.d";
/// The name of the drop-in of `ssh_disable_password_login` in [`DROP_IN_DIR`].
pub const DROP_IN_NAME: &str = "00-seawall.conf";
/// The text of the drop-in. On OpenSSH 8.2 and 8.4, `ChallengeResponseAuthentication` is a keyword
/// of its own that is on by default, and it turns keyboard-interactive login on whatever
/// `KbdInteractiveAuthentication` says. Newer releases read it as another name of
/// `KbdInteractiveAuthentication`.
pub const DROP_IN_TEXT: &str = "PasswordAuthentication no\nKbdInteractiveAuthentication no\n\
    ChallengeResponseAuthentication no\n";
/// The folder of `/etc/shadow`, which `usermod`, `chage` and `passwd` replace by a rename.
pub const ACCOUNT_DIR: &str = "/etc";
/// The folder of the Seawall firewall files, one `<table>.nft` for each table and its mark.
pub const TABLES_DIR: &str = "/etc/seawall-target/nftables";
/// The installed helper, which the reverse timer starts.
pub const HELPER_PATH: &str = "/usr/local/sbin/seawall-helper";
/// The unit that loads the table files after a restart, before the network services start:
/// `helper/seawall-firewall.service`. It waits for no mount.
pub const BOOT_UNIT: &str = "seawall-firewall.service";
/// The unit whose start and stop remove every table, and so the tables of Seawall too.
pub const NFTABLES_UNIT: &str = "nftables.service";
/// The drop-in of [`NFTABLES_UNIT`] that loads the table files again after it starts, reloads or
/// stops, `helper/nftables-seawall.conf`.
pub const NFTABLES_DROP_IN: &str = "/etc/systemd/system/nftables.service.d/seawall.conf";
/// The mark of a table file from right before the stop of the timer. Every check of `confirm` has
/// passed by then, and the timer can be gone from then on. The table loads.
pub const STOPPING: &str = "stopping-timer";
/// The mark of a table file whose timer is stopped, or whose `apply` had no guard. The table loads.
pub const CONFIRMED: &str = "confirmed";

/// A plan id of a valid form ([`valid_plan_id`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanId(String);

impl PlanId {
    /// The plan id, or `None` for a word of another form.
    pub fn new(word: &str) -> Option<Self> {
        valid_plan_id(word).then(|| Self(word.to_string()))
    }

    /// The word.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PlanId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// An account that `account_lock` may lock ([`WordForm::LockableAccount`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account(String);

impl Account {
    /// The account, or `None` for a word that the step type refuses.
    pub fn new(word: &str) -> Option<Self> {
        WordForm::LockableAccount
            .check(word)
            .then(|| Self(word.to_string()))
    }
}

impl fmt::Display for Account {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The name of a Seawall table in the family `inet`: `seawall-<plan id>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table(String);

impl Table {
    /// The table of the plan.
    pub fn of_plan(plan: &PlanId) -> Self {
        Self(format!("seawall-{plan}"))
    }

    /// The table of this name, or `None` for a name of another form ([`valid_seawall_table`]).
    pub fn named(name: &str) -> Option<Self> {
        valid_seawall_table(name).then(|| Self(name.to_string()))
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Where the rules of the table are, and the command with which a person removes them.
    fn way_out(&self) -> String {
        let plan = self.0.strip_prefix("seawall-").unwrap_or(&self.0);
        format!(
            "in the table inet {self}. To remove them, run \"{HELPER_PATH} reverse {plan}\" as root"
        )
    }
}

impl fmt::Display for Table {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The expiry date of an account: field 8 of its shadow line, a number of days after 1970-01-01, or
/// empty for never.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expiry(String);

impl Expiry {
    /// The date, or `None` for a text that is not empty and not a number.
    pub fn new(field: &str) -> Option<Self> {
        field
            .bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| Self(field.to_string()))
    }

    /// Day 1, which `account_lock` sets: a date that has passed.
    pub fn day_one() -> Self {
        Self("1".to_string())
    }

    /// Field 8 as it is written there.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The word of `chage -E`, `-1` for never.
    fn word(&self) -> &str {
        if self.0.is_empty() { "-1" } else { &self.0 }
    }
}

impl fmt::Display for Expiry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_empty() { "never" } else { &self.0 })
    }
}

/// The line that removes every rule of the machine in a transaction.
const FLUSH_ALL: &str = "flush ruleset\n";

/// The text of a table file, after the check that the recipe of `firewall_restrict_port` writes this
/// text, byte for byte, for some port and addresses. The files belong to the account of the firewall
/// fix, and root loads them. `nft` has more statements than those of the recipe, such as an `include`
/// of a file that only root can read, so no other text may reach it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableText {
    table: Table,
    /// The table block, without the first two lines of the file.
    rules: String,
}

impl TableText {
    /// Every form of the text that a recipe wrote until now. When the recipe gets another form, the
    /// earlier one stays here, because the files on the targets still have it.
    const FORMS: [fn(&str, u16, &str) -> String; 1] = [firewall_rules];

    /// The text of the file of `table`, or `None` for one that no recipe writes. The port and the
    /// addresses come from the file. They get the checks of the words of the step, then the text is
    /// written again and compared.
    pub fn new(table: &Table, file: &[u8]) -> Option<Self> {
        let rules = std::str::from_utf8(file)
            .ok()?
            .strip_prefix(&table_file_head(&table.0))?;
        let (mut port, mut addresses) = ("", Vec::new());
        for line in rules.lines() {
            let Some((word, rest)) = line
                .strip_prefix("\t\ttcp dport ")
                .and_then(|line| line.split_once(' '))
            else {
                continue;
            };
            let list = rest
                .strip_prefix("ip saddr { ")
                .or_else(|| rest.strip_prefix("ip6 saddr { "));
            if let Some(list) = list.and_then(|list| list.strip_suffix(" } accept")) {
                port = word;
                addresses.extend(list.split(", "));
            }
        }
        let addresses = addresses.join(",");
        StepType::FirewallRestrictPort
            .check_words(&[port, &addresses])
            .ok()?;
        let port = port.parse().ok()?;
        Self::FORMS
            .iter()
            .any(|form| form(&table.0, port, &addresses) == rules)
            .then(|| Self {
                table: table.clone(),
                rules: rules.to_string(),
            })
    }
}

/// What `nft -f -` reads: the rules of a step, a table file, or the operator's file with tables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ruleset(Vec<u8>);

impl Ruleset {
    /// The text of a table file as it is written.
    pub fn as_written(text: &TableText) -> Self {
        Self(table_file_text(&text.table.0, &text.rules).into_bytes())
    }

    /// The text of a table file with `flush table` in place of `delete table`. The load then keeps
    /// a table that is loaded, with its chain and the drop policy of the chain. A load that deletes
    /// and creates the table leaves the port open for a moment.
    pub fn in_place(text: &TableText) -> Self {
        let TableText { table, rules } = text;
        Self(format!("table inet {table}\nflush table inet {table}\n{rules}").into_bytes())
    }

    /// [`Ruleset::in_place`] with a last rule that drops the rest. `nft` can apply the drop policy
    /// of a new chain a moment after its rules, and the rule closes that moment.
    pub fn closed(text: &TableText) -> Self {
        let mut rules = Self::in_place(text);
        let last = format!("add rule inet {} input drop\n", text.table);
        rules.0.extend_from_slice(last.as_bytes());
        rules
    }

    /// The operator's own ruleset `file` and then the tables, as one transaction. Without a file,
    /// the operator's rules go. The caller has checked the form of the path, which has no quote,
    /// and the `include` lines of the file.
    pub fn with_operator_file(file: Option<&str>, tables: &[Self]) -> Self {
        // Without the empty line, a file with no newline at its end breaks the line after it.
        let mut rules = match file {
            Some(file) => format!("include \"{file}\"\n\n"),
            None => FLUSH_ALL.to_string(),
        }
        .into_bytes();
        for table in tables {
            rules.extend_from_slice(&table.0);
        }
        Self(rules)
    }

    /// These rules over an empty ruleset, for [`Call::TestRules`]. The flush keeps the loaded
    /// tables out of the test: `nft` refuses a good table over a loaded chain with another
    /// priority.
    pub fn alone(&self) -> Self {
        Self::with_operator_file(None, std::slice::from_ref(self))
    }
}

/// The unit of the undo timer of a plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Guard {
    /// The timer.
    Timer,
    /// The service that the timer starts, which undoes the plan.
    Service,
}

impl Guard {
    /// The word of the unit in a reason.
    fn word(self) -> &'static str {
        match self {
            Self::Timer => "timer",
            Self::Service => "service",
        }
    }
}

/// The undo timer of a plan, with the names of its two units.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UndoTimer {
    /// `seawall-reverse-<plan id>`, whose service systemd makes with the timer and which runs the helper
    /// as root with no other limit.
    Transient(PlanId),
    /// `seawall-undo-ssh@<plan id>`, whose service is the installed unit
    /// `helper/seawall-undo-ssh@.service` with the limits of the SSH fix.
    Ssh(PlanId),
    /// `seawall-undo-firewall@<plan id>`, whose service is the installed unit
    /// `helper/seawall-undo-firewall@.service` with the limits of the firewall fix.
    Firewall(PlanId),
}

impl UndoTimer {
    /// The plan.
    pub fn plan(&self) -> &PlanId {
        let (Self::Transient(plan) | Self::Ssh(plan) | Self::Firewall(plan)) = self;
        plan
    }

    /// The name of one of its units.
    pub fn unit(&self, guard: Guard) -> String {
        let end = guard.word();
        match self {
            Self::Transient(plan) => format!("seawall-reverse-{plan}.{end}"),
            Self::Ssh(plan) => format!("seawall-undo-ssh@{plan}.{end}"),
            Self::Firewall(plan) => format!("seawall-undo-firewall@{plan}.{end}"),
        }
    }
}

/// One program call that the write side makes itself, reads included. The checks
/// [`Check::PasswordLoginOff`] and [`Check::PortRestricted`] also read a fact through the read side
/// of the helper, which runs its own fixed programs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    /// Tests the configuration of the SSH server.
    TestSshd,
    /// Makes a running SSH server read its configuration again: the unit that runs it
    /// ([`SshNames::service`]).
    ReloadSsh(&'static str),
    /// Starts the undo timer, with the delay in seconds.
    StartTimer(UndoTimer, u32),
    /// Stops a unit of the undo timer.
    StopUnit(UndoTimer, Guard),
    /// Reads whether a unit of the undo timer is loaded.
    ReadLoadState(UndoTimer, Guard),
    /// Reads the main process of the undo service.
    ReadMainPid(UndoTimer),
    /// Reads whether the boot unit is enabled.
    ReadBootUnit,
    /// Reads the drop-ins of `nftables.service`.
    ReadDropIns,
    /// Looks the account up.
    FindAccount(Account),
    /// Reads the expiry date of the account.
    ReadExpiry(Account),
    /// Reads the status letter of the password.
    ReadPasswordStatus(Account),
    /// Locks the password and expires the account.
    LockAccount(Account),
    /// Unlocks the password.
    UnlockPassword(Account),
    /// Takes the lock off an account that had no password.
    ClearPassword(Account),
    /// Sets the expiry date.
    SetExpiry(Account, Expiry),
    /// Loads rules.
    LoadRules(Ruleset),
    /// Tests rules and loads nothing.
    TestRules(Ruleset),
    /// Looks a loaded table up.
    FindTable(Table),
    /// Reads the names of the loaded tables.
    ListTables,
    /// Removes a loaded table.
    DeleteTable(Table),
}

impl Call {
    /// The program.
    pub fn program(&self) -> Program {
        match self {
            Self::TestSshd => Program::Sshd,
            Self::StartTimer(..) => Program::SystemdRun,
            Self::ReloadSsh(_)
            | Self::StopUnit(..)
            | Self::ReadLoadState(..)
            | Self::ReadMainPid(_)
            | Self::ReadBootUnit
            | Self::ReadDropIns => Program::Systemctl,
            Self::FindAccount(_) | Self::ReadExpiry(_) => Program::Getent,
            Self::ReadPasswordStatus(_) | Self::ClearPassword(_) => Program::Passwd,
            Self::LockAccount(_) | Self::UnlockPassword(_) => Program::Usermod,
            Self::SetExpiry(..) => Program::Chage,
            Self::LoadRules(_)
            | Self::TestRules(_)
            | Self::FindTable(_)
            | Self::ListTables
            | Self::DeleteTable(_) => Program::Nft,
        }
    }

    /// The words after the program.
    pub fn words(&self) -> Vec<String> {
        let words = |fixed: &[&str]| fixed.iter().map(|w| w.to_string()).collect();
        match self {
            Self::TestSshd => words(&["-t"]),
            Self::ReloadSsh(unit) => words(&["try-reload-or-restart", unit]),
            Self::StartTimer(timer, delay) => {
                // With no command, systemd-run makes the timer only, for a service that is installed.
                let (unit, command) = match timer {
                    UndoTimer::Transient(plan) => (
                        format!("seawall-reverse-{plan}"),
                        vec![HELPER_PATH, "reverse", plan.as_str()],
                    ),
                    UndoTimer::Ssh(_) | UndoTimer::Firewall(_) => {
                        (timer.unit(Guard::Service), Vec::new())
                    }
                };
                let mut all: Vec<String> = words(&[
                    &format!("--unit={unit}"),
                    &format!("--on-active={delay}s"),
                    "--timer-property=AccuracySec=1s",
                    "--timer-property=RemainAfterElapse=no",
                    "--collect",
                ]);
                all.extend(command.iter().map(|word| word.to_string()));
                all
            }
            Self::StopUnit(timer, guard) => words(&["stop", &timer.unit(*guard)]),
            Self::ReadLoadState(timer, guard) => {
                words(&["show", "-p", "LoadState", "--value", &timer.unit(*guard)])
            }
            Self::ReadMainPid(timer) => {
                let service = timer.unit(Guard::Service);
                words(&["show", "-p", "MainPID", "--value", &service])
            }
            Self::ReadBootUnit => words(&["is-enabled", BOOT_UNIT]),
            Self::ReadDropIns => words(&["show", "-p", "DropInPaths", "--value", NFTABLES_UNIT]),
            Self::FindAccount(account) => words(&["passwd", &account.0]),
            Self::ReadExpiry(account) => words(&["shadow", &account.0]),
            Self::ReadPasswordStatus(account) => words(&["-S", &account.0]),
            Self::LockAccount(account) => words(&["-L", "-e", "1", &account.0]),
            Self::UnlockPassword(account) => words(&["-U", &account.0]),
            Self::ClearPassword(account) => words(&["-d", &account.0]),
            Self::SetExpiry(account, expiry) => words(&["-E", expiry.word(), &account.0]),
            Self::LoadRules(_) => words(&["-f", "-"]),
            Self::TestRules(_) => words(&["-c", "-f", "-"]),
            Self::FindTable(table) => words(&["list", "table", "inet", &table.0]),
            Self::ListTables => words(&["list", "tables"]),
            Self::DeleteTable(table) => words(&["delete", "table", "inet", &table.0]),
        }
    }

    /// The standard input, for a call that gets one.
    pub fn input(&self) -> Option<&[u8]> {
        match self {
            Self::LoadRules(rules) | Self::TestRules(rules) => Some(&rules.0),
            _ => None,
        }
    }

    /// What the call does, in one sentence.
    pub fn sentence(&self) -> String {
        match self {
            Self::TestSshd => "Tests the configuration of the SSH server.".to_string(),
            Self::ReloadSsh(_) => {
                "Makes the SSH server read its configuration again, and open sessions stay open."
                    .to_string()
            }
            Self::StartTimer(timer, delay) => format!(
                "Starts a timer that undoes plan {} after {delay} seconds.",
                timer.plan()
            ),
            Self::StopUnit(timer, guard) => {
                format!("Stops the undo {} of plan {}.", guard.word(), timer.plan())
            }
            Self::ReadLoadState(timer, guard) => format!(
                "Reads whether the undo {} of plan {} is loaded.",
                guard.word(),
                timer.plan()
            ),
            Self::ReadMainPid(timer) => format!(
                "Reads the main process of the undo service of plan {}.",
                timer.plan()
            ),
            Self::ReadBootUnit => format!("Reads whether {BOOT_UNIT} is enabled."),
            Self::ReadDropIns => format!("Reads which drop-ins of {NFTABLES_UNIT} are loaded."),
            Self::FindAccount(account) => format!("Looks up the account {account}."),
            Self::ReadExpiry(account) => format!("Reads the expiry date of the account {account}."),
            Self::ReadPasswordStatus(account) => {
                format!("Reads whether the password of the account {account} is locked.")
            }
            Self::LockAccount(account) => {
                format!("Locks the password of the account {account} and expires the account.")
            }
            Self::UnlockPassword(account) => {
                format!("Unlocks the password of the account {account}.")
            }
            Self::ClearPassword(account) => {
                format!("Gives the account {account} its empty password back.")
            }
            Self::SetExpiry(account, expiry) => {
                format!("Sets the expiry date of the account {account} to {expiry}.")
            }
            Self::LoadRules(_) => "Loads the firewall rules.".to_string(),
            Self::TestRules(_) => "Tests firewall rules and loads nothing.".to_string(),
            Self::FindTable(table) => format!("Looks up the loaded firewall table {table}."),
            Self::ListTables => "Reads the names of the loaded firewall tables.".to_string(),
            Self::DeleteTable(table) => format!("Removes the firewall table {table}."),
        }
    }
}

/// A folder that a fix writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Folder {
    /// [`DROP_IN_DIR`]
    DropIns,
    /// [`ACCOUNT_DIR`]
    Accounts,
    /// [`TABLES_DIR`]
    Tables,
}

impl Folder {
    /// The path on a target.
    pub fn path(self) -> &'static str {
        match self {
            Self::DropIns => DROP_IN_DIR,
            Self::Accounts => ACCOUNT_DIR,
            Self::Tables => TABLES_DIR,
        }
    }
}

/// A file that a fix writes or removes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// The sshd drop-in.
    SshDropIn,
    /// The file of a firewall table, which the fact `seawall_tables` and `load-tables` read.
    TableFile(Table),
    /// The mark of a table file. A plan id has no dot, so it is never the name of a table file.
    TableMark(Table),
}

impl Place {
    /// The folder of the file.
    pub fn folder(&self) -> Folder {
        match self {
            Self::SshDropIn => Folder::DropIns,
            Self::TableFile(_) | Self::TableMark(_) => Folder::Tables,
        }
    }

    /// The name of the file in its folder.
    pub fn name(&self) -> String {
        match self {
            Self::SshDropIn => DROP_IN_NAME.to_string(),
            Self::TableFile(table) => format!("{table}.nft"),
            Self::TableMark(table) => format!("{table}.mark"),
        }
    }

    /// The path on a target.
    pub fn path(&self) -> String {
        format!("{}/{}", self.folder().path(), self.name())
    }

    /// The mode of the file. The owner is root:root. The check `ssh-dropin-perms` finds a drop-in
    /// with a mode over 0600.
    pub fn mode(&self) -> u32 {
        match self {
            Self::SshDropIn => 0o600,
            Self::TableFile(_) | Self::TableMark(_) => 0o644,
        }
    }
}

/// What must hold on the target before or after a change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Check {
    /// The folder of the sshd drop-ins is a folder with no link on its path. The drop-in and its
    /// restore open it that way.
    DropInFolder,
    /// The fact `ssh_password_login` is `disabled`.
    PasswordLoginOff,
    /// The account exists.
    AccountExists(Account),
    /// The password is locked and the account expired on day 1.
    AccountLocked(Account),
    /// The account has the saved letter and expiry date. A saved state with no date comes from a
    /// helper that never changed it, so the date is then not checked.
    AccountAsSaved(Account, Letter, Option<Expiry>),
    /// The fact `listening` says that the port is restricted, or that nothing listens for other
    /// machines.
    PortRestricted(u16),
    /// No table of this name is loaded yet.
    TableAbsent(Table),
    /// The table is loaded after the step.
    TableLoaded(Table),
    /// The table is gone after its removal.
    TableRemoved(Table),
    /// The table would last over a restart: the boot unit is enabled, the drop-in of
    /// `nftables.service` is loaded, and neither the helper nor the table files are on a mount that
    /// the boot unit does not wait for.
    TableLasts,
    /// The folder of the table files is one that only the account of the firewall fix can change, or it
    /// can be made.
    TableFolder,
    /// No file is at the place.
    NoFile(Place),
}

impl Check {
    /// What the check looks at, in one sentence.
    pub fn sentence(&self) -> String {
        match self {
            Self::DropInFolder => {
                format!("Checks that {DROP_IN_DIR} is a folder with no link on its path.")
            }
            Self::PasswordLoginOff => {
                "Checks that the SSH server refuses a login with a password.".to_string()
            }
            Self::AccountExists(account) => format!("Checks that the account {account} exists."),
            Self::AccountLocked(account) => {
                format!("Checks that the account {account} is locked and expired.")
            }
            Self::AccountAsSaved(account, _, Some(_)) => format!(
                "Checks that the account {account} has its earlier password state and expiry date."
            ),
            Self::AccountAsSaved(account, _, None) => {
                format!("Checks that the account {account} has its earlier password state.")
            }
            Self::PortRestricted(port) => format!(
                "Checks that only the allowed addresses can open a connection to port {port}."
            ),
            Self::TableAbsent(table) => {
                format!("Checks that no firewall table has the name {table} yet.")
            }
            Self::TableLoaded(table) => {
                format!("Checks that the firewall table {table} is loaded.")
            }
            Self::TableRemoved(table) => format!("Checks that the firewall table {table} is gone."),
            Self::TableLasts => {
                "Checks that the firewall table would be loaded again after a restart.".to_string()
            }
            Self::TableFolder => {
                format!(
                    "Checks that only {FIX_FIREWALL_ACCOUNT} and root can change the folder {TABLES_DIR}."
                )
            }
            Self::NoFile(place) => format!("Checks that {} does not exist yet.", place.path()),
        }
    }
}

/// What a fix keeps for its undo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Keep {
    /// A copy of the sshd drop-in, when there is one.
    DropIn,
    /// The status letter and the expiry date of the account.
    Account(Account),
    /// The name of the table.
    Table(Table),
}

/// One thing that the helper does for a fix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Keeps a copy or a value for the undo.
    Keep(Keep),
    /// Writes the file with this text.
    Write(Place, String),
    /// Removes the file.
    Remove(Place),
    /// Puts the kept copy of the file back, or removes the file when none was kept.
    PutBack(Place),
    /// Runs the call, with its input. The text is the reason of a call that does not exit 0.
    Run(Call, &'static str),
    /// Runs the call and then does the check, and does both again after a pause while the check fails.
    /// The check decides, whatever the call exits. The runner has the pause and the limit.
    Repeat(Call, Check),
    /// Checks the target.
    Check(Check),
    /// Makes the folder when it is missing.
    MakeFolder(Folder),
    /// Writes the names of the folder to the disk.
    SyncFolder(Folder),
    /// Starts the undo timer, with the delay in seconds.
    StartTimer(UndoTimer, u32),
    /// Stops a unit of the undo timer. A unit that is not loaded counts as stopped.
    Stop(UndoTimer, Guard),
    /// Ends the list with this reason, because the saved state does not say how to go on.
    Fail(&'static str),
}

impl Action {
    /// What the action does, in one sentence.
    pub fn sentence(&self) -> String {
        match self {
            Self::Keep(Keep::DropIn) => format!(
                "Keeps a copy of {} for the undo when the file exists.",
                Place::SshDropIn.path()
            ),
            Self::Keep(Keep::Account(account)) => format!(
                "Keeps the password state and the expiry date of the account {account} for the undo."
            ),
            Self::Keep(Keep::Table(table)) => {
                format!("Keeps the name of the firewall table {table} for the undo.")
            }
            Self::Write(place, _) => format!("Writes the file {}.", place.path()),
            Self::Remove(place) => format!("Removes the file {}.", place.path()),
            Self::PutBack(place) => format!(
                "Puts the kept copy of {} back, or removes the file when there was none before.",
                place.path()
            ),
            Self::Run(call, _) => call.sentence(),
            Self::Repeat(call, _) => format!(
                "{}, and tries again for a few seconds when that fails.",
                call.sentence().trim_end_matches('.')
            ),
            Self::Check(check) => check.sentence(),
            Self::MakeFolder(folder) => {
                format!("Makes the folder {} when it is missing.", folder.path())
            }
            Self::SyncFolder(folder) => {
                format!(
                    "Writes the names in the folder {} to the disk.",
                    folder.path()
                )
            }
            Self::StartTimer(timer, delay) => Call::StartTimer(timer.clone(), *delay).sentence(),
            Self::Stop(timer, guard) => Call::StopUnit(timer.clone(), *guard).sentence(),
            Self::Fail(why) => format!("Stops, because {why}."),
        }
    }
}

/// The rights that a fix needs, beside its saved state and its undo timer.
///
/// The units of the SSH fix and the firewall fix grant exactly these rights, and
/// `crates/helper/tests/units.rs` compares the two. Nothing limits the account fix yet: it runs as full
/// root, so it can do more than its folders and capabilities say. [`Rights::today`] tells the person which
/// of the two holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rights {
    /// The folders in which the fix writes, makes or removes a file or a folder.
    pub folders: &'static [&'static str],
    /// The capabilities that the fix has. The SSH fix and the account fix also have the user id of root.
    /// The SSH fix needs none, and has one that lets it do nothing here: the kernel then lets no process
    /// with fewer or other capabilities look into its service.
    pub capabilities: &'static [&'static str],
    /// What somebody who controls the fix can do, in one sentence.
    pub sentence: &'static str,
    /// What limits the fix to these rights on a target now, in one sentence.
    pub today: &'static str,
}

/// [`Rights::today`] of a fix whose service has limits and the user id of root.
const ROOT_SERVICE: &str = "On the server, a service with the user id of root holds this fix to these \
                            folders and capabilities, beside its saved state and its undo timer, but \
                            the fix stays as strong as root.";

/// [`Rights::today`] of a fix whose service has limits and an account of its own.
const OWN_SERVICE: &str = "On the server, a service with an account of its own holds this fix to these \
                           folders and capabilities, beside its saved state and its undo timer.";

/// [`Rights::today`] of a fix whose service has no limits yet.
const NO_LIMIT: &str = "Seawall's helper runs as root with no other limit today, so nothing holds \
                        this fix to these folders and capabilities.";

/// What the change by hand, without Seawall, does not do as the helper does it
/// (`crates/protocol/src/by_hand.rs`). Everything else is the same, but the person reads the `Match`
/// blocks of sshd, and when `UsePAM` is off, the text is stricter than the helper: it refuses a server or a
/// block that turns on only keyboard-interactive login.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Difference {
    /// The firewall table has a name, a file, a unit and a drop-in of its own. So its file is written
    /// and tested before the load, and the unit is made and enabled.
    OwnTable,
    /// The undo timer has a name of its own and runs plain commands in place of the helper.
    PlainTimer,
    /// The values for the undo are in `/root`, or in the commands themselves.
    NoSavedState,
}

impl Difference {
    /// What is not the same, in one sentence.
    pub fn sentence(self) -> &'static str {
        match self {
            Self::OwnTable => {
                "The firewall table has its own name and file, its own small unit loads it after a \
                 restart, and nothing here makes the folder /etc/seawall-target/nftables."
            }
            Self::PlainTimer => {
                "The undo timer runs plain commands, and a restart of the server ends it."
            }
            Self::NoSavedState => {
                "Seawall saves nothing and does not know about this change, so only the UNDO part \
                 below takes it back."
            }
        }
    }
}

/// What the saved state says about an account before its lock: the texts of its files `status` and
/// `expire`. The other step types have neither.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Prior {
    /// The status letter, or an empty text.
    pub status: String,
    /// The expiry date, or `None` with no file `expire`.
    pub expire: Option<String>,
}

/// The second list of a recipe: how to take the change back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Undo {
    /// The actions, in order.
    pub actions: Vec<Action>,
    /// Whether an action that fails does not stop the ones after it.
    pub goes_on: bool,
}

/// What a step changes.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Subject {
    Ssh(SshNames),
    Account(Account),
    Table(Table),
}

/// The description of one fix with its parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipe {
    /// What the fix does, in a few words.
    pub title: String,
    /// The result in plain words, one sentence each.
    pub effect: Vec<String>,
    /// What a person makes sure of before the approval, in one sentence.
    pub prepare: String,
    /// Why a person wants the fix, in one sentence.
    pub why: &'static str,
    /// The worst that the fix can do: [`StepType::worst_effect`] of the step with its words.
    pub worst_effect: &'static str,
    /// The rights that the fix needs.
    pub rights: Rights,
    /// What must hold before anything is changed or saved.
    pub before: Vec<Action>,
    /// What the helper makes before it saves anything, also with an undo timer. The undo leaves it in
    /// place. It is empty for a fix that needs nothing first.
    pub first: Vec<Action>,
    /// What is kept for the undo.
    pub save: Vec<Action>,
    /// The change, with the checks that it took effect.
    pub change: Vec<Action>,
    /// What makes a change of the running system last over a restart, without a mark. It is empty
    /// for a fix whose change lasts by itself. The table file loads only with a mark
    /// ([`Recipe::mark`]), whose word depends on the undo timer.
    pub keep: Vec<Action>,
    /// How to take [`Recipe::keep`] back: the mark goes first.
    pub take_back: Vec<Action>,
    subject: Subject,
}

impl Recipe {
    /// The recipe of a step of the plan. `None` for a step type that the helper does not perform,
    /// for words that the step type refuses, and for a plan id of another form. The recipes of two
    /// families differ only in the unit of the SSH server.
    pub fn new(step: StepType, words: &[&str], plan_id: &str, family: Family) -> Option<Self> {
        if !IMPLEMENTED_STEPS.contains(&step) || step.check_words(words).is_err() {
            return None;
        }
        let plan = PlanId::new(plan_id)?;
        let worst_effect = step.worst_effect(words)?;
        match (step, words) {
            (StepType::SshDisablePasswordLogin, []) => {
                Some(Self::ssh(names::ssh(family), worst_effect))
            }
            (StepType::AccountLock, [name]) => {
                Some(Self::account(Account::new(name)?, worst_effect))
            }
            (StepType::FirewallRestrictPort, [port, addresses]) => Some(Self::firewall(
                Table::of_plan(&plan),
                port.parse().ok()?,
                addresses,
                worst_effect,
            )),
            _ => None,
        }
    }

    /// The recipe whose checksum is in the block, of whatever family the target is: the block does not
    /// name the family. `None` when this program has no recipe with that checksum.
    pub fn of_block(block: &PlanBlock) -> Option<Self> {
        let words: Vec<&str> = block.args.iter().map(String::as_str).collect();
        let plan = PlanId::new(&block.plan_id)?;
        let guard = block.guard.map(u32::try_from).transpose().ok()?;
        Family::ALL
            .into_iter()
            .filter_map(|family| Self::new(block.step, &words, &block.plan_id, family))
            .find(|recipe| recipe.checksum(&plan, guard) == block.recipe)
    }

    fn ssh(names: SshNames, worst_effect: &'static str) -> Self {
        Self {
            title: "turn off SSH login with a password".to_string(),
            effect: vec![
                "Nobody can log in to the SSH server with a password any more.".to_string(),
                "A login with a key works as before.".to_string(),
            ],
            prepare: "Make sure that you can log in to this server with a key.".to_string(),
            why: "Anyone who reaches the SSH server can try passwords.",
            worst_effect,
            rights: Rights {
                folders: &[DROP_IN_DIR],
                capabilities: &["CAP_BLOCK_SUSPEND"],
                sentence: "This fix is as strong as root, because who writes the configuration of \
                           the SSH server can let anyone log in as root.",
                today: ROOT_SERVICE,
            },
            before: vec![Action::Check(Check::DropInFolder)],
            first: Vec::new(),
            save: vec![Action::Keep(Keep::DropIn)],
            change: vec![
                Action::Write(Place::SshDropIn, DROP_IN_TEXT.to_string()),
                Action::Run(Call::TestSshd, "sshd -t refused the configuration"),
                Action::Check(Check::PasswordLoginOff),
                Action::Run(Call::ReloadSsh(names.service), names.reload_failed),
            ],
            keep: Vec::new(),
            take_back: Vec::new(),
            subject: Subject::Ssh(names),
        }
    }

    /// The step locks the password and expires the account in one shadow write. sshd checks the
    /// expiry date through PAM also for a key login, so the account takes no new login. The shadow
    /// tools sync the new `/etc/shadow`, but not its folder, so without the last action a power
    /// loss can bring the old file back.
    fn account(account: Account, worst_effect: &'static str) -> Self {
        Self {
            title: format!("lock the account {account}"),
            effect: vec![
                format!(
                    "The account {account} takes no new login over SSH, with a password or with a key."
                ),
                "Its files and its open sessions stay.".to_string(),
            ],
            prepare: format!(
                "Make sure that no person, program or job needs the account {account}."
            ),
            why: "An account with a well-known name that can log in is a target for guessed \
                  passwords and forgotten keys.",
            worst_effect,
            rights: Rights {
                folders: &[ACCOUNT_DIR],
                capabilities: &["CAP_CHOWN"],
                sentence: "This fix is as strong as root, because who writes /etc/shadow can set \
                           the password of root.",
                today: NO_LIMIT,
            },
            before: vec![Action::Check(Check::AccountExists(account.clone()))],
            first: Vec::new(),
            save: vec![Action::Keep(Keep::Account(account.clone()))],
            change: vec![
                Action::Run(Call::LockAccount(account.clone()), "usermod -L -e 1 failed"),
                Action::Check(Check::AccountLocked(account.clone())),
                Action::SyncFolder(Folder::Accounts),
            ],
            keep: Vec::new(),
            take_back: Vec::new(),
            subject: Subject::Account(account),
        }
    }

    /// The table drops new TCP connections to the port from addresses outside the list, and accepts
    /// every other packet. nftables drops a packet that any base chain drops, so the other tables
    /// keep their own rules.
    ///
    /// A table that a restart removes is no fix, so the step needs a target on which the table
    /// lasts. An old mark of the same name would confirm the new file, and an old file would load
    /// with the new mark, so neither may be there.
    fn firewall(table: Table, port: u16, addresses: &str, worst_effect: &'static str) -> Self {
        let rules = firewall_rules(table.as_str(), port, addresses);
        let file = Place::TableFile(table.clone());
        let mark = Place::TableMark(table.clone());
        let allowed = addresses.replace(',', ", ");
        Self {
            title: format!("allow port {port} only from {allowed}"),
            effect: vec![
                format!(
                    "Only {allowed} and the server itself can open a new TCP connection to port {port}."
                ),
                "Every other address can no longer open one.".to_string(),
                "The other firewall rules stay as they are, and open connections stay open."
                    .to_string(),
                "Once the fix is confirmed, this also holds after a restart of the server."
                    .to_string(),
            ],
            prepare: format!(
                "Think of every client of port {port} at another address, such as monitoring, \
                 backups and partners."
            ),
            why: "Addresses that do not need the port can open a connection to it.",
            worst_effect,
            rights: Rights {
                // The folder above holds the approvers file and the login keys, so the install makes this
                // one and the lock file beside it, and the fix makes neither.
                folders: &[TABLES_DIR],
                capabilities: &["CAP_NET_ADMIN"],
                sentence: "This fix can change every firewall rule, network address and route of \
                           the machine.",
                today: OWN_SERVICE,
            },
            before: vec![
                Action::Check(Check::TableAbsent(table.clone())),
                Action::Check(Check::TableLasts),
                Action::Check(Check::TableFolder),
                Action::Check(Check::NoFile(file.clone())),
                Action::Check(Check::NoFile(mark.clone())),
            ],
            first: vec![Action::MakeFolder(Folder::Tables)],
            save: vec![Action::Keep(Keep::Table(table.clone()))],
            change: vec![
                Action::Run(
                    Call::LoadRules(Ruleset(rules.clone().into_bytes())),
                    "nft -f refused the table",
                ),
                Action::Check(Check::TableLoaded(table.clone())),
                Action::Check(Check::PortRestricted(port)),
            ],
            keep: vec![
                Action::Check(Check::TableLasts),
                Action::MakeFolder(Folder::Tables),
                Action::Write(file.clone(), table_file_text(table.as_str(), &rules)),
            ],
            take_back: vec![Action::Remove(mark), Action::Remove(file)],
            subject: Subject::Table(table),
        }
    }

    /// The write of the mark of the table file: [`STOPPING`] or [`CONFIRMED`]. `None` for a fix
    /// that has no table file.
    pub fn mark(&self, word: &str) -> Option<Action> {
        match &self.subject {
            Subject::Table(table) => Some(Action::Write(
                Place::TableMark(table.clone()),
                word.to_string(),
            )),
            _ => None,
        }
    }

    /// The undo timer of the plan.
    pub fn undo_timer(&self, plan: &PlanId) -> UndoTimer {
        match &self.subject {
            Subject::Ssh(_) => UndoTimer::Ssh(plan.clone()),
            Subject::Account(_) => UndoTimer::Transient(plan.clone()),
            Subject::Table(_) => UndoTimer::Firewall(plan.clone()),
        }
    }

    /// What is not the same when a person makes the change by hand. No other difference is allowed.
    pub fn differences(&self) -> Vec<Difference> {
        match &self.subject {
            Subject::Ssh(_) => vec![Difference::PlainTimer, Difference::NoSavedState],
            Subject::Account(_) => vec![Difference::NoSavedState],
            Subject::Table(_) => vec![
                Difference::OwnTable,
                Difference::PlainTimer,
                Difference::NoSavedState,
            ],
        }
    }

    /// How to take the change back. Only the undo of an account depends on what was saved.
    pub fn undo(&self, prior: &Prior) -> Undo {
        let actions = match &self.subject {
            // The reload comes also after a sync that fails: the timer runs its reverse once, and a
            // person whom the step locks out needs the password login now.
            Subject::Ssh(names) => vec![
                Action::PutBack(Place::SshDropIn),
                Action::Run(Call::TestSshd, "sshd -t refused the restored configuration"),
                Action::Run(Call::ReloadSsh(names.service), names.reload_failed),
            ],
            Subject::Account(account) => account_undo(account, prior),
            // The mark and the file go before the table, so that a run killed half way never leaves
            // files that bring a removed table back at a restart. A file that cannot be removed
            // does not keep the table: a client that the rule locks out needs the port open now. A
            // file or a table that is already gone counts as restored. Another program that changes the
            // rules can make the delete fail, and the timer runs its reverse once, so the delete is
            // tried again.
            Subject::Table(table) => {
                let mut actions = self.take_back.clone();
                actions.push(Action::Repeat(
                    Call::DeleteTable(table.clone()),
                    Check::TableRemoved(table.clone()),
                ));
                actions
            }
        };
        Undo {
            actions,
            goes_on: matches!(self.subject, Subject::Table(_)),
        }
    }

    /// Who takes the change of the plan back later, with which command, and what comes back, then until
    /// when that command works and who takes the change back after that, and last what an undo leaves in
    /// place ([`Recipe::first`]). Each is one sentence.
    /// [`Recipe::undo`] has the actions.
    pub fn undo_sentences(&self, plan: &PlanId) -> Vec<String> {
        let back = match &self.subject {
            Subject::Ssh(_) => format!(
                "puts the earlier {} back, or removes the file when there was none",
                Place::SshDropIn.path()
            ),
            Subject::Account(account) => format!(
                "gives the account {account} its earlier password state and expiry date back"
            ),
            Subject::Table(table) => {
                format!("removes the firewall table {table}, so the rules from before apply again")
            }
        };
        let mut sentences = vec![
            format!("With \"seawall fix reverse {plan}\", an approver {back}."),
            "This works only while the gateway holds the plan, and a restart of the gateway loses an \
             applied plan."
                .to_string(),
            format!(
                "After a restart, root on the server takes the change back with \"{HELPER_PATH} \
                 reverse {plan}\"."
            ),
        ];
        sentences.extend(self.first.iter().filter_map(|action| match action {
            Action::MakeFolder(folder) => Some(format!(
                "After an undo, the folder {} stays, also when this fix made it.",
                folder.path()
            )),
            _ => None,
        }));
        sentences
    }

    /// Everything that the recipe says, one named value for each line: the title, the effect, the
    /// preparation, the reason, the worst effect, the rights, the sentences of the undo, each action of
    /// each list, the marks, the undo for each case of the saved state, and with a guard delay the
    /// undo timer. It says nothing about the code that carries the recipe
    /// out, the `judge_` functions among it.
    ///
    /// Each value is quoted, and every byte that is not printable ASCII is escaped, so two different
    /// recipes never have the same text.
    pub fn text(&self, plan: &PlanId, guard: Option<u32>) -> String {
        // No `..` here and no `_` arm in [`Text`]: a new field or variant does not compile before
        // somebody decides what the text says about it. The marks and the undo hold the subject.
        let Self {
            title,
            effect,
            prepare,
            why,
            worst_effect,
            rights:
                Rights {
                    folders,
                    capabilities,
                    sentence,
                    today,
                },
            before,
            first,
            save,
            change,
            keep,
            take_back,
            subject: _,
        } = self;
        let mut text = Text(String::new());
        text.value("title", title);
        for sentence in effect {
            text.value("effect", sentence);
        }
        text.value("prepare", prepare);
        text.value("why", why);
        text.value("worst-effect", worst_effect);
        text.value("rights", sentence);
        for folder in *folders {
            text.value("rights-folder", folder);
        }
        for capability in *capabilities {
            text.value("rights-capability", capability);
        }
        text.value("rights-today", today);
        for sentence in self.undo_sentences(plan) {
            text.value("undo-sentence", sentence);
        }
        text.list("before", before);
        text.list("first", first);
        text.list("save", save);
        text.list("change", change);
        text.list("keep", keep);
        text.list("take-back", take_back);
        for word in [STOPPING, CONFIRMED] {
            text.list("mark", self.mark(word).as_slice());
        }
        for status in SAVED_STATUSES {
            for expire in SAVED_DATES {
                let prior = Prior {
                    status: status.to_string(),
                    expire: expire.map(str::to_string),
                };
                let Undo { actions, goes_on } = self.undo(&prior);
                text.list("undo", &actions);
                text.value("saved-status", status);
                match expire {
                    Some(date) => text.value("saved-date", date),
                    None => text.value("no-saved-date", ""),
                }
                text.value("goes-on", if goes_on { "yes" } else { "no" });
            }
        }
        if let Some(delay) = guard {
            let timer = self.undo_timer(plan);
            let actions = [
                Action::StartTimer(timer.clone(), delay),
                Action::Stop(timer.clone(), Guard::Timer),
                Action::Stop(timer, Guard::Service),
            ];
            text.list("timer", &actions);
        }
        text.0
    }

    /// The SHA-256 of [`Recipe::text`], 64 lower-case hexadecimal digits: the line `recipe` of a
    /// plan block.
    pub fn checksum(&self, plan: &PlanId, guard: Option<u32>) -> String {
        sha256_hex(self.text(plan, guard).as_bytes())
    }
}

/// [`Recipe::checksum`] of the recipe that this program has for a step of a plan block on a target of
/// this family. `None` for a
/// step, words or a plan id that have no recipe.
pub fn checksum_of(
    step: StepType,
    words: &[String],
    plan_id: &str,
    guard: Option<u64>,
    family: Family,
) -> Option<String> {
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let recipe = Recipe::new(step, &words, plan_id, family)?;
    let guard = guard.map(u32::try_from).transpose().ok()?;
    Some(recipe.checksum(&PlanId::new(plan_id)?, guard))
}

/// The status letters whose undo is in the text of a recipe. The last one is damaged.
const SAVED_STATUSES: [&str; 4] = ["L", "P", "NP", "damaged"];
/// The expiry dates whose undo is in the text of a recipe: no file, never, a day and a damaged text.
const SAVED_DATES: [Option<&str>; 4] = [None, Some(""), Some("20000"), Some("damaged")];

/// The text of a recipe while it is written.
struct Text(String);

impl Text {
    /// One line: the name and the quoted value.
    fn value(&mut self, name: &str, value: impl AsRef<[u8]>) {
        let value = value.as_ref().escape_ascii();
        self.0.push_str(&format!("{name} \"{value}\"\n"));
    }

    /// A list of actions. An empty one gives its name only.
    fn list(&mut self, name: &str, actions: &[Action]) {
        self.value("list", name);
        for action in actions {
            self.action(action);
        }
    }

    /// The kind of the action, its sentence, and each value that it holds.
    fn action(&mut self, action: &Action) {
        let kind = match action {
            Action::Keep(_) => "keep",
            Action::Write(..) => "write",
            Action::Remove(_) => "remove",
            Action::PutBack(_) => "put-back",
            Action::Run(..) => "run",
            Action::Repeat(..) => "repeat",
            Action::Check(_) => "check",
            Action::MakeFolder(_) => "make-folder",
            Action::SyncFolder(_) => "sync-folder",
            Action::StartTimer(..) => "start-timer",
            Action::Stop(..) => "stop",
            Action::Fail(_) => "fail",
        };
        self.value("action", kind);
        self.value("sentence", action.sentence());
        match action {
            Action::Keep(keep) => self.keep(keep),
            Action::Write(place, content) => {
                self.place(place);
                self.value("content", content);
            }
            Action::Remove(place) | Action::PutBack(place) => self.place(place),
            Action::Run(call, reason) => {
                self.call(call);
                self.value("reason", reason);
            }
            Action::Repeat(call, check) => {
                self.call(call);
                self.check(check);
            }
            Action::Check(check) => self.check(check),
            Action::MakeFolder(folder) | Action::SyncFolder(folder) => {
                self.value("folder", folder.path());
            }
            Action::StartTimer(timer, delay) => {
                self.call(&Call::StartTimer(timer.clone(), *delay));
            }
            Action::Stop(timer, guard) => self.call(&Call::StopUnit(timer.clone(), *guard)),
            Action::Fail(reason) => self.value("reason", reason),
        }
    }

    fn call(&mut self, call: &Call) {
        // Every program of a recipe has one path in both families.
        self.value("program", call.program().path().debian);
        for word in call.words() {
            self.value("word", word);
        }
        if let Some(input) = call.input() {
            self.value("input", input);
        }
    }

    fn place(&mut self, place: &Place) {
        self.value("path", place.path());
        self.value("mode", format!("{:o}", place.mode()));
    }

    fn keep(&mut self, keep: &Keep) {
        match keep {
            Keep::DropIn => self.value("keep", "drop-in"),
            Keep::Account(account) => {
                self.value("keep", "account");
                self.value("account", &account.0);
            }
            Keep::Table(table) => {
                self.value("keep", "table");
                self.value("table", &table.0);
            }
        }
    }

    fn check(&mut self, check: &Check) {
        let kind = match check {
            Check::DropInFolder => "drop-in-folder",
            Check::PasswordLoginOff => "password-login-off",
            Check::AccountExists(_) => "account-exists",
            Check::AccountLocked(_) => "account-locked",
            Check::AccountAsSaved(..) => "account-as-saved",
            Check::PortRestricted(_) => "port-restricted",
            Check::TableAbsent(_) => "table-absent",
            Check::TableLoaded(_) => "table-loaded",
            Check::TableRemoved(_) => "table-removed",
            Check::TableLasts => "table-lasts",
            Check::TableFolder => "table-folder",
            Check::NoFile(_) => "no-file",
        };
        self.value("check", kind);
        match check {
            Check::DropInFolder
            | Check::PasswordLoginOff
            | Check::TableLasts
            | Check::TableFolder => {}
            Check::AccountExists(account) | Check::AccountLocked(account) => {
                self.value("account", &account.0);
            }
            Check::AccountAsSaved(account, letter, expiry) => {
                self.value("account", &account.0);
                self.value("letter", letter_word(*letter));
                if let Some(expiry) = expiry {
                    self.value("date", &expiry.0);
                }
            }
            Check::PortRestricted(port) => self.value("port", port.to_string()),
            Check::TableAbsent(table) | Check::TableLoaded(table) | Check::TableRemoved(table) => {
                self.value("table", &table.0);
            }
            Check::NoFile(place) => self.place(place),
        }
    }
}

/// The reason of a failed [`Call::ListTables`]. The runner adds the error text of `nft`.
pub const TABLES_FAILED: &str = "nft list tables failed";

/// The saved letter says how to restore the password lock. `L` changes nothing. Then `chage -E`
/// puts back the saved expiry date. The check compares both with the saved values exactly. A saved
/// state with no expiry date comes from a helper before the date, which never changed it, so it
/// stays as it is. A damaged date fails after the unlock and not before it, so that the password
/// works again.
fn account_undo(account: &Account, prior: &Prior) -> Vec<Action> {
    let mut actions = Vec::new();
    let letter = match prior.status.as_str() {
        "L" => Letter::L,
        "P" => {
            let unlock = Call::UnlockPassword(account.clone());
            actions.push(Action::Run(unlock, "usermod -U failed"));
            Letter::P
        }
        "NP" => {
            let clear = Call::ClearPassword(account.clone());
            actions.push(Action::Run(clear, "passwd -d failed"));
            Letter::Np
        }
        _ => {
            return vec![Action::Fail("the saved status letter is not L, P or NP")];
        }
    };
    let expiry = match &prior.expire {
        None => None,
        Some(text) => {
            let Some(expiry) = Expiry::new(text) else {
                actions.push(Action::Fail(
                    "the saved expiry date is not empty or a number of days",
                ));
                return actions;
            };
            let set = Call::SetExpiry(account.clone(), expiry.clone());
            actions.push(Action::Run(set, "chage -E failed"));
            Some(expiry)
        }
    };
    actions.push(Action::Check(Check::AccountAsSaved(
        account.clone(),
        letter,
        expiry,
    )));
    actions.push(Action::SyncFolder(Folder::Accounts));
    actions
}

/// The rules of the table of `firewall_restrict_port`, as `nft -f -` reads them.
pub fn firewall_rules(table: &str, port: u16, addresses: &str) -> String {
    let other = match port {
        1 => "0, 2-65535".to_string(),
        65535 => "0-65534".to_string(),
        _ => format!("0-{}, {}-65535", port - 1, port + 1),
    };
    let (v6, v4): (Vec<&str>, Vec<&str>) = addresses.split(',').partition(|a| a.contains(':'));
    let mut rules = format!(
        "table inet {table} {{\n\
         \tchain input {{\n\
         \t\ttype filter hook input priority -10; policy drop;\n\
         \t\tiif \"lo\" accept\n\
         \t\tct state established,related accept\n\
         \t\tmeta l4proto {{ 0-5, 7-255 }} accept\n\
         \t\ttcp dport {{ {other} }} accept"
    );
    if !v4.is_empty() {
        rules.push_str(&format!(
            "\n\t\ttcp dport {port} ip saddr {{ {} }} accept",
            v4.join(", ")
        ));
    }
    if !v6.is_empty() {
        rules.push_str(&format!(
            "\n\t\ttcp dport {port} ip6 saddr {{ {} }} accept",
            v6.join(", ")
        ));
    }
    rules.push_str("\n\t}\n}\n");
    rules
}

/// The first two lines of a table file, which [`table_file_text`] explains.
fn table_file_head(table: &str) -> String {
    format!("table inet {table}\ndelete table inet {table}\n")
}

/// The text of a table file. `nft` runs it as one transaction: the first two lines remove a table
/// that is loaded already, and make sure that the removal finds one. So a load never doubles the
/// rules. The loads give `nft` the text of [`Ruleset::in_place`] first.
pub fn table_file_text(table: &str, rules: &str) -> String {
    format!("{}{rules}", table_file_head(table))
}

// --- What a read must say -----------------------------------------------------------------------

/// The word of a status letter, as `passwd -S` prints it.
pub fn letter_word(letter: Letter) -> &'static str {
    match letter {
        Letter::L => "L",
        Letter::P => "P",
        Letter::Np => "NP",
    }
}

/// The status letter in the output of [`Call::ReadPasswordStatus`].
pub fn letter_of(output: &str, account: &Account) -> Option<Letter> {
    passwd_shadow::status_letter(output, &account.0).ok()
}

/// The expiry date in the output of [`Call::ReadExpiry`], as it is written there. `None` when the
/// line does not have the form of [`passwd_shadow::expiry`].
pub fn expiry_of(output: &str, account: &Account) -> Option<Expiry> {
    passwd_shadow::expiry(output, &account.0).ok()?;
    // The parser checked one line of 9 fields, so its field 8 is there.
    Expiry::new(output.split('\n').next()?.split(':').nth(7)?)
}

/// The fact `ssh_password_login` after the step. An empty value could not be read.
pub fn judge_password_login(value: &str) -> Result<(), String> {
    match value {
        "disabled" => Ok(()),
        _ => Err(format!(
            "ssh_password_login is {} after the step, not disabled",
            if value.is_empty() {
                "unreadable"
            } else {
                value
            }
        )),
    }
}

/// The exit code of [`Call::FindAccount`], or `None` when the program did not run to its end.
pub fn judge_account(code: Option<i32>, account: &Account) -> Result<(), String> {
    match code {
        Some(0) => Ok(()),
        Some(2) => Err(format!("the account {account} does not exist")),
        _ => Err("getent failed".to_string()),
    }
}

/// The status letter `got` after `what`.
pub fn judge_letter(got: Option<Letter>, want: Letter, what: &str) -> Result<(), String> {
    if got == Some(want) {
        return Ok(());
    }
    let want = letter_word(want);
    Err(format!("passwd -S does not give {want} after {what}"))
}

/// The expiry date `got` after `what`. The texts must be the same.
pub fn judge_expiry(got: Option<&Expiry>, want: &Expiry, what: &str) -> Result<(), String> {
    if got == Some(want) {
        return Ok(());
    }
    Err(format!("the expiry date is not {want} after {what}"))
}

/// The fact `listening` after the step. An empty value could not be read. `blocked`: the list holds
/// no entry of any family that the listener serves, so no served family has a counted accept under
/// the table's policy drop chain.
pub fn judge_port(value: &str, port: u16) -> Result<(), String> {
    match value {
        "" => Err(format!("listening {port} cannot be read after the step")),
        "non-local firewall=restricted" | "non-local firewall=blocked" => Ok(()),
        _ if value.starts_with("non-local") => Err(format!(
            "listening {port} is {value} after the step, not non-local firewall=restricted or \
             blocked"
        )),
        _ => Ok(()),
    }
}

/// Whether the output of [`Call::ListTables`] names the table.
pub fn lists_table(output: &str, table: &Table) -> bool {
    let line = format!("table inet {table}");
    output.split('\n').any(|l| l == line)
}

/// The output of [`Call::ListTables`] before the step.
pub fn judge_table_absent(output: &str, table: &Table) -> Result<(), String> {
    if lists_table(output, table) {
        return Err(format!("the table inet {table} already exists"));
    }
    Ok(())
}

/// Whether [`Call::FindTable`] found the table after the step.
pub fn judge_table_loaded(found: bool, table: &Table) -> Result<(), String> {
    if found {
        return Ok(());
    }
    Err(format!(
        "nft list table found no table {table} after the step"
    ))
}

/// The output of [`Call::ListTables`] after the removal of the table.
pub fn judge_table_removed(output: &str, table: &Table) -> Result<(), String> {
    if lists_table(output, table) {
        return Err(format!(
            "nft delete table failed, so Seawall's rules are still loaded {}",
            table.way_out()
        ));
    }
    Ok(())
}

/// The reason of a removal when no listing says whether the table is gone, from the reason of the
/// listing.
pub fn removal_unknown(why: &str, table: &Table) -> String {
    format!(
        "{why}, so Seawall's rules can still be loaded {}",
        table.way_out()
    )
}

/// The output of [`Call::ReadBootUnit`], or `None` for a failed call. The unit must be enabled for
/// every boot. The printed word decides, because `systemctl is-enabled` also exits 0 for a unit
/// that is enabled until the next restart only.
pub fn judge_boot_unit(output: Option<&str>) -> Result<(), String> {
    if output == Some("enabled") {
        return Ok(());
    }
    Err(format!(
        "{BOOT_UNIT} is not enabled, so the table would not survive a restart"
    ))
}

/// The output of [`Call::ReadDropIns`], or `None` for a failed call. systemd is asked, not the file
/// system, because a file that systemd has not loaded protects nothing. A failed call counts as not
/// loaded.
pub fn judge_drop_ins(output: Option<&str>) -> Result<(), String> {
    if output.is_some_and(|paths| paths.split_whitespace().any(|p| p == NFTABLES_DROP_IN)) {
        return Ok(());
    }
    Err(format!(
        "the drop-in {NFTABLES_DROP_IN} is not loaded, so a start or reload of {NFTABLES_UNIT} \
         would remove the table"
    ))
}

/// The text of `/proc/1/mountinfo`, the mounts of the target, or `None` when it cannot be read. The
/// mounts of the helper itself can be those of its service. The boot unit must not
/// start before the helper or the table files are there. It waits for no mount, because a mount can
/// need the network, and the unit comes before it.
pub fn judge_mounts(mounts: Option<&str>) -> Result<(), String> {
    let Some(mounts) = mounts else {
        return Err("cannot read /proc/1/mountinfo".to_string());
    };
    for path in [HELPER_PATH, TABLES_DIR] {
        if let Some(at) = own_mount(mounts, path) {
            return Err(format!(
                "{at} is a mount of its own and {BOOT_UNIT} waits for no mount, so the table would \
                 not survive a restart. Move {at} to the root file system, or restrict the port by \
                 hand"
            ));
        }
    }
    Ok(())
}

/// The mount of its own that holds `dir`, from the text of `/proc/1/mountinfo`. The mounts at
/// `/`, `/usr` and `/etc` do not count: the system has them before it starts any unit.
fn own_mount<'a>(mounts: &'a str, dir: &str) -> Option<&'a str> {
    mounts
        .lines()
        .filter_map(|line| line.split(' ').nth(4))
        .filter(|at| !matches!(*at, "/" | "/usr" | "/etc") && Path::new(dir).starts_with(at))
        .max_by_key(|at| at.len())
}

/// The reason of the undo of a firewall step, from the reasons of the files that it could not
/// remove and the reason of a table that is left. The table does not load any more once one of the
/// two files is gone from the disk.
pub fn table_undo_reason(files: &[String], table: Option<&str>) -> Option<String> {
    let left = files.join(", and ");
    match (files.len(), table) {
        (0, table) => table.map(str::to_string),
        (_, Some(table)) => Some(format!("{left}, and {table}")),
        (1, None) => Some(format!(
            "{left}. The table is removed, and no restart loads it"
        )),
        (_, None) => Some(format!(
            "{left}, so a restart can load the table again. The table is removed"
        )),
    }
}
