//! The step types of the helper's `apply` and the health types that the tool runs after a step.

use crate::args::{
    ArgError, valid_account_name, valid_addresses, valid_log_path, valid_port, valid_port_list,
};
use crate::facts::check_words;
use crate::tables::{
    ACCOUNTS, AUDIT_RULESETS, CONFIG_SETTINGS, GLOBS, MODULES, MOUNTS, NEVER_LOCKED, NEVER_NOLOGIN,
    PATHS, SSHD_SETTINGS, SUDO_SETTINGS, SYSCTL_SETTINGS, UNITS_DISABLE, UNITS_ENABLE,
};

/// The step types of the helper's `apply`: first those of "Closed lists" in
/// docs/designs/seawall.md, in its order, then the others of "Step types" in
/// docs/designs/check_library.md, in its order. The helper performs those of
/// [`IMPLEMENTED_STEPS`] only.
pub const STEP_TYPES: [&str; 18] = [
    "ssh_disable_password_login",
    "account_lock",
    "firewall_restrict_port",
    "sshd_set",
    "sysctl_set",
    "config_set",
    "sudo_default_set",
    "file_restrict",
    "glob_restrict",
    "kmod_disable",
    "service_disable",
    "service_enable",
    "audit_rules_add",
    "account_lock_empty",
    "account_nologin",
    "logfile_restrict",
    "firewall_default_drop",
    "mount_option_add",
];

/// The health types that the tool runs from its own machine, in the order of "Closed lists".
pub const HEALTH_TYPES: [&str; 5] = [
    "ssh_reconnect",
    "tcp_connect",
    "ports_unchanged",
    "units_unchanged",
    "fact_value",
];

/// The step types that the helper performs. A step type can be declared before the helper performs
/// it, and the change that makes the helper perform it adds it to this list. Until then,
/// [`StepType::implemented`] does not give it, so no part of the tool plans or performs it.
pub const IMPLEMENTED_STEPS: &[StepType] = &[
    StepType::SshDisablePasswordLogin,
    StepType::AccountLock,
    StepType::FirewallRestrictPort,
];

/// The form of a parameter word of a step type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WordForm {
    /// An account name of [`ACCOUNTS`] that is not in [`NEVER_LOCKED`].
    LockableAccount,
    /// A port: [`valid_port`].
    Port,
    /// The allowed addresses: [`valid_addresses`].
    Addresses,
    /// A word of a table entry: 1 or more of `A-Z a-z 0-9 . _ -`. [`StepType::check_words`] then
    /// looks up the entry in the table of the step type.
    TableWord,
    /// An account name that is not in the list: [`valid_account_name`].
    AccountExcept(&'static [&'static str]),
    /// A log file: [`valid_log_path`].
    LogPath,
    /// A list of ports: [`valid_port_list`].
    PortList,
}

impl WordForm {
    /// Whether the word has this form.
    pub fn check(self, word: &str) -> bool {
        match self {
            Self::LockableAccount => {
                valid_account_name(word)
                    && ACCOUNTS.contains(&word)
                    && !NEVER_LOCKED.contains(&word)
            }
            Self::Port => valid_port(word),
            Self::Addresses => valid_addresses(word),
            Self::TableWord => {
                !word.is_empty()
                    && word
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
            }
            Self::AccountExcept(never) => valid_account_name(word) && !never.contains(&word),
            Self::LogPath => valid_log_path(word),
            Self::PortList => valid_port_list(word),
        }
    }
}

/// What a step changes on the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepObject {
    /// A setting of the SSH server.
    SshConfig,
    /// The account of the step's first word.
    Account,
    /// The port of the step's first word.
    Port,
    /// A kernel setting, its running value and its file.
    KernelSetting,
    /// A key of a system configuration file.
    ConfigFile,
    /// A `Defaults` setting of `sudo`.
    SudoConfig,
    /// The permissions of one file or folder.
    File,
    /// The permissions of a set of files or folders.
    FileSet,
    /// Whether a kernel module can load.
    KernelModule,
    /// The units of a service.
    Service,
    /// A set of audit rules.
    AuditRules,
    /// The firewall's rule for all incoming traffic.
    Firewall,
    /// The options of a mount point.
    Mount,
}

/// A health type. The step type gives the health types of a plan ([`StepType::health`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthType {
    /// `ssh_reconnect`: a new SSH connection to the target.
    SshReconnect,
    /// `tcp_connect`: a TCP connection to the port of the finding.
    TcpConnect,
    /// `ports_unchanged`: the ports that were open before the step are still open.
    PortsUnchanged,
    /// `units_unchanged`: the services that ran before the step still run.
    UnitsUnchanged,
    /// `fact_value`: one fact has the value that the step expects.
    FactValue,
}

impl HealthType {
    /// Every health type, in the order of [`HEALTH_TYPES`].
    pub const ALL: [Self; 5] = [
        Self::SshReconnect,
        Self::TcpConnect,
        Self::PortsUnchanged,
        Self::UnitsUnchanged,
        Self::FactValue,
    ];

    /// The name of the health type, as in [`HEALTH_TYPES`].
    pub fn name(self) -> &'static str {
        HEALTH_TYPES[self as usize]
    }

    /// The health type of this name, if there is one.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|h| h.name() == name)
    }
}

/// The unit whose value the health check `fact_value` of a step compares: the read `unit <unit>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnitValue {
    /// The full name of the unit.
    pub unit: &'static str,
    /// The values that the step accepts after it, each in the form that [`accepts`] reads. `None`
    /// means the value from before the step, or `active` with the unit file state from before it.
    pub accepted: Option<&'static [&'static str]>,
}

/// Whether `accepted`, a value of [`UnitValue::accepted`], takes this value of `unit`. It is the
/// whole value, or `* <active state>`, which takes every unit file state.
pub fn accepts(accepted: &str, value: &str) -> bool {
    match accepted.strip_prefix("* ") {
        Some(state) => value.split_once(' ').is_some_and(|(_, s)| s == state),
        None => accepted == value,
    }
}

/// The unit that an entry of `units_enable` stands for, and the values of `service_enable` for it.
/// They are the clean values of the check that the step fixes: a check that reads only the active
/// state takes each unit file state.
fn enabled_unit(entry: &str) -> Option<UnitValue> {
    const ENABLED: &[&str] = &["enabled active"];
    const ENABLED_OR_STATIC: &[&str] = &["enabled active", "static active"];
    const ACTIVE: &[&str] = &["* active"];
    let (unit, accepted) = match entry {
        "aide-timer" => ("dailyaidecheck.timer", ACTIVE),
        "auditd" => ("auditd.service", ENABLED),
        "cron" => ("cron.service", ENABLED),
        "logrotate-timer" => ("logrotate.timer", ACTIVE),
        "rsyslog" => ("rsyslog.service", ENABLED_OR_STATIC),
        "systemd-timesyncd" => ("systemd-timesyncd.service", ACTIVE),
        _ => return None,
    };
    Some(UnitValue {
        unit,
        accepted: Some(accepted),
    })
}

/// A step type of the helper's `apply`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepType {
    /// `ssh_disable_password_login`
    SshDisablePasswordLogin,
    /// `account_lock <name>`
    AccountLock,
    /// `firewall_restrict_port <port> <allowed addresses>`
    FirewallRestrictPort,
    /// `sshd_set <setting>`
    SshdSet,
    /// `sysctl_set <setting>`
    SysctlSet,
    /// `config_set <file> <setting>`
    ConfigSet,
    /// `sudo_default_set <setting>`
    SudoDefaultSet,
    /// `file_restrict <path key>`
    FileRestrict,
    /// `glob_restrict <glob key>`
    GlobRestrict,
    /// `kmod_disable <module>`
    KmodDisable,
    /// `service_disable <unit key>`
    ServiceDisable,
    /// `service_enable <unit key>`
    ServiceEnable,
    /// `audit_rules_add <ruleset>`
    AuditRulesAdd,
    /// `account_lock_empty <name>`
    AccountLockEmpty,
    /// `account_nologin <name>`
    AccountNologin,
    /// `logfile_restrict <path>`
    LogfileRestrict,
    /// `firewall_default_drop <TCP ports> <UDP ports>`
    FirewallDefaultDrop,
    /// `mount_option_add <mount> <option>`
    MountOptionAdd,
}

impl StepType {
    /// Every step type, in the order of [`STEP_TYPES`].
    pub const ALL: [Self; 18] = [
        Self::SshDisablePasswordLogin,
        Self::AccountLock,
        Self::FirewallRestrictPort,
        Self::SshdSet,
        Self::SysctlSet,
        Self::ConfigSet,
        Self::SudoDefaultSet,
        Self::FileRestrict,
        Self::GlobRestrict,
        Self::KmodDisable,
        Self::ServiceDisable,
        Self::ServiceEnable,
        Self::AuditRulesAdd,
        Self::AccountLockEmpty,
        Self::AccountNologin,
        Self::LogfileRestrict,
        Self::FirewallDefaultDrop,
        Self::MountOptionAdd,
    ];

    /// The name of the step type, as in [`STEP_TYPES`].
    pub fn name(self) -> &'static str {
        STEP_TYPES[self as usize]
    }

    /// The step type of this name, if there is one, also when the helper does not perform it yet.
    /// A part that accepts a step type by its name uses [`StepType::implemented`].
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.name() == name)
    }

    /// The step type of this name, if the helper performs it: one of [`IMPLEMENTED_STEPS`].
    pub fn implemented(name: &str) -> Option<Self> {
        Self::from_name(name).filter(|s| IMPLEMENTED_STEPS.contains(s))
    }

    /// The closed table that holds the words of the step type, for a step type that has one. An
    /// entry is the words with one space between them.
    pub fn table(self) -> Option<&'static [&'static str]> {
        match self {
            Self::SshdSet => Some(SSHD_SETTINGS),
            Self::SysctlSet => Some(SYSCTL_SETTINGS),
            Self::ConfigSet => Some(CONFIG_SETTINGS),
            Self::SudoDefaultSet => Some(SUDO_SETTINGS),
            Self::FileRestrict => Some(PATHS),
            Self::GlobRestrict => Some(GLOBS),
            Self::KmodDisable => Some(MODULES),
            Self::ServiceDisable => Some(UNITS_DISABLE),
            Self::ServiceEnable => Some(UNITS_ENABLE),
            Self::AuditRulesAdd => Some(AUDIT_RULESETS),
            Self::MountOptionAdd => Some(MOUNTS),
            Self::SshDisablePasswordLogin
            | Self::AccountLock
            | Self::FirewallRestrictPort
            | Self::AccountLockEmpty
            | Self::AccountNologin
            | Self::LogfileRestrict
            | Self::FirewallDefaultDrop => None,
        }
    }

    /// The forms of the parameter words of the step type, one for each word, before the plan id.
    pub fn words(self) -> &'static [WordForm] {
        match self {
            Self::SshDisablePasswordLogin => &[],
            Self::AccountLock => &[WordForm::LockableAccount],
            Self::FirewallRestrictPort => &[WordForm::Port, WordForm::Addresses],
            Self::SshdSet
            | Self::SysctlSet
            | Self::SudoDefaultSet
            | Self::FileRestrict
            | Self::GlobRestrict
            | Self::KmodDisable
            | Self::ServiceDisable
            | Self::ServiceEnable
            | Self::AuditRulesAdd => &[WordForm::TableWord],
            Self::ConfigSet | Self::MountOptionAdd => &[WordForm::TableWord, WordForm::TableWord],
            Self::AccountLockEmpty => &[WordForm::AccountExcept(&NEVER_LOCKED)],
            Self::AccountNologin => &[WordForm::AccountExcept(&NEVER_NOLOGIN)],
            Self::LogfileRestrict => &[WordForm::LogPath],
            Self::FirewallDefaultDrop => &[WordForm::PortList, WordForm::PortList],
        }
    }

    /// Checks the parameter words of the step type: first their number, then the form of each.
    /// The words of a step type with a table must then be an entry of it. Words that are none
    /// give the error at the last word.
    pub fn check_words(self, words: &[&str]) -> Result<(), ArgError> {
        check_words(self.words(), words, |form, word| form.check(word))?;
        match self.table() {
            Some(table) if !table.contains(&words.join(" ").as_str()) => {
                Err(ArgError::Form { index: words.len() })
            }
            _ => Ok(()),
        }
    }

    /// The health types that fit the step, in the order in which they run: the table of "Health
    /// types" in docs/designs/check_library.md. `ssh_reconnect` is the first of every step.
    ///
    /// `fact_value` runs for a `config_set` only when its file has a unit
    /// ([`StepType::unit_value`]), so [`StepType::health_checks`] gives the checks of one step.
    pub fn health(self) -> &'static [HealthType] {
        use HealthType::{FactValue, PortsUnchanged, SshReconnect, TcpConnect, UnitsUnchanged};
        match self {
            Self::SshDisablePasswordLogin
            | Self::AccountLock
            | Self::SshdSet
            | Self::SudoDefaultSet
            | Self::AccountLockEmpty
            | Self::AccountNologin => &[SshReconnect],
            Self::FirewallRestrictPort => &[SshReconnect, TcpConnect],
            Self::SysctlSet | Self::ServiceDisable => {
                &[SshReconnect, PortsUnchanged, UnitsUnchanged]
            }
            Self::ConfigSet => &[SshReconnect, UnitsUnchanged, FactValue],
            Self::FileRestrict
            | Self::GlobRestrict
            | Self::LogfileRestrict
            | Self::KmodDisable
            | Self::MountOptionAdd => &[SshReconnect, UnitsUnchanged],
            Self::ServiceEnable | Self::AuditRulesAdd => &[SshReconnect, FactValue],
            Self::FirewallDefaultDrop => &[SshReconnect, PortsUnchanged],
        }
    }

    /// The unit that `fact_value` reads after the step with these words, and the values that it
    /// accepts. `None` for a step without `fact_value`, and for a `config_set` of a file that no
    /// unit reads again after the step.
    pub fn unit_value(self, words: &[&str]) -> Option<UnitValue> {
        let unit = match (self, words.first().copied()?) {
            (Self::ServiceEnable, entry) => return enabled_unit(entry),
            (Self::ConfigSet, "journald") => "systemd-journald.service",
            (Self::ConfigSet, "timesyncd") => "systemd-timesyncd.service",
            (Self::ConfigSet, "auditd") | (Self::AuditRulesAdd, _) => "auditd.service",
            _ => return None,
        };
        Some(UnitValue {
            unit,
            accepted: None,
        })
    }

    /// The health checks of the step with these words, in order, each with its argument: the port
    /// for `tcp_connect`, `unit <unit>` for `fact_value` and none for the others. The gateway runs
    /// them and the fix card shows them. The command line compares a card with them, so a card can
    /// name no other check than those of the signed step.
    pub fn health_checks(self, words: &[&str]) -> Vec<(HealthType, Option<String>)> {
        self.health()
            .iter()
            .filter_map(|&health| {
                let argument = match health {
                    HealthType::TcpConnect => words.first().map(ToString::to_string),
                    HealthType::FactValue => Some(format!("unit {}", self.unit_value(words)?.unit)),
                    HealthType::SshReconnect
                    | HealthType::PortsUnchanged
                    | HealthType::UnitsUnchanged => None,
                };
                Some((health, argument))
            })
            .collect()
    }

    /// What the step changes on the target.
    pub fn object(self) -> StepObject {
        match self {
            Self::SshDisablePasswordLogin | Self::SshdSet => StepObject::SshConfig,
            Self::AccountLock | Self::AccountLockEmpty | Self::AccountNologin => {
                StepObject::Account
            }
            Self::FirewallRestrictPort => StepObject::Port,
            Self::SysctlSet => StepObject::KernelSetting,
            Self::ConfigSet => StepObject::ConfigFile,
            Self::SudoDefaultSet => StepObject::SudoConfig,
            Self::FileRestrict | Self::LogfileRestrict => StepObject::File,
            Self::GlobRestrict => StepObject::FileSet,
            Self::KmodDisable => StepObject::KernelModule,
            Self::ServiceDisable | Self::ServiceEnable => StepObject::Service,
            Self::AuditRulesAdd => StepObject::AuditRules,
            Self::FirewallDefaultDrop => StepObject::Firewall,
            Self::MountOptionAdd => StepObject::Mount,
        }
    }

    /// Whether the step can cut the tool's access, so that it needs a guard delay. That is every
    /// step type except `account_lock` ("The lock-out guard on every step" of
    /// docs/designs/check_library.md).
    pub fn reachability_affecting(self) -> bool {
        !matches!(self, Self::AccountLock)
    }

    /// What the step does on the target, one sentence for the fix card that an approver reads
    /// before signing.
    pub fn description(self) -> &'static str {
        match self {
            Self::SshDisablePasswordLogin => {
                "Turns off password login to the SSH server, with the drop-in \
                 /etc/ssh/sshd_config.d/00-seawall.conf, and reloads the server."
            }
            Self::AccountLock => {
                "Locks the password of the account and expires it (usermod -L -e 1), so the SSH \
                 server refuses password and key logins to it."
            }
            Self::FirewallRestrictPort => {
                "Adds the nftables table inet seawall-<plan id>, which drops new TCP connections \
                 to the port from addresses outside the allowed list. Once the fix is confirmed, \
                 the table is loaded again after a restart."
            }
            Self::SshdSet => {
                "Writes one setting of the SSH server to the drop-in \
                 /etc/ssh/sshd_config.d/00-seawall-<keyword>.conf, checks the configuration and \
                 reloads the server."
            }
            Self::SysctlSet => {
                "Writes one kernel setting to /etc/sysctl.d/zz-seawall-<key>.conf and sets its \
                 running value."
            }
            Self::ConfigSet => {
                "Sets one key of a system configuration file, in a drop-in or in the file \
                 itself, and restarts or signals the service that reads it when the setting \
                 needs that."
            }
            Self::SudoDefaultSet => {
                "Writes one Defaults line of sudo to the drop-in \
                 /etc/sudoers.d/zz_seawall_<setting> and checks the sudo rules."
            }
            Self::FileRestrict => {
                "Removes the permissions of one system file or folder that go beyond its \
                 allowed mode, and sets its owner and group."
            }
            Self::GlobRestrict => {
                "Removes the permissions of each file or folder of one set that go beyond the \
                 allowed mode, and sets their owner and group."
            }
            Self::KmodDisable => {
                "Blocks one kernel module with /etc/modprobe.d/zz-seawall-<module>.conf, and \
                 unloads it when it is loaded and not in use."
            }
            Self::ServiceDisable => {
                "Stops the units of one service, turns them off and masks them, so that nothing \
                 starts them again."
            }
            Self::ServiceEnable => "Starts the unit of one service and turns it on for each boot.",
            Self::AuditRulesAdd => {
                "Writes one set of audit rules to /etc/audit/rules.d/zz-seawall-<ruleset>.rules \
                 and loads the audit rules."
            }
            Self::AccountLockEmpty => {
                "Locks the password of an account whose password is empty (passwd -l)."
            }
            Self::AccountNologin => {
                "Sets the login shell of a system account to /usr/sbin/nologin (usermod -s)."
            }
            Self::LogfileRestrict => {
                "Removes the write permission of the group and every permission of others from \
                 one log file below /var/log."
            }
            Self::FirewallDefaultDrop => {
                "Adds the nftables table inet seawall-default, which drops incoming traffic \
                 except to the listed ports and the traffic that the machine itself needs, such \
                 as replies."
            }
            Self::MountOptionAdd => {
                "Adds nodev, nosuid or noexec to one mount point with a drop-in of its mount \
                 unit, and remounts it."
            }
        }
    }

    /// The worst that the step can do when it is wrong for the machine, one sentence for the fix
    /// card.
    pub fn worst_effect(self) -> &'static str {
        match self {
            Self::SshDisablePasswordLogin => {
                "A person or program that logs in over SSH with a password and has no key can no \
                 longer log in."
            }
            Self::AccountLock => {
                "A person or program that logs in as this account can no longer log in. Sessions \
                 that are open stay open."
            }
            Self::FirewallRestrictPort => {
                "A client outside the allowed addresses can no longer open a connection to the \
                 port, so the service stops for it."
            }
            Self::SshdSet => {
                "A person or program whose SSH login or session depends on the old value can no \
                 longer log in or work."
            }
            Self::SysctlSet => {
                "The machine loses a network or kernel function that it needs, such as the \
                 routing of a router."
            }
            Self::ConfigSet => {
                "People can be locked out by a login or password rule, or logs can fill the \
                 disk."
            }
            Self::SudoDefaultSet => "A script that runs commands through sudo stops working.",
            Self::FileRestrict => {
                "A program that reads or writes the file without root can no longer do so, and \
                 its service can fail."
            }
            Self::GlobRestrict => {
                "A program that reads or writes one of the files without root can no longer do \
                 so, and its service can fail."
            }
            Self::KmodDisable => {
                "A device, file system or network protocol that needs the module stops working."
            }
            Self::ServiceDisable => "The service stops for every person and machine that uses it.",
            Self::ServiceEnable => {
                "A service that a person turned off on purpose runs again, and its work can \
                 load the machine or fill the disk."
            }
            Self::AuditRulesAdd => {
                "A busy machine writes so many audit records that it slows down and its disk \
                 fills."
            }
            Self::AccountLockEmpty => {
                "A person or program that logs in to the account with the empty password can no \
                 longer log in."
            }
            Self::AccountNologin => {
                "A person or program that logs in as this account, or runs commands through its \
                 shell, can no longer do so."
            }
            Self::LogfileRestrict => {
                "A program that writes the log through its group, or reads it as another user, \
                 can no longer do so."
            }
            Self::FirewallDefaultDrop => {
                "A service whose port is not in the lists can no longer be reached from the \
                 network."
            }
            Self::MountOptionAdd => {
                "A program that starts files, setuid programs or devices from the mount point \
                 fails."
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::valid_unit_name;

    #[test]
    fn the_lists_are_the_helpers_step_and_health_types() {
        assert_eq!(
            STEP_TYPES,
            [
                "ssh_disable_password_login",
                "account_lock",
                "firewall_restrict_port",
                "sshd_set",
                "sysctl_set",
                "config_set",
                "sudo_default_set",
                "file_restrict",
                "glob_restrict",
                "kmod_disable",
                "service_disable",
                "service_enable",
                "audit_rules_add",
                "account_lock_empty",
                "account_nologin",
                "logfile_restrict",
                "firewall_default_drop",
                "mount_option_add",
            ]
        );
        assert_eq!(
            HEALTH_TYPES,
            [
                "ssh_reconnect",
                "tcp_connect",
                "ports_unchanged",
                "units_unchanged",
                "fact_value",
            ]
        );
        assert_eq!(StepType::ALL.map(StepType::name), STEP_TYPES);
        assert_eq!(HealthType::ALL.map(HealthType::name), HEALTH_TYPES);
        assert_eq!(
            IMPLEMENTED_STEPS,
            [
                StepType::SshDisablePasswordLogin,
                StepType::AccountLock,
                StepType::FirewallRestrictPort,
            ]
        );
        for step in StepType::ALL {
            assert_eq!(StepType::from_name(step.name()), Some(step));
            let implemented = IMPLEMENTED_STEPS.contains(&step).then_some(step);
            assert_eq!(StepType::implemented(step.name()), implemented);
        }
        for health in HealthType::ALL {
            assert_eq!(HealthType::from_name(health.name()), Some(health));
        }
        assert_eq!(StepType::from_name("account_unlock"), None);
        // The word after `apply` that uses up a signed block and runs no step.
        assert_eq!(StepType::from_name("cancel"), None);
        assert_eq!(StepType::implemented("account_unlock"), None);
        assert_eq!(HealthType::from_name("http_get"), None);
        assert_eq!(
            ACCOUNTS,
            ["admin", "debian", "guest", "pi", "test", "ubuntu", "user"]
        );
        assert_eq!(
            NEVER_LOCKED,
            [
                "root",
                "seawall-read",
                "seawall-write",
                "seawall-check",
                "seawall-files",
                "seawall-read-ssh",
                "seawall-read-firewall",
            ]
        );
        assert_eq!(
            NEVER_NOLOGIN,
            [
                "root",
                "sync",
                "shutdown",
                "halt",
                "seawall-read",
                "seawall-write",
                "seawall-check",
                "seawall-files",
                "seawall-read-ssh",
                "seawall-read-firewall",
            ]
        );
    }

    #[test]
    fn the_table_of_each_step() {
        let tables: [(StepType, &[&str]); 11] = [
            (StepType::SshdSet, SSHD_SETTINGS),
            (StepType::SysctlSet, SYSCTL_SETTINGS),
            (StepType::ConfigSet, CONFIG_SETTINGS),
            (StepType::SudoDefaultSet, SUDO_SETTINGS),
            (StepType::FileRestrict, PATHS),
            (StepType::GlobRestrict, GLOBS),
            (StepType::KmodDisable, MODULES),
            (StepType::ServiceDisable, UNITS_DISABLE),
            (StepType::ServiceEnable, UNITS_ENABLE),
            (StepType::AuditRulesAdd, AUDIT_RULESETS),
            (StepType::MountOptionAdd, MOUNTS),
        ];
        for step in StepType::ALL {
            let table = tables.iter().find(|(s, _)| *s == step).map(|(_, t)| *t);
            assert_eq!(step.table(), table, "{step:?}");
            // Every entry passes the check of its words.
            for entry in table.unwrap_or_default() {
                let words: Vec<&str> = entry.split(' ').collect();
                assert_eq!(step.check_words(&words), Ok(()), "{step:?} {entry}");
            }
        }
    }

    #[test]
    fn words() {
        assert!(StepType::SshDisablePasswordLogin.words().is_empty());
        assert_eq!(StepType::AccountLock.words(), &[WordForm::LockableAccount]);
        assert_eq!(
            StepType::FirewallRestrictPort.words(),
            &[WordForm::Port, WordForm::Addresses]
        );
        for account in ACCOUNTS {
            assert!(WordForm::LockableAccount.check(account), "{account}");
        }
        for account in NEVER_LOCKED.into_iter().chain(["nobody", "Admin", ""]) {
            assert!(!WordForm::LockableAccount.check(account), "{account:?}");
        }
    }

    #[test]
    fn check_words_of_each_step() {
        let ok: [(StepType, &[&str]); 4] = [
            (StepType::SshDisablePasswordLogin, &[]),
            (StepType::AccountLock, &["admin"]),
            (
                StepType::FirewallRestrictPort,
                &["5432", "10.0.0.0/8,fd00::/8"],
            ),
            (StepType::FirewallRestrictPort, &["65535", "::1"]),
        ];
        for (step, words) in ok {
            assert_eq!(step.check_words(words), Ok(()), "{step:?} {words:?}");
        }
        let refused: [(StepType, &[&str], ArgError); 7] = [
            (
                StepType::SshDisablePasswordLogin,
                &["300"],
                ArgError::Count {
                    expected: 0,
                    got: 1,
                },
            ),
            (
                StepType::AccountLock,
                &[],
                ArgError::Count {
                    expected: 1,
                    got: 0,
                },
            ),
            (
                StepType::AccountLock,
                &["root"],
                ArgError::Form { index: 1 },
            ),
            (
                StepType::AccountLock,
                &["admin", "p1"],
                ArgError::Count {
                    expected: 1,
                    got: 2,
                },
            ),
            (
                StepType::FirewallRestrictPort,
                &["22"],
                ArgError::Count {
                    expected: 2,
                    got: 1,
                },
            ),
            (
                StepType::FirewallRestrictPort,
                &["022", "10.0.0.1"],
                ArgError::Form { index: 1 },
            ),
            (
                StepType::FirewallRestrictPort,
                &["22", "10.0.0.1/8"],
                ArgError::Form { index: 2 },
            ),
        ];
        for (step, words, error) in refused {
            assert_eq!(step.check_words(words), Err(error), "{step:?} {words:?}");
        }
    }

    #[test]
    fn check_words_of_the_declared_steps() {
        let ports = |n: u32| (1..=n).map(|p| p.to_string()).collect::<Vec<_>>().join(",");
        let (most, over) = (ports(64), ports(65));
        let ok: [(StepType, &[&str]); 10] = [
            (StepType::SshdSet, &["permitrootlogin-no"]),
            (StepType::SysctlSet, &["net.ipv4.ip_forward-0"]),
            (StepType::ConfigSet, &["journald", "Storage-persistent"]),
            (StepType::MountOptionAdd, &["tmp", "noexec"]),
            (StepType::AccountLockEmpty, &["olduser"]),
            (StepType::AccountLockEmpty, &["sync"]),
            (StepType::AccountNologin, &["games"]),
            (StepType::LogfileRestrict, &["/var/log/app/app.log"]),
            (StepType::FirewallDefaultDrop, &["-", "-"]),
            (StepType::FirewallDefaultDrop, &["22,443", &most]),
        ];
        for (step, words) in ok {
            assert_eq!(step.check_words(words), Ok(()), "{step:?} {words:?}");
        }
        let form = |index| ArgError::Form { index };
        let count = |expected, got| ArgError::Count { expected, got };
        let refused: [(StepType, &[&str], ArgError); 27] = [
            (StepType::SshdSet, &["permitrootlogin-yes"], form(1)),
            (StepType::SshdSet, &["permitrootlogin no"], form(1)),
            (StepType::SshdSet, &[""], form(1)),
            (StepType::SshdSet, &[], count(1, 0)),
            (StepType::FileRestrict, &["/etc/shadow"], form(1)),
            (StepType::FileRestrict, &["at_allow"], form(1)),
            (StepType::ServiceDisable, &["ssh"], form(1)),
            (StepType::ServiceEnable, &["avahi"], form(1)),
            (StepType::ConfigSet, &["auditd", "deny-5"], form(2)),
            (StepType::ConfigSet, &["journald"], count(2, 1)),
            (
                StepType::ConfigSet,
                &["journald Storage-persistent"],
                count(2, 1),
            ),
            (
                StepType::ConfigSet,
                &["jour/nald", "Storage-persistent"],
                form(1),
            ),
            (StepType::MountOptionAdd, &["var", "noexec"], form(2)),
            (StepType::MountOptionAdd, &["home", "noexec"], form(2)),
            (StepType::AccountLockEmpty, &["root"], form(1)),
            (StepType::AccountLockEmpty, &["seawall-read"], form(1)),
            (StepType::AccountNologin, &["root"], form(1)),
            (StepType::AccountNologin, &["sync"], form(1)),
            (StepType::AccountNologin, &["Games"], form(1)),
            (StepType::LogfileRestrict, &["/var/log/../x"], form(1)),
            (StepType::LogfileRestrict, &["/var/log/wtmp"], form(1)),
            (StepType::LogfileRestrict, &["/var/log/btmp"], form(1)),
            (StepType::LogfileRestrict, &["/var/log/lastlog"], form(1)),
            (StepType::LogfileRestrict, &["/var/log//wtmp"], form(1)),
            (StepType::LogfileRestrict, &["/var/log/./wtmp"], form(1)),
            (StepType::FirewallDefaultDrop, &[&over, "-"], form(1)),
            (StepType::FirewallDefaultDrop, &["22"], count(2, 1)),
        ];
        for (step, words, error) in refused {
            assert_eq!(step.check_words(words), Err(error), "{step:?} {words:?}");
        }
    }

    #[test]
    fn object_and_guard() {
        assert_eq!(
            StepType::SshDisablePasswordLogin.object(),
            StepObject::SshConfig
        );
        assert_eq!(StepType::AccountLock.object(), StepObject::Account);
        assert_eq!(StepType::FirewallRestrictPort.object(), StepObject::Port);
        assert!(StepType::SshDisablePasswordLogin.reachability_affecting());
        assert!(!StepType::AccountLock.reachability_affecting());
        assert!(StepType::FirewallRestrictPort.reachability_affecting());
        assert_eq!(StepType::SshdSet.object(), StepObject::SshConfig);
        assert_eq!(StepType::AccountLockEmpty.object(), StepObject::Account);
        assert_eq!(StepType::AccountNologin.object(), StepObject::Account);
        for step in StepType::ALL {
            if !IMPLEMENTED_STEPS.contains(&step) {
                assert!(step.reachability_affecting(), "{step:?}");
            }
        }
    }

    #[test]
    fn the_health_types_of_each_step() {
        const ALL: [HealthType; 5] = HealthType::ALL;
        let [ssh, tcp, ports, units, fact] = ALL;
        let expected: [(StepType, &[HealthType]); 18] = [
            (StepType::SshDisablePasswordLogin, &[ssh]),
            (StepType::AccountLock, &[ssh]),
            (StepType::FirewallRestrictPort, &[ssh, tcp]),
            (StepType::SshdSet, &[ssh]),
            (StepType::SysctlSet, &[ssh, ports, units]),
            (StepType::ConfigSet, &[ssh, units, fact]),
            (StepType::SudoDefaultSet, &[ssh]),
            (StepType::FileRestrict, &[ssh, units]),
            (StepType::GlobRestrict, &[ssh, units]),
            (StepType::KmodDisable, &[ssh, units]),
            (StepType::ServiceDisable, &[ssh, ports, units]),
            (StepType::ServiceEnable, &[ssh, fact]),
            (StepType::AuditRulesAdd, &[ssh, fact]),
            (StepType::AccountLockEmpty, &[ssh]),
            (StepType::AccountNologin, &[ssh]),
            (StepType::LogfileRestrict, &[ssh, units]),
            (StepType::FirewallDefaultDrop, &[ssh, ports]),
            (StepType::MountOptionAdd, &[ssh, units]),
        ];
        assert_eq!(expected.map(|(step, _)| step), StepType::ALL);
        for (step, health) in expected {
            assert_eq!(step.health(), health, "{step:?}");
        }
    }

    #[test]
    fn the_health_checks_of_a_step() {
        let shown = |step: StepType, words: &[&str]| -> Vec<String> {
            step.health_checks(words)
                .into_iter()
                .map(|(health, argument)| match argument {
                    Some(argument) => format!("{} {argument}", health.name()),
                    None => health.name().to_string(),
                })
                .collect()
        };
        let cases: [(StepType, &[&str], &[&str]); 9] = [
            (StepType::AccountLock, &["admin"], &["ssh_reconnect"]),
            (
                StepType::FirewallRestrictPort,
                &["5432", "10.0.0.0/8"],
                &["ssh_reconnect", "tcp_connect 5432"],
            ),
            (
                StepType::SysctlSet,
                &["net.ipv4.ip_forward-0"],
                &["ssh_reconnect", "ports_unchanged", "units_unchanged"],
            ),
            (
                StepType::ConfigSet,
                &["journald", "Storage-persistent"],
                &[
                    "ssh_reconnect",
                    "units_unchanged",
                    "fact_value unit systemd-journald.service",
                ],
            ),
            (
                StepType::ConfigSet,
                &["auditd", "max_log_file-32"],
                &[
                    "ssh_reconnect",
                    "units_unchanged",
                    "fact_value unit auditd.service",
                ],
            ),
            (
                StepType::ConfigSet,
                &["login_defs", "UMASK-027"],
                &["ssh_reconnect", "units_unchanged"],
            ),
            (
                StepType::ConfigSet,
                &["rsyslog", "FileCreateMode-0640"],
                &["ssh_reconnect", "units_unchanged"],
            ),
            (
                StepType::ServiceEnable,
                &["logrotate-timer"],
                &["ssh_reconnect", "fact_value unit logrotate.timer"],
            ),
            (
                StepType::AuditRulesAdd,
                &["identity"],
                &["ssh_reconnect", "fact_value unit auditd.service"],
            ),
        ];
        for (step, words, checks) in cases {
            assert_eq!(step.check_words(words), Ok(()), "{step:?} {words:?}");
            assert_eq!(shown(step, words), checks, "{step:?} {words:?}");
        }
        // The checks are those of the list, but for `fact_value` of a file with no unit.
        for step in StepType::ALL {
            for entry in step.table().unwrap_or_default() {
                let words: Vec<&str> = entry.split(' ').collect();
                let types: Vec<HealthType> = step
                    .health_checks(&words)
                    .into_iter()
                    .map(|c| c.0)
                    .collect();
                let listed: Vec<HealthType> = step
                    .health()
                    .iter()
                    .copied()
                    .filter(|h| *h != HealthType::FactValue || step.unit_value(&words).is_some())
                    .collect();
                assert_eq!(types, listed, "{step:?} {entry}");
            }
        }
    }

    #[test]
    fn the_unit_of_each_entry() {
        let enabled: [(&str, &str, &[&str]); 6] = [
            ("aide-timer", "dailyaidecheck.timer", &["* active"]),
            ("auditd", "auditd.service", &["enabled active"]),
            ("cron", "cron.service", &["enabled active"]),
            ("logrotate-timer", "logrotate.timer", &["* active"]),
            (
                "rsyslog",
                "rsyslog.service",
                &["enabled active", "static active"],
            ),
            (
                "systemd-timesyncd",
                "systemd-timesyncd.service",
                &["* active"],
            ),
        ];
        assert_eq!(enabled.map(|(entry, ..)| entry), UNITS_ENABLE);
        for (entry, unit, accepted) in enabled {
            let accepted = Some(accepted);
            assert_eq!(
                StepType::ServiceEnable.unit_value(&[entry]),
                Some(UnitValue { unit, accepted })
            );
            assert!(valid_unit_name(unit), "{unit}");
        }
        for entry in CONFIG_SETTINGS {
            let words: Vec<&str> = entry.split(' ').collect();
            let unit = match words[0] {
                "auditd" => Some("auditd.service"),
                "journald" => Some("systemd-journald.service"),
                "timesyncd" => Some("systemd-timesyncd.service"),
                _ => None,
            };
            let value = StepType::ConfigSet.unit_value(&words);
            assert_eq!(value.map(|v| v.unit), unit, "{entry}");
            assert_eq!(value.and_then(|v| v.accepted), None, "{entry}");
        }
        for step in [StepType::ServiceDisable, StepType::AccountLock] {
            assert_eq!(step.unit_value(&["auditd"]), None);
        }
        assert_eq!(StepType::ServiceEnable.unit_value(&["ssh"]), None);
        assert_eq!(StepType::ServiceEnable.unit_value(&[]), None);
    }

    #[test]
    fn accepted_values() {
        for (accepted, value, taken) in [
            ("enabled active", "enabled active", true),
            ("enabled active", "static active", false),
            ("enabled active", "enabled inactive", false),
            ("* active", "disabled active", true),
            ("* active", "- active", true),
            ("* active", "enabled inactive", false),
            ("* active", "not-found", false),
            ("* active", "active", false),
        ] {
            assert_eq!(accepts(accepted, value), taken, "{accepted:?} {value:?}");
        }
    }

    #[test]
    fn every_step_has_a_card_text() {
        for step in StepType::ALL {
            for text in [step.description(), step.worst_effect()] {
                assert!(!text.is_empty(), "{step:?}");
                assert!(text.ends_with('.'), "{step:?}: {text}");
                assert!(
                    !text.contains("  ") && !text.contains('\n'),
                    "{step:?}: {text}"
                );
            }
        }
    }
}
