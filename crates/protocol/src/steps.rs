//! The step types of the helper's `apply` and the health types that the tool runs after a step.

use crate::args::{ArgError, valid_account_name, valid_addresses, valid_port};
use crate::facts::check_words;
use crate::tables::{ACCOUNTS, NEVER_LOCKED};

/// The step types of the helper's `apply`, in the order of "Closed lists".
pub const STEP_TYPES: [&str; 3] = [
    "ssh_disable_password_login",
    "account_lock",
    "firewall_restrict_port",
];

/// The health types that the tool runs from its own machine, in the order of "Closed lists".
pub const HEALTH_TYPES: [&str; 2] = ["ssh_reconnect", "tcp_connect"];

/// The step types that the helper performs. Every step type of [`STEP_TYPES`] is here for now.
/// A step type can be declared before the helper performs it, and the change that makes the helper
/// perform it adds it to this list.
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
        }
    }
}

/// What a step changes on the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepObject {
    /// The setting of the SSH server.
    SshConfig,
    /// The account of the step's first word.
    Account,
    /// The port of the step's first word.
    Port,
}

/// A health type of a check file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthType {
    /// `ssh_reconnect`: a new SSH connection to the target.
    SshReconnect,
    /// `tcp_connect`: a TCP connection to the port of the finding.
    TcpConnect,
}

impl HealthType {
    /// Every health type, in the order of [`HEALTH_TYPES`].
    pub const ALL: [Self; 2] = [Self::SshReconnect, Self::TcpConnect];

    /// The name of the health type, as in [`HEALTH_TYPES`].
    pub fn name(self) -> &'static str {
        HEALTH_TYPES[self as usize]
    }

    /// The health type of this name, if there is one.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|h| h.name() == name)
    }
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
}

impl StepType {
    /// Every step type, in the order of [`STEP_TYPES`].
    pub const ALL: [Self; 3] = [
        Self::SshDisablePasswordLogin,
        Self::AccountLock,
        Self::FirewallRestrictPort,
    ];

    /// The name of the step type, as in [`STEP_TYPES`].
    pub fn name(self) -> &'static str {
        STEP_TYPES[self as usize]
    }

    /// The step type of this name, if there is one.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.name() == name)
    }

    /// The forms of the parameter words of the step type, one for each word, before the plan id.
    pub fn words(self) -> &'static [WordForm] {
        match self {
            Self::SshDisablePasswordLogin => &[],
            Self::AccountLock => &[WordForm::LockableAccount],
            Self::FirewallRestrictPort => &[WordForm::Port, WordForm::Addresses],
        }
    }

    /// Checks the parameter words of the step type: first their number, then the form of each.
    pub fn check_words(self, words: &[&str]) -> Result<(), ArgError> {
        check_words(self.words(), words, |form, word| form.check(word))
    }

    /// The health types that fit the step: `ssh_reconnect` for every step, and `tcp_connect`
    /// for `firewall_restrict_port`, whose port it connects to.
    pub fn health(self) -> &'static [HealthType] {
        match self {
            Self::SshDisablePasswordLogin | Self::AccountLock => &[HealthType::SshReconnect],
            Self::FirewallRestrictPort => &[HealthType::SshReconnect, HealthType::TcpConnect],
        }
    }

    /// What the step changes on the target.
    pub fn object(self) -> StepObject {
        match self {
            Self::SshDisablePasswordLogin => StepObject::SshConfig,
            Self::AccountLock => StepObject::Account,
            Self::FirewallRestrictPort => StepObject::Port,
        }
    }

    /// Whether the step can cut the tool's access, so that it needs a guard delay.
    pub fn reachability_affecting(self) -> bool {
        matches!(
            self,
            Self::SshDisablePasswordLogin | Self::FirewallRestrictPort
        )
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
                 to the port from addresses outside the allowed list."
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
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lists_are_the_helpers_step_and_health_types() {
        assert_eq!(
            STEP_TYPES,
            [
                "ssh_disable_password_login",
                "account_lock",
                "firewall_restrict_port",
            ]
        );
        assert_eq!(HEALTH_TYPES, ["ssh_reconnect", "tcp_connect"]);
        assert_eq!(StepType::ALL.map(StepType::name), STEP_TYPES);
        assert_eq!(HealthType::ALL.map(HealthType::name), HEALTH_TYPES);
        assert_eq!(IMPLEMENTED_STEPS, StepType::ALL.as_slice());
        for step in StepType::ALL {
            assert_eq!(StepType::from_name(step.name()), Some(step));
        }
        for health in HealthType::ALL {
            assert_eq!(HealthType::from_name(health.name()), Some(health));
        }
        assert_eq!(StepType::from_name("account_unlock"), None);
        assert_eq!(HealthType::from_name("http_get"), None);
        assert_eq!(
            ACCOUNTS,
            ["admin", "debian", "guest", "pi", "test", "ubuntu", "user"]
        );
        assert_eq!(NEVER_LOCKED, ["root", "seawall-read", "seawall-write"]);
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
    fn health_object_and_guard() {
        assert_eq!(
            StepType::SshDisablePasswordLogin.health(),
            &[HealthType::SshReconnect]
        );
        assert_eq!(StepType::AccountLock.health(), &[HealthType::SshReconnect]);
        assert_eq!(
            StepType::FirewallRestrictPort.health(),
            &[HealthType::SshReconnect, HealthType::TcpConnect]
        );
        assert_eq!(
            StepType::SshDisablePasswordLogin.object(),
            StepObject::SshConfig
        );
        assert_eq!(StepType::AccountLock.object(), StepObject::Account);
        assert_eq!(StepType::FirewallRestrictPort.object(), StepObject::Port);
        assert!(StepType::SshDisablePasswordLogin.reachability_affecting());
        assert!(!StepType::AccountLock.reachability_affecting());
        assert!(StepType::FirewallRestrictPort.reachability_affecting());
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
