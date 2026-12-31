//! The kinds of fix. The helper keeps the state of each kind in a folder of its own, so that a fault
//! in one kind cannot change what another kind puts back. The services of the SSH fix and of the
//! firewall fix can write only the folder of their own kind. The account fix still runs with every right
//! of root, so there this limits a fault of the code and not a helper that somebody took over.
//!
//! A `confirm` and a `reverse` name the kind from the gateway through the executor to the helper, so
//! that only the service of this kind answers. Nobody looks the kind up on the target.

use crate::recipe::{PlanId, UndoTimer};
use crate::steps::StepType;

/// A kind of fix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The settings of the SSH server.
    Ssh,
    /// The local accounts.
    Account,
    /// The firewall tables.
    Firewall,
}

impl Kind {
    /// Every kind.
    pub const ALL: [Self; 3] = [Self::Ssh, Self::Account, Self::Firewall];

    /// The word for the kind in a call.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Account => "account",
            Self::Firewall => "firewall",
        }
    }

    /// The name of the kind's folder, in the state folder and in the folder of the names of the
    /// waiting plans.
    pub const fn folder(self) -> &'static str {
        self.name()
    }

    /// The kind with this name.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.name() == name)
    }

    /// The undo timer of a plan of the kind.
    pub fn undo_timer(self, plan: &PlanId) -> UndoTimer {
        match self {
            Self::Ssh => UndoTimer::Ssh(plan.clone()),
            Self::Account => UndoTimer::Transient(plan.clone()),
            Self::Firewall => UndoTimer::Firewall(plan.clone()),
        }
    }

    /// The kind of a step type, or `None` for one that the helper does not perform. The match names
    /// every step type, so a new one does not compile until somebody chose its kind.
    pub const fn of(step: StepType) -> Option<Self> {
        match step {
            StepType::SshDisablePasswordLogin => Some(Self::Ssh),
            StepType::AccountLock => Some(Self::Account),
            StepType::FirewallRestrictPort => Some(Self::Firewall),
            StepType::SshdSet
            | StepType::SysctlSet
            | StepType::ConfigSet
            | StepType::SudoDefaultSet
            | StepType::FileRestrict
            | StepType::GlobRestrict
            | StepType::KmodDisable
            | StepType::ServiceDisable
            | StepType::ServiceEnable
            | StepType::AuditRulesAdd
            | StepType::AccountLockEmpty
            | StepType::AccountNologin
            | StepType::LogfileRestrict
            | StepType::FirewallDefaultDrop
            | StepType::MountOptionAdd => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::steps::IMPLEMENTED_STEPS;

    /// A step type that joins `IMPLEMENTED_STEPS` needs a kind, and only then.
    #[test]
    fn each_implemented_step_has_a_kind() {
        for step in StepType::ALL {
            assert_eq!(
                Kind::of(step).is_some(),
                IMPLEMENTED_STEPS.contains(&step),
                "{step:?}"
            );
        }
        let names = Kind::ALL.map(Kind::name);
        assert_eq!(names, ["ssh", "account", "firewall"]);
    }
}
