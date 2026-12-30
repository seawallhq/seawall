//! The closed list of the evaluators: a check with the key `evaluator` has logic in code in place
//! of reads with comparisons.

use protocol::facts::Fact;

use crate::advisory_checks;
use crate::library::{Context, FindingItem, ReadKey, Unanswered};

/// An evaluator, by its name in an area file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Evaluator {
    /// `advisories_below_fixed`: the installed packages below a fix of the free archive.
    AdvisoriesBelowFixed,
    /// `ubuntu_pro_only`: the installed packages below a fix that needs a subscription.
    UbuntuProOnly,
    /// `kernel_reboot_pending`: an installed kernel newer than the running one.
    KernelRebootPending,
}

/// What the reads of a check, or its evaluator, found on a target. `Check::evaluate` turns it into
/// a state.
#[derive(Debug, Default)]
pub(crate) struct Outcome {
    /// The items of a finding. Without one, the check is no finding.
    pub(crate) items: Vec<FindingItem>,
    /// The number of all items. An evaluator does not keep them all.
    pub(crate) item_count: usize,
    /// The reason of each read that failed, and of data that cannot be used.
    pub(crate) failed: Vec<String>,
    /// Whether a value that proved a finding was cut.
    pub(crate) cut: bool,
    /// The packages without an answer.
    pub(crate) unanswered: Vec<Unanswered>,
    /// The number of all packages without an answer.
    pub(crate) unanswered_count: usize,
}

impl Evaluator {
    const ALL: [Self; 3] = [
        Self::AdvisoriesBelowFixed,
        Self::UbuntuProOnly,
        Self::KernelRebootPending,
    ];

    /// The name in an area file.
    fn name(self) -> &'static str {
        match self {
            Self::AdvisoriesBelowFixed => "advisories_below_fixed",
            Self::UbuntuProOnly => "ubuntu_pro_only",
            Self::KernelRebootPending => "kernel_reboot_pending",
        }
    }

    pub(crate) fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|e| e.name() == name)
    }

    /// The reads that the evaluator needs, in read order.
    pub(crate) fn needed_reads(self) -> Vec<ReadKey> {
        let facts: &[Fact] = match self {
            Self::AdvisoriesBelowFixed => &[
                Fact::PackageVersions,
                Fact::PackageOrigins,
                Fact::KernelRelease,
            ],
            Self::UbuntuProOnly => &[Fact::PackageVersions, Fact::PackageOrigins],
            Self::KernelRebootPending => &[
                Fact::PackageVersions,
                Fact::KernelRelease,
                Fact::KernelVersion,
            ],
        };
        facts
            .iter()
            .map(|fact| ReadKey {
                fact: *fact,
                words: Vec::new(),
            })
            .collect()
    }

    /// Whether it compares the installed packages with the security data.
    pub(crate) fn compares_packages(self) -> bool {
        match self {
            Self::AdvisoriesBelowFixed | Self::UbuntuProOnly => true,
            Self::KernelRebootPending => false,
        }
    }

    /// Whether an item can have this key.
    pub(crate) fn can_have_item(self, key: &str) -> bool {
        match self {
            Self::AdvisoriesBelowFixed | Self::UbuntuProOnly => {
                let form = Fact::PackageVersions.value_form();
                key.split_once(':')
                    .is_some_and(|(a, b)| form.check_field(1, a) && form.check_field(2, b))
            }
            Self::KernelRebootPending => {
                Fact::KernelRelease.can_print(key) && advisory_checks::is_kernel_release(key)
            }
        }
    }

    /// Runs the evaluator on a target of this release.
    pub(crate) fn evaluate(self, distribution: &str, context: &Context<'_>) -> Outcome {
        match self {
            Self::AdvisoriesBelowFixed => {
                advisory_checks::advisories_below_fixed(distribution, context)
            }
            Self::UbuntuProOnly => advisory_checks::ubuntu_pro_only(distribution, context),
            Self::KernelRebootPending => {
                advisory_checks::kernel_reboot_pending(distribution, context)
            }
        }
    }
}
