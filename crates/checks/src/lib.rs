//! The checks of Seawall: the check library of "Check format" in docs/designs/check_library.md.
//!
//! The checks are `[[check]]` entries of area files, one file per area. build.rs embeds the area
//! files of checks-library/, and [`Library::built_in`] loads them. A check lists its reads
//! ([`Check::needed_reads`]), gives its state on a target from their outcomes
//! ([`Check::evaluate`]) and the plan of a finding item ([`Check::plan`]). Each read compares
//! the value of a fact with one [`Comparison`]. A check with the key `evaluator` has no such reads: code of
//! this crate compares the installed packages with the security data of crates/advisories, which the
//! caller gives as an [`AdvisoryView`]. [`Library::profile`] gives the checks of the
//! built-in profiles `baseline` and `strict`, and [`counts_as_accepted`] is the rule of "Exit
//! codes". [`parse_profile`] checks a custom profile, and [`Library::resolve`] gives its checks.
//! The types are in [`library`] and [`profile`] and re-exported here. [`tables`] holds the lists
//! that several checks share.
//!
//! The closed lists of facts, step types, health types and accounts are [`Fact::ALL`],
//! [`STEP_TYPES`], [`HEALTH_TYPES`] and [`ACCOUNTS`]. They live in crates/protocol, the one copy
//! of each in the tool, and this crate re-exports them with the types [`Fact`], [`StepType`] and
//! [`Health`]. A check can read the facts that the helper implements ([`Fact::implemented`]). The argument forms and Debian version order also come from crates/protocol.
//! tests/format_tests.rs checks the lists against "Closed lists" of docs/designs/seawall.md, whose
//! step types are those that the helper performs, and against the fact, health type and step type
//! tables of docs/designs/check_library.md.
//!
//! [`mapping`] holds the form of a benchmark mapping, which lists the rules of one benchmark version
//! with the checks that cover them. build.rs embeds the mapping files of checks-library/mapping/, and
//! [`mapping::built_in`] loads them. A check that no mapping lists can say why with [`Refs`].
//!
//! [`LeftOut`] has the words for the folders that a scan left out, for every place that shows `clean`.
//!
//! [`draft`] renders packages and their fixed versions into an area file that a person can read and
//! approve. [`osv`] takes them from an advisory record in the OSV format.
//!
//! [`outside`] loads the second kind of check file, for weaknesses of a domain that are seen from
//! outside a server.
//!
//! [`nuclei`] holds the form and the safety rules of the nuclei template set.

pub use protocol::facts::Fact;
pub use protocol::steps::{HEALTH_TYPES, HealthType as Health, STEP_TYPES, StepType};
pub use protocol::tables::ACCOUNTS;

mod advisory_checks;
mod compare;
pub mod draft;
mod evaluators;
mod format;
mod left_out;
pub mod library;
pub mod mapping;
pub mod nuclei;
pub mod osv;
pub mod outside;
pub mod plants;
pub mod profile;
pub mod tables;

pub use compare::{Comparison, Unexpected};
pub use format::{FormatError, MAX_TOTAL_READS, valid_id};
pub use left_out::LeftOut;
pub use library::{
    AdvisoryView, Check, CheckLine, Context, Cover, Covers, Evaluation, Explanation, FindingItem,
    HealthSpec, Library, NoPlan, PlanInputs, PlanSpec, ReadKey, ReadOutcome, Refs,
    RequirementState, State, Unanswered, counts_as_accepted,
};
pub use profile::{BuiltIn, CustomProfile, ProfileError, parse_profile};

/// The class of a check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// The tool applies the fix after approval and reverses it when a health check fails.
    Reversible,
    /// The tool gives advice only.
    HumanOnly,
}
