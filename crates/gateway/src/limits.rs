//! The bounds of the answers to `retest`, `fix_plan` and `status` with the results of one target,
//! which the command line uses for its read timeouts and its longest response lines. They live here
//! because the command line depends on this crate and not on `checks`. The tests of `check_flow.rs`
//! compute them from the built-in library, so a new area that passes a bound fails a test.
//!
//! The size rule: an answer repeats a value once for each check that reads it, and one result takes
//! at most [`result_factor`] times the `max_output` of its fact. That factor covers the escaped
//! value and the `items` of the finding. It does not cover the `detail` of a failed read or a value
//! that the fact cannot print, where a control character takes 6 bytes in JSON. Only a broken or
//! hostile helper gives such a text, and then the command line refuses the response.
//!
//! The sizes are for hostile values. The command line reads up to a bound and does not reserve it.

use protocol::facts::Fact;

/// The most targets of a scope file that the bounds are for: the design size.
pub const TARGETS: u64 = 20;

/// The seconds that one helper call takes at most.
pub const CALL_SECONDS: u64 = 30;

/// The most helper calls of `retest` on one target: the gate, `os_release` and each distinct read
/// of the library.
pub const RETEST_CALLS: u64 = 110;

/// The most helper calls of one `fix_plan`: the gate, `os_release` and the reads of one check.
pub const FIX_PLAN_CALLS: u64 = 9;

/// The most bytes of one result in an answer, as a multiple of the `max_output` of its fact.
///
/// Field 1 of a line stands in the answer three times when the line is an item: in the value, in
/// the key of the item and in its fields. JSON writes a double quote as two bytes. So a name of
/// double quotes that fills the value of `accounts` or `root_path` takes 6 times its size. The same
/// holds for a service name of backslashes in `active_units`. A line of `groups` can be 6 bytes long,
/// and the names and marks of its item in JSON make that 8 times.
pub fn result_factor(fact: Fact) -> u64 {
    match fact {
        Fact::Groups => 8,
        Fact::Accounts | Fact::ActiveUnits | Fact::RootPath => 6,
        _ => 4,
    }
}

/// The longest answer to `status` with the results of one target, which take at most 69.2 MiB.
pub const RESULTS_MAX_RESPONSE: u64 = 96 * 1024 * 1024;

/// The longest answer to `retest`: the results of each target.
pub const RETEST_MAX_RESPONSE: u64 = TARGETS * RESULTS_MAX_RESPONSE;

/// The longest answer to `fix_plan`. The largest check reads `groups` and `accounts` once each and
/// takes at most 3.5 MiB.
pub const FIX_PLAN_MAX_RESPONSE: u64 = 4 * 1024 * 1024;
