//! The bounds of the answers to `retest` and `fix_plan`, which the command line uses for its read
//! timeouts and its longest response line. They live here because the command line depends on this
//! crate and not on `checks`. The tests of `check_flow.rs` compute them from the built-in library,
//! so a new area that passes a bound fails a test.
//!
//! The size rule: an answer repeats a value once for each check that reads it, and one result takes
//! at most [`RESULT_FACTOR`] times the `max_output` of its fact. That factor covers the escaped
//! value and the `items` of the finding. It does not cover the `detail` of a failed read, the first
//! line of the helper's standard error, where a control character takes 6 bytes in JSON. Only a
//! broken or hostile helper gives such a text, and then the command line refuses the response.

/// The most targets of a scope file that the bounds are for: the design size.
pub const TARGETS: u64 = 20;

/// The seconds that one helper call takes at most.
pub const CALL_SECONDS: u64 = 30;

/// The most helper calls of `retest` on one target: the gate, `os_release` and each distinct read
/// of the library.
pub const RETEST_CALLS: u64 = 42;

/// The most helper calls of one `fix_plan`: the gate, `os_release` and the reads of one check.
pub const FIX_PLAN_CALLS: u64 = 9;

/// The most bytes of one result in an answer, as a multiple of the `max_output` of its fact.
pub const RESULT_FACTOR: u64 = 4;

/// The longest answer to `retest`. The results of one target take at most 13.25 MiB, so those of 20
/// targets take 265 MiB.
pub const RETEST_MAX_RESPONSE: u64 = 288 * 1024 * 1024;

/// The longest answer to `fix_plan`. The largest check, `default-account-unlocked`, takes at most
/// 1.75 MiB.
pub const FIX_PLAN_MAX_RESPONSE: u64 = 2 * 1024 * 1024;
