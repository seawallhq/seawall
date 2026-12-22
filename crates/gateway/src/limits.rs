//! The bounds of the answers to `retest`, `fix_plan` and `status` with results, which the command
//! line uses for its read timeouts and its longest response line. They live here because the command
//! line depends on this crate and not on `checks`. The tests of `check_flow.rs` compute them from
//! the built-in library, so a new area that passes a bound fails a test.
//!
//! The size rule: an answer repeats a value once for each check that reads it, and one result takes
//! at most [`RESULT_FACTOR`] times the `max_output` of its fact, or [`ACTIVE_UNITS_FACTOR`] times
//! for `active_units`. The factor covers the escaped value and the `items` of the finding. It does
//! not cover the `detail` of a failed read or a value that the fact cannot print, where a control
//! character takes 6 bytes in JSON. Only a broken or hostile helper gives such a text, and then the
//! command line refuses the response.

/// The most targets of a scope file that the bounds are for: the design size.
pub const TARGETS: u64 = 20;

/// The seconds that one helper call takes at most.
pub const CALL_SECONDS: u64 = 30;

/// The most helper calls of `retest` on one target: the gate, `os_release` and each distinct read
/// of the library.
pub const RETEST_CALLS: u64 = 99;

/// The most helper calls of one `fix_plan`: the gate, `os_release` and the reads of one check.
pub const FIX_PLAN_CALLS: u64 = 9;

/// The most bytes of one result in an answer, as a multiple of the `max_output` of its fact, for
/// every fact but `active_units`.
pub const RESULT_FACTOR: u64 = 4;

/// The same for `active_units`. A service name is in the value, in the fields of its item and in
/// the key of its item, and a backslash in it takes 2 bytes in JSON.
pub const ACTIVE_UNITS_FACTOR: u64 = 6;

/// The longest answer to `status` with the results of one target. They take at most 31.25 MiB.
pub const RESULTS_MAX_RESPONSE: u64 = 32 * 1024 * 1024;

/// The longest answer to `retest`. The results of 20 targets take at most 625 MiB.
pub const RETEST_MAX_RESPONSE: u64 = 640 * 1024 * 1024;

/// The longest answer to `fix_plan`. The largest check, `default-account-unlocked`, takes at most
/// 1.75 MiB.
pub const FIX_PLAN_MAX_RESPONSE: u64 = 2 * 1024 * 1024;
