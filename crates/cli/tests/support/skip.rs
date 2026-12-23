//! Says that a test cannot run here.

use std::io::Write;
use std::panic::Location;

/// Writes `skipped: <file>:<line>: <reason>` to standard error, with the place of the caller. The
/// test harness captures `eprintln!` and not this write, so the line always shows. The caller then
/// leaves the test. When `CI` is set and not empty, the test fails instead: every test must run
/// there.
#[track_caller]
pub fn skip(reason: &str) {
    let place = Location::caller();
    let text = format!("skipped: {}:{}: {reason}", place.file(), place.line());
    // One write, so the lines of parallel tests do not mix.
    let _ = std::io::stderr().write_all(format!("{text}\n").as_bytes());
    let ci = std::env::var_os("CI").is_some_and(|value| !value.is_empty());
    assert!(!ci, "{text}");
}
