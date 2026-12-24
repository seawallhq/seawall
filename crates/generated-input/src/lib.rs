//! What the property tests of every reader of server text share: the number of inputs and their
//! seed, the texts of the fixtures, edits of a text, the limits of one call of a reader, and a test
//! that runs as a program of its own.
//!
//! It knows no reader, and it is only ever a dev-dependency.

#![deny(unsafe_code)]

mod edits;
mod limits;
// A global allocator cannot be written without unsafe code.
#[allow(unsafe_code)]
mod memory;

use std::env;
use std::fs;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::str::FromStr;
use std::thread;
use std::time::{Duration, Instant};

pub use edits::{Edit, edited, edits};
pub use limits::{Limits, read, read_within};
pub use proptest;

use proptest::strategy::Strategy;
use proptest::test_runner::{Config, RngSeed, TestCaseResult, TestRunner};

/// The seed of a run that names none, so that every run of the checks has the same inputs.
pub const SEED: u64 = 1;

/// The configuration of a property with `cases` inputs. `PROPTEST_CASES` and `PROPTEST_RNG_SEED`
/// replace the number and the seed. A value of them that is no number fails the test: proptest
/// itself would go on with its own default. No run writes a file.
pub fn config(cases: u32) -> Config {
    Config {
        cases: number("PROPTEST_CASES").unwrap_or(cases),
        rng_seed: RngSeed::Fixed(number("PROPTEST_RNG_SEED").unwrap_or(SEED)),
        failure_persistence: None,
        ..Config::default()
    }
}

/// Runs a property over `cases` inputs, and fails with the smallest input that breaks it.
pub fn check<S: Strategy>(cases: u32, inputs: S, property: impl Fn(S::Value) -> TestCaseResult) {
    if let Err(e) = TestRunner::new(config(cases)).run(&inputs, property) {
        panic!("{e}");
    }
}

fn number<T: FromStr>(variable: &str) -> Option<T> {
    let value = env::var_os(variable)?;
    let number = value.to_str().and_then(|v| v.parse().ok());
    Some(number.unwrap_or_else(|| panic!("{variable} is no number: {}", value.display())))
}

/// The name and the text of each file of a fixture folder, in the order of the names.
pub fn seeds(folder: &Path) -> Vec<(String, String)> {
    let at = folder.display();
    let mut files: Vec<(String, String)> = fs::read_dir(folder)
        .unwrap_or_else(|e| panic!("{at}: {e}"))
        .map(|entry| {
            let path = entry.unwrap_or_else(|e| panic!("{at}: {e}")).path();
            let text =
                fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            (name.into_owned(), text)
        })
        .collect();
    assert!(!files.is_empty(), "{at}: no fixture");
    files.sort();
    files
}

/// Runs one ignored test of the test program that calls this as a child, and gives its output. Only
/// `variables` are in its environment. A child that does not end in `time` is killed, and fails the
/// test.
pub fn child(test: &str, variables: &[(&str, &str)], time: Duration) -> Output {
    let program = env::current_exe().unwrap_or_else(|e| panic!("{test}: {e}"));
    let run = || {
        let mut child = Command::new(program)
            .args(["--exact", test, "--ignored", "--nocapture"])
            .env_clear()
            .envs(variables.iter().copied())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let end = Instant::now() + time;
        while child.try_wait()?.is_none() {
            if Instant::now() > end {
                child.kill()?;
                child.wait()?;
                panic!("{test}: the child did not end");
            }
            thread::sleep(Duration::from_millis(10));
        }
        child.wait_with_output()
    };
    run().unwrap_or_else(|e| panic!("{test}: {e}"))
}
