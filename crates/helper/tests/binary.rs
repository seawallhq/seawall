//! Runs the built `seawall-helper` on every case of `helper/tests/refused_input.sh`, from
//! `common`. Each refused case must exit 64 with no stdout and exactly one stderr line,
//! `seawall-helper: <reason>`. Each accepted case must exit with another code.
//!
//! A case that the helper wrongly accepts runs a command and can change the machine, so the test
//! refuses to run as root unless `SEAWALL_HELPER_TEST_AS_ROOT=1` is set, and then it skips the
//! accepted write cases, as the shell test does with `--on-target`. As a normal user, an accepted
//! write case fails at the state folder (exit 1) and changes nothing.

#![cfg(target_os = "linux")]

mod common;

use std::process::{Command, Output, Stdio};

fn run(words: &[String]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_seawall-helper"))
        .args(words)
        .stdin(Stdio::null())
        .output()
        .expect("the helper starts")
}

/// Whether the accepted write cases run: never as root without the variable, which ends the test.
fn write_cases_run() -> bool {
    if !rustix::process::getuid().is_root() {
        return true;
    }
    assert_eq!(
        std::env::var("SEAWALL_HELPER_TEST_AS_ROOT").as_deref(),
        Ok("1"),
        "binary.rs refuses to run as root unless SEAWALL_HELPER_TEST_AS_ROOT=1 is set"
    );
    false
}

#[test]
fn the_binary_refuses_every_refused_case() {
    write_cases_run();
    let mut failed = Vec::new();
    for case in common::refused() {
        let out = run(&case.words);
        let want = format!("seawall-helper: {}\n", case.reason);
        if out.status.code() != Some(64) || !out.stdout.is_empty() || out.stderr != want.as_bytes()
        {
            failed.push(format!(
                "{:?}: exit {:?}, stdout {:?}, stderr {:?}",
                case.words,
                out.status.code(),
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ));
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

#[test]
fn the_binary_accepts_every_accepted_case() {
    let mut calls = common::accepted_read_only();
    if write_cases_run() {
        calls.extend(common::accepted_write());
    }
    let mut failed = Vec::new();
    for words in &calls {
        let out = run(words);
        if out.status.code() == Some(64) || out.status.code().is_none() {
            failed.push(format!(
                "{words:?}: exit {:?}, stderr {:?}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            ));
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}
