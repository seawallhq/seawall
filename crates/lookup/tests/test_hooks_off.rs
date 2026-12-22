//! A build without the feature `test-ranges` has no test hook of domain assessment.
#![cfg(not(feature = "test-ranges"))]

use std::process::Command;

use domain::net::Policy;

#[test]
fn root_hints_is_a_usage_error() {
    let output = Command::new(env!("CARGO_BIN_EXE_seawall-lookupd"))
        .args(["--socket", "unused", "--root-hints", "file"])
        .output()
        .expect("the program");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("--root-hints"), "{stderr}");
}

#[test]
fn a_private_address_is_reserved() {
    assert!(!Policy::standard().allows([10, 0, 0, 1].into()));
}
