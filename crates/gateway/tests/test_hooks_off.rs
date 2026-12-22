//! A build without the feature `test-ranges` has no test hook of domain assessment.
#![cfg(not(feature = "test-ranges"))]

use std::process::Command;

use domain::net::Policy;

#[test]
fn each_test_argument_is_a_usage_error() {
    for argument in [
        "--root-hints",
        "--provider-list",
        "--lapse-seconds",
        "--overdue-seconds",
        "--retry-delay-seconds",
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_seawall-gatewayd"))
            .args([argument, "1"])
            .output()
            .expect("the program");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{stderr}");
        let expected = format!("seawall-gatewayd: unknown argument {argument}\n");
        assert!(stderr.starts_with(&expected), "{stderr}");
    }
}

#[test]
fn a_private_address_is_reserved() {
    assert!(!Policy::standard().allows([10, 0, 0, 1].into()));
}
