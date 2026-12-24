//! A build without the feature `test-ranges` has no test hook of domain assessment.
#![cfg(not(feature = "test-ranges"))]

use std::process::Command;

use domain::net::Policy;

#[test]
fn each_test_argument_is_a_usage_error() {
    for argument in [
        "--root-hints",
        "--ct-crtsh-url",
        "--ct-certspotter-url",
        "--rdap-url",
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_seawall-lookupd"))
            .args(["--socket", "unused", argument, "https://a.example"])
            .output()
            .expect("the program");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{stderr}");
        assert!(stderr.contains(argument), "{stderr}");
    }
}

#[test]
fn a_private_address_is_reserved() {
    assert!(!Policy::standard().allows([10, 0, 0, 1].into()));
}
