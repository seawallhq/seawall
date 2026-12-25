//! The lapse of a domain with a short lapse interval, which only a build with the feature
//! `test-ranges` can set.
#![cfg(feature = "test-ranges")]

#[path = "support/domain_gateway.rs"]
mod domain_gateway;

use std::thread;
use std::time::Duration;

use domain_gateway::{Gateway, NO_GROUP, bad, daily, discover, good, group, refused, usage};

const A: &str = "a.example";

#[test]
fn a_second_failure_after_the_interval_lapses_the_domain() {
    let lapse = ["--lapse-seconds", "1"];
    let mut gateway = Gateway::start_with(&[A], NO_GROUP, &group(), &lapse);
    let token = gateway.add(A);
    let mut service = gateway.service();
    // The times of the record have whole seconds.
    let pause = || thread::sleep(Duration::from_millis(1100));
    let mut lapsed = |gateway: &Gateway, response| {
        let answer = service.prove(gateway, A, &token, &response);
        let lines = gateway.lines();
        let line = lines.last().expect("a line");
        assert_eq!(line["state"], answer["state"]);
        assert_eq!(line["outputs"]["lapsed"], answer["lapsed"]);
        answer["lapsed"].as_bool().expect("a bool")
    };
    assert!(!lapsed(&gateway, bad(A)));
    pause();
    assert!(lapsed(&gateway, bad(A)));
    // A restart folds the same state, so the next failure keeps the lapse.
    gateway.restart();
    assert!(lapsed(&gateway, bad(A)));
    assert!(!lapsed(&gateway, good(A)));
    // The interval starts again, and it goes on over a restart.
    assert!(!lapsed(&gateway, bad(A)));
    gateway.restart();
    pause();
    assert!(lapsed(&gateway, bad(A)));
    gateway.verify();
}

/// A run whose own proof check makes the domain lapse says so, and the next request is refused.
#[test]
fn a_lapsed_domain_gets_no_passive_run() {
    let lapse = ["--lapse-seconds", "1"];
    let gateway = Gateway::start_with(&[A], NO_GROUP, &group(), &lapse);
    gateway.add(A);
    let mut service = gateway.service();
    for (count, reason) in [(1, "not_proved"), (2, "proof_lapsed")] {
        let answer = service.during(&gateway, &discover(A));
        assert_eq!(answer["ok"], true, "{answer}");
        let call = service.proof(&answer["run"], A);
        service.answer(call, &bad(A));
        let lines = gateway.after_outcomes(count);
        let [.., proof, refusal, outcome] = &lines[..] else {
            panic!("too few lines");
        };
        assert_eq!(proof["outputs"]["lapsed"], reason == "proof_lapsed");
        assert_eq!(refusal["outputs"]["reason"], reason);
        assert_eq!(outcome["state"], "completed");
        // The times of the record have whole seconds.
        thread::sleep(Duration::from_millis(1100));
    }
    let count = gateway.lines().len();
    assert_eq!(
        refused(&service.during(&gateway, &discover(A)), "proof_lapsed"),
        None
    );
    service.no_lookup();
    // The service is asked first, so without it the reason is another one.
    drop(service);
    refused(&gateway.send(&discover(A)), "lookup_unavailable");
    assert_eq!(gateway.lines().len(), count + 2);
    gateway.verify();
}

#[test]
fn the_values_of_the_argument() {
    for value in ["0", "3601", "-1", "1.5", "x", ""] {
        let required = [
            "--socket",
            "s",
            "--record",
            "r",
            "--installation",
            "i",
            "--scope",
            "c",
            "--approvers",
            "a",
            "--approvers-revoked",
            "v",
            "--read-key",
            "k",
        ];
        let arguments = [&required[..], &["--lapse-seconds", value]].concat();
        let (code, stderr) = usage(&arguments);
        assert_eq!(code, Some(2), "{value}: {stderr}");
        let expected = "seawall-gatewayd: --lapse-seconds is not a number from 1 to 3600\n";
        assert!(stderr.starts_with(expected), "{stderr}");
    }
    let gateway = Gateway::start_with(&[A], NO_GROUP, &group(), &["--lapse-seconds", "3600"]);
    gateway.verify();
}

/// A record from a build with the hooks shows it.
#[test]
fn the_intent_line_names_the_build() {
    let gateway = Gateway::start(&[A]);
    let mut service = gateway.service();
    let answer = service.during(&gateway, &daily());
    assert_eq!(answer["ok"], true, "{answer}");
    let lines = gateway.after_outcomes(1);
    assert_eq!(lines[0]["kind"], "intent");
    assert_eq!(lines[0]["inputs"]["test_ranges"], true);
    gateway.verify();
}
