//! Every case of `helper/tests/refused_input.sh`, run on [`helper::parse_args`] on every host:
//! each refused case must be refused with the shell helper's reason, and each accepted case,
//! read-only or write, must pass. The accepted cases show that the refusals come from the rules
//! and not from a check that refuses everything. `binary.rs` runs the same cases on the built
//! binary on Linux.

mod common;

use helper::{Command, Refusal, check_step, parse_args};
use protocol::steps::StepType;

#[test]
fn the_shell_helpers_refusals() {
    let mut failed = Vec::new();
    let refused = common::refused();
    for case in &refused {
        let words: Vec<&str> = case.words.iter().map(String::as_str).collect();
        match parse_args(&words) {
            Err(Refusal(reason)) if reason == case.reason => {}
            other => failed.push(format!("{words:?}: {other:?}, want {:?}", case.reason)),
        }
    }
    let read_only = common::accepted_read_only();
    let write = common::accepted_write();
    for words in read_only.iter().chain(&write) {
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        if let Err(e) = parse_args(&words) {
            failed.push(format!("{words:?}: refused {e:?}"));
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
    // A dropped case changes a count.
    assert_eq!(refused.len(), common::REFUSED_COUNT);
    assert_eq!(refused.len(), 341);
    assert_eq!(read_only.len(), 4 + 7 + 1 + 3 + 2);
    assert_eq!(write.len(), 14);
}

#[test]
fn an_accepted_call_keeps_its_fact_and_argument() {
    let Ok(Command::Inspect { fact, argument }) =
        parse_args(&["inspect", "package_version", "openssh-server"])
    else {
        panic!("refused");
    };
    assert_eq!(fact.name(), "package_version");
    assert_eq!(argument.as_deref(), Some("openssh-server"));
}

#[test]
fn an_accepted_write_call_keeps_its_words() {
    assert_eq!(
        parse_args(&["apply", "account_lock", "ubuntu", "A_1-b", "300"]),
        Ok(Command::Apply {
            step: StepType::AccountLock,
            words: vec!["ubuntu".to_string()],
            plan_id: "A_1-b".to_string(),
            delay: Some(300),
        })
    );
    assert_eq!(
        parse_args(&["apply", common::FW_STEP, "22", "10.0.0.1,::1", "p1"]),
        Ok(Command::Apply {
            step: StepType::FirewallRestrictPort,
            words: vec!["22".to_string(), "10.0.0.1,::1".to_string()],
            plan_id: "p1".to_string(),
            delay: None,
        })
    );
    assert_eq!(
        parse_args(&["confirm", "_p1"]),
        Ok(Command::Confirm {
            plan_id: "_p1".to_string()
        })
    );
    assert_eq!(
        parse_args(&["reverse", "z9"]),
        Ok(Command::Reverse {
            plan_id: "z9".to_string()
        })
    );
}

/// The step line of `check_step`: the step type and its words, one blank between them.
#[test]
fn check_step_gives_the_step_line() {
    assert_eq!(
        check_step(StepType::SshDisablePasswordLogin, &[]),
        Ok("ssh_disable_password_login".to_string())
    );
    assert_eq!(
        check_step(StepType::AccountLock, &["admin"]),
        Ok("account_lock admin".to_string())
    );
    assert_eq!(
        check_step(StepType::FirewallRestrictPort, &["22", "10.0.0.1"]),
        Ok("firewall_restrict_port 22 10.0.0.1".to_string())
    );
    assert_eq!(
        check_step(StepType::SshDisablePasswordLogin, &["x"]),
        Err(Refusal(
            "ssh_disable_password_login takes no parameter".to_string()
        ))
    );
    assert_eq!(
        check_step(StepType::AccountLock, &[]),
        Err(Refusal("account_lock takes one account name".to_string()))
    );
    assert_eq!(
        check_step(StepType::FirewallRestrictPort, &["22"]),
        Err(Refusal(
            "firewall_restrict_port takes a port and a list of allowed addresses".to_string()
        ))
    );
}
